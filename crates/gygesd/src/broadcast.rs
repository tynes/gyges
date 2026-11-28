//! The end of every send: the Verifier against what the user approved,
//! then the broadcast. Where a signed transaction goes is the node's
//! `sendrawtransaction`, or the fallback endpoint over Tor for `--via-tor`
//! (docs/security.md §3 row 10).

use std::sync::Arc;

use gyges_chain::{ChainBackend, ChainError};
use gyges_core::KeyEntry;
use gyges_core::db::sessions::SessionState;
use gyges_core::tx::{self as core_tx, Expected, TxError};
use gyges_proto::v1::{ErrorReason, GygesError};
use pczt::Pczt;
use tonic::Status;
use zcash_protocol::TxId;

use crate::errors::{broadcast_error, db_error};
use crate::keys::AUDIT_TARGET;
use crate::service::DaemonState;
use crate::sessions::set_session_state;

/// Outcome of verifying a signed PCZT against the approved proposal and key
/// ownership inside an existing wallet borrow.
pub(crate) enum VerifyOutcome {
    Verified(Box<Pczt>),
    Rejected(TxError),
}

/// Verify `pczt` against `expected` and `wallet`'s ownership inside an
/// existing wallet borrow.
pub(crate) fn verify_in_wallet(
    params: &gyges_core::ConsensusParams,
    wallet: &gyges_core::registry::Wallet,
    pczt: Pczt,
    expected: &Expected,
) -> Result<VerifyOutcome, TxError> {
    let owner = core_tx::Owner::of_wallet(params, wallet)?;
    match core_tx::verify(pczt, expected, &owner) {
        Ok(verified) => Ok(VerifyOutcome::Verified(Box::new(verified))),
        Err(e) => Ok(VerifyOutcome::Rejected(e)),
    }
}

/// Broadcast `raw` (the transaction `txid`) over `route`, record it on the
/// session row when there is one, write the audit event and wake the sync
/// scheduler.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn broadcast(
    state: &DaemonState,
    key: &Arc<KeyEntry>,
    chain: &Arc<dyn ChainBackend>,
    route: &Route,
    raw: Vec<u8>,
    txid: TxId,
    session_id: Option<&str>,
) -> Result<(), GygesError> {
    let key_id = key.key_id();
    if let Err(e) = route.send(chain, raw, key_id).await {
        tracing::warn!(
            key_id,
            via = route.name(),
            reason = ?e.reason(),
            node_error = %e.node_error,
            "broadcast refused; the transaction stays in the wallet as unmined until it expires"
        );
        if let Some(sid) = session_id {
            let text = if e.node_error.is_empty() {
                &e.detail
            } else {
                &e.node_error
            };
            let _ = set_session_state(key, sid, SessionState::Signed, None, Some(text)).await;
        }
        return Err(e);
    }
    if let Some(sid) = session_id {
        set_session_state(
            key,
            sid,
            SessionState::Broadcast,
            Some(*txid.as_ref()),
            None,
        )
        .await
        .map_err(|e| db_error(e, key_id))?;
    }
    tracing::info!(target: AUDIT_TARGET, key_id, event = "broadcast", via = route.name());
    tracing::info!(
        key_id,
        session_id,
        via = route.name(),
        "transaction broadcast"
    );
    state.sync.wake();
    Ok(())
}

/// The node backend for a broadcast, refused when air-gapped or offline.
pub(crate) fn connected_chain(
    state: &DaemonState,
    key_id: &str,
) -> Result<Arc<dyn ChainBackend>, Status> {
    Ok(state.chain_for(key_id, true)?)
}

/// Where a transaction goes: the node's `sendrawtransaction`, or the
/// fallback endpoint's `SendTransaction` for `--via-tor` and
/// `broadcast_via_tor`.
#[derive(Clone)]
pub(crate) enum Route {
    Node,
    Endpoint(Arc<dyn ChainBackend>),
}

impl Route {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Route::Node => "node",
            Route::Endpoint(_) => "fallback",
        }
    }

    pub(crate) async fn send(
        &self,
        node: &Arc<dyn ChainBackend>,
        raw: Vec<u8>,
        key_id: &str,
    ) -> Result<(), GygesError> {
        match self {
            Route::Node => node
                .send_raw_transaction(raw)
                .await
                .map_err(|e| broadcast_error(e, key_id)),
            Route::Endpoint(endpoint) => {
                endpoint
                    .send_raw_transaction(raw)
                    .await
                    .map_err(|e| match e {
                        ChainError::Unreachable(detail) => GygesError::new(
                            ErrorReason::FallbackUnavailable,
                            format!(
                                "the fallback endpoint could not be reached for the --via-tor broadcast \
                                 (it stays in the wallet as unmined until it expires): {detail}"
                            ),
                        )
                        .with_key(key_id),
                        other => broadcast_error(other, key_id),
                    })
            }
        }
    }
}

/// The route for a broadcast, decided before anything is proven or signed.
pub(crate) fn broadcast_route(
    state: &DaemonState,
    requested: bool,
    key_id: &str,
) -> Result<Route, Status> {
    if !(requested || state.config.fallback_lightwalletd.broadcast_via_tor) {
        return Ok(Route::Node);
    }
    let refuse = |detail: &str| {
        GygesError::new(ErrorReason::FallbackUnavailable, detail)
            .with_key(key_id)
            .into_status()
    };
    let Some(endpoint) = state.fallback.clone() else {
        return Err(refuse(
            "--via-tor broadcasts through the fallback endpoint's Tor client, and none is configured \
             ([fallback_lightwalletd] enabled = true with a grpc_url); nothing was broadcast",
        ));
    };
    match endpoint.transport() {
        gyges_chain::Transport::Tor { .. } => {}
        gyges_chain::Transport::Direct if state.network == gyges_core::Network::Regtest => {
            tracing::warn!(
                key_id,
                "--via-tor on regtest with fallback_lightwalletd.use_tor = false: broadcasting to the endpoint directly"
            );
        }
        gyges_chain::Transport::Direct => {
            return Err(refuse(
                "--via-tor needs fallback_lightwalletd.use_tor = true; the configured endpoint is reached \
                 directly, which would show it this host's address; nothing was broadcast",
            ));
        }
    }
    Ok(Route::Endpoint(endpoint))
}
