//! The spending RPCs `SendTransaction` and `ShieldFunds` (docs/interface.md API §4.1).
//!
//! A send is one task per stream that walks `gyges_core::tx` step by step
//! and emits an event after each (`Proposed`, `Proving`,
//! `SignatureRequired`, `Signed`, `Broadcast`, `Mined`).

use std::sync::Arc;
use std::time::Duration;

use gyges_core::tx::{self as core_tx, AmountSpec, Expected, ProposalSummary, TxError};
use gyges_core::vault::manager::{Auth, Token};
use gyges_core::{KeyEntry, Pool, SigningMode};
use gyges_proto::v1::{
    self, ErrorReason, GygesError, SendEvent, SendTransactionRequest, ShieldFundsRequest,
    SignatureKind, SignatureRequired, send_event,
};
use pczt::Pczt;
use tokio::sync::mpsc;
use tonic::Status;
use zcash_keys::address::Address;
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;

use crate::broadcast::{self, Route, VerifyOutcome, broadcast_route, connected_chain};
use crate::conn::ConnInfo;
use crate::convert::{parse_pool_list, proto_proposal, wire_pool};
use crate::errors::{ForKey, vault_error};
use crate::keys::AUDIT_TARGET;
use crate::service::{DaemonState, invalid};
use crate::sessions::{SessionGuard, SessionWait};
use crate::{blocking, wallet_rpc};

/// The server-streaming response type for `SendTransaction` / `ShieldFunds`.
pub(crate) type SendStream = tonic::codegen::BoxStream<SendEvent>;

// ---------------------------------------------------------------------------
// Request validation
// ---------------------------------------------------------------------------

/// What every spending RPC checks before its stream starts, so that the
/// errors arrive as the RPC's status rather than as the first stream item.
pub(crate) struct Prepared {
    pub(crate) key: Arc<KeyEntry>,
    /// `None` for `SignPczt`, which needs no node (and runs air-gapped).
    pub(crate) chain: Option<Arc<dyn gyges_chain::ChainBackend>>,
    auth: PreAuth,
    pub(crate) min_confirmations: u32,
}

impl Prepared {
    pub(crate) fn chain(&self) -> Result<&Arc<dyn gyges_chain::ChainBackend>, Status> {
        self.chain
            .as_ref()
            .ok_or_else(|| Status::internal("this request was prepared without a node"))
    }
}

/// What a spending RPC is for, which decides the profiles it accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    Spend,
    CreatePczt,
    SignPczt,
}

#[derive(Clone)]
enum PreAuth {
    Token { conn: ConnInfo, token: Token },
    None,
}

/// Why a spend from `kid` is refused with `NOT_SYNCED`, `None` when spendable.
pub(crate) fn not_synced(state: &DaemonState, kid: &str) -> Option<String> {
    match state.sync.get(kid) {
        Some(p) if p.spendable => None,
        Some(p) => Some(format!(
            "key '{kid}' is not spendable yet ({}); run `gyges sync wait`",
            crate::sync::to_proto(&p).detail
        )),
        None => Some(
            "synchronisation has not started for this key yet; run `gyges sync wait`".to_string(),
        ),
    }
}

fn resolve_signing_key(
    state: &DaemonState,
    key_id: &str,
    purpose: Purpose,
) -> Result<Arc<KeyEntry>, Status> {
    let key = state.resolve_key(key_id)?;
    let kid = key.key_id();
    let refused = match (key.profile().signing_mode(), purpose) {
        (SigningMode::LocalSeed, _)
        | (SigningMode::KeystoneQr, Purpose::Spend)
        | (SigningMode::WatchOnly | SigningMode::KeystoneQr, Purpose::CreatePczt)
        | (SigningMode::SignerOnly, Purpose::SignPczt) => None,
        (SigningMode::KeystoneQr, _) => Some((
            ErrorReason::HardwareSigner,
            "`pczt sign` cannot sign with a Keystone; send with `gyges tx send`, which shows the \
             device its QR request",
        )),
        (SigningMode::WatchOnly, Purpose::SignPczt) => Some((
            ErrorReason::InvalidArgument,
            "a watch-only profile holds no seed and cannot sign",
        )),
        (SigningMode::WatchOnly, _) => Some((
            ErrorReason::InvalidArgument,
            "a watch-only profile cannot sign; use `gyges pczt create` and sign elsewhere",
        )),
        (SigningMode::SignerOnly, _) => Some((
            ErrorReason::InvalidArgument,
            "a signer-only profile has no wallet to spend from; use `gyges pczt sign` on it",
        )),
    };
    if let Some((reason, detail)) = refused {
        return Err(GygesError::new(reason, detail).with_key(kid).into_status());
    }
    Ok(key)
}

fn require_spendable_chain(
    state: &DaemonState,
    kid: &str,
) -> Result<Arc<dyn gyges_chain::ChainBackend>, Status> {
    let chain = connected_chain(state, kid)?;
    if let Some(why) = not_synced(state, kid) {
        return Err(GygesError::new(ErrorReason::NotSynced, why)
            .with_key(kid)
            .into_status());
    }
    Ok(chain)
}

fn parse_auth(conn: Option<ConnInfo>, session_token: &[u8], kid: &str) -> Result<PreAuth, Status> {
    if session_token.is_empty() {
        return Ok(PreAuth::None);
    }
    let token = Token::from_slice(session_token).ok_or_else(|| {
        GygesError::new(
            ErrorReason::InvalidArgument,
            "session_token must be the 32 bytes UnlockKey returned",
        )
        .with_key(kid)
        .into_status()
    })?;
    let conn = conn.ok_or_else(|| Status::internal("no connection info on this request"))?;
    Ok(PreAuth::Token { conn, token })
}

pub(crate) fn prepare(
    state: &DaemonState,
    conn: Option<ConnInfo>,
    key_id: &str,
    session_token: &[u8],
    min_confirmations: u32,
    purpose: Purpose,
) -> Result<Prepared, Status> {
    let key = resolve_signing_key(state, key_id, purpose)?;
    let kid = key.key_id();
    let chain = if purpose == Purpose::SignPczt {
        None
    } else {
        Some(require_spendable_chain(state, kid)?)
    };
    let auth = parse_auth(conn, session_token, kid)?;
    Ok(Prepared {
        key,
        chain,
        auth,
        min_confirmations: state.min_confirmations(min_confirmations),
    })
}

pub(crate) fn parse_amount(amount: Option<v1::Amount>) -> Result<AmountSpec, Status> {
    match amount.and_then(|a| a.value) {
        Some(v1::amount::Value::Zatoshis(z)) => {
            let z = u64::try_from(z).map_err(|_| invalid("the amount must be positive"))?;
            if z == 0 {
                return Err(invalid("the amount must be positive"));
            }
            Zatoshis::from_u64(z)
                .map(AmountSpec::Zatoshis)
                .map_err(|_| invalid("the amount exceeds the money supply"))
        }
        Some(v1::amount::Value::Max(true)) => Ok(AmountSpec::Max),
        Some(v1::amount::Value::Max(false)) | None => Err(invalid("an amount is required")),
    }
}

// ---------------------------------------------------------------------------
// The RPCs
// ---------------------------------------------------------------------------

enum Built {
    Pczt(Expected, Box<Pczt>),
    Tex(Box<core_tx::SendProposal>),
}

type Proposed = (ProposalSummary, Option<Built>, Option<core_tx::SpendLock>);

/// Static dispatch replacing `Box<dyn FnOnce>` for proposing sends vs shields.
enum SpendAction {
    Send(Box<SendActionSpec>),
    Shield { threshold: u64 },
}

struct SendActionSpec {
    spend_pools: Vec<Pool>,
    to: Address,
    amount: AmountSpec,
    memo: Option<MemoBytes>,
    inputs: core_tx::InputOptions,
}

impl SpendAction {
    fn propose(
        self,
        wallet: &mut gyges_core::registry::Wallet,
        params: &gyges_core::ConsensusParams,
        min_confirmations: u32,
        keystone: bool,
        dry_run: bool,
    ) -> Result<Proposed, TxError> {
        let account = core_tx::account_of(wallet)?;
        match self {
            SpendAction::Send(spec) => {
                let SendActionSpec {
                    spend_pools,
                    to,
                    amount,
                    memo,
                    inputs,
                } = *spec;
                let proposal = core_tx::propose_send(
                    wallet,
                    params,
                    &core_tx::SendRequest {
                        account,
                        spend_pools: &spend_pools,
                        to: &to,
                        amount,
                        memo,
                        min_confirmations,
                        inputs: &inputs,
                    },
                )?;
                let expiry = keystone
                    .then(|| crate::roles::long_expiry(params, proposal.min_target_height()));
                let summary = core_tx::summarize(params, &proposal, min_confirmations, expiry);
                if dry_run {
                    return Ok((summary, None, None));
                }
                let lock = core_tx::SpendLock::take(wallet, &proposal, summary.expiry_height)?;
                let built = if core_tx::is_two_step(&proposal) {
                    Built::Tex(Box::new(proposal))
                } else {
                    match core_tx::build_single_step(wallet, params, account, &proposal, expiry) {
                        Ok((expected, pczt)) => Built::Pczt(expected, Box::new(pczt)),
                        Err(e) => {
                            let _ = lock.release(wallet);
                            return Err(e);
                        }
                    }
                };
                Ok((summary, Some(built), Some(lock)))
            }
            SpendAction::Shield { threshold } => {
                let proposal =
                    core_tx::propose_shield(wallet, params, account, threshold, min_confirmations)?;
                let expiry = keystone
                    .then(|| crate::roles::long_expiry(params, proposal.min_target_height()));
                let summary = core_tx::summarize(params, &proposal, min_confirmations, expiry);
                if dry_run {
                    return Ok((summary, None, None));
                }
                let lock = core_tx::SpendLock::take(wallet, &proposal, summary.expiry_height)?;
                match core_tx::build_single_step(wallet, params, account, &proposal, expiry) {
                    Ok((expected, pczt)) => Ok((
                        summary,
                        Some(Built::Pczt(expected, Box::new(pczt))),
                        Some(lock),
                    )),
                    Err(e) => {
                        let _ = lock.release(wallet);
                        Err(e)
                    }
                }
            }
        }
    }
}

pub(crate) fn recipient(
    params: &gyges_core::network::ConsensusParams,
    to: &str,
    options: Option<&v1::SpendOptions>,
    key_id: &str,
) -> Result<Address, Status> {
    let pool = match options {
        Some(o) => wire_pool(o.output_pool)?,
        None => None,
    };
    let to = core_tx::parse_recipient(params, to).for_key(key_id)?;
    core_tx::recipient_for_pool(to, pool).for_key(key_id)
}

pub(crate) fn input_choices(
    profile_pools: &[Pool],
    options: Option<&v1::SpendOptions>,
    key_id: &str,
) -> Result<(Vec<Pool>, core_tx::InputOptions), Status> {
    let Some(options) = options else {
        return Ok((profile_pools.to_vec(), core_tx::InputOptions::default()));
    };
    let wanted = parse_pool_list(
        &options.from_pools,
        "from_pools may not hold POOL_UNSPECIFIED",
    )?;
    for &pool in &wanted {
        if !profile_pools.contains(&pool) {
            return Err(GygesError::new(
                ErrorReason::UnsupportedPool,
                format!(
                    "this profile does not spend from the {} pool",
                    pool.as_str()
                ),
            )
            .with_key(key_id)
            .into_status());
        }
    }
    let pools = if wanted.is_empty() {
        profile_pools.to_vec()
    } else {
        wanted
    };
    let chosen = (1..)
        .zip(&options.inputs)
        .map(|(n, s)| {
            s.parse::<core_tx::InputRef>()
                .map_err(|e| invalid(format!("input {n} {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if chosen.is_empty() && options.allow_extra_inputs {
        return Err(invalid("allow_extra_inputs needs inputs"));
    }
    let inputs = core_tx::InputOptions {
        consolidate: options.consolidate,
        inputs: chosen,
        allow_extra_inputs: options.allow_extra_inputs,
    };
    Ok((pools, inputs))
}

pub(crate) async fn send_transaction(
    state: Arc<DaemonState>,
    conn: Option<ConnInfo>,
    req: SendTransactionRequest,
) -> Result<SendStream, Status> {
    let prepared = prepare(
        &state,
        conn,
        &req.key_id,
        &req.session_token,
        req.min_confirmations,
        Purpose::Spend,
    )?;
    let key_id = prepared.key.key_id().to_string();
    let params = state.registry.params();
    let to = recipient(&params, &req.to, req.options.as_ref(), &key_id)?;
    let memo = core_tx::memo_for(&to, &req.memo).for_key(&key_id)?;
    let amount = parse_amount(req.amount)?;
    let route = broadcast_route(&state, req.via_tor, &key_id)?;
    if matches!(route, Route::Endpoint(_)) && matches!(to, Address::Tex(_)) {
        return Err(GygesError::new(
            ErrorReason::InvalidArgument,
            "--via-tor (or broadcast_via_tor) is not supported for tex1 recipients yet: the ZIP 320 \
             queue broadcasts both steps through the node; nothing was broadcast",
        )
        .with_key(&key_id)
        .into_status());
    }
    let keystone = is_keystone(&prepared);
    if keystone && matches!(to, Address::Tex(_)) {
        return Err(GygesError::new(
            ErrorReason::HardwareSigner,
            "a tex1 recipient cannot be paid from a Keystone yet: its two-step transfer needs \
             verification on the device (docs/security.md §6 item 7); nothing was sent",
        )
        .with_key(&key_id)
        .into_status());
    }
    if keystone && !req.dry_run {
        refuse_if_pending(&prepared).await?;
    }
    let (spend_pools, inputs) = input_choices(
        &prepared.key.profile().spend_pools,
        req.options.as_ref(),
        &key_id,
    )?;
    Ok(run(
        state,
        prepared,
        SpendAction::Send(Box::new(SendActionSpec {
            spend_pools,
            to,
            amount,
            memo,
            inputs,
        })),
        route,
        req.dry_run,
        req.wait_for_mined,
    ))
}

fn is_keystone(prepared: &Prepared) -> bool {
    prepared.key.profile().signing_mode() == SigningMode::KeystoneQr
}

async fn refuse_if_pending(prepared: &Prepared) -> Result<(), Status> {
    if let Some(session_id) = crate::keystone::pending_for(&prepared.key).await? {
        let key_id = prepared.key.key_id();
        return Err(GygesError::new(
            ErrorReason::SignatureRequired,
            format!(
                "key '{key_id}' already has a Keystone signing session awaiting the device \
                 ({session_id}); complete it with `gyges pczt qr-import --session {session_id}` \
                 or abort it with `gyges tx abort {session_id}` first"
            ),
        )
        .with_key(key_id)
        .with_session(session_id)
        .into_status());
    }
    Ok(())
}

/// `ShieldFunds` (docs/interface.md API §4.1).
pub(crate) async fn shield_funds(
    state: Arc<DaemonState>,
    conn: Option<ConnInfo>,
    req: ShieldFundsRequest,
) -> Result<SendStream, Status> {
    let prepared = prepare(
        &state,
        conn,
        &req.key_id,
        &req.session_token,
        0,
        Purpose::Spend,
    )?;
    let route = broadcast_route(&state, false, prepared.key.key_id())?;
    let threshold =
        u64::try_from(req.threshold).map_err(|_| invalid("the threshold must not be negative"))?;
    if is_keystone(&prepared) && !req.dry_run {
        refuse_if_pending(&prepared).await?;
    }
    Ok(run(
        state,
        prepared,
        SpendAction::Shield { threshold },
        route,
        req.dry_run,
        req.wait_for_mined,
    ))
}

fn run(
    state: Arc<DaemonState>,
    prepared: Prepared,
    action: SpendAction,
    route: Route,
    dry_run: bool,
    wait_for_mined: bool,
) -> SendStream {
    let (tx, rx) = mpsc::channel::<Result<SendEvent, Status>>(16);
    tokio::spawn(async move {
        let key_id = prepared.key.key_id().to_string();
        let outcome = pipeline(
            &state,
            &prepared,
            action,
            &route,
            dry_run,
            wait_for_mined,
            &tx,
        )
        .await;
        if let Err(status) = outcome {
            tracing::debug!(key_id, error = %status.message(), "send stream ended with an error");
            let _ = tx.send(Err(status)).await;
        }
    });
    Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx))
}

pub(crate) async fn emit_proving(
    tx: &mpsc::Sender<Result<SendEvent, Status>>,
    pools: &[(v1::Pool, u32)],
    done: bool,
) -> Result<(), Status> {
    for &(pool, total) in pools {
        let progress = v1::ProvingProgress {
            step: 1,
            pool: pool as i32,
            actions_done: if done { total } else { 0 },
            actions_total: total,
        };
        emit(tx, send_event::Event::Proving(progress)).await?;
    }
    Ok(())
}

pub(crate) async fn emit(
    tx: &mpsc::Sender<Result<SendEvent, Status>>,
    event: send_event::Event,
) -> Result<(), Status> {
    send(tx, SendEvent { event: Some(event) }).await
}

pub(crate) async fn emit_broadcast(
    tx: &mpsc::Sender<Result<SendEvent, Status>>,
    step: u32,
    txid: String,
) -> Result<(), Status> {
    emit(
        tx,
        send_event::Event::Broadcast(v1::StepBroadcast { step, txid }),
    )
    .await
}

pub(crate) async fn emit_mined(
    tx: &mpsc::Sender<Result<SendEvent, Status>>,
    step: u32,
    txid: String,
    height: u32,
) -> Result<(), Status> {
    let mined = v1::StepMined { step, txid, height };
    emit(tx, send_event::Event::Mined(mined)).await
}

pub(crate) async fn send<E>(tx: &mpsc::Sender<Result<E, Status>>, item: E) -> Result<(), Status> {
    tx.send(Ok(item)).await.map_err(|_| cancelled())
}

pub(crate) fn cancelled() -> Status {
    GygesError::new(ErrorReason::Cancelled, "client disconnected").into_status()
}

pub(crate) async fn idle_or_closed<E>(
    state: &DaemonState,
    tx: &mpsc::Sender<E>,
) -> Result<(), Status> {
    tokio::select! {
        () = tokio::time::sleep(Duration::from_secs(1)) => Ok(()),
        () = tx.closed() => Err(cancelled()),
        () = state.stopped() => Err(Status::unavailable(
            "the daemon is stopping; the transaction was broadcast and is not mined yet \
             (`gyges tx status` follows it after the restart)",
        )),
    }
}

async fn pipeline(
    state: &Arc<DaemonState>,
    prepared: &Prepared,
    action: SpendAction,
    route: &Route,
    dry_run: bool,
    wait_for_mined: bool,
    tx: &mpsc::Sender<Result<SendEvent, Status>>,
) -> Result<(), Status> {
    let key = &prepared.key;
    let key_id = key.key_id().to_string();
    let params = state.registry.params();
    let min_confirmations = prepared.min_confirmations;
    let keystone = is_keystone(prepared);

    let (summary, rest, lock) = wallet_rpc(key, move |w| {
        action.propose(w, &params, min_confirmations, keystone, dry_run)
    })
    .await?;
    let outcome = after_proposal(
        state,
        prepared,
        summary,
        rest,
        route,
        dry_run,
        wait_for_mined,
        tx,
    )
    .await;
    if let Some(lock) = lock {
        let n = lock.outputs();
        if let Err(e) = wallet_rpc(key, move |w| lock.release(w)).await {
            tracing::warn!(key_id, outputs = n, error = %e.message(), "input locks not released; they expire with the transaction");
        }
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn after_proposal(
    state: &Arc<DaemonState>,
    prepared: &Prepared,
    summary: ProposalSummary,
    rest: Option<Built>,
    route: &Route,
    dry_run: bool,
    wait_for_mined: bool,
    tx: &mpsc::Sender<Result<SendEvent, Status>>,
) -> Result<(), Status> {
    let key = &prepared.key;
    let key_id = key.key_id().to_string();
    let proto = proto_proposal(&summary);
    emit(tx, send_event::Event::Proposed(proto.clone())).await?;
    let (expected, pczt) = match rest {
        None => {
            debug_assert!(dry_run);
            return Ok(());
        }
        Some(Built::Tex(proposal)) => {
            return crate::tex::run_pipeline(state, prepared, *proposal, proto, wait_for_mined, tx)
                .await;
        }
        Some(Built::Pczt(expected, pczt)) => (expected, *pczt),
    };

    let device_request = if is_keystone(prepared) {
        Some(gyges_core::keystone::device_request(&pczt).map_err(|e| {
            GygesError::new(ErrorReason::Internal, e.to_string())
                .with_key(&key_id)
                .into_status()
        })?)
    } else {
        None
    };

    let work = core_tx::proving_work(&pczt);
    let early_key = if work.sapling_spends == 0 {
        None
    } else if device_request.is_some() {
        return Err(GygesError::new(
            ErrorReason::UnsupportedPool,
            "a Keystone does not sign Sapling spends",
        )
        .with_key(&key_id)
        .into_status());
    } else {
        Some(obtain_key(state, prepared, &proto, tx, 1, signature_required).await?)
    };
    let pools: Vec<(v1::Pool, u32)> = [
        (v1::Pool::Orchard, work.orchard_actions),
        (v1::Pool::Ironwood, work.ironwood_actions),
        (
            v1::Pool::Sapling,
            work.sapling_outputs + work.sapling_spends,
        ),
    ]
    .into_iter()
    .filter(|(_, n)| *n > 0)
    .collect();
    emit_proving(tx, &pools, false).await?;
    let provers = state.provers.clone();
    let t0 = std::time::Instant::now();
    let (pczt, early_key) = blocking(move || {
        let pczt = match &early_key {
            Some(usk) => core_tx::insert_proof_generation_keys(pczt, usk)?,
            None => pczt,
        };
        Ok::<_, TxError>((core_tx::prove(pczt, &provers)?, early_key))
    })
    .await
    .for_key(&key_id)?;
    emit_proving(tx, &pools, true).await?;
    tracing::info!(
        key_id,
        orchard_actions = work.orchard_actions,
        ironwood_actions = work.ironwood_actions,
        sapling_spends = work.sapling_spends,
        sapling_outputs = work.sapling_outputs,
        ms = t0.elapsed().as_millis(),
        "proposal proven"
    );

    let txid = if let Some(request) = device_request {
        let via_tor = matches!(route, Route::Endpoint(_));
        let Some(txid) = crate::keystone::await_device(
            state, prepared, &proto, &expected, pczt, request, via_tor, tx,
        )
        .await?
        else {
            return Ok(());
        };
        emit(tx, send_event::Event::Signed(v1::StepSigned { step: 1 })).await?;
        txid
    } else {
        let usk = match early_key {
            Some(usk) => usk,
            None => obtain_key(state, prepared, &proto, tx, 1, signature_required).await?,
        };
        let params = state.registry.params();
        let signer = core_tx::SignerId::of(key.profile(), &params).for_key(&key_id)?;
        let provers = state.provers.clone();
        // Sign, verify against the approved proposal (Q-K7), and extract/store
        // under a single wallet lock.
        let (txid, raw) = wallet_rpc(key, move |w| {
            let signed = core_tx::sign(Some(&*w), pczt, &usk, &signer)?;
            let verified = match broadcast::verify_in_wallet(&params, w, signed, &expected)? {
                VerifyOutcome::Verified(p) => *p,
                VerifyOutcome::Rejected(e) => return Err(e),
            };
            core_tx::extract_and_store(w, verified, &provers)
        })
        .await?;
        let signed = emit(tx, send_event::Event::Signed(v1::StepSigned { step: 1 })).await;
        broadcast::broadcast(state, key, prepared.chain()?, route, raw, txid, None).await?;
        signed?;
        txid
    };
    let txid_hex = txid.to_string();
    emit_broadcast(tx, 1, txid_hex.clone()).await?;

    if wait_for_mined {
        let raw_txid = *txid.as_ref();
        loop {
            if let Some(h) = crate::sync::mined_height(key, raw_txid).await {
                return emit_mined(tx, 1, txid_hex, u32::from(h)).await;
            }
            state.sync.wake();
            idle_or_closed(state, tx).await?;
        }
    }
    Ok(())
}

pub(crate) fn key_from_unlock(
    state: &Arc<DaemonState>,
    prepared: &Prepared,
) -> Result<Option<UnifiedSpendingKey>, Status> {
    let key = &prepared.key;
    let key_id = key.key_id().to_string();
    let params = state.registry.params();
    let account_index = key.profile().account_index();
    let derive = |auth: Auth<'_>| {
        state.vault.with_entropy(&key_id, auth, |e| {
            gyges_core::vault::spending_key(&params, e, account_index)
        })
    };
    let from_unlock = match &prepared.auth {
        PreAuth::Token { conn, token } => derive(Auth::Token {
            conn: conn.id,
            token,
        }),
        PreAuth::None => derive(Auth::Daemon),
    };
    match from_unlock {
        Ok(usk) => {
            let usk = usk.for_key(&key_id)?;
            tracing::info!(target: AUDIT_TARGET, key_id, event = "sign", via = "unlock");
            Ok(Some(usk))
        }
        Err(gyges_core::vault::VaultError::Locked) => {
            if matches!(prepared.auth, PreAuth::Token { .. }) {
                return Err(GygesError::new(
                    ErrorReason::VaultLocked,
                    "the session token is not valid on this connection (expired, or from another connection)",
                )
                .with_key(&key_id)
                .into_status());
            }
            Ok(None)
        }
        Err(e) => Err(vault_error(e, &key_id).into_status()),
    }
}

pub(crate) fn signature_required(r: SignatureRequired) -> SendEvent {
    SendEvent {
        event: Some(send_event::Event::SignatureRequired(r)),
    }
}

pub(crate) async fn obtain_key<E: Send + 'static>(
    state: &Arc<DaemonState>,
    prepared: &Prepared,
    summary: &v1::Proposal,
    tx: &mpsc::Sender<Result<E, Status>>,
    step: u32,
    wrap: impl Fn(SignatureRequired) -> E,
) -> Result<UnifiedSpendingKey, Status> {
    let key = &prepared.key;
    let key_id = key.key_id().to_string();
    if let Some(usk) = key_from_unlock(state, prepared)? {
        return Ok(usk);
    }

    let ttl = state.config.vault.signing_session_ttl;
    loop {
        let (session_id, expires_at, rx) =
            state.sessions.create(&key_id, step, ttl, summary.clone());
        tracing::info!(target: AUDIT_TARGET, key_id, event = "session_created");
        let required = SignatureRequired {
            key_id: key_id.clone(),
            kind: SignatureKind::Passphrase as i32,
            session_id: session_id.clone(),
            expires_at,
            payload: Vec::new(),
            step,
            summary: Some(summary.clone()),
        };
        send(tx, wrap(required)).await?;
        let guard = SessionGuard::new(state, &session_id);
        let wait = tokio::select! {
            w = state.sessions.await_key(&session_id, rx, ttl, guard) => w,
            () = tx.closed() => return Err(cancelled()),
            () = state.stopped() => {
                return Err(Status::unavailable(
                    "the daemon is stopping; nothing was signed or broadcast",
                ));
            }
        };
        match wait {
            SessionWait::Key(usk) => {
                tracing::info!(target: AUDIT_TARGET, key_id, event = "sign", via = "session");
                return Ok(*usk);
            }
            SessionWait::Aborted => {
                return Err(GygesError::new(
                    ErrorReason::Cancelled,
                    "the signing session was aborted",
                )
                .with_key(&key_id)
                .with_session(session_id)
                .into_status());
            }
            SessionWait::Expired => {
                let tip = prepared
                    .chain
                    .as_ref()
                    .and_then(|c| c.status().bounds)
                    .map_or(0, |b| u32::from(b.tip_height));
                if summary.expiry_height > 0 && tip >= summary.expiry_height {
                    return Err(GygesError::new(
                        ErrorReason::NotSynced,
                        "the signing session expired and the proposal can no longer be mined; start over",
                    )
                    .with_key(&key_id)
                    .into_status());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_pools_narrow_the_profile_and_never_widen_it() {
        let keystone = [Pool::Orchard, Pool::Ironwood, Pool::Transparent];
        let options = |pools: &[v1::Pool], consolidate: bool| v1::SpendOptions {
            from_pools: pools.iter().map(|p| *p as i32).collect(),
            consolidate,
            ..Default::default()
        };
        let (pools, inputs) = input_choices(&keystone, None, "k").unwrap();
        assert_eq!(pools, keystone);
        assert_eq!(inputs, core_tx::InputOptions::default());
        let (pools, _) = input_choices(&keystone, Some(&options(&[], false)), "k").unwrap();
        assert_eq!(pools, keystone);
        let chosen = options(
            &[
                v1::Pool::Transparent,
                v1::Pool::Ironwood,
                v1::Pool::Transparent,
            ],
            true,
        );
        let (pools, inputs) = input_choices(&keystone, Some(&chosen), "k").unwrap();
        assert_eq!(pools, [Pool::Transparent, Pool::Ironwood]);
        assert!(inputs.consolidate);
        let err =
            input_choices(&keystone, Some(&options(&[v1::Pool::Sapling], false)), "k").unwrap_err();
        let typed = GygesError::from_status(&err).unwrap();
        assert_eq!(typed.reason(), ErrorReason::UnsupportedPool, "{err:?}");
        assert!(typed.detail.contains("sapling"), "{err:?}");
        let err = input_choices(
            &keystone,
            Some(&options(&[v1::Pool::Unspecified], false)),
            "k",
        )
        .unwrap_err();
        assert_eq!(
            GygesError::from_status(&err).unwrap().reason(),
            ErrorReason::InvalidArgument
        );
    }

    #[test]
    fn amounts_parse_per_proto() {
        assert_eq!(
            parse_amount(Some(v1::Amount {
                value: Some(v1::amount::Value::Zatoshis(5))
            }))
            .unwrap(),
            AmountSpec::Zatoshis(Zatoshis::const_from_u64(5))
        );
        assert_eq!(
            parse_amount(Some(v1::Amount {
                value: Some(v1::amount::Value::Max(true))
            }))
            .unwrap(),
            AmountSpec::Max
        );
        for bad in [
            None,
            Some(v1::Amount { value: None }),
            Some(v1::Amount {
                value: Some(v1::amount::Value::Zatoshis(0)),
            }),
            Some(v1::Amount {
                value: Some(v1::amount::Value::Zatoshis(-1)),
            }),
            Some(v1::Amount {
                value: Some(v1::amount::Value::Max(false)),
            }),
        ] {
            let err = parse_amount(bad).unwrap_err();
            assert_eq!(
                GygesError::from_status(&err).unwrap().reason(),
                ErrorReason::InvalidArgument
            );
        }
    }
}
