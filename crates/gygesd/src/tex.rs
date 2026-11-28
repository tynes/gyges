//! The `TexQueue` driver (docs/architecture.md Components §2.1, §3.3; docs/interface.md API §6.5;
//! docs/decisions.md Q-T1…T3), the ZIP 320 send pipeline, and the
//! `ResumeTexTransfer` / `AbortTexTransfer` RPCs.

use std::sync::Arc;
use std::time::Duration;

use gyges_chain::{ChainBackend, ChainError, TxStatus, display_hash, parse_display_hash};
use gyges_core::db::DbError;
use gyges_core::db::tex::{self as core_tex, TexRow};
use gyges_core::sync as core_sync;
use gyges_core::tx::{self as core_tx, TxError};
use gyges_core::{KeyEntry, TexState};
use gyges_proto::v1::{
    self, AbortTexTransferRequest, ErrorReason, GygesError, ResumeTexTransferRequest, SendEvent,
    SessionStatus, TexQueueEntry, send_event,
};
use prost::Message as _;
use tokio::sync::{Notify, mpsc};
use tonic::Status;
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_protocol::consensus::BlockHeight;

use crate::conn::ConnInfo;
use crate::convert::proto_tex_row;
use crate::errors::{broadcast_error, db_error, tx_error};
use crate::keys::AUDIT_TARGET;
use crate::service::{DaemonState, invalid, unix_now};
use crate::sessions::{SessionGuard, SessionWait};
use crate::tx::{self, Prepared};
use crate::{read_rpc, wallet_rpc, with_reader, with_wallet};

/// The queue's wake-up and the rows a `tx resume` is rebuilding.
#[derive(Debug, Default)]
pub(crate) struct TexHub {
    wake: Notify,
    rebuilding: crate::InFlightSet<[u8; 32]>,
}

impl TexHub {
    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }

    fn claim_rebuild(&self, id: [u8; 32]) -> Option<crate::InFlightClaim<[u8; 32]>> {
        self.rebuilding.claim(id)
    }

    fn is_rebuilding(&self, id: &[u8; 32]) -> bool {
        self.rebuilding.contains(id)
    }
}

const ACTIVE: [TexState; 4] = [
    TexState::Built,
    TexState::Step1Broadcast,
    TexState::Step2Broadcast,
    TexState::Step1Mined,
];

/// Start the queue task.
pub(crate) fn spawn(
    state: Arc<DaemonState>,
    chain: Arc<dyn ChainBackend>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let interval = state
            .config
            .tex
            .rebroadcast_interval
            .max(Duration::from_secs(1));
        loop {
            tick(&state, chain.as_ref()).await;
            tokio::select! {
                () = state.tex.wake.notified() => {}
                () = tokio::time::sleep(interval) => {}
            }
        }
    })
}

/// One pass over every key's active rows.
pub(crate) async fn tick(state: &Arc<DaemonState>, chain: &dyn ChainBackend) {
    if !chain.status().connected {
        return;
    }
    for key in state.wallet_keys() {
        let ids = match with_reader(&key, |w| core_tex::list_ids(w, &ACTIVE)).await {
            Ok(ids) => ids,
            Err(e) => {
                tracing::warn!(key_id = key.key_id(), error = %e, "tex queue: cannot list rows");
                continue;
            }
        };
        for id in ids {
            if state.tex.is_rebuilding(&id) {
                continue;
            }
            if let Err(e) = drive(state, chain, &key, id).await {
                tracing::warn!(key_id = key.key_id(), error = %e, "tex queue: row not advanced");
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum DriveError {
    #[error("{0}")]
    Db(#[from] DbError),
    #[error("{0}")]
    Node(#[from] ChainError),
}

pub(crate) fn already_known(text: &str) -> bool {
    text.contains("already")
}

async fn mark_mined(key: &Arc<KeyEntry>, txid: [u8; 32], height: BlockHeight) {
    let status = TxStatus::Mined(height);
    let outcome = with_wallet(key, move |w| core_sync::record_status(w, txid, status)).await;
    if let Err(e) = outcome {
        tracing::debug!(key_id = key.key_id(), error = %e, "could not record a mined height");
    }
}

pub(crate) async fn set_state(
    key: &Arc<KeyEntry>,
    id: [u8; 32],
    state: TexState,
    error: Option<String>,
) -> Result<(), DriveError> {
    with_wallet(key, move |w| {
        core_tex::set_state(w, id, state, error.as_deref())
    })
    .await?;
    tracing::info!(
        key_id = key.key_id(),
        state = state.as_str(),
        "tex transfer state"
    );
    Ok(())
}

async fn record_attempt(
    key: &Arc<KeyEntry>,
    id: [u8; 32],
    error: Option<String>,
) -> Result<(), DriveError> {
    let now = unix_now();
    with_wallet(key, move |w| {
        core_tex::record_attempt(w, id, now, error.as_deref())
    })
    .await?;
    Ok(())
}

pub(crate) enum Offered {
    Accepted,
    Refused(String),
}

const BY_QUEUE: &str = "tex step broadcast by the queue";

/// Hand `raw` to the node and record the attempt on the row.
pub(crate) async fn offer(
    chain: &dyn ChainBackend,
    key: &Arc<KeyEntry>,
    id: [u8; 32],
    raw: Vec<u8>,
    step: u32,
    logged: &str,
) -> Result<Offered, DriveError> {
    match chain.send_raw_transaction(raw).await {
        Ok(_) => {
            record_attempt(key, id, None).await?;
            tracing::info!(target: AUDIT_TARGET, key_id = key.key_id(), event = "broadcast");
            tracing::info!(key_id = key.key_id(), step, "{logged}");
            Ok(Offered::Accepted)
        }
        Err(ChainError::Rejected(text)) if already_known(&text) => {
            record_attempt(key, id, None).await?;
            Ok(Offered::Accepted)
        }
        Err(ChainError::Rejected(text)) => {
            record_attempt(key, id, Some(text.clone())).await?;
            tracing::debug!(key_id = key.key_id(), step, error = %text, "tex step refused");
            Ok(Offered::Refused(text))
        }
        Err(other) => {
            record_attempt(key, id, Some(other.to_string())).await?;
            Err(other.into())
        }
    }
}

/// Shared step-1 offer transition used by both the live send pipeline and
/// the periodic queue driver.
async fn offer_step1_and_transition(
    chain: &dyn ChainBackend,
    key: &Arc<KeyEntry>,
    id: [u8; 32],
    raw: Vec<u8>,
    logged: &str,
) -> Result<Offered, DriveError> {
    match offer(chain, key, id, raw, 1, logged).await? {
        Offered::Accepted => {
            set_state(key, id, TexState::Step1Broadcast, None).await?;
            Ok(Offered::Accepted)
        }
        Offered::Refused(text) => {
            set_state(key, id, TexState::Failed, Some(text.clone())).await?;
            Ok(Offered::Refused(text))
        }
    }
}

/// Shared step-2 offer transition: advances to `Step2Broadcast` on acceptance.
async fn offer_step2_and_transition(
    chain: &dyn ChainBackend,
    key: &Arc<KeyEntry>,
    id: [u8; 32],
    raw: Vec<u8>,
    logged: &str,
) -> Result<bool, DriveError> {
    if let Offered::Accepted = offer(chain, key, id, raw, 2, logged).await? {
        set_state(key, id, TexState::Step2Broadcast, None).await?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Advance one row by what the node says.
async fn drive(
    state: &Arc<DaemonState>,
    chain: &dyn ChainBackend,
    key: &Arc<KeyEntry>,
    id: [u8; 32],
) -> Result<(), DriveError> {
    let Some(row) = with_reader(key, move |w| core_tex::get(w, id)).await? else {
        return Ok(());
    };
    if row.state.is_terminal() || row.state == TexState::Step2Failed {
        return Ok(());
    }
    let tip = chain.status().bounds.map_or(0, |b| u32::from(b.tip_height));
    let s1 = chain.transaction_status(row.step1_txid).await?;
    let s2 = chain.transaction_status(row.step2_txid).await?;
    match (s1, s2) {
        (_, TxStatus::Mined(h2)) => {
            if let TxStatus::Mined(h1) = s1 {
                mark_mined(key, row.step1_txid, h1).await;
            }
            mark_mined(key, row.step2_txid, h2).await;
            set_state(key, id, TexState::Step2Mined, None).await?;
            tracing::info!(key_id = key.key_id(), "zip 320 transfer complete");
            state.sync.wake();
        }
        (TxStatus::Mined(h1), s2) => {
            mark_mined(key, row.step1_txid, h1).await;
            if row.state != TexState::Step1Mined {
                set_state(key, id, TexState::Step1Mined, row.last_error.clone()).await?;
            }
            match s2 {
                TxStatus::InMempool => {}
                TxStatus::Unknown if tip >= row.expiry_height => {
                    set_state(
                        key,
                        id,
                        TexState::Step2Failed,
                        Some(format!(
                            "step 2 was not mined before its expiry height {}; run `gyges tx resume` to build a new one",
                            row.expiry_height
                        )),
                    )
                    .await?;
                    tracing::warn!(
                        key_id = key.key_id(),
                        "zip 320 step 2 expired after step 1 was mined; `gyges tx resume` builds a new one"
                    );
                }
                TxStatus::Unknown => {
                    offer(chain, key, id, row.step2_raw.clone(), 2, BY_QUEUE).await?;
                }
                TxStatus::Mined(_) => unreachable!("handled above"),
            }
        }
        (TxStatus::InMempool, s2) => {
            if row.state == TexState::Built {
                set_state(key, id, TexState::Step1Broadcast, None).await?;
            }
            match s2 {
                TxStatus::InMempool => {
                    if row.state != TexState::Step2Broadcast {
                        set_state(key, id, TexState::Step2Broadcast, None).await?;
                    }
                }
                TxStatus::Unknown => {
                    let _ =
                        offer_step2_and_transition(chain, key, id, row.step2_raw.clone(), BY_QUEUE)
                            .await?;
                }
                TxStatus::Mined(_) => unreachable!("handled above"),
            }
        }
        (TxStatus::Unknown, _) => {
            if tip >= row.expiry_height {
                set_state(
                    key,
                    id,
                    TexState::Expired,
                    Some(format!(
                        "neither step was mined before the expiry height {}; nothing left the shielded pool",
                        row.expiry_height
                    )),
                )
                .await?;
                tracing::warn!(key_id = key.key_id(), "zip 320 transfer expired unmined");
                return Ok(());
            }
            match offer_step1_and_transition(chain, key, id, row.step1_raw.clone(), BY_QUEUE)
                .await?
            {
                Offered::Accepted => {
                    let _ =
                        offer_step2_and_transition(chain, key, id, row.step2_raw.clone(), BY_QUEUE)
                            .await?;
                }
                Offered::Refused(_) => {
                    tracing::warn!(
                        key_id = key.key_id(),
                        "the node refused zip 320 step 1; the transfer is failed (its text is in `tx sessions`)"
                    );
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Live ZIP 320 send pipeline
// ---------------------------------------------------------------------------

/// The ZIP 320 branch of `SendTransaction` (docs/architecture.md Components §3.3).
pub(crate) async fn run_pipeline(
    state: &Arc<DaemonState>,
    prepared: &Prepared,
    proposal: core_tx::SendProposal,
    proto: v1::Proposal,
    wait_for_mined: bool,
    tx_ch: &mpsc::Sender<Result<SendEvent, Status>>,
) -> Result<(), Status> {
    let key = &prepared.key;
    let key_id = key.key_id().to_string();

    let usk = tx::obtain_key(state, prepared, &proto, tx_ch, 1, tx::signature_required).await?;
    let chain = prepared.chain()?.clone();
    let pools: Vec<(v1::Pool, u32)> = proto
        .steps
        .first()
        .map(|s| {
            s.inputs
                .iter()
                .filter(|i| i.pool() != v1::Pool::Transparent)
                .map(|i| (i.pool(), i.count))
                .collect()
        })
        .unwrap_or_default();
    tx::emit_proving(tx_ch, &pools, false).await?;
    let params = state.registry.params();
    let provers = state.provers.clone();
    let t0 = std::time::Instant::now();
    let built = wallet_rpc(key, move |w| {
        let account = core_tx::account_of(w)?;
        core_tx::create_tex_transactions(w, &params, account, &proposal, usk, &provers)
    })
    .await?;
    tracing::info!(
        key_id,
        ms = t0.elapsed().as_millis(),
        "zip 320 transactions built"
    );

    let id = *built.step1_txid.as_ref();
    let row = TexRow {
        step1_txid: id,
        step2_txid: *built.step2_txid.as_ref(),
        proposal: proto.encode_to_vec(),
        step1_raw: built.step1_raw.clone(),
        step2_raw: built.step2_raw.clone(),
        ephemeral_addr: built.ephemeral_addr.clone(),
        recipient: built.recipient.clone(),
        amount: built.amount,
        expiry_height: built.expiry_height,
        state: TexState::Built,
        created_at: unix_now(),
        last_attempt_at: None,
        attempts: 0,
        last_error: None,
    };
    wallet_rpc(key, move |w| core_tex::insert(w, &row)).await?;
    tracing::info!(target: AUDIT_TARGET, key_id, event = "tex_queued");

    struct WakeOnDrop<'a>(&'a TexHub);
    impl Drop for WakeOnDrop<'_> {
        fn drop(&mut self) {
            self.0.wake();
        }
    }
    let _wake_queue = WakeOnDrop(&state.tex);
    tx::emit_proving(tx_ch, &pools, true).await?;
    tx::emit(tx_ch, send_event::Event::Signed(v1::StepSigned { step: 1 })).await?;
    tx::emit(tx_ch, send_event::Event::Signed(v1::StepSigned { step: 2 })).await?;
    let step1_hex = built.step1_txid.to_string();
    let step2_hex = built.step2_txid.to_string();

    let drive_err = |e: DriveError| match e {
        DriveError::Db(e) => db_error(e, &key_id).into_status(),
        DriveError::Node(e) => broadcast_error(e, &key_id).into_status(),
    };

    match offer_step1_and_transition(
        chain.as_ref(),
        key,
        id,
        built.step1_raw,
        "transaction broadcast",
    )
    .await
    {
        Ok(Offered::Accepted) => {}
        Ok(Offered::Refused(text)) => {
            state.tex.wake();
            return Err(drive_err(DriveError::Node(ChainError::Rejected(text))));
        }
        Err(e) => {
            state.tex.wake();
            return Err(drive_err(e));
        }
    }
    tx::emit_broadcast(tx_ch, 1, step1_hex.clone()).await?;
    tx::emit(
        tx_ch,
        send_event::Event::TexQueued(v1::TexQueued {
            step1_txid: step1_hex.clone(),
            step2_txid: step2_hex.clone(),
        }),
    )
    .await?;

    match offer_step2_and_transition(
        chain.as_ref(),
        key,
        id,
        built.step2_raw,
        "transaction broadcast",
    )
    .await
    {
        Ok(true) => tx::emit_broadcast(tx_ch, 2, step2_hex.clone()).await?,
        _ => {
            tracing::warn!(
                key_id,
                "the node did not take zip 320 step 2 yet; the queue retries once step 1 is mined"
            );
        }
    }
    state.tex.wake();
    state.sync.wake();

    if wait_for_mined {
        let mut step1_done = false;
        loop {
            let s1 = chain.transaction_status(id).await;
            if let Ok(TxStatus::Mined(h)) = s1
                && !step1_done
            {
                step1_done = true;
                tx::emit_mined(tx_ch, 1, step1_hex.clone(), u32::from(h)).await?;
            }
            let row = read_rpc(key, move |w| core_tex::get(w, id)).await?;
            let Some(row) = row else {
                return Err(Status::internal("the tex queue row disappeared"));
            };
            match row.state {
                TexState::Step2Mined => {
                    let h = match chain.transaction_status(row.step2_txid).await {
                        Ok(TxStatus::Mined(h)) => u32::from(h),
                        _ => 0,
                    };
                    let txid = display_hash(&row.step2_txid);
                    return tx::emit_mined(tx_ch, 2, txid, h).await;
                }
                TexState::Expired
                | TexState::Failed
                | TexState::Step2Failed
                | TexState::Aborted => {
                    let mut e = GygesError::new(
                        if row.state == TexState::Failed {
                            ErrorReason::NodeRejected
                        } else {
                            ErrorReason::Internal
                        },
                        format!(
                            "the ZIP 320 transfer is `{}`: {}",
                            row.state.as_str(),
                            row.last_error.clone().unwrap_or_default()
                        ),
                    )
                    .with_key(&key_id);
                    if row.state == TexState::Failed {
                        e.node_error = row.last_error.unwrap_or_default();
                    }
                    return Err(e.into_status());
                }
                _ => {}
            }
            state.tex.wake();
            tx::idle_or_closed(state, tx_ch).await?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Listing & RPCs
// ---------------------------------------------------------------------------

/// Every transfer of `key_id` (all keys when empty), for `tx sessions`.
pub(crate) async fn list(
    state: &DaemonState,
    key_id: &str,
    include_finished: bool,
) -> Vec<TexQueueEntry> {
    let mut out = Vec::new();
    for key in state.wallet_keys() {
        if !key_id.is_empty() && key.key_id() != key_id {
            continue;
        }
        let rows = with_reader(&key, move |w| core_tex::list(w, include_finished)).await;
        match rows {
            Ok(rows) => out.extend(rows.iter().map(|r| proto_tex_row(key.key_id(), r))),
            Err(e) => tracing::warn!(key_id = key.key_id(), error = %e, "cannot list tex rows"),
        }
    }
    out
}

fn parse_step1_txid(s: &str) -> Result<[u8; 32], Status> {
    parse_display_hash(s)
        .map_err(|_| invalid("step1_txid must be the 64-hex txid `tx send` printed"))
}

async fn load_row(key: &Arc<KeyEntry>, id: [u8; 32]) -> Result<TexRow, Status> {
    read_rpc(key, move |w| core_tex::get(w, id))
        .await?
        .ok_or_else(|| {
            GygesError::new(
                ErrorReason::InvalidArgument,
                "no ZIP 320 transfer of this key has that step-1 txid",
            )
            .with_key(key.key_id())
            .into_status()
        })
}

/// `AbortTexTransfer` (docs/interface.md API §4.3).
pub(crate) async fn abort_tex_transfer(
    state: Arc<DaemonState>,
    req: AbortTexTransferRequest,
) -> Result<TexQueueEntry, Status> {
    let key = state.resolve_key(&req.key_id)?;
    let key_id = key.key_id().to_string();
    let id = parse_step1_txid(&req.step1_txid)?;
    let row = wallet_rpc(&key, move |w| {
        let Some(row) = core_tex::get(w, id).map_err(|e| TxError::Internal(e.to_string()))? else {
            return Err(TxError::InvalidArgument(
                "no ZIP 320 transfer of this key has that step-1 txid".into(),
            ));
        };
        if row.state != TexState::Built {
            return Err(TxError::InvalidArgument(format!(
                "only a transfer still `built` can be aborted; this one is `{}`",
                row.state.as_str()
            )));
        }
        core_tex::set_state(w, id, TexState::Aborted, Some("aborted by the client"))
            .map_err(|e| TxError::Internal(e.to_string()))?;
        core_tex::get(w, id)
            .map_err(|e| TxError::Internal(e.to_string()))?
            .ok_or_else(|| TxError::Internal("ZIP 320 row vanished after update".into()))
    })
    .await?;
    tracing::info!(target: AUDIT_TARGET, key_id, event = "tex_aborted");
    Ok(proto_tex_row(&key_id, &row))
}

/// `ResumeTexTransfer` (docs/interface.md API §6.5).
pub(crate) async fn resume_tex_transfer(
    state: Arc<DaemonState>,
    conn: Option<ConnInfo>,
    req: ResumeTexTransferRequest,
) -> Result<TexQueueEntry, Status> {
    let key = state.resolve_key(&req.key_id)?;
    let key_id = key.key_id().to_string();
    let id = parse_step1_txid(&req.step1_txid)?;
    let row = load_row(&key, id).await?;
    match row.state {
        TexState::Step2Failed => {}
        s if s.is_terminal() => {
            return Err(GygesError::new(
                ErrorReason::InvalidArgument,
                format!(
                    "this transfer is `{}`; there is nothing to resume",
                    s.as_str()
                ),
            )
            .with_key(&key_id)
            .into_status());
        }
        _ => {
            state.tex.wake();
            return Ok(proto_tex_row(&key_id, &row));
        }
    }
    if state.tex.is_rebuilding(&id) {
        return Ok(proto_tex_row(&key_id, &row));
    }

    let prepared = tx::prepare(
        &state,
        conn,
        &key_id,
        &req.session_token,
        0,
        tx::Purpose::Spend,
    )?;
    let summary = v1::Proposal::decode(row.proposal.as_slice()).unwrap_or_default();
    match tx::key_from_unlock(&state, &prepared)? {
        Some(usk) => {
            let Some(_claim) = state.tex.claim_rebuild(id) else {
                return Ok(proto_tex_row(&key_id, &row));
            };
            rebuild(&state, &key, &row, usk).await?;
            let row = load_row(&key, id).await?;
            Ok(proto_tex_row(&key_id, &row))
        }
        None => {
            let Some(claim) = state.tex.claim_rebuild(id) else {
                return Ok(proto_tex_row(&key_id, &row));
            };
            let ttl = state.config.vault.signing_session_ttl;
            let (session_id, _expires_at, rx) = state.sessions.create(&key_id, 2, ttl, summary);
            tracing::info!(target: AUDIT_TARGET, key_id, event = "session_created");
            let st = state.clone();
            let sid = session_id.clone();
            tokio::spawn(async move {
                let _claim = claim;
                let guard = SessionGuard::new(&st, &sid);
                let wait = tokio::select! {
                    w = st.sessions.await_key(&sid, rx, ttl, guard) => w,
                    () = st.stopped() => {
                        st.sessions.finish(
                            &sid,
                            SessionStatus::Failed,
                            "daemon stopped before a passphrase arrived",
                        );
                        return;
                    }
                };
                if let SessionWait::Key(usk) = wait {
                    tracing::info!(target: AUDIT_TARGET, key_id = key.key_id(), event = "sign", via = "session");
                    if let Err(status) = rebuild(&st, &key, &row, *usk).await {
                        st.sessions.fail(&sid, status.message());
                    }
                }
            });
            Err(GygesError::new(
                ErrorReason::SignatureRequired,
                "a passphrase is needed to sign the new step 2; satisfy the session with UnlockKey { session_id }",
            )
            .with_key(&key_id)
            .with_session(session_id)
            .into_status())
        }
    }
}

async fn rebuild(
    state: &Arc<DaemonState>,
    key: &Arc<KeyEntry>,
    row: &TexRow,
    usk: UnifiedSpendingKey,
) -> Result<(), Status> {
    let key_id = key.key_id().to_string();
    let params = state.registry.params();
    let provers = state.provers.clone();
    let min_confirmations = state.config.policy.min_confirmations;
    let chain = state.chain_for(&key_id, false)?;
    let tip = chain.status().bounds.map(|b| b.tip_height).ok_or_else(|| {
        GygesError::new(ErrorReason::NodeUnreachable, "the node's tip is not known")
            .with_key(&key_id)
            .into_status()
    })?;
    let s2 = chain
        .transaction_status(row.step2_txid)
        .await
        .map_err(|e| broadcast_error(e, &key_id).into_status())?;
    if s2 != TxStatus::Unknown || u32::from(tip) < row.expiry_height {
        return Err(GygesError::new(
            ErrorReason::InvalidArgument,
            format!(
                "step 2 can still be mined (node status {s2:?}, expiry {}, tip {}); nothing to rebuild yet",
                row.expiry_height, tip
            ),
        )
        .with_key(&key_id)
        .into_status());
    }
    let r = row.clone();
    let built = with_wallet(key, move |w| {
        let (txid, raw, expiry) = core_tx::build_tex_step2(
            w,
            &params,
            usk,
            &provers,
            &core_tx::TexStep2Params {
                step1_txid: r.step1_txid,
                ephemeral_addr: &r.ephemeral_addr,
                recipient: &r.recipient,
                amount: r.amount,
                min_confirmations,
                verified_unspent_at: tip,
            },
        )?;
        core_tex::replace_step2(w, r.step1_txid, *txid.as_ref(), &raw, expiry)
            .map_err(|e| TxError::Internal(e.to_string()))
    })
    .await;
    match built {
        Ok(()) => {
            tracing::info!(target: AUDIT_TARGET, key_id, event = "tex_resumed");
            tracing::info!(key_id, "zip 320 step 2 rebuilt");
            state.tex.wake();
            Ok(())
        }
        Err(e) => {
            let detail = e.to_string();
            let id = row.step1_txid;
            let _ = with_wallet(key, move |w| {
                core_tex::set_state(w, id, TexState::Step2Failed, Some(&detail))
            })
            .await;
            Err(tx_error(e, &key_id).into_status())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_texts_for_a_known_transaction_count_as_accepted() {
        assert!(already_known("transaction already in mempool (code -27)"));
        assert!(already_known(
            "transaction already in block chain (code -27)"
        ));
        assert!(!already_known("bad-txns-inputs-missingorspent (code -25)"));
    }
}
