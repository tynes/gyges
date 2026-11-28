//! Sync gRPC handlers (`GetSyncStatus`, `WaitSync`, `RunSync`, `ScanMempool`)
//! and wire-type conversion.

use std::sync::Arc;
use std::time::Duration;

use gyges_core::KeyEntry;
use gyges_core::sync::{self as core_sync, KeyProgress, StallReason, SyncState};
use gyges_proto::v1::{
    self, ErrorReason, GetSyncStatusRequest, GetSyncStatusResponse, GygesError, KeySyncStatus,
    RunSyncRequest, ScanMempoolRequest, ScanMempoolResponse, SyncProgress, SyncTarget,
    WaitSyncRequest,
};
use tokio::sync::mpsc;
use tonic::Status;
use zcash_protocol::consensus::BlockHeight;

use crate::backfill;
use crate::service::{DaemonState, invalid};
use crate::with_reader;

/// The height the key's wallet saw `txid` mined at, if any (read-only handle).
pub(crate) async fn mined_height(key: &Arc<KeyEntry>, txid: [u8; 32]) -> Option<BlockHeight> {
    with_reader(key, move |w| core_sync::tx_height(w, txid))
        .await
        .ok()
        .flatten()
}

/// `gyges_core` state → wire enums.
pub(crate) fn proto_state(state: &SyncState) -> (v1::SyncState, v1::StallReason) {
    match state {
        SyncState::Initializing | SyncState::Synced { .. } => {
            (v1::SyncState::Idle, v1::StallReason::Unspecified)
        }
        SyncState::Scanning { .. } => (v1::SyncState::Scanning, v1::StallReason::Unspecified),
        SyncState::Backfilling { .. } => (
            v1::SyncState::ValidatingHandoff,
            v1::StallReason::Unspecified,
        ),
        SyncState::Rewinding { .. } => (v1::SyncState::Rewinding, v1::StallReason::Unspecified),
        SyncState::Stalled(reason) => (
            v1::SyncState::Stalled,
            match reason {
                StallReason::PrunedPastScanTip => v1::StallReason::PrunedPastScanTip,
                StallReason::ChainInconsistent => v1::StallReason::ChainInconsistent,
                StallReason::UntrustedBackfill => v1::StallReason::FallbackUntrusted,
                StallReason::FallbackUnreachable => v1::StallReason::FallbackUnreachable,
                StallReason::Offline => v1::StallReason::NodeUnreachable,
            },
        ),
    }
}

/// One `KeySyncStatus` row.
pub(crate) fn to_proto(p: &KeyProgress) -> KeySyncStatus {
    let (state, stall_reason) = proto_state(&p.state);
    KeySyncStatus {
        key_id: p.key_id.clone(),
        state: state as i32,
        stall_reason: stall_reason as i32,
        backend: backfill::proto_backend(&p.state) as i32,
        scanned_tip: p.scanned_tip,
        chain_tip: p.chain_tip,
        scanned: p.scanned,
        spendable: p.spendable,
        blocks_per_sec: p.blocks_per_sec,
        blocks_remaining: p.blocks_remaining,
        notes_awaiting_witness: 0,
        detail: if p.detail.is_empty() {
            p.state.name()
        } else {
            format!("{}: {}", p.state.name(), p.detail)
        },
    }
}

/// Resolve a request's key to one that has a wallet.
pub(crate) fn resolve_synced_key(
    state: &DaemonState,
    key_id: &str,
) -> Result<Arc<KeyEntry>, Status> {
    state.wallet_key(key_id, "a signer-only profile has no wallet to synchronise")
}

/// `GetSyncStatus`: every wallet-bearing key, or one.
pub(crate) fn get_sync_status(
    state: &DaemonState,
    req: GetSyncStatusRequest,
) -> Result<GetSyncStatusResponse, Status> {
    let keys = if req.key_id.is_empty() {
        state
            .wallet_keys()
            .iter()
            .map(|k| to_proto(&state.sync.progress(k.key_id())))
            .collect()
    } else {
        let key = resolve_synced_key(state, &req.key_id)?;
        vec![to_proto(&state.sync.progress(key.key_id()))]
    };
    Ok(GetSyncStatusResponse { keys })
}

/// `ScanMempool`: one full mempool pass now.
pub(crate) async fn scan_mempool(
    state: &DaemonState,
    req: ScanMempoolRequest,
) -> Result<ScanMempoolResponse, Status> {
    let key_id = if req.key_id.is_empty() {
        None
    } else {
        Some(resolve_synced_key(state, &req.key_id)?.key_id().to_string())
    };
    if state.chain.is_none() {
        return Err(GygesError::new(
            ErrorReason::NodeUnreachable,
            "the mempool is scanned through the node, and this daemon has none",
        )
        .into());
    }
    let rx = state.sync.request_mempool_scan(key_id);
    let unreachable =
        |why: String| Status::from(GygesError::new(ErrorReason::NodeUnreachable, why));
    match tokio::time::timeout(Duration::from_secs(60), rx).await {
        Ok(Ok(Ok((transactions_scanned, notes_found)))) => Ok(ScanMempoolResponse {
            transactions_scanned,
            notes_found,
        }),
        Ok(Ok(Err(e))) => Err(unreachable(format!("mempool pass failed: {e}"))),
        Ok(Err(_)) | Err(_) => Err(unreachable(
            "the sync scheduler did not run a mempool pass (is the node reachable?)".into(),
        )),
    }
}

/// The server-streaming response type for `WaitSync` and `RunSync`.
pub(crate) type ProgressStream = tonic::codegen::BoxStream<SyncProgress>;

#[derive(Clone, Debug)]
enum Until {
    Scanned,
    Spendable,
    Confirmations { txid: [u8; 32], wanted: u32 },
}

fn stalled_status(p: &KeyProgress) -> Status {
    GygesError::new(ErrorReason::NotSynced, to_proto(p).detail)
        .with_key(&p.key_id)
        .into_status()
}

/// `WaitSync`: stream progress until the target holds.
pub(crate) fn wait_sync(
    state: Arc<DaemonState>,
    req: WaitSyncRequest,
) -> Result<ProgressStream, Status> {
    let key = resolve_synced_key(&state, &req.key_id)?;
    let until = if req.txid.is_empty() {
        match req.until() {
            SyncTarget::Scanned => Until::Scanned,
            SyncTarget::Spendable | SyncTarget::Unspecified => Until::Spendable,
        }
    } else {
        let txid = gyges_chain::parse_display_hash(&req.txid)
            .map_err(|e| invalid(format!("txid: {e}")))?;
        Until::Confirmations {
            txid,
            wanted: req.confirmations.max(1),
        }
    };
    Ok(progress_stream(state, key, until, false))
}

/// `RunSync`: wake the scheduler, optionally after queueing a rewind.
pub(crate) fn run_sync(
    state: Arc<DaemonState>,
    req: RunSyncRequest,
) -> Result<ProgressStream, Status> {
    let key = resolve_synced_key(&state, &req.key_id)?;
    if req.to_height != 0 || req.force_tor_lwd {
        return Err(invalid("--to and --force-tor-lwd are not supported yet"));
    }
    if req.from_height != 0 {
        let current = state.sync.progress(key.key_id()).scanned_tip;
        let birthday = key.profile().birthday_height().unwrap_or(0);
        if req.from_height <= current {
            if !req.confirm_rewind {
                return Err(GygesError::new(
                    ErrorReason::ConfirmationRequired,
                    format!(
                        "rescanning from {} rewinds the wallet from {current}; notes, nullifiers and witnesses above {} are rebuilt; confirm with --yes",
                        req.from_height,
                        req.from_height.saturating_sub(1)
                    ),
                )
                .with_key(key.key_id())
                .into_status());
            }
            let from = req.from_height.max(birthday);
            state
                .sync
                .request_rewind(key.key_id(), BlockHeight::from_u32(from));
            tracing::info!(target: crate::keys::AUDIT_TARGET, key_id = key.key_id(), event = "rewind", from);
        }
    }
    state.sync.wake();
    Ok(progress_stream(
        state,
        key,
        Until::Spendable,
        req.from_height != 0,
    ))
}

fn progress_stream(
    state: Arc<DaemonState>,
    key: Arc<KeyEntry>,
    until: Until,
    wait_for_rewind: bool,
) -> ProgressStream {
    let (tx, rx) = mpsc::channel::<Result<SyncProgress, Status>>(8);
    tokio::spawn(async move {
        let key_id = key.key_id().to_string();
        let mut ticks = state.sync.subscribe();
        let mut changes = state.sync.watch_key(&key_id);
        let need_completed = state.sync.ticks().0 + 1;
        state.sync.wake();
        let mut rewind_seen_applied = !wait_for_rewind;
        loop {
            let p = state.sync.progress(&key_id);
            let fresh = state.sync.ticks().1 >= need_completed;
            if !rewind_seen_applied && !state.sync.rewind_pending(&key_id) {
                rewind_seen_applied = true;
            }
            if p.state.is_stalled() {
                let _ = tx.send(Err(stalled_status(&p))).await;
                return;
            }
            let ready = fresh && rewind_seen_applied && p.chain_tip > 0;
            let (confirmations, done) = match &until {
                Until::Scanned => (0, ready && p.scanned),
                Until::Spendable => (0, ready && p.spendable),
                Until::Confirmations { txid, wanted } => {
                    let height = mined_height(&key, *txid).await;
                    let confs =
                        height.map_or(0, |h| (p.chain_tip + 1).saturating_sub(u32::from(h)));
                    (confs, ready && confs >= *wanted)
                }
            };
            let item = SyncProgress {
                status: Some(to_proto(&p)),
                confirmations,
                done,
            };
            if tx.send(Ok(item)).await.is_err() || done {
                return;
            }
            tokio::select! {
                _ = changes.changed() => {}
                _ = ticks.changed() => {}
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
                () = tx.closed() => return,
                () = state.stopped() => return,
            }
        }
    });
    Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx))
}
