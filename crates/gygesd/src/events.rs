//! `WatchEvents` (docs/interface.md API §4.8): what changed, as it changes,
//! for clients that would otherwise poll (`gyges tui`).
//!
//! Reads lightweight transaction summaries directly from `gyges_core::history`
//! (no output/memo queries or full `TransactionSummary` proto construction) on
//! a read-only SQLite handle, and bounds the per-key seen table.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use gyges_chain::display_hash;
use gyges_core::db::tex as core_tex;
use gyges_core::history;
use gyges_core::registry::KeyEntry;
use gyges_proto::v1::{
    KeySyncStatus, TipAdvanced, TorStatus, TransactionDetected, TransactionMined,
    TransactionStatus, WalletEvent, WatchEventsRequest, wallet_event,
};
use tokio::sync::mpsc;
use tonic::Status;

use crate::service::DaemonState;
use crate::wallet::{status_of, tex_row_of};
use crate::with_reader;

/// History rows compared per key.
const HISTORY: usize = 50;
/// Maximum tracked txids per key so long-running streams have bounded memory.
const MAX_SEEN_PER_KEY: usize = 512;
/// Heartbeat between scheduler ticks.
const IDLE: Duration = Duration::from_secs(1);

pub(crate) type EventStream = tonic::codegen::BoxStream<WalletEvent>;

/// What a key's sync state is compared on: not the scanned height, which
/// moves every batch.
type SyncMark = (i32, i32, bool, bool);
/// What Tor's state is compared on.
type TorMark = (i32, u32, String);

fn sync_mark(s: &KeySyncStatus) -> SyncMark {
    (s.state, s.stall_reason, s.scanned, s.spendable)
}

fn tor_mark(t: &TorStatus) -> TorMark {
    (t.state, t.bootstrap_percent, t.last_error.clone())
}

/// Bounded map of `txid -> mined` with FIFO eviction beyond `MAX_SEEN_PER_KEY`.
#[derive(Default)]
struct SeenTxs {
    mined: HashMap<[u8; 32], bool>,
    order: VecDeque<[u8; 32]>,
}

impl SeenTxs {
    fn record(&mut self, txid: [u8; 32], is_mined: bool) -> Option<bool> {
        let prev = self.mined.insert(txid, is_mined);
        if prev.is_none() {
            self.order.push_back(txid);
            while self.order.len() > MAX_SEEN_PER_KEY {
                if let Some(old) = self.order.pop_front() {
                    self.mined.remove(&old);
                }
            }
        }
        prev
    }
}

pub(crate) fn watch_events(
    state: Arc<DaemonState>,
    req: WatchEventsRequest,
) -> Result<EventStream, Status> {
    let only = if req.key_id.is_empty() {
        None
    } else {
        Some(
            crate::sync::resolve_synced_key(&state, &req.key_id)?
                .key_id()
                .to_string(),
        )
    };
    let (tx, rx) = mpsc::channel::<Result<WalletEvent, Status>>(32);
    tokio::spawn(async move {
        let mut ticks = state.sync.subscribe();
        let mut tip: Option<(u32, String)> = None;
        let mut tor: Option<TorMark> = None;
        let mut sync: HashMap<String, SyncMark> = HashMap::new();
        let mut seen: HashMap<String, SeenTxs> = HashMap::new();
        let mut ticks_done = None;
        loop {
            let mut out = Vec::new();

            let node = state.node_status();
            let now_tip = (node.tip_height, node.tip_hash.clone());
            let tip_moved = node.connected && tip.as_ref() != Some(&now_tip);
            if tip_moved {
                out.push(wallet_event::Event::Tip(TipAdvanced {
                    height: now_tip.0,
                    hash: now_tip.1.clone(),
                }));
                tip = Some(now_tip);
            }

            let t = crate::backfill::tor_status(&state);
            let mark = tor_mark(&t);
            if tor.as_ref() != Some(&mark) {
                tor = Some(mark);
                out.push(wallet_event::Event::Tor(t));
            }

            let keys: Vec<Arc<KeyEntry>> = state
                .wallet_keys()
                .into_iter()
                .filter(|k| only.as_deref().is_none_or(|o| o == k.key_id()))
                .collect();
            for key in &keys {
                let s = crate::sync::to_proto(&state.sync.progress(key.key_id()));
                let mark = sync_mark(&s);
                if sync.get(key.key_id()) != Some(&mark) {
                    sync.insert(key.key_id().to_string(), mark);
                    out.push(wallet_event::Event::Sync(s));
                }
            }

            let done = *ticks.borrow_and_update();
            if tip_moved || ticks_done != Some(done) {
                ticks_done = Some(done);
                for key in &keys {
                    history_events(key, &mut seen, &mut out).await;
                }
            }

            for event in out {
                let ev = WalletEvent { event: Some(event) };
                if tx.send(Ok(ev)).await.is_err() {
                    return;
                }
            }
            tokio::select! {
                changed = ticks.changed() => if changed.is_err() { return },
                () = tokio::time::sleep(IDLE) => {}
                () = tx.closed() => return,
            }
        }
    });
    Ok(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx)))
}

/// Compare one key's newest history summaries with what the stream has seen.
/// The first read of a key only seeds.
async fn history_events(
    key: &Arc<KeyEntry>,
    seen: &mut HashMap<String, SeenTxs>,
    out: &mut Vec<wallet_event::Event>,
) {
    let key_id = key.key_id();
    let Ok((rows, tex_rows)) = with_reader(key, move |w| {
        let mut rows =
            history::transaction_summaries(w).map_err(|e| Status::internal(e.to_string()))?;
        rows.truncate(HISTORY);
        let tex_rows = core_tex::list(w, true).map_err(|e| Status::internal(e.to_string()))?;
        Ok::<_, Status>((rows, tex_rows))
    })
    .await
    else {
        return;
    };
    let first = !seen.contains_key(key_id);
    let known = seen.entry(key_id.to_string()).or_default();
    for row in rows.iter().rev() {
        let tex = tex_row_of(&tex_rows, &row.txid);
        let mined = status_of(row, tex) == TransactionStatus::Mined;
        let before = known.record(row.txid, mined);
        if first {
            continue;
        }
        match before {
            None => out.push(wallet_event::Event::Detected(TransactionDetected {
                key_id: key_id.to_string(),
                txid: display_hash(&row.txid),
                net_value: row.net_value,
                mined,
            })),
            Some(false) if mined => out.push(wallet_event::Event::Mined(TransactionMined {
                key_id: key_id.to_string(),
                txid: display_hash(&row.txid),
                net_value: row.net_value,
                height: row.mined_height.unwrap_or(0),
            })),
            _ => {}
        }
    }
}
