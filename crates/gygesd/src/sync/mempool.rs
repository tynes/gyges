//! Periodic and on-demand mempool trial decryption (docs/architecture.md Sync §7).
//!
//! Each transaction is fetched from the node and parsed ONCE, then shared
//! across all keys so multi-key daemons do not re-parse the raw bytes per key.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gyges_chain::{LocalNodeBackend, NodeBounds};
use gyges_core::KeyEntry;
use gyges_core::network::ConsensusParams;
use gyges_core::sync::SyncError;

use super::due;
use crate::{DaemonState, with_wallet};

/// At most this many transactions are fetched per pass (forced passes
/// included), so a burst cannot hold up block sync or outlast `ScanMempool`.
pub(super) const MEMPOOL_MAX_NEW: usize = 500;

/// Tracks seen mempool txids and schedules periodic/on-demand passes.
#[derive(Debug, Default)]
pub(crate) struct MempoolScanner {
    seen: HashSet<[u8; 32]>,
    scanned_at: Option<Instant>,
}

impl MempoolScanner {
    pub(crate) async fn step(
        &mut self,
        state: &DaemonState,
        chain: &dyn LocalNodeBackend,
        keys: &[Arc<KeyEntry>],
        bounds: &NodeBounds,
        poll: Duration,
        did_work: bool,
    ) {
        let hub = &state.sync;
        if hub.stopping() {
            return;
        }
        let params = state.registry.params();
        let requests = hub.take_mempool_requests();
        if !requests.is_empty() {
            let outcome = self.pass(chain, params, keys, bounds, true).await;
            for req in requests {
                let reply = match &outcome {
                    Ok((scanned, notes)) => Ok((*scanned, notes_for(req.key_id.as_deref(), notes))),
                    Err(e) => Err(e.to_string()),
                };
                let _ = req.reply.send(reply);
            }
            return;
        }
        if !state.config.mempool.scan || did_work || !due(self.scanned_at.as_ref(), poll) {
            return;
        }
        if let Err(e) = self.pass(chain, params, keys, bounds, false).await {
            tracing::debug!(error = %e, "mempool pass failed; retrying next poll");
        }
    }

    async fn pass(
        &mut self,
        chain: &dyn LocalNodeBackend,
        params: ConsensusParams,
        keys: &[Arc<KeyEntry>],
        bounds: &NodeBounds,
        full: bool,
    ) -> Result<(u32, BTreeMap<String, u32>), SyncError> {
        self.scanned_at = Some(Instant::now());
        let current = chain.mempool_txids().await?;
        let todo = mempool_todo(&current, &self.seen, full);
        let mut scanned = 0u32;
        let mut notes: BTreeMap<String, u32> = BTreeMap::new();
        let mut done: HashSet<[u8; 32]> = HashSet::new();
        for txid in todo {
            done.insert(txid);
            let Some(raw) = chain.fetch_transaction(txid).await? else {
                continue;
            };
            // Parse once and share the parsed Transaction across every key.
            let tx = match gyges_core::mempool::parse(&params, &raw, bounds.tip_height) {
                Ok(tx) => Arc::new(tx),
                Err(e) => {
                    tracing::warn!(error = %e, "skipping a mempool transaction");
                    continue;
                }
            };
            scanned += 1;
            for key in keys {
                let tx = tx.clone();
                let found =
                    with_wallet(key, move |w| gyges_core::mempool::scan_tx(&params, w, &tx)).await;
                match found {
                    Ok(n) => *notes.entry(key.key_id().to_string()).or_default() += n as u32,
                    Err(e) => {
                        tracing::warn!(key_id = key.key_id(), error = %e, "mempool transaction not stored");
                    }
                }
            }
        }
        let current: HashSet<[u8; 32]> = current.into_iter().collect();
        self.seen.retain(|t| current.contains(t));
        self.seen.extend(done);
        let found: u32 = notes.values().sum();
        if found > 0 {
            tracing::info!(transactions = scanned, notes = found, "mempool notes found");
        }
        Ok((scanned, notes))
    }
}

/// The mempool transactions a pass fetches: all of `current` when `full`,
/// else those not seen last pass; at most [`MEMPOOL_MAX_NEW`].
pub(super) fn mempool_todo(
    current: &[[u8; 32]],
    seen: &HashSet<[u8; 32]>,
    full: bool,
) -> Vec<[u8; 32]> {
    current
        .iter()
        .filter(|t| full || !seen.contains(*t))
        .take(MEMPOOL_MAX_NEW)
        .copied()
        .collect()
}

/// The notes a pass found for one key, or for every key (`None`).
pub(super) fn notes_for(key_id: Option<&str>, notes: &BTreeMap<String, u32>) -> u32 {
    match key_id {
        Some(k) => notes.get(k).copied().unwrap_or(0),
        None => notes.values().sum(),
    }
}
