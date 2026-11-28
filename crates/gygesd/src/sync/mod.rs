//! The `SyncScheduler` (docs/architecture.md Sync §2.2, §3, §4, §6) and the sync RPCs
//! (`GetSyncStatus`, `WaitSync`, `RunSync`; docs/interface.md API §4.4).
//!
//! Decomposed into focused submodules:
//! - [`cache_sync`] — shared block cache fill, prefetch, reorg reconciliation, eviction;
//! - [`mempool`] — periodic and on-demand mempool trial decryption;
//! - [`rpc`] — gRPC handlers and progress streams;
//! - [`crate::backfill::BackfillDriver`] — Case B historical backfill and handoff validation.

mod cache_sync;
mod mempool;
mod rpc;

use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use futures_util::StreamExt as _;
use gyges_chain::{BlockDb, ChainError, LocalNodeBackend, NodeBounds, TxStatus};
use gyges_core::KeyEntry;
use gyges_core::sync::{
    self as core_sync, FINALITY_DEPTH, KeyProgress, ScanOutcome, StallReason, SyncError, SyncState,
    WalletView,
};
use tokio::sync::{Notify, oneshot, watch};
use zcash_client_backend::data_api::chain::ChainState;
use zcash_client_backend::data_api::scanning::ScanRange;
use zcash_protocol::consensus::BlockHeight;

use crate::backfill::{self, BackfillDriver};
use crate::node;
use crate::service::DaemonState;
use crate::{lock, with_scan_wallet, with_wallet};

pub(crate) use cache_sync::BlockCacheSync;
pub(crate) use rpc::{
    ProgressStream, get_sync_status, mined_height, resolve_synced_key, run_sync, scan_mempool,
    to_proto, wait_sync,
};

type ProgressMap = BTreeMap<String, Arc<watch::Sender<KeyProgress>>>;

/// What the RPC handlers and the scheduler share: the latest progress per
/// key, a tick counter, a wake-up, and pending rewind/mempool requests.
#[derive(Debug, Default)]
pub struct SyncHub {
    progress: ArcSwap<ProgressMap>,
    generation: watch::Sender<u64>,
    wake: Notify,
    rewinds: Mutex<BTreeMap<String, BlockHeight>>,
    ticks: Mutex<(u64, u64)>,
    stop: watch::Sender<bool>,
    mempool_requests: Mutex<Vec<MempoolRequest>>,
}

#[derive(Debug)]
pub(super) struct MempoolRequest {
    pub(super) key_id: Option<String>,
    pub(super) reply: oneshot::Sender<Result<(u32, u32), String>>,
}

impl SyncHub {
    pub(crate) fn get(&self, key_id: &str) -> Option<KeyProgress> {
        self.progress
            .load()
            .get(key_id)
            .map(|tx| tx.borrow().clone())
    }

    fn channel(&self, key_id: &str) -> Arc<watch::Sender<KeyProgress>> {
        if let Some(tx) = self.progress.load().get(key_id) {
            return tx.clone();
        }
        let fresh = Arc::new(watch::Sender::new(KeyProgress::initializing(key_id)));
        let mut out = fresh.clone();
        self.progress.rcu(|map| {
            let mut map = ProgressMap::clone(map);
            out = map
                .entry(key_id.to_string())
                .or_insert_with(|| fresh.clone())
                .clone();
            map
        });
        out
    }

    pub(crate) fn watch_key(&self, key_id: &str) -> watch::Receiver<KeyProgress> {
        self.channel(key_id).subscribe()
    }

    pub(crate) fn progress(&self, key_id: &str) -> KeyProgress {
        self.get(key_id)
            .unwrap_or_else(|| KeyProgress::initializing(key_id))
    }

    pub(crate) fn publish(&self, mut progress: KeyProgress) {
        progress.updated_at = SystemTime::now();
        self.channel(&progress.key_id).send_replace(progress);
    }

    pub(crate) fn update(&self, key_id: &str, f: impl FnOnce(&mut KeyProgress)) {
        let mut p = self.progress(key_id);
        f(&mut p);
        self.publish(p);
    }

    pub(crate) fn stall(&self, key_id: &str, reason: StallReason, detail: String) {
        self.update(key_id, |p| {
            p.state = SyncState::Stalled(reason);
            p.detail = detail;
            p.blocks_per_sec = 0.0;
            p.spendable = false;
        });
    }

    pub(crate) fn stall_pruned(&self, key_id: &str, needed: u32, bounds: &NodeBounds) {
        let retained_from = u32::from(bounds.retained_from);
        let detail = format!(
            "node pruned past key '{key_id}' (needs block {needed}, node retains from {retained_from}); \
             enable fallback_lightwalletd or increase the node's tx_retention"
        );
        tracing::warn!(
            key_id,
            needed,
            retained_from,
            "key stalled: pruned past scan tip"
        );
        self.stall(key_id, StallReason::PrunedPastScanTip, detail);
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }

    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }

    pub(crate) fn request_rewind(&self, key_id: &str, from: BlockHeight) {
        lock(&self.rewinds).insert(key_id.to_string(), from);
        self.wake();
    }

    pub(crate) fn rewind_pending(&self, key_id: &str) -> bool {
        lock(&self.rewinds).contains_key(key_id)
    }

    fn take_rewind(&self, key_id: &str) -> Option<BlockHeight> {
        lock(&self.rewinds).remove(key_id)
    }

    pub(super) fn request_mempool_scan(
        &self,
        key_id: Option<String>,
    ) -> oneshot::Receiver<Result<(u32, u32), String>> {
        let (reply, rx) = oneshot::channel();
        lock(&self.mempool_requests).push(MempoolRequest { key_id, reply });
        self.wake();
        rx
    }

    pub(super) fn take_mempool_requests(&self) -> Vec<MempoolRequest> {
        std::mem::take(&mut *lock(&self.mempool_requests))
    }

    pub(crate) fn request_stop(&self) {
        self.stop.send_replace(true);
    }

    pub(crate) fn stopping(&self) -> bool {
        *self.stop.borrow()
    }

    pub(crate) async fn stopped(&self) {
        let mut stop = self.stop.subscribe();
        let _ = stop.wait_for(|s| *s).await;
    }

    pub fn ticks(&self) -> (u64, u64) {
        *lock(&self.ticks)
    }

    fn tick_begun(&self) {
        lock(&self.ticks).0 += 1;
    }

    fn tick_completed(&self) {
        lock(&self.ticks).1 += 1;
        self.generation.send_modify(|g| *g += 1);
    }
}

type StepFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = (usize, Result<Step, SyncError>)> + Send + 'a>,
>;

enum Step {
    Done(bool, BlockHeight),
    Backfill(BlockHeight),
    EnterBackfill(BlockHeight),
    Stopping,
}

/// Blocks scanned per key over the last minute.
#[derive(Debug, Default)]
pub(crate) struct RateTracker {
    rates: Mutex<BTreeMap<String, Rate>>,
}

impl RateTracker {
    pub(crate) fn record(&self, key_id: &str, blocks: u32) {
        lock(&self.rates)
            .entry(key_id.to_string())
            .or_default()
            .record(blocks);
    }

    pub(crate) fn per_sec(&self, key_id: &str) -> f64 {
        lock(&self.rates).get(key_id).map_or(0.0, Rate::per_sec)
    }
}

#[derive(Debug, Default)]
struct Rate {
    samples: VecDeque<(Instant, u32)>,
}

impl Rate {
    const WINDOW: Duration = Duration::from_secs(60);

    fn record(&mut self, blocks: u32) {
        let now = Instant::now();
        self.samples.push_back((now, blocks));
        while self
            .samples
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) > Self::WINDOW)
        {
            self.samples.pop_front();
        }
    }

    fn per_sec(&self) -> f64 {
        let Some((first, _)) = self.samples.front() else {
            return 0.0;
        };
        let total: u64 = self.samples.iter().map(|(_, b)| u64::from(*b)).sum();
        let elapsed = first.elapsed().as_secs_f64().max(1.0);
        total as f64 / elapsed
    }
}

/// Record a scanned batch's rate and emit its structured log line (shared by
/// Case A and Case B).
pub(crate) fn record_scanned_batch(
    rates: &RateTracker,
    key_id: &str,
    summary: &zcash_client_backend::data_api::chain::ScanSummary,
    ironwood_received: usize,
    transparent_outputs: Option<usize>,
    elapsed: Option<Duration>,
    label: &'static str,
) {
    let scanned = summary.scanned_range();
    let n = u32::from(scanned.end).saturating_sub(u32::from(scanned.start));
    rates.record(key_id, n);
    tracing::info!(
        key_id,
        from = u32::from(scanned.start),
        to = u32::from(scanned.end) - 1,
        sapling_received = summary.received_sapling_note_count(),
        orchard_received = summary.received_orchard_note_count(),
        ironwood_received,
        transparent_outputs = transparent_outputs.unwrap_or(0),
        ms = elapsed.map_or(0, |d| d.as_millis()),
        "{label}"
    );
}

/// Scan `range` of `cache` into `key`'s wallet, from `prior`.
pub(crate) async fn scan_cached_batch(
    state: &DaemonState,
    cache: &Arc<BlockDb>,
    key: &Arc<KeyEntry>,
    range: &ScanRange,
    prior: ChainState,
) -> Result<ScanOutcome, SyncError> {
    let params = state.registry.params();
    let cache = cache.clone();
    let range = range.clone();
    with_scan_wallet(key, move |w| {
        core_sync::scan_range(&params, &cache, w, &range, &prior)
    })
    .await
}

/// Rewind `key` to `to`, falling back to `on_invalid` (resetting or truncating
/// to a fetched `ChainState`) when upstream reports `RewindInvalid`.
pub(crate) async fn rewind_or_reset<F, Fut>(
    key: &Arc<KeyEntry>,
    to: BlockHeight,
    skip_rewind: bool,
    on_invalid: F,
) -> Result<BlockHeight, SyncError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<BlockHeight, SyncError>>,
{
    if !skip_rewind {
        match with_scan_wallet(key, move |w| core_sync::rewind(w, to)).await {
            Ok(actual) => return Ok(actual),
            Err(SyncError::RewindInvalid { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    on_invalid().await
}

/// The scheduler task's state.
pub(crate) struct Scheduler {
    state: Arc<DaemonState>,
    chain: Arc<dyn LocalNodeBackend>,
    cache: BlockCacheSync,
    backfill: BackfillDriver,
    mempool: mempool::MempoolScanner,
    link: node::Link,
    poll: Duration,
    rates: RateTracker,
    started: Instant,
    last_connected: Option<Instant>,
    status_checked: BTreeMap<String, Instant>,
}

impl std::fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scheduler").finish_non_exhaustive()
    }
}

/// Start the scheduler.
pub(crate) fn spawn(
    state: Arc<DaemonState>,
    chain: Arc<dyn LocalNodeBackend>,
    cache: Arc<BlockDb>,
    link: node::Link,
) -> tokio::task::JoinHandle<()> {
    let poll = Duration::from_secs(u64::from(state.config.zakura_rpc.poll_interval_secs.max(1)));
    let scheduler = Scheduler {
        state,
        chain,
        cache: BlockCacheSync::new(cache),
        backfill: BackfillDriver::default(),
        mempool: mempool::MempoolScanner::default(),
        link,
        poll,
        rates: RateTracker::default(),
        started: Instant::now(),
        last_connected: None,
        status_checked: BTreeMap::new(),
    };
    tokio::spawn(scheduler.run())
}

impl Scheduler {
    async fn run(mut self) {
        let mut stop = self.state.sync.stop.subscribe();
        loop {
            if self.hub().stopping() {
                self.backfill.cancel_prefetches().await;
                tracing::debug!("sync scheduler stopped");
                return;
            }
            self.hub().tick_begun();
            let did_work = self.tick().await;
            self.hub().tick_completed();
            if did_work {
                tokio::task::yield_now().await;
            } else {
                tokio::select! {
                    () = self.state.sync.wake.notified() => {}
                    () = tokio::time::sleep(self.poll) => {}
                    _ = stop.changed() => {}
                }
            }
        }
    }

    fn hub(&self) -> &SyncHub {
        &self.state.sync
    }

    async fn tick(&mut self) -> bool {
        let connected = node::poll_once(&self.state, self.chain.as_ref(), &self.link).await;
        let status = self.chain.status();
        if connected {
            self.last_connected = Some(Instant::now());
        }
        let keys = self.state.wallet_keys();

        if !connected {
            let down_for = self
                .last_connected
                .map_or_else(|| self.started.elapsed(), |t| t.elapsed());
            let err = &status.last_error;
            for key in &keys {
                if down_for > self.state.config.daemon.offline_grace {
                    let detail = format!("node unreachable for {}s: {err}", down_for.as_secs());
                    self.hub().stall(key.key_id(), StallReason::Offline, detail);
                } else {
                    self.hub().update(key.key_id(), |p| {
                        p.detail = format!("node unreachable, retrying: {err}");
                        p.blocks_per_sec = 0.0;
                    });
                }
            }
            return false;
        }
        let Some(bounds) = status.bounds else {
            return false;
        };

        self.backfill.settle_prefetches(&self.state).await;
        if let Err(e) = self.cache.reconcile(self.chain.as_ref(), &bounds).await {
            tracing::warn!(error = %e, "block cache reconciliation failed; retrying next tick");
            return false;
        }

        let backfilling: Vec<bool> = keys.iter().map(|k| self.backfill.in_backfill(k)).collect();
        let parallel = (self.state.config.cache.parallel_scans as usize).max(1);
        let steps: Vec<(usize, Result<Step, SyncError>)> = {
            let this = &*self;
            let bounds = &bounds;
            let futures: Vec<StepFuture<'_>> = keys
                .iter()
                .zip(backfilling)
                .enumerate()
                .map(|(i, (key, backfilling))| -> StepFuture<'_> {
                    Box::pin(async move { (i, this.step_node(key, bounds, backfilling).await) })
                })
                .collect();
            futures_util::stream::iter(futures)
                .buffer_unordered(parallel)
                .collect()
                .await
        };
        let mut steps = steps;
        steps.sort_by_key(|(i, _)| *i);

        let mut did_work = false;
        let mut slowest: Option<BlockHeight> = None;
        for (i, step) in steps {
            let key = &keys[i];
            let stepped = match step {
                Ok(Step::Done(worked, tip)) => Ok((worked, tip)),
                Ok(Step::Backfill(scanned_tip)) => {
                    self.backfill
                        .step_backfill(
                            &self.state,
                            &self.chain,
                            &self.cache,
                            &self.rates,
                            key,
                            &bounds,
                            scanned_tip,
                        )
                        .await
                }
                Ok(Step::EnterBackfill(scanned_tip)) => {
                    self.backfill
                        .enter_backfill(
                            &self.state,
                            &self.chain,
                            &self.cache,
                            &self.rates,
                            key,
                            &bounds,
                            scanned_tip,
                        )
                        .await
                }
                Ok(Step::Stopping) => continue,
                Err(e) => Err(e),
            };
            match stepped {
                Ok((worked, scanned_tip)) => {
                    did_work |= worked;
                    slowest = Some(slowest.map_or(scanned_tip, |s| s.min(scanned_tip)));
                    self.check_status(key, scanned_tip).await;
                }
                Err(e) => self.report_step_error(key.key_id(), &bounds, e),
            }
        }
        self.mempool
            .step(
                &self.state,
                self.chain.as_ref(),
                &keys,
                &bounds,
                self.poll,
                did_work,
            )
            .await;
        if let Err(e) = self.cache.evict(&self.state.config.cache, slowest) {
            tracing::warn!(error = %e, "block cache eviction failed");
        }
        did_work
    }

    async fn check_status(&mut self, key: &Arc<KeyEntry>, scanned_tip: BlockHeight) {
        let key_id = key.key_id().to_string();
        if !due(self.status_checked.get(&key_id), self.poll) || self.backfill.in_backfill(key) {
            return;
        }
        self.status_checked.insert(key_id.clone(), Instant::now());
        let txids = match with_wallet(key, |w| core_sync::pending_status(w)).await {
            Ok(txids) => txids,
            Err(e) => {
                tracing::warn!(key_id, error = %e, "cannot read transaction status work");
                return;
            }
        };
        for txid in txids {
            let status = match self.chain.transaction_status(txid).await {
                Ok(status) => status,
                Err(e) => {
                    tracing::debug!(key_id, error = %e, "transaction status lookup failed; retrying");
                    return;
                }
            };
            if let TxStatus::Mined(h) = status
                && h > scanned_tip
            {
                continue;
            }
            match with_wallet(key, move |w| core_sync::record_status(w, txid, status)).await {
                Ok(()) => {
                    if let TxStatus::Mined(h) = status {
                        tracing::info!(
                            key_id,
                            height = u32::from(h),
                            "transaction marked mined from the node"
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(key_id, error = %e, "cannot record transaction status");
                }
            }
        }
    }

    fn report_step_error(&self, key_id: &str, bounds: &NodeBounds, e: SyncError) {
        let retained_from = bounds.retained_from;
        let pruned_under_us = match &e {
            SyncError::Chain(ChainError::BlockUnavailable { height }) => {
                (*height < retained_from || self.state.fallback.is_some()).then_some(*height)
            }
            SyncError::Chain(ChainError::TreeStateUnavailable { height, .. }) => Some(*height + 1),
            _ => None,
        };
        match &e {
            _ if pruned_under_us.is_some() && self.state.fallback.is_some() => {
                tracing::warn!(key_id, error = %e, "node pruned under the scan; re-polling");
                self.hub().update(key_id, |p| {
                    p.detail = format!("{e}; switching to the fallback endpoint")
                });
            }
            _ if pruned_under_us.is_some() => {
                let needed = pruned_under_us.map_or(0, u32::from);
                self.hub().stall_pruned(key_id, needed, bounds);
            }
            SyncError::Fallback(chain) => backfill::stall_fallback(self.hub(), key_id, chain),
            SyncError::Untrusted(m) => {
                backfill::stall_untrusted(self.hub(), key_id, &m.to_string())
            }
            SyncError::Chain(ChainError::Unreachable(_)) => {
                self.hub().update(key_id, |p| p.detail = e.to_string());
            }
            _ => {
                tracing::warn!(key_id, error = %e, "sync step failed; retrying next tick");
                self.hub().update(key_id, |p| p.detail = e.to_string());
            }
        }
    }

    async fn step_node(
        &self,
        key: &Arc<KeyEntry>,
        bounds: &NodeBounds,
        backfilling: bool,
    ) -> Result<Step, SyncError> {
        if self.hub().stopping() {
            return Ok(Step::Stopping);
        }
        let key_id = key.key_id().to_string();
        let tip = bounds.tip_height;

        if let Some(from) = self.hub().take_rewind(&key_id) {
            let to = from.saturating_sub(1);
            self.hub().update(&key_id, |p| {
                p.state = SyncState::Rewinding { to };
                p.detail = format!("rewinding to {} on request", u32::from(to));
            });
            let actual = with_scan_wallet(key, move |w| core_sync::rewind(w, to)).await?;
            tracing::info!(
                key_id,
                requested = u32::from(to),
                actual = u32::from(actual),
                "wallet rewound on request"
            );
        }

        let view = with_scan_wallet(key, move |w| WalletView::update_and_read(w, tip)).await?;
        let scanned_tip = view.scanned_tip();

        if let Some((h, wallet_hash)) = view.fully_scanned
            && self.cache.trusted_hash(self.chain.as_ref(), h).await? != Some(wallet_hash)
        {
            self.handle_reorg(key, h + 1).await?;
            return Ok(Step::Done(true, scanned_tip));
        }

        if backfilling {
            return Ok(Step::Backfill(scanned_tip));
        }
        let retained_from = bounds.retained_from;
        if self.state.fallback.is_some()
            && retained_from > BlockHeight::from_u32(0)
            && scanned_tip < retained_from
            && scanned_tip < tip
        {
            return Ok(Step::EnterBackfill(scanned_tip));
        }

        let Some(range) = view.next_range(self.state.config.cache.scan_batch as usize) else {
            self.publish_synced(&key_id, &view, bounds);
            return Ok(Step::Done(false, scanned_tip));
        };
        let start = range.block_range().start;
        if start < retained_from
            || (retained_from > BlockHeight::from_u32(0) && start.saturating_sub(1) < retained_from)
        {
            self.hub().stall_pruned(&key_id, u32::from(start), bounds);
            return Ok(Step::Done(false, scanned_tip));
        }

        let range = clamp_end(&range, tip + 1);
        if range.is_empty() {
            self.publish_synced(&key_id, &view, bounds);
            return Ok(Step::Done(false, scanned_tip));
        }
        let Range { start, end } = range.block_range().clone();
        self.publish_view(
            &key_id,
            &view,
            bounds,
            SyncState::Scanning {
                from: start,
                to: end,
            },
            format!(
                "scanning {}..{} ({:?})",
                u32::from(start),
                u32::from(end) - 1,
                range.priority()
            ),
        );

        let fetch_batch = self.state.config.cache.fetch_batch;
        let ((), prior) = tokio::try_join!(
            self.cache
                .ensure_cached_from_node(self.chain.as_ref(), &range, fetch_batch),
            async { Ok::<_, SyncError>(self.chain.chain_state(start - 1).await?) }
        )?;
        let next = end..(end + self.state.config.cache.scan_batch).min(tip + 1);
        let t0 = Instant::now();
        let scanned = async {
            let outcome =
                scan_cached_batch(&self.state, self.cache.db(), key, &range, prior).await?;
            match outcome {
                ScanOutcome::Scanned {
                    summary,
                    transparent_outputs,
                    ironwood_received,
                } => {
                    record_scanned_batch(
                        &self.rates,
                        &key_id,
                        &summary,
                        ironwood_received,
                        Some(transparent_outputs),
                        Some(t0.elapsed()),
                        "batch scanned",
                    );
                    let view = with_scan_wallet(key, move |w| WalletView::read(w)).await?;
                    let new_tip = view.scanned_tip();
                    let state = if view.next_range(1).is_none() {
                        SyncState::Synced {
                            spendable: view.is_spendable(tip),
                        }
                    } else {
                        SyncState::Scanning {
                            from: start,
                            to: end,
                        }
                    };
                    self.publish_view(&key_id, &view, bounds, state, String::new());
                    Ok(Step::Done(true, new_tip))
                }
                ScanOutcome::Reorg { at_height } => {
                    self.handle_reorg(key, at_height).await?;
                    Ok(Step::Done(true, scanned_tip))
                }
            }
        };
        let (step, ()) = tokio::join!(
            scanned,
            self.cache
                .prefetch_from_node(self.chain.as_ref(), self.hub(), next, fetch_batch)
        );
        step
    }

    async fn handle_reorg(
        &self,
        key: &Arc<KeyEntry>,
        at_height: BlockHeight,
    ) -> Result<(), SyncError> {
        let key_id = key.key_id().to_string();
        let from = at_height.saturating_sub(1);
        self.hub().update(&key_id, |p| {
            p.state = SyncState::Rewinding { to: from };
            p.detail = format!(
                "reorg detected at {}; searching for the fork point",
                u32::from(at_height)
            );
        });
        let hashes = with_wallet(key, move |w| core_sync::wallet_hashes(w, from)).await?;
        let mut fork = None;
        let mut unverified = false;
        for (h, wallet_hash) in hashes {
            match wallet_hash {
                None => {
                    fork = Some(h);
                    unverified = true;
                    break;
                }
                Some(wh) => {
                    if self.cache.trusted_hash(self.chain.as_ref(), h).await? == Some(wh) {
                        fork = Some(h);
                        break;
                    }
                }
            }
        }
        match fork {
            Some(f) => {
                let reset_at = if unverified { f.saturating_sub(1) } else { f };
                let chain = &self.chain;
                let actual = rewind_or_reset(key, f, unverified, || async {
                    let state = chain.chain_state(reset_at).await?;
                    with_scan_wallet(key, move |w| core_sync::rewind_to_chain_state(w, &state))
                        .await
                })
                .await?;
                tracing::warn!(
                    key_id,
                    detected_at = u32::from(at_height),
                    fork_point = u32::from(f),
                    truncated_to = u32::from(actual),
                    "reorg: wallet rewound"
                );
                self.hub().update(&key_id, |p| {
                    p.state = SyncState::Rewinding { to: actual };
                    p.scanned_tip = u32::from(actual);
                    p.detail =
                        format!("rewound to {} after a reorg; rescanning", u32::from(actual));
                });
                Ok(())
            }
            None => {
                let detail = format!(
                    "no fork point within {FINALITY_DEPTH} blocks below {}; the wallet's chain view is inconsistent with the node; \
                     fix with `gyges sync run --from <height>`",
                    u32::from(at_height)
                );
                tracing::error!(
                    key_id,
                    detected_at = u32::from(at_height),
                    "key stalled: chain inconsistent"
                );
                self.hub()
                    .stall(&key_id, StallReason::ChainInconsistent, detail);
                Ok(())
            }
        }
    }

    fn publish_synced(&self, key_id: &str, view: &WalletView, bounds: &NodeBounds) {
        let spendable = view.is_spendable(bounds.tip_height);
        let state = SyncState::Synced { spendable };
        self.publish_view(key_id, view, bounds, state, String::new());
    }

    fn publish_view(
        &self,
        key_id: &str,
        view: &WalletView,
        bounds: &NodeBounds,
        state: SyncState,
        detail: String,
    ) {
        let tip = bounds.tip_height;
        let rate = self.rates.per_sec(key_id);
        self.hub().publish(KeyProgress {
            key_id: key_id.to_string(),
            state,
            scanned_tip: u32::from(view.scanned_tip()),
            chain_tip: u32::from(tip),
            scanned: view.is_scanned(tip),
            spendable: view.is_spendable(tip),
            blocks_remaining: view.blocks_remaining(),
            blocks_per_sec: rate,
            detail,
            updated_at: SystemTime::now(),
        });
    }
}

fn clamp_end(range: &ScanRange, max_end: BlockHeight) -> ScanRange {
    let Range { start, end } = range.block_range().clone();
    ScanRange::from_parts(start..end.min(max_end).max(start), range.priority())
}

pub(super) fn due(last: Option<&Instant>, every: Duration) -> bool {
    last.is_none_or(|t| t.elapsed() >= every)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use gyges_proto::v1;
    use zcash_client_backend::data_api::scanning::ScanPriority;

    use super::mempool::{MEMPOOL_MAX_NEW, mempool_todo, notes_for};
    use super::rpc::proto_state;
    use super::*;

    #[test]
    fn rate_averages_over_the_window() {
        let mut r = Rate::default();
        assert_eq!(r.per_sec(), 0.0);
        r.record(600);
        r.record(600);
        assert!(r.per_sec() <= 1200.0 && r.per_sec() > 0.0);
    }

    #[test]
    fn proto_mapping_covers_every_state() {
        assert_eq!(proto_state(&SyncState::Initializing).0, v1::SyncState::Idle);
        assert_eq!(
            proto_state(&SyncState::Stalled(StallReason::Offline)),
            (v1::SyncState::Stalled, v1::StallReason::NodeUnreachable)
        );
        let mut p = KeyProgress::initializing("k");
        p.state = SyncState::Stalled(StallReason::ChainInconsistent);
        p.detail = "x".into();
        let row = to_proto(&p);
        assert_eq!(row.stall_reason, v1::StallReason::ChainInconsistent as i32);
        assert_eq!(row.detail, "stalled(chain-inconsistent): x");
        assert_eq!(row.backend, v1::SyncBackend::ZakuraRpc as i32);
    }

    #[test]
    fn hub_publishes_per_key() {
        let hub = SyncHub::default();
        let mut a = hub.watch_key("a");
        let b = hub.watch_key("b");
        assert!(!a.has_changed().unwrap());
        hub.update("a", |p| p.scanned_tip = 5);
        assert_eq!(hub.get("a").unwrap().scanned_tip, 5);
        assert!(a.has_changed().unwrap());
        assert_eq!(a.borrow_and_update().scanned_tip, 5);
        assert!(!b.has_changed().unwrap());
        let ticks = hub.subscribe();
        hub.tick_completed();
        assert_eq!(*ticks.borrow(), 1);
        hub.request_rewind("a", BlockHeight::from_u32(3));
        assert!(hub.rewind_pending("a"));
        assert_eq!(hub.take_rewind("a"), Some(BlockHeight::from_u32(3)));
        assert!(!hub.rewind_pending("a"));
        assert_eq!(hub.progress("b").state, SyncState::Initializing);
    }

    #[test]
    fn a_stalled_key_reports_no_scan_rate() {
        let hub = SyncHub::default();
        hub.update("a", |p| p.blocks_per_sec = 12.5);
        hub.stall("a", StallReason::ChainInconsistent, "no fork point".into());
        let p = hub.progress("a");
        assert_eq!(p.state, SyncState::Stalled(StallReason::ChainInconsistent));
        assert_eq!(p.detail, "no fork point");
        assert_eq!(p.blocks_per_sec, 0.0);
    }

    #[test]
    fn throttled_work_is_due_once_per_interval() {
        let every = Duration::from_secs(60);
        assert!(due(None, every));
        assert!(!due(Some(&Instant::now()), every));
        assert!(due(Some(&Instant::now()), Duration::ZERO));
    }

    #[test]
    fn a_mempool_pass_skips_what_it_saw_and_is_capped() {
        let current: Vec<[u8; 32]> = (0..=MEMPOOL_MAX_NEW).map(|i| [i as u8; 32]).collect();
        let seen: HashSet<[u8; 32]> = [[0; 32], [1; 32]].into();
        let new = mempool_todo(&current[..3], &seen, false);
        assert_eq!(new, vec![[2; 32]]);
        assert_eq!(mempool_todo(&current[..3], &seen, true).len(), 3);
        assert_eq!(mempool_todo(&current, &seen, true).len(), MEMPOOL_MAX_NEW);
    }

    #[test]
    fn mempool_notes_are_counted_per_key_or_in_all() {
        let notes: BTreeMap<String, u32> = [("a".into(), 2), ("b".into(), 3)].into();
        assert_eq!(notes_for(Some("a"), &notes), 2);
        assert_eq!(notes_for(Some("c"), &notes), 0);
        assert_eq!(notes_for(None, &notes), 5);
    }

    #[test]
    fn clamp_end_never_inverts() {
        let r = ScanRange::from_parts(
            BlockHeight::from_u32(10)..BlockHeight::from_u32(20),
            ScanPriority::Historic,
        );
        assert_eq!(clamp_end(&r, BlockHeight::from_u32(15)).len(), 5);
        assert!(clamp_end(&r, BlockHeight::from_u32(5)).is_empty());
        assert_eq!(clamp_end(&r, BlockHeight::from_u32(50)).len(), 10);
    }
}
