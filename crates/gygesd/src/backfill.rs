//! Case B: backfill below the node's retention window from the fallback
//! endpoint, and the handoff back to Case A (docs/architecture.md Sync §3, §4.2, §5).

use std::collections::BTreeMap;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use gyges_chain::{
    ALL_SHIELDED_POOLS, BlockDb, ChainBackend, ChainError, FallbackBackend, LocalNodeBackend,
    NodeBounds, Source, TorState,
};
use gyges_core::KeyEntry;
use gyges_core::birthday;
use gyges_core::handoff::{self, Check, Mismatch};
use gyges_core::paths::{key_backfill_path, key_recovery_report_path};
use gyges_core::recovery::{self, Placement, Report};
use gyges_core::sync::{self as core_sync, ScanOutcome, StallReason, SyncError, SyncState};
use gyges_proto::v1;
use serde::{Deserialize, Serialize};
use zcash_client_backend::data_api::chain::{BlockCache as _, ChainState};
use zcash_client_backend::data_api::scanning::{ScanPriority, ScanRange};
use zcash_protocol::consensus::BlockHeight;

use crate::service::DaemonState;
use crate::sync::{
    BlockCacheSync, RateTracker, SyncHub, record_scanned_batch, rewind_or_reset, scan_cached_batch,
};
use crate::{with_reader, with_scan_wallet, with_wallet};

/// What the daemon knows about the fallback endpoint (`GetInfo.fallback`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Trust {
    #[default]
    Untested,
    Verified,
    Untrusted {
        reason: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct TrustFile {
    endpoint: String,
    reason: String,
    marked_at: i64,
}

#[derive(Debug, Default)]
struct TrustInner {
    trust: Trust,
    endpoint: String,
    path: Option<PathBuf>,
}

/// The endpoint's trust state, shared by the scheduler and `GetInfo`.
#[derive(Debug, Default)]
pub(crate) struct TrustHub {
    inner: Mutex<TrustInner>,
}

impl TrustHub {
    pub(crate) fn load(&self, path: PathBuf, endpoint: &str) {
        let mut inner = self.lock();
        inner.endpoint = endpoint.to_string();
        inner.trust = Trust::Untested;
        match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<TrustFile>(&bytes) {
                Ok(f) if f.endpoint == endpoint => {
                    tracing::warn!(
                        endpoint,
                        reason = %f.reason,
                        "fallback endpoint is marked untrusted; configure another to backfill"
                    );
                    inner.trust = Trust::Untrusted { reason: f.reason };
                }
                Ok(f) => {
                    tracing::info!(
                        previous = %f.endpoint,
                        endpoint,
                        "fallback endpoint changed; the untrusted mark is cleared"
                    );
                    let _ = std::fs::remove_file(&path);
                }
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "unreadable fallback trust file ignored");
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "cannot read the fallback trust file");
            }
        }
        inner.path = Some(path);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, TrustInner> {
        crate::lock(&self.inner)
    }

    pub(crate) fn get(&self) -> Trust {
        self.lock().trust.clone()
    }

    fn mark_verified(&self) {
        let mut inner = self.lock();
        if inner.trust == Trust::Untested {
            inner.trust = Trust::Verified;
        }
    }

    fn mark_untrusted(&self, reason: String) {
        let mut inner = self.lock();
        if let Some(path) = &inner.path {
            let file = TrustFile {
                endpoint: inner.endpoint.clone(),
                reason: reason.clone(),
                marked_at: crate::service::unix_now(),
            };
            if let Err(e) = write_private_json(path, &file) {
                tracing::error!(path = %path.display(), error = %e, "cannot persist the untrusted mark");
            }
        }
        inner.trust = Trust::Untrusted { reason };
    }
}

/// `GetInfo.fallback.trust`.
pub(crate) fn proto_trust(state: &DaemonState) -> v1::FallbackTrust {
    if state.fallback.is_none() {
        return v1::FallbackTrust::Unspecified;
    }
    match state.fallback_trust.get() {
        Trust::Untested => v1::FallbackTrust::Untested,
        Trust::Verified => v1::FallbackTrust::Verified,
        Trust::Untrusted { .. } => v1::FallbackTrust::Untrusted,
    }
}

/// `GetInfo.tor`: the embedded Tor client behind the fallback endpoint.
pub(crate) fn tor_status(state: &DaemonState) -> v1::TorStatus {
    let Some(fallback) = &state.fallback else {
        return v1::TorStatus {
            state: v1::TorState::Disabled as i32,
            ..Default::default()
        };
    };
    let (s, last_error) = match fallback.tor_state() {
        TorState::Disabled => (v1::TorState::Disabled, String::new()),
        TorState::NotStarted => (v1::TorState::Unspecified, String::new()),
        TorState::Bootstrapping => (v1::TorState::Bootstrapping, String::new()),
        TorState::Ready => (v1::TorState::Ready, String::new()),
        TorState::Failed(e) => (v1::TorState::Failed, e),
    };
    v1::TorStatus {
        state: s as i32,
        bootstrap_percent: if s == v1::TorState::Ready { 100 } else { 0 },
        last_error,
    }
}

/// A key's open backfill (`keys/<id>/backfill.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Session {
    pub(crate) from: u32,
    pub(crate) endpoint: String,
}

fn load_session(key: &KeyEntry) -> Option<Session> {
    let path = key_backfill_path(key.dir());
    let bytes = std::fs::read(&path).ok()?;
    match serde_json::from_slice(&bytes) {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "unreadable backfill marker ignored");
            None
        }
    }
}

fn write_private_json(path: &Path, value: &impl Serialize) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    gyges_core::perms::write_private_atomic(path, &bytes)
}

fn save_report(key: &KeyEntry, report: &Report) {
    key.set_transparent_best_effort_below(report.best_effort_below);
    if let Err(e) = write_private_json(&key_recovery_report_path(key.dir()), report) {
        tracing::warn!(error = %e, "cannot record the transparent recovery");
    }
}

fn clear_session(key: &KeyEntry) {
    let path = key_backfill_path(key.dir());
    if let Err(e) = std::fs::remove_file(&path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), error = %e, "cannot remove the backfill marker");
    }
}

/// The handoff height for the current bounds.
pub(crate) fn handoff_height(bounds: &NodeBounds, overlap: u32) -> BlockHeight {
    (bounds.retained_from + overlap).min(bounds.tip_height)
}

/// Outcome of verifying one endpoint-reported transparent UTXO.
enum UtxoCheck {
    Verified(gyges_chain::compact::TransparentOutput, Placement),
    Discard(String),
}

pub(crate) struct Prefetch {
    range: Range<BlockHeight>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Prefetch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn prefetch_batch(
    fallback: Arc<dyn FallbackBackend>,
    chain: Arc<dyn LocalNodeBackend>,
    cache: Arc<BlockDb>,
    range: Range<BlockHeight>,
    fetch_batch: u32,
) {
    let scan_range = ScanRange::from_parts(range.clone(), ScanPriority::Historic);
    let have = cache.read(&scan_range).await.map_or(0, |b| b.len() as u32);
    let from = range.start + have;
    if from < range.end
        && let Err(e) =
            gyges_chain::fill_cache(fallback.as_ref(), &cache, from..range.end, fetch_batch).await
    {
        tracing::debug!(
            from = u32::from(from),
            to = u32::from(range.end) - 1,
            error = %e,
            "backfill prefetch stopped; the next tick fetches the rest"
        );
        return;
    }
    let last = range.end - 1;
    let (Ok(cached), Ok(node)) = (cache.hash_at(last), chain.block_hash(last).await) else {
        return;
    };
    if cached != Some(node) {
        tracing::debug!(
            height = u32::from(last),
            "prefetched block is not the node's; dropped for the next tick to refetch and check"
        );
        if let Err(e) = cache.delete(scan_range).await {
            tracing::warn!(error = %e, "cannot drop the prefetched blocks");
        }
        return;
    }
    tracing::debug!(
        from = u32::from(range.start),
        to = u32::from(last),
        "backfill batch prefetched"
    );
}

async fn subtree_roots(
    source: &dyn ChainBackend,
    is_fallback: bool,
) -> Result<Vec<gyges_chain::SubtreeRoot>, SyncError> {
    let mut out = Vec::new();
    for pool in ALL_SHIELDED_POOLS {
        match source.subtree_roots(pool, 0, 0).await {
            Ok(roots) => out.extend(roots),
            Err(e @ ChainError::Unreachable(_)) if is_fallback => {
                return Err(SyncError::Fallback(e));
            }
            Err(e) => {
                tracing::debug!(
                    pool = gyges_chain::pool_name(pool),
                    fallback = is_fallback,
                    error = %e,
                    "no subtree roots"
                );
            }
        }
    }
    Ok(out)
}

pub(crate) fn stall_untrusted(hub: &SyncHub, key_id: &str, reason: &str) {
    let detail = format!(
        "the fallback endpoint failed handoff validation against the node ({reason}); \
         set another fallback_lightwalletd.grpc_url to backfill"
    );
    hub.stall(key_id, StallReason::UntrustedBackfill, detail);
}

pub(crate) fn stall_fallback(hub: &SyncHub, key_id: &str, e: &ChainError) {
    tracing::warn!(key_id, error = %e, "fallback endpoint unavailable; retrying next tick");
    let detail = format!("fallback endpoint unavailable, retrying: {e}");
    hub.stall(key_id, StallReason::FallbackUnreachable, detail);
}

/// Owned Case B backfill state driven by [`crate::sync::Scheduler`].
#[derive(Default)]
pub(crate) struct BackfillDriver {
    sessions: BTreeMap<String, Option<Session>>,
    prefetches: Vec<Prefetch>,
}

impl BackfillDriver {
    fn session(&mut self, key: &KeyEntry) -> Option<Session> {
        self.sessions
            .entry(key.key_id().to_string())
            .or_insert_with(|| load_session(key))
            .clone()
    }

    fn set_session(&mut self, key: &KeyEntry, session: Option<Session>) {
        match &session {
            Some(s) => {
                if let Err(e) = write_private_json(&key_backfill_path(key.dir()), s) {
                    tracing::error!(key_id = key.key_id(), error = %e, "cannot write the backfill marker");
                }
            }
            None => clear_session(key),
        }
        self.sessions.insert(key.key_id().to_string(), session);
    }

    pub(crate) fn in_backfill(&mut self, key: &KeyEntry) -> bool {
        self.session(key).is_some()
    }

    fn usable_fallback(
        state: &DaemonState,
        key_id: &str,
        scanned_tip: BlockHeight,
        bounds: &NodeBounds,
    ) -> Option<Arc<dyn FallbackBackend>> {
        let Some(fallback) = state.fallback.clone() else {
            state
                .sync
                .stall_pruned(key_id, u32::from(scanned_tip) + 1, bounds);
            return None;
        };
        if let Trust::Untrusted { reason } = state.fallback_trust.get() {
            stall_untrusted(&state.sync, key_id, &reason);
            return None;
        }
        Some(fallback)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn enter_backfill(
        &mut self,
        state: &DaemonState,
        chain: &Arc<dyn LocalNodeBackend>,
        cache: &BlockCacheSync,
        rates: &RateTracker,
        key: &Arc<KeyEntry>,
        bounds: &NodeBounds,
        scanned_tip: BlockHeight,
    ) -> Result<(bool, BlockHeight), SyncError> {
        let key_id = key.key_id().to_string();
        let Some(fallback) = Self::usable_fallback(state, &key_id, scanned_tip, bounds) else {
            return Ok((false, scanned_tip));
        };
        let session = Session {
            from: u32::from(scanned_tip) + 1,
            endpoint: fallback.endpoint(),
        };
        tracing::warn!(
            key_id,
            scanned_tip = u32::from(scanned_tip),
            retained_from = u32::from(bounds.retained_from),
            endpoint = %fallback.endpoint(),
            "node pruned past the key's scan position; backfilling from the fallback endpoint"
        );

        let fb_roots = subtree_roots(fallback.as_ref(), true).await?;
        let node_roots = subtree_roots(chain.as_ref(), false).await?;
        let agreed = match handoff::agreed_subtree_roots(&fb_roots, &node_roots) {
            Ok(a) => a,
            Err(m) => {
                self.refuse(state, chain, cache, key, &session, m).await;
                return Ok((false, scanned_tip));
            }
        };
        if !agreed.is_empty() {
            let n = agreed.len();
            with_wallet(key, move |w| handoff::put_subtree_roots(w, &agreed)).await?;
            tracing::info!(key_id, roots = n, "node-confirmed subtree roots added");
        }
        self.set_session(key, Some(session));
        self.step_backfill(state, chain, cache, rates, key, bounds, scanned_tip)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn step_backfill(
        &mut self,
        state: &DaemonState,
        chain: &Arc<dyn LocalNodeBackend>,
        cache: &BlockCacheSync,
        rates: &RateTracker,
        key: &Arc<KeyEntry>,
        bounds: &NodeBounds,
        scanned_tip: BlockHeight,
    ) -> Result<(bool, BlockHeight), SyncError> {
        let Some(session) = self.session(key) else {
            return Ok((false, scanned_tip));
        };
        match self
            .backfill_or_validate(state, chain, cache, rates, key, bounds, scanned_tip)
            .await
        {
            Err(SyncError::Untrusted(m)) => {
                self.refuse(state, chain, cache, key, &session, m).await;
                Ok((false, scanned_tip))
            }
            other => other,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn backfill_or_validate(
        &mut self,
        state: &DaemonState,
        chain: &Arc<dyn LocalNodeBackend>,
        cache: &BlockCacheSync,
        rates: &RateTracker,
        key: &Arc<KeyEntry>,
        bounds: &NodeBounds,
        scanned_tip: BlockHeight,
    ) -> Result<(bool, BlockHeight), SyncError> {
        let key_id = key.key_id().to_string();
        let overlap = state.config.fallback_lightwalletd.overlap_blocks;
        let v = handoff_height(bounds, overlap);
        if scanned_tip >= v {
            return self
                .validate(state, chain, cache, key, bounds, scanned_tip)
                .await;
        }

        let Some(fallback) = Self::usable_fallback(state, &key_id, scanned_tip, bounds) else {
            return Ok((false, scanned_tip));
        };
        let via_tor = !matches!(fallback.transport(), gyges_chain::Transport::Direct);
        let start = scanned_tip + 1;
        let batch = state.config.cache.scan_batch.max(1);
        let end = (start + batch).min(v + 1);
        state.sync.update(&key_id, |p| {
            p.state = SyncState::Backfilling {
                via_tor,
                from: start,
                to: end,
            };
            p.scanned_tip = u32::from(scanned_tip);
            p.chain_tip = u32::from(bounds.tip_height);
            p.detail = format!(
                "backfilling {}..{} from {}; handoff at {}",
                u32::from(start),
                u32::from(end) - 1,
                fallback.endpoint(),
                u32::from(v)
            );
        });

        let range = ScanRange::from_parts(start..end, ScanPriority::Historic);
        cache
            .ensure_cached_from_fallback(fallback.as_ref(), &range, state.config.cache.fetch_batch)
            .await?;

        let last = end - 1;
        let cached = cache.db().hash_at(last)?;
        let node = chain.block_hash(last).await?;
        if cached != Some(node) {
            return Err(SyncError::Untrusted(Mismatch::new(
                Check::HashChain,
                format!(
                    "block {} from the endpoint is {}, the node's is {}",
                    u32::from(last),
                    cached.map_or_else(|| "missing".into(), |h| gyges_chain::display_hash(&h)),
                    gyges_chain::display_hash(&node)
                ),
            )));
        }

        self.spawn_prefetch(
            state,
            chain,
            cache.db(),
            &fallback,
            end..(end + batch).min(v + 1),
        );

        let prior = if scanned_tip >= bounds.retained_from {
            chain.chain_state(scanned_tip).await?
        } else {
            Self::chain_state_below_window(state, chain.as_ref(), fallback.as_ref(), scanned_tip)
                .await?
        };

        let outcome = match scan_cached_batch(state, cache.db(), key, &range, prior).await {
            Ok(o) => o,
            Err(SyncError::Scan(detail)) => {
                return Err(SyncError::Untrusted(Mismatch::new(
                    Check::TreeRoots,
                    format!("the endpoint's blocks do not scan: {detail}"),
                )));
            }
            Err(SyncError::TreeRefused(detail)) => {
                return Err(SyncError::Untrusted(Mismatch::new(
                    Check::TreeRoots,
                    format!("the wallet's commitment tree refused the endpoint's data: {detail}"),
                )));
            }
            Err(e) => return Err(e),
        };
        match outcome {
            ScanOutcome::Scanned {
                summary,
                ironwood_received,
                ..
            } => {
                record_scanned_batch(
                    rates,
                    &key_id,
                    &summary,
                    ironwood_received,
                    None,
                    None,
                    "backfill batch scanned",
                );
                let rate = rates.per_sec(&key_id);
                let new_tip = end - 1;
                state.sync.update(&key_id, |p| {
                    p.scanned_tip = u32::from(new_tip);
                    p.blocks_per_sec = rate;
                });
                Ok((true, new_tip))
            }
            ScanOutcome::Reorg { at_height } => Err(SyncError::Untrusted(Mismatch::new(
                Check::HashChain,
                format!(
                    "block {} from the endpoint does not link to the wallet's block below it",
                    u32::from(at_height)
                ),
            ))),
        }
    }

    fn spawn_prefetch(
        &mut self,
        state: &DaemonState,
        chain: &Arc<dyn LocalNodeBackend>,
        cache: &Arc<BlockDb>,
        fallback: &Arc<dyn FallbackBackend>,
        range: Range<BlockHeight>,
    ) {
        if range.is_empty()
            || state.sync.stopping()
            || self
                .prefetches
                .iter()
                .any(|p| p.range.contains(&range.start))
        {
            return;
        }
        let task = tokio::spawn(prefetch_batch(
            fallback.clone(),
            chain.clone(),
            cache.clone(),
            range.clone(),
            state.config.cache.fetch_batch,
        ));
        self.prefetches.push(Prefetch { range, task });
    }

    pub(crate) async fn settle_prefetches(&mut self, state: &Arc<DaemonState>) {
        let state = state.clone();
        for mut p in std::mem::take(&mut self.prefetches) {
            tokio::select! {
                _ = &mut p.task => {}
                () = state.sync.stopped() => {
                    p.task.abort();
                    let _ = (&mut p.task).await;
                }
            }
        }
    }

    pub(crate) async fn cancel_prefetches(&mut self) {
        for mut p in std::mem::take(&mut self.prefetches) {
            p.task.abort();
            let _ = (&mut p.task).await;
        }
    }

    async fn validate(
        &mut self,
        state: &DaemonState,
        chain: &Arc<dyn LocalNodeBackend>,
        cache: &BlockCacheSync,
        key: &Arc<KeyEntry>,
        bounds: &NodeBounds,
        height: BlockHeight,
    ) -> Result<(bool, BlockHeight), SyncError> {
        let key_id = key.key_id().to_string();
        let Some(session) = self.session(key) else {
            return Ok((false, height));
        };
        let from = BlockHeight::from_u32(session.from);

        let mut heights = vec![height];
        for h in [bounds.retained_from, from] {
            if h >= from && h < height && !heights.contains(&h) {
                heights.push(h);
            }
        }
        // Fetch all required node hashes and the handoff tree state first,
        // then check the wallet hashes and commitment trees in a single
        // read-only SQLite borrow.
        let mut node_hashes = Vec::with_capacity(heights.len());
        for &h in &heights {
            node_hashes.push((h, chain.block_hash(h).await?));
        }
        let node_state = chain.chain_state(height).await?;
        let verdict = with_reader(key, move |w| -> Result<Result<(), Mismatch>, SyncError> {
            for (h, node) in node_hashes {
                let wallet = handoff::wallet_hash(w, h)?;
                match wallet {
                    Some(wh) if wh == node => {}
                    None if h != height => {}
                    other => {
                        return Ok(Err(Mismatch::new(
                            Check::HashChain,
                            format!(
                                "block {} in the wallet is {}, the node's is {}",
                                u32::from(h),
                                other.map_or_else(
                                    || "missing".into(),
                                    |w| gyges_chain::display_hash(&w)
                                ),
                                gyges_chain::display_hash(&node)
                            ),
                        )));
                    }
                }
            }
            handoff::check_trees(w, height, &node_state)
        })
        .await?;
        if let Err(m) = verdict {
            return Err(SyncError::Untrusted(m));
        }

        let report =
            Self::recover_transparent(state, chain.as_ref(), key, session.from, height, bounds)
                .await?;
        save_report(key, &report);
        tracing::info!(
            key_id,
            credited = report.credited,
            unplaced = report.unplaced,
            discarded = report.discarded,
            best_effort_below = report.best_effort_below,
            "transparent outputs below the node's window recovered from the fallback endpoint (best-effort)"
        );

        self.set_session(key, None);
        state.fallback_trust.mark_verified();
        if !state.config.cache.keep_historical {
            let dropped = cache.db().evict_source_below(Source::TorLwd, height + 1)?;
            tracing::debug!(dropped, "fallback blocks dropped after the handoff");
        }
        tracing::info!(
            key_id,
            handoff = u32::from(height),
            from = session.from,
            endpoint = %session.endpoint,
            "backfill validated against the node; back to the node (Case A)"
        );
        state.sync.update(&key_id, |p| {
            p.state = SyncState::Scanning {
                from: height + 1,
                to: bounds.tip_height + 1,
            };
            p.scanned_tip = u32::from(height);
            p.detail = format!("handoff validated at {}", u32::from(height));
        });
        Ok((true, height))
    }

    async fn recover_transparent(
        state: &DaemonState,
        chain: &dyn LocalNodeBackend,
        key: &Arc<KeyEntry>,
        from: u32,
        to: BlockHeight,
        bounds: &NodeBounds,
    ) -> Result<Report, SyncError> {
        let mut report = Report {
            from,
            to: u32::from(to),
            best_effort_below: u32::from(bounds.retained_from),
            ..Report::default()
        };
        let Some(fallback) = state.fallback.clone() else {
            return Ok(report);
        };
        let key_id = key.key_id().to_string();
        let params = state.registry.params();
        let network = zcash_protocol::consensus::Parameters::network_type(&params);
        let mut asked = std::collections::HashSet::new();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..16 {
            let receivers = with_reader(key, move |w| recovery::receivers(w, network)).await?;
            let new: Vec<String> = receivers
                .into_iter()
                .map(|(_, s)| s)
                .filter(|s| !asked.contains(s))
                .collect();
            if new.is_empty() {
                break;
            }
            asked.extend(new.iter().cloned());
            let utxos = fallback
                .address_utxos(new, BlockHeight::from_u32(from))
                .await
                .map_err(SyncError::Fallback)?;
            let mut verified = Vec::new();
            for u in utxos {
                if u.height > to || u32::from(u.height) < from || !seen.insert((u.txid, u.index)) {
                    continue;
                }
                match Self::place_utxo(chain, fallback.as_ref(), &params, &u, bounds).await? {
                    UtxoCheck::Verified(out, placement) => {
                        if placement == Placement::Unplaced {
                            report.unplaced += 1;
                        }
                        verified.push(out);
                    }
                    UtxoCheck::Discard(reason) => {
                        report.discarded += 1;
                        tracing::warn!(
                            key_id,
                            height = u32::from(u.height),
                            reason,
                            "a transparent output reported by the fallback endpoint was discarded"
                        );
                    }
                }
            }
            if verified.is_empty() {
                continue;
            }
            let n = with_wallet(key, move |w| core_sync::credit_transparent(w, &verified)).await?;
            report.credited += u32::try_from(n).unwrap_or(u32::MAX);
        }
        Ok(report)
    }

    async fn place_utxo(
        chain: &dyn LocalNodeBackend,
        fallback: &dyn FallbackBackend,
        params: &gyges_core::ConsensusParams,
        u: &gyges_chain::AddressUtxo,
        bounds: &NodeBounds,
    ) -> Result<UtxoCheck, SyncError> {
        let Some((raw, raw_height)) = fallback
            .raw_transaction(u.txid)
            .await
            .map_err(SyncError::Fallback)?
        else {
            return Ok(UtxoCheck::Discard(
                "the endpoint does not have the transaction".into(),
            ));
        };
        let (out, shielded) = match recovery::check_utxo(params, u, &raw, raw_height) {
            Ok(x) => x,
            Err(reason) => return Ok(UtxoCheck::Discard(reason)),
        };
        let node_hash = match chain.block_hash(u.height).await {
            Ok(h) => h,
            Err(ChainError::BlockUnavailable { .. }) => {
                return Ok(UtxoCheck::Discard(
                    "the node has no block at the reported height".into(),
                ));
            }
            Err(e) => return Err(e.into()),
        };
        if u.height >= bounds.retained_from {
            match chain.compact_blocks(u.height..u.height + 1).await {
                Ok(blocks) => {
                    return Ok(match blocks.first() {
                        Some(b)
                            if b.hash[..] == node_hash[..] && recovery::block_holds(b, &out) =>
                        {
                            UtxoCheck::Verified(out, Placement::Node)
                        }
                        _ => UtxoCheck::Discard(
                            "the node's block at the reported height does not hold the output"
                                .into(),
                        ),
                    });
                }
                Err(ChainError::BlockUnavailable { .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let blocks = fallback
            .compact_blocks(u.height..u.height + 1)
            .await
            .map_err(SyncError::Fallback)?;
        let Some(b) = blocks.first() else {
            return Ok(UtxoCheck::Discard(
                "the endpoint has no block at the reported height".into(),
            ));
        };
        if b.hash[..] != node_hash[..] {
            return Ok(UtxoCheck::Discard(
                "the endpoint's block at the reported height is not the node's".into(),
            ));
        }
        if recovery::block_holds(b, &out) {
            return Ok(UtxoCheck::Verified(out, Placement::EndpointBlock));
        }
        if shielded {
            return Ok(UtxoCheck::Discard(
                "a transaction with shielded parts is missing from the endpoint's block".into(),
            ));
        }
        Ok(UtxoCheck::Verified(out, Placement::Unplaced))
    }

    async fn refuse(
        &mut self,
        state: &DaemonState,
        chain: &Arc<dyn LocalNodeBackend>,
        cache: &BlockCacheSync,
        key: &Arc<KeyEntry>,
        session: &Session,
        m: Mismatch,
    ) {
        let key_id = key.key_id().to_string();
        tracing::error!(
            key_id,
            endpoint = %session.endpoint,
            check = m.check.name(),
            detail = %m.detail,
            "handoff validation failed; fallback endpoint marked untrusted"
        );
        let reason = format!("{}: {m}", session.endpoint);
        state.fallback_trust.mark_untrusted(reason.clone());
        self.cancel_prefetches().await;

        let to = BlockHeight::from_u32(session.from.saturating_sub(1));
        match Self::truncate_untrusted(state, chain.as_ref(), key, to).await {
            Ok(Some(actual)) => tracing::warn!(
                key_id,
                truncated_to = u32::from(actual),
                "blocks scanned from the untrusted endpoint removed from the wallet"
            ),
            Ok(None) => {}
            Err(e) => tracing::error!(
                key_id,
                error = %e,
                "cannot truncate the blocks scanned from the untrusted endpoint"
            ),
        }
        if let Err(e) = cache
            .db()
            .evict_source_below(Source::TorLwd, BlockHeight::from_u32(u32::MAX))
        {
            tracing::warn!(error = %e, "cannot drop the untrusted endpoint's blocks from the cache");
        }
        self.set_session(key, None);
        stall_untrusted(&state.sync, &key_id, &reason);
    }

    async fn chain_state_below_window(
        state: &DaemonState,
        chain: &dyn LocalNodeBackend,
        fallback: &dyn ChainBackend,
        height: BlockHeight,
    ) -> Result<ChainState, SyncError> {
        if birthday::trees_empty_at(state.network, height) {
            let hash = chain.block_hash(height).await?;
            return Ok(birthday::empty_chain_state(height, hash));
        }
        fallback
            .chain_state(height)
            .await
            .map_err(SyncError::Fallback)
    }

    async fn truncate_untrusted(
        state: &DaemonState,
        chain: &dyn LocalNodeBackend,
        key: &Arc<KeyEntry>,
        to: BlockHeight,
    ) -> Result<Option<BlockHeight>, SyncError> {
        if with_reader(key, |w| core_sync::max_scanned(w))
            .await?
            .is_none_or(|h| h <= to)
        {
            return Ok(None);
        }
        let actual = rewind_or_reset(key, to, false, || async {
            let cs = match chain.chain_state(to).await {
                Ok(s) => s,
                Err(_) => match &state.fallback {
                    Some(f) => Self::chain_state_below_window(state, chain, f.as_ref(), to).await?,
                    None => {
                        return Err(SyncError::Wallet(format!(
                            "no chain state at {} to truncate to",
                            u32::from(to)
                        )));
                    }
                },
            };
            with_scan_wallet(key, move |w| core_sync::truncate_to_chain_state(w, &cs)).await?;
            Ok(to)
        })
        .await?;
        Ok(Some(actual))
    }
}

/// `KeySyncStatus.backend` for a key's state.
pub(crate) fn proto_backend(state: &SyncState) -> v1::SyncBackend {
    match state {
        SyncState::Backfilling { via_tor: true, .. } => v1::SyncBackend::TorLwdFallback,
        SyncState::Backfilling { via_tor: false, .. } => v1::SyncBackend::DirectLwdFallback,
        _ => v1::SyncBackend::ZakuraRpc,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_survives_a_restart_and_is_cleared_by_another_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let path =
            gyges_core::Home::new(dir.path()).fallback_trust_path(gyges_core::Network::Regtest);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let hub = TrustHub::default();
        hub.load(path.clone(), "http://a");
        assert_eq!(hub.get(), Trust::Untested);
        hub.mark_verified();
        assert_eq!(hub.get(), Trust::Verified);
        hub.mark_untrusted("http://a: bad root".into());
        hub.mark_verified();
        assert!(matches!(hub.get(), Trust::Untrusted { .. }));

        let again = TrustHub::default();
        again.load(path.clone(), "http://a");
        assert_eq!(
            again.get(),
            Trust::Untrusted {
                reason: "http://a: bad root".into()
            }
        );
        let other = TrustHub::default();
        other.load(path.clone(), "http://b");
        assert_eq!(other.get(), Trust::Untested);
        assert!(!path.exists());
    }

    #[test]
    fn handoff_height_is_capped_at_the_tip() {
        let b = NodeBounds {
            tip_height: BlockHeight::from_u32(100),
            tip_hash: [0; 32],
            retained_from: BlockHeight::from_u32(50),
            estimated_height: None,
        };
        assert_eq!(handoff_height(&b, 10), BlockHeight::from_u32(60));
        assert_eq!(handoff_height(&b, 80), BlockHeight::from_u32(100));
    }
}
