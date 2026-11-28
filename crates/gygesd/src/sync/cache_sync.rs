//! Shared block-cache synchronization: reorg reconciliation, unified
//! prefix-fill from the local node or fallback endpoint, pipelined prefetch,
//! and retention/budget eviction.

use std::ops::Range;
use std::sync::Arc;

use gyges_chain::{
    BlockDb, CacheError, ChainBackend, ChainError, FallbackBackend, FillError, LocalNodeBackend,
    NodeBounds, Source,
};
use gyges_core::config::CacheConfig;
use gyges_core::handoff::{Check, Mismatch};
use gyges_core::sync::{FINALITY_DEPTH, SyncError};
use zcash_client_backend::data_api::chain::BlockCache as _;
use zcash_client_backend::data_api::scanning::{ScanPriority, ScanRange};
use zcash_protocol::consensus::BlockHeight;

use super::SyncHub;

/// `cache.fetch_batch` chunks requested from the node at once while filling
/// the cache; with `ZakuraRpcBackend`'s eight concurrent block fetches per
/// chunk, up to 32 `getblock` pairs in flight.
const FETCH_PIPELINE: usize = 4;

/// Coordinates reads, fills, reconciliation, and eviction against the shared
/// compact block cache.
pub(crate) struct BlockCacheSync {
    cache: Arc<BlockDb>,
    /// Held while filling from the local node so concurrent key scans do not
    /// duplicate RPC fetches for the same range.
    fetching: tokio::sync::Mutex<()>,
}

impl BlockCacheSync {
    pub(crate) fn new(cache: Arc<BlockDb>) -> Self {
        Self {
            cache,
            fetching: tokio::sync::Mutex::new(()),
        }
    }

    pub(crate) fn db(&self) -> &Arc<BlockDb> {
        &self.cache
    }

    /// How many leading blocks of `range` the cache already holds. A gap
    /// inside the range drops it from the cache so the caller refetches.
    pub(crate) async fn cached_prefix(&self, range: &ScanRange) -> Result<u32, SyncError> {
        match self.cache.read(range).await {
            Ok(blocks) => Ok(blocks.len() as u32),
            Err(CacheError::Gap { .. }) => {
                self.cache.delete(range.clone()).await?;
                Ok(0)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Compute the missing suffix of `range` (`None` when fully cached).
    async fn missing_suffix(
        &self,
        range: &ScanRange,
    ) -> Result<Option<Range<BlockHeight>>, SyncError> {
        let Range { start, end } = range.block_range().clone();
        let have = self.cached_prefix(range).await?;
        let from = start + have;
        Ok((from < end).then_some(from..end))
    }

    /// Ensure every block of `range` is cached from the local node.
    pub(crate) async fn ensure_cached_from_node(
        &self,
        chain: &dyn LocalNodeBackend,
        range: &ScanRange,
        fetch_batch: u32,
    ) -> Result<(), SyncError> {
        let _fetching = self.fetching.lock().await;
        let Some(missing) = self.missing_suffix(range).await? else {
            return Ok(());
        };
        match gyges_chain::fill_cache_pipelined(
            chain,
            &self.cache,
            missing,
            fetch_batch,
            FETCH_PIPELINE,
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(FillError::Chain(e)) => Err(e.into()),
            Err(FillError::Cache(e)) => Err(e.into()),
            Err(FillError::Unlinked { height, .. }) => {
                let off_chain = height - 1;
                self.cache
                    .truncate(BlockHeight::from_u32(off_chain).saturating_sub(1))
                    .await?;
                Err(SyncError::Scan(format!(
                    "cached block {off_chain} is not on the node's chain; re-syncing"
                )))
            }
        }
    }

    /// Best-effort prefetch of `next` from the local node while the current
    /// batch is scanned.
    pub(crate) async fn prefetch_from_node(
        &self,
        chain: &dyn LocalNodeBackend,
        hub: &SyncHub,
        next: Range<BlockHeight>,
        fetch_batch: u32,
    ) {
        if next.is_empty() {
            return;
        }
        let Ok(_fetching) = self.fetching.try_lock() else {
            return;
        };
        let range = ScanRange::from_parts(next, ScanPriority::Historic);
        let Ok(Some(missing)) = self.missing_suffix(&range).await else {
            return;
        };
        let fill = gyges_chain::fill_cache_pipelined(
            chain,
            &self.cache,
            missing,
            fetch_batch,
            FETCH_PIPELINE,
        );
        tokio::select! {
            filled = fill => {
                if let Err(e) = filled {
                    tracing::debug!(error = %e, "next batch prefetch failed; the next step fetches it");
                }
            }
            () = hub.stopped() => {}
        }
    }

    /// Ensure every block of `range` is cached from the fallback endpoint.
    pub(crate) async fn ensure_cached_from_fallback(
        &self,
        fallback: &dyn FallbackBackend,
        range: &ScanRange,
        fetch_batch: u32,
    ) -> Result<(), SyncError> {
        let Some(missing) = self.missing_suffix(range).await? else {
            return Ok(());
        };
        gyges_chain::fill_cache(fallback, &self.cache, missing, fetch_batch)
            .await
            .map_err(fallback_fill_error)?;
        Ok(())
    }

    /// Per-tick reorg detector on the shared cache: drop cached blocks the
    /// node no longer has.
    pub(crate) async fn reconcile(
        &self,
        chain: &dyn ChainBackend,
        bounds: &NodeBounds,
    ) -> Result<(), SyncError> {
        let Some((lo, hi)) = self.cache.bounds()? else {
            return Ok(());
        };
        if hi > bounds.tip_height {
            tracing::info!(
                cached_tip = u32::from(hi),
                node_tip = u32::from(bounds.tip_height),
                "node chain is shorter than the cache; truncating"
            );
            self.cache.truncate(bounds.tip_height).await?;
        }
        let top = hi.min(bounds.tip_height);
        let mut h = top;
        loop {
            if h < lo {
                tracing::warn!("every cached block is off the node's chain; clearing the cache");
                self.cache.delete(whole(lo, hi)).await?;
                return Ok(());
            }
            let cached = self.cache.hash_at(h)?;
            let node = chain.block_hash(h).await?;
            if cached == Some(node) {
                if h < top {
                    tracing::info!(
                        fork_point = u32::from(h),
                        dropped = u32::from(top) - u32::from(h),
                        "reorg: cache truncated to the fork point"
                    );
                    self.cache.truncate(h).await?;
                }
                return Ok(());
            }
            if u32::from(top) - u32::from(h) >= FINALITY_DEPTH {
                tracing::warn!(
                    depth = FINALITY_DEPTH,
                    "no fork point within the finality depth; clearing the cache"
                );
                self.cache.delete(whole(lo, hi)).await?;
                return Ok(());
            }
            h = h - 1;
        }
    }

    /// The hash the node agrees with at `h`: the cache's (already reconciled
    /// this tick), else the node's.
    pub(crate) async fn trusted_hash(
        &self,
        chain: &dyn ChainBackend,
        h: BlockHeight,
    ) -> Result<Option<[u8; 32]>, SyncError> {
        if let Some(cached) = self.cache.hash_at(h)? {
            return Ok(Some(cached));
        }
        match chain.block_hash(h).await {
            Ok(hash) => Ok(Some(hash)),
            Err(ChainError::BlockUnavailable { .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Keep `cfg.retain_blocks` behind the slowest key and enforce `cfg.max_mb`.
    pub(crate) fn evict(
        &self,
        cfg: &CacheConfig,
        slowest: Option<BlockHeight>,
    ) -> Result<(), CacheError> {
        let Some(slowest) = slowest else {
            return Ok(());
        };
        let keep_from = (u32::from(slowest) + 1).saturating_sub(cfg.retain_blocks);
        let removed = self.cache.evict_below(BlockHeight::from_u32(keep_from))?;
        if removed > 0 {
            tracing::debug!(removed, keep_from, "block cache evicted");
        }
        if !cfg.keep_historical {
            self.cache.evict_source_below(Source::TorLwd, slowest + 1)?;
        }
        let budget = u64::from(cfg.max_mb) * 1024 * 1024;
        if self.cache.size_bytes()? > budget {
            let removed = self.cache.evict_below(slowest + 1)?;
            tracing::warn!(
                removed,
                max_mb = cfg.max_mb,
                "block cache over budget; dropped everything behind the slowest key"
            );
        }
        Ok(())
    }
}

fn whole(lo: BlockHeight, hi: BlockHeight) -> ScanRange {
    ScanRange::from_parts(lo..hi + 1, ScanPriority::Ignored)
}

fn fallback_fill_error(e: FillError) -> SyncError {
    match e {
        FillError::Chain(e) => SyncError::Fallback(e),
        FillError::Cache(e) => SyncError::Cache(e),
        unlinked @ FillError::Unlinked { .. } => {
            SyncError::Untrusted(Mismatch::new(Check::HashChain, unlinked.to_string()))
        }
    }
}
