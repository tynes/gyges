//! Chain access for `gygesd` (docs/architecture.md Components §3.1, docs/architecture.md Sync).
//!
//! * [`ChainBackend`] – common chain operations shared by both routes (node
//!   bounds, tree states, block hashes, compact blocks, subtree roots,
//!   broadcast, tx status);
//! * [`LocalNodeBackend`] – local-node-only operations (`mempool_txids`,
//!   `fetch_transaction`), implemented by [`rpc::ZakuraRpcBackend`];
//! * [`FallbackBackend`] – archival fallback operations (`address_utxos`,
//!   `raw_transaction`, Tor/endpoint metadata), implemented by
//!   [`lwd::ArtiTorLwdBackend`];
//! * [`compact`] – the raw-block → `CompactBlock` builder, which also carries
//!   every transparent input and output so that Case A can index transparent
//!   history without a node-side address index;
//! * [`fetch::fill_cache`] – streams a range from either backend into the
//!   cache in `cache.fetch_batch`-sized, `prev_hash`-checked chunks, tagged
//!   with where it came from;
//! * [`cache::BlockDb`] – the shared `cache/blocks.sqlite`, implementing the
//!   upstream `BlockSource` and `BlockCache` traits so that
//!   `scan_cached_blocks` reads it unchanged.

#![forbid(unsafe_code)]

pub mod cache;
pub mod compact;
pub mod fetch;
pub mod lwd;
pub mod rpc;
#[cfg(feature = "test-util")]
pub mod testing;
pub(crate) mod upgrades;

use std::fmt;
use std::future::Future;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::time::SystemTime;

use arc_swap::ArcSwap;
use zcash_client_backend::data_api::chain::{ChainState, CommitmentTreeRoot};
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::{BlockHeight, NetworkType, Parameters};

pub use cache::{BlockDb, CacheError, Source};
pub use compact::{CompactError, TransparentOutput, TreeSizes};
pub use fetch::{FillError, fill_cache, fill_cache_pipelined};
pub use lwd::{AddressUtxo, ArtiTorLwdBackend, LwdTimeouts, TorState, Transport};
pub use rpc::ZakuraRpcBackend;

/// What `getblockchaininfo` tells us about the node (docs/decisions.md Q-D1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeBounds {
    pub tip_height: BlockHeight,
    /// Internal byte order (the order `CompactBlock.hash` and
    /// `zcash_primitives::block::BlockHash` use); the JSON-RPC shows the
    /// byte-reversed hex. See [`display_hash`].
    pub tip_hash: [u8; 32],
    /// `pruneheight` when `pruned == true`, otherwise 0. The lowest height
    /// whose block body the node still stores.
    pub retained_from: BlockHeight,
    /// `getblockchaininfo.estimatedheight`, the node's own estimate of the
    /// network's tip; `None` when the backend reports none. Far above
    /// `tip_height` while the node is in initial sync.
    pub estimated_height: Option<BlockHeight>,
}

impl NodeBounds {
    /// Whether the node can serve block `height`'s body (and tree state).
    pub fn retains(&self, height: BlockHeight) -> bool {
        height >= self.retained_from && height <= self.tip_height
    }

    /// Blocks between the node's tip and its estimate of the network's
    /// tip, 0 when it reports no estimate.
    pub fn blocks_behind(&self) -> u32 {
        self.estimated_height.map_or(0, |e| {
            u32::from(e).saturating_sub(u32::from(self.tip_height))
        })
    }
}

/// The last thing the node told us, for `GetInfo.node` (docs/interface.md API) and the
/// scheduler's `Stalled(Offline)` decision. Refreshed by every successful or
/// failed [`ChainBackend::node_bounds`] call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeStatus {
    /// The last poll succeeded.
    pub connected: bool,
    /// Bounds from the last successful poll, kept while disconnected.
    pub bounds: Option<NodeBounds>,
    /// `getblockchaininfo.pruned`.
    pub pruned: bool,
    /// Error from the last poll, empty when healthy.
    pub last_error: String,
    /// When the last poll finished, successful or not.
    pub last_polled: Option<SystemTime>,
    /// Set while the node is connected but not ready for a network upgrade
    /// this daemon's parameters schedule above its tip (a node release
    /// that does not know NU7 halts before it); empty otherwise.
    pub warning: String,
}

/// A backend's [`NodeStatus`], refreshed by every bounds poll. Read on
/// every `GetInfo` and by the scheduler; readers take no lock, and the one
/// writer (the poll) swaps in a new snapshot.
#[derive(Debug, Default)]
pub(crate) struct StatusCell(ArcSwap<NodeStatus>);

impl StatusCell {
    pub(crate) fn get(&self) -> NodeStatus {
        NodeStatus::clone(&self.0.load())
    }

    /// Replace [`NodeStatus::warning`], returning whether it changed.
    pub(crate) fn set_warning(&self, warning: String) -> bool {
        let mut status = self.get();
        if status.warning == warning {
            return false;
        }
        status.warning = warning;
        self.0.store(Arc::new(status));
        true
    }

    /// Record a poll's outcome (the bounds and whether the source is
    /// pruned) and hand back the bounds. A failure keeps the last bounds.
    pub(crate) fn record(
        &self,
        outcome: Result<(NodeBounds, bool), ChainError>,
    ) -> Result<NodeBounds, ChainError> {
        let mut status = self.get();
        status.last_polled = Some(SystemTime::now());
        let result = match outcome {
            Ok((bounds, pruned)) => {
                status.connected = true;
                status.bounds = Some(bounds.clone());
                status.pruned = pruned;
                status.last_error.clear();
                Ok(bounds)
            }
            Err(e) => {
                status.connected = false;
                status.last_error = e.to_string();
                Err(e)
            }
        };
        self.0.store(Arc::new(status));
        result
    }
}

/// One completed 2^16-leaf subtree of a note commitment tree, as
/// `z_getsubtreesbyindex` (node) and `GetSubtreeRoots` (lightwalletd) report
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubtreeRoot {
    pub pool: ShieldedPool,
    /// Position of the subtree in the tree (the first is 0).
    pub index: u32,
    /// The subtree's Merkle root, raw node bytes (neither reversed).
    pub root: [u8; 32],
    /// Height of the block whose commitment completed the subtree.
    pub end_height: BlockHeight,
}

impl SubtreeRoot {
    /// The upstream form for `put_sapling_subtree_roots`; `None` if the pool
    /// is not Sapling or the bytes are not a Sapling node.
    pub fn sapling(&self) -> Option<CommitmentTreeRoot<sapling::Node>> {
        if self.pool != ShieldedPool::Sapling {
            return None;
        }
        let node = sapling::Node::from_bytes(self.root).into_option()?;
        Some(CommitmentTreeRoot::from_parts(self.end_height, node))
    }

    /// The upstream form for `put_orchard_subtree_roots` and
    /// `put_ironwood_subtree_roots` (both pools use Orchard's hash);
    /// `None` for Sapling or bytes that are not a valid node.
    pub fn orchard(&self) -> Option<CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>> {
        if self.pool == ShieldedPool::Sapling {
            return None;
        }
        let node = orchard::tree::MerkleHashOrchard::from_bytes(&self.root).into_option()?;
        Some(CommitmentTreeRoot::from_parts(self.end_height, node))
    }
}

/// Every shielded pool in wire order.
pub const ALL_SHIELDED_POOLS: [ShieldedPool; 3] = [
    ShieldedPool::Sapling,
    ShieldedPool::Orchard,
    ShieldedPool::Ironwood,
];

/// The pool name both `z_getsubtreesbyindex` and `z_gettreestate` use.
pub const fn pool_name(pool: ShieldedPool) -> &'static str {
    match pool {
        ShieldedPool::Sapling => "sapling",
        ShieldedPool::Orchard => "orchard",
        ShieldedPool::Ironwood => "ironwood",
    }
}

/// Inverse of [`pool_name`].
pub fn pool_from_name(name: &str) -> Option<ShieldedPool> {
    ALL_SHIELDED_POOLS
        .into_iter()
        .find(|&p| pool_name(p) == name)
}

/// Why the node could not answer.
#[derive(Clone, Debug, thiserror::Error)]
pub enum ChainError {
    /// The node is not reachable (connection refused, timeout, auth failure).
    #[error("node unreachable: {0}")]
    Unreachable(String),
    /// The node answered but cannot serve this request: typically
    /// `z_gettreestate` below `pruneheight`.
    #[error(
        "tree state at height {height} is not available from the node (retained from {retained_from})"
    )]
    TreeStateUnavailable {
        height: BlockHeight,
        retained_from: BlockHeight,
    },
    /// `getblock(h, 0)` for a height whose body the node no longer stores
    /// (or does not have yet). The caller re-polls the bounds (docs/architecture.md Sync §1).
    #[error("block {height} is not available from the node (pruned or above the tip)")]
    BlockUnavailable { height: BlockHeight },
    /// The node returned an error or an unparseable response.
    #[error("node error: {0}")]
    Rpc(String),
    /// `sendrawtransaction` refused the transaction; the text is the node's
    /// verbatim rejection (`GygesError.node_error`, docs/interface.md API §3).
    #[error("node rejected the transaction: {0}")]
    Rejected(String),
}

/// What the node knows about a transaction (`getrawtransaction(txid, 1)`),
/// for the ZIP 320 queue (docs/architecture.md Components §3.3) and `tx status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    /// Neither in the mempool nor in the main chain (never seen, evicted,
    /// expired, or reorged out without re-admission).
    Unknown,
    InMempool,
    /// In the main chain at this height.
    Mined(BlockHeight),
}

/// A boxed future, for the object-safe async methods below.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The common chain operations supported by both the local node
/// ([`ZakuraRpcBackend`]) and the archival fallback ([`ArtiTorLwdBackend`]).
pub trait ChainBackend: Send + Sync + fmt::Debug {
    /// Where this backend's blocks come from, hence how they are tagged in
    /// the cache.
    fn source(&self) -> Source;

    /// `getblockchaininfo` / `GetLatestBlock`, reduced to what the scheduler
    /// needs. Also refreshes [`ChainBackend::status`].
    fn node_bounds(&self) -> BoxFuture<'_, Result<NodeBounds, ChainError>>;

    /// The cached outcome of the last [`ChainBackend::node_bounds`] call;
    /// never touches the network.
    fn status(&self) -> NodeStatus;

    /// The note commitment tree frontiers and block hash as of the end of
    /// block `height` (`z_gettreestate(height)` / `GetTreeState`), used as the
    /// prior chain state of an account born at `height + 1`.
    fn chain_state(&self, height: BlockHeight) -> BoxFuture<'_, Result<ChainState, ChainError>>;

    /// `getblockhash(height)` / `GetBlock`, in internal byte order.
    fn block_hash(&self, height: BlockHeight) -> BoxFuture<'_, Result<[u8; 32], ChainError>>;

    /// Compact blocks for `range` (ascending, contiguous, linked by
    /// `prev_hash`). [`ChainError::BlockUnavailable`] for a height the backend
    /// does not store or does not have yet.
    fn compact_blocks(
        &self,
        range: Range<BlockHeight>,
    ) -> BoxFuture<'_, Result<Vec<CompactBlock>, ChainError>>;

    /// Broadcast a signed transaction. A rejection from the node is returned as
    /// [`ChainError::Rejected`].
    fn send_raw_transaction(&self, raw: Vec<u8>) -> BoxFuture<'_, Result<(), ChainError>>;

    /// Whether the backend knows about `txid` (mempool or mined height).
    /// `txid` is in internal byte order.
    fn transaction_status(&self, txid: [u8; 32]) -> BoxFuture<'_, Result<TxStatus, ChainError>>;

    /// Completed subtree roots of `pool`'s note commitment tree from
    /// `start_index` on, at most `max_entries` of them (0 for all).
    fn subtree_roots(
        &self,
        pool: ShieldedPool,
        start_index: u32,
        max_entries: u32,
    ) -> BoxFuture<'_, Result<Vec<SubtreeRoot>, ChainError>>;
}

/// Local-node-only operations (mempool listing and raw transaction fetch).
/// The fallback endpoint intentionally does not implement this trait so it
/// can never learn which transactions the wallet inspects.
pub trait LocalNodeBackend: ChainBackend {
    /// `getrawmempool`: the txids in the node's mempool, in internal byte
    /// order (docs/architecture.md Sync §7).
    fn mempool_txids(&self) -> BoxFuture<'_, Result<Vec<[u8; 32]>, ChainError>>;

    /// `getrawtransaction(txid, 1)`'s raw bytes: the transaction if the node
    /// has it in its mempool or main chain, `None` otherwise.
    fn fetch_transaction(
        &self,
        txid: [u8; 32],
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, ChainError>>;
}

/// Archival fallback endpoint operations (Tor state, endpoint metadata,
/// historical transparent UTXO lookup and raw tx fetch for handoff checks).
pub trait FallbackBackend: ChainBackend {
    fn endpoint(&self) -> String;
    fn transport(&self) -> &Transport;
    fn is_onion(&self) -> bool;
    fn tor_state(&self) -> TorState;

    /// `GetAddressUtxos(addresses, start)`: outputs the endpoint reports
    /// unspent at `addresses`, mined at `start` or above.
    fn address_utxos(
        &self,
        addresses: Vec<String>,
        start: BlockHeight,
    ) -> BoxFuture<'_, Result<Vec<AddressUtxo>, ChainError>>;

    /// `GetTransaction(txid)`: raw bytes and height (0 for mempool, `u64::MAX`
    /// for fork), or `None` when unknown.
    fn raw_transaction(
        &self,
        txid: [u8; 32],
    ) -> BoxFuture<'_, Result<Option<RawTransaction>, ChainError>>;
}

/// Result of fetching a raw transaction `(bytes, height)` from a fallback backend.
pub type RawTransaction = (Vec<u8>, u64);

/// Block and transaction hashes as the JSON-RPC and explorers print them:
/// byte-reversed hex.
pub fn display_hash(internal: &[u8]) -> String {
    let mut bytes = internal.to_vec();
    bytes.reverse();
    hex::encode(bytes)
}

/// The inverse of [`display_hash`]: a 64-character hex string in display
/// order to 32 internal-order bytes.
pub fn parse_display_hash(hex_str: &str) -> Result<[u8; 32], ChainError> {
    let mut out = hex32(hex_str, "hash")?;
    out.reverse();
    Ok(out)
}

/// 64 hex characters (as sent, not reversed) to 32 bytes.
pub(crate) fn hex32(hex_str: &str, what: impl fmt::Display) -> Result<[u8; 32], ChainError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| ChainError::Rpc(format!("{what} is not hex: {e}")))?;
    bytes32(&bytes, what)
}

/// Exactly 32 bytes, else [`ChainError::Rpc`] saying `"{what} has N bytes,
/// expected 32"`.
pub(crate) fn bytes32(bytes: &[u8], what: impl fmt::Display) -> Result<[u8; 32], ChainError> {
    <[u8; 32]>::try_from(bytes)
        .map_err(|_| ChainError::Rpc(format!("{what} has {} bytes, expected 32", bytes.len())))
}

/// Narrow a wire `u64` height into a [`BlockHeight`].
pub(crate) fn height_of(
    height: u64,
    context: impl fmt::Display,
) -> Result<BlockHeight, ChainError> {
    u32::try_from(height)
        .map(BlockHeight::from_u32)
        .map_err(|_| ChainError::Rpc(format!("{context}: height {height} does not fit a u32")))
}

/// Verify that a response echoed the requested block height.
pub(crate) fn expect_height(
    got: u64,
    expected: BlockHeight,
    context: impl fmt::Display,
) -> Result<(), ChainError> {
    if got != u64::from(u32::from(expected)) {
        return Err(ChainError::Rpc(format!("{context} answered height {got}")));
    }
    Ok(())
}

/// Validate a single block against its expected height and preceding block.
pub(crate) fn validate_block_step(
    block: &CompactBlock,
    expected: u32,
    prev: Option<&CompactBlock>,
    context: impl fmt::Display,
) -> Result<(), ChainError> {
    if block.height != u64::from(expected) {
        return Err(ChainError::Rpc(format!(
            "{context} answered height {} where {expected} was due",
            block.height
        )));
    }
    bytes32(&block.hash, format_args!("{context}: hash"))?;
    if let Some(prev) = prev
        && block.prev_hash != prev.hash
    {
        return Err(ChainError::Rpc(format!(
            "{context}: block {} (prev {}) does not link to block {} ({})",
            block.height,
            display_hash(&block.prev_hash),
            prev.height,
            display_hash(&prev.hash)
        )));
    }
    Ok(())
}

/// Validate that `blocks` covers `range` contiguously with 32-byte hashes and
/// valid `prev_hash` linkage.
pub(crate) fn validate_block_batch(
    range: Range<BlockHeight>,
    blocks: &[CompactBlock],
    context: impl fmt::Display,
) -> Result<(), ChainError> {
    let start = u32::from(range.start);
    let end = u32::from(range.end);
    let wanted = usize::try_from(end.saturating_sub(start)).unwrap_or(usize::MAX);
    let mut prev: Option<&CompactBlock> = None;
    for (idx, block) in blocks.iter().enumerate() {
        let expected = start + idx as u32;
        validate_block_step(block, expected, prev, &context)?;
        prev = Some(block);
    }
    if blocks.len() < wanted {
        return Err(ChainError::BlockUnavailable {
            height: BlockHeight::from_u32(start + blocks.len() as u32),
        });
    }
    if blocks.len() > wanted {
        return Err(ChainError::Rpc(format!(
            "{context} returned {} blocks, expected {wanted}",
            blocks.len()
        )));
    }
    Ok(())
}

/// Refuse a source that serves another chain than `params`' and return
/// this daemon's network name. A node, lightwalletd or zaino 0.10.2 reports
/// `"main"` or `"test"` (`"test"` for regtest as well, docs/decisions.md §2.5);
/// `"regtest"` is accepted too. `who` starts the error text.
pub(crate) fn check_chain_name(
    params: &impl Parameters,
    reported: &str,
    who: impl fmt::Display,
) -> Result<&'static str, ChainError> {
    let (network, accepted): (&'static str, &[&str]) = match params.network_type() {
        NetworkType::Main => ("mainnet", &["main"]),
        NetworkType::Test => ("testnet", &["test"]),
        NetworkType::Regtest => ("regtest", &["test", "regtest"]),
    };
    if !accepted.contains(&reported) {
        return Err(ChainError::Rpc(format!(
            "{who} serves chain \"{reported}\", this daemon is for {network}"
        )));
    }
    Ok(network)
}

/// The chain name a node reports for `network`: zakurad v1.6.0 says
/// `"test"` on regtest as well.
pub(crate) fn chain_name(network: NetworkType) -> &'static str {
    match network {
        NetworkType::Main => "main",
        NetworkType::Test | NetworkType::Regtest => "test",
    }
}

/// The innermost message of `e`'s source chain: transport errors wrap the
/// useful OS error ("Connection refused") several layers deep.
pub(crate) fn innermost_error(e: &dyn std::error::Error) -> String {
    let mut cur = e;
    while let Some(next) = cur.source() {
        cur = next;
    }
    cur.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_hash_round_trips_and_rejects_bad_lengths() {
        let internal: [u8; 32] = core::array::from_fn(|i| i as u8);
        let shown = display_hash(&internal);
        assert!(shown.starts_with("1f1e1d"), "{shown}");
        assert_eq!(parse_display_hash(&shown).unwrap(), internal);
        assert!(parse_display_hash("abcd").is_err());
        assert!(parse_display_hash("zz").is_err());
    }

    #[test]
    fn subtree_roots_convert_to_the_upstream_types_only_for_valid_nodes() {
        let root = |pool, bytes| SubtreeRoot {
            pool,
            index: 0,
            root: bytes,
            end_height: BlockHeight::from_u32(10),
        };
        assert!(root(ShieldedPool::Sapling, [0; 32]).sapling().is_some());
        assert!(root(ShieldedPool::Sapling, [0xff; 32]).sapling().is_none());
        assert!(root(ShieldedPool::Sapling, [0; 32]).orchard().is_none());
        assert!(root(ShieldedPool::Orchard, [0; 32]).orchard().is_some());
        assert!(root(ShieldedPool::Ironwood, [0; 32]).orchard().is_some());
        assert!(root(ShieldedPool::Orchard, [0xff; 32]).orchard().is_none());
        assert!(root(ShieldedPool::Orchard, [0; 32]).sapling().is_none());
        assert_eq!(pool_name(ShieldedPool::Ironwood), "ironwood");
        for p in ALL_SHIELDED_POOLS {
            assert_eq!(pool_from_name(pool_name(p)), Some(p));
        }
    }

    #[test]
    fn bounds_retention_window_is_inclusive() {
        let b = NodeBounds {
            tip_height: BlockHeight::from_u32(100),
            tip_hash: [0; 32],
            retained_from: BlockHeight::from_u32(50),
            estimated_height: None,
        };
        assert!(b.retains(BlockHeight::from_u32(50)));
        assert!(b.retains(BlockHeight::from_u32(100)));
        assert!(!b.retains(BlockHeight::from_u32(49)));
        assert!(!b.retains(BlockHeight::from_u32(101)));
        assert_eq!(b.blocks_behind(), 0);
        let syncing = NodeBounds {
            estimated_height: Some(BlockHeight::from_u32(4_579_077)),
            ..b.clone()
        };
        assert_eq!(syncing.blocks_behind(), 4_578_977);
        let ahead = NodeBounds {
            estimated_height: Some(BlockHeight::from_u32(90)),
            ..b
        };
        assert_eq!(ahead.blocks_behind(), 0);
    }
}
