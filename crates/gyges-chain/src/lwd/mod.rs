//! `ArtiTorLwdBackend`: [`ChainBackend`] and [`FallbackBackend`] over a
//! lightwalletd / zaino `CompactTxStreamer` endpoint, for historical backfill
//! below the node's retention window.

mod conn;
mod zaino;

use std::fmt;
use std::ops::Range;
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use futures_util::StreamExt as _;
use tonic::Code;
use tonic::transport::{Channel, Uri};
use zcash_client_backend::data_api::chain::ChainState;
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service::compact_tx_streamer_client::CompactTxStreamerClient;
use zcash_client_backend::proto::service::{
    BlockId, BlockRange, ChainSpec, GetAddressUtxosArg, GetSubtreeRootsArg, RawTransaction,
    ShieldedProtocol, TxFilter,
};
use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::{BlockHeight, Parameters};

pub use conn::{LwdTimeouts, TorState, Transport};

use conn::{ConnHandle, EndpointConfig};
use zaino::{block_error, is_onion, status_error, zaino_rejection, zaino_tx_not_found};

use crate::{
    BoxFuture, ChainBackend, ChainError, FallbackBackend, NodeBounds, NodeStatus, Source,
    StatusCell, SubtreeRoot, TxStatus, bytes32, expect_height, height_of, validate_block_step,
};

/// One `GetAddressUtxos` entry: an output the endpoint says is unspent at
/// one of the requested addresses. Untrusted until checked (docs/architecture.md Sync §5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressUtxo {
    /// As requested (`t1…`, `tm…`).
    pub address: String,
    /// Internal byte order, as upstream reads it.
    pub txid: [u8; 32],
    pub index: u32,
    pub script_pubkey: Vec<u8>,
    pub value_zat: u64,
    pub height: BlockHeight,
}

/// The archival endpoint backend. Cheap to share behind an `Arc`.
pub struct ArtiTorLwdBackend<P> {
    config: Arc<EndpointConfig<P>>,
    status: StatusCell,
    /// The connection task, spawned by the first request.
    conn: OnceLock<ConnHandle>,
}

impl<P> fmt::Debug for ArtiTorLwdBackend<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtiTorLwdBackend")
            .field("endpoint", &self.config.endpoint.to_string())
            .field("transport", &self.config.transport)
            .finish()
    }
}

impl<P: Parameters + Send + Sync + 'static> ArtiTorLwdBackend<P> {
    /// A backend for `endpoint` (`fallback_lightwalletd.grpc_url`: an `http://`
    /// or `https://` URL with a host). Nothing is contacted here.
    pub fn new(endpoint: &str, transport: Transport, params: P) -> Result<Self, ChainError> {
        let uri: Uri = endpoint.trim().parse().map_err(|e| {
            ChainError::Rpc(format!("fallback endpoint `{endpoint}` is not a URL: {e}"))
        })?;
        match uri.scheme_str() {
            Some("http") | Some("https") => {}
            other => {
                return Err(ChainError::Rpc(format!(
                    "fallback endpoint `{endpoint}` must be http:// or https://, not {}",
                    other.unwrap_or("a bare host")
                )));
            }
        }
        if uri.host().is_none_or(str::is_empty) {
            return Err(ChainError::Rpc(format!(
                "fallback endpoint `{endpoint}` has no host"
            )));
        }
        let tor_state = match transport {
            Transport::Direct => TorState::Disabled,
            Transport::Tor { .. } => TorState::NotStarted,
        };
        Ok(Self {
            config: Arc::new(EndpointConfig {
                endpoint: uri,
                transport,
                params,
                timeouts: LwdTimeouts::default(),
                tor_state: ArcSwap::from_pointee(tor_state),
            }),
            status: StatusCell::default(),
            conn: OnceLock::new(),
        })
    }

    /// Replace the default [`LwdTimeouts`].
    pub fn with_timeouts(mut self, timeouts: LwdTimeouts) -> Self {
        Arc::get_mut(&mut self.config)
            .expect("unique at construction")
            .timeouts = timeouts;
        self
    }

    pub fn transport(&self) -> &Transport {
        &self.config.transport
    }

    fn conn(&self) -> &ConnHandle {
        self.conn
            .get_or_init(|| ConnHandle::spawn(self.config.clone()))
    }

    async fn next_or_stall<T>(
        &self,
        stream: &mut tonic::Streaming<T>,
        method: &str,
        stalled: impl FnOnce() -> String,
    ) -> Result<Option<T>, ChainError> {
        match tokio::time::timeout(self.config.timeouts.stream_idle, stream.next()).await {
            Err(_elapsed) => Err(ChainError::Unreachable(stalled())),
            Ok(None) => Ok(None),
            Ok(Some(Err(s))) => Err(status_error(&self.config.endpoint, method, s)),
            Ok(Some(Ok(item))) => Ok(Some(item)),
        }
    }

    async fn call<T, F, Fut>(&self, f: F) -> Result<T, ChainError>
    where
        F: FnOnce(CompactTxStreamerClient<Channel>) -> Fut,
        Fut: std::future::Future<Output = Result<T, ChainError>>,
    {
        let (generation, client) = self.conn().client(&self.config.endpoint).await?;
        let result = f(client).await;
        if matches!(result, Err(ChainError::Unreachable(_))) {
            self.conn().redo(generation);
        }
        result
    }

    async fn latest_block(&self) -> Result<NodeBounds, ChainError> {
        self.call(|mut client| async move {
            let id = client
                .get_latest_block(ChainSpec {})
                .await
                .map_err(|s| status_error(&self.config.endpoint, "GetLatestBlock", s))?
                .into_inner();
            Ok(NodeBounds {
                tip_height: height_of(id.height, "GetLatestBlock")?,
                tip_hash: bytes32(&id.hash, "GetLatestBlock: hash")?,
                retained_from: BlockHeight::from_u32(0),
                estimated_height: None,
            })
        })
        .await
    }

    async fn tree_state(&self, height: BlockHeight) -> Result<ChainState, ChainError> {
        self.call(|mut client| async move {
            let state = client
                .get_tree_state(block_id(u32::from(height)))
                .await
                .map_err(|s| block_error(&self.config.endpoint, "GetTreeState", height, s))?
                .into_inner();
            expect_height(
                state.height,
                height,
                format_args!("GetTreeState({height}) at {}", self.config.endpoint),
            )?;
            state.to_chain_state().map_err(|e| {
                ChainError::Rpc(format!(
                    "GetTreeState({height}) at {} does not parse: {e}",
                    self.config.endpoint
                ))
            })
        })
        .await
    }

    async fn block_range(
        &self,
        range: Range<BlockHeight>,
    ) -> Result<Vec<CompactBlock>, ChainError> {
        if range.end <= range.start {
            return Ok(Vec::new());
        }
        let (start, end) = (u32::from(range.start), u32::from(range.end));
        let wanted = usize::try_from(end - start).unwrap_or(usize::MAX);
        self.call(|mut client| async move {
            let request = BlockRange {
                start: Some(block_id(start)),
                end: Some(block_id(end - 1)),
                pool_types: vec![],
            };
            let mut stream = client
                .get_block_range(request)
                .await
                .map_err(|s| status_error(&self.config.endpoint, "GetBlockRange", s))?
                .into_inner();
            let mut blocks: Vec<CompactBlock> = Vec::with_capacity(wanted);
            let ctx = format!("GetBlockRange({start}..{end}) at {}", self.config.endpoint);
            loop {
                let stalled = || {
                    format!(
                        "{ctx} stalled: no block for {:?} after {} of {wanted}",
                        self.config.timeouts.stream_idle,
                        blocks.len()
                    )
                };
                let Some(block) = self
                    .next_or_stall(&mut stream, "GetBlockRange", stalled)
                    .await?
                else {
                    break;
                };
                let expected = start + blocks.len() as u32;
                validate_block_step(&block, expected, blocks.last(), &ctx)?;
                blocks.push(block);
                if blocks.len() > wanted {
                    return Err(ChainError::Rpc(format!(
                        "{ctx} streamed more than {wanted} blocks"
                    )));
                }
            }
            if blocks.len() < wanted {
                return Err(ChainError::BlockUnavailable {
                    height: BlockHeight::from_u32(start + blocks.len() as u32),
                });
            }
            Ok(blocks)
        })
        .await
    }

    async fn get_subtree_roots(
        &self,
        pool: ShieldedPool,
        start_index: u32,
        max_entries: u32,
    ) -> Result<Vec<SubtreeRoot>, ChainError> {
        let protocol = match pool {
            ShieldedPool::Sapling => ShieldedProtocol::Sapling,
            ShieldedPool::Orchard => ShieldedProtocol::Orchard,
            ShieldedPool::Ironwood => ShieldedProtocol::Ironwood,
        };
        self.call(|mut client| async move {
            let request = GetSubtreeRootsArg {
                start_index,
                shielded_protocol: protocol as i32,
                max_entries,
            };
            let mut stream = client
                .get_subtree_roots(request)
                .await
                .map_err(|s| status_error(&self.config.endpoint, "GetSubtreeRoots", s))?
                .into_inner();
            let mut roots = Vec::new();
            loop {
                let stalled = || {
                    format!(
                        "GetSubtreeRoots({pool:?}, {start_index}) at {} stalled after {} roots",
                        self.config.endpoint,
                        roots.len()
                    )
                };
                let Some(root) = self
                    .next_or_stall(&mut stream, "GetSubtreeRoots", stalled)
                    .await?
                else {
                    break;
                };
                let index = start_index + roots.len() as u32;
                roots.push(SubtreeRoot {
                    pool,
                    index,
                    root: bytes32(&root.root_hash, "GetSubtreeRoots: hash")?,
                    end_height: height_of(root.completing_block_height, "GetSubtreeRoots")?,
                });
            }
            Ok(roots)
        })
        .await
    }

    async fn fetch_address_utxos(
        &self,
        addresses: Vec<String>,
        start: BlockHeight,
    ) -> Result<Vec<AddressUtxo>, ChainError> {
        if addresses.is_empty() {
            return Ok(Vec::new());
        }
        self.call(|mut client| async move {
            let reply = client
                .get_address_utxos(GetAddressUtxosArg {
                    addresses,
                    start_height: u64::from(u32::from(start)),
                    max_entries: 0,
                })
                .await
                .map_err(|s| status_error(&self.config.endpoint, "GetAddressUtxos", s))?
                .into_inner();
            reply
                .address_utxos
                .into_iter()
                .map(|u| {
                    let bad = |what: &str| {
                        ChainError::Rpc(format!(
                            "GetAddressUtxos at {}: {what}",
                            self.config.endpoint
                        ))
                    };
                    Ok(AddressUtxo {
                        txid: bytes32(
                            &u.txid,
                            format_args!("GetAddressUtxos at {}: txid", self.config.endpoint),
                        )?,
                        index: u32::try_from(u.index).map_err(|_| bad("negative output index"))?,
                        value_zat: u64::try_from(u.value_zat).map_err(|_| bad("negative value"))?,
                        height: height_of(u.height, "GetAddressUtxos")?,
                        address: u.address,
                        script_pubkey: u.script,
                    })
                })
                .collect()
        })
        .await
    }

    async fn fetch_raw_transaction(
        &self,
        txid: [u8; 32],
    ) -> Result<Option<(Vec<u8>, u64)>, ChainError> {
        self.call(|mut client| async move {
            match client
                .get_transaction(TxFilter {
                    block: None,
                    index: 0,
                    hash: txid.to_vec(),
                })
                .await
            {
                Ok(r) => {
                    let raw = r.into_inner();
                    Ok(Some((raw.data, raw.height)))
                }
                Err(s) if s.code() == Code::NotFound => Ok(None),
                Err(s) if s.code() == Code::Internal && zaino_tx_not_found(s.message()) => Ok(None),
                Err(s) => Err(status_error(&self.config.endpoint, "GetTransaction", s)),
            }
        })
        .await
    }

    async fn send_transaction(&self, raw: Vec<u8>) -> Result<(), ChainError> {
        self.call(|mut client| async move {
            let resp = client
                .send_transaction(RawTransaction {
                    data: raw,
                    height: 0,
                })
                .await
                .map_err(|s| match s.code() {
                    Code::Internal => match zaino_rejection(s.message()) {
                        Some(text) => ChainError::Rejected(text.to_string()),
                        None => status_error(&self.config.endpoint, "SendTransaction", s),
                    },
                    _ => status_error(&self.config.endpoint, "SendTransaction", s),
                })?
                .into_inner();
            if resp.error_code != 0 {
                return Err(ChainError::Rejected(format!(
                    "{} (code {})",
                    resp.error_message, resp.error_code
                )));
            }
            Ok(())
        })
        .await
    }
}

fn block_id(height: u32) -> BlockId {
    BlockId {
        height: u64::from(height),
        hash: vec![],
    }
}

impl<P: Parameters + Send + Sync + 'static> ChainBackend for ArtiTorLwdBackend<P> {
    fn source(&self) -> Source {
        Source::TorLwd
    }

    fn node_bounds(&self) -> BoxFuture<'_, Result<NodeBounds, ChainError>> {
        Box::pin(async move {
            let outcome = self.latest_block().await.map(|b| (b, false));
            self.status.record(outcome)
        })
    }

    fn status(&self) -> NodeStatus {
        self.status.get()
    }

    fn chain_state(&self, height: BlockHeight) -> BoxFuture<'_, Result<ChainState, ChainError>> {
        Box::pin(self.tree_state(height))
    }

    fn block_hash(&self, height: BlockHeight) -> BoxFuture<'_, Result<[u8; 32], ChainError>> {
        Box::pin(self.call(move |mut client| async move {
            let block = client
                .get_block(block_id(u32::from(height)))
                .await
                .map_err(|s| block_error(&self.config.endpoint, "GetBlock", height, s))?
                .into_inner();
            expect_height(
                block.height,
                height,
                format_args!("GetBlock({height}) at {}", self.config.endpoint),
            )?;
            bytes32(&block.hash, "GetBlock: hash")
        }))
    }

    fn compact_blocks(
        &self,
        range: Range<BlockHeight>,
    ) -> BoxFuture<'_, Result<Vec<CompactBlock>, ChainError>> {
        Box::pin(self.block_range(range))
    }

    fn send_raw_transaction(&self, raw: Vec<u8>) -> BoxFuture<'_, Result<(), ChainError>> {
        Box::pin(self.send_transaction(raw))
    }

    fn transaction_status(&self, txid: [u8; 32]) -> BoxFuture<'_, Result<TxStatus, ChainError>> {
        Box::pin(async move {
            Ok(match self.fetch_raw_transaction(txid).await? {
                None | Some((_, u64::MAX)) => TxStatus::Unknown,
                Some((_, 0)) => TxStatus::InMempool,
                Some((_, h)) => TxStatus::Mined(height_of(h, "GetTransaction")?),
            })
        })
    }

    fn subtree_roots(
        &self,
        pool: ShieldedPool,
        start_index: u32,
        max_entries: u32,
    ) -> BoxFuture<'_, Result<Vec<SubtreeRoot>, ChainError>> {
        Box::pin(self.get_subtree_roots(pool, start_index, max_entries))
    }
}

impl<P: Parameters + Send + Sync + 'static> FallbackBackend for ArtiTorLwdBackend<P> {
    fn endpoint(&self) -> String {
        self.config.endpoint.to_string()
    }

    fn transport(&self) -> &Transport {
        &self.config.transport
    }

    fn is_onion(&self) -> bool {
        is_onion(&self.config.endpoint)
    }

    fn tor_state(&self) -> TorState {
        self.config.tor_state()
    }

    fn address_utxos(
        &self,
        addresses: Vec<String>,
        start: BlockHeight,
    ) -> BoxFuture<'_, Result<Vec<AddressUtxo>, ChainError>> {
        Box::pin(self.fetch_address_utxos(addresses, start))
    }

    fn raw_transaction(
        &self,
        txid: [u8; 32],
    ) -> BoxFuture<'_, Result<Option<(Vec<u8>, u64)>, ChainError>> {
        Box::pin(self.fetch_raw_transaction(txid))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use transparent::address::TransparentAddress;
    use zcash_client_backend::data_api::chain::BlockCache as _;
    use zcash_client_backend::data_api::scanning::{ScanPriority, ScanRange};
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::BranchId;
    use zcash_protocol::local_consensus::LocalNetwork;

    use super::*;
    use crate::testing::{FakeLightwalletd, FakeNode, FakeSubtreeRoot, h, regtest_params};
    use crate::{BlockDb, Source, fill_cache};

    fn backend(lwd: &FakeLightwalletd) -> ArtiTorLwdBackend<LocalNetwork> {
        ArtiTorLwdBackend::new(lwd.url(), Transport::Direct, regtest_params()).unwrap()
    }

    fn scan_range(start: u32, end: u32) -> ScanRange {
        ScanRange::from_parts(h(start)..h(end), ScanPriority::Historic)
    }

    #[test]
    fn endpoint_urls_are_checked_up_front() {
        let p = regtest_params();
        for bad in ["", "127.0.0.1:9067", "ftp://x", "grpc://x:1", "https://"] {
            let err = ArtiTorLwdBackend::new(bad, Transport::Direct, p).unwrap_err();
            assert!(matches!(err, ChainError::Rpc(_)), "{bad}: {err}");
        }
        let be = ArtiTorLwdBackend::new("https://zec.rocks:443", Transport::Direct, p).unwrap();
        assert!(!be.is_onion());
        assert_eq!(be.tor_state(), TorState::Disabled);
        assert_eq!(be.source(), Source::TorLwd);
        assert!(!be.status().connected, "nothing contacted yet");
        let dir = tempfile::tempdir().unwrap();
        let be = ArtiTorLwdBackend::new(
            "http://abcdefghijklmnop.onion:9067",
            Transport::Tor {
                tor_dir: dir.path().join("tor_cache"),
            },
            p,
        )
        .unwrap();
        assert!(be.is_onion());
        assert_eq!(be.tor_state(), TorState::NotStarted);
        assert!(
            !dir.path().join("tor_cache").exists(),
            "the Tor directory is created on first use, not at construction"
        );
    }

    #[tokio::test]
    async fn streams_the_chain_into_the_cache_tagged_as_the_tor_source() {
        let node = FakeNode::start(regtest_params()).await;
        node.mine(5);
        let paid = node.mine_with_payments(&[(TransparentAddress::PublicKeyHash([0x42; 20]), 7)]);
        node.mine(14);
        let lwd = FakeLightwalletd::from_node(&node).await;
        let be = backend(&lwd);

        let bounds = be.node_bounds().await.unwrap();
        assert_eq!(bounds.tip_height, h(20));
        assert_eq!(bounds.tip_hash, node.tip().1);
        assert_eq!(bounds.retained_from, h(0));
        let st = be.status();
        assert!(st.connected && st.last_error.is_empty() && !st.pruned);
        assert_eq!(
            lwd.calls(),
            vec!["GetLightdInfo", "GetLatestBlock"],
            "the chain is checked once, on connect"
        );

        let cache = BlockDb::in_memory("regtest").unwrap();
        let n = fill_cache(&be, &cache, h(1)..h(21), 7).await.unwrap();
        assert_eq!(n, 20);
        let fetched = cache.read(&scan_range(1, 21)).await.unwrap();
        assert_eq!(fetched.len(), 20);
        let from_node = node.compact_chain();
        for b in &fetched {
            let expected = &from_node[b.height as usize];
            assert_eq!(b.hash, expected.hash);
            assert_eq!(b.prev_hash, expected.prev_hash);
            assert_eq!(b.chain_metadata, expected.chain_metadata);
            assert_eq!(b.vtx.len(), expected.vtx.len());
            for (ours, theirs) in b.vtx.iter().zip(&expected.vtx) {
                assert_eq!(ours.txid, theirs.txid);
                assert!(
                    ours.vin.is_empty() && ours.vout.is_empty(),
                    "no transparent data over the Tor route"
                );
            }
        }
        assert_eq!(fetched[(paid.height - 1) as usize].vtx.len(), 2);
        let ranges = lwd
            .calls()
            .iter()
            .filter(|c| c.as_str() == "GetBlockRange")
            .count();
        assert_eq!(ranges, 3, "20 blocks in batches of 7");
        assert_eq!(
            cache.evict_source_below(Source::TorLwd, h(100)).unwrap(),
            20,
            "every row carries the Tor source"
        );

        assert_eq!(
            be.block_hash(h(9)).await.unwrap(),
            node.block(9).unwrap().hash
        );
        let cs = be.chain_state(h(10)).await.unwrap();
        assert_eq!(cs.block_height(), h(10));
        assert_eq!(cs.block_hash().0, node.block(10).unwrap().hash);
        assert!(cs.final_orchard_tree().value().is_none());
        assert!(matches!(
            be.block_hash(h(21)).await,
            Err(ChainError::BlockUnavailable { height }) if height == h(21)
        ));
        assert!(matches!(
            be.chain_state(h(21)).await,
            Err(ChainError::BlockUnavailable { height }) if height == h(21)
        ));

        let err = be.compact_blocks(h(18)..h(25)).await.unwrap_err();
        assert!(
            matches!(err, ChainError::BlockUnavailable { height } if height == h(21)),
            "{err}"
        );
        assert!(be.compact_blocks(h(5)..h(5)).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_skipped_forked_or_overlong_stream_is_refused() {
        let node = FakeNode::start(regtest_params()).await;
        node.mine(12);
        let lwd = FakeLightwalletd::from_node(&node).await;
        let be = backend(&lwd);
        let cache = BlockDb::in_memory("regtest").unwrap();
        fill_cache(&be, &cache, h(1)..h(6), 100).await.unwrap();

        lwd.omit_block(7);
        let err = be.compact_blocks(h(6)..h(10)).await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rpc(m) if m.contains("height 8 where 7 was due")),
            "{err}"
        );

        let lwd = FakeLightwalletd::from_node(&node).await;
        lwd.fork_from(9);
        let be = backend(&lwd);
        let err = be.compact_blocks(h(6)..h(12)).await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rpc(m) if m.contains("block 9") && m.contains("does not link to block 8")),
            "{err}"
        );
        let lwd = FakeLightwalletd::from_node(&node).await;
        lwd.fork_from(6);
        let be = backend(&lwd);
        let err = fill_cache(&be, &cache, h(6)..h(9), 100).await.unwrap_err();
        assert!(
            matches!(
                &err,
                crate::FillError::Unlinked {
                    from: Source::TorLwd,
                    height: 6,
                    ..
                }
            ),
            "{err}"
        );
        assert_eq!(
            cache.len().unwrap(),
            5,
            "nothing of the forked batch was cached"
        );

        let mut blocks = node.compact_chain();
        blocks[3].hash.truncate(31);
        lwd.set_blocks(blocks);
        let err = be.compact_blocks(h(3)..h(4)).await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rpc(m) if m.contains("31 bytes")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_hung_stream_times_out_and_the_next_call_reconnects() {
        let node = FakeNode::start(regtest_params()).await;
        node.mine(10);
        let lwd = FakeLightwalletd::from_node(&node).await;
        let be = backend(&lwd).with_timeouts(LwdTimeouts {
            stream_idle: Duration::from_millis(200),
            ..LwdTimeouts::default()
        });
        be.node_bounds().await.unwrap();

        lwd.hang_after(Some(3));
        let started = std::time::Instant::now();
        let err = be.compact_blocks(h(1)..h(11)).await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Unreachable(m) if m.contains("stalled") && m.contains("after 3 of 10")),
            "{err}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));

        lwd.hang_after(None);
        let blocks = be.compact_blocks(h(1)..h(11)).await.unwrap();
        assert_eq!(blocks.len(), 10);
        assert_eq!(
            lwd.calls()
                .iter()
                .filter(|c| c.as_str() == "GetLightdInfo")
                .count(),
            2
        );
    }

    fn lightd_infos(lwd: &FakeLightwalletd) -> usize {
        lwd.calls()
            .iter()
            .filter(|c| c.as_str() == "GetLightdInfo")
            .count()
    }

    async fn eventually(what: &str, cond: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !cond() {
            assert!(std::time::Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn requests_during_a_reconnect_share_it_instead_of_queueing() {
        let node = FakeNode::start(regtest_params()).await;
        node.mine(10);
        let lwd = FakeLightwalletd::from_node(&node).await;
        let be = std::sync::Arc::new(backend(&lwd));
        be.node_bounds().await.unwrap();
        assert_eq!(lightd_infos(&lwd), 1);

        lwd.hold_tree_state(5);
        let slow = tokio::spawn({
            let be = be.clone();
            async move { be.chain_state(h(5)).await }
        });
        eventually("GetTreeState(5) held", || lwd.held_tree_states() == 1).await;

        lwd.hold_lightd_info();
        lwd.fail_tree_states(Some("backend gone".into()));
        let err = be.chain_state(h(6)).await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Unreachable(m) if m.contains("backend gone")),
            "{err}"
        );
        eventually("a reconnect in progress", || lwd.held_lightd_info() == 1).await;

        let bounds = tokio::spawn({
            let be = be.clone();
            async move { be.node_bounds().await }
        });
        let hash = tokio::spawn({
            let be = be.clone();
            async move { be.block_hash(h(3)).await }
        });

        lwd.release_tree_states();
        let err = tokio::time::timeout(Duration::from_secs(5), slow)
            .await
            .expect("a failure on the old channel does not wait for the reconnect")
            .unwrap()
            .unwrap_err();
        assert!(matches!(&err, ChainError::Unreachable(_)), "{err}");
        assert_eq!(
            lwd.held_lightd_info(),
            1,
            "the reconnect is still in progress"
        );
        assert!(!bounds.is_finished() && !hash.is_finished());

        lwd.fail_tree_states(None);
        lwd.release_lightd_info();
        let (bounds, hash) = tokio::time::timeout(Duration::from_secs(5), async {
            (bounds.await.unwrap(), hash.await.unwrap())
        })
        .await
        .expect("both requests are served once the reconnect completes");
        assert_eq!(bounds.unwrap().tip_height, h(10));
        assert_eq!(hash.unwrap(), node.block(3).unwrap().hash);
        assert_eq!(lightd_infos(&lwd), 2, "one reconnect served both requests");

        be.chain_state(h(7)).await.unwrap();
        assert_eq!(lightd_infos(&lwd), 2, "the late failure dropped nothing");
    }

    #[tokio::test]
    async fn waiters_share_one_failed_connect() {
        let lwd = FakeLightwalletd::start("main", vec![], vec![]).await;
        lwd.hold_lightd_info();
        let be = backend(&lwd);
        let release = async {
            eventually("GetLightdInfo held", || lwd.held_lightd_info() == 1).await;
            lwd.release_lightd_info();
        };
        let (a, b, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(be.node_bounds(), be.block_hash(h(1)), release)
        })
        .await
        .expect("the attempt resolves");
        for err in [a.unwrap_err(), b.unwrap_err()] {
            assert!(
                matches!(&err, ChainError::Rpc(m) if m.contains("serves chain \"main\"")),
                "{err}"
            );
        }
        assert_eq!(lightd_infos(&lwd), 1, "one attempt for both waiters");

        be.node_bounds().await.unwrap_err();
        assert_eq!(lightd_infos(&lwd), 2);
    }

    #[tokio::test]
    async fn subtree_roots_for_every_pool() {
        let node = FakeNode::start(regtest_params()).await;
        node.mine(3);
        let lwd = FakeLightwalletd::from_node(&node).await;
        let root = |i: u8| FakeSubtreeRoot {
            root: [i; 32],
            end_height: u32::from(i) * 1000,
            end_hash: node.block(1).unwrap().hash,
        };
        lwd.set_subtree_roots(ShieldedPool::Sapling, vec![root(1), root(2), root(3)]);
        lwd.set_subtree_roots(ShieldedPool::Orchard, vec![root(4)]);
        let be = backend(&lwd);

        let sapling = be.subtree_roots(ShieldedPool::Sapling, 0, 0).await.unwrap();
        assert_eq!(sapling.len(), 3);
        assert_eq!(sapling[2].index, 2);
        assert_eq!(sapling[2].root, [3; 32]);
        assert_eq!(sapling[2].end_height, h(3000));
        assert_eq!(sapling[2].pool, ShieldedPool::Sapling);
        let upstream = sapling[0].sapling().expect("a valid Sapling node");
        assert_eq!(upstream.subtree_end_height(), h(1000));
        assert!(sapling[0].orchard().is_none(), "pool is checked");

        let tail = be.subtree_roots(ShieldedPool::Sapling, 1, 1).await.unwrap();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].index, 1);
        assert_eq!(tail[0].root, [2; 32]);

        let orchard = be.subtree_roots(ShieldedPool::Orchard, 0, 0).await.unwrap();
        assert_eq!(orchard.len(), 1);
        assert!(orchard[0].orchard().is_some());
        assert!(
            be.subtree_roots(ShieldedPool::Ironwood, 0, 0)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn address_utxos_and_raw_transactions() {
        let node = FakeNode::start(regtest_params()).await;
        node.mine(3);
        let a = TransparentAddress::PublicKeyHash([0xa1; 20]);
        let b = TransparentAddress::PublicKeyHash([0xb2; 20]);
        let first = node.mine_with_payments(&[(a, 5_000), (b, 7_000)]);
        node.mine(2);
        let second = node.mine_with_payments(&[(a, 9_000)]);
        let lwd = FakeLightwalletd::from_node(&node).await;
        let be = backend(&lwd);
        let enc = |t: &TransparentAddress| {
            crate::compact::encode_transparent_address(
                zcash_protocol::consensus::NetworkType::Regtest,
                t,
            )
        };

        let mut utxos = be.address_utxos(vec![enc(&a)], h(0)).await.unwrap();
        utxos.sort_by_key(|u| u.height);
        assert_eq!(utxos.len(), 2, "{utxos:?}");
        assert_eq!(
            (utxos[0].height, utxos[0].value_zat),
            (h(first.height), 5_000)
        );
        assert_eq!(
            (utxos[1].height, utxos[1].value_zat),
            (h(second.height), 9_000)
        );
        assert!(utxos.iter().all(|u| u.address == enc(&a)));
        let later = be
            .address_utxos(vec![enc(&a), enc(&b)], h(second.height))
            .await
            .unwrap();
        assert_eq!(later.len(), 1);
        assert!(be.address_utxos(vec![], h(0)).await.unwrap().is_empty());

        let (raw, height) = be.raw_transaction(utxos[1].txid).await.unwrap().unwrap();
        assert_eq!(height, u64::from(second.height));
        let branch = BranchId::for_height(&regtest_params(), h(second.height));
        let tx = Transaction::read(&raw[..], branch).unwrap();
        assert_eq!(*tx.txid().as_ref(), utxos[1].txid);
        let out = &tx.transparent_bundle().unwrap().vout[utxos[1].index as usize];
        assert_eq!(out.value().into_u64(), 9_000);
        assert!(be.raw_transaction([0x77; 32]).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn wrong_chain_unreachable_and_broadcasts() {
        let lwd = FakeLightwalletd::start("main", vec![], vec![]).await;
        let be = backend(&lwd);
        let err = be.node_bounds().await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rpc(m) if m.contains("serves chain \"main\"")),
            "{err}"
        );
        assert!(!be.status().connected);
        assert!(be.status().last_error.contains("serves chain"));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let be = ArtiTorLwdBackend::new(&url, Transport::Direct, regtest_params()).unwrap();
        let err = be.node_bounds().await.unwrap_err();
        assert!(matches!(&err, ChainError::Unreachable(_)), "{err}");
        assert!(be.status().last_polled.is_some());

        let node = FakeNode::start(regtest_params()).await;
        node.mine(2);
        let lwd = FakeLightwalletd::from_node(&node).await;
        let be = backend(&lwd);
        let raw = node.block(2).unwrap().tx_raw[0].clone();
        be.send_raw_transaction(raw.clone()).await.unwrap();
        assert_eq!(lwd.broadcasts(), vec![raw.clone()]);
        lwd.set_reject_broadcasts(Some("tx-expired".into()));
        let err = be.send_raw_transaction(raw).await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rejected(m) if m.contains("tx-expired")),
            "{err}"
        );

        let mined = node.block(2).unwrap().txids[0];
        assert_eq!(
            be.transaction_status(mined).await.unwrap(),
            TxStatus::Mined(h(2))
        );
        assert_eq!(
            be.transaction_status([0x55; 32]).await.unwrap(),
            TxStatus::Unknown
        );
    }

    #[tokio::test]
    async fn zaino_internal_answers_map_like_lightwalletd_ones() {
        let node = FakeNode::start(regtest_params()).await;
        node.mine(2);
        let lwd = FakeLightwalletd::from_node(&node).await;
        lwd.set_zaino_errors(true);
        let be = backend(&lwd);

        assert!(be.raw_transaction([0x77; 32]).await.unwrap().is_none());
        assert_eq!(
            be.transaction_status([0x55; 32]).await.unwrap(),
            TxStatus::Unknown
        );
        let mined = node.block(2).unwrap().txids[0];
        assert_eq!(
            be.transaction_status(mined).await.unwrap(),
            TxStatus::Mined(h(2))
        );

        let raw = node.block(2).unwrap().tx_raw[0].clone();
        lwd.set_reject_broadcasts(Some("transaction was committed to the best chain".into()));
        let err = be.send_raw_transaction(raw.clone()).await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rejected(m) if m == "transaction was committed to the best chain"),
            "{err}"
        );

        lwd.set_reject_broadcasts(Some(
            "http error: error sending request for url (http://127.0.0.1:41232/)".into(),
        ));
        let err = be.send_raw_transaction(raw).await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rpc(m) if m.contains("validator unreachable: http error")),
            "{err}"
        );
        assert!(lwd.broadcasts().is_empty());
    }

    #[tokio::test]
    async fn tor_transport_needs_a_bootstrap_before_any_request() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        let be = ArtiTorLwdBackend::new(
            "http://abcdefghijklmnop.onion:9067",
            Transport::Tor {
                tor_dir: file.join("tor_cache"),
            },
            regtest_params(),
        )
        .unwrap();
        let err = be.node_bounds().await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Unreachable(m) if m.contains("cannot create")),
            "{err}"
        );
        assert!(matches!(be.tor_state(), TorState::Failed(m) if m.contains("cannot create")));
    }
}
