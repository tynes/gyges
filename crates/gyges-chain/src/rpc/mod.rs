//! `ZakuraRpcBackend`: [`ChainBackend`] and [`LocalNodeBackend`] over the
//! JSON-RPC of a local `zakurad` (docs/architecture.md Components §3.1 step 1,
//! docs/architecture.md Sync §1–2, docs/decisions.md Q-D1, Q-D2).

mod client;
mod wire;

use std::fmt;
use std::ops::Range;
use std::path::PathBuf;

use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use serde::de::DeserializeOwned;
use serde_json::json;
use zcash_client_backend::data_api::chain::ChainState;
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service::TreeState;
use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters};

use client::{RpcClient, RpcFailure};
use wire::{BlockObject, BlockchainInfo, Commitments, SubtreesObject, TreeStateObject, VerboseTx};

use crate::compact;
use crate::upgrades;
use crate::{
    BoxFuture, ChainBackend, ChainError, LocalNodeBackend, NodeBounds, NodeStatus, Source,
    StatusCell, SubtreeRoot, TxStatus, chain_name, check_chain_name, display_hash, expect_height,
    height_of, hex32, parse_display_hash, pool_name, validate_block_batch,
};

/// Concurrent `getblock` pairs in flight inside one [`ChainBackend::compact_blocks`] call.
const DEFAULT_CONCURRENCY: usize = 8;

/// JSON-RPC error code zcashd and Zebra use for "no such block".
const RPC_INVALID_PARAMETER: i64 = -8;
/// JSON-RPC error code for "no such mempool or main chain transaction".
const RPC_INVALID_ADDRESS_OR_KEY: i64 = -5;

/// The node backend. Cheap to share behind an `Arc`.
pub struct ZakuraRpcBackend<P> {
    rpc: RpcClient,
    params: P,
    status: StatusCell,
    concurrency: usize,
}

impl<P> fmt::Debug for ZakuraRpcBackend<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZakuraRpcBackend")
            .field("url", &self.rpc.url())
            .field("cookie_path", &self.rpc.cookie_path())
            .finish()
    }
}

impl<P: Parameters + Send + Sync + 'static> ZakuraRpcBackend<P> {
    /// A backend for the node at `url` (`config.zakura_rpc.url`), presenting
    /// the cookie at `cookie_path` when given (`None` for an unauthenticated
    /// listener). Nothing is contacted here; the daemon must start with the
    /// node down.
    pub fn new(
        url: impl Into<String>,
        cookie_path: Option<PathBuf>,
        params: P,
    ) -> Result<Self, ChainError> {
        Ok(Self {
            rpc: RpcClient::new(url.into(), cookie_path)?,
            params,
            status: StatusCell::default(),
            concurrency: DEFAULT_CONCURRENCY,
        })
    }

    /// Bound the concurrent `getblock` fetches (default `DEFAULT_CONCURRENCY`).
    pub fn with_concurrency(mut self, n: usize) -> Self {
        self.concurrency = n.max(1);
        self
    }

    async fn get_blockchain_info(&self) -> Result<BlockchainInfo, ChainError> {
        let info: BlockchainInfo = self
            .rpc
            .call("getblockchaininfo", vec![])
            .await
            .map_err(|e| self.rpc.chain_error("getblockchaininfo", e))?;
        let network = check_chain_name(
            &self.params,
            &info.chain,
            format_args!("the node at {}", self.rpc.url()),
        )?;
        let warning = upgrades::check_upgrades(
            &self.params,
            self.rpc.url(),
            info.blocks,
            &info.upgrades,
            network,
        )?;
        if self.status.set_warning(warning.clone()) {
            if warning.is_empty() {
                tracing::info!(url = %self.rpc.url(), "the node now knows every scheduled network upgrade");
            } else {
                tracing::warn!(url = %self.rpc.url(), "{warning}");
            }
        }
        Ok(info)
    }

    async fn raw_tx_verbose(&self, txid: [u8; 32]) -> Result<Option<VerboseTx>, ChainError> {
        let params = vec![json!(display_hash(&txid)), json!(1)];
        match self.rpc.call("getrawtransaction", params).await {
            Ok(v) => Ok(Some(v)),
            Err(RpcFailure::Json {
                code: RPC_INVALID_ADDRESS_OR_KEY,
                ..
            }) => Ok(None),
            Err(other) => Err(self.rpc.chain_error("getrawtransaction", other)),
        }
    }

    async fn getblock<T: DeserializeOwned>(
        &self,
        height: BlockHeight,
        verbosity: u8,
    ) -> Result<T, ChainError> {
        self.rpc
            .call(
                "getblock",
                vec![json!(u32::from(height).to_string()), json!(verbosity)],
            )
            .await
            .map_err(|e| match e {
                RpcFailure::Json {
                    code: RPC_INVALID_PARAMETER,
                    ..
                } => ChainError::BlockUnavailable { height },
                other => self.rpc.chain_error("getblock", other),
            })
    }

    async fn get_tree_state(&self, height: BlockHeight) -> Result<ChainState, ChainError> {
        let obj: TreeStateObject = match self
            .rpc
            .call("z_gettreestate", vec![json!(u32::from(height).to_string())])
            .await
        {
            Ok(obj) => obj,
            Err(RpcFailure::Json {
                code: RPC_INVALID_PARAMETER,
                message,
            }) => {
                let retained_from = match self.node_bounds().await {
                    Ok(b) if height < b.retained_from => b.retained_from,
                    _ => {
                        return Err(ChainError::Rpc(format!(
                            "z_gettreestate({height}): {message}"
                        )));
                    }
                };
                return Err(ChainError::TreeStateUnavailable {
                    height,
                    retained_from,
                });
            }
            Err(other) => return Err(self.rpc.chain_error("z_gettreestate", other)),
        };
        expect_height(
            u64::from(obj.height),
            height,
            format_args!("z_gettreestate({height})"),
        )?;
        let tree = |pool: &str, nu: NetworkUpgrade, c: Commitments| -> String {
            c.final_state.unwrap_or_else(|| {
                if self.params.is_nu_active(nu, height) {
                    tracing::warn!(
                        %height,
                        pool,
                        "z_gettreestate omitted the frontier of an active pool; assuming an empty tree"
                    );
                }
                String::new()
            })
        };
        let state = TreeState {
            network: chain_name(self.params.network_type()).into(),
            height: u64::from(obj.height),
            hash: obj.hash,
            time: obj.time,
            sapling_tree: tree("sapling", NetworkUpgrade::Sapling, obj.sapling.commitments),
            orchard_tree: tree("orchard", NetworkUpgrade::Nu5, obj.orchard.commitments),
            ironwood_tree: tree("ironwood", NetworkUpgrade::Nu6_3, obj.ironwood.commitments),
        };
        state
            .to_chain_state()
            .map_err(|e| ChainError::Rpc(format!("z_gettreestate({height}) does not parse: {e}")))
    }

    async fn compact_block(&self, height: BlockHeight) -> Result<CompactBlock, ChainError> {
        let raw = async {
            let hex_str: String = self.getblock(height, 0).await?;
            hex::decode(hex_str.trim())
                .map_err(|e| ChainError::Rpc(format!("getblock({height}, 0) is not hex: {e}")))
        };
        let (raw, obj) = tokio::try_join!(raw, self.getblock::<BlockObject>(height, 1))?;
        let sizes = obj.trees.sizes()?;
        let block = compact::from_raw(&self.params, height, &raw, Some(sizes))
            .map_err(|e| ChainError::Rpc(e.to_string()))?;
        if !obj.hash.eq_ignore_ascii_case(&display_hash(&block.hash)) {
            return Err(ChainError::Rpc(format!(
                "getblock({height}) answered two different blocks ({} and {}): chain moved during the fetch",
                display_hash(&block.hash),
                obj.hash
            )));
        }
        if !obj.tx.is_empty() {
            let ours: Vec<String> = block.vtx.iter().map(|t| display_hash(&t.txid)).collect();
            let theirs: Vec<String> = obj.tx.iter().map(|t| t.to_ascii_lowercase()).collect();
            if ours != theirs {
                return Err(ChainError::Rpc(format!(
                    "block {height}: parsed txids differ from the node's (parsed {}, node {})",
                    ours.len(),
                    theirs.len()
                )));
            }
        }
        Ok(block)
    }
}

impl<P: Parameters + Send + Sync + 'static> ChainBackend for ZakuraRpcBackend<P> {
    fn source(&self) -> Source {
        Source::Node
    }

    fn node_bounds(&self) -> BoxFuture<'_, Result<NodeBounds, ChainError>> {
        Box::pin(async move {
            let outcome = self
                .get_blockchain_info()
                .await
                .and_then(|info| info.bounds().map(|b| (b, info.pruned)));
            self.status.record(outcome)
        })
    }

    fn status(&self) -> NodeStatus {
        self.status.get()
    }

    fn chain_state(&self, height: BlockHeight) -> BoxFuture<'_, Result<ChainState, ChainError>> {
        Box::pin(self.get_tree_state(height))
    }

    fn block_hash(&self, height: BlockHeight) -> BoxFuture<'_, Result<[u8; 32], ChainError>> {
        Box::pin(async move {
            let hash: String = self
                .rpc
                .call("getblockhash", vec![json!(u32::from(height))])
                .await
                .map_err(|e| match e {
                    RpcFailure::Json { .. } => ChainError::BlockUnavailable { height },
                    other => self.rpc.chain_error("getblockhash", other),
                })?;
            parse_display_hash(&hash)
        })
    }

    fn send_raw_transaction(&self, raw: Vec<u8>) -> BoxFuture<'_, Result<(), ChainError>> {
        Box::pin(async move {
            let txid: String = self
                .rpc
                .call("sendrawtransaction", vec![json!(hex::encode(raw))])
                .await
                .map_err(|e| match e {
                    RpcFailure::Json { code, message } => {
                        ChainError::Rejected(format!("{message} (code {code})"))
                    }
                    other => self.rpc.chain_error("sendrawtransaction", other),
                })?;
            parse_display_hash(&txid).map(drop)
        })
    }

    fn transaction_status(&self, txid: [u8; 32]) -> BoxFuture<'_, Result<TxStatus, ChainError>> {
        Box::pin(async move {
            let Some(v) = self.raw_tx_verbose(txid).await? else {
                return Ok(TxStatus::Unknown);
            };
            Ok(match v.height {
                Some(h) if h >= 0 => TxStatus::Mined(height_of(h as u64, "getrawtransaction")?),
                _ => TxStatus::InMempool,
            })
        })
    }

    fn compact_blocks(
        &self,
        range: Range<BlockHeight>,
    ) -> BoxFuture<'_, Result<Vec<CompactBlock>, ChainError>> {
        Box::pin(async move {
            let heights = u32::from(range.start)..u32::from(range.end);
            let blocks: Vec<CompactBlock> = stream::iter(heights.map(BlockHeight::from_u32))
                .map(|h| self.compact_block(h))
                .buffered(self.concurrency)
                .try_collect()
                .await?;
            validate_block_batch(
                range.clone(),
                &blocks,
                format_args!(
                    "getblock({}..{}) at {}",
                    u32::from(range.start),
                    u32::from(range.end),
                    self.rpc.url()
                ),
            )?;
            Ok(blocks)
        })
    }

    fn subtree_roots(
        &self,
        pool: ShieldedPool,
        start_index: u32,
        max_entries: u32,
    ) -> BoxFuture<'_, Result<Vec<SubtreeRoot>, ChainError>> {
        Box::pin(async move {
            let name = pool_name(pool);
            let mut params = vec![json!(name), json!(start_index)];
            if max_entries > 0 {
                params.push(json!(max_entries));
            }
            let obj: SubtreesObject = self
                .rpc
                .call("z_getsubtreesbyindex", params)
                .await
                .map_err(|e| self.rpc.chain_error("z_getsubtreesbyindex", e))?;
            if !obj.pool.is_empty() && obj.pool != name {
                return Err(ChainError::Rpc(format!(
                    "z_getsubtreesbyindex({name}) answered for pool {}",
                    obj.pool
                )));
            }
            if !obj.subtrees.is_empty() && obj.start_index != start_index {
                return Err(ChainError::Rpc(format!(
                    "z_getsubtreesbyindex({name}, {start_index}) answered from index {}",
                    obj.start_index
                )));
            }
            obj.subtrees
                .into_iter()
                .enumerate()
                .map(|(i, st)| {
                    let root = hex32(&st.root, "z_getsubtreesbyindex: root")?;
                    Ok(SubtreeRoot {
                        pool,
                        index: start_index + i as u32,
                        root,
                        end_height: BlockHeight::from_u32(st.end_height),
                    })
                })
                .collect()
        })
    }
}

impl<P: Parameters + Send + Sync + 'static> LocalNodeBackend for ZakuraRpcBackend<P> {
    fn mempool_txids(&self) -> BoxFuture<'_, Result<Vec<[u8; 32]>, ChainError>> {
        Box::pin(async move {
            let txids: Vec<String> = self
                .rpc
                .call("getrawmempool", vec![])
                .await
                .map_err(|e| self.rpc.chain_error("getrawmempool", e))?;
            txids
                .iter()
                .map(|t| parse_display_hash(t))
                .collect::<Result<_, _>>()
        })
    }

    fn fetch_transaction(
        &self,
        txid: [u8; 32],
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, ChainError>> {
        Box::pin(async move {
            let Some(v) = self.raw_tx_verbose(txid).await? else {
                return Ok(None);
            };
            let hex = v
                .hex
                .ok_or_else(|| ChainError::Rpc("getrawtransaction: no hex".into()))?;
            hex::decode(hex)
                .map(Some)
                .map_err(|e| ChainError::Rpc(format!("getrawtransaction: bad hex: {e}")))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compact::TreeSizes;
    use crate::testing::{FakeNode, h, regtest_params, regtest_params_with_nu7};
    use crate::upgrades::branch_key;
    use transparent::address::TransparentAddress;
    use wire::Trees;

    fn backend(node: &FakeNode) -> ZakuraRpcBackend<zcash_protocol::local_consensus::LocalNetwork> {
        ZakuraRpcBackend::new(node.url(), None, regtest_params()).unwrap()
    }

    #[test]
    fn blockchain_info_reduces_to_bounds() {
        let info: BlockchainInfo = serde_json::from_value(json!({
            "chain": "test", "blocks": 120, "headers": 120,
            "bestblockhash": "00".repeat(31) + "ab", "pruned": true, "pruneheight": 100,
            "estimatedheight": 120, "valuePools": [],
            "upgrades": { "c2d6d0b4": { "name": "NU5", "activationheight": 1, "status": "active" } }
        }))
        .unwrap();
        assert_eq!(info.upgrades["c2d6d0b4"].activationheight, 1);
        assert_eq!(branch_key(NetworkUpgrade::Nu5), "c2d6d0b4");
        let b = info.bounds().unwrap();
        assert_eq!(b.tip_height, h(120));
        assert_eq!(b.retained_from, h(100));
        assert_eq!(b.tip_hash[0], 0xab, "display order is reversed");
        assert_eq!(b.estimated_height, Some(h(120)));
        assert_eq!(b.blocks_behind(), 0);

        let info: BlockchainInfo = serde_json::from_value(json!({
            "chain": "main", "blocks": 5, "bestblockhash": "00".repeat(32), "pruned": false
        }))
        .unwrap();
        assert_eq!(info.bounds().unwrap().retained_from, h(0));
        assert_eq!(info.bounds().unwrap().estimated_height, None);
    }

    #[test]
    fn trees_accept_both_shapes_and_omissions() {
        let t: Trees =
            serde_json::from_value(json!({"sapling": {"size": 7}, "orchard": 9})).unwrap();
        let s = t.sizes().unwrap();
        assert_eq!((s.sapling, s.orchard, s.ironwood), (7, 9, 0));
        let t: Trees = serde_json::from_value(json!({})).unwrap();
        assert_eq!(t.sizes().unwrap(), TreeSizes::default());
        let t: Trees = serde_json::from_value(json!({"sapling": {"size": u64::MAX}})).unwrap();
        assert!(t.sizes().is_err());
    }

    #[tokio::test]
    async fn bounds_status_hashes_and_tree_state_against_the_fake_node() {
        let node = FakeNode::start(regtest_params()).await;
        node.mine(10);
        let be = backend(&node);
        assert!(!be.status().connected, "nothing polled yet");

        let bounds = be.node_bounds().await.unwrap();
        assert_eq!(bounds.tip_height, h(10));
        assert_eq!(bounds.retained_from, h(0));
        assert_eq!(bounds.tip_hash, node.tip().1);
        let st = be.status();
        assert!(st.connected && !st.pruned && st.last_error.is_empty());
        assert_eq!(st.bounds.as_ref().unwrap(), &bounds);

        assert_eq!(
            be.block_hash(h(4)).await.unwrap(),
            node.block(4).unwrap().hash
        );
        assert!(matches!(
            be.block_hash(h(11)).await,
            Err(ChainError::BlockUnavailable { .. })
        ));

        let cs = be.chain_state(h(10)).await.unwrap();
        assert_eq!(cs.block_height(), h(10));
        assert_eq!(cs.block_hash().0, node.tip().1);
        assert!(cs.final_sapling_tree().value().is_none());
        assert!(cs.final_orchard_tree().value().is_none());

        node.set_prune_height(Some(5));
        let err = be.chain_state(h(3)).await.unwrap_err();
        assert!(
            matches!(
                err,
                ChainError::TreeStateUnavailable { height, retained_from }
                    if height == h(3) && retained_from == h(5)
            ),
            "{err}"
        );
        assert!(be.status().pruned);
        assert_eq!(be.status().bounds.unwrap().retained_from, h(5));
        be.chain_state(h(5)).await.unwrap();
    }

    #[tokio::test]
    async fn compact_blocks_link_carry_transparent_outputs_and_respect_pruning() {
        let node = FakeNode::start(regtest_params()).await;
        node.mine(3);
        let addr = TransparentAddress::PublicKeyHash([0x42; 20]);
        let paid = node.mine_with_payments(&[(addr, 50_000)]);
        node.mine(2);
        node.set_tree_sizes(Some(TreeSizes {
            sapling: 11,
            orchard: 22,
            ironwood: 0,
        }));
        let be = backend(&node).with_concurrency(3);

        let blocks = be.compact_blocks(h(1)..h(7)).await.unwrap();
        assert_eq!(blocks.len(), 6);
        for (i, b) in blocks.iter().enumerate() {
            assert_eq!(b.height, i as u64 + 1);
            assert_eq!(
                b.chain_metadata
                    .as_ref()
                    .unwrap()
                    .orchard_commitment_tree_size,
                22
            );
        }
        for pair in blocks.windows(2) {
            assert_eq!(pair[1].prev_hash, pair[0].hash);
        }
        let outs = compact::transparent_outputs(&blocks[(paid.height - 1) as usize]);
        assert!(
            outs.iter().any(|o| o.address == Some(addr)
                && o.value_zat == 50_000
                && o.txid == paid.txids[1])
        );

        let calls = node.calls();
        assert_eq!(
            calls.iter().filter(|c| c.as_str() == "getblock").count(),
            12
        );

        assert!(be.compact_blocks(h(3)..h(3)).await.unwrap().is_empty());
        assert!(matches!(
            be.compact_blocks(h(6)..h(8)).await,
            Err(ChainError::BlockUnavailable { height }) if height == h(7)
        ));

        node.set_prune_height(Some(4));
        assert!(matches!(
            be.compact_blocks(h(2)..h(5)).await,
            Err(ChainError::BlockUnavailable { height }) if height == h(2) || height == h(3)
        ));
        be.compact_blocks(h(4)..h(7)).await.unwrap();
    }

    #[tokio::test]
    async fn subtree_roots_come_from_z_getsubtreesbyindex() {
        let node = FakeNode::start(regtest_params()).await;
        node.mine(1);
        node.set_subtree_roots(
            ShieldedPool::Sapling,
            vec![([1; 32], 100), ([2; 32], 200), ([3; 32], 300)],
        );
        node.set_subtree_roots(ShieldedPool::Ironwood, vec![([9; 32], 900)]);
        let be = backend(&node);

        let all = be.subtree_roots(ShieldedPool::Sapling, 0, 0).await.unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[1].index, 1);
        assert_eq!(all[1].root, [2; 32]);
        assert_eq!(all[1].end_height, h(200));
        assert!(all[1].sapling().is_some());

        let some = be.subtree_roots(ShieldedPool::Sapling, 1, 1).await.unwrap();
        assert_eq!(some.len(), 1);
        assert_eq!(some[0].index, 1);
        let ironwood = be
            .subtree_roots(ShieldedPool::Ironwood, 0, 0)
            .await
            .unwrap();
        assert_eq!(ironwood[0].root, [9; 32]);
        assert!(
            ironwood[0].orchard().is_some(),
            "Ironwood uses Orchard's hash"
        );
        assert!(
            be.subtree_roots(ShieldedPool::Orchard, 0, 0)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            be.subtree_roots(ShieldedPool::Sapling, 7, 0)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            node.calls()
                .iter()
                .filter(|c| c.as_str() == "z_getsubtreesbyindex")
                .count(),
            5
        );
    }

    #[tokio::test]
    async fn cookie_auth_is_read_per_request_and_failures_are_explained() {
        let node = FakeNode::start(regtest_params()).await;
        node.mine(1);
        let dir = tempfile::tempdir().unwrap();
        let cookie = dir.path().join(".cookie");

        node.set_cookie(Some("s3cret".into()));
        let be = ZakuraRpcBackend::new(node.url(), Some(cookie.clone()), regtest_params()).unwrap();
        let err = be.node_bounds().await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Unreachable(m) if m.contains("rejected the credentials") && m.contains("cannot read cookie")),
            "{err}"
        );
        assert!(!be.status().connected);
        assert!(be.status().last_error.contains("credentials"));

        node.write_cookie_file(&cookie);
        be.node_bounds().await.unwrap();
        assert!(be.status().connected);

        node.set_cookie(Some("rotated".into()));
        let err = be.node_bounds().await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Unreachable(m) if m.contains("presented but rejected")),
            "{err}"
        );
        node.write_cookie_file(&cookie);
        be.node_bounds().await.unwrap();

        let be = ZakuraRpcBackend::new(node.url(), None, regtest_params()).unwrap();
        let err = be.node_bounds().await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Unreachable(m) if m.contains("no cookie configured")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn unreachable_and_wrong_chain_are_reported() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let be = ZakuraRpcBackend::new(url, None, regtest_params()).unwrap();
        let err = be.node_bounds().await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Unreachable(m) if m.contains("getblockchaininfo")),
            "{err}"
        );
        let st = be.status();
        assert!(!st.connected && st.bounds.is_none() && st.last_polled.is_some());

        let node = FakeNode::start(regtest_params()).await;
        let be = ZakuraRpcBackend::new(node.url(), None, zcash_protocol::consensus::MAIN_NETWORK)
            .unwrap();
        let err = be.node_bounds().await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rpc(m) if m.contains("serves chain \"test\"")),
            "{err}"
        );

        let be = ZakuraRpcBackend::new(node.url(), None, zcash_protocol::consensus::TEST_NETWORK)
            .unwrap();
        let err = be.node_bounds().await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rpc(m) if m.contains("activates Overwinter at height 1")
                && m.contains("testnet parameters expect")),
            "{err}"
        );

        let canopy_only = zcash_protocol::local_consensus::LocalNetwork {
            nu5: None,
            nu6: None,
            nu6_1: None,
            nu6_2: None,
            nu6_3: None,
            ..regtest_params()
        };
        let node = FakeNode::start(canopy_only).await;
        let be = backend(&node);
        assert!(be.node_bounds().await.is_ok(), "nothing active yet");
        node.mine(1);
        let err = be.node_bounds().await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rpc(m) if m.contains("has not activated Nu5")
                && m.contains("activation_heights")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_node_that_does_not_know_a_pending_nu7_is_a_warning_then_an_error() {
        let node = FakeNode::start(regtest_params()).await;
        node.mine(10);
        let be = ZakuraRpcBackend::new(node.url(), None, regtest_params_with_nu7(20)).unwrap();
        be.node_bounds().await.unwrap();
        let st = be.status();
        assert!(st.connected && st.last_error.is_empty(), "{st:?}");
        assert!(
            st.warning.contains("does not know Nu7")
                && st.warning.contains("height 20")
                && st.warning.contains("10 blocks above its tip")
                && st.warning.contains("v1.7.0"),
            "{st:?}"
        );
        node.mine(10);
        let err = be.node_bounds().await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rpc(m) if m.contains("has not activated Nu7")
                && m.contains("nu7_activation_height")),
            "{err}"
        );

        let node = FakeNode::start(regtest_params_with_nu7(20)).await;
        node.mine(10);
        let be = ZakuraRpcBackend::new(node.url(), None, regtest_params_with_nu7(20)).unwrap();
        be.node_bounds().await.unwrap();
        assert_eq!(be.status().warning, "");
        node.mine(15);
        be.node_bounds().await.unwrap();
        assert_eq!(be.status().warning, "");

        let be = backend(&node);
        let err = be.node_bounds().await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rpc(m) if m.contains("has activated Nu7 at height 20")
                && m.contains("[regtest] nu7_activation_height")),
            "{err}"
        );
        let be = ZakuraRpcBackend::new(node.url(), None, regtest_params_with_nu7(30)).unwrap();
        let err = be.node_bounds().await.unwrap_err();
        assert!(
            matches!(&err, ChainError::Rpc(m) if m.contains("activates Nu7 at height 20")
                && m.contains("expect 30")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn compact_blocks_and_tree_states_across_nu7() {
        use zcash_protocol::consensus::BranchId;
        let params = regtest_params_with_nu7(6);
        let node = FakeNode::start(params).await;
        node.mine(10);
        let be = ZakuraRpcBackend::new(node.url(), None, params).unwrap();
        be.node_bounds().await.unwrap();
        for height in 1..=10 {
            let block = be.compact_block(h(height)).await.unwrap();
            assert_eq!(block.height, u64::from(height));
            let want = if height >= 6 {
                BranchId::Nu7
            } else {
                BranchId::Nu6_3
            };
            for raw in node.block(height).unwrap().tx_raw {
                let tx = zcash_primitives::transaction::Transaction::read(&raw[..], want).unwrap();
                assert_eq!(tx.consensus_branch_id(), want, "block {height}");
            }
            be.chain_state(h(height)).await.unwrap();
        }
    }
}
