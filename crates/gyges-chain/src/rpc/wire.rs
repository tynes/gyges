//! JSON-RPC wire DTOs for `zakurad` (`zcashd`/Zebra dialect).

use std::collections::HashMap;

use serde::Deserialize;
use serde_json::Value;
use zcash_protocol::consensus::BlockHeight;

use crate::compact::TreeSizes;
use crate::upgrades::UpgradeInfo;
use crate::{ChainError, NodeBounds, parse_display_hash};

#[derive(Deserialize)]
pub(super) struct RpcResponse {
    #[serde(default)]
    pub(super) result: Option<Value>,
    #[serde(default)]
    pub(super) error: Option<RpcErrorObject>,
}

#[derive(Deserialize)]
pub(super) struct RpcErrorObject {
    pub(super) code: i64,
    pub(super) message: String,
}

/// `getblockchaininfo`, the fields Gyges reads (unknown ones are ignored).
#[derive(Clone, Debug, Deserialize)]
pub(super) struct BlockchainInfo {
    pub(super) chain: String,
    pub(super) blocks: u32,
    pub(super) bestblockhash: String,
    #[serde(default)]
    pub(super) pruned: bool,
    /// Present only when `pruned`.
    #[serde(default)]
    pub(super) pruneheight: Option<u32>,
    /// The node's estimate of the network's tip.
    #[serde(default)]
    pub(super) estimatedheight: Option<u32>,
    /// Network upgrades keyed by consensus branch id (eight hex digits),
    /// pending ones included.
    #[serde(default)]
    pub(super) upgrades: HashMap<String, UpgradeInfo>,
}

impl BlockchainInfo {
    /// Reduce to [`NodeBounds`] (docs/architecture.md Sync §1).
    pub(super) fn bounds(&self) -> Result<NodeBounds, ChainError> {
        Ok(NodeBounds {
            tip_height: BlockHeight::from_u32(self.blocks),
            tip_hash: parse_display_hash(&self.bestblockhash)?,
            retained_from: BlockHeight::from_u32(
                self.pruneheight.filter(|_| self.pruned).unwrap_or(0),
            ),
            estimated_height: self.estimatedheight.map(BlockHeight::from_u32),
        })
    }
}

/// `getblock(h, 1)`, the fields Gyges reads.
#[derive(Clone, Debug, Deserialize)]
pub(super) struct BlockObject {
    pub(super) hash: String,
    /// Txids in display order (verbosity 1).
    #[serde(default)]
    pub(super) tx: Vec<String>,
    #[serde(default)]
    pub(super) trees: Trees,
}

/// `getblock(h, 1).trees`; a pool is omitted while its tree is empty.
#[derive(Clone, Debug, Default, Deserialize)]
pub(super) struct Trees {
    #[serde(default)]
    pub(super) sapling: Option<TreeSize>,
    #[serde(default)]
    pub(super) orchard: Option<TreeSize>,
    #[serde(default)]
    pub(super) ironwood: Option<TreeSize>,
}

/// Zebra serialises a tree size as `{"size": N}`; accept a bare number too.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum TreeSize {
    Object { size: u64 },
    Bare(u64),
}

impl TreeSize {
    fn get(self) -> u64 {
        match self {
            TreeSize::Object { size } | TreeSize::Bare(size) => size,
        }
    }
}

impl Trees {
    /// As `ChainMetadata` carries them.
    pub(super) fn sizes(&self) -> Result<TreeSizes, ChainError> {
        let clamp = |t: Option<TreeSize>, pool: &str| -> Result<u32, ChainError> {
            let n = t.map_or(0, TreeSize::get);
            u32::try_from(n)
                .map_err(|_| ChainError::Rpc(format!("{pool} tree size {n} does not fit a u32")))
        };
        Ok(TreeSizes {
            sapling: clamp(self.sapling, "sapling")?,
            orchard: clamp(self.orchard, "orchard")?,
            ironwood: clamp(self.ironwood, "ironwood")?,
        })
    }
}

/// `getrawtransaction(txid, 1)`: `height` is -1 (or absent) in the mempool.
#[derive(Deserialize)]
pub(super) struct VerboseTx {
    #[serde(default)]
    pub(super) height: Option<i64>,
    pub(super) hex: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct TreeStateObject {
    pub(super) hash: String,
    pub(super) height: u32,
    #[serde(default)]
    pub(super) time: u32,
    #[serde(default)]
    pub(super) sapling: PoolTree,
    #[serde(default)]
    pub(super) orchard: PoolTree,
    #[serde(default)]
    pub(super) ironwood: PoolTree,
}

#[derive(Default, Deserialize)]
pub(super) struct PoolTree {
    #[serde(default)]
    pub(super) commitments: Commitments,
}

#[derive(Default, Deserialize)]
pub(super) struct Commitments {
    #[serde(default, rename = "finalState")]
    pub(super) final_state: Option<String>,
}

/// `z_getsubtreesbyindex`, as Zakura serialises it (docs/decisions.md §2.4).
#[derive(Deserialize)]
pub(super) struct SubtreesObject {
    #[serde(default)]
    pub(super) pool: String,
    #[serde(default)]
    pub(super) start_index: u32,
    #[serde(default)]
    pub(super) subtrees: Vec<SubtreeObject>,
}

#[derive(Deserialize)]
pub(super) struct SubtreeObject {
    pub(super) root: String,
    pub(super) end_height: u32,
}
