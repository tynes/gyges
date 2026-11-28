//! Consensus network-upgrade compatibility checks shared by `rpc` and `testing`.

use std::collections::HashMap;

use serde::Deserialize;
use zcash_protocol::consensus::{NetworkType, NetworkUpgrade, Parameters};

use crate::ChainError;

/// One entry of `getblockchaininfo.upgrades`.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct UpgradeInfo {
    pub(crate) activationheight: u32,
}

/// Every network upgrade `zcash_protocol` knows, compared against the node's
/// `getblockchaininfo.upgrades`.
pub(crate) const UPGRADES: [NetworkUpgrade; 11] = [
    NetworkUpgrade::Overwinter,
    NetworkUpgrade::Sapling,
    NetworkUpgrade::Blossom,
    NetworkUpgrade::Heartwood,
    NetworkUpgrade::Canopy,
    NetworkUpgrade::Nu5,
    NetworkUpgrade::Nu6,
    NetworkUpgrade::Nu6_1,
    NetworkUpgrade::Nu6_2,
    NetworkUpgrade::Nu6_3,
    NetworkUpgrade::Nu7,
];

/// `getblockchaininfo.upgrades` key for an upgrade (8 lowercase hex digits).
pub(crate) fn branch_key(nu: NetworkUpgrade) -> String {
    format!("{:08x}", u32::from(nu.branch_id()))
}

/// Refuse a node whose activated upgrades disagree with `params`, returning a
/// non-empty warning string when the node is missing an upgrade scheduled above
/// its tip (e.g. a pre-v1.7.0 `zakurad` before NU7).
pub(crate) fn check_upgrades(
    params: &impl Parameters,
    url: &str,
    tip_blocks: u32,
    upgrades: &HashMap<String, UpgradeInfo>,
    network: &str,
) -> Result<String, ChainError> {
    let regtest_hint = |nu: NetworkUpgrade| {
        if params.network_type() != NetworkType::Regtest {
            String::new()
        } else if nu == NetworkUpgrade::Nu7 {
            " (set the same height as [regtest] nu7_activation_height in gygesd's \
             config.toml and as NU7 under [network.testnet_parameters.activation_heights] \
             in zakura.toml)"
                .into()
        } else {
            " (a regtest node needs it under \
             [network.testnet_parameters.activation_heights] in zakura.toml)"
                .into()
        }
    };
    let mut warning = String::new();
    for nu in UPGRADES {
        let expected = params.activation_height(nu).map(u32::from);
        let node = upgrades.get(&branch_key(nu)).map(|u| u.activationheight);
        let problem = match (expected, node) {
            (Some(e), Some(n)) if e != n => format!(
                "activates {nu:?} at height {n}, this daemon's {network} parameters expect {e}{}",
                regtest_hint(nu)
            ),
            (Some(e), None) if e <= tip_blocks => format!(
                "has not activated {nu:?}, which this daemon's {network} parameters expect at \
                 height {e}{}",
                regtest_hint(nu)
            ),
            (Some(e), None) => {
                if warning.is_empty() {
                    warning = format!(
                        "the node at {url} does not know {nu:?}, which activates at height {e} \
                         ({} blocks above its tip); a node release without it stops \
                         following the chain there, so upgrade zakurad before then{}",
                        e - tip_blocks,
                        if nu == NetworkUpgrade::Nu7 {
                            " (v1.7.0 or later follows NU7)"
                        } else {
                            ""
                        }
                    );
                }
                continue;
            }
            (None, Some(n)) if n <= tip_blocks => format!(
                "has activated {nu:?} at height {n}, which this daemon does not support{}",
                regtest_hint(nu)
            ),
            _ => continue,
        };
        return Err(ChainError::Rpc(format!("the node at {url} {problem}")));
    }
    Ok(warning)
}
