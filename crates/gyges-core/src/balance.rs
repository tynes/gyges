//! Per-pool wallet balance summary (`GetBalance`, docs/interface.md API).

use zcash_client_backend::data_api::WalletRead as _;

use crate::Pool;
use crate::registry::Wallet;
use crate::tx::{TxError, confirmations_policy, internal};

/// One pool's balance (`PoolBalance` on the wire).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolBalance {
    pub pool: Pool,
    pub spendable: u64,
    /// Received but not yet spendable (below `min_confirmations`, unmined
    /// or awaiting a witness).
    pub pending: u64,
}

/// `GetBalance` (docs/interface.md API): per pool, at `min_confirmations`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BalanceSummary {
    pub pools: Vec<PoolBalance>,
    pub total_spendable: u64,
    pub total_pending: u64,
    pub min_confirmations: u32,
    /// The wallet's chain tip, 0 before the first scan.
    pub as_of_height: u32,
}

/// `get_wallet_summary` reduced to what `balance` prints.
pub fn balance(wallet: &Wallet, min_confirmations: u32) -> Result<BalanceSummary, TxError> {
    let min_confirmations = min_confirmations.max(1);
    let Some(summary) = wallet
        .get_wallet_summary(confirmations_policy(min_confirmations))
        .map_err(|e| internal("wallet summary", e))?
    else {
        return Ok(BalanceSummary {
            min_confirmations,
            ..Default::default()
        });
    };
    let mut pools: Vec<PoolBalance> = Pool::ALL
        .into_iter()
        .map(|pool| PoolBalance {
            pool,
            ..Default::default()
        })
        .collect();
    for account in summary.account_balances().values() {
        for p in &mut pools {
            let b = match p.pool {
                Pool::Orchard => account.orchard_balance(),
                Pool::Ironwood => account.ironwood_balance(),
                Pool::Sapling => account.sapling_balance(),
                Pool::Transparent => &account.unshielded_balance(),
            };
            p.spendable += b.spendable_value().into_u64();
            p.pending += b.value_pending_spendability().into_u64()
                + b.change_pending_confirmation().into_u64();
        }
    }
    Ok(BalanceSummary {
        total_spendable: pools.iter().map(|p| p.spendable).sum(),
        total_pending: pools.iter().map(|p| p.pending).sum(),
        pools,
        min_confirmations,
        as_of_height: u32::from(summary.chain_tip_height()),
    })
}
