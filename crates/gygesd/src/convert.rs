//! Centralized conversions between `gyges_core` / `gyges_chain` domain types
//! and `gyges_proto::v1` wire messages.

use gyges_chain::{display_hash, parse_display_hash};
use gyges_core::db::tex::TexRow;
use gyges_core::tx::ProposalSummary;
use gyges_core::{Network, Pool, SigningMode, TexState};
use gyges_proto::v1::{self, ErrorReason, GygesError, TexQueueEntry};
use tonic::Status;

use crate::service::invalid;

/// Saturating `u64` -> `i64` for wire zatoshi amounts and fees.
pub(crate) fn zats_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Parse a 64-hex display-order txid for an RPC field.
pub(crate) fn parse_txid(s: &str, field: &str) -> Result<[u8; 32], Status> {
    parse_display_hash(s).map_err(|_| invalid(format!("{field} must be a 64-hex txid")))
}

/// `gyges_core::Network` → wire enum.
pub(crate) fn proto_network(network: Network) -> v1::Network {
    match network {
        Network::Mainnet => v1::Network::Mainnet,
        Network::Testnet => v1::Network::Testnet,
        Network::Regtest => v1::Network::Regtest,
    }
}

/// `gyges_core::SigningMode` → wire enum.
pub(crate) fn proto_signing_mode(mode: SigningMode) -> v1::SigningMode {
    match mode {
        SigningMode::LocalSeed => v1::SigningMode::LocalSeed,
        SigningMode::KeystoneQr => v1::SigningMode::KeystoneQr,
        SigningMode::WatchOnly => v1::SigningMode::WatchOnly,
        SigningMode::SignerOnly => v1::SigningMode::SignerOnly,
    }
}

/// `gyges_core::Pool` → wire enum.
pub(crate) fn proto_pool(pool: Pool) -> v1::Pool {
    match pool {
        Pool::Transparent => v1::Pool::Transparent,
        Pool::Sapling => v1::Pool::Sapling,
        Pool::Orchard => v1::Pool::Orchard,
        Pool::Ironwood => v1::Pool::Ironwood,
    }
}

pub(crate) fn proto_pools(pools: &[Pool]) -> Vec<i32> {
    pools.iter().map(|&p| proto_pool(p) as i32).collect()
}

/// Wire enum → `gyges_core::Pool`; `UNSPECIFIED` is `None`.
pub(crate) fn wire_pool(pool: i32) -> Result<Option<Pool>, Status> {
    match v1::Pool::try_from(pool) {
        Ok(v1::Pool::Unspecified) => Ok(None),
        Ok(v1::Pool::Transparent) => Ok(Some(Pool::Transparent)),
        Ok(v1::Pool::Sapling) => Ok(Some(Pool::Sapling)),
        Ok(v1::Pool::Orchard) => Ok(Some(Pool::Orchard)),
        Ok(v1::Pool::Ironwood) => Ok(Some(Pool::Ironwood)),
        Err(_) => Err(GygesError::new(
            ErrorReason::InvalidArgument,
            format!("unknown pool {pool}"),
        )
        .into_status()),
    }
}

/// Decode a repeated wire pool list, rejecting `POOL_UNSPECIFIED` and
/// deduplicating while preserving order.
pub(crate) fn parse_pool_list(raw: &[i32], unspecified_msg: &str) -> Result<Vec<Pool>, Status> {
    let mut pools = Vec::new();
    for &p in raw {
        let Some(pool) = wire_pool(p)? else {
            return Err(invalid(unspecified_msg));
        };
        if !pools.contains(&pool) {
            pools.push(pool);
        }
    }
    Ok(pools)
}

/// `ProposalSummary` → `gyges.v1.Proposal`.
pub(crate) fn proto_proposal(s: &ProposalSummary) -> v1::Proposal {
    v1::Proposal {
        steps: s
            .steps
            .iter()
            .enumerate()
            .map(|(i, step)| v1::ProposalStep {
                index: i as u32 + 1,
                inputs: step
                    .inputs
                    .iter()
                    .map(|inp| v1::ProposedInput {
                        pool: proto_pool(inp.pool) as i32,
                        count: inp.count,
                        value: zats_i64(inp.value),
                    })
                    .collect(),
                outputs: step
                    .outputs
                    .iter()
                    .map(|o| v1::ProposedOutput {
                        address: o.address.clone(),
                        pool: proto_pool(o.pool) as i32,
                        value: zats_i64(o.value),
                        is_change: o.is_change,
                        is_ephemeral: o.is_ephemeral,
                        has_memo: o.has_memo,
                    })
                    .collect(),
                fee: zats_i64(step.fee),
                transparent_only: step.transparent_only,
            })
            .collect(),
        total_debit: zats_i64(s.total_debit),
        total_fee: zats_i64(s.total_fee),
        anchor_height: s.anchor_height,
        expiry_height: s.expiry_height,
        min_confirmations: s.min_confirmations,
        upstream_proposal: s.upstream.clone(),
    }
}

pub(crate) fn proto_tex_state(s: TexState) -> v1::TexState {
    match s {
        TexState::Built => v1::TexState::Built,
        TexState::Step1Broadcast => v1::TexState::Step1Broadcast,
        TexState::Step2Broadcast => v1::TexState::Step2Broadcast,
        TexState::Step1Mined => v1::TexState::Step1Mined,
        TexState::Step2Mined => v1::TexState::Step2Mined,
        TexState::Step2Failed => v1::TexState::Step2Failed,
        TexState::Expired => v1::TexState::Expired,
        TexState::Failed => v1::TexState::Failed,
        TexState::Aborted => v1::TexState::Aborted,
    }
}

pub(crate) fn proto_tex_row(key_id: &str, row: &TexRow) -> TexQueueEntry {
    TexQueueEntry {
        step1_txid: display_hash(&row.step1_txid),
        step2_txid: display_hash(&row.step2_txid),
        state: proto_tex_state(row.state) as i32,
        created_at: row.created_at,
        last_attempt_at: row.last_attempt_at.unwrap_or(0),
        attempts: row.attempts,
        last_error: row.last_error.clone().unwrap_or_default(),
        recipient: row.recipient.clone(),
        amount: zats_i64(row.amount),
        expiry_height: row.expiry_height,
        key_id: key_id.to_string(),
    }
}
