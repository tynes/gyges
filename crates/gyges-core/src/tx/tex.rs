//! ZIP 320 two-step TEX transaction building and step-2 recovery.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;

use transparent::bundle::OutPoint;
use zcash_client_backend::data_api::wallet::{SpendingKeys, create_proposed_transactions};
use zcash_client_backend::data_api::{InputSource as _, WalletRead as _, WalletWrite as _};
use zcash_client_backend::fees::{StandardFeeRule, TransactionBalance};
use zcash_client_backend::proposal::Proposal;
use zcash_client_backend::wallet::{OvkPolicy, WalletTransparentOutput};
use zcash_client_sqlite::AccountUuid;
use zcash_keys::address::Address;
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters as _};
use zcash_protocol::value::Zatoshis;
use zcash_protocol::{PoolType, TxId};

use super::propose::{default_expiry, single_payment, wallet_api_error};
use super::prove::Provers;
use super::{
    SendProposal, TxError, confirmations_policy, internal, parse_recipient, stored_transaction,
};
use crate::network::ConsensusParams;
use crate::registry::Wallet;

/// Whether a proposal is the two-step shape a `tex1` recipient produces.
pub fn is_two_step<N>(proposal: &Proposal<StandardFeeRule, N>) -> bool {
    proposal.steps().len() == 2
}

/// Both transactions of a ZIP 320 transfer, signed, as the queue stores them.
#[derive(Clone, Debug)]
pub struct TexBuilt {
    pub step1_txid: TxId,
    pub step1_raw: Vec<u8>,
    pub step2_txid: TxId,
    pub step2_raw: Vec<u8>,
    /// The ephemeral `t1…` step 1 pays, as the wallet encodes it.
    pub ephemeral_addr: String,
    /// The `tex1…` recipient, as the wallet encodes it.
    pub recipient: String,
    /// Step 2's single output, in zatoshis.
    pub amount: u64,
    pub expiry_height: u32,
}

/// Parameters for [`build_tex_step2`].
#[derive(Debug)]
pub struct TexStep2Params<'a> {
    pub step1_txid: [u8; 32],
    pub ephemeral_addr: &'a str,
    pub recipient: &'a str,
    pub amount: u64,
    pub min_confirmations: u32,
    pub verified_unspent_at: BlockHeight,
}

/// Build, prove, sign and store both steps of a two-step proposal with
/// `create_proposed_transactions`.
pub fn create_tex_transactions(
    wallet: &mut Wallet,
    params: &ConsensusParams,
    account: AccountUuid,
    proposal: &SendProposal,
    usk: UnifiedSpendingKey,
    provers: &Provers,
) -> Result<TexBuilt, TxError> {
    if !is_two_step(proposal) {
        return Err(TxError::Internal(format!(
            "expected a two-step proposal, got {} step(s)",
            proposal.steps().len()
        )));
    }
    let target = BlockHeight::from(proposal.min_target_height());
    let expiry = default_expiry(params, target);
    let txids = run_create_proposed(wallet, params, usk, provers, proposal, expiry)?;
    let (step1_txid, step2_txid) = match txids.as_slice() {
        [a, b] => (*a, *b),
        other => {
            return Err(TxError::Internal(format!(
                "the builder returned {} transaction(s) for two steps",
                other.len()
            )));
        }
    };
    let (step1, step1_raw) = stored_transaction(wallet, step1_txid)?;
    let (_, step2_raw) = stored_transaction(wallet, step2_txid)?;

    let mut ephemeral = None;
    for out in step1
        .transparent_bundle()
        .into_iter()
        .flat_map(|b| b.vout.iter())
    {
        let Some(addr) = out.recipient_address() else {
            continue;
        };
        let meta = wallet
            .get_transparent_address_metadata(account, &addr)
            .map_err(|e| internal("reading address metadata", e))?;
        if meta.and_then(|m| m.scope()) == Some(transparent::keys::TransparentKeyScope::EPHEMERAL) {
            ephemeral = Some(addr);
            break;
        }
    }
    let ephemeral = ephemeral.ok_or_else(|| {
        TxError::Internal("step 1 has no output at a known ephemeral address".into())
    })?;
    let step2 = &proposal.steps()[1];
    let (recipient, amount) = step2
        .transaction_request()
        .payments()
        .values()
        .next()
        .map(|p| {
            (
                p.recipient_address().encode(),
                p.amount().map_or(0, Zatoshis::into_u64),
            )
        })
        .ok_or_else(|| TxError::Internal("step 2 has no payment".into()))?;
    Ok(TexBuilt {
        step1_txid,
        step1_raw,
        step2_txid,
        step2_raw,
        ephemeral_addr: gyges_chain::compact::encode_transparent_address(
            params.network_type(),
            &ephemeral,
        ),
        recipient,
        amount,
        expiry_height: u32::from(expiry),
    })
}

fn run_create_proposed<N: fmt::Display>(
    wallet: &mut Wallet,
    params: &ConsensusParams,
    usk: UnifiedSpendingKey,
    provers: &Provers,
    proposal: &Proposal<StandardFeeRule, N>,
    expiry: BlockHeight,
) -> Result<Vec<TxId>, TxError> {
    let keys = SpendingKeys::from_unified_spending_key(usk);
    let sapling = provers.sapling();
    let txids = create_proposed_transactions::<_, _, Infallible, _, Infallible, N>(
        wallet,
        params,
        sapling,
        sapling,
        &keys,
        OvkPolicy::Sender,
        proposal,
        Some(expiry),
    )
    .map_err(|e| wallet_api_error(e, "no anchor available", "building the transactions"))?;
    Ok(txids.into_iter().collect())
}

/// `tx resume` after step 1 was mined and step 2 expired: build a fresh
/// single transparent transaction spending the ephemeral output.
pub fn build_tex_step2(
    wallet: &mut Wallet,
    params: &ConsensusParams,
    usk: UnifiedSpendingKey,
    provers: &Provers,
    step: &TexStep2Params<'_>,
) -> Result<(TxId, Vec<u8>, u32), TxError> {
    let ephemeral = Address::decode(params, step.ephemeral_addr)
        .and_then(|a| a.to_transparent_address())
        .ok_or_else(|| TxError::Internal("the stored ephemeral address does not decode".into()))?;
    let recipient_addr = parse_recipient(params, step.recipient)?;
    if !matches!(recipient_addr, Address::Tex(_)) {
        return Err(TxError::Internal(
            "the stored recipient is not a ZIP 320 address".into(),
        ));
    }
    let (step1, _) = stored_transaction(wallet, TxId::from_bytes(step.step1_txid))?;
    let index = step1
        .transparent_bundle()
        .into_iter()
        .flat_map(|b| b.vout.iter().enumerate())
        .find(|(_, o)| o.recipient_address() == Some(ephemeral))
        .map(|(i, _)| i as u32)
        .ok_or_else(|| TxError::Internal("step 1 has no output at the ephemeral address".into()))?;
    let outpoint = OutPoint::new(step.step1_txid, index);
    let policy = confirmations_policy(step.min_confirmations);
    let (target, anchor) = wallet
        .get_target_and_anchor_heights(
            std::num::NonZeroU32::new(step.min_confirmations.max(1)).expect("non-zero"),
        )
        .map_err(|e| internal("target height", e))?
        .ok_or_else(|| TxError::NotSynced("no scanned blocks to build on".into()))?;
    wallet
        .notify_output_verified_unspent(outpoint.clone(), step.verified_unspent_at)
        .map_err(|e| internal("recording the unspent ephemeral output", e))?;
    let utxo = wallet
        .get_unspent_transparent_output(&outpoint, target)
        .map_err(|e| internal("reading the ephemeral output", e))?
        .ok_or_else(|| {
            TxError::Internal(
                "the ephemeral output is not spendable yet (step 1 unmined, or step 2 not expired)"
                    .into(),
            )
        })?;
    let value = utxo.txout().value();
    let amount = Zatoshis::from_u64(step.amount).map_err(|e| internal("amount", e))?;
    let fee = (value - amount).ok_or_else(|| TxError::InsufficientFunds {
        available: value.into_u64(),
        required: amount.into_u64(),
    })?;
    let input = WalletTransparentOutput::<()>::from_parts(
        outpoint,
        utxo.txout().clone(),
        utxo.mined_height(),
        None,
        None,
        None,
    )
    .ok_or_else(|| TxError::Internal("the ephemeral output has no recognised script".into()))?;

    let request = single_payment(recipient_addr.to_zcash_address(params), amount, None)?;
    let balance = TransactionBalance::new(Vec::new(), fee)
        .map_err(|e| TxError::Internal(format!("balance: {e:?}")))?;
    let ironwood_active = params.is_nu_active(NetworkUpgrade::Nu6_3, BlockHeight::from(target));
    let proposal: Proposal<StandardFeeRule, Infallible> = Proposal::single_step(
        request,
        BTreeMap::from([(0usize, PoolType::Transparent)]),
        vec![input],
        None,
        anchor,
        balance,
        StandardFeeRule::Zip317,
        target,
        policy,
        false,
        ironwood_active,
    )
    .map_err(|e| TxError::Internal(format!("step 2 proposal: {e:?}")))?;
    let expiry = default_expiry(params, BlockHeight::from(target));
    let txids = run_create_proposed(wallet, params, usk, provers, &proposal, expiry)?;
    let txid = *txids
        .first()
        .ok_or_else(|| TxError::Internal("no transaction built".into()))?;
    let (_, raw) = stored_transaction(wallet, txid)?;
    Ok((txid, raw, u32::from(expiry)))
}
