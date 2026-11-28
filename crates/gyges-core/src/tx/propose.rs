//! Steps 1–3 of the transaction pipeline: proposing, summarizing, and
//! building PCZTs.

use std::convert::Infallible;
use std::fmt;

use pczt::Pczt;
use prost::Message as _;
use zcash_client_backend::data_api::CoinbaseFilter;
use zcash_client_backend::data_api::error::{AcceptanceError, Error as WalletApiError};
use zcash_client_backend::data_api::wallet::input_selection::{
    CoinbasePolicy, GreedyInputSelector, NoteSelection, SpendPolicy, TransparentSpendPolicy,
};
use zcash_client_backend::data_api::wallet::{
    create_pczt_from_proposal, propose_shielding, propose_transfer,
};
use zcash_client_backend::fees::standard::SingleOutputChangeStrategy;
use zcash_client_backend::fees::{ChangeError, DustOutputPolicy, StandardFeeRule};
use zcash_client_backend::proposal::{Proposal, ProposalError, Step, StepOutputIndex};
use zcash_client_backend::wallet::{Note, OvkPolicy};
use zcash_client_backend::zip321::{Payment, TransactionRequest};
use zcash_client_sqlite::AccountUuid;
use zcash_keys::address::Address;
use zcash_primitives::transaction::builder::{
    BundlePadding, NU7_DEFAULT_TX_EXPIRY_DELTA, PRE_NU7_DEFAULT_TX_EXPIRY_DELTA,
};
use zcash_protocol::consensus::{
    BlockHeight, BranchId, NU7_POW_TARGET_SPACING_RATIO, NetworkUpgrade, Parameters as _,
};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;
use zcash_protocol::{PoolType, ShieldedPool};

use super::locks::{InputOptions, Reservation};
use super::verify::Expected;
use super::{
    AmountSpec, SendProposal, ShieldProposal, TxError, confirmations_policy, internal,
    transparent_receivers,
};
use crate::Pool;
use crate::balance::balance;
use crate::network::ConsensusParams;
use crate::registry::Wallet;

/// The `NotSynced` detail when a proposal finds nothing to anchor on.
pub(super) const NO_SCANNED_BLOCKS: &str = "no scanned blocks to anchor the transaction on";

/// Parameters for [`propose_send`].
#[derive(Debug)]
pub struct SendRequest<'a> {
    pub account: AccountUuid,
    pub spend_pools: &'a [Pool],
    pub to: &'a Address,
    pub amount: AmountSpec,
    pub memo: Option<MemoBytes>,
    pub min_confirmations: u32,
    pub inputs: &'a InputOptions,
}

/// Which pools a key may fund a send from, as the upstream policy.
fn spend_policy(spend_pools: &[Pool], inputs: &InputOptions) -> SpendPolicy {
    let shielded = spend_pools.iter().filter_map(|p| match PoolType::from(*p) {
        PoolType::Shielded(pool) => Some(pool),
        PoolType::Transparent => None,
    });
    let mut policy = SpendPolicy::shielded_pools(shielded);
    if inputs.consolidate {
        policy = policy.with_note_selection(NoteSelection::PreferConsolidation);
    }
    if spend_pools.contains(&Pool::Transparent) {
        policy = policy.with_transparent(
            TransparentSpendPolicy::any_account_addr().with_coinbase(CoinbasePolicy::NonCoinbase),
        );
    }
    policy
}

fn change_strategy() -> SingleOutputChangeStrategy<Wallet> {
    SingleOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        ShieldedPool::Orchard,
        DustOutputPolicy::default(),
    )
}

/// Map an upstream wallet error to ours: `not_synced` is the detail for a
/// missing anchor, `what` names the step for anything else.
pub(super) fn wallet_api_error<D, C, S, F, Ch, N>(
    e: WalletApiError<D, C, S, F, Ch, N>,
    not_synced: &str,
    what: &str,
) -> TxError
where
    WalletApiError<D, C, S, F, Ch, N>: fmt::Display,
{
    match e {
        WalletApiError::InsufficientFunds {
            available,
            required,
        }
        | WalletApiError::Change(ChangeError::InsufficientFunds {
            available,
            required,
        }) => TxError::InsufficientFunds {
            available: available.into_u64(),
            required: required.into_u64(),
        },
        WalletApiError::ScanRequired => TxError::NotSynced(not_synced.into()),
        WalletApiError::Proposal(ProposalError::ObsoleteConsensusBranch { proposed, current }) => {
            TxError::InvalidArgument(format!(
                "this transaction was proposed for {proposed:?}, but {current:?} is now active \
                 (a network upgrade activated); propose it again"
            ))
        }
        WalletApiError::Acceptance(AcceptanceError::ObsoleteConsensusBranch {
            declared,
            current,
        }) => TxError::InvalidArgument(format!(
            "this transaction commits to consensus branch {declared:08x}, but {current:?} is \
             now active (a network upgrade activated since it was built), so it can never be \
             mined; build it again and sign the new one"
        )),
        WalletApiError::Acceptance(AcceptanceError::Expired {
            expiry_height,
            target_height,
        }) => TxError::InvalidArgument(format!(
            "this transaction expired at height {expiry_height}, below the next block \
             {target_height}; build it again and sign the new one"
        )),
        WalletApiError::Acceptance(AcceptanceError::UnsupportedVersion { version, current }) => {
            TxError::InvalidArgument(format!(
                "transaction version {version} is not valid under {current:?}; build it again"
            ))
        }
        WalletApiError::Proposal(ProposalError::ShieldedBudget(reason))
        | WalletApiError::Acceptance(AcceptanceError::ShieldedBudget(reason)) => {
            TxError::InvalidArgument(format!(
                "the transaction is too large for an NU7 block ({reason}); send a smaller \
                 amount or consolidate notes in several smaller sends first"
            ))
        }
        other => TxError::Internal(format!("{what} failed: {other}")),
    }
}

/// A ZIP 321 request for one payment of `amount` to `recipient`.
pub(super) fn single_payment(
    recipient: zcash_address::ZcashAddress,
    amount: Zatoshis,
    memo: Option<MemoBytes>,
) -> Result<TransactionRequest, TxError> {
    let payment = Payment::new(recipient, Some(amount), memo, None, None, vec![])
        .map_err(|e| TxError::InvalidArgument(format!("invalid payment: {e}")))?;
    TransactionRequest::new(vec![payment])
        .map_err(|e| TxError::InvalidArgument(format!("invalid payment request: {e}")))
}

/// `propose_transfer` for one payment. With [`AmountSpec::Max`] the amount
/// is found by asking for everything spendable and lowering it by exactly
/// what the first attempt says is missing (the ZIP 317 fee), at most a few
/// times.
pub fn propose_send(
    wallet: &mut Wallet,
    params: &ConsensusParams,
    req: &SendRequest<'_>,
) -> Result<SendProposal, TxError> {
    let reservation = if req.inputs.inputs.is_empty() {
        None
    } else {
        Some(Reservation::take(wallet, req.spend_pools, req.inputs)?)
    };
    let mut policy = spend_policy(req.spend_pools, req.inputs);
    if let Some(r) = &reservation {
        policy = r.policy(policy);
    }
    let proposed = propose_send_with(wallet, params, req, &policy);
    let released = reservation.map_or(Ok(()), |r| r.release(wallet));
    let proposal = proposed?;
    released?;
    Ok(proposal)
}

fn propose_send_with(
    wallet: &mut Wallet,
    params: &ConsensusParams,
    req: &SendRequest<'_>,
    policy: &SpendPolicy,
) -> Result<SendProposal, TxError> {
    let confirmations = confirmations_policy(req.min_confirmations);
    let recipient = req.to.to_zcash_address(params);
    let selector = GreedyInputSelector::<Wallet>::new();
    let strategy = change_strategy();
    let attempt = |wallet: &mut Wallet, amount: Zatoshis| -> Result<SendProposal, TxError> {
        let request = single_payment(recipient.clone(), amount, req.memo.clone())?;
        propose_transfer::<_, _, _, _, Infallible>(
            wallet,
            params,
            req.account,
            &selector,
            &strategy,
            request,
            confirmations,
            policy,
            None,
            None,
        )
        .map_err(|e| wallet_api_error(e, NO_SCANNED_BLOCKS, "proposal"))
    };
    match req.amount {
        AmountSpec::Zatoshis(z) => {
            if z == Zatoshis::ZERO {
                return Err(TxError::InvalidArgument(
                    "the amount must be positive".into(),
                ));
            }
            attempt(wallet, z)
        }
        AmountSpec::Max => {
            let total = spendable_total(wallet, req.spend_pools, req.min_confirmations)?.into_u64();
            let mut amount = Zatoshis::from_u64(total).map_err(|e| internal("amount", e))?;
            for _ in 0..8 {
                if amount == Zatoshis::ZERO {
                    return Err(TxError::InsufficientFunds {
                        available: 0,
                        required: 1,
                    });
                }
                match attempt(wallet, amount) {
                    Ok(p) => return Ok(p),
                    Err(TxError::InsufficientFunds {
                        available,
                        required,
                    }) if required > available => {
                        let next = next_max(amount.into_u64(), available, required, total);
                        amount = Zatoshis::from_u64(next).map_err(|e| internal("amount", e))?;
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(TxError::Internal(
                "could not settle on an amount for `max` after several attempts".into(),
            ))
        }
    }
}

/// Spendable value across the permitted pools at `min_confirmations`.
fn spendable_total(
    wallet: &Wallet,
    spend_pools: &[Pool],
    min_confirmations: u32,
) -> Result<Zatoshis, TxError> {
    let total = balance(wallet, min_confirmations)?
        .pools
        .iter()
        .filter(|p| spend_pools.contains(&p.pool))
        .map(|p| p.spendable)
        .sum();
    Zatoshis::from_u64(total).map_err(|e| internal("balance", e))
}

/// The next amount for `max` after a proposal for `amount` fell short.
pub(super) fn next_max(amount: u64, available: u64, required: u64, total: u64) -> u64 {
    let fee = required.saturating_sub(amount);
    let have = if available > 0 { available } else { total };
    have.saturating_sub(fee)
}

/// `propose_shielding`: every non-coinbase UTXO of the account's transparent
/// receivers into Orchard, when at least `threshold` zatoshis are there.
pub fn propose_shield(
    wallet: &mut Wallet,
    params: &ConsensusParams,
    account: AccountUuid,
    threshold: u64,
    min_confirmations: u32,
) -> Result<ShieldProposal, TxError> {
    let receivers: Vec<_> = transparent_receivers(wallet, account)?
        .into_keys()
        .collect();
    if receivers.is_empty() {
        return Err(TxError::InsufficientFunds {
            available: 0,
            required: threshold.max(1),
        });
    }
    let selector = GreedyInputSelector::<Wallet>::new();
    let strategy = change_strategy();
    propose_shielding::<_, _, _, _, Infallible>(
        wallet,
        params,
        &selector,
        &strategy,
        Zatoshis::from_u64(threshold).map_err(|e| internal("threshold", e))?,
        &receivers,
        account,
        confirmations_policy(min_confirmations),
        CoinbaseFilter::NonCoinbaseOnly,
        None,
    )
    .map_err(|e| wallet_api_error(e, NO_SCANNED_BLOCKS, "proposal"))
}

/// One proposed input group (`ProposedInput` on the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputSummary {
    pub pool: Pool,
    pub count: u32,
    pub value: u64,
}

/// One proposed output (`ProposedOutput` on the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputSummary {
    /// The recipient as encoded, `change` or `ephemeral`.
    pub address: String,
    pub pool: Pool,
    pub value: u64,
    pub is_change: bool,
    pub is_ephemeral: bool,
    pub has_memo: bool,
}

/// One step (`ProposalStep` on the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepSummary {
    pub inputs: Vec<InputSummary>,
    pub outputs: Vec<OutputSummary>,
    pub fee: u64,
    pub transparent_only: bool,
}

/// The proposal as shown to the user and verified against before
/// broadcast (`Proposal` on the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalSummary {
    pub steps: Vec<StepSummary>,
    /// Every non-change output plus every fee.
    pub total_debit: u64,
    pub total_fee: u64,
    pub anchor_height: u32,
    /// The height the transaction will carry as `nExpiryHeight`.
    pub expiry_height: u32,
    pub min_confirmations: u32,
    /// `zcash_client_backend::proto::proposal::Proposal`, serialised.
    pub upstream: Vec<u8>,
}

/// The expiry of a transaction for `target` that should last `pre_nu7_blocks`
/// 75-second blocks, scaled by NU7's block-spacing ratio once active and
/// capped below the next network upgrade.
pub fn expiry_after(
    params: &ConsensusParams,
    target: BlockHeight,
    pre_nu7_blocks: u32,
) -> BlockHeight {
    let blocks = if params.is_nu_active(NetworkUpgrade::Nu7, target) {
        pre_nu7_blocks * NU7_POW_TARGET_SPACING_RATIO
    } else {
        pre_nu7_blocks
    };
    let expiry = target + blocks;
    let next_upgrade = BranchId::for_height(params, target)
        .height_bounds(params)
        .and_then(|(_, end)| end);
    match next_upgrade {
        Some(activation) if activation <= expiry => activation - 1,
        _ => expiry,
    }
}

/// The expiry of an ordinary send: upstream's default `target + 40` blocks
/// (`target + 120` once NU7 is active), capped below the next network
/// upgrade ([`expiry_after`]).
pub fn default_expiry(params: &ConsensusParams, target: BlockHeight) -> BlockHeight {
    debug_assert_eq!(
        NU7_DEFAULT_TX_EXPIRY_DELTA,
        PRE_NU7_DEFAULT_TX_EXPIRY_DELTA * NU7_POW_TARGET_SPACING_RATIO
    );
    expiry_after(params, target, PRE_NU7_DEFAULT_TX_EXPIRY_DELTA)
}

/// How long a transaction that waits for a person may wait, in 75-second blocks.
pub const LONG_EXPIRY_PRE_NU7_BLOCKS: u32 = 1152;

/// The expiry of a transaction that waits for a person: about a day past
/// `target`, scaled at NU7 and capped below the next network upgrade.
pub fn long_expiry(params: &ConsensusParams, target: impl Into<BlockHeight>) -> BlockHeight {
    expiry_after(params, target.into(), LONG_EXPIRY_PRE_NU7_BLOCKS)
}

fn summarize_step<N>(proposal: &Proposal<StandardFeeRule, N>, step: &Step<N>) -> StepSummary {
    let mut inputs: Vec<InputSummary> = Vec::new();
    let mut add_input = |pool: Pool, value: u64| match inputs.iter_mut().find(|i| i.pool == pool) {
        Some(i) => {
            i.count += 1;
            i.value += value;
        }
        None => inputs.push(InputSummary {
            pool,
            count: 1,
            value,
        }),
    };
    for utxo in step.transparent_inputs() {
        add_input(Pool::Transparent, utxo.value().into_u64());
    }
    for prior in step.prior_step_inputs() {
        let Some(prior_step) = proposal.steps().get(prior.step_index()) else {
            continue;
        };
        let value = match prior.output_index() {
            StepOutputIndex::Change(i) => prior_step
                .balance()
                .proposed_change()
                .get(i)
                .map_or(0, |c| c.value().into_u64()),
            StepOutputIndex::Payment(i) => prior_step
                .transaction_request()
                .payments()
                .get(&i)
                .and_then(|p| p.amount())
                .map_or(0, Zatoshis::into_u64),
        };
        add_input(Pool::Transparent, value);
    }
    if let Some(shielded) = step.shielded_inputs() {
        for note in shielded.notes() {
            let pool = match note.note() {
                Note::Sapling(_) => Pool::Sapling,
                Note::Orchard { pool, .. } => Pool::from(*pool),
            };
            add_input(pool, note.note().value().into_u64());
        }
    }
    let mut outputs = Vec::new();
    for (idx, payment) in step.transaction_request().payments() {
        let pool = step
            .payment_pools()
            .get(idx)
            .copied()
            .map_or(Pool::Transparent, Pool::from);
        outputs.push(OutputSummary {
            address: payment.recipient_address().encode(),
            pool,
            value: payment.amount().map_or(0, Zatoshis::into_u64),
            is_change: false,
            is_ephemeral: false,
            has_memo: payment.memo().is_some(),
        });
    }
    for change in step.balance().proposed_change() {
        outputs.push(OutputSummary {
            address: if change.is_ephemeral() {
                "ephemeral".into()
            } else {
                "change".into()
            },
            pool: Pool::from(change.output_pool()),
            value: change.value().into_u64(),
            is_change: !change.is_ephemeral(),
            is_ephemeral: change.is_ephemeral(),
            has_memo: change.memo().is_some(),
        });
    }
    let shielded_pools = [
        ShieldedPool::Sapling,
        ShieldedPool::Orchard,
        ShieldedPool::Ironwood,
    ];
    let transparent_only = !shielded_pools
        .iter()
        .any(|p| step.involves(PoolType::Shielded(*p)));
    StepSummary {
        inputs,
        outputs,
        fee: step.balance().fee_required().into_u64(),
        transparent_only,
    }
}

/// Step 2 of the pipeline: what the user approves. `expiry` is the one
/// [`build_single_step`] is given (`None` for the default).
pub fn summarize<N>(
    params: &ConsensusParams,
    proposal: &Proposal<StandardFeeRule, N>,
    min_confirmations: u32,
    expiry: Option<BlockHeight>,
) -> ProposalSummary {
    let steps: Vec<StepSummary> = proposal
        .steps()
        .iter()
        .map(|s| summarize_step(proposal, s))
        .collect();
    let total_fee = steps.iter().map(|s| s.fee).sum::<u64>();
    let total_debit = steps
        .iter()
        .flat_map(|s| s.outputs.iter())
        .filter(|o| !o.is_change && !o.is_ephemeral)
        .map(|o| o.value)
        .sum::<u64>()
        + total_fee;
    let target = BlockHeight::from(proposal.min_target_height());
    let upstream =
        zcash_client_backend::proto::proposal::Proposal::from_standard_proposal(proposal)
            .encode_to_vec();
    ProposalSummary {
        steps,
        total_debit,
        total_fee,
        anchor_height: proposal
            .steps()
            .first()
            .anchor_height()
            .map_or(0, u32::from),
        expiry_height: u32::from(expiry.unwrap_or_else(|| default_expiry(params, target))),
        min_confirmations,
        upstream,
    }
}

/// Step 3 for a single-step proposal: its PCZT ([`build_pczt`]) and what
/// the Verifier will hold it to ([`Expected::from_proposal`]), both with
/// the same `expiry`.
pub fn build_single_step<N: fmt::Display>(
    wallet: &mut Wallet,
    params: &ConsensusParams,
    account: AccountUuid,
    proposal: &Proposal<StandardFeeRule, N>,
    expiry: Option<BlockHeight>,
) -> Result<(Expected, Pczt), TxError> {
    let expected = Expected::from_proposal(params, proposal, expiry)?;
    let pczt = build_pczt(wallet, params, account, proposal, expiry)?;
    Ok((expected, pczt))
}

/// Step 3: Creator, Constructor, IO Finalizer and Updater (anchors and
/// witnesses from the wallet).
pub fn build_pczt<N: fmt::Display>(
    wallet: &mut Wallet,
    params: &ConsensusParams,
    account: AccountUuid,
    proposal: &Proposal<StandardFeeRule, N>,
    expiry: Option<BlockHeight>,
) -> Result<Pczt, TxError> {
    let target = BlockHeight::from(proposal.min_target_height());
    let expiry = expiry.or_else(|| {
        let ours = default_expiry(params, target);
        let upstream = target
            + zcash_primitives::transaction::builder::default_tx_expiry_delta(params, target);
        (ours != upstream).then_some(ours)
    });
    create_pczt_from_proposal::<_, _, Infallible, _, Infallible, N>(
        wallet,
        params,
        account,
        OvkPolicy::Sender,
        proposal,
        expiry,
        BundlePadding {
            bundle_required: false,
            pad_to_minimum: None,
        },
    )
    .map_err(|e| wallet_api_error(e, "no anchor available", "building the PCZT"))
}
