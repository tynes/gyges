//! Output locking for coin-control reservations and concurrent in-flight spends.

use std::fmt;

use zcash_client_backend::data_api::locking::{LockError, LockOwner, LockedInputPolicy};
use zcash_client_backend::data_api::wallet::input_selection::{NonEmptyBTreeSet, SpendPolicy};
use zcash_client_backend::data_api::{OutputLockStore as _, WalletRead as _};
use zcash_client_backend::proposal::Proposal;
use zcash_client_backend::wallet::OutputRef;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::{PoolType, TxId};

use super::propose::NO_SCANNED_BLOCKS;
use super::{TxError, account_of, internal};
use crate::Pool;
use crate::history::NoteRow;
use crate::registry::Wallet;

/// How a send picks its inputs beyond the pools it may draw on
/// (docs/interface.md API §4.1, `SpendOptions`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputOptions {
    /// Upstream's `NoteSelection::PreferConsolidation`: also spend a few
    /// extra notes of the funding pool when that changes neither the fee
    /// nor the transaction's shape.
    pub consolidate: bool,
    /// The account's own outputs the sender names (`--input`). Empty: the
    /// proposer picks. Otherwise only these are eligible, unless
    /// [`InputOptions::allow_extra_inputs`].
    pub inputs: Vec<InputRef>,
    /// With [`InputOptions::inputs`]: they go first, and the proposer may
    /// add others when they do not cover the payment.
    pub allow_extra_inputs: bool,
}

/// One unspent note or UTXO of the account, as `gyges notes` lists it
/// (`[pool:]txid:index`, the txid in display order).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputRef {
    /// Needed only when outputs of two pools in one transaction share the
    /// index (a Sapling output and an Ironwood action, say).
    pub pool: Option<Pool>,
    /// Internal byte order.
    pub txid: [u8; 32],
    pub index: u32,
}

impl fmt::Display for InputRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(pool) = self.pool {
            write!(f, "{}:", pool.as_str())?;
        }
        write!(
            f,
            "{}:{}",
            gyges_chain::display_hash(&self.txid),
            self.index
        )
    }
}

/// A string that is not `[pool:]txid:index`. It does not repeat the
/// string: error details never carry txids (docs/interface.md API §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("is not [pool:]txid:index (as `gyges notes` lists it)")]
pub struct BadInputRef;

impl std::str::FromStr for InputRef {
    type Err = BadInputRef;

    fn from_str(s: &str) -> Result<Self, BadInputRef> {
        let (pool, txid, index) = match s.trim().split(':').collect::<Vec<_>>()[..] {
            [txid, index] => (None, txid, index),
            [pool, txid, index] => (Some(Pool::parse(pool).ok_or(BadInputRef)?), txid, index),
            _ => return Err(BadInputRef),
        };
        Ok(InputRef {
            pool,
            txid: gyges_chain::parse_display_hash(txid).map_err(|_| BadInputRef)?,
            index: index.parse().map_err(|_| BadInputRef)?,
        })
    }
}

/// How long a reservation of [`InputOptions::inputs`] would outlive a
/// crash between locking and releasing: this many blocks past the tip.
const RESERVATION_BLOCKS: u32 = 3;

/// A lock owner no other flow holds.
fn fresh_owner() -> LockOwner {
    LockOwner::new(crate::random_bytes())
}

fn output_ref(row: &NoteRow) -> OutputRef {
    OutputRef::new(
        TxId::from_bytes(row.txid),
        PoolType::from(row.pool),
        row.output_index,
    )
}

/// The outputs a proposal spends, named by the transactions that created
/// them (upstream's `proposal_input_refs`, which is private). A later
/// step's spend of an earlier step's output (ZIP 320) is not a wallet
/// output yet and is left out.
fn proposal_inputs<FeeRuleT, NoteRef>(proposal: &Proposal<FeeRuleT, NoteRef>) -> Vec<OutputRef> {
    proposal
        .steps()
        .iter()
        .flat_map(|step| {
            step.shielded_inputs()
                .into_iter()
                .flat_map(|inputs| {
                    inputs.notes().iter().map(|note| {
                        OutputRef::new(
                            *note.txid(),
                            PoolType::Shielded(note.note().pool()),
                            u32::from(note.output_index()),
                        )
                    })
                })
                .chain(step.transparent_inputs().iter().map(|utxo| {
                    let outpoint = utxo.outpoint();
                    OutputRef::new(
                        TxId::from_bytes(*outpoint.hash()),
                        PoolType::TRANSPARENT,
                        outpoint.n(),
                    )
                }))
        })
        .collect()
}

/// The inputs of a send in flight, locked from the proposal until the
/// transaction is stored (its spends then keep later proposals off them)
/// or the send fails. Taken in the same wallet step as the proposal, so
/// the next proposal for the key, which waits for that step, cannot choose
/// them: two sends at once pick different notes instead of the node
/// refusing the second as a double spend. The lock expires at the
/// transaction's expiry height, after which it could not be mined anyway;
/// the daemon clears what a crash left behind when it starts
/// ([`clear_spend_locks`]).
#[derive(Debug)]
pub struct SpendLock {
    owner: LockOwner,
    outputs: Vec<OutputRef>,
}

impl SpendLock {
    fn lock_outputs(
        wallet: &mut Wallet,
        outputs: Vec<OutputRef>,
        expiry: BlockHeight,
        reserved_msg: String,
        context: &'static str,
    ) -> Result<Self, TxError> {
        let owner = fresh_owner();
        if !outputs.is_empty() {
            wallet
                .lock_outputs(&outputs, owner, expiry)
                .map_err(|e| match e {
                    LockError::LockFailure(_) => TxError::InputsReserved(reserved_msg),
                    other => internal(context, other),
                })?;
        }
        Ok(SpendLock { owner, outputs })
    }

    pub fn take<FeeRuleT, NoteRef>(
        wallet: &mut Wallet,
        proposal: &Proposal<FeeRuleT, NoteRef>,
        expiry_height: u32,
    ) -> Result<Self, TxError> {
        Self::lock_outputs(
            wallet,
            proposal_inputs(proposal),
            BlockHeight::from_u32(expiry_height),
            "an output this spend chose is reserved by another spend in progress; retry once it \
             finishes"
                .into(),
            "locking the inputs",
        )
    }

    /// The outputs this lock holds.
    pub fn outputs(&self) -> usize {
        self.outputs.len()
    }

    /// Unlock every output, even after one fails (a failed one stays
    /// locked until it expires), and report the first failure.
    pub fn release(self, wallet: &mut Wallet) -> Result<(), TxError> {
        let mut first = Ok(());
        for o in &self.outputs {
            if let Err(e) = wallet.unlock_output(o, self.owner) {
                first = first.and(Err(internal("releasing the inputs", e)));
            }
        }
        first
    }
}

/// The locks that make [`InputOptions::inputs`] the proposer's choice: the
/// other unspent outputs (strict) or the chosen ones (`allow_extra_inputs`,
/// preferred through [`LockedInputPolicy::PreferLocked`]), under a fresh
/// owner, released after the proposal whatever its outcome.
pub(super) struct Reservation {
    lock: SpendLock,
    prefer: bool,
}

impl Reservation {
    /// Resolve the chosen inputs against the account's unspent outputs and
    /// lock what keeps the proposer to them. Errors name an input by its
    /// position ("input 2"), never by txid (docs/interface.md API §3).
    pub(super) fn take(
        wallet: &mut Wallet,
        spend_pools: &[Pool],
        options: &InputOptions,
    ) -> Result<Self, TxError> {
        let rows = crate::history::notes(wallet).map_err(|e| TxError::Internal(e.to_string()))?;
        let unspent: Vec<&NoteRow> = rows.iter().filter(|r| !r.spent()).collect();
        let mut chosen: Vec<&NoteRow> = Vec::new();
        for (n, want) in (1..).zip(&options.inputs) {
            let found: Vec<&NoteRow> = unspent
                .iter()
                .copied()
                .filter(|r| r.txid == want.txid && r.output_index == want.index)
                .filter(|r| want.pool.is_none_or(|p| p == r.pool))
                .collect();
            let row = match found[..] {
                [row] => row,
                [] => {
                    return Err(TxError::InvalidArgument(format!(
                        "input {n} is not an unspent note or UTXO of this key (see `gyges notes`)"
                    )));
                }
                _ => {
                    let pools: Vec<&str> = found.iter().map(|r| r.pool.as_str()).collect();
                    return Err(TxError::InvalidArgument(format!(
                        "input {n} names outputs in more than one pool ({}); prefix it with \
                         the pool, as in pool:txid:index",
                        pools.join(", ")
                    )));
                }
            };
            if !spend_pools.contains(&row.pool) {
                return Err(TxError::UnsupportedPool(format!(
                    "input {n} is in the {} pool, which this send does not spend from",
                    row.pool.as_str()
                )));
            }
            if row.height.is_none() {
                return Err(TxError::InvalidArgument(format!(
                    "input {n} is not mined yet"
                )));
            }
            if !chosen.contains(&row) {
                chosen.push(row);
            }
        }
        let locked: Vec<OutputRef> = if options.allow_extra_inputs {
            chosen.iter().map(|r| output_ref(r)).collect()
        } else {
            unspent
                .iter()
                .filter(|r| !chosen.contains(r))
                .map(|r| output_ref(r))
                .collect()
        };
        let lock = if locked.is_empty() {
            SpendLock {
                owner: fresh_owner(),
                outputs: Vec::new(),
            }
        } else {
            let tip = wallet
                .chain_height()
                .map_err(|e| internal("reading the chain tip", e))?
                .ok_or_else(|| TxError::NotSynced(NO_SCANNED_BLOCKS.into()))?;
            SpendLock::lock_outputs(
                wallet,
                locked,
                tip + RESERVATION_BLOCKS,
                format!(
                    "an output of this key is reserved by another spend in progress; \
                     try again once it finishes (a reservation left by a crash expires \
                     within {RESERVATION_BLOCKS} blocks)"
                ),
                "reserving the inputs",
            )?
        };
        Ok(Reservation {
            lock,
            prefer: options.allow_extra_inputs,
        })
    }

    pub(super) fn policy(&self, policy: SpendPolicy) -> SpendPolicy {
        if self.prefer && !self.lock.outputs.is_empty() {
            policy.with_locked_input_policy(LockedInputPolicy::PreferLocked(
                NonEmptyBTreeSet::singleton(self.lock.owner),
            ))
        } else {
            policy
        }
    }

    pub(super) fn release(self, wallet: &mut Wallet) -> Result<(), TxError> {
        self.lock.release(wallet)
    }
}

/// Release every output lock of the wallet's account: what a daemon that
/// died during a send left behind. Only safe while no send is in flight,
/// i.e. at startup. Returns how many outputs were unlocked.
pub fn clear_spend_locks(wallet: &mut Wallet) -> Result<usize, TxError> {
    let account = account_of(wallet)?;
    wallet
        .clear_locked_outputs(account)
        .map_err(|e| internal("clearing output locks", e))
}
