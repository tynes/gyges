//! Steps 6–7 of the transaction pipeline: ownership checks, proposal
//! verification, and transaction extraction/storage.

use std::convert::Infallible;
use std::fmt;

use pczt::Pczt;
use pczt::roles::verifier::Verifier;
use transparent::keys::{NonHardenedChildIndex, TransparentKeyScope};
use zcash_client_backend::data_api::WalletRead as _;
use zcash_client_backend::data_api::wallet::extract_and_store_transaction_from_pczt;
use zcash_client_backend::fees::StandardFeeRule;
use zcash_client_backend::proposal::Proposal;
use zcash_keys::address::Address;
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::value::Zatoshis;
use zcash_protocol::{PoolType, ShieldedPool, TxId};

use super::propose::{default_expiry, wallet_api_error};
use super::prove::Provers;
use super::{TxError, account_of, internal, stored_transaction, transparent_receivers};
use crate::network::ConsensusParams;
use crate::registry::Wallet;

/// How far past index 0 a transparent change script is searched for in each
/// scope when no wallet is at hand (`pczt sign` on a `signer-only` profile).
pub const TRANSPARENT_CHANGE_SEARCH: u32 = 1000;

/// What a key owns, for the change checks at sign and broadcast time
/// (docs/security.md §6 item 8): the account's viewing keys and, when the
/// profile has a wallet, its transparent receivers (change included).
pub struct Owner {
    params: ConsensusParams,
    ufvk: zcash_keys::keys::UnifiedFullViewingKey,
    wallet_transparent: Option<std::collections::HashSet<transparent::address::TransparentAddress>>,
}

impl fmt::Debug for Owner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Owner").finish_non_exhaustive()
    }
}

impl Owner {
    /// From the spending key (the signer always has it) and the wallet,
    /// when the profile has one.
    pub fn of_usk(
        params: &ConsensusParams,
        usk: &UnifiedSpendingKey,
        wallet: Option<&Wallet>,
    ) -> Result<Self, TxError> {
        Ok(Self {
            params: *params,
            ufvk: usk.to_unified_full_viewing_key(),
            wallet_transparent: wallet.map(wallet_transparent).transpose()?,
        })
    }

    /// From the wallet alone (the broadcasting side, where the key is locked).
    pub fn of_wallet(params: &ConsensusParams, wallet: &Wallet) -> Result<Self, TxError> {
        use zcash_client_backend::data_api::Account as _;
        let id = account_of(wallet)?;
        let account = wallet
            .get_account(id)
            .map_err(|e| internal("reading the account", e))?
            .ok_or_else(|| TxError::Internal("the wallet has no account".into()))?;
        let ufvk = account
            .ufvk()
            .cloned()
            .ok_or_else(|| TxError::Internal("the account has no viewing key".into()))?;
        Ok(Self {
            params: *params,
            ufvk,
            wallet_transparent: Some(wallet_transparent(wallet)?),
        })
    }

    /// An Orchard-protocol address (Orchard or Ironwood bundle) of this
    /// account, in either scope.
    pub fn owns_orchard(&self, raw: &[u8; 43]) -> bool {
        let Some(fvk) = self.ufvk.orchard() else {
            return false;
        };
        Option::<orchard::Address>::from(orchard::Address::from_raw_address_bytes(raw))
            .is_some_and(|a| fvk.scope_for_address(&a).is_some())
    }

    /// A Sapling address of this account, in either scope.
    pub fn owns_sapling(&self, raw: &[u8; 43]) -> bool {
        let Some(dfvk) = self.ufvk.sapling() else {
            return false;
        };
        sapling::PaymentAddress::from_bytes(raw).is_some_and(|a| {
            [zip32::Scope::External, zip32::Scope::Internal]
                .into_iter()
                .any(|s| dfvk.to_ivk(s).to_payment_address(*a.diversifier()) == Some(a))
        })
    }

    /// A Sapling spend of a note of this account, in either scope.
    pub fn owns_sapling_spend(&self, spend: &sapling::pczt::Spend) -> bool {
        let Some(dfvk) = self.ufvk.sapling() else {
            return false;
        };
        spend.verify_nullifier(Some(dfvk.fvk())).is_ok()
            || spend
                .verify_nullifier(Some(&dfvk.to_internal_fvk()))
                .is_ok()
    }

    /// A transparent script paying this account: one of the wallet's
    /// receivers, or (without a wallet) a P2PKH address at an external or
    /// internal index below [`TRANSPARENT_CHANGE_SEARCH`].
    pub fn owns_script(&self, script: &[u8]) -> bool {
        let Some(addr) = gyges_chain::compact::address_of_script(script) else {
            return false;
        };
        if let Some(known) = &self.wallet_transparent {
            return known.contains(&addr);
        }
        let Some(tfvk) = self.ufvk.transparent() else {
            return false;
        };
        [TransparentKeyScope::EXTERNAL, TransparentKeyScope::INTERNAL]
            .into_iter()
            .any(|scope| {
                (0..TRANSPARENT_CHANGE_SEARCH).any(|i| {
                    NonHardenedChildIndex::from_index(i)
                        .and_then(|i| tfvk.derive_address_pubkey(scope, i).ok())
                        .is_some_and(|pk| {
                            transparent::address::TransparentAddress::from_pubkey(&pk) == addr
                        })
                })
            })
    }
}

fn wallet_transparent(
    wallet: &Wallet,
) -> Result<std::collections::HashSet<transparent::address::TransparentAddress>, TxError> {
    Ok(transparent_receivers(wallet, account_of(wallet)?)?
        .into_keys()
        .collect())
}

fn recipient_problem(
    what: &str,
    paid: &str,
    label_matches: Option<bool>,
    foreign_change: impl FnOnce() -> bool,
) -> Option<String> {
    match label_matches {
        Some(false) => Some(format!(
            "{what}: its recipient address label does not match the {paid} it pays"
        )),
        None if foreign_change() => Some(format!(
            "{what} is change (no recipient address) that does not belong to this key"
        )),
        _ => None,
    }
}

fn check_transparent_bundle(
    bundle: &transparent::pczt::Bundle,
    scripts: &[Vec<u8>],
    owner: &Owner,
    problem: &mut Option<String>,
) {
    for (i, o) in bundle.outputs().iter().enumerate() {
        let script = scripts.get(i).map(Vec::as_slice).unwrap_or_default();
        let matches = o.user_address().as_deref().map(|s| {
            Address::decode(&owner.params, s)
                .and_then(|a| a.to_transparent_address())
                .map(|t| transparent::address::Script::from(t.script()).0.0.clone())
                .as_deref()
                == Some(script)
        });
        let foreign = || *o.value() > Zatoshis::ZERO && !owner.owns_script(script);
        if let Some(p) = recipient_problem(
            &format!("transparent output {i}"),
            "script",
            matches,
            foreign,
        ) {
            problem.get_or_insert(p);
        }
    }
}

fn check_orchard_bundle(
    pool: &str,
    bundle: &orchard::pczt::Bundle,
    owner: &Owner,
    problem: &mut Option<String>,
) {
    for (i, a) in bundle.actions().iter().enumerate() {
        let out = a.output();
        if let Err(e) = out.verify_note_commitment(a.spend()) {
            problem.get_or_insert(format!(
                "{pool} action {i}: the output does not match its note commitment ({e:?})"
            ));
            continue;
        }
        if let Err(e) = a.verify_cv_net() {
            problem.get_or_insert(format!(
                "{pool} action {i}: the values do not match the value commitment ({e:?})"
            ));
            continue;
        }
        let (Some(recipient), Some(value)) = (out.recipient(), out.value()) else {
            continue;
        };
        let raw = recipient.to_raw_address_bytes();
        let matches = out.user_address().as_deref().map(|s| {
            Address::decode(&owner.params, s).and_then(|a| match a {
                Address::Unified(ua) => ua.orchard().map(|o| o.to_raw_address_bytes()),
                _ => None,
            }) == Some(raw)
        });
        let foreign = || value.inner() > 0 && !owner.owns_orchard(&raw);
        if let Some(p) = recipient_problem(&format!("{pool} action {i}"), "note", matches, foreign)
        {
            problem.get_or_insert(p);
        }
    }
}

fn check_sapling_outputs(
    bundle: &sapling::pczt::Bundle,
    owner: &Owner,
    problem: &mut Option<String>,
) {
    for (i, o) in bundle.outputs().iter().enumerate() {
        if let Err(e) = o.verify_note_commitment() {
            problem.get_or_insert(format!(
                "Sapling output {i}: it does not match its note commitment ({e:?})"
            ));
            continue;
        }
        if let Err(e) = o.verify_cv() {
            problem.get_or_insert(format!(
                "Sapling output {i}: its value does not match the value commitment ({e:?})"
            ));
            continue;
        }
        let (Some(recipient), Some(value)) = (o.recipient(), o.value()) else {
            continue;
        };
        let raw = recipient.to_bytes();
        let matches = o.user_address().as_deref().map(|s| {
            Address::decode(&owner.params, s)
                .and_then(|a| a.to_sapling_address())
                .map(|a| a.to_bytes())
                == Some(raw)
        });
        let foreign = || value.inner() > 0 && !owner.owns_sapling(&raw);
        if let Some(p) = recipient_problem(&format!("Sapling output {i}"), "note", matches, foreign)
        {
            problem.get_or_insert(p);
        }
    }
}

/// Check what a PCZT says about its outputs before anything relies on it,
/// and refuse change this key does not own (docs/security.md §6 item 8).
pub fn check_change(pczt: Pczt, owner: &Owner) -> Result<Pczt, TxError> {
    let mut problem: Option<String> = None;
    let scripts: Vec<Vec<u8>> = pczt
        .transparent()
        .outputs()
        .iter()
        .map(|o| o.script_pubkey().clone())
        .collect();
    let verifier = Verifier::new(pczt)
        .with_transparent::<Infallible, _>(|bundle| {
            check_transparent_bundle(bundle, &scripts, owner, &mut problem);
            Ok(())
        })
        .map_err(|e| TxError::InvalidArgument(format!("transparent bundle: {e:?}")))?
        .with_orchard::<Infallible, _>(|b| {
            check_orchard_bundle("Orchard", b, owner, &mut problem);
            Ok(())
        })
        .map_err(|e| TxError::InvalidArgument(format!("orchard bundle: {e:?}")))?
        .with_ironwood::<Infallible, _>(|b| {
            check_orchard_bundle("Ironwood", b, owner, &mut problem);
            Ok(())
        })
        .map_err(|e| TxError::InvalidArgument(format!("ironwood bundle: {e:?}")))?
        .with_sapling::<Infallible, _>(|bundle| {
            check_sapling_outputs(bundle, owner, &mut problem);
            Ok(())
        })
        .map_err(|e| TxError::InvalidArgument(format!("sapling bundle: {e:?}")))?;
    match problem {
        Some(what) => Err(TxError::Verifier(format!(
            "verifier: {what}; refusing to sign or broadcast"
        ))),
        None => Ok(verifier.finish()),
    }
}

/// What the Verifier checks a signed PCZT against: the approved proposal,
/// reduced to the outputs a transaction must carry.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Expected {
    pub transparent_outputs: Vec<(Vec<u8>, u64)>,
    #[serde(with = "address_pairs")]
    pub orchard_payments: Vec<([u8; 43], u64)>,
    pub orchard_change: u64,
    #[serde(with = "address_pairs")]
    pub sapling_payments: Vec<([u8; 43], u64)>,
    pub sapling_change: u64,
    pub fee: u64,
    pub min_target_height: u32,
    pub expiry_height: u32,
}

impl Expected {
    /// From a single-step proposal; `expiry` is what [`super::build_pczt`] was
    /// given (`None` for the default).
    pub fn from_proposal<N>(
        params: &ConsensusParams,
        proposal: &Proposal<StandardFeeRule, N>,
        expiry: Option<BlockHeight>,
    ) -> Result<Self, TxError> {
        let step = proposal.steps().first();
        let target = BlockHeight::from(proposal.min_target_height());
        let mut exp = Expected {
            fee: step.balance().fee_required().into_u64(),
            min_target_height: u32::from(target),
            expiry_height: u32::from(expiry.unwrap_or_else(|| default_expiry(params, target))),
            ..Default::default()
        };
        for (idx, payment) in step.transaction_request().payments() {
            let value = payment.amount().map_or(0, Zatoshis::into_u64);
            let encoded = payment.recipient_address().encode();
            let addr = Address::decode(params, &encoded)
                .ok_or_else(|| TxError::Internal("a proposed recipient does not decode".into()))?;
            let pool = step
                .payment_pools()
                .get(idx)
                .copied()
                .ok_or_else(|| TxError::Internal("a proposed payment has no pool".into()))?;
            match pool {
                PoolType::Transparent => {
                    let t = addr.to_transparent_address().ok_or_else(|| {
                        TxError::Internal("transparent payment to a shielded address".into())
                    })?;
                    exp.transparent_outputs.push((
                        transparent::address::Script::from(t.script()).0.0.clone(),
                        value,
                    ));
                }
                PoolType::Shielded(ShieldedPool::Orchard | ShieldedPool::Ironwood) => {
                    let Address::Unified(ua) = &addr else {
                        return Err(TxError::Internal(
                            "orchard payment to a non-unified address".into(),
                        ));
                    };
                    let o = ua.orchard().ok_or_else(|| {
                        TxError::Internal("orchard payment to an address without one".into())
                    })?;
                    exp.orchard_payments.push((o.to_raw_address_bytes(), value));
                }
                PoolType::Shielded(ShieldedPool::Sapling) => {
                    let s = addr.to_sapling_address().ok_or_else(|| {
                        TxError::Internal("sapling payment to an address without one".into())
                    })?;
                    exp.sapling_payments.push((s.to_bytes(), value));
                }
            }
        }
        for change in step.balance().proposed_change() {
            let value = change.value().into_u64();
            match change.output_pool() {
                PoolType::Transparent => {
                    exp.transparent_outputs.push((Vec::new(), value));
                }
                PoolType::Shielded(ShieldedPool::Orchard | ShieldedPool::Ironwood) => {
                    exp.orchard_change += value;
                }
                PoolType::Shielded(ShieldedPool::Sapling) => exp.sapling_change += value,
            }
        }
        Ok(exp)
    }

    /// For the signing sessions table.
    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("plain data serialises")
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, TxError> {
        serde_json::from_slice(bytes).map_err(|e| {
            TxError::Internal(if e.to_string().starts_with(address_pairs::MALFORMED) {
                address_pairs::MALFORMED.into()
            } else {
                format!("stored proposal is unreadable: {e}")
            })
        })
    }
}

mod address_pairs {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) const MALFORMED: &str = "stored proposal has a malformed address";

    pub(super) fn serialize<S: Serializer>(v: &[([u8; 43], u64)], s: S) -> Result<S::Ok, S::Error> {
        let pairs: Vec<(&[u8], u64)> = v.iter().map(|(a, n)| (&a[..], *n)).collect();
        pairs.serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<([u8; 43], u64)>, D::Error> {
        Vec::<(Vec<u8>, u64)>::deserialize(d)?
            .into_iter()
            .map(|(a, n)| {
                Ok((
                    <[u8; 43]>::try_from(a).map_err(|_| D::Error::custom(MALFORMED))?,
                    n,
                ))
            })
            .collect()
    }
}

/// Step 6: the Verifier role (Q-K7), combining output commitment/ownership
/// authentication and proposal comparison in a single `Verifier` pass.
pub fn verify(pczt: Pczt, expected: &Expected, owner: &Owner) -> Result<Pczt, TxError> {
    let mismatch = |what: &str| {
        TxError::Verifier(format!(
            "verifier: {what} differs from the approved proposal"
        ))
    };

    let scripts: Vec<Vec<u8>> = pczt
        .transparent()
        .outputs()
        .iter()
        .map(|o| o.script_pubkey().clone())
        .collect();
    let expiry = *pczt.global().expiry_height();
    let transparent_in: u64 = pczt.transparent().inputs().iter().map(|i| *i.value()).sum();
    let transparent_outputs_raw: Vec<(Vec<u8>, u64)> = pczt
        .transparent()
        .outputs()
        .iter()
        .map(|o| (o.script_pubkey().clone(), *o.value()))
        .collect();
    let transparent_out: u64 = transparent_outputs_raw.iter().map(|(_, v)| *v).sum();

    let sapling_outputs_raw: Vec<(Option<[u8; 43]>, u64)> = pczt
        .sapling()
        .outputs()
        .iter()
        .map(|o| (*o.recipient(), o.value().unwrap_or(0)))
        .collect();

    let mut change_problem: Option<String> = None;
    let mut sapling_in = 0u64;
    let mut foreign_spend = false;
    let mut forged_value = false;
    let mut orchard_payments = expected.orchard_payments.clone();
    let mut orchard_change = 0u64;
    let mut foreign_change = false;
    let mut orchard_in = 0u64;
    let mut orchard_out = 0u64;

    let mut match_orchard_actions =
        |pool: &str, bundle: &orchard::pczt::Bundle, problem: &mut Option<String>| {
            check_orchard_bundle(pool, bundle, owner, problem);
            for action in bundle.actions() {
                orchard_in += action.spend().value().map_or(0, |v| v.inner());
                let value = action.output().value().map_or(0, |v| v.inner());
                orchard_out += value;
                if value == 0 {
                    continue;
                }
                let recipient = action
                    .output()
                    .recipient()
                    .map(|r| r.to_raw_address_bytes());
                match recipient.and_then(|r| {
                    orchard_payments
                        .iter()
                        .position(|(a, v)| *a == r && *v == value)
                }) {
                    Some(i) => {
                        orchard_payments.remove(i);
                    }
                    None if recipient.is_some_and(|r| owner.owns_orchard(&r)) => {
                        orchard_change += value
                    }
                    None => foreign_change = true,
                }
            }
        };

    let verifier = Verifier::new(pczt)
        .with_transparent::<Infallible, _>(|bundle| {
            check_transparent_bundle(bundle, &scripts, owner, &mut change_problem);
            Ok(())
        })
        .map_err(|e| TxError::InvalidArgument(format!("transparent bundle: {e:?}")))?
        .with_orchard::<Infallible, _>(|bundle| {
            match_orchard_actions("Orchard", bundle, &mut change_problem);
            Ok(())
        })
        .map_err(|e| TxError::InvalidArgument(format!("orchard bundle: {e:?}")))?
        .with_ironwood::<Infallible, _>(|bundle| {
            match_orchard_actions("Ironwood", bundle, &mut change_problem);
            Ok(())
        })
        .map_err(|e| TxError::InvalidArgument(format!("ironwood bundle: {e:?}")))?
        .with_sapling::<Infallible, _>(|bundle| {
            check_sapling_outputs(bundle, owner, &mut change_problem);
            for spend in bundle.spends() {
                let value = spend.value().as_ref().map_or(0, |v| v.inner());
                if value == 0 {
                    continue;
                }
                forged_value |= spend.verify_cv().is_err();
                foreign_spend |= !owner.owns_sapling_spend(spend);
                sapling_in += value;
            }
            Ok(())
        })
        .map_err(|e| TxError::InvalidArgument(format!("sapling bundle: {e:?}")))?;

    if let Some(what) = change_problem {
        return Err(TxError::Verifier(format!(
            "verifier: {what}; refusing to sign or broadcast"
        )));
    }
    if expiry < expected.min_target_height || expiry > expected.expiry_height {
        return Err(mismatch("the expiry height"));
    }

    let mut want: Vec<(Vec<u8>, u64)> = expected.transparent_outputs.clone();
    let mut have = transparent_outputs_raw;
    for (script, value) in want.iter().filter(|(s, _)| !s.is_empty()) {
        match have.iter().position(|(s, v)| s == script && v == value) {
            Some(i) => {
                have.remove(i);
            }
            None => return Err(mismatch("a transparent output")),
        }
    }
    want.retain(|(s, _)| s.is_empty());
    for (_, value) in &want {
        match have
            .iter()
            .position(|(s, v)| v == value && owner.owns_script(s))
        {
            Some(i) => {
                have.remove(i);
            }
            None => return Err(mismatch("transparent change")),
        }
    }
    if !have.is_empty() {
        return Err(mismatch("an extra transparent output"));
    }

    let mut sapling_payments = expected.sapling_payments.clone();
    let mut sapling_change = 0u64;
    let mut sapling_out = 0u64;
    for (recipient, value) in sapling_outputs_raw {
        sapling_out += value;
        if value == 0 {
            continue;
        }
        match recipient.and_then(|r| {
            sapling_payments
                .iter()
                .position(|(a, v)| *a == r && *v == value)
        }) {
            Some(i) => {
                sapling_payments.remove(i);
            }
            None if recipient.is_some_and(|r| owner.owns_sapling(&r)) => sapling_change += value,
            None => return Err(mismatch("a Sapling change output (not this key's)")),
        }
    }
    if !sapling_payments.is_empty() || sapling_change != expected.sapling_change {
        return Err(mismatch("a Sapling output"));
    }
    if forged_value {
        return Err(mismatch(
            "a Sapling spend's value (it does not open its commitment)",
        ));
    }
    if foreign_spend {
        return Err(mismatch("a Sapling spend (not this key's note)"));
    }
    if foreign_change {
        return Err(mismatch("an Orchard change output (not this key's)"));
    }
    if !orchard_payments.is_empty() || orchard_change != expected.orchard_change {
        return Err(mismatch("an Orchard output"));
    }

    let fee = (transparent_in + sapling_in + orchard_in)
        .checked_sub(transparent_out + sapling_out + orchard_out)
        .ok_or_else(|| mismatch("the balance (outputs exceed inputs)"))?;
    if fee != expected.fee {
        return Err(mismatch("the fee"));
    }
    Ok(verifier.finish())
}

/// Step 7: Spend Finalizer, Transaction Extractor (proofs verified with the
/// keys in `provers`), and the wallet's own record of the transaction.
pub fn extract_and_store(
    wallet: &mut Wallet,
    pczt: Pczt,
    provers: &Provers,
) -> Result<(TxId, Vec<u8>), TxError> {
    let needs_sapling = !pczt.sapling().spends().is_empty() || !pczt.sapling().outputs().is_empty();
    let sapling_vks = needs_sapling.then(|| provers.sapling().verifying_keys());
    let (_, orchard_vk) = provers.orchard();
    let params = *wallet.params();
    let txid = extract_and_store_transaction_from_pczt::<_, Infallible>(
        wallet,
        &params,
        pczt,
        sapling_vks.as_ref().map(|(s, o)| (s, o)),
        Some(orchard_vk),
    )
    .map_err(|e| {
        wallet_api_error(
            e,
            "no chain tip to check the transaction against",
            "extracting the transaction",
        )
    })?;
    let (_, raw) = stored_transaction(wallet, txid)?;
    Ok((txid, raw))
}
