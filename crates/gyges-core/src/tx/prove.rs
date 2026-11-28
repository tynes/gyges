//! Step 4 of the transaction pipeline: Prover role and Sapling proof
//! generation key insertion.

use std::convert::Infallible;
use std::fmt;
use std::sync::OnceLock;

use orchard::circuit::{OrchardCircuitVersion, ProvingKey, VerifyingKey};
use pczt::Pczt;
use pczt::roles::prover::Prover;
use pczt::roles::updater::Updater;
use pczt::roles::verifier::Verifier;
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_primitives::transaction::components::orchard::bundle_version_for_branch;
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::consensus::BranchId;

use super::{TxError, internal};

/// The proving and verifying keys, built on first use and kept for the
/// daemon's lifetime.
#[derive(Default)]
pub struct Provers {
    orchard: OnceLock<(ProvingKey, VerifyingKey)>,
    sapling: OnceLock<LocalTxProver>,
}

impl fmt::Debug for Provers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provers")
            .field("orchard_built", &self.orchard.get().is_some())
            .field("sapling_built", &self.sapling.get().is_some())
            .finish()
    }
}

impl Provers {
    pub fn new() -> Self {
        Self::default()
    }

    /// The Orchard keys for the circuit that can currently be proven.
    pub fn orchard(&self) -> &(ProvingKey, VerifyingKey) {
        self.orchard.get_or_init(|| {
            let version = OrchardCircuitVersion::PostNu6_3;
            let t0 = std::time::Instant::now();
            let pk = ProvingKey::build(version).expect("the current circuit supports proving");
            let prepared = pk.prepare_proving();
            let vk = VerifyingKey::build(version);
            tracing::info!(
                ms = t0.elapsed().as_millis(),
                prepared,
                "orchard proving key built"
            );
            (pk, vk)
        })
    }

    /// The bundled Sapling prover.
    pub fn sapling(&self) -> &LocalTxProver {
        self.sapling.get_or_init(|| {
            let t0 = std::time::Instant::now();
            let p = LocalTxProver::bundled();
            tracing::info!(ms = t0.elapsed().as_millis(), "sapling parameters loaded");
            p
        })
    }
}

/// What [`prove`] had to prove, for the `Proving` progress events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProvingWork {
    pub orchard_actions: u32,
    pub ironwood_actions: u32,
    pub sapling_spends: u32,
    pub sapling_outputs: u32,
}

/// What a PCZT needs proven, before doing it.
pub fn proving_work(pczt: &Pczt) -> ProvingWork {
    ProvingWork {
        orchard_actions: pczt.orchard().actions().len() as u32,
        ironwood_actions: pczt.ironwood().actions().len() as u32,
        sapling_spends: pczt.sapling().spends().len() as u32,
        sapling_outputs: pczt.sapling().outputs().len() as u32,
    }
}

/// `UNSUPPORTED_POOL` for a PCZT with a Sapling spend that does not carry
/// its proof generation key (every real spend before
/// [`insert_proof_generation_keys`]; a dummy carries its own).
pub fn refuse_unkeyed_sapling_spends(pczt: Pczt) -> Result<Pczt, TxError> {
    if pczt.sapling().spends().is_empty() {
        return Ok(pczt);
    }
    let mut unkeyed = 0;
    let pczt = Verifier::new(pczt)
        .with_sapling::<Infallible, _>(|bundle| {
            unkeyed = bundle
                .spends()
                .iter()
                .filter(|s| s.proof_generation_key().is_none())
                .count();
            Ok(())
        })
        .map_err(|e| TxError::InvalidArgument(format!("sapling bundle: {e:?}")))?
        .finish();
    if unkeyed > 0 {
        return Err(TxError::UnsupportedPool(format!(
            "this PCZT spends {unkeyed} Sapling note(s); a Sapling spend is proven and signed only inside `gyges tx send` on the key that owns it (docs/security.md §6 item 1)"
        )));
    }
    Ok(pczt)
}

/// The Sapling full viewing key and proof generation key of the account in
/// each ZIP 32 scope, external first.
fn sapling_scopes(
    usk: &UnifiedSpendingKey,
) -> [(sapling::keys::FullViewingKey, sapling::ProofGenerationKey); 2] {
    let external = usk.sapling();
    let internal = external.derive_internal();
    [external, &internal].map(|k| {
        (
            sapling::keys::FullViewingKey::from_expanded_spending_key(&k.expsk),
            k.expsk.proof_generation_key(),
        )
    })
}

/// Step 4a, for a proposal that spends Sapling notes (Q-K3,
/// docs/security.md §6 item 1): the Updater role sets each spend's
/// `proof_generation_key` from the unlocked spending key.
pub fn insert_proof_generation_keys(pczt: Pczt, usk: &UnifiedSpendingKey) -> Result<Pczt, TxError> {
    if pczt.sapling().spends().is_empty() {
        return Ok(pczt);
    }
    let scopes = sapling_scopes(usk);
    let mut foreign = None;
    let updater = Updater::new(pczt)
        .update_sapling_with(|mut u| {
            let mut picks = Vec::new();
            for (i, spend) in u.bundle().spends().iter().enumerate() {
                if spend.proof_generation_key().is_some() {
                    continue;
                }
                match scopes
                    .iter()
                    .position(|(fvk, _)| spend.verify_nullifier(Some(fvk)).is_ok())
                {
                    Some(scope) => picks.push((i, scope)),
                    None => {
                        foreign = Some(i);
                        return Ok(());
                    }
                }
            }
            for (i, scope) in picks {
                let pgk = scopes[scope].1.clone();
                u.update_spend_with(i, |mut s| s.set_proof_generation_key(pgk))?;
            }
            Ok(())
        })
        .map_err(|e| TxError::Internal(format!("updating the Sapling bundle: {e:?}")))?;
    if let Some(i) = foreign {
        return Err(TxError::InvalidArgument(format!(
            "Sapling spend {i} is not a note of this key; it cannot be proven here"
        )));
    }
    Ok(updater.finish())
}

/// Step 4: the Prover role. Orchard and Ironwood bundles share the Orchard
/// circuit and proving key.
pub fn prove(pczt: Pczt, provers: &Provers) -> Result<Pczt, TxError> {
    let branch = BranchId::try_from(*pczt.global().consensus_branch_id())
        .map_err(|e| internal("unknown consensus branch in the PCZT", e))?;
    let pczt = refuse_unkeyed_sapling_spends(pczt)?;
    let mut prover = Prover::new(pczt);
    if prover.requires_orchard_proof() || prover.requires_ironwood_proof() {
        let version = bundle_version_for_branch(branch, orchard::ValuePool::Orchard)
            .ok_or_else(|| {
                TxError::Internal(format!("branch {branch:?} has no Orchard bundle version"))
            })?
            .circuit_version();
        if version != OrchardCircuitVersion::PostNu6_3 {
            return Err(TxError::Internal(format!(
                "the PCZT needs Orchard circuit {version:?}, which this build cannot prove"
            )));
        }
        let (pk, _) = provers.orchard();
        if prover.requires_orchard_proof() {
            prover = prover
                .create_orchard_proof(pk)
                .map_err(|e| TxError::Internal(format!("orchard proving failed: {e:?}")))?;
        }
        if prover.requires_ironwood_proof() {
            prover = prover
                .create_ironwood_proof(pk)
                .map_err(|e| TxError::Internal(format!("ironwood proving failed: {e:?}")))?;
        }
    }
    if prover.requires_sapling_proofs() {
        let sapling = provers.sapling();
        prover = prover
            .create_sapling_proofs(sapling, sapling)
            .map_err(|e| TxError::Internal(format!("sapling proving failed: {e:?}")))?;
    }
    Ok(prover.finish())
}
