//! What a `.pczt` file carries beyond the transaction (docs/architecture.md Components §3.5,
//! docs/interface.md API §7.1, docs/interface.md CLI §2.6): the ZIP 374 global `proprietary` tags
//! `gyges.key_id`, `gyges.network` and `gyges.session_id`, the bytes on the
//! wire, and the two views `pczt inspect` renders: the proposal as the file
//! itself implies it (inputs, outputs, fee, expiry), and which roles have
//! run over it.

use pczt::Pczt;
use pczt::roles::updater::Updater;
use pczt::roles::verifier::Verifier;
use zcash_keys::address::{Address, UnifiedAddress};
use zcash_protocol::consensus::Parameters as _;

use crate::Pool;
use crate::network::{ConsensusParams, Network};
use crate::tx::{InputSummary, OutputSummary, ProposalSummary, StepSummary};

/// Why a PCZT I/O or inspection operation failed.
#[derive(Debug, thiserror::Error)]
pub enum PcztError {
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    Internal(String),
}

/// The global `proprietary` keys `pczt create` writes.
pub const TAG_KEY_ID: &str = "gyges.key_id";
pub const TAG_NETWORK: &str = "gyges.network";
pub const TAG_SESSION_ID: &str = "gyges.session_id";

/// The three tags, as read from or written to a PCZT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tags {
    pub key_id: String,
    pub network: Network,
    /// 32 hex characters; names the stored proposal `BroadcastPczt`
    /// verifies against.
    pub session_id: String,
}

/// A fresh session id: 16 random bytes, hex.
pub fn new_session_id() -> String {
    hex::encode(crate::random_bytes::<16>())
}

/// The Updater role, writing the three tags.
pub fn tag(pczt: Pczt, tags: &Tags) -> Pczt {
    Updater::new(pczt)
        .update_global_with(|mut g| {
            g.set_proprietary(TAG_KEY_ID.into(), tags.key_id.as_bytes().to_vec());
            g.set_proprietary(TAG_NETWORK.into(), tags.network.name().as_bytes().to_vec());
            g.set_proprietary(TAG_SESSION_ID.into(), tags.session_id.as_bytes().to_vec());
        })
        .finish()
}

/// The tags of a PCZT; `INVALID_ARGUMENT` when any is missing or malformed.
pub fn tags_of(pczt: &Pczt) -> Result<Tags, PcztError> {
    let map = pczt.global().proprietary();
    let text = |key: &str| -> Result<String, PcztError> {
        let bytes = map.get(key).ok_or_else(|| {
            PcztError::InvalidArgument(format!(
                "the PCZT carries no `{key}` in its proprietary map; it was not written by `gyges pczt create`"
            ))
        })?;
        String::from_utf8(bytes.clone())
            .map_err(|_| PcztError::InvalidArgument(format!("the PCZT's `{key}` is not UTF-8")))
    };
    let key_id = text(TAG_KEY_ID)?;
    let network_name = text(TAG_NETWORK)?;
    let network: Network = network_name.parse().map_err(|_| {
        PcztError::InvalidArgument(format!(
            "the PCZT names an unknown network `{network_name}`"
        ))
    })?;
    let session_id = text(TAG_SESSION_ID)?;
    if session_id.len() != 32 || !session_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PcztError::InvalidArgument(
            "the PCZT's `gyges.session_id` is not 32 hex characters".into(),
        ));
    }
    Ok(Tags {
        key_id,
        network,
        session_id,
    })
}

/// Bytes → PCZT (`INVALID_ARGUMENT` on anything that is not one).
pub fn parse(bytes: &[u8]) -> Result<Pczt, PcztError> {
    if bytes.is_empty() {
        return Err(PcztError::InvalidArgument("the PCZT is empty".into()));
    }
    Pczt::parse(bytes).map_err(|e| PcztError::InvalidArgument(format!("not a PCZT: {e:?}")))
}

/// PCZT → bytes, in the `pczt` crate's own encoding.
pub fn serialize(pczt: Pczt) -> Result<Vec<u8>, PcztError> {
    pczt.serialize()
        .map_err(|e| PcztError::Internal(format!("serialising the PCZT: {e:?}")))
}

/// The ZIP 374 roles whose output can be seen in a PCZT, in pipeline order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Creator,
    Constructor,
    IoFinalizer,
    Updater,
    Prover,
    Signer,
    SpendFinalizer,
}

/// One pool's inputs, outputs, proofs and signatures (`PcztPoolState` on
/// the wire). Only pools with data are listed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolState {
    pub pool: Pool,
    /// Non-dummy spends (transparent inputs; shielded spends with value).
    pub spends: u32,
    pub outputs: u32,
    pub proofs_present: bool,
    pub signatures_present: u32,
    /// Every transparent input and every shielded action needs one.
    pub signatures_required: u32,
}

/// Everything `pczt inspect` shows besides the tags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspection {
    pub summary: ProposalSummary,
    pub roles: Vec<Role>,
    pub pools: Vec<PoolState>,
}

impl Inspection {
    /// Every pool with data has its proofs.
    pub fn is_proven(&self) -> bool {
        self.pools.iter().all(|p| p.proofs_present)
    }

    /// Every required signature is there.
    pub fn is_signed(&self) -> bool {
        self.pools
            .iter()
            .all(|p| p.signatures_present >= p.signatures_required)
    }
}

/// One shielded output as the parsed bundle shows it.
struct ShieldedOut {
    value: u64,
    user_address: Option<String>,
    has_memo: bool,
}

/// Extracted bundle inspection facts from one pass over the parsed PCZT.
struct BundleFacts {
    has_transparent: bool,
    has_sapling: bool,
    has_orchard: bool,
    has_ironwood: bool,
    t_sigs: u32,
    t_finalized: u32,
    t_outputs: Vec<(Option<String>, bool)>,
    orchard_in: (u32, u64),
    ironwood_in: (u32, u64),
    orchard_outs: Vec<ShieldedOut>,
    ironwood_outs: Vec<ShieldedOut>,
    orchard_sigs: u32,
    ironwood_sigs: u32,
    sapling_in: (u32, u64),
    sapling_proofs: u32,
    sapling_sigs: u32,
}

fn memo_flags(bundle: &pczt::orchard::Bundle) -> Vec<bool> {
    bundle
        .actions()
        .iter()
        .map(|a| match a.output().enc_ciphertext() {
            pczt::orchard::EncCiphertext::MemoPlaintext(m) => !m.as_stripped_bytes().is_empty(),
            pczt::orchard::EncCiphertext::Encrypted(_) => false,
        })
        .collect()
}

fn scan_orchard_actions(
    bundle: &orchard::pczt::Bundle,
    memos: &[bool],
    inputs: &mut (u32, u64),
    outs: &mut Vec<ShieldedOut>,
    sigs: &mut u32,
) {
    for (i, action) in bundle.actions().iter().enumerate() {
        let spent = action.spend().value().map_or(0, |v| v.inner());
        if spent > 0 {
            inputs.0 += 1;
            inputs.1 += spent;
        }
        if action.spend().spend_auth_sig().is_some() {
            *sigs += 1;
        }
        outs.push(ShieldedOut {
            value: action.output().value().map_or(0, |v| v.inner()),
            user_address: action.output().user_address().clone(),
            has_memo: memos.get(i).copied().unwrap_or(false),
        });
    }
}

fn extract_bundle_facts(pczt: &Pczt) -> Result<BundleFacts, PcztError> {
    let mut facts = BundleFacts {
        has_orchard: !pczt.orchard().actions().is_empty(),
        has_ironwood: !pczt.ironwood().actions().is_empty(),
        has_sapling: !pczt.sapling().spends().is_empty() || !pczt.sapling().outputs().is_empty(),
        has_transparent: !pczt.transparent().inputs().is_empty()
            || !pczt.transparent().outputs().is_empty(),
        t_sigs: 0,
        t_finalized: 0,
        t_outputs: Vec::new(),
        orchard_in: (0, 0),
        ironwood_in: (0, 0),
        orchard_outs: Vec::new(),
        ironwood_outs: Vec::new(),
        orchard_sigs: 0,
        ironwood_sigs: 0,
        sapling_in: (0, 0),
        sapling_proofs: 0,
        sapling_sigs: 0,
    };

    let orchard_memos = memo_flags(pczt.orchard());
    let ironwood_memos = memo_flags(pczt.ironwood());

    let verifier = Verifier::new(pczt.clone());
    let verifier = if facts.has_transparent {
        verifier
            .with_transparent::<String, _>(|bundle| {
                for input in bundle.inputs() {
                    if input.script_sig().is_some() {
                        facts.t_finalized += 1;
                        facts.t_sigs += 1;
                    } else if !input.partial_signatures().is_empty() {
                        facts.t_sigs += 1;
                    }
                }
                for output in bundle.outputs() {
                    facts.t_outputs.push((
                        output.user_address().clone(),
                        !output.bip32_derivation().is_empty(),
                    ));
                }
                Ok(())
            })
            .map_err(|e| PcztError::InvalidArgument(format!("transparent bundle: {e:?}")))?
    } else {
        verifier
    };
    let verifier = if facts.has_orchard {
        verifier
            .with_orchard::<String, _>(|bundle| {
                scan_orchard_actions(
                    bundle,
                    &orchard_memos,
                    &mut facts.orchard_in,
                    &mut facts.orchard_outs,
                    &mut facts.orchard_sigs,
                );
                Ok(())
            })
            .map_err(|e| PcztError::InvalidArgument(format!("orchard bundle: {e:?}")))?
    } else {
        verifier
    };
    let verifier = if facts.has_ironwood {
        verifier
            .with_ironwood::<String, _>(|bundle| {
                scan_orchard_actions(
                    bundle,
                    &ironwood_memos,
                    &mut facts.ironwood_in,
                    &mut facts.ironwood_outs,
                    &mut facts.ironwood_sigs,
                );
                Ok(())
            })
            .map_err(|e| PcztError::InvalidArgument(format!("ironwood bundle: {e:?}")))?
    } else {
        verifier
    };
    if facts.has_sapling {
        verifier
            .with_sapling::<String, _>(|bundle| {
                for s in bundle.spends() {
                    let spent = s.value().as_ref().map_or(0, |v| v.inner());
                    if spent > 0 {
                        facts.sapling_in.0 += 1;
                        facts.sapling_in.1 += spent;
                    }
                    facts.sapling_proofs += u32::from(s.zkproof().is_some());
                    facts.sapling_sigs += u32::from(s.spend_auth_sig().is_some());
                }
                for o in bundle.outputs() {
                    facts.sapling_proofs += u32::from(o.zkproof().is_some());
                }
                Ok(())
            })
            .map_err(|e| PcztError::InvalidArgument(format!("sapling bundle: {e:?}")))?;
    }
    Ok(facts)
}

fn build_summary(params: &ConsensusParams, pczt: &Pczt, facts: &BundleFacts) -> ProposalSummary {
    let mut inputs = Vec::new();
    let t_in: u64 = pczt.transparent().inputs().iter().map(|i| *i.value()).sum();
    if !pczt.transparent().inputs().is_empty() {
        inputs.push(InputSummary {
            pool: Pool::Transparent,
            count: pczt.transparent().inputs().len() as u32,
            value: t_in,
        });
    }
    let sapling_spends = pczt.sapling().spends().len() as u32;
    if sapling_spends > 0 {
        inputs.push(InputSummary {
            pool: Pool::Sapling,
            count: facts.sapling_in.0.max(sapling_spends),
            value: facts.sapling_in.1,
        });
    }
    for (pool, (count, value)) in [
        (Pool::Orchard, facts.orchard_in),
        (Pool::Ironwood, facts.ironwood_in),
    ] {
        if count > 0 {
            inputs.push(InputSummary { pool, count, value });
        }
    }

    let mut outputs = Vec::new();
    let mut t_out = 0u64;
    for (i, out) in pczt.transparent().outputs().iter().enumerate() {
        t_out += *out.value();
        let (user_address, owned) = facts.t_outputs.get(i).cloned().unwrap_or((None, false));
        let address = user_address.unwrap_or_else(|| {
            gyges_chain::compact::address_of_script(out.script_pubkey()).map_or_else(
                || "unrecognised script".to_string(),
                |a| gyges_chain::compact::encode_transparent_address(params.network_type(), &a),
            )
        });
        let is_change = owned && facts.t_outputs[i].0.is_none();
        outputs.push(OutputSummary {
            address: if is_change { "change".into() } else { address },
            pool: Pool::Transparent,
            value: *out.value(),
            is_change,
            is_ephemeral: false,
            has_memo: false,
        });
    }
    let mut sapling_out = 0u64;
    for out in pczt.sapling().outputs() {
        let value = out.value().unwrap_or(0);
        sapling_out += value;
        let address = out
            .recipient()
            .and_then(|r| sapling::PaymentAddress::from_bytes(&r))
            .and_then(|a| UnifiedAddress::from_receivers(None, Some(a), None))
            .map(|ua| Address::Unified(ua).encode(params));
        outputs.push(OutputSummary {
            address: address.clone().unwrap_or_else(|| "change".into()),
            pool: Pool::Sapling,
            value,
            is_change: address.is_none(),
            is_ephemeral: false,
            has_memo: false,
        });
    }
    let mut shielded_out = 0u64;
    for (pool, outs) in [
        (Pool::Orchard, &facts.orchard_outs),
        (Pool::Ironwood, &facts.ironwood_outs),
    ] {
        for o in outs {
            shielded_out += o.value;
            let is_change = o.user_address.is_none();
            outputs.push(OutputSummary {
                address: o.user_address.clone().unwrap_or_else(|| "change".into()),
                pool,
                value: o.value,
                is_change,
                is_ephemeral: false,
                has_memo: o.has_memo,
            });
        }
    }

    let total_in = t_in + facts.sapling_in.1 + facts.orchard_in.1 + facts.ironwood_in.1;
    let total_out = t_out + sapling_out + shielded_out;
    let fee = total_in.saturating_sub(total_out);
    let transparent_only = !(facts.has_orchard || facts.has_ironwood || facts.has_sapling);
    let total_debit = outputs
        .iter()
        .filter(|o| !o.is_change)
        .map(|o| o.value)
        .sum::<u64>()
        + fee;
    let step = StepSummary {
        inputs,
        outputs,
        fee,
        transparent_only,
    };
    ProposalSummary {
        steps: vec![step],
        total_debit,
        total_fee: fee,
        anchor_height: 0,
        expiry_height: *pczt.global().expiry_height(),
        min_confirmations: 0,
        upstream: Vec::new(),
    }
}

fn build_pool_states(pczt: &Pczt, facts: &BundleFacts) -> Vec<PoolState> {
    let mut pools = Vec::new();
    if facts.has_transparent {
        let n = pczt.transparent().inputs().len() as u32;
        pools.push(PoolState {
            pool: Pool::Transparent,
            spends: n,
            outputs: pczt.transparent().outputs().len() as u32,
            proofs_present: true,
            signatures_present: facts.t_sigs,
            signatures_required: n,
        });
    }
    if facts.has_sapling {
        let sapling_spends = pczt.sapling().spends().len() as u32;
        let sapling_outputs = pczt.sapling().outputs().len() as u32;
        pools.push(PoolState {
            pool: Pool::Sapling,
            spends: sapling_spends,
            outputs: sapling_outputs,
            proofs_present: facts.sapling_proofs == sapling_spends + sapling_outputs,
            signatures_present: facts.sapling_sigs,
            signatures_required: sapling_spends,
        });
    }
    if facts.has_orchard {
        let actions = pczt.orchard().actions().len() as u32;
        pools.push(PoolState {
            pool: Pool::Orchard,
            spends: facts.orchard_in.0,
            outputs: actions,
            proofs_present: pczt.orchard().zkproof().is_some(),
            signatures_present: facts.orchard_sigs,
            signatures_required: actions,
        });
    }
    if facts.has_ironwood {
        let actions = pczt.ironwood().actions().len() as u32;
        pools.push(PoolState {
            pool: Pool::Ironwood,
            spends: facts.ironwood_in.0,
            outputs: actions,
            proofs_present: pczt.ironwood().zkproof().is_some(),
            signatures_present: facts.ironwood_sigs,
            signatures_required: actions,
        });
    }
    pools
}

fn infer_roles(pczt: &Pczt, facts: &BundleFacts, pools: &[PoolState]) -> Vec<Role> {
    let global = pczt.global();
    let mut roles = vec![Role::Creator];
    let any_data =
        facts.has_transparent || facts.has_sapling || facts.has_orchard || facts.has_ironwood;
    if any_data {
        roles.push(Role::Constructor);
    }
    let shielded = facts.has_sapling || facts.has_orchard || facts.has_ironwood;
    if (shielded && !global.shielded_modifiable())
        || (!shielded && !global.inputs_modifiable() && !global.outputs_modifiable())
    {
        roles.push(Role::IoFinalizer);
    }
    if global.proprietary().contains_key(TAG_KEY_ID) {
        roles.push(Role::Updater);
    }
    if any_data && pools.iter().all(|p| p.proofs_present) {
        roles.push(Role::Prover);
    }
    if any_data
        && pools
            .iter()
            .all(|p| p.signatures_present >= p.signatures_required)
    {
        roles.push(Role::Signer);
    }
    if facts.has_transparent && facts.t_finalized == pczt.transparent().inputs().len() as u32 {
        roles.push(Role::SpendFinalizer);
    }
    roles
}

/// The proposal the file implies, and the roles' progress. The anchor
/// height and `min_confirmations` are not in a PCZT (only the anchor root
/// is) and are reported as 0.
pub fn inspect(params: &ConsensusParams, pczt: &Pczt) -> Result<Inspection, PcztError> {
    let facts = extract_bundle_facts(pczt)?;
    let summary = build_summary(params, pczt, &facts);
    let pools = build_pool_states(pczt, &facts);
    let roles = infer_roles(pczt, &facts, &pools);
    Ok(Inspection {
        summary,
        roles,
        pools,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_are_32_hex_and_unique() {
        let a = new_session_id();
        let b = new_session_id();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn garbage_is_not_a_pczt() {
        assert!(matches!(parse(b""), Err(PcztError::InvalidArgument(_))));
        assert!(matches!(
            parse(b"not a pczt at all"),
            Err(PcztError::InvalidArgument(_))
        ));
    }
}
