//! Step 5 of the transaction pipeline: Signer role and transparent BIP 44
//! path resolution.

use std::convert::Infallible;

use pczt::Pczt;
use pczt::roles::signer::Signer;
use pczt::roles::verifier::Verifier;
use transparent::keys::{NonHardenedChildIndex, TransparentKeyScope};
use zcash_client_backend::wallet::TransparentAddressSource;
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_protocol::consensus::Parameters as _;

use super::prove::refuse_unkeyed_sapling_spends;
use super::verify::{Owner, check_change};
use super::{Receivers, TxError, account_of, internal, transparent_receivers};
use crate::network::ConsensusParams;
use crate::registry::Wallet;

/// Who signs: the seed fingerprint and account a transparent input's BIP 44
/// derivation must name for this key to sign it.
#[derive(Clone, Copy, Debug)]
pub struct SignerId {
    pub params: ConsensusParams,
    pub seed_fingerprint: zip32::fingerprint::SeedFingerprint,
    pub account: zip32::AccountId,
    /// SLIP-44 coin type of the network (133 mainnet, 1 testnet and regtest).
    pub coin_type: u32,
}

impl SignerId {
    /// From a profile that derives from a seed (`local-seed`, `signer-only`).
    pub fn of(profile: &crate::KeyProfile, params: &ConsensusParams) -> Result<Self, TxError> {
        use zcash_protocol::consensus::NetworkConstants as _;
        let bytes = profile
            .seed_fingerprint()
            .ok_or_else(|| TxError::Internal("this profile has no seed fingerprint".into()))?;
        let account = crate::vault::account_id(profile.account_index())
            .map_err(|e| TxError::Internal(e.to_string()))?;
        Ok(Self {
            params: *params,
            seed_fingerprint: zip32::fingerprint::SeedFingerprint::from_bytes(bytes),
            account,
            coin_type: params.network_type().coin_type(),
        })
    }
}

/// The non-hardened tail of a BIP 44 path: scope and address index.
pub(crate) type Bip44Path = (TransparentKeyScope, NonHardenedChildIndex);

/// The `(scope, address_index)` each transparent input's BIP 44 derivation
/// names for `fingerprint` / `coin_type` (optionally filtered to `account`),
/// in input order. Read through the Verifier role, the only place the `pczt`
/// crate exposes the field.
pub(crate) fn transparent_derivations(
    pczt: Pczt,
    fingerprint: &zip32::fingerprint::SeedFingerprint,
    coin_type: u32,
    account: Option<zip32::AccountId>,
) -> Result<(Pczt, Vec<Option<Bip44Path>>), TxError> {
    let coin = bip32::ChildNumber(coin_type | bip32::ChildNumber::HARDENED_FLAG);
    let mut found = Vec::new();
    let verifier = Verifier::new(pczt)
        .with_transparent::<Infallible, _>(|bundle| {
            for input in bundle.inputs() {
                found.push(input.bip32_derivation().values().find_map(|d| {
                    d.extract_bip_44_fields(fingerprint, coin)
                        .filter(|(acct, _, _)| account.is_none_or(|want| *acct == want))
                        .map(|(_, scope, index)| (scope, index))
                }));
            }
            Ok(())
        })
        .map_err(|e| TxError::InvalidArgument(format!("transparent bundle: {e:?}")))?;
    Ok((verifier.finish(), found))
}

/// Step 5: the Signer role.
pub fn sign(
    wallet: Option<&Wallet>,
    pczt: Pczt,
    usk: &UnifiedSpendingKey,
    signer: &SignerId,
) -> Result<Pczt, TxError> {
    let mut transparent_keys = Vec::new();
    let pczt = if pczt.transparent().inputs().is_empty() {
        pczt
    } else {
        let scripts: Vec<_> = pczt
            .transparent()
            .inputs()
            .iter()
            .map(|i| i.script_pubkey().clone())
            .collect();
        let (pczt, derivations) = transparent_derivations(
            pczt,
            &signer.seed_fingerprint,
            signer.coin_type,
            Some(signer.account),
        )?;
        let mut receivers = None;
        for (i, (script, derivation)) in scripts.iter().zip(derivations).enumerate() {
            let (scope, index) = match (derivation, wallet) {
                (Some(path), _) => path,
                (None, Some(wallet)) => {
                    if receivers.is_none() {
                        receivers = Some(transparent_receivers(wallet, account_of(wallet)?)?);
                    }
                    wallet_path(receivers.as_ref().expect("set above"), script, i)?
                }
                (None, None) => {
                    return Err(TxError::InvalidArgument(format!(
                        "transparent input {i} carries no BIP 44 derivation for this key's seed and account; it cannot be signed here"
                    )));
                }
            };
            let sk = usk
                .transparent()
                .derive_secret_key(scope, index)
                .map_err(|e| internal("transparent key derivation", e))?;
            transparent_keys.push((i, sk));
        }
        pczt
    };

    let pczt = refuse_unkeyed_sapling_spends(pczt)?;
    let pczt = check_change(pczt, &Owner::of_usk(&signer.params, usk, wallet)?)?;

    let mut signer = Signer::new(pczt)
        .map_err(|e| TxError::Internal(format!("the PCZT cannot be signed: {e:?}")))?;
    let ask = orchard::keys::SpendAuthorizingKey::from(usk.orchard());
    sign_each("orchard", |i| signer.sign_orchard(i, &ask))?;
    sign_each("ironwood", |i| signer.sign_ironwood(i, &ask))?;
    sign_each("sapling", |i| {
        signer.sign_sapling(i, &usk.sapling().expsk.ask)
    })?;
    for (index, sk) in &transparent_keys {
        signer
            .sign_transparent(*index, sk)
            .map_err(|e| TxError::Internal(format!("transparent signing failed: {e:?}")))?;
    }
    Ok(signer.finish())
}

/// Sign every spend of one pool, skipping spends that are not ours or dummies.
fn sign_each(
    pool: &str,
    mut sign: impl FnMut(usize) -> Result<(), pczt::roles::signer::Error>,
) -> Result<(), TxError> {
    use orchard::pczt::SignerError::WrongSpendAuthorizingKey as WrongOrchardKey;
    use pczt::roles::signer::Error as SignErr;
    use sapling::pczt::SignerError::WrongSpendAuthorizingKey as WrongSaplingKey;
    for index in 0.. {
        match sign(index) {
            Err(SignErr::InvalidIndex) => break,
            Ok(())
            | Err(SignErr::OrchardSign(WrongOrchardKey))
            | Err(SignErr::IronwoodSign(WrongOrchardKey))
            | Err(SignErr::SaplingSign(WrongSaplingKey)) => {}
            Err(e) => return Err(TxError::Internal(format!("{pool} signing failed: {e:?}"))),
        }
    }
    Ok(())
}

/// The derivation of the wallet address `script` pays, for an input without
/// a BIP 44 derivation of its own.
fn wallet_path(receivers: &Receivers, script: &[u8], i: usize) -> Result<Bip44Path, TxError> {
    let addr = gyges_chain::compact::address_of_script(script).ok_or_else(|| {
        TxError::Internal(format!("transparent input {i} has an unrecognised script"))
    })?;
    let meta = receivers.get(&addr).ok_or_else(|| {
        TxError::Internal(format!(
            "transparent input {i} pays an address this wallet does not own"
        ))
    })?;
    #[allow(unreachable_patterns)]
    match meta.source() {
        TransparentAddressSource::Derived {
            scope,
            address_index,
        } => Ok((*scope, *address_index)),
        _ => Err(TxError::Internal(format!(
            "transparent input {i} is at an address without a derivation path"
        ))),
    }
}
