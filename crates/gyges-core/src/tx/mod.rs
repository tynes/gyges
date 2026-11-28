//! The `TxEngine` (docs/architecture.md Components §2.1, §3.2; docs/interface.md API §4.1, §6.4;
//! docs/decisions.md Q-K3, Q-K7): one send, from a recipient and an amount to a
//! raw transaction the node can take.
//!
//! The steps are the ZIP 374 roles, each a function here so that the
//! daemon can emit a stream event between them and pause for the signature:
//!
//! 1. [`propose_send`] / [`propose_shield`] — `propose_transfer` /
//!    `propose_shielding` with the greedy input selector, ZIP 317 fees and
//!    single-output change; the profile's `spend_pools` decide which notes
//!    and UTXOs may fund it;
//! 2. [`summarize`] — the proposal as the user sees it (`Proposed`,
//!    `--dry-run`), including the upstream proto for `--json`;
//! 3. [`build_pczt`] — Creator, Constructor, IO Finalizer and Updater, all
//!    inside `create_pczt_from_proposal`;
//! 4. [`prove`] — the Prover role, which needs no secret for Orchard and
//!    transparent (Q-K3) and so runs while the vault is locked. A Sapling
//!    spend is the exception: its proof needs the proof generation key,
//!    which [`insert_proof_generation_keys`] derives from the unlocked
//!    spending key first (docs/security.md §6 item 1);
//! 5. [`sign`] — the Signer role with the `UnifiedSpendingKey` derived from
//!    the decrypted entropy; the key lives for this call only;
//! 6. [`verify`] — the Verifier role against what was proposed: a PCZT
//!    whose outputs, values or fee drifted from the approved proposal is
//!    never broadcast (Q-K7);
//! 7. [`extract_and_store`] — Spend Finalizer and Transaction Extractor,
//!    then the wallet records the transaction as its own (unmined) so that
//!    `balance` shows the pending spend and the scanner recognises it when
//!    it is mined.
//!
//! Everything runs synchronously against one key's wallet under its lock;
//! the daemon decides the threads. Nothing here touches the node: the
//! daemon broadcasts the bytes [`extract_and_store`] returns.

mod locks;
mod propose;
mod prove;
mod sign;
mod tex;
mod verify;

use std::convert::Infallible;
use std::fmt;

use zcash_client_backend::data_api::WalletRead as _;
use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;
use zcash_client_backend::fees::StandardFeeRule;
use zcash_client_backend::proposal::Proposal;
use zcash_client_sqlite::{AccountUuid, ReceivedNoteId};
use zcash_keys::address::Address;
use zcash_protocol::TxId;
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;

use crate::Pool;
use crate::network::ConsensusParams;
use crate::registry::Wallet;

pub use crate::balance::{BalanceSummary, PoolBalance, balance};
pub use locks::{BadInputRef, InputOptions, InputRef, SpendLock, clear_spend_locks};
pub use propose::{
    InputSummary, LONG_EXPIRY_PRE_NU7_BLOCKS, OutputSummary, ProposalSummary, SendRequest,
    StepSummary, build_pczt, build_single_step, default_expiry, expiry_after, long_expiry,
    propose_send, propose_shield, summarize,
};
pub use prove::{
    Provers, ProvingWork, insert_proof_generation_keys, prove, proving_work,
    refuse_unkeyed_sapling_spends,
};
#[cfg(any(test, feature = "test-util"))]
pub(crate) use sign::transparent_derivations;
pub use sign::{SignerId, sign};
pub use tex::{TexBuilt, TexStep2Params, build_tex_step2, create_tex_transactions, is_two_step};
pub use verify::{
    Expected, Owner, TRANSPARENT_CHANGE_SEARCH, check_change, extract_and_store, verify,
};

/// The longest memo `tx send --memo` accepts (docs/interface.md CLI §1.5).
pub const MAX_MEMO_BYTES: usize = 512;

/// Why a send could not be built, in the terms the daemon maps to
/// `GygesError` reasons (docs/interface.md API §3).
#[derive(Debug, thiserror::Error)]
pub enum TxError {
    /// `INSUFFICIENT_FUNDS`: both values in zatoshis.
    #[error("insufficient funds: {available} zatoshis available, {required} required")]
    InsufficientFunds { available: u64, required: u64 },
    /// `NOT_SYNCED`: the wallet has no chain tip or anchor to build on.
    #[error("the wallet has not scanned far enough to build a transaction: {0}")]
    NotSynced(String),
    /// `INVALID_ARGUMENT`: a bad address, amount or memo.
    #[error("{0}")]
    InvalidArgument(String),
    /// `UNSUPPORTED_POOL`.
    #[error("{0}")]
    UnsupportedPool(String),
    /// `INPUTS_RESERVED`: another spend in progress holds a lock on an
    /// output this one needs; retrying later can succeed.
    #[error("{0}")]
    InputsReserved(String),
    /// `INVALID_ARGUMENT`: the Verifier found the PCZT differs from the
    /// approved proposal (Q-K7); nothing is broadcast.
    #[error("{0}")]
    Verifier(String),
    /// `INTERNAL`: the wallet or the PCZT pipeline failed.
    #[error("{0}")]
    Internal(String),
}

pub(crate) fn internal(context: &str, e: impl fmt::Display) -> TxError {
    TxError::Internal(format!("{context}: {e}"))
}

/// What `tx send --amount` resolved to (docs/interface.md CLI §1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmountSpec {
    Zatoshis(Zatoshis),
    /// Every spendable zatoshi of the permitted pools minus the fee.
    Max,
}

/// A proposal with the wallet's note references (the only fee rule Gyges
/// uses is ZIP 317).
pub type SendProposal = Proposal<StandardFeeRule, ReceivedNoteId>;
/// A shielding proposal: transparent inputs only, so no note references.
pub type ShieldProposal = Proposal<StandardFeeRule, Infallible>;

/// Parse a recipient for the network. A ZIP 320 (`tex1`) recipient parses
/// like any other; `propose_send` then yields the two-step proposal of
/// docs/architecture.md Components §3.3.
pub fn parse_recipient(params: &ConsensusParams, s: &str) -> Result<Address, TxError> {
    let s = s.trim();
    Address::decode(params, s).ok_or_else(|| {
        TxError::InvalidArgument(
            "the recipient is not a valid address for this network".to_string(),
        )
    })
}

/// The recipient to pay when the sender picks the output pool (`tx send
/// --pool`, docs/interface.md CLI §2.5). A unified address is narrowed to its receiver
/// for `pool`; a single-pool address must already be of that pool. `None`
/// leaves the choice to the address, as upstream makes it: a unified
/// address with an Orchard receiver is paid into Ironwood.
///
/// Ironwood is reached through the Orchard receiver, so `Ironwood` keeps a
/// unified address whole (upstream picks that receiver first). `Orchard` is
/// refused: since NU6.3, active on every network Gyges runs on, the
/// Orchard turnstile forbids new value in the Orchard pool. A ZIP 320
/// (`tex1`) recipient is transparent and stays a two-step transfer.
pub fn recipient_for_pool(to: Address, pool: Option<Pool>) -> Result<Address, TxError> {
    let Some(pool) = pool else {
        return Ok(to);
    };
    let missing = |what: &str| {
        Err(TxError::InvalidArgument(format!(
            "the recipient has no {what} receiver; pay it without --pool, or with the pool it has"
        )))
    };
    match (pool, to) {
        (Pool::Orchard, _) => Err(TxError::InvalidArgument(
            "no new Orchard outputs: the Orchard turnstile forbids them since NU6.3; an Orchard \
             receiver is paid into Ironwood (--pool ironwood)"
                .into(),
        )),
        (Pool::Ironwood, Address::Unified(ua)) if ua.orchard().is_some() => {
            Ok(Address::Unified(ua))
        }
        (Pool::Ironwood, _) => missing("Orchard (Ironwood)"),
        (Pool::Sapling, to @ Address::Sapling(_)) => Ok(to),
        (Pool::Sapling, Address::Unified(ua)) => match ua.sapling() {
            Some(s) => Ok(Address::Sapling(*s)),
            None => missing("Sapling"),
        },
        (Pool::Sapling, _) => missing("Sapling"),
        (Pool::Transparent, to @ (Address::Transparent(_) | Address::Tex(_))) => Ok(to),
        (Pool::Transparent, Address::Unified(ua)) => match ua.transparent() {
            Some(t) => Ok(Address::Transparent(*t)),
            None => missing("transparent"),
        },
        (Pool::Transparent, _) => missing("transparent"),
    }
}

/// docs/interface.md CLI §1.5: a memo goes only to a recipient with a shielded
/// receiver and is at most 512 bytes; it is never silently dropped.
pub fn memo_for(recipient: &Address, memo: &[u8]) -> Result<Option<MemoBytes>, TxError> {
    if memo.is_empty() {
        return Ok(None);
    }
    if memo.len() > MAX_MEMO_BYTES {
        return Err(TxError::InvalidArgument(format!(
            "the memo is {} bytes; at most {MAX_MEMO_BYTES} are allowed",
            memo.len()
        )));
    }
    let shielded = match recipient {
        Address::Sapling(_) => true,
        Address::Unified(ua) => ua.orchard().is_some() || ua.sapling().is_some(),
        Address::Transparent(_) | Address::Tex(_) => false,
    };
    if !shielded {
        return Err(TxError::InvalidArgument(
            "a memo needs a shielded recipient; this address has no shielded receiver".to_string(),
        ));
    }
    MemoBytes::from_bytes(memo)
        .map(Some)
        .map_err(|e| TxError::InvalidArgument(format!("invalid memo: {e}")))
}

/// `policy.min_confirmations` as the upstream policy (symmetric for trusted
/// and untrusted notes; zero-conf shielding is not allowed).
pub fn confirmations_policy(min_confirmations: u32) -> ConfirmationsPolicy {
    ConfirmationsPolicy::new_symmetrical(
        std::num::NonZeroU32::new(min_confirmations.max(1)).expect("non-zero"),
        false,
    )
}

/// The first (and only) account of a key's wallet.
pub fn account_of(wallet: &Wallet) -> Result<AccountUuid, TxError> {
    wallet
        .get_account_ids()
        .map_err(|e| internal("listing accounts", e))?
        .first()
        .copied()
        .ok_or_else(|| TxError::Internal("the wallet has no account".into()))
}

pub(crate) type Receivers = std::collections::HashMap<
    transparent::address::TransparentAddress,
    zcash_client_backend::wallet::TransparentAddressMetadata,
>;

/// Every transparent receiver of `account`, ephemeral and change included.
pub(crate) fn transparent_receivers(
    wallet: &Wallet,
    account: AccountUuid,
) -> Result<Receivers, TxError> {
    wallet
        .get_transparent_receivers(account, true, true)
        .map_err(|e| internal("listing transparent receivers", e))
}

/// The raw bytes and the parsed form of a transaction the wallet stored.
pub(crate) fn stored_transaction(
    wallet: &Wallet,
    txid: TxId,
) -> Result<(zcash_primitives::transaction::Transaction, Vec<u8>), TxError> {
    let tx = wallet
        .get_transaction(txid)
        .map_err(|e| internal("reading the stored transaction", e))?
        .ok_or_else(|| TxError::Internal("a created transaction was not stored".into()))?;
    let mut raw = Vec::new();
    tx.write(&mut raw)
        .map_err(|e| internal("serialising the transaction", e))?;
    Ok((tx, raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Network;
    use orchard::circuit::OrchardCircuitVersion;
    use zcash_client_backend::data_api::error::{AcceptanceError, Error as WalletApiError};
    use zcash_client_backend::proposal::ProposalError;
    use zcash_primitives::transaction::components::orchard::bundle_version_for_branch;
    use zcash_protocol::consensus::{BlockHeight, BranchId};

    #[test]
    fn input_refs_parse_as_notes_lists_them() {
        let display = format!("{}{}", "00".repeat(31), "01");
        let r: InputRef = format!("{display}:7").parse().unwrap();
        assert_eq!(r.pool, None);
        assert_eq!(r.index, 7);
        assert_eq!(r.txid[0], 1, "display order is reversed to internal");
        assert_eq!(r.to_string(), format!("{display}:7"));
        let r: InputRef = format!("Sapling:{display}:0").parse().unwrap();
        assert_eq!(r.pool, Some(Pool::Sapling));
        assert_eq!(r.to_string(), format!("sapling:{display}:0"));
        for bad in [
            "",
            "abc:1",
            display.as_str(),
            &format!("{display}:x"),
            &format!("coins:{display}:0"),
            &format!("a:b:{display}:0"),
        ] {
            assert_eq!(bad.parse::<InputRef>(), Err(BadInputRef), "{bad}");
        }
    }

    fn params() -> ConsensusParams {
        Network::Regtest.consensus_params()
    }

    #[test]
    fn recipients_parse_per_network_including_tex() {
        let p = params();
        let t = Address::Transparent(transparent::address::TransparentAddress::PublicKeyHash(
            [7; 20],
        ))
        .encode(&p);
        assert!(matches!(
            parse_recipient(&p, &t),
            Ok(Address::Transparent(_))
        ));
        let mainnet = "t1cVDkFrBSqLFDuNq2VpQTMzSj5A6aNfqQe";
        assert!(matches!(
            parse_recipient(&p, mainnet),
            Err(TxError::InvalidArgument(_))
        ));
        let tex = Address::Tex([9; 20]).encode(&p);
        assert!(matches!(parse_recipient(&p, &tex), Ok(Address::Tex(_))));
        assert!(memo_for(&Address::Tex([9; 20]), b"hi").is_err());
        assert!(matches!(
            parse_recipient(&p, "nonsense"),
            Err(TxError::InvalidArgument(_))
        ));
    }

    #[test]
    fn the_output_pool_narrows_a_unified_address_to_one_receiver() {
        let p = Network::Testnet.consensus_params();
        let ua = parse_recipient(
            &p,
            "utest1xf0aacrxdq3t40lczegzxq0u35qrpzln67knj76zsz0050je9vcnkv7zjh4j8lqdet3fv9cj20h8wcg\
             82llnvwwrshs9ef75hqu96mh2f7cclhvu2kngavss70hkajsq4glq4pqnpwel4agpjfjryfw74fadzg8psrf\
             hgc70pscm88macfn38t3f4pt00cgl0cpv2chcgxd35w7xssf",
        )
        .unwrap();
        let encode = |a: Address| a.encode(&p);
        assert_eq!(
            encode(recipient_for_pool(ua.clone(), None).unwrap()),
            encode(ua.clone())
        );
        assert_eq!(
            encode(recipient_for_pool(ua.clone(), Some(Pool::Ironwood)).unwrap()),
            encode(ua.clone()),
            "Ironwood is paid through the Orchard receiver"
        );
        assert_eq!(
            encode(recipient_for_pool(ua.clone(), Some(Pool::Sapling)).unwrap()),
            "ztestsapling1498gj8946wqmmf326vu30wgq054vdfmt6lgqc54e290mgdue2c5fc77dhn7qkpx9kv3k5wf8dkc"
        );
        assert_eq!(
            encode(recipient_for_pool(ua.clone(), Some(Pool::Transparent)).unwrap()),
            "tmPg9dC15oLPwUNYnRoax8hGMGk8y1v3swh"
        );
        let err = recipient_for_pool(ua.clone(), Some(Pool::Orchard)).unwrap_err();
        assert!(err.to_string().contains("turnstile"), "{err}");

        let sapling = recipient_for_pool(ua.clone(), Some(Pool::Sapling)).unwrap();
        assert!(recipient_for_pool(sapling.clone(), Some(Pool::Sapling)).is_ok());
        let err = recipient_for_pool(sapling, Some(Pool::Ironwood)).unwrap_err();
        assert!(
            err.to_string().contains("no Orchard (Ironwood) receiver"),
            "{err}"
        );
        let tex = Address::Tex([9; 20]);
        assert!(matches!(
            recipient_for_pool(tex.clone(), Some(Pool::Transparent)),
            Ok(Address::Tex(_))
        ));
        assert!(recipient_for_pool(tex, Some(Pool::Sapling)).is_err());
    }

    #[test]
    fn memos_need_a_shielded_recipient_and_fit() {
        let t = Address::Transparent(transparent::address::TransparentAddress::PublicKeyHash(
            [7; 20],
        ));
        assert!(memo_for(&t, b"").unwrap().is_none());
        let err = memo_for(&t, b"hi").unwrap_err();
        assert!(err.to_string().contains("shielded recipient"), "{err}");
        let err = memo_for(&t, &[0u8; MAX_MEMO_BYTES + 1]).unwrap_err();
        assert!(err.to_string().contains("at most"), "{err}");
    }

    #[test]
    fn default_expiry_is_forty_blocks_before_nu7() {
        let p = params();
        assert_eq!(
            default_expiry(&p, BlockHeight::from_u32(100)),
            BlockHeight::from_u32(140)
        );
    }

    #[test]
    fn expiries_scale_at_nu7_and_never_cross_it() {
        fn upstream_delta(p: &ConsensusParams, t: u32) -> u32 {
            zcash_primitives::transaction::builder::default_tx_expiry_delta(
                p,
                BlockHeight::from_u32(t),
            )
        }
        let h = BlockHeight::from_u32;
        let e = |p: &ConsensusParams, t| u32::from(default_expiry(p, h(t)));
        let l = |p: &ConsensusParams, t| u32::from(long_expiry(p, h(t)));
        let p = ConsensusParams::regtest(Some(h(1000)));
        assert_eq!(e(&p, 100), 140);
        let far = ConsensusParams::regtest(Some(h(10_000)));
        assert_eq!(l(&far, 100), 100 + 1152);
        assert_eq!(l(&p, 100), 999, "a day would cross NU7");
        assert_eq!(e(&p, 960), 999);
        assert_eq!(e(&p, 999), 999);
        assert_eq!(l(&p, 900), 999);
        assert_eq!(e(&p, 959), 999);
        assert_eq!(e(&p, 958), 998);
        assert_eq!(e(&p, 1000), 1120);
        assert_eq!(e(&p, 5000), 5120);
        assert_eq!(l(&p, 1000), 1000 + 3456);
        assert_eq!(upstream_delta(&p, 1000), 120);
        assert_eq!(upstream_delta(&p, 999), 40);

        let main = Network::Mainnet.consensus_params();
        assert_eq!(e(&main, 3_542_707), 3_542_747);
        assert_eq!(e(&main, 3_543_390), 3_543_404);
        assert_eq!(l(&main, 3_542_707), 3_543_404);
        assert_eq!(e(&main, 3_543_405), 3_543_525);
        assert_eq!(l(&main, 3_543_405), 3_543_405 + 3456);
        let test = Network::Testnet.consensus_params();
        assert_eq!(e(&test, 4_465_000), 4_465_025);
        assert_eq!(e(&test, 4_465_026), 4_465_146);
        assert_eq!(e(&params(), 1_000_000), 1_000_040);
    }

    #[test]
    fn nu7_proves_with_the_post_nu6_3_circuit() {
        for pool in [orchard::ValuePool::Orchard, orchard::ValuePool::Ironwood] {
            for branch in [BranchId::Nu6_3, BranchId::Nu7] {
                let version = bundle_version_for_branch(branch, pool).expect("a bundle version");
                assert_eq!(
                    version.circuit_version(),
                    OrchardCircuitVersion::PostNu6_3,
                    "{branch:?} {pool:?}"
                );
            }
        }
    }

    #[test]
    fn upgrade_and_budget_refusals_are_invalid_arguments() {
        type E =
            WalletApiError<Infallible, Infallible, Infallible, Infallible, Infallible, Infallible>;
        let h = BlockHeight::from_u32;
        let cases: Vec<(E, &str)> = vec![
            (
                E::Acceptance(AcceptanceError::ObsoleteConsensusBranch {
                    declared: u32::from(BranchId::Nu6_3),
                    current: BranchId::Nu7,
                }),
                "37a5165b, but Nu7 is now active",
            ),
            (
                E::Proposal(ProposalError::ObsoleteConsensusBranch {
                    proposed: BranchId::Nu6_3,
                    current: BranchId::Nu7,
                }),
                "proposed for Nu6_3, but Nu7 is now active",
            ),
            (
                E::Acceptance(AcceptanceError::Expired {
                    expiry_height: h(999),
                    target_height: h(1001),
                }),
                "expired at height 999",
            ),
            (
                E::Proposal(ProposalError::ShieldedBudget("too many")),
                "too large for an NU7 block (too many)",
            ),
            (
                E::Acceptance(AcceptanceError::ShieldedBudget("too many")),
                "too large for an NU7 block",
            ),
        ];
        for (e, want) in cases {
            match propose::wallet_api_error(e, "x", "y") {
                TxError::InvalidArgument(m) => assert!(m.contains(want), "{m}"),
                other => panic!("{other:?}"),
            }
        }
        assert!(matches!(
            propose::wallet_api_error(E::ScanRequired, "x", "y"),
            TxError::NotSynced(_)
        ));
    }

    #[test]
    fn confirmations_policy_never_goes_below_one() {
        let _ = confirmations_policy(0);
        let _ = confirmations_policy(10);
    }

    fn expected_sample() -> Expected {
        let mut addr = [0u8; 43];
        addr[0] = 7;
        addr[42] = 9;
        Expected {
            transparent_outputs: vec![(vec![0x76, 0xa9], 5)],
            orchard_payments: vec![(addr, 10)],
            orchard_change: 3,
            sapling_payments: vec![([1; 43], 4)],
            sapling_change: 2,
            fee: 1,
            min_target_height: 100,
            expiry_height: 140,
        }
    }

    const EXPECTED_JSON: &str = r#"{"transparent_outputs":[[[118,169],5]],"orchard_payments":[[[7,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,9],10]],"orchard_change":3,"sapling_payments":[[[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],4]],"sapling_change":2,"fee":1,"min_target_height":100,"expiry_height":140}"#;

    #[test]
    fn stored_expected_json_is_stable() {
        let exp = expected_sample();
        assert_eq!(String::from_utf8(exp.to_json()).unwrap(), EXPECTED_JSON);
        assert_eq!(Expected::from_json(EXPECTED_JSON.as_bytes()).unwrap(), exp);
        let short = EXPECTED_JSON.replacen("[[[7,0,", "[[[", 1);
        let err = Expected::from_json(short.as_bytes()).unwrap_err();
        assert_eq!(err.to_string(), "stored proposal has a malformed address");
        assert!(Expected::from_json(b"{}").is_err());
    }

    #[test]
    fn max_retries_with_the_fee_taken_off_what_can_be_spent() {
        assert_eq!(propose::next_max(1000, 900, 1100, 5000), 800);
        assert_eq!(propose::next_max(1000, 0, 1100, 1000), 900);
        assert_eq!(propose::next_max(10, 5, 100, 5), 0);
    }
}
