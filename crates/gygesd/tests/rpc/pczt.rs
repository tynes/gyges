//! RPC integration tests: pczt.

use crate::harness::*;

/// `create → inspect → prove → sign → combine → broadcast` over the RPCs
/// with the bytes handed back and forth like files; the balance moves; the
/// tags are read from the file and `key_id` is only an assertion; a
/// tampered file is refused by the Verifier with `INVALID_ARGUMENT`; the
/// documented refusals (unproven, unsigned, already broadcast, mixed keys,
/// a tex1 recipient, garbage).
#[tokio::test]
async fn pczt_pipeline_round_trips_and_the_verifier_refuses_a_tampered_file() {
    use gyges_proto::v1::{CombinePcztRequest, InspectPcztRequest, PcztRole, Pool};
    let node = mined_node(10).await;
    let (running, mut c) = start_on(&node, ONE_CONF_CONFIG).await;
    let state = &running.state;
    let params = Network::Regtest.consensus_params();
    let t_recipient = t_recipient();

    // Two funded keys: `main` for the pipeline, `second` for the mixed-key
    // combine.
    for id in ["main", "second"] {
        init_key(&mut c, id).await;
        wait_spendable(&mut c, id).await;
        let receiver = transparent_receiver(state, id);
        node.mine_with_payments(&[(receiver, 100_000_000)]);
    }
    node.mine(1);
    wait_spendable(&mut c, "main").await;
    wait_spendable(&mut c, "second").await;

    // Create: one PCZT, the proposal, the session id; the expiry is the
    // file's long one.
    let created = c
        .create_pczt(create_req("main", &t_recipient, 50_000_000))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(created.pczts.len(), 1);
    assert_eq!(created.session_id.len(), 32);
    let proposal = created.proposal.clone().unwrap();
    assert_eq!(proposal.steps.len(), 1);
    let fee = proposal.total_fee;
    assert!(fee > 0);
    assert_eq!(proposal.total_debit, 50_000_000 + fee);
    // The target height is a few blocks above the anchor; the file's
    // expiry is the long one, not `target + 40`.
    assert!(
        proposal.expiry_height >= proposal.anchor_height + gygesd::PCZT_EXPIRY_BLOCKS
            && proposal.expiry_height < proposal.anchor_height + gygesd::PCZT_EXPIRY_BLOCKS + 20,
        "{proposal:?}"
    );
    let unsigned = created.pczts[0].clone();
    assert!(!unsigned.is_empty());

    // Inspect reads the tags and the proposal from the file alone.
    let inspect = |c: &mut GygesClient<Channel>, pczt: Vec<u8>, key_id: &str| {
        let req = InspectPcztRequest {
            pczt,
            key_id: key_id.into(),
        };
        let mut c = c.clone();
        async move { c.inspect_pczt(req).await.map(|r| r.into_inner()) }
    };
    let insp = inspect(&mut c, unsigned.clone(), "").await.unwrap();
    assert_eq!(insp.key_id, "main");
    assert_eq!(insp.network(), gyges_proto::v1::Network::Regtest);
    assert_eq!(insp.session_id, created.session_id);
    let s = insp.summary.clone().unwrap();
    assert_eq!(s.expiry_height, proposal.expiry_height);
    assert_eq!(s.total_fee, fee, "{s:?}");
    assert_eq!(s.total_debit, proposal.total_debit, "{s:?}");
    let step = &s.steps[0];
    assert_eq!(step.inputs.len(), 1);
    assert_eq!(step.inputs[0].pool(), Pool::Transparent);
    assert_eq!(step.inputs[0].value, 100_000_000);
    let payment = step
        .outputs
        .iter()
        .find(|o| o.address == t_recipient)
        .expect("the payment");
    assert_eq!(payment.value, 50_000_000);
    assert!(!payment.is_change);
    let change: i64 = step
        .outputs
        .iter()
        .filter(|o| o.is_change && o.pool() == Pool::Ironwood)
        .map(|o| o.value)
        .sum();
    assert_eq!(change, 100_000_000 - 50_000_000 - fee, "{step:?}");
    assert_eq!(
        insp.completed_roles().collect::<Vec<_>>(),
        [
            PcztRole::Creator,
            PcztRole::Constructor,
            PcztRole::IoFinalizer,
            PcztRole::Updater
        ],
        "{insp:?}"
    );
    let pool = |insp: &gyges_proto::v1::InspectPcztResponse, p: Pool| {
        insp.pools
            .iter()
            .find(|x| x.pool() == p)
            .cloned()
            .unwrap_or_else(|| panic!("no {p:?} in {insp:?}"))
    };
    let t = pool(&insp, Pool::Transparent);
    assert_eq!((t.spends, t.outputs), (1, 1));
    assert_eq!((t.signatures_present, t.signatures_required), (0, 1));
    let iw = pool(&insp, Pool::Ironwood);
    assert!(!iw.proofs_present);
    // Both Ironwood actions of a transparent-funded send are dummy spends,
    // which the IO Finalizer signs with their dummy keys: already
    // "signed" by count, while the transparent input still waits.
    assert!(iw.signatures_required >= 2, "{iw:?}");
    assert!(iw.signatures_present <= iw.signatures_required, "{iw:?}");

    // `--key` is an assertion only.
    let err = inspect(&mut c, unsigned.clone(), "second")
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::KeyMismatch, "{err:?}");
    assert_eq!(GygesError::from_status(&err).unwrap().key_id, "main");
    assert!(inspect(&mut c, unsigned.clone(), "main").await.is_ok());
    let err = inspect(&mut c, b"not a pczt".to_vec(), "")
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");

    // Prove (no key), and broadcasting before signing is refused by name.
    let proven = prove(&mut c, unsigned.clone()).await.unwrap();
    let insp = inspect(&mut c, proven.clone(), "").await.unwrap();
    assert!(insp.completed_roles().any(|r| r == PcztRole::Prover));
    assert!(pool(&insp, Pool::Ironwood).proofs_present);
    let err = broadcast(&mut c, proven.clone()).await.unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    assert!(err.message().contains("not fully signed"), "{err:?}");
    let err = broadcast(&mut c, unsigned.clone()).await.unwrap_err();
    assert!(err.message().contains("not proven"), "{err:?}");

    // Sign through the passphrase session (the key is locked).
    let (signed, prompts) = sign_pczt_with_session(&mut c, proven.clone(), "pw")
        .await
        .unwrap();
    assert_eq!(prompts, 1);
    let insp = inspect(&mut c, signed.clone(), "").await.unwrap();
    assert!(
        insp.completed_roles().any(|r| r == PcztRole::Signer),
        "{insp:?}"
    );
    let t = pool(&insp, Pool::Transparent);
    assert_eq!((t.signatures_present, t.signatures_required), (1, 1));
    let iw = pool(&insp, Pool::Ironwood);
    assert_eq!(iw.signatures_present, iw.signatures_required);

    // Combine: proven ⊕ signed is the signed one; one file is refused; a
    // file of another key is refused before upstream sees it.
    let combined = c
        .combine_pczt(CombinePcztRequest {
            pczts: vec![proven.clone(), signed.clone()],
            key_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .pczt;
    let insp = inspect(&mut c, combined.clone(), "").await.unwrap();
    assert!(insp.completed_roles().any(|r| r == PcztRole::Signer));
    let err = c
        .combine_pczt(CombinePcztRequest {
            pczts: vec![signed.clone()],
            key_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument);
    let other = c
        .create_pczt(create_req("second", &t_recipient, 10_000_000))
        .await
        .unwrap()
        .into_inner();
    let err = c
        .combine_pczt(CombinePcztRequest {
            pczts: vec![signed.clone(), other.pczts[0].clone()],
            key_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::KeyMismatch, "{err:?}");

    // A tampered file: one output value changed on the way, which inspect
    // shows and the Verifier refuses (exit 6), nothing broadcast
    // (docs/testing.md §3 row 13). The bytes still parse.
    let tampered = replace_once(&unsigned, &varint(50_000_000), &varint(50_000_001));
    let insp = inspect(&mut c, tampered.clone(), "").await.unwrap();
    assert!(
        insp.summary.as_ref().unwrap().steps[0]
            .outputs
            .iter()
            .any(|o| o.value == 50_000_001),
        "{insp:?}"
    );
    let tampered_proven = prove(&mut c, tampered).await.unwrap();
    let (tampered_signed, _) = sign_pczt_with_session(&mut c, tampered_proven, "pw")
        .await
        .unwrap();
    let err = broadcast(&mut c, tampered_signed).await.unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    assert!(
        err.message().contains("differs from the approved proposal"),
        "{err:?}"
    );
    assert!(node.mempool().is_empty());

    // `--via-tor` without a fallback endpoint is refused, not sent to the
    // node.
    let err = c
        .broadcast_pczt(BroadcastPcztRequest {
            pczt: combined.clone(),
            via_tor: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::FallbackUnavailable, "{err:?}");
    assert!(node.mempool().is_empty());

    // The genuine one: broadcast, mined, the balance moves; twice is
    // refused.
    let txid = broadcast(&mut c, combined.clone()).await.unwrap();
    assert_eq!(txid.len(), 64);
    wait_in_mempool(&node, &txid).await;
    let err = broadcast(&mut c, combined).await.unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    assert!(err.message().contains("already broadcast"), "{err:?}");
    node.mine(2);
    wait_spendable(&mut c, "main").await;
    let b = balance(&mut c, "main").await;
    assert_eq!(balance_of(&b, Pool::Transparent), (0, 0), "{b:?}");
    assert_eq!(
        balance_of(&b, Pool::Ironwood).0,
        100_000_000 - 50_000_000 - fee,
        "{b:?}"
    );

    // A ZIP 320 recipient is refused at create (single-step PCZTs only).
    let err = c
        .create_pczt(create_req(
            "main",
            &zcash_keys::address::Address::Tex([9; 20]).encode(&params),
            1_000,
        ))
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    assert!(err.message().contains("tx send"), "{err:?}");

    // The audit trail names the file session, the signature and the
    // broadcast.
    let events: Vec<String> = state
        .logs
        .recent(true, 1000)
        .iter()
        .filter(|e| e.fields.get("key_id").map(String::as_str) == Some("main"))
        .filter_map(|e| e.fields.get("event").cloned())
        .collect();
    assert!(events.iter().any(|e| e == "session_created"), "{events:?}");
    assert!(events.iter().any(|e| e == "sign"), "{events:?}");
    assert!(events.iter().any(|e| e == "broadcast"), "{events:?}");
}

/// docs/testing.md §3 row 13, air-gapped half: the online daemon
/// creates and proves a transparent-funded PCZT, an `--airgapped` daemon
/// holding the same seed as a `signer-only` profile (no `wallet.sqlite`)
/// signs it from the inputs' BIP 44 derivations, and the online daemon
/// verifies and broadcasts it. A PCZT whose inputs name another seed is
/// refused by the offline signer.
#[tokio::test(flavor = "multi_thread")]
async fn an_airgapped_signer_only_daemon_signs_transparent_inputs() {
    use gyges_proto::v1::Pool;
    let node = mined_node(10).await;
    let t_recipient = t_recipient();

    // The offline box makes the seed; the online daemon restores it.
    let offline = start(|o| o.airgapped = true).await;
    let mut off = client(&offline.socket).await;
    let mnemonic = off
        .init_key(InitKeyRequest {
            key_id: "main".into(),
            passphrase: "offline-pw".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .mnemonic;
    assert!(
        !offline
            .home_path()
            .join("regtest/keys/main/wallet.sqlite")
            .exists()
    );

    let (online, mut on) = start_on(&node, ONE_CONF_CONFIG).await;
    on.restore_key(RestoreKeyRequest {
        key_id: "main".into(),
        mnemonic,
        passphrase: "online-pw".into(),
        birthday_height: 5,
        ..Default::default()
    })
    .await
    .unwrap();
    // A second online key whose seed the offline box does not hold.
    init_key(&mut on, "other").await;
    for id in ["main", "other"] {
        wait_spendable(&mut on, id).await;
        let receiver = transparent_receiver(&online.state, id);
        node.mine_with_payments(&[(receiver, 100_000_000)]);
    }
    node.mine(1);
    wait_spendable(&mut on, "main").await;
    wait_spendable(&mut on, "other").await;

    let creator = on.clone();
    let create_and_prove = |key_id: &'static str| {
        let mut on = creator.clone();
        let req = create_req(key_id, &t_recipient, 50_000_000);
        async move {
            let created = on.create_pczt(req).await.unwrap().into_inner();
            let p = created.proposal.unwrap();
            assert_eq!(p.steps[0].inputs[0].pool(), Pool::Transparent, "{p:?}");
            prove(&mut on, created.pczts[0].clone()).await.unwrap()
        }
    };

    // Signed offline through the passphrase session, broadcast online.
    let proven = create_and_prove("main").await;
    let (signed, prompts) = sign_pczt_with_session(&mut off, proven, "offline-pw")
        .await
        .unwrap();
    assert_eq!(prompts, 1);
    let txid = on
        .broadcast_pczt(BroadcastPcztRequest {
            pczt: signed,
            key_id: "main".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .txid;
    wait_in_mempool(&node, &txid).await;
    // One block past the note's: the anchor is min_confirmations behind the tip.
    node.mine(2);
    wait_spendable(&mut on, "main").await;
    let b = balance(&mut on, "main").await;
    assert_eq!(balance_of(&b, Pool::Transparent), (0, 0), "{b:?}");
    assert!(
        b.total_spendable > 0 && b.total_spendable < 50_000_000,
        "{b:?}"
    );

    // A signer-only key under the same name but another seed: the inputs'
    // derivations name a seed it does not hold.
    init_key(&mut off, "other").await;
    let proven = create_and_prove("other").await;
    let err = sign_pczt_with_session(&mut off, proven, "pw")
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    assert!(err.message().contains("BIP 44 derivation"), "{err:?}");
}

/// Replace every occurrence of `old` in `bytes` with `new` (equal lengths):
/// a value or address an attacker changes everywhere the file carries it.
fn replace_all(bytes: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    assert_eq!(old.len(), new.len());
    let mut out = bytes.to_vec();
    let mut hits = 0;
    let mut i = 0;
    while i + old.len() <= out.len() {
        if out[i..i + old.len()] == *old {
            out[i..i + old.len()].copy_from_slice(new);
            hits += 1;
            i += old.len();
        } else {
            i += 1;
        }
    }
    assert!(hits > 0, "the bytes do not occur");
    out
}

/// Replace the one occurrence of `old` in `bytes` with `new`.
fn replace_once(bytes: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let hits: Vec<usize> = bytes
        .windows(old.len())
        .enumerate()
        .filter(|(_, w)| *w == old)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(hits.len(), 1, "expected the bytes exactly once");
    let mut out = bytes.to_vec();
    out[hits[0]..hits[0] + old.len()].copy_from_slice(new);
    out
}

/// docs/security.md §6 item 8: a PCZT whose
/// change output is redirected to another key's address is refused by
/// `pczt sign` before anything is signed, and a signed file with its change
/// redirected afterwards is refused by the Verifier at `pczt broadcast`,
/// although the value, the fee and every payment are unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn redirected_change_is_refused_at_sign_and_at_broadcast() {
    use orchard::keys::Scope;
    let node = mined_node(10).await;
    let params = Network::Regtest.consensus_params();
    let (running, mut c) = start_on(&node, ONE_CONF_CONFIG).await;
    for id in ["main", "thief"] {
        init_key(&mut c, id).await;
        wait_spendable(&mut c, id).await;
    }
    let ufvk = |id: &str| {
        let encoded = running.state.registry.resolve(id).unwrap().ufvk().unwrap();
        zcash_keys::keys::UnifiedFullViewingKey::decode(&params, &encoded).unwrap()
    };
    let thief = ufvk("thief");
    // The thief's Orchard address at index `j`, external or internal.
    let thief_at = |j: u32, external: bool| {
        let scope = if external {
            Scope::External
        } else {
            Scope::Internal
        };
        thief
            .orchard()
            .unwrap()
            .address_at(j, scope)
            .to_raw_address_bytes()
    };
    let ours = ufvk("main")
        .orchard()
        .unwrap()
        .address_at(0u32, Scope::Internal)
        .to_raw_address_bytes();
    let theirs = thief_at(0, false);
    fund(&node, &running.state, &mut c, "main", 100_000_000).await;

    let t_recipient = t_recipient();
    let created = c
        .create_pczt(create_req("main", &t_recipient, 10_000_000))
        .await
        .unwrap()
        .into_inner();
    let fee = u64::try_from(created.proposal.as_ref().unwrap().total_fee).unwrap();
    let change_value = 100_000_000 - 10_000_000 - fee;
    let proven = prove(&mut c, created.pczts[0].clone()).await.unwrap();

    // The recipient field alone rewritten to another key's address: it no
    // longer matches the note commitment, so the signer refuses the file.
    // (This moves no funds by itself; the commitment and the proof still
    // pay us. It is the consistency check.)
    let redirected = replace_once(&proven, &ours, &theirs);
    let err = sign_pczt_with_session(&mut c, redirected, "pw")
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    assert!(err.message().contains("note commitment"), "{err:?}");

    // The case that moves funds: the change output still names our
    // internal address, but its note commitment (what the transaction
    // pays) is another note's. A check that reads only the recipient field
    // signs this; the note commitment check refuses it.
    let parsed = pczt::Pczt::parse(&proven).unwrap();
    let actions = parsed.ironwood().actions();
    let change = actions
        .iter()
        .position(|a| *a.output().recipient() == Some(ours))
        .expect("the change action names our internal address");
    let other = (0..actions.len()).find(|&i| i != change).unwrap();
    let change_cmx = actions[change]
        .output()
        .cmx()
        .expect("the file carries cmx");
    let other_cmx = actions[other].output().cmx().expect("the file carries cmx");
    let recommitted = replace_once(&proven, &change_cmx, &other_cmx);
    let err = sign_pczt_with_session(&mut c, recommitted, "pw")
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    assert!(err.message().contains("note commitment"), "{err:?}");

    // A payment whose script is changed under its address label: the label
    // the user is shown no longer names what the output pays.
    let relabelled = replace_once(&proven, &[0x42; 20], &[0x43; 20]);
    let err = sign_pczt_with_session(&mut c, relabelled, "pw")
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    assert!(err.message().contains("label does not match"), "{err:?}");

    // Property, at sign time: a random rewrite of the change's recipient or
    // value, or of the payment's script under its label, is refused before
    // anything is signed. A daemon-scoped unlock spares each case a
    // session.
    {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        unlock_daemon(&mut c, "main").await;
        let strategy = prop_oneof![
            (0u32..1_000, any::<bool>()).prop_map(|(j, ext)| (0u8, j, ext, [0u8; 20], 0u64)),
            ((1u64 << 21)..(1u64 << 28)).prop_map(|v| (1u8, 0, false, [0u8; 20], v)),
            any::<[u8; 20]>().prop_map(|h| (2u8, 0, false, h, 0)),
        ];
        let mut runner = TestRunner::new(Config {
            cases: 24,
            failure_persistence: None,
            ..Config::default()
        });
        let handle = tokio::runtime::Handle::current();
        let tried = std::sync::atomic::AtomicUsize::new(0);
        runner
            .run(&strategy, |(kind, j, external, h, v)| {
                let (bytes, want) = match kind {
                    0 => (
                        replace_all(&proven, &ours, &thief_at(j, external)),
                        "note commitment",
                    ),
                    1 if v != change_value => (
                        replace_all(&proven, &varint(change_value), &varint(v)),
                        "commitment",
                    ),
                    2 if h != [0x42; 20] => (
                        replace_all(&proven, &[0x42; 20], &h),
                        "label does not match",
                    ),
                    _ => return Ok(()),
                };
                tried.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut c = c.clone();
                let result = tokio::task::block_in_place(|| {
                    handle.block_on(sign_pczt_with_session(&mut c, bytes, "pw"))
                });
                let err = match result {
                    Ok(_) => return Err(TestCaseError::fail("a rewritten file was signed")),
                    Err(e) => e,
                };
                prop_assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{:?}", err);
                prop_assert!(err.message().contains(want), "{:?}", err);
                Ok(())
            })
            .unwrap();
        assert!(
            tried.into_inner() >= 20,
            "the mutations were mostly skipped"
        );
        lock(&mut c, "main").await;
    }

    // Signed as created, then rewritten: the Verifier refuses each at
    // broadcast, and the node sees nothing.
    let (signed, _) = sign_pczt_with_session(&mut c, proven.clone(), "pw")
        .await
        .unwrap();
    for (bytes, want) in [
        (replace_once(&signed, &ours, &theirs), "note commitment"),
        (
            replace_once(&signed, &change_cmx, &other_cmx),
            "note commitment",
        ),
        (
            replace_once(&signed, &[0x42; 20], &[0x43; 20]),
            "label does not match",
        ),
    ] {
        let err = broadcast(&mut c, bytes).await.unwrap_err();
        assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
        assert!(err.message().contains(want), "{err:?}");
    }
    assert!(node.mempool().is_empty());

    // Property: any one change to an output's value or recipient, or to the
    // input's value, in the signed file is refused at broadcast, and the
    // node sees nothing. Each case is one BroadcastPczt; a refusal leaves
    // the session signed, so the cases are independent.
    {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        #[derive(Debug, Clone)]
        enum Mutation {
            /// Output or input value `values[.0]` becomes `.1`.
            Value(usize, u64),
            /// The change goes to the thief's address at this index and scope.
            Change(u32, bool),
            /// The payment goes to another pubkey hash.
            Payment([u8; 20]),
        }
        let values = [10_000_000u64, change_value, 100_000_000];
        let strategy = prop_oneof![
            (0usize..3, (1u64 << 21)..(1u64 << 28)).prop_map(|(t, v)| Mutation::Value(t, v)),
            (0u32..1_000, any::<bool>()).prop_map(|(j, ext)| Mutation::Change(j, ext)),
            any::<[u8; 20]>().prop_map(Mutation::Payment),
        ];
        let mut runner = TestRunner::new(Config {
            cases: 48,
            failure_persistence: None,
            ..Config::default()
        });
        let handle = tokio::runtime::Handle::current();
        let signed = signed.clone();
        let tried = std::sync::atomic::AtomicUsize::new(0);
        runner
            .run(&strategy, |m| {
                let bytes = match m {
                    Mutation::Value(t, v) if v != values[t] => {
                        replace_all(&signed, &varint(values[t]), &varint(v))
                    }
                    Mutation::Change(j, external) => {
                        replace_all(&signed, &ours, &thief_at(j, external))
                    }
                    Mutation::Payment(h) if h != [0x42; 20] => {
                        replace_all(&signed, &[0x42; 20], &h)
                    }
                    _ => return Ok(()),
                };
                tried.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut c = c.clone();
                let result =
                    tokio::task::block_in_place(|| handle.block_on(broadcast(&mut c, bytes)));
                let err = match result {
                    Ok(txid) => return Err(TestCaseError::fail(format!("broadcast {txid:?}"))),
                    Err(e) => e,
                };
                prop_assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{:?}", err);
                prop_assert!(node.mempool().is_empty());
                Ok(())
            })
            .unwrap();
        assert!(
            tried.into_inner() >= 40,
            "the mutations were mostly skipped"
        );
    }

    // The genuine file still goes through.
    let txid = broadcast(&mut c, signed).await.unwrap();
    wait_in_mempool(&node, &txid).await;
}
