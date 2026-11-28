//! RPC integration tests: keystone.

use crate::harness::*;

/// The Keystone pairing export of [`known_mnemonic`]'s accounts, as the
/// device shows it: each UFVK with its Orchard and transparent items only
/// (the device's UFVK has no Sapling component), the ZIP 32 seed
/// fingerprint, and `device_version`. Returns the frames, one per line, and
/// the fingerprint.
fn keystone_export(accounts: &[u32], device_version: Option<&str>) -> (String, [u8; 32]) {
    keystone_export_with(accounts, device_version, Network::Regtest)
}

fn keystone_export_with(
    accounts: &[u32],
    device_version: Option<&str>,
    network: Network,
) -> (String, [u8; 32]) {
    use secrecy::ExposeSecret as _;
    let seed = known_seed();
    let payload = gyges_core::keystone::emulator::pairing_export(
        network,
        seed.expose_secret(),
        accounts,
        device_version,
    );
    let fp = zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret())
        .unwrap()
        .to_bytes();
    (frames_of(&payload, gyges_qr::DEFAULT_FRAGMENT_LEN), fp)
}

/// Every frame a camera would see in two loops of `payload`'s animation,
/// one per line.
fn frames_of(payload: &gyges_qr::Payload, fragment_len: usize) -> String {
    let mut frames = payload.frames(fragment_len).unwrap();
    frames.take_loops(2).unwrap().join("\n")
}

fn keystone_req(key_id: &str, payload: &str, birthday_height: u32) -> ImportKeystoneRequest {
    ImportKeystoneRequest {
        key_id: key_id.into(),
        payload: payload.into(),
        birthday_height,
        ..Default::default()
    }
}

/// `key import-keystone`. The same seed restored as `local-seed` and
/// imported from its Keystone export is the same account: same seed
/// fingerprint and account index, the same payment seen by both. The
/// Keystone key has no Sapling receiver, spends Orchard, Ironwood and
/// transparent, builds PCZTs whose inputs name the device's seed and
/// account (what the device needs to sign them), and refuses to sign or
/// unlock on the host.
#[tokio::test]
async fn a_keystone_import_is_the_seeds_account_and_builds_pczts_for_the_device() {
    let node = mined_node(10).await;
    let (running, mut c) = start_on(&node, ONE_CONF_CONFIG).await;
    c.restore_key(restore_req("seed", 1)).await.unwrap();
    let (frames, fp) = keystone_export(&[0], Some("13.2.0"));
    let resp = c
        .import_keystone(keystone_req("ks", &frames, 1))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.key_id, "ks");
    assert_eq!(resp.seed_fingerprint, hex::encode(fp));
    assert_eq!(resp.device_version, "13.2.0");
    assert_eq!(resp.account_index, 0);
    assert_eq!(resp.account_name, "Keystone 0");
    assert_eq!(resp.birthday_height, 1);
    assert!(resp.warnings.is_empty(), "{:?}", resp.warnings);
    use gyges_proto::v1::Pool;
    let pools = vec![
        Pool::Orchard as i32,
        Pool::Ironwood as i32,
        Pool::Transparent as i32,
    ];
    assert_eq!(resp.spend_pools, pools);

    let keys = list_keys(&mut c).await;
    let seed = keys.iter().find(|k| k.key_id == "seed").unwrap();
    let ks = keys.iter().find(|k| k.key_id == "ks").unwrap();
    assert_eq!(ks.signing_mode(), SigningMode::KeystoneQr);
    assert_eq!(ks.device_version, "13.2.0");
    assert_eq!(ks.seed_fingerprint, seed.seed_fingerprint);
    assert_eq!(
        (ks.spend_pools.clone(), ks.receive_pools.clone()),
        (pools.clone(), pools)
    );
    let profile = running
        .state
        .registry
        .resolve("ks")
        .unwrap()
        .profile()
        .clone();
    assert_eq!(profile.account_index(), 0);
    assert_eq!(profile.seed_format(), None);
    assert!(
        !running
            .home_path()
            .join("regtest/keys/ks/seed.age")
            .exists()
    );

    // The exported UFVK is the device's: no Sapling item.
    let ufvk = c
        .export_ufvk(ExportUfvkRequest {
            key_id: "ks".into(),
        })
        .await
        .unwrap()
        .into_inner()
        .ufvk;
    assert_eq!(ufvk, resp.ufvk);
    {
        use zcash_address::unified::{Container as _, Encoding as _, Fvk, Ufvk};
        let (_, u) = Ufvk::decode(&ufvk).unwrap();
        assert!(u.items().iter().any(|i| matches!(i, Fvk::Orchard(_))));
        assert!(!u.items().iter().any(|i| matches!(i, Fvk::Sapling(_))));
    }

    // One payment to the Keystone key's transparent receiver is the
    // restored key's too. (Their default addresses differ: without a
    // Sapling item the first diversifier index is valid, while the seed's
    // default is the first index valid for Sapling. Both wallets track the
    // same range of BIP 44 indices.)
    let paid = transparent_receiver(&running.state, "ks");
    assert!(transparent_receivers(&running.state, "seed").contains(&paid));
    fund(&node, &running.state, &mut c, "ks", 300_000_000).await;
    wait_spendable(&mut c, "seed").await;
    let (ks_bal, seed_bal) = (balance(&mut c, "ks").await, balance(&mut c, "seed").await);
    assert_eq!(balance_of(&ks_bal, Pool::Transparent).0, 300_000_000);
    assert_eq!(
        balance_of(&ks_bal, Pool::Transparent),
        balance_of(&seed_bal, Pool::Transparent)
    );

    // `pczt create` works, and every transparent input names the device's
    // seed fingerprint and account 0 in its BIP 44 derivation.
    let created = c
        .create_pczt(create_req("ks", &t_recipient(), 100_000_000))
        .await
        .unwrap()
        .into_inner();
    let pczt = pczt::Pczt::parse(&created.pczts[0]).unwrap();
    let seed_fp = zip32::fingerprint::SeedFingerprint::from_bytes(fp);
    let coin = bip32::ChildNumber(1 | bip32::ChildNumber::HARDENED_FLAG);
    let mut inputs = 0;
    pczt::roles::verifier::Verifier::new(pczt)
        .with_transparent::<std::convert::Infallible, _>(|bundle| {
            for input in bundle.inputs() {
                inputs += 1;
                let fields = input
                    .bip32_derivation()
                    .values()
                    .find_map(|d| d.extract_bip_44_fields(&seed_fp, coin));
                assert!(
                    matches!(fields, Some((account, _, _)) if account == zip32::AccountId::ZERO),
                    "{fields:?}"
                );
            }
            Ok(())
        })
        .unwrap();
    assert!(inputs > 0);

    // Nothing is signed on the host: a send waits for the device (here the
    // single-PCZT protocol, since the funds are transparent), and the key
    // cannot be unlocked.
    let mut s = c
        .clone()
        .send_transaction(send_req("ks", &t_recipient(), 100_000_000))
        .await
        .unwrap()
        .into_inner();
    let req = until_signature_required(&mut s).await;
    assert_eq!(req.kind(), SignatureKind::KeystoneSinglePczt);
    c.abort_signing_session(AbortSigningSessionRequest {
        session_id: req.session_id,
    })
    .await
    .unwrap();
    let err = c
        .unlock_key(UnlockKeyRequest {
            key_id: "ks".into(),
            passphrase: "pw".into(),
            scope: UnlockScope::Daemon as i32,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    assert!(err.message().contains("no seed"), "{err:?}");
}

/// Every refusal of `ImportKeystone` leaves nothing on disk: the wrong
/// payload (exit 6), the device's content refused (exit 9), an unknown
/// firmware version without the flag and a birthday below the node's
/// window without consent (exit 4). Then a multi-frame export of two
/// accounts, the second one chosen, and an unknown version allowed.
#[tokio::test]
async fn keystone_import_refusals_and_account_choice() {
    let running = start(|o| o.chain = Some(fixed(500, 400))).await;
    let mut c = client(&running.socket).await;
    let keys_dir = running.home_path().join("regtest/keys");
    let (good, _) = keystone_export(&[0], Some("13.2.0"));
    let ufvk = |p: &str| -> String {
        let mut asm = gyges_qr::Assembler::new();
        for f in p.lines() {
            asm.receive(f).unwrap();
        }
        match gyges_qr::Payload::from_assembler(&asm).unwrap().unwrap() {
            gyges_qr::Payload::Accounts(a) => a.accounts[0].ufvk.clone(),
            _ => unreachable!(),
        }
    };
    let bare = ufvk(&good);
    let lone = frames_of(
        &gyges_qr::Payload::Ufvk(gyges_qr::Account {
            ufvk: bare.clone(),
            index: 0,
            name: None,
        }),
        200,
    );
    let (old, _) = keystone_export(&[0], Some("13.0.1"));
    let (silent, _) = keystone_export(&[0], None);
    let (mainnet, _) = keystone_export_with(&[0], Some("13.2.0"), Network::Mainnet);
    let (two, _) = keystone_export(&[0, 1], Some("13.2.0-C"));
    assert!(
        two.lines().count() > 1,
        "two accounts should take several frames"
    );
    let first_frame = two.lines().next().unwrap().to_string();
    let short_fp = frames_of(
        &gyges_qr::Payload::Accounts(gyges_qr::Accounts {
            seed_fingerprint: vec![0xd1; 16],
            accounts: vec![gyges_qr::Account {
                ufvk: bare.clone(),
                index: 0,
                name: None,
            }],
            device_version: Some("13.2.0".into()),
        }),
        400,
    );

    let cases: Vec<(&str, ImportKeystoneRequest, ErrorReason, &str)> = vec![
        (
            "empty",
            keystone_req("k", "", 450),
            ErrorReason::InvalidArgument,
            "no ur:zcash-accounts",
        ),
        (
            "bare ufvk",
            keystone_req("k", &bare, 450),
            ErrorReason::InvalidArgument,
            "a bare UFVK",
        ),
        (
            "ufvk ur",
            keystone_req("k", &lone, 450),
            ErrorReason::InvalidArgument,
            "seed fingerprint",
        ),
        (
            "psbt",
            keystone_req(
                "k",
                "ur:crypto-psbt/hdcxlkahssqzwfvslofzoxwkrewngotktbmwjkwdcmnefsaaehrlolkskncnktlbaypkvoonhknt",
                450,
            ),
            ErrorReason::InvalidArgument,
            "expected ur:zcash-accounts",
        ),
        (
            "one of many frames",
            keystone_req("k", &first_frame, 450),
            ErrorReason::InvalidArgument,
            "incomplete",
        ),
        (
            "old firmware",
            keystone_req("k", &old, 450),
            ErrorReason::HardwareSigner,
            "13.0.1 (v3.0.1 on the device)",
        ),
        (
            "no version",
            keystone_req("k", &silent, 450),
            ErrorReason::ConfirmationRequired,
            "--allow-unknown-firmware",
        ),
        (
            "mainnet key",
            keystone_req("k", &mainnet, 450),
            ErrorReason::HardwareSigner,
            "not a regtest viewing key",
        ),
        (
            "short fingerprint",
            keystone_req("k", &short_fp, 450),
            ErrorReason::HardwareSigner,
            "16 bytes",
        ),
        (
            "missing account",
            ImportKeystoneRequest {
                account_index: 3,
                ..keystone_req("k", &two, 450)
            },
            ErrorReason::InvalidArgument,
            "lists account 0, 1",
        ),
        // NU5 is height 1 on regtest: 399 blocks below the window.
        (
            "default birthday",
            keystone_req("k", &good, 0),
            ErrorReason::ConfirmationRequired,
            "399 blocks",
        ),
        (
            "no fallback",
            ImportKeystoneRequest {
                allow_backfill: true,
                ..keystone_req("k", &good, 0)
            },
            ErrorReason::FallbackUnavailable,
            "fallback",
        ),
    ];
    for (what, req, want, needle) in cases {
        let err = c.import_keystone(req).await.expect_err(what);
        let e = GygesError::from_status(&err).unwrap();
        assert_eq!(e.reason(), want, "{what}: {}", e.detail);
        assert!(
            e.detail.contains(needle),
            "{what}: {needle:?} not in {:?}",
            e.detail
        );
        assert!(!keys_dir.join("k").exists(), "{what} left a key directory");
    }

    // The second account of a fountain-coded export.
    let resp = c
        .import_keystone(ImportKeystoneRequest {
            account_index: 1,
            ..keystone_req("second", &two, 450)
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (resp.account_index, resp.account_name.as_str()),
        (1, "Keystone 1")
    );
    assert_eq!(resp.device_version, "13.2.0-C");
    assert_eq!(
        running
            .state
            .registry
            .resolve("second")
            .unwrap()
            .profile()
            .account_index(),
        1
    );
    // An unknown version, allowed: recorded as such, with a warning.
    let resp = c
        .import_keystone(ImportKeystoneRequest {
            allow_unknown_firmware: true,
            ..keystone_req("silent", &silent, 450)
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.device_version, "unknown");
    assert!(
        resp.warnings.iter().any(|w| w.contains("v3.0.2")),
        "{:?}",
        resp.warnings
    );
    // The id is taken now.
    let err = c
        .import_keystone(keystone_req("second", &two, 450))
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::KeyExists, "{err:?}");
}

// ---------------------------------------------------------------------------
// An emulated Keystone
// ---------------------------------------------------------------------------

fn keystone_fingerprint() -> zip32::fingerprint::SeedFingerprint {
    use secrecy::ExposeSecret as _;
    zip32::fingerprint::SeedFingerprint::from_seed(known_seed().expose_secret()).unwrap()
}

/// `cbor` carried through a camera: fountain frames of `ur_type`, shuffled,
/// a fifth dropped, reassembled.
fn through_camera(ur_type: &'static str, cbor: &[u8]) -> Vec<u8> {
    let mut frames = gyges_qr::Frames::new(ur_type, cbor, 120).unwrap();
    let n = frames.fragment_count();
    let mut sent: Vec<String> = (0..3 * n).map(|_| frames.next_frame().unwrap()).collect();
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    for i in (1..sent.len()).rev() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        sent.swap(i, (x % (i as u64 + 1)) as usize);
    }
    sent.truncate(sent.len() * 4 / 5);
    let mut asm = gyges_qr::Assembler::new();
    for f in &sent {
        if asm.is_complete() {
            break;
        }
        asm.receive(f).unwrap();
    }
    while !asm.is_complete() {
        asm.receive(&frames.next_frame().unwrap()).unwrap();
    }
    asm.message().unwrap().unwrap().1
}

/// The emulated device holding `account`'s key.
fn keystone_device(account: u32) -> gyges_core::keystone::emulator::Device {
    gyges_core::keystone::emulator::Device {
        usk: keystone_usk(account),
        fingerprint: keystone_fingerprint(),
        coin_type: 1,
    }
}

/// The device's batch signatures for a request that came through the
/// camera.
fn keystone_batch_signatures(
    payload: &[u8],
    account: u32,
) -> (Vec<u8>, Vec<Vec<pczt::roles::signer::SpendAuthSignature>>) {
    let cbor = through_camera(gyges_qr::ur_types::ZCASH_SIGN_BATCH, payload);
    gyges_core::keystone::emulator::batch_signatures(&keystone_device(account), &cbor)
}

use gyges_core::keystone::emulator::{batch_answer, pczt_answer};

/// The device's signed PCZT for a single-PCZT request that came through
/// the camera.
fn keystone_signed_pczt(payload: &[u8]) -> Vec<u8> {
    let cbor = through_camera(gyges_qr::ur_types::ZCASH_PCZT, payload);
    gyges_core::keystone::emulator::signed_pczt(&keystone_device(0), &cbor)
}

/// What a correctly working device answers.
fn keystone_answer(req: &gyges_proto::v1::SignatureRequired) -> Vec<u8> {
    match req.kind() {
        SignatureKind::KeystoneBatch => {
            let (id, sigs) = keystone_batch_signatures(&req.payload, 0);
            batch_answer(id, sigs)
        }
        SignatureKind::KeystoneSinglePczt => pczt_answer(keystone_signed_pczt(&req.payload)),
        other => panic!("not a Keystone kind: {other:?}"),
    }
}

/// docs/testing.md §4's Redactor test, on what the device is actually shown: no
/// `gyges.*` tag, no witness, no existing signature in the batch view, and
/// every output's value as the approved proposal has it (the batch view
/// after `resolve_fields`, since it compacts what can be recomputed).
fn assert_device_view(req: &gyges_proto::v1::SignatureRequired) {
    let mut view = match req.kind() {
        SignatureKind::KeystoneBatch => {
            let gyges_qr::Payload::SignBatch { data, .. } = gyges_qr::Payload::from_cbor(
                gyges_qr::ur_types::ZCASH_SIGN_BATCH,
                req.payload.clone(),
            )
            .unwrap() else {
                unreachable!()
            };
            let r = pczt::roles::signer::batch::BatchSignRequest::parse(&data).unwrap();
            assert_eq!(r.pczts().len(), 1);
            r.pczts()[0].clone()
        }
        _ => {
            let gyges_qr::Payload::Pczt(bytes) =
                gyges_qr::Payload::from_cbor(gyges_qr::ur_types::ZCASH_PCZT, req.payload.clone())
                    .unwrap()
            else {
                unreachable!()
            };
            pczt::Pczt::parse(&bytes).unwrap()
        }
    };
    assert!(
        !view
            .global()
            .proprietary()
            .keys()
            .any(|k| k.starts_with("gyges.")),
        "{:?}",
        view.global().proprietary().keys().collect::<Vec<_>>()
    );
    assert_eq!(
        *view.global().expiry_height(),
        req.summary.as_ref().unwrap().expiry_height,
        "the device is shown the expiry the user approved"
    );
    for bundle in [view.orchard(), view.ironwood()] {
        for a in bundle.actions() {
            assert!(
                a.spend().witness().is_none(),
                "a witness reached the device"
            );
            if req.kind() == SignatureKind::KeystoneBatch {
                assert!(
                    a.spend().spend_auth_sig().is_none(),
                    "an existing signature reached the device"
                );
            }
        }
    }
    if req.kind() == SignatureKind::KeystoneBatch {
        view.resolve_fields().unwrap();
    }
    let mut shown: Vec<u64> = Vec::new();
    let mut addresses: Vec<String> = Vec::new();
    for bundle in [view.orchard(), view.ironwood()] {
        for a in bundle.actions() {
            if let Some(v) = a.output().value().filter(|v| *v > 0) {
                assert!(
                    a.output().recipient().is_some(),
                    "an output of value {v} reached the device without its recipient"
                );
                shown.push(v);
            }
            addresses.extend(a.output().user_address().clone());
        }
    }
    for o in view.transparent().outputs() {
        shown.push(*o.value());
        addresses.extend(o.user_address().clone());
    }
    shown.sort_unstable();
    // Every payment's address, as the user approved it, is there for the
    // device to display.
    let summary = req.summary.as_ref().unwrap();
    for out in summary.steps[0].outputs.iter().filter(|o| !o.is_change) {
        assert!(
            addresses.contains(&out.address),
            "the payment to {} reached the device without its address: {addresses:?}",
            out.address
        );
    }
    let mut approved: Vec<u64> = summary.steps[0]
        .outputs
        .iter()
        .map(|o| o.value as u64)
        .filter(|v| *v > 0)
        .collect();
    approved.sort_unstable();
    assert_eq!(
        shown, approved,
        "the device must be shown every output value"
    );
}

async fn complete(
    c: &mut GygesClient<Channel>,
    session_id: &str,
    payload: Vec<u8>,
) -> Result<gyges_proto::v1::CompleteKeystoneSignResponse, tonic::Status> {
    c.complete_keystone_sign(gyges_proto::v1::CompleteKeystoneSignRequest {
        session_id: session_id.into(),
        payload,
    })
    .await
    .map(tonic::Response::into_inner)
}

async fn keystone_sessions(
    c: &mut GygesClient<Channel>,
    include_finished: bool,
) -> Vec<gyges_proto::v1::SigningSession> {
    c.list_signing_sessions(ListSigningSessionsRequest {
        key_id: "ks".into(),
        include_finished,
    })
    .await
    .unwrap()
    .into_inner()
    .sessions
}

/// A daemon on `node` with the Keystone key `ks` (the known mnemonic's
/// account 0) holding `z` zatoshis on a transparent receiver.
async fn funded_keystone(node: &FakeNode, z: u64) -> (Running, GygesClient<Channel>) {
    let (running, mut c) = start_on(node, ONE_CONF_CONFIG).await;
    let (frames, _) = keystone_export(&[0], Some("13.2.0"));
    c.import_keystone(keystone_req("ks", &frames, 1))
        .await
        .unwrap();
    wait_spendable(&mut c, "ks").await;
    fund(node, &running.state, &mut c, "ks", z).await;
    (running, c)
}

/// The Redactor on a PCZT that carries the `gyges.*` tags (`pczt create`
/// writes them; a send's PCZT has none): neither device view keeps any.
#[tokio::test]
async fn the_device_never_sees_gyges_tags() {
    let node = mined_node(10).await;
    let (_running, mut c) = funded_keystone(&node, 300_000_000).await;
    let created = c
        .create_pczt(create_req("ks", &t_recipient(), 100_000_000))
        .await
        .unwrap()
        .into_inner();
    let tagged = pczt::Pczt::parse(&created.pczts[0]).unwrap();
    assert!(
        tagged
            .global()
            .proprietary()
            .keys()
            .any(|k| k.starts_with("gyges.")),
        "the fixture must carry the tags"
    );
    for protocol in [
        gyges_core::keystone::KeystoneProtocol::Batch,
        gyges_core::keystone::KeystoneProtocol::Pczt,
    ] {
        let view = gyges_core::keystone::device_view(&tagged, protocol);
        let keys: Vec<&String> = view.global().proprietary().keys().collect();
        assert!(
            !keys.iter().any(|k| k.starts_with("gyges.")),
            "{protocol:?}: {keys:?}"
        );
    }
}

/// Keystone signing: the happy path and every refused answer.
/// Shielding (transparent inputs) goes by the single-PCZT protocol, a
/// shielded send by the batch protocol; the device is shown a redacted,
/// unproven PCZT; the stream resumes once `CompleteKeystoneSign` arrives
/// from another connection; each refused answer leaves the session
/// awaiting, and the right one still completes it; a second completion is
/// `SESSION_NOT_FOUND`; the balance moves.
#[tokio::test]
async fn keystone_shield_and_send_through_both_protocols() {
    let node = mined_node(10).await;
    let (running, mut c) = funded_keystone(&node, 300_000_000).await;
    let mut other = client(&running.socket).await;

    // Shield: single PCZT.
    let mut s = c.shield_funds(shield_req("ks")).await.unwrap().into_inner();
    let req = until_signature_required(&mut s).await;
    assert_eq!(req.kind(), SignatureKind::KeystoneSinglePczt);
    assert_eq!(req.key_id, "ks");
    let summary = req.summary.clone().unwrap();
    assert!(
        summary.expiry_height >= summary.anchor_height + gygesd::PCZT_EXPIRY_BLOCKS,
        "a Keystone send gets a day to be signed: {summary:?}"
    );
    assert_device_view(&req);
    let listed = keystone_sessions(&mut other, false).await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].session_id, req.session_id);
    assert_eq!(listed[0].payload, req.payload);
    assert_eq!(
        listed[0].status(),
        gyges_proto::v1::SessionStatus::AwaitingSignature
    );

    // A second spend while this one waits is refused, naming it.
    let err = collect_events(
        c.clone()
            .send_transaction(send_req("ks", &t_recipient(), 10_000))
            .await,
    )
    .await
    .unwrap_err();
    let e = GygesError::from_status(&err).unwrap();
    assert_eq!(e.reason(), ErrorReason::SignatureRequired, "{}", e.detail);
    assert_eq!(e.session_id, req.session_id);

    // A PCZT with one output value changed: the Combiner refuses it.
    let signed = keystone_signed_pczt(&req.payload);
    let change = summary.steps[0].outputs[0].value as u64;
    let tampered = {
        // The value occurs more than once in a PCZT; one changed copy is
        // a device that lies about one field.
        let (from, to) = (varint(change), varint(change - 1));
        assert_eq!(from.len(), to.len());
        let at = (0..=signed.len() - from.len())
            .find(|&i| signed[i..i + from.len()] == from[..])
            .expect("the value is in the PCZT");
        let mut t = signed.clone();
        t[at..at + to.len()].copy_from_slice(&to);
        t
    };
    let err = complete(&mut other, &req.session_id, pczt_answer(tampered))
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::HardwareSigner, "{err:?}");
    let listed = keystone_sessions(&mut other, false).await;
    assert!(!listed[0].last_error.is_empty(), "{listed:?}");
    // A batch answer to a single-PCZT session.
    let err = complete(
        &mut other,
        &req.session_id,
        batch_answer(vec![0; 16], vec![vec![]]),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::HardwareSigner, "{err:?}");
    // The device's real answer completes it; the stream resumes.
    let done = complete(&mut other, &req.session_id, pczt_answer(signed))
        .await
        .unwrap();
    let Some(gyges_proto::v1::complete_keystone_sign_response::Result::Broadcast(txids)) =
        done.result
    else {
        panic!("{done:?}")
    };
    let rest: Vec<SendEvent> = s.map(|e| e.unwrap()).collect().await;
    assert_eq!(event_names(&rest), ["signed", "broadcast"], "{rest:?}");
    assert_eq!(broadcast_txid(&rest), txids.txids[0]);
    let err = complete(&mut other, &req.session_id, keystone_answer(&req))
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::SessionNotFound, "{err:?}");
    // One block past the note's: the anchor is min_confirmations behind the tip.
    node.mine(2);
    wait_spendable(&mut c, "ks").await;
    let b = balance(&mut c, "ks").await;
    let shielded = balance_of(&b, gyges_proto::v1::Pool::Ironwood).0;
    assert!(shielded > 299_000_000, "{b:?}");

    // Send from the shielded funds: batch.
    let mut s = c
        .send_transaction(send_req("ks", &t_recipient(), 100_000_000))
        .await
        .unwrap()
        .into_inner();
    let req = until_signature_required(&mut s).await;
    assert_eq!(req.kind(), SignatureKind::KeystoneBatch);
    assert_device_view(&req);
    let (id, sigs) = keystone_batch_signatures(&req.payload, 0);
    assert!(!sigs[0].is_empty());
    // Refused, each leaving the session awaiting: another request id; a
    // signature that does not verify (one bit off, as a signature over
    // another transaction or by another key would); a missing signature;
    // two entries.
    let mut wrong_id = id.clone();
    wrong_id[0] ^= 1;
    let corrupt: Vec<Vec<_>> = vec![
        sigs[0]
            .iter()
            .map(|s| {
                let mut bytes = *s.signature();
                bytes[0] ^= 1;
                pczt::roles::signer::SpendAuthSignature::from_parts(
                    s.value_pool(),
                    s.action_index(),
                    bytes,
                )
            })
            .collect(),
    ];
    for (what, answer, needle) in [
        (
            "request id",
            batch_answer(wrong_id, sigs.clone()),
            "another request",
        ),
        (
            "bad signature",
            batch_answer(id.clone(), corrupt),
            "does not verify",
        ),
        ("missing", batch_answer(id.clone(), vec![vec![]]), "missing"),
        (
            "two entries",
            batch_answer(id.clone(), vec![sigs[0].clone(), sigs[0].clone()]),
            "2 PCZT entries",
        ),
    ] {
        let err = complete(&mut other, &req.session_id, answer)
            .await
            .expect_err(what);
        let e = GygesError::from_status(&err).unwrap();
        assert_eq!(
            e.reason(),
            ErrorReason::HardwareSigner,
            "{what}: {}",
            e.detail
        );
        assert!(
            e.detail.contains(needle),
            "{what}: {needle:?} not in {:?}",
            e.detail
        );
    }
    let done = complete(&mut other, &req.session_id, batch_answer(id, sigs))
        .await
        .unwrap();
    assert_eq!(
        done.session.unwrap().status(),
        gyges_proto::v1::SessionStatus::Completed
    );
    let rest: Vec<SendEvent> = s.map(|e| e.unwrap()).collect().await;
    assert_eq!(event_names(&rest), ["signed", "broadcast"], "{rest:?}");
    // The change needs one block past its own (anchor min_confirmations behind the tip).
    node.mine(2);
    wait_spendable(&mut c, "ks").await;
    let after = balance_of(
        &balance(&mut c, "ks").await,
        gyges_proto::v1::Pool::Ironwood,
    )
    .0;
    assert!(
        after < shielded - 100_000_000 && after > shielded - 101_000_000,
        "{after}"
    );
    assert!(keystone_sessions(&mut other, false).await.is_empty());
    assert_eq!(keystone_sessions(&mut other, true).await.len(), 2);
}

/// A Keystone session outlives everything but its own expiry: an abort
/// ends the waiting stream with `CANCELLED`; a client that leaves after
/// `SignatureRequired` and a daemon restart lose nothing, and the session
/// completes from the listed payload alone; once the chain passes the
/// transaction's expiry height, completing it is refused before anything
/// is recorded.
#[tokio::test]
async fn a_keystone_session_survives_a_restart_and_expires_with_its_transaction() {
    let node = mined_node(10).await;
    let (mut running, mut c) = funded_keystone(&node, 300_000_000).await;

    // Abort.
    let mut s = c
        .clone()
        .shield_funds(shield_req("ks"))
        .await
        .unwrap()
        .into_inner();
    let req = until_signature_required(&mut s).await;
    let aborted = c
        .abort_signing_session(AbortSigningSessionRequest {
            session_id: req.session_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(aborted.status(), gyges_proto::v1::SessionStatus::Aborted);
    let err = s.next().await.expect("an end").unwrap_err();
    assert_eq!(reason(&err), ErrorReason::Cancelled, "{err:?}");
    let err = complete(&mut c, &req.session_id, keystone_answer(&req))
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::SessionNotFound, "{err:?}");

    // The client leaves, the daemon restarts.
    let mut s = c
        .clone()
        .shield_funds(shield_req("ks"))
        .await
        .unwrap()
        .into_inner();
    let req = until_signature_required(&mut s).await;
    drop(s);
    running
        .shutdown(&mut c, true, Duration::from_secs(30))
        .await;
    let running = start_in(running.into_home(), |o| {
        o.zakura_rpc = Some(node.url().to_string())
    })
    .await;
    let mut c = client(&running.socket).await;
    let listed = keystone_sessions(&mut c, false).await;
    assert_eq!(listed.len(), 1, "{listed:?}");
    let pending = &listed[0];
    assert_eq!(pending.session_id, req.session_id);
    assert_eq!(pending.payload, req.payload);
    // Completed from what the list shows, by a process that never saw the
    // stream.
    let again = gyges_proto::v1::SignatureRequired {
        kind: pending.kind,
        payload: pending.payload.clone(),
        ..Default::default()
    };
    let done = complete(&mut c, &pending.session_id, keystone_answer(&again))
        .await
        .unwrap();
    assert!(done.result.is_some(), "{done:?}");
    // One block past the note's: the anchor is min_confirmations behind the tip.
    node.mine(2);
    wait_spendable(&mut c, "ks").await;
    assert!(
        balance_of(
            &balance(&mut c, "ks").await,
            gyges_proto::v1::Pool::Ironwood
        )
        .0 > 0
    );

    // Expiry: a send left pending while the chain passes its expiry.
    let mut s = c
        .clone()
        .send_transaction(send_req("ks", &t_recipient(), 10_000_000))
        .await
        .unwrap()
        .into_inner();
    let req = until_signature_required(&mut s).await;
    drop(s);
    let expiry = req.summary.as_ref().unwrap().expiry_height;
    let (tip, _) = node.tip();
    node.mine(expiry - tip);
    wait_spendable(&mut c, "ks").await;
    let err = complete(&mut c, &req.session_id, keystone_answer(&req))
        .await
        .unwrap_err();
    let e = GygesError::from_status(&err).unwrap();
    assert_eq!(e.reason(), ErrorReason::NotSynced, "{}", e.detail);
    assert!(e.detail.contains("can no longer be mined"), "{}", e.detail);
    let all = keystone_sessions(&mut c, true).await;
    let row = all.iter().find(|r| r.session_id == req.session_id).unwrap();
    assert_eq!(
        row.status(),
        gyges_proto::v1::SessionStatus::Expired,
        "{row:?}"
    );
    // Nothing was recorded: the funds are still spendable.
    let b = balance(&mut c, "ks").await;
    assert!(
        balance_of(&b, gyges_proto::v1::Pool::Ironwood).0 > 290_000_000,
        "{b:?}"
    );
}
