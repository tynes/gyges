//! RPC integration tests: tex.

use crate::harness::*;

/// The ZIP 320 row for `step1_txid`, once it reaches `want` (polling
/// `ListSigningSessions`, whose `tex_transfers` carry the queue's rows).
async fn wait_tex_state(
    c: &mut GygesClient<Channel>,
    step1_txid: &str,
    want: gyges_proto::v1::TexState,
) -> gyges_proto::v1::TexQueueEntry {
    wait_tex(c, step1_txid, &format!("{want:?}"), |r| r.state() == want).await
}

/// The ZIP 320 row for `step1_txid`, once `ok` holds for it.
async fn wait_tex(
    c: &mut GygesClient<Channel>,
    step1_txid: &str,
    what: &str,
    ok: impl Fn(&gyges_proto::v1::TexQueueEntry) -> bool,
) -> gyges_proto::v1::TexQueueEntry {
    let what = format!("the tex row to reach {what}");
    let mut last = None;
    poll_until(
        &what,
        Duration::from_secs(90),
        Duration::from_millis(200),
        async || {
            let req = ListSigningSessionsRequest {
                key_id: String::new(),
                include_finished: true,
            };
            let resp = c.list_signing_sessions(req).await.unwrap().into_inner();
            if let Some(row) = resp
                .tex_transfers
                .into_iter()
                .find(|r| r.step1_txid == step1_txid)
            {
                if ok(&row) {
                    return Ok(row);
                }
                last = Some(row);
            }
            Err(last.clone())
        },
    )
    .await
}

/// The mined transaction `txid` from the fake node's block at `height`.
fn mined_tx(
    node: &FakeNode,
    height: u32,
    txid: &str,
) -> zcash_primitives::transaction::Transaction {
    find_mined_tx(node, txid, Some(height)).1
}

fn tex_queued(events: &[SendEvent]) -> (String, String) {
    events
        .iter()
        .find_map(|e| match &e.event {
            Some(send_event::Event::TexQueued(t)) => {
                Some((t.step1_txid.clone(), t.step2_txid.clone()))
            }
            _ => None,
        })
        .expect("a TexQueued event")
}

/// Pay a ZIP 320 address three times through the fake node (docs/testing.md §3
/// rows 9–11 in miniature): chained in the mempool and mined together;
/// against a node that refuses step 2 until step 1 is mined (the queue
/// finishes it); and with step 2 left to expire after step 1 was mined, so
/// that `ResumeTexTransfer` rebuilds it through a signing session. Every
/// step 2 is checked on the chain: one input (step 1's ephemeral output),
/// one output of exactly the amount to the TEX pubkey hash.
#[tokio::test]
async fn zip320_sends_through_the_fake_node() {
    use gyges_proto::v1::{AbortTexTransferRequest, Pool, ResumeTexTransferRequest, TexState};
    let node = mined_node(10).await;
    let (running, mut c) = start_on(&node, &tex_config()).await;
    let state = &running.state;
    let params = Network::Regtest.consensus_params();

    // A funded, shielded wallet: 3 ZEC in Ironwood.
    init_key(&mut c, "main").await;
    wait_spendable(&mut c, "main").await;
    fund_and_shield(&node, state, &mut c, "main", 300_000_000).await;
    lock(&mut c, "main").await;
    node.mine(2);
    wait_spendable(&mut c, "main").await;
    let ironwood = async |c: &mut GygesClient<Channel>| {
        balance_of(&balance(c, "main").await, Pool::Ironwood).0
    };
    let resume = |step1_txid: &str| ResumeTexTransferRequest {
        key_id: "main".into(),
        step1_txid: step1_txid.into(),
        session_token: Vec::new(),
    };
    let funded = ironwood(&mut c).await;
    assert!(funded > 299_000_000 && funded < 300_000_000, "{funded}");

    let tex_pkh = [0x42u8; 20];
    let tex_addr = zcash_keys::address::Address::Tex(tex_pkh).encode(&params);
    assert!(tex_addr.starts_with("texregtest1"), "{tex_addr}");

    // --dry-run: both steps, every fee (docs/architecture.md Components §3.3 step 4).
    let dry = collect_events(
        c.send_transaction(SendTransactionRequest {
            dry_run: true,
            ..send_req("main", &tex_addr, 50_000_000)
        })
        .await,
    )
    .await
    .unwrap();
    assert_eq!(event_names(&dry), ["proposed"]);
    let p = proposal_of(&dry);
    assert_eq!(p.steps.len(), 2, "{p:?}");
    assert!(
        !p.steps[0].transparent_only && p.steps[1].transparent_only,
        "{p:?}"
    );
    let step2_fee = p.steps[1].fee;
    assert!(step2_fee > 0, "{p:?}");
    let ephemeral = p.steps[0]
        .outputs
        .iter()
        .find(|o| o.is_ephemeral)
        .expect("an ephemeral output");
    assert_eq!(ephemeral.pool(), Pool::Transparent);
    assert_eq!(ephemeral.value, 50_000_000 + step2_fee, "{p:?}");
    assert_eq!(p.steps[1].inputs.len(), 1);
    assert_eq!(p.steps[1].inputs[0].pool(), Pool::Transparent);
    assert_eq!(p.steps[1].inputs[0].value, 50_000_000 + step2_fee);
    assert_eq!(p.steps[1].outputs.len(), 1);
    assert_eq!(p.steps[1].outputs[0].address, tex_addr);
    assert_eq!(p.steps[1].outputs[0].value, 50_000_000);
    assert_eq!(p.total_fee, p.steps[0].fee + step2_fee);
    assert_eq!(p.total_debit, 50_000_000 + p.total_fee);
    let fee_a = p.total_fee;

    // 1. Mempool chaining (row 9): one session signs both steps, both are
    //    offered at once and mined in the same block.
    let events = send_with_session(
        &mut c,
        send_req("main", &tex_addr, 50_000_000),
        "pw",
        |_| {},
    )
    .await
    .unwrap();
    let names = event_names(&events);
    assert_eq!(&names[..2], ["proposed", "signature_required"], "{names:?}");
    let tail: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| !matches!(*n, "proposed" | "signature_required" | "proving"))
        .collect();
    assert_eq!(
        tail,
        ["signed", "signed", "broadcast", "tex_queued", "broadcast"],
        "{names:?}"
    );
    let (s1, s2) = tex_queued(&events);
    assert_eq!(
        node.mempool(),
        vec![
            gyges_chain::parse_display_hash(&s1).unwrap(),
            gyges_chain::parse_display_hash(&s2).unwrap()
        ]
    );
    let row = wait_tex_state(&mut c, &s1, TexState::Step2Broadcast).await;
    assert_eq!(row.step2_txid, s2);
    assert_eq!(row.amount, 50_000_000);
    assert_eq!(row.recipient, tex_addr);
    assert_eq!(row.key_id, "main");
    assert_eq!(row.expiry_height, p.expiry_height, "{row:?}");
    // Too late to abort: both are with the node.
    let err = c
        .abort_tex_transfer(AbortTexTransferRequest {
            key_id: "main".into(),
            step1_txid: s1.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    node.mine(1);
    let (mined_at, _) = node.tip();
    let row = wait_tex_state(&mut c, &s1, TexState::Step2Mined).await;
    assert!(row.last_error.is_empty(), "{row:?}");
    let tx2 = mined_tx(&node, mined_at, &s2);
    let _ = mined_tx(&node, mined_at, &s1);
    let bundle = tx2.transparent_bundle().expect("transparent");
    assert_eq!(bundle.vin.len(), 1);
    assert_eq!(
        bundle.vin[0].prevout().txid().to_string(),
        s1,
        "step 2 spends step 1"
    );
    assert_eq!(bundle.vout.len(), 1, "no change on the ephemeral address");
    assert_eq!(bundle.vout[0].value().into_u64(), 50_000_000);
    assert_eq!(
        bundle.vout[0].recipient_address(),
        Some(transparent::address::TransparentAddress::PublicKeyHash(
            tex_pkh
        ))
    );
    // Nothing to resume on a finished transfer.
    let err = c.resume_tex_transfer(resume(&s1)).await.unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    // That answer depends on neither the scan nor the node: with the node
    // unreachable (it now wants a cookie the daemon does not send), a
    // finished transfer still has nothing to resume, not NODE_UNREACHABLE.
    let chain = state.chain.clone().expect("networked daemon");
    let wait_connected = async |want: bool| {
        eventually(&format!("node connected={want}"), || {
            gyges_chain::ChainBackend::status(chain.as_ref()).connected == want
        })
        .await
    };
    node.set_cookie(Some("rotated".into()));
    wait_connected(false).await;
    let err = c.resume_tex_transfer(resume(&s1)).await.unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    assert!(err.message().contains("nothing to resume"), "{err:?}");
    node.set_cookie(None);
    wait_connected(true).await;
    // The change of step 1 needs one block past its own.
    node.mine(1);
    wait_spendable(&mut c, "main").await;
    let after_a = ironwood(&mut c).await;
    assert_eq!(
        after_a,
        funded - 50_000_000 - fee_a,
        "both fees left the pool"
    );

    // 2. A node that will not chain mempool transactions (row 10): step 2
    //    is refused until step 1 is mined, then the queue gets it in.
    node.set_reject_transparent_only(Some("bad-txns-inputs-missingorspent".into()));
    let events = send_with_session(
        &mut c,
        send_req("main", &tex_addr, 20_000_000),
        "pw",
        |_| {},
    )
    .await
    .unwrap();
    let names = event_names(&events);
    assert_eq!(
        names.iter().filter(|n| **n == "broadcast").count(),
        1,
        "{names:?}"
    );
    assert!(names.contains(&"tex_queued"), "{names:?}");
    let (s1, s2) = tex_queued(&events);
    let row = wait_tex_state(&mut c, &s1, TexState::Step1Broadcast).await;
    assert!(row.last_error.contains("missingorspent"), "{row:?}");
    assert_eq!(row.attempts, 2, "{row:?}");
    node.mine(1);
    let row = wait_tex_state(&mut c, &s1, TexState::Step1Mined).await;
    assert_eq!(row.step2_txid, s2);
    node.set_reject_transparent_only(None);
    wait_in_mempool(&node, &s2).await;
    node.mine(1);
    let (mined_at, _) = node.tip();
    wait_tex_state(&mut c, &s1, TexState::Step2Mined).await;
    let tx2 = mined_tx(&node, mined_at, &s2);
    let bundle = tx2.transparent_bundle().expect("transparent");
    assert_eq!(bundle.vout[0].value().into_u64(), 20_000_000);
    assert_eq!(bundle.vin[0].prevout().txid().to_string(), s1);
    // The queue saw step 2 mined, but the scan of that block may still be
    // running, and the send gate refuses a key mid-scan.
    wait_spendable(&mut c, "main").await;

    // 3. Step 1 mined, step 2 expired (row 11): `step2_failed`, then
    //    `ResumeTexTransfer` through a session builds a new step 2.
    node.set_reject_transparent_only(Some("bad-txns-inputs-missingorspent".into()));
    let events = send_with_session(
        &mut c,
        send_req("main", &tex_addr, 10_000_000),
        "pw",
        |_| {},
    )
    .await
    .unwrap();
    let (s1, old_s2) = tex_queued(&events);
    let row = wait_tex_state(&mut c, &s1, TexState::Step1Broadcast).await;
    let expiry = row.expiry_height;
    node.mine(1);
    wait_tex_state(&mut c, &s1, TexState::Step1Mined).await;
    let (tip, _) = node.tip();
    node.mine(expiry - tip + 1);
    let row = wait_tex_state(&mut c, &s1, TexState::Step2Failed).await;
    assert!(row.last_error.contains("tx resume"), "{row:?}");
    wait_spendable(&mut c, "main").await;
    node.set_reject_transparent_only(None);
    // Without a key: a session, answered with the passphrase.
    let err = c.resume_tex_transfer(resume(&s1)).await.unwrap_err();
    assert_eq!(reason(&err), ErrorReason::SignatureRequired, "{err:?}");
    let session_id = GygesError::from_status(&err).unwrap().session_id;
    assert_eq!(session_id.len(), 32);
    let sessions = c
        .list_signing_sessions(ListSigningSessionsRequest {
            key_id: "main".into(),
            include_finished: false,
        })
        .await
        .unwrap()
        .into_inner();
    let s = sessions
        .sessions
        .iter()
        .find(|s| s.session_id == session_id)
        .expect("the resume session is listed");
    assert_eq!(s.step, 2);
    assert_eq!(s.status(), SessionStatus::AwaitingSignature);
    // A second resume while the session is pending does not open another.
    let row = c
        .resume_tex_transfer(resume(&s1))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(row.state(), TexState::Step2Failed);
    c.unlock_key(UnlockKeyRequest {
        key_id: "main".into(),
        passphrase: "pw".into(),
        session_id: session_id.clone(),
        ..Default::default()
    })
    .await
    .unwrap();
    // The row keeps `step1_mined` (the furthest state) while the queue
    // offers the fresh step 2.
    let row = wait_tex(&mut c, &s1, "a new step 2", |r| r.step2_txid != old_s2).await;
    assert_eq!(row.state(), TexState::Step1Mined, "{row:?}");
    assert!(row.expiry_height > expiry, "{row:?}");
    assert!(row.last_error.is_empty(), "{row:?}");
    let new_s2 = row.step2_txid.clone();
    wait_in_mempool(&node, &new_s2).await;
    node.mine(1);
    let (mined_at, _) = node.tip();
    wait_tex_state(&mut c, &s1, TexState::Step2Mined).await;
    let tx2 = mined_tx(&node, mined_at, &new_s2);
    let bundle = tx2.transparent_bundle().expect("transparent");
    assert_eq!(bundle.vin.len(), 1);
    assert_eq!(bundle.vin[0].prevout().txid().to_string(), s1);
    assert_eq!(bundle.vout.len(), 1);
    assert_eq!(bundle.vout[0].value().into_u64(), 10_000_000);
    assert_eq!(
        bundle.vout[0].recipient_address(),
        Some(transparent::address::TransparentAddress::PublicKeyHash(
            tex_pkh
        ))
    );
    let sessions = c
        .list_signing_sessions(ListSigningSessionsRequest {
            key_id: "main".into(),
            include_finished: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        sessions.tex_transfers.len(),
        3,
        "every transfer is listed with --include-finished"
    );
    assert!(
        sessions
            .tex_transfers
            .iter()
            .all(|r| r.state() == TexState::Step2Mined),
        "{:?}",
        sessions.tex_transfers
    );
    wait_spendable(&mut c, "main").await;
    let final_balance = ironwood(&mut c).await;
    assert!(
        final_balance < after_a - 30_000_000 && final_balance > after_a - 30_200_000,
        "{final_balance} after {after_a}"
    );

    // The audit trail: a `tex_queued` per send, broadcasts, the resume.
    let events: Vec<String> = state
        .logs
        .recent(true, 1000)
        .iter()
        .filter(|e| e.fields.get("key_id").map(String::as_str) == Some("main"))
        .filter_map(|e| e.fields.get("event").cloned())
        .collect();
    assert_eq!(
        events.iter().filter(|e| *e == "tex_queued").count(),
        3,
        "{events:?}"
    );
    assert_eq!(
        events.iter().filter(|e| *e == "tex_resumed").count(),
        1,
        "{events:?}"
    );
    assert!(
        events.iter().filter(|e| *e == "broadcast").count() >= 7,
        "{events:?}"
    );
}

// ---------------------------------------------------------------------------
// The PCZT pipeline
// ---------------------------------------------------------------------------

/// A node that answers a ZIP 320 send's broadcasts with "already in
/// mempool" has the transactions: the send goes on as for an accepted
/// broadcast (as the queue does), and the queue later finds both steps
/// missing, offers them again and sees them mined.
#[tokio::test]
async fn zip320_send_treats_already_known_as_accepted() {
    use gyges_proto::v1::TexState;
    let node = mined_node(10).await;
    let (running, mut c) = start_on(&node, &tex_config()).await;
    init_key(&mut c, "known").await;
    wait_spendable(&mut c, "known").await;
    fund_and_shield(&node, &running.state, &mut c, "known", 300_000_000).await;
    node.mine(2);
    wait_spendable(&mut c, "known").await;

    let tex_addr =
        zcash_keys::address::Address::Tex([0x42; 20]).encode(&Network::Regtest.consensus_params());
    node.set_reject_broadcasts(Some("transaction already in mempool".into()));
    let events = send_with_session(
        &mut c,
        send_req("known", &tex_addr, 50_000_000),
        "pw",
        |_| {},
    )
    .await
    .unwrap();
    let names = event_names(&events);
    assert!(
        names.ends_with(&["broadcast", "tex_queued", "broadcast"]),
        "{names:?}"
    );
    let (s1, _) = tex_queued(&events);
    let row = wait_tex_state(&mut c, &s1, TexState::Step2Broadcast).await;
    assert!(row.last_error.is_empty(), "{row:?}");

    node.set_reject_broadcasts(None);
    wait_in_mempool(&node, &s1).await;
    node.mine(1);
    wait_tex_state(&mut c, &s1, TexState::Step2Mined).await;
}
