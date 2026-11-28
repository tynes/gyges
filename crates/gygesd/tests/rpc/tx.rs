//! RPC integration tests: tx.

use crate::harness::*;

/// Fund a transparent receiver, shield it, spend Ironwood to the key's own
/// unified address through the inline-unlock session, pay a transparent
/// recipient with `max`, and see the balance move at every step; also the
/// documented refusals (insufficient funds, memo to a t-addr, tex1, node
/// rejection, an aborted session, a wrong passphrase).
#[tokio::test]
async fn tx_engine_shields_spends_orchard_and_pays_transparent_through_the_fake_node() {
    use gyges_proto::v1::Pool;
    let node = mined_node(10).await;
    let (running, mut c) = start_on(&node, ONE_CONF_CONFIG).await;
    let state = &running.state;
    let params = Network::Regtest.consensus_params();

    // No key yet: a typed error before any stream.
    let err = collect_events(
        c.send_transaction(SendTransactionRequest {
            key_id: "main".into(),
            ..Default::default()
        })
        .await,
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::KeyNotFound);

    init_key(&mut c, "main").await;
    wait_spendable(&mut c, "main").await;

    let key = state.registry.resolve("main").unwrap();
    let t_recipient = t_recipient();

    // Empty wallet: INSUFFICIENT_FUNDS arrives as the stream's error.
    let err = collect_events(
        c.send_transaction(send_req("main", &t_recipient, 1_000))
            .await,
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InsufficientFunds, "{err:?}");
    // So does a shield with nothing to shield.
    let err = collect_events(c.shield_funds(shield_req("main")).await)
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InsufficientFunds, "{err:?}");

    // Argument checks happen before the stream opens.
    for (to, memo, want) in [
        (
            t_recipient.clone(),
            b"hi".to_vec(),
            ErrorReason::InvalidArgument,
        ),
        (
            "t1nonsense".to_string(),
            vec![],
            ErrorReason::InvalidArgument,
        ),
        (
            // A memo cannot go to a ZIP 320 recipient either.
            zcash_keys::address::Address::Tex([9; 20]).encode(&params),
            b"hi".to_vec(),
            ErrorReason::InvalidArgument,
        ),
    ] {
        let Err(err) = c
            .send_transaction(SendTransactionRequest {
                memo,
                ..send_req("main", &to, 1_000)
            })
            .await
        else {
            panic!("expected a refusal before streaming");
        };
        assert_eq!(reason(&err), want, "{err:?}");
    }

    // Fund the transparent receiver with 1 ZEC and let it confirm.
    fund(&node, state, &mut c, "main", 100_000_000).await;
    let b = balance(&mut c, "main").await;
    assert_eq!(balance_of(&b, Pool::Transparent), (100_000_000, 0), "{b:?}");
    assert_eq!(b.total_spendable, 100_000_000);
    assert_eq!(b.min_confirmations, 1);

    // Shield with a daemon-scoped unlock already in place: no
    // SignatureRequired, the stream runs to Broadcast on its own.
    unlock_daemon(&mut c, "main").await;
    let dry = collect_events(
        c.shield_funds(ShieldFundsRequest {
            dry_run: true,
            ..shield_req("main")
        })
        .await,
    )
    .await
    .unwrap();
    assert_eq!(event_names(&dry), ["proposed"]);
    let p = proposal_of(&dry);
    assert_eq!(p.steps.len(), 1);
    assert_eq!(p.steps[0].inputs[0].pool(), Pool::Transparent);
    assert_eq!(p.steps[0].inputs[0].value, 100_000_000);
    let shield_fee = p.total_fee;
    assert!(shield_fee > 0 && shield_fee < 100_000, "{p:?}");
    assert!(p.expiry_height > p.anchor_height, "{p:?}");
    assert!(!p.upstream_proposal.is_empty());

    let events = collect_events(c.shield_funds(shield_req("main")).await)
        .await
        .unwrap();
    assert_eq!(
        event_names(&events),
        ["proposed", "proving", "proving", "signed", "broadcast"],
        "{events:?}"
    );
    let shield_txid = broadcast_txid(&events);
    assert_eq!(
        node.mempool(),
        vec![gyges_chain::parse_display_hash(&shield_txid).unwrap()]
    );
    lock(&mut c, "main").await;

    // Mined: the transparent value is gone and the change is Ironwood (the
    // live Orchard-protocol pool after NU6.3; see docs/decisions.md §2.3).
    node.mine(2);
    wait_spendable(&mut c, "main").await;
    let b = balance(&mut c, "main").await;
    assert_eq!(balance_of(&b, Pool::Transparent), (0, 0), "{b:?}");
    let ironwood_after_shield = 100_000_000 - shield_fee;
    assert_eq!(
        balance_of(&b, Pool::Ironwood),
        (ironwood_after_shield, 0),
        "{b:?}"
    );
    assert_eq!(balance_of(&b, Pool::Orchard), (0, 0), "{b:?}");
    {
        let w = key.wallet().unwrap();
        let h = w
            .get_tx_height(zcash_protocol::TxId::from_bytes(
                gyges_chain::parse_display_hash(&shield_txid).unwrap(),
            ))
            .unwrap();
        assert_eq!(h, Some(BlockHeight::from_u32(13)), "shield mined at 13");
    }

    // An Ironwood spend to our own unified address through the session
    // flow: a wrong passphrase is refused (and rate-limited) without ending
    // the stream, then the right one signs.
    let ua = current_address(&mut c, "main").await;
    let mut s = c
        .send_transaction(SendTransactionRequest {
            memo: b"to myself".to_vec(),
            ..send_req("main", &ua, 30_000_000)
        })
        .await
        .unwrap()
        .into_inner();
    let mut names = Vec::new();
    let mut send_fee = 0;
    while let Some(item) = s.next().await {
        let ev = item.unwrap();
        match &ev.event {
            Some(send_event::Event::Proposed(p)) => {
                send_fee = p.total_fee;
                assert_eq!(p.total_debit, 30_000_000 + send_fee);
                let outs = &p.steps[0].outputs;
                assert!(
                    outs.iter().any(|o| o.address == ua && o.has_memo),
                    "{outs:?}"
                );
                assert!(outs.iter().any(|o| o.is_change), "{outs:?}");
                names.push("proposed");
            }
            Some(send_event::Event::SignatureRequired(r)) => {
                names.push("signature_required");
                let sessions = c
                    .list_signing_sessions(ListSigningSessionsRequest::default())
                    .await
                    .unwrap()
                    .into_inner()
                    .sessions;
                assert_eq!(sessions.len(), 1);
                assert_eq!(sessions[0].session_id, r.session_id);
                assert_eq!(sessions[0].status(), SessionStatus::AwaitingSignature);
                let answer = |passphrase: &str| UnlockKeyRequest {
                    key_id: "main".into(),
                    passphrase: passphrase.into(),
                    session_id: r.session_id.clone(),
                    ..Default::default()
                };
                let err = c.unlock_key(answer("wrong")).await.unwrap_err();
                assert_eq!(reason(&err), ErrorReason::InvalidPassphrase);
                let err = c.unlock_key(answer("pw")).await.unwrap_err();
                assert_eq!(reason(&err), ErrorReason::RateLimited);
                tokio::time::sleep(Duration::from_millis(1100)).await;
                let resp = c.unlock_key(answer("pw")).await.unwrap().into_inner();
                assert!(
                    resp.session_token.is_empty(),
                    "a session unlock returns no token"
                );
                // Satisfied once only.
                let err = c.unlock_key(answer("pw")).await.unwrap_err();
                assert_eq!(reason(&err), ErrorReason::SessionNotFound);
            }
            Some(send_event::Event::Proving(_)) => names.push("proving"),
            Some(send_event::Event::Signed(_)) => names.push("signed"),
            Some(send_event::Event::Broadcast(_)) => names.push("broadcast"),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(
        names,
        [
            "proposed",
            "proving",
            "proving",
            "signature_required",
            "signed",
            "broadcast"
        ]
    );
    assert_eq!(
        state.vault.unlock_count(),
        0,
        "no unlock survives the session"
    );
    let finished = c
        .list_signing_sessions(ListSigningSessionsRequest {
            key_id: "main".into(),
            include_finished: true,
        })
        .await
        .unwrap()
        .into_inner()
        .sessions;
    assert_eq!(finished.len(), 1);
    assert_eq!(finished[0].status(), SessionStatus::Completed);

    node.mine(2);
    wait_spendable(&mut c, "main").await;
    let b = balance(&mut c, "main").await;
    let ironwood_after_self_send = ironwood_after_shield - send_fee;
    assert_eq!(
        balance_of(&b, Pool::Ironwood),
        (ironwood_after_self_send, 0),
        "a send to ourselves costs the fee only: {b:?}"
    );

    // The node refuses: NODE_REJECTED with its text, nothing in the mempool.
    node.set_reject_broadcasts(Some("tx-expired-test".into()));
    let err = send_with_session(
        &mut c,
        send_req("main", &t_recipient, 1_000_000),
        "pw",
        |_| {},
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::NodeRejected, "{err:?}");
    assert!(
        GygesError::from_status(&err)
            .unwrap()
            .node_error
            .contains("tx-expired-test")
    );
    assert!(node.mempool().is_empty());
    node.set_reject_broadcasts(None);
    // The refused transaction stays in the wallet as a pending spend until
    // it expires, so the notes it chose are not spendable meanwhile; mine
    // past its expiry so the rest of the test sees the funds again.
    node.mine(45);
    wait_spendable(&mut c, "main").await;

    // An aborted session ends its stream with CANCELLED.
    let mut s = c
        .send_transaction(send_req("main", &t_recipient, 1_000_000))
        .await
        .unwrap()
        .into_inner();
    let mut aborted = None;
    loop {
        match s.next().await {
            Some(Ok(ev)) => {
                if let Some(send_event::Event::SignatureRequired(r)) = ev.event {
                    let x = c
                        .abort_signing_session(AbortSigningSessionRequest {
                            session_id: r.session_id.clone(),
                        })
                        .await
                        .unwrap()
                        .into_inner();
                    assert_eq!(x.status(), SessionStatus::Aborted);
                    aborted = Some(r.session_id);
                }
            }
            Some(Err(status)) => {
                assert_eq!(reason(&status), ErrorReason::Cancelled, "{status:?}");
                assert_eq!(
                    GygesError::from_status(&status).unwrap().session_id,
                    aborted.clone().unwrap()
                );
                break;
            }
            None => panic!("the stream ended without an error after the abort"),
        }
    }
    let err = c
        .abort_signing_session(AbortSigningSessionRequest {
            session_id: "00".repeat(16),
        })
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::SessionNotFound);

    // `max` to a transparent recipient empties the shielded pool (no
    // change), and `wait_for_mined` keeps the stream open until the block
    // that includes it is scanned: mine once Broadcast has been seen.
    let max = SendTransactionRequest {
        amount: max_amount(),
        wait_for_mined: true,
        ..send_req("main", &t_recipient, 0)
    };
    let events = send_with_session(&mut c, max, "pw", |ev| {
        if let Some(send_event::Event::Broadcast(_)) = ev.event {
            node.mine(2);
        }
    })
    .await
    .unwrap_or_else(|e| panic!("max send: {e:?}"));
    let p = proposal_of(&events);
    let paid = p.steps[0]
        .outputs
        .iter()
        .find(|o| o.address == t_recipient)
        .expect("the payment")
        .value;
    assert_eq!(paid + p.total_fee, ironwood_after_self_send, "{p:?}");
    // Upstream always carries an Ironwood change output in a shielded
    // spend, zero-valued when there is nothing left; `max` leaves no value
    // behind.
    assert!(
        p.steps[0]
            .outputs
            .iter()
            .all(|o| !o.is_change || o.value == 0),
        "max leaves no change value: {p:?}"
    );
    assert_eq!(
        event_names(&events).last(),
        Some(&"mined"),
        "{:?}",
        event_names(&events)
    );
    assert_eq!(
        mined_height(&events),
        node.tip().0 - 1,
        "mined in the first of the two blocks"
    );
    wait_spendable(&mut c, "main").await;
    let b = balance(&mut c, "main").await;
    assert_eq!(b.total_spendable, 0, "{b:?}");
    assert_eq!(b.total_pending, 0, "{b:?}");
}

/// A fully transparent send without change (transparent inputs, one
/// transparent output) has nothing scanning can find: no nullifier of ours
/// and no shielded output. Upstream queues it for a status lookup, and the
/// scheduler asks the node and records the mined height, so
/// `wait_for_mined`, `WaitSync { txid }` and `ListTransactions` see it
///. Before that, `wait_for_mined` never ended.
#[tokio::test]
async fn a_fully_transparent_send_is_marked_mined_from_the_node() {
    use gyges_proto::v1::Pool;
    let node = mined_node(10).await;
    let (running, mut c) = start_on(&node, ONE_CONF_CONFIG).await;
    let state = &running.state;

    init_key(&mut c, "tsend").await;
    wait_spendable(&mut c, "tsend").await;
    fund(&node, state, &mut c, "tsend", 100_000_000).await;
    unlock_daemon(&mut c, "tsend").await;
    let key = state.registry.resolve("tsend").unwrap();

    // `wait_for_mined`: each event within 60 s, or it never ended.
    let max = SendTransactionRequest {
        amount: max_amount(),
        wait_for_mined: true,
        ..send_req("tsend", &t_recipient(), 0)
    };
    let events = send_with_session(&mut c, max, "pw", |ev| {
        if let Some(send_event::Event::Broadcast(b)) = &ev.event {
            // Scanning cannot see it, so upstream queued it for a status
            // lookup (the reason this test exists).
            let mut internal = hex::decode(&b.txid).unwrap();
            internal.reverse();
            let queued = gyges_core::sync::pending_status(&key.wallet().unwrap()).unwrap();
            assert!(
                queued.iter().any(|t| t[..] == internal[..]),
                "not queued for a status lookup: {queued:?}"
            );
            node.mine(2);
        }
    })
    .await
    .unwrap_or_else(|e| panic!("transparent send: {e:?}"));
    let p = proposal_of(&events);
    let step = &p.steps[0];
    assert!(
        step.inputs.iter().all(|i| i.pool() == Pool::Transparent),
        "{p:?}"
    );
    assert!(
        step.outputs.iter().all(|o| o.pool() == Pool::Transparent),
        "fully transparent, no change output: {p:?}"
    );
    assert_eq!(
        event_names(&events).last(),
        Some(&"mined"),
        "{:?}",
        event_names(&events)
    );
    let txid = broadcast_txid(&events);
    assert_eq!(
        mined_height(&events),
        node.tip().0 - 1,
        "the first of the two blocks"
    );

    // `sync wait --txid` reads the same mined height.
    tokio::time::timeout(
        Duration::from_secs(60),
        drain(
            c.wait_sync(WaitSyncRequest {
                key_id: "tsend".into(),
                txid: txid.clone(),
                confirmations: 1,
                ..Default::default()
            })
            .await,
        ),
    )
    .await
    .expect("WaitSync on the txid never ended")
    .expect("wait_sync");
    let queued = gyges_core::sync::pending_status(&key.wallet().unwrap()).unwrap();
    assert!(queued.is_empty(), "still queued after mining: {queued:?}");

    let b = balance(&mut c, "tsend").await;
    assert_eq!(b.total_spendable, 0, "{b:?}");
    assert_eq!(b.total_pending, 0, "{b:?}");
}

/// `SpendOptions.output_pool` (docs/interface.md API §4.1): the sender names the pool a
/// unified recipient is paid in, and the payment goes to that receiver; a
/// pool the address has no receiver for, and Orchard, are refused before
/// anything is proposed.
#[tokio::test]
async fn the_sender_picks_the_output_pool() {
    use gyges_proto::v1::{Pool, ProposedOutput, SpendOptions};
    let (node, _running, mut c) = sender_and_recipient(ONE_CONF_CONFIG).await;
    let bob = current_address(&mut c, "bob").await;
    let options = |pool: Pool| {
        Some(SpendOptions {
            output_pool: pool as i32,
            ..Default::default()
        })
    };
    let payment = |p: &Proposal| -> ProposedOutput {
        p.steps[0]
            .outputs
            .iter()
            .find(|o| !o.is_change)
            .cloned()
            .expect("a payment output")
    };
    let dry = async |c: &mut GygesClient<Channel>, to: &str, pool: Pool| {
        let events = collect_events(
            c.send_transaction(SendTransactionRequest {
                dry_run: true,
                options: options(pool),
                ..send_req("main", to, 10_000_000)
            })
            .await,
        )
        .await
        .unwrap();
        payment(&proposal_of(&events))
    };

    // No choice and Ironwood both pay the unified address into Ironwood.
    for pool in [Pool::Unspecified, Pool::Ironwood] {
        let out = dry(&mut c, &bob, pool).await;
        assert_eq!(out.pool(), Pool::Ironwood, "{pool:?}: {out:?}");
        assert_eq!(out.address, bob);
    }
    // Sapling and transparent go to the unified address's own receivers.
    let sapling = dry(&mut c, &bob, Pool::Sapling).await;
    assert_eq!(sapling.pool(), Pool::Sapling, "{sapling:?}");
    assert!(
        sapling.address.starts_with("zregtestsapling1"),
        "{sapling:?}"
    );
    let t = dry(&mut c, &bob, Pool::Transparent).await;
    assert_eq!(t.pool(), Pool::Transparent, "{t:?}");
    assert!(t.address.starts_with("tm"), "{t:?}");

    // Refused before streaming: Orchard, and a pool the address lacks.
    for (to, pool, needle) in [
        (bob.clone(), Pool::Orchard, "turnstile"),
        (t.address.clone(), Pool::Sapling, "no Sapling receiver"),
        (
            sapling.address.clone(),
            Pool::Ironwood,
            "no Orchard (Ironwood) receiver",
        ),
    ] {
        let Err(err) = c
            .send_transaction(SendTransactionRequest {
                options: options(pool),
                ..send_req("main", &to, 10_000_000)
            })
            .await
        else {
            panic!("expected {pool:?} to {to} to be refused");
        };
        assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
        assert!(err.message().contains(needle), "{err:?}");
    }

    // A real payment into bob's transparent receiver. (A Sapling output
    // needs ZIP 212 enforced, far above this chain:
    // `sapling_payments_pass_the_output_checks` pays a unified address into
    // Sapling with the same option, through `CreatePczt`.)
    let events = collect_events(
        c.send_transaction(SendTransactionRequest {
            options: options(Pool::Transparent),
            ..send_req("main", &bob, 10_000_000)
        })
        .await,
    )
    .await
    .unwrap();
    assert_eq!(
        event_names(&events).last(),
        Some(&"broadcast"),
        "{events:?}"
    );
    node.mine(2);
    wait_spendable(&mut c, "bob").await;
    let b = balance(&mut c, "bob").await;
    assert_eq!(balance_of(&b, Pool::Transparent), (10_000_000, 0), "{b:?}");
    assert_eq!(balance_of(&b, Pool::Ironwood), (0, 0), "{b:?}");
}

/// `SpendOptions.from_pools` and `consolidate` (docs/interface.md API §4.1): the sender
/// limits which pools fund the send, the proposer never falls back past
/// them, `max` counts only them, and consolidation adds spare notes of the
/// funding pool.
#[tokio::test]
async fn the_sender_picks_the_input_pools() {
    use gyges_proto::v1::{self, Pool, SpendOptions};
    use tonic::Status;
    let (node, running, mut c) = sender_and_recipient(ONE_CONF_CONFIG).await;
    let state = &running.state;
    // `main`: about 1 ZEC in Ironwood plus 0.5 ZEC transparent.
    fund(&node, state, &mut c, "main", 50_000_000).await;
    let bob = current_address(&mut c, "bob").await;
    let options = |from: &[Pool], consolidate: bool| {
        Some(SpendOptions {
            from_pools: from.iter().map(|p| *p as i32).collect(),
            consolidate,
            ..Default::default()
        })
    };
    let dry = async |c: &mut GygesClient<Channel>,
                     key: &str,
                     to: &str,
                     amount: Option<v1::Amount>,
                     options: Option<SpendOptions>| {
        let events = collect_events(
            c.send_transaction(SendTransactionRequest {
                dry_run: true,
                options,
                amount,
                ..send_req(key, to, 0)
            })
            .await,
        )
        .await?;
        Ok::<_, Status>(proposal_of(&events))
    };
    let input_pools = |p: &Proposal| -> Vec<Pool> {
        let mut pools: Vec<Pool> = p.steps[0].inputs.iter().map(|i| i.pool()).collect();
        pools.dedup();
        pools
    };

    // No choice: upstream spends the transparent funds first, though the
    // payment goes to Ironwood and an Ironwood note would cover it.
    let p = dry(&mut c, "main", &bob, zats(10_000_000), None)
        .await
        .unwrap();
    assert_eq!(input_pools(&p), [Pool::Transparent], "{p:?}");
    // Ironwood only keeps the transparent funds out of it.
    let p = dry(
        &mut c,
        "main",
        &bob,
        zats(10_000_000),
        options(&[Pool::Ironwood], false),
    )
    .await
    .unwrap();
    assert_eq!(input_pools(&p), [Pool::Ironwood], "{p:?}");
    // More than either pool holds needs both, and only when both are allowed.
    let p = dry(
        &mut c,
        "main",
        &bob,
        zats(120_000_000),
        options(&[Pool::Ironwood, Pool::Transparent], false),
    )
    .await
    .unwrap();
    let mut pools = input_pools(&p);
    pools.sort_by_key(|p| *p as i32);
    assert_eq!(pools, [Pool::Transparent, Pool::Ironwood], "{p:?}");
    for from in [&[Pool::Ironwood][..], &[Pool::Sapling][..]] {
        let err = dry(
            &mut c,
            "main",
            &bob,
            zats(120_000_000),
            options(from, false),
        )
        .await
        .unwrap_err();
        assert_eq!(
            reason(&err),
            ErrorReason::InsufficientFunds,
            "{from:?}: {err:?}"
        );
    }
    // `max` counts the chosen pools only.
    let max = Some(v1::Amount {
        value: Some(v1::amount::Value::Max(true)),
    });
    let p = dry(
        &mut c,
        "main",
        &bob,
        max,
        options(&[Pool::Transparent], false),
    )
    .await
    .unwrap();
    assert_eq!(input_pools(&p), [Pool::Transparent], "{p:?}");
    assert_eq!(p.total_debit, 50_000_000, "{p:?}");

    // Consolidation: three notes for bob, then a small send from them.
    for _ in 0..3 {
        let events = collect_events(c.send_transaction(send_req("main", &bob, 5_000_000)).await)
            .await
            .unwrap();
        assert_eq!(
            event_names(&events).last(),
            Some(&"broadcast"),
            "{events:?}"
        );
        node.mine(2);
        wait_spendable(&mut c, "main").await;
    }
    wait_spendable(&mut c, "bob").await;
    let main = current_address(&mut c, "main").await;
    let plain = dry(&mut c, "bob", &main, zats(1_000_000), None)
        .await
        .unwrap();
    // `inputs` holds one entry per pool with the number of notes spent.
    let notes = |p: &Proposal| p.steps[0].inputs.iter().map(|i| i.count).sum::<u32>();
    assert_eq!(notes(&plain), 1, "{plain:?}");
    let merged = dry(&mut c, "bob", &main, zats(1_000_000), options(&[], true))
        .await
        .unwrap();
    assert_eq!(notes(&merged), 2, "a spare note rides along: {merged:?}");
    assert_eq!(merged.total_fee, plain.total_fee, "same fee: {merged:?}");
}

/// `SpendOptions.inputs` (docs/interface.md API §4.1): the sender names the notes and
/// UTXOs to spend as `gyges notes` lists them. Only those are eligible
/// (strict), or they go first with `allow_extra_inputs`; `max` means
/// everything in them; and the reservation that makes it so is gone after
/// every proposal, refused or not.
#[tokio::test]
async fn the_sender_picks_the_inputs() {
    use gyges_proto::v1::{self, ListNotesRequest, Note, Pool, SpendOptions};
    use tonic::Status;
    let (node, running, mut c) = sender_and_recipient(ONE_CONF_CONFIG).await;
    let state = &running.state;
    // `main`: one Ironwood note of about 1 ZEC plus a 0.5 ZEC UTXO.
    fund(&node, state, &mut c, "main", 50_000_000).await;
    let bob = current_address(&mut c, "bob").await;
    let notes = async |c: &mut GygesClient<Channel>| -> Vec<Note> {
        c.list_notes(ListNotesRequest {
            key_id: "main".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .notes
    };
    let outpoint = |n: &Note| format!("{}:{}", n.txid, n.output_index);
    let unspent = notes(&mut c).await;
    let find = |pool: Pool| {
        let n = unspent.iter().find(|n| n.pool() == pool).unwrap();
        (outpoint(n), n.value)
    };
    let (iw, iw_value) = find(Pool::Ironwood);
    let (utxo, _) = find(Pool::Transparent);
    let before = balance(&mut c, "main").await;

    let options = |inputs: &[&str], allow_extra: bool| {
        Some(SpendOptions {
            inputs: inputs.iter().map(|s| s.to_string()).collect(),
            allow_extra_inputs: allow_extra,
            ..Default::default()
        })
    };
    let dry = async |c: &mut GygesClient<Channel>,
                     amount: Option<v1::Amount>,
                     options: Option<SpendOptions>| {
        let events = collect_events(
            c.send_transaction(SendTransactionRequest {
                dry_run: true,
                amount,
                options,
                ..send_req("main", &bob, 0)
            })
            .await,
        )
        .await?;
        Ok::<_, Status>(proposal_of(&events))
    };
    let spent = |p: &Proposal| -> Vec<(Pool, u32)> {
        let mut v: Vec<_> = p.steps[0]
            .inputs
            .iter()
            .map(|i| (i.pool(), i.count))
            .collect();
        v.sort_by_key(|(p, _)| *p as i32);
        v
    };

    // Unasked, the proposer spends the UTXO first (see
    // `the_sender_picks_the_input_pools`); naming the note spends the note.
    let p = dry(&mut c, zats(10_000_000), None).await.unwrap();
    assert_eq!(spent(&p), [(Pool::Transparent, 1)], "{p:?}");
    let p = dry(&mut c, zats(10_000_000), options(&[&iw], false))
        .await
        .unwrap();
    assert_eq!(spent(&p), [(Pool::Ironwood, 1)], "{p:?}");
    // The pool prefix is accepted; the UTXO alone funds a payment it covers.
    let p = dry(
        &mut c,
        zats(10_000_000),
        options(&[&format!("transparent:{utxo}")], false),
    )
    .await
    .unwrap();
    assert_eq!(spent(&p), [(Pool::Transparent, 1)], "{p:?}");
    // More than the UTXO holds: refused when strict, topped up otherwise.
    let err = dry(&mut c, zats(80_000_000), options(&[&utxo], false))
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InsufficientFunds, "{err:?}");
    let p = dry(&mut c, zats(80_000_000), options(&[&utxo], true))
        .await
        .unwrap();
    assert_eq!(
        spent(&p),
        [(Pool::Transparent, 1), (Pool::Ironwood, 1)],
        "{p:?}"
    );
    // `max` is everything in the chosen inputs.
    let max = Some(v1::Amount {
        value: Some(v1::amount::Value::Max(true)),
    });
    let p = dry(&mut c, max, options(&[&iw], false)).await.unwrap();
    assert_eq!(spent(&p), [(Pool::Ironwood, 1)], "{p:?}");
    assert_eq!(p.total_debit, iw_value, "{p:?}");

    // Refused before anything is reserved.
    let unknown = format!("{}:0", "ab".repeat(32));
    for (input, needle) in [
        (unknown.as_str(), "not an unspent note"),
        ("nonsense", "is not [pool:]txid:index"),
        (&format!("sapling:{iw}"), "not an unspent note"),
    ] {
        let err = dry(&mut c, zats(10_000_000), options(&[input], false))
            .await
            .unwrap_err();
        assert_eq!(
            reason(&err),
            ErrorReason::InvalidArgument,
            "{input}: {err:?}"
        );
        assert!(err.message().contains(needle), "{input}: {err:?}");
    }

    // Another spend's reservation on an output this one must lock is a
    // retryable INPUTS_RESERVED, whose detail names no txid.
    {
        use zcash_client_backend::data_api::OutputLockStore as _;
        use zcash_client_backend::data_api::locking::LockOwner;
        use zcash_client_backend::wallet::OutputRef;
        use zcash_protocol::{PoolType, TxId};
        let (txid, index) = utxo.split_once(':').unwrap();
        let held = OutputRef::new(
            TxId::from_bytes(gyges_chain::parse_display_hash(txid).unwrap()),
            PoolType::Transparent,
            index.parse().unwrap(),
        );
        let other = LockOwner::new([7; 32]);
        let key = state.registry.resolve("main").unwrap();
        // The guard is the daemon's wallet lock: hold it only around each call.
        {
            let mut w = key.wallet().unwrap();
            let tip = w.chain_height().unwrap().unwrap();
            w.lock_outputs(&[held], other, tip + 3).unwrap();
        }
        let err = dry(&mut c, zats(10_000_000), options(&[&iw], false))
            .await
            .unwrap_err();
        assert_eq!(reason(&err), ErrorReason::InputsReserved, "{err:?}");
        assert!(!err.message().contains(txid), "{err:?}");
        key.wallet().unwrap().unlock_output(&held, other).unwrap();
    }

    // Every reservation was released: the balance is whole again and the
    // proposer picks as it did before.
    assert_eq!(balance(&mut c, "main").await, before);
    let p = dry(&mut c, zats(10_000_000), None).await.unwrap();
    assert_eq!(spent(&p), [(Pool::Transparent, 1)], "{p:?}");

    // A real send from the named note leaves the UTXO unspent.
    let events = collect_events(
        c.send_transaction(SendTransactionRequest {
            options: options(&[&iw], false),
            ..send_req("main", &bob, 10_000_000)
        })
        .await,
    )
    .await
    .unwrap();
    assert_eq!(
        event_names(&events).last(),
        Some(&"broadcast"),
        "{events:?}"
    );
    node.mine(2);
    wait_spendable(&mut c, "main").await;
    let left: Vec<String> = notes(&mut c).await.iter().map(outpoint).collect();
    assert!(left.contains(&utxo), "{left:?}");
    assert!(!left.contains(&iw), "{left:?}");
}

/// A send holds its inputs from the proposal until it ends (F3 of the
/// 2026-11-05 testnet stress run: two sends at once chose the same notes
/// and the node refused the second as a double spend, which then sat in
/// the wallet as pending until it expired). With `main`'s only note held
/// by a send waiting for its passphrase, a second send has nothing to
/// spend; once the first is aborted, the note is free again.
#[tokio::test]
async fn a_send_waiting_for_its_passphrase_holds_its_notes() {
    let (_node, _running, mut c) = sender_and_recipient(ONE_CONF_CONFIG).await;
    lock(&mut c, "main").await;
    let bob = current_address(&mut c, "bob").await;
    let mut first = c
        .clone()
        .send_transaction(send_req("main", &bob, 10_000_000))
        .await
        .unwrap()
        .into_inner();
    let req = until_signature_required(&mut first).await;

    // Without the hold, the second send would choose the same note and
    // wait for a passphrase of its own.
    let err = tokio::time::timeout(
        Duration::from_secs(20),
        collect_events(
            c.clone()
                .send_transaction(send_req("main", &bob, 10_000_000))
                .await,
        ),
    )
    .await
    .expect("the second send chose the held note and is waiting for a passphrase")
    .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InsufficientFunds, "{err:?}");

    c.abort_signing_session(AbortSigningSessionRequest {
        session_id: req.session_id,
    })
    .await
    .unwrap();
    while first.next().await.is_some() {}
    let dry = SendTransactionRequest {
        dry_run: true,
        ..send_req("main", &bob, 10_000_000)
    };
    let events = poll_until(
        "the aborted send releases its note",
        Duration::from_secs(10),
        Duration::from_millis(50),
        async || collect_events(c.clone().send_transaction(dry.clone()).await).await,
    )
    .await;
    assert_eq!(event_names(&events), ["proposed"], "{events:?}");
}

/// Two sends from one key in flight at once spend different notes, and
/// both are broadcast.
#[tokio::test]
async fn two_sends_in_flight_spend_different_notes() {
    use gyges_proto::v1::{ListNotesRequest, Note, Pool, SpentFilter};
    let (node, running, mut c) = sender_and_recipient(ONE_CONF_CONFIG).await;
    fund_and_shield(&node, &running.state, &mut c, "main", 100_000_000).await;
    node.mine(2);
    wait_spendable(&mut c, "main").await;
    let ironwood = |notes: &[Note]| -> Vec<Note> {
        notes
            .iter()
            .filter(|n| n.pool() == Pool::Ironwood)
            .cloned()
            .collect()
    };
    let list = async |c: &mut GygesClient<Channel>, spent| {
        c.list_notes(ListNotesRequest {
            key_id: "main".into(),
            spent: spent as i32,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .notes
    };
    let before = ironwood(&list(&mut c, SpentFilter::Unspent).await);
    assert_eq!(before.len(), 2, "{before:?}");

    lock(&mut c, "main").await;
    let bob = current_address(&mut c, "bob").await;
    let mut streams = Vec::new();
    let mut sessions = Vec::new();
    for _ in 0..2 {
        let mut s = c
            .clone()
            .send_transaction(send_req("main", &bob, 30_000_000))
            .await
            .unwrap()
            .into_inner();
        sessions.push(until_signature_required(&mut s).await.session_id);
        streams.push(s);
    }
    for session_id in sessions {
        c.unlock_key(UnlockKeyRequest {
            key_id: "main".into(),
            passphrase: "pw".into(),
            session_id,
            ..Default::default()
        })
        .await
        .unwrap();
    }
    let mut txids = Vec::new();
    for mut s in streams {
        let mut broadcast = None;
        while let Some(ev) = s.next().await {
            if let Some(send_event::Event::Broadcast(b)) = ev.unwrap().event {
                broadcast = Some(b.txid);
            }
        }
        txids.push(broadcast.expect("both sends are broadcast"));
    }
    assert_ne!(txids[0], txids[1]);

    // Each of the two notes is spent, by a different one of the sends.
    let after = ironwood(&list(&mut c, SpentFilter::All).await);
    let mut spenders: Vec<String> = before
        .iter()
        .map(|b| {
            let n = after
                .iter()
                .find(|n| n.txid == b.txid && n.output_index == b.output_index)
                .unwrap();
            assert!(n.spent, "{n:?}");
            n.spent_txid.clone()
        })
        .collect();
    spenders.sort();
    txids.sort();
    assert_eq!(spenders, txids);
}

/// A shield from a key whose money is all shielded has nothing to shield:
/// `INSUFFICIENT_FUNDS` (exit 5), not an internal error. Upstream's change
/// strategy reports it, nested as `Change(InsufficientFunds)`.
#[tokio::test]
async fn a_shield_with_nothing_transparent_is_insufficient_funds() {
    let (_node, _running, mut c) = sender_and_recipient(ONE_CONF_CONFIG).await;
    let err = collect_events(c.shield_funds(shield_req("main")).await)
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InsufficientFunds, "{err:?}");
}

/// docs/interface.md API §4.1: a transaction the wallet has recorded is
/// broadcast even when the client hangs up before `Signed` reaches it.
/// Recorded and never sent, it would hold its notes until it expired.
#[tokio::test]
async fn a_signed_send_is_broadcast_after_the_client_hangs_up() {
    let (node, _running, mut c) = sender_and_recipient(ONE_CONF_CONFIG).await;
    let to = current_address(&mut c, "bob").await;
    let mut s = c
        .send_transaction(send_req("main", &to, 10_000_000))
        .await
        .unwrap()
        .into_inner();
    // Every pool reports its proofs started, then every pool reports them
    // done; the last of those is the last event before the signature.
    let (mut started, mut done) = (0, 0);
    while started == 0 || done < started {
        let ev = tokio::time::timeout(Duration::from_secs(60), s.next())
            .await
            .expect("a send event within 60 s")
            .expect("the stream ended before the proofs")
            .unwrap();
        if let Some(send_event::Event::Proving(p)) = &ev.event {
            if p.actions_done == 0 {
                started += 1;
            } else {
                done += 1;
            }
        }
    }
    drop(s);

    poll_until(
        "the send to reach the mempool",
        Duration::from_secs(30),
        Duration::from_millis(50),
        async || match node.mempool() {
            pool if pool.len() == 1 => Ok(()),
            pool => Err(pool),
        },
    )
    .await;
}

/// The output checks of `gyges_core::tx::check_change` (note and value
/// commitments, labels, change ownership) on a Sapling payment: `tx send`
/// and the PCZT pipeline to a `zs` address both go through, and the
/// recipient's Sapling balance moves.
#[tokio::test(flavor = "multi_thread")]
async fn sapling_payments_pass_the_output_checks() {
    use gyges_proto::v1::{NewAddressRequest, Pool};
    // Sapling outputs need ZIP 212 enforced for a PCZT ([`ZIP212_ON`]).
    let node = mined_node(32_300).await;
    let (running, mut c) = start_on(&node, ONE_CONF_CONFIG).await;
    for id in ["main", "bob"] {
        init_key(&mut c, id).await;
        wait_spendable(&mut c, id).await;
    }
    fund_and_shield(&node, &running.state, &mut c, "main", 100_000_000).await;
    node.mine(2);
    wait_spendable(&mut c, "main").await;

    let bob = c
        .new_address(NewAddressRequest {
            key_id: "bob".into(),
            receivers: vec![],
            label: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let zs = bob
        .receivers
        .iter()
        .find(|r| r.pool() == Pool::Sapling)
        .expect("a Sapling receiver")
        .encoded
        .clone();

    // tx send: proven, signed (check_change), verified, broadcast.
    let events = collect_events(c.send_transaction(send_req("main", &zs, 20_000_000)).await)
        .await
        .unwrap();
    assert_eq!(
        event_names(&events).last(),
        Some(&"broadcast"),
        "{events:?}"
    );
    node.mine(2);
    wait_spendable(&mut c, "main").await;

    // The PCZT pipeline to the same receiver, named as the unified address
    // narrowed with `SpendOptions.output_pool`.
    let created = c
        .create_pczt(CreatePcztRequest {
            options: Some(gyges_proto::v1::SpendOptions {
                output_pool: Pool::Sapling as i32,
                ..Default::default()
            }),
            ..create_req("main", &bob.address, 10_000_000)
        })
        .await
        .unwrap()
        .into_inner();
    let payment = &created.proposal.as_ref().unwrap().steps[0]
        .outputs
        .iter()
        .find(|o| !o.is_change)
        .cloned()
        .unwrap();
    assert_eq!(
        (payment.pool(), payment.address.as_str()),
        (Pool::Sapling, zs.as_str())
    );
    let proven = prove(&mut c, created.pczts[0].clone()).await.unwrap();
    let (signed, _) = sign_pczt_with_session(&mut c, proven, "pw").await.unwrap();
    let txid = broadcast(&mut c, signed).await.unwrap();
    wait_in_mempool(&node, &txid).await;
    node.mine(2);
    wait_spendable(&mut c, "bob").await;
    let b = balance(&mut c, "bob").await;
    assert_eq!(balance_of(&b, Pool::Sapling), (30_000_000, 0), "{b:?}");
}

/// The first regtest height whose Sapling outputs the PCZT builder makes:
/// ZIP 212 is enforced from Canopy (height 1) plus its 32,256-block grace
/// period, and a Sapling spend always pads its bundle with two outputs.
const ZIP212_ON: u32 = 1 + 32_256;

/// Sapling spends (docs/security.md §6 item 1): a `local-seed`
/// key whose only money is Sapling sends it. The stream asks for the key
/// before it proves; the Updater inserts the proof generation key, the
/// PCZT is proven, signed, verified and broadcast; a second send spends
/// what is left (change included) through ZIP 320. Neither `nsk` is ever
/// on disk. A PCZT file never carries a Sapling spend: `CreatePczt` leaves
/// Sapling notes out and says so, and `ProvePczt` / `SignPczt` refuse one
/// built by hand, `SignPczt` before any prompt. Another key's spending key
/// cannot be inserted.
#[tokio::test]
async fn sapling_notes_are_keyed_proven_and_signed_inside_the_send_stream() {
    use gyges_core::pczt_io::{self, Tags};
    use gyges_core::tx::{self as core_tx, AmountSpec};
    use gyges_proto::v1::{NewAddressRequest, Pool, SignPcztRequest};
    let node = mined_node(ZIP212_ON + 10).await;
    let (running, mut c) = start_on(&node, ONE_CONF_CONFIG).await;
    let state = &running.state;
    let params = Network::Regtest.consensus_params();
    let tip = node.tip().0;

    // `main` pays; `bob` (the known mnemonic, so its keys can be derived
    // here) holds Sapling only.
    init_key(&mut c, "main").await;
    c.restore_key(restore_req("bob", tip)).await.unwrap();
    wait_spendable(&mut c, "main").await;
    wait_spendable(&mut c, "bob").await;
    let bob_profile = state.registry.resolve("bob").unwrap().profile().clone();
    assert!(
        bob_profile.spend_pools.contains(&gyges_core::Pool::Sapling),
        "{bob_profile:?}"
    );
    fund_and_shield(&node, state, &mut c, "main", 500_000_000).await;
    node.mine(2);
    wait_spendable(&mut c, "main").await;
    let bob_sapling = c
        .new_address(NewAddressRequest {
            key_id: "bob".into(),
            receivers: vec![Pool::Sapling as i32],
            label: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .address;
    // Two notes, so that one is left for the ZIP 320 send.
    for z in [200_000_000, 150_000_000] {
        let events = collect_events(c.send_transaction(send_req("main", &bob_sapling, z)).await)
            .await
            .unwrap();
        let _ = broadcast_txid(&events);
        // The change pays the next send: one block past its own.
        node.mine(2);
        wait_spendable(&mut c, "main").await;
    }
    node.mine(1);
    wait_spendable(&mut c, "bob").await;
    let b = balance(&mut c, "bob").await;
    assert_eq!(balance_of(&b, Pool::Sapling).0, 350_000_000, "{b:?}");
    assert_eq!(balance_of(&b, Pool::Ironwood).0, 0, "{b:?}");

    // A PCZT file leaves Sapling out, and says why.
    let err = c
        .create_pczt(create_req("bob", &t_recipient(), 10_000_000))
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::InsufficientFunds, "{err:?}");
    assert!(err.message().contains("gyges tx send"), "{err:?}");

    // A hand-built PCZT that spends bob's Sapling note.
    let key = state.registry.resolve("bob").unwrap();
    let to = core_tx::parse_recipient(&params, &t_recipient()).unwrap();
    let unkeyed = {
        let mut w = key.wallet().unwrap();
        let account = core_tx::account_of(&w).unwrap();
        let proposal = core_tx::propose_send(
            &mut w,
            &params,
            &core_tx::SendRequest {
                account,
                spend_pools: &[gyges_core::Pool::Sapling],
                to: &to,
                amount: AmountSpec::Zatoshis(zcash_protocol::value::Zatoshis::const_from_u64(
                    10_000_000,
                )),
                memo: None,
                min_confirmations: 1,
                inputs: &Default::default(),
            },
        )
        .unwrap();
        core_tx::build_pczt(&mut w, &params, account, &proposal, None).unwrap()
    };
    assert!(!unkeyed.sapling().spends().is_empty());
    let tagged = pczt_io::serialize(pczt_io::tag(
        unkeyed.clone(),
        &Tags {
            key_id: "bob".into(),
            network: Network::Regtest,
            session_id: pczt_io::new_session_id(),
        },
    ))
    .unwrap();
    let err = prove(&mut c, tagged.clone()).await.unwrap_err();
    assert_eq!(reason(&err), ErrorReason::UnsupportedPool, "{err:?}");
    assert!(err.message().contains("Sapling"), "{err:?}");
    // Refused at the call, so no `SignatureRequired` is ever sent.
    let err = c
        .sign_pczt(SignPcztRequest {
            pczt: tagged,
            session_token: Vec::new(),
            key_id: String::new(),
        })
        .await
        .expect_err("refused before the stream");
    assert_eq!(reason(&err), ErrorReason::UnsupportedPool, "{err:?}");

    // Another key's spending key does not fit bob's notes; bob's does.
    let bob_usk = keystone_usk(0);
    let stranger = zcash_keys::keys::UnifiedSpendingKey::from_seed(
        &params,
        &[7u8; 32],
        zip32::AccountId::ZERO,
    )
    .unwrap();
    let err = core_tx::insert_proof_generation_keys(unkeyed.clone(), &stranger).unwrap_err();
    assert!(err.to_string().contains("not a note of this key"), "{err}");
    let keyed = core_tx::insert_proof_generation_keys(unkeyed, &bob_usk).unwrap();
    let provers = state.provers.clone();
    core_tx::prove(keyed, &provers).expect("a keyed Sapling spend proves");

    // The send: the key first, then the proofs.
    let events = send_with_session(
        &mut c,
        SendTransactionRequest {
            wait_for_mined: true,
            ..send_req("bob", &t_recipient(), 120_000_000)
        },
        "pw",
        |ev| {
            if matches!(ev.event, Some(send_event::Event::Broadcast(_))) {
                node.mine(1);
            }
        },
    )
    .await
    .unwrap();
    let names = event_names(&events);
    let first = |n: &str| names.iter().position(|x| *x == n).unwrap();
    assert!(first("signature_required") < first("proving"), "{names:?}");
    assert_eq!(names.last(), Some(&"mined"), "{names:?}");
    let p = proposal_of(&events);
    assert!(
        p.steps[0].inputs.iter().all(|i| i.pool() == Pool::Sapling),
        "{p:?}"
    );
    assert!(
        events.iter().any(|e| matches!(
            &e.event,
            Some(send_event::Event::Proving(p)) if p.pool() == Pool::Sapling
        )),
        "{names:?}"
    );
    // The change needs one block past its own (anchor min_confirmations behind the tip).
    node.mine(1);
    wait_spendable(&mut c, "bob").await;
    let after = balance(&mut c, "bob").await;
    let total = |b: &GetBalanceResponse| b.pools.iter().map(|p| p.spendable).sum::<i64>();
    assert_eq!(
        total(&after),
        350_000_000 - 120_000_000 - p.total_fee,
        "{after:?}"
    );
    // The change went back to Sapling, to an internal address.
    assert_eq!(
        balance_of(&after, Pool::Sapling).0,
        total(&after),
        "{after:?}"
    );

    // `max` spends the rest: the other received note and that change,
    // whose proof needs the internal proof generation key.
    let events = send_with_session(
        &mut c,
        SendTransactionRequest {
            amount: max_amount(),
            ..send_req("bob", &t_recipient(), 0)
        },
        "pw",
        |_| {},
    )
    .await
    .unwrap();
    let p = proposal_of(&events);
    let inputs = &p.steps[0].inputs;
    assert_eq!(inputs.len(), 1, "{p:?}");
    assert_eq!(
        (inputs[0].pool(), inputs[0].count),
        (Pool::Sapling, 2),
        "{p:?}"
    );
    let _ = broadcast_txid(&events);
    node.mine(1);
    wait_spendable(&mut c, "bob").await;
    assert_eq!(total(&balance(&mut c, "bob").await), 0);

    // ZIP 320 from a fresh Sapling note: `create_proposed_transactions`
    // proves step 1's Sapling spend with the same key.
    let events = collect_events(
        c.send_transaction(send_req("main", &bob_sapling, 100_000_000))
            .await,
    )
    .await
    .unwrap();
    let _ = broadcast_txid(&events);
    node.mine(2);
    wait_spendable(&mut c, "bob").await;
    let tex = zcash_keys::address::Address::Tex([0x42; 20]).encode(&params);
    let events = send_with_session(&mut c, send_req("bob", &tex, 60_000_000), "pw", |_| {})
        .await
        .unwrap();
    let names = event_names(&events);
    assert!(
        names.ends_with(&["broadcast", "tex_queued", "broadcast"]),
        "{names:?}"
    );
    let p = proposal_of(&events);
    assert!(
        p.steps[0].inputs.iter().all(|i| i.pool() == Pool::Sapling),
        "{p:?}"
    );
    // The change needs one block past its own (anchor min_confirmations behind the tip).
    node.mine(2);
    wait_spendable(&mut c, "bob").await;
    let b = balance(&mut c, "bob").await;
    assert_eq!(total(&b), 100_000_000 - 60_000_000 - p.total_fee, "{b:?}");

    // Neither scope's `nsk` was ever written, raw or as hex: not in the
    // wallet, the profile or anything else under the home. (This daemon
    // logs to the in-memory hub; the binaries' log files are swept in
    // `scenarios/`.)
    let ext = bob_usk.sapling();
    let secrets: Vec<Vec<u8>> = [
        ext.expsk.nsk.to_bytes(),
        ext.derive_internal().expsk.nsk.to_bytes(),
    ]
    .into_iter()
    .flat_map(|b| [b.to_vec(), hex::encode(b).into_bytes()])
    .collect();
    let home = running.home_path();
    let files = files_under(home);
    assert!(
        files.iter().any(|f| f.ends_with("wallet.sqlite")),
        "{files:?}"
    );
    for f in &files {
        // The daemon is still running: a `wallet.sqlite-journal` listed
        // above can be gone by now, and what no longer exists holds nothing.
        let bytes = match std::fs::read(f) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => panic!("{}: {e}", f.display()),
        };
        for s in &secrets {
            assert!(
                !bytes.windows(s.len()).any(|w| w == s.as_slice()),
                "nsk found in {}",
                f.display()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// NU7 (docs/testing.md §3): a regtest chain that activates it part-way up,
// on both the fake node and the daemon (`[regtest] nu7_activation_height`).
// ---------------------------------------------------------------------------
