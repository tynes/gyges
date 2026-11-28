//! RPC integration tests: backfill.

use crate::harness::*;

/// Mine a chain with one shielding transaction in it (so that the backfill
/// carries real Ironwood commitments): a key born at the tip is funded on a
/// transparent receiver, shields, and the shield is mined. Returns the
/// key's mnemonic, its Ironwood balance and the shield's height.
async fn chain_with_a_shielded_note(node: &FakeNode) -> (String, i64, u32) {
    use gyges_proto::v1::Pool;
    node.mine(5);
    let (running, mut c) = start_on(node, ONE_CONF_CONFIG).await;
    let resp = init_key(&mut c, "orig").await;
    wait_spendable(&mut c, "orig").await;
    fund_and_shield(node, &running.state, &mut c, "orig", 100_000_000).await;
    node.mine(1);
    let shield_height = node.tip().0;
    // One block past the note's: the anchor is min_confirmations behind the tip.
    node.mine(1);
    wait_spendable(&mut c, "orig").await;
    let b = balance(&mut c, "orig").await;
    let (ironwood, pending) = balance_of(&b, Pool::Ironwood);
    assert!(ironwood > 0 && pending == 0, "{b:?}");
    (resp.mnemonic, ironwood, shield_height)
}

/// Item 3 for a restore: a birthday below the node's window is accepted
/// once a fallback endpoint is configured; the scheduler backfills from it
/// (blocks tagged with its source), validates at `retained_from + k` and
/// hands back to the node, and the note below the window is found. Then
/// item 2's tree check: an endpoint serving the same chain with one
/// commitment changed (same hashes, same sizes) is refused at the handoff,
/// marked untrusted and the key stalls.
#[tokio::test]
async fn restore_below_the_window_backfills_from_the_fallback_and_a_wrong_root_is_refused() {
    use gyges_proto::v1::{FallbackTrust, Pool};
    let node = FakeNode::start(regtest_params()).await;
    let (mnemonic, ironwood, shield_height) = chain_with_a_shielded_note(&node).await;
    node.mine(40);
    let tip = node.tip().0;
    node.set_prune_height(Some(30));
    let lwd = FakeLightwalletd::from_node(&node).await;

    let (running, mut c) = start_with_fallback(&node, &lwd, TEST_CONFIG).await;
    let info = c.get_info(GetInfoRequest {}).await.unwrap().into_inner();
    assert_eq!(info.fallback.unwrap().trust(), FallbackTrust::Untested);
    assert_eq!(
        info.tor.unwrap().state(),
        gyges_proto::v1::TorState::Disabled
    );

    // Consent first, then the restore is accepted with the block count.
    let req = RestoreKeyRequest {
        mnemonic: mnemonic.clone(),
        ..restore_req("copy", 4)
    };
    let err = c.restore_key(req.clone()).await.unwrap_err();
    let typed = GygesError::from_status(&err).unwrap();
    assert_eq!(typed.reason(), ErrorReason::ConfirmationRequired);
    assert!(typed.detail.contains("(directly)"), "{}", typed.detail);
    let resp = c
        .restore_key(RestoreKeyRequest {
            allow_backfill: true,
            ..req
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.birthday_height, 4);
    // Up to the handoff at 30 + 10.
    assert_eq!(resp.backfill_blocks, 40 + 1 - 4);

    let status = wait_spendable(&mut c, "copy").await;
    assert_eq!(status.scanned_tip, tip, "{status:?}");
    assert_eq!(
        status.backend(),
        gyges_proto::v1::SyncBackend::ZakuraRpc,
        "back on the node after the handoff"
    );
    let b = balance(&mut c, "copy").await;
    assert_eq!(
        balance_of(&b, Pool::Ironwood),
        (ironwood, 0),
        "the note at {shield_height}, below the window, was found in the backfill: {b:?}"
    );
    let calls = lwd.calls();
    assert!(calls.iter().any(|m| m == "GetBlockRange"), "{calls:?}");
    assert!(calls.iter().any(|m| m == "GetTreeState"), "{calls:?}");
    assert!(calls.iter().any(|m| m == "GetSubtreeRoots"), "{calls:?}");
    let info = c.get_info(GetInfoRequest {}).await.unwrap().into_inner();
    assert_eq!(info.fallback.unwrap().trust(), FallbackTrust::Verified);
    let key = running.state.registry.resolve("copy").unwrap();
    assert!(!key.dir().join("backfill.json").exists());
    // The endpoint's blocks are dropped once scanned
    // (`cache.keep_historical = false`).
    let cache = running.state.block_cache.as_ref().unwrap();
    assert_eq!(
        cache
            .evict_source_below(gyges_chain::Source::TorLwd, BlockHeight::from_u32(u32::MAX))
            .unwrap(),
        0
    );

    // The same chain with one Ironwood commitment changed in the shield's
    // block: hashes and tree sizes still agree with the node, the root
    // does not.
    let mut blocks = lwd.blocks();
    let block = blocks
        .iter_mut()
        .find(|b| b.height == u64::from(shield_height))
        .unwrap();
    let action = block
        .vtx
        .iter_mut()
        .flat_map(|tx| tx.ironwood_actions.iter_mut())
        .next()
        .expect("the shield has an Ironwood action");
    action.cmx = vec![0; 32];
    let liar = FakeLightwalletd::from_node(&node).await;
    liar.set_blocks(blocks);
    let (running, mut c) = start_with_fallback(&node, &liar, TEST_CONFIG).await;
    c.restore_key(RestoreKeyRequest {
        mnemonic,
        allow_backfill: true,
        ..restore_req("copy", 4)
    })
    .await
    .unwrap();
    let stalled = wait_status(&mut c, "copy", "stalled", |k| {
        k.state() == SyncState::Stalled
    })
    .await;
    assert_eq!(
        stalled.stall_reason(),
        gyges_proto::v1::StallReason::FallbackUntrusted,
        "{stalled:?}"
    );
    assert!(stalled.detail.contains("tree-roots"), "{}", stalled.detail);
    assert!(stalled.detail.contains("ironwood"), "{}", stalled.detail);
    let info = c.get_info(GetInfoRequest {}).await.unwrap().into_inner();
    assert_eq!(info.fallback.unwrap().trust(), FallbackTrust::Untrusted);
    // Nothing the endpoint served is left in the wallet.
    {
        let key = running.state.registry.resolve("copy").unwrap();
        let w = key.wallet().unwrap();
        assert!(
            w.block_max_scanned().unwrap().is_none(),
            "truncated to the birthday"
        );
    }
    let b = balance(&mut c, "copy").await;
    assert_eq!(b.total_spendable, 0, "{b:?}");
}

/// The next batch is downloaded while the current one is scanned: with the
/// endpoint holding batch 2's prior tree state (`GetTreeState(14)`), so
/// batch 2 cannot be scanned yet, batch 3 has already been requested. A
/// sequential backfill would ask for batch 3 only after batch 2's scan.
/// Every height is still fetched exactly once and the handoff passes.
#[tokio::test]
async fn backfill_downloads_the_next_batch_while_scanning_the_current_one() {
    use gyges_proto::v1::FallbackTrust;
    let node = mined_node(40).await;
    node.set_prune_height(Some(25));
    let lwd = FakeLightwalletd::from_node(&node).await;
    // Batches [5, 15), [15, 25), [25, 35), [35, 36) up to the handoff at
    // 25 + 10; batch 2's prior state (14) is below the window, so it comes
    // from the endpoint.
    lwd.hold_tree_state(14);
    let config = format!("{TEST_CONFIG}[cache]\nscan_batch = 10\nfetch_batch = 10\n");
    let (running, mut c) = start_with_fallback(&node, &lwd, &config).await;
    c.restore_key(RestoreKeyRequest {
        allow_backfill: true,
        ..restore_req("old", 5)
    })
    .await
    .unwrap();

    poll_until(
        "batch 3 requested while batch 2 waits for its prior tree state",
        Duration::from_secs(30),
        Duration::from_millis(20),
        async || {
            let ranges = lwd.block_ranges();
            if lwd.held_tree_states() == 1 && ranges.contains(&(25, 34)) {
                Ok(())
            } else {
                Err(ranges)
            }
        },
    )
    .await;
    let k = wait_status(&mut c, "old", "status", |_| true).await;
    assert_eq!(k.scanned_tip, 14, "batch 2 is not scanned yet: {k:?}");
    assert_eq!(
        k.backend(),
        gyges_proto::v1::SyncBackend::DirectLwdFallback,
        "{k:?}"
    );

    lwd.release_tree_states();
    let status = wait_spendable(&mut c, "old").await;
    assert_eq!(status.scanned_tip, 40, "{status:?}");
    assert_eq!(status.backend(), gyges_proto::v1::SyncBackend::ZakuraRpc);
    // Each batch fetched once, nothing fetched twice or past the handoff.
    assert_eq!(
        lwd.block_ranges(),
        vec![(5, 14), (15, 24), (25, 34), (35, 35)],
        "{:?}",
        lwd.calls()
    );
    let info = c.get_info(GetInfoRequest {}).await.unwrap().into_inner();
    assert_eq!(info.fallback.unwrap().trust(), FallbackTrust::Verified);
    // The endpoint's blocks, prefetched ones included, are dropped once
    // scanned (`cache.keep_historical = false`).
    let cache = running.state.block_cache.as_ref().unwrap();
    assert_eq!(
        cache
            .evict_source_below(gyges_chain::Source::TorLwd, BlockHeight::from_u32(u32::MAX))
            .unwrap(),
        0
    );
}

/// A restore at Sapling activation below the node's window, against an
/// endpoint that refuses the tree state one block below it, as
/// testnet.zec.rocks refuses `GetTreeState(279999)`. The trees are empty
/// there by consensus, so neither the birthday nor the first backfill
/// batch asks the endpoint for it, and the backfill reaches the handoff.
#[tokio::test]
async fn a_restore_at_sapling_activation_needs_no_tree_state_below_it() {
    use gyges_proto::v1::Pool;
    let node = FakeNode::start(regtest_params()).await;
    let (mnemonic, ironwood, _) = chain_with_a_shielded_note(&node).await;
    node.mine(40);
    let tip = node.tip().0;
    node.set_prune_height(Some(30));
    let lwd = FakeLightwalletd::from_node(&node).await;
    // Regtest activates Sapling at 1.
    lwd.refuse_tree_states_below(Some(1));

    let (_running, mut c) = start_with_fallback(&node, &lwd, TEST_CONFIG).await;
    let resp = c
        .restore_key(RestoreKeyRequest {
            mnemonic,
            allow_backfill: true,
            ..restore_req("copy", 1)
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.birthday_height, 1);
    let status = wait_spendable(&mut c, "copy").await;
    assert_eq!(status.scanned_tip, tip, "{status:?}");
    let b = balance(&mut c, "copy").await;
    assert_eq!(balance_of(&b, Pool::Ironwood), (ironwood, 0), "{b:?}");
    assert!(lwd.calls().iter().any(|m| m == "GetBlockRange"));
}

/// Item 2's hash-chain check: an endpoint serving a fork from the
/// birthday up (well linked, but not the node's chain) is refused before
/// anything from it is scanned, the endpoint is marked untrusted (and
/// persisted), and further restores below the window are refused.
#[tokio::test]
async fn a_fallback_serving_a_fork_is_refused_and_marked_untrusted() {
    use gyges_proto::v1::FallbackTrust;
    let node = mined_node(40).await;
    node.set_prune_height(Some(25));
    let lwd = FakeLightwalletd::from_node(&node).await;
    lwd.fork_from(5);
    let (running, mut c) = start_with_fallback(&node, &lwd, TEST_CONFIG).await;
    c.restore_key(RestoreKeyRequest {
        allow_backfill: true,
        ..restore_req("old", 5)
    })
    .await
    .unwrap();
    let stalled = wait_status(&mut c, "old", "stalled", |k| {
        k.state() == SyncState::Stalled
    })
    .await;
    assert_eq!(
        stalled.stall_reason(),
        gyges_proto::v1::StallReason::FallbackUntrusted,
        "{stalled:?}"
    );
    assert!(stalled.detail.contains("hash-chain"), "{}", stalled.detail);
    assert!(stalled.scanned_tip < 25, "{stalled:?}");
    // WaitSync fails fast on the stalled key.
    let err = drain(
        c.wait_sync(WaitSyncRequest {
            key_id: "old".into(),
            ..Default::default()
        })
        .await,
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::NotSynced);

    let info = c.get_info(GetInfoRequest {}).await.unwrap().into_inner();
    assert_eq!(info.fallback.unwrap().trust(), FallbackTrust::Untrusted);
    assert!(
        running
            .home_path()
            .join("regtest/fallback_trust.json")
            .exists()
    );
    let err = c
        .restore_key(RestoreKeyRequest {
            allow_backfill: true,
            ..restore_req("other", 6)
        })
        .await
        .unwrap_err();
    let typed = GygesError::from_status(&err).unwrap();
    assert_eq!(typed.reason(), ErrorReason::FallbackUnavailable);
    assert!(typed.detail.contains("untrusted"), "{}", typed.detail);
}

/// Backfill into the ShardTree: an endpoint serving the node's blocks
/// (every hash and tree size right) but a forged tree state at a batch
/// boundary below the window. The next batch's prior frontier then
/// disagrees with the leaves the wallet already holds, so `put_blocks`
/// refuses the insertion. That is the endpoint's data, so the key stalls
/// with `UntrustedBackfill` instead of retrying the wallet error every tick.
#[tokio::test]
async fn a_fallback_whose_tree_state_the_wallet_refuses_is_marked_untrusted() {
    use gyges_proto::v1::FallbackTrust;
    let node = FakeNode::start(regtest_params()).await;
    let (mnemonic, _, shield_height) = chain_with_a_shielded_note(&node).await;
    node.mine(40);
    let retained_from = 30;
    node.set_prune_height(Some(retained_from));
    let honest = FakeLightwalletd::from_node(&node).await;

    // Same leaf count, other leaves: zero the left and right leaves of the
    // legacy `CommitmentTree` hex (`01 <left> 01 <right> <parents>`; zero is
    // a valid Pallas element). Every height from the shield up to the window
    // lies, so whichever batch boundary falls there is served the forgery;
    // the birthday's `birthday - 1` stays honest.
    let forge = |hex: &str| {
        assert!(hex.starts_with("01"), "a non-empty Ironwood tree: {hex}");
        let mut out = format!("01{}", "0".repeat(64));
        let rest = &hex[66..];
        if let Some(parents) = rest.strip_prefix("01") {
            out.push_str(&format!("01{}{}", "0".repeat(64), &parents[64..]));
        } else {
            out.push_str(rest);
        }
        assert_ne!(out, hex);
        out
    };
    let states = (0..=node.tip().0)
        .map(|h| {
            let mut ts = node.tree_state(h);
            if (shield_height..retained_from).contains(&h) {
                ts.ironwood_tree = forge(&ts.ironwood_tree);
            }
            ts
        })
        .collect();
    let liar = FakeLightwalletd::start("test", honest.blocks(), states).await;

    // Several batches below the window, so a later one takes its prior
    // tree state from the endpoint after the shield's block is scanned.
    let config = format!("{TEST_CONFIG}[cache]\nscan_batch = 10\nfetch_batch = 10\n");
    let (running, mut c) = start_with_fallback(&node, &liar, &config).await;
    let birthday = 4;
    c.restore_key(RestoreKeyRequest {
        mnemonic,
        allow_backfill: true,
        ..restore_req("copy", birthday)
    })
    .await
    .unwrap();
    let stalled = wait_status(&mut c, "copy", "stalled", |k| {
        k.state() == SyncState::Stalled
    })
    .await;
    assert_eq!(
        stalled.stall_reason(),
        gyges_proto::v1::StallReason::FallbackUntrusted,
        "{stalled:?}"
    );
    // Refused while scanning a batch, not at the handoff's root check.
    assert!(
        stalled.detail.contains("commitment tree refused"),
        "{}",
        stalled.detail
    );
    assert!(stalled.detail.contains("ironwood"), "{}", stalled.detail);

    let info = c.get_info(GetInfoRequest {}).await.unwrap().into_inner();
    assert_eq!(info.fallback.unwrap().trust(), FallbackTrust::Untrusted);
    assert!(
        running
            .home_path()
            .join("regtest/fallback_trust.json")
            .exists()
    );
    // Truncated to the block before the backfill (`birthday - 1`): nothing
    // the endpoint served is left in the wallet, nor in the cache.
    {
        let key = running.state.registry.resolve("copy").unwrap();
        let w = key.wallet().unwrap();
        assert!(
            w.block_max_scanned().unwrap().is_none(),
            "truncated to {}",
            birthday - 1
        );
        assert!(!key.dir().join("backfill.json").exists());
    }
    let cache = running.state.block_cache.as_ref().unwrap();
    assert_eq!(
        cache
            .evict_source_below(gyges_chain::Source::TorLwd, BlockHeight::from_u32(u32::MAX))
            .unwrap(),
        0
    );
    // It stays stalled: the next ticks do not retry the endpoint.
    let block_ranges = || {
        liar.calls()
            .iter()
            .filter(|m| *m == "GetBlockRange")
            .count()
    };
    let before = block_ranges();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let k = wait_status(&mut c, "copy", "still stalled", |_| true).await;
    assert_eq!(
        k.stall_reason(),
        gyges_proto::v1::StallReason::FallbackUntrusted,
        "{k:?}"
    );
    assert_eq!(block_ranges(), before, "{:?}", liar.calls());
}

/// Item 3, the pruning race: the node prunes past a key while it scans
/// (after the first batch); the key falls back to the endpoint, validates
/// at `retained_from + k` and finishes on the node.
#[tokio::test]
async fn node_pruning_past_the_scan_tip_mid_scan_falls_back_and_recovers() {
    use gyges_proto::v1::FallbackTrust;
    let node = mined_node(10).await;
    let lwd = FakeLightwalletd::from_node(&node).await;
    let config = format!("{TEST_CONFIG}[cache]\nscan_batch = 10\nfetch_batch = 10\n");
    let (_running, mut c) = start_with_fallback(&node, &lwd, &config).await;
    init_key(&mut c, "main").await;
    let status = wait_spendable(&mut c, "main").await;
    assert_eq!(status.scanned_tip, 10);
    assert!(lwd.calls().is_empty(), "nothing needed the endpoint yet");

    // The node prunes below 50 once it has served one more batch of raw
    // blocks: the key is then at 20 with 50 blocks to go.
    node.prune_after_raw_blocks(10, 50);
    node.mine(60);
    lwd.resync(&node);
    let status = wait_spendable(&mut c, "main").await;
    assert_eq!(status.scanned_tip, 70, "{status:?}");
    assert_eq!(status.backend(), gyges_proto::v1::SyncBackend::ZakuraRpc);
    assert!(
        lwd.calls().iter().any(|m| m == "GetBlockRange"),
        "{:?}",
        lwd.calls()
    );
    let info = c.get_info(GetInfoRequest {}).await.unwrap().into_inner();
    assert_eq!(info.node.unwrap().retained_from, 50);
    assert_eq!(info.fallback.unwrap().trust(), FallbackTrust::Verified);
}

/// `--via-tor`: without a Tor endpoint the send is refused
/// before anything is proposed, and with one the transaction goes to the
/// endpoint's `SendTransaction`, never to the node. The endpoint is reached
/// directly here (`use_tor = false`, accepted on regtest only); the Tor
/// transport itself is the nightly tier.
#[tokio::test(flavor = "multi_thread")]
async fn via_tor_broadcasts_through_the_fallback_endpoint_and_never_falls_back_to_the_node() {
    let node = mined_node(10).await;
    let params = Network::Regtest.consensus_params();
    let t_recipient = t_recipient();

    // No endpoint configured: FALLBACK_UNAVAILABLE before the stream.
    let (_plain, mut c) = start_on(&node, ONE_CONF_CONFIG).await;
    init_key(&mut c, "main").await;
    wait_spendable(&mut c, "main").await;
    let Err(err) = c
        .send_transaction(SendTransactionRequest {
            via_tor: true,
            ..send_req("main", &t_recipient, 1_000)
        })
        .await
    else {
        panic!("--via-tor without an endpoint must be refused before streaming");
    };
    assert_eq!(reason(&err), ErrorReason::FallbackUnavailable, "{err:?}");

    // With an endpoint: fund, then send with --via-tor.
    let lwd = FakeLightwalletd::from_node(&node).await;
    let (running, mut c) = start_with_fallback(&node, &lwd, ONE_CONF_CONFIG).await;
    init_key(&mut c, "main").await;
    wait_spendable(&mut c, "main").await;
    let receiver = transparent_receiver(&running.state, "main");
    // Two coins, so the second send has one the first left unspent.
    node.mine_with_payments(&[(receiver, 100_000_000)]);
    node.mine_with_payments(&[(receiver, 100_000_000)]);
    node.mine(1);
    wait_spendable(&mut c, "main").await;
    unlock_daemon(&mut c, "main").await;

    // A tex1 recipient is refused: the ZIP 320 queue broadcasts through the
    // node.
    let Err(err) = c
        .send_transaction(SendTransactionRequest {
            via_tor: true,
            ..send_req(
                "main",
                &zcash_keys::address::Address::Tex([9; 20]).encode(&params),
                1_000,
            )
        })
        .await
    else {
        panic!("--via-tor to tex1 must be refused before streaming");
    };
    assert_eq!(reason(&err), ErrorReason::InvalidArgument, "{err:?}");
    assert!(err.message().contains("tex1"), "{err:?}");

    let events = collect_events(
        c.send_transaction(SendTransactionRequest {
            via_tor: true,
            ..send_req("main", &t_recipient, 10_000_000)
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
    assert_eq!(
        lwd.broadcasts().len(),
        1,
        "the endpoint got the transaction"
    );
    assert!(node.mempool().is_empty(), "the node did not");

    // A refusal by the endpoint is the node's rejection passed through.
    lwd.set_reject_broadcasts(Some("bad-txns-inputs-spent".into()));
    let err = collect_events(
        c.send_transaction(SendTransactionRequest {
            via_tor: true,
            ..send_req(
                "main",
                &zcash_keys::address::Address::Transparent(
                    transparent::address::TransparentAddress::PublicKeyHash([0x43; 20]),
                )
                .encode(&params),
                1_000_000,
            )
        })
        .await,
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::NodeRejected, "{err:?}");
    assert_eq!(lwd.broadcasts().len(), 1);
    assert!(node.mempool().is_empty());
}

/// docs/architecture.md Sync §5.3: a restore below the node's
/// window recovers the key's transparent outputs from the endpoint's
/// `GetAddressUtxos`, one below `retained_from` (placed through the
/// endpoint's block, whose hash is the node's) and one between
/// `retained_from` and the handoff (checked in the node's own block; the
/// backfilled blocks there carry no transparent outputs, so nothing else
/// finds it). Two fabricated outputs are discarded: one whose transaction
/// the endpoint does not have, one claiming an output index its transaction
/// lacks. The endpoint answers errors as zaino does, so the missing
/// transaction comes back as `Internal` with the node's -5 rather than
/// NOT_FOUND, and is still discarded rather than retried (docs/decisions.md §2.5,
/// deviation 1). The restore warns that transparent history below the
/// window is best-effort, and `GetInfo` repeats it for the key.
#[tokio::test(flavor = "multi_thread")]
async fn restore_below_the_window_recovers_transparent_outputs_and_discards_fabricated_ones() {
    use gyges_chain::testing::FakeUtxo;
    use gyges_proto::v1::Pool;
    let node = mined_node(5).await;

    // A first daemon only to learn the seed and two of its receivers.
    let (first, mut c) = start_on(&node, ONE_CONF_CONFIG).await;
    let mnemonic = init_key(&mut c, "orig").await.mnemonic;
    let (r0, r1) = {
        let mut rs = transparent_receivers(&first.state, "orig");
        rs.sort_by_key(|a| format!("{a:?}"));
        assert!(rs.len() >= 2, "{rs:?}");
        (rs[0], rs[1])
    };

    // 3 ZEC to r0 at height 6 (below the window), 2 ZEC to r1 at 35
    // (inside the window, below the handoff at 30 + 10).
    let low = node.mine_with_payments(&[(r0, 300_000_000)]);
    node.mine(34 - low.height);
    let mid = node.mine_with_payments(&[(r1, 200_000_000)]);
    assert_eq!(mid.height, 35);
    node.mine(15);
    node.set_prune_height(Some(30));
    let lwd = FakeLightwalletd::from_node(&node).await;
    let enc = |a| {
        gyges_chain::compact::encode_transparent_address(
            zcash_protocol::consensus::NetworkType::Regtest,
            &a,
        )
    };
    let real = lwd
        .utxos()
        .into_iter()
        .find(|u| u.height == low.height && u.address == enc(r0))
        .expect("the endpoint reports the real output");
    // lightwalletd lists only transactions with shielded parts in compact
    // blocks; drop the transparent-only payment from its block, so the
    // output below the window cannot be placed (best-effort).
    let blocks = lwd
        .blocks()
        .into_iter()
        .map(|mut b| {
            b.vtx.retain(|tx| tx.txid[..] != real.txid[..]);
            b
        })
        .collect();
    lwd.set_blocks(blocks);
    lwd.inject_utxo(FakeUtxo {
        txid: [0x99; 32],
        height: 9,
        ..real.clone()
    });
    lwd.inject_utxo(FakeUtxo {
        index: 7,
        value_zat: 500_000_000,
        ..real.clone()
    });
    lwd.set_zaino_errors(true);

    let (running, mut c) = start_with_fallback(&node, &lwd, ONE_CONF_CONFIG).await;
    let resp = c
        .restore_key(RestoreKeyRequest {
            mnemonic,
            allow_backfill: true,
            ..restore_req("copy", 4)
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.warnings.len(), 1, "{resp:?}");
    assert!(resp.warnings[0].contains("best-effort"), "{resp:?}");
    assert!(resp.warnings[0].contains("below height 30"), "{resp:?}");

    wait_spendable(&mut c, "copy").await;
    let b = balance(&mut c, "copy").await;
    assert_eq!(
        balance_of(&b, Pool::Transparent),
        (500_000_000, 0),
        "both real outputs, neither fabricated one: {b:?}"
    );
    assert!(lwd.calls().iter().any(|m| m == "GetAddressUtxos"));

    let report: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            running
                .home_path()
                .join("regtest/keys/copy/transparent_recovery.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(report["credited"], 2, "{report}");
    assert_eq!(report["discarded"], 2, "{report}");
    assert_eq!(
        report["unplaced"], 1,
        "the transparent-only payment below the window: {report}"
    );
    assert_eq!(report["best_effort_below"], 30, "{report}");
    let info = c.get_info(GetInfoRequest {}).await.unwrap().into_inner();
    let k = info.keys.iter().find(|k| k.key_id == "copy").unwrap();
    assert_eq!(k.transparent_best_effort_below, 30);
}
