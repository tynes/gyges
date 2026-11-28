//! RPC integration tests: sync.

use crate::harness::*;

#[tokio::test]
async fn real_backend_against_the_fake_node_reports_bounds_and_seeds_birthdays() {
    let node = mined_node(42).await;
    let (mut running, mut c) = start_on(&node, TEST_CONFIG).await;

    // The first poll ran before the socket opened.
    let info = c.get_info(GetInfoRequest {}).await.unwrap().into_inner();
    let status = info.node.unwrap();
    assert!(status.connected, "{}", status.last_error);
    assert_eq!(status.tip_height, 42);
    assert_eq!(status.tip_hash, gyges_chain::display_hash(&node.tip().1));
    assert_eq!(status.retained_from, 0);
    assert!(!status.pruned);
    assert!(status.last_error.is_empty());

    // The shared block cache exists, private, bound to this network.
    let cache = running.home_path().join("regtest/cache/blocks.sqlite");
    assert!(cache.is_file());
    assert_eq!(std::fs::metadata(&cache).unwrap().mode() & 0o777, 0o600);
    let db = running.state.block_cache.as_ref().expect("cache open");
    assert!(db.is_empty().unwrap());

    // `key init` takes its birthday from the live tip through the real
    // backend: tree state at 41, account born at 42.
    let resp = init_key(&mut c, "main").await;
    assert_eq!(resp.birthday_height, 42);
    assert!(resp.ufvk.starts_with("uviewregtest"), "{}", resp.ufvk);
    let calls = node.calls();
    assert!(calls.iter().any(|m| m == "z_gettreestate"), "{calls:?}");

    // A restore below the (now) pruned window is refused with the window.
    node.set_prune_height(Some(30));
    let err = c
        .restore_key(RestoreKeyRequest {
            allow_backfill: true,
            ..restore_req("old", 20)
        })
        .await
        .unwrap_err();
    let detail = GygesError::from_status(&err).unwrap();
    assert_eq!(detail.reason(), ErrorReason::FallbackUnavailable);
    assert!(
        detail.detail.contains("retained from 30"),
        "{}",
        detail.detail
    );

    // Inside the window it works and reads the node's tree state.
    let ok = c
        .restore_key(restore_req("old", 31))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ok.birthday_height, 31);

    // Shutdown checkpoints the cache (no -wal left behind).
    running
        .shutdown(&mut c, true, Duration::from_secs(30))
        .await;
    let wal = cache.with_extension("sqlite-wal");
    assert!(
        !wal.exists() || std::fs::metadata(&wal).unwrap().len() == 0,
        "WAL not checkpointed"
    );
}

#[tokio::test]
async fn scheduler_scans_to_the_tip_credits_transparent_outputs_and_survives_a_reorg() {
    let node = mined_node(10).await;
    let (running, mut c) = start_on(&node, TEST_CONFIG).await;

    // No keys: an empty status, and WaitSync on an unknown key is typed.
    let st = c
        .get_sync_status(GetSyncStatusRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(st.keys.is_empty());
    let err = drain(
        c.wait_sync(WaitSyncRequest {
            key_id: "nope".into(),
            ..Default::default()
        })
        .await,
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::KeyNotFound);

    // A key born at the tip is scanned and spendable after one batch.
    let resp = init_key(&mut c, "main").await;
    assert_eq!(resp.birthday_height, 10);
    let status = wait_spendable(&mut c, "main").await;
    assert_eq!(status.scanned_tip, 10, "{status:?}");
    assert_eq!(status.chain_tip, 10);
    assert!(status.scanned && status.spendable);
    assert_eq!(status.state(), SyncState::Idle);
    assert_eq!(status.blocks_remaining, 0);
    let st = c
        .get_sync_status(GetSyncStatusRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(st.keys.len(), 1);
    assert!(
        st.keys[0].detail.starts_with("synced"),
        "{}",
        st.keys[0].detail
    );

    // Pay the key's first transparent receiver in a new block, mine two
    // more, and watch the scheduler pick it all up from its poll.
    let key = running.state.registry.resolve("main").unwrap();
    let account = key.wallet().unwrap().get_account_ids().unwrap()[0];
    // The account's unshielded balance. It takes the wallet's lock, so no
    // other `key.wallet()` guard may be alive when it is called.
    let unshielded = || {
        let summary = key
            .wallet()
            .unwrap()
            .get_wallet_summary(ConfirmationsPolicy::MIN)
            .unwrap()
            .expect("summary");
        u64::from(
            summary.account_balances()[&account]
                .unshielded_balance()
                .total(),
        )
    };
    let receiver = transparent_receiver(&running.state, "main");
    let paid = node.mine_with_payments(&[(receiver, 70_000)]);
    assert_eq!(paid.height, 11);
    node.mine(2);
    let status = wait_spendable(&mut c, "main").await;
    assert_eq!(status.scanned_tip, 13, "{status:?}");
    assert_eq!(
        unshielded(),
        70_000,
        "the transparent output was credited from the raw block"
    );
    assert_eq!(
        key.wallet()
            .unwrap()
            .block_metadata(BlockHeight::from_u32(13))
            .unwrap()
            .unwrap()
            .block_hash()
            .0,
        node.block(13).unwrap().hash
    );
    let cache = running.state.block_cache.as_ref().unwrap();
    assert_eq!(
        cache.hash_at(BlockHeight::from_u32(11)).unwrap(),
        Some(paid.hash)
    );

    // A second key born at the tip (13): its only scanned blocks are about
    // to be reorged away, and so is block 12, whose state it was born
    // from, so it resets to the node's tree state below that instead of
    // truncating.
    let late = init_key(&mut c, "late").await;
    assert_eq!(late.birthday_height, 13);
    let status = wait_spendable(&mut c, "late").await;
    assert_eq!(status.scanned_tip, 13, "{status:?}");

    // A 2-block reorg: the node drops 12 and 13 and mines 12, 13, 14 anew.
    let old_12 = node.block(12).unwrap().hash;
    node.invalidate_from(12);
    node.mine(3);
    let new_12 = node.block(12).unwrap().hash;
    assert_ne!(old_12, new_12);
    let status = wait_spendable(&mut c, "main").await;
    assert_eq!(status.scanned_tip, 14, "{status:?}");
    let status = wait_spendable(&mut c, "late").await;
    assert_eq!(status.scanned_tip, 14, "{status:?}");
    {
        // Its fork point is 12, where it holds no block hash (its birthday
        // state came from the old block 12), so it is reset to the node's
        // state one block lower: the birthday drops to 12 and 12, 13 and 14
        // are rescanned on the new chain.
        let late_key = running.state.registry.resolve("late").unwrap();
        let w = late_key.wallet().unwrap();
        assert_eq!(
            w.get_wallet_birthday().unwrap(),
            Some(BlockHeight::from_u32(12))
        );
        assert_eq!(
            w.block_metadata(BlockHeight::from_u32(12))
                .unwrap()
                .unwrap()
                .block_hash()
                .0,
            new_12,
            "the late key rescanned the replaced block"
        );
        assert_eq!(
            w.block_metadata(BlockHeight::from_u32(13))
                .unwrap()
                .unwrap()
                .block_hash()
                .0,
            node.block(13).unwrap().hash,
            "the late key follows the new chain from its birthday"
        );
        assert_eq!(
            w.block_fully_scanned().unwrap().map(|m| m.block_height()),
            Some(BlockHeight::from_u32(14))
        );
    }
    assert_eq!(
        key.wallet()
            .unwrap()
            .block_metadata(BlockHeight::from_u32(12))
            .unwrap()
            .unwrap()
            .block_hash()
            .0,
        new_12,
        "the wallet follows the new chain"
    );
    // Block 11 (below the fork) and its output survived the rewind.
    assert_eq!(unshielded(), 70_000);
    assert_eq!(
        cache.hash_at(BlockHeight::from_u32(12)).unwrap(),
        Some(new_12)
    );

    // RunSync: a rewind needs confirmation, then rescans to the tip.
    let err = drain(
        c.run_sync(RunSyncRequest {
            key_id: "main".into(),
            from_height: 11,
            ..Default::default()
        })
        .await,
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::ConfirmationRequired);
    let p = drain(
        c.run_sync(RunSyncRequest {
            key_id: "main".into(),
            from_height: 11,
            confirm_rewind: true,
            ..Default::default()
        })
        .await,
    )
    .await
    .unwrap();
    let status = p.status.unwrap();
    assert!(status.spendable && status.scanned_tip == 14, "{status:?}");
    assert_eq!(unshielded(), 70_000, "re-indexed after the rescan");

    // Pruning past the key's position stalls it with the documented fix,
    // WaitSync fails fast, and the key recovers when the window widens.
    node.mine(5);
    node.set_prune_height(Some(18));
    let stalled = wait_status(&mut c, "main", "stalled", |k| {
        k.state() == SyncState::Stalled
    })
    .await;
    assert_eq!(
        stalled.stall_reason(),
        gyges_proto::v1::StallReason::PrunedPastScanTip
    );
    assert!(
        stalled.detail.contains("retains from 18"),
        "{}",
        stalled.detail
    );
    let err = drain(
        c.wait_sync(WaitSyncRequest {
            key_id: "main".into(),
            ..Default::default()
        })
        .await,
    )
    .await
    .unwrap_err();
    let typed = GygesError::from_status(&err).unwrap();
    assert_eq!(typed.reason(), ErrorReason::NotSynced);
    assert!(
        typed.detail.contains("pruned-past-scan-tip"),
        "{}",
        typed.detail
    );
    // GetBalance says why a send would be refused, whatever the pools show.
    let stalled_balance = balance(&mut c, "main").await;
    assert!(
        stalled_balance
            .not_spendable_reason
            .contains("pruned-past-scan-tip"),
        "{stalled_balance:?}"
    );

    // Widen the window again: the next tick re-evaluates the invariant and
    // the key leaves STALLED on its own. (WaitSync on a stalled key fails
    // at once by design, so wait for the state to clear first.)
    node.set_prune_height(None);
    wait_status(&mut c, "main", "unstalled", |k| {
        k.state() != SyncState::Stalled
    })
    .await;
    let status = wait_spendable(&mut c, "main").await;
    assert_eq!(status.scanned_tip, 19, "{status:?}");
    let synced_balance = balance(&mut c, "main").await;
    assert_eq!(
        synced_balance.not_spendable_reason, "",
        "{synced_balance:?}"
    );

    // GetSyncStatus of an unknown key is typed.
    let err = c
        .get_sync_status(GetSyncStatusRequest {
            key_id: "nope".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::KeyNotFound);
}

#[tokio::test]
async fn offline_node_keeps_keys_initializing_then_stalls_after_the_grace() {
    let url = closed_port_url();
    let running = start_with(
        &format!("{TEST_CONFIG}[daemon]\noffline_grace = \"2s\"\n"),
        |o| o.zakura_rpc = Some(url),
    )
    .await;
    let mut c = client(&running.socket).await;
    // A wallet-bearing key without a node: restore at the default birthday.
    c.restore_key(restore_req("r", 0)).await.unwrap();

    // Initializing (IDLE) on every pass until the grace runs out.
    let stalled = wait_status(&mut c, "r", "stalled", |k| {
        if k.state() == SyncState::Stalled {
            return true;
        }
        assert_eq!(k.state(), SyncState::Idle, "{k:?}");
        false
    })
    .await;
    assert_eq!(
        stalled.stall_reason(),
        gyges_proto::v1::StallReason::NodeUnreachable
    );
    assert!(
        stalled.detail.contains("node unreachable"),
        "{}",
        stalled.detail
    );
}

/// Every `(from, to)` of a "batch scanned" line for `key_id` from now on.
/// A follower on the shared hub, so a line the ring later evicts (every
/// test in this binary logs there) is still counted.
fn batch_ranges(key_id: &'static str) -> Arc<std::sync::Mutex<Vec<(u32, u32)>>> {
    let out = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = out.clone();
    let mut stream = test_hub().stream(&StreamLogsRequest {
        follow: true,
        ..Default::default()
    });
    tokio::spawn(async move {
        while let Some(Ok(e)) = stream.next().await {
            if e.message == "batch scanned"
                && e.fields.get("key_id").map(String::as_str) == Some(key_id)
            {
                let field = |k: &str| e.fields[k].parse::<u32>().unwrap();
                sink.lock().unwrap().push((field("from"), field("to")));
            }
        }
    });
    out
}

/// docs/testing.md §3 row 16: `daemon stop` mid-scan. The node holds the
/// scheduler's next fetch, which (past the first batch) is the download of
/// the next batch while the current one is scanned, so the stop lands
/// deterministically inside a step. Shutdown finishes the batch in hand,
/// abandons the download without waiting for the node, starts no other
/// batch, checkpoints the cache, and the restarted daemon goes on from
/// where the wallet is, scanning no range it had scanned before.
#[tokio::test]
async fn daemon_stop_mid_scan_finishes_the_batch_and_restart_does_not_rescan() {
    let node = mined_node(300).await;
    let (running, mut c) = start_on(&node, &small_batch_config()).await;
    let batches = batch_ranges("row16");

    node.hold_after_raw_blocks(120);
    c.restore_key(restore_req("row16", 1)).await.unwrap();
    eventually("the scheduler to wait on the node", || {
        node.held_requests() > 0
    })
    .await;
    let before = batches.lock().unwrap().len();
    assert!(before > 0, "some batches were scanned before the stop");

    c.shutdown(ShutdownRequest { graceful: true })
        .await
        .unwrap();
    let (home, state, task) = running.into_parts();
    // The held download is abandoned: shutdown completes with the node
    // still holding it.
    let finished = tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("shutdown within 30 s without the held download");
    node.release();
    finished.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let stopped: Vec<(u32, u32)> = batches.lock().unwrap().clone();
    // The batch in hand when the stop came is finished (it may have been
    // logged before the stop was asked for), and none after it is started.
    assert!(
        stopped.len() == before || stopped.len() == before + 1,
        "only the batch in hand was finished: {stopped:?} (before: {before})"
    );

    // What the wallet committed is exactly what was logged as scanned: no
    // batch was cut off between its commit and its log line.
    let max_scanned = state
        .registry
        .resolve("row16")
        .unwrap()
        .wallet()
        .unwrap()
        .block_max_scanned()
        .unwrap()
        .expect("scanned something")
        .block_height();
    let logged_max = stopped.iter().map(|&(_, to)| to).max().unwrap();
    assert_eq!(u32::from(max_scanned), logged_max, "{stopped:?}");
    assert!(logged_max < 300, "the stop landed mid-scan: {stopped:?}");
    let wal = home.path().join("regtest/cache/blocks.sqlite-wal");
    assert!(
        !wal.exists() || std::fs::metadata(&wal).unwrap().len() == 0,
        "WAL not checkpointed"
    );
    drop(state);

    // Restart on the same home: the key resumes and reaches the tip
    // without scanning any range again.
    let running = start_in(home, |o| o.zakura_rpc = Some(node.url().to_string())).await;
    let mut c = client(&running.socket).await;
    wait_spendable(&mut c, "row16").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let all: Vec<(u32, u32)> = batches.lock().unwrap().clone();
    let after = &all[stopped.len()..];
    assert!(!after.is_empty(), "the restart scanned the rest: {all:?}");
    for &(a_from, a_to) in after {
        for &(b_from, b_to) in &stopped {
            assert!(
                a_to < b_from || b_to < a_from,
                "{a_from}..={a_to} after the restart rescans {b_from}..={b_to}: {all:?}"
            );
        }
    }
}

/// docs/testing.md §3 row 17: three keys over one node share the block cache, so
/// each block is fetched from the node once. A block costs two `getblock`
/// calls (verbosity 0 for the body, 1 for the tree sizes), so the count is
/// twice the chain's length, not six times.
#[tokio::test]
async fn three_keys_fetch_each_block_from_the_node_once() {
    const BLOCKS: usize = 60;
    let node = mined_node(BLOCKS as u32).await;
    let (_running, mut c) = start_on(&node, &small_batch_config()).await;
    let getblocks = |node: &FakeNode| node.calls().iter().filter(|m| *m == "getblock").count();
    let before = getblocks(&node);

    for id in ["row17a", "row17b", "row17c"] {
        c.restore_key(restore_req(id, 1)).await.unwrap();
    }
    for id in ["row17a", "row17b", "row17c"] {
        wait_spendable(&mut c, id).await;
    }
    assert_eq!(
        getblocks(&node) - before,
        2 * BLOCKS,
        "each of the {BLOCKS} blocks fetched once, at both verbosities"
    );
}

// ---------------------------------------------------------------------------
// The transaction engine
// ---------------------------------------------------------------------------

/// docs/architecture.md Sync §7 with `mempool.scan` on (the default): a payment to another
/// key of the daemon shows as pending for it while still in the mempool,
/// and becomes spendable once mined. `ScanMempool` reports the pass.
#[tokio::test]
async fn the_mempool_loop_shows_an_unmined_payment_as_pending() {
    const AMOUNT: i64 = 10_000_000;
    let (node, _running, mut c) = sender_and_recipient(ONE_CONF_CONFIG).await;
    pay_bob_unmined(&node, &mut c, AMOUNT).await;

    let every = Duration::from_millis(50);
    let b = poll_until(
        "bob's pending payment",
        Duration::from_secs(15),
        every,
        async || {
            let b = balance(&mut c, "bob").await;
            if b.total_pending == AMOUNT {
                Ok(b)
            } else {
                Err(b)
            }
        },
    )
    .await;
    assert_eq!((b.total_spendable, b.total_pending), (0, AMOUNT), "{b:?}");

    // A forced pass rescans the whole mempool; `bob` has one note there.
    let r = c
        .scan_mempool(gyges_proto::v1::ScanMempoolRequest {
            key_id: "bob".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!((r.transactions_scanned, r.notes_found), (1, 1), "{r:?}");
    let err = c
        .scan_mempool(gyges_proto::v1::ScanMempoolRequest {
            key_id: "nobody".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(reason(&err), ErrorReason::KeyNotFound);

    // One block past the note's: the anchor is min_confirmations behind the tip.
    node.mine(2);
    wait_spendable(&mut c, "bob").await;
    let b = balance(&mut c, "bob").await;
    assert_eq!((b.total_spendable, b.total_pending), (AMOUNT, 0), "{b:?}");
    let r = c
        .scan_mempool(gyges_proto::v1::ScanMempoolRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!((r.transactions_scanned, r.notes_found), (0, 0), "{r:?}");
}

/// With `mempool.scan = false` nothing is pending until `ScanMempool`
/// forces a pass (docs/interface.md CLI `sync mempool`).
#[tokio::test]
async fn scan_mempool_forces_a_pass_when_the_loop_is_off() {
    const AMOUNT: i64 = 20_000_000;
    let config = format!("{ONE_CONF_CONFIG}[mempool]\nscan = false\n");
    let (node, running, mut c) = sender_and_recipient(&config).await;
    pay_bob_unmined(&node, &mut c, AMOUNT).await;
    // Two whole scheduler ticks begun after the payment reached the
    // mempool: with the loop on, the second would have found it.
    let sync = &running.state.sync;
    let need = sync.ticks().0 + 2;
    eventually("two more scheduler ticks", || sync.ticks().1 >= need).await;
    let b = balance(&mut c, "bob").await;
    assert_eq!((b.total_spendable, b.total_pending), (0, 0), "{b:?}");

    // No key: every key's notes are counted (bob's payment and main's
    // change).
    let r = c
        .scan_mempool(gyges_proto::v1::ScanMempoolRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!((r.transactions_scanned, r.notes_found), (1, 2), "{r:?}");
    let b = balance(&mut c, "bob").await;
    assert_eq!((b.total_spendable, b.total_pending), (0, AMOUNT), "{b:?}");
}

// ---------------------------------------------------------------------------
// ZIP 320
// ---------------------------------------------------------------------------
