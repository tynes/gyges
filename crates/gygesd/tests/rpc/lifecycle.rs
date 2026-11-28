//! RPC integration tests: lifecycle.

use crate::harness::*;

/// `Shutdown` with open-ended streams open (`StreamLogs --follow`,
/// `WatchEvents`, a send waiting for its passphrase): they end, and the
/// daemon stops at once rather than
/// waiting for them forever (F4 of the 2026-11-05 testnet stress run:
/// `daemon stop` hung with a `daemon logs --follow` open, and nothing after
/// the server ran, no key zeroize and no WAL checkpoint).
#[tokio::test]
async fn shutdown_ends_open_streams() {
    use gyges_proto::v1::WatchEventsRequest;
    let (_node, mut running, mut c) = sender_and_recipient(ONE_CONF_CONFIG).await;
    let mut logs = c
        .clone()
        .stream_logs(StreamLogsRequest {
            follow: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let mut events = c
        .clone()
        .watch_events(WatchEventsRequest::default())
        .await
        .unwrap()
        .into_inner();
    // The opening snapshot arrives; the stream then stays open.
    events.message().await.unwrap().unwrap();
    // A send waiting for its passphrase is open-ended too.
    lock(&mut c, "main").await;
    let mut send = c
        .clone()
        .send_transaction(send_req("main", &t_recipient(), 1_000))
        .await
        .unwrap()
        .into_inner();
    until_signature_required(&mut send).await;

    // Well inside the 10 s grace period: the streams end on `stopping`.
    running.shutdown(&mut c, true, Duration::from_secs(5)).await;
    // Every stream has ended (cleanly or with the connection).
    while let Ok(Some(_)) = logs.message().await {}
    while let Ok(Some(_)) = events.message().await {}
    while let Ok(Some(_)) = send.message().await {}
}

/// `daemon.socket_path` (`--socket`) puts the socket outside the 0700
/// network directory, which the hardened deployment needs: a group member
/// cannot search a 0700 directory. Its directory must be the daemon's and
/// grant at most group search; the socket file goes when the daemon stops.
#[tokio::test]
async fn socket_path_outside_the_home_needs_a_closed_directory() {
    // Under $TMPDIR, not tempdir()'s long path, to stay inside SUN_LEN.
    let run = tempfile::Builder::new()
        .prefix("gy")
        .tempdir_in("/tmp")
        .unwrap();
    let sock_dir = run.path().join("regtest");
    std::fs::create_dir(&sock_dir).unwrap();
    perms::set_mode(&sock_dir, 0o755).unwrap();
    let sock = sock_dir.join("gygesd.sock");

    let (dir, home) = fresh_home_with(TEST_CONFIG);
    let mut opts = Options::new(home.clone(), Network::Regtest);
    opts.zakura_rpc = Some(closed_port_url());
    opts.socket = Some(sock.display().to_string());
    let err = format!("{:#}", Daemon::prepare(opts.clone()).unwrap_err());
    assert!(
        err.contains("unsafe socket directory") && err.contains("chmod 750"),
        "{err}"
    );

    perms::set_mode(&sock_dir, 0o750).unwrap();
    let url = closed_port_url();
    let mut running = start_in(dir, |o| {
        o.zakura_rpc = Some(url);
        o.socket = Some(sock.display().to_string());
    })
    .await;
    assert_eq!(running.socket, sock);
    assert!(!home.socket_path(Network::Regtest).exists());
    let mode = std::fs::metadata(&sock).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket mode {mode:o}");
    let mut c = client(&sock).await;
    c.get_info(GetInfoRequest {}).await.unwrap();
    c.shutdown(ShutdownRequest { graceful: true })
        .await
        .unwrap();
    running.take_task().await.unwrap().unwrap();
    assert!(!sock.exists());

    // A relative path is a configuration error.
    let (_dir, home) = fresh_home_with(TEST_CONFIG);
    let mut opts = Options::new(home, Network::Regtest);
    opts.socket = Some("run/gygesd.sock".into());
    let err = format!("{:#}", Daemon::prepare(opts).unwrap_err());
    assert!(
        err.contains("socket_path must be an absolute path"),
        "{err}"
    );
}

#[tokio::test]
async fn get_info_over_uds_and_socket_is_owner_only() {
    let running = start(|_| {}).await;
    let mode = std::fs::metadata(&running.socket).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket mode {mode:o}");
    assert_eq!(
        std::fs::read_to_string(&running.pid).unwrap().trim(),
        std::process::id().to_string()
    );

    let mut c = client(&running.socket).await;
    let info = c.get_info(GetInfoRequest {}).await.unwrap().into_inner();
    assert_eq!(info.network, gyges_proto::v1::Network::Regtest as i32);
    let api = info.api_version.unwrap();
    assert_eq!(
        (api.major, api.minor),
        (gyges_proto::API_MAJOR, gyges_proto::API_MINOR)
    );
    assert!(!info.airgapped);
    assert_eq!(info.started_at, running.state.started_at);

    // Unimplemented RPCs answer UNIMPLEMENTED without a GygesError detail.
    let err = c
        .delete_key(gyges_proto::v1::DeleteKeyRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unimplemented);
    assert!(GygesError::from_status(&err).is_none());
}

#[tokio::test]
async fn airgapped_daemon_refuses_networked_rpcs_with_typed_error() {
    let mut running = start(|o| o.airgapped = true).await;
    let mut c = client(&running.socket).await;
    let info = c.get_info(GetInfoRequest {}).await.unwrap().into_inner();
    assert!(info.airgapped);

    let err = c
        .get_balance(GetBalanceRequest::default())
        .await
        .unwrap_err();
    let detail = GygesError::from_status(&err).expect("typed error");
    assert_eq!(detail.reason(), ErrorReason::Airgapped);
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);

    // Shutdown is on the allow-list and actually stops the server.
    running
        .shutdown(&mut c, true, Duration::from_secs(10))
        .await;
    assert!(!running.socket.exists());
}

#[tokio::test]
async fn shutdown_rpc_removes_socket_and_pid_file() {
    let mut running = start(|_| {}).await;
    let mut c = client(&running.socket).await;
    running
        .shutdown(&mut c, false, Duration::from_secs(10))
        .await;
    assert!(!running.socket.exists(), "socket removed");
    assert!(!running.pid.exists(), "pid file removed");
    assert!(uds::probe(&running.socket).await.is_err());
}

#[tokio::test]
async fn second_daemon_for_the_same_home_is_refused() {
    let running = start(|_| {}).await;
    let home = Home::new(running.home_path());
    let err = Daemon::prepare(Options::new(home, Network::Regtest)).unwrap_err();
    assert!(format!("{err:#}").contains("already running"), "{err:#}");
    // The failed attempt must not have disturbed the running daemon.
    assert!(running.socket.exists());
    assert_eq!(
        std::fs::read_to_string(&running.pid).unwrap().trim(),
        std::process::id().to_string()
    );
}

#[test]
fn wide_permissions_refuse_start_with_a_chmod_hint() {
    let (dir, home) = fresh_home();
    let net = home.network_dir(Network::Regtest);
    std::fs::create_dir_all(net.join("keys")).unwrap();
    perms::set_mode(&net.join("keys"), 0o755).unwrap();
    let err = Daemon::prepare(Options::new(home, Network::Regtest)).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains(&format!("chmod 700 {}", net.join("keys").display())),
        "{msg}"
    );
    drop(dir);
}

#[test]
fn config_for_another_network_refuses_start() {
    let (_dir, home) = fresh_home_with("network = \"mainnet\"\n[vault]\nscrypt_work_factor = 10\n");
    let err = Daemon::prepare(Options::new(home, Network::Regtest)).unwrap_err();
    assert!(
        format!("{err:#}").contains("network = \"mainnet\""),
        "{err:#}"
    );
}

#[test]
fn fallback_without_endpoint_refuses_start() {
    let (_dir, home) = fresh_home_with(
        "network = \"regtest\"\n[fallback_lightwalletd]\nenabled = true\n[vault]\nscrypt_work_factor = 10\n",
    );
    let err = Daemon::prepare(Options::new(home, Network::Regtest)).unwrap_err();
    assert!(format!("{err:#}").contains("grpc_url"), "{err:#}");
}

/// The fallback endpoint backend is built at
/// start from `[fallback_lightwalletd]` and contacts nothing until a backfill
/// needs it (no Tor directory, no connection).
#[tokio::test]
async fn fallback_backend_is_built_from_the_config_and_touches_nothing() {
    let url = closed_port_url();
    let running = start(|o| {
        o.chain = Some(fixed(10, 0));
        o.fallback_lwd = Some(url.clone());
        o.no_tor = true;
    })
    .await;
    let fallback = running
        .state
        .fallback
        .as_ref()
        .expect("fallback configured");
    assert_eq!(fallback.transport(), &gyges_chain::Transport::Direct);
    assert_eq!(fallback.tor_state(), gyges_chain::TorState::Disabled);
    assert!(fallback.endpoint().starts_with(&url));
    assert!(
        !gyges_chain::ChainBackend::status(fallback.as_ref()).connected,
        "nothing contacted at start"
    );
    let info = client(&running.socket)
        .await
        .get_info(GetInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    let fb = info.fallback.unwrap();
    assert!(fb.enabled && !fb.use_tor);
    assert_eq!(fb.grpc_url, url);

    // Over Tor (the default): the arti state goes under tor_cache/, which
    // is created only when Tor is first bootstrapped.
    let running = start(|o| {
        o.chain = Some(fixed(10, 0));
        o.fallback_lwd = Some("http://abcdefghijklmnop.onion:9067".into());
    })
    .await;
    let fallback = running
        .state
        .fallback
        .as_ref()
        .expect("fallback configured");
    let tor_dir = running.home_path().join("regtest").join("tor_cache");
    assert_eq!(
        fallback.transport(),
        &gyges_chain::Transport::Tor {
            tor_dir: tor_dir.clone()
        }
    );
    assert!(fallback.is_onion());
    assert_eq!(fallback.tor_state(), gyges_chain::TorState::NotStarted);
    assert!(!tor_dir.exists());

    // Air-gapped: no fallback whatever the config says.
    let running = start(|o| {
        o.airgapped = true;
        o.fallback_lwd = Some("http://127.0.0.1:1".into());
    })
    .await;
    assert!(running.state.fallback.is_none());
}

#[test]
fn a_broken_key_directory_refuses_start() {
    let (_dir, home) = fresh_home();
    let key = home.key_dir(Network::Regtest, "main");
    std::fs::create_dir_all(&key).unwrap();
    perms::set_mode(&home.keys_dir(Network::Regtest), 0o700).unwrap();
    perms::set_mode(&key, 0o700).unwrap();
    perms::create_private_file(&key.join("profile.json")).unwrap();
    std::fs::write(key.join("profile.json"), "{\"schema_version\": 99}").unwrap();
    let err = Daemon::prepare(Options::new(home, Network::Regtest)).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("key \"main\""), "{msg}");
    assert!(msg.contains("profile.json"), "{msg}");
}

/// `StreamLogs` (docs/interface.md API §4.5): the audit tail replays the events of an
/// unlock with key id, event and scope only; a follower sees the lock that
/// comes next; the main tail carries no passphrase. Air-gapped, so the key
/// is `signer-only` and nothing else writes to the logs meanwhile.
#[tokio::test]
async fn stream_logs_replays_the_audit_trail_and_follows() {
    let running = start(|o| o.airgapped = true).await;
    let mut c = client(&running.socket).await;
    let key_id = format!("logs-{}", std::process::id());
    let passphrase = "correct-horse-battery-staple-7731";
    c.init_key(InitKeyRequest {
        key_id: key_id.clone(),
        passphrase: passphrase.into(),
        ..Default::default()
    })
    .await
    .unwrap();
    c.unlock_key(UnlockKeyRequest {
        key_id: key_id.clone(),
        passphrase: passphrase.into(),
        scope: UnlockScope::Daemon as i32,
        ttl_secs: 60,
        ..Default::default()
    })
    .await
    .unwrap();

    // Replay of the audit log: exactly one `unlock` for this key, with the
    // documented fields and nothing else.
    let mut s = c
        .stream_logs(StreamLogsRequest {
            lines: 1000,
            audit: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let mut mine = Vec::new();
    while let Some(e) = s.message().await.unwrap() {
        assert_eq!(e.target, gygesd::AUDIT_TARGET);
        assert_eq!(e.level(), gyges_proto::v1::LogLevel::Info);
        if e.fields.get("key_id") == Some(&key_id) {
            mine.push(e);
        }
    }
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert_eq!(mine[0].fields["event"], "unlock");
    assert!(mine[0].fields["scope"].contains("Daemon"), "{:?}", mine[0]);
    let mut keys: Vec<&str> = mine[0].fields.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["event", "key_id", "scope"]);
    assert!(mine[0].timestamp_unix_ms >= running.state.started_at * 1000);

    // A follower started now sees the lock, and only new entries.
    let mut follow = c
        .stream_logs(StreamLogsRequest {
            lines: 0,
            follow: true,
            audit: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    lock(&mut c, &key_id).await;
    let locked = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let e = follow.message().await.unwrap().expect("stream open");
            if e.fields.get("key_id") == Some(&key_id) {
                return e;
            }
        }
    })
    .await
    .expect("lock event followed");
    assert_eq!(locked.fields["event"], "lock");
    drop(follow);

    // The main log has the daemon's lines for this key and no secret.
    let mut s = c
        .stream_logs(StreamLogsRequest {
            lines: 1000,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let mut main = Vec::new();
    while let Some(e) = s.message().await.unwrap() {
        let text = format!("{e:?}");
        assert!(!text.contains(passphrase), "{text}");
        if e.fields.get("key_id") == Some(&key_id) {
            main.push(e.message);
        }
    }
    assert!(
        main.iter().any(|m| m == "key created") && main.iter().any(|m| m == "key locked"),
        "{main:?}"
    );
}
