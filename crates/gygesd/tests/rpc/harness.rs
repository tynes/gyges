//! Shared in-process daemon harness and helpers for the RPC integration tests.

#![allow(dead_code, unused_imports)]

pub use std::os::unix::fs::MetadataExt as _;
pub use std::path::PathBuf;
pub use std::sync::Arc;
pub use std::time::Duration;

pub use gyges_chain::testing::{FakeLightwalletd, FakeNode, regtest_params};
pub use gyges_core::testing::FixedChain;
pub use gyges_core::{Home, Network, perms};
pub use gyges_proto::uds;
pub use gyges_proto::v1::gyges_client::GygesClient;
pub use gyges_proto::v1::{
    AbortSigningSessionRequest, BroadcastPcztRequest, CreatePcztRequest, ErrorReason,
    ExportSeedRequest, ExportUfvkRequest, GetBalanceRequest, GetBalanceResponse, GetInfoRequest,
    GetSyncStatusRequest, GygesError, ImportKeystoneRequest, InitKeyRequest, InitKeyResponse,
    KeySummary, ListKeysRequest, ListSigningSessionsRequest, LockKeyRequest, Proposal,
    ProvePcztRequest, RestoreKeyRequest, RunSyncRequest, SendEvent, SendTransactionRequest,
    SessionStatus, ShieldFundsRequest, ShutdownRequest, SignatureKind, SigningMode,
    StreamLogsRequest, SyncProgress, SyncState, SyncTarget, UnlockKeyRequest, UnlockScope,
    WaitSyncRequest, send_event,
};
pub use gygesd::{Daemon, DaemonState, LogHub, Options};
pub use tokio_stream::StreamExt as _;
pub use tonic::transport::Channel;
pub use transparent::address::TransparentAddress;
pub use zcash_client_backend::data_api::WalletRead as _;
pub use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;
pub use zcash_protocol::consensus::BlockHeight;

pub struct Running {
    home: Option<tempfile::TempDir>,
    pub socket: PathBuf,
    pub pid: PathBuf,
    pub state: Arc<DaemonState>,
    task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Running {
    pub fn home_path(&self) -> &std::path::Path {
        self.home.as_ref().expect("home still owned").path()
    }

    pub fn take_task(&mut self) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        self.task.take().expect("daemon task still owned")
    }

    pub fn into_parts(
        mut self,
    ) -> (
        tempfile::TempDir,
        Arc<DaemonState>,
        tokio::task::JoinHandle<anyhow::Result<()>>,
    ) {
        (
            self.home.take().expect("home still owned"),
            self.state.clone(),
            self.task.take().expect("daemon task still owned"),
        )
    }

    pub async fn shutdown(
        &mut self,
        c: &mut GygesClient<Channel>,
        graceful: bool,
        within: Duration,
    ) {
        let task = self.take_task();
        shutdown(c, task, graceful, within).await;
    }

    pub fn into_home(mut self) -> tempfile::TempDir {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        self.home.take().expect("home still owned")
    }
}

/// Find and parse mined transaction `txid` (display hex) in `FakeNode`,
/// optionally constrained to `at_height`.
pub fn find_mined_tx(
    node: &FakeNode,
    txid: &str,
    at_height: Option<u32>,
) -> (u32, zcash_primitives::transaction::Transaction) {
    let want = gyges_chain::parse_display_hash(txid).unwrap();
    let range = match at_height {
        Some(h) => h..=h,
        None => 1..=node.tip().0,
    };
    for height in range {
        let block = node
            .block(height)
            .unwrap_or_else(|| panic!("block {height} exists"));
        if let Some(i) = block.txids.iter().position(|t| *t == want) {
            let branch = zcash_protocol::consensus::BranchId::for_height(
                &regtest_params(),
                BlockHeight::from_u32(height),
            );
            let tx = zcash_primitives::transaction::Transaction::read(&block.tx_raw[i][..], branch)
                .or_else(|_| {
                    zcash_primitives::transaction::Transaction::read(
                        &block.tx_raw[i][..],
                        zcash_protocol::consensus::BranchId::Nu7,
                    )
                })
                .unwrap();
            return (height, tx);
        }
    }
    panic!("{txid} is not mined");
}

/// A low scrypt work factor keeps `InitKey` / `RestoreKey` fast here
/// (production uses the default of 20); a one-second poll keeps the sync
/// tests short.
pub const TEST_CONFIG: &str =
    "[vault]\nscrypt_work_factor = 10\n[zakura_rpc]\npoll_interval_secs = 1\n";

/// [`TEST_CONFIG`] plus `min_confirmations = 1`, so a payment is spendable
/// once it is mined (the fake-node send tests mine one block at a time).
pub const ONE_CONF_CONFIG: &str = "[vault]\nscrypt_work_factor = 10\n[zakura_rpc]\npoll_interval_secs = 1\n\
     [policy]\nmin_confirmations = 1\n";

pub fn fresh_home() -> (tempfile::TempDir, Home) {
    fresh_home_with(TEST_CONFIG)
}

pub fn fresh_home_with(config: &str) -> (tempfile::TempDir, Home) {
    let dir = tempfile::tempdir().unwrap();
    perms::set_mode(dir.path(), 0o700).unwrap();
    let home = Home::new(dir.path());
    let net = home.network_dir(Network::Regtest);
    std::fs::create_dir_all(&net).unwrap();
    perms::set_mode(&net, 0o700).unwrap();
    perms::create_private_file(&home.config_path(Network::Regtest)).unwrap();
    std::fs::write(home.config_path(Network::Regtest), config).unwrap();
    (dir, home)
}

/// 23×abandon + art: the all-zero-entropy BIP 39 vector.
pub fn known_mnemonic() -> String {
    "abandon ".repeat(23) + "art"
}

/// The BIP 39 seed of [`known_mnemonic`].
pub fn known_seed() -> secrecy::SecretVec<u8> {
    let entropy = gyges_core::vault::entropy_from_phrase(&known_mnemonic()).unwrap();
    gyges_core::vault::seed_from_entropy(&entropy)
}

/// One log hub for the whole test binary, fed by the production capture
/// layer (`info` and every audit event, like a default daemon); every daemon
/// started here shares it, so tests filter by their own key ids.
/// `RUST_LOG=debug cargo test -- --nocapture` shows the daemon's tracing.
pub fn test_hub() -> Arc<LogHub> {
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::filter::FilterExt as _;
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    static HUB: std::sync::OnceLock<Arc<LogHub>> = std::sync::OnceLock::new();
    HUB.get_or_init(|| {
        let hub = Arc::new(LogHub::default());
        let _ = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_test_writer()
                    .with_filter(tracing_subscriber::EnvFilter::from_default_env()),
            )
            .with(
                hub.layer().with_filter(
                    tracing_subscriber::filter::filter_fn(|m| m.target() == gygesd::AUDIT_TARGET)
                        .or(tracing_subscriber::filter::LevelFilter::INFO),
                ),
            )
            .try_init();
        hub
    })
    .clone()
}

pub async fn start(configure: impl FnOnce(&mut Options)) -> Running {
    start_with(TEST_CONFIG, configure).await
}

pub async fn start_with(config: &str, configure: impl FnOnce(&mut Options)) -> Running {
    let (dir, _) = fresh_home_with(config);
    start_in(dir, configure).await
}

/// Start a daemon on an existing home: a restart, once the previous
/// daemon's task has returned.
pub async fn start_in(dir: tempfile::TempDir, configure: impl FnOnce(&mut Options)) -> Running {
    let home = Home::new(dir.path());
    let mut opts = Options::new(home.clone(), Network::Regtest);
    opts.log_hub = Some(test_hub());
    configure(&mut opts);
    let daemon = Daemon::prepare(opts).expect("prepare");
    let socket = daemon.socket_path();
    let pid = home.pid_path(Network::Regtest);
    let state = daemon.state.clone();
    let task = tokio::spawn(daemon.serve(std::future::pending()));
    for _ in 0..400 {
        if uds::probe(&socket).await.is_ok() {
            return Running {
                home: Some(dir),
                socket,
                pid,
                state,
                task: Some(task),
            };
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("daemon did not open {}", socket.display());
}

pub async fn client(socket: &PathBuf) -> GygesClient<Channel> {
    GygesClient::new(uds::connect(socket).await.expect("connect"))
}

/// A fake node with `blocks` blocks mined.
pub async fn mined_node(blocks: u32) -> FakeNode {
    let node = FakeNode::start(regtest_params()).await;
    node.mine(blocks);
    node
}

/// A daemon on `node` under `config`, and a client of it.
pub async fn start_on(node: &FakeNode, config: &str) -> (Running, GygesClient<Channel>) {
    let url = node.url().to_string();
    let running = start_with(config, |o| o.zakura_rpc = Some(url)).await;
    let c = client(&running.socket).await;
    (running, c)
}

/// [`start_on`] with `lwd` as the fallback endpoint, reached directly.
pub async fn start_with_fallback(
    node: &FakeNode,
    lwd: &FakeLightwalletd,
    config: &str,
) -> (Running, GygesClient<Channel>) {
    let (url, lwd_url) = (node.url().to_string(), lwd.url().to_string());
    let running = start_with(config, |o| {
        o.zakura_rpc = Some(url);
        o.fallback_lwd = Some(lwd_url);
        o.no_tor = true;
    })
    .await;
    let c = client(&running.socket).await;
    (running, c)
}

/// The typed reason of a refusal.
pub fn reason(err: &tonic::Status) -> ErrorReason {
    GygesError::from_status(err).expect("typed error").reason()
}

/// `InitKey` of `key_id` under the passphrase "pw".
pub async fn init_key(c: &mut GygesClient<Channel>, key_id: &str) -> InitKeyResponse {
    c.init_key(InitKeyRequest {
        key_id: key_id.into(),
        passphrase: "pw".into(),
        ..Default::default()
    })
    .await
    .unwrap_or_else(|e| panic!("init_key {key_id}: {e:?}"))
    .into_inner()
}

/// A daemon-scoped `UnlockKey` of `key_id` with the passphrase "pw".
pub async fn unlock_daemon(c: &mut GygesClient<Channel>, key_id: &str) {
    c.unlock_key(UnlockKeyRequest {
        key_id: key_id.into(),
        passphrase: "pw".into(),
        scope: UnlockScope::Daemon as i32,
        ..Default::default()
    })
    .await
    .unwrap_or_else(|e| panic!("unlock_key {key_id}: {e:?}"));
}

/// The transparent receivers of `key_id`'s account, in the wallet's order.
pub fn transparent_receivers(state: &DaemonState, key_id: &str) -> Vec<TransparentAddress> {
    let key = state.registry.resolve(key_id).unwrap();
    let w = key.wallet().unwrap();
    let account = w.get_account_ids().unwrap()[0];
    w.get_transparent_receivers(account, false, false)
        .unwrap()
        .into_keys()
        .collect()
}

/// The first of `key_id`'s transparent receivers.
pub fn transparent_receiver(state: &DaemonState, key_id: &str) -> TransparentAddress {
    transparent_receivers(state, key_id)
        .into_iter()
        .next()
        .expect("a transparent receiver")
}

/// `z` zatoshis, as a request's amount.
pub fn zats(z: i64) -> Option<gyges_proto::v1::Amount> {
    Some(gyges_proto::v1::Amount {
        value: Some(gyges_proto::v1::amount::Value::Zatoshis(z)),
    })
}

/// `max`, as a request's amount.
pub fn max_amount() -> Option<gyges_proto::v1::Amount> {
    Some(gyges_proto::v1::Amount {
        value: Some(gyges_proto::v1::amount::Value::Max(true)),
    })
}

/// A `SendTransaction` of `z` zatoshis from `key_id` to `to`.
pub fn send_req(key_id: &str, to: &str, z: i64) -> SendTransactionRequest {
    SendTransactionRequest {
        key_id: key_id.into(),
        to: to.into(),
        amount: zats(z),
        ..Default::default()
    }
}

/// A `CreatePczt` of `z` zatoshis from `key_id` to `to`.
pub fn create_req(key_id: &str, to: &str, z: i64) -> CreatePcztRequest {
    CreatePcztRequest {
        key_id: key_id.into(),
        to: to.into(),
        amount: zats(z),
        ..Default::default()
    }
}

/// `ProvePczt` of `pczt` (no key needed): the proven bytes.
pub async fn prove(c: &mut GygesClient<Channel>, pczt: Vec<u8>) -> Result<Vec<u8>, tonic::Status> {
    c.prove_pczt(ProvePcztRequest {
        pczt,
        ..Default::default()
    })
    .await
    .map(|r| r.into_inner().pczt)
}

/// `BroadcastPczt` of `pczt` to the node: the txid.
pub async fn broadcast(
    c: &mut GygesClient<Channel>,
    pczt: Vec<u8>,
) -> Result<String, tonic::Status> {
    c.broadcast_pczt(BroadcastPcztRequest {
        pczt,
        ..Default::default()
    })
    .await
    .map(|r| r.into_inner().txid)
}

/// A `ShieldFunds` of everything `key_id` holds transparently.
pub fn shield_req(key_id: &str) -> ShieldFundsRequest {
    ShieldFundsRequest {
        key_id: key_id.into(),
        ..Default::default()
    }
}

/// Every key, as `ListKeys` returns them.
pub async fn list_keys(c: &mut GygesClient<Channel>) -> Vec<KeySummary> {
    c.list_keys(ListKeysRequest {})
        .await
        .unwrap()
        .into_inner()
        .keys
}

/// `LockKey` of `key_id` alone.
pub async fn lock(c: &mut GygesClient<Channel>, key_id: &str) {
    c.lock_key(LockKeyRequest {
        key_id: key_id.into(),
        all: false,
    })
    .await
    .unwrap();
}

/// A fixed chain backend at `tip`, retaining blocks from `retained_from`.
pub fn fixed(tip: u32, retained_from: u32) -> Arc<FixedChain> {
    Arc::new(FixedChain {
        tip,
        retained_from,
        estimated: None,
    })
}

/// `Shutdown`, then the daemon's task ends cleanly within `within`.
pub async fn shutdown(
    c: &mut GygesClient<Channel>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
    graceful: bool,
    within: Duration,
) {
    c.shutdown(ShutdownRequest { graceful }).await.unwrap();
    tokio::time::timeout(within, task)
        .await
        .expect("shutdown in time")
        .unwrap()
        .unwrap();
}

/// A regtest P2PKH address of no key here (pubkey hash `0x42…`): the
/// transparent recipient of the send tests.
pub fn t_recipient() -> String {
    zcash_keys::address::Address::Transparent(TransparentAddress::PublicKeyHash([0x42; 20]))
        .encode(&Network::Regtest.consensus_params())
}

/// A `RestoreKey` of [`known_mnemonic`] as `key_id` under "pw", born at
/// `birthday_height` (0: the default).
pub fn restore_req(key_id: &str, birthday_height: u32) -> RestoreKeyRequest {
    RestoreKeyRequest {
        key_id: key_id.into(),
        mnemonic: known_mnemonic(),
        passphrase: "pw".into(),
        birthday_height,
        ..Default::default()
    }
}

/// `key_id`'s balance at zero confirmations.
pub async fn balance(c: &mut GygesClient<Channel>, key_id: &str) -> GetBalanceResponse {
    c.get_balance(GetBalanceRequest {
        key_id: key_id.into(),
        min_confirmations: 0,
    })
    .await
    .unwrap()
    .into_inner()
}

/// A loopback URL nobody listens on, so "no node" tests do not depend on
/// whether the developer runs a zakurad on the default port.
pub fn closed_port_url() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    drop(l);
    url
}

/// The spending key a Keystone paired with [`keystone_export`] holds for
/// `account`.
pub fn keystone_usk(account: u32) -> zcash_keys::keys::UnifiedSpendingKey {
    use secrecy::ExposeSecret as _;
    zcash_keys::keys::UnifiedSpendingKey::from_seed(
        &Network::Regtest.consensus_params(),
        known_seed().expose_secret(),
        zip32::AccountId::try_from(account).unwrap(),
    )
    .unwrap()
}

/// Read a send stream up to its `SignatureRequired`.
pub async fn until_signature_required(
    s: &mut tonic::Streaming<SendEvent>,
) -> gyges_proto::v1::SignatureRequired {
    while let Some(ev) = s.next().await {
        if let Some(send_event::Event::SignatureRequired(r)) = ev.unwrap().event {
            return r;
        }
    }
    panic!("the stream ended without SignatureRequired");
}

/// Drain a `WaitSync` / `RunSync` stream; returns the final element.
pub async fn drain(
    stream: Result<tonic::Response<tonic::Streaming<SyncProgress>>, tonic::Status>,
) -> Result<SyncProgress, tonic::Status> {
    let mut stream = stream?.into_inner();
    let mut last = None;
    while let Some(item) = tokio::time::timeout(Duration::from_secs(30), stream.next())
        .await
        .expect("stream element within 30s")
    {
        let p = item?;
        let done = p.done;
        last = Some(p);
        if done {
            break;
        }
    }
    Ok(last.expect("at least one element"))
}

pub async fn wait_spendable(
    c: &mut GygesClient<Channel>,
    key_id: &str,
) -> gyges_proto::v1::KeySyncStatus {
    let p = drain(
        c.wait_sync(WaitSyncRequest {
            key_id: key_id.into(),
            until: SyncTarget::Spendable as i32,
            ..Default::default()
        })
        .await,
    )
    .await
    .expect("wait_sync");
    assert!(p.done);
    p.status.expect("status")
}

/// Run `f` every `every` until it returns `Ok`, for at most `timeout`. An
/// `Err` carries what was seen instead, for the panic message.
pub async fn poll_until<T, D: std::fmt::Debug>(
    what: &str,
    timeout: Duration,
    every: Duration,
    mut f: impl AsyncFnMut() -> Result<T, D>,
) -> T {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let seen = match f().await {
            Ok(v) => return v,
            Err(seen) => seen,
        };
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}; last seen {seen:?}"
        );
        tokio::time::sleep(every).await;
    }
}

/// Wait until `f` holds, polling every 20 ms for at most 30 s.
pub async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    poll_until(
        what,
        Duration::from_secs(30),
        Duration::from_millis(20),
        async || if f() { Ok(()) } else { Err(()) },
    )
    .await;
}

/// Small batches, so a 300-block chain is thirty of them.
pub fn small_batch_config() -> String {
    format!("{ONE_CONF_CONFIG}[cache]\nscan_batch = 10\nfetch_batch = 10\n")
}

/// A one-second ZIP 320 rebroadcast, so the queue's passes come quickly.
pub fn tex_config() -> String {
    format!("{ONE_CONF_CONFIG}[tex]\nrebroadcast_interval = \"1s\"\n")
}

/// Every event of a send stream, or the status that ended it.
pub async fn collect_events(
    stream: Result<tonic::Response<tonic::Streaming<SendEvent>>, tonic::Status>,
) -> Result<Vec<SendEvent>, tonic::Status> {
    let mut s = stream?.into_inner();
    let mut out = Vec::new();
    while let Some(item) = s.next().await {
        out.push(item?);
    }
    Ok(out)
}

pub fn event_names(events: &[SendEvent]) -> Vec<&'static str> {
    events
        .iter()
        .map(|e| match e.event {
            Some(send_event::Event::Proposed(_)) => "proposed",
            Some(send_event::Event::Proving(_)) => "proving",
            Some(send_event::Event::SignatureRequired(_)) => "signature_required",
            Some(send_event::Event::Signed(_)) => "signed",
            Some(send_event::Event::Broadcast(_)) => "broadcast",
            Some(send_event::Event::TexQueued(_)) => "tex_queued",
            Some(send_event::Event::Mined(_)) => "mined",
            None => "none",
        })
        .collect()
}

pub fn proposal_of(events: &[SendEvent]) -> Proposal {
    match &events[0].event {
        Some(send_event::Event::Proposed(p)) => p.clone(),
        other => panic!("expected Proposed first, got {other:?}"),
    }
}

pub fn broadcast_txid(events: &[SendEvent]) -> String {
    events
        .iter()
        .find_map(|e| match &e.event {
            Some(send_event::Event::Broadcast(b)) => Some(b.txid.clone()),
            _ => None,
        })
        .expect("a Broadcast event")
}

pub fn mined_height(events: &[SendEvent]) -> u32 {
    events
        .iter()
        .find_map(|e| match &e.event {
            Some(send_event::Event::Mined(m)) => Some(m.height),
            _ => None,
        })
        .expect("a Mined event")
}

/// Answer a passphrase `SignatureRequired` with `passphrase` through
/// `UnlockKey { session_id }` (the inline unlock flow of docs/interface.md API §6.2).
pub async fn answer_session(
    c: &mut GygesClient<Channel>,
    r: &gyges_proto::v1::SignatureRequired,
    passphrase: &str,
) -> Result<(), tonic::Status> {
    assert_eq!(r.kind(), SignatureKind::Passphrase);
    assert_eq!(r.session_id.len(), 32);
    assert!(r.summary.is_some());
    c.unlock_key(UnlockKeyRequest {
        key_id: r.key_id.clone(),
        passphrase: passphrase.into(),
        session_id: r.session_id.clone(),
        ..Default::default()
    })
    .await?;
    Ok(())
}

/// Drive a send stream to completion on `c`, answering `SignatureRequired`
/// with `passphrase` and showing every event to `on_event` as it arrives.
/// Returns every event; each must come within 60 s.
pub async fn send_with_session(
    c: &mut GygesClient<Channel>,
    req: SendTransactionRequest,
    passphrase: &str,
    mut on_event: impl FnMut(&SendEvent),
) -> Result<Vec<SendEvent>, tonic::Status> {
    let mut s = c.send_transaction(req).await?.into_inner();
    let mut out = Vec::new();
    while let Some(item) = tokio::time::timeout(Duration::from_secs(60), s.next())
        .await
        .expect("a send event within 60 s")
    {
        let ev = item?;
        if let Some(send_event::Event::SignatureRequired(r)) = &ev.event {
            answer_session(c, r, passphrase).await?;
        }
        on_event(&ev);
        out.push(ev);
    }
    Ok(out)
}

/// Pay `z` zatoshis to `key_id`'s first transparent receiver in a new
/// block, mine one more and wait until the key is spendable. Returns the
/// paying block.
pub async fn fund(
    node: &FakeNode,
    state: &DaemonState,
    c: &mut GygesClient<Channel>,
    key_id: &str,
    z: u64,
) -> gyges_chain::testing::BuiltBlock {
    let paid = node.mine_with_payments(&[(transparent_receiver(state, key_id), z)]);
    node.mine(1);
    wait_spendable(c, key_id).await;
    paid
}

/// [`fund`], then shield it all under a daemon-scoped unlock, which stays.
/// The shield is left in the mempool; returns its events.
pub async fn fund_and_shield(
    node: &FakeNode,
    state: &DaemonState,
    c: &mut GygesClient<Channel>,
    key_id: &str,
    z: u64,
) -> Vec<SendEvent> {
    fund(node, state, c, key_id, z).await;
    unlock_daemon(c, key_id).await;
    let events = collect_events(c.shield_funds(shield_req(key_id)).await)
        .await
        .unwrap();
    assert_eq!(
        event_names(&events).last(),
        Some(&"broadcast"),
        "{events:?}"
    );
    events
}

pub fn balance_of(resp: &GetBalanceResponse, pool: gyges_proto::v1::Pool) -> (i64, i64) {
    resp.pools
        .iter()
        .find(|p| p.pool() == pool)
        .map(|p| (p.spendable, p.pending))
        .unwrap_or((0, 0))
}

/// The key's current unified address, as `gyges address current` prints it.
pub async fn current_address(c: &mut GygesClient<Channel>, key_id: &str) -> String {
    c.get_current_address(gyges_proto::v1::GetCurrentAddressRequest {
        key_id: key_id.into(),
        ..Default::default()
    })
    .await
    .unwrap()
    .into_inner()
    .address
}

/// A daemon with `main` holding 1 ZEC (less the shielding fee) in Ironwood
/// and `bob` empty, both spendable, `main` still unlocked.
pub async fn sender_and_recipient(config: &str) -> (FakeNode, Running, GygesClient<Channel>) {
    let node = mined_node(10).await;
    let (running, mut c) = start_on(&node, config).await;
    init_key(&mut c, "main").await;
    init_key(&mut c, "bob").await;
    wait_spendable(&mut c, "main").await;
    fund_and_shield(&node, &running.state, &mut c, "main", 100_000_000).await;
    node.mine(2);
    wait_spendable(&mut c, "main").await;
    wait_spendable(&mut c, "bob").await;
    (node, running, c)
}

/// `main` pays `bob` `amount` and the transaction stays in the mempool.
pub async fn pay_bob_unmined(node: &FakeNode, c: &mut GygesClient<Channel>, amount: i64) -> String {
    let to = current_address(c, "bob").await;
    let events = collect_events(c.send_transaction(send_req("main", &to, amount)).await)
        .await
        .unwrap();
    let txid = broadcast_txid(&events);
    assert_eq!(
        node.mempool(),
        vec![gyges_chain::parse_display_hash(&txid).unwrap()]
    );
    txid
}

/// Wait until the fake node's mempool holds `txid`.
pub async fn wait_in_mempool(node: &FakeNode, txid: &str) {
    let want = gyges_chain::parse_display_hash(txid).unwrap();
    let what = format!("{txid} to reach the mempool");
    poll_until(
        &what,
        Duration::from_secs(30),
        Duration::from_millis(100),
        async || {
            let pool = node.mempool();
            if pool.contains(&want) {
                Ok(())
            } else {
                Err(pool)
            }
        },
    )
    .await;
}

/// Postcard's unsigned varint (LEB128: seven bits per byte, low bits
/// first, high bit set on every byte but the last).
pub fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// Drive `SignPczt` to its signed bytes, answering `SignatureRequired`
/// with `passphrase` through `UnlockKey { session_id }`.
pub async fn sign_pczt_with_session(
    c: &mut GygesClient<Channel>,
    pczt: Vec<u8>,
    passphrase: &str,
) -> Result<(Vec<u8>, usize), tonic::Status> {
    use gyges_proto::v1::{SignPcztRequest, sign_pczt_event};
    let mut s = c
        .sign_pczt(SignPcztRequest {
            pczt,
            session_token: Vec::new(),
            key_id: String::new(),
        })
        .await?
        .into_inner();
    let mut prompts = 0;
    let mut signed = None;
    while let Some(item) = s.next().await {
        match item?.event {
            Some(sign_pczt_event::Event::SignatureRequired(r)) => {
                prompts += 1;
                answer_session(c, &r, passphrase).await?;
            }
            Some(sign_pczt_event::Event::Signed(bytes)) => signed = Some(bytes),
            None => {}
        }
    }
    Ok((signed.expect("a Signed event"), prompts))
}

/// Poll `GetSyncStatus` until `done` holds for the key's row.
pub async fn wait_status(
    c: &mut GygesClient<Channel>,
    key_id: &str,
    what: &str,
    done: impl Fn(&gyges_proto::v1::KeySyncStatus) -> bool,
) -> gyges_proto::v1::KeySyncStatus {
    let every = Duration::from_millis(50);
    poll_until(what, Duration::from_secs(60), every, async || {
        let req = GetSyncStatusRequest {
            key_id: key_id.into(),
        };
        let k = c.get_sync_status(req).await.unwrap().into_inner().keys[0].clone();
        if done(&k) { Ok(k) } else { Err(k) }
    })
    .await
}

/// Every regular file under `dir`, recursively.
pub fn files_under(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else if path.is_file() {
            out.push(path);
        }
    }
    out
}
