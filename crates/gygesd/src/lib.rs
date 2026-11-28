//! `gygesd` – the Gyges wallet daemon (docs/architecture.md Components §3.6).
//!
//! The binary in `main.rs` is a thin wrapper: it parses flags, daemonises,
//! installs logging and signal handlers, and calls [`Daemon::prepare`] then
//! [`Daemon::serve`]. Everything else lives here so that integration tests
//! can run a daemon in-process against a temporary `GYGES_HOME`.
//!
//! Startup order (each step refuses to continue on failure, naming the fix):
//!
//! 1. create `$GYGES_HOME/<network>/` (0700) and sweep its permissions
//!    (docs/architecture.md Data model §1, Q-S7);
//! 2. load `config.toml`, apply the command-line overrides, validate;
//! 3. take the advisory lock on `gygesd.pid`;
//! 4. load every `keys/<id>/` profile and open its wallet database
//!    (`KeyRegistry`), refusing on a broken or too-wide key directory;
//! 5. unless air-gapped, build the node backend (`ZakuraRpcBackend`, which
//!    contacts nothing yet), the fallback endpoint backend when
//!    `fallback_lightwalletd.enabled` (`ArtiTorLwdBackend`, which contacts
//!    nothing and bootstraps Tor only when a backfill first needs it), and
//!    open the shared block cache (`cache/blocks.sqlite`), refusing a cache
//!    from another network;
//! 6. poll the node once (bounded), bind `gygesd.sock`, set its mode, serve
//!    until a shutdown signal; checkpoint the cache on the way out.

#![forbid(unsafe_code)]

// The library exists for `main.rs` and the in-process integration tests;
// everything they do not need stays crate-private so that rustc's dead-code
// lint sees the whole daemon.
mod backfill;
mod broadcast;
mod conn;
mod convert;
mod errors;
mod events;
mod keys;
mod keystone;
mod lifecycle;
pub mod logs;
mod node;
mod policy;
mod roles;
mod service;
mod sessions;
mod sync;
mod tex;
mod tx;
mod wallet;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context as _;
use gyges_chain::{
    ArtiTorLwdBackend, BlockDb, FallbackBackend, LocalNodeBackend, Transport, ZakuraRpcBackend,
};
use gyges_core::{Config, Home, KeyRegistry, Network, VaultManager, perms};
use gyges_proto::v1::gyges_server::GygesServer;
use tokio::net::UnixListener;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;

pub use gyges_core::tx::LONG_EXPIRY_PRE_NU7_BLOCKS as PCZT_EXPIRY_BLOCKS;
pub use keys::AUDIT_TARGET;
pub use logs::LogHub;
pub use service::DaemonState;
pub use sync::SyncHub;

use conn::Conn;
use lifecycle::PidLock;
use policy::{PeerPolicy, PolicyLayer};
use service::GygesService;

/// Poison-tolerant locking: a holder that panicked leaves the data usable.
pub(crate) fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Tracks in-flight operations keyed by `K`, releasing each entry via an RAII
/// [`InFlightClaim`] guard so cancellations and panics never wedge an id.
pub(crate) struct InFlightSet<K: Ord> {
    inner: Arc<std::sync::Mutex<std::collections::BTreeSet<K>>>,
}

impl<K: Ord> Default for InFlightSet<K> {
    fn default() -> Self {
        Self {
            inner: Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new())),
        }
    }
}

impl<K: Ord> std::fmt::Debug for InFlightSet<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InFlightSet")
            .field("len", &lock(&self.inner).len())
            .finish()
    }
}

impl<K: Ord + Clone> InFlightSet<K> {
    /// Claim `key`, returning a guard that removes it on drop, or `None` if
    /// already claimed.
    pub(crate) fn claim(&self, key: K) -> Option<InFlightClaim<K>> {
        lock(&self.inner)
            .insert(key.clone())
            .then(|| InFlightClaim {
                inner: self.inner.clone(),
                key,
            })
    }

    pub(crate) fn contains(&self, key: &K) -> bool {
        lock(&self.inner).contains(key)
    }

    pub(crate) fn len(&self) -> usize {
        lock(&self.inner).len()
    }
}

/// RAII claim into an [`InFlightSet`]; removes `key` on drop.
pub(crate) struct InFlightClaim<K: Ord> {
    inner: Arc<std::sync::Mutex<std::collections::BTreeSet<K>>>,
    key: K,
}

impl<K: Ord> Drop for InFlightClaim<K> {
    fn drop(&mut self) {
        lock(&self.inner).remove(&self.key);
    }
}

/// The error a wallet task returns when the profile has no wallet or the
/// blocking task fails.
pub(crate) trait WalletTaskError: Send + 'static {
    fn wallet_task(detail: String) -> Self;
}

impl WalletTaskError for gyges_core::TxError {
    fn wallet_task(detail: String) -> Self {
        Self::Internal(detail)
    }
}

impl WalletTaskError for gyges_core::SyncError {
    fn wallet_task(detail: String) -> Self {
        Self::Wallet(detail)
    }
}

impl WalletTaskError for gyges_core::AddressError {
    fn wallet_task(detail: String) -> Self {
        Self::Internal(detail)
    }
}

impl WalletTaskError for gyges_core::HistoryError {
    fn wallet_task(detail: String) -> Self {
        Self::Internal(detail)
    }
}

impl WalletTaskError for gyges_core::PcztError {
    fn wallet_task(detail: String) -> Self {
        Self::Internal(detail)
    }
}

impl WalletTaskError for gyges_core::db::DbError {
    fn wallet_task(detail: String) -> Self {
        Self::Internal(detail)
    }
}

impl WalletTaskError for gyges_core::vault::VaultError {
    fn wallet_task(detail: String) -> Self {
        Self::Io {
            context: "vault task",
            source: std::io::Error::other(detail),
        }
    }
}

impl WalletTaskError for gyges_core::RegistryError {
    fn wallet_task(detail: String) -> Self {
        Self::Io {
            context: "registry task",
            path: std::path::PathBuf::new(),
            source: std::io::Error::other(detail),
        }
    }
}

impl WalletTaskError for tonic::Status {
    fn wallet_task(detail: String) -> Self {
        gyges_proto::v1::GygesError::new(gyges_proto::v1::ErrorReason::Internal, detail)
            .into_status()
    }
}

/// Run `f` on a blocking thread, off the async workers (proving, signing,
/// anything that touches SQLite).
pub(crate) async fn blocking<T: Send + 'static, E: WalletTaskError>(
    f: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, E> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| E::wallet_task(format!("blocking task failed: {e}")))?
}

/// Run `f` with the key's wallet on a blocking thread, holding the key's
/// wallet lock for the duration.
pub(crate) async fn with_wallet<T: Send + 'static, E: WalletTaskError>(
    key: &Arc<gyges_core::KeyEntry>,
    f: impl FnOnce(&mut gyges_core::registry::Wallet) -> Result<T, E> + Send + 'static,
) -> Result<T, E> {
    let key = key.clone();
    blocking(move || {
        let mut wallet = key
            .wallet()
            .ok_or_else(|| E::wallet_task("this profile has no wallet".into()))?;
        f(&mut wallet)
    })
    .await
}

/// Run `f` on one of the key's read-only wallet handles on a blocking thread.
pub(crate) async fn with_reader<T: Send + 'static, E: WalletTaskError>(
    key: &Arc<gyges_core::KeyEntry>,
    f: impl FnOnce(&mut gyges_core::registry::Wallet) -> Result<T, E> + Send + 'static,
) -> Result<T, E> {
    let entry = key.clone();
    blocking(move || match entry.with_reader(f) {
        Some(Ok(out)) => out,
        Some(Err(e)) => Err(E::wallet_task(e.to_string())),
        None => Err(E::wallet_task("this profile has no wallet".into())),
    })
    .await
}

/// [`with_wallet`] for work that moves the key's scan position (scans,
/// rewinds) or reads it fresh (`WalletView::read`): the position the key
/// publishes for `ListKeys` and `GetInfo` is refreshed before the lock is
/// released, whatever `f` returned.
pub(crate) async fn with_scan_wallet<T: Send + 'static, E: WalletTaskError>(
    key: &Arc<gyges_core::KeyEntry>,
    f: impl FnOnce(&mut gyges_core::registry::Wallet) -> Result<T, E> + Send + 'static,
) -> Result<T, E> {
    let entry = key.clone();
    with_wallet(key, move |w| {
        let out = f(w);
        entry.refresh_scan_position(w);
        out
    })
    .await
}

/// [`wallet_rpc`] on one of the key's read-only handles
/// (`KeyEntry::with_reader`): for RPCs that only read, which then see the
/// last committed state instead of waiting for a scan batch or a send to
/// release the wallet. `f` must not write; the handle refuses it.
pub(crate) async fn read_rpc<T: Send + 'static, E: WalletTaskError>(
    key: &Arc<gyges_core::KeyEntry>,
    f: impl FnOnce(&mut gyges_core::registry::Wallet) -> Result<T, E> + Send + 'static,
) -> Result<T, tonic::Status>
where
    Result<T, E>: errors::ForKey<T>,
{
    use errors::ForKey as _;
    with_reader(key, f).await.for_key(key.key_id())
}

/// [`with_wallet`] for an RPC: a failure is the key's typed error.
pub(crate) async fn wallet_rpc<T: Send + 'static, E: WalletTaskError>(
    key: &Arc<gyges_core::KeyEntry>,
    f: impl FnOnce(&mut gyges_core::registry::Wallet) -> Result<T, E> + Send + 'static,
) -> Result<T, tonic::Status>
where
    Result<T, E>: errors::ForKey<T>,
{
    use errors::ForKey as _;
    with_wallet(key, f).await.for_key(key.key_id())
}

/// What the command line decided (docs/interface.md CLI §2.1 `gyges daemon start`).
#[derive(Clone, Debug)]
pub struct Options {
    pub home: Home,
    pub network: Network,
    /// `--airgapped`: forces `config.airgapped = true`.
    pub airgapped: bool,
    /// `--zakura-rpc URL`.
    pub zakura_rpc: Option<String>,
    /// `--zakura-cookie PATH`.
    pub zakura_cookie: Option<String>,
    /// `--fallback-lwd GRPC_URL`: enables the fallback with this endpoint.
    pub fallback_lwd: Option<String>,
    /// `--no-tor`.
    pub no_tor: bool,
    /// `--socket PATH`: `daemon.socket_path`.
    pub socket: Option<String>,
    /// `--socket-group GROUP`: `daemon.socket_group`.
    pub socket_group: Option<String>,
    /// `--allow-uid UID`, repeatable: replaces `daemon.allowed_uids` when
    /// given at least once.
    pub allowed_uids: Vec<u32>,
    /// The node backend. `None` means "build a `ZakuraRpcBackend` from the
    /// configuration" (or nothing, when air-gapped); tests inject a fake.
    pub chain: Option<Arc<dyn LocalNodeBackend>>,
    /// The in-memory log tail `StreamLogs` serves. `main` creates it before
    /// installing the subscriber; `None` means an empty hub that nothing
    /// feeds (tests that install no capture layer).
    pub log_hub: Option<Arc<LogHub>>,
}

impl Options {
    pub fn new(home: Home, network: Network) -> Self {
        Self {
            home,
            network,
            airgapped: false,
            zakura_rpc: None,
            zakura_cookie: None,
            fallback_lwd: None,
            no_tor: false,
            socket: None,
            socket_group: None,
            allowed_uids: Vec::new(),
            chain: None,
            log_hub: None,
        }
    }

    /// Apply the command-line overrides to a loaded configuration
    /// ("override the corresponding keys for that process only").
    pub fn apply_to(&self, config: &mut Config) {
        if self.airgapped {
            config.airgapped = true;
        }
        if let Some(url) = &self.zakura_rpc {
            config.zakura_rpc.url = url.clone();
        }
        if let Some(path) = &self.zakura_cookie {
            config.zakura_rpc.cookie_path = path.clone();
        }
        if let Some(url) = &self.fallback_lwd {
            config.fallback_lightwalletd.enabled = true;
            config.fallback_lightwalletd.grpc_url = url.clone();
        }
        if self.no_tor {
            config.fallback_lightwalletd.use_tor = false;
        }
        if let Some(p) = &self.socket {
            config.daemon.socket_path = p.clone();
        }
        if let Some(g) = &self.socket_group {
            config.daemon.socket_group = g.clone();
        }
        if !self.allowed_uids.is_empty() {
            config.daemon.allowed_uids = self.allowed_uids.clone();
        }
    }
}

/// How long shutdown waits for the sync scheduler to finish the batch in
/// hand (a fetch from the node plus one `scan_cached_blocks`) before
/// cancelling it.
const SCHEDULER_STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// How long requests still open when the daemon stops may run on: a send
/// that is proving or broadcasting. The open-ended streams end at once.
/// `daemon stop` waits 60 s for the socket to go, which covers this and
/// [`SCHEDULER_STOP_GRACE`].
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// A daemon that has passed every startup check and holds the pid lock, but
/// is not yet listening.
#[derive(Debug)]
pub struct Daemon {
    pub home: Home,
    pub network: Network,
    pub state: Arc<DaemonState>,
    _pid: PidLock,
}

impl Daemon {
    /// Steps 1–5 of the startup order. Synchronous so that the daemoniser in
    /// `main` can run it before forking and report problems on its own stderr.
    pub fn prepare(opts: Options) -> anyhow::Result<Self> {
        let home = opts.home.clone();
        let network = opts.network;
        let dir = home.network_dir(network);

        perms::ensure_private_dir(home.root())?;
        perms::ensure_private_dir(&dir)?;
        perms::check_tree(&dir).context("refusing to start on unsafe permissions")?;
        for sub in [
            home.keys_dir(network),
            home.cache_dir(network),
            home.logs_dir(network),
        ] {
            perms::ensure_private_dir(&sub)?;
        }

        let config_path = home.config_path(network);
        let mut config = Config::load(&config_path)?;
        opts.apply_to(&mut config);
        config
            .validate(network)
            .with_context(|| format!("invalid configuration in {}", config_path.display()))?;
        // A socket outside the network directory is not covered by
        // `check_tree`, so its directory gets its own check.
        if let Some(socket) = config.socket_path()
            && let Some(parent) = socket.parent()
        {
            perms::check_socket_dir(parent, nix::unistd::getuid().as_raw())
                .context("refusing to start: unsafe socket directory")?;
        }

        let pid = PidLock::acquire(&home.pid_path(network))?;
        // First start: leave a commented config.toml naming every knob and
        // the public endpoints (it parses to the defaults just loaded).
        match Config::write_template(&config_path, network) {
            Ok(true) => tracing::info!(
                path = %config_path.display(),
                "wrote a commented config.toml (every value is the default)"
            ),
            Ok(false) => {}
            Err(e) => tracing::warn!(
                path = %config_path.display(),
                error = %e,
                "cannot write the config.toml template; continuing with the defaults"
            ),
        }
        // Only after the lock: opening the wallet databases runs their
        // migrations, which must not race a running daemon.
        let registry = KeyRegistry::open(home.clone(), network, &config)
            .context("refusing to start: a key directory is unusable")?;
        // No send is in flight yet: any input lock is one a daemon that died
        // mid-send left behind (gyges_core::tx::SpendLock).
        for key in registry.list() {
            let Some(mut wallet) = key.wallet() else {
                continue;
            };
            match gyges_core::tx::clear_spend_locks(&mut wallet) {
                Ok(0) => {}
                Ok(n) => tracing::info!(
                    key_id = key.key_id(),
                    outputs = n,
                    "released input locks left by an interrupted send"
                ),
                Err(e) => {
                    tracing::warn!(key_id = key.key_id(), error = %e, "cannot clear input locks; they expire on their own")
                }
            }
        }
        let vault = VaultManager::new(&config.vault);
        let chain: Option<Arc<dyn LocalNodeBackend>> = match opts.chain {
            Some(injected) => Some(injected),
            None if config.airgapped => None,
            None => Some(Arc::new(
                ZakuraRpcBackend::new(
                    config.zakura_rpc.url.clone(),
                    config.zakura_cookie_path(),
                    registry.params(),
                )
                .context("cannot set up the node backend")?,
            )),
        };
        let fallback: Option<Arc<dyn FallbackBackend>> = if config.airgapped
            || !config.fallback_lightwalletd.enabled
        {
            None
        } else {
            let fb = &config.fallback_lightwalletd;
            let transport = if fb.use_tor {
                Transport::Tor {
                    tor_dir: home.tor_cache_dir(network),
                }
            } else {
                tracing::warn!(
                    endpoint = %fb.grpc_url,
                    "fallback_lightwalletd.use_tor = false: the endpoint sees this host's address \
                     and every block range it asks for (docs/security.md §3 row 10)"
                );
                Transport::Direct
            };
            let backend = ArtiTorLwdBackend::new(&fb.grpc_url, transport, registry.params())
                .context("cannot set up the fallback endpoint backend")?;
            if fb.use_tor && !backend.is_onion() {
                tracing::info!(
                    endpoint = %fb.grpc_url,
                    "the fallback endpoint is reached through a Tor exit relay; an .onion address, \
                     where the operator offers one, removes that hop (docs/decisions.md Q-D5)"
                );
            }
            Some(Arc::new(backend))
        };
        let block_cache = if config.airgapped {
            None
        } else {
            let path = home.block_cache_path(network);
            Some(Arc::new(
                BlockDb::open(&path, network.name())
                    .with_context(|| format!("cannot open the block cache {}", path.display()))?,
            ))
        };
        let state = Arc::new(DaemonState::new(
            config,
            network,
            registry,
            vault,
            chain,
            fallback,
            block_cache,
            opts.log_hub.unwrap_or_default(),
        ));
        if let Some(fallback) = &state.fallback {
            state
                .fallback_trust
                .load(home.fallback_trust_path(network), &fallback.endpoint());
        }
        Ok(Self {
            home,
            network,
            state,
            _pid: pid,
        })
    }

    pub fn config(&self) -> &Config {
        &self.state.config
    }

    /// `daemon.socket_path`, else `<network dir>/gygesd.sock`.
    pub fn socket_path(&self) -> PathBuf {
        self.state
            .config
            .socket_path()
            .unwrap_or_else(|| self.home.socket_path(self.network))
    }

    /// Step 6: bind the socket and serve until `shutdown` resolves or the
    /// `Shutdown` RPC is called. Removes the socket file afterwards; the pid
    /// file goes when `self` is dropped.
    pub async fn serve(self, shutdown: impl Future<Output = ()> + Send) -> anyhow::Result<()> {
        let socket = self.socket_path();
        let cfg = &self.state.config;
        let peer = PeerPolicy::new(
            nix::unistd::getuid().as_raw(),
            cfg.daemon.allowed_uids.iter().copied(),
        );

        let listener = bind(&socket, &cfg.daemon.socket_group)?;
        let incoming = UnixListenerStream::new(listener).filter_map({
            let peer = peer.clone();
            let vault = self.state.vault.clone();
            move |item| match item {
                Ok(stream) => match peer.admit(&stream) {
                    Ok(uid) => {
                        let conn = Conn::new(stream, Some(uid), vault.clone());
                        tracing::debug!(uid, conn = conn.info().id.0, "connection accepted");
                        Some(Ok(conn))
                    }
                    Err(reason) if reason.is_notable() => {
                        tracing::warn!(%reason, "connection rejected");
                        None
                    }
                    Err(reason) => {
                        tracing::debug!(%reason, "connection dropped");
                        None
                    }
                },
                // Accept errors are passed through so tonic logs them.
                Err(e) => Some(Err(e)),
            }
        });

        // Idle unlocks are also evicted lazily on every use; the sweep bounds
        // how long expired entropy can sit in memory untouched.
        let sweeper = tokio::spawn({
            let vault = self.state.vault.clone();
            async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
                loop {
                    tick.tick().await;
                    vault.evict_expired();
                }
            }
        });

        // Ask the node once before accepting clients, so that the `daemon
        // status` a user runs right after `daemon start` reflects it; then
        // hand the polling to the sync scheduler, which keeps every key at
        // the tip (docs/architecture.md Sync §1, §3).
        let scheduler = match (&self.state.chain, &self.state.block_cache) {
            (Some(chain), Some(cache)) => {
                let link = node::Link::default();
                let _ = tokio::time::timeout(
                    node::FIRST_POLL_TIMEOUT,
                    node::poll_once(&self.state, chain.as_ref(), &link),
                )
                .await;
                Some(sync::spawn(
                    self.state.clone(),
                    chain.clone(),
                    cache.clone(),
                    link,
                ))
            }
            _ => None,
        };
        // The ZIP 320 queue finishes transfers the sends left in flight,
        // across restarts (docs/architecture.md Components §3.3).
        let tex_queue = self
            .state
            .chain
            .clone()
            .map(|chain| tex::spawn(self.state.clone(), chain));

        tracing::info!(
            network = %self.network,
            socket = %socket.display(),
            airgapped = cfg.airgapped,
            version = env!("CARGO_PKG_VERSION"),
            "gygesd listening"
        );

        let state = self.state.clone();
        let signal = async move {
            tokio::select! {
                () = state.shutdown.notified() => {}
                () = shutdown => {}
            }
            tracing::info!("shutting down");
            state.stopping.send_replace(true);
        };

        // The server stops once every connection is done. The open-ended
        // streams end on `stopping`; anything still open after the grace
        // period (a send that is proving) is dropped with the server, so a
        // client can never hold `daemon stop` up.
        let stopped = self.state.stopped();
        let server = Server::builder()
            .layer(PolicyLayer::new(peer, cfg.airgapped))
            .add_service(GygesServer::new(GygesService::new(self.state.clone())))
            .serve_with_incoming_shutdown(incoming, signal);
        let result = tokio::select! {
            r = server => r.context("gRPC server failed"),
            () = async {
                stopped.await;
                tokio::time::sleep(SHUTDOWN_GRACE).await;
            } => {
                tracing::warn!(
                    secs = SHUTDOWN_GRACE.as_secs(),
                    "client requests still open after the shutdown grace period; closing them"
                );
                Ok(())
            }
        };

        sweeper.abort();
        // docs/architecture.md Sync §8 step 1: the scheduler finishes the batch in hand (each
        // `scan_cached_blocks` call commits one batch) and returns before
        // the cache is checkpointed. A batch stuck on the node past the
        // bound is cancelled; nothing of it is committed.
        if let Some(mut s) = scheduler {
            self.state.sync.request_stop();
            if tokio::time::timeout(SCHEDULER_STOP_GRACE, &mut s)
                .await
                .is_err()
            {
                tracing::warn!(
                    secs = SCHEDULER_STOP_GRACE.as_secs(),
                    "sync scheduler did not stop in time; cancelling it"
                );
                s.abort();
            }
        }
        // Rows stay in `wallet.sqlite`; the next start picks them up.
        if let Some(t) = tex_queue {
            t.abort();
        }
        // Zeroize every decrypted key before the process goes away
        // (docs/interface.md CLI §2.1 `daemon stop`).
        let locked = self.state.vault.lock_all();
        if !locked.is_empty() {
            tracing::info!(keys = locked.len(), "keys zeroized on stop");
        }
        // docs/architecture.md Sync §8 step 3: leave the cache without a WAL to replay.
        if let Some(cache) = &self.state.block_cache
            && let Err(e) = cache.checkpoint()
        {
            tracing::warn!(error = %e, "block cache checkpoint failed");
        }
        // Unlinked last: `daemon stop` waits for the file to go, so it
        // returns only once the batch is committed and the cache
        // checkpointed. The pid lock is released when `self` drops, right
        // after, so a `stop && start` sees a free lock.
        if let Err(e) = std::fs::remove_file(&socket)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %e, "could not remove socket file");
        }
        tracing::info!("gygesd stopped");
        result
    }
}

/// Bind the listener and apply the socket mode: `0600`, or `0660` owned by
/// `socket_group` when that is set (docs/interface.md API §1.1, docs/architecture.md Data model §1).
fn bind(socket: &Path, socket_group: &str) -> anyhow::Result<UnixListener> {
    // We hold the pid lock, so an existing socket file is stale.
    match std::fs::remove_file(socket) {
        Ok(()) => tracing::info!(socket = %socket.display(), "removed stale socket"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("cannot remove {}", socket.display())),
    }
    let listener =
        UnixListener::bind(socket).with_context(|| format!("cannot bind {}", socket.display()))?;
    if socket_group.is_empty() {
        perms::set_mode(socket, 0o600)?;
    } else {
        let gid = resolve_group(socket_group)?;
        std::os::unix::fs::chown(socket, None, Some(gid))
            .with_context(|| format!("cannot chgrp {} to {socket_group}", socket.display()))?;
        perms::set_mode(socket, 0o660)?;
    }
    Ok(listener)
}

/// Refuse to write core dumps: a core of a process that holds decrypted
/// entropy or a spending key is a plaintext copy of the vault on disk
/// (docs/security.md §6 item 10). Both limits go to zero, so nothing later in
/// the process can raise them again.
pub fn disable_core_dumps() -> nix::Result<()> {
    nix::sys::resource::setrlimit(nix::sys::resource::Resource::RLIMIT_CORE, 0, 0)
}

/// `daemon.socket_group` is a group name or a numeric gid.
fn resolve_group(name: &str) -> anyhow::Result<u32> {
    if let Ok(gid) = name.parse::<u32>() {
        return Ok(gid);
    }
    match nix::unistd::Group::from_name(name) {
        Ok(Some(group)) => Ok(group.gid.as_raw()),
        Ok(None) => anyhow::bail!("daemon.socket_group = \"{name}\" is not a group on this system"),
        Err(e) => Err(e).with_context(|| format!("cannot look up group {name}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overrides_only_touch_what_was_given() {
        let home = Home::new("/nonexistent");
        let mut opts = Options::new(home, Network::Regtest);
        let mut cfg = Config::default();
        opts.apply_to(&mut cfg);
        assert_eq!(cfg, Config::default());

        opts.airgapped = true;
        opts.zakura_rpc = Some("http://127.0.0.1:18232".into());
        opts.fallback_lwd = Some("http://127.0.0.1:9067".into());
        opts.no_tor = true;
        opts.socket = Some("/run/gyges/regtest/gygesd.sock".into());
        opts.socket_group = Some("gyges".into());
        opts.allowed_uids = vec![1000, 1001];
        opts.apply_to(&mut cfg);
        assert_eq!(cfg.daemon.socket_path, "/run/gyges/regtest/gygesd.sock");
        assert_eq!(cfg.daemon.socket_group, "gyges");
        assert_eq!(cfg.daemon.allowed_uids, [1000, 1001]);
        assert!(cfg.airgapped);
        assert_eq!(cfg.zakura_rpc.url, "http://127.0.0.1:18232");
        assert!(cfg.fallback_lightwalletd.enabled);
        assert_eq!(cfg.fallback_lightwalletd.grpc_url, "http://127.0.0.1:9067");
        assert!(!cfg.fallback_lightwalletd.use_tor);
    }

    #[test]
    fn numeric_group_needs_no_lookup() {
        assert_eq!(resolve_group("20").unwrap(), 20);
        assert!(resolve_group("no-such-group-gyges-test").is_err());
    }

    #[test]
    fn core_dumps_are_disabled_for_good() {
        use nix::sys::resource::{Resource, getrlimit, setrlimit};
        disable_core_dumps().unwrap();
        assert_eq!(getrlimit(Resource::RLIMIT_CORE).unwrap(), (0, 0));
        // The hard limit is zero too, so it cannot be raised again.
        assert!(setrlimit(Resource::RLIMIT_CORE, 1, 1).is_err());
    }

    /// The hardened deployment (docs/security.md §3 row 1): with
    /// `daemon.socket_group` set the socket is `0660` and owned by that
    /// group; without it, `0600`. The test uses the process's own gid, the
    /// one group it can always chgrp to.
    #[tokio::test]
    async fn socket_group_makes_the_socket_0660_and_group_owned() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gygesd.sock");
        let gid = nix::unistd::getgid().as_raw();

        let listener = bind(&sock, &gid.to_string()).unwrap();
        let meta = std::fs::metadata(&sock).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o660, "{:o}", meta.mode());
        assert_eq!(meta.gid(), gid);
        drop(listener);

        // Rebinding replaces the stale file and goes back to owner-only.
        let _listener = bind(&sock, "").unwrap();
        let meta = std::fs::metadata(&sock).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600, "{:o}", meta.mode());

        assert!(bind(&sock, "no-such-group-gyges-test").is_err());
    }
}
