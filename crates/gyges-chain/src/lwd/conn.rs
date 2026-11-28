//! Connection actor and Tor/direct transport management for `ArtiTorLwdBackend`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::sync::watch;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Uri};
use zcash_client_backend::proto::service::Empty;
use zcash_client_backend::proto::service::compact_tx_streamer_client::CompactTxStreamerClient;
use zcash_client_backend::tor;
use zcash_protocol::consensus::Parameters;

use super::zaino::{is_onion, status_error};
use crate::{ChainError, check_chain_name, innermost_error};

pub(super) type Client = CompactTxStreamerClient<Channel>;

/// How the endpoint is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transport {
    /// `use_tor = false`: plain gRPC over TCP (regtest, CI).
    Direct,
    /// `use_tor = true`: through the embedded arti client, whose state lives in
    /// `tor_dir` (`~/.gyges/<network>/tor_cache/`, created `0700` if missing).
    Tor { tor_dir: PathBuf },
}

/// Deadlines. Tor circuits are slow and can half-close silently, so every wait
/// is bounded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LwdTimeouts {
    /// Opening the connection (Tor stream and TLS handshake included).
    pub connect: Duration,
    /// Sending a request and receiving its response headers.
    pub request: Duration,
    /// Longest silence tolerated inside a streaming response before the stream
    /// is declared stalled and the connection dropped.
    pub stream_idle: Duration,
}

impl Default for LwdTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(30),
            request: Duration::from_secs(60),
            stream_idle: Duration::from_secs(60),
        }
    }
}

/// The embedded Tor client's state, for `GetInfo.tor` (docs/interface.md API).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TorState {
    /// `use_tor = false`.
    Disabled,
    /// Nothing has needed Tor yet.
    NotStarted,
    Bootstrapping,
    Ready,
    Failed(String),
}

/// Shared configuration owned by both `ArtiTorLwdBackend` and its connection
/// actor, avoiding field duplication.
pub(super) struct EndpointConfig<P> {
    pub(super) endpoint: Uri,
    pub(super) transport: Transport,
    pub(super) params: P,
    pub(super) timeouts: LwdTimeouts,
    pub(super) tor_state: ArcSwap<TorState>,
}

impl<P> EndpointConfig<P> {
    pub(super) fn tor_state(&self) -> TorState {
        TorState::clone(&self.tor_state.load())
    }

    fn set_tor_state(&self, state: TorState) {
        self.tor_state.store(Arc::new(state));
    }
}

/// The connection task's state, as it publishes it.
#[derive(Clone, Debug)]
enum ConnState {
    Idle,
    Connecting,
    Ready(Client),
    Failed(ChainError),
}

#[derive(Clone, Debug)]
struct Published {
    generation: u64,
    state: ConnState,
}

/// The requests' side of the connection task.
pub(super) struct ConnHandle {
    state: watch::Receiver<Published>,
    redo: watch::Sender<u64>,
}

impl ConnHandle {
    pub(super) fn spawn<P: Parameters + Send + Sync + 'static>(
        config: Arc<EndpointConfig<P>>,
    ) -> Self {
        let (state_tx, state) = watch::channel(Published {
            generation: 1,
            state: ConnState::Idle,
        });
        let (redo, redo_rx) = watch::channel(0);
        tokio::spawn(run(config, state_tx, redo_rx));
        Self { state, redo }
    }

    /// Ask for a new attempt because `generation` is unusable.
    pub(super) fn redo(&self, generation: u64) {
        self.redo.send_if_modified(|r| {
            let newer = generation > *r;
            if newer {
                *r = generation;
            }
            newer
        });
    }

    /// A connected client and its generation, waiting for the connection task
    /// if an attempt is in progress or starting a new one when idle/failed.
    pub(super) async fn client(&self, endpoint: &Uri) -> Result<(u64, Client), ChainError> {
        let mut rx = self.state.clone();
        let seen = rx.borrow_and_update().clone();
        match seen.state {
            ConnState::Ready(_) if seen.generation <= *self.redo.borrow() => {}
            ConnState::Ready(client) => return Ok((seen.generation, client)),
            ConnState::Connecting => {}
            ConnState::Idle | ConnState::Failed(_) => self.redo(seen.generation),
        }
        let outcome = rx
            .wait_for(|p| {
                p.generation > seen.generation
                    && matches!(p.state, ConnState::Ready(_) | ConnState::Failed(_))
            })
            .await
            .map_err(|_| {
                ChainError::Unreachable(format!("{endpoint}: the connection task stopped"))
            })?
            .clone();
        match outcome.state {
            ConnState::Ready(client) => Ok((outcome.generation, client)),
            ConnState::Failed(e) => Err(e),
            ConnState::Idle | ConnState::Connecting => unreachable!("waited for an outcome"),
        }
    }
}

async fn run<P: Parameters + Send + Sync + 'static>(
    cfg: Arc<EndpointConfig<P>>,
    state: watch::Sender<Published>,
    mut redo: watch::Receiver<u64>,
) {
    let mut tor: Option<tor::Client> = None;
    let mut generation = state.borrow().generation;
    loop {
        if redo.wait_for(|&r| r >= generation).await.is_err() {
            return;
        }
        if matches!(state.borrow().state, ConnState::Ready(_)) {
            tracing::debug!(endpoint = %cfg.endpoint, "fallback endpoint connection lost; reconnecting");
        }
        generation += 1;
        state.send_replace(Published {
            generation,
            state: ConnState::Connecting,
        });
        let outcome = tokio::select! {
            outcome = connect(&cfg, &mut tor) => outcome,
            () = state.closed() => return,
        };
        generation += 1;
        state.send_replace(Published {
            generation,
            state: match outcome {
                Ok(client) => ConnState::Ready(client),
                Err(e) => ConnState::Failed(e),
            },
        });
    }
}

async fn connect<P: Parameters + Send + Sync + 'static>(
    cfg: &EndpointConfig<P>,
    tor: &mut Option<tor::Client>,
) -> Result<Client, ChainError> {
    let channel = match &cfg.transport {
        Transport::Direct => connect_direct(cfg).await?,
        Transport::Tor { tor_dir } => {
            if tor.is_none() {
                *tor = Some(bootstrap_tor(cfg, tor_dir).await?);
            }
            let tor = tor.as_ref().expect("set above");
            tor.connect_lightwalletd_channel(cfg.endpoint.clone(), is_onion(&cfg.endpoint))
                .await
                .map_err(|e| ChainError::Unreachable(format!("{} over Tor: {e}", cfg.endpoint)))?
        }
    };
    let mut client = CompactTxStreamerClient::new(channel);
    check_endpoint(cfg, &mut client).await?;
    Ok(client)
}

async fn connect_direct<P>(cfg: &EndpointConfig<P>) -> Result<Channel, ChainError> {
    let mut endpoint = Endpoint::from(cfg.endpoint.clone())
        .connect_timeout(cfg.timeouts.connect)
        .timeout(cfg.timeouts.request)
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(20))
        .keep_alive_while_idle(false);
    if cfg.endpoint.scheme_str() == Some("https") {
        endpoint = endpoint
            .tls_config(ClientTlsConfig::new().with_webpki_roots())
            .map_err(|e| ChainError::Rpc(format!("TLS configuration: {e}")))?;
    }
    endpoint
        .connect()
        .await
        .map_err(|e| ChainError::Unreachable(format!("{}: {}", cfg.endpoint, innermost_error(&e))))
}

async fn bootstrap_tor<P>(
    cfg: &EndpointConfig<P>,
    tor_dir: &Path,
) -> Result<tor::Client, ChainError> {
    if let Err(e) = std::fs::create_dir_all(tor_dir) {
        let msg = format!("cannot create {}: {e}", tor_dir.display());
        cfg.set_tor_state(TorState::Failed(msg.clone()));
        return Err(ChainError::Unreachable(msg));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(tor_dir, std::fs::Permissions::from_mode(0o700));
    }
    cfg.set_tor_state(TorState::Bootstrapping);
    tracing::info!(dir = %tor_dir.display(), "bootstrapping the embedded Tor client");
    let timeouts = tor::Timeouts::default()
        .with_connect(cfg.timeouts.connect)
        .with_request(cfg.timeouts.request);
    match tor::Client::create_with_timeouts(tor_dir, |_| {}, timeouts).await {
        Ok(client) => {
            cfg.set_tor_state(TorState::Ready);
            tracing::info!("Tor bootstrapped");
            Ok(client)
        }
        Err(e) => {
            let msg = format!("Tor bootstrap failed: {e}");
            cfg.set_tor_state(TorState::Failed(msg.clone()));
            Err(ChainError::Unreachable(msg))
        }
    }
}

async fn check_endpoint<P: Parameters>(
    cfg: &EndpointConfig<P>,
    client: &mut Client,
) -> Result<(), ChainError> {
    let info = client
        .get_lightd_info(Empty {})
        .await
        .map_err(|s| status_error(&cfg.endpoint, "GetLightdInfo", s))?
        .into_inner();
    check_chain_name(
        &cfg.params,
        &info.chain_name,
        format_args!("the fallback endpoint {}", cfg.endpoint),
    )?;
    tracing::info!(
        endpoint = %cfg.endpoint,
        vendor = %info.vendor,
        version = %info.version,
        tip = info.block_height,
        "fallback endpoint connected"
    );
    Ok(())
}
