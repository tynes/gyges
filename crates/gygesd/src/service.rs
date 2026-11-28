//! The `gyges.v1.Gyges` service implementation.
//!
//! Only what has been built is implemented; every other RPC answers
//! `UNIMPLEMENTED` through the stubs `tonic-prost-build` generates.

use std::sync::Arc;

use gyges_chain::{BlockDb, FallbackBackend, LocalNodeBackend};
use gyges_core::registry::KeyEntry;
use gyges_core::{Config, KeyRegistry, Network, Provers, VaultManager};
use gyges_proto::v1::gyges_server::Gyges;
use gyges_proto::v1::{
    AbortSigningSessionRequest, AbortTexTransferRequest, ApiVersion, BroadcastPcztRequest,
    BroadcastPcztResponse, CombinePcztRequest, CombinePcztResponse, CompleteKeystoneSignRequest,
    CompleteKeystoneSignResponse, CreatePcztRequest, CreatePcztResponse, ExportSeedRequest,
    ExportSeedResponse, ExportUfvkRequest, ExportUfvkResponse, FallbackStatus, GetBalanceRequest,
    GetBalanceResponse, GetInfoRequest, GetInfoResponse, GetSyncStatusRequest,
    GetSyncStatusResponse, ImportKeystoneRequest, ImportKeystoneResponse, InitKeyRequest,
    InitKeyResponse, InspectPcztRequest, InspectPcztResponse, ListKeysRequest, ListKeysResponse,
    ListSigningSessionsRequest, ListSigningSessionsResponse, LockKeyRequest, LockKeyResponse,
    NodeStatus, ProvePcztRequest, ProvePcztResponse, RestoreKeyRequest, RestoreKeyResponse,
    ResumeTexTransferRequest, RunSyncRequest, ScanMempoolRequest, ScanMempoolResponse,
    SendTransactionRequest, ShieldFundsRequest, ShutdownRequest, ShutdownResponse, SignPcztRequest,
    SigningSession, StreamLogsRequest, TexQueueEntry, UnlockKeyRequest, UnlockKeyResponse,
    WaitSyncRequest, WatchEventsRequest,
};
use gyges_proto::v1::{
    AddressInfo, GetCurrentAddressRequest, GetTransactionStatusRequest,
    GetTransactionStatusResponse, InspectAddressRequest, InspectAddressResponse, ListNotesRequest,
    ListNotesResponse, ListTransactionsRequest, ListTransactionsResponse, NewAddressRequest,
};
use gyges_proto::v1::{ErrorReason, GygesError};
use tokio::sync::Notify;
use tonic::{Request, Response, Status};

use crate::convert::proto_network;
use crate::keys;
use crate::logs::{LogHub, LogStream};
use crate::roles::{self, SignStream};
use crate::sessions::{self, SessionHub};
use crate::sync::{self, ProgressStream, SyncHub};
use crate::tex::{self, TexHub};
use crate::tx::{self, SendStream};
use crate::wallet;

/// Everything the RPC handlers share.
#[derive(Debug)]
pub struct DaemonState {
    pub(crate) config: Config,
    pub(crate) network: Network,
    pub registry: KeyRegistry,
    /// Shared with every connection (`Conn`), which drops its unlocks on close.
    pub vault: Arc<VaultManager>,
    /// `None` only when air-gapped.
    pub chain: Option<Arc<dyn LocalNodeBackend>>,
    /// The archival endpoint for Case B (`fallback_lightwalletd`), `None`
    /// when disabled or air-gapped. Built at start, connected (and Tor
    /// bootstrapped) by the first backfill that needs it (docs/architecture.md Sync §5).
    pub fallback: Option<Arc<dyn FallbackBackend>>,
    /// Whether the fallback endpoint has passed (or failed) the handoff
    /// validation (docs/architecture.md Sync §5.2); loaded from `fallback_trust.json` at start.
    pub(crate) fallback_trust: crate::backfill::TrustHub,
    /// The shared compact block cache (`cache/blocks.sqlite`); `None` only
    /// when air-gapped.
    pub block_cache: Option<Arc<BlockDb>>,
    /// Per-key sync progress and the scheduler's wake-up (docs/architecture.md Sync §3, §6).
    pub sync: SyncHub,
    /// Passphrase signing sessions awaiting `UnlockKey { session_id }`
    /// (docs/interface.md API §6).
    pub(crate) sessions: SessionHub,
    /// Keystone sessions: the streams waiting on them and the ones being
    /// completed (the sessions themselves are in each key's wallet).
    pub(crate) keystone: Arc<crate::keystone::KeystoneHub>,
    /// The ZIP 320 queue's wake-up (docs/architecture.md Components §3.3).
    pub(crate) tex: TexHub,
    /// Proving and verifying keys, built on first use.
    pub provers: Arc<Provers>,
    /// The in-memory tail of the main and audit logs (`StreamLogs`).
    pub logs: Arc<LogHub>,
    /// Unix seconds the daemon started.
    pub started_at: i64,
    /// Signalled by `Shutdown` (and by the signal handlers in `main`).
    pub(crate) shutdown: Notify,
    /// Set once the daemon is stopping, whatever asked it to: the open-ended
    /// streams (`StreamLogs --follow`, `WatchEvents`, `WaitSync`, a send's
    /// `--wait`) end on it, or the server would wait for them forever.
    pub(crate) stopping: tokio::sync::watch::Sender<bool>,
}

impl DaemonState {
    /// One argument per optional interface; a builder would only hide that
    /// the two backends and the cache are decided together at start.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config: Config,
        network: Network,
        registry: KeyRegistry,
        vault: VaultManager,
        chain: Option<Arc<dyn LocalNodeBackend>>,
        fallback: Option<Arc<dyn FallbackBackend>>,
        block_cache: Option<Arc<BlockDb>>,
        logs: Arc<LogHub>,
    ) -> Self {
        Self {
            config,
            network,
            registry,
            vault: Arc::new(vault),
            chain,
            fallback,
            fallback_trust: crate::backfill::TrustHub::default(),
            block_cache,
            sync: SyncHub::default(),
            sessions: SessionHub::default(),
            keystone: Arc::default(),
            tex: TexHub::default(),
            provers: Arc::new(Provers::new()),
            logs,
            started_at: unix_now(),
            shutdown: Notify::new(),
            stopping: tokio::sync::watch::Sender::new(false),
        }
    }

    /// Resolves once the daemon is stopping ([`Self::stopping`]).
    pub(crate) fn stopped(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut rx = self.stopping.subscribe();
        async move {
            let _ = rx.wait_for(|stopping| *stopping).await;
        }
    }

    /// `stream`, ending when the daemon stops.
    pub(crate) fn until_stopped<T: Send + 'static>(
        &self,
        stream: tonic::codegen::BoxStream<T>,
    ) -> tonic::codegen::BoxStream<T> {
        use futures_util::StreamExt as _;
        Box::pin(stream.take_until(self.stopped()))
    }

    /// Build the `GetInfo` response from the current state.
    pub(crate) fn info(&self) -> GetInfoResponse {
        let fb = &self.config.fallback_lightwalletd;
        GetInfoResponse {
            network: proto_network(self.network) as i32,
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            api_version: Some(ApiVersion {
                major: gyges_proto::API_MAJOR,
                minor: gyges_proto::API_MINOR,
            }),
            airgapped: self.config.airgapped,
            node: Some(self.node_status()),
            tor: Some(crate::backfill::tor_status(self)),
            fallback: Some(FallbackStatus {
                enabled: fb.enabled && !self.config.airgapped,
                grpc_url: without_userinfo(&fb.grpc_url),
                use_tor: fb.use_tor,
                trust: crate::backfill::proto_trust(self) as i32,
                broadcast_via_tor: fb.broadcast_via_tor && !self.config.airgapped,
            }),
            keys: keys::summaries(self),
            default_key: self.registry.default_key(),
            started_at: self.started_at,
            unlock_ttl_secs: self
                .config
                .vault
                .unlock_ttl
                .as_secs()
                .try_into()
                .unwrap_or(u32::MAX),
            default_min_confirmations: self.config.policy.min_confirmations,
        }
    }

    /// Resolve a request's key id (empty: the default key).
    pub(crate) fn resolve_key(&self, key_id: &str) -> Result<Arc<KeyEntry>, Status> {
        self.registry
            .resolve(key_id)
            .map_err(|e| crate::errors::registry_error(e).into())
    }

    /// [`Self::resolve_key`], refusing a profile without a wallet with `why`.
    pub(crate) fn wallet_key(&self, key_id: &str, why: &str) -> Result<Arc<KeyEntry>, Status> {
        let key = self.resolve_key(key_id)?;
        if !key.profile().has_wallet() {
            return Err(GygesError::new(ErrorReason::InvalidArgument, why)
                .with_key(key.key_id())
                .into());
        }
        Ok(key)
    }

    /// Every key with a wallet (all but `signer-only`).
    pub(crate) fn wallet_keys(&self) -> Vec<Arc<KeyEntry>> {
        let mut keys = self.registry.list();
        keys.retain(|k| k.profile().has_wallet());
        keys
    }

    /// A request's `min_confirmations`; `0` means the policy default.
    pub(crate) fn min_confirmations(&self, requested: u32) -> u32 {
        if requested == 0 {
            self.config.policy.min_confirmations
        } else {
            requested
        }
    }

    /// Return the local node backend, refusing when air-gapped or (when
    /// `require_connected`) offline.
    pub(crate) fn chain_for(
        &self,
        key_id: &str,
        require_connected: bool,
    ) -> Result<Arc<dyn LocalNodeBackend>, Status> {
        let with_key = |err: GygesError| {
            if key_id.is_empty() {
                err.into_status()
            } else {
                err.with_key(key_id).into_status()
            }
        };
        let chain = self.chain.clone().ok_or_else(|| {
            with_key(GygesError::new(
                ErrorReason::Airgapped,
                "air-gapped: no node interface",
            ))
        })?;
        if require_connected && !chain.status().connected {
            return Err(with_key(GygesError::new(
                ErrorReason::NodeUnreachable,
                "the node is not connected",
            )));
        }
        Ok(chain)
    }

    /// `GetInfo.node` from the backend's last poll (docs/interface.md API `NodeStatus`).
    /// Air-gapped: not connected, with the reason.
    pub(crate) fn node_status(&self) -> NodeStatus {
        let Some(chain) = &self.chain else {
            return NodeStatus {
                connected: false,
                last_error: "air-gapped: no node interface".to_string(),
                ..Default::default()
            };
        };
        let st = chain.status();
        let bounds = st.bounds.as_ref();
        NodeStatus {
            connected: st.connected,
            tip_height: bounds.map_or(0, |b| u32::from(b.tip_height)),
            tip_hash: bounds.map_or_else(String::new, |b| gyges_chain::display_hash(&b.tip_hash)),
            retained_from: bounds.map_or(0, |b| u32::from(b.retained_from)),
            pruned: st.pruned,
            // Zakura does not expose its `tx_retention` setting over RPC.
            tx_retention: 0,
            indexer_stream: false,
            last_error: if st.connected {
                String::new()
            } else if st.last_polled.is_none() {
                "not polled yet".to_string()
            } else {
                st.last_error
            },
            // No RPC in the set Gyges uses reports the node's version yet.
            node_version: String::new(),
            rpc_url: without_userinfo(&self.config.zakura_rpc.url),
            indexer_url: without_userinfo(&self.config.zakura_rpc.indexer_url),
            warning: if st.connected {
                st.warning
            } else {
                String::new()
            },
        }
    }
}

/// `url` with any `user:password@` removed from its authority, so `GetInfo`
/// never repeats a credential written into a URL (the cookie is the usual
/// way; this covers a URL with Basic credentials typed in by hand).
pub(crate) fn without_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    match authority.rfind('@') {
        Some(at) => format!("{scheme}://{}{tail}", &authority[at + 1..]),
        None => url.to_string(),
    }
}

/// An `INVALID_ARGUMENT` status with `detail`.
pub(crate) fn invalid(detail: impl Into<String>) -> Status {
    GygesError::new(ErrorReason::InvalidArgument, detail).into()
}

pub(crate) use gyges_core::profile::unix_now;

/// The tonic service; cheap to clone.
#[derive(Clone, Debug)]
pub(crate) struct GygesService {
    state: Arc<DaemonState>,
}

impl GygesService {
    pub(crate) fn new(state: Arc<DaemonState>) -> Self {
        Self { state }
    }
}

#[tonic::async_trait]
impl Gyges for GygesService {
    async fn send_transaction(
        &self,
        request: Request<SendTransactionRequest>,
    ) -> Result<Response<SendStream>, Status> {
        let conn = crate::conn::of_request(&request);
        tx::send_transaction(self.state.clone(), conn, request.into_inner())
            .await
            .map(Response::new)
    }

    async fn shield_funds(
        &self,
        request: Request<ShieldFundsRequest>,
    ) -> Result<Response<SendStream>, Status> {
        let conn = crate::conn::of_request(&request);
        tx::shield_funds(self.state.clone(), conn, request.into_inner())
            .await
            .map(Response::new)
    }

    async fn get_balance(
        &self,
        request: Request<GetBalanceRequest>,
    ) -> Result<Response<GetBalanceResponse>, Status> {
        wallet::get_balance(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn get_current_address(
        &self,
        request: Request<GetCurrentAddressRequest>,
    ) -> Result<Response<AddressInfo>, Status> {
        wallet::get_current_address(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn new_address(
        &self,
        request: Request<NewAddressRequest>,
    ) -> Result<Response<AddressInfo>, Status> {
        wallet::new_address(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn inspect_address(
        &self,
        request: Request<InspectAddressRequest>,
    ) -> Result<Response<InspectAddressResponse>, Status> {
        Ok(Response::new(wallet::inspect_address(
            &self.state,
            request.into_inner(),
        )))
    }

    async fn list_notes(
        &self,
        request: Request<ListNotesRequest>,
    ) -> Result<Response<ListNotesResponse>, Status> {
        wallet::list_notes(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn list_transactions(
        &self,
        request: Request<ListTransactionsRequest>,
    ) -> Result<Response<ListTransactionsResponse>, Status> {
        wallet::list_transactions(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn get_transaction_status(
        &self,
        request: Request<GetTransactionStatusRequest>,
    ) -> Result<Response<GetTransactionStatusResponse>, Status> {
        wallet::get_transaction_status(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn list_signing_sessions(
        &self,
        request: Request<ListSigningSessionsRequest>,
    ) -> Result<Response<ListSigningSessionsResponse>, Status> {
        let req = request.into_inner();
        Ok(Response::new(
            sessions::list_signing_sessions(&self.state, &req).await,
        ))
    }

    async fn resume_tex_transfer(
        &self,
        request: Request<ResumeTexTransferRequest>,
    ) -> Result<Response<TexQueueEntry>, Status> {
        let conn = crate::conn::of_request(&request);
        tex::resume_tex_transfer(self.state.clone(), conn, request.into_inner())
            .await
            .map(Response::new)
    }

    async fn abort_tex_transfer(
        &self,
        request: Request<AbortTexTransferRequest>,
    ) -> Result<Response<TexQueueEntry>, Status> {
        tex::abort_tex_transfer(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn abort_signing_session(
        &self,
        request: Request<AbortSigningSessionRequest>,
    ) -> Result<Response<SigningSession>, Status> {
        sessions::abort_signing_session(&self.state, request.into_inner())
            .await
            .map(Response::new)
    }

    async fn complete_keystone_sign(
        &self,
        request: Request<CompleteKeystoneSignRequest>,
    ) -> Result<Response<CompleteKeystoneSignResponse>, Status> {
        crate::keystone::complete_keystone_sign(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn get_sync_status(
        &self,
        request: Request<GetSyncStatusRequest>,
    ) -> Result<Response<GetSyncStatusResponse>, Status> {
        sync::get_sync_status(&self.state, request.into_inner()).map(Response::new)
    }

    async fn wait_sync(
        &self,
        request: Request<WaitSyncRequest>,
    ) -> Result<Response<ProgressStream>, Status> {
        sync::wait_sync(self.state.clone(), request.into_inner())
            .map(|s| Response::new(self.state.until_stopped(s)))
    }

    async fn run_sync(
        &self,
        request: Request<RunSyncRequest>,
    ) -> Result<Response<ProgressStream>, Status> {
        sync::run_sync(self.state.clone(), request.into_inner())
            .map(|s| Response::new(self.state.until_stopped(s)))
    }

    async fn watch_events(
        &self,
        request: Request<WatchEventsRequest>,
    ) -> Result<Response<crate::events::EventStream>, Status> {
        crate::events::watch_events(self.state.clone(), request.into_inner())
            .map(|s| Response::new(self.state.until_stopped(s)))
    }

    async fn scan_mempool(
        &self,
        request: Request<ScanMempoolRequest>,
    ) -> Result<Response<ScanMempoolResponse>, Status> {
        sync::scan_mempool(&self.state, request.into_inner())
            .await
            .map(Response::new)
    }

    async fn get_info(
        &self,
        _request: Request<GetInfoRequest>,
    ) -> Result<Response<GetInfoResponse>, Status> {
        Ok(Response::new(self.state.info()))
    }

    async fn stream_logs(
        &self,
        request: Request<StreamLogsRequest>,
    ) -> Result<Response<LogStream>, Status> {
        Ok(Response::new(
            self.state
                .until_stopped(self.state.logs.stream(request.get_ref())),
        ))
    }

    async fn shutdown(
        &self,
        request: Request<ShutdownRequest>,
    ) -> Result<Response<ShutdownResponse>, Status> {
        // In-flight sends end with their streams when the server stops,
        // which it does once the open-ended streams have ended on
        // `stopping` or the grace period is over (a proof in progress
        // finishes on its blocking thread and is dropped);
        // the TexQueue's rows persist in `wallet.sqlite` and the next start
        // resumes them, so graceful and forced shutdown behave the same.
        tracing::info!(
            graceful = request.get_ref().graceful,
            "shutdown requested over RPC"
        );
        self.state.shutdown.notify_one();
        Ok(Response::new(ShutdownResponse {}))
    }

    async fn list_keys(
        &self,
        _request: Request<ListKeysRequest>,
    ) -> Result<Response<ListKeysResponse>, Status> {
        Ok(Response::new(ListKeysResponse {
            keys: keys::summaries(&self.state),
        }))
    }

    async fn init_key(
        &self,
        request: Request<InitKeyRequest>,
    ) -> Result<Response<InitKeyResponse>, Status> {
        keys::init_key(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn restore_key(
        &self,
        request: Request<RestoreKeyRequest>,
    ) -> Result<Response<RestoreKeyResponse>, Status> {
        keys::restore_key(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn import_keystone(
        &self,
        request: Request<ImportKeystoneRequest>,
    ) -> Result<Response<ImportKeystoneResponse>, Status> {
        keys::import_keystone(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn unlock_key(
        &self,
        request: Request<UnlockKeyRequest>,
    ) -> Result<Response<UnlockKeyResponse>, Status> {
        let conn = crate::conn::of_request(&request);
        keys::unlock_key(self.state.clone(), conn, request.into_inner())
            .await
            .map(Response::new)
    }

    async fn lock_key(
        &self,
        request: Request<LockKeyRequest>,
    ) -> Result<Response<LockKeyResponse>, Status> {
        keys::lock_key(&self.state, request.into_inner()).map(Response::new)
    }

    async fn export_ufvk(
        &self,
        request: Request<ExportUfvkRequest>,
    ) -> Result<Response<ExportUfvkResponse>, Status> {
        keys::export_ufvk(&self.state, request.into_inner()).map(Response::new)
    }

    async fn export_seed(
        &self,
        request: Request<ExportSeedRequest>,
    ) -> Result<Response<ExportSeedResponse>, Status> {
        keys::export_seed(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn create_pczt(
        &self,
        request: Request<CreatePcztRequest>,
    ) -> Result<Response<CreatePcztResponse>, Status> {
        let conn = crate::conn::of_request(&request);
        roles::create_pczt(self.state.clone(), conn, request.into_inner())
            .await
            .map(Response::new)
    }

    async fn inspect_pczt(
        &self,
        request: Request<InspectPcztRequest>,
    ) -> Result<Response<InspectPcztResponse>, Status> {
        roles::inspect_pczt(&self.state, request.into_inner()).map(Response::new)
    }

    async fn prove_pczt(
        &self,
        request: Request<ProvePcztRequest>,
    ) -> Result<Response<ProvePcztResponse>, Status> {
        roles::prove_pczt(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }

    async fn sign_pczt(
        &self,
        request: Request<SignPcztRequest>,
    ) -> Result<Response<SignStream>, Status> {
        let conn = crate::conn::of_request(&request);
        roles::sign_pczt(self.state.clone(), conn, request.into_inner()).map(Response::new)
    }

    async fn combine_pczt(
        &self,
        request: Request<CombinePcztRequest>,
    ) -> Result<Response<CombinePcztResponse>, Status> {
        roles::combine_pczt(&self.state, request.into_inner()).map(Response::new)
    }

    async fn broadcast_pczt(
        &self,
        request: Request<BroadcastPcztRequest>,
    ) -> Result<Response<BroadcastPcztResponse>, Status> {
        roles::broadcast_pczt(self.state.clone(), request.into_inner())
            .await
            .map(Response::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gyges_core::{Home, perms};
    use gyges_proto::v1;

    #[test]
    fn userinfo_is_removed_from_reported_urls() {
        assert_eq!(
            without_userinfo("http://rpc:hunter2@127.0.0.1:8232/x?y#z"),
            "http://127.0.0.1:8232/x?y#z"
        );
        assert_eq!(
            without_userinfo("https://a@b@zec.rocks:443"),
            "https://zec.rocks:443"
        );
        assert_eq!(
            without_userinfo("http://127.0.0.1:8232"),
            "http://127.0.0.1:8232"
        );
        assert_eq!(
            without_userinfo("https://host/path@x"),
            "https://host/path@x",
            "an @ after the authority is not userinfo"
        );
        assert_eq!(without_userinfo(""), "");
        assert_eq!(without_userinfo("not a url"), "not a url");
    }

    #[test]
    fn info_reports_version_network_and_config() {
        let dir = tempfile::tempdir().unwrap();
        perms::set_mode(dir.path(), 0o700).unwrap();
        let cfg = Config {
            default_key: "main".into(),
            airgapped: true,
            ..Config::default()
        };
        let registry = KeyRegistry::open(Home::new(dir.path()), Network::Regtest, &cfg).unwrap();
        let vault = VaultManager::new(&cfg.vault);
        let state = DaemonState::new(
            cfg,
            Network::Regtest,
            registry,
            vault,
            None,
            None,
            None,
            Arc::default(),
        );
        let info = state.info();
        assert_eq!(info.network, v1::Network::Regtest as i32);
        assert_eq!(info.api_version.unwrap().major, gyges_proto::API_MAJOR);
        assert_eq!(info.daemon_version, env!("CARGO_PKG_VERSION"));
        assert!(info.airgapped);
        assert_eq!(info.default_key, "main");
        assert!(info.keys.is_empty());
        assert_eq!(info.unlock_ttl_secs, 300);
        assert_eq!(info.default_min_confirmations, 10);
        let node = info.node.unwrap();
        assert!(!node.connected);
        assert!(
            node.last_error.contains("air-gapped"),
            "{}",
            node.last_error
        );
        assert!(
            node.rpc_url.is_empty() && node.indexer_url.is_empty(),
            "no node URL while air-gapped"
        );
        assert_eq!(info.tor.unwrap().state, v1::TorState::Disabled as i32);
        assert!(info.started_at > 0);
    }
}
