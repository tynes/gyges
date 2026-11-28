//! Low-level JSON-RPC 2.0 HTTP transport and cookie authentication for `zakurad`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::wire::RpcResponse;
use crate::{ChainError, innermost_error};

/// TCP connect bound; the node is local, so anything slower is "down".
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Whole-request bound; a 2 MB block as hex over loopback takes milliseconds.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Outcome of reading the cookie file for a single request, carried on
/// auth-related failures so error formatting never touches the filesystem twice.
#[derive(Debug)]
pub(super) enum CredState {
    Presented,
    Unconfigured,
    ReadFailed(String),
}

impl CredState {
    fn hint(&self, if_none: &str) -> String {
        match self {
            CredState::Presented => {
                "the cookie was presented but rejected; is zakura_rpc.cookie_path the running node's cookie?".to_string()
            }
            CredState::Unconfigured => {
                format!("no cookie configured (zakura_rpc.cookie_path is empty) {if_none}")
            }
            CredState::ReadFailed(reason) => reason.clone(),
        }
    }
}

/// What went wrong with one JSON-RPC call, before it is folded into
/// [`ChainError`] with the method name.
#[derive(Debug)]
pub(super) enum RpcFailure {
    /// Could not connect, timed out, or the connection failed mid-request.
    Transport(String),
    /// HTTP 401/403: the cookie is wrong, missing or stale.
    Auth(CredState),
    /// The node accepted the request and closed the connection without
    /// answering (how `zakurad` refuses credentials).
    ClosedUnanswered { detail: String, cred: CredState },
    /// The node answered with a JSON-RPC error object.
    Json { code: i64, message: String },
    /// The response was not the JSON we expected.
    Decode(String),
}

pub(super) struct RpcClient {
    http: reqwest::Client,
    url: String,
    cookie_path: Option<PathBuf>,
    next_id: AtomicU64,
}

impl RpcClient {
    pub(super) fn new(url: String, cookie_path: Option<PathBuf>) -> Result<Self, ChainError> {
        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .no_proxy()
            .build()
            .map_err(|e| ChainError::Rpc(format!("cannot build the HTTP client: {e}")))?;
        Ok(Self {
            http,
            url,
            cookie_path,
            next_id: AtomicU64::new(1),
        })
    }

    pub(super) fn url(&self) -> &str {
        &self.url
    }

    pub(super) fn cookie_path(&self) -> Option<&PathBuf> {
        self.cookie_path.as_ref()
    }

    /// `(user, password)` from the cookie file, re-read on every call because
    /// the node rewrites it at each start.
    fn credentials(&self) -> (Option<(String, String)>, CredState) {
        let Some(path) = &self.cookie_path else {
            return (None, CredState::Unconfigured);
        };
        match std::fs::read_to_string(path) {
            Ok(text) => match text.trim().split_once(':') {
                Some((user, pass)) => (
                    Some((user.to_string(), pass.to_string())),
                    CredState::Presented,
                ),
                None => (
                    None,
                    CredState::ReadFailed(format!(
                        "{} does not look like a zakurad cookie (expected `__cookie__:<secret>`)",
                        path.display()
                    )),
                ),
            },
            Err(e) => (
                None,
                CredState::ReadFailed(format!("cannot read cookie {}: {e}", path.display())),
            ),
        }
    }

    pub(super) async fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Vec<Value>,
    ) -> Result<T, RpcFailure> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        let (creds, cred_state) = self.credentials();
        let mut req = self.http.post(&self.url).json(&body);
        if let Some((user, pass)) = &creds {
            req = req.basic_auth(user, Some(pass));
        }
        let resp = match req.send().await {
            Ok(resp) => resp,
            Err(e) if e.is_connect() || e.is_timeout() => {
                return Err(RpcFailure::Transport(connect_error_text(&e)));
            }
            Err(e) if closed_unanswered(&e) => {
                return Err(RpcFailure::ClosedUnanswered {
                    detail: innermost_error(&e),
                    cred: cred_state,
                });
            }
            Err(e) => return Err(RpcFailure::Transport(e.to_string())),
        };
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(RpcFailure::Auth(cred_state));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| RpcFailure::Transport(e.to_string()))?;
        if bytes.is_empty() {
            return Err(RpcFailure::Decode(format!(
                "empty response (HTTP {status})"
            )));
        }
        let parsed: RpcResponse = serde_json::from_slice(&bytes)
            .map_err(|e| RpcFailure::Decode(format!("{e} (HTTP {status})")))?;
        if let Some(err) = parsed.error {
            return Err(RpcFailure::Json {
                code: err.code,
                message: err.message,
            });
        }
        let result = parsed
            .result
            .ok_or_else(|| RpcFailure::Decode("response has neither result nor error".into()))?;
        serde_json::from_value(result).map_err(|e| RpcFailure::Decode(e.to_string()))
    }

    /// Fold a failure into a [`ChainError`], naming the method.
    pub(super) fn chain_error(&self, method: &str, failure: RpcFailure) -> ChainError {
        match failure {
            RpcFailure::Transport(detail) => {
                ChainError::Unreachable(format!("{method} at {}: {detail}", self.url))
            }
            RpcFailure::Auth(cred) => ChainError::Unreachable(format!(
                "{method}: the node rejected the credentials; {}",
                cred.hint("but the node requires one")
            )),
            RpcFailure::ClosedUnanswered { detail, cred } => ChainError::Unreachable(format!(
                "{method} at {}: the node closed the connection without answering ({detail}); \
                 it most likely rejected the credentials; {}",
                self.url,
                cred.hint("and the node may require one")
            )),
            RpcFailure::Json { code, message } => {
                ChainError::Rpc(format!("{method}: {message} (code {code})"))
            }
            RpcFailure::Decode(detail) => {
                ChainError::Rpc(format!("{method}: unexpected response: {detail}"))
            }
        }
    }
}

fn closed_unanswered(e: &reqwest::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        if let Some(h) = err.downcast_ref::<hyper::Error>() {
            return h.is_incomplete_message();
        }
        cur = err.source();
    }
    false
}

fn connect_error_text(e: &reqwest::Error) -> String {
    let last = innermost_error(e);
    if e.is_timeout() {
        format!("timed out ({last})")
    } else {
        last
    }
}
