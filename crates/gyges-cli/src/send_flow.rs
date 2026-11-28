//! UI-agnostic send/shield protocol helpers shared by the CLI (`tx`, `keystone`,
//! `pczt`) and the TUI (`tui::send`, `tui::send_task`).

use gyges_proto::v1::gyges_client::GygesClient;
use gyges_proto::v1::{
    AbortSigningSessionRequest, CompleteKeystoneSignRequest, ErrorReason, Proposal, SendEvent,
    SendTransactionRequest, ShieldFundsRequest, UnlockKeyRequest, UnlockScope, send_event,
};
use gyges_qr::Assembler;
use tonic::transport::Channel;
use zeroize::Zeroizing;

use crate::exit::CliError;

/// Wrong passphrases allowed per signing session.
pub const PASSPHRASE_ATTEMPTS: u32 = 3;

/// Refused Keystone answers allowed per signing session.
pub const KEYSTONE_ATTEMPTS: u32 = 3;

/// Either a `SendTransaction` or `ShieldFunds` request; both return a stream of
/// `SendEvent`.
#[derive(Debug, Clone)]
pub enum SendOrShield {
    Send(SendTransactionRequest),
    Shield(ShieldFundsRequest),
}

/// Open a `SendTransaction` or `ShieldFunds` event stream.
pub async fn open_stream(
    client: &mut GygesClient<Channel>,
    req: SendOrShield,
) -> Result<tonic::Streaming<SendEvent>, CliError> {
    let stream = match req {
        SendOrShield::Send(r) => client.send_transaction(r).await,
        SendOrShield::Shield(r) => client.shield_funds(r).await,
    }?;
    Ok(stream.into_inner())
}

/// Read the `Proposed` event from a dry-run stream.
pub async fn extract_proposal(
    stream: &mut tonic::Streaming<SendEvent>,
) -> Result<Proposal, CliError> {
    while let Some(ev) = stream.message().await? {
        if let Some(send_event::Event::Proposed(p)) = ev.event {
            return Ok(p);
        }
    }
    Err(anyhow::anyhow!("the daemon ended the dry run without a proposal").into())
}

/// Best-effort abort of a signing session the caller cannot satisfy.
pub async fn abort_session(client: &mut GygesClient<Channel>, session_id: &str) {
    let _ = client
        .abort_signing_session(AbortSigningSessionRequest {
            session_id: session_id.to_string(),
        })
        .await;
}

/// Standard CLI instructions for finishing a Keystone session left open.
pub fn left_open_hint(session_id: &str) -> String {
    format!(
        "complete it with `gyges pczt qr-import --session {session_id}` \
         (frames again: `gyges pczt qr-export --session {session_id}`)"
    )
}

/// Outcome of one `UnlockKey { session_id }` attempt.
#[derive(Debug)]
pub enum UnlockAttempt {
    Unlocked,
    /// Per-key backoff hit before checking the passphrase; does not consume an attempt.
    RateLimited(CliError),
    /// Wrong passphrase and retries remain.
    WrongPassphrase {
        attempt: u32,
        max_attempts: u32,
    },
    /// Terminal failure (or retries exhausted); the session has been aborted.
    Failed(CliError),
}

/// Submit one passphrase for `session_id`, classifying rate-limit vs retryable
/// wrong passphrase vs terminal error (and aborting the session on terminal failure).
pub async fn try_unlock_session(
    client: &mut GygesClient<Channel>,
    key_id: &str,
    session_id: &str,
    passphrase: Zeroizing<String>,
    attempt: u32,
    max_attempts: u32,
) -> UnlockAttempt {
    let result = client
        .unlock_key(UnlockKeyRequest {
            key_id: key_id.to_string(),
            passphrase: passphrase.to_string(),
            ttl_secs: 0,
            session_id: session_id.to_string(),
            scope: UnlockScope::Unspecified as i32,
        })
        .await;
    drop(passphrase);
    match result {
        Ok(_) => UnlockAttempt::Unlocked,
        Err(status) => {
            let err = CliError::from_status(status);
            if let CliError::Daemon(e) = &err {
                if e.reason() == ErrorReason::RateLimited {
                    return UnlockAttempt::RateLimited(err);
                }
                if e.reason() == ErrorReason::InvalidPassphrase && attempt < max_attempts {
                    return UnlockAttempt::WrongPassphrase {
                        attempt,
                        max_attempts,
                    };
                }
            }
            abort_session(client, session_id).await;
            UnlockAttempt::Failed(err)
        }
    }
}

/// Outcome of one `CompleteKeystoneSign` attempt.
#[derive(Debug)]
pub enum KeystoneAttempt {
    Completed,
    /// The daemon rejected the device's answer and retries remain.
    Refused {
        detail: String,
        error: CliError,
    },
    /// Terminal failure (or retries exhausted); the session stays open on the daemon.
    Failed(CliError),
}

/// Submit one Keystone answer for `session_id`.
pub async fn try_complete_keystone(
    client: &mut GygesClient<Channel>,
    session_id: &str,
    payload: Vec<u8>,
    attempt: u32,
    max_attempts: u32,
) -> KeystoneAttempt {
    match client
        .complete_keystone_sign(CompleteKeystoneSignRequest {
            session_id: session_id.to_string(),
            payload,
        })
        .await
    {
        Ok(_) => KeystoneAttempt::Completed,
        Err(status) => {
            let err = CliError::from_status(status);
            if let CliError::Daemon(e) = &err
                && e.reason() == ErrorReason::HardwareSigner
                && attempt < max_attempts
            {
                let detail = e.detail.clone();
                return KeystoneAttempt::Refused { detail, error: err };
            }
            KeystoneAttempt::Failed(err)
        }
    }
}

/// Outcome of feeding one or more UR frames into [`UrAnswerCollector`].
#[derive(Debug, PartialEq, Eq)]
pub enum FeedOutcome {
    /// Complete CBOR answer of the expected UR type.
    Complete(Vec<u8>),
    /// More fountain fragments are needed.
    NeedMore { resolved: usize, total: usize },
    /// A complete message arrived with the wrong UR type (collector was reset).
    WrongType { got: String, expected: &'static str },
    /// Assembly failed (collector was reset).
    Error(String),
}

/// Incremental `ur:` answer assembler shared by CLI and TUI.
#[derive(Debug)]
pub struct UrAnswerCollector {
    expected: &'static str,
    asm: Assembler,
}

impl UrAnswerCollector {
    pub fn new(expected: &'static str) -> Self {
        Self {
            expected,
            asm: Assembler::new(),
        }
    }

    pub fn reset(&mut self) {
        self.asm = Assembler::new();
    }

    pub fn progress(&self) -> (usize, usize) {
        self.asm.progress()
    }

    /// Feed whitespace-separated frames strictly (failing on the first bad token).
    pub fn receive_strict(&mut self, text: &str) -> Result<(), String> {
        for frame in text.split_whitespace() {
            self.asm
                .receive(frame)
                .map_err(|e| format!("not the device's answer: {e}"))?;
        }
        Ok(())
    }

    /// Feed whitespace-separated frames leniently (reporting ignored tokens to
    /// `on_ignored`), and return the resulting state.
    pub fn feed_lenient(&mut self, text: &str, mut on_ignored: impl FnMut(String)) -> FeedOutcome {
        for frame in text.split_whitespace() {
            if let Err(e) = self.asm.receive(frame) {
                on_ignored(e.to_string());
            }
        }
        if !self.asm.is_complete() {
            let (resolved, total) = self.asm.progress();
            return FeedOutcome::NeedMore { resolved, total };
        }
        match self.asm.ur_type() {
            Some(t) if t != self.expected => {
                let got = t.to_string();
                self.reset();
                FeedOutcome::WrongType {
                    got,
                    expected: self.expected,
                }
            }
            _ => match self.asm.message() {
                Ok(Some((_, cbor))) => FeedOutcome::Complete(cbor),
                Ok(None) => {
                    let (resolved, total) = self.asm.progress();
                    FeedOutcome::NeedMore { resolved, total }
                }
                Err(e) => {
                    self.reset();
                    FeedOutcome::Error(e.to_string())
                }
            },
        }
    }

    /// Extract the complete answer or explain why it is missing/wrong/incomplete.
    pub fn finish(&self) -> Result<Vec<u8>, String> {
        match self.asm.ur_type() {
            None => return Err(format!("no ur:{} frame given", self.expected)),
            Some(t) if t != self.expected => {
                return Err(format!(
                    "expected the device's ur:{} answer, got ur:{t} (is that the request?)",
                    self.expected
                ));
            }
            Some(_) => {}
        }
        if !self.asm.is_complete() {
            let (resolved, total) = self.asm.progress();
            return Err(format!(
                "the answer is incomplete ({resolved} of {total} fragments); pass every frame"
            ));
        }
        self.asm
            .message()
            .map_err(|e| e.to_string())?
            .map(|(_, cbor)| cbor)
            .ok_or_else(|| "the answer is incomplete".to_string())
    }
}
