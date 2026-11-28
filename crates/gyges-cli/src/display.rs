//! Shared CLI pool argument enums and human-readable proto display helpers.
//!
//! Used by both the CLI subcommands and the TUI so pool names, signing modes,
//! status labels, Tor/fallback summaries, and output labels stay in sync.

use clap::ValueEnum;
use gyges_proto::v1::{
    FallbackTrust, KeySummary, LogLevel, Pool, SignatureKind, SigningMode, TexState, TorState,
    TorStatus, TransactionStatus,
};

use crate::output::format_unix;

/// Any pool (used for `--pool` in `notes` and `--from-pool` in `tx send` / `pczt create`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum PoolArg {
    Ironwood,
    Orchard,
    Sapling,
    Transparent,
}

impl PoolArg {
    pub fn to_proto(self) -> Pool {
        match self {
            PoolArg::Ironwood => Pool::Ironwood,
            PoolArg::Orchard => Pool::Orchard,
            PoolArg::Sapling => Pool::Sapling,
            PoolArg::Transparent => Pool::Transparent,
        }
    }
}

/// A pool a new output can go to (no Orchard: its turnstile forbids new value since NU6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum OutputPoolArg {
    Ironwood,
    Sapling,
    Transparent,
}

impl OutputPoolArg {
    pub fn to_proto(self) -> Pool {
        match self {
            OutputPoolArg::Ironwood => Pool::Ironwood,
            OutputPoolArg::Sapling => Pool::Sapling,
            OutputPoolArg::Transparent => Pool::Transparent,
        }
    }
}

/// A receiver named on `address new --receivers`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ReceiverArg {
    Orchard,
    Sapling,
    Transparent,
}

impl ReceiverArg {
    pub fn to_proto(self) -> Pool {
        match self {
            ReceiverArg::Orchard => Pool::Orchard,
            ReceiverArg::Sapling => Pool::Sapling,
            ReceiverArg::Transparent => Pool::Transparent,
        }
    }
}

pub fn pool_name(pool: Pool) -> &'static str {
    match pool {
        Pool::Unspecified => "unknown",
        Pool::Transparent => "transparent",
        Pool::Sapling => "sapling",
        Pool::Orchard => "orchard",
        Pool::Ironwood => "ironwood",
    }
}

pub fn mode_name(mode: SigningMode) -> &'static str {
    match mode {
        SigningMode::Unspecified => "unknown",
        SigningMode::LocalSeed => "local-seed",
        SigningMode::KeystoneQr => "keystone-qr",
        SigningMode::WatchOnly => "watch-only",
        SigningMode::SignerOnly => "signer-only",
    }
}

pub fn tex_state_name(s: TexState) -> &'static str {
    match s {
        TexState::Built => "built",
        TexState::Step1Broadcast => "step1_broadcast",
        TexState::Step2Broadcast => "step2_broadcast",
        TexState::Step1Mined => "step1_mined",
        TexState::Step2Mined => "step2_mined",
        TexState::Step2Failed => "step2_failed",
        TexState::Expired => "expired",
        TexState::Failed => "failed",
        TexState::Aborted => "aborted",
        TexState::Unspecified => "unknown",
    }
}

/// The CLI spelling of a transaction status (docs/interface.md CLI §2.5).
pub fn tx_status_name(s: TransactionStatus) -> &'static str {
    match s {
        TransactionStatus::Unspecified => "unknown",
        TransactionStatus::AwaitingSignature => "awaiting-signature",
        TransactionStatus::Pending => "pending",
        TransactionStatus::Mined => "mined",
        TransactionStatus::Expired => "expired",
        TransactionStatus::Failed => "failed",
        TransactionStatus::TexPending => "tex-pending",
    }
}

pub fn keystone_protocol_name(kind: SignatureKind) -> &'static str {
    match kind {
        SignatureKind::KeystoneBatch => "batch",
        _ => "single-PCZT",
    }
}

/// Label for a non-change transaction output recipient.
pub fn output_recipient_label(is_ephemeral: bool, address: &str) -> &str {
    if is_ephemeral {
        "ephemeral"
    } else if address.is_empty() {
        "(this wallet)"
    } else {
        address
    }
}

pub fn fallback_route(use_tor: bool) -> &'static str {
    if use_tor { "over Tor" } else { "direct" }
}

pub fn fallback_trust_name(trust: FallbackTrust) -> &'static str {
    match trust {
        FallbackTrust::Verified => "verified",
        FallbackTrust::Untrusted => "untrusted",
        FallbackTrust::Untested | FallbackTrust::Unspecified => "untested",
    }
}

/// 5-column aligned log level tag for known levels; `None` for `Unspecified`.
pub fn log_level_tag(l: LogLevel) -> Option<&'static str> {
    match l {
        LogLevel::Error => Some("ERROR"),
        LogLevel::Warn => Some(" WARN"),
        LogLevel::Info => Some(" INFO"),
        LogLevel::Debug => Some("DEBUG"),
        LogLevel::Trace => Some("TRACE"),
        LogLevel::Unspecified => None,
    }
}

/// Concise Tor status description shared by `daemon status` and TUI endpoints.
pub fn tor_state_summary(tor: &TorStatus, unspecified: &str) -> String {
    match tor.state() {
        TorState::Unspecified => unspecified.to_string(),
        TorState::Disabled => "disabled".to_string(),
        TorState::Bootstrapping => format!("bootstrapping {}%", tor.bootstrap_percent),
        TorState::Ready => "ready".to_string(),
        TorState::Failed => {
            if tor.last_error.is_empty() {
                "failed".to_string()
            } else {
                format!("failed ({})", tor.last_error)
            }
        }
    }
}

/// Lock state string for a key, optionally including unlock expiry.
pub fn key_lock_summary(k: &KeySummary, show_expiry: bool) -> String {
    if k.locked {
        "locked".to_string()
    } else if show_expiry && k.unlock_expires_at > 0 {
        format!("UNLOCKED until {}", format_unix(k.unlock_expires_at))
    } else {
        "UNLOCKED".to_string()
    }
}
