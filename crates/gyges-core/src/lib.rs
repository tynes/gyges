//! Daemon-side wallet logic (docs/architecture.md Components §2, docs/architecture.md Data model).
//!
//! Components, each with its own module:
//! * [`registry::KeyRegistry`] – enumerates `keys/<id>/profile.json`, owns one
//!   `WalletDb` per key, validates permissions at startup (Q-S7);
//! * [`vault::manager::VaultManager`] – `seed.age` encryption, connection- and
//!   daemon-scoped unlocks with idle TTL, per-key back-off (Q-S1…S3, Q-S5);
//! * [`sync`] – the per-key state machine's types and the scan, transparent
//!   indexing and rewind steps over `gyges_chain` (docs/architecture.md Sync); the scheduler
//!   that drives them lives in `gygesd`;
//! * [`tx`] – proposal → PCZT roles → raw transaction (Q-K3, Q-K4, Q-K7);
//!   the daemon streams the steps and broadcasts;
//! * [`db::tex`] – the durable ZIP 320 queue's rows (Q-T1…T3); the
//!   broadcaster that drives them lives in `gygesd`;
//! * [`log::Sensitive`] – the redaction wrapper every address, amount, memo,
//!   txid and secret goes through before it can reach a log line (Q-O1).

#![forbid(unsafe_code)]

pub mod addresses;
pub mod balance;
pub mod birthday;
pub mod config;
pub mod db;
pub mod handoff;
pub mod history;
pub mod keystone;
pub mod log;
pub mod mempool;
pub mod network;
pub mod paths;
pub mod pczt_io;
pub mod perms;
pub mod profile;
pub mod recovery;
pub mod registry;
pub mod sync;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;
pub mod tx;
pub mod vault;

pub use addresses::AddressError;
pub use birthday::{BirthdayError, ResolvedBirthday};
pub use config::{Config, ConfigError};
pub use history::HistoryError;
pub use log::Sensitive;
pub use network::{ConsensusParams, Network};
pub use paths::Home;
pub use pczt_io::PcztError;
pub use profile::{KeyProfile, ModeConfig, ProfileError};
pub use registry::{KeyEntry, KeyRegistry, NewLocalSeedKey, RegistryError};
pub use sync::{KeyProgress, StallReason, SyncError, SyncState};
pub use tx::{Provers, TxError};
pub use vault::manager::VaultManager;

/// How a key profile signs (docs/architecture.md Data model `profile.json`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SigningMode {
    /// `seed.age` on disk, unlocked with a passphrase.
    LocalSeed,
    /// Keystone 3 Pro over BC-UR QR codes.
    KeystoneQr,
    /// UFVK only; can create and (for Orchard) prove, never sign.
    WatchOnly,
    /// `seed.age` without `wallet.sqlite`; the `--airgapped` signing box (Q-K5).
    SignerOnly,
}

impl std::fmt::Display for SigningMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SigningMode::LocalSeed => "local-seed",
            SigningMode::KeystoneQr => "keystone-qr",
            SigningMode::WatchOnly => "watch-only",
            SigningMode::SignerOnly => "signer-only",
        })
    }
}

/// Shielded and transparent pools, as data rather than code paths (Q-D7).
/// The variant order is the order `notes` lists a transaction's outputs in.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Pool {
    #[default]
    Transparent,
    Sapling,
    Orchard,
    Ironwood,
}

impl Pool {
    /// Every pool, in the order a new profile lists them.
    pub const ALL: [Pool; 4] = [
        Pool::Orchard,
        Pool::Ironwood,
        Pool::Sapling,
        Pool::Transparent,
    ];

    /// The profile and CLI spelling (the serde one): `ironwood`, `sapling`, …
    pub fn as_str(self) -> &'static str {
        match self {
            Pool::Transparent => "transparent",
            Pool::Sapling => "sapling",
            Pool::Orchard => "orchard",
            Pool::Ironwood => "ironwood",
        }
    }

    /// [`Pool::as_str`] back to the pool, ignoring case.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|p| p.as_str().eq_ignore_ascii_case(s))
    }
}

impl From<Pool> for zcash_protocol::PoolType {
    fn from(pool: Pool) -> Self {
        use zcash_protocol::{PoolType, ShieldedPool};
        match pool {
            Pool::Transparent => PoolType::Transparent,
            Pool::Sapling => PoolType::Shielded(ShieldedPool::Sapling),
            Pool::Orchard => PoolType::Shielded(ShieldedPool::Orchard),
            Pool::Ironwood => PoolType::Shielded(ShieldedPool::Ironwood),
        }
    }
}

impl From<zcash_protocol::PoolType> for Pool {
    fn from(pool: zcash_protocol::PoolType) -> Self {
        use zcash_protocol::{PoolType, ShieldedPool};
        match pool {
            PoolType::Transparent => Pool::Transparent,
            PoolType::Shielded(ShieldedPool::Sapling) => Pool::Sapling,
            PoolType::Shielded(ShieldedPool::Orchard) => Pool::Orchard,
            PoolType::Shielded(ShieldedPool::Ironwood) => Pool::Ironwood,
        }
    }
}

impl From<orchard::ValuePool> for Pool {
    fn from(pool: orchard::ValuePool) -> Self {
        match pool {
            orchard::ValuePool::Orchard => Pool::Orchard,
            orchard::ValuePool::Ironwood => Pool::Ironwood,
        }
    }
}

/// Decode a 64-character hex string into 32 raw bytes (no reversal).
pub fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}

/// `N` bytes of operating-system randomness (`getrandom`), for keys,
/// tokens and ids. Panics only if the OS has none, like [`registry::Rng`].
pub fn random_bytes<const N: usize>() -> [u8; N] {
    use rand::Rng as _;
    let mut bytes = [0u8; N];
    registry::Rng::default().fill_bytes(&mut bytes);
    bytes
}

/// States of a `tex_queue` row (Q-T1, Q-T2; docs/architecture.md Data model §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TexState {
    Built,
    Step1Broadcast,
    Step2Broadcast,
    Step1Mined,
    Step2Mined,
    Step2Failed,
    Expired,
    Failed,
    Aborted,
}

impl TexState {
    pub const ALL: [TexState; 9] = [
        TexState::Built,
        TexState::Step1Broadcast,
        TexState::Step2Broadcast,
        TexState::Step1Mined,
        TexState::Step2Mined,
        TexState::Step2Failed,
        TexState::Expired,
        TexState::Failed,
        TexState::Aborted,
    ];

    /// The `state` column value and the CLI spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            TexState::Built => "built",
            TexState::Step1Broadcast => "step1_broadcast",
            TexState::Step2Broadcast => "step2_broadcast",
            TexState::Step1Mined => "step1_mined",
            TexState::Step2Mined => "step2_mined",
            TexState::Step2Failed => "step2_failed",
            TexState::Expired => "expired",
            TexState::Failed => "failed",
            TexState::Aborted => "aborted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == s)
    }

    /// Nothing the queue can do with the row any more. `Step2Failed` is
    /// not terminal: `tx resume` rebuilds its second step.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            TexState::Step2Mined | TexState::Expired | TexState::Failed | TexState::Aborted
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_names_match_serde_and_parse_back() {
        for pool in Pool::ALL {
            let serde = serde_json::to_string(&pool).unwrap();
            assert_eq!(serde, format!("\"{}\"", pool.as_str()));
            assert_eq!(Pool::parse(pool.as_str()), Some(pool));
            assert_eq!(Pool::parse(&pool.as_str().to_uppercase()), Some(pool));
        }
        assert_eq!(Pool::parse("coins"), None);
    }
}
