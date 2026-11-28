//! `keys/<key_id>/profile.json` (docs/architecture.md Data model §3).
//!
//! The profile is the one file that describes a key without opening SQLite:
//! how it signs, which pools it may spend from and receive to, its birthday,
//! and how `seed.age` is encrypted. It is written once by `key init` /
//! `key restore` / the import commands, rewritten atomically by migrations,
//! and never contains key material.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::network::Network;
use crate::paths::is_valid_key_id;
use crate::perms;
use crate::{Pool, SigningMode};

/// File name inside the key directory.
pub const PROFILE_FILE: &str = "profile.json";
/// File name of the encrypted entropy (docs/architecture.md Data model §4).
pub const SEED_FILE: &str = "seed.age";
/// File name of the `zcash_client_sqlite` database (docs/architecture.md Data model §5).
pub const WALLET_FILE: &str = "wallet.sqlite";

/// The `schema_version` this build writes and understands.
pub const SCHEMA_VERSION: u32 = 1;

/// What `local-seed` profiles spent from before Sapling spending landed;
/// see [`KeyProfile::upgrade`].
pub const PRE_SAPLING_LOCAL_SEED_SPEND_POOLS: [Pool; 3] =
    [Pool::Orchard, Pool::Ironwood, Pool::Transparent];

/// The only `seed_format` today: an armored age file with one scrypt
/// passphrase recipient over the 32-byte BIP 39 entropy.
pub const SEED_FORMAT_AGE_SCRYPT_V1: &str = "age-scrypt-v1";

/// Mode-specific validated fields of a [`KeyProfile`], making invalid
/// combinations (e.g. `local-seed` without `seed_format` or `birthday_height`,
/// or `signer-only` with `birthday_height`) unrepresentable in memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModeConfig {
    LocalSeed {
        birthday_height: u32,
        seed_format: String,
        seed_fingerprint: [u8; 32],
        account_index: u32,
    },
    SignerOnly {
        seed_format: String,
        seed_fingerprint: [u8; 32],
        account_index: u32,
    },
    KeystoneQr {
        birthday_height: u32,
        seed_fingerprint: [u8; 32],
        device_version: String,
        account_index: u32,
        ufvk: String,
    },
    WatchOnly {
        birthday_height: u32,
        seed_fingerprint: Option<[u8; 32]>,
        account_index: u32,
        ufvk: String,
    },
}

impl ModeConfig {
    pub fn signing_mode(&self) -> SigningMode {
        match self {
            ModeConfig::LocalSeed { .. } => SigningMode::LocalSeed,
            ModeConfig::SignerOnly { .. } => SigningMode::SignerOnly,
            ModeConfig::KeystoneQr { .. } => SigningMode::KeystoneQr,
            ModeConfig::WatchOnly { .. } => SigningMode::WatchOnly,
        }
    }
}

/// One key's validated metadata. On disk this serializes to the flat JSON
/// schema in docs/architecture.md Data model §3 via a private serde DTO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyProfile {
    pub schema_version: u32,
    /// Equals the directory name.
    pub key_id: String,
    /// Must equal the home's network.
    pub network: Network,
    /// RFC 3339, UTC.
    pub created_at: String,
    /// Input selection is restricted to these; empty for `watch-only`.
    pub spend_pools: Vec<Pool>,
    /// Default receivers for `address new`; empty for `signer-only`.
    pub receive_pools: Vec<Pool>,
    pub mode: ModeConfig,
    pub label: Option<String>,
}

/// Wire/disk JSON representation of `profile.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKeyProfile {
    schema_version: u32,
    key_id: String,
    network: Network,
    signing_mode: SigningMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    birthday_height: Option<u32>,
    created_at: String,
    spend_pools: Vec<Pool>,
    #[serde(default)]
    receive_pools: Vec<Pool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seed_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seed_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_version: Option<String>,
    #[serde(default)]
    account_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ufvk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

impl From<&KeyProfile> for RawKeyProfile {
    fn from(p: &KeyProfile) -> Self {
        let (birthday_height, seed_format, seed_fingerprint, device_version, account_index, ufvk) =
            match &p.mode {
                ModeConfig::LocalSeed {
                    birthday_height,
                    seed_format,
                    seed_fingerprint,
                    account_index,
                } => (
                    Some(*birthday_height),
                    Some(seed_format.clone()),
                    Some(hex::encode(seed_fingerprint)),
                    None,
                    *account_index,
                    None,
                ),
                ModeConfig::SignerOnly {
                    seed_format,
                    seed_fingerprint,
                    account_index,
                } => (
                    None,
                    Some(seed_format.clone()),
                    Some(hex::encode(seed_fingerprint)),
                    None,
                    *account_index,
                    None,
                ),
                ModeConfig::KeystoneQr {
                    birthday_height,
                    seed_fingerprint,
                    device_version,
                    account_index,
                    ufvk,
                } => (
                    Some(*birthday_height),
                    None,
                    Some(hex::encode(seed_fingerprint)),
                    Some(device_version.clone()),
                    *account_index,
                    Some(ufvk.clone()),
                ),
                ModeConfig::WatchOnly {
                    birthday_height,
                    seed_fingerprint,
                    account_index,
                    ufvk,
                } => (
                    Some(*birthday_height),
                    None,
                    seed_fingerprint.map(hex::encode),
                    None,
                    *account_index,
                    Some(ufvk.clone()),
                ),
            };
        Self {
            schema_version: p.schema_version,
            key_id: p.key_id.clone(),
            network: p.network,
            signing_mode: p.mode.signing_mode(),
            birthday_height,
            created_at: p.created_at.clone(),
            spend_pools: p.spend_pools.clone(),
            receive_pools: p.receive_pools.clone(),
            seed_format,
            seed_fingerprint,
            device_version,
            account_index,
            ufvk,
            label: p.label.clone(),
        }
    }
}

impl RawKeyProfile {
    fn into_validated(
        self,
        expected_network: Network,
        directory: &str,
    ) -> Result<KeyProfile, ProfileError> {
        if self.schema_version > SCHEMA_VERSION {
            return Err(ProfileError::SchemaTooNew {
                found: self.schema_version,
            });
        }
        if self.schema_version != SCHEMA_VERSION {
            return Err(ProfileError::SchemaUnsupported {
                found: self.schema_version,
            });
        }
        if !is_valid_key_id(&self.key_id) {
            return Err(ProfileError::InvalidKeyId(self.key_id));
        }
        if self.key_id != directory {
            return Err(ProfileError::KeyIdMismatch {
                found: self.key_id,
                directory: directory.to_string(),
            });
        }
        if self.network != expected_network {
            return Err(ProfileError::NetworkMismatch {
                found: self.network,
                expected: expected_network,
            });
        }
        let mode = self.signing_mode;
        let invalid = |detail: &str| ProfileError::Invalid {
            mode,
            detail: detail.to_string(),
        };
        let parse_fp = |fp: &str| -> Result<[u8; 32], ProfileError> {
            if fp.len() == 64 && fp.chars().all(|c| c.is_ascii_hexdigit()) {
                crate::decode_hex_32(fp)
                    .ok_or_else(|| invalid("seed_fingerprint must be 64 hex characters"))
            } else {
                Err(invalid("seed_fingerprint must be 64 hex characters"))
            }
        };
        let require_seed_format = |sf: Option<String>| -> Result<String, ProfileError> {
            match sf {
                Some(f) if f == SEED_FORMAT_AGE_SCRYPT_V1 => Ok(f),
                Some(f) => Err(invalid(&format!("unknown seed_format \"{f}\""))),
                None => Err(invalid("seed_format is required")),
            }
        };
        let require_ufvk = |u: Option<String>| -> Result<String, ProfileError> {
            match u {
                Some(s) if !s.is_empty() => Ok(s),
                _ => Err(invalid("ufvk is required")),
            }
        };
        let mode_cfg = match mode {
            SigningMode::LocalSeed => {
                let birthday_height = self
                    .birthday_height
                    .ok_or_else(|| invalid("birthday_height is required"))?;
                let seed_format = require_seed_format(self.seed_format)?;
                let fp = self
                    .seed_fingerprint
                    .as_deref()
                    .ok_or_else(|| invalid("seed_fingerprint is required"))?;
                ModeConfig::LocalSeed {
                    birthday_height,
                    seed_format,
                    seed_fingerprint: parse_fp(fp)?,
                    account_index: self.account_index,
                }
            }
            SigningMode::SignerOnly => {
                if self.birthday_height.is_some() {
                    return Err(invalid("birthday_height must be absent"));
                }
                let seed_format = require_seed_format(self.seed_format)?;
                let fp = self
                    .seed_fingerprint
                    .as_deref()
                    .ok_or_else(|| invalid("seed_fingerprint is required"))?;
                if !self.receive_pools.is_empty() {
                    return Err(invalid("receive_pools must be empty"));
                }
                ModeConfig::SignerOnly {
                    seed_format,
                    seed_fingerprint: parse_fp(fp)?,
                    account_index: self.account_index,
                }
            }
            SigningMode::KeystoneQr => {
                let birthday_height = self
                    .birthday_height
                    .ok_or_else(|| invalid("birthday_height is required"))?;
                if self.seed_format.is_some() {
                    return Err(invalid("seed_format must be absent"));
                }
                let fp = self
                    .seed_fingerprint
                    .as_deref()
                    .ok_or_else(|| invalid("seed_fingerprint is required"))?;
                let ufvk = require_ufvk(self.ufvk)?;
                let device_version = self
                    .device_version
                    .ok_or_else(|| invalid("device_version is required"))?;
                ModeConfig::KeystoneQr {
                    birthday_height,
                    seed_fingerprint: parse_fp(fp)?,
                    device_version,
                    account_index: self.account_index,
                    ufvk,
                }
            }
            SigningMode::WatchOnly => {
                let birthday_height = self
                    .birthday_height
                    .ok_or_else(|| invalid("birthday_height is required"))?;
                if self.seed_format.is_some() {
                    return Err(invalid("seed_format must be absent"));
                }
                let seed_fingerprint =
                    self.seed_fingerprint.as_deref().map(parse_fp).transpose()?;
                let ufvk = require_ufvk(self.ufvk)?;
                if !self.spend_pools.is_empty() {
                    return Err(invalid("spend_pools must be empty"));
                }
                ModeConfig::WatchOnly {
                    birthday_height,
                    seed_fingerprint,
                    account_index: self.account_index,
                    ufvk,
                }
            }
        };
        Ok(KeyProfile {
            schema_version: self.schema_version,
            key_id: self.key_id,
            network: self.network,
            created_at: self.created_at,
            spend_pools: self.spend_pools,
            receive_pools: self.receive_pools,
            mode: mode_cfg,
            label: self.label,
        })
    }
}

/// Why a profile could not be read, written or accepted.
#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error("cannot read {path}: {source}", path = .path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot write {path}: {source}", path = .path.display())]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{path}: {source}", path = .path.display())]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error(
        "profile.json schema_version {found} is newer than this daemon understands ({SCHEMA_VERSION}); upgrade gygesd"
    )]
    SchemaTooNew { found: u32 },
    #[error("profile.json schema_version {found} is not supported")]
    SchemaUnsupported { found: u32 },
    #[error("profile.json key_id \"{found}\" does not match its directory \"{directory}\"")]
    KeyIdMismatch { found: String, directory: String },
    #[error("key id \"{0}\" is invalid; expected ^[a-z0-9][a-z0-9_-]{{0,31}}$")]
    InvalidKeyId(String),
    #[error("profile.json is for {found} but this home is {expected}")]
    NetworkMismatch { found: Network, expected: Network },
    #[error("profile.json ({mode}): {detail}")]
    Invalid { mode: SigningMode, detail: String },
}

impl KeyProfile {
    /// Read, parse, and validate `path` against `expected_network` and `directory`.
    pub fn load_validated(
        path: &Path,
        expected_network: Network,
        directory: &str,
    ) -> Result<Self, ProfileError> {
        let text = std::fs::read_to_string(path).map_err(|source| ProfileError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let raw: RawKeyProfile =
            serde_json::from_str(&text).map_err(|source| ProfileError::Parse {
                path: path.to_path_buf(),
                source,
            })?;
        raw.into_validated(expected_network, directory)
    }

    /// Parse and validate JSON text against `expected_network` and `directory`.
    pub fn parse_validated(
        text: &str,
        expected_network: Network,
        directory: &str,
    ) -> Result<Self, ProfileError> {
        let raw: RawKeyProfile =
            serde_json::from_str(text).map_err(|source| ProfileError::Parse {
                path: PathBuf::from(PROFILE_FILE),
                source,
            })?;
        raw.into_validated(expected_network, directory)
    }

    /// Verify identity invariants (schema version, key id grammar, directory,
    /// network, pool restrictions) before saving a constructed profile.
    pub fn validate(&self, expected_network: Network, directory: &str) -> Result<(), ProfileError> {
        RawKeyProfile::from(self)
            .into_validated(expected_network, directory)
            .map(drop)
    }

    /// Write `path` atomically: a `0600` temporary in the same directory,
    /// then rename over the destination.
    pub fn save(&self, path: &Path) -> Result<(), ProfileError> {
        let write = |source| ProfileError::Write {
            path: path.to_path_buf(),
            source,
        };
        let raw = RawKeyProfile::from(self);
        let mut text =
            serde_json::to_string_pretty(&raw).map_err(|e| write(io::Error::other(e)))?;
        text.push('\n');
        perms::write_private_atomic(path, text.as_bytes()).map_err(write)
    }

    /// Bring a profile written by an older build up to date, in memory;
    /// `true` when something changed and the caller should save it.
    pub fn upgrade(&mut self) -> bool {
        if self.signing_mode() == SigningMode::LocalSeed
            && self.spend_pools == PRE_SAPLING_LOCAL_SEED_SPEND_POOLS
        {
            self.spend_pools = Pool::ALL.to_vec();
            return true;
        }
        false
    }

    pub fn signing_mode(&self) -> SigningMode {
        self.mode.signing_mode()
    }

    pub fn birthday_height(&self) -> Option<u32> {
        match &self.mode {
            ModeConfig::LocalSeed {
                birthday_height, ..
            }
            | ModeConfig::KeystoneQr {
                birthday_height, ..
            }
            | ModeConfig::WatchOnly {
                birthday_height, ..
            } => Some(*birthday_height),
            ModeConfig::SignerOnly { .. } => None,
        }
    }

    pub fn seed_format(&self) -> Option<&str> {
        match &self.mode {
            ModeConfig::LocalSeed { seed_format, .. }
            | ModeConfig::SignerOnly { seed_format, .. } => Some(seed_format),
            ModeConfig::KeystoneQr { .. } | ModeConfig::WatchOnly { .. } => None,
        }
    }

    pub fn seed_fingerprint(&self) -> Option<[u8; 32]> {
        match &self.mode {
            ModeConfig::LocalSeed {
                seed_fingerprint, ..
            }
            | ModeConfig::SignerOnly {
                seed_fingerprint, ..
            }
            | ModeConfig::KeystoneQr {
                seed_fingerprint, ..
            } => Some(*seed_fingerprint),
            ModeConfig::WatchOnly {
                seed_fingerprint, ..
            } => *seed_fingerprint,
        }
    }

    pub fn seed_fingerprint_hex(&self) -> Option<String> {
        self.seed_fingerprint().map(hex::encode)
    }

    pub fn device_version(&self) -> Option<&str> {
        match &self.mode {
            ModeConfig::KeystoneQr { device_version, .. } => Some(device_version),
            _ => None,
        }
    }

    pub fn account_index(&self) -> u32 {
        match &self.mode {
            ModeConfig::LocalSeed { account_index, .. }
            | ModeConfig::SignerOnly { account_index, .. }
            | ModeConfig::KeystoneQr { account_index, .. }
            | ModeConfig::WatchOnly { account_index, .. } => *account_index,
        }
    }

    pub fn ufvk(&self) -> Option<&str> {
        match &self.mode {
            ModeConfig::KeystoneQr { ufvk, .. } | ModeConfig::WatchOnly { ufvk, .. } => Some(ufvk),
            ModeConfig::LocalSeed { .. } | ModeConfig::SignerOnly { .. } => None,
        }
    }

    /// Whether this mode keeps `seed.age`.
    pub fn has_seed_file(&self) -> bool {
        matches!(
            self.mode,
            ModeConfig::LocalSeed { .. } | ModeConfig::SignerOnly { .. }
        )
    }

    /// Whether this mode keeps `wallet.sqlite`.
    pub fn has_wallet(&self) -> bool {
        !matches!(self.mode, ModeConfig::SignerOnly { .. })
    }
}

/// `t` as Unix seconds (0 before the epoch, saturating far after it).
pub fn unix_secs(t: std::time::SystemTime) -> i64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Now as Unix seconds.
pub fn unix_now() -> i64 {
    unix_secs(std::time::SystemTime::now())
}

/// `SystemTime::now()` as RFC 3339 with second precision.
pub fn now_rfc3339() -> String {
    humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_seed() -> KeyProfile {
        KeyProfile {
            schema_version: SCHEMA_VERSION,
            key_id: "main".into(),
            network: Network::Mainnet,
            created_at: "2026-10-20T10:00:00Z".into(),
            spend_pools: vec![Pool::Orchard, Pool::Transparent],
            receive_pools: vec![Pool::Orchard, Pool::Sapling, Pool::Transparent],
            mode: ModeConfig::LocalSeed {
                birthday_height: 2_650_000,
                seed_format: SEED_FORMAT_AGE_SCRYPT_V1.into(),
                seed_fingerprint: [0xf0; 32],
                account_index: 0,
            },
            label: Some("Main wallet".into()),
        }
    }

    fn raw_local_seed() -> RawKeyProfile {
        RawKeyProfile::from(&local_seed())
    }

    #[test]
    fn data_model_example_parses_and_validates() {
        let doc = include_str!("../../../docs/architecture.md");
        let part = doc.find("\n## Data model\n").expect("Data model part");
        let section = doc[part..]
            .find("### 3. `profile.json`")
            .expect("section 3")
            + part;
        let start = doc[section..].find("```json\n").expect("json block") + section + 8;
        let end = doc[start..].find("```").expect("closed") + start;
        let text = doc[start..end].replace("f0a1…", &"f0a1".repeat(16));
        let p = KeyProfile::parse_validated(&text, Network::Mainnet, "main").unwrap();
        assert_eq!(p.signing_mode(), SigningMode::LocalSeed);
        assert_eq!(p.birthday_height(), Some(2_650_000));
        assert_eq!(p.seed_format(), Some(SEED_FORMAT_AGE_SCRYPT_V1));
    }

    #[test]
    fn round_trips_through_disk_with_private_mode() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PROFILE_FILE);
        let p = local_seed();
        p.save(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(!path.with_extension("json.tmp").exists());
        let back = KeyProfile::load_validated(&path, Network::Mainnet, "main").unwrap();
        assert_eq!(back, p);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("null"), "{text}");
        assert!(!text.contains("device_version"), "{text}");
    }

    #[test]
    fn unknown_fields_and_bad_json_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PROFILE_FILE);
        std::fs::write(&path, "{\"schema_version\": 1, \"bogus\": 1}").unwrap();
        assert!(matches!(
            KeyProfile::load_validated(&path, Network::Mainnet, "main"),
            Err(ProfileError::Parse { .. })
        ));
        assert!(matches!(
            KeyProfile::load_validated(&dir.path().join("missing.json"), Network::Mainnet, "main"),
            Err(ProfileError::Read { .. })
        ));
    }

    #[test]
    fn identity_checks() {
        let p = raw_local_seed();
        p.clone().into_validated(Network::Mainnet, "main").unwrap();
        assert!(matches!(
            p.clone().into_validated(Network::Testnet, "main"),
            Err(ProfileError::NetworkMismatch { .. })
        ));
        assert!(matches!(
            p.clone().into_validated(Network::Mainnet, "other"),
            Err(ProfileError::KeyIdMismatch { .. })
        ));
        let mut newer = p.clone();
        newer.schema_version = SCHEMA_VERSION + 1;
        assert!(matches!(
            newer.into_validated(Network::Mainnet, "main"),
            Err(ProfileError::SchemaTooNew { .. })
        ));
        let mut bad_id = p;
        bad_id.key_id = "Main".into();
        assert!(matches!(
            bad_id.into_validated(Network::Mainnet, "Main"),
            Err(ProfileError::InvalidKeyId(_))
        ));
    }

    #[test]
    fn per_mode_rules() {
        let base = raw_local_seed();

        let mut no_birthday = base.clone();
        no_birthday.birthday_height = None;
        assert!(
            no_birthday
                .into_validated(Network::Mainnet, "main")
                .is_err()
        );

        let mut bad_format = base.clone();
        bad_format.seed_format = Some("age-argon2".into());
        assert!(bad_format.into_validated(Network::Mainnet, "main").is_err());

        let mut no_fp = base.clone();
        no_fp.seed_fingerprint = None;
        assert!(no_fp.into_validated(Network::Mainnet, "main").is_err());

        // signer-only
        let mut signer = base.clone();
        signer.signing_mode = SigningMode::SignerOnly;
        signer.birthday_height = None;
        signer.receive_pools.clear();
        signer.spend_pools = vec![Pool::Orchard, Pool::Sapling, Pool::Transparent];
        let valid_signer = signer
            .clone()
            .into_validated(Network::Mainnet, "main")
            .unwrap();
        assert!(!valid_signer.has_wallet() && valid_signer.has_seed_file());
        let mut signer_with_birthday = signer;
        signer_with_birthday.birthday_height = Some(1);
        assert!(
            signer_with_birthday
                .into_validated(Network::Mainnet, "main")
                .is_err()
        );

        // watch-only
        let mut watch = base.clone();
        watch.signing_mode = SigningMode::WatchOnly;
        watch.seed_format = None;
        watch.seed_fingerprint = None;
        watch.spend_pools.clear();
        watch.ufvk = Some("uview1x".into());
        let valid_watch = watch
            .clone()
            .into_validated(Network::Mainnet, "main")
            .unwrap();
        assert!(!valid_watch.has_seed_file() && valid_watch.has_wallet());
        let mut watch_spends = watch.clone();
        watch_spends.spend_pools = vec![Pool::Orchard];
        assert!(
            watch_spends
                .into_validated(Network::Mainnet, "main")
                .is_err()
        );
        let mut watch_no_ufvk = watch;
        watch_no_ufvk.ufvk = None;
        assert!(
            watch_no_ufvk
                .into_validated(Network::Mainnet, "main")
                .is_err()
        );

        // keystone-qr
        let mut keystone = base.clone();
        keystone.signing_mode = SigningMode::KeystoneQr;
        keystone.seed_format = None;
        keystone.ufvk = Some("uview1x".into());
        keystone.device_version = Some("2.1.0".into());
        keystone.receive_pools = vec![Pool::Orchard, Pool::Transparent];
        keystone
            .clone()
            .into_validated(Network::Mainnet, "main")
            .unwrap();
        keystone.device_version = None;
        assert!(keystone.into_validated(Network::Mainnet, "main").is_err());

        // Ironwood
        let mut ironwood = base;
        ironwood.spend_pools.push(Pool::Ironwood);
        ironwood.into_validated(Network::Mainnet, "main").unwrap();
    }
}
