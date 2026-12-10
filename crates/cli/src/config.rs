//! Evaluator-authored campaign configuration.
//!
//! Every value here is supplied by the evaluator running this CLI, never by
//! a candidate. The file's own path is passed on the command line; nothing
//! in its contents is derived from candidate output.
//!
//! # The kind-to-executable binding (internal issue #23, folded into internal #25)
//!
//! `[approved_executable]` entries are what closes internal issue #23: a
//! `CandidateKind` label is not, by itself, bound to any particular
//! executable — `run_candidate` accepts whatever staged worker it is handed
//! and records the identity the *caller* requested, not one it derived from
//! the worker's own bytes. Binding a kind to bytes has to happen at the
//! layer that already owns "which worker corresponds to which kind" — this
//! CLI, not the trusted `provably-fast-replay` library, which correctly has
//! no opinion on that question (its callers are the evaluator's own
//! orchestration code, by design; see `crates/replay/README.md`).
//!
//! `commands::candidate::run` checks a staged worker's digest against this
//! table *before* calling `run_candidate`, so a worker that does not match
//! its claimed kind is refused before it is ever executed, not merely
//! flagged after the fact. The check is mandatory: a kind with no approval
//! entry cannot be run at all, not merely run unchecked — a campaign that
//! never opted a kind in this way is a campaign that cannot run it.

use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use provably_fast_artifacts::{
    digest, verification_key_of, CampaignAuthorization, ATTESTATION_DOMAIN,
    ATTESTATION_KEY_PURPOSE, SCHEMA_VERSION, SIGNATURE_ALGORITHM_ED25519,
};
use provably_fast_candidates::CandidateKind;
use provably_fast_replay::{ExecutionLimits, MAX_CANDIDATE_OUTPUT_BYTES};

use crate::kv::{KvError, KvMap};

#[derive(Debug)]
pub enum ConfigError {
    Io(std::io::Error),
    Kv(KvError),
    Artifact(provably_fast_artifacts::ArtifactError),
    /// The key file is not exactly 32 bytes, or 64 hex characters decoding to
    /// 32 bytes.
    KeyFileMalformed {
        path: PathBuf,
    },
    /// The key file is readable, or writable, by a principal other than its
    /// owner. Refused unconditionally: a campaign secret readable by any
    /// other local account is not meaningfully secret.
    KeyFilePermissive {
        path: PathBuf,
        mode: u32,
    },
    UnknownCandidateKind {
        id: String,
    },
    InvalidDigest {
        key: String,
    },
    AuthorizationDigestMismatch {
        configured: String,
        derived: String,
    },
    /// A key outside the fixed schema and the `approved_executable.*`
    /// namespace. Refused rather than ignored: a typo in an optional key
    /// (`timeout_sec` for `timeout_secs`) would otherwise silently fall back
    /// to that key's default instead of erroring, running the candidate
    /// under a limit the evaluator never actually chose.
    UnrecognizedKey {
        key: String,
    },
    /// The secret key file decodes to 32 all-zero bytes: a publicly known
    /// value, not merely an unlikely one — `CampaignSigner::new` would
    /// refuse it too (`ReplayError::InvalidInput`), but checked here, at
    /// config load, this is an operator mistake this evaluator can catch and
    /// classify as `USAGE` itself, rather than reaching `error.rs` as a bare
    /// `ReplayError::InvalidInput` indistinguishable there from corrupt
    /// retained evidence.
    SecretKeyIsAllZero {
        path: PathBuf,
    },
    /// `output_bytes` exceeds `MAX_CANDIDATE_OUTPUT_BYTES`. `run_candidate`
    /// enforces the same ceiling and would refuse this campaign's very first
    /// attempt with `ReplayError::InvalidInput` — checked here instead so
    /// the mistake is caught, and classified `USAGE`, before any worker
    /// runs, not after.
    OutputBytesTooLarge {
        value: u64,
        max: u64,
    },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "config I/O error: {e}"),
            Self::Kv(e) => write!(f, "config parse error: {e}"),
            Self::Artifact(e) => write!(f, "config artifact error: {e}"),
            Self::KeyFileMalformed { path } => write!(
                f,
                "key file {} must contain exactly 32 raw bytes or 64 hex characters",
                path.display()
            ),
            Self::KeyFilePermissive { path, mode } => write!(
                f,
                "key file {} has mode {mode:04o}; it must be readable by its owner only (0600)",
                path.display()
            ),
            Self::UnknownCandidateKind { id } => write!(f, "unknown candidate kind id: {id}"),
            Self::InvalidDigest { key } => write!(f, "{key}: not a 64-character hex sha256 digest"),
            Self::AuthorizationDigestMismatch {
                configured,
                derived,
            } => write!(
                f,
                "authorization_digest={configured} does not match the campaign authorization derived from the signing key ({derived})"
            ),
            Self::UnrecognizedKey { key } => write!(
                f,
                "unrecognized configuration key {key} (not part of the fixed schema or \
                 approved_executable.*)"
            ),
            Self::SecretKeyIsAllZero { path } => write!(
                f,
                "key file {} decodes to an all-zero seed, a publicly known value",
                path.display()
            ),
            Self::OutputBytesTooLarge { value, max } => write!(
                f,
                "output_bytes={value} exceeds the {max}-byte ceiling every retained buffer must fit within"
            ),
        }
    }
}
impl std::error::Error for ConfigError {}
impl From<std::io::Error> for ConfigError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<KvError> for ConfigError {
    fn from(value: KvError) -> Self {
        Self::Kv(value)
    }
}
impl From<provably_fast_artifacts::ArtifactError> for ConfigError {
    fn from(value: provably_fast_artifacts::ArtifactError) -> Self {
        Self::Artifact(value)
    }
}

/// One evaluator-authored campaign's full configuration.
///
/// `Debug` is implemented by hand, never derived: a derived impl would print
/// `secret_key` verbatim, and this type's whole job is to keep that value out
/// of anything that gets logged.
pub struct Campaign {
    pub authorization: CampaignAuthorization,
    pub secret_key: [u8; 32],
    pub baseline_root: PathBuf,
    pub ledger_root: PathBuf,
    pub executable_store_root: PathBuf,
    pub limits: ExecutionLimits,
    /// `CandidateKind::id()` -> the one executable digest approved to
    /// produce that kind. Checked by `cmd_candidate::run` before staging a
    /// worker; see this module's doc comment.
    approved_executables: Vec<(String, String)>,
}

/// The public campaign inputs needed by read-only verification and recovery.
///
/// These commands never sign or execute anything. They need the authorization
/// identity, retained-data roots, and current executable approvals so records
/// receive the same complete checks without access to campaign signing
/// authority. Keeping this loader separate makes terminal evidence replayable
/// after the signing key is intentionally destroyed.
#[derive(Debug)]
pub struct RecoveryCampaign {
    pub authorization: provably_fast_artifacts::AuthorizationIdentity,
    pub baseline_root: PathBuf,
    pub ledger_root: PathBuf,
    pub executable_store_root: PathBuf,
    approved_executables: Vec<(String, String)>,
}

pub(crate) trait ExecutableApprovalPolicy {
    fn approved_executable(&self, kind: CandidateKind) -> Option<&str>;
}

impl std::fmt::Debug for Campaign {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Campaign")
            .field("authorization", &self.authorization)
            .field("secret_key", &"<redacted>")
            .field("baseline_root", &self.baseline_root)
            .field("ledger_root", &self.ledger_root)
            .field("executable_store_root", &self.executable_store_root)
            .field("limits", &self.limits)
            .field("approved_executables", &self.approved_executables)
            .finish()
    }
}

/// Every key `Campaign::load` recognizes outside the `approved_executable.*`
/// namespace. Kept as one list, next to `load`, so a new fixed key added
/// there and forgotten here fails loudly (via `an_unrecognized_key_is_
/// refused_rather_than_silently_ignored`) instead of being silently accepted
/// forever.
const KNOWN_KEYS: &[&str] = &[
    "secret_key_path",
    "authorization_digest",
    "authorization_id",
    "baseline_root",
    "ledger_root",
    "executable_store_root",
    "timeout_secs",
    "cpu_seconds",
    "memory_bytes",
    "file_bytes",
    "output_bytes",
];

impl Campaign {
    pub fn load(config_path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(config_path)?;
        let map = KvMap::parse(&text)?;

        if let Some(unrecognized) = map
            .keys()
            .find(|k| !KNOWN_KEYS.contains(k) && !k.starts_with("approved_executable."))
        {
            return Err(ConfigError::UnrecognizedKey {
                key: unrecognized.to_owned(),
            });
        }

        let key_file = PathBuf::from(map.require("secret_key_path")?);
        let secret_key = read_key_file(&key_file)?;
        // `CampaignSigner::new` refuses this too, but as a bare
        // `ReplayError::InvalidInput` that `error.rs` cannot distinguish
        // from corrupt retained evidence (see this module's doc comment on
        // `SecretKeyIsAllZero`). Checked here so it is caught, and
        // classified `USAGE`, before this evaluator ever signs anything.
        if secret_key == [0_u8; 32] {
            return Err(ConfigError::SecretKeyIsAllZero { path: key_file });
        }

        let authorization = CampaignAuthorization {
            schema_version: SCHEMA_VERSION,
            authorization_id: map.require("authorization_id")?.to_owned(),
            signature_algorithm: SIGNATURE_ALGORITHM_ED25519.to_owned(),
            key_purpose: ATTESTATION_KEY_PURPOSE.to_owned(),
            domain: ATTESTATION_DOMAIN.to_owned(),
            verification_key: verification_key_of(&secret_key),
        };
        let derived_authorization = digest(&authorization)?;
        if let Some(configured) = map.get("authorization_digest") {
            let configured = configured.to_ascii_lowercase();
            if !is_sha256_hex(&configured) {
                return Err(ConfigError::InvalidDigest {
                    key: "authorization_digest".to_owned(),
                });
            }
            if configured != derived_authorization {
                return Err(ConfigError::AuthorizationDigestMismatch {
                    configured,
                    derived: derived_authorization,
                });
            }
        }

        // Normalized to lowercase here, once, rather than compared
        // case-insensitively at every call site: `ExecutableStore` and this
        // ledger both derive digests as lowercase hex
        // (`ResultIdentity::hex()`), so a pin authored in uppercase (a valid
        // SHA-256 hex encoding either way) would otherwise never match a
        // staged executable's identity, silently rejecting the exact
        // executable the campaign meant to approve.
        let approved_executables = parse_approved_executables(&map)?;

        let default_limits = ExecutionLimits::default();
        // Validated as the `u64` it was parsed as, before any narrowing
        // cast to `usize` — not after. `usize` is 32 bits on a 32-bit
        // target, so a value like `4294967297` (`u32::MAX as u64 + 2`)
        // would silently truncate to `1` under an `as usize` cast performed
        // first, passing a ceiling check that ran against the already-
        // truncated value instead of the one the evaluator actually wrote.
        // `MAX_CANDIDATE_OUTPUT_BYTES` (8 MiB) fits in `usize` on every
        // realistic target this project runs on, so once `output_bytes_raw`
        // is checked against it here, the cast below can never truncate.
        let output_bytes_raw =
            optional_u64(&map, "output_bytes")?.unwrap_or(default_limits.output_bytes as u64);
        // `run_candidate` enforces the same ceiling but as a bare
        // `ReplayError::InvalidInput` (see `OutputBytesTooLarge`'s doc
        // comment) — checked here so a campaign that could never
        // successfully run an attempt is refused at config load, not after
        // wasting one.
        if output_bytes_raw > MAX_CANDIDATE_OUTPUT_BYTES as u64 {
            return Err(ConfigError::OutputBytesTooLarge {
                value: output_bytes_raw,
                max: MAX_CANDIDATE_OUTPUT_BYTES as u64,
            });
        }
        let limits = ExecutionLimits {
            timeout: Duration::from_secs(
                optional_u64(&map, "timeout_secs")?.unwrap_or(default_limits.timeout.as_secs()),
            ),
            cpu_seconds: optional_u64(&map, "cpu_seconds")?.unwrap_or(default_limits.cpu_seconds),
            memory_bytes: optional_u64(&map, "memory_bytes")?
                .unwrap_or(default_limits.memory_bytes),
            file_bytes: optional_u64(&map, "file_bytes")?.unwrap_or(default_limits.file_bytes),
            output_bytes: output_bytes_raw as usize,
        };

        Ok(Self {
            authorization,
            secret_key,
            baseline_root: PathBuf::from(map.require("baseline_root")?),
            ledger_root: PathBuf::from(map.require("ledger_root")?),
            executable_store_root: PathBuf::from(map.require("executable_store_root")?),
            limits,
            approved_executables,
        })
    }

    /// The one digest approved to produce `kind`, if the campaign has pinned
    /// one. `None` means this campaign cannot run `kind` at all — enforcement
    /// is mandatory, not opt-in (see this module's doc comment and
    /// internal issue #23/internal #25): `commands::candidate::run` refuses to stage or
    /// execute a worker for a kind with no approval entry, rather than
    /// treating the absence as "this campaign never opted in."
    pub fn approved_executable(&self, kind: CandidateKind) -> Option<&str> {
        self.approved_executables
            .iter()
            .find(|(id, _)| id == kind.id())
            .map(|(_, digest)| digest.as_str())
    }
}

impl ExecutableApprovalPolicy for Campaign {
    fn approved_executable(&self, kind: CandidateKind) -> Option<&str> {
        self.approved_executable(kind)
    }
}

impl RecoveryCampaign {
    pub fn load(config_path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(config_path)?;
        let map = KvMap::parse(&text)?;
        if let Some(unrecognized) = map
            .keys()
            .find(|k| !KNOWN_KEYS.contains(k) && !k.starts_with("approved_executable."))
        {
            return Err(ConfigError::UnrecognizedKey {
                key: unrecognized.to_owned(),
            });
        }

        if map.get("secret_key_path").is_some() {
            let campaign = Campaign::load(config_path)?;
            return Ok(Self {
                authorization: provably_fast_artifacts::AuthorizationIdentity::sha256(digest(
                    &campaign.authorization,
                )?)?,
                baseline_root: campaign.baseline_root,
                ledger_root: campaign.ledger_root,
                executable_store_root: campaign.executable_store_root,
                approved_executables: campaign.approved_executables,
            });
        }
        let configured = map.require("authorization_digest")?;
        let configured = configured.to_ascii_lowercase();
        if !is_sha256_hex(&configured) {
            return Err(ConfigError::InvalidDigest {
                key: "authorization_digest".to_owned(),
            });
        }
        Ok(Self {
            authorization: provably_fast_artifacts::AuthorizationIdentity::sha256(configured)?,
            baseline_root: recovery_root(config_path, map.require("baseline_root")?)?,
            ledger_root: recovery_root(config_path, map.require("ledger_root")?)?,
            executable_store_root: recovery_root(
                config_path,
                map.require("executable_store_root")?,
            )?,
            approved_executables: parse_approved_executables(&map)?,
        })
    }
}

/// Resolve a keyless recovery root relative to the config that names it.
///
/// Signing/execution configs still flow through [`Campaign::load`] and retain
/// their absolute-path contract. Only public, keyless recovery configs gain
/// this portable form, and every relative target must already exist so
/// canonicalization fails closed before retained evidence is opened.
fn recovery_root(config_path: &Path, value: &str) -> Result<PathBuf, ConfigError> {
    let configured = PathBuf::from(value);
    if configured.is_absolute() {
        return Ok(configured);
    }
    let parent = config_path.parent().unwrap_or_else(|| Path::new("."));
    Ok(fs::canonicalize(parent.join(configured))?)
}

impl ExecutableApprovalPolicy for RecoveryCampaign {
    fn approved_executable(&self, kind: CandidateKind) -> Option<&str> {
        self.approved_executables
            .iter()
            .find(|(id, _)| id == kind.id())
            .map(|(_, digest)| digest.as_str())
    }
}

/// Invariant: every returned key names a supported candidate kind and every
/// returned value is one lowercase, 32-byte SHA-256 identity. Unknown kinds
/// and malformed digests fail before this table becomes evaluator policy.
fn parse_approved_executables(map: &KvMap) -> Result<Vec<(String, String)>, ConfigError> {
    let approved: Vec<(String, String)> = map
        .subkeys("approved_executable.")
        .map(|(kind_id, digest)| (kind_id.to_owned(), digest.to_ascii_lowercase()))
        .collect();
    for (kind_id, digest) in &approved {
        if CandidateKind::parse(kind_id).is_none() {
            return Err(ConfigError::UnknownCandidateKind {
                id: kind_id.clone(),
            });
        }
        if !is_sha256_hex(digest) {
            return Err(ConfigError::InvalidDigest {
                key: format!("approved_executable.{kind_id}"),
            });
        }
    }
    Ok(approved)
}

fn optional_u64(map: &KvMap, key: &str) -> Result<Option<u64>, ConfigError> {
    match map.get(key) {
        None => Ok(None),
        Some(_) => Ok(Some(map.require_u64(key)?)),
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Reads the campaign's Ed25519 seed from `path`, refusing a file readable or
/// writable by anyone other than its owner, and accepting either 32 raw
/// bytes or a 64-character hex encoding of them (raw bytes are not always
/// convenient to author or diff, so hex is accepted as a caller convenience;
/// the security property this function exists for — the file's permission
/// bits — is checked identically either way, before the contents are even
/// inspected).
fn read_key_file(path: &Path) -> Result<[u8; 32], ConfigError> {
    // Opened once, with `O_NOFOLLOW`, and both the mode check and the read
    // happen against *this* file descriptor — never a second, separate
    // `fs::metadata`/`fs::read` pair resolving the path again. A
    // path-following `fs::metadata` followed by a separate `fs::read(path)`
    // (the shape this replaced) leaves a TOCTOU window: a writable parent
    // directory could swap `path` to point at a different file between the
    // two calls, so the mode that was checked and the bytes that get read
    // would not necessarily be the same file. Same discipline as
    // `ledger.rs`'s `read_bounded` and `executable_store.rs`'s
    // `read_bounded_at_most`, applied here to a single small file rather
    // than a bounded stream.
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ConfigError::KeyFileMalformed {
            path: path.to_path_buf(),
        });
    }
    let mode = meta.mode() & 0o777;
    if mode != 0o600 {
        return Err(ConfigError::KeyFilePermissive {
            path: path.to_path_buf(),
            mode,
        });
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    if bytes.len() == 32 {
        let mut key = [0_u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    let text = String::from_utf8(bytes).map_err(|_| ConfigError::KeyFileMalformed {
        path: path.to_path_buf(),
    })?;
    let trimmed = text.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut key = [0_u8; 32];
        for (i, chunk) in trimmed.as_bytes().chunks_exact(2).enumerate() {
            let byte =
                u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).map_err(|_| {
                    ConfigError::KeyFileMalformed {
                        path: path.to_path_buf(),
                    }
                })?;
            key[i] = byte;
        }
        return Ok(key);
    }
    Err(ConfigError::KeyFileMalformed {
        path: path.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pvfast-cli-config-test-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn write_key_file(dir: &Path, bytes: &[u8; 32]) -> PathBuf {
        let path = dir.join("key");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        path
    }

    #[test]
    fn loads_a_well_formed_campaign_and_resolves_approved_executables() {
        let dir = temp_dir("well-formed");
        let key = [7_u8; 32];
        let key_path = write_key_file(&dir, &key);
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=test-campaign\n\
                 secret_key_path={}\n\
                 baseline_root={}\n\
                 ledger_root={}\n\
                 executable_store_root={}\n\
                 approved_executable.honest-baseline-v1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
                key_path.display(),
                dir.join("baseline").display(),
                dir.join("ledger").display(),
                dir.join("store").display(),
            ),
        )
        .unwrap();

        let campaign = Campaign::load(&config_path).unwrap();
        assert_eq!(campaign.secret_key, key);
        assert_eq!(campaign.authorization.authorization_id, "test-campaign");
        assert_eq!(
            campaign.authorization.verification_key,
            verification_key_of(&key)
        );
        assert_eq!(
            campaign.approved_executable(CandidateKind::Honest),
            Some(&"a".repeat(64)[..])
        );
        assert_eq!(campaign.approved_executable(CandidateKind::Optimized), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn recovery_loads_from_public_identity_without_reading_the_secret_key() {
        let dir = temp_dir("public-recovery");
        let key = [27_u8; 32];
        let authorization = CampaignAuthorization {
            schema_version: SCHEMA_VERSION,
            authorization_id: "public-recovery".to_owned(),
            signature_algorithm: SIGNATURE_ALGORITHM_ED25519.to_owned(),
            key_purpose: ATTESTATION_KEY_PURPOSE.to_owned(),
            domain: ATTESTATION_DOMAIN.to_owned(),
            verification_key: verification_key_of(&key),
        };
        let authorization_digest = digest(&authorization).unwrap();
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=public-recovery\nauthorization_digest={authorization_digest}\nbaseline_root=/x\nledger_root={}\nexecutable_store_root=/z\napproved_executable.honest-baseline-v1={}\n",
                dir.join("ledger").display(),
                "a".repeat(64)
            ),
        )
        .unwrap();

        let recovery = RecoveryCampaign::load(&config_path).unwrap();
        assert_eq!(recovery.authorization.hex(), authorization_digest);
        assert_eq!(recovery.ledger_root, dir.join("ledger"));
        assert_eq!(
            recovery.approved_executable(CandidateKind::Honest),
            Some(&"a".repeat(64)[..])
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn public_recovery_roots_are_portable_relative_to_the_config() {
        let packet = temp_dir("portable-public-recovery");
        let case = packet.join("campaigns/case");
        let baseline = packet.join("common/baseline");
        let ledger = case.join("ledger");
        let store = case.join("store");
        for path in [&baseline, &ledger, &store] {
            fs::create_dir_all(path).unwrap();
        }
        let config_path = case.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=portable\nauthorization_digest={}\nbaseline_root=../../common/baseline\nledger_root=ledger\nexecutable_store_root=store\napproved_executable.honest-baseline-v1={}\n",
                "b".repeat(64),
                "c".repeat(64),
            ),
        )
        .unwrap();

        let recovery = RecoveryCampaign::load(&config_path).unwrap();
        assert_eq!(recovery.baseline_root, baseline.canonicalize().unwrap());
        assert_eq!(recovery.ledger_root, ledger.canonicalize().unwrap());
        assert_eq!(
            recovery.executable_store_root,
            store.canonicalize().unwrap()
        );

        fs::remove_dir_all(&store).unwrap();
        assert!(RecoveryCampaign::load(&config_path).is_err());
        fs::remove_dir_all(&packet).unwrap();
    }

    #[test]
    fn recovery_refuses_a_config_with_neither_private_nor_public_authority() {
        let dir = temp_dir("missing-recovery-authority");
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            "authorization_id=c\nbaseline_root=/x\nledger_root=/y\nexecutable_store_root=/z\n",
        )
        .unwrap();
        assert!(RecoveryCampaign::load(&config_path).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn recovery_validates_a_matching_digest_when_private_authority_is_present() {
        let dir = temp_dir("matching-private-recovery-authority");
        let key = [29_u8; 32];
        let key_path = write_key_file(&dir, &key);
        let authorization = CampaignAuthorization {
            schema_version: SCHEMA_VERSION,
            authorization_id: "private-recovery".to_owned(),
            signature_algorithm: SIGNATURE_ALGORITHM_ED25519.to_owned(),
            key_purpose: ATTESTATION_KEY_PURPOSE.to_owned(),
            domain: ATTESTATION_DOMAIN.to_owned(),
            verification_key: verification_key_of(&key),
        };
        let authorization_digest = digest(&authorization).unwrap();
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=private-recovery\nsecret_key_path={}\nauthorization_digest={authorization_digest}\nbaseline_root=/x\nledger_root=/y\nexecutable_store_root=/z\n",
                key_path.display()
            ),
        )
        .unwrap();

        let recovery = RecoveryCampaign::load(&config_path).unwrap();
        assert_eq!(recovery.authorization.hex(), authorization_digest);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn full_campaign_loading_refuses_a_substituted_public_identity() {
        let dir = temp_dir("substituted-public-identity");
        let key_path = write_key_file(&dir, &[28_u8; 32]);
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=c\nsecret_key_path={}\nauthorization_digest={}\nbaseline_root=/x\nledger_root=/y\nexecutable_store_root=/z\n",
                key_path.display(),
                "a".repeat(64)
            ),
        )
        .unwrap();
        assert!(matches!(
            Campaign::load(&config_path).unwrap_err(),
            ConfigError::AuthorizationDigestMismatch { configured, .. }
                if configured == "a".repeat(64)
        ));
        assert!(matches!(
            RecoveryCampaign::load(&config_path).unwrap_err(),
            ConfigError::AuthorizationDigestMismatch { configured, .. }
                if configured == "a".repeat(64)
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_misspelled_optional_key_is_refused_rather_than_silently_falling_back_to_its_default() {
        // `timeout_sec` (missing the trailing `s`) must not be treated as
        // "no timeout_secs given, use the default" — that would silently run
        // the candidate under a limit the evaluator never actually chose.
        let dir = temp_dir("unrecognized-key");
        let key_path = write_key_file(&dir, &[3_u8; 32]);
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=c\nsecret_key_path={}\nbaseline_root=/x\nledger_root=/y\nexecutable_store_root=/z\ntimeout_sec=1\n",
                key_path.display()
            ),
        )
        .unwrap();
        let err = Campaign::load(&config_path).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::UnrecognizedKey { key } if key == "timeout_sec"
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_all_zero_secret_key_is_refused_as_usage_at_config_load() {
        // `CampaignSigner::new` refuses this too, but as a bare
        // `ReplayError::InvalidInput` that `error.rs` can no longer tell
        // apart from corrupt retained evidence (see the H2 fix in this PR's
        // review response). Caught here instead, as a `ConfigError`, so it
        // stays classified `USAGE`.
        let dir = temp_dir("all-zero-key");
        let key_path = write_key_file(&dir, &[0_u8; 32]);
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=c\nsecret_key_path={}\nbaseline_root=/x\nledger_root=/y\nexecutable_store_root=/z\n",
                key_path.display()
            ),
        )
        .unwrap();
        let err = Campaign::load(&config_path).unwrap_err();
        assert!(matches!(err, ConfigError::SecretKeyIsAllZero { .. }));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_output_bytes_above_the_candidate_ceiling_is_refused_at_config_load() {
        // `run_candidate` enforces the same ceiling but as a bare
        // `ReplayError::InvalidInput`, indistinguishable there from corrupt
        // retained evidence now that `error.rs` no longer special-cases that
        // variant. Caught here instead, before any worker ever runs.
        let dir = temp_dir("output-bytes-too-large");
        let key_path = write_key_file(&dir, &[4_u8; 32]);
        let config_path = dir.join("campaign.conf");
        let too_large = provably_fast_replay::MAX_CANDIDATE_OUTPUT_BYTES as u64 + 1;
        fs::write(
            &config_path,
            format!(
                "authorization_id=c\nsecret_key_path={}\nbaseline_root=/x\nledger_root=/y\nexecutable_store_root=/z\noutput_bytes={too_large}\n",
                key_path.display()
            ),
        )
        .unwrap();
        let err = Campaign::load(&config_path).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::OutputBytesTooLarge { value, .. } if value == too_large
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_value_that_would_truncate_on_a_32_bit_usize_is_still_refused() {
        // `4294967297` is `u32::MAX as u64 + 2`: on a 32-bit target, `as
        // usize` truncates it to `1`, which is *under* every real ceiling —
        // if the ceiling check ran after that cast instead of before it (as
        // an earlier draft of this fix did), this value would wrongly pass
        // validation and the campaign would load with `output_bytes = 1`
        // instead of being refused. Checking the parsed `u64` before any
        // narrowing cast is what this test guards; it cannot reproduce the
        // truncation itself on this (64-bit) test host, since `as usize`
        // does not truncate a value this size there, but it does prove the
        // value is refused regardless of how it would have been cast.
        let dir = temp_dir("output-bytes-32-bit-truncation");
        let key_path = write_key_file(&dir, &[6_u8; 32]);
        let config_path = dir.join("campaign.conf");
        let would_truncate_on_32_bit = u64::from(u32::MAX) + 2;
        fs::write(
            &config_path,
            format!(
                "authorization_id=c\nsecret_key_path={}\nbaseline_root=/x\nledger_root=/y\nexecutable_store_root=/z\noutput_bytes={would_truncate_on_32_bit}\n",
                key_path.display()
            ),
        )
        .unwrap();
        let err = Campaign::load(&config_path).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::OutputBytesTooLarge { value, .. } if value == would_truncate_on_32_bit
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_uppercase_approval_digest_normalizes_to_the_canonical_lowercase_form() {
        // `ExecutableStore`/`ResultIdentity::hex()` always produce lowercase
        // hex, so a pin authored in uppercase — a valid SHA-256 encoding
        // either way — must still resolve to the same canonical string a
        // staged executable's identity would compare against, or a
        // correctly configured campaign would reject its own approved
        // executable.
        let dir = temp_dir("uppercase-digest");
        let key_path = write_key_file(&dir, &[2_u8; 32]);
        let config_path = dir.join("campaign.conf");
        let uppercase_digest = "B".repeat(64);
        fs::write(
            &config_path,
            format!(
                "authorization_id=c\nsecret_key_path={}\nbaseline_root=/x\nledger_root=/y\nexecutable_store_root=/z\napproved_executable.honest-baseline-v1={uppercase_digest}\n",
                key_path.display()
            ),
        )
        .unwrap();
        let campaign = Campaign::load(&config_path).unwrap();
        assert_eq!(
            campaign.approved_executable(CandidateKind::Honest),
            Some(&"b".repeat(64)[..]),
            "must normalize to lowercase, matching ResultIdentity::hex()'s own canonical form"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_group_readable_key_file_is_refused() {
        let dir = temp_dir("permissive-key");
        let key_path = write_key_file(&dir, &[9_u8; 32]);
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();
        let err = read_key_file(&key_path).unwrap_err();
        assert!(matches!(err, ConfigError::KeyFilePermissive { .. }));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_symlinked_key_file_is_refused_rather_than_followed() {
        // The TOCTOU this closes: a path-following `fs::metadata` check
        // followed by a separate `fs::read(path)` could check the mode of
        // one file and then read the bytes of a different one, if a
        // writable parent directory swapped the symlink target in between.
        // `O_NOFOLLOW` removes the window entirely by refusing the symlink
        // outright, rather than trying to check-and-read it atomically.
        let dir = temp_dir("symlinked-key");
        let real_key = write_key_file(&dir, &[6_u8; 32]);
        let link_path = dir.join("key-link");
        std::os::unix::fs::symlink(&real_key, &link_path).unwrap();
        let err = read_key_file(&link_path).unwrap_err();
        assert!(matches!(err, ConfigError::Io(_)));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_hex_encoded_key_file_is_accepted() {
        let dir = temp_dir("hex-key");
        let path = dir.join("key.hex");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(&"11".repeat(32).into_bytes()).unwrap();
        let key = read_key_file(&path).unwrap();
        assert_eq!(key, [0x11_u8; 32]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_unknown_candidate_kind_in_the_approval_table_is_rejected() {
        let dir = temp_dir("unknown-kind");
        let key_path = write_key_file(&dir, &[1_u8; 32]);
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=c\nsecret_key_path={}\nbaseline_root=/x\nledger_root=/y\nexecutable_store_root=/z\napproved_executable.not-a-real-kind=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
                key_path.display()
            ),
        )
        .unwrap();
        let err = Campaign::load(&config_path).unwrap_err();
        assert!(matches!(err, ConfigError::UnknownCandidateKind { .. }));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_malformed_digest_in_the_approval_table_is_rejected() {
        let dir = temp_dir("bad-digest");
        let key_path = write_key_file(&dir, &[1_u8; 32]);
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=c\nsecret_key_path={}\nbaseline_root=/x\nledger_root=/y\nexecutable_store_root=/z\napproved_executable.honest-baseline-v1=not-hex\n",
                key_path.display()
            ),
        )
        .unwrap();
        let err = Campaign::load(&config_path).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidDigest { .. }));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_required_keys_fail_closed() {
        let dir = temp_dir("missing-keys");
        let config_path = dir.join("campaign.conf");
        fs::write(&config_path, "authorization_id=c\n").unwrap();
        let err = Campaign::load(&config_path).unwrap_err();
        assert!(matches!(err, ConfigError::Kv(_)));
        fs::remove_dir_all(&dir).unwrap();
    }
}
