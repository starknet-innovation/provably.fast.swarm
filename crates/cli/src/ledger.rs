//! The retained-evidence ledger: a content-addressed store for every
//! artifact an attempt produces, plus the campaign index that names which
//! attempts belong together.
//!
//! # Why this exists
//!
//! Before this module, every [`EvaluationRecord`] lived only in memory inside
//! a test. Internal issue #13's Lane 2 contract requires that "replay accepts only
//! retained, verified evidence" and that "commands print artifact locations
//! and digests" — neither is possible against in-memory records. It is also
//! what makes invariant 7 ("retain every authorized attempt; do not select
//! only favorable completions") checkable rather than aspirational.
//!
//! # Discipline
//!
//! This follows the same core rule as
//! [`ExecutableStore`](provably_fast_replay::ExecutableStore): an identity is
//! a digest that is *re-derived from bytes on every read*, never trusted
//! because of the filename it was found under. The layout is a single flat
//! object store rather than one directory per artifact type, because
//! separating by type would be redundant: this repository's canonical codec
//! already writes a magic value and a type tag into every artifact's bytes,
//! so decoding a `ReplayResult`'s blob as a `RunAttempt` fails closed with
//! `WrongType` on the bytes themselves. A directory name would add a second,
//! weaker copy of a fact the bytes already carry.
//!
//! # A record is reachable from one digest
//!
//! Nothing here invents a record-manifest format listing a record's nine
//! buffers, because the artifact graph already links them:
//!
//! ```text
//! attestation ──> attempt ──> receipt, stdout, stderr, host_facts, executable
//!            └──> replay
//!            └──> candidate_manifest
//! ```
//!
//! So a record's ledger identity *is* its attestation digest, and
//! [`Ledger::load_record`] walks that graph, verifying each hop. A record
//! reconstructed this way is byte-identical to the one that was stored:
//! `provably_fast_artifacts::decode` re-encodes what it parsed and rejects
//! any mismatch, so a decoded artifact's canonical bytes cannot differ from
//! the bytes on disk.

use core::fmt;
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};

use provably_fast_artifacts::{
    decode, encode, AttemptAttestation, AttemptReservation, AuthorizationIdentity,
    CampaignAuthorization, CampaignSide, PromotionDecision, ReservationFailure,
    ReservationFailureStatus, ReservationFinalizationAttestation, ResultIdentity, RunAttempt,
    SCHEMA_VERSION,
};
use provably_fast_replay::{
    durable_hard_link, durable_rename, verify_retained_record, EvaluationRecord, PromotionContext,
    RecordVerification, ReplayError,
};
use sha2::{Digest, Sha256};

use crate::kv::{KvError, KvMap};

/// Bound on any single ledger object, checked before it is read into memory.
///
/// 16 MiB matches the artifact codec's own whole-artifact ceiling, so this
/// bound can never be the reason a legitimately-encodable artifact fails to
/// load. It is a memory-safety bound on this module's reads, not the
/// evidence policy: `decide_promotion` independently applies the much tighter
/// per-buffer ceiling (`MAX_CANDIDATE_OUTPUT_BYTES`, 8 MiB) to every
/// candidate-produced buffer in a record before considering it, so a blob
/// between those two sizes is loadable here and still refused there.
pub const MAX_LEDGER_OBJECT_BYTES: u64 = 16 * 1024 * 1024;

/// Which side of a campaign an attempt belongs to. Kept as a closed enum
/// rather than a string so a typo cannot silently create a third side that
/// no promotion would ever read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Baseline,
    Candidate,
}

impl Side {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Candidate => "candidate",
        }
    }
}

impl From<Side> for CampaignSide {
    fn from(value: Side) -> Self {
        match value {
            Side::Baseline => Self::Baseline,
            Side::Candidate => Self::Candidate,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SideBindingPolicy {
    #[allow(
        dead_code,
        reason = "legacy campaign inspection remains intentionally supported outside timing paths"
    )]
    LegacyCompatible,
    SignedFinalizationOnly,
}

/// One immutable tuple authorized to replace a reservation index entry.
/// Grouping the fields makes it difficult for callers to accidentally pass a
/// side, ordinal, or digest from a different attempt.
pub struct FinalizedAttempt<'a> {
    pub authorization: &'a AuthorizationIdentity,
    pub side: Side,
    pub ordinal: u32,
    pub reservation: &'a ResultIdentity,
    pub attestation: &'a ResultIdentity,
    pub finalization: &'a ResultIdentity,
}

const RESERVATION_PREFIX: &str = "reservation:";
const FINALIZED_PREFIX: &str = "finalized:";
const TERMINAL_PREFIX: &str = "terminal:";
const DECISION_INDEX_SCHEMA_VERSION: u64 = 1;
const DECISION_INDEX_FILE: &str = "decisions";

#[derive(Debug)]
pub enum LedgerError {
    RootNotAbsolute,
    /// A directory this ledger is about to create or write into already
    /// exists as a symlink — the ledger root itself, a per-campaign
    /// directory, or an index/lock path under one. See
    /// `reject_existing_symlink`'s doc comment for why a pre-existing
    /// symlink is refused outright rather than followed.
    PathIsSymlink {
        path: PathBuf,
    },
    ObjectMissing {
        digest: String,
    },
    ObjectIsSymlink {
        path: PathBuf,
    },
    ObjectNotRegularFile {
        path: PathBuf,
    },
    ObjectTooLarge {
        path: PathBuf,
        max_bytes: u64,
    },
    /// The bytes found under a digest path do not hash to that digest. Always
    /// a hard failure: the object was corrupted or substituted after
    /// publication.
    ObjectDigestMismatch {
        path: PathBuf,
    },
    WriteVerificationFailed {
        path: PathBuf,
    },
    /// A record's artifact graph does not hold together — an attestation
    /// naming an attempt whose bytes hash to something else, and similar.
    /// Distinct from a codec error: the individual artifacts decoded, but
    /// they disagree with each other.
    BrokenRecordLink {
        detail: &'static str,
    },
    RecordRefuted,
    RecordVerification(ReplayError),
    OrdinalAlreadyClaimed {
        ordinal: u32,
    },
    ReservationTokenMismatch {
        ordinal: u32,
    },
    OrdinalNotReserved {
        ordinal: u32,
    },
    OrdinalStillReserved {
        ordinal: u32,
        reservation: String,
    },
    OrdinalTerminalFailure {
        ordinal: u32,
        terminal: String,
    },
    CampaignSideMissing {
        authorization: String,
        side: Side,
    },
    DecisionIndexMissing {
        authorization: String,
    },
    /// A campaign index names ordinals with a gap in them, so it cannot
    /// describe a complete campaign side (see `Ledger::campaign_side`'s doc
    /// comment for why this checks for a gapless run rather than a run
    /// starting at 1).
    CampaignOrdinalsNotContiguous {
        found: Vec<u32>,
    },
    /// Descriptive timing requires the signed reservation-finalization graph
    /// that authenticates side membership. Historical bare attestation
    /// entries remain readable for legacy replay, but cannot enter a matched
    /// baseline/candidate comparison.
    CampaignEntryHasNoSignedSideBinding {
        side: Side,
        ordinal: u32,
    },
    /// A campaign index contains a key outside the `attestation.*`
    /// namespace this ledger ever writes, or bytes that are not valid
    /// UTF-8. Refused rather than silently filtered, so a malformed or
    /// unexpected entry fails the read instead of vanishing from it.
    UnrecognizedIndexKey(String),
    Io(io::Error),
    Artifact(provably_fast_artifacts::ArtifactError),
    Kv(KvError),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootNotAbsolute => f.write_str("ledger root must be an absolute path"),
            Self::PathIsSymlink { path } => {
                write!(f, "ledger path must not be a symlink: {}", path.display())
            }
            Self::ObjectMissing { digest } => {
                write!(f, "ledger has no object for digest {digest}")
            }
            Self::ObjectIsSymlink { path } => {
                write!(f, "ledger object must not be a symlink: {}", path.display())
            }
            Self::ObjectNotRegularFile { path } => write!(
                f,
                "ledger object must be a regular file: {}",
                path.display()
            ),
            Self::ObjectTooLarge { path, max_bytes } => write!(
                f,
                "ledger object {} exceeds the {max_bytes}-byte bound",
                path.display()
            ),
            Self::ObjectDigestMismatch { path } => write!(
                f,
                "ledger object {} does not hash to its own filename",
                path.display()
            ),
            Self::WriteVerificationFailed { path } => write!(
                f,
                "write to {} did not read back as written; refusing to publish",
                path.display()
            ),
            Self::BrokenRecordLink { detail } => {
                write!(f, "retained record is not internally linked: {detail}")
            }
            Self::RecordRefuted => {
                f.write_str("retained attempt failed complete record verification")
            }
            Self::RecordVerification(error) => {
                write!(f, "retained attempt could not be verified: {error}")
            }
            Self::OrdinalAlreadyClaimed { ordinal } => {
                write!(f, "campaign ordinal {ordinal} is already claimed")
            }
            Self::ReservationTokenMismatch { ordinal } => write!(
                f,
                "campaign ordinal {ordinal} is not held by this reservation"
            ),
            Self::OrdinalNotReserved { ordinal } => {
                write!(
                    f,
                    "campaign ordinal {ordinal} has no unresolved reservation"
                )
            }
            Self::OrdinalStillReserved {
                ordinal,
                reservation,
            } => write!(
                f,
                "campaign ordinal {ordinal} is still reserved by {reservation}"
            ),
            Self::OrdinalTerminalFailure { ordinal, terminal } => write!(
                f,
                "campaign ordinal {ordinal} ended without an attempt; terminal artifact {terminal}"
            ),
            Self::CampaignSideMissing {
                authorization,
                side,
            } => write!(
                f,
                "campaign {authorization} has no retained {} side",
                side.as_str()
            ),
            Self::DecisionIndexMissing { authorization } => write!(
                f,
                "campaign {authorization} has no complete retained decision sequence"
            ),
            Self::CampaignOrdinalsNotContiguous { found } => {
                write!(f, "campaign side ordinals have a gap in them: {found:?}")
            }
            Self::CampaignEntryHasNoSignedSideBinding { side, ordinal } => write!(
                f,
                "campaign {} ordinal {ordinal} has no signed side binding",
                side.as_str()
            ),
            Self::UnrecognizedIndexKey(key) => {
                write!(f, "campaign index has an unrecognized key: {key}")
            }
            Self::Io(e) => write!(f, "ledger I/O error: {e}"),
            Self::Artifact(e) => write!(f, "ledger artifact error: {e}"),
            Self::Kv(e) => write!(f, "ledger index error: {e}"),
        }
    }
}

impl std::error::Error for LedgerError {}
impl From<io::Error> for LedgerError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<provably_fast_artifacts::ArtifactError> for LedgerError {
    fn from(value: provably_fast_artifacts::ArtifactError) -> Self {
        Self::Artifact(value)
    }
}
impl From<KvError> for LedgerError {
    fn from(value: KvError) -> Self {
        Self::Kv(value)
    }
}
impl From<ReplayError> for LedgerError {
    fn from(value: ReplayError) -> Self {
        Self::RecordVerification(value)
    }
}

#[cfg(test)]
static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

/// An exclusive, whole-file advisory lock (`flock(2)`, `LOCK_EX`) held for
/// the lifetime of this value and released when it drops.
///
/// Advisory, not mandatory: it only serializes cooperating callers that also
/// acquire it, which every write path through [`Ledger`] does. It does not
/// protect against a process that opens and writes the underlying file
/// directly, but no code in this crate does that — every mutable ledger
/// write goes through [`Ledger::record_attempt`], which is the one caller.
struct ExclusiveLock {
    // Never read after construction — its only job is to stay open, and so
    // stay locked, for as long as this value is alive. `#[allow(dead_code)]`
    // is the correct tool here, not a workaround: this is the standard
    // Rust RAII-guard shape, where a field exists purely for its `Drop`.
    #[allow(dead_code)]
    file: fs::File,
}

impl ExclusiveLock {
    fn acquire(path: &Path) -> Result<Self, LedgerError> {
        // `O_NOFOLLOW`, matching every other path this file opens for a
        // ledger-managed write: without it, a symlink planted at `path`
        // before this evaluator's first run would be silently followed,
        // opening (and creating, via `O_CREAT`, if the symlink is dangling)
        // whatever it points to instead of a fresh lock file under this
        // campaign's own directory.
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        // Blocks until any other holder (in this process or another)
        // releases it. `flock` is per open-file-description, so this
        // correctly serializes separate processes racing on the same path,
        // which is exactly the concurrency `record_attempt` needs to
        // survive.
        // SAFETY: `file`'s fd is valid and open for the duration of this
        // call; `flock` neither reads nor writes through the fd's buffer,
        // so there is no aliasing or lifetime hazard.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(LedgerError::Io(io::Error::last_os_error()));
        }
        Ok(Self { file })
    }

    fn acquire_at(directory: &fs::File, name: &str) -> Result<Self, LedgerError> {
        let name = CString::new(name).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "lock filename contains NUL")
        })?;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(LedgerError::Io(io::Error::last_os_error()));
        }
        let file = unsafe { fs::File::from_raw_fd(fd) };
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(LedgerError::Io(io::Error::last_os_error()));
        }
        Ok(Self { file })
    }
}

// No explicit `Drop` impl: `fs::File`'s own `Drop` closes the descriptor
// when `file` (and so this whole struct) goes out of scope, and closing
// *any* fd referring to a file releases every `flock` this process holds on
// it (POSIX). Adding a custom `Drop` that then called `LOCK_UN` explicitly
// would be a second, easy-to-get-wrong unlock path that could diverge from
// what actually releases the lock — the close does it already.

/// An evaluator-owned, content-addressed ledger of retained evidence.
#[derive(Debug)]
pub struct Ledger {
    objects: PathBuf,
    campaigns: PathBuf,
    campaigns_directory: fs::File,
}

#[derive(Debug)]
struct CampaignDirectory {
    file: fs::File,
    path: PathBuf,
    name: CString,
}

impl CampaignDirectory {
    fn open_relative(
        &self,
        name: &str,
        flags: libc::c_int,
        mode: libc::c_uint,
    ) -> io::Result<fs::File> {
        let name = CString::new(name).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "campaign filename contains NUL",
            )
        })?;
        let fd = unsafe { libc::openat(self.file.as_raw_fd(), name.as_ptr(), flags, mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { fs::File::from_raw_fd(fd) })
    }

    fn verify_current(&self, campaigns: &fs::File) -> io::Result<()> {
        let fd = unsafe {
            libc::openat(
                campaigns.as_raw_fd(),
                self.name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "campaign directory was replaced during ledger operation",
            ));
        }
        let current = unsafe { fs::File::from_raw_fd(fd) };
        let held = self.file.metadata()?;
        let visible = current.metadata()?;
        if held.dev() != visible.dev() || held.ino() != visible.ino() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "campaign directory was replaced during ledger operation",
            ));
        }
        Ok(())
    }

    fn read_bounded(&self, name: &str, max_bytes: u64) -> io::Result<Bounded> {
        let mut file = match self.open_relative(
            name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0,
        ) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.file.sync_all()?;
                return Ok(Bounded::Missing);
            }
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
                self.file.sync_all()?;
                return Ok(Bounded::Symlink);
            }
            Err(error) => return Err(error),
        };
        let outcome = if !file.metadata()?.is_file() {
            Bounded::NotRegularFile
        } else {
            let mut bytes = Vec::new();
            let read = (&mut file)
                .take(max_bytes.saturating_add(1))
                .read_to_end(&mut bytes)? as u64;
            if read > max_bytes {
                Bounded::TooLarge
            } else {
                Bounded::Bytes(bytes)
            }
        };
        self.file.sync_all()?;
        Ok(outcome)
    }

    fn entry_exists(&self, name: &str) -> io::Result<bool> {
        match self.open_relative(
            name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0,
        ) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) => Ok(true),
            Err(error) => Err(error),
        }
    }

    fn write_private_file(
        &self,
        campaigns: &fs::File,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), LedgerError> {
        if bytes.len() as u64 > MAX_LEDGER_OBJECT_BYTES {
            return Err(LedgerError::ObjectTooLarge {
                path: self.path.join(name),
                max_bytes: MAX_LEDGER_OBJECT_BYTES,
            });
        }
        let mut nonce = [0_u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|error| {
            LedgerError::Io(io::Error::other(format!(
                "decision-index temporary-name randomness unavailable: {error}"
            )))
        })?;
        let temporary_name = format!(".tmp.{name}.{}", encode_hex(&nonce));
        let mut file = self.open_relative(
            &temporary_name,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )?;
        let publish = (|| -> Result<(), LedgerError> {
            file.write_all(bytes)?;
            file.sync_all()?;
            file.seek(SeekFrom::Start(0))?;
            let mut written = Vec::new();
            (&mut file)
                .take(MAX_LEDGER_OBJECT_BYTES.saturating_add(1))
                .read_to_end(&mut written)?;
            if written != bytes {
                return Err(LedgerError::WriteVerificationFailed {
                    path: self.path.join(&temporary_name),
                });
            }
            let temporary = CString::new(temporary_name.as_str()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "temporary filename contains NUL",
                )
            })?;
            let destination = CString::new(name).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "index filename contains NUL")
            })?;
            let rc = unsafe {
                libc::renameat(
                    self.file.as_raw_fd(),
                    temporary.as_ptr(),
                    self.file.as_raw_fd(),
                    destination.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(LedgerError::Io(io::Error::last_os_error()));
            }
            self.file.sync_all()?;
            self.verify_current(campaigns)?;
            Ok(())
        })();
        if publish.is_err() {
            if let Ok(name) = CString::new(temporary_name) {
                unsafe {
                    libc::unlinkat(self.file.as_raw_fd(), name.as_ptr(), 0);
                }
            }
        }
        publish
    }
}

impl Ledger {
    pub fn open(root: &Path) -> Result<Self, LedgerError> {
        if !root.is_absolute() {
            return Err(LedgerError::RootNotAbsolute);
        }
        reject_existing_symlink(root)?;
        // `objects` is two levels below `root` (`objects/sha256`), unlike
        // `campaigns` (one level, checked directly below). Checking only
        // the final `objects/sha256` leaf would miss a symlink planted at
        // the *intermediate* `objects` component: `create_private_dir_all`'s
        // own `path.is_dir()` check follows symlinks, so it would silently
        // treat a symlinked `objects` as already existing and create/reuse
        // `sha256` under whatever it points to — an ordinary, non-symlink
        // directory at that point, which the leaf-only check below could
        // never catch. So the intermediate component is checked on its own,
        // before anything is created under it, exactly like `root` itself
        // is checked before `objects`/`campaigns` are.
        //
        // Every check below runs *before* the matching `create_private_dir_
        // all` call, never after: an earlier draft of this fix checked
        // `objects_dir` only after already calling `create_private_dir_all`
        // on it, which — for a pre-planted symlink — had already resolved
        // through it and `chmod`ed its *external* target to `0700` (`path.
        // is_dir()` and `fs::set_permissions` both follow symlinks) before
        // the check that was supposed to refuse it ever ran. Rejecting
        // first, unconditionally, is what actually keeps this a check
        // *before* touch rather than a check *after*.
        let objects_dir = root.join("objects");
        reject_existing_symlink(&objects_dir)?;
        create_private_dir_all(&objects_dir)?;
        let objects = objects_dir.join("sha256");
        let campaigns = root.join("campaigns");
        reject_existing_symlink(&objects)?;
        reject_existing_symlink(&campaigns)?;
        create_private_dir_all(&objects)?;
        create_private_dir_all(&campaigns)?;
        let campaigns_directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&campaigns)?;
        Ok(Self {
            objects,
            campaigns,
            campaigns_directory,
        })
    }

    fn campaign_directory(
        &self,
        authorization: &AuthorizationIdentity,
        create: bool,
    ) -> Result<CampaignDirectory, LedgerError> {
        let name = CString::new(authorization.hex()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "authorization identity contains NUL",
            )
        })?;
        if create {
            let rc = unsafe {
                libc::mkdirat(self.campaigns_directory.as_raw_fd(), name.as_ptr(), 0o700)
            };
            if rc != 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error.into());
                }
            }
        }
        let fd = unsafe {
            libc::openat(
                self.campaigns_directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            let error = io::Error::last_os_error();
            let campaign_path = self.campaigns.join(authorization.hex());
            let is_symlink = fs::symlink_metadata(&campaign_path)
                .map(|metadata| metadata.file_type().is_symlink())
                .unwrap_or(false);
            if error.raw_os_error() == Some(libc::ELOOP) || is_symlink {
                return Err(LedgerError::PathIsSymlink {
                    path: campaign_path,
                });
            }
            return Err(error.into());
        }
        let file = unsafe { fs::File::from_raw_fd(fd) };
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o700) };
        if rc != 0 {
            return Err(LedgerError::Io(io::Error::last_os_error()));
        }
        let directory = CampaignDirectory {
            file,
            path: self.campaigns.join(authorization.hex()),
            name,
        };
        directory.verify_current(&self.campaigns_directory)?;
        Ok(directory)
    }

    /// The on-disk location of `digest`, for printing alongside a digest so an
    /// operator can inspect the object this evaluator actually relied on.
    pub fn object_path(&self, digest: &ResultIdentity) -> PathBuf {
        // `hex()` is always exactly 64 lowercase hex characters — the only
        // constructor for these identities parses that shape and rejects
        // anything else — so it cannot contain `/`, `..`, or any other
        // path-traversal sequence.
        self.objects.join(digest.hex())
    }

    /// Publishes `bytes` under their own digest and returns that digest.
    ///
    /// Idempotent by content: storing identical bytes twice yields the same
    /// identity and the same object. A pre-existing object at the computed
    /// digest is reused only after independently re-reading and re-hashing
    /// it, so a corrupted or substituted object is a hard error rather than a
    /// silent reuse.
    ///
    /// Refuses `bytes` longer than `MAX_LEDGER_OBJECT_BYTES` before writing
    /// anything: without this, a caller could publish an object this same
    /// bound would then make `get` refuse forever afterward — `read_bounded`
    /// treats anything past the bound as `Bounded::TooLarge` regardless of
    /// how it got there — silently breaking `put`'s own round-trip contract
    /// and retaining evidence nothing could ever read back.
    pub fn put(&self, bytes: &[u8]) -> Result<ResultIdentity, LedgerError> {
        let digest_hex = encode_hex(&Sha256::digest(bytes));
        let path = self.objects.join(&digest_hex);
        if bytes.len() as u64 > MAX_LEDGER_OBJECT_BYTES {
            return Err(LedgerError::ObjectTooLarge {
                path,
                max_bytes: MAX_LEDGER_OBJECT_BYTES,
            });
        }
        match read_bounded_durable(&path, MAX_LEDGER_OBJECT_BYTES)? {
            Bounded::Missing => {}
            Bounded::Symlink => return Err(LedgerError::ObjectIsSymlink { path }),
            Bounded::NotRegularFile => return Err(LedgerError::ObjectNotRegularFile { path }),
            Bounded::TooLarge => {
                return Err(LedgerError::ObjectTooLarge {
                    path,
                    max_bytes: MAX_LEDGER_OBJECT_BYTES,
                })
            }
            Bounded::Bytes(existing) => {
                if encode_hex(&Sha256::digest(&existing)) != digest_hex {
                    return Err(LedgerError::ObjectDigestMismatch { path });
                }
                return Ok(ResultIdentity::sha256(&digest_hex)?);
            }
        }
        self.publish(&path, &digest_hex, bytes)
    }

    /// Reads `digest`'s object and re-derives its digest from the bytes before
    /// returning them. A caller therefore cannot receive bytes from this
    /// ledger that do not hash to what it asked for.
    pub fn get(&self, digest: &ResultIdentity) -> Result<Vec<u8>, LedgerError> {
        let path = self.object_path(digest);
        let bytes = match read_bounded(&path, MAX_LEDGER_OBJECT_BYTES)? {
            Bounded::Missing => {
                return Err(LedgerError::ObjectMissing {
                    digest: digest.hex(),
                })
            }
            Bounded::Symlink => return Err(LedgerError::ObjectIsSymlink { path }),
            Bounded::NotRegularFile => return Err(LedgerError::ObjectNotRegularFile { path }),
            Bounded::TooLarge => {
                return Err(LedgerError::ObjectTooLarge {
                    path,
                    max_bytes: MAX_LEDGER_OBJECT_BYTES,
                })
            }
            Bounded::Bytes(bytes) => bytes,
        };
        if encode_hex(&Sha256::digest(&bytes)) != digest.hex() {
            return Err(LedgerError::ObjectDigestMismatch { path });
        }
        Ok(bytes)
    }

    /// Retains every buffer of `record` and returns the attestation digest
    /// that the whole record is reachable from.
    ///
    /// Stores unconditionally, including for a rejected or
    /// infrastructure-failed attempt: invariant 7 requires retaining every
    /// authorized attempt, and a ledger that kept only promotable ones would
    /// silently implement the selection bias the invariant exists to forbid.
    pub fn put_record(&self, record: &EvaluationRecord) -> Result<ResultIdentity, LedgerError> {
        // Order is deliberate: the leaves first, then the artifacts that name
        // them, then the attestation that names those. An interrupted store
        // therefore never leaves an attestation on disk whose referents are
        // missing — the reverse order could, and `load_record` would then
        // report a broken link for a record that was merely half-written.
        self.put(&record.receipt)?;
        self.put(&record.stdout)?;
        self.put(&record.stderr)?;
        self.put(&record.host_facts)?;
        self.put(&record.candidate_manifest)?;
        self.put(&record.attempt_bytes)?;
        self.put(&record.replay_bytes)?;
        self.put(&record.attestation_bytes)
    }

    /// Rebuilds a record from retained bytes alone, verifying every link in
    /// the artifact graph.
    ///
    /// This is the read path promotion and replay use, and it deliberately
    /// trusts nothing but digests: each artifact is decoded from bytes whose
    /// digest was re-derived by [`Self::get`], and each hop from one artifact
    /// to the next is checked against the digest the parent artifact names.
    /// A record that loads successfully here is one whose internal linkage
    /// held; whether it is *admissible evidence* is a separate, stricter
    /// question that `decide_promotion` answers (signature verification,
    /// receipt re-verification, executable-store resolution, per-buffer size
    /// ceilings).
    pub fn load_record(
        &self,
        attestation_digest: &ResultIdentity,
    ) -> Result<EvaluationRecord, LedgerError> {
        let attestation_bytes = self.get(attestation_digest)?;
        let attestation: AttemptAttestation = decode(&attestation_bytes)?;

        // `AttemptIdentity` and `ResultIdentity` are distinct types over the
        // same 32 bytes, so the attempt digest is re-parsed through its hex
        // rather than transmuted: the ledger addresses objects by
        // `ResultIdentity`, while the attestation names the attempt with an
        // `AttemptIdentity`.
        let attempt_as_object = ResultIdentity::sha256(attestation.attempt.hex())?;
        let attempt_bytes = self.get(&attempt_as_object)?;
        let attempt: RunAttempt = decode(&attempt_bytes)?;

        let replay_bytes = self.get(&attestation.replay)?;
        let replay: provably_fast_artifacts::ReplayResult = decode(&replay_bytes)?;
        if replay.attempt != attestation.attempt {
            return Err(LedgerError::BrokenRecordLink {
                detail: "replay result names a different attempt than the attestation",
            });
        }

        let candidate_manifest = self.get(&attestation.candidate_manifest)?;
        let receipt = self.get(&attempt.receipt)?;
        let stdout = self.get(&attempt.stdout)?;
        let stderr = self.get(&attempt.stderr)?;
        let host_facts = self.get(&attempt.host_facts)?;

        Ok(EvaluationRecord {
            attempt,
            attempt_bytes,
            replay,
            replay_bytes,
            stdout,
            stderr,
            receipt,
            candidate_manifest,
            host_facts,
            attestation,
            attestation_bytes,
        })
    }

    /// Atomically claims an ordinal before any worker executes.
    ///
    /// The reservation object is retained before the index is changed. A
    /// losing concurrent claimant therefore never launches a worker, while
    /// the winning claimant has a content-addressed token that later
    /// finalization must present exactly.
    pub fn reserve_attempt(
        &self,
        authorization: &AuthorizationIdentity,
        side: Side,
        ordinal: u32,
    ) -> Result<ResultIdentity, LedgerError> {
        let dir = self.campaigns.join(authorization.hex());
        reject_existing_symlink(&dir)?;
        create_private_dir_all(&dir)?;
        let path = dir.join(side.as_str());
        let _lock = ExclusiveLock::acquire(&dir.join(format!("{}.lock", side.as_str())))?;
        let mut map = self.read_side_index(&path)?;
        self.validate_side_index_state(authorization, side, &map)?;
        let key = format!("attestation.{ordinal}");
        if map.get(&key).is_some() {
            return Err(LedgerError::OrdinalAlreadyClaimed { ordinal });
        }

        // Generate and retain the token only after winning the side lock and
        // confirming the ordinal is free. A losing concurrent claimant must
        // not leave an unindexed reservation object behind.
        let mut nonce = [0_u8; 32];
        getrandom::getrandom(&mut nonce).map_err(|e| {
            LedgerError::Io(io::Error::other(format!(
                "reservation randomness unavailable: {e}"
            )))
        })?;
        let reservation = AttemptReservation {
            schema_version: SCHEMA_VERSION,
            authorization: authorization.clone(),
            side: side.into(),
            ordinal,
            nonce,
        };
        let reservation_id = self.put(&encode(&reservation)?)?;
        map.insert(key, format!("{RESERVATION_PREFIX}{}", reservation_id.hex()));
        self.write_private_file(&path, map.to_canonical_text()?.as_bytes())?;
        Ok(reservation_id)
    }

    /// Finalizes a reservation to one completely verified retained record.
    /// This is the only legal reservation overwrite. The separate signed
    /// finalization artifact binds side, ordinal, reservation, and attempt;
    /// compare-and-swap under the side lock prevents stale publication.
    pub fn record_attempt(
        &self,
        context: &PromotionContext<'_>,
        slot: FinalizedAttempt<'_>,
    ) -> Result<(), LedgerError> {
        self.validate_reservation(
            slot.authorization,
            slot.side,
            slot.ordinal,
            slot.reservation,
        )?;
        let record = self.load_record(slot.attestation)?;
        if verify_retained_record(context, &record)? != RecordVerification::Verified {
            return Err(LedgerError::RecordRefuted);
        }
        let authorization_object = ResultIdentity::sha256(slot.authorization.hex())?;
        let campaign_authorization: CampaignAuthorization =
            decode(&self.get(&authorization_object)?)?;
        record
            .attestation
            .verify(&campaign_authorization, slot.authorization)?;
        let finalization_bytes = self.get(slot.finalization)?;
        let finalization_artifact: ReservationFinalizationAttestation =
            decode(&finalization_bytes)?;
        finalization_artifact.verify(&campaign_authorization, slot.authorization)?;
        if record.attestation.authorization != *slot.authorization
            || record.attempt.ordinal != slot.ordinal
            || finalization_artifact.authorization != *slot.authorization
            || finalization_artifact.side != slot.side.into()
            || finalization_artifact.ordinal != slot.ordinal
            || finalization_artifact.reservation != *slot.reservation
            || finalization_artifact.attestation != *slot.attestation
        {
            return Err(LedgerError::BrokenRecordLink {
                detail: "signed attempt finalization does not match its reservation slot",
            });
        }
        self.compare_and_swap_ordinal(
            slot.authorization,
            slot.side,
            slot.ordinal,
            &format!("{RESERVATION_PREFIX}{}", slot.reservation.hex()),
            &finalized_attempt_value(slot.reservation, slot.attestation, slot.finalization),
        )
    }

    /// Index-only helper for tests whose subject is ordering, locking or
    /// malformed index behavior rather than retained-record linkage.
    #[cfg(test)]
    pub(crate) fn record_test_attempt(
        &self,
        authorization: &AuthorizationIdentity,
        side: Side,
        ordinal: u32,
        attestation: &ResultIdentity,
    ) -> Result<(), LedgerError> {
        let reservation = self.reserve_attempt(authorization, side, ordinal)?;
        self.compare_and_swap_ordinal(
            authorization,
            side,
            ordinal,
            &format!("{RESERVATION_PREFIX}{}", reservation.hex()),
            &attestation.hex(),
        )
    }

    /// Consumes an unresolved reservation without inventing an attempt. The
    /// resulting terminal artifact remains indexed permanently and causes
    /// campaign reads to fail closed with its digest.
    pub fn finalize_reservation_failure(
        &self,
        authorization: &AuthorizationIdentity,
        side: Side,
        ordinal: u32,
        reservation: &ResultIdentity,
        status: ReservationFailureStatus,
        reason_code: &str,
    ) -> Result<ResultIdentity, LedgerError> {
        self.validate_reservation(authorization, side, ordinal, reservation)?;
        let terminal = ReservationFailure {
            schema_version: SCHEMA_VERSION,
            reservation: reservation.clone(),
            authorization: authorization.clone(),
            side: side.into(),
            ordinal,
            status,
            reason_code: reason_code.to_owned(),
        };
        let terminal_id = self.put(&encode(&terminal)?)?;
        self.compare_and_swap_ordinal(
            authorization,
            side,
            ordinal,
            &format!("{RESERVATION_PREFIX}{}", reservation.hex()),
            &format!("{TERMINAL_PREFIX}{}", terminal_id.hex()),
        )?;
        Ok(terminal_id)
    }

    /// Returns the exact token required to terminalize an unresolved claim.
    ///
    /// The side lock makes this observation atomic with writers. A later
    /// finalization still uses compare-and-swap, so the token fails closed if
    /// another process wins between this lookup and the recovery command.
    pub fn unresolved_reservation(
        &self,
        authorization: &AuthorizationIdentity,
        side: Side,
        ordinal: u32,
    ) -> Result<ResultIdentity, LedgerError> {
        let dir = self.campaigns.join(authorization.hex());
        reject_existing_symlink(&dir)?;
        let path = dir.join(side.as_str());
        let _lock = ExclusiveLock::acquire(&dir.join(format!("{}.lock", side.as_str())))?;
        let map = self.read_side_index(&path)?;
        self.validate_side_index_state(authorization, side, &map)?;
        let key = format!("attestation.{ordinal}");
        let Some(value) = map.get(&key) else {
            return Err(LedgerError::OrdinalNotReserved { ordinal });
        };
        let Some(digest_hex) = value.strip_prefix(RESERVATION_PREFIX) else {
            return Err(LedgerError::OrdinalNotReserved { ordinal });
        };
        Ok(ResultIdentity::sha256(digest_hex)?)
    }

    fn validate_reservation(
        &self,
        authorization: &AuthorizationIdentity,
        side: Side,
        ordinal: u32,
        reservation: &ResultIdentity,
    ) -> Result<(), LedgerError> {
        let bytes = self.get(reservation)?;
        let retained: AttemptReservation = decode(&bytes)?;
        if retained.authorization != *authorization
            || retained.side != side.into()
            || retained.ordinal != ordinal
        {
            return Err(LedgerError::BrokenRecordLink {
                detail: "reservation object does not match its campaign slot",
            });
        }
        Ok(())
    }

    fn validate_finalized_attempt(
        &self,
        slot: FinalizedAttempt<'_>,
        record: &EvaluationRecord,
    ) -> Result<(), LedgerError> {
        let authorization_object = ResultIdentity::sha256(slot.authorization.hex())?;
        let campaign_authorization: CampaignAuthorization =
            decode(&self.get(&authorization_object)?)?;
        record
            .attestation
            .verify(&campaign_authorization, slot.authorization)?;
        let finalization_artifact: ReservationFinalizationAttestation =
            decode(&self.get(slot.finalization)?)?;
        finalization_artifact.verify(&campaign_authorization, slot.authorization)?;
        if record.attestation.authorization != *slot.authorization
            || record.attempt.ordinal != slot.ordinal
            || finalization_artifact.authorization != *slot.authorization
            || finalization_artifact.side != slot.side.into()
            || finalization_artifact.ordinal != slot.ordinal
            || finalization_artifact.reservation != *slot.reservation
            || finalization_artifact.attestation != *slot.attestation
        {
            return Err(LedgerError::BrokenRecordLink {
                detail: "signed attempt finalization does not match its campaign slot",
            });
        }
        Ok(())
    }

    fn compare_and_swap_ordinal(
        &self,
        authorization: &AuthorizationIdentity,
        side: Side,
        ordinal: u32,
        expected: &str,
        replacement: &str,
    ) -> Result<(), LedgerError> {
        let dir = self.campaigns.join(authorization.hex());
        reject_existing_symlink(&dir)?;
        create_private_dir_all(&dir)?;
        let path = dir.join(side.as_str());
        let _lock = ExclusiveLock::acquire(&dir.join(format!("{}.lock", side.as_str())))?;
        let mut map = self.read_side_index_durable(&path)?;
        self.validate_side_index_state(authorization, side, &map)?;
        let key = format!("attestation.{ordinal}");
        match map.get(&key) {
            Some(previous) if previous == replacement => {
                // `read_side_index_durable` observed this exact entry and
                // synchronized the same pre-opened directory descriptor.
                return Ok(());
            }
            Some(previous) if previous == expected => {}
            _ => return Err(LedgerError::ReservationTokenMismatch { ordinal }),
        }
        map.insert(key, replacement.to_owned());
        self.write_private_file(&path, map.to_canonical_text()?.as_bytes())
    }

    fn read_side_index(&self, path: &Path) -> Result<KvMap, LedgerError> {
        self.parse_side_index(path, read_bounded(path, MAX_LEDGER_OBJECT_BYTES)?)
    }

    fn read_side_index_durable(&self, path: &Path) -> Result<KvMap, LedgerError> {
        self.parse_side_index(path, read_bounded_durable(path, MAX_LEDGER_OBJECT_BYTES)?)
    }

    fn parse_side_index(&self, path: &Path, read: Bounded) -> Result<KvMap, LedgerError> {
        let bytes = match read {
            Bounded::Bytes(bytes) => bytes,
            Bounded::Missing => return Ok(KvMap::default()),
            Bounded::Symlink => {
                return Err(LedgerError::ObjectIsSymlink {
                    path: path.to_path_buf(),
                })
            }
            Bounded::NotRegularFile => {
                return Err(LedgerError::ObjectNotRegularFile {
                    path: path.to_path_buf(),
                })
            }
            Bounded::TooLarge => {
                return Err(LedgerError::ObjectTooLarge {
                    path: path.to_path_buf(),
                    max_bytes: MAX_LEDGER_OBJECT_BYTES,
                })
            }
        };
        let text = String::from_utf8(bytes)
            .map_err(|_| LedgerError::UnrecognizedIndexKey("<invalid UTF-8>".into()))?;
        let map = KvMap::parse(&text)?;
        if let Some(unrecognized) = map.keys().find(|key| !key.starts_with("attestation.")) {
            return Err(LedgerError::UnrecognizedIndexKey(unrecognized.to_owned()));
        }
        Ok(map)
    }

    /// Validates every existing entry before a new worker is allowed to
    /// claim another ordinal. Different ordinals may remain concurrently
    /// reserved, but malformed, substituted, or cross-campaign state may not
    /// hide elsewhere in the same index while a fresh attempt proceeds.
    fn validate_side_index_state(
        &self,
        authorization: &AuthorizationIdentity,
        side: Side,
        map: &KvMap,
    ) -> Result<(), LedgerError> {
        for (ordinal_text, value) in map.subkeys("attestation.") {
            let ordinal = ordinal_text
                .parse::<u32>()
                .map_err(|_| KvError::InvalidValue {
                    key: format!("attestation.{ordinal_text}"),
                    reason: "ordinal is not a valid u32",
                })?;
            if let Some(digest_hex) = value.strip_prefix(RESERVATION_PREFIX) {
                let reservation = ResultIdentity::sha256(digest_hex)?;
                self.validate_reservation(authorization, side, ordinal, &reservation)?;
                continue;
            }
            if let Some((reservation, attestation, finalization)) =
                parse_finalized_attempt_value(value)?
            {
                self.validate_reservation(authorization, side, ordinal, &reservation)?;
                let record = self.load_record(&attestation)?;
                self.validate_finalized_attempt(
                    FinalizedAttempt {
                        authorization,
                        side,
                        ordinal,
                        reservation: &reservation,
                        attestation: &attestation,
                        finalization: &finalization,
                    },
                    &record,
                )?;
                continue;
            }
            if let Some(digest_hex) = value.strip_prefix(TERMINAL_PREFIX) {
                let terminal = ResultIdentity::sha256(digest_hex)?;
                let bytes = self.get(&terminal)?;
                let failure: ReservationFailure = decode(&bytes)?;
                if failure.authorization != *authorization
                    || failure.side != side.into()
                    || failure.ordinal != ordinal
                {
                    return Err(LedgerError::BrokenRecordLink {
                        detail: "terminal reservation artifact does not match its campaign slot",
                    });
                }
                self.validate_reservation(authorization, side, ordinal, &failure.reservation)?;
                continue;
            }
            ResultIdentity::sha256(value)?;
        }
        Ok(())
    }

    /// The attestation digests of one campaign side, in ordinal order.
    ///
    /// Requires a gapless run of ordinals, though not necessarily starting
    /// at 1 (see this function's own contiguity check below for why: a
    /// campaign's real ordinals are one shared counter across both sides,
    /// baseline 1..=3 then candidate continuing at 4..=6). A gap means an
    /// attempt this campaign authorized is not retained, so the side cannot
    /// be read as a complete campaign — refusing here is what stops a caller
    /// from promoting a hand-picked subset of favorable attempts.
    #[allow(
        dead_code,
        reason = "legacy campaign inspection remains intentionally supported outside timing paths"
    )]
    pub fn campaign_side(
        &self,
        authorization: &AuthorizationIdentity,
        side: Side,
    ) -> Result<Vec<ResultIdentity>, LedgerError> {
        Ok(self
            .campaign_side_entries(authorization, side, SideBindingPolicy::LegacyCompatible)?
            .into_iter()
            .map(|(_, digest)| digest)
            .collect())
    }

    /// The attestation digests of one campaign side whose membership is
    /// authenticated by signed reservation-finalization artifacts.
    ///
    /// Unlike [`Self::campaign_side`], this refuses the historical bare-
    /// attestation index form. That form remains useful for replaying old
    /// evidence, but it cannot prove which side a caller should place the
    /// record on and therefore cannot support a directional timing ratio.
    pub fn campaign_side_bound(
        &self,
        authorization: &AuthorizationIdentity,
        side: Side,
    ) -> Result<Vec<ResultIdentity>, LedgerError> {
        Ok(self
            .campaign_side_entries(
                authorization,
                side,
                SideBindingPolicy::SignedFinalizationOnly,
            )?
            .into_iter()
            .map(|(_, digest)| digest)
            .collect())
    }

    /// The lowest and highest ordinal a gapless, validated campaign side
    /// holds — everything `campaign_side` itself checks, minus the digests
    /// `promote` doesn't need for this specific question.
    ///
    /// `campaign_side`'s own contiguity check only ever sees *one* side at a
    /// time, so it cannot detect a gap *at the seam between* baseline and
    /// candidate — baseline `[1,2,3]` plus candidate `[5,6,7]` (ordinal 4
    /// missing) passes both that check and `decide_promotion`'s own
    /// cross-side ordering check, which only requires every baseline
    /// ordinal to be *less than* every candidate ordinal, not *adjacent* to
    /// it. `promote` uses this to additionally require
    /// `baseline_bounds.1 + 1 == candidate_bounds.0`, closing that seam.
    #[allow(
        dead_code,
        reason = "legacy campaign inspection remains intentionally supported outside timing paths"
    )]
    pub fn campaign_side_ordinal_bounds(
        &self,
        authorization: &AuthorizationIdentity,
        side: Side,
    ) -> Result<(u32, u32), LedgerError> {
        let entries =
            self.campaign_side_entries(authorization, side, SideBindingPolicy::LegacyCompatible)?;
        // `campaign_side_entries` already refused an empty side as
        // `CampaignSideMissing`, so `entries` is never empty here.
        let first = entries.first().map(|(ordinal, _)| *ordinal).unwrap_or(0);
        let last = entries.last().map(|(ordinal, _)| *ordinal).unwrap_or(0);
        Ok((first, last))
    }

    /// Shared read-validate-parse path behind [`Self::campaign_side`] and
    /// [`Self::campaign_side_ordinal_bounds`] — one place that decodes a
    /// side's index into ordinal-sorted, gapless, digest-verified entries,
    /// so the two public views can never drift on what counts as valid.
    fn campaign_side_entries(
        &self,
        authorization: &AuthorizationIdentity,
        side: Side,
        binding: SideBindingPolicy,
    ) -> Result<Vec<(u32, ResultIdentity)>, LedgerError> {
        let dir = match self.campaign_directory(authorization, false) {
            Ok(dir) => dir,
            Err(LedgerError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                return Err(LedgerError::CampaignSideMissing {
                    authorization: authorization.hex(),
                    side,
                });
            }
            Err(error) => return Err(error),
        };
        let path = dir.path.join(side.as_str());
        let map = self.parse_side_index(
            &path,
            dir.read_bounded(side.as_str(), MAX_LEDGER_OBJECT_BYTES)?,
        )?;
        dir.verify_current(&self.campaigns_directory)?;
        if map.keys().next().is_none() {
            return Err(LedgerError::CampaignSideMissing {
                authorization: authorization.hex(),
                side,
            });
        }
        let mut entries: Vec<(u32, ResultIdentity)> = Vec::new();
        for (ordinal_text, value) in map.subkeys("attestation.") {
            let ordinal = ordinal_text
                .parse::<u32>()
                .map_err(|_| KvError::InvalidValue {
                    key: format!("attestation.{ordinal_text}"),
                    reason: "ordinal is not a valid u32",
                })?;
            if let Some(digest_hex) = value.strip_prefix(RESERVATION_PREFIX) {
                let reservation = ResultIdentity::sha256(digest_hex)?;
                self.validate_reservation(authorization, side, ordinal, &reservation)?;
                return Err(LedgerError::OrdinalStillReserved {
                    ordinal,
                    reservation: reservation.hex(),
                });
            }
            if let Some((reservation, attestation, finalization)) =
                parse_finalized_attempt_value(value)?
            {
                self.validate_reservation(authorization, side, ordinal, &reservation)?;
                let record = self.load_record(&attestation)?;
                self.validate_finalized_attempt(
                    FinalizedAttempt {
                        authorization,
                        side,
                        ordinal,
                        reservation: &reservation,
                        attestation: &attestation,
                        finalization: &finalization,
                    },
                    &record,
                )?;
                entries.push((ordinal, attestation));
                continue;
            }
            if let Some(digest_hex) = value.strip_prefix(TERMINAL_PREFIX) {
                let terminal = ResultIdentity::sha256(digest_hex)?;
                let bytes = self.get(&terminal)?;
                let failure: ReservationFailure = decode(&bytes)?;
                if failure.authorization != *authorization
                    || failure.side != side.into()
                    || failure.ordinal != ordinal
                {
                    return Err(LedgerError::BrokenRecordLink {
                        detail: "terminal reservation artifact does not match its campaign slot",
                    });
                }
                self.validate_reservation(authorization, side, ordinal, &failure.reservation)?;
                return Err(LedgerError::OrdinalTerminalFailure {
                    ordinal,
                    terminal: terminal.hex(),
                });
            }
            if binding == SideBindingPolicy::SignedFinalizationOnly {
                return Err(LedgerError::CampaignEntryHasNoSignedSideBinding { side, ordinal });
            }
            entries.push((ordinal, ResultIdentity::sha256(value)?));
        }
        entries.sort_by_key(|(ordinal, _)| *ordinal);
        let found: Vec<u32> = entries.iter().map(|(ordinal, _)| *ordinal).collect();
        // A gapless *run*, not necessarily starting at 1: `decide_promotion`
        // requires every baseline ordinal to be less than every candidate
        // ordinal (its own `ordinals_are_canonical` check, over the two
        // sides concatenated baseline-first), so a campaign's real ordinals
        // are one shared, monotonically increasing counter across both
        // sides — baseline 1..=3, candidate continuing at 4..=6, never each
        // side restarting at 1 (see `commands/candidate.rs`'s module doc).
        // What this check still catches is a hole *within* one side's own
        // run, e.g. {4, 6} missing 5 — exactly the shape of promoting from
        // a hand-picked subset that invariant 7 forbids.
        // Checked pairwise (each element is exactly one more than the
        // previous), not by comparing against a computed `first..end` range:
        // an `end` derived as `first + found.len()` overflows for an
        // accepted ordinal at `u32::MAX` (nothing above rejects one) —
        // panicking in a debug build, wrapping in release — and even a
        // `checked_add`-guarded version of that shape rejects the valid
        // single-element run `[u32::MAX]` and the valid pair
        // `[u32::MAX - 1, u32::MAX]`, since the range's own exclusive end
        // would need to be the unrepresentable `u32::MAX + 1`. Comparing
        // adjacent elements never needs to represent one past the last
        // ordinal, so it has no such boundary at all: `checked_add(1)` on
        // the true maximum, `u32::MAX`, correctly returns `None`, which can
        // never equal `Some(next)` for any real next element — exactly
        // "nothing valid can follow `u32::MAX`" — while a length-0 or
        // length-1 `found` has no adjacent pairs to check at all, so `.all`
        // is vacuously (and correctly) `true` without any separate
        // `first()`/`unwrap_or` special case.
        let contiguous = found
            .windows(2)
            .all(|pair| pair[0].checked_add(1) == Some(pair[1]));
        if !contiguous {
            return Err(LedgerError::CampaignOrdinalsNotContiguous { found });
        }
        Ok(entries)
    }

    /// Retains a promotion decision and appends it to the campaign's canonical
    /// decision sequence before returning its digest.
    ///
    /// The content-addressed object is written first. A crash before the
    /// index update therefore cannot expose a partial decision through the
    /// campaign read API, and this method does not return success until the
    /// sequence update is durable. Repeating the exact decision is
    /// idempotent; a different decision receives the next sequence number.
    pub fn put_decision(
        &self,
        decision: &PromotionDecision,
    ) -> Result<ResultIdentity, LedgerError> {
        let digest = self.put(&encode(decision)?)?;
        let dir = self.campaign_directory(&decision.authorization, false)?;
        let _lock = ExclusiveLock::acquire_at(&dir.file, "decisions.lock")?;
        dir.verify_current(&self.campaigns_directory)?;
        let mut index = self.read_decision_index(&dir, &decision.authorization)?;
        let decisions = decision_entries(&index)?;
        if decisions.iter().any(|(_, retained)| retained == &digest) {
            return Ok(digest);
        }
        let next = u32::try_from(decisions.len())
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| {
                LedgerError::UnrecognizedIndexKey("decision sequence overflow".into())
            })?;
        index.insert(format!("decision.{next}"), digest.hex());
        dir.write_private_file(
            &self.campaigns_directory,
            DECISION_INDEX_FILE,
            index.to_canonical_text()?.as_bytes(),
        )?;
        Ok(digest)
    }

    /// Retains the campaign authorization itself, so a later reader can
    /// resolve the digest every attestation is bound to without being handed
    /// the config that produced it.
    ///
    /// Invariant: successful return also establishes or validates one
    /// campaign-bound decision index under the derived authorization identity.
    /// Missing legacy state and malformed or cross-campaign indexes fail closed.
    pub fn put_authorization(
        &self,
        authorization: &CampaignAuthorization,
    ) -> Result<ResultIdentity, LedgerError> {
        let digest = self.put(&encode(authorization)?)?;
        let authorization_identity = AuthorizationIdentity::sha256(digest.hex())?;
        self.initialize_decision_index(&authorization_identity)?;
        Ok(digest)
    }

    /// Returns the complete campaign-bound decision sequence in publication
    /// order. A missing index is legacy or interrupted state, never evidence
    /// that the campaign made zero decisions.
    #[allow(
        dead_code,
        reason = "the separately reviewed export-site follow-up is the first production consumer"
    )]
    pub fn campaign_decisions(
        &self,
        authorization: &AuthorizationIdentity,
    ) -> Result<Vec<ResultIdentity>, LedgerError> {
        let dir = self.campaign_directory(authorization, false)?;
        let index = self.read_decision_index(&dir, authorization)?;
        let mut retained = Vec::new();
        for (_, digest) in decision_entries(&index)? {
            let decision: PromotionDecision = decode(&self.get(&digest)?)?;
            if decision.authorization != *authorization {
                return Err(LedgerError::BrokenRecordLink {
                    detail: "decision index contains a decision from another campaign",
                });
            }
            retained.push(digest);
        }
        Ok(retained)
    }

    /// Loads the campaign authorization retained under its independently
    /// derived identity. Recovery uses this public artifact rather than the
    /// private signing key, which may no longer be available.
    pub fn load_authorization(
        &self,
        authorization: &AuthorizationIdentity,
    ) -> Result<CampaignAuthorization, LedgerError> {
        let object = ResultIdentity::sha256(authorization.hex())?;
        Ok(decode(&self.get(&object)?)?)
    }

    fn initialize_decision_index(
        &self,
        authorization: &AuthorizationIdentity,
    ) -> Result<(), LedgerError> {
        let dir = self.campaign_directory(authorization, true)?;
        let path = dir.path.join(DECISION_INDEX_FILE);
        let _lock = ExclusiveLock::acquire_at(&dir.file, "decisions.lock")?;
        dir.verify_current(&self.campaigns_directory)?;
        match dir.read_bounded(DECISION_INDEX_FILE, MAX_LEDGER_OBJECT_BYTES)? {
            Bounded::Bytes(bytes) => {
                let text = std::str::from_utf8(&bytes).map_err(|_| {
                    LedgerError::UnrecognizedIndexKey("decision index is not UTF-8".into())
                })?;
                let index = KvMap::parse(text)?;
                validate_decision_index(&index, authorization)?;
                Ok(())
            }
            Bounded::Missing => {
                // A side index proves this campaign predates the complete
                // decision sequence. Creating an empty index here would hide
                // any retained decision objects from that history.
                if dir.entry_exists(Side::Baseline.as_str())?
                    || dir.entry_exists(Side::Candidate.as_str())?
                {
                    return Err(LedgerError::DecisionIndexMissing {
                        authorization: authorization.hex(),
                    });
                }
                let mut index = KvMap::default();
                index.insert(
                    "schema_version".into(),
                    DECISION_INDEX_SCHEMA_VERSION.to_string(),
                );
                index.insert("authorization".into(), authorization.hex());
                dir.write_private_file(
                    &self.campaigns_directory,
                    DECISION_INDEX_FILE,
                    index.to_canonical_text()?.as_bytes(),
                )
            }
            Bounded::Symlink => Err(LedgerError::PathIsSymlink { path }),
            Bounded::NotRegularFile => Err(LedgerError::ObjectNotRegularFile { path }),
            Bounded::TooLarge => Err(LedgerError::ObjectTooLarge {
                path,
                max_bytes: MAX_LEDGER_OBJECT_BYTES,
            }),
        }
    }

    fn read_decision_index(
        &self,
        dir: &CampaignDirectory,
        authorization: &AuthorizationIdentity,
    ) -> Result<KvMap, LedgerError> {
        let path = dir.path.join(DECISION_INDEX_FILE);
        let bytes = match dir.read_bounded(DECISION_INDEX_FILE, MAX_LEDGER_OBJECT_BYTES)? {
            Bounded::Missing => {
                return Err(LedgerError::DecisionIndexMissing {
                    authorization: authorization.hex(),
                })
            }
            Bounded::Symlink => return Err(LedgerError::PathIsSymlink { path }),
            Bounded::NotRegularFile => return Err(LedgerError::ObjectNotRegularFile { path }),
            Bounded::TooLarge => {
                return Err(LedgerError::ObjectTooLarge {
                    path,
                    max_bytes: MAX_LEDGER_OBJECT_BYTES,
                })
            }
            Bounded::Bytes(bytes) => bytes,
        };
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| LedgerError::UnrecognizedIndexKey("decision index is not UTF-8".into()))?;
        let index = KvMap::parse(text)?;
        validate_decision_index(&index, authorization)?;
        dir.verify_current(&self.campaigns_directory)?;
        Ok(index)
    }

    fn publish(
        &self,
        path: &Path,
        digest_hex: &str,
        bytes: &[u8],
    ) -> Result<ResultIdentity, LedgerError> {
        let (mut file, mut temporary) =
            create_random_temporary(&self.objects, ".tmp.ledger-object")?;
        let tmp = temporary.path().to_path_buf();
        {
            file.write_all(bytes)?;
            file.set_permissions(fs::Permissions::from_mode(0o400))?;
            file.sync_all()?;
        }
        // Verify what landed on disk, not merely what was intended: a
        // truncated or corrupted write must never reach a trusted-looking
        // digest path.
        let written = fs::read(&tmp)?;
        if written.len() != bytes.len() || encode_hex(&Sha256::digest(&written)) != digest_hex {
            let _ = fs::remove_file(&tmp);
            return Err(LedgerError::WriteVerificationFailed { path: tmp });
        }
        // Read-only: retained evidence must not be silently rewritable in
        // place. Unlike the executable store's objects these are never
        // exec'd and never read by a container under another uid, so
        // owner-read is sufficient and group/other get nothing.
        match durable_hard_link(&tmp, path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
                temporary.disarm();
                Ok(ResultIdentity::sha256(digest_hex)?)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp);
                temporary.disarm();
                // Another writer published this digest between our read and
                // this link. Never trust the filename that won: re-verify.
                match read_bounded_durable(path, MAX_LEDGER_OBJECT_BYTES)? {
                    Bounded::Bytes(existing)
                        if encode_hex(&Sha256::digest(&existing)) == digest_hex =>
                    {
                        Ok(ResultIdentity::sha256(digest_hex)?)
                    }
                    Bounded::Bytes(_) => Err(LedgerError::ObjectDigestMismatch {
                        path: path.to_path_buf(),
                    }),
                    _ => Err(LedgerError::ObjectMissing {
                        digest: digest_hex.to_owned(),
                    }),
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(e.into())
            }
        }
    }

    /// Writes an index file through the same write-then-verify-then-rename
    /// discipline as an object, but mutable (0o600): a campaign index grows
    /// as attempts are recorded, unlike an immutable content-addressed
    /// object.
    fn write_private_file(&self, path: &Path, bytes: &[u8]) -> Result<(), LedgerError> {
        if bytes.len() as u64 > MAX_LEDGER_OBJECT_BYTES {
            return Err(LedgerError::ObjectTooLarge {
                path: path.to_path_buf(),
                max_bytes: MAX_LEDGER_OBJECT_BYTES,
            });
        }
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "ledger index path has no containing directory",
            )
        })?;
        let prefix = format!(
            ".tmp.{}",
            path.file_name().unwrap_or_default().to_string_lossy()
        );
        let (mut file, mut temporary) = create_random_temporary(parent, &prefix)?;
        let tmp = temporary.path().to_path_buf();
        {
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        let written = fs::read(&tmp)?;
        if written != bytes {
            let _ = fs::remove_file(&tmp);
            return Err(LedgerError::WriteVerificationFailed { path: tmp });
        }
        durable_rename(&tmp, path)?;
        temporary.disarm();
        Ok(())
    }
}

fn validate_decision_index(
    index: &KvMap,
    authorization: &AuthorizationIdentity,
) -> Result<(), LedgerError> {
    if index.require_u64("schema_version")? != DECISION_INDEX_SCHEMA_VERSION {
        return Err(LedgerError::UnrecognizedIndexKey(
            "unsupported decision index schema".into(),
        ));
    }
    if index.require("authorization")? != authorization.hex() {
        return Err(LedgerError::BrokenRecordLink {
            detail: "decision index names a different campaign authorization",
        });
    }
    let expected_keys = 2 + index.subkeys("decision.").count();
    if index.keys().count() != expected_keys {
        let key = index
            .keys()
            .find(|key| {
                *key != "schema_version" && *key != "authorization" && !key.starts_with("decision.")
            })
            .unwrap_or("invalid decision index key");
        return Err(LedgerError::UnrecognizedIndexKey(key.into()));
    }
    decision_entries(index)?;
    Ok(())
}

fn decision_entries(index: &KvMap) -> Result<Vec<(u32, ResultIdentity)>, LedgerError> {
    let mut decisions = Vec::new();
    let mut seen = HashSet::new();
    for (ordinal, digest) in index.subkeys("decision.") {
        let ordinal = ordinal
            .parse::<u32>()
            .map_err(|_| LedgerError::UnrecognizedIndexKey(format!("decision.{ordinal}")))?;
        if ordinal == 0 {
            return Err(LedgerError::UnrecognizedIndexKey("decision.0".into()));
        }
        let identity = ResultIdentity::sha256(digest)?;
        if !seen.insert(identity.hex()) {
            return Err(LedgerError::UnrecognizedIndexKey(
                "decision sequence repeats one retained decision".into(),
            ));
        }
        decisions.push((ordinal, identity));
    }
    decisions.sort_by_key(|(ordinal, _)| *ordinal);
    let contiguous = decisions
        .iter()
        .enumerate()
        .all(|(index, (ordinal, _))| usize::try_from(*ordinal).ok() == Some(index + 1));
    if !contiguous {
        return Err(LedgerError::UnrecognizedIndexKey(
            "decision sequence is not contiguous from 1".into(),
        ));
    }
    Ok(decisions)
}

fn finalized_attempt_value(
    reservation: &ResultIdentity,
    attestation: &ResultIdentity,
    finalization: &ResultIdentity,
) -> String {
    format!(
        "{FINALIZED_PREFIX}{}:{}:{}",
        reservation.hex(),
        attestation.hex(),
        finalization.hex()
    )
}

fn parse_finalized_attempt_value(
    value: &str,
) -> Result<Option<(ResultIdentity, ResultIdentity, ResultIdentity)>, LedgerError> {
    let Some(rest) = value.strip_prefix(FINALIZED_PREFIX) else {
        return Ok(None);
    };
    let mut fields = rest.split(':');
    let (Some(reservation), Some(attestation), Some(finalization), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(LedgerError::BrokenRecordLink {
            detail: "finalized attempt index value is malformed",
        });
    };
    Ok(Some((
        ResultIdentity::sha256(reservation)?,
        ResultIdentity::sha256(attestation)?,
        ResultIdentity::sha256(finalization)?,
    )))
}

struct TemporaryPath {
    path: PathBuf,
    armed: bool,
}

impl TemporaryPath {
    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TemporaryPath {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_random_temporary(parent: &Path, prefix: &str) -> io::Result<(fs::File, TemporaryPath)> {
    // Same boundary as the executable store: randomness proposes a private
    // collision-resistant name, while `create_new` enforces exclusivity.
    // No ledger identity, signature, verdict, or challenge depends on it.
    for _ in 0..32 {
        let mut nonce = [0_u8; 16];
        getrandom::getrandom(&mut nonce)
            .map_err(|error| io::Error::other(format!("OS randomness unavailable: {error}")))?;
        let path = parent.join(format!("{prefix}.{}", encode_hex(&nonce)));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => return Ok((file, TemporaryPath { path, armed: true })),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique ledger temporary path",
    ))
}

enum Bounded {
    Missing,
    Symlink,
    NotRegularFile,
    TooLarge,
    Bytes(Vec<u8>),
}

/// Reads at most `max_bytes + 1` bytes, rejecting a symlink or non-regular
/// file at the *opened descriptor* rather than at a separately stat'd path.
/// Same reasoning as the executable store's equivalent: `O_NOFOLLOW` makes
/// `open` itself fail on a symlink, `Take` means an object that grows after
/// any check can never force a larger allocation, and `O_NONBLOCK` stops a
/// FIFO planted at the path from blocking inside `open`.
fn read_bounded(path: &Path, max_bytes: u64) -> io::Result<Bounded> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Bounded::Missing),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(Bounded::Symlink),
        Err(e) => return Err(e),
    };
    if !file.metadata()?.is_file() {
        return Ok(Bounded::NotRegularFile);
    }
    let mut bytes = Vec::new();
    let read = (&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)? as u64;
    if read > max_bytes {
        return Ok(Bounded::TooLarge);
    }
    Ok(Bounded::Bytes(bytes))
}

/// Reads an already-visible entry and establishes its directory durability
/// through one pre-opened directory descriptor.
///
/// This is the idempotent counterpart to descriptor-relative publication.
/// A path-based read followed by a separately opened parent `fsync` has a
/// rename window: the second open may synchronize a different directory from
/// the one through which the entry was observed. Here `openat`, the read, and
/// `fsync` all use the same directory object, which is then checked against
/// the current path before success is returned.
fn read_bounded_durable(path: &Path, max_bytes: u64) -> io::Result<Bounded> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ledger path has no parent"))?;
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "ledger path has no filename")
    })?;
    let name = CString::new(name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "ledger filename contains a NUL byte",
        )
    })?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(parent)?;
    let directory_metadata = directory.metadata()?;

    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(Bounded::Missing);
        }
        if error.raw_os_error() == Some(libc::ELOOP) {
            return Ok(Bounded::Symlink);
        }
        return Err(error);
    }
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    let outcome = if !file.metadata()?.is_file() {
        Bounded::NotRegularFile
    } else {
        let mut bytes = Vec::new();
        let read = (&mut file)
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)? as u64;
        if read > max_bytes {
            Bounded::TooLarge
        } else {
            Bounded::Bytes(bytes)
        }
    };

    directory.sync_all()?;
    let current = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(parent)?;
    let current_metadata = current.metadata()?;
    if current_metadata.dev() != directory_metadata.dev()
        || current_metadata.ino() != directory_metadata.ino()
    {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "ledger directory was replaced during durable observation",
        ));
    }
    Ok(outcome)
}

/// Refuses `path` if it already exists as a symlink, using `symlink_metadata`
/// (which does not follow the final component) rather than `metadata`
/// (which does). `Err(_)` — most commonly `NotFound`, the expected case for
/// a path this ledger is about to create for the first time — is treated as
/// "no symlink here," not as a hard failure of this check itself; any other
/// problem with the path surfaces later, from the real operation that
/// follows.
///
/// This is a directory-level version of the same discipline `read_bounded`
/// already applies to individual object and index *files*: a component that
/// exists as a symlink could redirect a subsequent `create_dir_all`,
/// `flock`, or write outside the ledger root a writable parent lets an
/// attacker (or a second, misconfigured evaluator process sharing the same
/// `ledger_root`) plant it under — the same class of gap `Ledger::open`
/// already closes for the top-level `root`/`objects`/`campaigns`
/// directories. Called here for every mutable per-campaign path this ledger
/// creates or opens, not only those three.
fn reject_existing_symlink(path: &Path) -> Result<(), LedgerError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(LedgerError::PathIsSymlink {
            path: path.to_path_buf(),
        }),
        Ok(_) | Err(_) => Ok(()),
    }
}

fn create_private_dir_all(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            create_private_dir_all(parent)?;
        }
    }
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn temp_root(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pvfast-ledger-test-{label}-{}-{}-{}",
            std::process::id(),
            nanos(),
            NEXT_TMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn authorization_digest(byte: u8) -> AuthorizationIdentity {
        AuthorizationIdentity::sha256(encode_hex(&Sha256::digest([byte]))).unwrap()
    }

    fn campaign_authorization(id: &str, secret_key: [u8; 32]) -> CampaignAuthorization {
        use provably_fast_artifacts::{
            verification_key_of, ATTESTATION_DOMAIN, ATTESTATION_KEY_PURPOSE,
            SIGNATURE_ALGORITHM_ED25519,
        };

        CampaignAuthorization {
            schema_version: SCHEMA_VERSION,
            authorization_id: id.into(),
            signature_algorithm: SIGNATURE_ALGORITHM_ED25519.into(),
            key_purpose: ATTESTATION_KEY_PURPOSE.into(),
            domain: ATTESTATION_DOMAIN.into(),
            verification_key: verification_key_of(&secret_key),
        }
    }

    fn decision(authorization: AuthorizationIdentity, seed: u8) -> PromotionDecision {
        use provably_fast_artifacts::{
            AttemptIdentity, MeasurementBoundaryIdentity, PromotionPolicyIdentity, PromotionStatus,
        };

        let identity = |tag: u8| encode_hex(&Sha256::digest([seed, tag]));
        PromotionDecision {
            schema_version: SCHEMA_VERSION,
            authorization,
            baseline_attempts: (1..=3)
                .map(|tag| AttemptIdentity::sha256(identity(tag)).unwrap())
                .collect(),
            candidate_attempts: (4..=6)
                .map(|tag| AttemptIdentity::sha256(identity(tag)).unwrap())
                .collect(),
            baseline_replays: (7..=9)
                .map(|tag| ResultIdentity::sha256(identity(tag)).unwrap())
                .collect(),
            candidate_replays: (10..=12)
                .map(|tag| ResultIdentity::sha256(identity(tag)).unwrap())
                .collect(),
            baseline_attestations: (13..=15)
                .map(|tag| ResultIdentity::sha256(identity(tag)).unwrap())
                .collect(),
            candidate_attestations: (16..=18)
                .map(|tag| ResultIdentity::sha256(identity(tag)).unwrap())
                .collect(),
            promotion_policy: PromotionPolicyIdentity::sha256(identity(19)).unwrap(),
            measurement_boundary: MeasurementBoundaryIdentity::sha256(identity(20)).unwrap(),
            max_spread_bps: 500,
            minimum_speedup_bps: 11_000,
            status: PromotionStatus::ValidButNotPromoted,
            reason_code: format!("test_decision_{seed}"),
        }
    }

    fn linked_record(
        campaign_authorization: &CampaignAuthorization,
        authorization: &AuthorizationIdentity,
        secret_key: &[u8; 32],
        ordinal: u32,
    ) -> EvaluationRecord {
        use provably_fast_artifacts::{
            sign_attestation, AttemptIdentity, AttemptStatus, AttestationBinding,
            CandidateIdentity, ProfileIdentity, ReplayResult, ReplayStatus, VerifierIdentity,
            WorkloadIdentity,
        };

        fn identity(byte: u8) -> String {
            encode_hex(&Sha256::digest([byte]))
        }

        let receipt = b"receipt".to_vec();
        let stdout = b"stdout".to_vec();
        let stderr = b"stderr".to_vec();
        let host_facts = b"host-facts".to_vec();
        let candidate_manifest = b"candidate-manifest".to_vec();
        let profile = ProfileIdentity::sha256(identity(1)).unwrap();
        let verifier = VerifierIdentity::sha256(identity(2)).unwrap();
        let attempt = RunAttempt {
            schema_version: SCHEMA_VERSION,
            authorization_id: campaign_authorization.authorization_id.clone(),
            ordinal,
            profile: profile.clone(),
            candidate: CandidateIdentity::sha256(identity(3)).unwrap(),
            workload: WorkloadIdentity::sha256(identity(4)).unwrap(),
            verifier: verifier.clone(),
            receipt: ResultIdentity::sha256(encode_hex(&Sha256::digest(&receipt))).unwrap(),
            stdout: ResultIdentity::sha256(encode_hex(&Sha256::digest(&stdout))).unwrap(),
            stderr: ResultIdentity::sha256(encode_hex(&Sha256::digest(&stderr))).unwrap(),
            executable: ResultIdentity::sha256(identity(5)).unwrap(),
            host_facts: ResultIdentity::sha256(encode_hex(&Sha256::digest(&host_facts))).unwrap(),
            command: "worker".into(),
            measurement_boundary: "test".into(),
            elapsed_ns: 1,
            status: AttemptStatus::Rejected,
        };
        let attempt_bytes = encode(&attempt).unwrap();
        let attempt_id =
            AttemptIdentity::sha256(encode_hex(&Sha256::digest(&attempt_bytes))).unwrap();
        let replay = ReplayResult {
            schema_version: SCHEMA_VERSION,
            attempt: attempt_id.clone(),
            profile,
            verifier,
            receipt: attempt.receipt.clone(),
            status: ReplayStatus::Rejected,
            reason_code: Some("test_rejected".into()),
        };
        let replay_bytes = encode(&replay).unwrap();
        let binding = AttestationBinding {
            authorization: authorization.clone(),
            attempt: attempt_id,
            replay: ResultIdentity::sha256(encode_hex(&Sha256::digest(&replay_bytes))).unwrap(),
            candidate_manifest: ResultIdentity::sha256(encode_hex(&Sha256::digest(
                &candidate_manifest,
            )))
            .unwrap(),
        };
        let attestation = sign_attestation(secret_key, &binding).unwrap();
        assert_eq!(
            attestation.verification_key,
            campaign_authorization.verification_key
        );
        let attestation_bytes = encode(&attestation).unwrap();
        EvaluationRecord {
            attempt,
            attempt_bytes,
            replay,
            replay_bytes,
            stdout,
            stderr,
            receipt,
            candidate_manifest,
            host_facts,
            attestation,
            attestation_bytes,
        }
    }

    fn retained_finalization(
        ledger: &Ledger,
        secret_key: &[u8; 32],
        authorization: &AuthorizationIdentity,
        side: Side,
        ordinal: u32,
        reservation: &ResultIdentity,
        attestation: &ResultIdentity,
    ) -> ResultIdentity {
        use provably_fast_artifacts::{
            sign_reservation_finalization, ReservationFinalizationBinding,
        };

        let artifact = sign_reservation_finalization(
            secret_key,
            &ReservationFinalizationBinding {
                authorization: authorization.clone(),
                side: side.into(),
                ordinal,
                reservation: reservation.clone(),
                attestation: attestation.clone(),
            },
        )
        .unwrap();
        ledger.put(&encode(&artifact).unwrap()).unwrap()
    }

    #[test]
    fn put_is_idempotent_by_content_and_get_round_trips() {
        let root = temp_root("round-trip");
        let ledger = Ledger::open(&root).unwrap();
        let first = ledger.put(b"some retained bytes").unwrap();
        let second = ledger.put(b"some retained bytes").unwrap();
        assert_eq!(first.hex(), second.hex());
        assert_eq!(ledger.get(&first).unwrap(), b"some retained bytes");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn authorization_initializes_an_explicit_empty_decision_sequence() {
        let root = temp_root("empty-decision-sequence");
        let ledger = Ledger::open(&root).unwrap();
        let authorization = campaign_authorization("empty-decisions", [31_u8; 32]);
        let digest = ledger.put_authorization(&authorization).unwrap();
        let identity = AuthorizationIdentity::sha256(digest.hex()).unwrap();

        assert_eq!(ledger.campaign_decisions(&identity).unwrap(), vec![]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_legacy_campaign_without_a_decision_index_fails_closed() {
        let root = temp_root("legacy-no-decisions");
        let ledger = Ledger::open(&root).unwrap();
        let authorization = campaign_authorization("legacy", [32_u8; 32]);
        let encoded = encode(&authorization).unwrap();
        let digest = ledger.put(&encoded).unwrap();
        let identity = AuthorizationIdentity::sha256(digest.hex()).unwrap();
        fs::create_dir_all(
            ledger
                .campaigns
                .join(identity.hex())
                .join(Side::Baseline.as_str()),
        )
        .unwrap();

        assert!(matches!(
            ledger.put_authorization(&authorization).unwrap_err(),
            LedgerError::DecisionIndexMissing { authorization } if authorization == identity.hex()
        ));
        assert!(matches!(
            ledger.campaign_decisions(&identity).unwrap_err(),
            LedgerError::DecisionIndexMissing { .. }
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_broken_legacy_side_symlink_cannot_be_misread_as_empty_history() {
        let root = temp_root("legacy-broken-side-symlink");
        let ledger = Ledger::open(&root).unwrap();
        let authorization = campaign_authorization("legacy-symlink", [36_u8; 32]);
        let digest = ledger.put(&encode(&authorization).unwrap()).unwrap();
        let identity = AuthorizationIdentity::sha256(digest.hex()).unwrap();
        let campaign_dir = ledger.campaigns.join(identity.hex());
        fs::create_dir_all(&campaign_dir).unwrap();
        symlink(
            campaign_dir.join("missing-side-target"),
            campaign_dir.join(Side::Candidate.as_str()),
        )
        .unwrap();

        assert!(matches!(
            ledger.put_authorization(&authorization).unwrap_err(),
            LedgerError::DecisionIndexMissing { .. }
        ));
        assert!(!campaign_dir.join(DECISION_INDEX_FILE).exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn decisions_are_ordered_and_exact_retries_are_idempotent() {
        let root = temp_root("ordered-decisions");
        let ledger = Ledger::open(&root).unwrap();
        let authorization = campaign_authorization("ordered", [33_u8; 32]);
        let digest = ledger.put_authorization(&authorization).unwrap();
        let identity = AuthorizationIdentity::sha256(digest.hex()).unwrap();
        let first = decision(identity.clone(), 1);
        let second = decision(identity.clone(), 2);

        let first_digest = ledger.put_decision(&first).unwrap();
        assert_eq!(ledger.put_decision(&first).unwrap(), first_digest);
        let second_digest = ledger.put_decision(&second).unwrap();

        assert_eq!(
            ledger.campaign_decisions(&identity).unwrap(),
            vec![first_digest, second_digest]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_gapped_or_cross_campaign_decision_index_is_refused() {
        let root = temp_root("bad-decision-index");
        let ledger = Ledger::open(&root).unwrap();
        let authorization = campaign_authorization("bad-index", [34_u8; 32]);
        let digest = ledger.put_authorization(&authorization).unwrap();
        let identity = AuthorizationIdentity::sha256(digest.hex()).unwrap();
        let retained = ledger.put_decision(&decision(identity.clone(), 3)).unwrap();
        let path = ledger
            .campaigns
            .join(identity.hex())
            .join(DECISION_INDEX_FILE);

        ledger
            .write_private_file(
                &path,
                format!(
                    "schema_version=1\nauthorization={}\ndecision.2={}\n",
                    identity.hex(),
                    retained.hex()
                )
                .as_bytes(),
            )
            .unwrap();
        assert!(matches!(
            ledger.campaign_decisions(&identity).unwrap_err(),
            LedgerError::UnrecognizedIndexKey(_)
        ));

        ledger
            .write_private_file(
                &path,
                format!(
                    "schema_version=1\nauthorization={}\ndecision.1={}\n",
                    authorization_digest(99).hex(),
                    retained.hex()
                )
                .as_bytes(),
            )
            .unwrap();
        assert!(matches!(
            ledger.campaign_decisions(&identity).unwrap_err(),
            LedgerError::BrokenRecordLink { .. }
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_decision_index_rejects_duplicate_wrong_type_and_cross_campaign_objects() {
        let root = temp_root("decision-index-object-validation");
        let ledger = Ledger::open(&root).unwrap();
        let first_authorization = campaign_authorization("first", [41_u8; 32]);
        let first_digest = ledger.put_authorization(&first_authorization).unwrap();
        let first = AuthorizationIdentity::sha256(first_digest.hex()).unwrap();
        let second_authorization = campaign_authorization("second", [42_u8; 32]);
        let second_digest = ledger.put_authorization(&second_authorization).unwrap();
        let second = AuthorizationIdentity::sha256(second_digest.hex()).unwrap();
        let retained_first = ledger.put_decision(&decision(first.clone(), 1)).unwrap();
        let retained_second = ledger.put_decision(&decision(second, 2)).unwrap();
        let wrong_type = ledger.put(b"not a promotion decision").unwrap();
        let path = ledger.campaigns.join(first.hex()).join(DECISION_INDEX_FILE);

        ledger
            .write_private_file(
                &path,
                format!(
                    "schema_version=1\nauthorization={}\ndecision.1={}\ndecision.2={}\n",
                    first.hex(),
                    retained_first.hex(),
                    retained_first.hex()
                )
                .as_bytes(),
            )
            .unwrap();
        assert!(matches!(
            ledger.campaign_decisions(&first).unwrap_err(),
            LedgerError::UnrecognizedIndexKey(_)
        ));

        for invalid in [wrong_type, retained_second] {
            ledger
                .write_private_file(
                    &path,
                    format!(
                        "schema_version=1\nauthorization={}\ndecision.1={}\n",
                        first.hex(),
                        invalid.hex()
                    )
                    .as_bytes(),
                )
                .unwrap();
            assert!(ledger.campaign_decisions(&first).is_err());
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn authorization_never_initializes_a_decision_index_through_a_campaign_symlink() {
        let root = temp_root("decision-index-campaign-symlink");
        let ledger = Ledger::open(&root).unwrap();
        let authorization = campaign_authorization("symlinked", [43_u8; 32]);
        let encoded = encode(&authorization).unwrap();
        let identity =
            AuthorizationIdentity::sha256(encode_hex(&Sha256::digest(&encoded))).unwrap();
        let elsewhere = root.join("external-decision-index-target");
        fs::create_dir_all(&elsewhere).unwrap();
        symlink(&elsewhere, ledger.campaigns.join(identity.hex())).unwrap();

        assert!(matches!(
            ledger.put_authorization(&authorization).unwrap_err(),
            LedgerError::PathIsSymlink { .. }
        ));
        assert!(fs::read_dir(&elsewhere).unwrap().next().is_none());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_replaced_campaign_directory_cannot_redirect_descriptor_relative_publication() {
        let root = temp_root("decision-index-directory-replacement");
        let ledger = Ledger::open(&root).unwrap();
        let authorization = campaign_authorization("replaced", [44_u8; 32]);
        let digest = ledger.put_authorization(&authorization).unwrap();
        let identity = AuthorizationIdentity::sha256(digest.hex()).unwrap();
        let held = ledger.campaign_directory(&identity, false).unwrap();
        let visible = ledger.campaigns.join(identity.hex());
        let displaced = ledger.campaigns.join("displaced-campaign-directory");
        fs::rename(&visible, &displaced).unwrap();
        fs::create_dir(&visible).unwrap();

        assert!(held
            .write_private_file(
                &ledger.campaigns_directory,
                "race-test",
                b"must not publish"
            )
            .is_err());
        assert!(fs::read_dir(&visible).unwrap().next().is_none());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn concurrent_decision_writers_do_not_lose_an_entry() {
        let root = temp_root("concurrent-decisions");
        let ledger = Ledger::open(&root).unwrap();
        let authorization = campaign_authorization("concurrent", [35_u8; 32]);
        let digest = ledger.put_authorization(&authorization).unwrap();
        let identity = AuthorizationIdentity::sha256(digest.hex()).unwrap();
        let ledger = std::sync::Arc::new(ledger);
        let mut handles = Vec::new();
        for seed in 1..=8 {
            let ledger = ledger.clone();
            let identity = identity.clone();
            handles.push(std::thread::spawn(move || {
                ledger.put_decision(&decision(identity, seed)).unwrap()
            }));
        }
        let mut expected = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>();
        let mut found = ledger.campaign_decisions(&identity).unwrap();
        expected.sort_by_key(|digest| digest.hex());
        found.sort_by_key(|digest| digest.hex());
        assert_eq!(found, expected);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn mutable_indexes_refuse_bytes_the_reader_cannot_recover() {
        let root = temp_root("oversized-private-index");
        let ledger = Ledger::open(&root).unwrap();
        let path = ledger.campaigns.join("oversized-index");
        let bytes = vec![b'x'; usize::try_from(MAX_LEDGER_OBJECT_BYTES).unwrap() + 1];

        assert!(matches!(
            ledger.write_private_file(&path, &bytes).unwrap_err(),
            LedgerError::ObjectTooLarge {
                path: rejected,
                max_bytes: MAX_LEDGER_OBJECT_BYTES,
            } if rejected == path
        ));
        assert!(!path.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_empty_object_is_storable_and_retrievable() {
        // A crashed attempt legitimately retains an empty manifest, so the
        // empty blob must be a first-class object rather than an edge case
        // that silently fails to store.
        let root = temp_root("empty");
        let ledger = Ledger::open(&root).unwrap();
        let digest = ledger.put(b"").unwrap();
        assert_eq!(ledger.get(&digest).unwrap(), Vec::<u8>::new());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn put_refuses_bytes_above_the_ceiling_rather_than_publishing_an_unreadable_object() {
        // Without this check, `put` would write the object successfully
        // (nothing in `publish` itself bounds the write), and every future
        // `get` for that exact digest would then fail with `ObjectTooLarge`
        // forever — `read_bounded` applies the same ceiling on the read
        // side regardless of how the oversized object got there. That is a
        // real round-trip break, not merely a theoretical one: `put_record`
        // retains every buffer of an attempt unconditionally (invariant 7),
        // so a buffer that happens to exceed this bound would otherwise be
        // "successfully" retained as evidence nothing can ever read again.
        let root = temp_root("oversized-object");
        let ledger = Ledger::open(&root).unwrap();
        let too_large = vec![0_u8; MAX_LEDGER_OBJECT_BYTES as usize + 1];

        let err = ledger.put(&too_large).unwrap_err();
        assert!(matches!(err, LedgerError::ObjectTooLarge { .. }));
        // No object must have been written under that digest at all.
        let digest_hex = encode_hex(&Sha256::digest(&too_large));
        assert!(!root
            .join("objects")
            .join("sha256")
            .join(digest_hex)
            .exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn get_refuses_an_object_whose_bytes_were_replaced() {
        let root = temp_root("tamper");
        let ledger = Ledger::open(&root).unwrap();
        let digest = ledger.put(b"original").unwrap();
        let path = ledger.object_path(&digest);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, b"tampered").unwrap();
        let err = ledger.get(&digest).unwrap_err();
        assert!(matches!(err, LedgerError::ObjectDigestMismatch { .. }));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn published_objects_are_read_only() {
        let root = temp_root("perms");
        let ledger = Ledger::open(&root).unwrap();
        let digest = ledger.put(b"immutable evidence").unwrap();
        let mode = fs::metadata(ledger.object_path(&digest))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o400, "retained evidence must not be writable");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_symlinked_object_fails_closed_rather_than_being_followed() {
        let root = temp_root("symlink-object");
        let ledger = Ledger::open(&root).unwrap();
        let elsewhere = root.join("elsewhere");
        fs::write(&elsewhere, b"target bytes").unwrap();
        let digest = ResultIdentity::sha256(encode_hex(&Sha256::digest(b"target bytes"))).unwrap();
        symlink(&elsewhere, ledger.object_path(&digest)).unwrap();

        assert!(matches!(
            ledger.get(&digest).unwrap_err(),
            LedgerError::ObjectIsSymlink { .. }
        ));
        assert!(matches!(
            ledger.put(b"target bytes").unwrap_err(),
            LedgerError::ObjectIsSymlink { .. }
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_symlinked_campaign_directory_is_refused_rather_than_reused() {
        // Same class of TOCTOU `Ledger::open` already closes for the
        // top-level `root`/`objects`/`campaigns` directories, one level
        // down: without this check, `create_private_dir_all`'s own
        // `path.is_dir()` test follows symlinks and would silently reuse a
        // pre-planted one, so every subsequent write for this campaign
        // would land wherever it points, not under this ledger's own
        // `campaigns/` tree.
        let root = temp_root("symlink-campaign-dir");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(6);
        let elsewhere = root.join("elsewhere-campaign-dir");
        fs::create_dir_all(&elsewhere).unwrap();
        symlink(&elsewhere, root.join("campaigns").join(auth.hex())).unwrap();
        let object = ledger.put(b"stand-in").unwrap();

        assert!(matches!(
            ledger
                .record_test_attempt(&auth, Side::Baseline, 1, &object)
                .unwrap_err(),
            LedgerError::PathIsSymlink { .. }
        ));
        assert!(matches!(
            ledger
                .reserve_attempt(&auth, Side::Baseline, 1)
                .unwrap_err(),
            LedgerError::PathIsSymlink { .. }
        ));
        assert!(matches!(
            ledger.campaign_side(&auth, Side::Baseline).unwrap_err(),
            LedgerError::PathIsSymlink { .. }
        ));
        assert!(matches!(
            ledger
                .campaign_side_bound(&auth, Side::Baseline)
                .unwrap_err(),
            LedgerError::PathIsSymlink { .. }
        ));
        // The symlink's target must be untouched: a bug that fell through to
        // creating or writing inside it, rather than refusing outright,
        // would leave evidence here.
        assert!(fs::read_dir(&elsewhere).unwrap().next().is_none());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_symlinked_lock_file_is_refused_rather_than_followed() {
        // `ExclusiveLock::acquire` opens with `O_CREAT`, so a *dangling*
        // symlink is the sharper case: without `O_NOFOLLOW`, this would not
        // just open an existing file through the link, it would *create*
        // one at whatever path the symlink names, entirely outside this
        // ledger's own directory.
        let root = temp_root("symlink-lock-file");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(7);
        let dir = root.join("campaigns").join(auth.hex());
        fs::create_dir_all(&dir).unwrap();
        let dangling_target = root.join("nothing-here-yet");
        symlink(&dangling_target, dir.join("baseline.lock")).unwrap();
        let object = ledger.put(b"stand-in").unwrap();

        assert!(ledger
            .record_test_attempt(&auth, Side::Baseline, 1, &object)
            .is_err());
        assert!(
            !dangling_target.exists(),
            "a dangling lock symlink must not cause its target to be created"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn missing_object_is_reported_by_digest() {
        let root = temp_root("missing");
        let ledger = Ledger::open(&root).unwrap();
        let digest = ResultIdentity::sha256(encode_hex(&Sha256::digest(b"never stored"))).unwrap();
        let err = ledger.get(&digest).unwrap_err();
        assert!(matches!(err, LedgerError::ObjectMissing { .. }));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn relative_root_is_rejected() {
        assert!(matches!(
            Ledger::open(Path::new("relative/ledger")).unwrap_err(),
            LedgerError::RootNotAbsolute
        ));
    }

    #[test]
    fn a_symlinked_intermediate_objects_directory_is_refused() {
        // `objects` sits two levels below `root` (`objects/sha256`), unlike
        // `campaigns` (checked directly, one level down): a symlink planted
        // at the *intermediate* `<root>/objects` component, pointing at an
        // ordinary real directory, would make `create_private_dir_all`
        // silently create/reuse `sha256` under wherever it points —
        // `sha256` itself would be a perfectly ordinary directory there,
        // so a check on only the final `objects/sha256` leaf (this file's
        // pre-existing check) could never catch it. This asserts `Ledger::
        // open` itself refuses before ever creating anything under the
        // symlink.
        //
        // The permissions assertion below is the point an earlier draft of
        // this fix missed: that draft called `create_private_dir_all`
        // *before* `reject_existing_symlink`, so `Ledger::open` still
        // correctly returned `PathIsSymlink` in the end, but not before
        // `create_private_dir_all`'s own `path.is_dir()`/`set_permissions`
        // had already followed the symlink and `chmod`ed its *external*
        // target to `0700` — a real, observable side effect on filesystem
        // state outside the ledger root, even though the open itself still
        // failed. Checking only "no `sha256` was created inside it" (this
        // test's original assertion) could not catch that: creating
        // nothing and silently reusing/mutating something that already
        // exists are different bugs.
        let root = temp_root("symlink-intermediate-objects");
        let elsewhere = root.join("elsewhere-objects-dir");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&elsewhere, root.join("objects")).unwrap();

        assert!(matches!(
            Ledger::open(&root).unwrap_err(),
            LedgerError::PathIsSymlink { .. }
        ));
        // The symlink's target must be untouched: no `sha256` directory
        // should have been created inside it, and its own permissions must
        // not have been silently changed.
        assert!(!elsewhere.join("sha256").exists());
        assert_eq!(
            fs::metadata(&elsewhere).unwrap().permissions().mode() & 0o777,
            0o755,
            "the symlink's external target must not be chmod'ed before the open is refused"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn campaign_side_returns_attestations_in_ordinal_order() {
        let root = temp_root("campaign-order");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(1);
        // Recorded out of order deliberately: ordering is a property of the
        // reader, not of the write sequence.
        let third = ledger.put(b"third").unwrap();
        let first = ledger.put(b"first").unwrap();
        let second = ledger.put(b"second").unwrap();
        ledger
            .record_test_attempt(&auth, Side::Baseline, 3, &third)
            .unwrap();
        ledger
            .record_test_attempt(&auth, Side::Baseline, 1, &first)
            .unwrap();
        ledger
            .record_test_attempt(&auth, Side::Baseline, 2, &second)
            .unwrap();

        let side = ledger.campaign_side(&auth, Side::Baseline).unwrap();
        assert_eq!(
            side.iter().map(|d| d.hex()).collect::<Vec<_>>(),
            vec![first.hex(), second.hex(), third.hex()]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_legacy_bare_attestation_has_no_authenticated_side_for_comparison() {
        let root = temp_root("legacy-side-binding");
        let ledger = Ledger::open(&root).unwrap();
        let authorization = authorization_digest(38);
        let attestation = ledger.put(b"legacy attestation").unwrap();
        ledger
            .record_test_attempt(&authorization, Side::Baseline, 1, &attestation)
            .unwrap();

        assert_eq!(
            ledger
                .campaign_side(&authorization, Side::Baseline)
                .unwrap(),
            vec![attestation]
        );
        assert!(matches!(
            ledger
                .campaign_side_bound(&authorization, Side::Baseline)
                .unwrap_err(),
            LedgerError::CampaignEntryHasNoSignedSideBinding {
                side: Side::Baseline,
                ordinal: 1,
            }
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_gap_in_ordinals_refuses_to_describe_a_campaign() {
        // The retention invariant, as a test: promoting from ordinals 1 and 3
        // would be promoting from a hand-picked subset of a campaign whose
        // second attempt is unaccounted for.
        let root = temp_root("gap");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(2);
        let a = ledger.put(b"a").unwrap();
        let b = ledger.put(b"b").unwrap();
        ledger
            .record_test_attempt(&auth, Side::Candidate, 1, &a)
            .unwrap();
        ledger
            .record_test_attempt(&auth, Side::Candidate, 3, &b)
            .unwrap();

        let err = ledger.campaign_side(&auth, Side::Candidate).unwrap_err();
        assert!(matches!(
            err,
            LedgerError::CampaignOrdinalsNotContiguous { .. }
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_lone_ordinal_at_u32_max_is_accepted_not_rejected() {
        // A one-element run needs exactly one value to exist — `u32::MAX`
        // itself, nothing beyond it — so it is genuinely contiguous. An
        // earlier version of this check computed an exclusive range end as
        // `first + found.len() as u32` (`u32::MAX + 1`, unrepresentable) and
        // rejected this valid run to avoid overflowing; that was overzealous
        // — a real bug this test now guards against — not merely a safe
        // fallback, since the CLI accepts ordinals all the way to
        // `u32::MAX` (see `RunArgs::ordinal`'s only bound: `!= 0`).
        let root = temp_root("ordinal-max-lone");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(3);
        let object = ledger.put(b"the last ordinal").unwrap();
        ledger
            .record_test_attempt(&auth, Side::Candidate, u32::MAX, &object)
            .unwrap();

        let side = ledger.campaign_side(&auth, Side::Candidate).unwrap();
        assert_eq!(
            side.iter().map(|d| d.hex()).collect::<Vec<_>>(),
            vec![object.hex()]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_pair_ending_at_u32_max_is_accepted_and_a_gap_near_it_still_fails() {
        // The two-element boundary case: `[u32::MAX - 1, u32::MAX]` is a
        // genuinely contiguous pair and must be accepted, while
        // `[u32::MAX - 2, u32::MAX]` (skipping `u32::MAX - 1`) is a real gap
        // and must still be refused — proving the fix distinguishes the two
        // rather than accepting everything near the boundary out of caution.
        let root = temp_root("ordinal-max-pair");
        let ledger = Ledger::open(&root).unwrap();

        let contiguous_auth = authorization_digest(4);
        let a = ledger.put(b"second to last").unwrap();
        let b = ledger.put(b"last").unwrap();
        ledger
            .record_test_attempt(&contiguous_auth, Side::Candidate, u32::MAX - 1, &a)
            .unwrap();
        ledger
            .record_test_attempt(&contiguous_auth, Side::Candidate, u32::MAX, &b)
            .unwrap();
        let side = ledger
            .campaign_side(&contiguous_auth, Side::Candidate)
            .unwrap();
        assert_eq!(
            side.iter().map(|d| d.hex()).collect::<Vec<_>>(),
            vec![a.hex(), b.hex()]
        );

        let gapped_auth = authorization_digest(5);
        let c = ledger.put(b"third to last").unwrap();
        let d = ledger.put(b"last, again").unwrap();
        ledger
            .record_test_attempt(&gapped_auth, Side::Candidate, u32::MAX - 2, &c)
            .unwrap();
        ledger
            .record_test_attempt(&gapped_auth, Side::Candidate, u32::MAX, &d)
            .unwrap();
        let err = ledger
            .campaign_side(&gapped_auth, Side::Candidate)
            .unwrap_err();
        assert!(matches!(
            err,
            LedgerError::CampaignOrdinalsNotContiguous { .. }
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_side_whose_ordinals_continue_from_the_other_side_is_accepted() {
        // The real convention (matching
        // `crates/replay/tests/reachable_candidate_promotion.rs` and
        // `decide_promotion`'s own cross-side ordinal check): one shared,
        // campaign-wide counter, baseline 1..=3 then candidate continuing at
        // 4..=6 — never each side independently restarting at 1. A
        // contiguity check that required "starts at 1" would wrongly reject
        // exactly this legitimate campaign, which is what regresses here if
        // it does.
        let root = temp_root("continues-from-other-side");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(7);
        let a = ledger.put(b"cand-a").unwrap();
        let b = ledger.put(b"cand-b").unwrap();
        let c = ledger.put(b"cand-c").unwrap();
        ledger
            .record_test_attempt(&auth, Side::Candidate, 4, &a)
            .unwrap();
        ledger
            .record_test_attempt(&auth, Side::Candidate, 5, &b)
            .unwrap();
        ledger
            .record_test_attempt(&auth, Side::Candidate, 6, &c)
            .unwrap();

        let side = ledger.campaign_side(&auth, Side::Candidate).unwrap();
        assert_eq!(
            side.iter().map(|d| d.hex()).collect::<Vec<_>>(),
            vec![a.hex(), b.hex(), c.hex()]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn campaign_side_ordinal_bounds_reports_the_lowest_and_highest_ordinal() {
        let root = temp_root("ordinal-bounds");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(8);
        let a = ledger.put(b"a").unwrap();
        let b = ledger.put(b"b").unwrap();
        let c = ledger.put(b"c").unwrap();
        ledger
            .record_test_attempt(&auth, Side::Baseline, 4, &a)
            .unwrap();
        ledger
            .record_test_attempt(&auth, Side::Baseline, 5, &b)
            .unwrap();
        ledger
            .record_test_attempt(&auth, Side::Baseline, 6, &c)
            .unwrap();

        assert_eq!(
            ledger
                .campaign_side_ordinal_bounds(&auth, Side::Baseline)
                .unwrap(),
            (4, 6)
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn re_recording_the_same_ordinal_is_idempotent_but_a_conflict_fails_closed() {
        let root = temp_root("conflict");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(3);
        let a = ledger.put(b"attempt a").unwrap();
        let b = ledger.put(b"attempt b").unwrap();

        let reservation = ledger.reserve_attempt(&auth, Side::Baseline, 1).unwrap();
        let expected = format!("{RESERVATION_PREFIX}{}", reservation.hex());
        ledger
            .compare_and_swap_ordinal(&auth, Side::Baseline, 1, &expected, &a.hex())
            .unwrap();
        // Retrying the same finalization is idempotent.
        ledger
            .compare_and_swap_ordinal(&auth, Side::Baseline, 1, &expected, &a.hex())
            .unwrap();
        // A different attestation at the same ordinal cannot overwrite the
        // winning finalization, which invariant 7 forbids.
        let err = ledger
            .compare_and_swap_ordinal(&auth, Side::Baseline, 1, &expected, &b.hex())
            .unwrap_err();
        assert!(matches!(
            err,
            LedgerError::ReservationTokenMismatch { ordinal: 1 }
        ));
        assert_eq!(
            ledger.campaign_side(&auth, Side::Baseline).unwrap().len(),
            1
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_absent_campaign_side_is_named_in_the_error() {
        let root = temp_root("absent-side");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(4);
        let err = ledger.campaign_side(&auth, Side::Baseline).unwrap_err();
        assert!(matches!(
            err,
            LedgerError::CampaignSideMissing {
                side: Side::Baseline,
                ..
            }
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_unrecognized_key_in_the_index_refuses_the_read_rather_than_dropping_it() {
        // Simulates a tampered or hand-edited index file, since this
        // ledger's own writer (`record_attempt`) never produces a key
        // outside `attestation.*`. Filtering it out (as `subkeys` alone
        // would) could let an unexpected or malformed entry vanish from a
        // read silently; this must fail the whole read instead.
        let root = temp_root("unrecognized-key");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(8);
        let digest = ledger.put(b"one attempt").unwrap();
        ledger
            .record_test_attempt(&auth, Side::Baseline, 1, &digest)
            .unwrap();

        let path = ledger
            .campaigns
            .join(auth.hex())
            .join(Side::Baseline.as_str());
        let mut contents = fs::read_to_string(&path).unwrap();
        contents.push_str("rogue_key=unexpected\n");
        fs::write(&path, contents).unwrap();

        let err = ledger.campaign_side(&auth, Side::Baseline).unwrap_err();
        assert!(matches!(
            err,
            LedgerError::UnrecognizedIndexKey(key) if key == "rogue_key"
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn reservation_refuses_a_tampered_index_instead_of_claiming_a_fresh_ordinal() {
        let root = temp_root("unrecognized-key-preflight");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(9);
        let digest = ledger.put(b"one attempt").unwrap();
        ledger
            .record_test_attempt(&auth, Side::Baseline, 1, &digest)
            .unwrap();

        let path = ledger
            .campaigns
            .join(auth.hex())
            .join(Side::Baseline.as_str());
        let mut contents = fs::read_to_string(&path).unwrap();
        contents.push_str("rogue_key=unexpected\n");
        fs::write(&path, contents).unwrap();

        // Ordinal 2 was never recorded at all, and would otherwise look
        // straightforwardly "available" — the tampering is entirely
        // unrelated to it.
        let err = ledger
            .reserve_attempt(&auth, Side::Baseline, 2)
            .unwrap_err();
        assert!(matches!(
            err,
            LedgerError::UnrecognizedIndexKey(key) if key == "rogue_key"
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn reservation_refuses_cross_campaign_state_elsewhere_in_the_index() {
        let root = temp_root("cross-campaign-reservation-state");
        let ledger = Ledger::open(&root).unwrap();
        let first = authorization_digest(9);
        let second = authorization_digest(10);
        ledger.reserve_attempt(&first, Side::Candidate, 1).unwrap();

        let first_path = ledger
            .campaigns
            .join(first.hex())
            .join(Side::Candidate.as_str());
        let second_dir = ledger.campaigns.join(second.hex());
        fs::create_dir_all(&second_dir).unwrap();
        fs::copy(&first_path, second_dir.join(Side::Candidate.as_str())).unwrap();

        assert!(matches!(
            ledger
                .reserve_attempt(&second, Side::Candidate, 2)
                .unwrap_err(),
            LedgerError::BrokenRecordLink {
                detail: "reservation object does not match its campaign slot"
            }
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn two_campaigns_sharing_an_id_under_different_keys_do_not_collide() {
        // The reason campaigns are keyed by authorization digest rather than
        // by the free-form authorization_id string: two campaigns that reuse
        // one id must not read each other's attempts.
        let root = temp_root("distinct-auth");
        let ledger = Ledger::open(&root).unwrap();
        let first_auth = authorization_digest(5);
        let second_auth = authorization_digest(6);
        let a = ledger.put(b"first campaign attempt").unwrap();
        let b = ledger.put(b"second campaign attempt").unwrap();
        ledger
            .record_test_attempt(&first_auth, Side::Baseline, 1, &a)
            .unwrap();
        ledger
            .record_test_attempt(&second_auth, Side::Baseline, 1, &b)
            .unwrap();

        assert_eq!(
            ledger.campaign_side(&first_auth, Side::Baseline).unwrap()[0].hex(),
            a.hex()
        );
        assert_eq!(
            ledger.campaign_side(&second_auth, Side::Baseline).unwrap()[0].hex(),
            b.hex()
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn concurrent_claimants_cannot_run_the_same_ordinal_twice() {
        let root = temp_root("concurrent-reservation");
        let ledger = std::sync::Arc::new(Ledger::open(&root).unwrap());
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let auth = authorization_digest(11);
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let ledger = std::sync::Arc::clone(&ledger);
                let barrier = std::sync::Arc::clone(&barrier);
                let auth = auth.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    ledger.reserve_attempt(&auth, Side::Candidate, 7)
                })
            })
            .collect();
        barrier.wait();
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();

        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(
                    result,
                    Err(LedgerError::OrdinalAlreadyClaimed { ordinal: 7 })
                ))
                .count(),
            1
        );
        assert!(matches!(
            ledger.campaign_side(&auth, Side::Candidate).unwrap_err(),
            LedgerError::OrdinalStillReserved { ordinal: 7, .. }
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn terminal_failure_is_retained_and_the_ordinal_is_never_reused() {
        let root = temp_root("terminal-reservation");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(12);
        let reservation = ledger.reserve_attempt(&auth, Side::Baseline, 1).unwrap();
        let terminal = ledger
            .finalize_reservation_failure(
                &auth,
                Side::Baseline,
                1,
                &reservation,
                ReservationFailureStatus::Aborted,
                "operator_aborted",
            )
            .unwrap();

        assert!(matches!(
            ledger.campaign_side(&auth, Side::Baseline).unwrap_err(),
            LedgerError::OrdinalTerminalFailure { ordinal: 1, terminal: found }
                if found == terminal.hex()
        ));
        assert!(matches!(
            ledger
                .reserve_attempt(&auth, Side::Baseline, 1)
                .unwrap_err(),
            LedgerError::OrdinalAlreadyClaimed { ordinal: 1 }
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn stale_reservation_token_cannot_finalize_another_claim() {
        let root = temp_root("stale-reservation-token");
        let ledger = Ledger::open(&root).unwrap();
        let auth = authorization_digest(13);
        let active = ledger.reserve_attempt(&auth, Side::Candidate, 4).unwrap();
        let stale = AttemptReservation {
            schema_version: SCHEMA_VERSION,
            authorization: auth.clone(),
            side: CampaignSide::Candidate,
            ordinal: 4,
            nonce: [0x5a; 32],
        };
        let stale = ledger.put(&encode(&stale).unwrap()).unwrap();

        assert!(matches!(
            ledger
                .finalize_reservation_failure(
                    &auth,
                    Side::Candidate,
                    4,
                    &stale,
                    ReservationFailureStatus::InfrastructureFailed,
                    "stale_token",
                )
                .unwrap_err(),
            LedgerError::ReservationTokenMismatch { ordinal: 4 }
        ));
        assert!(matches!(
            ledger.campaign_side(&auth, Side::Candidate).unwrap_err(),
            LedgerError::OrdinalStillReserved { ordinal: 4, reservation }
                if reservation == active.hex()
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn stale_reservation_token_is_not_idempotent_after_successful_finalization() {
        use provably_fast_artifacts::{
            digest, verification_key_of, ATTESTATION_DOMAIN, ATTESTATION_KEY_PURPOSE,
            SIGNATURE_ALGORITHM_ED25519,
        };

        let root = temp_root("stale-reservation-after-success");
        let ledger = Ledger::open(&root).unwrap();
        let secret_key = [15_u8; 32];
        let campaign_authorization = CampaignAuthorization {
            schema_version: SCHEMA_VERSION,
            authorization_id: "stale-reservation-after-success".into(),
            signature_algorithm: SIGNATURE_ALGORITHM_ED25519.into(),
            key_purpose: ATTESTATION_KEY_PURPOSE.into(),
            domain: ATTESTATION_DOMAIN.into(),
            verification_key: verification_key_of(&secret_key),
        };
        let auth = AuthorizationIdentity::sha256(digest(&campaign_authorization).unwrap()).unwrap();
        ledger.put_authorization(&campaign_authorization).unwrap();
        let baseline_root = root.join("baseline");
        provably_fast_baseline::build(&baseline_root).unwrap();
        let base_source = provably_fast_replay::load_baseline_source(&baseline_root).unwrap();
        let executable_source = root.join("worker");
        fs::write(&executable_source, [5_u8]).unwrap();
        let executable_store =
            provably_fast_replay::ExecutableStore::open(&root.join("store")).unwrap();
        executable_store
            .stage(
                &executable_source,
                provably_fast_replay::MAX_EXECUTABLE_BYTES,
            )
            .unwrap();
        let context = provably_fast_replay::PromotionContext {
            store: &executable_store,
            authorization: &campaign_authorization,
            base_source: &base_source,
        };
        let active = ledger.reserve_attempt(&auth, Side::Candidate, 5).unwrap();
        let stale = AttemptReservation {
            schema_version: SCHEMA_VERSION,
            authorization: auth.clone(),
            side: CampaignSide::Candidate,
            ordinal: 5,
            nonce: [0x6b; 32],
        };
        let stale = ledger.put(&encode(&stale).unwrap()).unwrap();
        let record = linked_record(&campaign_authorization, &auth, &secret_key, 5);
        let attestation = ledger.put_record(&record).unwrap();
        let finalization = retained_finalization(
            &ledger,
            &secret_key,
            &auth,
            Side::Candidate,
            5,
            &active,
            &attestation,
        );
        let stale_finalization = retained_finalization(
            &ledger,
            &secret_key,
            &auth,
            Side::Candidate,
            5,
            &stale,
            &attestation,
        );

        ledger
            .record_attempt(
                &context,
                FinalizedAttempt {
                    authorization: &auth,
                    side: Side::Candidate,
                    ordinal: 5,
                    reservation: &active,
                    attestation: &attestation,
                    finalization: &finalization,
                },
            )
            .unwrap();
        // Retrying the exact transition remains idempotent.
        ledger
            .record_attempt(
                &context,
                FinalizedAttempt {
                    authorization: &auth,
                    side: Side::Candidate,
                    ordinal: 5,
                    reservation: &active,
                    attestation: &attestation,
                    finalization: &finalization,
                },
            )
            .unwrap();

        assert!(matches!(
            ledger
                .record_attempt(
                    &context,
                    FinalizedAttempt {
                        authorization: &auth,
                        side: Side::Candidate,
                        ordinal: 5,
                        reservation: &stale,
                        attestation: &attestation,
                        finalization: &stale_finalization,
                    },
                )
                .unwrap_err(),
            LedgerError::ReservationTokenMismatch { ordinal: 5 }
        ));
        assert_eq!(
            ledger.campaign_side(&auth, Side::Candidate).unwrap(),
            vec![attestation.clone()]
        );
        assert_eq!(
            ledger.campaign_side_bound(&auth, Side::Candidate).unwrap(),
            vec![attestation]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn finalization_signature_rejects_cross_side_and_attestation_substitution() {
        use provably_fast_artifacts::{
            digest, verification_key_of, ATTESTATION_DOMAIN, ATTESTATION_KEY_PURPOSE,
            SIGNATURE_ALGORITHM_ED25519,
        };

        let root = temp_root("signed-finalization-substitution");
        let ledger = Ledger::open(&root).unwrap();
        let secret_key = [19_u8; 32];
        let campaign_authorization = CampaignAuthorization {
            schema_version: SCHEMA_VERSION,
            authorization_id: "signed-finalization-substitution".into(),
            signature_algorithm: SIGNATURE_ALGORITHM_ED25519.into(),
            key_purpose: ATTESTATION_KEY_PURPOSE.into(),
            domain: ATTESTATION_DOMAIN.into(),
            verification_key: verification_key_of(&secret_key),
        };
        let authorization =
            AuthorizationIdentity::sha256(digest(&campaign_authorization).unwrap()).unwrap();
        ledger.put_authorization(&campaign_authorization).unwrap();

        let baseline_root = root.join("baseline");
        provably_fast_baseline::build(&baseline_root).unwrap();
        let base_source = provably_fast_replay::load_baseline_source(&baseline_root).unwrap();
        let worker = root.join("worker");
        fs::write(&worker, [5_u8]).unwrap();
        let store = provably_fast_replay::ExecutableStore::open(&root.join("store")).unwrap();
        store
            .stage(&worker, provably_fast_replay::MAX_EXECUTABLE_BYTES)
            .unwrap();
        let context = provably_fast_replay::PromotionContext {
            store: &store,
            authorization: &campaign_authorization,
            base_source: &base_source,
        };

        let reservation = ledger
            .reserve_attempt(&authorization, Side::Candidate, 6)
            .unwrap();
        let record = linked_record(&campaign_authorization, &authorization, &secret_key, 6);
        let attestation = ledger.put_record(&record).unwrap();

        let wrong_side = retained_finalization(
            &ledger,
            &secret_key,
            &authorization,
            Side::Baseline,
            6,
            &reservation,
            &attestation,
        );
        assert!(matches!(
            ledger
                .record_attempt(
                    &context,
                    FinalizedAttempt {
                        authorization: &authorization,
                        side: Side::Candidate,
                        ordinal: 6,
                        reservation: &reservation,
                        attestation: &attestation,
                        finalization: &wrong_side,
                    },
                )
                .unwrap_err(),
            LedgerError::BrokenRecordLink { .. }
        ));

        let other_attestation = ledger.put(b"other-attestation").unwrap();
        let wrong_attestation = retained_finalization(
            &ledger,
            &secret_key,
            &authorization,
            Side::Candidate,
            6,
            &reservation,
            &other_attestation,
        );
        assert!(matches!(
            ledger
                .record_attempt(
                    &context,
                    FinalizedAttempt {
                        authorization: &authorization,
                        side: Side::Candidate,
                        ordinal: 6,
                        reservation: &reservation,
                        attestation: &attestation,
                        finalization: &wrong_attestation,
                    },
                )
                .unwrap_err(),
            LedgerError::BrokenRecordLink { .. }
        ));
        assert_eq!(
            ledger
                .unresolved_reservation(&authorization, Side::Candidate, 6)
                .unwrap(),
            reservation
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn concurrent_terminal_finalization_has_one_winner() {
        let root = temp_root("concurrent-terminal");
        let ledger = std::sync::Arc::new(Ledger::open(&root).unwrap());
        let auth = authorization_digest(14);
        let reservation = ledger.reserve_attempt(&auth, Side::Candidate, 9).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let handles: Vec<_> = [
            (ReservationFailureStatus::Aborted, "operator_aborted"),
            (
                ReservationFailureStatus::InfrastructureFailed,
                "worker_lost",
            ),
        ]
        .into_iter()
        .map(|(status, reason)| {
            let ledger = std::sync::Arc::clone(&ledger);
            let barrier = std::sync::Arc::clone(&barrier);
            let auth = auth.clone();
            let reservation = reservation.clone();
            std::thread::spawn(move || {
                barrier.wait();
                ledger.finalize_reservation_failure(
                    &auth,
                    Side::Candidate,
                    9,
                    &reservation,
                    status,
                    reason,
                )
            })
        })
        .collect();
        barrier.wait();
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();

        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(
                    result,
                    Err(LedgerError::ReservationTokenMismatch { ordinal: 9 })
                ))
                .count(),
            1
        );
        assert!(matches!(
            ledger.campaign_side(&auth, Side::Candidate).unwrap_err(),
            LedgerError::OrdinalTerminalFailure { ordinal: 9, .. }
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn concurrent_writers_never_lose_an_attempt() {
        // Without `ExclusiveLock`, each thread reads the index, appends to
        // its own in-memory copy, and publishes — a classic lost-update
        // race whose failure mode is silent: the losing writer's ordinal is
        // just absent, and `campaign_side` sees a *contiguous* run over
        // whatever survived, never an error. Real concurrent writers are a
        // real shape (an operator's shell loop, or a future multi-agent
        // orchestrator), so this drives genuine concurrency rather than
        // asserting the lock type exists: 8 threads each record one
        // distinct ordinal on the same side, and every single one must
        // still be present afterward.
        let root = temp_root("concurrent-writers");
        let ledger = std::sync::Arc::new(Ledger::open(&root).unwrap());
        let auth = authorization_digest(9);
        const WRITERS: u32 = 8;
        let digests: Vec<ResultIdentity> = (1..=WRITERS)
            .map(|i| ledger.put(format!("attempt-{i}").as_bytes()).unwrap())
            .collect();

        let handles: Vec<_> = (0..WRITERS)
            .map(|i| {
                let ledger = std::sync::Arc::clone(&ledger);
                let auth = auth.clone();
                let digest = digests[i as usize].clone();
                std::thread::spawn(move || {
                    ledger
                        .record_test_attempt(&auth, Side::Candidate, i + 1, &digest)
                        .unwrap();
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }

        let side = ledger.campaign_side(&auth, Side::Candidate).unwrap();
        assert_eq!(
            side.len(),
            WRITERS as usize,
            "every writer's ordinal must be retained; a lost update would \
             shrink this count while campaign_side still reports success"
        );
        let mut got: Vec<String> = side.iter().map(|d| d.hex()).collect();
        let mut want: Vec<String> = digests.iter().map(|d| d.hex()).collect();
        got.sort();
        want.sort();
        assert_eq!(got, want);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn temporary_path_guard_removes_a_failed_prepublication_file() {
        let root = temp_root("temporary-cleanup");
        let (mut file, temporary) = create_random_temporary(&root, ".tmp.cleanup-test").unwrap();
        let path = temporary.path().to_path_buf();
        file.write_all(b"not published").unwrap();
        drop(file);
        drop(temporary);
        assert!(!path.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn stale_deterministic_temporary_name_cannot_block_index_publication() {
        let root = temp_root("stale-index-temp");
        let ledger = Ledger::open(&root).unwrap();
        let index = root.join("campaign-index");
        let stale = root.join(format!(".tmp.campaign-index.{}.0", std::process::id()));
        fs::write(&stale, b"orphaned prior write").unwrap();

        ledger.write_private_file(&index, b"current index").unwrap();
        assert_eq!(fs::read(&index).unwrap(), b"current index");
        assert_eq!(fs::read(&stale).unwrap(), b"orphaned prior write");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn object_path_is_always_inside_the_ledger_root() {
        // The identities addressing objects are 64-hex by construction, so no
        // caller-supplied value can escape the object directory. Asserted
        // rather than assumed, since this is what makes a flat store safe.
        let root = temp_root("containment");
        let ledger = Ledger::open(&root).unwrap();
        let digest = ResultIdentity::sha256(encode_hex(&Sha256::digest(b"x"))).unwrap();
        let path = ledger.object_path(&digest);
        assert!(path.starts_with(root.join("objects").join("sha256")));
        assert!(!path.to_string_lossy().contains(".."));
        fs::remove_dir_all(&root).unwrap();
    }
}
