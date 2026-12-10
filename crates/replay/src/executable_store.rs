//! Evaluator-owned, content-addressed executable store.
//!
//! # The gap this module closes
//!
//! The historical replay prototype read a worker binary's bytes, computed
//! their digest, and separately executed the same *path* by name:
//!
//! ```text
//! let worker_bytes = fs::read(worker)?;      // (1) read
//! let mut command = Command::new(worker);    // (2) execute the same PATH
//! ...
//! executable: result_id(&worker_bytes)?,     // (3) record the digest from (1)
//! ```
//!
//! The digest recorded in `RunAttempt.executable` and the bytes actually
//! `exec`'d were related only by timing and pathname convention: nothing
//! prevented `worker` from resolving to different bytes between steps (1) and
//! (2), and the bytes from (1) were discarded, so no later replay or
//! promotion could resolve that digest back to retained evidence.
//!
//! # What this module guarantees instead
//!
//! [`ExecutableStore::stage`] reads and hashes an evaluator-selected source
//! once, publishes those exact bytes into a content-addressed, read-only,
//! no-clobber blob store (`<root>/sha256/<hex>`, following the same core
//! rule as the [OCI descriptor]/[OCI image layout] convention — a content
//! identity is re-verified from bytes, never trusted by filename alone —
//! though unlike an OCI descriptor this store's *persisted* identity,
//! `RunAttempt.executable`, is digest-only: size is enforced internally by
//! `stage`/[`ExecutableStore::verify`] against a caller-supplied bound, not
//! carried alongside the digest as a separate recorded field), and returns a
//! [`StagedExecutable`] whose path is the *only* object ever executed for
//! that identity. [`ExecutableStore::verify`] independently re-derives an
//! identity's bytes from the store, bounded by the same caller-supplied
//! maximum, so replay and promotion can resolve `RunAttempt.executable` to
//! retained evidence instead of trusting a caller-asserted digest.
//!
//! [OCI descriptor]: https://github.com/opencontainers/image-spec/blob/main/descriptor.md
//! [OCI image layout]: https://github.com/opencontainers/image-spec/blob/main/image-layout.md
//!
//! # What this module does not claim
//!
//! This closes accidental and adversarial path/digest substitution *within*
//! the repository's declared checked-in bounded-worker model. It provides no
//! isolation from arbitrary hostile native code running as the evaluator's own
//! OS user: [`fexecve(3)`][fexecve] would remove the remaining path-vs-fd gap
//! at `exec` time, but portable `std::process::Command` exposes no equivalent
//! and shell workers have their own descriptor-handling caveats, so this MVP
//! accepts a documented, narrower boundary — see `crates/replay/README.md`.
//! Public, arbitrary-code submission remains explicitly unsupported and would
//! require a VM/microVM boundary this crate does not provide.
//!
//! [fexecve]: https://man7.org/linux/man-pages/man3/fexecve.3.html

use core::fmt;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};

use provably_fast_artifacts::{ArtifactError, ResultIdentity};
use sha2::{Digest, Sha256};

/// A retained, verified executable object and its evaluator-derived identity.
///
/// `path()` is the only path that may ever be `exec`'d or re-verified for this
/// object: it is a file inside the store, published read+execute (`0o555`,
/// never writable by anyone — see [`ExecutableStore::publish`] for why owner
/// alone is not enough) so that no later write can silently change what it
/// contains.
#[derive(Debug, Clone)]
pub struct StagedExecutable {
    identity: ResultIdentity,
    size: u64,
    path: PathBuf,
}

impl StagedExecutable {
    pub fn identity(&self) -> &ResultIdentity {
        &self.identity
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// The store-owned path to execute. Never derive an execution path from
    /// candidate output or from any path other than this one.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug)]
pub enum ExecutableStoreError {
    RootNotAbsolute,
    RootIsSymlink {
        path: PathBuf,
    },
    SourceNotAbsolute,
    SourceIsSymlink,
    SourceNotRegularFile,
    SourceTooLarge {
        max_bytes: u64,
    },
    BlobIsSymlink {
        path: PathBuf,
    },
    BlobNotRegularFile {
        path: PathBuf,
    },
    BlobSizeMismatch {
        path: PathBuf,
        expected: u64,
        actual: u64,
    },
    BlobTooLarge {
        path: PathBuf,
        max_bytes: u64,
        actual_at_least: u64,
    },
    BlobDigestMismatch {
        path: PathBuf,
    },
    BlobMissing {
        path: PathBuf,
    },
    WriteVerificationFailed {
        path: PathBuf,
    },
    Io(io::Error),
    Artifact(ArtifactError),
}

impl fmt::Display for ExecutableStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootNotAbsolute => f.write_str("executable store root must be an absolute path"),
            Self::RootIsSymlink { path } => write!(
                f,
                "executable store path must not be a symlink: {}",
                path.display()
            ),
            Self::SourceNotAbsolute => {
                f.write_str("executable source path must be an absolute path")
            }
            Self::SourceIsSymlink => f.write_str("executable source must not be a symlink"),
            Self::SourceNotRegularFile => f.write_str("executable source must be a regular file"),
            Self::SourceTooLarge { max_bytes } => {
                write!(f, "executable source exceeds the {max_bytes}-byte bound")
            }
            Self::BlobIsSymlink { path } => {
                write!(f, "store object must not be a symlink: {}", path.display())
            }
            Self::BlobNotRegularFile { path } => {
                write!(f, "store object must be a regular file: {}", path.display())
            }
            Self::BlobSizeMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "store object {} has size {actual}, expected {expected}",
                path.display()
            ),
            Self::BlobTooLarge {
                path,
                max_bytes,
                actual_at_least,
            } => write!(
                f,
                "store object {} is at least {actual_at_least} bytes, exceeding the {max_bytes}-byte bound",
                path.display()
            ),
            Self::BlobDigestMismatch { path } => write!(
                f,
                "store object {} does not hash to its own filename",
                path.display()
            ),
            Self::BlobMissing { path } => {
                write!(f, "store object is missing: {}", path.display())
            }
            Self::WriteVerificationFailed { path } => write!(
                f,
                "write to {} did not read back as written; refusing to publish",
                path.display()
            ),
            Self::Io(e) => write!(f, "executable store I/O error: {e}"),
            Self::Artifact(e) => write!(f, "executable store artifact error: {e}"),
        }
    }
}

impl std::error::Error for ExecutableStoreError {}
impl From<io::Error> for ExecutableStoreError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<ArtifactError> for ExecutableStoreError {
    fn from(value: ArtifactError) -> Self {
        Self::Artifact(value)
    }
}

/// An evaluator-owned, content-addressed store of executable bytes.
///
/// The root is always supplied by the caller (the evaluator's own
/// orchestration code), never derived from candidate output, matching every
/// other evaluator-owned path in this crate (`baseline_root`, `worker`).
#[derive(Debug)]
pub struct ExecutableStore {
    blobs: PathBuf,
}

impl ExecutableStore {
    /// Opens (creating if absent) a store rooted at `root`. The store directory
    /// tree is created with owner-only permissions.
    pub fn open(root: &Path) -> Result<Self, ExecutableStoreError> {
        if !root.is_absolute() {
            return Err(ExecutableStoreError::RootNotAbsolute);
        }
        reject_existing_symlink(root)?;
        let blobs = root.join("sha256");
        create_private_dir_all(&blobs)?;
        reject_existing_symlink(&blobs)?;
        Ok(Self { blobs })
    }

    fn blob_path(&self, hex_digest: &str) -> PathBuf {
        // `hex_digest` is always exactly 64 lowercase hex characters: it comes
        // either from hashing bytes ourselves (`encode_hex`, this module) or
        // from `ResultIdentity::hex()`, whose only constructor
        // (`ResultIdentity::sha256`) rejects anything that does not parse as
        // 64 hex characters. Neither can contain `/`, `..`, or other
        // path-traversal characters.
        self.blobs.join(hex_digest)
    }

    /// Reads `source` once, verifies it is an ordinary evaluator-selected
    /// file within `max_bytes`, and publishes its exact bytes into the
    /// content-addressed store. Returns the object to execute.
    ///
    /// A pre-existing object at the computed digest path is reused only after
    /// independently re-reading and re-hashing it: its filename is never
    /// trusted on its own.
    pub fn stage(
        &self,
        source: &Path,
        max_bytes: u64,
    ) -> Result<StagedExecutable, ExecutableStoreError> {
        if !source.is_absolute() {
            return Err(ExecutableStoreError::SourceNotAbsolute);
        }
        let bytes = read_bounded_regular_file(source, max_bytes)?;
        let digest = encode_hex(&Sha256::digest(&bytes));
        let size = bytes.len() as u64;
        let blob_path = self.blob_path(&digest);

        if let Some(staged) = self.try_reuse(&blob_path, &digest, size)? {
            return Ok(staged);
        }
        self.publish(&blob_path, &digest, &bytes)
    }

    /// Independently re-derives `identity`'s bytes from the store and returns
    /// their size. Used both as a post-execution defense-in-depth check and
    /// by replay/promotion to resolve a recorded executable identity to
    /// retained evidence before trusting an attempt. `max_bytes` bounds the
    /// read the same way [`Self::stage`]'s does: a corrupted or
    /// maliciously-large object at a digest path can never force more than
    /// `max_bytes + 1` bytes to be allocated, regardless of what the object's
    /// metadata claims.
    pub fn verify(
        &self,
        identity: &ResultIdentity,
        max_bytes: u64,
    ) -> Result<u64, ExecutableStoreError> {
        let hex_digest = identity.hex();
        let blob_path = self.blob_path(&hex_digest);
        let bytes = match read_bounded_at_most(&blob_path, max_bytes)? {
            BoundedRead::Missing => {
                // `ENOENT` on the full blob path cannot, by itself,
                // distinguish "the store retains no object under this
                // identity" from "the store's blob directory (or an
                // ancestor) is gone" — the kernel reports both identically.
                // The two mean opposite things to a caller verifying
                // retained evidence: the first is a verdict about the
                // record (it names an executable nothing retained), the
                // second means no verdict could be reached at all. So a
                // missing leaf is reported as `BlobMissing` only when the
                // blob directory itself is still observably present;
                // otherwise the directory's own error propagates as `Io`,
                // which callers classify as infrastructure. The check is
                // necessarily after the failed open — a store being
                // concurrently deleted can race it — but each answer is
                // taken from the store's state at the moment it was
                // observed, and a store mid-deletion reporting
                // infrastructure rather than refutation is the failure
                // direction every caller of this crate prefers.
                return match fs::symlink_metadata(&self.blobs) {
                    // Only a real directory at the blob path supports the
                    // "leaf genuinely missing" conclusion. `symlink_metadata`
                    // does not follow the final component, so a symlink
                    // planted here after `open` reports as a symlink, not as
                    // the directory it points to — and it must: `O_NOFOLLOW`
                    // on the blob open guards only the *final* path
                    // component, so a symlinked `sha256` silently redirects
                    // the whole lookup during traversal, and a leaf absent
                    // from the redirect target (or a dangling link) comes
                    // back as the same `ENOENT` a genuinely missing object
                    // produces. A store whose blob directory has been
                    // replaced is tampered or unavailable evaluator state —
                    // no trustworthy verdict about the record was reached —
                    // so anything but an intact directory propagates as an
                    // infrastructure-class error, mirroring the symlink
                    // rejection `open` itself applies to this same path.
                    Ok(meta) if meta.file_type().is_dir() => {
                        Err(ExecutableStoreError::BlobMissing { path: blob_path })
                    }
                    Ok(meta) if meta.file_type().is_symlink() => {
                        Err(ExecutableStoreError::RootIsSymlink {
                            path: self.blobs.clone(),
                        })
                    }
                    Ok(_) => Err(ExecutableStoreError::Io(io::Error::new(
                        io::ErrorKind::NotADirectory,
                        "executable store blob directory is not a directory",
                    ))),
                    Err(directory_error) => Err(ExecutableStoreError::Io(directory_error)),
                };
            }
            BoundedRead::Symlink => {
                return Err(ExecutableStoreError::BlobIsSymlink { path: blob_path });
            }
            BoundedRead::NotRegularFile => {
                return Err(ExecutableStoreError::BlobNotRegularFile { path: blob_path });
            }
            BoundedRead::TooLarge {
                reported_len_at_open,
            } => {
                return Err(ExecutableStoreError::BlobTooLarge {
                    path: blob_path,
                    max_bytes,
                    actual_at_least: reported_len_at_open,
                });
            }
            BoundedRead::Bytes(bytes) => bytes,
        };
        if encode_hex(&Sha256::digest(&bytes)) != hex_digest {
            return Err(ExecutableStoreError::BlobDigestMismatch { path: blob_path });
        }
        Ok(bytes.len() as u64)
    }

    /// Reuses an existing object only after independently verifying its size
    /// and digest. Returns `Ok(None)` when nothing exists at `blob_path` yet;
    /// a wrong-size or wrong-content object at an already-claimed digest path
    /// is a hard error, never silently overwritten and never silently reused.
    fn try_reuse(
        &self,
        blob_path: &Path,
        expected_digest_hex: &str,
        expected_size: u64,
    ) -> Result<Option<StagedExecutable>, ExecutableStoreError> {
        // A valid reuse can only ever be exactly `expected_size` bytes, so
        // bounding the read at `expected_size + 1` loses nothing legitimate
        // and caps the allocation a malicious or corrupted object at this
        // path can force.
        let bytes = match read_bounded_at_most(blob_path, expected_size)? {
            BoundedRead::Missing => return Ok(None),
            BoundedRead::Symlink => {
                return Err(ExecutableStoreError::BlobIsSymlink {
                    path: blob_path.to_path_buf(),
                });
            }
            BoundedRead::NotRegularFile => {
                return Err(ExecutableStoreError::BlobNotRegularFile {
                    path: blob_path.to_path_buf(),
                });
            }
            BoundedRead::TooLarge {
                reported_len_at_open,
            } => {
                return Err(ExecutableStoreError::BlobSizeMismatch {
                    path: blob_path.to_path_buf(),
                    expected: expected_size,
                    actual: reported_len_at_open,
                });
            }
            BoundedRead::Bytes(bytes) => bytes,
        };
        if bytes.len() as u64 != expected_size
            || encode_hex(&Sha256::digest(&bytes)) != expected_digest_hex
        {
            return Err(ExecutableStoreError::BlobDigestMismatch {
                path: blob_path.to_path_buf(),
            });
        }
        Ok(Some(StagedExecutable {
            identity: ResultIdentity::sha256(expected_digest_hex)?,
            size: expected_size,
            path: blob_path.to_path_buf(),
        }))
    }

    /// Writes `bytes` to a private temporary name, verifies the write by
    /// reading it back, makes it read+execute for owner, group, and other —
    /// never write, for anyone — and publishes it under `blob_path` through
    /// an atomic no-clobber link. A concurrent publisher (or any pre-existing
    /// object discovered only at link time) is resolved by re-verification,
    /// never by overwriting.
    ///
    /// Owner-only (`0o500`) would be enough for `Boundary::CheckedInWorker`
    /// (crates/replay/src/lib.rs), which always execs a staged object as this
    /// same process's own uid, but not for `Boundary::SwarmContained`: that
    /// boundary execs the identical staged object bind-mounted into a
    /// container running under a *different*, deliberately non-owning,
    /// evaluator-chosen host uid (`HOST_SUBORDINATE_ID` in
    /// `crates/replay/src/containment.rs`) — by design, so a container
    /// escape cannot inherit this process's own privileges. `stage` has no
    /// visibility into which boundary a given object will run under, and the
    /// same content-addressed object can legitimately be reused across both,
    /// so the store's published mode must satisfy the more demanding
    /// boundary unconditionally. The write bit stays 0 for every principal
    /// in both cases, so the integrity guarantee this exists for — no later
    /// write can silently change what a staged object contains — is
    /// identical either way; only readability by a uid other than the
    /// publisher's own changes.
    fn publish(
        &self,
        blob_path: &Path,
        digest_hex: &str,
        bytes: &[u8],
    ) -> Result<StagedExecutable, ExecutableStoreError> {
        let (mut file, mut temporary) = create_random_temporary(&self.blobs, ".tmp.executable")?;
        let tmp_path = temporary.path().to_path_buf();
        {
            file.write_all(bytes)?;
            file.set_permissions(fs::Permissions::from_mode(0o555))?;
            file.sync_all()?;
        }
        // Verify what actually landed on disk, not only what we intended to
        // write: a truncated or corrupted write must never reach a
        // trusted-looking digest path.
        let written = fs::read(&tmp_path)?;
        if written.len() != bytes.len() || encode_hex(&Sha256::digest(&written)) != digest_hex {
            let _ = fs::remove_file(&tmp_path);
            return Err(ExecutableStoreError::WriteVerificationFailed { path: tmp_path });
        }
        match durable_hard_link(&tmp_path, blob_path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                temporary.disarm();
                Ok(StagedExecutable {
                    identity: ResultIdentity::sha256(digest_hex)?,
                    size: bytes.len() as u64,
                    path: blob_path.to_path_buf(),
                })
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                temporary.disarm();
                // Another attempt (or process) published this digest between
                // our existence check and now. Never trust the filename that
                // won the race: independently re-verify before reuse.
                match self.try_reuse(blob_path, digest_hex, bytes.len() as u64)? {
                    Some(staged) => Ok(staged),
                    None => Err(ExecutableStoreError::BlobMissing {
                        path: blob_path.to_path_buf(),
                    }),
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                Err(e.into())
            }
        }
    }
}

/// Creates a hard link and makes that publication crash-durable.
///
/// The containing directory is opened before publication. Both `linkat(2)`
/// and the following `fsync(2)` use that same descriptor, so a concurrent
/// rename cannot redirect the sync to another directory object.
#[doc(hidden)]
pub fn durable_hard_link(source: &Path, destination: &Path) -> io::Result<()> {
    let directory = PublicationDirectory::open(destination)?;
    match directory.hard_link(source, destination) {
        Ok(()) => directory.sync_and_verify(),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            // The competing publisher may crash before its own directory
            // sync. Sync the descriptor we observed the existing entry
            // through before allowing the caller to reuse that object.
            directory.sync_and_verify()?;
            Err(error)
        }
        Err(error) => Err(error),
    }
}

/// Atomically replaces `destination` with `source` and makes the directory
/// mutation crash-durable using one pre-opened directory descriptor.
#[doc(hidden)]
pub fn durable_rename(source: &Path, destination: &Path) -> io::Result<()> {
    let directory = PublicationDirectory::open(destination)?;
    directory.rename(source, destination)?;
    directory.sync_and_verify()
}

struct PublicationDirectory {
    path: PathBuf,
    directory: File,
    device: u64,
    inode: u64,
}

impl PublicationDirectory {
    fn open(target: &Path) -> io::Result<Self> {
        let path = target.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "published path has no containing directory",
            )
        })?;
        let directory = open_directory(path)?;
        let metadata = directory.metadata()?;
        Ok(Self {
            path: path.to_path_buf(),
            device: metadata.dev(),
            inode: metadata.ino(),
            directory,
        })
    }

    fn hard_link(&self, source: &Path, destination: &Path) -> io::Result<()> {
        let source = self.child_name(source)?;
        let destination = self.child_name(destination)?;
        let result = unsafe {
            libc::linkat(
                self.directory.as_raw_fd(),
                source.as_ptr(),
                self.directory.as_raw_fd(),
                destination.as_ptr(),
                0,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn rename(&self, source: &Path, destination: &Path) -> io::Result<()> {
        let source = self.child_name(source)?;
        let destination = self.child_name(destination)?;
        let result = unsafe {
            libc::renameat(
                self.directory.as_raw_fd(),
                source.as_ptr(),
                self.directory.as_raw_fd(),
                destination.as_ptr(),
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn child_name(&self, path: &Path) -> io::Result<CString> {
        if path.parent() != Some(self.path.as_path()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "publication source and destination must share one directory",
            ));
        }
        let name = path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "publication path has no filename",
            )
        })?;
        CString::new(name.as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "publication filename contains a NUL byte",
            )
        })
    }

    fn sync_and_verify(&self) -> io::Result<()> {
        self.directory.sync_all()?;
        self.verify_current_path()
    }

    fn verify_current_path(&self) -> io::Result<()> {
        let current = open_directory(&self.path)?;
        let metadata = current.metadata()?;
        if metadata.dev() != self.device || metadata.ino() != self.inode {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "publication directory was replaced during publication",
            ));
        }
        Ok(())
    }
}

fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)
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

fn create_random_temporary(parent: &Path, prefix: &str) -> io::Result<(File, TemporaryPath)> {
    // The nonce proposes a hard-to-collide private name; it is not an
    // artifact identity or cryptographic challenge. `create_new` is the
    // actual exclusivity check. OS-randomness failure and 32 consecutive
    // collisions fail publication before any object is acknowledged.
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
        "could not allocate a unique temporary publication path",
    ))
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, ExecutableStoreError> {
    match read_bounded_at_most(path, max_bytes)? {
        BoundedRead::Missing => Err(io::Error::from(io::ErrorKind::NotFound).into()),
        BoundedRead::Symlink => Err(ExecutableStoreError::SourceIsSymlink),
        BoundedRead::NotRegularFile => Err(ExecutableStoreError::SourceNotRegularFile),
        BoundedRead::TooLarge { .. } => Err(ExecutableStoreError::SourceTooLarge { max_bytes }),
        BoundedRead::Bytes(bytes) => Ok(bytes),
    }
}

/// Outcome of [`read_bounded_at_most`], generic over which specific
/// [`ExecutableStoreError`] variant a call site should report (a staged
/// source and a stored blob use different variants for the same underlying
/// condition).
enum BoundedRead {
    Missing,
    Symlink,
    NotRegularFile,
    /// The read hit `max_bytes + 1` before the underlying object ended.
    /// `reported_len_at_open` is an `fstat` on the same already-open
    /// descriptor, taken purely for error-message accuracy — it is never
    /// used to decide how much to read or allocate, so it cannot be used to
    /// smuggle an oversized read past the bound below.
    TooLarge {
        reported_len_at_open: u64,
    },
    Bytes(Vec<u8>),
}

/// Reads at most `max_bytes + 1` bytes from `path`, rejecting a symlink or
/// non-regular file at the *opened* descriptor rather than at a separately
/// stat'd path. This closes the TOCTOU window in the bare
/// `stat`-then-`fs::read` pattern: `O_NOFOLLOW` makes `open` itself fail on a
/// symlink, and `Take`-bounding the read means an object that grows after
/// any check (including after this very `open`) can never cause more than
/// `max_bytes + 1` bytes to be allocated or read. `O_NONBLOCK` additionally
/// stops a FIFO planted at `path` from blocking the evaluator inside `open`;
/// it has no effect on a regular file's `read`, and the file-type check
/// below still rejects a FIFO before anything is read from it.
fn read_bounded_at_most(path: &Path, max_bytes: u64) -> io::Result<BoundedRead> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BoundedRead::Missing),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(BoundedRead::Symlink),
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(BoundedRead::NotRegularFile);
    }
    let reported_len_at_open = meta.len();
    let mut bytes = Vec::new();
    let read = (&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)? as u64;
    if read > max_bytes {
        return Ok(BoundedRead::TooLarge {
            reported_len_at_open,
        });
    }
    Ok(BoundedRead::Bytes(bytes))
}

/// Rejects `path` if it already exists and is a symlink. The store root and
/// its `sha256` blob directory must be real directories this evaluator
/// controls directly, not a redirect to a location outside its intended
/// retention boundary. Ordinary ancestor directories above `root` (for
/// example an OS temp-directory convention like macOS's `/tmp` ->
/// `/private/tmp`) are not this store's concern and are left to
/// [`create_private_dir_all`]'s normal, symlink-following ancestor creation.
fn reject_existing_symlink(path: &Path) -> Result<(), ExecutableStoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ExecutableStoreError::RootIsSymlink {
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
fn monotonic_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn encode_hex(bytes: &[u8]) -> String {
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
    use std::os::unix::fs::symlink;

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pvfast-exestore-test-{label}-{}-{}",
            std::process::id(),
            monotonic_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn write_source(dir: &Path, name: &str, contents: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn stages_and_verifies_a_fresh_executable() {
        let dir = temp_dir("fresh");
        let source = write_source(&dir, "worker", b"#!/bin/sh\necho hi\n");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let staged = store.stage(&source, 4096).unwrap();
        assert_eq!(staged.size(), 18);
        assert!(staged.path().starts_with(dir.join("store").join("sha256")));
        assert_eq!(store.verify(staged.identity(), 4096).unwrap(), 18);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reuses_an_identical_pre_existing_object_after_verification() {
        let dir = temp_dir("reuse");
        let source = write_source(&dir, "worker", b"identical-bytes");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let first = store.stage(&source, 4096).unwrap();
        let second = store.stage(&source, 4096).unwrap();
        assert_eq!(first.identity().hex(), second.identity().hex());
        assert_eq!(first.path(), second.path());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn source_path_replaced_after_staging_does_not_change_the_staged_object() {
        let dir = temp_dir("swap");
        let source = write_source(&dir, "worker", b"original-bytes");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let staged = store.stage(&source, 4096).unwrap();
        let staged_contents_before = fs::read(staged.path()).unwrap();

        // Replace what `source` points at after staging completed.
        fs::write(&source, b"replaced-bytes-of-different-length").unwrap();

        let staged_contents_after = fs::read(staged.path()).unwrap();
        assert_eq!(staged_contents_before, staged_contents_after);
        assert_eq!(staged_contents_after, b"original-bytes");
        assert_eq!(store.verify(staged.identity(), 4096).unwrap(), 14);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn staged_object_mutation_is_detected_by_verify() {
        let dir = temp_dir("mutate");
        let source = write_source(&dir, "worker", b"trust-me");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let staged = store.stage(&source, 4096).unwrap();

        // The store publishes objects read+execute-only; simulate a
        // filesystem-level tamper by forcing writability back on, matching
        // what an adversary with unexpected write access would need to do.
        fs::set_permissions(staged.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(staged.path(), b"tampered").unwrap();

        let err = store.verify(staged.identity(), 4096).unwrap_err();
        assert!(matches!(
            err,
            ExecutableStoreError::BlobDigestMismatch { .. }
                | ExecutableStoreError::BlobSizeMismatch { .. }
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wrong_bytes_under_the_expected_digest_path_fail_closed() {
        let dir = temp_dir("wrong-bytes");
        let source = write_source(&dir, "worker", b"expected-bytes-here");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let identity =
            ResultIdentity::sha256(encode_hex(&Sha256::digest(b"expected-bytes-here"))).unwrap();
        let blob_path = dir.join("store").join("sha256").join(identity.hex());
        fs::create_dir_all(blob_path.parent().unwrap()).unwrap();
        fs::write(&blob_path, b"expected-bytes-heRe").unwrap(); // wrong content, same length

        let err = store.stage(&source, 4096).unwrap_err();
        assert!(matches!(
            err,
            ExecutableStoreError::BlobDigestMismatch { .. }
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wrong_size_blob_fails_closed() {
        let dir = temp_dir("wrong-size");
        let source = write_source(&dir, "worker", b"twelve-bytes");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let identity =
            ResultIdentity::sha256(encode_hex(&Sha256::digest(b"twelve-bytes"))).unwrap();
        let blob_path = dir.join("store").join("sha256").join(identity.hex());
        fs::create_dir_all(blob_path.parent().unwrap()).unwrap();
        fs::write(&blob_path, b"twelve-bytes-but-longer-now").unwrap();

        let err = store.stage(&source, 4096).unwrap_err();
        assert!(matches!(err, ExecutableStoreError::BlobSizeMismatch { .. }));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn symlinked_blob_fails_closed() {
        let dir = temp_dir("symlink-blob");
        let source = write_source(&dir, "worker", b"symlink-target-bytes");
        let elsewhere = write_source(&dir, "elsewhere", b"symlink-target-bytes");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let identity =
            ResultIdentity::sha256(encode_hex(&Sha256::digest(b"symlink-target-bytes"))).unwrap();
        let blob_path = dir.join("store").join("sha256").join(identity.hex());
        fs::create_dir_all(blob_path.parent().unwrap()).unwrap();
        symlink(&elsewhere, &blob_path).unwrap();

        let err = store.stage(&source, 4096).unwrap_err();
        assert!(matches!(err, ExecutableStoreError::BlobIsSymlink { .. }));
        let err = store.verify(&identity, 4096).unwrap_err();
        assert!(matches!(err, ExecutableStoreError::BlobIsSymlink { .. }));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn symlinked_source_fails_closed() {
        let dir = temp_dir("symlink-source");
        let real = write_source(&dir, "real", b"real-bytes");
        let link = dir.join("worker-link");
        symlink(&real, &link).unwrap();
        let store = ExecutableStore::open(&dir.join("store")).unwrap();

        let err = store.stage(&link, 4096).unwrap_err();
        assert!(matches!(err, ExecutableStoreError::SourceIsSymlink));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn oversized_source_is_rejected_before_allocation() {
        let dir = temp_dir("oversized");
        let source = write_source(&dir, "worker", &vec![0u8; 4096]);
        let store = ExecutableStore::open(&dir.join("store")).unwrap();

        let err = store.stage(&source, 1024).unwrap_err();
        assert!(matches!(
            err,
            ExecutableStoreError::SourceTooLarge { max_bytes: 1024 }
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_object_fails_closed_on_verify() {
        let dir = temp_dir("missing");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let identity =
            ResultIdentity::sha256(encode_hex(&Sha256::digest(b"never-staged"))).unwrap();

        let err = store.verify(&identity, 4096).unwrap_err();
        assert!(matches!(err, ExecutableStoreError::BlobMissing { .. }));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn relative_source_and_root_are_rejected() {
        let dir = temp_dir("relative");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let err = store.stage(Path::new("relative/worker"), 4096).unwrap_err();
        assert!(matches!(err, ExecutableStoreError::SourceNotAbsolute));
        assert!(matches!(
            ExecutableStore::open(Path::new("relative/store")).unwrap_err(),
            ExecutableStoreError::RootNotAbsolute
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn non_regular_source_fails_closed() {
        let dir = temp_dir("non-regular");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let err = store.stage(&dir, 4096).unwrap_err(); // a directory, not a file
        assert!(matches!(err, ExecutableStoreError::SourceNotRegularFile));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn published_blob_is_readable_and_executable_by_anyone_but_writable_by_no_one() {
        // Owner-only (0o500) is not enough: Boundary::SwarmContained execs a
        // staged object bind-mounted into a container running as a
        // deliberately different, non-owning host uid (see `publish`'s doc
        // comment). This is the regression guard for that: an accidental
        // revert to 0o500 would silently break every SwarmContained attempt
        // again without failing any test that only execs as this process's
        // own uid.
        let dir = temp_dir("perms");
        let source = write_source(&dir, "worker", b"perm-check-bytes");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let staged = store.stage(&source, 4096).unwrap();
        let mode = fs::metadata(staged.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o555,
            "owner, group, and other must all be read+execute, never write"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn executable_identity_is_always_derived_from_content_never_supplied_by_a_caller() {
        // `stage()` is the only public way to obtain a `StagedExecutable`, and
        // it never accepts an identity as input: staging different content at
        // the same nominal path always yields the identity matching what was
        // actually written, proving the identity tracks bytes, not a caller's
        // assertion about them.
        let dir = temp_dir("caller-identity");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let source = dir.join("worker");
        fs::write(&source, b"first-content").unwrap();
        let first = store.stage(&source, 4096).unwrap();
        fs::write(&source, b"second-content-with-different-length").unwrap();
        let second = store.stage(&source, 4096).unwrap();
        assert_ne!(first.identity().hex(), second.identity().hex());
        assert_eq!(
            first.identity().hex(),
            encode_hex(&Sha256::digest(b"first-content"))
        );
        assert_eq!(
            second.identity().hex(),
            encode_hex(&Sha256::digest(b"second-content-with-different-length"))
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_orphaned_temporary_publish_artifact_is_never_treated_as_valid_evidence() {
        // Simulates a process interrupted between writing the private
        // temporary object and publishing it: an orphaned `.tmp.*` file must
        // never satisfy `verify()` for the digest its own content would hash
        // to, since `verify()` only ever resolves the canonical
        // `sha256/<hex>` path, never a temporary name.
        let dir = temp_dir("orphaned-tmp");
        let store = ExecutableStore::open(&dir.join("store")).unwrap();
        let content = b"content-that-was-never-published";
        let identity = ResultIdentity::sha256(encode_hex(&Sha256::digest(content))).unwrap();
        let orphan_path = dir.join("store").join("sha256").join(".tmp.orphan.12345");
        fs::write(&orphan_path, content).unwrap();

        let err = store.verify(&identity, 4096).unwrap_err();
        assert!(matches!(err, ExecutableStoreError::BlobMissing { .. }));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn durable_publication_refuses_a_symlinked_containing_directory() {
        let dir = temp_dir("directory-sync-parent");
        let real_parent = dir.join("real");
        fs::create_dir(&real_parent).unwrap();
        let source = real_parent.join("source");
        fs::write(&source, b"durable").unwrap();
        durable_hard_link(&source, &real_parent.join("object")).unwrap();

        let linked_parent = dir.join("linked");
        std::os::unix::fs::symlink(&real_parent, &linked_parent).unwrap();
        let err = durable_hard_link(&source, &linked_parent.join("other")).unwrap_err();
        assert!(matches!(
            err.raw_os_error(),
            Some(code) if code == libc::ELOOP || code == libc::ENOTDIR
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn directory_replacement_cannot_redirect_the_durability_sync() {
        let dir = temp_dir("directory-replacement");
        let named_parent = dir.join("objects");
        let moved_parent = dir.join("objects-moved");
        fs::create_dir(&named_parent).unwrap();
        fs::write(named_parent.join("source"), b"durable").unwrap();

        let publication = PublicationDirectory::open(&named_parent.join("object")).unwrap();
        fs::rename(&named_parent, &moved_parent).unwrap();
        fs::create_dir(&named_parent).unwrap();

        publication
            .hard_link(&named_parent.join("source"), &named_parent.join("object"))
            .unwrap();
        let err = publication.sync_and_verify().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(moved_parent.join("object").is_file());
        assert!(!named_parent.join("object").exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
