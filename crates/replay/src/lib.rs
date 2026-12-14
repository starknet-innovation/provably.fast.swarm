//! Bounded candidate execution, strict replay, and fail-closed promotion.

mod containment;
mod executable_store;

use core::fmt;
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use provably_fast_artifacts::*;
use provably_fast_candidates::{
    candidate_identity_from_manifest, evaluate, expected_candidate_identity,
    verify_retained_manifest_identity, verify_retained_receipt, CandidateKind, CandidateOutput,
    CandidateVerdict,
};
use sha2::{Digest, Sha256};

pub use containment::{
    detect_capabilities, Boundary, ContainmentCapabilities, ContainmentError, OciBundle,
    SwarmAttempt, SwarmAttemptSpec, HOST_SUBORDINATE_ID, HOST_WORKLOAD_ID,
};
pub use executable_store::{
    durable_hard_link, durable_rename, ExecutableStore, ExecutableStoreError, StagedExecutable,
};

pub const COMMAND_GRAMMAR: &str =
    "provably-fast-candidate-worker <candidate-id> <base-source-sha256> <output>";
/// What the recorded `elapsed_ns` actually spans, recorded verbatim in every
/// `RunAttempt` so no reader has to infer it.
///
/// It is the parent's wall clock from immediately before `spawn()` to the
/// instant the child is observed to exit, and it says so rather than claiming
/// to be the child's own execution time. Neither endpoint can be tightened
/// honestly on this boundary: the parent cannot observe when the child truly
/// began (`spawn()` returning is not a barrier — the child may already be
/// running, or finished), and asking the candidate to timestamp itself would
/// take a measurement from hostile input. Starting the clock after `spawn()`
/// returns would silently *omit* however much the child executed before the
/// parent was scheduled again, biasing a speedup in the candidate's favor;
/// starting it before includes this evaluator's own fork/exec cost instead,
/// which is symmetric across baseline and candidate (both are launched
/// identically) and can only ever understate a speedup. Between an error that
/// flatters a candidate and one that penalizes it, this records the latter.
///
/// Parent-side validation after exit — store re-verification, output reads,
/// strict verification — is excluded.
pub const MEASUREMENT_BOUNDARY: &str =
    "parent wall clock from pre-spawn to observed child exit; parent validation excluded";
/// Bound on the worker binary's own size, checked before it is read into
/// memory. Sized from an observed real worker, not guessed: a checked-in
/// worker that statically links the Stwo/ark-ff prover stack, built under
/// this workspace's own `[profile.release] debug = true` (embedding full
/// debug info in release binaries), measured **81,875,368 bytes (~78 MiB)**
/// on Linux (`x86_64`/`aarch64`-`unknown-linux-gnu`) for this lane's own
/// `adversarial-worker` fixture — which links exactly the same dependency
/// stack a real candidate worker would. 256 MiB leaves roughly 3x headroom
/// over that measurement while still bounding a misconfigured or hostile
/// path.
pub const MAX_EXECUTABLE_BYTES: u64 = 256 * 1024 * 1024;
/// Bound on each of the two candidate-produced output files
/// (`candidate.pvfa`, `receipt.bin`), checked before either is read into
/// memory. 8 MiB is generous for a manifest and a Stwo state-machine receipt
/// pair at the pinned workload size.
pub const MAX_CANDIDATE_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
/// How long [`run_candidate`] keeps collecting already-written child output
/// *after* killing the process group, before concluding that some descendant
/// outside that group still holds a write end of the pipe.
///
/// This is deliberately a small fixed grace period rather than a wait for
/// end-of-file. EOF on a pipe requires every write end to close, so a
/// candidate whose descendant calls `setsid()` — leaving the process group
/// this evaluator can name — and then holds its inherited stdout could
/// otherwise keep the evaluator waiting for as long as it likes, defeating
/// `ExecutionLimits::timeout` entirely. Bounding the drain keeps the
/// configured timeout meaningful; the residual containment failure is
/// reported as `descendant_retained_output_pipe` rather than hidden.
const OUTPUT_DRAIN_GRACE: Duration = Duration::from_millis(250);
/// How long to wait for the waiter thread to publish an exit instant once the
/// kernel has already confirmed the leader exited. Bounded so a descheduled
/// waiter cannot extend the attempt; if it expires, the elapsed figure falls
/// back to a conservative upper bound rather than a fabricated one.
const EXIT_INSTANT_PUBLISH_GRACE: Duration = Duration::from_millis(50);
const EXPECTED_OUTPUTS: [&str; 2] = ["candidate.pvfa", "receipt.bin"];
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy)]
pub struct ExecutionLimits {
    pub timeout: Duration,
    pub memory_bytes: u64,
    pub file_bytes: u64,
    pub output_bytes: usize,
    pub cpu_seconds: u64,
}

impl Default for ExecutionLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            memory_bytes: 2 * 1024 * 1024 * 1024,
            file_bytes: 32 * 1024 * 1024,
            output_bytes: 1024 * 1024,
            cpu_seconds: 30,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EvaluationRecord {
    pub attempt: RunAttempt,
    pub attempt_bytes: Vec<u8>,
    pub replay: ReplayResult,
    pub replay_bytes: Vec<u8>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub receipt: Vec<u8>,
    /// The candidate's own manifest bytes, retained rather than discarded
    /// after run-time validation. Without these, replay and promotion have no
    /// way to re-derive the declared candidate identity or edit surface and
    /// must take `RunAttempt.candidate` on trust. Empty when the attempt
    /// produced no usable manifest.
    pub candidate_manifest: Vec<u8>,
    pub host_facts: Vec<u8>,
    /// The evaluator's signature over this record, and the canonical bytes it
    /// was encoded as. Promotion refuses any record whose attestation does not
    /// verify against the campaign's pinned key, which is what distinguishes a
    /// record this evaluator produced from one a caller assembled.
    pub attestation: AttemptAttestation,
    pub attestation_bytes: Vec<u8>,
}

#[derive(Debug)]
pub enum ReplayError {
    Io(io::Error),
    Artifact(ArtifactError),
    Baseline(String),
    ExecutableStore(ExecutableStoreError),
    InvalidInput(&'static str),
    Internal(String),
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Artifact(e) => write!(f, "artifact error: {e}"),
            Self::Baseline(e) => write!(f, "baseline error: {e}"),
            Self::ExecutableStore(e) => write!(f, "executable store error: {e}"),
            Self::InvalidInput(e) => write!(f, "invalid evaluator input: {e}"),
            Self::Internal(e) => write!(f, "evaluator failure: {e}"),
        }
    }
}

impl std::error::Error for ReplayError {}
impl From<io::Error> for ReplayError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<ArtifactError> for ReplayError {
    fn from(value: ArtifactError) -> Self {
        Self::Artifact(value)
    }
}
impl From<ExecutableStoreError> for ReplayError {
    fn from(value: ExecutableStoreError) -> Self {
        Self::ExecutableStore(value)
    }
}

#[derive(Clone)]
struct BaselineContext {
    source: SourceIdentity,
    profile: ProfileIdentity,
    workload: WorkloadIdentity,
    verifier: VerifierIdentity,
}

fn digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn result_id(bytes: &[u8]) -> Result<ResultIdentity, ArtifactError> {
    ResultIdentity::sha256(digest(bytes))
}

fn attempt_id(bytes: &[u8]) -> Result<AttemptIdentity, ArtifactError> {
    AttemptIdentity::sha256(digest(bytes))
}

/// The trusted base identity a real baseline package at `root` derives to —
/// re-verified from the package's own retained, tamper-evident artifacts
/// (`provably_fast_baseline::replay`), never taken from anything a candidate
/// or a caller-supplied manifest claims.
///
/// This is the one legitimate way for a caller outside this crate (the CLI's
/// `promote` command, in particular) to obtain a `PromotionContext.base_source`:
/// decoding it from a retained `EvaluationRecord`'s own `candidate_manifest`
/// instead would let that manifest certify itself, which
/// `record_is_self_consistent`'s `manifest_derives_from_trusted_base` check
/// exists specifically to catch when it happens. `load_baseline` itself stays
/// private; this exposes only the one field a promotion caller needs,
/// through the identical verified path.
pub fn load_baseline_source(root: &Path) -> Result<SourceIdentity, ReplayError> {
    Ok(load_baseline(root)?.source)
}

fn load_baseline(root: &Path) -> Result<BaselineContext, ReplayError> {
    provably_fast_baseline::replay(root).map_err(|e| ReplayError::Baseline(format!("{e:?}")))?;
    let source = decode::<SourceToolchainManifest>(&fs::read(root.join("source-toolchain.pvfa"))?)?;
    let profile_bytes = fs::read(root.join("profile.pvfa"))?;
    let workload_bytes = fs::read(root.join("workload.pvfa"))?;
    let verifier_bytes = fs::read(root.join("verifier.pvfa"))?;
    Ok(BaselineContext {
        source: source.source,
        profile: ProfileIdentity::sha256(digest(&profile_bytes))?,
        workload: WorkloadIdentity::sha256(digest(&workload_bytes))?,
        verifier: VerifierIdentity::sha256(digest(&verifier_bytes))?,
    })
}

struct OutputDir(PathBuf);

impl OutputDir {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for OutputDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fresh_output_dir() -> Result<OutputDir, ReplayError> {
    let base = std::env::temp_dir();
    for _ in 0..32 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ReplayError::Internal("system clock predates Unix epoch".into()))?
            .as_nanos();
        let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!(
            "pvfast-run-{}-{nanos}-{serial}",
            std::process::id()
        ));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&path) {
            Ok(()) => return Ok(OutputDir(path)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(ReplayError::Internal(
        "could not allocate an evaluator output directory".into(),
    ))
}

fn contained_attempt_id(
    bundle_dir: &Path,
    authorization_identity: &AuthorizationIdentity,
    ordinal: u32,
) -> Result<String, ReplayError> {
    let bundle_instance = bundle_dir
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or_else(|| ReplayError::Internal("containment bundle has no UTF-8 basename".into()))?;
    if !bundle_instance
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(ReplayError::Internal(
            "containment bundle basename is not a safe container identifier".into(),
        ));
    }
    Ok(format!(
        "{bundle_instance}-{}-{ordinal}",
        authorization_identity.hex()
    ))
}

fn prepare_contained_output_files(root: &Path) -> Result<Vec<(PathBuf, PathBuf)>, ReplayError> {
    let mut mounts = Vec::with_capacity(EXPECTED_OUTPUTS.len());
    for name in EXPECTED_OUTPUTS {
        let host_path = root.join(name);
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&host_path)?;
        // Keep evaluator ownership. The parent directory remains
        // evaluator-owned mode 0700, so unrelated host users cannot traverse
        // to the file; inside the container, the exact bind mount is the only
        // route to it. Grant the mapped workload read/write through the
        // "other" bits rather than chowning the inode. A candidate that owned
        // the file could chmod it to 000 after writing and revoke the
        // evaluator's post-teardown read access, turning hostile output into
        // an unrecorded evaluator error. Evaluator ownership makes chmod fail
        // while preserving the exact write capability this mount intends.
        fs::set_permissions(&host_path, fs::Permissions::from_mode(0o606))?;
        mounts.push((host_path, PathBuf::from("/out").join(name)));
    }
    Ok(mounts)
}

/// One capped, non-blocking accumulator over a child output pipe.
///
/// Reading a child's pipes on dedicated threads with a blocking read until
/// EOF is not safe for an evaluator that must honor a timeout: EOF arrives
/// only when *every* write end closes, including any the candidate leaked to
/// a descendant that escaped the process group, so a blocking join on such a
/// reader can outlive the configured bound without limit. This type is
/// drained by the caller's own deadline-controlled loop instead, so the
/// evaluator always retains control of when it stops waiting.
struct CappedPipe {
    fd: RawFd,
    kept: Vec<u8>,
    cap: usize,
    exceeded: bool,
    eof: bool,
}

impl CappedPipe {
    /// Takes the raw descriptor of an already-owned pipe handle and switches
    /// it to non-blocking. The caller must keep the owning handle alive for
    /// as long as this value is drained: this type borrows the descriptor and
    /// never closes it.
    fn new(fd: RawFd, cap: usize) -> io::Result<Self> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            kept: Vec::new(),
            cap,
            exceeded: false,
            eof: false,
        })
    }

    /// Consumes what is currently readable without ever blocking, and — just
    /// as importantly — always returns after a bounded amount of work. Sets
    /// `eof` only on a real end-of-file, never on `EAGAIN`: a pipe with no
    /// data available right now is not a closed pipe.
    ///
    /// The per-pass bound is not an optimization. Draining until `EAGAIN`
    /// would hand control back to the caller only when the writer pauses, so
    /// a worker in a tight write loop keeps data continuously readable and
    /// this function never returns — which would put the caller's deadline
    /// checks out of reach and let sustained output extend an attempt without
    /// limit. That is the same unbounded-wait defect that blocking reader
    /// threads had, just relocated, so every pass is capped and the caller
    /// re-checks its deadline between passes. Bytes past `cap` are still read
    /// and discarded (the pipe must keep moving for the writer to make
    /// progress and for end-of-file to be reachable), but that reading is now
    /// bounded per pass too.
    fn drain_available(&mut self) -> io::Result<()> {
        const CHUNK: usize = 8192;
        /// Bytes consumed per pass. Large enough that ordinary output is
        /// collected in one or two passes, small enough that a flooding
        /// writer cannot delay a deadline check by more than the time it
        /// takes to move this much through a pipe.
        const MAX_BYTES_PER_PASS: usize = 4 * 1024 * 1024;

        let mut chunk = [0_u8; CHUNK];
        let mut consumed_this_pass = 0_usize;
        loop {
            if self.eof {
                return Ok(());
            }
            if consumed_this_pass >= MAX_BYTES_PER_PASS {
                // Yield to the caller so it can consult its deadline; any
                // remaining bytes are picked up on the next pass.
                return Ok(());
            }
            // SAFETY: `chunk` is a valid writable buffer of the given length,
            // and `self.fd` is kept open by the handle the caller owns.
            let count = unsafe { libc::read(self.fd, chunk.as_mut_ptr().cast(), chunk.len()) };
            if count == 0 {
                self.eof = true;
                return Ok(());
            }
            if count < 0 {
                let error = io::Error::last_os_error();
                return match error.raw_os_error() {
                    // Nothing buffered right now; the pipe is still open.
                    // `EWOULDBLOCK` is deliberately not a second arm: it is
                    // the same value as `EAGAIN` on every target this crate
                    // supports, so listing it is dead code rather than
                    // portability cover.
                    Some(libc::EAGAIN) => Ok(()),
                    Some(libc::EINTR) => continue,
                    _ => Err(error),
                };
            }
            let count = count as usize;
            consumed_this_pass += count;
            let room = self.cap.saturating_sub(self.kept.len());
            self.kept.extend_from_slice(&chunk[..count.min(room)]);
            self.exceeded |= count > room;
        }
    }
}

/// The type `libc::setrlimit`'s resource parameter, and `libc::RLIMIT_*`
/// themselves, actually have on the current platform. This is a genuine
/// cross-platform discrepancy in `libc`, not a stylistic choice, and it is a
/// property of the **C library**, not the OS: glibc types `RLIMIT_*` as
/// `u32` (matching `__rlimit_resource_t`), while both Darwin/BSD *and* musl
/// type them as `libc::c_int` (`i32`). `target_os = "linux"` alone conflates
/// glibc and musl, which both report that same `target_os`; a build for
/// `aarch64-unknown-linux-musl` (needed to run a statically linked worker
/// under `Boundary::SwarmContained`, whose rootfs has no dynamic loader —
/// see docs/SWARM_CONTAINMENT.md) fails with the identical mismatched-types
/// error this comment already describes for Darwin, because on musl the
/// `u32` branch is the wrong one. The first half of this story — glibc vs.
/// Darwin — was caught by the GitHub Actions gate on its pinned Ubuntu
/// runner, not by any local development on this lane, which happened only
/// on macOS; the second half — glibc vs. musl — was caught by building
/// statically in a local Linux VM, which is exactly the kind of
/// environment gap CI's own glibc runner cannot surface at all.
#[cfg(all(target_os = "linux", not(target_env = "musl")))]
type RlimitResource = u32;
#[cfg(any(not(target_os = "linux"), target_env = "musl"))]
type RlimitResource = libc::c_int;

fn set_limit(resource: RlimitResource, value: u64) -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    // SAFETY: `limit` is a valid `rlimit`; this executes in the child after
    // fork and before exec. Failure is returned to `Command::spawn`.
    if unsafe { libc::setrlimit(resource, &limit) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Applies a resource limit, tolerating exactly the one failure mode known to
/// be a platform limitation rather than a real error: on Darwin, `RLIMIT_AS`
/// is defined as the same resource identifier as `RLIMIT_RSS`
/// (`libc::RLIMIT_AS == libc::RLIMIT_RSS` on `target_os = "macos"`), and the
/// XNU kernel rejects any finite value for it with `EINVAL` — there is no
/// address-space rlimit on Darwin. Every other resource this function is used
/// for (CPU time, file size, descriptor count) is confirmed to apply
/// successfully on the same platform, so this narrow tolerance cannot mask a
/// genuine misconfiguration of those limits; only `RLIMIT_AS`/`RLIMIT_RSS`
/// degrades to a documented no-op instead of failing every spawn outright.
/// This is a hard portability requirement, not a preference: the historical
/// implementation's unconditional `set_limit(libc::RLIMIT_AS, ...)` made
/// every `run_candidate` call fail on Darwin, which this lane's real
/// subprocess tests are the first coverage to have actually exercised.
fn set_limit_best_effort(resource: RlimitResource, value: u64) -> io::Result<()> {
    match set_limit(resource, value) {
        Ok(()) => Ok(()),
        #[cfg(target_os = "macos")]
        Err(e) if resource == libc::RLIMIT_AS && e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Owns a spawned candidate leader and guarantees that its process group is
/// killed and the leader reaped on **every** path out of [`run_candidate`],
/// including error returns from the fallible setup that happens after `spawn`
/// (taking the pipe handles, switching them to non-blocking) and any I/O
/// error raised while draining.
///
/// Without this, such a return would leave the candidate — and anything it
/// had already spawned — running outside the attempt's cleanup boundary, so a
/// transient `fcntl` failure would become a leaked process. Making cleanup a
/// destructor rather than a statement each error path must remember means a
/// future early return cannot silently reintroduce the leak.
struct GroupGuard {
    child: Option<std::process::Child>,
    pid: libc::pid_t,
}

impl GroupGuard {
    fn new(child: std::process::Child, pid: libc::pid_t) -> Self {
        Self {
            child: Some(child),
            pid,
        }
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.as_mut().and_then(|child| child.stdout.take())
    }

    fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.child.as_mut().and_then(|child| child.stderr.take())
    }

    /// The ordinary path: kill the group, then reap, then disarm. Killing
    /// before reaping is required, not stylistic — reaping releases the pid
    /// for kernel reuse, after which `kill(-pid, ..)` could name an unrelated
    /// process group.
    fn kill_group_and_reap(&mut self) -> Result<std::process::ExitStatus, ReplayError> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| ReplayError::Internal("candidate leader already reaped".into()))?;
        // SAFETY: the worker was placed in this process group in `pre_exec`,
        // and nothing has reaped `pid`, so `-pid` still names that group.
        unsafe {
            libc::kill(-self.pid, libc::SIGKILL);
        }
        // Keep `child` armed in the guard until `wait` succeeds. If the wait
        // itself fails, Drop must still own the handle so it can retry the
        // kill-and-wait fallback rather than silently abandoning `runc`.
        let status = child.wait()?;
        self.child.take();
        Ok(status)
    }
}

impl Drop for GroupGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // SAFETY: as in `kill_group_and_reap` — still unreaped here.
            unsafe {
                libc::kill(-self.pid, libc::SIGKILL);
            }
            let _ = child.wait();
        }
    }
}

/// Arms containment teardown for every path after `runc run` has spawned.
///
/// The ordinary and recoverable-error paths call
/// [`SwarmCleanupGuard::tear_down_and_verify`] so teardown failures remain
/// observable. A panic instead reaches `Drop`, which can only make a
/// best-effort attempt before [`GroupGuard`] kills and reaps the host-side
/// `runc` process group; destructors cannot safely report a second error while
/// unwinding. Cleanup is never mistaken for candidate rejection.
struct SwarmCleanupGuard<'a> {
    attempt: Option<&'a SwarmAttempt>,
}

impl<'a> SwarmCleanupGuard<'a> {
    fn new(attempt: Option<&'a SwarmAttempt>) -> Self {
        Self { attempt }
    }

    fn tear_down_and_verify(&mut self) -> Result<(), ContainmentError> {
        match self.attempt.take() {
            Some(attempt) => attempt.tear_down_and_verify(),
            None => Ok(()),
        }
    }
}

impl Drop for SwarmCleanupGuard<'_> {
    fn drop(&mut self) {
        if let Some(attempt) = self.attempt.take() {
            let _ = attempt.tear_down_and_verify();
        }
    }
}

/// Completes both cleanup boundaries before returning a recoverable error
/// raised after the candidate process has spawned.
///
/// Containment cleanup runs first because killing `runc` does not prove that
/// every process in the container cgroup is gone. Both operations are
/// attempted even when the first one fails. A cleanup failure takes
/// precedence over the triggering error because an evaluator that cannot
/// verify teardown may have leaked hostile work and must not hide that fact.
fn settle_post_spawn_error(
    guard: &mut GroupGuard,
    swarm_cleanup: &mut SwarmCleanupGuard<'_>,
    original: ReplayError,
) -> ReplayError {
    let containment_error = swarm_cleanup.tear_down_and_verify().err();
    let reap_error = guard.kill_group_and_reap().err();

    match (containment_error, reap_error) {
        (None, None) => original,
        (Some(containment), None) => ReplayError::Internal(format!(
            "post-spawn failure ({original}); containment cleanup also failed: {containment}"
        )),
        (None, Some(reap)) => ReplayError::Internal(format!(
            "post-spawn failure ({original}); host process cleanup also failed: {reap}"
        )),
        (Some(containment), Some(reap)) => ReplayError::Internal(format!(
            "post-spawn failure ({original}); containment cleanup failed: {containment}; host process cleanup failed: {reap}"
        )),
    }
}

/// Checks whether `pid` has already exited, *without* reaping it and without
/// blocking (`WNOHANG | WNOWAIT`). This is how exit is detected: it asks the
/// kernel rather than inferring liveness from whether an observer thread has
/// published a timestamp yet.
fn exited_without_reaping(pid: libc::pid_t) -> io::Result<bool> {
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a valid, zero-initialized `siginfo_t` for
        // `waitid` to populate. `WNOHANG` makes this non-blocking and
        // `WNOWAIT` guarantees no reap, so a later `kill(-pid, ..)` still
        // names this process group rather than a recycled pid.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        if rc != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error);
        }
        // With `WNOHANG` and nothing ready, the kernel leaves the reporting
        // field untouched, which is only meaningful because `info` was zeroed.
        #[cfg(target_os = "linux")]
        // SAFETY: `WEXITED` was requested, so a ready child's status is
        // reported through the `sigchld` member of the union `waitid` writes.
        let reported_pid = unsafe { info.si_pid() };
        #[cfg(not(target_os = "linux"))]
        let reported_pid = info.si_pid;
        return Ok(reported_pid != 0);
    }
}

/// Blocks until `pid` (a direct child of this process) exits, *without*
/// reaping it, via `waitid(P_PID, pid, WEXITED | WNOWAIT)` — a POSIX wait
/// that leaves the zombie's process-table entry, and thus its pid, intact.
///
/// Two properties matter here. First, not reaping is what makes it safe to
/// `kill(-pid, ...)` the process group afterwards: a *reaping* wait releases
/// the pid back to the kernel for reuse the moment it reports a finished
/// status, after which the same pid could belong to an unrelated process by
/// the time a group-kill sends its signal. Second, the caller is *woken by*
/// the exit rather than by a poll, so its timestamp is not rounded up to a
/// sampling interval.
///
/// That second property is a narrowing, not a precise measurement, and the
/// distinction matters for how retained timings may be read. The kernel's
/// exit time is not returned here: the caller invokes `Instant::now()` after
/// this function returns, so any delay in scheduling it shifts the recorded
/// endpoint later. The recorded interval also begins before `spawn()`, so it
/// includes this evaluator's fork/exec cost. See [`MEASUREMENT_BOUNDARY`],
/// which states exactly what the figure spans.
///
/// This always returns once the leader is gone, including when the leader was
/// killed, so a thread parked here can never outlive the attempt.
fn wait_for_exit_without_reaping(pid: libc::pid_t) -> io::Result<()> {
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a valid, zero-initialized `siginfo_t` for
        // `waitid` to populate. `WNOWAIT` guarantees no reap occurs.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(error);
    }
}

/// Returns the tightest parent-observed upper bound on child exit.
///
/// Both inputs are observations made after the kernel made the exit visible.
/// The observer thread can publish later than the main thread when it is
/// descheduled after `waitid` returns, so preferring its value unconditionally
/// would let scheduler delay turn an on-time exit into a timeout.
fn earliest_exit_observation(observed_at: Instant, published: Option<Instant>) -> Instant {
    published.map_or(observed_at, |published_at| published_at.min(observed_at))
}

fn exact_output_set(root: &Path) -> Result<bool, ReplayError> {
    let mut actual = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            return Ok(false);
        }
        let Ok(name) = entry.file_name().into_string() else {
            return Ok(false);
        };
        actual.push(name);
    }
    actual.sort();
    let mut expected = EXPECTED_OUTPUTS.map(str::to_owned).to_vec();
    expected.sort();
    Ok(actual == expected)
}

/// Reads a candidate-produced output file into memory only after checking its
/// filesystem-reported type and size. Candidate output is hostile input: a
/// worker that plants a symlink, a non-regular file, or an oversized file at
/// one of the two expected output paths must be rejected before this
/// evaluator allocates memory for its contents, not merely before it decodes
/// them.
fn read_bounded_candidate_file(
    path: &Path,
    max_bytes: usize,
) -> Result<Result<Vec<u8>, &'static str>, ReplayError> {
    // A `stat`-then-`fs::read` check is racy: the candidate (hostile input)
    // can grow the file between the two calls, so the size observed by
    // `stat` guarantees nothing about how much `fs::read` then allocates.
    // `O_NOFOLLOW` rejects a symlink atomically at `open` instead of at a
    // separately resolved path; `O_NONBLOCK` stops a FIFO planted at `path`
    // from blocking this evaluator inside `open` (it has no effect on a
    // regular file's `read`, and the file-type check below still rejects a
    // FIFO before anything is read from it); and bounding the read itself
    // with `Take` means the file's true size — at open, during the read, or
    // ever — cannot cause more than `max_bytes + 1` bytes to be allocated.
    let mut file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Ok(Err("candidate_output_not_regular_file"));
        }
        Err(e) => return Err(e.into()),
    };
    if !file.metadata()?.is_file() {
        return Ok(Err("candidate_output_not_regular_file"));
    }
    let mut bytes = Vec::new();
    let read = (&mut file)
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if read > max_bytes {
        return Ok(Err("candidate_output_oversized"));
    }
    Ok(Ok(bytes))
}

/// Best-effort retention of whatever `candidate.pvfa` a worker managed to
/// write before this attempt was independently marked infrastructure-failed
/// or rejected for a reason unrelated to the manifest read itself (a store
/// integrity failure, a retained output pipe, an output-limit overflow, or a
/// non-conforming output set). The output directory is deleted right after
/// `run_candidate` returns, so any real evidence not retained here is gone
/// permanently. Never propagates a read failure: a missing, oversized, or
/// unreadable file means there was genuinely nothing to retain, not that the
/// record being built around this call cannot be constructed.
fn best_effort_retained_manifest(output_dir: &Path) -> Vec<u8> {
    read_bounded_candidate_file(
        &output_dir.join("candidate.pvfa"),
        MAX_CANDIDATE_OUTPUT_BYTES,
    )
    .ok()
    .and_then(Result::ok)
    .unwrap_or_default()
}

/// Whether this process's `RLIMIT_AS` control is enforced by the kernel.
/// False on Darwin: `libc::RLIMIT_AS` is the same resource identifier as
/// `libc::RLIMIT_RSS` there, and XNU rejects any finite value for it with
/// `EINVAL`, so [`set_limit_best_effort`] silently no-ops it. This is a fixed
/// platform property, not a live probe, and is recorded so host facts never
/// imply a control was applied when it was not.
const fn memory_limit_is_enforced_on_this_platform() -> bool {
    !cfg!(target_os = "macos")
}

fn host_facts(limits: &ExecutionLimits) -> Vec<u8> {
    format!(
        "os={}\narch={}\ncpus={}\ntimeout_ns={}\nmemory_bytes={}\nmemory_limit_enforced={}\nfile_bytes={}\noutput_bytes={}\ncpu_seconds={}\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::thread::available_parallelism().map_or(0, usize::from),
        limits.timeout.as_nanos(),
        limits.memory_bytes,
        memory_limit_is_enforced_on_this_platform(),
        limits.file_bytes,
        limits.output_bytes,
        limits.cpu_seconds,
    )
    .into_bytes()
}

/// The fields of an [`EvaluationRecord`] that vary by call site within
/// [`run_candidate`]; everything else (`context`, `authorization_id`,
/// `ordinal`, `limits`, `elapsed_ns`) is fixed for the whole run and passed
/// to [`make_record`] separately.
struct AttemptOutcome<'a> {
    candidate: CandidateIdentity,
    receipt: &'a [u8],
    /// Canonical bytes of the candidate's own manifest, retained so replay and
    /// promotion can re-derive its declared identity and edit surface instead
    /// of trusting `RunAttempt.candidate`. Empty when the attempt produced no
    /// usable manifest (a crash, a timeout, a malformed manifest), which is
    /// itself attested rather than left unstated.
    candidate_manifest: Vec<u8>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    executable: ResultIdentity,
    attempt_status: AttemptStatus,
    replay_status: ReplayStatus,
    reason: &'a str,
}

/// The evaluator's signing capability for one campaign: the authorization that
/// pins the verification key, and the private key itself.
///
/// Constructed once per campaign and reused across its attempts, which also
/// means the key/authorization agreement is checked before any candidate runs
/// rather than surfacing at promotion time.
///
/// The signing key travels here and nowhere else: it is never placed in an
/// artifact, never written to the candidate's output directory, and cannot
/// reach the candidate through the environment, which `run_candidate` clears
/// before exec.
pub struct CampaignSigner<'a> {
    authorization: &'a CampaignAuthorization,
    authorization_identity: AuthorizationIdentity,
    secret_key: &'a [u8; 32],
}

impl<'a> CampaignSigner<'a> {
    pub fn new(
        authorization: &'a CampaignAuthorization,
        secret_key: &'a [u8; 32],
    ) -> Result<Self, ReplayError> {
        // A zero seed is a publicly known value, not merely an unlikely
        // random collision: anyone can derive the same signing key and
        // forge attestations that would otherwise verify. Checked here,
        // at the earliest possible point, before any signing is attempted
        // — CampaignAuthorization's and AttemptAttestation's own validators
        // reject the resulting public key too, so a zero seed cannot slip
        // through by way of a caller that skips this constructor, but that
        // failure would surface later and less clearly than it does here.
        if secret_key == &[0_u8; 32] {
            return Err(ReplayError::InvalidInput(
                "campaign signing key must not be the all-zero seed",
            ));
        }
        // Refuse a campaign whose pinned key is not the one we are about to
        // sign with. Otherwise every attempt in the campaign would be
        // unverifiable, and the failure would surface only at promotion.
        if authorization.verification_key != verification_key_of(secret_key) {
            return Err(ReplayError::InvalidInput(
                "campaign authorization pins a different verification key than the signing key",
            ));
        }
        let authorization_identity =
            AuthorizationIdentity::sha256(provably_fast_artifacts::digest(authorization)?)?;
        Ok(Self {
            authorization,
            authorization_identity,
            secret_key,
        })
    }
}

fn make_record(
    context: &BaselineContext,
    signer: &CampaignSigner<'_>,
    ordinal: u32,
    limits: &ExecutionLimits,
    elapsed_ns: u64,
    outcome: AttemptOutcome<'_>,
) -> Result<EvaluationRecord, ReplayError> {
    let AttemptOutcome {
        candidate,
        receipt,
        candidate_manifest,
        stdout,
        stderr,
        executable,
        attempt_status,
        replay_status,
        reason,
    } = outcome;
    let host = host_facts(limits);
    let attempt = RunAttempt {
        schema_version: SCHEMA_VERSION,
        authorization_id: signer.authorization.authorization_id.clone(),
        ordinal,
        profile: context.profile.clone(),
        candidate,
        workload: context.workload.clone(),
        verifier: context.verifier.clone(),
        receipt: result_id(receipt)?,
        stdout: result_id(&stdout)?,
        stderr: result_id(&stderr)?,
        executable,
        host_facts: result_id(&host)?,
        command: COMMAND_GRAMMAR.into(),
        measurement_boundary: MEASUREMENT_BOUNDARY.into(),
        elapsed_ns,
        status: attempt_status,
    };
    let attempt_bytes = encode(&attempt)?;
    let replay = ReplayResult {
        schema_version: SCHEMA_VERSION,
        attempt: attempt_id(&attempt_bytes)?,
        profile: context.profile.clone(),
        verifier: context.verifier.clone(),
        receipt: result_id(receipt)?,
        status: replay_status,
        reason_code: (!reason.is_empty()).then(|| reason.into()),
    };
    let replay_bytes = encode(&replay)?;
    // Sign last, over digests of the artifacts just built, so the attestation
    // cannot describe anything other than this exact record.
    let attestation = sign_attestation(
        signer.secret_key,
        &AttestationBinding {
            authorization: signer.authorization_identity.clone(),
            attempt: attempt_id(&attempt_bytes)?,
            replay: result_id(&replay_bytes)?,
            candidate_manifest: result_id(&candidate_manifest)?,
        },
    )?;
    let attestation_bytes = encode(&attestation)?;
    Ok(EvaluationRecord {
        attempt,
        attempt_bytes,
        replay,
        replay_bytes,
        stdout,
        stderr,
        receipt: receipt.to_vec(),
        candidate_manifest,
        host_facts: host,
        attestation,
        attestation_bytes,
    })
}

/// How to run one candidate: which fixture (`kind`) and which execution
/// boundary. Grouped into one value rather than two parameters purely to
/// keep `run_candidate` under the clippy argument-count lint; the two are
/// conceptually independent, not a single cohesive concept.
pub struct CandidateRun {
    pub kind: CandidateKind,
    pub boundary: Boundary,
}

/// Runs one checked candidate worker. The caller owns the worker path,
/// executable store, baseline package, authorization, ordinal, and all
/// limits.
///
/// `worker` is read once, hashed, and published into `store` before it is
/// ever executed; the object actually spawned is [`store`]'s own retained
/// copy (`staged.path()`), never `worker` directly, so a later change to
/// whatever `worker` points at cannot affect this or any future run bound to
/// the resulting identity. The store is independently re-verified after the
/// child exits, regardless of how it exited: a storage-integrity failure is
/// always `INFRASTRUCTURE_FAILED`, distinct from and checked independently of
/// whether the candidate itself crashed, timed out, or produced valid output.
///
/// Every record produced here is signed under `signer`'s key and
/// `authorization`, so promotion can later distinguish a record this
/// evaluator observed from one a caller constructed. The key material itself
/// is never written into an artifact, never placed in the candidate's output
/// directory, and cannot be inherited through the environment, which is
/// cleared before exec.
///
/// This call does not own or erase that key material: `signer` only borrows
/// it (by design, since [`CampaignSigner`] is constructed once and reused
/// across every attempt in a campaign, not per call), so the caller's own
/// secret-key buffer outlives this function and remains the caller's own
/// responsibility to zeroize once the campaign concludes. What *is* used and
/// dropped inside this call is a temporary `ed25519_dalek::SigningKey`,
/// constructed fresh from that borrowed material and zeroized on drop the
/// instant this specific signature is produced — a detail of each signing
/// operation, not a claim about the caller's own key's lifetime.
pub fn run_candidate(
    store: &ExecutableStore,
    worker: &Path,
    run: CandidateRun,
    baseline_root: &Path,
    signer: &CampaignSigner<'_>,
    ordinal: u32,
    limits: ExecutionLimits,
) -> Result<EvaluationRecord, ReplayError> {
    if signer.authorization.authorization_id.is_empty() || ordinal == 0 {
        return Err(ReplayError::InvalidInput(
            "authorization and ordinal must be non-empty",
        ));
    }
    // record_is_self_consistent's has_an_oversized_buffer check treats
    // MAX_CANDIDATE_OUTPUT_BYTES as the one global ceiling every retained
    // buffer respects, stdout/stderr included. That is only true if
    // output_bytes itself can never exceed it; enforced here, at the one
    // place a caller configures it, rather than assumed.
    if limits.output_bytes > MAX_CANDIDATE_OUTPUT_BYTES {
        return Err(ReplayError::InvalidInput(
            "output_bytes must not exceed MAX_CANDIDATE_OUTPUT_BYTES",
        ));
    }
    let context = load_baseline(baseline_root)?;
    let staged = store.stage(worker, MAX_EXECUTABLE_BYTES)?;
    let output = fresh_output_dir()?;
    // Declared here, alongside `output`, rather than as a local inside the
    // `SwarmContained` match arm below: `OutputDir::drop` removes its
    // directory, and a guard scoped to that match arm would be dropped —
    // deleting the just-prepared rootfs and config.json — at the end of the
    // arm, before `runc run` is even spawned and long before
    // `tear_down_and_verify` runs near the end of this function. Living
    // here instead keeps the bundle on disk for this whole call, exactly
    // like `output` already does for the candidate's own output directory.
    let mut bundle_dir: Option<OutputDir> = None;
    let CandidateRun { kind, boundary } = run;
    let expected_candidate = expected_candidate_identity(kind, &context.source)?;

    // Boundary::SwarmContained is checked and prepared before anything is
    // spawned. A caller that asked for it on a host that cannot provide it
    // gets `Unsupported` right here — never a silent execution under the
    // weaker `CheckedInWorker` guarantees. See
    // `docs/SWARM_CONTAINMENT.md`'s "What this adds" section: this is the
    // single property the whole design exists to preserve.
    let swarm_attempt = match boundary {
        Boundary::CheckedInWorker => None,
        Boundary::SwarmContained => {
            let capabilities = detect_capabilities();
            if !capabilities.swarm_contained_available {
                return make_record(
                    &context,
                    signer,
                    ordinal,
                    &limits,
                    0,
                    AttemptOutcome {
                        candidate: expected_candidate,
                        candidate_manifest: Vec::new(),
                        receipt: b"",
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        executable: staged.identity().clone(),
                        attempt_status: AttemptStatus::Unsupported,
                        replay_status: ReplayStatus::Unsupported,
                        reason: capabilities
                            .unavailable_reason
                            .unwrap_or("swarm containment unavailable"),
                    },
                );
            }
            // Give the candidate exactly two writable file capabilities, not
            // a writable directory. This structurally bounds aggregate output
            // to the two per-file limits and prevents many-file disk fill,
            // links, subdirectories, and special files in `/out`.
            let writable_file_mounts = match prepare_contained_output_files(output.path()) {
                Ok(mounts) => mounts,
                Err(_err) => {
                    return make_record(
                        &context,
                        signer,
                        ordinal,
                        &limits,
                        0,
                        AttemptOutcome {
                            candidate: expected_candidate,
                            candidate_manifest: Vec::new(),
                            receipt: b"",
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            executable: staged.identity().clone(),
                            attempt_status: AttemptStatus::InfrastructureFailed,
                            replay_status: ReplayStatus::InfrastructureFailed,
                            reason: "swarm_containment_output_files_not_assignable",
                        },
                    );
                }
            };
            let prepared_bundle_dir = fresh_output_dir()?;
            let container_id = contained_attempt_id(
                prepared_bundle_dir.path(),
                &signer.authorization_identity,
                ordinal,
            )?;
            let spec = SwarmAttemptSpec {
                // `authorization_identity` (a sha256 digest, rendered as 64
                // lowercase hex characters) rather than the free-form
                // `authorization.authorization_id` string: the latter is
                // only validated non-empty and flows straight into both
                // `runc`'s container ID and, via `attempt_cgroup_path`, a
                // `PathBuf::join`ed cgroup path — a value containing `/`
                // would land outside the capability-checked cgroup node.
                // The identity is already computed for exactly this kind of
                // use (see its `authorization` field on `PromotionDecision`
                // above) and cannot contain a path separator.
                // Include the evaluator-created bundle instance as well as
                // campaign identity and ordinal. Campaigns may be evaluated
                // concurrently, and a repeated ordinal must not collide in
                // runc's host-global container namespace or in cgroup v2.
                container_id,
                bundle_dir: prepared_bundle_dir.path().to_path_buf(),
                executable_path: Path::new("/worker"),
                args: vec![
                    kind.id().to_owned(),
                    context.source.hex(),
                    "/out".to_owned(),
                ],
                readonly_mounts: vec![
                    (staged.path().to_path_buf(), PathBuf::from("/worker")),
                    (baseline_root.to_path_buf(), PathBuf::from("/baseline")),
                ],
                writable_file_mounts,
                memory_bytes: limits.memory_bytes,
                pids_max: 256,
                file_bytes: limits.file_bytes,
                cpu_seconds: limits.cpu_seconds,
            };
            match SwarmAttempt::prepare(&capabilities, spec) {
                Ok(attempt) => {
                    // Move the guard into the outer binding now that
                    // preparation succeeded, so it outlives this match arm
                    // — see the comment where `bundle_dir` is declared.
                    bundle_dir = Some(prepared_bundle_dir);
                    Some(attempt)
                }
                Err(_err) => {
                    // Preparation failed; nothing later in this function
                    // needs the bundle, so let `prepared_bundle_dir` drop
                    // (and clean up) at the end of this arm as normal.
                    return make_record(
                        &context,
                        signer,
                        ordinal,
                        &limits,
                        0,
                        AttemptOutcome {
                            candidate: expected_candidate,
                            candidate_manifest: Vec::new(),
                            receipt: b"",
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            executable: staged.identity().clone(),
                            attempt_status: AttemptStatus::InfrastructureFailed,
                            replay_status: ReplayStatus::InfrastructureFailed,
                            reason: "swarm_containment_bundle_preparation_failed",
                        },
                    );
                }
            }
        }
    };

    let mut command = match &swarm_attempt {
        None => Command::new(staged.path()),
        Some(attempt) => attempt.command(),
    };
    if swarm_attempt.is_none() {
        command
            .arg(kind.id())
            .arg(context.source.hex())
            .arg(output.path());
    }
    command
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child_limits = limits;
    let is_contained = swarm_attempt.is_some();
    // SAFETY: the closure only calls async-signal-safe libc functions and
    // returns I/O errors; no allocation or lock acquisition occurs in it.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            // Under SwarmContained, resource limits are the OCI bundle's own
            // process.rlimits and linux.resources fields, enforced on the
            // container's process, not on this `runc run` host process —
            // setting them here would bound the wrong process. See
            // `docs/SWARM_CONTAINMENT.md`'s Bundle construction section.
            if !is_contained {
                set_limit(libc::RLIMIT_CPU, child_limits.cpu_seconds)?;
                set_limit_best_effort(libc::RLIMIT_AS, child_limits.memory_bytes)?;
                set_limit(libc::RLIMIT_FSIZE, child_limits.file_bytes)?;
                set_limit(libc::RLIMIT_NOFILE, 64)?;
            }
            Ok(())
        });
    }
    // The clock starts *before* `spawn`, which is the conservative end of an
    // unavoidable choice — see [`MEASUREMENT_BOUNDARY`]. `spawn` returning is
    // not a barrier that holds the child back, so starting the clock after it
    // would omit whatever the child had already executed while this parent
    // was descheduled, biasing a speedup toward the candidate. Starting here
    // includes this evaluator's fork/exec cost in both sides equally instead.
    let start = Instant::now();
    let child = command.spawn()?;
    let pid = i32::try_from(child.id())
        .map_err(|_| ReplayError::Internal("child pid overflow".into()))?;
    // From here on every exit path — including `?` on the fallible setup just
    // below — must kill the process group and reap the leader. An early return
    // that skipped that would leave a candidate (and any descendants) running
    // outside this attempt's cleanup boundary, turning a transient `fcntl`
    // failure into a leaked process. `GroupGuard` makes that structural
    // rather than something each new error path has to remember.
    let mut guard = GroupGuard::new(child, pid);
    // Declared after `guard`, so Rust's reverse local-drop order tears the
    // container cgroup down before killing and reaping the host-side `runc`
    // process group during panic unwinding. Recoverable failures below use
    // `post_spawn_try!`, which performs and checks the same ordering before
    // returning. This guard must be armed before taking pipes or making any
    // other fallible post-spawn call.
    let mut swarm_cleanup = SwarmCleanupGuard::new(swarm_attempt.as_ref());
    macro_rules! post_spawn_try {
        ($operation:expr) => {
            match $operation {
                Ok(value) => value,
                Err(error) => {
                    let error = settle_post_spawn_error(
                        &mut guard,
                        &mut swarm_cleanup,
                        ReplayError::from(error),
                    );
                    return Err(error);
                }
            }
        };
    }
    // Keep the pipe handles owned here for the whole drain: `CappedPipe`
    // borrows their descriptors and must not outlive them.
    let stdout_handle = post_spawn_try!(guard
        .take_stdout()
        .ok_or_else(|| ReplayError::Internal("missing child stdout".into())));
    let stderr_handle = post_spawn_try!(guard
        .take_stderr()
        .ok_or_else(|| ReplayError::Internal("missing child stderr".into())));
    let mut stdout_pipe = post_spawn_try!(CappedPipe::new(
        stdout_handle.as_raw_fd(),
        limits.output_bytes
    ));
    let mut stderr_pipe = post_spawn_try!(CappedPipe::new(
        stderr_handle.as_raw_fd(),
        limits.output_bytes
    ));

    // A thread parked in a blocking, non-reaping wait narrows the endpoint of
    // the measurement. It does not obtain the kernel's exit time: it calls
    // `Instant::now()` after `waitid` returns, so the value is a *parent
    // observation* whose lateness depends on when this thread was scheduled.
    // The point is only that it is woken by the exit rather than by a poll,
    // so the endpoint is not rounded up to this loop's cadence — tighter,
    // never exact, and consistent with what `MEASUREMENT_BOUNDARY` claims.
    //
    // It is an accuracy aid and nothing more: exit *detection* below asks the
    // kernel directly, so publication is never treated as liveness. If this
    // thread is unavailable and the main thread is also descheduled past the
    // deadline, an on-time exit can still be conservatively classified as an
    // infrastructure timeout because POSIX does not expose the kernel exit
    // timestamp here. That is fail-closed, not a promotion risk. Thread
    // creation is therefore allowed to fail (`Builder::spawn`, not
    // `thread::spawn`, which would panic and take the evaluator with it).
    let exit_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let exit_at_writer = Arc::clone(&exit_at);
    let _timestamper = thread::Builder::new()
        .name(format!("pvfast-exit-observer-{pid}"))
        .spawn(move || {
            if wait_for_exit_without_reaping(pid).is_ok() {
                let now = Instant::now();
                if let Ok(mut slot) = exit_at_writer.lock() {
                    *slot = Some(now);
                }
            }
        });

    // Drain both pipes on this thread against this function's own deadline.
    // Nothing here can block indefinitely: the reads are non-blocking, each
    // drain pass is bounded, and every wait is bounded by `limits.timeout`.
    //
    // Exit is detected by asking the kernel (`exited_without_reaping`), never
    // by the presence of a published timestamp. Treating an empty slot as
    // "still running" would make observer publication itself the liveness
    // oracle. Direct detection avoids that additional race. It cannot recover
    // the true exit instant if both parent observers are scheduled late, so
    // the duration remains a conservative upper bound.
    let cpu_limit_micros = limits.cpu_seconds.saturating_mul(1_000_000);
    let mut cpu_accounting_started = false;
    let (child_elapsed, timed_out, cpu_limit_exceeded, cpu_monitor_failed) = loop {
        post_spawn_try!(stdout_pipe.drain_available());
        post_spawn_try!(stderr_pipe.drain_available());
        if let Some(attempt) = &swarm_attempt {
            match attempt.aggregate_cpu_usage_micros() {
                Ok(Some(usage)) => {
                    cpu_accounting_started = true;
                    if usage >= cpu_limit_micros {
                        break (start.elapsed(), false, true, false);
                    }
                }
                Ok(None) if cpu_accounting_started => {
                    break (start.elapsed(), false, false, true);
                }
                Ok(None) => {}
                Err(_) => break (start.elapsed(), false, false, true),
            }
        }
        if post_spawn_try!(exited_without_reaping(pid)) {
            // Capture the upper bound *now*, before waiting for anything
            // else: the bounded wait below must not inflate the fallback.
            let observed_at = Instant::now();
            // Exited on its own. Prefer the observer's instant, but only wait
            // a bounded moment for it: `waitid` has already returned in that
            // thread, so it is imminent if it is coming at all. Otherwise use
            // `observed_at`, an upper bound rather than a fabricated figure.
            let publish_deadline = Instant::now() + EXIT_INSTANT_PUBLISH_GRACE;
            let published = loop {
                if let Some(at) = exit_at.lock().ok().and_then(|slot| *slot) {
                    break Some(at);
                }
                if Instant::now() >= publish_deadline {
                    break None;
                }
                thread::sleep(Duration::from_millis(1));
            };
            let elapsed = earliest_exit_observation(observed_at, published).duration_since(start);
            // Exiting on its own is not the same as exiting on time. The
            // child can finish after the deadline but before this loop next
            // looks — the window is exactly one iteration, which the bounded
            // drain passes above can widen — and treating that as an on-time
            // exit would hand a promotion-eligible `Completed` attempt to a
            // candidate that overran an evaluator-owned limit. Worse, since
            // such a worker typically produced no outputs, it would then be
            // recorded as `REJECTED`: a resource overrun charged to the
            // candidate as its own invalidity, which invariant 3 forbids.
            // Classify on the measured duration, not on which branch noticed.
            // A voluntary exit is not evidence that the process tree stayed
            // within budget. Take one final authoritative sample while the
            // cgroup still exists; teardown below removes that evidence.
            let (cpu_limit_exceeded, cpu_monitor_failed) = match &swarm_attempt {
                Some(attempt) => match attempt.aggregate_cpu_usage_micros() {
                    Ok(Some(usage)) => (usage >= cpu_limit_micros, false),
                    Ok(None) | Err(_) => (false, true),
                },
                None => (false, false),
            };
            break (
                elapsed,
                elapsed > limits.timeout,
                cpu_limit_exceeded,
                cpu_monitor_failed,
            );
        }
        if start.elapsed() >= limits.timeout {
            break (limits.timeout, true, false, false);
        }
        thread::sleep(Duration::from_millis(1));
    };
    // Under SwarmContained, tear down the container's own cgroup — freeze,
    // atomic kill, delete, verify empty — before reaping `runc run` itself
    // below. This ends every process inside the container regardless of
    // session, process group, or open descriptors; the process-group kill
    // below still runs afterward to reap this evaluator's own immediate
    // child (`runc run`), which by then should already be exiting. See
    // `docs/SWARM_CONTAINMENT.md`'s Lifecycle section for the exact ordering
    // and why each step in `tear_down_and_verify` is sequenced as it is.
    //
    // Checked, and failed closed on, before any candidate status is
    // assigned below: a surviving descendant or a cleanup that did not
    // return means this attempt is not sound evidence for promotion,
    // independent of whatever the candidate's own exit looked like.
    if swarm_attempt.is_some() {
        if let Err(err) = swarm_cleanup.tear_down_and_verify() {
            let _ = guard.kill_group_and_reap();
            // Preserve the bounded diagnostics already available from the
            // failed runtime. A teardown failure is evaluator-owned
            // infrastructure evidence, but erasing `runc`'s stderr here
            // removes the only actionable account of an OCI startup failure
            // and makes the retained record impossible to diagnose.
            let _ = stdout_pipe.drain_available();
            let _ = stderr_pipe.drain_available();
            drop(stdout_handle);
            drop(stderr_handle);
            let stdout = stdout_pipe.kept;
            let stderr = stderr_pipe.kept;
            let elapsed_ns = u64::try_from(child_elapsed.as_nanos())
                .map_err(|_| ReplayError::Internal("elapsed time overflow".into()))?;
            let reason = match err {
                ContainmentError::CleanupTimedOut => "containment_cleanup_did_not_return",
                ContainmentError::DescendantSurvivedTeardown => {
                    "descendant_survived_containment_teardown"
                }
                ContainmentError::RuncFailed(_) | ContainmentError::Io(_) => {
                    "containment_teardown_failed"
                }
                ContainmentError::Unsupported(_) => "containment_unavailable",
            };
            return make_record(
                &context,
                signer,
                ordinal,
                &limits,
                elapsed_ns,
                AttemptOutcome {
                    candidate: expected_candidate,
                    // The worker may have already written a complete
                    // manifest before this containment teardown failure was
                    // detected; matches the same best-effort retention every
                    // other infrastructure-failure branch in this function
                    // already applies.
                    candidate_manifest: best_effort_retained_manifest(output.path()),
                    receipt: b"",
                    stdout,
                    stderr,
                    executable: staged.identity().clone(),
                    attempt_status: AttemptStatus::InfrastructureFailed,
                    replay_status: ReplayStatus::InfrastructureFailed,
                    reason,
                },
            );
        }
    }
    // Kill the whole process group — covering both a genuine timeout and any
    // grandchild the candidate spawned and orphaned before its own exit —
    // before ever reaping the leader. Because nothing above reaps, `pid`
    // cannot have been recycled by the kernel yet, so `-pid` still
    // unambiguously names this process group.
    let exit = guard.kill_group_and_reap()?;
    // The OCI bundle (rootfs + config.json under `bundle_dir`) is no longer
    // needed once `runc run` itself has been reaped: SwarmContained's own
    // containment teardown above already killed and verified empty
    // everything the container held, and this reap confirms the `runc run`
    // host process that read the bundle at startup has now exited too.
    // Explicit rather than left to fall out of scope at the end of this
    // function (as `output`/`staged` do): `bundle_dir` is never read again
    // after this point, only relied on for its `Drop`, and an explicit
    // `drop` here pins that lifetime to the attempt rather than the whole
    // function, the same way `stdout_handle`/`stderr_handle` are dropped
    // explicitly below rather than left to the end of scope.
    drop(bundle_dir);
    let elapsed_ns = u64::try_from(child_elapsed.as_nanos())
        .map_err(|_| ReplayError::Internal("elapsed time overflow".into()))?;

    // Collect output the killed process group had already written, but never
    // wait without a bound for end-of-file: EOF requires every write end to
    // close, and a descendant that called `setsid()` before this function's
    // group-kill still holds one. That descendant is outside the process
    // group this evaluator can name, so the only safe move is to stop
    // draining on a bounded grace period and record the containment failure
    // rather than block the evaluator indefinitely.
    // Drain-then-check, never check-then-drain: once the leader is reaped and
    // no other process holds a write end, end-of-file is observable on the
    // very first read, so the ordinary case must not depend on winning a race
    // against a wall-clock budget. A loaded host can deschedule this thread
    // for longer than the whole grace period, and a leading clock check would
    // then report a containment failure for a perfectly well-behaved
    // candidate. Every iteration therefore reads before consulting the clock.
    let grace_until = Instant::now() + OUTPUT_DRAIN_GRACE;
    loop {
        stdout_pipe.drain_available()?;
        stderr_pipe.drain_available()?;
        if stdout_pipe.eof && stderr_pipe.eof {
            break;
        }
        if Instant::now() >= grace_until {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    let output_pipe_retained = !(stdout_pipe.eof && stderr_pipe.eof);
    // Dropping this side of the pipes makes any further write by a surviving
    // descendant fail with `EPIPE` instead of accumulating in kernel buffers.
    drop(stdout_handle);
    drop(stderr_handle);
    let CappedPipe {
        kept: stdout,
        exceeded: stdout_exceeded,
        ..
    } = stdout_pipe;
    let CappedPipe {
        kept: stderr,
        exceeded: stderr_exceeded,
        ..
    } = stderr_pipe;

    // Re-verify the exact object we executed, independent of the child's exit
    // status. This must run before any status is assigned to this attempt: a
    // storage-integrity failure here means we can no longer prove continuity
    // between what was staged and what ran, so nothing about this attempt
    // (including a candidate crash or success) can be trusted for promotion.
    if store
        .verify(staged.identity(), MAX_EXECUTABLE_BYTES)
        .is_err()
    {
        return make_record(
            &context,
            signer,
            ordinal,
            &limits,
            elapsed_ns,
            AttemptOutcome {
                candidate_manifest: best_effort_retained_manifest(output.path()),
                candidate: expected_candidate,
                receipt: b"",
                stdout,
                stderr,
                executable: staged.identity().clone(),
                attempt_status: AttemptStatus::InfrastructureFailed,
                replay_status: ReplayStatus::InfrastructureFailed,
                reason: "executable_store_integrity_failed",
            },
        );
    }
    let executable = staged.identity().clone();

    // A retained output pipe means a descendant escaped the process group
    // this evaluator can name and outlived the group-kill. Two consequences
    // make this its own typed infrastructure failure, checked before the
    // candidate's own exit status: the collected stdout/stderr may be
    // incomplete, and a process from this attempt may still be running, so
    // nothing about the attempt is sound evidence for promotion. It is never
    // a candidate rejection — the boundary failed, not the candidate.
    //
    // This detects one subset of escapes, not all of them, and the absence of
    // the signal proves nothing. A descendant that calls `setsid()` and then
    // *closes* its inherited stdout and stderr lets both pipes reach
    // end-of-file while continuing to run, so it is invisible here: the
    // attempt can reach `Completed` with candidate code still alive, free to
    // consume resources or warm caches that contaminate later measurements.
    // Detecting that portably is not possible from this position — the
    // descendant is in neither our process group nor our session, and no
    // POSIX interface enumerates "processes descended from a pid that has
    // already been reaped". It needs a containment primitive this MVP does
    // not have (a cgroup, jail, or PID namespace), which is why
    // `crates/replay/README.md` states containment as bounded rather than
    // guaranteed and why a `Completed` attempt must not be read as certifying
    // that no candidate process survived it.
    if output_pipe_retained {
        return make_record(
            &context,
            signer,
            ordinal,
            &limits,
            elapsed_ns,
            AttemptOutcome {
                candidate_manifest: best_effort_retained_manifest(output.path()),
                candidate: expected_candidate,
                receipt: b"",
                stdout,
                stderr,
                executable,
                attempt_status: AttemptStatus::InfrastructureFailed,
                replay_status: ReplayStatus::InfrastructureFailed,
                reason: "descendant_retained_output_pipe",
            },
        );
    }

    if timed_out || cpu_limit_exceeded || cpu_monitor_failed || !exit.success() {
        let reason = if cpu_monitor_failed {
            "candidate_cpu_accounting_failed"
        } else if cpu_limit_exceeded {
            "candidate_cpu_limit"
        } else if timed_out {
            "candidate_timeout"
        } else if is_contained {
            // `runc run` forwards the contained process's exit status, but
            // the CLI status alone cannot prove whether failure happened
            // during OCI setup or after exec. Do not misattribute that
            // ambiguity to candidate code.
            "contained_process_or_runtime_failed"
        } else {
            "candidate_crash"
        };
        return make_record(
            &context,
            signer,
            ordinal,
            &limits,
            elapsed_ns,
            AttemptOutcome {
                candidate_manifest: best_effort_retained_manifest(output.path()),
                candidate: expected_candidate.clone(),
                receipt: b"",
                stdout,
                stderr,
                executable,
                attempt_status: AttemptStatus::InfrastructureFailed,
                replay_status: ReplayStatus::InfrastructureFailed,
                reason,
            },
        );
    }
    if stdout_exceeded || stderr_exceeded {
        return make_record(
            &context,
            signer,
            ordinal,
            &limits,
            elapsed_ns,
            AttemptOutcome {
                candidate_manifest: best_effort_retained_manifest(output.path()),
                candidate: expected_candidate.clone(),
                receipt: b"",
                stdout,
                stderr,
                executable,
                attempt_status: AttemptStatus::Rejected,
                replay_status: ReplayStatus::Rejected,
                reason: "candidate_output_limit",
            },
        );
    }

    if !exact_output_set(output.path())? {
        return make_record(
            &context,
            signer,
            ordinal,
            &limits,
            elapsed_ns,
            AttemptOutcome {
                candidate_manifest: best_effort_retained_manifest(output.path()),
                candidate: expected_candidate.clone(),
                receipt: b"",
                stdout,
                stderr,
                executable,
                attempt_status: AttemptStatus::Rejected,
                replay_status: ReplayStatus::Rejected,
                reason: "candidate_output_set",
            },
        );
    }
    let manifest_bytes = match read_bounded_candidate_file(
        &output.path().join("candidate.pvfa"),
        MAX_CANDIDATE_OUTPUT_BYTES,
    )? {
        Ok(bytes) => bytes,
        Err(reason) => {
            return make_record(
                &context,
                signer,
                ordinal,
                &limits,
                elapsed_ns,
                AttemptOutcome {
                    candidate_manifest: Vec::new(),
                    candidate: expected_candidate.clone(),
                    receipt: b"",
                    stdout,
                    stderr,
                    executable,
                    attempt_status: AttemptStatus::Rejected,
                    replay_status: ReplayStatus::Rejected,
                    reason,
                },
            );
        }
    };
    let receipt = match read_bounded_candidate_file(
        &output.path().join("receipt.bin"),
        MAX_CANDIDATE_OUTPUT_BYTES,
    )? {
        Ok(bytes) => bytes,
        Err(reason) => {
            return make_record(
                &context,
                signer,
                ordinal,
                &limits,
                elapsed_ns,
                AttemptOutcome {
                    // Retained even though the receipt itself failed to read:
                    // manifest_bytes was already read successfully above, so
                    // it is real evidence of what the candidate declared and
                    // must be attested rather than silently dropped.
                    candidate_manifest: manifest_bytes,
                    candidate: expected_candidate.clone(),
                    receipt: b"",
                    stdout,
                    stderr,
                    executable,
                    attempt_status: AttemptStatus::Rejected,
                    replay_status: ReplayStatus::Rejected,
                    reason,
                },
            );
        }
    };
    let manifest = match decode::<CandidateManifest>(&manifest_bytes) {
        Ok(manifest) => manifest,
        Err(_) => {
            return make_record(
                &context,
                signer,
                ordinal,
                &limits,
                elapsed_ns,
                AttemptOutcome {
                    // Retained even though it does not decode: these are the
                    // bytes the candidate actually produced, so they are the
                    // evidence for this rejection and must be attested rather
                    // than dropped.
                    candidate_manifest: manifest_bytes,
                    candidate: expected_candidate.clone(),
                    receipt: &receipt,
                    stdout,
                    stderr,
                    executable,
                    attempt_status: AttemptStatus::Rejected,
                    replay_status: ReplayStatus::Rejected,
                    reason: "malformed_candidate_manifest",
                },
            );
        }
    };
    let output_value = CandidateOutput { manifest, receipt };
    let (attempt_status, replay_status, reason) = match evaluate(&output_value, &context.source) {
        CandidateVerdict::Valid => (AttemptStatus::Completed, ReplayStatus::Valid, ""),
        CandidateVerdict::Rejected(reason) => {
            (AttemptStatus::Rejected, ReplayStatus::Rejected, reason)
        }
        CandidateVerdict::InfrastructureFailed(reason) => (
            AttemptStatus::InfrastructureFailed,
            ReplayStatus::InfrastructureFailed,
            reason,
        ),
    };
    make_record(
        &context,
        signer,
        ordinal,
        &limits,
        elapsed_ns,
        AttemptOutcome {
            candidate_manifest: manifest_bytes,
            candidate: expected_candidate,
            receipt: &output_value.receipt,
            stdout,
            stderr,
            executable,
            attempt_status,
            replay_status,
            reason,
        },
    )
}

fn stable(attempts: &[RunAttempt], max_spread_bps: u32) -> bool {
    if attempts.len() < 3
        || attempts
            .iter()
            .any(|a| a.status != AttemptStatus::Completed)
    {
        return false;
    }
    let mut times = attempts.iter().map(|a| a.elapsed_ns).collect::<Vec<_>>();
    times.sort_unstable();
    let median = times[times.len() / 2];
    median > 0
        && times[times.len() - 1].saturating_sub(times[0]) as u128 * 10_000
            <= median as u128 * u128::from(max_spread_bps)
}

/// The evaluator-owned inputs a promotion decision needs beyond the records
/// themselves.
///
/// Grouped deliberately: each of these is something a caller must *not* be
/// able to influence, and holding them together makes that boundary visible at
/// every call site instead of trailing off the end of a long parameter list.
#[derive(Clone, Copy)]
pub struct PromotionContext<'a> {
    /// Resolves each recorded executable identity to retained bytes.
    pub store: &'a ExecutableStore,
    /// Pins the key every attempt in this campaign must have been signed with.
    pub authorization: &'a CampaignAuthorization,
    /// The trusted base the candidate manifests must derive from. Never taken
    /// from a manifest, which would let a manifest certify itself.
    pub base_source: &'a SourceIdentity,
}

/// Whether any of `record`'s raw buffers exceeds [`MAX_CANDIDATE_OUTPUT_BYTES`],
/// the one global ceiling every legitimate candidate-produced buffer already
/// respects. Pure and independent of hashing/parsing so it can be tested in
/// isolation: the property under test is that this check runs *before* any
/// of these buffers is hashed or verified, not merely that an oversized one
/// is eventually rejected by some other means.
fn has_an_oversized_buffer(record: &EvaluationRecord) -> bool {
    [
        record.candidate_manifest.len(),
        record.receipt.len(),
        record.stdout.len(),
        record.stderr.len(),
        record.host_facts.len(),
    ]
    .into_iter()
    .any(|len| len > MAX_CANDIDATE_OUTPUT_BYTES)
}

/// Checks that a record is authenticated by the campaign's evaluator, that
/// its own artifacts hash to what it claims, that its `executable` identity
/// resolves against the evaluator-owned store, and that a record claiming
/// `VALID` carries a receipt that actually verifies under the evaluator's
/// strict profile.
///
/// The artifact and receipt checks are the same rule applied to different
/// fields: a promotion input must be re-derivable from retained bytes, never
/// accepted on a caller's assertion about them. The `executable` check
/// resolves a recorded digest to retained bytes. The receipt check goes
/// further, because a matching digest only proves the bytes are the ones
/// whose digest was recorded — it says nothing about whether those bytes are
/// a valid proof. Verification is therefore re-run here from the receipt
/// bytes alone.
///
/// A record that fails any of these is treated as malformed or unretained,
/// not as a value-level campaign disagreement: the caller must refuse to
/// build a promotion decision from it at all, rather than routing it to a
/// `PromotionStatus`.
///
/// Only records claiming `VALID` are proof-checked. A rejected or
/// infrastructure-failed repetition legitimately carries no receipt, and
/// demanding a valid proof from it would fail closed on honest evidence.
///
/// # What the receipt check does not establish
///
/// It proves that these bytes are *a* valid proof of the pinned statement. It
/// does **not** prove that the recorded executable produced them, and it
/// cannot: the pinned statement is identical for every attempt, so all honest
/// receipts are interchangeable by construction. The receipt check alone
/// authenticates nothing about the recorded candidate identity, elapsed
/// time, workload, or profile — those fields are self-hashed, and by
/// themselves say nothing about who chose them.
///
/// # What the attestation check closes, and what it still does not
///
/// The gap that leaves: an unauthenticated caller could, without it, copy
/// one honest receipt into every record, stage arbitrary bytes as both
/// executables, invent favourable timings, and reach `Promoted` — moving the
/// bar from "no proof" only to "one real proof, reused," not to a proof
/// bound to a specific attempt. Closing that requires knowing this record is
/// something the campaign's own evaluator actually produced, not merely
/// something whose internal digests agree with each other, which is
/// precisely what the attestation check above establishes: `attempt` already
/// contains the candidate, executable, receipt identity, elapsed time,
/// workload, and profile, so a signature over it binds all of them together
/// under the evaluator's pinned key. A caller lacking that key cannot forge
/// a matching attestation for a fabricated combination, and reusing a
/// genuine attestation from a different attempt or campaign fails the
/// binding checks that run alongside signature verification.
///
/// This still authenticates the evaluator's *observation*, not the truth of
/// what was observed, and still cannot prove the recorded executable is what
/// produced the receipt (the receipt-interchangeability limitation above is
/// unrelated to authentication and remains). See
/// `docs/ATTEMPT_ATTESTATION.md` for the full threat model and non-claims.
///
/// One further gap, deliberately not closed here: `record.attempt.candidate`
/// (what the attestation binds) is the caller's *requested* candidate
/// identity, computed once from the `kind` a caller asked `run_candidate` to
/// invoke — it is never cross-checked against the identity the *retained
/// manifest itself* derives to. A worker that ignores the `kind` it was
/// invoked with and reports a different, self-consistent, genuinely valid
/// manifest and receipt would still be recorded and signed under the
/// caller's originally-requested identity, not the manifest's own. Enforcing
/// `derived-from-manifest == record.attempt.candidate` needs a second
/// distinct valid candidate in the corpus to be constructible without
/// breaking the cross-side "each side declares one candidate identity" rule
/// this crate already enforces — with today's single verifying candidate,
/// both sides of any promotable campaign would have to share an identity,
/// which that rule correctly forbids. Tracked as internal issue #15 blocker 3 and
/// recorded in `crates/replay/README.md`'s non-claims.
fn record_is_self_consistent(
    context: &PromotionContext<'_>,
    authorization_identity: &AuthorizationIdentity,
    record: &EvaluationRecord,
) -> Result<bool, ReplayError> {
    let store = context.store;
    let authorization = context.authorization;
    // Every raw buffer a record carries may come from a caller
    // reconstructing it from stored artifacts, not from run_candidate's own
    // bounded reads. A genuinely signed attestation's signature covers only
    // a fixed-size digest of candidate_manifest, never its length or bytes;
    // pairing it with an arbitrarily large buffer would otherwise cost
    // unbounded CPU and memory hashing (and, for receipt, parsing) it
    // before this function ever discovers the digest does not match.
    // Rejected against the one global ceiling every legitimate
    // candidate-produced buffer already respects, before any of them is
    // hashed or verified.
    if has_an_oversized_buffer(record) {
        return Ok(false);
    }
    let attempt_bytes = encode(&record.attempt)?;
    let replay_bytes = encode(&record.replay)?;
    let attestation_bytes = encode(&record.attestation)?;
    // Provenance, checked before any of the internal-consistency work below.
    // Everything else in this function establishes that the record agrees with
    // itself; only this establishes that the evaluator holding the campaign's
    // pinned key actually observed it. Without it a caller can fabricate a
    // fully self-consistent record set and reuse one honest receipt across all
    // of it — the gap that kept internal issue #15 open.
    if record
        .attestation
        .verify(authorization, authorization_identity)
        .is_err()
    {
        return Ok(false);
    }
    // The attestation must describe *this* record, not merely be a valid
    // signature by the right key over some other attempt.
    if record.attestation.attempt != attempt_id(&attempt_bytes)?
        || record.attestation.replay != result_id(&replay_bytes)?
        || record.attestation.candidate_manifest != result_id(&record.candidate_manifest)?
    {
        return Ok(false);
    }
    // The attested attempt must belong to this campaign. `authorization_id`
    // lives inside the signed `RunAttempt`, so a mismatch here means the
    // signature covers an attempt authorized for a different campaign.
    if record.attempt.authorization_id != authorization.authorization_id {
        return Ok(false);
    }
    let reason_is_typed = match record.replay.status {
        ReplayStatus::Valid => record.replay.reason_code.is_none(),
        _ => record.replay.reason_code.is_some(),
    };
    // Re-derive `VALID` from the retained receipt instead of trusting the
    // recorded status. `run_candidate` verified this receipt when it produced
    // the record, but `decide_promotion` must not depend on having been the
    // producer: its inputs may have been reconstructed from stored artifacts
    // by any caller.
    let claimed_valid_receipt_verifies = record.replay.status != ReplayStatus::Valid
        || matches!(
            verify_retained_receipt(&record.receipt),
            CandidateVerdict::Valid
        );
    // The retained manifest, when present and decodable, must commit to the
    // same candidate identity the attestation actually signed — see
    // `candidate_identity_from_manifest`'s doc comment for the exact gap
    // this closes: without it, a worker invoked as one kind could emit
    // another kind's self-consistent manifest and a receipt that genuinely
    // verifies, and every other check here would still pass. An empty or
    // undecodable manifest is not itself flagged by this check — a
    // non-`Valid` record's manifest may legitimately be either (the worker
    // crashed before or while writing it), and reaching `Valid` at all
    // already requires `run_candidate` to have decoded one successfully, so
    // a `Valid` record with an undecodable manifest here would mean the
    // bytes were corrupted or substituted after the fact, not that this
    // check has nothing to say — `attempt_bytes == record.attempt_bytes`
    // and the attestation checks above already guard that substitution
    // independently.
    let manifest_identity_matches = record.candidate_manifest.is_empty()
        || decode::<CandidateManifest>(&record.candidate_manifest)
            .ok()
            .and_then(|manifest| candidate_identity_from_manifest(&manifest).ok())
            .is_none_or(|identity| identity == record.attempt.candidate);
    // Bind the retained manifest to this campaign's trusted base without
    // requiring the hostile edit surface itself to be accepted. A genuine
    // rejected attempt can carry a deliberately invalid edit surface;
    // applying the full candidate policy here would make that signed
    // rejection impossible to retain.
    let manifest_derives_from_trusted_base = record.candidate_manifest.is_empty()
        || decode::<CandidateManifest>(&record.candidate_manifest)
            .ok()
            .is_none_or(|manifest| {
                matches!(
                    verify_retained_manifest_identity(&manifest, context.base_source),
                    CandidateVerdict::Valid
                )
            });
    let internally_consistent = claimed_valid_receipt_verifies
        && manifest_identity_matches
        && manifest_derives_from_trusted_base
        && attempt_bytes == record.attempt_bytes
        && replay_bytes == record.replay_bytes
        // The parsed `attestation` having a valid signature only proves that
        // struct is genuine; without this, a caller could pair it with
        // corrupted, truncated, or otherwise non-canonical `attestation_bytes`
        // and still pass, leaving retained bytes that cannot be replayed from
        // storage even though the in-memory check they were reconstructed
        // into succeeded. The same class of check `attempt_bytes` and
        // `replay_bytes` already receive above.
        && attestation_bytes == record.attestation_bytes
        && record.replay.attempt == attempt_id(&attempt_bytes)?
        && record.replay.profile == record.attempt.profile
        && record.replay.verifier == record.attempt.verifier
        && record.replay.receipt == record.attempt.receipt
        && record.attempt.receipt == result_id(&record.receipt)?
        && record.attempt.stdout == result_id(&record.stdout)?
        && record.attempt.stderr == result_id(&record.stderr)?
        && record.attempt.host_facts == result_id(&record.host_facts)?
        && reason_is_typed;
    if !internally_consistent {
        return Ok(false);
    }
    // The store resolution runs last, and its errors are split rather than
    // collapsed: an earlier version folded this in as
    // `store.verify(..).is_ok()`, which converted *every*
    // `ExecutableStoreError` — including an I/O failure or a misconfigured
    // store, cases where the check could not run at all — into `false`,
    // reporting evidence as refuted when in fact no verdict was reached.
    // That is exactly the rejection-vs-infrastructure conflation the rest of
    // this crate exists to avoid (a panic is infrastructure, never a
    // rejection; `failure_status` keeps `InfrastructureFailed` distinct from
    // `Rejected`). Only errors that describe the retained object *under this
    // record's claimed identity* refute the record; errors that describe the
    // store or the machine propagate as `Err`, so a caller can never mistake
    // an unreachable store for tampered evidence.
    match store.verify(&record.attempt.executable, MAX_EXECUTABLE_BYTES) {
        Ok(_) => Ok(true),
        Err(error) if executable_resolution_refutes_the_record(&error) => Ok(false),
        Err(error) => Err(ReplayError::ExecutableStore(error)),
    }
}

/// Whether `error`, returned by [`ExecutableStore::verify`] for a record's
/// claimed executable identity, refutes the record as evidence — the
/// retained object under that identity is missing, does not hash to it, has
/// the wrong size, exceeds the executable ceiling, or is not the ordinary
/// regular file the evidence model requires — as opposed to reporting that
/// the resolution itself could not run (an I/O failure, a codec failure, a
/// misconfigured store root, or a staging-path variant `verify` never
/// produces). The line is: variants about the object under this identity are
/// a verdict on the evidence; variants about the store or the machine are
/// not a verdict at all.
fn executable_resolution_refutes_the_record(error: &ExecutableStoreError) -> bool {
    matches!(
        error,
        ExecutableStoreError::BlobMissing { .. }
            | ExecutableStoreError::BlobDigestMismatch { .. }
            | ExecutableStoreError::BlobSizeMismatch { .. }
            | ExecutableStoreError::BlobTooLarge { .. }
            | ExecutableStoreError::BlobIsSymlink { .. }
            | ExecutableStoreError::BlobNotRegularFile { .. }
    )
}

/// Re-verifies one retained [`EvaluationRecord`] from its bytes alone,
/// applying exactly the per-record acceptance boundary [`decide_promotion`]
/// applies to every record it consumes — no weaker, no stronger. This is a
/// thin public delegation to the same private check `decide_promotion` uses
/// ([`record_is_self_consistent`]); it adds no verification logic of its own,
/// so the two boundaries cannot drift apart.
///
/// It exists for callers that must answer "is this single retained record
/// genuine evidence?" without assembling a full two-sided campaign — the
/// Lane 2 CLI's `replay` and `compare` commands (internal issue #25/internal #30), and any
/// later orchestrator reading the attempt ledger. Before this, the check was
/// reachable only through `decide_promotion`, which requires equal-sized
/// baseline and candidate sides and therefore cannot examine one record.
///
/// # Return value — three outcomes, not two
///
/// - `Ok(RecordVerification::Verified)`: the record verified. Its
///   attestation is signed by the key pinned in `context.authorization` and
///   binds these exact artifact bytes; every internal digest re-derives; the
///   executable identity resolves to retained, verified bytes in
///   `context.store`; a record claiming `VALID` carries a receipt that
///   re-verifies under the strict profile; a present, decodable manifest
///   commits to the attested candidate identity and derives from
///   `context.base_source`.
/// - `Ok(RecordVerification::Refuted)`: at least one of those checks failed.
///   This is a verdict about the evidence, not an error: callers must not
///   collapse it into `Err`, and must never report it as success.
/// - `Err(_)`: no verdict was reached — an encoding failure, or a store that
///   could not be read at all ([`executable_resolution_refutes_the_record`]
///   draws the line between a store error that refutes the evidence and one
///   that means the check never ran). Callers must not treat this as
///   refutation, and certainly not as success.
///
/// The verdict is a dedicated two-variant enum rather than a `bool` so a
/// caller mapping it to exit codes cannot silently invert the polarity — the
/// distinction is load-bearing for the Lane 2 CLI and reads at every match
/// site instead of relying on the reader remembering what `true` meant.
///
/// # What the caller must supply, and from where
///
/// `context.base_source` must be evaluator-owned — obtained via
/// [`load_baseline_source`] from the campaign's real on-disk baseline
/// package — and never decoded from the record's own manifest, which would
/// let a manifest certify itself (the exact gap
/// `manifest_derives_from_trusted_base` exists to close; see
/// `crates/replay/README.md`'s non-claims).
///
/// # What this does not check
///
/// Everything cross-record remains [`decide_promotion`]'s alone: ordinal
/// canonicality across sides, one-candidate-identity-per-side, constant
/// executables within a side, equal repetition counts, stability, and the
/// promotion thresholds. A record this function accepts is genuine retained
/// evidence; whether a *set* of such records constitutes a decidable
/// campaign is a separate question this function does not answer. The
/// receipt-interchangeability limitation documented on
/// [`record_is_self_consistent`] applies here unchanged: `Verified` proves
/// the receipt is *a* valid proof of the pinned statement, not that this
/// record's executable produced it.
pub fn verify_retained_record(
    context: &PromotionContext<'_>,
    record: &EvaluationRecord,
) -> Result<RecordVerification, ReplayError> {
    // The authorization identity is derived here, from the same
    // `context.authorization` the signature is checked against — never
    // accepted as a separate caller-supplied parameter, which would let the
    // two disagree (a signature checked against one campaign's key while
    // the binding checks ran against another's digest). `decide_promotion`
    // derives it the same way, once per batch.
    let authorization_identity =
        AuthorizationIdentity::sha256(provably_fast_artifacts::digest(context.authorization)?)?;
    Ok(
        if record_is_self_consistent(context, &authorization_identity, record)? {
            RecordVerification::Verified
        } else {
            RecordVerification::Refuted
        },
    )
}

/// The verdict [`verify_retained_record`] reaches about one retained record.
/// Deliberately a closed two-variant enum, not a `bool`: which polarity is
/// which is load-bearing (a CLI mapping it to exit codes must not be able to
/// invert it silently), and "no verdict was reached" is deliberately *not* a
/// variant here — that is [`ReplayError`], the `Err` arm, so refutation and
/// infrastructure failure can never be conflated by matching on this type
/// alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordVerification {
    /// Every per-record check passed; this is genuine retained evidence.
    Verified,
    /// At least one per-record check failed; a verdict about the evidence,
    /// never to be reported as an error or a success.
    Refuted,
}

fn promotion_policy_id(
    max_spread_bps: u32,
    minimum_speedup_bps: u32,
) -> Result<PromotionPolicyIdentity, ArtifactError> {
    PromotionPolicyIdentity::sha256(digest(
        format!(
            "provably-fast-promotion-v1\nmax_spread_bps={max_spread_bps}\nminimum_speedup_bps={minimum_speedup_bps}\nstatistic=median\n"
        )
        .as_bytes(),
    ))
}

fn failure_status(
    records: impl Iterator<Item = ReplayStatus>,
) -> Option<(PromotionStatus, &'static str)> {
    let statuses = records.collect::<Vec<_>>();
    if statuses.contains(&ReplayStatus::InfrastructureFailed) {
        Some((
            PromotionStatus::InfrastructureFailed,
            "infrastructure_failed",
        ))
    } else if statuses.contains(&ReplayStatus::Unsupported) {
        Some((PromotionStatus::Unsupported, "unsupported_check"))
    } else if statuses.contains(&ReplayStatus::Stale) {
        Some((PromotionStatus::Stale, "stale_replay"))
    } else if statuses.contains(&ReplayStatus::Rejected) {
        Some((PromotionStatus::Rejected, "strict_replay_failed"))
    } else {
        None
    }
}

/// Produces a promotion artifact only from identity-compatible, strict-valid,
/// stable repetitions. `minimum_speedup_bps=10_000` means the candidate may
/// tie the baseline; `12_500` requires a 1.25x improvement.
///
/// `store` is used to resolve every attempt's `executable` identity to
/// retained bytes (via [`record_is_self_consistent`]); a candidate's
/// executable identity is never trusted merely because it appears in a
/// well-formed `RunAttempt`. Baseline and candidate may use different
/// executables, but each side must use exactly one identity across all of
/// its own repetitions — an executable that changes within one side's
/// repetitions makes the campaign `Stale`, matching every other identity a
/// campaign is required to hold constant.
pub fn decide_promotion(
    baseline: &[EvaluationRecord],
    candidate: &[EvaluationRecord],
    max_spread_bps: u32,
    minimum_speedup_bps: u32,
    context: &PromotionContext<'_>,
) -> Result<PromotionDecision, ReplayError> {
    let authorization_identity =
        AuthorizationIdentity::sha256(provably_fast_artifacts::digest(context.authorization)?)?;
    if baseline.len() < MIN_PROMOTION_REPETITIONS || baseline.len() != candidate.len() {
        return Err(ReplayError::InvalidInput(
            "campaigns require equal repeated attempts",
        ));
    }
    if max_spread_bps == 0 || max_spread_bps > 10_000 || minimum_speedup_bps < 10_000 {
        return Err(ReplayError::InvalidInput("invalid promotion thresholds"));
    }
    let Some(first_baseline) = baseline.first() else {
        return Err(ReplayError::InvalidInput("missing baseline attempts"));
    };
    let Some(first_candidate) = candidate.first() else {
        return Err(ReplayError::InvalidInput("missing candidate attempts"));
    };
    if !baseline
        .iter()
        .chain(candidate)
        .map(|record| record_is_self_consistent(context, &authorization_identity, record))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .all(|consistent| consistent)
    {
        return Err(ReplayError::InvalidInput("artifact linkage mismatch"));
    }
    let ids_match = baseline.iter().chain(candidate).all(|record| {
        record.attempt.profile == first_baseline.attempt.profile
            && record.attempt.workload == first_baseline.attempt.workload
            && record.attempt.verifier == first_baseline.attempt.verifier
            && record.attempt.host_facts == first_baseline.attempt.host_facts
            && record.attempt.command == first_baseline.attempt.command
            && record.attempt.measurement_boundary == MEASUREMENT_BOUNDARY
            && record.attempt.authorization_id == first_baseline.attempt.authorization_id
    });
    let candidate_ids_match = baseline
        .iter()
        .all(|record| record.attempt.candidate == first_baseline.attempt.candidate)
        && candidate
            .iter()
            .all(|record| record.attempt.candidate == first_candidate.attempt.candidate);
    // Each side's executable identity must be constant across its own
    // repetitions. The two sides are explicitly allowed to differ from each
    // other: baseline and candidate are, by construction, different binaries.
    let baseline_executable_constant = baseline
        .iter()
        .all(|record| record.attempt.executable == first_baseline.attempt.executable);
    let candidate_executable_constant = candidate
        .iter()
        .all(|record| record.attempt.executable == first_candidate.attempt.executable);
    let ordinals = baseline
        .iter()
        .chain(candidate)
        .map(|record| record.attempt.ordinal)
        .collect::<Vec<_>>();
    let ordinals_are_canonical = ordinals.windows(2).all(|pair| pair[0] < pair[1]);
    let baseline_attempts = baseline
        .iter()
        .map(|r| r.attempt.clone())
        .collect::<Vec<_>>();
    let candidate_attempts = candidate
        .iter()
        .map(|r| r.attempt.clone())
        .collect::<Vec<_>>();
    let (status, reason) = if !ids_match
        || !candidate_ids_match
        || !ordinals_are_canonical
        || !baseline_executable_constant
        || !candidate_executable_constant
    {
        (PromotionStatus::Stale, "identity_mismatch")
    } else if let Some(failure) = failure_status(
        baseline
            .iter()
            .chain(candidate)
            .map(|record| record.replay.status),
    ) {
        failure
    } else if !stable(&baseline_attempts, max_spread_bps)
        || !stable(&candidate_attempts, max_spread_bps)
    {
        (PromotionStatus::ValidButNotPromoted, "unstable_measurement")
    } else {
        let mut baseline_times = baseline_attempts
            .iter()
            .map(|a| a.elapsed_ns)
            .collect::<Vec<_>>();
        let mut candidate_times = candidate_attempts
            .iter()
            .map(|a| a.elapsed_ns)
            .collect::<Vec<_>>();
        baseline_times.sort_unstable();
        candidate_times.sort_unstable();
        let baseline_median = baseline_times[baseline_times.len() / 2];
        let candidate_median = candidate_times[candidate_times.len() / 2];
        if first_baseline.attempt.candidate == first_candidate.attempt.candidate {
            (PromotionStatus::ValidButNotPromoted, "identical_candidate")
        } else if baseline_median as u128 * 10_000
            >= candidate_median as u128 * u128::from(minimum_speedup_bps)
        {
            (PromotionStatus::Promoted, "all_gates_passed")
        } else {
            (
                PromotionStatus::ValidButNotPromoted,
                "speedup_below_threshold",
            )
        }
    };
    Ok(PromotionDecision {
        schema_version: SCHEMA_VERSION,
        authorization: authorization_identity,
        baseline_attempts: baseline
            .iter()
            .map(|record| record.replay.attempt.clone())
            .collect(),
        candidate_attempts: candidate
            .iter()
            .map(|record| record.replay.attempt.clone())
            .collect(),
        baseline_replays: baseline
            .iter()
            .map(|record| result_id(&record.replay_bytes))
            .collect::<Result<_, _>>()?,
        candidate_replays: candidate
            .iter()
            .map(|record| result_id(&record.replay_bytes))
            .collect::<Result<_, _>>()?,
        baseline_attestations: baseline
            .iter()
            .map(|record| result_id(&record.attestation_bytes))
            .collect::<Result<_, _>>()?,
        candidate_attestations: candidate
            .iter()
            .map(|record| result_id(&record.attestation_bytes))
            .collect::<Result<_, _>>()?,
        promotion_policy: promotion_policy_id(max_spread_bps, minimum_speedup_bps)?,
        measurement_boundary: MeasurementBoundaryIdentity::sha256(digest(
            MEASUREMENT_BOUNDARY.as_bytes(),
        ))?,
        max_spread_bps,
        minimum_speedup_bps,
        status,
        reason_code: reason.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    fn id<T>(f: fn(String) -> Result<T, ArtifactError>, byte: &str) -> T {
        f(byte.repeat(64)).unwrap()
    }

    #[test]
    fn concurrent_contained_attempts_with_the_same_ordinal_get_distinct_ids() {
        let authorization = id(AuthorizationIdentity::sha256, "a");
        let first = fresh_output_dir().unwrap();
        let second = fresh_output_dir().unwrap();

        let first_id = contained_attempt_id(first.path(), &authorization, 5).unwrap();
        let second_id = contained_attempt_id(second.path(), &authorization, 5).unwrap();

        assert_ne!(first_id, second_id);
        assert!(first_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'));
        assert!(second_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'));
    }

    #[test]
    fn contained_attempt_id_rejects_an_unsafe_bundle_basename() {
        let authorization = id(AuthorizationIdentity::sha256, "b");
        let error = contained_attempt_id(Path::new("unsafe.bundle"), &authorization, 1)
            .expect_err("punctuation outside the evaluator grammar must fail closed");
        assert!(error.to_string().contains("safe container identifier"));
    }

    /// One genuinely verifiable receipt, proved once for the whole test
    /// binary. Fabricated receipt bytes cannot be used by any record claiming
    /// `VALID`: promotion re-verifies the proof from the retained bytes, so a
    /// placeholder would make these fixtures unpromotable for the wrong
    /// reason and hide whatever they are actually asserting.
    const TEST_SECRET_KEY: [u8; 32] = [31_u8; 32];

    fn test_authorization() -> CampaignAuthorization {
        CampaignAuthorization {
            schema_version: SCHEMA_VERSION,
            authorization_id: "test".into(),
            signature_algorithm: SIGNATURE_ALGORITHM_ED25519.into(),
            key_purpose: ATTESTATION_KEY_PURPOSE.into(),
            domain: ATTESTATION_DOMAIN.into(),
            verification_key: verification_key_of(&TEST_SECRET_KEY),
        }
    }

    fn test_authorization_identity() -> AuthorizationIdentity {
        AuthorizationIdentity::sha256(
            provably_fast_artifacts::digest(&test_authorization()).unwrap(),
        )
        .unwrap()
    }

    fn honest_base() -> SourceIdentity {
        SourceIdentity::sha256("11".repeat(32)).unwrap()
    }

    fn honest_manifest_bytes() -> &'static [u8] {
        static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
        BYTES.get_or_init(|| {
            encode(
                &provably_fast_candidates::run(CandidateKind::Honest, &honest_base())
                    .expect("honest candidate must run")
                    .manifest,
            )
            .expect("canonical manifest")
        })
    }

    /// The second, genuinely distinct verifying candidate identity internal issue #15
    /// blocker 3 added. `record` below needs both `honest_manifest_bytes`
    /// and this so that a baseline-side and candidate-side record can each
    /// carry a manifest that actually derives the candidate identity that
    /// same record attests — required by `manifest_identity_matches`, and
    /// unreachable before this kind existed (both sides of a promotable
    /// campaign would have had to declare the same, only verifying,
    /// candidate).
    fn optimized_manifest_bytes() -> &'static [u8] {
        static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
        BYTES.get_or_init(|| {
            encode(
                &provably_fast_candidates::run(CandidateKind::Optimized, &honest_base())
                    .expect("optimized candidate must run")
                    .manifest,
            )
            .expect("canonical manifest")
        })
    }

    fn manifest_bytes_for(kind: CandidateKind) -> &'static [u8] {
        match kind {
            CandidateKind::Honest => honest_manifest_bytes(),
            CandidateKind::Optimized => optimized_manifest_bytes(),
            other => {
                unreachable!("record()'s fixtures only ever use Honest/Optimized, got {other:?}")
            }
        }
    }

    fn promotion_context<'a>(
        store: &'a ExecutableStore,
        auth: &'a CampaignAuthorization,
        base: &'a SourceIdentity,
    ) -> PromotionContext<'a> {
        PromotionContext {
            store,
            authorization: auth,
            base_source: base,
        }
    }

    fn verifiable_receipt() -> &'static [u8] {
        static RECEIPT: OnceLock<Vec<u8>> = OnceLock::new();
        RECEIPT.get_or_init(|| {
            let base = SourceIdentity::sha256("11".repeat(32)).expect("fixture base identity");
            provably_fast_candidates::run(CandidateKind::Honest, &base)
                .expect("honest candidate must produce a receipt")
                .receipt
        })
    }

    /// A private store rooted in a fresh temp directory, removed on drop, and
    /// one already-staged executable identity per campaign side. Every
    /// `decide_promotion` call under test resolves `RunAttempt.executable`
    /// against this exact store, so a fabricated identity (as the historical
    /// prototype's tests used) can no longer stand in for retained evidence.
    struct Fixture {
        root: PathBuf,
        store: ExecutableStore,
        baseline_executable: ResultIdentity,
        candidate_executable: ResultIdentity,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn fixture(label: &str) -> Fixture {
        let root = std::env::temp_dir().join(format!(
            "pvfast-replay-decide-promotion-test-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let store = ExecutableStore::open(&root.join("store")).unwrap();
        let baseline_source = root.join("baseline-worker");
        fs::write(&baseline_source, b"baseline-fixture-worker-bytes").unwrap();
        let candidate_source = root.join("candidate-worker");
        fs::write(&candidate_source, b"candidate-fixture-worker-bytes").unwrap();
        let baseline_executable = store
            .stage(&baseline_source, MAX_EXECUTABLE_BYTES)
            .unwrap()
            .identity()
            .clone();
        let candidate_executable = store
            .stage(&candidate_source, MAX_EXECUTABLE_BYTES)
            .unwrap()
            .identity()
            .clone();
        Fixture {
            root,
            store,
            baseline_executable,
            candidate_executable,
        }
    }

    fn record(
        ordinal: u32,
        kind: CandidateKind,
        elapsed_ns: u64,
        status: ReplayStatus,
        executable: &ResultIdentity,
    ) -> EvaluationRecord {
        let profile = id(ProfileIdentity::sha256, "1");
        let workload = id(WorkloadIdentity::sha256, "2");
        let verifier = id(VerifierIdentity::sha256, "3");
        // A record claiming VALID must carry a receipt that really verifies:
        // `record_is_self_consistent` re-derives the verdict from these bytes
        // rather than trusting the status beside them. A rejected record
        // legitimately carries none, which is why the placeholder below is
        // only used for the non-valid case.
        let receipt = if status == ReplayStatus::Valid {
            verifiable_receipt().to_vec()
        } else {
            vec![ordinal as u8, 1]
        };
        let stdout = vec![ordinal as u8, 2];
        let stderr = vec![ordinal as u8, 3];
        let host_facts = b"same-host-and-limits".to_vec();
        let attempt = RunAttempt {
            schema_version: SCHEMA_VERSION,
            authorization_id: "test".into(),
            ordinal,
            profile: profile.clone(),
            candidate: provably_fast_candidates::expected_candidate_identity(kind, &honest_base())
                .unwrap(),
            workload,
            verifier: verifier.clone(),
            receipt: result_id(&receipt).unwrap(),
            stdout: result_id(&stdout).unwrap(),
            stderr: result_id(&stderr).unwrap(),
            executable: executable.clone(),
            host_facts: result_id(&host_facts).unwrap(),
            command: COMMAND_GRAMMAR.into(),
            measurement_boundary: MEASUREMENT_BOUNDARY.into(),
            elapsed_ns,
            status: if status == ReplayStatus::Valid {
                AttemptStatus::Completed
            } else {
                AttemptStatus::Rejected
            },
        };
        let attempt_bytes = encode(&attempt).unwrap();
        let replay = ReplayResult {
            schema_version: SCHEMA_VERSION,
            attempt: attempt_id(&attempt_bytes).unwrap(),
            profile,
            verifier,
            receipt: attempt.receipt.clone(),
            status,
            reason_code: (status != ReplayStatus::Valid).then(|| "not_valid".into()),
        };
        let replay_bytes = encode(&replay).unwrap();
        let candidate_manifest = manifest_bytes_for(kind).to_vec();
        let attestation = sign_attestation(
            &TEST_SECRET_KEY,
            &AttestationBinding {
                authorization: test_authorization_identity(),
                attempt: attempt_id(&attempt_bytes).unwrap(),
                replay: result_id(&replay_bytes).unwrap(),
                candidate_manifest: result_id(&candidate_manifest).unwrap(),
            },
        )
        .unwrap();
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

    #[test]
    fn exit_classification_uses_the_earliest_parent_observation() {
        let start = Instant::now();
        let main_observation = start + Duration::from_millis(40);
        let earlier_thread_observation = start + Duration::from_millis(30);
        let delayed_thread_observation = start + Duration::from_millis(60);

        assert_eq!(
            earliest_exit_observation(main_observation, Some(earlier_thread_observation)),
            earlier_thread_observation
        );
        assert_eq!(
            earliest_exit_observation(main_observation, Some(delayed_thread_observation)),
            main_observation
        );
        assert_eq!(
            earliest_exit_observation(main_observation, None),
            main_observation
        );
    }

    #[test]
    fn promotion_requires_valid_stable_repetitions() {
        let f = fixture("promotes");
        let baseline = [
            record(
                1,
                CandidateKind::Honest,
                200,
                ReplayStatus::Valid,
                &f.baseline_executable,
            ),
            record(
                2,
                CandidateKind::Honest,
                201,
                ReplayStatus::Valid,
                &f.baseline_executable,
            ),
            record(
                3,
                CandidateKind::Honest,
                199,
                ReplayStatus::Valid,
                &f.baseline_executable,
            ),
        ];
        let candidate = [
            record(
                4,
                CandidateKind::Optimized,
                100,
                ReplayStatus::Valid,
                &f.candidate_executable,
            ),
            record(
                5,
                CandidateKind::Optimized,
                101,
                ReplayStatus::Valid,
                &f.candidate_executable,
            ),
            record(
                6,
                CandidateKind::Optimized,
                99,
                ReplayStatus::Valid,
                &f.candidate_executable,
            ),
        ];
        assert_eq!(
            decide_promotion(
                &baseline,
                &candidate,
                200,
                12_500,
                &promotion_context(&f.store, &test_authorization(), &honest_base())
            )
            .unwrap()
            .status,
            PromotionStatus::Promoted
        );
    }

    #[test]
    fn invalid_or_unstable_runs_never_promote() {
        let f = fixture("invalid-unstable");
        let baseline = [
            record(
                1,
                CandidateKind::Honest,
                200,
                ReplayStatus::Valid,
                &f.baseline_executable,
            ),
            record(
                2,
                CandidateKind::Honest,
                201,
                ReplayStatus::Valid,
                &f.baseline_executable,
            ),
            record(
                3,
                CandidateKind::Honest,
                199,
                ReplayStatus::Valid,
                &f.baseline_executable,
            ),
        ];
        let invalid = [
            record(
                4,
                CandidateKind::Optimized,
                100,
                ReplayStatus::Rejected,
                &f.candidate_executable,
            ),
            record(
                5,
                CandidateKind::Optimized,
                101,
                ReplayStatus::Valid,
                &f.candidate_executable,
            ),
            record(
                6,
                CandidateKind::Optimized,
                99,
                ReplayStatus::Valid,
                &f.candidate_executable,
            ),
        ];
        assert_eq!(
            decide_promotion(
                &baseline,
                &invalid,
                200,
                12_500,
                &promotion_context(&f.store, &test_authorization(), &honest_base())
            )
            .unwrap()
            .status,
            PromotionStatus::Rejected
        );
        let unstable = [
            record(
                4,
                CandidateKind::Optimized,
                100,
                ReplayStatus::Valid,
                &f.candidate_executable,
            ),
            record(
                5,
                CandidateKind::Optimized,
                200,
                ReplayStatus::Valid,
                &f.candidate_executable,
            ),
            record(
                6,
                CandidateKind::Optimized,
                300,
                ReplayStatus::Valid,
                &f.candidate_executable,
            ),
        ];
        assert_eq!(
            decide_promotion(
                &baseline,
                &unstable,
                200,
                12_500,
                &promotion_context(&f.store, &test_authorization(), &honest_base())
            )
            .unwrap()
            .status,
            PromotionStatus::ValidButNotPromoted
        );
    }

    #[test]
    fn unresolvable_executable_is_never_treated_as_self_consistent() {
        // A fabricated identity that was never staged in any store must fail
        // closed, not be silently accepted the way the historical fixture's
        // `id(ResultIdentity::sha256, "8")` implicitly relied on before this
        // lane's store-resolution check existed.
        let f = fixture("unresolvable");
        let fabricated = id(ResultIdentity::sha256, "8");
        let baseline = [
            record(
                1,
                CandidateKind::Honest,
                200,
                ReplayStatus::Valid,
                &fabricated,
            ),
            record(
                2,
                CandidateKind::Honest,
                201,
                ReplayStatus::Valid,
                &fabricated,
            ),
            record(
                3,
                CandidateKind::Honest,
                199,
                ReplayStatus::Valid,
                &fabricated,
            ),
        ];
        let candidate = [
            record(
                4,
                CandidateKind::Optimized,
                100,
                ReplayStatus::Valid,
                &f.candidate_executable,
            ),
            record(
                5,
                CandidateKind::Optimized,
                101,
                ReplayStatus::Valid,
                &f.candidate_executable,
            ),
            record(
                6,
                CandidateKind::Optimized,
                99,
                ReplayStatus::Valid,
                &f.candidate_executable,
            ),
        ];
        assert!(decide_promotion(
            &baseline,
            &candidate,
            200,
            12_500,
            &promotion_context(&f.store, &test_authorization(), &honest_base())
        )
        .is_err());
    }

    #[test]
    fn store_error_classification_splits_evidence_refutation_from_infrastructure() {
        // The line `executable_resolution_refutes_the_record` draws, pinned
        // variant by variant as a pure predicate: object-level errors (what
        // the store retains — or fails to — under this record's claimed
        // identity) are a verdict about the evidence; store- and
        // machine-level errors mean the check never ran and must propagate
        // as `Err`, never masquerade as refutation. Tested here directly
        // because the infrastructure side is hard to synthesize end-to-end
        // under every environment this suite runs in (the Linux VM gate
        // runs as root, which bypasses permission-based I/O failures); the
        // one root-proof end-to-end case (`ENOTDIR`) lives in
        // `campaign_substitution.rs`.
        use std::path::PathBuf;
        let refutes = [
            ExecutableStoreError::BlobMissing {
                path: PathBuf::from("/x"),
            },
            ExecutableStoreError::BlobDigestMismatch {
                path: PathBuf::from("/x"),
            },
            ExecutableStoreError::BlobSizeMismatch {
                path: PathBuf::from("/x"),
                expected: 1,
                actual: 2,
            },
            ExecutableStoreError::BlobTooLarge {
                path: PathBuf::from("/x"),
                max_bytes: 1,
                actual_at_least: 2,
            },
            ExecutableStoreError::BlobIsSymlink {
                path: PathBuf::from("/x"),
            },
            ExecutableStoreError::BlobNotRegularFile {
                path: PathBuf::from("/x"),
            },
        ];
        for error in &refutes {
            assert!(
                executable_resolution_refutes_the_record(error),
                "{error:?} describes the object under the record's identity \
                 and must refute the record"
            );
        }
        let infrastructure = [
            ExecutableStoreError::Io(io::Error::from(io::ErrorKind::PermissionDenied)),
            ExecutableStoreError::RootNotAbsolute,
            ExecutableStoreError::RootIsSymlink {
                path: PathBuf::from("/x"),
            },
            ExecutableStoreError::WriteVerificationFailed {
                path: PathBuf::from("/x"),
            },
        ];
        for error in &infrastructure {
            assert!(
                !executable_resolution_refutes_the_record(error),
                "{error:?} describes the store or the machine, not the \
                 evidence, and must propagate as an error"
            );
        }
    }

    #[test]
    fn campaign_signer_refuses_a_zero_seed() {
        // A zero seed is a publicly known value: anyone can derive the same
        // signing key CampaignSigner would use and forge attestations that
        // would otherwise verify. This must be refused at construction,
        // before any signing is attempted, rather than surfacing only once
        // AttemptAttestation's own validator rejects the resulting key.
        let authorization = CampaignAuthorization {
            verification_key: verification_key_of(&[0_u8; 32]),
            ..test_authorization()
        };
        let result = CampaignSigner::new(&authorization, &[0_u8; 32]);
        assert!(matches!(result, Err(ReplayError::InvalidInput(_))));
    }

    #[test]
    fn has_an_oversized_buffer_flags_every_raw_field_independently() {
        // Deterministic and isolated from hashing/parsing entirely - the
        // property under test is that record_is_self_consistent's length
        // check itself is correct for each of the five raw buffers a
        // reconstructed record carries, not merely that decide_promotion
        // eventually rejects an oversized one by some means. Wall-clock
        // timing cannot distinguish those two at a safe test scale (SHA-256
        // over a few extra megabytes is fast enough to reject correctly
        // either way), which is why this checks the extracted predicate
        // directly instead.
        let f = fixture("oversized-buffer-check");
        let base = record(
            1,
            CandidateKind::Optimized,
            100,
            ReplayStatus::Valid,
            &f.candidate_executable,
        );
        assert!(
            !has_an_oversized_buffer(&base),
            "a genuine record must never trip this check"
        );

        let mut oversized_manifest = base.clone();
        oversized_manifest.candidate_manifest = vec![0_u8; MAX_CANDIDATE_OUTPUT_BYTES + 1];
        assert!(has_an_oversized_buffer(&oversized_manifest));

        let mut oversized_receipt = base.clone();
        oversized_receipt.receipt = vec![0_u8; MAX_CANDIDATE_OUTPUT_BYTES + 1];
        assert!(has_an_oversized_buffer(&oversized_receipt));

        let mut oversized_stdout = base.clone();
        oversized_stdout.stdout = vec![0_u8; MAX_CANDIDATE_OUTPUT_BYTES + 1];
        assert!(has_an_oversized_buffer(&oversized_stdout));

        let mut oversized_stderr = base.clone();
        oversized_stderr.stderr = vec![0_u8; MAX_CANDIDATE_OUTPUT_BYTES + 1];
        assert!(has_an_oversized_buffer(&oversized_stderr));

        let mut oversized_host_facts = base.clone();
        oversized_host_facts.host_facts = vec![0_u8; MAX_CANDIDATE_OUTPUT_BYTES + 1];
        assert!(has_an_oversized_buffer(&oversized_host_facts));

        let mut at_the_boundary = base;
        at_the_boundary.candidate_manifest = vec![0_u8; MAX_CANDIDATE_OUTPUT_BYTES];
        assert!(
            !has_an_oversized_buffer(&at_the_boundary),
            "exactly at the ceiling must not be flagged, only strictly over it"
        );
    }
}
