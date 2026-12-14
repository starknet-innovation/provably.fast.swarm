//! Swarm containment: a Linux PID/mount/network/UTS/IPC/user/cgroup namespace
//! and cgroup v2 boundary for hostile candidate code, via `runc`.
//!
//! See `docs/SWARM_CONTAINMENT.md` for the threat model, the reasoning behind
//! every choice below, and the adversarial test matrix this module's tests
//! implement. This module implements exactly that design; it does not
//! introduce mechanisms the design doc does not describe.

use core::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(target_os = "linux")]
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "linux")]
use std::time::Duration;

/// Which execution boundary a caller is asking `run_candidate` to provide.
///
/// This is a caller-visible, explicit choice specifically so a boundary can
/// never be selected implicitly. See `docs/SWARM_CONTAINMENT.md`'s "What this
/// adds" section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boundary {
    /// Today's process-group boundary (`setsid`, `setrlimit`, the evaluator's
    /// own output draining). Correct for a checked-in, human-reviewed worker
    /// on any supported platform, including Darwin. Unchanged by this module.
    CheckedInWorker,
    /// The namespace/cgroup boundary this module implements. Requires Linux;
    /// see [`detect_capabilities`].
    SwarmContained,
}

/// Whether this host can actually provide [`Boundary::SwarmContained`], and
/// why not when it cannot.
///
/// Every field here corresponds to one row of `docs/SWARM_CONTAINMENT.md`'s
/// Capability contract section. This type deliberately has no "maybe" state:
/// a caller either gets a firm `true` or a firm `false` with a reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainmentCapabilities {
    pub swarm_contained_available: bool,
    /// Populated only when `swarm_contained_available` is `false`.
    pub unavailable_reason: Option<&'static str>,
}

impl ContainmentCapabilities {
    fn unavailable(reason: &'static str) -> Self {
        Self {
            swarm_contained_available: false,
            unavailable_reason: Some(reason),
        }
    }

    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    fn available() -> Self {
        Self {
            swarm_contained_available: true,
            unavailable_reason: None,
        }
    }
}

/// The absolute path this evaluator resolves `runc` at. Never `$PATH` lookup
/// — see `docs/SWARM_CONTAINMENT.md`'s Capability contract section on why a
/// mutable-PATH resolution is a TOCTOU this design does not accept. Overridable
/// only for tests, via [`RuncConfig`]; production callers get this constant.
pub const DEFAULT_RUNC_PATH: &str = "/usr/bin/runc";
const TMPFS_MAX_INODES: u64 = 1024;
/// The oldest `runc` version this design accepts. Below this, an unparseable
/// or unrecognized version string, or a version this evaluator cannot parse
/// at all, is treated as unavailable — never as available by default.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const MIN_RUNC_VERSION: (u32, u32, u32) = (1, 1, 0);
/// A subordinate uid/gid dedicated to this evaluator's containment use,
/// disjoint from both the evaluator's own uid and host uid/gid 0. Production
/// deployment must set this via host configuration (subuid/subgid allocation)
/// before enabling `SwarmContained`; the constant here is a placeholder that
/// intentionally is *not* 0, so a misconfiguration that left it unset would
/// fail obviously rather than silently mapping to host root.
pub const HOST_SUBORDINATE_ID: u32 = 100_000;
/// The host uid/gid that the container's *workload* uid maps to.
///
/// Distinct from [`HOST_SUBORDINATE_ID`] because two container ids must be
/// mapped, not one: `runc`'s own `init` runs as container uid 0 inside the
/// new user namespace (that is how it sets up the rootfs, the mounts, and
/// `pivot_root` before handing control to the candidate), so a namespace
/// with no mapping for container uid 0 is rejected outright — `runc run
/// failed: user namespaces enabled, but no mapping found for uid 0`. The
/// candidate itself then runs as [`CONTAINER_UID`], which must also be
/// mapped. Both host ids are unprivileged and neither is 0, which is the
/// property that actually matters; see [`OciBundle::render_config_json`].
pub const HOST_WORKLOAD_ID: u32 = HOST_SUBORDINATE_ID + 1;
/// The fixed, non-root uid/gid a candidate's process runs as *inside* the
/// container's own user namespace.
pub const CONTAINER_UID: u32 = 1000;
/// Minimum accepted kernel version for `cgroup.kill` (atomic whole-cgroup
/// termination). Below this, the atomic freeze-then-kill sequence
/// `docs/SWARM_CONTAINMENT.md` requires is unavailable, and this design
/// refuses to fall back to an enumerate-then-signal kill.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
const MIN_KERNEL_FOR_CGROUP_KILL: (u32, u32) = (5, 14);

/// Syscalls denied inside the container unconditionally, regardless of the
/// (already empty) capability sets, closing adversary B9: unprivileged nested
/// user-namespace creation needs no capabilities on a default Linux
/// configuration.
///
/// `clone`/`clone3` are deliberately *not* here — see
/// [`render_clone_rules`], which denies only the `CLONE_NEWUSER` flag rather
/// than the whole syscall, exactly as `docs/SWARM_CONTAINMENT.md`'s B9 row
/// and Bundle construction section both specify ("`clone` **with**
/// `CLONE_NEWUSER`").
const SECCOMP_DENIED_SYSCALLS: &[&str] = &["unshare", "setns", "mount", "umount2", "pivot_root"];

/// `CLONE_NEWUSER` (`linux/sched.h`). The one `clone` flag this design must
/// refuse; every other use of `clone` — including the ordinary thread
/// creation any multithreaded prover performs — stays allowed.
const CLONE_NEWUSER: u64 = 0x1000_0000;

/// Checks whether this host can provide [`Boundary::SwarmContained`], against
/// the exact node containment will use — never a proxy for it. Deterministic,
/// side-effect-free: reads state, runs nothing. See
/// `docs/SWARM_CONTAINMENT.md`'s Capability contract section for what each
/// check means and why it is not merely "is `runc` on this machine."
///
/// Callers must call this fresh for every attempt. See
/// `docs/SWARM_CONTAINMENT.md`: cgroup delegation can be revoked, or `runc`
/// upgraded or removed, mid-campaign, and a cached `true` from an earlier
/// attempt must not be trusted for a later one.
pub fn detect_capabilities() -> ContainmentCapabilities {
    detect_capabilities_at(Path::new(DEFAULT_RUNC_PATH), &evaluator_cgroup_root())
}

#[cfg(not(target_os = "linux"))]
fn detect_capabilities_at(_runc_path: &Path, _cgroup_root: &Path) -> ContainmentCapabilities {
    ContainmentCapabilities::unavailable("swarm containment requires Linux")
}

/// A probe-cgroup label unique to this call, within this process. Combined
/// with the process id, this is unique across processes too (no two
/// processes on one host share a pid at the same instant), which matters
/// because CI runs multiple test binaries that each independently call
/// `detect_capabilities`. No Linux-specific syscalls, so it is not
/// `cfg`-gated to Linux even though its only real caller is; that keeps it
/// directly testable on every platform this crate builds for.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn unique_probe_label() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "capability-probe-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

#[cfg(target_os = "linux")]
fn detect_capabilities_at(runc_path: &Path, cgroup_root: &Path) -> ContainmentCapabilities {
    match runc_version_at(runc_path) {
        Ok(version) if version >= MIN_RUNC_VERSION => {}
        Ok(_) => {
            return ContainmentCapabilities::unavailable("runc version below the pinned minimum")
        }
        Err(_) => {
            return ContainmentCapabilities::unavailable(
                "runc binary absent or unparseable version",
            )
        }
    }
    match cgroup_v2_root() {
        Ok(root) if root == *cgroup_root => {}
        Ok(_) => {
            return ContainmentCapabilities::unavailable(
                "cgroup v2 mount does not match the expected root",
            )
        }
        Err(_) => return ContainmentCapabilities::unavailable("/sys/fs/cgroup is not cgroup v2"),
    }
    // Check the exact node containment will actually use, not the
    // evaluator's own cgroup: an attempt's cgroup is a pinned child of it,
    // never the node itself. See docs/SWARM_CONTAINMENT.md's Capability
    // contract section — checking the wrong node was findings #2 and #5 of
    // the adversarial design review this module implements.
    //
    // The probe label must be unique per call, not a fixed literal: this
    // function runs concurrently across threads (cargo test's default
    // parallelism) and is called more than once per attempt (once by a
    // caller checking capabilities directly, again inside run_candidate),
    // so a shared path lets one caller's cleanup remove the directory out
    // from under another caller's still-in-progress read, producing a
    // false "unavailable" that has nothing to do with the host's real
    // capability.
    let probe_path = attempt_cgroup_path(cgroup_root, &unique_probe_label());
    match create_and_check_probe_cgroup(&probe_path) {
        Ok(()) => {}
        Err(reason) => return ContainmentCapabilities::unavailable(reason),
    }
    let _ = fs::remove_dir(&probe_path);
    match kernel_version() {
        Ok(version) if version >= MIN_KERNEL_FOR_CGROUP_KILL => {
            ContainmentCapabilities::available()
        }
        _ => ContainmentCapabilities::unavailable("cgroup.kill unavailable: kernel below 5.14"),
    }
}

/// Runs `check`, and removes `path` before propagating any error it returns.
///
/// Centralizing cleanup here, rather than inline before each `return Err`
/// inside `check`, is the fix for a real leak: only two of
/// [`create_and_check_probe_cgroup`]'s five original return points removed
/// `path` on failure ("required controller not delegated" and "cgroup.kill
/// absent"); "cgroup.controllers unreadable" and "cgroup.procs not
/// writable" both run *after* `create_dir_all` has already made `path`
/// exist, yet used a bare `?` and left it behind on every call. That leak
/// was invisible while every caller reused one fixed probe path (the next
/// call's `create_dir_all` silently succeeded on an already-existing
/// directory), and became a real accumulating-directory leak once
/// `unique_probe_label` made each probe path distinct to fix a concurrency
/// race. Wrapping the whole check in one place means a future failure
/// branch added inside `check` cannot repeat the mistake by forgetting its
/// own cleanup call.
///
/// On success, `path` is deliberately left in place: the caller still needs
/// the created cgroup for its own follow-up checks and removes it once
/// those finish (see `detect_capabilities`).
///
/// Uses no Linux-only syscalls itself (only `create_dir_all`/`remove_dir`),
/// so — like [`settles_within`] — it is left untainted by `#[cfg(target_os =
/// "linux")]` and is exercised directly by a cross-platform unit test below;
/// only its sole caller is Linux-only, which is why non-Linux builds need
/// the `dead_code` allowance.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn cleanup_probe_on_failure<T>(
    path: &Path,
    check: impl FnOnce() -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    let result = check();
    if result.is_err() {
        let _ = fs::remove_dir(path);
    }
    result
}

#[cfg(target_os = "linux")]
fn create_and_check_probe_cgroup(path: &Path) -> Result<(), &'static str> {
    cleanup_probe_on_failure(path, || {
        fs::create_dir_all(path)
            .map_err(|_| "cgroup v2 not delegated: cannot create a child cgroup")?;
        let controllers = fs::read_to_string(path.join("cgroup.controllers"))
            .map_err(|_| "cgroup.controllers unreadable at the pinned attempt cgroup path")?;
        for required in ["pids", "memory", "cpu"] {
            if !controllers.split_whitespace().any(|c| c == required) {
                return Err(
                    "required controller (pids/memory/cpu) not delegated at the pinned path",
                );
            }
        }
        if !path.join("cgroup.kill").exists() {
            return Err("cgroup.kill absent at the pinned attempt cgroup path");
        }
        // Writability, not just presence: the earlier design draft checked
        // only this, which is why it is checked here too, but only in
        // addition to, never instead of, the controller-delegation check
        // above.
        fs::OpenOptions::new()
            .append(true)
            .open(path.join("cgroup.procs"))
            .map_err(|_| "cgroup.procs not writable at the pinned attempt cgroup path")?;
        Ok(())
    })
}

#[cfg(target_os = "linux")]
fn evaluator_cgroup_root() -> PathBuf {
    PathBuf::from("/sys/fs/cgroup")
}

#[cfg(not(target_os = "linux"))]
fn evaluator_cgroup_root() -> PathBuf {
    PathBuf::new()
}

#[cfg(target_os = "linux")]
fn cgroup_v2_root() -> io::Result<PathBuf> {
    // A cgroup v2 mount is identified by the presence of cgroup.controllers
    // at its root; cgroup v1 has no such file.
    let root = PathBuf::from("/sys/fs/cgroup");
    fs::metadata(root.join("cgroup.controllers"))?;
    Ok(root)
}

/// The cgroup path pinned for one attempt: a deterministic child of the
/// evaluator's own cgroup root, one path per attempt label. Capability
/// detection checks controllers at this exact path so the checked node and
/// the node containment actually uses cannot diverge.
fn attempt_cgroup_path(cgroup_root: &Path, attempt_label: &str) -> PathBuf {
    cgroup_root.join(CGROUP_PARENT_NAME).join(attempt_label)
}

/// The single cgroup directory every attempt's own cgroup is created under.
/// The CI job delegates controllers to exactly this node (see
/// `.github/workflows/policy-gate.yml`), so it is named once here rather than
/// spelled inline at each use.
const CGROUP_PARENT_NAME: &str = "provably-fast";

/// The value `config.json`'s `linux.cgroupsPath` must carry for one attempt:
/// a path *relative to the cgroup v2 hierarchy root*, not a filesystem path.
///
/// This distinction is the whole reason this function exists separately from
/// [`attempt_cgroup_path`]. The OCI runtime spec resolves `cgroupsPath`
/// against the cgroup mount point itself, so passing the filesystem path
/// (`/sys/fs/cgroup/provably-fast/<id>`) makes `runc` create the container's
/// cgroup at `/sys/fs/cgroup/sys/fs/cgroup/provably-fast/<id>` — while
/// [`tear_down_and_verify_empty`] freezes, kills, and verifies the *other*
/// path. Teardown would then find an empty directory and report success
/// having never touched the cgroup the candidate was actually in: a silent
/// containment failure that reports as clean.
fn attempt_cgroups_path_for_config(attempt_label: &str) -> String {
    format!("/{CGROUP_PARENT_NAME}/{attempt_label}")
}

#[cfg(target_os = "linux")]
fn runc_version_at(path: &Path) -> io::Result<(u32, u32, u32)> {
    let output = Command::new(path).arg("--version").output()?;
    if !output.status.success() {
        return Err(io::Error::other("runc --version failed"));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_runc_version(&text).ok_or_else(|| io::Error::other("unparseable runc version"))
}

/// The leading run of ASCII digits in `component`, as a number.
///
/// This is what lets a distribution-packaged version parse. Debian and
/// Ubuntu append packaging metadata to the upstream version, so Ubuntu
/// 24.04's runc self-reports `1.3.4-0ubuntu1~24.04.1`; splitting that on `.`
/// yields `["1", "3", "4-0ubuntu1~24", "04", "1"]`, and a plain
/// `"4-0ubuntu1~24".parse::<u32>()` fails. The whole capability check then
/// reported "runc binary absent or unparseable version" for a perfectly
/// good, in-range runc — refusing `SwarmContained` on any host using its
/// distro's own package, which is most hosts that are not a GitHub-hosted
/// runner (GitHub's image ships a suffix-free build, which is the only
/// reason CI never hit this).
///
/// Returning `None` when there is no leading digit at all keeps the
/// strictness the caller documents: `1.x.y` still parses, `abc` still does
/// not, and a component that merely carries a suffix is read as the upstream
/// number it is a packaging of.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn numeric_prefix(component: &str) -> Option<u32> {
    let digits: String = component.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_runc_version(text: &str) -> Option<(u32, u32, u32)> {
    // Expected form: "runc version 1.1.12\n...", tolerating a distribution
    // or pre-release suffix on any component (see `numeric_prefix`).
    // Deliberately strict about *shape*: a component with no leading digit
    // is unparseable, never a best-effort guess that could be wrong in the
    // permissive direction.
    //
    // One consequence is stated rather than left implicit: an upstream
    // pre-release such as `1.2.0-rc.1` reads as `(1, 2, 0)`. That is
    // acceptable here only because this value is used for a single
    // `>= MIN_RUNC_VERSION` comparison against a released floor, and the
    // features this floor exists to require (notably cgroup v2
    // `cgroup.kill` handling) land on a minor line rather than in a
    // specific patch, so an rc of an at-or-above-floor version still has
    // them. It is not a general-purpose semver comparison and must not be
    // reused as one.
    let line = text.lines().next()?;
    let version = line.strip_prefix("runc version ")?.trim();
    let mut parts = version.split('.');
    let major = numeric_prefix(parts.next()?)?;
    let minor = numeric_prefix(parts.next()?)?;
    let patch = parts.next().map_or(Some(0), numeric_prefix)?;
    Some((major, minor, patch))
}

#[cfg(target_os = "linux")]
fn kernel_version() -> io::Result<(u32, u32)> {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")?;
    parse_kernel_version(&release).ok_or_else(|| io::Error::other("unparseable kernel version"))
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split('.');
    let major = parts.next()?.parse().ok()?;
    let minor_text = parts.next()?;
    let minor_digits: String = minor_text
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let minor = minor_digits.parse().ok()?;
    Some((major, minor))
}

/// Errors specific to building or running a contained attempt. These are
/// evaluator-side integrity failures per `docs/SWARM_CONTAINMENT.md`'s
/// Fail-closed matrix: none of them is a candidate rejection.
#[derive(Debug)]
pub enum ContainmentError {
    Unsupported(&'static str),
    Io(io::Error),
    /// `runc run` itself could not be started or exited abnormally for a
    /// reason unrelated to the candidate's own exit status.
    RuncFailed(String),
    /// Cleanup (`cgroup.freeze` + `cgroup.kill` + `runc delete`) did not
    /// return within its own timeout.
    CleanupTimedOut,
    /// A process survived confirmed teardown, or the cgroup directory itself
    /// was not removed.
    DescendantSurvivedTeardown,
}

impl fmt::Display for ContainmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(reason) => write!(f, "swarm containment unsupported: {reason}"),
            Self::Io(e) => write!(f, "containment I/O error: {e}"),
            Self::RuncFailed(detail) => write!(f, "runc failed: {detail}"),
            Self::CleanupTimedOut => f.write_str("containment_cleanup_did_not_return"),
            Self::DescendantSurvivedTeardown => {
                f.write_str("descendant_survived_containment_teardown")
            }
        }
    }
}
impl std::error::Error for ContainmentError {}
impl From<io::Error> for ContainmentError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// One evaluator-generated OCI bundle: every field an evaluator-owned value,
/// never candidate input. Construction matches `docs/SWARM_CONTAINMENT.md`'s
/// Bundle construction section bullet for bullet; a field documented there
/// and absent here (or vice versa) is a bug in one of the two.
pub struct OciBundle {
    pub container_id: String,
    pub bundle_dir: PathBuf,
    /// The attempt's cgroup as a path *relative to the cgroup v2 hierarchy
    /// root* — what `linux.cgroupsPath` requires. Deliberately not the
    /// filesystem path teardown uses; see
    /// [`attempt_cgroups_path_for_config`] for why conflating the two is a
    /// silent containment failure rather than a cosmetic mismatch.
    pub cgroups_path: String,
    /// Path to the staged executable, and its arguments, exactly as
    /// `run_candidate` already computes for the checked-in-worker boundary.
    pub executable_path: PathBuf,
    pub args: Vec<String>,
    pub readonly_mounts: Vec<(PathBuf, PathBuf)>,
    /// Evaluator-created regular files mounted writable at exact destinations.
    /// No writable directory is exposed to the candidate.
    pub writable_file_mounts: Vec<(PathBuf, PathBuf)>,
    pub memory_bytes: u64,
    pub pids_max: u64,
    pub file_bytes: u64,
    /// Aggregate CPU seconds allowed to the container process tree. The
    /// evaluator enforces this from cgroup `cpu.stat`; OCI `RLIMIT_CPU` is
    /// only per-process defense in depth. Constraining the host-side `runc`
    /// process would bound the wrong principal.
    pub cpu_seconds: u64,
}

impl OciBundle {
    /// Renders this bundle's `config.json`.
    ///
    /// Hand-written, not `serde_json`: `docs/DEPENDENCY_AUDIT.md` already
    /// rejected `serde_json` once for this repository's own trust-boundary
    /// code (its unsafe float-formatting surface), and this file, unlike
    /// that one, is write-only — this evaluator never parses a `config.json`
    /// back, so there is no floating-point or attacker-controlled-shape
    /// concern to weigh against adding the dependency, but the same
    /// "small, auditable, purpose-built codec over a generic library"
    /// judgment still applies, and every field below is either an integer,
    /// a boolean, or a string this evaluator already validated.
    pub fn render_config_json(&self) -> String {
        let mut out = String::new();
        out.push('{');
        out.push_str(r#""ociVersion":"1.0.2","#);
        out.push_str(r#""process":{"#);
        out.push_str(&format!(
            r#""args":{},"#,
            json_array_of_strings(
                &std::iter::once(self.executable_path.display().to_string())
                    .chain(self.args.iter().cloned())
                    .collect::<Vec<_>>()
            )
        ));
        out.push_str(&format!(
            r#""user":{{"uid":{CONTAINER_UID},"gid":{CONTAINER_UID}}},"#,
        ));
        out.push_str(r#""cwd":"/","#);
        out.push_str(r#""noNewPrivileges":true,"#);
        out.push_str(r#""capabilities":{"#);
        for (i, set) in [
            "bounding",
            "effective",
            "inheritable",
            "permitted",
            "ambient",
        ]
        .iter()
        .enumerate()
        {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(r#""{set}":[]"#));
        }
        out.push_str("},");
        out.push_str(&format!(
            r#""rlimits":[{{"type":"RLIMIT_NOFILE","hard":64,"soft":64}},{{"type":"RLIMIT_FSIZE","hard":{},"soft":{}}},{{"type":"RLIMIT_CPU","hard":{},"soft":{}}}]"#,
            self.file_bytes, self.file_bytes, self.cpu_seconds, self.cpu_seconds
        ));
        out.push('}'); // process
        out.push(',');

        out.push_str(r#""root":{"path":"rootfs","readonly":true},"#);
        out.push_str(r#""hostname":"pvfast-attempt","#);
        out.push_str(&format!(r#""mounts":{},"#, self.render_mounts()));

        out.push_str(r#""linux":{"#);
        out.push_str(&format!(
            r#""cgroupsPath":"{}","#,
            json_escape(&self.cgroups_path)
        ));
        out.push_str(&format!(
            r#""namespaces":{},"#,
            json_array_of_objects(&["pid", "mount", "network", "uts", "ipc", "user", "cgroup",])
        ));
        // Two single-id entries, never a range and never an identity map.
        //
        // Container uid 0 must be mapped or `runc` refuses the container
        // outright ("user namespaces enabled, but no mapping found for uid
        // 0"): its own `init` runs as container root inside this namespace to
        // build the rootfs, apply the mounts, and `pivot_root` before the
        // candidate is exec'd. Mapping it is therefore not optional, and the
        // security question is only *what host id it maps to*.
        //
        // It maps to HOST_SUBORDINATE_ID — unprivileged, and specifically not
        // host 0. That is what the design's "never map container root to host
        // root" requirement actually asks for; an identity-style range
        // (container 0..N -> host 0..N) is what would violate it. The
        // candidate's own uid is a second, separate single-id entry, so
        // exactly two host ids are reachable through this namespace rather
        // than the 65536 a conventional subordinate range would expose.
        out.push_str(&format!(
            r#""uidMappings":[{{"containerID":0,"hostID":{HOST_SUBORDINATE_ID},"size":1}},{{"containerID":{CONTAINER_UID},"hostID":{HOST_WORKLOAD_ID},"size":1}}],"#,
        ));
        out.push_str(&format!(
            r#""gidMappings":[{{"containerID":0,"hostID":{HOST_SUBORDINATE_ID},"size":1}},{{"containerID":{CONTAINER_UID},"hostID":{HOST_WORKLOAD_ID},"size":1}}],"#,
        ));
        out.push_str(&format!(
            r#""resources":{{"pids":{{"limit":{}}},"memory":{{"limit":{},"swap":0}},"cpu":{{}}}},"#,
            self.pids_max, self.memory_bytes
        ));
        out.push_str(&render_seccomp());
        out.push(',');
        out.push_str(&render_masked_and_readonly_paths());
        out.push_str(r#","rootfsPropagation":"rprivate""#);
        out.push('}'); // linux
        out.push('}');
        out
    }

    fn render_mounts(&self) -> String {
        let mut parts = Vec::new();
        // Fresh /proc, scoped by this container's own new PID and mount
        // namespaces — never a bind mount of the host's, which would show
        // host-wide pids regardless of the PID namespace.
        parts.push(r#"{"destination":"/proc","type":"proc","source":"proc"}"#.to_owned());
        for (host_src, dest) in &self.readonly_mounts {
            parts.push(format!(
                r#"{{"destination":"{}","type":"bind","source":"{}","options":["bind","ro","rprivate"]}}"#,
                json_escape(&dest.display().to_string()),
                json_escape(&host_src.display().to_string()),
            ));
        }
        for (host_src, dest) in &self.writable_file_mounts {
            parts.push(format!(
                r#"{{"destination":"{}","type":"bind","source":"{}","options":["bind","rw","rprivate"]}}"#,
                json_escape(&dest.display().to_string()),
                json_escape(&host_src.display().to_string()),
            ));
        }
        // A small, explicitly-sized tmpfs for /tmp, counted against the same
        // bound as candidate output, rather than the runtime's usual
        // unbounded writable default. /dev/shm is omitted entirely: nothing
        // this design runs needs shared memory segments.
        // `mode=1777` is required, not conventional: a tmpfs mounted without
        // an explicit mode is owned by the mounting process's uid (root, as
        // the CI job runs), and the container's own deliberately non-owning
        // uid (CONTAINER_UID, mapped to HOST_SUBORDINATE_ID) could not
        // create anything in it. The sticky bit matches /tmp's standard
        // semantics. This tmpfs is still nosuid/nodev/noexec and still
        // explicitly size-bounded, so the only thing widened is who may
        // write to a scratch area the design already intends to be writable.
        parts.push(format!(
            r#"{{"destination":"/tmp","type":"tmpfs","source":"tmpfs","options":["nosuid","nodev","noexec","mode=1777","size={}","nr_inodes={TMPFS_MAX_INODES}"]}}"#,
            self.file_bytes.min(8 * 1024 * 1024),
        ));
        format!("[{}]", parts.join(","))
    }
}

/// Denies `CLONE_NEWUSER` without denying `clone` itself.
///
/// Denying the whole syscall was the original implementation and was wrong in
/// a way no test caught: `clone`/`clone3` are how every thread is created, so
/// a blanket denial means a contained process cannot fork *or* start a
/// thread. The real prover this evaluator exists to measure is multithreaded,
/// so under that rule no genuine candidate could ever have run — and
/// `docs/SWARM_CONTAINMENT.md` never asked for it, specifying "`clone` with
/// `CLONE_NEWUSER`" in both its B9 row and its Bundle construction section.
///
/// Two rules, because `clone`'s flags argument is filterable and `clone3`'s
/// is not: `clone3` takes a pointer to a `clone_args` struct, which seccomp
/// cannot dereference, so its flags are unreachable to any filter. Forcing
/// `clone3` to `ENOSYS` — rather than `EPERM` — is what makes that safe:
/// glibc and musl both treat `ENOSYS` from `clone3` as "this kernel is too
/// old" and fall back to `clone`, whose flags this filter *can* inspect. The
/// same technique Docker's own default profile uses, and for the same
/// reason. `SCMP_CMP_MASKED_EQ` matches when `(arg & CLONE_NEWUSER) ==
/// CLONE_NEWUSER`, i.e. only when that specific bit is set, leaving every
/// other flag combination allowed.
fn render_clone_rules() -> String {
    format!(
        r#"{{"names":["clone"],"action":"SCMP_ACT_ERRNO","args":[{{"index":0,"value":{CLONE_NEWUSER},"valueTwo":{CLONE_NEWUSER},"op":"SCMP_CMP_MASKED_EQ"}}]}},{{"names":["clone3"],"action":"SCMP_ACT_ERRNO","errnoRet":38}}"#
    )
}

fn render_seccomp() -> String {
    let mut syscalls: Vec<String> = SECCOMP_DENIED_SYSCALLS
        .iter()
        .map(|name| format!(r#"{{"names":["{name}"],"action":"SCMP_ACT_ERRNO"}}"#))
        .collect();
    syscalls.push(render_clone_rules());
    format!(
        r#""seccomp":{{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{}]}}"#,
        syscalls.join(",")
    )
}

fn render_masked_and_readonly_paths() -> String {
    let masked = json_array_of_strings(&[
        "/proc/kcore".into(),
        "/proc/kallsyms".into(),
        "/proc/keys".into(),
        "/proc/latency_stats".into(),
        "/proc/timer_list".into(),
        "/proc/sched_debug".into(),
        "/sys/firmware".into(),
    ]);
    let readonly = json_array_of_strings(&[
        "/proc/asound".into(),
        "/proc/acpi".into(),
        "/proc/bus".into(),
        "/proc/fs".into(),
        "/proc/irq".into(),
        "/proc/scsi".into(),
    ]);
    format!(r#""maskedPaths":{masked},"readonlyPaths":{readonly}"#)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

fn json_array_of_strings(values: &[String]) -> String {
    let parts: Vec<String> = values
        .iter()
        .map(|v| format!(r#""{}""#, json_escape(v)))
        .collect();
    format!("[{}]", parts.join(","))
}

fn json_array_of_objects(names: &[&str]) -> String {
    let parts: Vec<String> = names
        .iter()
        .map(|n| format!(r#"{{"type":"{n}"}}"#))
        .collect();
    format!("[{}]", parts.join(","))
}

#[cfg(target_os = "linux")]
/// Bounded wait for a spawned cleanup subprocess (`runc kill`/`delete`),
/// distinct from the attempt's own timeout: `docs/SWARM_CONTAINMENT.md`
/// requires cleanup itself never be allowed to hang the evaluator's
/// "unconditional cleanup on every outcome" guarantee.
#[cfg(target_os = "linux")]
const CLEANUP_SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(target_os = "linux")]
fn run_runc_with_timeout(
    runc_path: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<(), ContainmentError> {
    let mut child = Command::new(runc_path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            if status.success() {
                return Ok(());
            }
            let mut stderr = String::new();
            if let Some(mut handle) = child.stderr.take() {
                use std::io::Read;
                let _ = handle.read_to_string(&mut stderr);
            }
            return Err(ContainmentError::RuncFailed(format!(
                "{:?} exited {:?}: {}",
                args, status, stderr
            )));
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ContainmentError::CleanupTimedOut);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Total settle-window attempts `tear_down_and_verify_empty` will make
/// before giving up and reporting `DescendantSurvivedTeardown`, bounding the
/// window's worst case to 20 * 50ms = 1s: cleanup must never hang the
/// evaluator regardless of how a stubborn or flapping survivor behaves,
/// matching `CLEANUP_SUBPROCESS_TIMEOUT`'s own guarantee for the `runc`
/// subprocess above.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
const SETTLE_WINDOW_MAX_ATTEMPTS: u32 = 20;

/// Whether a sequence of "is it empty" reads reaches 3 *consecutive* empty
/// reports within `max_attempts` attempts. A single stale or transiently
/// non-empty read must reset the streak rather than being treated as noise
/// to average out — that is what distinguishes "settled" from "was empty
/// once, coincidentally." Isolated from real file I/O and sleeping so it can
/// be tested deterministically on every platform, including one with no
/// cgroupfs at all; the Linux-only caller supplies real reads.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn settles_within(mut is_empty: impl FnMut() -> bool, max_attempts: u32) -> bool {
    let mut consecutive_empty = 0;
    for _ in 0..max_attempts {
        if is_empty() {
            consecutive_empty += 1;
            if consecutive_empty >= 3 {
                return true;
            }
        } else {
            consecutive_empty = 0;
        }
    }
    false
}

/// Tears down one attempt's containment unconditionally: freeze, kill,
/// delete, then verify. See `docs/SWARM_CONTAINMENT.md`'s Lifecycle steps
/// 3-5 for why each step is ordered exactly this way.
///
/// Called on every outcome; the caller is responsible for calling this
/// exactly once regardless of how the attempt ended, mirroring
/// `GroupGuard`'s destructor-based discipline for the checked-in-worker
/// boundary.
#[cfg(not(target_os = "linux"))]
pub fn tear_down_and_verify_empty(
    _runc_path: &Path,
    _container_id: &str,
    _cgroup_path: &Path,
) -> Result<(), ContainmentError> {
    Err(ContainmentError::Unsupported(
        "swarm containment requires Linux",
    ))
}

#[cfg(target_os = "linux")]
pub fn tear_down_and_verify_empty(
    runc_path: &Path,
    container_id: &str,
    cgroup_path: &Path,
) -> Result<(), ContainmentError> {
    // Freeze before any kill signal: a frozen cgroup cannot make forward
    // progress to fork a survivor, closing the enumerate-then-signal fork
    // race structurally rather than narrowing it.
    let freeze_path = cgroup_path.join("cgroup.freeze");
    fs::write(&freeze_path, b"1")?;
    let kill_path = cgroup_path.join("cgroup.kill");
    fs::write(&kill_path, b"1")?;

    run_runc_with_timeout(
        runc_path,
        &["delete", "--force", container_id],
        CLEANUP_SUBPROCESS_TIMEOUT,
    )?;

    // The only fully authoritative signal: the cgroup directory itself is
    // gone. A read of cgroup.procs after delete reporting empty is not
    // proof by itself — the directory could still exist in a transitional
    // state — so require the directory to be actually removed, and require
    // a short settle window of consecutive empty reads if it is not yet.
    if !cgroup_path.exists() {
        return Ok(());
    }
    let procs_path = cgroup_path.join("cgroup.procs");
    let settled = settles_within(
        || {
            let empty = fs::read_to_string(&procs_path)
                .map(|contents| contents.trim().is_empty())
                .unwrap_or(false);
            std::thread::sleep(Duration::from_millis(50));
            empty
        },
        SETTLE_WINDOW_MAX_ATTEMPTS,
    );
    if settled {
        let _ = fs::remove_dir(cgroup_path);
        if !cgroup_path.exists() {
            return Ok(());
        }
    }
    Err(ContainmentError::DescendantSurvivedTeardown)
}

/// Recursively assigns `path` and everything under it to `id` as both owner
/// and group.
///
/// Hand-rolled rather than `std::os::unix::fs::chown` in a loop plus a
/// directory walker from a new dependency: the tree here is one freshly
/// created bundle of a few entries, and it contains no symlinks (every entry
/// is a directory or an empty file this module just wrote), so a plain
/// recursive descent is both sufficient and easy to audit. `symlink_metadata`
/// is still used rather than `metadata` so that a future change introducing a
/// symlink cannot silently turn this into a traversal that follows it out of
/// the bundle.
#[cfg(target_os = "linux")]
fn chown_tree(path: &Path, id: u32) -> io::Result<()> {
    std::os::unix::fs::chown(path, Some(id), Some(id))?;
    if fs::symlink_metadata(path)?.is_dir() {
        for entry in fs::read_dir(path)? {
            chown_tree(&entry?.path(), id)?;
        }
    }
    Ok(())
}

/// Creates `dest`'s mount point inside `rootfs`, matching `host_src`'s file
/// type. runc's bind mounts require the destination to already exist and be
/// the same kind (file or directory) as the source; a missing or
/// wrong-kind destination fails the mount at container start, before the
/// candidate ever runs.
fn create_mount_point(rootfs: &Path, host_src: &Path, dest: &Path) -> io::Result<()> {
    let relative = dest.strip_prefix("/").unwrap_or(dest);
    let target = rootfs.join(relative);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::metadata(host_src)?.is_dir() {
        fs::create_dir_all(&target)
    } else {
        fs::File::create(&target).map(|_| ())
    }
}

/// One prepared, ready-to-run swarm-contained attempt: an evaluator-owned
/// bundle written to disk, plus everything needed to spawn it and tear it
/// down. Compiles and is constructible on every platform this crate
/// supports; its behavior on any platform is gated by exactly one source of
/// truth, [`detect_capabilities`] — `prepare` refuses to construct one at all
/// when capabilities say unavailable, and every method below is a thin,
/// symmetric wrapper over the free functions above, kept as methods only so
/// `run_candidate` has one small type to hold rather than a scatter of paths.
pub struct SwarmAttempt {
    runc_path: PathBuf,
    container_id: String,
    bundle_dir: PathBuf,
    cgroup_path: PathBuf,
}

fn parse_cpu_usage_micros(cpu_stat: &str) -> io::Result<u64> {
    let mut usage = None;
    for line in cpu_stat.lines() {
        let mut fields = line.split_whitespace();
        let Some(key) = fields.next() else {
            continue;
        };
        if key != "usage_usec" {
            continue;
        }
        let value = fields.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "cpu.stat usage_usec has no value",
            )
        })?;
        if fields.next().is_some() || usage.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cpu.stat has ambiguous usage_usec",
            ));
        }
        usage = Some(value.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid cpu.stat usage_usec")
        })?);
    }
    usage.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "cpu.stat has no usage_usec"))
}

/// What `run_candidate` already knows about an attempt and needs to hand to
/// containment: never candidate-controlled, exactly the values
/// `docs/SWARM_CONTAINMENT.md`'s Bundle construction section names.
pub struct SwarmAttemptSpec<'a> {
    pub container_id: String,
    pub bundle_dir: PathBuf,
    pub executable_path: &'a Path,
    pub args: Vec<String>,
    pub readonly_mounts: Vec<(PathBuf, PathBuf)>,
    pub writable_file_mounts: Vec<(PathBuf, PathBuf)>,
    pub memory_bytes: u64,
    pub pids_max: u64,
    pub file_bytes: u64,
    pub cpu_seconds: u64,
}

impl SwarmAttempt {
    /// Writes the OCI bundle for `spec` to disk and returns a handle able to
    /// spawn and tear it down. Fails closed with
    /// [`ContainmentError::Unsupported`] — the exact reason
    /// [`detect_capabilities`] gave — rather than attempting anything if this
    /// host cannot actually provide `SwarmContained`. A caller must have
    /// already checked capabilities before calling this; this is the second,
    /// structural check, not a substitute for the first.
    pub fn prepare(
        capabilities: &ContainmentCapabilities,
        spec: SwarmAttemptSpec<'_>,
    ) -> Result<Self, ContainmentError> {
        if !capabilities.swarm_contained_available {
            return Err(ContainmentError::Unsupported(
                capabilities
                    .unavailable_reason
                    .unwrap_or("swarm containment unavailable"),
            ));
        }
        // Two representations of the same cgroup, deliberately: the
        // filesystem path this evaluator freezes/kills/verifies directly,
        // and the hierarchy-relative path the OCI spec requires in
        // config.json. See `attempt_cgroups_path_for_config`.
        let cgroup_path = attempt_cgroup_path(&evaluator_cgroup_root(), &spec.container_id);
        let bundle = OciBundle {
            container_id: spec.container_id.clone(),
            bundle_dir: spec.bundle_dir.clone(),
            cgroups_path: attempt_cgroups_path_for_config(&spec.container_id),
            executable_path: spec.executable_path.to_path_buf(),
            args: spec.args,
            readonly_mounts: spec.readonly_mounts,
            writable_file_mounts: spec.writable_file_mounts,
            memory_bytes: spec.memory_bytes,
            pids_max: spec.pids_max,
            file_bytes: spec.file_bytes,
            cpu_seconds: spec.cpu_seconds,
        };
        let rootfs = spec.bundle_dir.join("rootfs");
        fs::create_dir_all(&rootfs)?;
        // runc's bind mounts require the destination to already exist inside
        // the rootfs and match the source's file type: a file source bound
        // onto a missing or directory destination fails the mount before the
        // candidate ever runs. Every destination this bundle's mounts use is
        // created explicitly here, matching each source's own type, rather
        // than relying on the runtime to infer or fail closed on it.
        fs::create_dir_all(rootfs.join("proc"))?;
        fs::create_dir_all(rootfs.join("tmp"))?;
        // `/dev` is not one of this design's own mounts, but the runtime
        // populates it regardless: runc places the standard device nodes
        // (`/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/tty`, ...) during
        // container init, and under a user namespace it bind-mounts them from
        // the host rather than calling `mknod`, which is not permitted there.
        // Both need `<rootfs>/dev` to already exist. Creating it here, rather
        // than leaving runc to `mkdir` it, is what the chown below then makes
        // usable — see that comment.
        fs::create_dir_all(rootfs.join("dev"))?;
        for (host_src, dest) in &bundle.readonly_mounts {
            create_mount_point(&rootfs, host_src, dest)?;
        }
        for (host_src, dest) in &bundle.writable_file_mounts {
            let metadata = fs::symlink_metadata(host_src)?;
            if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
                return Err(ContainmentError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "writable mount source must be a regular non-symlink file",
                )));
            }
            create_mount_point(&rootfs, host_src, dest)?;
        }
        fs::write(
            spec.bundle_dir.join("config.json"),
            bundle.render_config_json(),
        )?;
        // Hand the rootfs to the uid runc's init actually runs as.
        //
        // Container init runs as container uid 0, which this bundle maps to
        // HOST_SUBORDINATE_ID — deliberately not host root. Everything above
        // was created by *this* process's uid, so from init's point of view
        // the rootfs belongs to someone else, and its first setup step fails:
        // `error creating device nodes: mkdirat <rootfs>/dev: permission
        // denied`. Output-file ownership is handled separately by the caller:
        // mount-point construction here must not widen the rootfs directory.
        //
        // This does not weaken `root.readonly`: runc applies the read-only
        // remount after init finishes its setup, so the candidate still sees
        // an immutable rootfs. Nor does it widen host exposure — the tree is
        // a fresh, evaluator-owned bundle directory, handed to an
        // unprivileged subordinate id, not to host root.
        // Linux-only: the id mapping this hands ownership to is a user
        // namespace, which exists nowhere else. Gating it keeps the rest of
        // `prepare` — the rootfs layout and config rendering — exercisable by
        // a cross-platform unit test, while the real ownership handoff is
        // covered by the Linux dynamic containment tests that actually run
        // runc. A failure here propagates rather than being ignored: an
        // attempt whose rootfs init cannot write is not sound evidence.
        // The whole bundle directory, not just the rootfs inside it:
        // `fresh_output_dir` creates it mode 0o700 owned by this process, so
        // a container-root that is a *different* uid cannot even traverse
        // into it, and rootfs preparation fails one step earlier with
        // `remount-private dst=<rootfs>: permission denied`.
        #[cfg(target_os = "linux")]
        chown_tree(&spec.bundle_dir, HOST_SUBORDINATE_ID)?;
        Ok(Self {
            runc_path: PathBuf::from(DEFAULT_RUNC_PATH),
            container_id: spec.container_id,
            bundle_dir: spec.bundle_dir,
            cgroup_path,
        })
    }

    /// The command to spawn: `runc run --keep`, in the foreground, kept resident so
    /// this evaluator remains its real kernel-level parent — see
    /// `docs/SWARM_CONTAINMENT.md`'s Lifecycle section for why that is a
    /// correctness requirement, not a style choice.
    pub fn command(&self) -> Command {
        let mut cmd = Command::new(&self.runc_path);
        // `--keep` is load-bearing, not diagnostic convenience. Without it,
        // runc deletes the container and cgroup as soon as a fast worker
        // exits, before the evaluator can take its final aggregate CPU sample
        // or run checked teardown. Keeping state leaves foreground execution
        // unchanged while making the evaluator the sole owner of
        // freeze/kill/delete and the final accounting boundary.
        cmd.args(["run", "--keep", "--bundle"])
            .arg(&self.bundle_dir)
            .arg(&self.container_id);
        cmd
    }

    /// Returns aggregate CPU time charged to the candidate's cgroup. Before
    /// `runc` creates the cgroup the file may not exist; every other read or
    /// parse failure is an infrastructure error and must fail the attempt.
    pub fn aggregate_cpu_usage_micros(&self) -> io::Result<Option<u64>> {
        match fs::read_to_string(self.cgroup_path.join("cpu.stat")) {
            Ok(contents) => parse_cpu_usage_micros(&contents).map(Some),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Freezes, kills, deletes, and verifies this attempt's cgroup is
    /// actually gone. See [`tear_down_and_verify_empty`] for the exact
    /// sequence and why each step is ordered as it is.
    pub fn tear_down_and_verify(&self) -> Result<(), ContainmentError> {
        tear_down_and_verify_empty(&self.runc_path, &self.container_id, &self.cgroup_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempt_cgroup_path_is_deterministic_and_a_child_of_the_root() {
        let root = PathBuf::from("/sys/fs/cgroup");
        let a = attempt_cgroup_path(&root, "attempt-1");
        let b = attempt_cgroup_path(&root, "attempt-1");
        let c = attempt_cgroup_path(&root, "attempt-2");
        assert_eq!(a, b, "the same label must always produce the same path");
        assert_ne!(a, c, "different labels must produce different paths");
        assert!(
            a.starts_with(&root),
            "the attempt cgroup must be a child of the root"
        );
        assert_ne!(a, root, "the attempt cgroup must never be the root itself");
    }

    #[test]
    fn attempt_command_keeps_runtime_state_for_final_accounting_and_teardown() {
        let attempt = SwarmAttempt {
            runc_path: PathBuf::from("/usr/bin/runc"),
            container_id: "attempt-1".into(),
            bundle_dir: PathBuf::from("/bundle"),
            cgroup_path: PathBuf::from("/sys/fs/cgroup/provably-fast/attempt-1"),
        };
        let command = attempt.command();
        let args = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            args,
            ["run", "--keep", "--bundle", "/bundle", "attempt-1"],
            "removing --keep would let runc erase final CPU evidence before the evaluator reads it"
        );
    }

    #[test]
    fn cpu_stat_parser_uses_the_aggregate_usage_field() {
        let stat = "usage_usec 123456\nuser_usec 120000\nsystem_usec 3456\n";
        assert_eq!(parse_cpu_usage_micros(stat).unwrap(), 123_456);
    }

    #[test]
    fn cpu_stat_parser_fails_closed_when_usage_is_missing_or_malformed() {
        assert!(parse_cpu_usage_micros("user_usec 1\n").is_err());
        assert!(parse_cpu_usage_micros("usage_usec nope\n").is_err());
        assert!(parse_cpu_usage_micros("usage_usec 1 trailing\n").is_err());
        assert!(parse_cpu_usage_micros("usage_usec 1\nusage_usec 2\n").is_err());
    }

    #[test]
    fn version_floors_match_the_documented_minimums() {
        // Regression guard against an accidental edit silently loosening a
        // safety-relevant floor: docs/SWARM_CONTAINMENT.md pins these exact
        // values (runc >= 1.1.0, kernel >= 5.14 for cgroup.kill).
        assert_eq!(MIN_RUNC_VERSION, (1, 1, 0));
        assert_eq!(MIN_KERNEL_FOR_CGROUP_KILL, (5, 14));
        assert!(parse_runc_version("runc version 1.1.0\n").unwrap() >= MIN_RUNC_VERSION);
        assert!(parse_runc_version("runc version 1.0.9\n").unwrap() < MIN_RUNC_VERSION);
        assert!(parse_kernel_version("5.14.0\n").unwrap() >= MIN_KERNEL_FOR_CGROUP_KILL);
        assert!(parse_kernel_version("5.13.19\n").unwrap() < MIN_KERNEL_FOR_CGROUP_KILL);
    }

    #[test]
    fn unique_probe_label_never_repeats_within_a_process() {
        // Regression test for a real race: detect_capabilities used to probe
        // a fixed "capability-probe" path, so cargo test's default thread
        // parallelism (each of swarm_containment.rs's tests calls
        // detect_capabilities at least twice - once directly, once inside
        // run_candidate) let one caller's cleanup remove the directory out
        // from under another caller's still-in-progress read, reporting a
        // false "unavailable" unrelated to the host's real capability. A
        // shared counter across many calls, even without real threads, is
        // enough to prove the label itself cannot repeat; the process id
        // prefix is what additionally distinguishes this from any other
        // process's own counter.
        let labels: std::collections::HashSet<String> =
            (0..1000).map(|_| unique_probe_label()).collect();
        assert_eq!(
            labels.len(),
            1000,
            "1000 calls must produce 1000 distinct labels"
        );
        for label in &labels {
            assert!(
                label.starts_with(&format!("capability-probe-{}-", std::process::id())),
                "label {label:?} must be prefixed with this process's own id"
            );
        }
    }

    #[test]
    fn capabilities_available_and_unavailable_have_the_expected_shape() {
        let available = ContainmentCapabilities::available();
        assert!(available.swarm_contained_available);
        assert_eq!(available.unavailable_reason, None);
        let unavailable = ContainmentCapabilities::unavailable("test reason");
        assert!(!unavailable.swarm_contained_available);
        assert_eq!(unavailable.unavailable_reason, Some("test reason"));
    }

    #[test]
    fn detect_capabilities_is_unsupported_on_this_platform_or_reports_a_real_reason() {
        // The single most important property this module has: on a host
        // where SwarmContained cannot be established, this must say so
        // plainly, with no side effect, and no caller anywhere in this crate
        // may treat an Unsupported result as license to fall back silently.
        let caps = detect_capabilities();
        #[cfg(not(target_os = "linux"))]
        {
            assert!(!caps.swarm_contained_available);
            assert_eq!(
                caps.unavailable_reason,
                Some("swarm containment requires Linux")
            );
        }
        #[cfg(target_os = "linux")]
        {
            // On real Linux CI, availability depends on real host state
            // (runc installed, cgroup v2 delegated, kernel >= 5.14). Either
            // outcome is acceptable here; what is not acceptable is a panic
            // or an inconsistent (available=true, reason=Some(_)) pairing.
            assert_eq!(
                caps.swarm_contained_available,
                caps.unavailable_reason.is_none()
            );
        }
    }

    #[test]
    fn parses_well_formed_runc_and_kernel_versions() {
        assert_eq!(
            parse_runc_version("runc version 1.1.12\ncommit: abc"),
            Some((1, 1, 12))
        );
        assert_eq!(parse_runc_version("runc version 1.1\n"), Some((1, 1, 0)));
        assert_eq!(parse_runc_version("not runc at all"), None);
        assert_eq!(parse_kernel_version("6.8.0-50-generic\n"), Some((6, 8)));
        assert_eq!(parse_kernel_version("garbage"), None);
    }

    #[test]
    fn settles_within_requires_three_consecutive_empty_reads() {
        // Regression test for a real bug this module shipped with:
        // tear_down_and_verify_empty's original settle loop ran a fixed
        // three iterations whose outcome it never used, then decided
        // everything from one single read afterward - "consecutive" was
        // documented but never actually implemented. This drives the
        // extracted counting logic directly, with no real file I/O or
        // sleeping, so it means something on every platform.
        assert!(
            !settles_within(|| false, 10),
            "a survivor that never reports empty must never settle"
        );
        let mut reads = [true, true, true].into_iter();
        assert!(
            settles_within(move || reads.next().unwrap(), 10),
            "three empty reads in a row must settle"
        );
        // A flap must reset the streak: empty, empty, non-empty, then three
        // more empties needed from scratch.
        let mut reads = [true, true, false, true, true, true].into_iter();
        assert!(
            settles_within(move || reads.next().unwrap(), 10),
            "a reset streak must still be able to settle given enough attempts"
        );
        // Same flap, but the attempt budget runs out one read short of a
        // fresh streak of three - must fail closed, not settle early.
        let mut reads = [true, true, false, true, true].into_iter();
        assert!(
            !settles_within(move || reads.next().unwrap(), 5),
            "an exhausted budget one read short of settling must not settle"
        );
        // The actual production budget: enough attempts to settle after a
        // brief flap, matching the ~1s worst case documented on the
        // constant itself.
        let mut reads = std::iter::repeat_n(false, 2).chain(std::iter::repeat(true));
        assert!(
            settles_within(move || reads.next().unwrap(), SETTLE_WINDOW_MAX_ATTEMPTS),
            "the production attempt budget must be enough to settle after a brief flap"
        );
    }

    fn sample_bundle() -> OciBundle {
        OciBundle {
            container_id: "pvfast-test-1".into(),
            bundle_dir: PathBuf::from("/tmp/bundle"),
            cgroups_path: attempt_cgroups_path_for_config("attempt-1"),
            executable_path: PathBuf::from("/store/sha256/abc"),
            args: vec![
                "honest-baseline-v1".into(),
                "deadbeef".into(),
                "/out".into(),
            ],
            readonly_mounts: vec![
                (PathBuf::from("/host/store/abc"), PathBuf::from("/worker")),
                (PathBuf::from("/host/baseline"), PathBuf::from("/baseline")),
            ],
            writable_file_mounts: vec![
                (
                    PathBuf::from("/host/output-1/candidate.pvfa"),
                    PathBuf::from("/out/candidate.pvfa"),
                ),
                (
                    PathBuf::from("/host/output-1/receipt.bin"),
                    PathBuf::from("/out/receipt.bin"),
                ),
            ],
            memory_bytes: 2 * 1024 * 1024 * 1024,
            pids_max: 256,
            file_bytes: 32 * 1024 * 1024,
            cpu_seconds: 30,
        }
    }

    #[test]
    fn bundle_capabilities_are_empty_on_every_set() {
        let json = sample_bundle().render_config_json();
        for set in [
            "bounding",
            "effective",
            "inheritable",
            "permitted",
            "ambient",
        ] {
            assert!(
                json.contains(&format!(r#""{set}":[]"#)),
                "capability set {set} must be empty; got: {json}"
            );
        }
    }

    #[test]
    fn bundle_sets_no_new_privileges_and_a_seccomp_deny_list() {
        let json = sample_bundle().render_config_json();
        assert!(json.contains(r#""noNewPrivileges":true"#));
        for syscall in SECCOMP_DENIED_SYSCALLS {
            assert!(
                json.contains(&format!(r#""names":["{syscall}"]"#)),
                "seccomp profile must deny {syscall}; got: {json}"
            );
        }
        assert!(json.contains(r#""action":"SCMP_ACT_ERRNO""#));
    }

    #[test]
    fn bundle_maps_container_root_to_an_unprivileged_host_id_never_to_host_root() {
        // The previous version of this test was named "single_entry" and
        // counted occurrences of the `"uidMappings":[` key rather than
        // entries, so it asserted neither the entry count nor the property
        // that actually matters — and it passed against a table that runc
        // rejects outright ("user namespaces enabled, but no mapping found
        // for uid 0"), because container uid 0 was not mapped at all. Found
        // by running the real runc, not by reading the rendered JSON.
        let json = sample_bundle().render_config_json();

        for table in ["uidMappings", "gidMappings"] {
            let start = json
                .find(&format!(r#""{table}":["#))
                .unwrap_or_else(|| panic!("{table} must be present; got: {json}"));
            let body = &json[start..];
            let end = body.find(']').expect("mapping table must be closed");
            let entries = &body[..end];

            // Container uid 0 must be mapped: runc's own init runs as
            // container root inside this namespace to build the rootfs and
            // pivot_root before the candidate is exec'd.
            assert!(
                entries.contains(&format!(
                    r#"{{"containerID":0,"hostID":{HOST_SUBORDINATE_ID},"size":1}}"#
                )),
                "{table} must map container id 0 to the unprivileged \
                 subordinate host id; got: {entries}"
            );
            // The candidate's own id must be mapped too, to a *different*
            // host id, so container root and the workload are not the same
            // principal on the host.
            assert!(
                entries.contains(&format!(
                    r#"{{"containerID":{CONTAINER_UID},"hostID":{HOST_WORKLOAD_ID},"size":1}}"#
                )),
                "{table} must map the workload id; got: {entries}"
            );
            // Exactly two entries, each of size 1: no range, so only two
            // host ids are reachable through this namespace.
            assert_eq!(
                entries.matches(r#""containerID""#).count(),
                2,
                "{table} must have exactly two entries; got: {entries}"
            );
            assert_eq!(
                entries.matches(r#""size":1"#).count(),
                2,
                "every {table} entry must have size 1 (no ranges); got: {entries}"
            );
        }

        // The one property the whole single-id scheme exists to guarantee.
        assert_ne!(HOST_SUBORDINATE_ID, 0);
        assert_ne!(HOST_WORKLOAD_ID, 0);
        assert_ne!(
            HOST_SUBORDINATE_ID, HOST_WORKLOAD_ID,
            "container root and the workload must not share a host id"
        );
        assert!(
            !json.contains(r#""hostID":0"#),
            "no uid/gid mapping may target host id 0; got: {json}"
        );
    }

    #[test]
    fn bundle_root_is_readonly_and_tmp_is_size_capped_with_no_dev_shm() {
        let json = sample_bundle().render_config_json();
        assert!(json.contains(r#""root":{"path":"rootfs","readonly":true}"#));
        assert!(json.contains(r#""destination":"/tmp""#));
        assert!(
            json.contains("size="),
            "the /tmp tmpfs must declare an explicit size: {json}"
        );
        assert!(
            !json.contains(r#""destination":"/dev/shm""#),
            "/dev/shm must not be mounted at all"
        );
    }

    #[test]
    fn bundle_memory_swap_is_disabled() {
        let json = sample_bundle().render_config_json();
        assert!(
            json.contains(r#""swap":0"#),
            "memory.swap.max must be pinned to 0; got: {json}"
        );
    }

    #[test]
    fn bundle_applies_the_evaluator_cpu_limit_to_the_container_process() {
        let json = sample_bundle().render_config_json();
        assert!(
            json.contains(r#"{"type":"RLIMIT_CPU","hard":30,"soft":30}"#),
            "the contained process must carry the exact evaluator-owned CPU limit: {json}"
        );
    }

    #[test]
    fn bundle_namespaces_include_cgroup_and_all_required_types() {
        let json = sample_bundle().render_config_json();
        for ns in ["pid", "mount", "network", "uts", "ipc", "user", "cgroup"] {
            assert!(
                json.contains(&format!(r#"{{"type":"{ns}"}}"#)),
                "namespace {ns} must be present; got: {json}"
            );
        }
    }

    #[test]
    fn bundle_cgroups_path_is_pinned_to_the_generated_attempt_path() {
        let bundle = sample_bundle();
        let json = bundle.render_config_json();
        assert!(json.contains(&format!(r#""cgroupsPath":"{}""#, bundle.cgroups_path)));
    }

    #[test]
    fn bundle_cgroups_path_is_hierarchy_relative_never_a_filesystem_path() {
        // Regression test for a silent containment failure: the OCI runtime
        // resolves linux.cgroupsPath against the cgroup mount itself, so a
        // filesystem path here makes runc place the container's cgroup at
        // /sys/fs/cgroup/sys/fs/cgroup/... while tear_down_and_verify_empty
        // freezes, kills, and verifies the *other* path. Teardown then finds
        // an empty directory and reports success without ever having touched
        // the cgroup the candidate was actually in.
        let json = sample_bundle().render_config_json();
        assert!(
            json.contains(&format!(
                r#""cgroupsPath":"/{CGROUP_PARENT_NAME}/attempt-1""#
            )),
            "cgroupsPath must be hierarchy-relative; got: {json}"
        );
        assert!(
            !json.contains(r#""cgroupsPath":"/sys/fs/cgroup"#),
            "cgroupsPath must never carry the /sys/fs/cgroup filesystem prefix; got: {json}"
        );
    }

    #[test]
    fn a_distribution_packaged_runc_version_is_accepted() {
        // Regression test for a bug that made SwarmContained unavailable on
        // any host using its distro's own runc package: Debian/Ubuntu append
        // packaging metadata to the upstream version, and the strict
        // component parse rejected it as "unparseable", which the capability
        // check surfaces identically to runc being absent entirely. Found on
        // Ubuntu 24.04 (runc 1.3.4-0ubuntu1~24.04.1), which reports exactly
        // this string; CI never hit it only because GitHub's runner image
        // ships a suffix-free build.
        assert_eq!(
            parse_runc_version("runc version 1.3.4-0ubuntu1~24.04.1\nspec: 1.2.1\n"),
            Some((1, 3, 4)),
            "an Ubuntu-packaged runc must parse as its upstream version"
        );
        assert_eq!(
            parse_runc_version("runc version 1.1.12-0ubuntu3\n"),
            Some((1, 1, 12))
        );
        // Pre-release: documented to read as the release it precedes, since
        // this value feeds one >= comparison against a released floor.
        assert_eq!(
            parse_runc_version("runc version 1.2.0-rc.1\n"),
            Some((1, 2, 0))
        );
        // Still strict about shape: no leading digit is unparseable, and a
        // missing minor is not silently defaulted.
        assert_eq!(parse_runc_version("runc version abc\n"), None);
        assert_eq!(parse_runc_version("runc version 1.x.3\n"), None);
        assert_eq!(parse_runc_version("runc version 1\n"), None);
        assert_eq!(parse_runc_version("docker version 1.2.3\n"), None);
        // A distro suffix must not smuggle a below-floor runc past the gate.
        assert!(parse_runc_version("runc version 1.0.9-0ubuntu1\n").unwrap() < MIN_RUNC_VERSION);
    }

    #[test]
    fn seccomp_denies_only_the_clone_newuser_flag_never_clone_itself() {
        // Regression test for a rule that would have made every real
        // candidate impossible to run: clone/clone3 are how threads are
        // created, so denying the syscalls outright means a contained
        // process cannot fork *or* start a thread — and the prover this
        // evaluator measures is multithreaded. docs/SWARM_CONTAINMENT.md
        // asks for "clone with CLONE_NEWUSER", which is what this asserts.
        let json = sample_bundle().render_config_json();
        assert!(
            !json.contains(r#"{"names":["clone"],"action":"SCMP_ACT_ERRNO"}"#),
            "clone must not be denied unconditionally; got: {json}"
        );
        assert!(
            json.contains(r#""names":["clone"],"action":"SCMP_ACT_ERRNO","args":[{"index":0"#),
            "clone must be denied only by an argument filter; got: {json}"
        );
        assert!(
            json.contains(r#""op":"SCMP_CMP_MASKED_EQ""#),
            "the clone filter must match a flag bit, not an exact value; got: {json}"
        );
        assert!(
            json.contains(&format!(r#""value":{CLONE_NEWUSER}"#)),
            "the clone filter must target CLONE_NEWUSER; got: {json}"
        );
        // clone3's flags live behind a pointer seccomp cannot dereference, so
        // it must return ENOSYS (38) specifically: that is what makes libc
        // fall back to the filterable clone, rather than failing outright.
        assert!(
            json.contains(r#""names":["clone3"],"action":"SCMP_ACT_ERRNO","errnoRet":38"#),
            "clone3 must return ENOSYS so libc falls back to clone; got: {json}"
        );
        // The unconditional denials must all still be present.
        for denied in ["unshare", "setns", "mount", "umount2", "pivot_root"] {
            assert!(
                json.contains(&format!(
                    r#"{{"names":["{denied}"],"action":"SCMP_ACT_ERRNO"}}"#
                )),
                "{denied} must remain unconditionally denied; got: {json}"
            );
        }
    }

    #[test]
    fn tmpfs_is_writable_by_the_containers_own_non_owning_uid() {
        // A tmpfs mounted without an explicit mode belongs to the mounting
        // process's uid (root under CI), leaving the container's deliberately
        // non-owning CONTAINER_UID unable to create anything in the scratch
        // area this design intends to be writable.
        let json = sample_bundle().render_config_json();
        assert!(
            json.contains(r#""mode=1777""#),
            "the /tmp tmpfs must be mode=1777; got: {json}"
        );
        for hardening in ["nosuid", "nodev", "noexec"] {
            assert!(
                json.contains(&format!(r#""{hardening}""#)),
                "widening the mode must not drop {hardening}; got: {json}"
            );
        }
        assert!(
            json.contains(&format!(r#""nr_inodes={TMPFS_MAX_INODES}""#)),
            "the writable tmpfs must have an explicit inode ceiling; got: {json}"
        );
    }

    #[test]
    fn bundle_proc_is_a_fresh_mount_not_a_bind_of_the_host() {
        let json = sample_bundle().render_config_json();
        assert!(json.contains(r#"{"destination":"/proc","type":"proc","source":"proc"}"#));
    }

    #[test]
    fn bundle_masked_and_readonly_paths_are_present() {
        let json = sample_bundle().render_config_json();
        assert!(json.contains(r#""maskedPaths":["#));
        assert!(json.contains("/proc/kallsyms"));
        assert!(json.contains(r#""readonlyPaths":["#));
    }

    #[test]
    fn bundle_readonly_mounts_and_exact_writable_files_have_distinct_permissions() {
        let json = sample_bundle().render_config_json();
        assert!(json.contains(r#""destination":"/worker""#));
        assert!(json.contains(r#""options":["bind","ro","rprivate"]"#));
        assert!(json.contains(r#""destination":"/out/candidate.pvfa""#));
        assert!(json.contains(r#""destination":"/out/receipt.bin""#));
        assert!(!json.contains(r#""destination":"/out","type":"bind""#));
        assert!(json.contains(r#""options":["bind","rw","rprivate"]"#));
    }

    #[test]
    fn bundle_never_mounts_a_working_directory_or_secret_bearing_path() {
        // Structural guard against a future edit accidentally adding a bind
        // mount of the evaluator's own working directory or the executable
        // store's root: the bundle carries exactly the mounts this test's
        // fixture supplied, nothing implicit.
        let bundle = sample_bundle();
        let json = bundle.render_config_json();
        let mount_count = json.matches(r#""type":"bind""#).count();
        assert_eq!(
            mount_count,
            bundle.readonly_mounts.len() + bundle.writable_file_mounts.len()
        );
    }

    #[test]
    fn prepare_creates_a_mount_point_matching_each_source_file_type() {
        // Uses a synthetic "available" capabilities fixture rather than real
        // detect_capabilities(), so this exercises prepare()'s own
        // filesystem setup on every platform this crate builds for, not only
        // a real Linux host: prepare() performs no Linux-only syscalls
        // itself, only the later runc invocation does. This is the direct
        // regression test for a real bug this module shipped with: runc's
        // bind mounts require the destination to already exist inside the
        // rootfs and match the source's file type, and prepare() originally
        // wrote only an empty rootfs directory and config.json, never the
        // mount points themselves - every SwarmContained attempt would have
        // failed at the runc invocation before a candidate ever ran.
        let workdir = std::env::temp_dir().join(format!(
            "pvfast-prepare-mount-points-test-{}",
            std::process::id()
        ));
        let worker_src = workdir.join("worker-binary");
        let baseline_src = workdir.join("baseline");
        let output_src = workdir.join("output");
        let candidate_output_src = output_src.join("candidate.pvfa");
        let receipt_output_src = output_src.join("receipt.bin");
        let bundle_dir = workdir.join("bundle");
        fs::create_dir_all(&baseline_src).unwrap();
        fs::create_dir_all(&output_src).unwrap();
        fs::create_dir_all(&bundle_dir).unwrap();
        fs::write(&worker_src, b"fixture-worker").unwrap();
        fs::write(&candidate_output_src, b"").unwrap();
        fs::write(&receipt_output_src, b"").unwrap();

        let spec = SwarmAttemptSpec {
            container_id: "pvfast-test-mount-points".into(),
            bundle_dir: bundle_dir.clone(),
            executable_path: Path::new("/worker"),
            args: vec![
                "honest-baseline-v1".into(),
                "deadbeef".into(),
                "/out".into(),
            ],
            readonly_mounts: vec![
                (worker_src, PathBuf::from("/worker")),
                (baseline_src, PathBuf::from("/baseline")),
            ],
            writable_file_mounts: vec![
                (candidate_output_src, PathBuf::from("/out/candidate.pvfa")),
                (receipt_output_src, PathBuf::from("/out/receipt.bin")),
            ],
            memory_bytes: 2 * 1024 * 1024 * 1024,
            pids_max: 256,
            file_bytes: 32 * 1024 * 1024,
            cpu_seconds: 30,
        };
        SwarmAttempt::prepare(&ContainmentCapabilities::available(), spec)
            .expect("prepare must succeed against a synthetic available capabilities fixture");

        let rootfs = bundle_dir.join("rootfs");
        assert!(
            rootfs.join("worker").is_file(),
            "a file source must produce a file mount point"
        );
        assert!(
            rootfs.join("baseline").is_dir(),
            "a directory source must produce a directory mount point"
        );
        assert!(rootfs.join("out").is_dir());
        assert!(rootfs.join("out/candidate.pvfa").is_file());
        assert!(rootfs.join("out/receipt.bin").is_file());
        assert!(
            rootfs.join("proc").is_dir(),
            "/proc's mount point must exist for the proc mount"
        );
        assert!(
            rootfs.join("tmp").is_dir(),
            "/tmp's mount point must exist for the tmpfs mount"
        );
        assert!(bundle_dir.join("config.json").is_file());

        let _ = fs::remove_dir_all(&workdir);
    }

    #[test]
    fn prepare_rejects_a_symlink_as_a_writable_file_capability() {
        let workdir = std::env::temp_dir().join(format!(
            "pvfast-prepare-writable-symlink-test-{}",
            std::process::id()
        ));
        let worker_src = workdir.join("worker-binary");
        let baseline_src = workdir.join("baseline");
        let output_src = workdir.join("real-output");
        let output_link = workdir.join("output-link");
        let bundle_dir = workdir.join("bundle");
        fs::create_dir_all(&baseline_src).unwrap();
        fs::create_dir_all(&bundle_dir).unwrap();
        fs::write(&worker_src, b"fixture-worker").unwrap();
        fs::write(&output_src, b"").unwrap();
        std::os::unix::fs::symlink(&output_src, &output_link).unwrap();

        let spec = SwarmAttemptSpec {
            container_id: "pvfast-test-writable-symlink".into(),
            bundle_dir,
            executable_path: Path::new("/worker"),
            args: vec![
                "honest-baseline-v1".into(),
                "deadbeef".into(),
                "/out".into(),
            ],
            readonly_mounts: vec![
                (worker_src, PathBuf::from("/worker")),
                (baseline_src, PathBuf::from("/baseline")),
            ],
            writable_file_mounts: vec![(output_link, PathBuf::from("/out/candidate.pvfa"))],
            memory_bytes: 2 * 1024 * 1024 * 1024,
            pids_max: 256,
            file_bytes: 32 * 1024 * 1024,
            cpu_seconds: 30,
        };
        let error = match SwarmAttempt::prepare(&ContainmentCapabilities::available(), spec) {
            Ok(_) => panic!("a symlink must never become a writable file capability"),
            Err(error) => error,
        };
        assert!(matches!(error, ContainmentError::Io(_)));

        let _ = fs::remove_dir_all(workdir);
    }

    #[test]
    fn cleanup_probe_on_failure_removes_the_path_when_the_check_fails() {
        // Direct regression test for the leak this function fixes: every
        // one of create_and_check_probe_cgroup's post-creation checks used
        // to leave its already-created directory behind on failure unless
        // it remembered its own `let _ = fs::remove_dir(path);` — two of
        // the four did, two didn't. This exercises the fix without any real
        // cgroupfs, so it runs on every platform this crate builds for.
        let path = std::env::temp_dir().join(format!(
            "pvfast-cleanup-probe-on-failure-test-{}-{}",
            std::process::id(),
            unique_probe_label()
        ));
        fs::create_dir_all(&path).unwrap();

        let result: Result<(), &str> =
            cleanup_probe_on_failure(&path, || Err("simulated post-creation failure"));

        assert_eq!(result, Err("simulated post-creation failure"));
        assert!(
            !path.exists(),
            "a failed check must not leave its probe directory behind"
        );
    }

    #[test]
    fn cleanup_probe_on_failure_leaves_the_path_when_the_check_succeeds() {
        // The success path is the caller's responsibility (it still needs
        // the cgroup for follow-up checks), so this wrapper must not remove
        // it out from under them.
        let path = std::env::temp_dir().join(format!(
            "pvfast-cleanup-probe-on-success-test-{}-{}",
            std::process::id(),
            unique_probe_label()
        ));
        fs::create_dir_all(&path).unwrap();

        let result = cleanup_probe_on_failure(&path, || Ok(()));

        assert_eq!(result, Ok(()));
        assert!(
            path.exists(),
            "a successful check's directory is the caller's to remove, not this wrapper's"
        );
        let _ = fs::remove_dir(&path);
    }
}
