# Swarm Containment: Threat Model and Capability Contract

Governing issue: internal issue #15,
Lane 1 blocker 2. Written before the implementation, as the design record the
code is checked against, the same discipline `docs/ATTEMPT_ATTESTATION.md`
used for blocker 1.

## The gap this closes

`run_candidate` today isolates a checked-in worker with a Unix process-group
boundary: `setsid()` in `pre_exec`, `setrlimit` for CPU/file-size/descriptor
count, a best-effort `RLIMIT_AS` (unsupported on Darwin), an evaluator-owned
executable store, and a bounded, non-blocking output drain. internal PR #18 hardened
this considerably and also documented, honestly, what it cannot do: a
descendant that calls `setsid()` escapes the process group the group-kill can
name, and if that descendant additionally closes the pipes it inherited, its
survival produces **no signal at all**: the attempt can reach `COMPLETED`
with candidate code still running.

That gap is acceptable for the boundary's own stated model: a **checked-in**
worker, reviewed before it is merged, executing a fixed, known program. It is
not acceptable for a **swarm** of agents proposing and running arbitrary
patches, which is what this issue's pilot goal requires. The process-group
boundary was never designed to contain hostile native code; it was designed to
clean up a well-behaved worker's mess. Patching around one more escape vector
(closed pipes) with another heuristic would repeat the mistake internal PR #18 already
corrected once (bounding drain passes) rather than fix the actual category
error: **a namespace boundary is required to contain a namespace escape.**

## What this adds

Two distinct, explicitly named execution boundaries, so a caller states which
threat model it is asking for rather than getting one implicitly:

- **`Boundary::CheckedInWorker`**, today's existing process-group boundary,
  unchanged. Still the right (and only necessary) choice for a checked-in,
  reviewed worker on any supported platform, including Darwin.
- **`Boundary::SwarmContained`**, a new, strictly stronger boundary for
  candidate code whose provenance is an agent's patch, not a human review.
  Requires Linux with a PID namespace and cgroup v2 (via `runc`, an audited
  OCI runtime; see Construction). **Returns `UNSUPPORTED` on any platform or
  configuration where that cannot be established, never a silent fallback to
  `CheckedInWorker`'s weaker guarantees.**

A **capability report**, queryable before any candidate runs, states which
boundaries this host can actually provide. A caller asking for
`SwarmContained` on a host the report marks unable must fail closed at that
decision point, not discover the gap mid-execution.

## Threat model

### Assets

- The evaluator process, its memory (including the attestation signing key
  from internal #19), and its filesystem outside the candidate's designated output.
- Other attempts' artifacts and any concurrently running attempt.
- The host's other processes, network reachability, and resources.

### Trusted

- The `runc` binary at its pinned absolute path and version floor, and the
  cgroup v2 delegation the host provides it at the pinned `linux.cgroupsPath`.
- The evaluator's own orchestration code (this crate).
- The pinned OCI bundle template this code generates per attempt, built from
  evaluator-owned values only, never from candidate input (see Construction).

### Adversaries and capabilities

| Adversary | Capability | Addressed here |
| --- | --- | --- |
| **B1: escaping descendant** | Calls `setsid()`, closes inherited pipes, forks repeatedly, tries to survive the parent's own cleanup | **Yes, for `SwarmContained`.** A PID namespace means the candidate's process tree *is* PID 1 of an isolated tree; killing the namespace (via the cgroup) removes every process in it regardless of session, process-group, or open descriptors. There is no "outside the group" to escape to. |
| **B2: network-reaching candidate** | Attempts outbound connections: exfiltration, fetching a second stage, timing side channels against other hosts | **Yes.** No network interface is provided inside the namespace; only loopback exists, and nothing listens on it. |
| **B3: filesystem-escaping candidate** | Attempts to write outside its designated output, read other attempts' artifacts, read the evaluator's own binary or the signing key from internal #19 | **Yes.** The staged worker and baseline package are read-only bind mounts. `/out` is not writable; only two evaluator-created regular files are mounted writable at their exact destinations. The evaluator's working directory, executable store, and campaign key are absent. |
| **B4: resource-exhausting candidate** | Fork bomb, memory exhaustion (including swap-mediated), disk fill, descriptor exhaustion, infinite CPU burn | **Yes for the controlled static-worker profile.** cgroup v2 enforces pids and memory+swap; the evaluator monitors aggregate cgroup CPU; OCI rlimits bound per-process CPU, each of the only two persistent writable files, and descriptors; the parent bounds wall time and captured output. No persistent writable directory exists. The only writable directory is an ephemeral `/tmp` tmpfs bounded to 8 MiB and 1024 inodes and charged to the memory cgroup. This does not extend to `BuildContained`. |
| **B5: signal-resistant candidate** | Installs handlers to ignore or block `SIGTERM`, keeps running past a "graceful" stop request | **Yes.** Termination freezes the cgroup, then delivers `SIGKILL` to the whole frozen cgroup (`cgroup.kill`), which the kernel delivers unconditionally; there is no handler that can block it. |
| **B6: build-time candidate** | A malicious build script or procedural macro in the candidate's own source runs arbitrary code the moment `cargo build` touches it, before any binary is even produced | **No, not in this boundary.** `SwarmContained` deliberately has an empty rootfs and runs one static worker. A separate `BuildContained` profile with pinned runtime/toolchain/dependencies and a signed build attestation is required before agent-authored source may be compiled. |
| **B7: cleanup racer** | Times its escape attempt around the evaluator's own cleanup sequence, hoping to survive between "kill" and "the evaluator stops checking," including by forking in the gap between enumerating processes and signaling them | **Yes.** The cgroup is frozen (`cgroup.freeze=1`) *before* any kill signal is sent, which stops the race structurally, a frozen cgroup cannot make forward progress to fork, rather than narrowing it; termination then uses the kernel's atomic `cgroup.kill`, not an enumerate-then-signal loop. Cleanup is unconditional on every outcome and is verified, not assumed: after teardown, the backend requires the cgroup directory itself to be gone (successful `rmdir`, via `runc delete`), the only fully authoritative signal, and treats survival as its own typed infrastructure failure. |
| **B8: host/kernel exploiter** | Finds a kernel or `runc` vulnerability to escape the namespace/cgroup boundary entirely | **No.** Containers share the host kernel. This is the honest limit of this design, stated as a non-claim, not discovered by a reviewer: closing it needs a disposable VM (Firecracker- or gVisor-class), which is explicitly out of scope for this PR and is why the pilot claim below stops at "controlled," not "public." |
| **B9: nested-namespace privilege regainer** | Calls `unshare(CLONE_NEWUSER)` itself from inside the container, unprivileged on Linux by default, to become uid 0 with a fresh, full capability set inside a namespace it created, the same primitive rootless "fake root" tooling uses, moving toward unprivileged-userns-reachable kernel bugs | **Yes.** A seccomp profile denies `unshare`, `clone` with `CLONE_NEWUSER`, `setns`, `mount`, `umount2`, and `pivot_root` from inside the container; `process.noNewPrivileges` is set. The outer namespace's empty capability set alone does not stop this, the seccomp filter is what does. |
| **B10: cache/bandwidth contender** | A fully limit-compliant candidate spends its CPU allowance across every available core, saturating shared cache or memory bandwidth and corrupting a concurrently scheduled sibling attempt's timing | **No.** No CPU-rate quota or cpuset is implemented. Initial campaigns run attempts sequentially; concurrent measurement requires a separately reviewed scheduler/cpuset policy. |

### Explicitly out of scope

- A microVM or gVisor-class boundary. The plan this issue follows names this
  directly: "Containers are sufficient only for the controlled pilot claim.
  Keep public arbitrary-code execution blocked pending a separately reviewed
  microVM design." Nothing here should be read as satisfying that separate
  design requirement.
- Side channels available to any process on a shared kernel regardless of
  namespacing: cache-timing, speculative-execution classes, and similar.
  Containment bounds *what a candidate can reach*, not *what it can infer*.
- Multi-tenant hardening beyond a single evaluator host running one campaign
  at a time.

## Capability contract

```rust
pub enum Boundary {
    CheckedInWorker,
    SwarmContained,
}

pub struct ContainmentCapabilities {
    pub swarm_contained_available: bool,
    /// Populated only when `swarm_contained_available` is false: the exact
    /// reason, so a caller (and a human reading a report) gets "cgroup v2 not
    /// delegated" rather than a bare boolean.
    pub unavailable_reason: Option<&'static str>,
}

pub fn detect_capabilities() -> ContainmentCapabilities;
```

`detect_capabilities` is deterministic, side-effect-free, and checks the
**exact node containment will use**, not a proxy for it:

- target OS is Linux;
- `runc` resolves to an absolute, evaluator-configured path (never `$PATH`
  lookup, which is a mutable-dependency TOCTOU of exactly the kind
  `docs/DEPENDENCY_AUDIT.md` exists to prevent) and reports a version at or
  above a pinned minimum; an unparseable or unrecognized version is treated
  as unavailable, never as available-by-default;
- `/sys/fs/cgroup` is cgroup v2, using the cgroupfs driver (not systemd);
- at the **exact path this design pins as `linux.cgroupsPath`** for attempts
  (a fixed child of the evaluator's own cgroup, never the evaluator's own
  cgroup itself, which is what an earlier draft of this check read; that
  distinction is the entire point of pinning the path explicitly), the
  `cgroup.controllers` file lists `pids`, `memory`, and `cpu`, and
  `cgroup.kill` exists (kernel 5.14+; its absence means teardown cannot use
  the atomic freeze-then-kill sequence Construction requires, so it is
  treated as unavailable rather than silently falling back to a racier
  enumerate-and-signal kill).

### Exercising this locally, not through CI

`scripts/dev/linux-vm.sh` runs everything in this document on a local Linux
VM (Lima + Virtualization.framework, arm64 native): `up` provisions runc and
the cgroup delegation below, `swarm` runs the three dynamic containment
tests, and `gate` runs the entire policy gate exactly as CI does.

Use it as the default and treat CI as the last check rather than the
debugger. Two reasons, both learned the hard way. First, cost and latency:
the dynamic tests run last in the gate's `rust-checks` phase, behind several
minutes of debug-mode Stwo proving, so a CI-only loop costs a full round trip
and real money per iteration on a private repository. Second, and more
important, **config-level unit tests cannot catch this class of bug at all**:
four separate defects that each prevented any container from starting
(a distro-suffixed runc version rejected as absent, a user namespace with no
mapping for uid 0, a rootfs and bundle directory not owned by the uid
container init actually runs as, and workers with no interpreter or loader in
the rootfs) were all invisible to a suite that asserts on the rendered
`config.json`, because every one of them is a disagreement between that JSON
and what `runc` does with it. They surfaced within minutes of the loop
existing, and three of them were masked by tests that had been reporting
green.

Architecture is deliberately arm64 rather than emulating CI's x86_64: the
properties under test (namespaces, cgroup v2, seccomp) are
architecture-independent, and the seccomp profile names syscalls rather than
numbering them, so `runc` resolves them per-arch. runc additionally injects
the native architecture when the profile lists none, so the filter applies on
both.

**This is an operational requirement on the evaluator harness itself, not
only on the host.** Creating `/sys/fs/cgroup/provably-fast` as a direct
child of the cgroup v2 root, and mapping the container's uid/gid to an
arbitrary subordinate range (`HOST_SUBORDINATE_ID`) that is not
pre-registered in `/etc/subuid`/`/etc/subgid`, both require the process
calling `detect_capabilities`/`run_candidate` to run as root (or with
equivalent capabilities), the same way a container runtime's own daemon
runs as root while still strongly confining the unprivileged workload it
launches. This does not weaken the candidate's own confinement, which the
OCI bundle enforces regardless of the invoking harness's privilege; it is
a statement about who may run the evaluator, not about what the contained
process may do. `.github/workflows/policy-gate.yml` runs its Rust checks
under `sudo` for exactly this reason, discovered by this design's first
real execution on Linux CI, which failed closed with the precise reason
(`cgroup v2 not delegated: cannot create a child cgroup`) rather than
silently skipping, exactly as intended.

This does not run anything, so it cannot observe a namespace-creation
failure that only manifests inside `runc create` itself (for example
`kernel.unprivileged_userns_clone=0`, an exhausted
`user.max_user_namespaces`, or an LSM policy already bound to this process).
That gap is accepted deliberately, not silently: it cannot become a silent
*fallback* to `CheckedInWorker` (the Fail-closed matrix still routes any
`runc create`/`start` failure to `InfrastructureFailed`); it can only turn a
would-be `Unsupported` into an `InfrastructureFailed` with a less specific
diagnostic. A caller requesting `SwarmContained` when `swarm_contained_available`
is `false` must receive `AttemptStatus::Unsupported` before any candidate
process is considered.

`detect_capabilities` is called **fresh on every attempt**, never memoized
across a campaign: cgroup delegation can be revoked or `runc` upgraded or
removed mid-campaign, and a cached "available" from attempt 1 must not be
trusted for attempt 40. Relatedly, an attempt's requested `Boundary` is fixed
at attempt creation and is not a decision a caller may revisit after seeing
`Unsupported` or `InfrastructureFailed`; retrying the identical logical
attempt under `CheckedInWorker` after `SwarmContained` failed is the silent
downgrade this design exists to prevent, one call frame above where the
guarantee is otherwise written down. If an operator genuinely wants a
downgrade-and-retry policy, that must be an explicit, logged decision made by
the caller, never an implicit retry this crate performs on the caller's
behalf.

## Construction

### Why `runc`, not hand-rolled namespaces

The plan allows either "Linux isolation with a PID namespace and cgroup v2" or
"a stronger disposable VM boundary." Building the former from raw `unshare(2)`/
`clone(2)` flags and manual cgroup v2 filesystem writes was considered and
rejected: getting namespace and cgroup setup right by hand (uid/gid mapping,
mount propagation, every namespace type actually needed, cgroup delegation,
correct teardown ordering) is exactly the kind of security-critical plumbing
this repository's own precedent says to source from an audited implementation
rather than reimplement, the same judgment `docs/DEPENDENCY_AUDIT.md` already
made for Ed25519 in internal #19. `runc` is the OCI reference runtime: it is what
Docker and Kubernetes run underneath, it is widely deployed and audited, and
it takes exactly the namespace/cgroup/mount/capability spec this design needs
as a declarative `config.json`, rather than as code this crate would have to
get right itself.

### Bundle construction

For each attempt, the evaluator builds one OCI bundle from **evaluator-owned
values only**:

- `process.args`: the staged executable's path inside the container plus the
  fixed `<kind.id()> <base-source-sha256> <output>` grammar, never candidate
  input.
- `process.user`: **exactly one** fixed non-root uid/gid, mapped through a
  user namespace with a single-entry `uidMappings`/`gidMappings` table:
  container uid (the fixed non-root id) maps to one host id drawn from a
  subordinate-id range dedicated to this evaluator and disjoint from both the
  evaluator's own uid and host uid/gid 0. A wider or identity-style mapping
  (container 0..N → host 0..N) would map container root to host root and
  defeat the namespace regardless of which uid the process itself runs as;
  the single-entry table is what forecloses that, not the choice of
  non-root uid alone.
- `process.capabilities`: empty on every set (`bounding`, `effective`,
  `inheritable`, `permitted`, `ambient`).
- `process.noNewPrivileges`: `true`.
- `linux.seccomp`: denies `unshare`, `clone` with `CLONE_NEWUSER`, `setns`,
  `mount`, `umount2`, and `pivot_root`. Without this, the empty capability
  sets above do not stop adversary B9: unprivileged nested user-namespace
  creation needs no capabilities at all on a default Linux configuration.
  `clone` is denied by an **argument filter** on that one flag
  (`SCMP_CMP_MASKED_EQ` against `CLONE_NEWUSER`), never as a whole syscall:
  `clone` is how every thread is created, so denying it outright would stop a
  contained process from starting a thread at all, and the prover this
  evaluator measures is multithreaded. `clone3` passes its flags behind a
  pointer that seccomp cannot dereference, so its flags are unreachable to
  any filter; it is therefore made to return **`ENOSYS`** specifically, which
  both glibc and musl treat as "kernel too old" and answer by falling back to
  `clone`, whose flags this filter can inspect. Returning any other errno
  would leave `clone3` callers with no working path to thread creation while
  also not filtering the flag. This is the same technique, for the same
  reason, as the upstream Docker default profile.
- `linux.namespaces`: `pid`, `mount`, `network`, `uts`, `ipc`, `user`,
  **and `cgroup`**. The `cgroup` namespace is not optional: without it, the
  container's view of `/sys/fs/cgroup` is the host's real, un-namespaced
  structure, which discloses sibling attempts' and the evaluator's own live
  `cgroup.procs` (real host pids), a direct violation of the confidentiality
  this design otherwise provides. `/sys/fs/cgroup` itself is not mounted into
  the container at all; nothing inside needs to read or write it, and the
  per-attempt cgroup directory is never chowned to the container's uid, so
  even a candidate that guessed its own cgroup path could not write
  `cgroup.procs`/`subtree_control`/`cgroup.type`.
- `root.readonly`: `true`. `/tmp` and `/dev/shm` are not given the runtime's
  usual writable defaults; they are either omitted entirely or mounted as
  small, explicitly size- and inode-limited `tmpfs` instances charged to the
  container's memory cgroup. This scratch bound is separate from the two
  persistent files' `RLIMIT_FSIZE` and evaluator read limits. Without it,
  "the only writable objects are the two output files" is a claim about intent,
  not about the bundle: a writable rootfs or a default `/dev/shm` is a second,
  unbounded, untracked writable area.
- **Ownership of the writable surfaces.** "Writable" is about a *principal*,
  not only a mount flag, and the container's principal is deliberately not
  the evaluator's: everything writable must be writable by
  `CONTAINER_UID`/`HOST_WORKLOAD_ID`, or the read-write mount is
  read-write in name only. Two consequences, each load-bearing:
  - The evaluator exclusively creates and keeps ownership of both output
    files. Their containing host directory remains evaluator-owned mode 0700
    and is never mounted; the workload reaches the files only through their
    exact bind mounts. Explicit file modes grant the mapped workload
    read/write without ownership, so it cannot use `chmod` to revoke the
    evaluator's post-teardown read access. A host that cannot create and
    permission both files fails closed as
    `swarm_containment_output_files_not_assignable`; otherwise an evaluator
    setup defect could be misreported as candidate rejection.
  - The `/tmp` tmpfs carries an explicit `mode=1777`. A tmpfs mounted without
    one belongs to the mounting process's uid, leaving the container unable to
    create anything in a scratch area this design intends to be writable. It
    remains `nosuid`, `nodev`, `noexec`, and explicitly bounded to 8 MiB and
    1024 inodes.
- **The rootfs is otherwise empty, so a worker must be statically linked.**
  The bundle mounts exactly the staged worker, the baseline package, the two
  output files, `/proc`, and `/tmp`; there is no `/lib`, `/lib64`, or
  `/bin` inside the container, and adding them would widen the visible
  surface this section exists to bound. A dynamically-linked worker therefore
  has no dynamic loader to start it, and a `#!/bin/sh` script has no
  interpreter: both fail before the candidate's first instruction. This is a
  property of the design, not an oversight, and it is a **build requirement**
  on every worker this boundary runs, test fixtures included.
- `/proc` is mounted **fresh** (`type: proc`) from within the container's own
  new PID and mount namespaces, never bind-mounted from the host, a bind
  mount would show host-wide pids and `/proc/<pid>/*` regardless of the PID
  namespace. `maskedPaths`/`readonlyPaths` are set to the OCI runtime's
  standard list (`/proc/kallsyms` masked, `/proc/asound`, `/proc/acpi`, etc.),
  since some `/proc` entries are not scoped to a PID namespace at all
  regardless of how it is mounted.
- Mount propagation: the container's mount namespace root is set to
  `rprivate` before any bind mount is created. A host root mount of `shared`
  propagation (common on distributions using systemd defaults) can otherwise
  let mount/unmount events cross the peer group independent of, and not fixed
  by, any individual bind mount's own read-only flag. The read-only bind
  mounts themselves rely on an ordering invariant this states explicitly so a
  future refactor cannot silently break it: they are created by a process in
  an ancestor mount namespace *before* the container's own user namespace is
  entered, which is what makes their `MS_RDONLY` flag unclearable from
  inside, not merely "the mount is marked read-only."
- `mounts`: the staged executable and baseline package, read-only; exactly two
  evaluator-created output files, read-write, each with bounded size;
  no bind mount of the evaluator's own working directory, the executable
  store, or anything holding the campaign signing key. Absent, not read-only,
  a read-only mount of a secret is still a disclosure.
- `/out` is an immutable rootfs directory. The evaluator precreates exactly
  `candidate.pvfa` and `receipt.bin`, keeps evaluator ownership, grants the
  workload only file-level read/write permission, and bind-mounts each file
  writable at its exact destination. The
  candidate receives no writable directory and therefore no authority to
  create, rename, unlink, link, or substitute output objects. The surrounding
  host directory remains evaluator-owned mode 0700; file permissions give the
  mapped workload principal write access and the evaluator read access after
  verified teardown.
- `linux.resources`: `pids.max`, `memory.max`, and
  **`memory.swap.max=0`**, all derived from `ExecutionLimits`. `memory.max`
  alone bounds RAM and page cache but not
  swap; without `memory.swap.max=0`, a candidate can push RAM+swap usage far
  past the stated memory limit on any host with swap configured, degrading
  every co-located attempt and risking the *global*, non-cgroup-scoped OOM
  killer picking the evaluator process itself. The OCI process also carries
  `RLIMIT_CPU`, `RLIMIT_FSIZE`, and `RLIMIT_NOFILE`; the evaluator polls the
  attempt cgroup's `cpu.stat` `usage_usec`, requires a final authoritative
  sample before accepting a voluntary exit, and tears down the whole cgroup
  when aggregate usage reaches the policy limit. The monitor is sampled: work
  may overshoot by one polling/scheduling interval, but an over-budget attempt
  cannot remain promotion-eligible. `RLIMIT_CPU` remains per-process defense
  in depth rather than the aggregate accounting authority. CPU-rate quotas,
  cpusets, cache isolation, and memory-bandwidth isolation are not implemented. The
  first campaigns therefore run attempts sequentially and do not claim
  co-located measurement isolation.
- `linux.cgroupsPath`: pinned explicitly to a deterministic child of the
  evaluator's own cgroup, one path per attempt. Capability detection above
  checks controllers at this exact path; nothing about that check is
  meaningful if the container's actual cgroup could resolve somewhere else.
- Network: the `network` namespace is created with no interfaces configured
  inside it beyond loopback, and nothing listens on loopback, not "firewalled
  off" but simply not there to reach.

### Lifecycle and cleanup

The container is run in the **foreground**, via `runc run --keep`, deliberately not
the `runc create` + `runc start` two-step sequence an earlier draft of this
design specified. That distinction matters for exit detection, not only for
style: `create`/`start` are separate, short-lived CLI invocations, neither of
which stays resident, so the container's actual init process reparents to
whatever the kernel's fallback subreaper is, not to this evaluator, and
`waitid(P_PID, pid, WNOWAIT)` on that pid would return `ECHILD` on
essentially every attempt, not intermittently. `runc run --keep` (foreground,
no `--detach`) keeps its own process resident for the container's entire
lifetime and is the real kernel-level parent of the process this evaluator
spawned, exactly like today's checked-in-worker leader. This is what lets
containment reuse `run_candidate`'s existing, already-adversarially-tested
exit-detection machinery (`GroupGuard`, `wait_for_exit_without_reaping`,
`exited_without_reaping`) **verbatim**, watching the `runc run --keep` process
instead of `Command::new(staged.path())`, rather than inventing a new,
untested reparenting or polling mechanism specifically for this boundary.
This assumption is standard, documented OCI runtime behavior (the same
foreground/resident relationship `docker run` without `-d` has to the
container it starts), but it is stated here as a design commitment to be
confirmed empirically once implemented on a real Linux host, not assumed
silently. `--keep` is also the final-accounting contract: runc must retain the
exited container's state and cgroup until the evaluator has sampled aggregate
CPU and completed checked teardown. Without it, a fast normal exit can erase
that evidence before the parent observes the exit.

1. `runc run --keep` is spawned as this evaluator's own child (via `Command`,
   `GroupGuard`-owned), exactly as today's leader is.
2. The existing deadline loop watches it unchanged: bounded non-blocking
   drain, kernel-confirmed exit detection via `exited_without_reaping`.
3. Forced termination (timeout, or an error in this evaluator's own setup)
   no longer relies on signaling a process group. It freezes the attempt's
   cgroup (`cgroup.freeze=1`) **before** sending any kill signal (this closes
   the fork race structurally, since a frozen cgroup cannot make forward
   progress to fork a survivor, rather than merely narrowing the window a
   kill-then-check approach would leave open), then issues `cgroup.kill`, the
   kernel's atomic whole-cgroup termination (requires the 5.14+ kernel
   capability check gates on), not an enumerate-then-signal loop like
   `runc kill --all`, which itself would still race a fork between
   enumeration and signaling.
4. `runc delete --force`, unconditionally on every outcome, wrapped in an
   explicit evaluator-owned timeout distinct from the attempt's own timeout,
   a hung `runc` invocation must not make this evaluator's own "unconditional
   cleanup" guarantee unbounded. A timeout here is its own typed
   infrastructure failure (`containment_cleanup_did_not_return`), separate
   from a surviving descendant.
5. **Verification, not assumption:** the only fully authoritative signal that
   teardown succeeded is the per-attempt cgroup directory itself being gone
   (a successful `rmdir`, which `runc delete`'s own exit status must confirm),
   not merely the absence of a subsequent read. If the directory still exists
   (a delete that reported success but left it behind, or a race with this
   check), the backend requires two to three consecutive empty reads of
   `cgroup.procs`/`pids.current` before treating it as settled, rather than
   trusting one instantaneous point-in-time read. Any surviving process is
   `descendant_survived_containment_teardown`, a typed infrastructure
   failure, checked before any candidate status is assigned, the same
   discipline `run_candidate` already applies to `ExecutableStore` integrity
   failures.
6. **Only after step 5 confirms zero survivors** does this evaluator read the
   candidate's output files, via the existing `read_bounded_candidate_file`
   and `exact_output_set`, unmodified, at the output mount's host-side path.
   Those functions were written specifically to defend against a still-alive
   hostile process racing a symlink swap via `O_NOFOLLOW`-at-open; reading
   output before or concurrently with confirmed teardown would let a live
   process inside the not-yet-torn-down namespace still win exactly that
   race. Ordering the read strictly after verified teardown is what closes
   it, not the read function's own protections alone.

## Fail-closed matrix

| Condition | Result |
| --- | --- |
| `Boundary::SwarmContained` requested on non-Linux | `Unsupported`, before any process spawns |
| `runc` binary absent, unparseable version, or below the pinned minimum | `Unsupported` |
| `/sys/fs/cgroup` not cgroup v2, wrong driver, or not delegated at the pinned `linux.cgroupsPath` | `Unsupported` |
| `cgroup.kill` unavailable (pre-5.14 kernel) | `Unsupported`, never a silent fallback to an enumerate-then-signal kill |
| A namespace type fails to unshare inside `runc run` for a reason `detect_capabilities` cannot observe in advance (e.g. `unprivileged_userns_clone` disabled) | `InfrastructureFailed`, a known, accepted diagnostic-precision gap (see Capability contract), never a fallback boundary |
| Bundle generation fails (any evaluator-side error) | `InfrastructureFailed` |
| `runc run` or the contained process exits unsuccessfully | `InfrastructureFailed`, reason `contained_process_or_runtime_failed`; the runtime's forwarded status alone cannot attribute which side failed |
| Aggregate `cpu.stat` is missing after activation, malformed, ambiguous, or unavailable for the final exit sample | `InfrastructureFailed`, reason `candidate_cpu_accounting_failed` |
| Aggregate CPU usage reaches or exceeds the evaluator-owned allowance | `InfrastructureFailed`, reason `candidate_cpu_limit` |
| Freeze, atomic kill, or another teardown operation fails | `InfrastructureFailed`, reason `containment_teardown_failed` |
| `runc delete` (cleanup) does not return within its own timeout | `InfrastructureFailed`, reason `containment_cleanup_did_not_return` |
| Cleanup verification finds a surviving process, or the cgroup directory was not actually removed | `InfrastructureFailed`, reason `descendant_survived_containment_teardown` |
| Candidate output exceeds the configured cap | `Rejected` (unchanged from today) |
| Candidate process times out | `InfrastructureFailed`, reason `candidate_timeout` |

None of the containment-specific rows is a candidate rejection: a namespace or
cgroup failing to set up, or failing to tear down cleanly, is this
evaluator's boundary failing, not evidence about the candidate (invariant 3).

## Adversarial test matrix

Each requires a real Linux host or a sufficiently privileged Linux container,
noted per test where local verification is possible versus requires CI:

1. `setsid()` plus closed inherited pipes, the exact internal PR #18 non-claim. Must
   now be genuinely terminated, confirmed by cleanup verification finding an
   empty cgroup, not merely by the attempt not hanging.
2. Daemonization (double-fork, new session, detach from controlling terminal).
3. `SIGTERM`-resistant process (installs a handler that ignores it); confirm
   `cgroup.freeze` + `cgroup.kill` still ends it.
4. Fork-bomb against `pids.max` (accumulating variant), and a separate
   fork-then-immediately-exit flood (which never approaches `pids.current`'s
   ceiling but should still be bounded by aggregate cgroup CPU accounting),
   asserting the second variant's backstop actually holds, not merely assuming it.
5. Outbound network connection attempt: must fail with no route, not merely
   time out.
6. Write attempt outside the output mount, including at the evaluator's own
   working directory, the executable store's path if guessed, `/tmp`,
   `/dev/shm`, and `mount -o remount,rw` against a read-only bind mount.
7. Output flooding past the configured cap, at both the cgroup/mount layer and
   the existing evaluator-side byte cap.
8. `unshare -Ur` from inside the container, asserting the seccomp profile
   denies it, the specific adversary B9 regression test, since a namespace
   escape via a self-created nested user namespace would otherwise pass every
   other test in this matrix while defeating the empty capability sets.
9. Reading `/proc` from inside the container and asserting no pid outside the
   container's own tree is visible, the specific regression test for a
   bind-mounted-from-host `/proc`, which the PID namespace alone does not
   prevent if `/proc` is not also freshly mounted.
10. A symlink, FIFO, or device node named `candidate.pvfa`/`receipt.bin`
    planted in the output mount: the read must happen only after step 5 of
    Lifecycle confirms zero survivors, and must still reject a non-regular
    file exactly as `read_bounded_candidate_file` already does today.
11. Reading `/proc/<init-pid>/uid_map`/`gid_map` on a live attempt, asserting
    exactly one entry and that no entry maps to host uid/gid 0.
12. Writes to `cgroup.procs`/`cgroup.subtree_control`/`cgroup.type` from
    inside the container, asserting `EPERM`/`EACCES`, confirms the `cgroup`
    namespace and the lack of chown-to-container-uid are both doing their
    job, not merely declared.
13. Cleanup verification itself: assert a deliberately-orphaned process inside
    the namespace is caught as `descendant_survived_containment_teardown`
    rather than silently passing, so this check is proven to fire, not merely
    assumed to.
14. Capability detection: `Unsupported` on Darwin (this repository's own local
    development platform) with **no fallback execution attempted at all**,
    the single most direct test of "never silently fall back to the weaker
    boundary." Also: two consecutive attempts within one campaign where the
    second is run after simulating revoked cgroup delegation, confirming
    detection is re-run per attempt rather than cached from the first.

## Non-claims

- **Not a claim of VM-grade isolation.** Containers share the host kernel; a
  kernel or `runc` exploit is out of scope (adversary B8).
- **Not sufficient for public, arbitrary-code submission.** This closes the
  gap for a *controlled pilot* of a small, known set of agents on a host the
  evaluator's operator controls. Public submission needs the separately
  reviewed microVM design the plan itself defers.
- **Not a claim about side channels or concurrent measurement isolation.**
  Timing and cache-based inference is not addressed by namespace or cgroup
  boundaries. Nor is cache or memory-bandwidth contention between concurrent
  attempts: no cpuset policy is implemented, so initial campaigns are
  sequential.
- **Not a claim that namespace-creation feasibility is fully probed in
  advance.** `detect_capabilities` cannot observe every reason `runc run`
  might fail to unshare a requested namespace (disabled unprivileged
  userns, exhausted namespace count, an LSM policy). This narrows the
  `Unsupported` diagnostic to `InfrastructureFailed` in that specific case;
  it never permits a silent fallback boundary; see the Fail-closed matrix.
- **Not a claim that compilation is contained here.** This profile's rootfs is
  empty and accepts only a static worker. Agent-authored compilation requires
  the separate `BuildContained` profile and signed source-to-executable chain
  tracked by internal issue #34.
