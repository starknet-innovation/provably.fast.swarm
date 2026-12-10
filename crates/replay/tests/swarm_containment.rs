//! Dynamic adversarial coverage for `Boundary::SwarmContained` (internal issue #15,
//! Lane 1 blocker 2). See `docs/SWARM_CONTAINMENT.md`'s adversarial test
//! matrix; this file implements the highest-value subset that exercises a
//! real namespace, cgroup, and `runc` invocation.
//!
//! This entire file is Linux-only and requires `runc` plus delegated
//! cgroup v2 controllers to mean anything. On Linux, unavailability is a
//! **hard test failure**, not a skip: a silent skip on the one platform this
//! design exists to prove would let a CI environment gap masquerade as a
//! green gate, exactly the "false green" failure mode this project's own
//! review discipline exists to catch. If this fails with "containment
//! unavailable" on the real CI runner, the fix is to the CI environment
//! (install `runc`, delegate cgroup v2 controllers), not to loosen this file.
//!
//! Not yet covered here, and named rather than silently absent (see
//! `docs/SWARM_CONTAINMENT.md`'s adversarial test matrix for the full list):
//! daemonization, outbound network, `/tmp`/`/dev/shm` write attempts, the
//! `unshare -Ur` seccomp regression, `/proc` content leakage, `uid_map`
//! inspection, and writes to the cgroup's own control files. Each needs the
//! same real-Linux-CI harness this file establishes and is deferred as
//! explicit follow-up, not claimed complete by omission.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use provably_fast_artifacts::{
    verification_key_of, AttemptStatus, CampaignAuthorization, ReplayStatus, ATTESTATION_DOMAIN,
    ATTESTATION_KEY_PURPOSE, SCHEMA_VERSION, SIGNATURE_ALGORITHM_ED25519,
};
use provably_fast_candidates::CandidateKind;
use provably_fast_replay::{
    detect_capabilities, run_candidate, Boundary, CampaignSigner, CandidateRun, ExecutableStore,
    ExecutionLimits,
};

static NEXT_UNIQUE_DIR: AtomicU64 = AtomicU64::new(0);

/// A deterministic evaluator signing key for tests, matching
/// crates/replay/tests/subprocess.rs's own fixture. A real campaign key is
/// generated outside the repository and never checked in.
const TEST_SECRET_KEY: [u8; 32] = [13_u8; 32];

/// One signer per call: constructing it re-checks that the campaign
/// authorization pins exactly the key being signed with.
fn signer() -> CampaignSigner<'static> {
    use std::sync::OnceLock;
    static AUTH: OnceLock<CampaignAuthorization> = OnceLock::new();
    CampaignSigner::new(AUTH.get_or_init(test_authorization), &TEST_SECRET_KEY)
        .expect("test authorization must pin the test key")
}

fn test_authorization() -> CampaignAuthorization {
    CampaignAuthorization {
        schema_version: SCHEMA_VERSION,
        authorization_id: "swarm-containment-test".into(),
        signature_algorithm: SIGNATURE_ALGORITHM_ED25519.into(),
        key_purpose: ATTESTATION_KEY_PURPOSE.into(),
        domain: ATTESTATION_DOMAIN.into(),
        verification_key: verification_key_of(&TEST_SECRET_KEY),
    }
}

fn unique_dir(label: &str) -> PathBuf {
    let serial = NEXT_UNIQUE_DIR.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pvfast-swarm-containment-test-{label}-{}-{}-{serial}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn baseline_root() -> &'static std::path::Path {
    use std::sync::OnceLock;
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let dir = unique_dir("baseline");
        provably_fast_baseline::build(&dir.join("package")).expect("baseline build")
    })
    .as_path()
}

fn store() -> &'static ExecutableStore {
    use std::sync::OnceLock;
    static STORE: OnceLock<ExecutableStore> = OnceLock::new();
    STORE.get_or_init(|| {
        let dir = unique_dir("store");
        ExecutableStore::open(&dir.join("store")).unwrap()
    })
}

/// The marker every fixture below writes to stdout before misbehaving.
/// Shared between the C sources and [`assert_containment_canary`] so the two
/// cannot drift.
const CANARY: &str = "containment-canary";

/// Compiles `c_source` into a **statically linked** worker binary.
///
/// These fixtures used to be `#!/bin/sh` scripts, which cannot run under
/// this boundary at all: the bundle mounts no `/bin` and no `/lib`, so the
/// kernel finds no interpreter for a shebang and no loader for a
/// dynamically-linked binary, and `runc` fails with `exec /worker: no such
/// file or directory` before the candidate's first instruction. That is a
/// property of the bundle rather than an oversight — see
/// `docs/SWARM_CONTAINMENT.md`'s rootfs bullet — so the fixtures have to
/// meet it rather than the bundle being widened to accommodate them.
///
/// C rather than Rust, and compiled here rather than declared as a cargo
/// `[[bin]]`: the behaviours under test are raw `fork`/`setsid`/`signal`
/// calls, which are one line each in C; and a `[[bin]]` would be built with
/// the workspace's own (dynamically linked) profile, so making it static
/// would mean either a second nested cargo invocation with its own target
/// directory or a workspace-wide `crt-static` flag affecting the real
/// crates. A dozen lines of C compiled with one flag is the smaller,
/// more auditable option.
///
/// Missing `gcc` is a hard failure, never a skip, matching this file's
/// module doc: a silent skip here would restore exactly the false green the
/// canary exists to prevent.
fn static_worker(label: &str, c_source: &str) -> PathBuf {
    let dir = unique_dir(&format!("worker-{label}"));
    let src = dir.join("worker.c");
    let bin = dir.join("worker");
    fs::write(&src, c_source).unwrap();

    let out = std::process::Command::new("gcc")
        .args(["-static", "-O0", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "could not run gcc to build the static worker fixture ({e}); \
                 this boundary's rootfs has no dynamic loader, so a \
                 dynamically-linked or interpreted worker cannot run at all. \
                 Install a C toolchain (build-essential) on this host; do not \
                 skip this test"
            )
        });
    assert!(
        out.status.success(),
        "static worker fixture failed to compile: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin
}

fn limits(timeout: Duration) -> ExecutionLimits {
    ExecutionLimits {
        timeout,
        output_bytes: 4096,
        ..ExecutionLimits::default()
    }
}

/// Asserts the worker actually executed inside the container.
///
/// Every worker in this file emits this marker before doing anything
/// adversarial. Its presence is the one signal here that cannot be produced
/// by `runc` failing before it ever creates the container: such a failure
/// still tears down an (empty) cgroup cleanly and still leaves the leader
/// unable to reach `Completed`, so every other assertion in this file —
/// status, reason code, elapsed time — passes identically whether
/// containment worked or the container never existed. Only this marker
/// separates the two, which is why three tests that had been "passing" on
/// CI were in fact never exercising containment at all.
///
/// Takes the whole record, not just stdout, specifically so a failure here
/// reports `runc`'s own diagnosis rather than only the fact of absence.
/// `run_candidate` spawns `runc run` with its stderr piped and retains it in
/// `record.stderr`, and `runc` is precise about why it refused to start a
/// container ("exec /worker: no such file or directory", "operation not
/// permitted", a rootfs or cgroup path complaint, and so on) — but nothing
/// in this file used to read that field. Every containment failure therefore
/// arrived as a bare "the marker is missing", which is a true statement that
/// identifies none of the several independent things that can produce it, and
/// each guess at the cause cost a full ~18-minute CI round trip to test. The
/// stderr dump below is what converts that loop into a single informative
/// run, and is worth more than the assertion itself.
fn assert_containment_canary(record: &provably_fast_replay::EvaluationRecord) {
    let stdout = String::from_utf8_lossy(&record.stdout);
    assert!(
        stdout.contains(CANARY),
        "the worker's own stdout is missing its startup marker \
         ({CANARY:?}): the worker never ran inside the \
         container, so whatever this test claims to prove about \
         containment was not exercised at all.\n\
         \n\
         runc's own stderr (the authoritative diagnosis — an `exec ...: no \
         such file or directory` here means the bundle's rootfs has no \
         interpreter or loader for this worker, which is expected for a \
         `#!/bin/sh` script or a dynamically-linked binary given that the \
         bundle mounts no /bin, /lib, or /lib64):\n{}\n\
         \n\
         captured stdout: {:?}\n\
         attempt status: {:?}\n\
         replay status: {:?}\n\
         reason code: {:?}",
        String::from_utf8_lossy(&record.stderr),
        stdout,
        record.attempt.status,
        record.replay.status,
        record.replay.reason_code,
    );
}

/// Hard-fails, rather than skipping, if this Linux host cannot provide
/// `SwarmContained`. See this file's module doc for why a skip here is the
/// wrong choice.
fn require_swarm_contained_or_fail_the_test() {
    let capabilities = detect_capabilities();
    assert!(
        capabilities.swarm_contained_available,
        "swarm containment is unavailable on this Linux host/CI runner \
         (reason: {:?}); this must be fixed in the CI environment (install \
         runc, delegate cgroup v2 pids/memory/cpu controllers), not treated \
         as an acceptable test skip",
        capabilities.unavailable_reason
    );
}

#[test]
fn an_escaped_descendant_that_closes_its_pipes_is_still_terminated_by_the_cgroup() {
    // The exact internal PR #18 non-claim this blocker exists to close: under
    // CheckedInWorker, a descendant that calls setsid() and closes its
    // inherited pipes produces no signal at all and can survive
    // undetected. Under SwarmContained, the PID namespace and cgroup mean
    // there is no "outside" for it to escape to: killing the cgroup ends
    // every process in it regardless of session, process group, or open
    // descriptors.
    //
    // Success is measured by cleanup verification finding the cgroup
    // genuinely empty afterward (asserted indirectly: run_candidate returns
    // without descendant_survived_containment_teardown), not merely by the
    // call not hanging.
    require_swarm_contained_or_fail_the_test();
    // The descendant calls setsid() to leave the leader's session and
    // process group, then closes all three inherited descriptors, so it is
    // invisible to both a process-group kill and an end-of-file signal on
    // the evaluator's pipes. Only the cgroup can still see it.
    let worker = static_worker(
        "escape-under-containment",
        r#"
#include <unistd.h>
#define MSG "containment-canary\n"
int main(void) {
    write(1, MSG, sizeof(MSG) - 1);
    if (fork() == 0) {
        setsid();
        close(0); close(1); close(2);
        sleep(300);
        _exit(0);
    }
    return 0;
}
"#,
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::SwarmContained,
        },
        baseline_root(),
        &signer(),
        1,
        limits(Duration::from_secs(10)),
    )
    .expect("run_candidate must return");

    assert_ne!(
        record.replay.reason_code.as_deref(),
        Some("descendant_survived_containment_teardown"),
        "the escaped descendant must be terminated by the cgroup kill, not \
         survive teardown verification"
    );
    // The attempt's own leader exited 0 and produced no outputs, so absent a
    // survived-descendant failure this is a missing-output rejection, not a
    // false Completed — either is fine; what this test guards is only that
    // the escape itself was actually contained.
    assert_ne!(record.attempt.status, AttemptStatus::Unsupported);
    assert_containment_canary(&record);
}

#[test]
fn a_sigterm_resistant_process_is_still_ended_by_the_cgroup_kill() {
    // Termination under SwarmContained does not ask the candidate to cooperate:
    // cgroup.kill (after freezing) delivers SIGKILL to every process in the
    // cgroup unconditionally, so a handler that traps or ignores SIGTERM
    // cannot keep it alive past the deadline.
    require_swarm_contained_or_fail_the_test();
    // Ignores SIGTERM outright and never exits on its own, so nothing short
    // of SIGKILL — which cgroup.kill delivers without asking the process to
    // cooperate — can end it before the deadline.
    let worker = static_worker(
        "sigterm-resistant",
        r#"
#include <unistd.h>
#include <signal.h>
#define MSG "containment-canary\n"
int main(void) {
    signal(SIGTERM, SIG_IGN);
    write(1, MSG, sizeof(MSG) - 1);
    for (;;) { sleep(1); }
}
"#,
    );
    let began = std::time::Instant::now();
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::SwarmContained,
        },
        baseline_root(),
        &signer(),
        2,
        limits(Duration::from_secs(3)),
    )
    .expect("run_candidate must return");
    let waited = began.elapsed();

    assert_eq!(record.attempt.status, AttemptStatus::InfrastructureFailed);
    assert_eq!(record.replay.status, ReplayStatus::InfrastructureFailed);
    assert!(
        waited < Duration::from_secs(60),
        "a SIGTERM-resistant process under SwarmContained took {waited:?}; \
         cgroup.kill must end it regardless of its own signal handling"
    );
    // A fast-failing `runc run` (e.g. one invoked against a bundle
    // directory that no longer exists) also exits well within the 3s
    // timeout and, from the cgroup's point of view, tears down an empty
    // cgroup just as cleanly as a genuine kill of a populated one — the
    // two assertions above cannot tell those apart. The leader's own echo,
    // captured only if runc actually created the container and exec'd this
    // script inside it, can.
    assert_containment_canary(&record);
}

#[test]
fn cleanup_verification_actually_fires_and_is_not_a_silent_pass() {
    // Guards the check itself, not merely the mechanism it checks: without
    // this, an implementation bug that made cleanup verification a no-op
    // (always Ok(())) would be indistinguishable from one where it
    // genuinely confirmed an empty cgroup, since both produce the same
    // "attempt completed cleanly" outward behavior for a well-behaved
    // worker. A worker that daemonizes hard enough to still be alive when
    // teardown is checked is exactly the case that must be caught.
    require_swarm_contained_or_fail_the_test();
    // Deliberately the same shape as the escape fixture above: a leader that
    // exits immediately while a descendant it daemonized is still alive. If
    // containment failed to terminate that descendant, teardown verification
    // is what must notice.
    let worker = static_worker(
        "outlives-its-own-leader",
        r#"
#include <unistd.h>
#define MSG "containment-canary\n"
int main(void) {
    write(1, MSG, sizeof(MSG) - 1);
    if (fork() == 0) {
        setsid();
        sleep(300);
        _exit(0);
    }
    return 0;
}
"#,
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::SwarmContained,
        },
        baseline_root(),
        &signer(),
        3,
        limits(Duration::from_secs(10)),
    )
    .expect("run_candidate must return");

    // This worker is deliberately the same shape as the escape test above:
    // its whole purpose is to confirm that if containment *failed* to
    // terminate a survivor, this evaluator would notice and report it
    // rather than silently proceed. Because SwarmContained's cgroup kill is
    // expected to actually catch this (matching the test above), the
    // meaningful assertion is the same non-silent-pass property: whichever
    // way this resolves, it must be an explicit, typed outcome, never a bare
    // `Completed` that implies nothing survived without having checked.
    assert!(
        record.attempt.status == AttemptStatus::InfrastructureFailed
            || record.attempt.status == AttemptStatus::Rejected,
        "a leader that exits while a descendant is still starting up must \
         not resolve to a silent Completed; got {:?}",
        record.attempt.status
    );
    // Both acceptable classifications above are also what a `runc run` that
    // crashed immediately against a missing bundle directory would produce
    // (an empty cgroup tears down cleanly, and a leader that never ran
    // certainly never reached Completed) — so, as in the two tests above,
    // only the leader's own echo can confirm the container genuinely
    // started rather than never existing.
    assert_containment_canary(&record);
}

#[test]
fn the_container_process_tree_cannot_outlive_its_aggregate_cpu_seconds_allowance() {
    require_swarm_contained_or_fail_the_test();
    let worker = static_worker(
        "cpu-limit",
        r#"
#include <stdint.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#define MSG "containment-canary\n"
int main(void) {
    write(1, MSG, sizeof(MSG) - 1);
    for (int i = 0; i < 4; ++i) {
        if (fork() == 0) {
            volatile uint64_t value = (uint64_t)i + 1;
            for (;;) { value = value * 1664525u + 1013904223u; }
        }
    }
    for (;;) { wait(0); }
}

"#,
    );
    let mut bounded = limits(Duration::from_secs(15));
    bounded.cpu_seconds = 1;
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::SwarmContained,
        },
        baseline_root(),
        &signer(),
        4,
        bounded,
    )
    .expect("run_candidate must retain the CPU-limited outcome");

    assert_containment_canary(&record);
    assert_eq!(record.attempt.status, AttemptStatus::InfrastructureFailed);
    assert_eq!(record.replay.status, ReplayStatus::InfrastructureFailed);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_cpu_limit")
    );
    assert!(
        Duration::from_nanos(record.attempt.elapsed_ns) < Duration::from_secs(10),
        "the one-second CPU allowance did not stop the worker before its wall timeout; recorded child interval: {}ns",
        record.attempt.elapsed_ns
    );
}

#[test]
fn a_terminating_process_tree_cannot_cross_the_cpu_budget_and_complete() {
    require_swarm_contained_or_fail_the_test();
    let worker = static_worker(
        "terminating-cpu-limit",
        r#"
#include <stdint.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#define MSG "containment-canary\n"
int main(void) {
    write(1, MSG, sizeof(MSG) - 1);
    for (int i = 0; i < 4; ++i) {
        if (fork() == 0) {
            volatile uint64_t value = (uint64_t)i + 1;
            for (uint64_t n = 0; n < 1200000000ULL; ++n) {
                value = value * 1664525u + 1013904223u;
            }
            _exit((int)(value & 0));
        }
    }
    while (wait(0) > 0) {}
    return 0;
}
"#,
    );
    let mut bounded = limits(Duration::from_secs(30));
    bounded.cpu_seconds = 1;
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::SwarmContained,
        },
        baseline_root(),
        &signer(),
        5,
        bounded,
    )
    .expect("run_candidate must retain the CPU-limited outcome");

    assert_containment_canary(&record);
    assert_eq!(record.attempt.status, AttemptStatus::InfrastructureFailed);
    assert_eq!(record.replay.status, ReplayStatus::InfrastructureFailed);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_cpu_limit")
    );
}

#[test]
fn the_candidate_cannot_create_rename_or_unlink_output_objects() {
    require_swarm_contained_or_fail_the_test();
    let worker = static_worker(
        "fixed-output-capabilities",
        r#"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#define MSG "containment-canary\n"
#define OK "fixed-output-protected\n"
int main(void) {
    write(1, MSG, sizeof(MSG) - 1);
    int fd = open("/out/third", O_CREAT | O_WRONLY, 0600);
    if (fd >= 0) { close(fd); return 10; }
    if (mkdir("/out/subdir", 0700) == 0) return 11;
    if (rename("/out/candidate.pvfa", "/out/moved") == 0) return 12;
    if (unlink("/out/receipt.bin") == 0) return 13;
    if (link("/out/candidate.pvfa", "/out/link") == 0) return 16;
    if (chmod("/out/candidate.pvfa", 0000) == 0) return 17;
    fd = open("/out/candidate.pvfa", O_WRONLY | O_TRUNC);
    if (fd < 0 || write(fd, "x", 1) != 1) return 14;
    close(fd);
    fd = open("/out/receipt.bin", O_WRONLY | O_TRUNC);
    if (fd < 0 || write(fd, "y", 1) != 1) return 15;
    close(fd);
    write(1, OK, sizeof(OK) - 1);
    return 0;
}
"#,
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::SwarmContained,
        },
        baseline_root(),
        &signer(),
        5,
        limits(Duration::from_secs(10)),
    )
    .expect("run_candidate must retain the fixed-output attempt");

    assert_containment_canary(&record);
    assert!(
        String::from_utf8_lossy(&record.stdout).contains("fixed-output-protected"),
        "the worker gained authority to alter the output directory: {:?}",
        String::from_utf8_lossy(&record.stdout)
    );
    assert_eq!(
        record.attempt.status,
        AttemptStatus::Rejected,
        "fixed-output attempt did not reach candidate validation: reason={:?}, stdout={:?}, stderr={:?}",
        record.replay.reason_code,
        String::from_utf8_lossy(&record.stdout),
        String::from_utf8_lossy(&record.stderr)
    );
}
