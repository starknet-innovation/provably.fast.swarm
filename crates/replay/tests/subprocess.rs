//! Real subprocess adversarial coverage for `run_candidate` (internal issue #15).
//!
//! `run_candidate` always invokes its worker as
//! `<kind.id()> <base-source-sha256> <output>`, where `kind` is a closed
//! `CandidateKind` a caller cannot use to smuggle an arbitrary scenario
//! selector into argv. Every misbehavior below is therefore selected by the
//! *content* of a tiny POSIX shell script staged as the worker, not by an
//! argument. The one case needing the real production candidate contract
//! (the valid-worker path) uses the `adversarial-worker` fixture binary,
//! which delegates straight into `provably_fast_candidates::run_to_directory`
//! for a real, recognized `CandidateKind`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static SERIAL: Mutex<()> = Mutex::new(());

/// This file's tests spawn and time real subprocesses, sharing the host's
/// CPU with each other and with this crate's other Stwo-heavy tests when run
/// in parallel by cargo's default test harness; under load that contention
/// can push even a trivial script's fork+exec past a generous multi-second
/// timeout. Serializing this file's own process-spawning sections removes
/// that self-contention without adding a testing-framework dependency: wall
/// time for the whole file stays a few seconds, since each spawn is fast once
/// uncontended. A poisoned lock (from a prior panicking test) must not fail
/// every subsequent test in the file, so poisoning is deliberately ignored.
fn serial_guard() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

use provably_fast_artifacts::verification_key_of;
use provably_fast_artifacts::{
    AttemptStatus, CampaignAuthorization, ReplayStatus, ATTESTATION_DOMAIN,
    ATTESTATION_KEY_PURPOSE, SCHEMA_VERSION, SIGNATURE_ALGORITHM_ED25519,
};
use provably_fast_candidates::CandidateKind;
use provably_fast_replay::{
    run_candidate, Boundary, CampaignSigner, CandidateRun, ExecutableStore, ExecutionLimits,
};

/// A deterministic evaluator signing key for tests. A real campaign key is
/// generated outside the repository and never checked in; this one exists so
/// every attempt in these tests is genuinely signed rather than exempted.
const TEST_SECRET_KEY: [u8; 32] = [11_u8; 32];

/// One signer per call: constructing it re-checks that the campaign
/// authorization pins exactly the key being signed with.
fn signer() -> CampaignSigner<'static> {
    static AUTH: OnceLock<CampaignAuthorization> = OnceLock::new();
    CampaignSigner::new(AUTH.get_or_init(test_authorization), &TEST_SECRET_KEY)
        .expect("test authorization must pin the test key")
}

fn test_authorization() -> CampaignAuthorization {
    CampaignAuthorization {
        schema_version: SCHEMA_VERSION,
        authorization_id: "subprocess-test".into(),
        signature_algorithm: SIGNATURE_ALGORITHM_ED25519.into(),
        key_purpose: ATTESTATION_KEY_PURPOSE.into(),
        domain: ATTESTATION_DOMAIN.into(),
        verification_key: verification_key_of(&TEST_SECRET_KEY),
    }
}

static NEXT_UNIQUE_DIR: AtomicU64 = AtomicU64::new(0);

/// A fresh directory guaranteed not to collide with a concurrent call to this
/// function from another test in this binary. Nanosecond timestamps alone are
/// not a sufficient disambiguator across threads (two calls can observe the
/// same tick), so a per-call atomic serial is included too, matching the
/// library's own `fresh_output_dir()`.
fn unique_dir(label: &str) -> PathBuf {
    let serial = NEXT_UNIQUE_DIR.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pvfast-replay-subprocess-test-{label}-{}-{}-{serial}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

/// One reconstructed baseline package, built once and shared read-only across
/// every test in this file: building it runs a real Stwo proof and is far too
/// expensive to repeat per test.
fn baseline_root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let dir = unique_dir("baseline");
        provably_fast_baseline::build(&dir.join("package")).expect("baseline build")
    })
    .as_path()
}

/// One executable store shared across every test in this file. Concurrent
/// `stage()` calls (including for identical content, i.e. a shared digest
/// path) are safe by construction: a losing racer's `hard_link` fails with
/// `AlreadyExists` and falls back to independently re-verifying the winner's
/// object, which is the exact race path the store is designed to handle.
fn store() -> &'static ExecutableStore {
    static STORE: OnceLock<ExecutableStore> = OnceLock::new();
    STORE.get_or_init(|| {
        let dir = unique_dir("store");
        ExecutableStore::open(&dir.join("store")).unwrap()
    })
}

/// Writes a POSIX shell script (its content selects the adversarial
/// behavior, since `run_candidate` fixes every other input) and returns its
/// absolute path. The source file's own permissions do not matter: only the
/// store's staged, read+execute-only copy is ever run.
fn shell_worker(label: &str, body: &str) -> PathBuf {
    let dir = unique_dir(&format!("script-{label}"));
    let path = dir.join("worker.sh");
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    path
}

fn adversarial_worker_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_adversarial-worker"))
}

fn limits(timeout: Duration, output_bytes: usize) -> ExecutionLimits {
    ExecutionLimits {
        timeout,
        output_bytes,
        ..ExecutionLimits::default()
    }
}

/// `ExecutionLimits::default()` (60s wall clock, 30 CPU-seconds) is sized for
/// a real candidate's expected release-mode performance. The two tests below
/// run the `adversarial-worker` fixture, which performs a real Stwo proof at
/// the pinned workload through whatever profile `cargo test` itself was
/// built with — debug, unless `--release` is passed — and a debug-mode proof
/// at this workload does not finish inside the default bounds. Overriding
/// both the wall-clock and CPU bounds here is a test-only accommodation for
/// that build-profile mismatch; it does not touch the production default.
fn generous_limits_for_a_real_debug_mode_stwo_proof() -> ExecutionLimits {
    ExecutionLimits {
        timeout: Duration::from_secs(900),
        cpu_seconds: 900,
        ..ExecutionLimits::default()
    }
}

fn wait_until_dead(pid: i32, tries: u32) -> bool {
    for _ in 0..tries {
        // SAFETY: signal 0 performs no action beyond an existence check.
        if unsafe { libc::kill(pid, 0) } != 0 {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn valid_worker_produces_a_completed_attempt() {
    let _serial = serial_guard();
    let record = run_candidate(
        store(),
        &adversarial_worker_binary(),
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        1,
        generous_limits_for_a_real_debug_mode_stwo_proof(),
    )
    .expect("run_candidate should not hard-error on a valid worker");
    assert_eq!(record.attempt.status, AttemptStatus::Completed);
    assert_eq!(record.replay.status, ReplayStatus::Valid);
    assert!(record.replay.reason_code.is_none());
}

#[test]
fn identical_worker_content_yields_the_same_recorded_executable_identity() {
    let _serial = serial_guard();
    // The recorded identity tracks content, derived by the store; nothing in
    // run_candidate's signature lets a caller supply it directly.
    let first = run_candidate(
        store(),
        &adversarial_worker_binary(),
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        2,
        generous_limits_for_a_real_debug_mode_stwo_proof(),
    )
    .unwrap();
    let second = run_candidate(
        store(),
        &adversarial_worker_binary(),
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        3,
        generous_limits_for_a_real_debug_mode_stwo_proof(),
    )
    .unwrap();
    assert_eq!(first.attempt.executable, second.attempt.executable);

    let crash_worker = shell_worker("distinct-content", "exit 9");
    let distinct = run_candidate(
        store(),
        &crash_worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        4,
        limits(Duration::from_secs(5), 4096),
    )
    .unwrap();
    assert_ne!(first.attempt.executable, distinct.attempt.executable);
}

#[test]
fn crash_is_infrastructure_failed_never_rejected() {
    let _serial = serial_guard();
    let worker = shell_worker("crash", "exit 7");
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        10,
        limits(Duration::from_secs(5), 4096),
    )
    .unwrap();
    assert_eq!(record.attempt.status, AttemptStatus::InfrastructureFailed);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_crash")
    );
}

#[test]
fn a_manifest_written_before_a_crash_is_still_retained() {
    let _serial = serial_guard();
    // A worker that successfully writes a complete manifest and then
    // crashes for an unrelated reason left real evidence of what it
    // declared. The output directory is deleted after this call returns, so
    // if this record does not retain those bytes now, they are gone
    // permanently - unlike the malformed-manifest and oversized-file
    // rejection paths, which already retain whatever was actually read.
    let worker = shell_worker(
        "crash-after-manifest",
        r#"printf 'dummy-manifest' > "$3/candidate.pvfa"
exit 7"#,
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        51,
        limits(Duration::from_secs(5), 4096),
    )
    .unwrap();
    assert_eq!(record.attempt.status, AttemptStatus::InfrastructureFailed);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_crash")
    );
    assert_eq!(record.candidate_manifest, b"dummy-manifest");
}

#[test]
fn death_by_uncaught_signal_is_also_infrastructure_failed() {
    let _serial = serial_guard();
    // `kill -ABRT $$` terminates the script's own process via the default
    // disposition for SIGABRT, exercising a signal-death exit status rather
    // than a plain nonzero return code ("unexpected process state").
    let worker = shell_worker("abort-signal", "kill -ABRT $$");
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        11,
        limits(Duration::from_secs(5), 4096),
    )
    .unwrap();
    assert_eq!(record.attempt.status, AttemptStatus::InfrastructureFailed);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_crash")
    );
}

#[test]
fn timeout_kills_the_whole_process_group_including_grandchildren() {
    let _serial = serial_guard();
    // The marker path is embedded directly into the script text and points
    // outside run_candidate's own output directory (which is removed before
    // this function returns): the grandchild's pid must still be observable
    // after cleanup for this test to check that it was actually killed.
    let marker_dir = unique_dir("grandchild-marker");
    let marker = marker_dir.join("pid");
    let worker = shell_worker(
        "grandchild",
        &format!(
            "( echo $$ > \"{path}\"; exec sleep 3600 ) &\nexec sleep 3600",
            path = marker.display()
        ),
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        12,
        // Generous relative to the trivial script this exercises: this
        // suite's sibling tests run real Stwo proving concurrently, which can
        // delay this test's own fork+exec and scheduling by more than a
        // second under contention. A tight bound here would flake on that
        // contention rather than testing the group-kill invariant this test
        // exists to check.
        limits(Duration::from_millis(5000), 4096),
    )
    .unwrap();
    assert_eq!(record.attempt.status, AttemptStatus::InfrastructureFailed);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_timeout")
    );

    for _ in 0..100 {
        if marker.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid_text =
        fs::read_to_string(&marker).expect("grandchild must have written its pid before exiting");
    let grandchild_pid: i32 = pid_text.trim().parse().expect("pid file must hold a pid");
    assert!(
        wait_until_dead(grandchild_pid, 100),
        "grandchild pid {grandchild_pid} survived the timeout's process-group kill"
    );
}

#[test]
fn stdout_overflow_is_rejected_with_a_typed_reason() {
    let _serial = serial_guard();
    let worker = shell_worker(
        "stdout-flood",
        // Exceed the 4 KiB ceiling without racing the independent wall-clock
        // limit on a loaded host.
        r#"dd if=/dev/zero bs=8192 count=2 2>/dev/null"#,
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        20,
        limits(Duration::from_secs(10), 4096),
    )
    .unwrap();
    assert_eq!(
        record.attempt.status,
        AttemptStatus::Rejected,
        "unexpected reason: {:?}",
        record.replay.reason_code
    );
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_output_limit")
    );
}

#[test]
fn a_manifest_written_before_a_stdout_overflow_is_still_retained() {
    let _serial = serial_guard();
    // Same property as a_manifest_written_before_a_crash_is_still_retained,
    // for the sibling output-limit rejection path: a worker that wrote a
    // complete manifest before its own stdout overflowed left real
    // evidence, and the output directory is deleted right after this call
    // returns.
    let worker = shell_worker(
        "stdout-flood-after-manifest",
        r#"printf 'dummy-manifest' > "$3/candidate.pvfa"
dd if=/dev/zero bs=8192 count=2 2>/dev/null"#,
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        52,
        limits(Duration::from_secs(10), 4096),
    )
    .unwrap();
    assert_eq!(record.attempt.status, AttemptStatus::Rejected);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_output_limit")
    );
    assert_eq!(record.candidate_manifest, b"dummy-manifest");
}

#[test]
fn stderr_overflow_is_rejected_with_a_typed_reason() {
    let _serial = serial_guard();
    let worker = shell_worker(
        // Redirection order matters: `1>&2` must come first so stdout is
        // duplicated to stderr's *original* target before that target is
        // itself replaced by `2>/dev/null` (dd's own status messages, not
        // its data, go to stderr by default).
        "stderr-flood",
        r#"dd if=/dev/zero bs=8192 count=2 1>&2 2>/dev/null"#,
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        21,
        limits(Duration::from_secs(10), 4096),
    )
    .unwrap();
    assert_eq!(record.attempt.status, AttemptStatus::Rejected);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_output_limit")
    );
}

#[test]
fn extra_output_file_is_rejected() {
    let _serial = serial_guard();
    let worker = shell_worker(
        "extra-file",
        r#"printf 'dummy-manifest' > "$3/candidate.pvfa"
printf 'dummy-receipt' > "$3/receipt.bin"
printf 'unexpected' > "$3/extra.bin""#,
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        30,
        limits(Duration::from_secs(5), 4096),
    )
    .unwrap();
    assert_eq!(record.attempt.status, AttemptStatus::Rejected);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_output_set")
    );
}

#[test]
fn missing_output_file_is_rejected() {
    let _serial = serial_guard();
    let worker = shell_worker(
        "missing-file",
        r#"printf 'dummy-manifest' > "$3/candidate.pvfa""#,
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        31,
        limits(Duration::from_secs(5), 4096),
    )
    .unwrap();
    assert_eq!(record.attempt.status, AttemptStatus::Rejected);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_output_set")
    );
    // The worker wrote a complete manifest even though the missing
    // receipt.bin makes the overall output set non-conforming; that real
    // evidence must still be retained.
    assert_eq!(record.candidate_manifest, b"dummy-manifest");
}

#[test]
fn malformed_manifest_is_rejected() {
    let _serial = serial_guard();
    let worker = shell_worker(
        "malformed-manifest",
        r#"printf 'not-a-valid-artifact-encoding' > "$3/candidate.pvfa"
printf 'dummy-receipt' > "$3/receipt.bin""#,
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        32,
        limits(Duration::from_secs(5), 4096),
    )
    .unwrap();
    assert_eq!(record.attempt.status, AttemptStatus::Rejected);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("malformed_candidate_manifest")
    );
}

#[test]
fn oversized_manifest_is_rejected_before_allocation() {
    let _serial = serial_guard();
    // 9 MiB, one MiB past MAX_CANDIDATE_OUTPUT_BYTES (8 MiB).
    let worker = shell_worker(
        "oversized-manifest",
        r#"dd if=/dev/zero of="$3/candidate.pvfa" bs=1048576 count=9 2>/dev/null
printf 'dummy-receipt' > "$3/receipt.bin""#,
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        40,
        limits(Duration::from_secs(15), 8 * 1024 * 1024),
    )
    .unwrap();
    assert_eq!(record.attempt.status, AttemptStatus::Rejected);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_output_oversized")
    );
}

#[test]
fn oversized_receipt_is_rejected_before_allocation() {
    let _serial = serial_guard();
    let worker = shell_worker(
        "oversized-receipt",
        r#"printf 'dummy-manifest' > "$3/candidate.pvfa"
dd if=/dev/zero of="$3/receipt.bin" bs=1048576 count=9 2>/dev/null"#,
    );
    let record = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        41,
        limits(Duration::from_secs(15), 8 * 1024 * 1024),
    )
    .unwrap();
    assert_eq!(record.attempt.status, AttemptStatus::Rejected);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_output_oversized")
    );
    // The manifest was already read successfully before the receipt read
    // failed; it is real evidence of what the candidate declared and must be
    // attested, not silently discarded because a later file in the same
    // outcome was rejected.
    assert_eq!(record.candidate_manifest, b"dummy-manifest");
}

#[test]
fn output_bytes_above_the_candidate_output_ceiling_is_rejected() {
    // has_an_oversized_buffer (crates/replay/src/lib.rs) treats
    // MAX_CANDIDATE_OUTPUT_BYTES as the one global ceiling every retained
    // buffer respects, stdout/stderr included - that is only true if
    // output_bytes itself can never be configured above it. Without this
    // check, a caller configuring a larger output_bytes could produce a
    // genuinely valid record that record_is_self_consistent would then
    // wrongly reject as oversized.
    let worker = shell_worker("output-bytes-ceiling", "exit 0");
    let result = run_candidate(
        store(),
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        50,
        limits(
            Duration::from_secs(5),
            provably_fast_replay::MAX_CANDIDATE_OUTPUT_BYTES + 1,
        ),
    );
    assert!(matches!(
        result,
        Err(provably_fast_replay::ReplayError::InvalidInput(_))
    ));
}

fn pvfast_run_dir_count() -> usize {
    fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("pvfast-run-"))
        .count()
}

#[test]
fn temporary_output_directory_does_not_survive_any_outcome() {
    let _serial = serial_guard();
    // run_candidate's fresh_output_dir() is removed on drop for every return
    // path (success, crash, timeout, rejection). This is checked as an
    // eventually-settling count rather than a strict immediate before/after
    // equality: this test's siblings run concurrently in the same process
    // and share the same system temp directory, so a transient extra entry
    // from a sibling's own in-flight run_candidate call is expected and must
    // not be mistaken for a leak from this test's own two calls. A genuine
    // leak, unlike a sibling's transient entry, never disappears, so it is
    // still caught by the timeout below.
    let before = pvfast_run_dir_count();

    let crash_worker = shell_worker("cleanup-crash", "exit 3");
    let _ = run_candidate(
        store(),
        &crash_worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        50,
        limits(Duration::from_secs(5), 4096),
    )
    .unwrap();

    let hang_worker = shell_worker("cleanup-timeout", "exec sleep 3600");
    let _ = run_candidate(
        store(),
        &hang_worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline_root(),
        &signer(),
        51,
        limits(Duration::from_millis(200), 4096),
    )
    .unwrap();

    // The window must comfortably outlast this file's slowest sibling test
    // (the grandchild/timeout test can legitimately hold its own output
    // directory open for several seconds while run_candidate waits out its
    // timeout), or that sibling's ordinary in-flight state would be
    // mistaken for a leak in this test's own two calls.
    let mut settled = false;
    for _ in 0..300 {
        if pvfast_run_dir_count() <= before {
            settled = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        settled,
        "run_candidate must remove its own output directory on every return path \
         (dir count never settled back to the pre-test baseline of {before})"
    );
}

#[test]
fn a_descendant_that_escapes_the_process_group_cannot_outlast_the_timeout() {
    let _serial = serial_guard();
    // The gap this covers: the sibling grandchild test above spawns a
    // descendant that stays *inside* the leader's process group, so the
    // group-kill reaches it and its pipe closes. A descendant that calls
    // `setsid()` first leaves that group entirely, keeps the stdout it
    // inherited, and — before this was fixed — held `run_candidate` past its
    // configured timeout without any bound at all, because end-of-file on
    // the pipe needs every write end closed. `perl` is invoked by absolute
    // path: `run_candidate` clears the environment, so nothing may depend on
    // an inherited `PATH`.
    //
    // The leader waits for the marker before it exits. perl writes the marker
    // only after `setsid()`, and `run_candidate` kills the leader's process
    // group as soon as the leader exits. On a loaded runner a perl that had
    // not escaped yet died in that group kill, the run ended normally with
    // the dummy manifest, and the test saw a rejection instead of the
    // containment failure it exists to check. The wait is bounded (1.5s, under
    // the 2s timeout) so a missing perl still reaches the marker assertion.
    let marker_dir = unique_dir("escaped-descendant-marker");
    let marker = marker_dir.join("pid");
    let worker = shell_worker(
        "escaped-descendant",
        &format!(
            "printf 'dummy-manifest' > \"$3/candidate.pvfa\"\n\
/usr/bin/perl -e 'use POSIX; POSIX::setsid(); \
open(F, \">\", \"{path}\"); print F $$; close F; sleep 600;' &\n\
i=0; while [ ! -s \"{path}\" ] && [ $i -lt 150 ]; do sleep 0.01; i=$((i+1)); done\n\
exec sleep 0.2",
            path = marker.display()
        ),
    );

    // Build (or reuse) the shared fixtures *before* starting the clock.
    // `baseline_root()` is a `OnceLock` over a real Stwo baseline build, so
    // whichever test in this file reaches it first pays that cost; evaluating
    // it as a call argument would put it inside the measured window and make
    // the timing assertion below depend on test execution order. On the CI
    // runner this test won that race and the build landed inside the window,
    // reporting ~39s for a call whose own work is bounded by ~2.25s.
    let baseline = baseline_root();
    let store = store();

    let timeout = Duration::from_secs(2);
    let began = Instant::now();
    let record = run_candidate(
        store,
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline,
        &signer(),
        13,
        limits(timeout, 4096),
    )
    .expect("run_candidate must return rather than block on a retained pipe");
    let waited = began.elapsed();

    // The liveness property under test: `run_candidate` stopped waiting on
    // its own terms rather than on the descendant's. The descendant sleeps
    // for `DESCENDANT_SLEEP_SECS`, so any return far below that proves the
    // retained pipe did not gate the call — which is precisely what an
    // unconditional join on a reader thread used to do.
    //
    // The bound is deliberately loose rather than `timeout + epsilon`:
    // `run_candidate` legitimately re-verifies the baseline package on every
    // call (`load_baseline`), which is a real strict verification and costs
    // seconds in a debug build on a shared CI runner. Tightening this to the
    // theoretical 2.25s floor would test the host's speed, not the
    // containment invariant. The typed reason asserted below is the exact
    // semantic check; this assertion only has to exclude "blocked on the
    // descendant".
    const DESCENDANT_SLEEP_SECS: u64 = 600;
    let liveness_bound = Duration::from_secs(DESCENDANT_SLEEP_SECS / 10);
    assert!(
        waited < liveness_bound,
        "run_candidate took {waited:?} (bound {liveness_bound:?}); a \
         descendant holding the output pipe for {DESCENDANT_SLEEP_SECS}s must \
         not extend it"
    );
    // The boundary failed, not the candidate: this must never be a rejection.
    assert_eq!(record.attempt.status, AttemptStatus::InfrastructureFailed);
    assert_ne!(record.replay.status, ReplayStatus::Rejected);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("descendant_retained_output_pipe"),
        "an escaped descendant must be reported as a containment failure, \
         not silently folded into a timeout or a crash"
    );
    // The leader wrote a complete manifest before the escaped descendant
    // triggered this containment failure; that real evidence must survive
    // even though the outcome is unrelated to the manifest itself.
    assert_eq!(record.candidate_manifest, b"dummy-manifest");

    // Confirm the descendant really did escape, so this test cannot pass
    // vacuously if `perl` were missing or `setsid()` failed.
    assert!(
        marker.exists(),
        "fixture did not run: no escaped descendant was created, so this \
         test would not have exercised the retained-pipe path"
    );
    let pid: i32 = fs::read_to_string(&marker)
        .expect("marker must be readable")
        .trim()
        .parse()
        .expect("marker must hold a pid");
    // Clean up the deliberately-escaped process this test created.
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

#[test]
fn a_worker_that_never_stops_writing_is_still_timed_out_with_a_capped_capture() {
    let _serial = serial_guard();
    // What this covers: a worker that never stops writing and never exits is
    // still terminated at its deadline, and the byte cap still holds against
    // unbounded input. The pre-existing overflow tests use a finite `dd`,
    // which exits on its own, so neither of those properties was exercised
    // against a writer that outlives the attempt.
    //
    // What this does NOT cover, stated explicitly so the gap is not mistaken
    // for coverage: `drain_available` bounds the bytes it consumes per pass
    // so a continuously-readable pipe cannot starve the caller's deadline
    // checks. This test passes with that bound removed, and so does a variant
    // using sixteen concurrent `yes` writers. A reader doing nothing but
    // non-blocking 8 KiB reads reaches `EAGAIN` between writes on this
    // hardware, so the starvation condition never materializes here — it
    // needs a host where the reader can be held off while writers keep the
    // pipe full. The bound is therefore defensive hardening justified by
    // construction rather than by a failing test, which is why it is called
    // out in the PR body as unproven rather than presented as fixed-and-
    // covered.
    let worker = shell_worker("endless-flood", "exec /usr/bin/yes");

    let baseline = baseline_root();
    let store = store();
    let timeout = Duration::from_secs(2);
    let began = Instant::now();
    let record = run_candidate(
        store,
        &worker,
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::CheckedInWorker,
        },
        baseline,
        &signer(),
        14,
        limits(timeout, 4096),
    )
    .expect("run_candidate must return rather than drain forever");
    let waited = began.elapsed();

    // A worker that never exits must not outlast its timeout by more than the
    // evaluator's own bounded work. The bound is loose for the same reason as
    // the escape test's: `load_baseline` re-verifies the baseline package on
    // every call.
    assert!(
        waited < Duration::from_secs(60),
        "run_candidate took {waited:?}; a worker that never exits must not \
         extend the attempt without bound"
    );
    // Never a rejection dressed up as something else, and never Completed:
    // this worker produced no outputs and was killed at its deadline.
    assert_eq!(record.attempt.status, AttemptStatus::InfrastructureFailed);
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("candidate_timeout")
    );
    // The cap held despite unbounded input.
    assert!(
        record.stdout.len() <= 4096,
        "captured stdout {} exceeded the configured cap",
        record.stdout.len()
    );
}

#[test]
fn a_worker_that_overruns_its_deadline_is_never_a_rejection_or_a_completion() {
    let _serial = serial_guard();
    // Exiting unprompted is not the same as exiting on time. The child can
    // finish after the deadline but before the drain loop next looks — a
    // window of exactly one iteration, which the bounded drain passes can
    // widen — and an earlier revision took that as an on-time exit. Since a
    // worker like this produced no outputs, the attempt was then recorded as
    // REJECTED: a wall-clock overrun charged to the candidate as its own
    // invalidity, which invariant 3 forbids.
    //
    // This asserts the invariant rather than trying to force the race, so it
    // cannot flake into a false failure: whichever branch observes the exit,
    // the classification must be identical. It fails only when the overrun is
    // actually misclassified.
    //
    // It does not reliably reproduce the misclassification, and that is
    // measured rather than assumed. With the fix reverted, four shapes
    // spanning 50-200 ms deadlines against 0.07-0.22 s workers — all of them
    // flooding output to lengthen a drain pass — took the deadline branch
    // every time and reported `candidate_timeout` correctly. The window is
    // the gap between the loop's last deadline check and its next exit check:
    // roughly the 1 ms polling cadence here, because a reader doing nothing
    // but non-blocking reads outpaces the writer and each drain pass returns
    // on `EAGAIN` almost immediately. Landing in it needs the child to exit
    // inside that millisecond, or a host where drain passes are slow enough
    // to span the deadline. So this is an invariant guard against a narrow
    // but real window, not a demonstrated reproduction.
    let baseline = baseline_root();
    let store = store();
    let timeout = Duration::from_millis(700);

    for attempt in 0..4 {
        // Sleeps just past the deadline, then exits successfully having
        // produced nothing, and writes enough output to lengthen a drain pass.
        let worker = shell_worker(
            &format!("deadline-overrun-{attempt}"),
            "/usr/bin/yes 12345678 | /usr/bin/head -c 200000\nsleep 0.75\nexit 0",
        );
        let record = run_candidate(
            store,
            &worker,
            CandidateRun {
                kind: CandidateKind::Honest,
                boundary: Boundary::CheckedInWorker,
            },
            baseline,
            &signer(),
            20 + attempt,
            limits(timeout, 1024 * 1024),
        )
        .expect("run_candidate must return");

        let elapsed = Duration::from_nanos(record.attempt.elapsed_ns);
        // A resource overrun is the evaluator's boundary failing to contain
        // the candidate, never the candidate being invalid.
        assert_ne!(
            record.attempt.status,
            AttemptStatus::Rejected,
            "attempt {attempt}: a wall-clock overrun must never be a \
             rejection (elapsed {elapsed:?}, timeout {timeout:?}, reason {:?})",
            record.replay.reason_code
        );
        assert_ne!(record.replay.status, ReplayStatus::Rejected);
        // And a Completed attempt must be one that genuinely finished inside
        // its budget, since only Completed attempts are promotion-eligible.
        if record.attempt.status == AttemptStatus::Completed {
            assert!(
                elapsed <= timeout,
                "attempt {attempt}: Completed with elapsed {elapsed:?} beyond \
                 timeout {timeout:?}; an overrun must not be promotion-eligible"
            );
        }
    }
}

#[test]
fn swarm_contained_on_an_unsupported_host_never_falls_back_to_checked_in_worker() {
    let _serial = serial_guard();
    // The single most important end-to-end property docs/SWARM_CONTAINMENT.md
    // describes: a caller asking for the stronger boundary on a host that
    // cannot provide it must get Unsupported, with no candidate process ever
    // spawned — not a silent, weaker execution under CheckedInWorker. This is
    // the run_candidate-level counterpart to containment::tests::
    // detect_capabilities_is_unsupported_on_this_platform_or_reports_a_real_reason;
    // that test proves the capability report is honest, this one proves
    // run_candidate actually obeys it.
    //
    // This test only asserts the fallback claim when the host is genuinely
    // unable to provide SwarmContained. On a Linux host where capabilities
    // really are available, run_candidate is *supposed* to attempt real
    // containment rather than report Unsupported, so asserting Unsupported
    // unconditionally would be wrong there, not merely untested — it would
    // assert a falsehood on the one platform capable of proving the boundary
    // actually works. The two are covered by disjoint tests: this one, gated
    // on capabilities being unavailable, and the dynamic Linux-only tests in
    // `swarm_containment.rs`, gated on capabilities being available.
    let capabilities = provably_fast_replay::detect_capabilities();
    if capabilities.swarm_contained_available {
        eprintln!(
            "skipping: this host reports SwarmContained available, so the \
             no-fallback claim is covered by swarm_containment.rs's dynamic \
             tests instead, not by asserting Unsupported here"
        );
        return;
    }

    // The worker here would succeed instantly and harmlessly under
    // CheckedInWorker (it is the same fixture the valid-worker test above
    // uses), which is deliberate: if run_candidate silently fell back, this
    // test would still see AttemptStatus::Completed, not Unsupported, and
    // would fail for exactly the reason that matters.
    let record = run_candidate(
        store(),
        &adversarial_worker_binary(),
        CandidateRun {
            kind: CandidateKind::Honest,
            boundary: Boundary::SwarmContained,
        },
        baseline_root(),
        &signer(),
        30,
        limits(Duration::from_secs(5), 4096),
    )
    .expect("run_candidate must return a record, not a hard error, for Unsupported");

    assert_eq!(record.attempt.status, AttemptStatus::Unsupported);
    assert_eq!(record.replay.status, ReplayStatus::Unsupported);
    assert!(
        record.replay.reason_code.is_some(),
        "an Unsupported record must carry a specific reason, not a bare status"
    );
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        record.replay.reason_code.as_deref(),
        Some("swarm containment requires Linux")
    );
}
