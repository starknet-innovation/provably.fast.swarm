//! Clean-checkout proof that the CLI's demo spine (`baseline build` →
//! `candidate run` → `promote` → `explain`) reaches a real `PROMOTED`
//! decision without touching any library API directly — every step below
//! shells out to the actual `provably-fast` binary, exactly as an
//! independent operator or agent would.
//!
//! This is internal issue #13's Lane 2 acceptance bar ("An independent engineer can
//! use a clean checkout and the CLI to... reproduce every result") and
//! internal issue #25's own stated PR 1 criterion, not a re-derivation of whether
//! promotion is *possible* — `crates/replay/tests/reachable_candidate_promotion.rs`
//! already proved that at the library level. What this file proves is that
//! the CLI's plumbing (config parsing, the ledger, the kind-to-executable
//! binding, the JSON contract) does not lose or corrupt anything on the way
//! from a subprocess invocation to that same real result.
//!
//! Same reasons as that file for building statically and requiring
//! `Boundary::SwarmContained` to be a hard failure, never a skip: both are
//! copied here rather than re-derived, since they are properties of the
//! host and the containment boundary, not of which caller (library or CLI)
//! exercises them.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use provably_fast_artifacts::{decode, encode, PromotionDecision, PromotionStatus};
use provably_fast_replay::detect_capabilities;
use sha2::{Digest, Sha256};

fn require_swarm_contained_or_fail_the_test() {
    let capabilities = detect_capabilities();
    assert!(
        capabilities.swarm_contained_available,
        "swarm containment is unavailable on this Linux host (reason: {:?}); \
         this must be fixed in the environment, not treated as an acceptable \
         test skip",
        capabilities.unavailable_reason
    );
}

fn unique_dir(label: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pvfast-cli-demo-spine-{label}-{}-{}-{serial}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

/// Builds `crates/replay`'s `adversarial-worker` fixture for this host's
/// native musl target. Mirrors
/// `reachable_candidate_promotion.rs::build_static_worker` exactly,
/// including the explicit `--target-dir` (never left to cargo's own
/// unset-`CARGO_TARGET_DIR` default, which anchors to the workspace root
/// regardless of cwd — the mismatch that broke this same logic on CI once
/// already; see that file's own comment for the full story).
fn build_static_worker(release: bool) -> PathBuf {
    let target = format!("{}-unknown-linux-musl", std::env::consts::ARCH);
    let linker_env = format!(
        "CARGO_TARGET_{}_LINKER",
        target.to_uppercase().replace('-', "_")
    );
    let target_dir = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("target")
        });

    let mut cmd = Command::new(env!("CARGO"));
    cmd.args(["build", "--target", &target, "-p", "provably-fast-replay"])
        .arg("--target-dir")
        .arg(&target_dir);
    if release {
        cmd.arg("--release");
    }
    cmd.args(["--bin", "adversarial-worker"])
        .env(&linker_env, "musl-gcc")
        .env("RUSTFLAGS", "-C target-feature=+crt-static");
    let status = cmd.status().unwrap_or_else(|e| {
        panic!(
            "could not invoke cargo to build a static musl worker ({e}); install the musl \
             target (`rustup target add {target}`) and a musl C toolchain (`musl-tools`)"
        )
    });
    assert!(
        status.success(),
        "static musl build of adversarial-worker failed (target {target}, release={release})"
    );

    let profile_dir = if release { "release" } else { "debug" };
    let bin = target_dir
        .join(target)
        .join(profile_dir)
        .join("adversarial-worker");
    assert!(
        bin.is_file(),
        "expected a built binary at {}",
        bin.display()
    );
    bin
}

fn sha256_hex(path: &Path) -> String {
    sha256_bytes(&fs::read(path).unwrap())
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Reads `"key":"value"` (or `"key":value` for a bare number/bool/null) out
/// of this crate's own flat, single-level JSON output — see `output.rs`'s
/// module doc for why a real JSON parser is not a dependency here. Panics
/// with the full document on a missing key, so a test failure shows exactly
/// what the CLI actually emitted.
fn json_field<'a>(json: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("key {key:?} not found in {json}"))
        + needle.len();
    let rest = &json[start..];
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"').unwrap();
        &stripped[..end]
    } else {
        let end = rest.find([',', '}']).unwrap_or(rest.len());
        &rest[..end]
    }
}

struct Cli {
    config: PathBuf,
}

impl Cli {
    fn run(&self, args: &[&str]) -> (String, i32) {
        let output = Command::new(env!("CARGO_BIN_EXE_provably-fast"))
            .args(["--format", "json"])
            .args(args)
            .args(["--config", self.config.to_str().unwrap()])
            .output()
            .expect("failed to invoke the provably-fast binary");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            output.status.code().is_some(),
            "provably-fast exited via signal, not a status code: stderr={stderr}"
        );
        (
            if stdout.trim().is_empty() {
                stderr
            } else {
                stdout
            },
            output.status.code().unwrap(),
        )
    }
}

#[test]
fn a_clean_checkout_promotes_a_real_candidate_through_the_cli_alone() {
    require_swarm_contained_or_fail_the_test();

    let debug_worker = build_static_worker(false);
    let release_worker = build_static_worker(true);
    let debug_digest = sha256_hex(&debug_worker);
    let release_digest = sha256_hex(&release_worker);

    let scratch = unique_dir("scratch");
    let key_path = scratch.join("campaign.key");
    fs::write(&key_path, [11_u8; 32]).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let config_path = scratch.join("campaign.conf");
    fs::write(
        &config_path,
        format!(
            "authorization_id=demo-spine-test\n\
             secret_key_path={}\n\
             baseline_root={}\n\
             ledger_root={}\n\
             executable_store_root={}\n\
             timeout_secs=60\n\
             cpu_seconds=120\n\
             approved_executable.honest-baseline-v1={debug_digest}\n\
             approved_executable.optimized-build-v1={release_digest}\n",
            key_path.display(),
            scratch.join("baseline").display(),
            scratch.join("ledger").display(),
            scratch.join("store").display(),
        ),
    )
    .unwrap();
    let cli = Cli {
        config: config_path,
    };

    let (out, code) = cli.run(&["baseline", "build"]);
    assert_eq!(code, 0, "baseline build failed: {out}");

    let mut retained_attestation = None;
    for ordinal in 1..=3 {
        let (out, code) = cli.run(&[
            "candidate",
            "run",
            "--kind",
            "honest-baseline-v1",
            "--side",
            "baseline",
            "--worker",
            debug_worker.to_str().unwrap(),
            "--boundary",
            "swarm-contained",
            "--ordinal",
            &ordinal.to_string(),
        ]);
        assert_eq!(code, 0, "baseline attempt {ordinal} failed: {out}");
        assert_eq!(json_field(&out, "attempt_status"), "COMPLETED", "{out}");
        assert_eq!(json_field(&out, "replay_status"), "VALID", "{out}");
        assert_eq!(
            json_field(&out, "executable_approval_enforced"),
            "true",
            "{out}"
        );
        retained_attestation
            .get_or_insert_with(|| json_field(&out, "attestation_digest").to_owned());
    }
    // Ordinals continue from the baseline side's (4..=6, not 1..=3): one
    // counter shared across the whole campaign, per `commands/candidate.rs`'s
    // module doc — `decide_promotion` requires every baseline ordinal to be
    // less than every candidate ordinal.
    let mut retained_candidate_attestation = None;
    for ordinal in 4..=6 {
        let (out, code) = cli.run(&[
            "candidate",
            "run",
            "--kind",
            "optimized-build-v1",
            "--side",
            "candidate",
            "--worker",
            release_worker.to_str().unwrap(),
            "--boundary",
            "swarm-contained",
            "--ordinal",
            &ordinal.to_string(),
        ]);
        assert_eq!(code, 0, "candidate attempt {ordinal} failed: {out}");
        assert_eq!(json_field(&out, "attempt_status"), "COMPLETED", "{out}");
        assert_eq!(json_field(&out, "replay_status"), "VALID", "{out}");
        retained_candidate_attestation
            .get_or_insert_with(|| json_field(&out, "attestation_digest").to_owned());
    }

    let retained_attestation = retained_attestation.unwrap();
    let (out, code) = cli.run(&["profile", "verify"]);
    assert_eq!(code, 0, "profile verify failed: {out}");
    assert_eq!(
        json_field(&out, "profile_id"),
        "provably-fast-stwo-state-machine-v1",
        "{out}"
    );

    let (out, code) = cli.run(&["receipt", "verify", "--digest", &retained_attestation]);
    assert_eq!(code, 0, "receipt verify failed: {out}");
    let retained_receipt_path = PathBuf::from(json_field(&out, "receipt_path"));

    let (out, code) = cli.run(&["replay", "--digest", &retained_attestation]);
    assert_eq!(code, 0, "record replay failed: {out}");
    assert_eq!(json_field(&out, "replay_status"), "VALID", "{out}");

    let (out, code) = cli.run(&["compare", "--max-spread-bps", "10000"]);
    assert_eq!(code, 0, "descriptive comparison failed: {out}");
    assert_eq!(json_field(&out, "baseline_count"), "3", "{out}");
    assert_eq!(json_field(&out, "candidate_count"), "3", "{out}");

    // 10_000 bps (100%, decide_promotion's own maximum) rather than a
    // tighter figure, for exactly the reason
    // `reachable_candidate_promotion.rs` widened to it: this bounds only
    // intra-side measurement noise, never the actual promotion decision
    // (a separate median comparison against minimum_speedup_bps), and CI
    // hosts show more scheduling jitter on sub-second release timings than
    // a dedicated machine does.
    let (out, code) = cli.run(&[
        "promote",
        "--max-spread-bps",
        "10000",
        "--minimum-speedup-bps",
        "15000",
    ]);
    assert_eq!(
        json_field(&out, "status"),
        "SUCCESS",
        "a real, honestly faster, same-statement candidate must promote: {out}"
    );
    assert_eq!(code, 0, "{out}");
    let decision_digest = json_field(&out, "decision_digest").to_owned();
    let decision_path = PathBuf::from(json_field(&out, "decision_path"));

    let (out, code) = cli.run(&["explain", "--digest", &decision_digest]);
    assert_eq!(code, 0, "explain failed: {out}");
    assert_eq!(
        json_field(&out, "artifact_type"),
        "PromotionDecision",
        "{out}"
    );
    // `status` is the envelope's own field (this command's exit status,
    // "did the lookup succeed" — always SUCCESS here) and is a genuinely
    // different thing from the decoded artifact's own promotion verdict,
    // which is `promotion_status`. `json_field`'s first-match search would
    // return the envelope's SUCCESS for a query of "status" regardless of
    // whether the decoded verdict's own field collided with it or not — an
    // earlier draft of this test asserted exactly that and so never
    // actually exercised the fix for the duplicate-key bug it was meant to
    // catch. Asserting the artifact's own field by its real, distinct name
    // is what makes this assertion mean something.
    assert_eq!(json_field(&out, "status"), "SUCCESS", "{out}");
    assert_eq!(json_field(&out, "promotion_status"), "PROMOTED", "{out}");

    let first_export = scratch.join("site-export-a");
    let second_export = scratch.join("site-export-b");
    let mut exported_authorization = None;
    for out_dir in [&first_export, &second_export] {
        let (out, code) = cli.run(&["export-site", "--out", out_dir.to_str().unwrap()]);
        assert_eq!(code, 0, "site export failed: {out}");
        assert_eq!(json_field(&out, "decision_count"), "1", "{out}");
        let authorization = json_field(&out, "authorization").to_owned();
        if let Some(expected) = &exported_authorization {
            assert_eq!(expected, &authorization);
        } else {
            exported_authorization = Some(authorization);
        }
    }
    let authorization = exported_authorization.unwrap();
    let campaign_rel = PathBuf::from("campaigns").join(format!("{authorization}.json"));
    let first_index = fs::read(first_export.join("index.json")).unwrap();
    let second_index = fs::read(second_export.join("index.json")).unwrap();
    let first_campaign = fs::read(first_export.join(&campaign_rel)).unwrap();
    let second_campaign = fs::read(second_export.join(&campaign_rel)).unwrap();
    assert_eq!(
        first_index, second_index,
        "index export is not deterministic"
    );
    assert_eq!(
        first_campaign, second_campaign,
        "campaign export is not deterministic"
    );
    let campaign_text = String::from_utf8(first_campaign).unwrap();
    assert_eq!(
        campaign_text
            .matches("\"verification\":\"VERIFIED\"")
            .count(),
        6
    );
    assert_eq!(campaign_text.matches("\"metric\":").count(), 1);
    assert!(campaign_text.contains("\"status\":\"PROMOTED\""));
    for key in [
        "\"attempt\":",
        "\"replay\":",
        "\"profile\":",
        "\"workload\":",
        "\"verifier\":",
        "\"receipt\":",
        "\"stdout\":",
        "\"stderr\":",
        "\"host_facts_hex\":",
        "\"measurement_boundary\":",
        "\"revision\":",
        "\"tree\":",
        "\"toolchain\":",
    ] {
        assert!(
            campaign_text.contains(key),
            "missing provenance field {key}"
        );
    }

    // Read-only verification must remain possible after the evaluator
    // destroys its signing authority. The public config pins the retained
    // authorization by digest and preserves executable approvals, but has no
    // secret-key path. This is the configuration distributed with a terminal
    // conformance packet.
    let private_config = fs::read(&cli.config).unwrap();
    fs::remove_file(&key_path).unwrap();
    fs::write(
        &cli.config,
        format!(
            "authorization_id=demo-spine-test\n\
             authorization_digest={authorization}\n\
             baseline_root={}\n\
             ledger_root={}\n\
             executable_store_root={}\n\
             approved_executable.honest-baseline-v1={debug_digest}\n\
             approved_executable.optimized-build-v1={release_digest}\n",
            scratch.join("baseline").display(),
            scratch.join("ledger").display(),
            scratch.join("store").display(),
        ),
    )
    .unwrap();
    let (out, code) = cli.run(&["replay", "--digest", &retained_attestation]);
    assert_eq!(code, 0, "public replay required the signing key: {out}");
    let (out, code) = cli.run(&["receipt", "verify", "--digest", &retained_attestation]);
    assert_eq!(
        code, 0,
        "public receipt verification required the signing key: {out}"
    );
    let (out, code) = cli.run(&["profile", "verify"]);
    assert_eq!(
        code, 0,
        "public profile verification required the signing key: {out}"
    );
    let (out, code) = cli.run(&["compare", "--max-spread-bps", "10000"]);
    assert_eq!(code, 0, "public comparison required the signing key: {out}");
    let (out, code) = cli.run(&["explain", "--digest", &decision_digest]);
    assert_eq!(
        code, 0,
        "public artifact lookup required the signing key: {out}"
    );
    let public_export = scratch.join("site-export-public");
    let (out, code) = cli.run(&["export-site", "--out", public_export.to_str().unwrap()]);
    assert_eq!(code, 0, "public export required the signing key: {out}");

    fs::write(&key_path, [11_u8; 32]).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(&cli.config, private_config).unwrap();

    // A content-addressed object and a syntactically valid decision index are
    // not enough to authenticate a verdict. Insert a forged favorable decision
    // over the genuine records with an impossible threshold. Export must replay
    // the evaluator decision and reject the mismatch rather than publish it.
    let original_decision_index = scratch
        .join("ledger")
        .join("campaigns")
        .join(&authorization)
        .join("decisions");
    let original_index_bytes = fs::read(&original_decision_index).unwrap();
    let mut forged: PromotionDecision = decode(&fs::read(&decision_path).unwrap()).unwrap();
    forged.minimum_speedup_bps = u32::MAX;
    forged.status = PromotionStatus::Promoted;
    forged.reason_code = "all_gates_passed".into();
    let forged_bytes = encode(&forged).unwrap();
    let forged_digest = sha256_bytes(&forged_bytes);
    let forged_path = scratch
        .join("ledger")
        .join("objects")
        .join("sha256")
        .join(&forged_digest);
    fs::write(&forged_path, &forged_bytes).unwrap();
    let mut forged_index = String::from_utf8(original_index_bytes.clone()).unwrap();
    forged_index.push_str(&format!("decision.2={forged_digest}\n"));
    fs::write(&original_decision_index, forged_index).unwrap();
    let forged_export = scratch.join("forged-decision-export");
    let (out, code) = cli.run(&["export-site", "--out", forged_export.to_str().unwrap()]);
    assert_eq!(code, 5, "forged verdict must fail as infrastructure: {out}");
    assert!(!forged_export.exists());
    fs::write(&original_decision_index, original_index_bytes).unwrap();

    // Revoking `optimized-build-v1`'s approval after the fact must refuse a
    // *second* promotion of the same, still-retained evidence: the record
    // this evaluator signed under the old approval does not become
    // retroactively invalid, but this evaluator's current approvals no
    // longer support promoting it. Without this re-check (added in review
    // response to internal PR #26), `promote` would happily reuse the same records
    // and promote again, using an approval this campaign no longer grants.
    fs::write(
        &cli.config,
        format!(
            "authorization_id=demo-spine-test\n\
             secret_key_path={}\n\
             baseline_root={}\n\
             ledger_root={}\n\
             executable_store_root={}\n\
             timeout_secs=60\n\
             cpu_seconds=120\n\
             approved_executable.honest-baseline-v1={debug_digest}\n\
             approved_executable.optimized-build-v1={}\n",
            key_path.display(),
            scratch.join("baseline").display(),
            scratch.join("ledger").display(),
            scratch.join("store").display(),
            "f".repeat(64),
        ),
    )
    .unwrap();
    let (out, code) = cli.run(&[
        "promote",
        "--max-spread-bps",
        "10000",
        "--minimum-speedup-bps",
        "15000",
    ]);
    assert_eq!(
        json_field(&out, "status"),
        "STALE",
        "a revoked approval must refuse promotion of already-retained evidence: {out}"
    );
    assert_eq!(code, 7, "STALE is exit code 7: {out}");
    assert_eq!(
        json_field(&out, "reason_code"),
        "executable_no_longer_approved",
        "{out}"
    );
    let retained_candidate_attestation = retained_candidate_attestation.unwrap();
    for command in ["replay", "receipt"] {
        let args = if command == "receipt" {
            vec![
                "receipt",
                "verify",
                "--digest",
                retained_candidate_attestation.as_str(),
            ]
        } else {
            vec![
                "replay",
                "--digest",
                retained_candidate_attestation.as_str(),
            ]
        };
        let (out, code) = cli.run(&args);
        assert_eq!(code, 7, "revoked executable must stale {command}: {out}");
        assert_eq!(json_field(&out, "status"), "STALE", "{out}");
        assert_eq!(
            json_field(&out, "reason_code"),
            "executable_no_longer_approved",
            "{out}"
        );
    }
    let (out, code) = cli.run(&["compare", "--max-spread-bps", "10000"]);
    assert_eq!(code, 7, "revoked executable must stale compare: {out}");
    assert_eq!(json_field(&out, "status"), "STALE", "{out}");
    assert_eq!(
        json_field(&out, "reason_code"),
        "executable_no_longer_approved",
        "{out}"
    );
    let stale_export = scratch.join("stale-site-export");
    let (out, code) = cli.run(&["export-site", "--out", stale_export.to_str().unwrap()]);
    assert_eq!(code, 7, "revoked executable must stale export: {out}");
    assert_eq!(json_field(&out, "status"), "STALE", "{out}");
    assert_eq!(
        json_field(&out, "reason_code"),
        "executable_no_longer_approved",
        "{out}"
    );
    assert!(
        !stale_export.exists(),
        "stale evidence must not leave a visible partial export"
    );

    // Restore the approved evaluator configuration before testing storage
    // corruption, so the export failure below is caused by the tampered
    // retained object rather than the intentionally revoked approval above.
    fs::write(
        &cli.config,
        format!(
            "authorization_id=demo-spine-test\n\
             secret_key_path={}\n\
             baseline_root={}\n\
             ledger_root={}\n\
             executable_store_root={}\n\
             timeout_secs=60\n\
             cpu_seconds=120\n\
             approved_executable.honest-baseline-v1={debug_digest}\n\
             approved_executable.optimized-build-v1={release_digest}\n",
            key_path.display(),
            scratch.join("baseline").display(),
            scratch.join("ledger").display(),
            scratch.join("store").display(),
        ),
    )
    .unwrap();

    // The command must re-read content-addressed bytes rather than trusting
    // an earlier successful replay or a digest-shaped filename. Corrupt one
    // retained receipt only after every positive command has run; replay must
    // fail as evaluator infrastructure, never call the candidate rejected.
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&retained_receipt_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(&retained_receipt_path, b"corrupted-retained-receipt").unwrap();
    for command in ["replay", "receipt"] {
        let args = if command == "receipt" {
            vec![
                "receipt",
                "verify",
                "--digest",
                retained_attestation.as_str(),
            ]
        } else {
            vec!["replay", "--digest", retained_attestation.as_str()]
        };
        let (out, code) = cli.run(&args);
        assert_eq!(
            code, 5,
            "tampered evidence must fail {command} as infrastructure: {out}"
        );
        assert_eq!(json_field(&out, "status"), "INFRASTRUCTURE_FAILED", "{out}");
    }
    let failed_export = scratch.join("failed-site-export");
    let (out, code) = cli.run(&["export-site", "--out", failed_export.to_str().unwrap()]);
    assert_ne!(code, 0, "tampered evidence must abort export: {out}");
    assert!(
        !failed_export.exists(),
        "a failed export must not leave a visible partial tree"
    );

    fs::remove_dir_all(&scratch).unwrap();
}

#[test]
fn an_unapproved_worker_is_refused_before_it_ever_runs() {
    require_swarm_contained_or_fail_the_test();

    let debug_worker = build_static_worker(false);
    let scratch = unique_dir("unapproved");
    let key_path = scratch.join("campaign.key");
    fs::write(&key_path, [22_u8; 32]).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let config_path = scratch.join("campaign.conf");
    fs::write(
        &config_path,
        format!(
            "authorization_id=unapproved-test\n\
             secret_key_path={}\n\
             baseline_root={}\n\
             ledger_root={}\n\
             executable_store_root={}\n\
             approved_executable.honest-baseline-v1={}\n",
            key_path.display(),
            scratch.join("baseline").display(),
            scratch.join("ledger").display(),
            scratch.join("store").display(),
            "a".repeat(64), // deliberately wrong: never matches the real worker
        ),
    )
    .unwrap();
    let cli = Cli {
        config: config_path,
    };
    cli.run(&["baseline", "build"]);

    let (out, code) = cli.run(&[
        "candidate",
        "run",
        "--kind",
        "honest-baseline-v1",
        "--side",
        "baseline",
        "--worker",
        debug_worker.to_str().unwrap(),
        "--boundary",
        "swarm-contained",
        "--ordinal",
        "1",
    ]);
    // Exit code 3 is ExitCode::Rejected: the worker never ran at all, so
    // this must not be reported as an infrastructure failure or as success.
    assert_eq!(code, 3, "{out}");
    assert_eq!(
        json_field(&out, "reason_code"),
        "executable_not_approved_for_kind",
        "{out}"
    );
    fs::remove_dir_all(&scratch).unwrap();
}
