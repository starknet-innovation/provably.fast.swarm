//! Reproducible baseline construction and replay for the pinned strict profile.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use provably_fast_artifacts::*;
use provably_fast_strict_profile::{
    decode_receipt, encode_receipt, prove_strict, verify_strict, ProfileArtifactInputs,
    StrictProfile, PCS_PARAMETER_SET_ID, PROFILE_ID, TOOLCHAIN_ID, TRANSCRIPT_ID,
    UPSTREAM_REVISION,
};
use sha2::{Digest, Sha256};
use stwo::core::fields::m31::M31;

pub const REPOSITORY: &str = "https://github.com/starkware-libs/stwo";
pub const UPSTREAM_TREE_OBJECT_ID: &str = "2f67e5a5f3fa9ea55b7d525d0b6a63ce452aba5d";
pub const WORKLOAD_ID: &str = "stwo-state-machine-log18-v1";
pub const RELATION_ID: &str = "stwo-example-state-machine-op0-op1-v1";
pub const VERIFIER_ID: &str = "provably-fast-strict-state-machine-verifier-v1";
pub const MEASUREMENT_BOUNDARY: &str = "prove_strict wall clock only; artifact IO excluded";
pub const STATEMENT_ENCODING: &str =
    "two M31 initial coordinates and evaluator-derived final state";
pub const PUBLIC_INPUT_POLICY: &str = "initial state fixed to [0,0]; final state evaluator-derived";
pub const BUILD_COMMAND: &str = "provably-fast-baseline build --output <OUTPUT_DIR>";

const PACKAGE_FILES: [&str; 8] = [
    "source-toolchain.pvfa",
    "workload.pvfa",
    "verifier.pvfa",
    "profile.pvfa",
    "candidate.pvfa",
    "attempt.pvfa",
    "receipt.bin",
    "host.txt",
];

#[derive(Debug)]
pub enum BaselineError {
    Io(std::io::Error),
    Artifact(ArtifactError),
    Other(String),
}

impl From<std::io::Error> for BaselineError {
    fn from(v: std::io::Error) -> Self {
        Self::Io(v)
    }
}
impl From<ArtifactError> for BaselineError {
    fn from(v: ArtifactError) -> Self {
        Self::Artifact(v)
    }
}

fn sha(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}
fn sid(bytes: &[u8]) -> Result<SourceIdentity, ArtifactError> {
    SourceIdentity::sha256(sha(bytes))
}
fn rid(bytes: &[u8]) -> Result<ResultIdentity, ArtifactError> {
    ResultIdentity::sha256(sha(bytes))
}
fn hash_labeled_parts(parts: &[(&str, &[u8])]) -> String {
    let mut h = Sha256::new();
    for (label, bytes) in parts {
        h.update((label.len() as u64).to_be_bytes());
        h.update(label.as_bytes());
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    }
    format!("{:x}", h.finalize())
}
fn expected_source_identity() -> Result<SourceIdentity, ArtifactError> {
    SourceIdentity::sha256(hash_labeled_parts(&[
        ("repository", REPOSITORY.as_bytes()),
        ("revision", UPSTREAM_REVISION.as_bytes()),
        ("git-tree-object", UPSTREAM_TREE_OBJECT_ID.as_bytes()),
    ]))
}
fn verifier_build_identity() -> Result<SourceIdentity, ArtifactError> {
    SourceIdentity::sha256(hash_labeled_parts(&[
        ("Cargo.toml", include_bytes!("../../../Cargo.toml")),
        ("Cargo.lock", include_bytes!("../../../Cargo.lock")),
        (
            "rust-toolchain.toml",
            include_bytes!("../../../rust-toolchain.toml"),
        ),
        (
            "crates/strict-profile/Cargo.toml",
            include_bytes!("../../strict-profile/Cargo.toml"),
        ),
        (
            "crates/strict-profile/src/error.rs",
            include_bytes!("../../strict-profile/src/error.rs"),
        ),
        (
            "crates/strict-profile/src/lib.rs",
            include_bytes!("../../strict-profile/src/lib.rs"),
        ),
        (
            "crates/strict-profile/src/profile.rs",
            include_bytes!("../../strict-profile/src/profile.rs"),
        ),
        (
            "crates/strict-profile/src/prove.rs",
            include_bytes!("../../strict-profile/src/prove.rs"),
        ),
        (
            "crates/strict-profile/src/receipt.rs",
            include_bytes!("../../strict-profile/src/receipt.rs"),
        ),
        (
            "crates/strict-profile/src/status.rs",
            include_bytes!("../../strict-profile/src/status.rs"),
        ),
        (
            "crates/strict-profile/src/verify.rs",
            include_bytes!("../../strict-profile/src/verify.rs"),
        ),
    ]))
}
fn current_executable_identity() -> Result<ResultIdentity, BaselineError> {
    Ok(rid(&fs::read(std::env::current_exe()?)?)?)
}
fn expected_workload_manifest() -> WorkloadManifest {
    WorkloadManifest {
        schema_version: SCHEMA_VERSION,
        workload_id: WORKLOAD_ID.into(),
        statement_encoding: STATEMENT_ENCODING.into(),
        relation_id: RELATION_ID.into(),
        public_input_policy: PUBLIC_INPUT_POLICY.into(),
    }
}
fn write(path: &Path, bytes: &[u8]) -> Result<(), BaselineError> {
    fs::write(path, bytes)?;
    Ok(())
}

pub fn build(output: &Path) -> Result<PathBuf, BaselineError> {
    if output.exists() && fs::read_dir(output)?.next().is_some() {
        return Err(BaselineError::Other(format!(
            "output directory is not empty: {}",
            output.display()
        )));
    }
    fs::create_dir_all(output)?;
    let source = expected_source_identity()?;
    // `tree` is a typed digest of the pinned upstream Git tree object ID. It
    // names the source snapshot; it is not a second hash of fetched tree bytes.
    let tree = sid(UPSTREAM_TREE_OBJECT_ID.as_bytes())?;
    let toolchain = ToolchainIdentity::sha256(sha(TOOLCHAIN_ID.as_bytes()))?;
    let source_manifest = SourceToolchainManifest {
        schema_version: SCHEMA_VERSION,
        source: source.clone(),
        repository: REPOSITORY.into(),
        revision: UPSTREAM_REVISION.into(),
        tree,
        toolchain: toolchain.clone(),
        toolchain_name: TOOLCHAIN_ID.into(),
    };
    let workload_manifest = expected_workload_manifest();
    let workload_bytes = encode(&workload_manifest)?;
    let workload = WorkloadIdentity::sha256(sha(&workload_bytes))?;
    let verifier_source = verifier_build_identity()?;
    let verifier_manifest = VerifierManifest {
        schema_version: SCHEMA_VERSION,
        verifier_id: VERIFIER_ID.into(),
        source: verifier_source,
    };
    let verifier_bytes = encode(&verifier_manifest)?;
    let verifier = VerifierIdentity::sha256(sha(&verifier_bytes))?;
    let profile = StrictProfile::v1(18);
    let profile_artifact = profile.artifact(ProfileArtifactInputs {
        source: source.clone(),
        toolchain: toolchain.clone(),
        workload: workload.clone(),
        verifier: verifier.clone(),
    });
    let profile_bytes = encode(&profile_artifact)?;
    let profile_identity = ProfileIdentity::sha256(sha(&profile_bytes))?;
    let candidate_manifest = CandidateManifest {
        schema_version: SCHEMA_VERSION,
        candidate_id: "honest-baseline-v1".into(),
        source: source.clone(),
        base_source: source,
        declared_edit_surface: vec!["none".into()],
    };
    let candidate_bytes = encode(&candidate_manifest)?;
    let candidate = CandidateIdentity::sha256(sha(&candidate_bytes))?;

    let start = Instant::now();
    let receipt = prove_strict(&profile, [M31::from(0), M31::from(0)])
        .map_err(|e| BaselineError::Other(e.to_string()))?;
    let elapsed_ns = u64::try_from(start.elapsed().as_nanos())
        .map_err(|_| BaselineError::Other("elapsed time overflow".into()))?;
    if !verify_strict(&profile, &receipt.expected, &receipt.proof).is_accepted() {
        return Err(BaselineError::Other("fresh baseline did not verify".into()));
    }
    let receipt_bytes =
        encode_receipt(&receipt.proof).map_err(|e| BaselineError::Other(e.to_string()))?;
    let host = format!(
        "os={}\narch={}\ncpus={}\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::thread::available_parallelism().map_or(0, usize::from)
    );
    let empty = rid(b"")?;
    let attempt = RunAttempt {
        schema_version: SCHEMA_VERSION,
        authorization_id: "baseline-reconstruction-v1".into(),
        ordinal: 1,
        profile: profile_identity,
        candidate,
        workload,
        verifier,
        receipt: rid(&receipt_bytes)?,
        stdout: empty.clone(),
        stderr: empty,
        executable: current_executable_identity()?,
        host_facts: rid(host.as_bytes())?,
        command: BUILD_COMMAND.into(),
        measurement_boundary: MEASUREMENT_BOUNDARY.into(),
        elapsed_ns,
        status: AttemptStatus::Completed,
    };

    let files = [
        ("source-toolchain.pvfa", encode(&source_manifest)?),
        ("workload.pvfa", workload_bytes),
        ("verifier.pvfa", verifier_bytes),
        ("profile.pvfa", profile_bytes),
        ("candidate.pvfa", candidate_bytes),
        ("attempt.pvfa", encode(&attempt)?),
        ("receipt.bin", receipt_bytes),
        ("host.txt", host.into_bytes()),
    ];
    for (name, bytes) in &files {
        write(&output.join(name), bytes)?;
    }
    let sums = files
        .iter()
        .map(|(n, b)| format!("{}  {}", sha(b), n))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    write(&output.join("SHA256SUMS"), sums.as_bytes())?;
    Ok(output.to_path_buf())
}

pub fn replay(output: &Path) -> Result<(), BaselineError> {
    verify_package(output)?;
    let profile = StrictProfile::v1(18);
    let expected = profile
        .expected_statement([M31::from(0), M31::from(0)])
        .map_err(|e| BaselineError::Other(e.to_string()))?;
    let proof = decode_receipt(&fs::read(output.join("receipt.bin"))?)
        .map_err(|e| BaselineError::Other(e.to_string()))?;
    if verify_strict(&profile, &expected, &proof).is_accepted() {
        Ok(())
    } else {
        Err(BaselineError::Other("replay rejected".into()))
    }
}

fn verify_package(output: &Path) -> Result<(), BaselineError> {
    let mut actual_names = fs::read_dir(output)?
        .map(|entry| {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                return Err(BaselineError::Other(
                    "baseline package may contain regular files only".into(),
                ));
            }
            entry
                .file_name()
                .into_string()
                .map_err(|_| BaselineError::Other("non-UTF-8 package filename".into()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    actual_names.sort();
    let mut expected_names = PACKAGE_FILES
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    expected_names.push("SHA256SUMS".into());
    expected_names.sort();
    if actual_names != expected_names {
        return Err(BaselineError::Other(
            "package file set is not canonical".into(),
        ));
    }

    let package_bytes = PACKAGE_FILES
        .iter()
        .map(|name| Ok((*name, fs::read(output.join(name))?)))
        .collect::<Result<Vec<_>, BaselineError>>()?;
    let expected_sums = package_bytes
        .iter()
        .map(|(name, bytes)| format!("{}  {name}", sha(bytes)))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    if fs::read(output.join("SHA256SUMS"))? != expected_sums.as_bytes() {
        return Err(BaselineError::Other(
            "SHA256SUMS is not the canonical package manifest".into(),
        ));
    }

    let source_bytes = fs::read(output.join("source-toolchain.pvfa"))?;
    let workload_bytes = fs::read(output.join("workload.pvfa"))?;
    let verifier_bytes = fs::read(output.join("verifier.pvfa"))?;
    let profile_bytes = fs::read(output.join("profile.pvfa"))?;
    let candidate_bytes = fs::read(output.join("candidate.pvfa"))?;
    let attempt_bytes = fs::read(output.join("attempt.pvfa"))?;
    let receipt_bytes = fs::read(output.join("receipt.bin"))?;
    let host_bytes = fs::read(output.join("host.txt"))?;

    let source = decode::<SourceToolchainManifest>(&source_bytes)?;
    let workload = decode::<WorkloadManifest>(&workload_bytes)?;
    let verifier = decode::<VerifierManifest>(&verifier_bytes)?;
    let profile = decode::<EvaluatorProfile>(&profile_bytes)?;
    let candidate = decode::<CandidateManifest>(&candidate_bytes)?;
    let attempt = decode::<RunAttempt>(&attempt_bytes)?;

    let expected_source = expected_source_identity()?;
    let expected_tree = sid(UPSTREAM_TREE_OBJECT_ID.as_bytes())?;
    let expected_toolchain = ToolchainIdentity::sha256(sha(TOOLCHAIN_ID.as_bytes()))?;
    let expected_source_manifest = SourceToolchainManifest {
        schema_version: SCHEMA_VERSION,
        source: expected_source.clone(),
        repository: REPOSITORY.into(),
        revision: UPSTREAM_REVISION.into(),
        tree: expected_tree,
        toolchain: expected_toolchain.clone(),
        toolchain_name: TOOLCHAIN_ID.into(),
    };
    let expected_workload_manifest = expected_workload_manifest();
    let expected_verifier_manifest = VerifierManifest {
        schema_version: SCHEMA_VERSION,
        verifier_id: VERIFIER_ID.into(),
        source: verifier_build_identity()?,
    };
    if source_bytes != encode(&expected_source_manifest)?
        || workload_bytes != encode(&expected_workload_manifest)?
        || verifier_bytes != encode(&expected_verifier_manifest)?
    {
        return Err(BaselineError::Other(
            "evaluator-owned manifest bytes do not match this baseline binary".into(),
        ));
    }
    let expected_workload = WorkloadIdentity::sha256(sha(&workload_bytes))?;
    let expected_verifier = VerifierIdentity::sha256(sha(&verifier_bytes))?;
    let expected_profile_artifact = StrictProfile::v1(18).artifact(ProfileArtifactInputs {
        source: expected_source.clone(),
        toolchain: expected_toolchain,
        workload: expected_workload.clone(),
        verifier: expected_verifier.clone(),
    });
    if profile_bytes != encode(&expected_profile_artifact)? {
        return Err(BaselineError::Other(
            "evaluator profile does not match this baseline binary".into(),
        ));
    }
    let expected_profile = ProfileIdentity::sha256(sha(&profile_bytes))?;
    let expected_candidate_manifest = CandidateManifest {
        schema_version: SCHEMA_VERSION,
        candidate_id: "honest-baseline-v1".into(),
        source: expected_source.clone(),
        base_source: expected_source,
        declared_edit_surface: vec!["none".into()],
    };
    if candidate_bytes != encode(&expected_candidate_manifest)? {
        return Err(BaselineError::Other(
            "baseline candidate does not match this baseline binary".into(),
        ));
    }
    let expected_candidate = CandidateIdentity::sha256(sha(&candidate_bytes))?;
    if source.repository != REPOSITORY
        || source.revision != UPSTREAM_REVISION
        || source.source != expected_source_manifest.source
        || source.tree != expected_source_manifest.tree
        || source.toolchain != expected_source_manifest.toolchain
        || source.toolchain_name != TOOLCHAIN_ID
        || verifier.source != expected_verifier_manifest.source
        || profile.profile_id != PROFILE_ID
        || profile.transcript_id != TRANSCRIPT_ID
        || profile.security_profile_id != PCS_PARAMETER_SET_ID
        || profile.source != source.source
        || profile.toolchain != source.toolchain
        || profile.workload != expected_workload
        || profile.verifier != expected_verifier
        || attempt.profile != expected_profile
        || attempt.candidate != expected_candidate
        || attempt.workload != profile.workload
        || attempt.verifier != profile.verifier
        || attempt.receipt != rid(&receipt_bytes)?
        || attempt.host_facts != rid(&host_bytes)?
        || attempt.executable != current_executable_identity()?
        || workload.workload_id != WORKLOAD_ID
        || workload.relation_id != RELATION_ID
        || workload.statement_encoding != STATEMENT_ENCODING
        || workload.public_input_policy != PUBLIC_INPUT_POLICY
        || verifier.verifier_id != VERIFIER_ID
        || candidate.candidate_id != "honest-baseline-v1"
        || candidate.source != source.source
        || candidate.base_source != source.source
        || candidate.declared_edit_surface != ["none"]
        || attempt.authorization_id != "baseline-reconstruction-v1"
        || attempt.ordinal != 1
        || attempt.measurement_boundary != MEASUREMENT_BOUNDARY
        || attempt.command != BUILD_COMMAND
        || attempt.status != AttemptStatus::Completed
        || attempt.stdout != rid(b"")?
        || attempt.stderr != rid(b"")?
    {
        return Err(BaselineError::Other("artifact linkage mismatch".into()));
    }
    Ok(())
}

pub fn profile_labels() -> (&'static str, &'static str, &'static str) {
    (PROFILE_ID, TRANSCRIPT_ID, PCS_PARAMETER_SET_ID)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rewrite_sums(root: &Path) {
        let sums = PACKAGE_FILES
            .iter()
            .map(|name| {
                let bytes = fs::read(root.join(name)).unwrap();
                format!("{}  {name}", sha(&bytes))
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(root.join("SHA256SUMS"), sums).unwrap();
    }

    #[test]
    fn built_package_replays_and_tampering_fails() {
        let root =
            std::env::temp_dir().join(format!("pvfast-baseline-test-{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        build(&root).unwrap();
        replay(&root).unwrap();

        let receipt = root.join("receipt.bin");
        let mut bytes = fs::read(&receipt).unwrap();
        bytes[0] ^= 1;
        fs::write(&receipt, bytes).unwrap();
        assert!(replay(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rewritten_checksums_cannot_hide_semantic_or_executable_substitution() {
        let root = std::env::temp_dir().join(format!(
            "pvfast-baseline-linkage-test-{}",
            std::process::id()
        ));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        build(&root).unwrap();

        let workload_path = root.join("workload.pvfa");
        let mut workload = decode::<WorkloadManifest>(&fs::read(&workload_path).unwrap()).unwrap();
        workload.relation_id = "candidate-owned-relation".into();
        fs::write(&workload_path, encode(&workload).unwrap()).unwrap();
        rewrite_sums(&root);
        assert!(replay(&root).is_err());

        fs::remove_dir_all(&root).unwrap();
        build(&root).unwrap();
        let attempt_path = root.join("attempt.pvfa");
        let mut attempt = decode::<RunAttempt>(&fs::read(&attempt_path).unwrap()).unwrap();
        attempt.executable = ResultIdentity::sha256("00".repeat(32)).unwrap();
        fs::write(&attempt_path, encode(&attempt).unwrap()).unwrap();
        rewrite_sums(&root);
        assert!(replay(&root).is_err());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn noncanonical_package_file_set_fails_closed() {
        let root = std::env::temp_dir().join(format!(
            "pvfast-baseline-file-set-test-{}",
            std::process::id()
        ));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        build(&root).unwrap();
        fs::write(root.join("unexpected.txt"), b"not part of the package").unwrap();
        assert!(replay(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
