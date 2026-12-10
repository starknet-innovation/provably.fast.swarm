//! Versioned, canonical artifacts for the evaluator trust boundary.

use core::fmt;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const SCHEMA_VERSION: u32 = 5;
pub const MIN_PROMOTION_REPETITIONS: usize = 3;
pub const MAX_SUBMISSION_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_SUBMISSION_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_SUBMISSION_LABEL_BYTES: usize = 256;

/// The only signature algorithm this schema accepts. Compared as an exact
/// string, with no default and no fallback: an unknown algorithm is a hard
/// rejection rather than a reason to try something else.
pub const SIGNATURE_ALGORITHM_ED25519: &str = "ed25519";
/// The only key purpose an [`AttemptAttestation`] may carry. A signature made
/// for any other purpose is not accepted here even if the key matches, so a
/// key authorized for one role in a future campaign cannot be replayed into
/// this one.
pub const ATTESTATION_KEY_PURPOSE: &str = "provably-fast-attempt-attestation-v1";
/// Domain separator prefixed to every signed preimage. It names the schema
/// version, so a signature is not transferable across a schema change even if
/// the field layout happens to coincide.
pub const ATTESTATION_DOMAIN: &str = "provably-fast/attempt-attestation/v5";
/// A separate role for the evaluator signature that binds one retained
/// attempt to the exact reservation slot it is allowed to consume.
pub const FINALIZATION_KEY_PURPOSE: &str = "provably-fast-reservation-finalization-v1";
/// Domain separator for [`ReservationFinalizationAttestation`]. Keeping this
/// distinct from [`ATTESTATION_DOMAIN`] prevents either signed artifact from
/// being reinterpreted as the other even though the campaign uses one key.
pub const FINALIZATION_DOMAIN: &str = "provably-fast/reservation-finalization/v5";
/// The only key purpose a [`BuildAttestation`] may carry. Build signatures
/// cannot be replayed as run-attempt or reservation-finalization signatures.
pub const BUILD_ATTESTATION_KEY_PURPOSE: &str = "provably-fast-build-attestation-v1";
/// Domain separator for [`BuildAttestation`].
pub const BUILD_ATTESTATION_DOMAIN: &str = "provably-fast/build-attestation/v5";
const MAGIC: &[u8; 4] = b"PVFA";
const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
const MAX_STRING_BYTES: usize = 64 * 1024;
const MAX_LIST_ITEMS: usize = 4096;

macro_rules! identity {
    ($name:ident) => {
        // `Ord` is byte-wise over the digest, giving identities a canonical
        // order so set-based validation runs without per-item allocation.
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name([u8; 32]);
        impl $name {
            pub fn sha256(value: impl AsRef<str>) -> Result<Self, ArtifactError> {
                Ok(Self(parse_sha256(value.as_ref())?))
            }
            pub fn hex(&self) -> String {
                encode_hex(&self.0)
            }
            fn encode_into(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.0);
            }
            fn decode_from(r: &mut Reader<'_>) -> Result<Self, ArtifactError> {
                Ok(Self(r.array()?))
            }
        }
    };
}

identity!(SourceIdentity);
identity!(ToolchainIdentity);
identity!(WorkloadIdentity);
identity!(CandidateIdentity);
identity!(VerifierIdentity);
identity!(ProfileIdentity);
identity!(AttemptIdentity);
identity!(ResultIdentity);
identity!(PromotionPolicyIdentity);
identity!(MeasurementBoundaryIdentity);
identity!(AuthorizationIdentity);
identity!(SubmissionPolicyIdentity);

/// Evaluator-owned campaign authorization: the only place a verification key
/// for [`AttemptAttestation`] may come from.
///
/// This exists so key discovery is impossible. A key present in candidate
/// output, in an attestation that disagrees with this artifact, or supplied
/// directly by a caller is never consulted; verification resolves the key from
/// the campaign's authorization and compares.
///
/// It holds no secret. The private half stays in the evaluator process that
/// signs, and is deliberately absent from the artifact graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignAuthorization {
    pub schema_version: u32,
    pub authorization_id: String,
    pub signature_algorithm: String,
    pub key_purpose: String,
    pub domain: String,
    pub verification_key: [u8; 32],
}

/// The evaluator's signed statement that it observed one attempt.
///
/// # What the signature binds
///
/// `attempt` is the digest of the canonical [`RunAttempt`] bytes, which already
/// contain the candidate identity, executable, receipt, stdout, stderr, host
/// facts, command, measurement boundary, ordinal, elapsed time and status — so
/// all of those are bound transitively and exactly. `replay` binds the
/// [`ReplayResult`] the same way. `candidate_manifest` binds the retained
/// manifest bytes, which were previously validated at run time and then
/// discarded, leaving nothing for replay to re-derive.
///
/// Those fields are deliberately *not* duplicated into this struct. Two places
/// holding one fact create a disagreement that must then be adjudicated; a
/// digest over the canonical bytes has no such seam.
///
/// # What it does not mean
///
/// It authenticates the trusted evaluator's *observation*, not the truth of
/// what was observed. A signed `elapsed_ns` is what this evaluator measured; if
/// its host was contended or its clock wrong, the signature faithfully attests
/// a wrong number. Timing trust rests on host policy and the stability gate.
/// See `docs/ATTEMPT_ATTESTATION.md` for the full threat model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptAttestation {
    pub schema_version: u32,
    pub domain: String,
    pub key_purpose: String,
    pub verification_key: [u8; 32],
    pub authorization: AuthorizationIdentity,
    pub attempt: AttemptIdentity,
    pub replay: ResultIdentity,
    pub candidate_manifest: ResultIdentity,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatorProfile {
    pub schema_version: u32,
    pub profile_id: String,
    pub source: SourceIdentity,
    pub toolchain: ToolchainIdentity,
    pub workload: WorkloadIdentity,
    pub verifier: VerifierIdentity,
    pub transcript_id: String,
    pub security_profile_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceToolchainManifest {
    pub schema_version: u32,
    pub source: SourceIdentity,
    pub repository: String,
    pub revision: String,
    pub tree: SourceIdentity,
    pub toolchain: ToolchainIdentity,
    pub toolchain_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadManifest {
    pub schema_version: u32,
    pub workload_id: String,
    pub statement_encoding: String,
    pub relation_id: String,
    pub public_input_policy: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateManifest {
    pub schema_version: u32,
    pub candidate_id: String,
    pub source: SourceIdentity,
    pub base_source: SourceIdentity,
    pub declared_edit_surface: Vec<String>,
}

/// Evaluator-owned limits for one contained candidate build.
///
/// These values are policy, not candidate input. Phase 2 turns them into
/// kernel/runtime enforcement and records the observed values in a signed
/// build attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmissionBuildLimits {
    pub wall_time_secs: u64,
    pub cpu_time_secs: u64,
    pub memory_bytes: u64,
    pub pids: u32,
    pub writable_bytes: u64,
    pub output_bytes: u64,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
}

/// The complete build authority for a local candidate submission.
///
/// A submission references this artifact by digest. It cannot add a path,
/// choose a toolchain, replace dependencies, reinterpret typed argv, or raise
/// a resource ceiling by placing those values in candidate-controlled bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmissionPolicy {
    pub schema_version: u32,
    pub authorization: AuthorizationIdentity,
    pub policy_id: String,
    pub base_source: SourceIdentity,
    pub maximum_edit_surface: Vec<String>,
    pub toolchain: ToolchainIdentity,
    pub rootfs: ResultIdentity,
    pub dependency_snapshot: ResultIdentity,
    pub build_program: ResultIdentity,
    pub build_argv: Vec<String>,
    pub build_environment: Vec<(String, String)>,
    pub target: String,
    pub output_path: String,
    pub limits: SubmissionBuildLimits,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmissionFile {
    pub path: String,
    pub contents: ResultIdentity,
    pub bytes: u64,
}

/// Candidate-controlled data accepted by the local owner-operated submission
/// lane. Agent and model labels are retained for display only; no evaluator
/// code may interpret them as a path, command, policy, or identity selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateSubmission {
    pub schema_version: u32,
    pub policy: SubmissionPolicyIdentity,
    pub base_source: SourceIdentity,
    pub declared_edit_surface: Vec<String>,
    pub files: Vec<SubmissionFile>,
    pub agent: String,
    pub model: String,
}

/// Terminal class for one evaluator-contained submission build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildStatus {
    Completed,
    CandidateFailed,
    InfrastructureFailed,
}

/// The only executable a successful build may authorize.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildOutput {
    pub executable: ResultIdentity,
    pub executable_store_object: ResultIdentity,
    pub bytes: u64,
    pub mode: u32,
}

/// Evaluator-signed source-to-executable binding for a contained build.
///
/// Build inputs that already live in [`SubmissionPolicy`] and
/// [`CandidateSubmission`] are bound by their canonical digests rather than
/// duplicated here. This prevents two copies of a toolchain, rootfs, argv, or
/// file list from disagreeing while still committing to every one of those
/// values transitively.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildAttestation {
    pub schema_version: u32,
    pub domain: String,
    pub key_purpose: String,
    pub verification_key: [u8; 32],
    pub authorization: AuthorizationIdentity,
    pub ordinal: u32,
    pub reservation: ResultIdentity,
    pub policy: SubmissionPolicyIdentity,
    pub submission: ResultIdentity,
    pub materialized_source_tree: ResultIdentity,
    pub stdout: ResultIdentity,
    pub stderr: ResultIdentity,
    pub containment_evidence: ResultIdentity,
    pub cleanup_evidence: ResultIdentity,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub cleanup_verified: bool,
    pub status: BuildStatus,
    pub reason_code: String,
    pub output: Option<BuildOutput>,
    pub signature: [u8; 64],
}

/// Identifies verifier code only. It must not contain an evaluator-profile
/// identity: `EvaluatorProfile` binds the verifier in the opposite direction,
/// keeping the content-address graph acyclic and constructible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierManifest {
    pub schema_version: u32,
    pub verifier_id: String,
    pub source: SourceIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunAttempt {
    pub schema_version: u32,
    pub authorization_id: String,
    pub ordinal: u32,
    pub profile: ProfileIdentity,
    pub candidate: CandidateIdentity,
    pub workload: WorkloadIdentity,
    pub verifier: VerifierIdentity,
    pub receipt: ResultIdentity,
    pub stdout: ResultIdentity,
    pub stderr: ResultIdentity,
    pub executable: ResultIdentity,
    pub host_facts: ResultIdentity,
    pub command: String,
    pub measurement_boundary: String,
    pub elapsed_ns: u64,
    pub status: AttemptStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptStatus {
    Completed,
    Rejected,
    InfrastructureFailed,
    Unsupported,
}

/// Which campaign side owns an ordinal reservation.
///
/// This lives in the retained artifact rather than only in the ledger path so
/// moving a reservation object between the baseline and candidate indexes is
/// detectable when the ledger resolves the object by digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CampaignSide {
    Baseline,
    Candidate,
}

/// A unique evaluator-created claim on one campaign ordinal.
///
/// The nonce makes two concurrent claims for the same tuple distinct. The
/// ledger publishes exactly one reservation digest under its lock and later
/// requires that same digest for compare-and-swap finalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptReservation {
    pub schema_version: u32,
    pub authorization: AuthorizationIdentity,
    pub side: CampaignSide,
    pub ordinal: u32,
    pub nonce: [u8; 32],
}

/// The evaluator's signed authorization to consume one reservation with one
/// retained attempt attestation.
///
/// The attempt attestation authenticates the evidence record; this artifact
/// authenticates where that record may appear in the campaign ledger. Both
/// are required. Verifying them independently without this tuple binding
/// would permit a valid attempt with the same campaign and ordinal to be
/// paired with the other campaign side or with a different reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationFinalizationAttestation {
    pub schema_version: u32,
    pub domain: String,
    pub key_purpose: String,
    pub verification_key: [u8; 32],
    pub authorization: AuthorizationIdentity,
    pub side: CampaignSide,
    pub ordinal: u32,
    pub reservation: ResultIdentity,
    pub attestation: ResultIdentity,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationFailureStatus {
    Aborted,
    InfrastructureFailed,
}

/// Retained terminal evidence for a claimed ordinal that produced no
/// attested attempt. It consumes the ordinal permanently; recovery may create
/// this artifact but may never delete the reservation or reuse its slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationFailure {
    pub schema_version: u32,
    pub reservation: ResultIdentity,
    pub authorization: AuthorizationIdentity,
    pub side: CampaignSide,
    pub ordinal: u32,
    pub status: ReservationFailureStatus,
    pub reason_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayResult {
    pub schema_version: u32,
    pub attempt: AttemptIdentity,
    pub profile: ProfileIdentity,
    pub verifier: VerifierIdentity,
    pub receipt: ResultIdentity,
    pub status: ReplayStatus,
    pub reason_code: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayStatus {
    Valid,
    Rejected,
    InfrastructureFailed,
    Unsupported,
    Stale,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotionDecision {
    pub schema_version: u32,
    /// Which campaign authorization every attempt in this decision was
    /// checked against. Without this, two decisions produced under
    /// different keys that happen to share a `RunAttempt.authorization_id`
    /// string would be byte-identical: content-addressed traversal from the
    /// decision alone could not tell which authorization justified it, and
    /// swapping the entire authorization/attestation set for another key
    /// using the same free-form ID would leave this artifact's bytes and
    /// digest unchanged.
    pub authorization: AuthorizationIdentity,
    pub baseline_attempts: Vec<AttemptIdentity>,
    pub candidate_attempts: Vec<AttemptIdentity>,
    pub baseline_replays: Vec<ResultIdentity>,
    pub candidate_replays: Vec<ResultIdentity>,
    /// Digest of each baseline attempt's retained `AttemptAttestation` bytes,
    /// in the same order as `baseline_attempts`. `authorization` alone names
    /// which key signed every attempt but gives no content-addressed path
    /// from an attempt to the specific signature that authenticated it; a
    /// verifier replaying this decision could fetch `RunAttempt`/
    /// `ReplayResult` by their listed digests but had no equally direct way
    /// to fetch the matching attestation without an external, undeclared
    /// attempt-to-attestation index.
    pub baseline_attestations: Vec<ResultIdentity>,
    /// The candidate side's counterpart to `baseline_attestations`.
    pub candidate_attestations: Vec<ResultIdentity>,
    pub promotion_policy: PromotionPolicyIdentity,
    pub measurement_boundary: MeasurementBoundaryIdentity,
    pub max_spread_bps: u32,
    pub minimum_speedup_bps: u32,
    pub status: PromotionStatus,
    pub reason_code: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromotionStatus {
    Promoted,
    ValidButNotPromoted,
    Rejected,
    InfrastructureFailed,
    Unsupported,
    Stale,
}

mod private {
    pub trait Sealed {}
}

pub trait Artifact: private::Sealed + Sized {
    const TAG: u8;
    fn schema_version(&self) -> u32;
    fn validate(&self) -> Result<(), ArtifactError>;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ArtifactError>;
    fn decode_body(r: &mut Reader<'_>, version: u32) -> Result<Self, ArtifactError>;
}

macro_rules! artifact {
    ($ty:ty, $tag:expr, $validate:expr, $encode:expr, $decode:expr) => {
        impl private::Sealed for $ty {}
        impl Artifact for $ty {
            const TAG: u8 = $tag;
            fn schema_version(&self) -> u32 {
                self.schema_version
            }
            fn validate(&self) -> Result<(), ArtifactError> {
                validate_version(self.schema_version)?;
                ($validate)(self)
            }
            fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ArtifactError> {
                ($encode)(self, out)
            }
            fn decode_body(r: &mut Reader<'_>, version: u32) -> Result<Self, ArtifactError> {
                ($decode)(r, version)
            }
        }
    };
}

artifact!(
    EvaluatorProfile,
    1,
    |v: &EvaluatorProfile| {
        nonempty("profile_id", &v.profile_id)?;
        nonempty("transcript_id", &v.transcript_id)?;
        nonempty("security_profile_id", &v.security_profile_id)
    },
    |v: &EvaluatorProfile, out: &mut Vec<u8>| {
        put_string(out, &v.profile_id)?;
        v.source.encode_into(out);
        v.toolchain.encode_into(out);
        v.workload.encode_into(out);
        v.verifier.encode_into(out);
        put_string(out, &v.transcript_id)?;
        put_string(out, &v.security_profile_id)
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        profile_id: r.string()?,
        source: SourceIdentity::decode_from(r)?,
        toolchain: ToolchainIdentity::decode_from(r)?,
        workload: WorkloadIdentity::decode_from(r)?,
        verifier: VerifierIdentity::decode_from(r)?,
        transcript_id: r.string()?,
        security_profile_id: r.string()?
    })
);

artifact!(
    SourceToolchainManifest,
    2,
    |v: &SourceToolchainManifest| {
        nonempty("repository", &v.repository)?;
        nonempty("revision", &v.revision)?;
        nonempty("toolchain_name", &v.toolchain_name)
    },
    |v: &SourceToolchainManifest, out: &mut Vec<u8>| {
        v.source.encode_into(out);
        put_string(out, &v.repository)?;
        put_string(out, &v.revision)?;
        v.tree.encode_into(out);
        v.toolchain.encode_into(out);
        put_string(out, &v.toolchain_name)
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        source: SourceIdentity::decode_from(r)?,
        repository: r.string()?,
        revision: r.string()?,
        tree: SourceIdentity::decode_from(r)?,
        toolchain: ToolchainIdentity::decode_from(r)?,
        toolchain_name: r.string()?
    })
);

artifact!(
    WorkloadManifest,
    3,
    |v: &WorkloadManifest| {
        nonempty("workload_id", &v.workload_id)?;
        nonempty("statement_encoding", &v.statement_encoding)?;
        nonempty("relation_id", &v.relation_id)?;
        nonempty("public_input_policy", &v.public_input_policy)
    },
    |v: &WorkloadManifest, out: &mut Vec<u8>| {
        put_string(out, &v.workload_id)?;
        put_string(out, &v.statement_encoding)?;
        put_string(out, &v.relation_id)?;
        put_string(out, &v.public_input_policy)
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        workload_id: r.string()?,
        statement_encoding: r.string()?,
        relation_id: r.string()?,
        public_input_policy: r.string()?
    })
);

artifact!(
    CandidateManifest,
    4,
    |v: &CandidateManifest| {
        nonempty("candidate_id", &v.candidate_id)?;
        if v.declared_edit_surface.is_empty()
            || v.declared_edit_surface.iter().any(|p| p.is_empty())
        {
            return Err(ArtifactError::InvalidField("declared_edit_surface"));
        }
        Ok(())
    },
    |v: &CandidateManifest, out: &mut Vec<u8>| {
        put_string(out, &v.candidate_id)?;
        v.source.encode_into(out);
        v.base_source.encode_into(out);
        put_strings(out, &v.declared_edit_surface)
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        candidate_id: r.string()?,
        source: SourceIdentity::decode_from(r)?,
        base_source: SourceIdentity::decode_from(r)?,
        declared_edit_surface: r.strings()?
    })
);

artifact!(
    SubmissionPolicy,
    14,
    |v: &SubmissionPolicy| {
        nonempty("policy_id", &v.policy_id)?;
        if v.policy_id.len() > MAX_STRING_BYTES {
            return Err(ArtifactError::SizeLimit("string"));
        }
        validate_canonical_paths("maximum_edit_surface", &v.maximum_edit_surface)?;
        if v.build_argv.is_empty() || v.build_argv.len() > MAX_LIST_ITEMS {
            return Err(ArtifactError::InvalidField("build_argv"));
        }
        if v.build_argv
            .iter()
            .any(|arg| arg.is_empty() || arg.len() > MAX_STRING_BYTES || arg.contains('\0'))
        {
            return Err(ArtifactError::InvalidField("build_argv"));
        }
        validate_build_environment(&v.build_environment)?;
        validate_ascii_token("target", &v.target)?;
        validate_canonical_path("output_path", &v.output_path)?;
        validate_submission_limits(&v.limits)
    },
    |v: &SubmissionPolicy, out: &mut Vec<u8>| {
        v.authorization.encode_into(out);
        put_string(out, &v.policy_id)?;
        v.base_source.encode_into(out);
        put_strings(out, &v.maximum_edit_surface)?;
        v.toolchain.encode_into(out);
        v.rootfs.encode_into(out);
        v.dependency_snapshot.encode_into(out);
        v.build_program.encode_into(out);
        put_strings(out, &v.build_argv)?;
        put_string_pairs(out, &v.build_environment)?;
        put_string(out, &v.target)?;
        put_string(out, &v.output_path)?;
        put_submission_limits(out, &v.limits);
        Ok(())
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        authorization: AuthorizationIdentity::decode_from(r)?,
        policy_id: r.string()?,
        base_source: SourceIdentity::decode_from(r)?,
        maximum_edit_surface: r.strings()?,
        toolchain: ToolchainIdentity::decode_from(r)?,
        rootfs: ResultIdentity::decode_from(r)?,
        dependency_snapshot: ResultIdentity::decode_from(r)?,
        build_program: ResultIdentity::decode_from(r)?,
        build_argv: r.strings()?,
        build_environment: r.string_pairs()?,
        target: r.string()?,
        output_path: r.string()?,
        limits: r.submission_limits()?
    })
);

// Invariant: a validated hostile submission has one strictly sorted canonical
// relative path per declared file, the two path lists agree positionally,
// every file has a bounded nonzero claimed size, their checked sum is bounded,
// and display labels are bounded control-free data. Contextual equality with
// the evaluator-owned policy and base is deliberately enforced by Phase 2.
artifact!(
    CandidateSubmission,
    15,
    |v: &CandidateSubmission| {
        validate_canonical_paths("declared_edit_surface", &v.declared_edit_surface)?;
        if v.files.is_empty() || v.files.len() > MAX_LIST_ITEMS {
            return Err(ArtifactError::InvalidField("files"));
        }
        validate_display_label("agent", &v.agent)?;
        validate_display_label("model", &v.model)?;
        let mut total = 0_u64;
        let mut previous: Option<&str> = None;
        for (index, file) in v.files.iter().enumerate() {
            validate_canonical_path("submission_file_path", &file.path)?;
            if previous.is_some_and(|path| path >= file.path.as_str()) {
                return Err(ArtifactError::InvalidField("files"));
            }
            if v.declared_edit_surface.get(index).map(String::as_str) != Some(file.path.as_str()) {
                return Err(ArtifactError::InvalidField("declared_edit_surface"));
            }
            if file.bytes == 0 || file.bytes > MAX_SUBMISSION_FILE_BYTES {
                return Err(ArtifactError::SizeLimit("submission_file"));
            }
            total = total
                .checked_add(file.bytes)
                .ok_or(ArtifactError::LengthOverflow)?;
            previous = Some(&file.path);
        }
        if v.files.len() != v.declared_edit_surface.len() {
            return Err(ArtifactError::InvalidField("declared_edit_surface"));
        }
        if total > MAX_SUBMISSION_TOTAL_BYTES {
            return Err(ArtifactError::SizeLimit("submission_total"));
        }
        Ok(())
    },
    |v: &CandidateSubmission, out: &mut Vec<u8>| {
        v.policy.encode_into(out);
        v.base_source.encode_into(out);
        put_strings(out, &v.declared_edit_surface)?;
        put_submission_files(out, &v.files)?;
        put_string(out, &v.agent)?;
        put_string(out, &v.model)
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        policy: SubmissionPolicyIdentity::decode_from(r)?,
        base_source: SourceIdentity::decode_from(r)?,
        declared_edit_surface: r.strings()?,
        files: r.submission_files()?,
        agent: r.string()?,
        model: r.string()?
    })
);

artifact!(
    BuildAttestation,
    16,
    |v: &BuildAttestation| {
        if v.key_purpose != BUILD_ATTESTATION_KEY_PURPOSE {
            return Err(ArtifactError::KeyPurposeMismatch);
        }
        if v.domain != BUILD_ATTESTATION_DOMAIN {
            return Err(ArtifactError::DomainMismatch);
        }
        if v.verification_key == [0_u8; 32] || v.verification_key == zero_seed_verification_key() {
            return Err(ArtifactError::InvalidField("verification_key"));
        }
        if v.ordinal == 0 {
            return Err(ArtifactError::InvalidField("ordinal"));
        }
        validate_ascii_token("reason_code", &v.reason_code)?;
        match (v.status, &v.output, v.cleanup_verified) {
            (BuildStatus::Completed, Some(output), true) => {
                if output.bytes == 0
                    || output.bytes > 4 * 1024 * 1024 * 1024
                    || output.mode != 0o555
                    || output.executable != output.executable_store_object
                {
                    return Err(ArtifactError::InvalidField("build_output"));
                }
            }
            (BuildStatus::Completed, _, _) => {
                return Err(ArtifactError::InvalidField("build_output"));
            }
            (BuildStatus::CandidateFailed, None, true)
            | (BuildStatus::InfrastructureFailed, None, _) => {}
            _ => return Err(ArtifactError::InvalidField("build_output")),
        }
        Ok(())
    },
    |v: &BuildAttestation, out: &mut Vec<u8>| {
        v.encode_signed_fields(out)?;
        out.extend_from_slice(&v.signature);
        Ok(())
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        domain: r.string()?,
        key_purpose: r.string()?,
        verification_key: r.array()?,
        authorization: AuthorizationIdentity::decode_from(r)?,
        ordinal: r.u32()?,
        reservation: ResultIdentity::decode_from(r)?,
        policy: SubmissionPolicyIdentity::decode_from(r)?,
        submission: ResultIdentity::decode_from(r)?,
        materialized_source_tree: ResultIdentity::decode_from(r)?,
        stdout: ResultIdentity::decode_from(r)?,
        stderr: ResultIdentity::decode_from(r)?,
        containment_evidence: ResultIdentity::decode_from(r)?,
        cleanup_evidence: ResultIdentity::decode_from(r)?,
        stdout_truncated: r.boolean()?,
        stderr_truncated: r.boolean()?,
        cleanup_verified: r.boolean()?,
        status: BuildStatus::decode(r.byte()?)?,
        reason_code: r.string()?,
        output: r.build_output()?,
        signature: r.array()?
    })
);

artifact!(
    VerifierManifest,
    5,
    |v: &VerifierManifest| nonempty("verifier_id", &v.verifier_id),
    |v: &VerifierManifest, out: &mut Vec<u8>| {
        put_string(out, &v.verifier_id)?;
        v.source.encode_into(out);
        Ok(())
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        verifier_id: r.string()?,
        source: SourceIdentity::decode_from(r)?
    })
);

artifact!(
    RunAttempt,
    6,
    |v: &RunAttempt| {
        nonempty("authorization_id", &v.authorization_id)?;
        nonempty("command", &v.command)?;
        nonempty("measurement_boundary", &v.measurement_boundary)?;
        // decode()'s Reader::string() already refuses any string over
        // MAX_STRING_BYTES; a directly-constructed RunAttempt (the exact
        // shape of a caller reconstructing a record from stored artifacts,
        // never having round-tripped through decode) has no such guarantee.
        // Checked here, in validate() itself, so encode() rejects an
        // oversized string before put_string writes out all of it,
        // symmetric with what decode already enforces.
        if v.authorization_id.len() > MAX_STRING_BYTES
            || v.command.len() > MAX_STRING_BYTES
            || v.measurement_boundary.len() > MAX_STRING_BYTES
        {
            return Err(ArtifactError::SizeLimit("string"));
        }
        Ok(())
    },
    |v: &RunAttempt, out: &mut Vec<u8>| {
        put_string(out, &v.authorization_id)?;
        put_u32(out, v.ordinal);
        v.profile.encode_into(out);
        v.candidate.encode_into(out);
        v.workload.encode_into(out);
        v.verifier.encode_into(out);
        v.receipt.encode_into(out);
        v.stdout.encode_into(out);
        v.stderr.encode_into(out);
        v.executable.encode_into(out);
        v.host_facts.encode_into(out);
        put_string(out, &v.command)?;
        put_string(out, &v.measurement_boundary)?;
        put_u64(out, v.elapsed_ns);
        out.push(v.status.code());
        Ok(())
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        authorization_id: r.string()?,
        ordinal: r.u32()?,
        profile: ProfileIdentity::decode_from(r)?,
        candidate: CandidateIdentity::decode_from(r)?,
        workload: WorkloadIdentity::decode_from(r)?,
        verifier: VerifierIdentity::decode_from(r)?,
        receipt: ResultIdentity::decode_from(r)?,
        stdout: ResultIdentity::decode_from(r)?,
        stderr: ResultIdentity::decode_from(r)?,
        executable: ResultIdentity::decode_from(r)?,
        host_facts: ResultIdentity::decode_from(r)?,
        command: r.string()?,
        measurement_boundary: r.string()?,
        elapsed_ns: r.u64()?,
        status: AttemptStatus::decode(r.byte()?)?
    })
);

artifact!(
    ReplayResult,
    7,
    |v: &ReplayResult| {
        // Same reasoning as RunAttempt's validator: decode()'s
        // Reader::option_string() already refuses a reason_code over
        // MAX_STRING_BYTES; a directly-constructed ReplayResult has no such
        // guarantee, so encode() must reject one before put_option_string
        // writes out all of it.
        if v.reason_code
            .as_deref()
            .is_some_and(|s| s.len() > MAX_STRING_BYTES)
        {
            return Err(ArtifactError::SizeLimit("string"));
        }
        Ok(())
    },
    |v: &ReplayResult, out: &mut Vec<u8>| {
        v.attempt.encode_into(out);
        v.profile.encode_into(out);
        v.verifier.encode_into(out);
        v.receipt.encode_into(out);
        out.push(v.status.code());
        put_option_string(out, v.reason_code.as_deref())
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        attempt: AttemptIdentity::decode_from(r)?,
        profile: ProfileIdentity::decode_from(r)?,
        verifier: VerifierIdentity::decode_from(r)?,
        receipt: ResultIdentity::decode_from(r)?,
        status: ReplayStatus::decode(r.byte()?)?,
        reason_code: r.option_string()?
    })
);

artifact!(
    PromotionDecision,
    8,
    |v: &PromotionDecision| {
        nonempty("reason_code", &v.reason_code)?;
        validate_promotion_lists(v)?;
        if v.max_spread_bps == 0 || v.max_spread_bps > 10_000 {
            return Err(ArtifactError::InvalidField("max_spread_bps"));
        }
        if v.minimum_speedup_bps < 10_000 {
            return Err(ArtifactError::InvalidField("minimum_speedup_bps"));
        }
        Ok(())
    },
    |v: &PromotionDecision, out: &mut Vec<u8>| {
        v.authorization.encode_into(out);
        put_attempt_identities(out, &v.baseline_attempts)?;
        put_attempt_identities(out, &v.candidate_attempts)?;
        put_result_identities(out, &v.baseline_replays)?;
        put_result_identities(out, &v.candidate_replays)?;
        put_result_identities(out, &v.baseline_attestations)?;
        put_result_identities(out, &v.candidate_attestations)?;
        v.promotion_policy.encode_into(out);
        v.measurement_boundary.encode_into(out);
        put_u32(out, v.max_spread_bps);
        put_u32(out, v.minimum_speedup_bps);
        out.push(v.status.code());
        put_string(out, &v.reason_code)
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        authorization: AuthorizationIdentity::decode_from(r)?,
        baseline_attempts: r.attempt_identities()?,
        candidate_attempts: r.attempt_identities()?,
        baseline_replays: r.result_identities()?,
        candidate_replays: r.result_identities()?,
        baseline_attestations: r.result_identities()?,
        candidate_attestations: r.result_identities()?,
        promotion_policy: PromotionPolicyIdentity::decode_from(r)?,
        measurement_boundary: MeasurementBoundaryIdentity::decode_from(r)?,
        max_spread_bps: r.u32()?,
        minimum_speedup_bps: r.u32()?,
        status: PromotionStatus::decode(r.byte()?)?,
        reason_code: r.string()?
    })
);

artifact!(
    CampaignAuthorization,
    9,
    |v: &CampaignAuthorization| {
        nonempty("authorization_id", &v.authorization_id)?;
        // Exact match, not a membership test over a permissive set: an
        // unrecognized algorithm, purpose or domain must fail closed rather
        // than fall back to a default.
        if v.signature_algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(ArtifactError::UnsupportedAlgorithm);
        }
        if v.key_purpose != ATTESTATION_KEY_PURPOSE {
            return Err(ArtifactError::KeyPurposeMismatch);
        }
        if v.domain != ATTESTATION_DOMAIN {
            return Err(ArtifactError::DomainMismatch);
        }
        // An all-zero key is not a valid Ed25519 point and is the natural
        // shape of an uninitialized field, so reject it before it can be
        // pinned as a campaign's trust anchor.
        if v.verification_key == [0_u8; 32] {
            return Err(ArtifactError::InvalidField("verification_key"));
        }
        // A zero secret-key seed is a publicly known value, not merely an
        // unlikely random collision: anyone can derive this exact public
        // key and forge attestations that would otherwise verify. Rejected
        // here too, not only at signing entry points, so a
        // CampaignAuthorization decoded from storage or config cannot pin
        // it as a trust anchor even if it never goes through
        // sign_attestation.
        if v.verification_key == zero_seed_verification_key() {
            return Err(ArtifactError::InvalidField("verification_key"));
        }
        VerifyingKey::from_bytes(&v.verification_key)
            .map(|_| ())
            .map_err(|_| ArtifactError::InvalidField("verification_key"))
    },
    |v: &CampaignAuthorization, out: &mut Vec<u8>| {
        put_string(out, &v.authorization_id)?;
        put_string(out, &v.signature_algorithm)?;
        put_string(out, &v.key_purpose)?;
        put_string(out, &v.domain)?;
        out.extend_from_slice(&v.verification_key);
        Ok(())
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        authorization_id: r.string()?,
        signature_algorithm: r.string()?,
        key_purpose: r.string()?,
        domain: r.string()?,
        verification_key: r.array()?
    })
);

artifact!(
    AttemptAttestation,
    10,
    |v: &AttemptAttestation| {
        if v.key_purpose != ATTESTATION_KEY_PURPOSE {
            return Err(ArtifactError::KeyPurposeMismatch);
        }
        if v.domain != ATTESTATION_DOMAIN {
            return Err(ArtifactError::DomainMismatch);
        }
        if v.verification_key == [0_u8; 32] {
            return Err(ArtifactError::InvalidField("verification_key"));
        }
        // Same reasoning as CampaignAuthorization's validator: a zero seed
        // is publicly derivable, so its resulting public key must never be
        // trusted, whether reached by decoding a stored attestation or by
        // sign_attestation's own trailing validate() call below.
        if v.verification_key == zero_seed_verification_key() {
            return Err(ArtifactError::InvalidField("verification_key"));
        }
        Ok(())
    },
    |v: &AttemptAttestation, out: &mut Vec<u8>| {
        v.encode_signed_fields(out)?;
        out.extend_from_slice(&v.signature);
        Ok(())
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        domain: r.string()?,
        key_purpose: r.string()?,
        verification_key: r.array()?,
        authorization: AuthorizationIdentity::decode_from(r)?,
        attempt: AttemptIdentity::decode_from(r)?,
        replay: ResultIdentity::decode_from(r)?,
        candidate_manifest: ResultIdentity::decode_from(r)?,
        signature: r.array()?
    })
);

artifact!(
    AttemptReservation,
    11,
    |v: &AttemptReservation| {
        if v.ordinal == 0 {
            return Err(ArtifactError::InvalidField("ordinal"));
        }
        if v.nonce == [0_u8; 32] {
            return Err(ArtifactError::InvalidField("reservation_nonce"));
        }
        Ok(())
    },
    |v: &AttemptReservation, out: &mut Vec<u8>| {
        v.authorization.encode_into(out);
        out.push(v.side.code());
        put_u32(out, v.ordinal);
        out.extend_from_slice(&v.nonce);
        Ok(())
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        authorization: AuthorizationIdentity::decode_from(r)?,
        side: CampaignSide::decode(r.byte()?)?,
        ordinal: r.u32()?,
        nonce: r.array()?
    })
);

artifact!(
    ReservationFailure,
    12,
    |v: &ReservationFailure| {
        if v.ordinal == 0 {
            return Err(ArtifactError::InvalidField("ordinal"));
        }
        nonempty("reason_code", &v.reason_code)?;
        if v.reason_code.len() > MAX_STRING_BYTES {
            return Err(ArtifactError::SizeLimit("string"));
        }
        Ok(())
    },
    |v: &ReservationFailure, out: &mut Vec<u8>| {
        v.reservation.encode_into(out);
        v.authorization.encode_into(out);
        out.push(v.side.code());
        put_u32(out, v.ordinal);
        out.push(v.status.code());
        put_string(out, &v.reason_code)
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        reservation: ResultIdentity::decode_from(r)?,
        authorization: AuthorizationIdentity::decode_from(r)?,
        side: CampaignSide::decode(r.byte()?)?,
        ordinal: r.u32()?,
        status: ReservationFailureStatus::decode(r.byte()?)?,
        reason_code: r.string()?
    })
);

artifact!(
    ReservationFinalizationAttestation,
    13,
    |v: &ReservationFinalizationAttestation| {
        if v.key_purpose != FINALIZATION_KEY_PURPOSE {
            return Err(ArtifactError::KeyPurposeMismatch);
        }
        if v.domain != FINALIZATION_DOMAIN {
            return Err(ArtifactError::DomainMismatch);
        }
        if v.verification_key == [0_u8; 32] || v.verification_key == zero_seed_verification_key() {
            return Err(ArtifactError::InvalidField("verification_key"));
        }
        if v.ordinal == 0 {
            return Err(ArtifactError::InvalidField("ordinal"));
        }
        Ok(())
    },
    |v: &ReservationFinalizationAttestation, out: &mut Vec<u8>| {
        v.encode_signed_fields(out)?;
        out.extend_from_slice(&v.signature);
        Ok(())
    },
    |r: &mut Reader<'_>, version| Ok(Self {
        schema_version: version,
        domain: r.string()?,
        key_purpose: r.string()?,
        verification_key: r.array()?,
        authorization: AuthorizationIdentity::decode_from(r)?,
        side: CampaignSide::decode(r.byte()?)?,
        ordinal: r.u32()?,
        reservation: ResultIdentity::decode_from(r)?,
        attestation: ResultIdentity::decode_from(r)?,
        signature: r.array()?
    })
);

/// What an [`AttemptAttestation`] commits to, before it is signed.
///
/// Constructing this is the only way to produce or check a signature, so the
/// signer and the verifier cannot disagree about the preimage: both derive it
/// from the same code path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationBinding {
    pub authorization: AuthorizationIdentity,
    pub attempt: AttemptIdentity,
    pub replay: ResultIdentity,
    pub candidate_manifest: ResultIdentity,
}

/// The exact campaign slot and retained record authorized for finalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationFinalizationBinding {
    pub authorization: AuthorizationIdentity,
    pub side: CampaignSide,
    pub ordinal: u32,
    pub reservation: ResultIdentity,
    pub attestation: ResultIdentity,
}

/// Every retained identity observed by one contained build. Policy-owned
/// toolchain, rootfs, dependency, argv, environment, target, and limits are
/// reached through `policy`; candidate file objects and display metadata are
/// reached through `submission`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildAttestationBinding {
    pub authorization: AuthorizationIdentity,
    pub ordinal: u32,
    pub reservation: ResultIdentity,
    pub policy: SubmissionPolicyIdentity,
    pub submission: ResultIdentity,
    pub materialized_source_tree: ResultIdentity,
    pub stdout: ResultIdentity,
    pub stderr: ResultIdentity,
    pub containment_evidence: ResultIdentity,
    pub cleanup_evidence: ResultIdentity,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub cleanup_verified: bool,
    pub status: BuildStatus,
    pub reason_code: String,
    pub output: Option<BuildOutput>,
}

impl AttemptAttestation {
    /// Everything except the signature, in canonical order. Shared by the
    /// codec and by the signing preimage so the two can never drift.
    fn encode_signed_fields(&self, out: &mut Vec<u8>) -> Result<(), ArtifactError> {
        put_string(out, &self.domain)?;
        put_string(out, &self.key_purpose)?;
        out.extend_from_slice(&self.verification_key);
        self.authorization.encode_into(out);
        self.attempt.encode_into(out);
        self.replay.encode_into(out);
        self.candidate_manifest.encode_into(out);
        Ok(())
    }

    /// The exact bytes `Signer::sign` and `VerifyingKey::verify_strict` are
    /// called on — directly, with no hash applied first.
    ///
    /// That omission is deliberate and is part of the versioned contract, not
    /// an implementation detail: Ed25519 (PureEdDSA, RFC 8032) already hashes
    /// its input internally, so an external SHA-256 pre-hash would add no
    /// security margin. It would, however, silently define a *different*
    /// verification scheme — indistinguishable from this one by inspecting an
    /// attestation, only by knowing which convention produced it. Anyone
    /// reproducing this scheme independently must sign/verify these bytes as
    /// returned, not a digest of them, or every signature will fail to cross
    /// implementations while each side's own tests stay green. See
    /// `docs/ATTEMPT_ATTESTATION.md`'s Construction section, and
    /// `preimage_is_signed_directly_without_an_external_prehash` below, which
    /// pins this exact requirement.
    ///
    /// The domain separator leads, so a signature made under one
    /// domain/purpose/schema cannot be reinterpreted under another even if the
    /// remaining bytes coincide.
    fn signing_preimage(&self) -> Result<Vec<u8>, ArtifactError> {
        let mut out = Vec::new();
        put_string(&mut out, ATTESTATION_DOMAIN)?;
        put_u32(&mut out, SCHEMA_VERSION);
        self.encode_signed_fields(&mut out)?;
        Ok(out)
    }

    pub fn binding(&self) -> AttestationBinding {
        AttestationBinding {
            authorization: self.authorization.clone(),
            attempt: self.attempt.clone(),
            replay: self.replay.clone(),
            candidate_manifest: self.candidate_manifest.clone(),
        }
    }

    /// Verifies this attestation against the campaign authorization that pins
    /// its key, failing closed on every mismatch.
    ///
    /// `authorization_digest` is the identity the caller independently
    /// resolved for `authorization`. Verification also derives the canonical
    /// digest internally and requires all three identities to agree, so a
    /// caller cannot authenticate a fabricated matching pair.
    pub fn verify(
        &self,
        authorization: &CampaignAuthorization,
        authorization_digest: &AuthorizationIdentity,
    ) -> Result<(), ArtifactError> {
        self.validate()?;
        authorization.validate()?;
        if authorization.signature_algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(ArtifactError::UnsupportedAlgorithm);
        }
        if self.domain != authorization.domain {
            return Err(ArtifactError::DomainMismatch);
        }
        if self.key_purpose != authorization.key_purpose {
            return Err(ArtifactError::KeyPurposeMismatch);
        }
        // The key is resolved from evaluator-owned authorization. The copy
        // carried by the attestation is accepted only because it is compared
        // here; it is never the source of truth.
        if self.verification_key != authorization.verification_key {
            return Err(ArtifactError::KeyMismatch);
        }
        let derived_authorization = authorization_identity(authorization)?;
        if &derived_authorization != authorization_digest
            || self.authorization != derived_authorization
        {
            return Err(ArtifactError::AuthorizationMismatch);
        }
        let key = VerifyingKey::from_bytes(&authorization.verification_key)
            .map_err(|_| ArtifactError::InvalidField("verification_key"))?;
        let signature = Signature::from_bytes(&self.signature);
        // `verify_strict` rather than `verify`: it rejects non-canonical
        // encodings and small-order/torsion components that plain
        // verification accepts, which is the difference between a signature
        // being unforgeable and merely being hard to forge.
        key.verify_strict(&self.signing_preimage()?, &signature)
            .map_err(|_| ArtifactError::SignatureInvalid)
    }
}

/// Produces a signed attestation for `binding`.
///
/// The secret key is taken as raw bytes and never stored in an artifact. It is
/// copied into a [`SigningKey`] that zeroizes on drop, so it does not outlive
/// this call.
pub fn sign_attestation(
    secret_key: &[u8; 32],
    binding: &AttestationBinding,
) -> Result<AttemptAttestation, ArtifactError> {
    let signing_key = SigningKey::from_bytes(secret_key);
    let mut attestation = AttemptAttestation {
        schema_version: SCHEMA_VERSION,
        domain: ATTESTATION_DOMAIN.to_owned(),
        key_purpose: ATTESTATION_KEY_PURPOSE.to_owned(),
        verification_key: signing_key.verifying_key().to_bytes(),
        authorization: binding.authorization.clone(),
        attempt: binding.attempt.clone(),
        replay: binding.replay.clone(),
        candidate_manifest: binding.candidate_manifest.clone(),
        signature: [0_u8; 64],
    };
    let signature = signing_key.sign(&attestation.signing_preimage()?);
    attestation.signature = signature.to_bytes();
    attestation.validate()?;
    Ok(attestation)
}

impl ReservationFinalizationAttestation {
    fn encode_signed_fields(&self, out: &mut Vec<u8>) -> Result<(), ArtifactError> {
        put_string(out, &self.domain)?;
        put_string(out, &self.key_purpose)?;
        out.extend_from_slice(&self.verification_key);
        self.authorization.encode_into(out);
        out.push(self.side.code());
        put_u32(out, self.ordinal);
        self.reservation.encode_into(out);
        self.attestation.encode_into(out);
        Ok(())
    }

    fn signing_preimage(&self) -> Result<Vec<u8>, ArtifactError> {
        let mut out = Vec::new();
        put_string(&mut out, FINALIZATION_DOMAIN)?;
        put_u32(&mut out, SCHEMA_VERSION);
        self.encode_signed_fields(&mut out)?;
        Ok(out)
    }

    pub fn binding(&self) -> ReservationFinalizationBinding {
        ReservationFinalizationBinding {
            authorization: self.authorization.clone(),
            side: self.side,
            ordinal: self.ordinal,
            reservation: self.reservation.clone(),
            attestation: self.attestation.clone(),
        }
    }

    pub fn verify(
        &self,
        authorization: &CampaignAuthorization,
        authorization_digest: &AuthorizationIdentity,
    ) -> Result<(), ArtifactError> {
        self.validate()?;
        authorization.validate()?;
        if authorization.signature_algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(ArtifactError::UnsupportedAlgorithm);
        }
        if self.verification_key != authorization.verification_key {
            return Err(ArtifactError::KeyMismatch);
        }
        let derived_authorization = authorization_identity(authorization)?;
        if &derived_authorization != authorization_digest
            || self.authorization != derived_authorization
        {
            return Err(ArtifactError::AuthorizationMismatch);
        }
        let key = VerifyingKey::from_bytes(&authorization.verification_key)
            .map_err(|_| ArtifactError::InvalidField("verification_key"))?;
        let signature = Signature::from_bytes(&self.signature);
        key.verify_strict(&self.signing_preimage()?, &signature)
            .map_err(|_| ArtifactError::SignatureInvalid)
    }
}

/// Signs the exact reservation-to-attempt tuple. The secret key is never
/// retained; recovery verifies this artifact using the public campaign
/// authorization already stored in the ledger.
pub fn sign_reservation_finalization(
    secret_key: &[u8; 32],
    binding: &ReservationFinalizationBinding,
) -> Result<ReservationFinalizationAttestation, ArtifactError> {
    let signing_key = SigningKey::from_bytes(secret_key);
    let mut attestation = ReservationFinalizationAttestation {
        schema_version: SCHEMA_VERSION,
        domain: FINALIZATION_DOMAIN.to_owned(),
        key_purpose: FINALIZATION_KEY_PURPOSE.to_owned(),
        verification_key: signing_key.verifying_key().to_bytes(),
        authorization: binding.authorization.clone(),
        side: binding.side,
        ordinal: binding.ordinal,
        reservation: binding.reservation.clone(),
        attestation: binding.attestation.clone(),
        signature: [0_u8; 64],
    };
    attestation.signature = signing_key
        .sign(&attestation.signing_preimage()?)
        .to_bytes();
    attestation.validate()?;
    Ok(attestation)
}

impl BuildAttestation {
    fn encode_signed_fields(&self, out: &mut Vec<u8>) -> Result<(), ArtifactError> {
        put_string(out, &self.domain)?;
        put_string(out, &self.key_purpose)?;
        out.extend_from_slice(&self.verification_key);
        self.authorization.encode_into(out);
        put_u32(out, self.ordinal);
        self.reservation.encode_into(out);
        self.policy.encode_into(out);
        self.submission.encode_into(out);
        self.materialized_source_tree.encode_into(out);
        self.stdout.encode_into(out);
        self.stderr.encode_into(out);
        self.containment_evidence.encode_into(out);
        self.cleanup_evidence.encode_into(out);
        put_bool(out, self.stdout_truncated);
        put_bool(out, self.stderr_truncated);
        put_bool(out, self.cleanup_verified);
        out.push(self.status.code());
        put_string(out, &self.reason_code)?;
        put_build_output(out, self.output.as_ref());
        Ok(())
    }

    fn signing_preimage(&self) -> Result<Vec<u8>, ArtifactError> {
        let mut out = Vec::new();
        put_string(&mut out, BUILD_ATTESTATION_DOMAIN)?;
        put_u32(&mut out, SCHEMA_VERSION);
        self.encode_signed_fields(&mut out)?;
        Ok(out)
    }

    pub fn binding(&self) -> BuildAttestationBinding {
        BuildAttestationBinding {
            authorization: self.authorization.clone(),
            ordinal: self.ordinal,
            reservation: self.reservation.clone(),
            policy: self.policy.clone(),
            submission: self.submission.clone(),
            materialized_source_tree: self.materialized_source_tree.clone(),
            stdout: self.stdout.clone(),
            stderr: self.stderr.clone(),
            containment_evidence: self.containment_evidence.clone(),
            cleanup_evidence: self.cleanup_evidence.clone(),
            stdout_truncated: self.stdout_truncated,
            stderr_truncated: self.stderr_truncated,
            cleanup_verified: self.cleanup_verified,
            status: self.status,
            reason_code: self.reason_code.clone(),
            output: self.output.clone(),
        }
    }

    pub fn verify(
        &self,
        authorization: &CampaignAuthorization,
        authorization_digest: &AuthorizationIdentity,
    ) -> Result<(), ArtifactError> {
        self.validate()?;
        authorization.validate()?;
        if authorization.signature_algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(ArtifactError::UnsupportedAlgorithm);
        }
        if self.verification_key != authorization.verification_key {
            return Err(ArtifactError::KeyMismatch);
        }
        let derived_authorization = authorization_identity(authorization)?;
        if &derived_authorization != authorization_digest
            || self.authorization != derived_authorization
        {
            return Err(ArtifactError::AuthorizationMismatch);
        }
        let key = VerifyingKey::from_bytes(&authorization.verification_key)
            .map_err(|_| ArtifactError::InvalidField("verification_key"))?;
        let signature = Signature::from_bytes(&self.signature);
        key.verify_strict(&self.signing_preimage()?, &signature)
            .map_err(|_| ArtifactError::SignatureInvalid)
    }
}

/// Signs the terminal result of one contained build. The caller must construct
/// the binding from retained bytes after containment teardown; this function
/// only signs that canonical claim and never inspects a live workspace.
pub fn sign_build_attestation(
    secret_key: &[u8; 32],
    binding: &BuildAttestationBinding,
) -> Result<BuildAttestation, ArtifactError> {
    let signing_key = SigningKey::from_bytes(secret_key);
    let mut attestation = BuildAttestation {
        schema_version: SCHEMA_VERSION,
        domain: BUILD_ATTESTATION_DOMAIN.to_owned(),
        key_purpose: BUILD_ATTESTATION_KEY_PURPOSE.to_owned(),
        verification_key: signing_key.verifying_key().to_bytes(),
        authorization: binding.authorization.clone(),
        ordinal: binding.ordinal,
        reservation: binding.reservation.clone(),
        policy: binding.policy.clone(),
        submission: binding.submission.clone(),
        materialized_source_tree: binding.materialized_source_tree.clone(),
        stdout: binding.stdout.clone(),
        stderr: binding.stderr.clone(),
        containment_evidence: binding.containment_evidence.clone(),
        cleanup_evidence: binding.cleanup_evidence.clone(),
        stdout_truncated: binding.stdout_truncated,
        stderr_truncated: binding.stderr_truncated,
        cleanup_verified: binding.cleanup_verified,
        status: binding.status,
        reason_code: binding.reason_code.clone(),
        output: binding.output.clone(),
        signature: [0_u8; 64],
    };
    attestation.signature = signing_key
        .sign(&attestation.signing_preimage()?)
        .to_bytes();
    attestation.validate()?;
    Ok(attestation)
}

/// The verification key matching `secret_key`, so an evaluator can build the
/// campaign authorization that pins its own signing key.
pub fn verification_key_of(secret_key: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret_key)
        .verifying_key()
        .to_bytes()
}

/// Canonical content identity of the evaluator-owned campaign authorization.
/// Signature verification derives this internally rather than trusting a
/// caller to pair an authorization object with its digest correctly.
pub fn authorization_identity(
    authorization: &CampaignAuthorization,
) -> Result<AuthorizationIdentity, ArtifactError> {
    AuthorizationIdentity::sha256(digest(authorization)?)
}

/// The public key an all-zero secret-key seed derives to. Ed25519 key
/// derivation hashes the seed, so this is a specific, valid-looking, and
/// entirely non-obvious 32 bytes to a reader who has not computed it — but
/// it is not a secret: anyone can compute it the same way, so a
/// `CampaignAuthorization` or `AttemptAttestation` pinning it would be
/// forgeable by any observer, not merely by whoever holds the evaluator's
/// real key. Computed here rather than hardcoded so the check is visibly
/// tied to its own reasoning, not an opaque magic constant.
fn zero_seed_verification_key() -> [u8; 32] {
    verification_key_of(&[0_u8; 32])
}

/// Validate the campaign lists of a [`PromotionDecision`].
///
/// # Invariant
///
/// On `Ok(())`, all of the following hold and later stages may rely on them
/// without re-checking:
///
/// * every list has the same length `n`, with
///   `MIN_PROMOTION_REPETITIONS <= n <= MAX_LIST_ITEMS`;
/// * attempt identities are pairwise distinct, within each side and across the
///   baseline/candidate sides;
/// * replay identities are pairwise distinct, within each side and across the
///   baseline/candidate sides.
///
/// This runs during `decode()` of attacker-controlled bytes, so validation is
/// O(n log n) with no per-item heap allocation.
fn validate_promotion_lists(v: &PromotionDecision) -> Result<(), ArtifactError> {
    let n = v.baseline_attempts.len();
    if n < MIN_PROMOTION_REPETITIONS
        || v.candidate_attempts.len() != n
        || v.baseline_replays.len() != n
        || v.candidate_replays.len() != n
        || v.baseline_attestations.len() != n
        || v.candidate_attestations.len() != n
    {
        return Err(ArtifactError::InvalidField("promotion_repetitions"));
    }
    if n > MAX_LIST_ITEMS {
        return Err(ArtifactError::SizeLimit("list"));
    }
    if !unique_and_disjoint(&v.baseline_attempts, &v.candidate_attempts)
        || !unique_and_disjoint(&v.baseline_replays, &v.candidate_replays)
        || !unique_and_disjoint(&v.baseline_attestations, &v.candidate_attestations)
    {
        return Err(ArtifactError::InvalidField("promotion_duplicates"));
    }
    Ok(())
}

/// True when `left` and `right` are each internally duplicate-free and share no
/// element. A single set serves both checks: any duplicate within a side, or
/// any element present on both sides, fails the insert.
fn unique_and_disjoint<T: Ord>(left: &[T], right: &[T]) -> bool {
    let mut seen: BTreeSet<&T> = BTreeSet::new();
    left.iter().all(|value| seen.insert(value)) && right.iter().all(|value| seen.insert(value))
}

macro_rules! coded_enum {
    ($ty:ty, {$($variant:path => $code:expr),+ $(,)?}) => {
        impl $ty {
            fn code(self)->u8 { match self { $($variant=>$code),+ } }
            fn decode(code:u8)->Result<Self,ArtifactError> { match code { $($code=>Ok($variant),)+ _=>Err(ArtifactError::InvalidEnum(code)) } }
        }
    };
}
coded_enum!(AttemptStatus,{AttemptStatus::Completed=>1,AttemptStatus::Rejected=>2,AttemptStatus::InfrastructureFailed=>3,AttemptStatus::Unsupported=>4});
coded_enum!(CampaignSide,{CampaignSide::Baseline=>1,CampaignSide::Candidate=>2});
coded_enum!(ReservationFailureStatus,{ReservationFailureStatus::Aborted=>1,ReservationFailureStatus::InfrastructureFailed=>2});
coded_enum!(ReplayStatus,{ReplayStatus::Valid=>1,ReplayStatus::Rejected=>2,ReplayStatus::InfrastructureFailed=>3,ReplayStatus::Unsupported=>4,ReplayStatus::Stale=>5});
coded_enum!(PromotionStatus,{PromotionStatus::Promoted=>1,PromotionStatus::ValidButNotPromoted=>2,PromotionStatus::Rejected=>3,PromotionStatus::InfrastructureFailed=>4,PromotionStatus::Unsupported=>5,PromotionStatus::Stale=>6});
coded_enum!(BuildStatus,{BuildStatus::Completed=>1,BuildStatus::CandidateFailed=>2,BuildStatus::InfrastructureFailed=>3});

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactError {
    BadMagic,
    WrongType { expected: u8, actual: u8 },
    Truncated,
    TrailingBytes,
    InvalidUtf8,
    UnsupportedSchema(u32),
    InvalidField(&'static str),
    InvalidEnum(u8),
    LengthOverflow,
    SizeLimit(&'static str),
    UnsupportedAlgorithm,
    DomainMismatch,
    KeyPurposeMismatch,
    KeyMismatch,
    AuthorizationMismatch,
    SignatureInvalid,
}
impl fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => f.write_str("invalid artifact magic"),
            Self::WrongType { expected, actual } => write!(
                f,
                "artifact type {actual} does not match expected type {expected}"
            ),
            Self::Truncated => f.write_str("truncated artifact"),
            Self::TrailingBytes => f.write_str("artifact has unknown trailing fields"),
            Self::InvalidUtf8 => f.write_str("artifact string is not UTF-8"),
            Self::UnsupportedSchema(v) => write!(f, "unsupported schema version {v}"),
            Self::InvalidField(name) => write!(f, "invalid required field {name}"),
            Self::InvalidEnum(v) => write!(f, "unknown enum code {v}"),
            Self::LengthOverflow => f.write_str("artifact field exceeds u32 length"),
            Self::SizeLimit(field) => write!(f, "artifact {field} exceeds its size limit"),
            Self::UnsupportedAlgorithm => f.write_str("unsupported signature algorithm"),
            Self::DomainMismatch => f.write_str("attestation domain does not match authorization"),
            Self::KeyPurposeMismatch => f.write_str("attestation key purpose is not accepted here"),
            Self::KeyMismatch => {
                f.write_str("attestation key does not match the pinned campaign key")
            }
            Self::AuthorizationMismatch => {
                f.write_str("attestation is bound to a different campaign authorization")
            }
            Self::SignatureInvalid => f.write_str("attestation signature failed verification"),
        }
    }
}
impl std::error::Error for ArtifactError {}

pub fn encode<T: Artifact>(artifact: &T) -> Result<Vec<u8>, ArtifactError> {
    artifact.validate()?;
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(T::TAG);
    put_u32(&mut out, artifact.schema_version());
    artifact.encode_body(&mut out)?;
    if out.len() > MAX_ARTIFACT_BYTES {
        return Err(ArtifactError::SizeLimit("bytes"));
    }
    Ok(out)
}
pub fn decode<T: Artifact>(bytes: &[u8]) -> Result<T, ArtifactError> {
    if bytes.len() > MAX_ARTIFACT_BYTES {
        return Err(ArtifactError::SizeLimit("bytes"));
    }
    let mut r = Reader::new(bytes);
    if r.take(4)? != MAGIC {
        return Err(ArtifactError::BadMagic);
    }
    let actual = r.byte()?;
    if actual != T::TAG {
        return Err(ArtifactError::WrongType {
            expected: T::TAG,
            actual,
        });
    }
    let version = r.u32()?;
    validate_version(version)?;
    let artifact = T::decode_body(&mut r, version)?;
    r.finish()?;
    artifact.validate()?;
    if encode(&artifact)? != bytes {
        return Err(ArtifactError::TrailingBytes);
    }
    Ok(artifact)
}

pub fn digest<T: Artifact>(artifact: &T) -> Result<String, ArtifactError> {
    Ok(encode_hex(&Sha256::digest(encode(artifact)?)))
}
pub fn verify_digest<T: Artifact>(artifact: &T, expected: &str) -> Result<(), ArtifactError> {
    parse_sha256(expected)?;
    if digest(artifact)? != expected {
        return Err(ArtifactError::InvalidField("expected_digest"));
    }
    Ok(())
}
pub fn decode_expected<T: Artifact>(bytes: &[u8], expected: &str) -> Result<T, ArtifactError> {
    let artifact = decode(bytes)?;
    verify_digest(&artifact, expected)?;
    Ok(artifact)
}

fn validate_version(v: u32) -> Result<(), ArtifactError> {
    if v == SCHEMA_VERSION {
        Ok(())
    } else {
        Err(ArtifactError::UnsupportedSchema(v))
    }
}
fn nonempty(field: &'static str, v: &str) -> Result<(), ArtifactError> {
    if v.is_empty() {
        Err(ArtifactError::InvalidField(field))
    } else {
        Ok(())
    }
}

fn validate_canonical_path(field: &'static str, path: &str) -> Result<(), ArtifactError> {
    if path.is_empty() || path.len() > MAX_STRING_BYTES {
        return Err(ArtifactError::InvalidField(field));
    }
    if path.bytes().any(|byte| {
        !matches!(
            byte,
            b'a'..=b'z'
                | b'A'..=b'Z'
                | b'0'..=b'9'
                | b'.'
                | b'_'
                | b'-'
                | b'/'
        )
    }) {
        return Err(ArtifactError::InvalidField(field));
    }
    if path
        .split('/')
        .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return Err(ArtifactError::InvalidField(field));
    }
    Ok(())
}

fn validate_canonical_paths(field: &'static str, paths: &[String]) -> Result<(), ArtifactError> {
    if paths.is_empty() || paths.len() > MAX_LIST_ITEMS {
        return Err(ArtifactError::InvalidField(field));
    }
    let mut previous: Option<&str> = None;
    for path in paths {
        validate_canonical_path(field, path)?;
        if previous.is_some_and(|prior| prior >= path.as_str()) {
            return Err(ArtifactError::InvalidField(field));
        }
        previous = Some(path);
    }
    Ok(())
}

fn validate_ascii_token(field: &'static str, value: &str) -> Result<(), ArtifactError> {
    if value.is_empty()
        || value.len() > MAX_STRING_BYTES
        || value.bytes().any(|byte| {
            !matches!(
                byte,
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-'
            )
        })
    {
        return Err(ArtifactError::InvalidField(field));
    }
    Ok(())
}

fn validate_display_label(field: &'static str, value: &str) -> Result<(), ArtifactError> {
    if value.is_empty()
        || value.len() > MAX_SUBMISSION_LABEL_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(ArtifactError::InvalidField(field));
    }
    Ok(())
}

fn validate_build_environment(values: &[(String, String)]) -> Result<(), ArtifactError> {
    if values.len() > 128 {
        return Err(ArtifactError::SizeLimit("build_environment"));
    }
    let mut previous: Option<&str> = None;
    for (key, value) in values {
        let key_valid = !key.is_empty()
            && key.len() <= 128
            && key.bytes().enumerate().all(|(index, byte)| match byte {
                b'A'..=b'Z' | b'_' => true,
                b'0'..=b'9' => index > 0,
                _ => false,
            });
        if !key_valid
            || value.len() > 4096
            || value
                .bytes()
                .any(|byte| byte == 0 || byte == b'\n' || byte == b'\r')
            || previous.is_some_and(|prior| prior >= key.as_str())
        {
            return Err(ArtifactError::InvalidField("build_environment"));
        }
        previous = Some(key);
    }
    Ok(())
}

fn validate_submission_limits(limits: &SubmissionBuildLimits) -> Result<(), ArtifactError> {
    const MAX_SECS: u64 = 3_600;
    const MAX_MEMORY_BYTES: u64 = 128 * 1024 * 1024 * 1024;
    const MAX_WRITABLE_BYTES: u64 = 128 * 1024 * 1024 * 1024;
    const MAX_OUTPUT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
    const MAX_LOG_BYTES: u64 = 16 * 1024 * 1024;

    if !(1..=MAX_SECS).contains(&limits.wall_time_secs)
        || !(1..=MAX_SECS).contains(&limits.cpu_time_secs)
        || !(1..=MAX_MEMORY_BYTES).contains(&limits.memory_bytes)
        || !(1..=4096).contains(&limits.pids)
        || !(1..=MAX_WRITABLE_BYTES).contains(&limits.writable_bytes)
        || !(1..=MAX_OUTPUT_BYTES).contains(&limits.output_bytes)
        || limits.output_bytes > limits.writable_bytes
        || !(1..=MAX_LOG_BYTES).contains(&limits.stdout_bytes)
        || !(1..=MAX_LOG_BYTES).contains(&limits.stderr_bytes)
    {
        return Err(ArtifactError::InvalidField("submission_limits"));
    }
    Ok(())
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes())
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_string(out: &mut Vec<u8>, v: &str) -> Result<(), ArtifactError> {
    if v.len() > MAX_STRING_BYTES {
        return Err(ArtifactError::SizeLimit("string"));
    }
    let n = u32::try_from(v.len()).map_err(|_| ArtifactError::LengthOverflow)?;
    let encoded_len = 4_usize
        .checked_add(v.len())
        .and_then(|additional| out.len().checked_add(additional))
        .ok_or(ArtifactError::LengthOverflow)?;
    if encoded_len > MAX_ARTIFACT_BYTES {
        return Err(ArtifactError::SizeLimit("bytes"));
    }
    put_u32(out, n);
    out.extend_from_slice(v.as_bytes());
    Ok(())
}
fn put_strings(out: &mut Vec<u8>, values: &[String]) -> Result<(), ArtifactError> {
    let n = u32::try_from(values.len()).map_err(|_| ArtifactError::LengthOverflow)?;
    put_u32(out, n);
    for v in values {
        put_string(out, v)?
    }
    Ok(())
}
fn put_string_pairs(out: &mut Vec<u8>, values: &[(String, String)]) -> Result<(), ArtifactError> {
    put_identity_count(out, values.len())?;
    for (key, value) in values {
        put_string(out, key)?;
        put_string(out, value)?;
    }
    Ok(())
}
fn put_submission_files(out: &mut Vec<u8>, values: &[SubmissionFile]) -> Result<(), ArtifactError> {
    put_identity_count(out, values.len())?;
    for file in values {
        put_string(out, &file.path)?;
        file.contents.encode_into(out);
        put_u64(out, file.bytes);
    }
    Ok(())
}
fn put_submission_limits(out: &mut Vec<u8>, limits: &SubmissionBuildLimits) {
    put_u64(out, limits.wall_time_secs);
    put_u64(out, limits.cpu_time_secs);
    put_u64(out, limits.memory_bytes);
    put_u32(out, limits.pids);
    put_u64(out, limits.writable_bytes);
    put_u64(out, limits.output_bytes);
    put_u64(out, limits.stdout_bytes);
    put_u64(out, limits.stderr_bytes);
}
fn put_bool(out: &mut Vec<u8>, value: bool) {
    out.push(u8::from(value));
}
fn put_build_output(out: &mut Vec<u8>, value: Option<&BuildOutput>) {
    match value {
        None => out.push(0),
        Some(output) => {
            out.push(1);
            output.executable.encode_into(out);
            output.executable_store_object.encode_into(out);
            put_u64(out, output.bytes);
            put_u32(out, output.mode);
        }
    }
}
fn put_attempt_identities(
    out: &mut Vec<u8>,
    values: &[AttemptIdentity],
) -> Result<(), ArtifactError> {
    put_identity_count(out, values.len())?;
    for value in values {
        value.encode_into(out);
    }
    Ok(())
}
fn put_result_identities(
    out: &mut Vec<u8>,
    values: &[ResultIdentity],
) -> Result<(), ArtifactError> {
    put_identity_count(out, values.len())?;
    for value in values {
        value.encode_into(out);
    }
    Ok(())
}
fn put_identity_count(out: &mut Vec<u8>, len: usize) -> Result<(), ArtifactError> {
    if len > MAX_LIST_ITEMS {
        return Err(ArtifactError::SizeLimit("list"));
    }
    put_u32(
        out,
        u32::try_from(len).map_err(|_| ArtifactError::LengthOverflow)?,
    );
    Ok(())
}
fn put_option_string(out: &mut Vec<u8>, v: Option<&str>) -> Result<(), ArtifactError> {
    match v {
        None => out.push(0),
        Some(s) => {
            out.push(1);
            put_string(out, s)?
        }
    }
    Ok(())
}

pub struct Reader<'a> {
    bytes: &'a [u8],
    cursor: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], ArtifactError> {
        let end = self
            .cursor
            .checked_add(n)
            .ok_or(ArtifactError::LengthOverflow)?;
        let v = self
            .bytes
            .get(self.cursor..end)
            .ok_or(ArtifactError::Truncated)?;
        self.cursor = end;
        Ok(v)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], ArtifactError> {
        self.take(N)?
            .try_into()
            .map_err(|_| ArtifactError::Truncated)
    }
    fn byte(&mut self) -> Result<u8, ArtifactError> {
        Ok(self.take(1)?[0])
    }
    fn boolean(&mut self) -> Result<bool, ArtifactError> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            value => Err(ArtifactError::InvalidEnum(value)),
        }
    }
    fn u32(&mut self) -> Result<u32, ArtifactError> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, ArtifactError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn string(&mut self) -> Result<String, ArtifactError> {
        let n = usize::try_from(self.u32()?).map_err(|_| ArtifactError::LengthOverflow)?;
        if n > MAX_STRING_BYTES {
            return Err(ArtifactError::SizeLimit("string"));
        }
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| ArtifactError::InvalidUtf8)
    }
    fn strings(&mut self) -> Result<Vec<String>, ArtifactError> {
        let n = usize::try_from(self.u32()?).map_err(|_| ArtifactError::LengthOverflow)?;
        if n > MAX_LIST_ITEMS {
            return Err(ArtifactError::SizeLimit("list"));
        }
        let mut v = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            v.push(self.string()?)
        }
        Ok(v)
    }
    fn string_pairs(&mut self) -> Result<Vec<(String, String)>, ArtifactError> {
        let n = self.identity_count()?;
        let mut values = Vec::with_capacity(n.min(128));
        for _ in 0..n {
            values.push((self.string()?, self.string()?));
        }
        Ok(values)
    }
    fn submission_files(&mut self) -> Result<Vec<SubmissionFile>, ArtifactError> {
        let n = self.identity_count()?;
        let mut values = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            values.push(SubmissionFile {
                path: self.string()?,
                contents: ResultIdentity::decode_from(self)?,
                bytes: self.u64()?,
            });
        }
        Ok(values)
    }
    fn submission_limits(&mut self) -> Result<SubmissionBuildLimits, ArtifactError> {
        Ok(SubmissionBuildLimits {
            wall_time_secs: self.u64()?,
            cpu_time_secs: self.u64()?,
            memory_bytes: self.u64()?,
            pids: self.u32()?,
            writable_bytes: self.u64()?,
            output_bytes: self.u64()?,
            stdout_bytes: self.u64()?,
            stderr_bytes: self.u64()?,
        })
    }
    fn build_output(&mut self) -> Result<Option<BuildOutput>, ArtifactError> {
        match self.byte()? {
            0 => Ok(None),
            1 => Ok(Some(BuildOutput {
                executable: ResultIdentity::decode_from(self)?,
                executable_store_object: ResultIdentity::decode_from(self)?,
                bytes: self.u64()?,
                mode: self.u32()?,
            })),
            value => Err(ArtifactError::InvalidEnum(value)),
        }
    }
    fn attempt_identities(&mut self) -> Result<Vec<AttemptIdentity>, ArtifactError> {
        let n = self.identity_count()?;
        (0..n).map(|_| AttemptIdentity::decode_from(self)).collect()
    }
    fn result_identities(&mut self) -> Result<Vec<ResultIdentity>, ArtifactError> {
        let n = self.identity_count()?;
        (0..n).map(|_| ResultIdentity::decode_from(self)).collect()
    }
    fn identity_count(&mut self) -> Result<usize, ArtifactError> {
        let n = usize::try_from(self.u32()?).map_err(|_| ArtifactError::LengthOverflow)?;
        if n > MAX_LIST_ITEMS {
            return Err(ArtifactError::SizeLimit("list"));
        }
        Ok(n)
    }
    fn option_string(&mut self) -> Result<Option<String>, ArtifactError> {
        match self.byte()? {
            0 => Ok(None),
            1 => Ok(Some(self.string()?)),
            v => Err(ArtifactError::InvalidEnum(v)),
        }
    }
    fn finish(&self) -> Result<(), ArtifactError> {
        if self.cursor == self.bytes.len() {
            Ok(())
        } else {
            Err(ArtifactError::TrailingBytes)
        }
    }
}

fn parse_sha256(v: &str) -> Result<[u8; 32], ArtifactError> {
    if v.len() != 64 {
        return Err(ArtifactError::InvalidField("sha256"));
    }
    let mut out = [0; 32];
    for (i, c) in v.as_bytes().chunks_exact(2).enumerate() {
        let h = hex_nibble(c[0]).ok_or(ArtifactError::InvalidField("sha256"))?;
        let l = hex_nibble(c[1]).ok_or(ArtifactError::InvalidField("sha256"))?;
        out[i] = (h << 4) | l
    }
    Ok(out)
}
fn hex_nibble(v: u8) -> Option<u8> {
    match v {
        b'0'..=b'9' => Some(v - b'0'),
        b'a'..=b'f' => Some(v - b'a' + 10),
        _ => None,
    }
}
fn encode_hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(H[(b >> 4) as usize] as char);
        out.push(H[(b & 15) as usize] as char)
    }
    out
}

#[cfg(test)]
mod schema_tests {
    use super::*;

    #[test]
    fn prior_global_schema_fails_as_unsupported() {
        // Every superseded version, not just the oldest. v4 matters most here:
        // it is the immediately preceding schema, so it is the one an
        // artifact retained from before the attestation bump would carry, and
        // accepting it would silently reintroduce unauthenticated attempts
        // under a schema that has no attestation field at all.
        for superseded in [1_u32, 2, 3, 4] {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(MAGIC);
            bytes.push(RunAttempt::TAG);
            bytes.extend_from_slice(&superseded.to_be_bytes());
            assert_eq!(
                decode::<RunAttempt>(&bytes),
                Err(ArtifactError::UnsupportedSchema(superseded)),
                "schema v{superseded} must fail closed"
            );
        }
        // And a future version, so the check is not merely a denylist.
        let mut ahead = Vec::new();
        ahead.extend_from_slice(MAGIC);
        ahead.push(RunAttempt::TAG);
        ahead.extend_from_slice(&(SCHEMA_VERSION + 1).to_be_bytes());
        assert_eq!(
            decode::<RunAttempt>(&ahead),
            Err(ArtifactError::UnsupportedSchema(SCHEMA_VERSION + 1))
        );
    }

    #[test]
    fn prior_promotion_schema_and_oversized_identity_list_fail_closed() {
        let mut prior = Vec::new();
        prior.extend_from_slice(MAGIC);
        prior.push(PromotionDecision::TAG);
        prior.extend_from_slice(&3_u32.to_be_bytes());
        assert_eq!(
            decode::<PromotionDecision>(&prior),
            Err(ArtifactError::UnsupportedSchema(3))
        );

        let mut oversized = Vec::new();
        oversized.extend_from_slice(MAGIC);
        oversized.push(PromotionDecision::TAG);
        oversized.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
        oversized.extend_from_slice(&[0_u8; 32]); // authorization, read before the list
        oversized.extend_from_slice(&((MAX_LIST_ITEMS + 1) as u32).to_be_bytes());
        assert_eq!(
            decode::<PromotionDecision>(&oversized),
            Err(ArtifactError::SizeLimit("list"))
        );
    }

    #[test]
    fn oversized_artifacts_and_lengths_fail_before_allocation() {
        assert_eq!(
            decode::<WorkloadManifest>(&vec![0_u8; MAX_ARTIFACT_BYTES + 1]),
            Err(ArtifactError::SizeLimit("bytes"))
        );

        let mut oversized_string = Vec::new();
        oversized_string.extend_from_slice(MAGIC);
        oversized_string.push(WorkloadManifest::TAG);
        oversized_string.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
        oversized_string.extend_from_slice(&((MAX_STRING_BYTES + 1) as u32).to_be_bytes());
        assert_eq!(
            decode::<WorkloadManifest>(&oversized_string),
            Err(ArtifactError::SizeLimit("string"))
        );
    }
}
