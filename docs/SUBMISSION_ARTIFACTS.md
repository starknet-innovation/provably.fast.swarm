# Submission Artifacts

This document specifies the first, non-executing layer of the local
agent-submission lane. The governing records are internal issues #34 and internal #49.

## Trust Boundary

`SubmissionPolicy` is evaluator-owned. It binds the campaign authorization,
trusted base, maximum exact-file edit surface, toolchain, root filesystem,
dependency snapshot, build executable, typed arguments, fixed environment,
target, output path, and resource ceilings.

`CandidateSubmission` is candidate-controlled hostile input. It may only name
a policy, the policy's trusted base, a declared exact-file surface, retained
file digests and sizes, and bounded self-reported agent/model labels. It has no
field for a command, shell fragment, toolchain, dependency, target, output
path, environment variable, or resource limit.

Both artifacts are additive schema-v5 artifact types. They do not change the
attempt-attestation or reservation-finalization signature schemes.

## Canonical Paths

The first release accepts only portable ASCII relative file paths made from
letters, digits, `.`, `_`, `-`, and `/`. Components must be non-empty and may
not be `.` or `..`. Absolute paths, drive prefixes, backslashes, repeated or
trailing separators, control bytes, and non-ASCII spellings fail closed.

The policy and submission surfaces are sorted, unique lists of exact files.
Glob and string-prefix authorization are intentionally absent. Later staging
code must resolve both artifacts and prove the submission surface is a subset
of the policy surface using exact path equality.

Artifact validation cannot establish a filesystem object's type. The staging
boundary must open candidate inputs without following links and reject
symlinks, hard links, directories, devices, races, or bytes whose observed
digest and size differ from the retained `SubmissionFile` entry.

## Build Boundary

`BuildAttestation` is the domain-separated evaluator signature over one
terminal build observation. It binds the campaign and ordinal reservation,
the exact `SubmissionPolicy` and `CandidateSubmission` digests, the complete
materialized source-tree digest, stdout/stderr, containment and cleanup
evidence, terminal status and reason, and exactly one executable-store object
for a successful build. A failed build cannot carry an executable identity;
a completed build cannot omit one or claim unverified cleanup.

Toolchain, rootfs, dependency snapshot, typed argv, environment, target and
limits are reached through the signed policy digest. Submitted paths, file
objects and display labels are reached through the signed submission digest.
Those facts are not copied into the attestation, so there is no second value
that can disagree with the canonical artifact.

The signed artifact alone still does not authorize candidate execution. Issue
internal #34 Phase 2 must implement `BuildContained`, construct this binding only from
retained bytes after verified teardown, and resolve the complete chain before
run or promotion. No candidate build, replay target, CLI submission command,
or concurrent swarm may activate before that chain is independently verified
end to end.

Agent and model labels are display-only, length-bounded UTF-8 with control
characters rejected. They are committed by the submission digest but never
select a path, policy, executable, command, verdict, or ranking rule.

## Non-Claims

- No candidate code is built or run by this phase.
- No public hostile-submission service exists.
- No container boundary is claimed to resist a host-kernel exploit.
- A submission digest embedded in a later candidate identifier will be a
  locator, not proof of the submission-to-build-to-executable chain.
- `BuildAttestation` authenticates an evaluator observation; this phase does
  not yet create that observation because `BuildContained` is not implemented.
- Build reproducibility is not established by these artifacts.
