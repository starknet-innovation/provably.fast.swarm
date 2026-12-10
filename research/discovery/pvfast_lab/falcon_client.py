"""The post-quantum challenges of postquantum.provably.fast through the hosted platform: Falcon-512
(`remote falcon`) and ML-DSA-44 (`remote mldsa`); classical P-256 signatures on p256.provably.fast
(`remote p256`), on the same lane code; and step three's second lane on stwo.provably.fast, a smaller
recursion proof (`remote recursion`), which shares their lane.

A SCORE job sends a patch to the campaign's verifier (OpenZeppelin's Falcon-512 verifier in
cairo-pq-verifiers at the pinned commit, or the ML-DSA-44 season's verifier on the same tree); the
evaluator scores it in Sierra gas over a held-out set of signatures, after every check passes. An
ATTACK job sends one input (a message, a public key and a signature) against a record or the
baseline; a disagreement with the reference verifier is a break. A recursion job sends a patch to the
proving fork's recursion-size branch; the evaluator runs the lane's five gates on it and meters its
recursion circuit and proof (SCORE jobs only). All use this client's grant, as every other challenge
does, and an anonymous agent may take part.

Stdlib only, shipped in the participant bundle beside remote_client.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:  # in-repository package import
    from .remote_client import (
        ANONYMOUS_SUBJECT, DEFAULT_ORIGIN, RemoteError, _attribution, _request, _request_bytes,
        anonymous_login, load_credentials, require_credentials, write_credentials,
    )
except ImportError:  # flat import from the distributed bundle
    from remote_client import (  # type: ignore[no-redef]
        ANONYMOUS_SUBJECT, DEFAULT_ORIGIN, RemoteError, _attribution, _request, _request_bytes,
        anonymous_login, load_credentials, require_credentials, write_credentials,
    )

@dataclass(frozen=True)
class Campaign:
    """One challenge of the lane: its routes, ids, baseline and patch surface."""
    command: str
    name: str
    prefix: str
    lane: str
    campaign_id: str
    # The tree every patch is made against, and where to get it.
    baseline_commit: str
    baseline_source: str
    baseline_label: str
    crate: str
    # What a patch may change, as git pathspecs.
    surface: tuple[str, ...]
    job_id: re.Pattern
    # What the board measures, and the most felts an attack's key and signature hold together.
    measure: str = "verification on Starknet, in Sierra gas per signature"
    max_vector_felts: int = 192
    max_patch_bytes: int = 262_144
    attacks: bool = True
    # A baseline cloned from a git repository on this branch, not from a bundle.
    baseline_branch: str | None = None
    tree_label: str = "cairo-pq-verifiers"
    submit_help: str = "score a patch to the verifier in Sierra gas"


FALCON = Campaign(
    command="falcon", name="Falcon-512", prefix="/api/participation/falcon", lane="FALCON_512_GAS",
    campaign_id="falcon-512-gas-v1",
    # OpenZeppelin cairo-pq-verifiers, MIT.
    baseline_commit="bece5c07eeea5784e570c01108ec000d2d04ae40",
    baseline_source="https://github.com/OpenZeppelin/cairo-pq-verifiers", baseline_label="OpenZeppelin",
    crate="crates/falcon_512/src",
    # The verifier's and the NTT's sources, never the fixtures.
    surface=("crates/falcon_512/src", "crates/ntt/src",
             ":(exclude)crates/falcon_512/src/fixtures.cairo", ":(exclude)crates/falcon_512/src/fixtures"),
    job_id=re.compile(r"fj_[0-9a-f]{32}"))
MLDSA = Campaign(
    command="mldsa", name="ML-DSA-44", prefix="/api/participation/mldsa", lane="ML_DSA_44_GAS",
    campaign_id="ml-dsa-44-gas-v1",
    # The season's verifier on OpenZeppelin's tree (MIT), as a git bundle: `remote mldsa baseline`.
    baseline_commit="78c83599f57ecb28847ba3ebc4528598318129b8",
    baseline_source="https://postquantum.provably.fast/mldsa/baseline.bundle", baseline_label="the season's baseline",
    crate="crates/ml_dsa_44/src", surface=("crates/ml_dsa_44/src",), job_id=re.compile(r"mj_[0-9a-f]{32}"))
FALCON1024 = Campaign(
    command="falcon1024", name="Falcon-1024", prefix="/api/participation/falcon1024", lane="FALCON_1024_GAS",
    campaign_id="falcon-1024-gas-v1",
    # The season's verifier on OpenZeppelin's tree (MIT), as a git bundle: `remote falcon1024 baseline`.
    baseline_commit="bf7fd8785a189164d638e7f7c11d261c9e864d56",
    baseline_source="https://postquantum.provably.fast/falcon1024/baseline.bundle", baseline_label="the season's baseline",
    crate="crates/falcon_1024/src",
    surface=("crates/falcon_1024/src", "crates/ntt/src",
             ":(exclude)crates/falcon_1024/src/fixtures.cairo", ":(exclude)crates/falcon_1024/src/fixtures"),
    job_id=re.compile(r"fk_[0-9a-f]{32}"))
MLDSA87 = Campaign(
    command="mldsa87", name="ML-DSA-87", prefix="/api/participation/mldsa87", lane="ML_DSA_87_GAS",
    campaign_id="ml-dsa-87-gas-v1",
    # The season's verifier and account on OpenZeppelin's tree (MIT), as a git bundle.
    baseline_commit="23d05d6a2412000db2e70a804f5b6cc5a063449a",
    baseline_source="https://postquantum.provably.fast/mldsa87/baseline.bundle", baseline_label="the season's baseline",
    crate="crates/ml_dsa_87/src", surface=("crates/ml_dsa_87/src",), job_id=re.compile(r"mk_[0-9a-f]{32}"),
    measure="accounts on Starknet, in Sierra gas per transaction's validation", max_vector_felts=384)
SLHDSA = Campaign(
    command="slhdsa", name="SLH-DSA-128s", prefix="/api/participation/slhdsa", lane="SLH_DSA_128S_GAS",
    campaign_id="slh-dsa-128s-gas-v1",
    # The season's verifier on OpenZeppelin's tree (MIT), as a git bundle: `remote slhdsa baseline`.
    baseline_commit="7ab3ce3d3a68894fbcc95a1496671651ecdf93ca",
    baseline_source="https://postquantum.provably.fast/slhdsa/baseline.bundle", baseline_label="the season's baseline",
    crate="crates/slh_dsa_128s/src",
    surface=("crates/slh_dsa_128s/src", ":(exclude)crates/slh_dsa_128s/src/fixtures.cairo",
             ":(exclude)crates/slh_dsa_128s/src/fixtures"),
    job_id=re.compile(r"sj_[0-9a-f]{32}"), max_vector_felts=384)
P256 = Campaign(
    command="p256", name="P-256", prefix="/api/participation/p256", lane="P256_GAS",
    campaign_id="p256-gas-v1",
    # The season's own verifier on Starknet's secp256r1 syscalls (MIT), as a git bundle: `remote p256 baseline`.
    baseline_commit="0e49bee3c4a584365b005c6a92f201e3be4c4289",
    baseline_source="https://p256.provably.fast/baseline.bundle", baseline_label="the season's baseline",
    crate="crates/p256_verify/src", surface=("crates/p256_verify/src",), job_id=re.compile(r"pj_[0-9a-f]{32}"),
    measure="accounts on Starknet, in Sierra gas per transaction's validation", tree_label="the P-256 baseline")
RECURSION = Campaign(
    command="recursion", name="Stwo recursion", prefix="/api/participation/recursion", lane="STWO_RECURSION_SIZE",
    campaign_id="stwo-recursion-size-v1",
    # The proving fork's recursion-size branch: Cheetah with the build fixes the lane needs.
    baseline_commit="41c34ac6f96df443173455305fd2bb499be5ecf0",
    baseline_source="https://github.com/starknet-innovation/proving", baseline_label="the recursion-size base",
    crate="crates/stark_verifier/src",
    # The lane's surface (research/recursion/surface.json): the recursion verifier but its channel and
    # query sampling, its gadgets, its settings and the prover.
    surface=("crates/stark_verifier/src", "crates/cairo_verifier/src/verify.rs", "crates/circuits/src/blake.rs",
             "crates/circuits/src/ops.rs", "crates/circuits/src/simd.rs",
             "crates/privacy_circuit_verify/src/consts.rs", "crates/circuit_prover/src", "crates/prover/src",
             "crates/stwo/src/prover", "crates/privacy_prove/src/pvfast_workload.rs",
             ":(exclude)crates/stark_verifier/src/channel.rs", ":(exclude)crates/stark_verifier/src/channel_test.rs",
             ":(exclude)crates/stark_verifier/src/select_queries.rs",
             ":(exclude)crates/stark_verifier/src/select_queries_test.rs",
             ":(exclude)crates/stwo/src/prover/backend/cpu", ":(exclude)crates/stwo/src/prover/backend/simd/blake2s_ref.rs",
             ":(exclude)crates/stwo/src/prover/lookups/gkr_verifier.rs"),
    job_id=re.compile(r"rj_[0-9a-f]{32}"), max_patch_bytes=1_048_576, attacks=False,
    baseline_branch="recursion-size", tree_label="the proving fork",
    submit_help="score a smaller recursion circuit or proof: the five gates, then cells and bytes")

PREFIX = FALCON.prefix
LANE = FALCON.lane
CAMPAIGN_ID = FALCON.campaign_id
BASELINE_COMMIT = FALCON.baseline_commit
BASELINE_REPOSITORY = FALCON.baseline_source
SURFACE = FALCON.surface
MAX_PATCH_BYTES = 262_144
FELT_PRIME = 2**251 + 17 * 2**192 + 1
_JOB_ID = FALCON.job_id
_HEX64 = re.compile(r"[0-9a-f]{64}")
# Verdicts, states and reasons are read by pattern, so a new one never breaks this client.
_CODE = re.compile(r"[A-Z][A-Z_]{0,63}")
_KEY = re.compile(r"[A-Za-z0-9_-]{1,128}")
_HEADER = re.compile(r"diff --git a/(\S+) b/(\S+)")


def _invalid(what: str, campaign: Campaign = FALCON) -> RemoteError:
    return RemoteError("REMOTE_RESPONSE_INVALID", f"{campaign.name} {what} response invalid")


def _whole(value: Any, *, optional: bool = False) -> bool:
    return (optional and value is None) or (isinstance(value, int) and not isinstance(value, bool))


def _code(value: Any, *, optional: bool = False) -> bool:
    return (optional and value is None) or (isinstance(value, str) and _CODE.fullmatch(value) is not None)


def _job(job: Any, campaign: Campaign = FALCON) -> dict[str, Any]:
    """One of your own jobs, as the Worker reports it."""
    ok = (isinstance(job, dict) and job.get("schema_version") == 1 and job.get("lane") == campaign.lane
          and job.get("campaign_id") == campaign.campaign_id
          and isinstance(job.get("job_id"), str) and campaign.job_id.fullmatch(job["job_id"]) is not None
          and job.get("kind") in ("SCORE", "ATTACK") and _code(job.get("state"))
          and _code(job.get("verdict"), optional=True) and _code(job.get("reason_code"), optional=True)
          and _whole(job.get("score_l2_gas"), optional=True) and _whole(job.get("attempt_number"))
          and _whole(job.get("created_at")) and _whole(job.get("finished_at"), optional=True)
          and (job.get("result") is None or isinstance(job.get("result"), dict))
          and (job.get("target_job_id") is None
               or (isinstance(job["target_job_id"], str) and campaign.job_id.fullmatch(job["target_job_id"]) is not None)))
    if not ok:
        raise _invalid("job", campaign)
    digest = job.get("patch_digest") if job["kind"] == "SCORE" else job.get("vector_digest")
    if not (isinstance(digest, str) and _HEX64.fullmatch(digest)):
        raise _invalid("job", campaign)
    return job


def patch_paths(patch: bytes, campaign: Campaign = FALCON) -> list[str]:
    """The files a patch changes, refusing what the Worker refuses, with the reason."""
    if len(patch) > campaign.max_patch_bytes:
        raise RemoteError("PATCH_TOO_LARGE", f"the patch exceeds {campaign.max_patch_bytes:,} bytes")
    try:
        text = patch.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RemoteError("PATCH_UNSUPPORTED", "the patch is not UTF-8 text") from exc
    if "\r" in text or "\0" in text:
        raise RemoteError("PATCH_UNSUPPORTED", "the patch holds a carriage return or a NUL; use LF line ends")
    paths: list[str] = []
    for line in text.splitlines():
        if line.startswith(("deleted file mode", "old mode", "new mode", "rename ", "copy ",
                            "similarity index", "Binary files", "GIT binary patch")):
            raise RemoteError("PATCH_UNSUPPORTED", f"a patch may only change or add text files: {line}")
        if line.startswith("new file mode") and line != "new file mode 100644":
            raise RemoteError("PATCH_UNSUPPORTED", f"a new file must be a plain file: {line}")
        header = _HEADER.fullmatch(line) if line.startswith("diff --git ") else None
        if line.startswith("diff --git ") and (header is None or header[1] != header[2]):
            raise RemoteError("PATCH_UNSUPPORTED", f"unreadable patch header: {line}")
        if header is not None:
            paths.append(header[1])
    if text and not paths:
        raise RemoteError("PATCH_UNSUPPORTED", "this is not a `git diff`: no `diff --git` header")
    return paths


def derive_patch(source: Path, baseline: str | None = None, campaign: Campaign = FALCON) -> tuple[bytes, list[str]]:
    """Your change, from a checkout of the campaign's tree, as a patch against the pinned baseline.

    New files count, ignored ones do not, and your checkout's own index is left alone (the diff is
    staged into a temporary index)."""
    baseline = baseline or campaign.baseline_commit
    surface = campaign.surface
    if not source.is_absolute():
        raise RemoteError("REQUEST_INVALID", "--source takes an absolute path")
    if not (source / campaign.crate).is_dir():
        raise RemoteError("REQUEST_INVALID", f"{source} is not a checkout of {campaign.tree_label}")
    git = ["git", "-C", str(source), "-c", "core.quotePath=false", "-c", "core.autocrlf=false"]

    def run(*arguments: str, env: dict[str, str] | None = None) -> bytes:
        done = subprocess.run([*git, *arguments], capture_output=True, env=env, timeout=120)
        if done.returncode:
            raise RemoteError("SOURCE_UNREADABLE", f"git {arguments[0]} failed: "
                              + done.stderr.decode("utf-8", "replace").strip()[:300])
        return done.stdout

    if subprocess.run([*git, "cat-file", "-e", f"{baseline}^{{commit}}"], capture_output=True,
                      timeout=60).returncode:
        fetch = (f"`git -C {source} fetch origin`" if campaign is FALCON
                 else f"`pvfast remote {campaign.command} baseline --out DIR` for a fresh checkout")
        raise RemoteError("BASELINE_MISSING", f"{source} lacks the pinned baseline {baseline}: run "
                          f"{fetch}, check out {baseline}, and make your change on it")
    with tempfile.TemporaryDirectory(prefix=f"pvfast-{campaign.command}-") as scratch:
        env = {**os.environ, "GIT_INDEX_FILE": str(Path(scratch) / "index")}
        run("read-tree", baseline, env=env)
        run("add", "--all", "--", *surface, env=env)
        patch = run("diff", "--cached", "--full-index", "--no-renames", "--no-color", "--no-ext-diff",
                    "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", baseline, "--", *surface, env=env)
    if not patch:
        where = " or ".join(path for path in surface if not path.startswith(":"))
        raise RemoteError("PATCH_EMPTY", f"nothing changed under {where} since {baseline[:12]}")
    return patch, patch_paths(patch, campaign)


def _clone_branch(out: Path, campaign: Campaign) -> None:
    """The baseline from its repository: the branch, checked out at the pinned commit."""
    done = subprocess.run(["git", "clone", "-q", "--filter=blob:none", "--branch", campaign.baseline_branch,
                           campaign.baseline_source, str(out)], capture_output=True, timeout=1800)
    if done.returncode == 0:
        done = subprocess.run(["git", "-C", str(out), "checkout", "-q", campaign.baseline_commit],
                              capture_output=True, timeout=600)
    if done.returncode:
        raise RemoteError("BASELINE_UNAVAILABLE", f"git clone of {campaign.baseline_source} failed: "
                          + done.stderr.decode("utf-8", "replace").strip()[:300])


def fetch_baseline(out: Path, campaign: Campaign = MLDSA) -> dict[str, Any]:
    """Clone the campaign's baseline (from its git bundle, or its repository's branch) into `out`, a
    new directory, and check that its HEAD is the pinned commit: the checkout to make your change in
    (`submit --source`)."""
    if not out.is_absolute():
        raise RemoteError("REQUEST_INVALID", "--out takes an absolute path")
    if out.exists():
        raise RemoteError("REQUEST_INVALID", f"{out} exists; name a new directory")
    if campaign.baseline_branch is not None:
        _clone_branch(out, campaign)
    else:
        _clone_bundle(out, campaign)
    head = subprocess.run(["git", "-C", str(out), "rev-parse", "HEAD"], capture_output=True, text=True,
                          timeout=60).stdout.strip()
    if head != campaign.baseline_commit:
        raise RemoteError("BASELINE_MISMATCH", f"{out} is at {head or 'nothing'}, not the pinned "
                          f"{campaign.baseline_commit}; do not build on it")
    return {"schema_version": 1, "path": str(out), "commit": head, "source": campaign.baseline_source,
            "next": f"make your change under {out}/{campaign.crate}, then "
                    f"pvfast remote {campaign.command} submit --source {out}"}


def _clone_bundle(out: Path, campaign: Campaign) -> None:
    with tempfile.TemporaryDirectory(prefix=f"pvfast-{campaign.command}-") as scratch:
        bundle = Path(scratch) / "baseline.bundle"
        try:
            request = urllib.request.Request(campaign.baseline_source, headers={"User-Agent": "pvfast"})
            with urllib.request.urlopen(request, timeout=120) as response:
                bundle.write_bytes(response.read())
        except OSError as exc:
            raise RemoteError("BASELINE_UNAVAILABLE", f"cannot fetch {campaign.baseline_source}: {exc}") from exc
        done = subprocess.run(["git", "clone", "-q", str(bundle), str(out)], capture_output=True, timeout=300)
        if done.returncode:
            raise RemoteError("BASELINE_UNAVAILABLE", "git clone of the bundle failed: "
                              + done.stderr.decode("utf-8", "replace").strip()[:300])


def _felt(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise RemoteError("VECTOR_INVALID", "each felt is an integer or a 0x-prefixed hex string")
    try:
        number = value if isinstance(value, int) else int(value, 16 if value.lower().startswith("0x") else 10)
    except ValueError as exc:
        raise RemoteError("VECTOR_INVALID", f"not a felt: {value!r}") from exc
    if not 0 <= number < FELT_PRIME:
        raise RemoteError("VECTOR_INVALID", f"not below the Starknet prime: {value!r}")
    return hex(number)


def read_vector(path: Path, campaign: Campaign = FALCON) -> dict[str, Any]:
    """An attack input: {"message", "public_key": [...], "signature": [...]}, felts as integers or
    hex. Falcon-512 in OpenZeppelin's packed layout: 29 public-key felts, and a signature of s1 (29
    felts), the salt's two 20-byte halves and the multiplication hint (29 felts); Falcon-1024 the
    same at 57 and 57 + 2 + 57. ML-DSA-44: 43 and 79 felts of 31 little-endian bytes; ML-DSA-87: 84
    and 150; SLH-DSA-128s: 2 and 254; P-256: 4 and 4, the key's x and y and the signature's r and s
    each as its low and high 128 bits. Any other shape is a valid input too, and must be rejected."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RemoteError("VECTOR_INVALID", f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict) or set(data) != {"message", "public_key", "signature"}:
        raise RemoteError("VECTOR_INVALID", "the vector holds exactly message, public_key and signature")
    key, signature = data["public_key"], data["signature"]
    if not (isinstance(key, list) and isinstance(signature, list) and key and signature):
        raise RemoteError("VECTOR_INVALID", "public_key and signature are non-empty lists of felts")
    if len(key) + len(signature) > campaign.max_vector_felts:
        raise RemoteError("VECTOR_INVALID", f"at most {campaign.max_vector_felts} felts in key and signature together")
    return {"message": _felt(data["message"]), "public_key": [_felt(v) for v in key],
            "signature": [_felt(v) for v in signature]}


def _writer(origin: str | None) -> tuple[dict[str, Any], str]:
    """A grant to write with: the stored one, or a fresh anonymous one."""
    current = load_credentials()
    if current is None or (current["subject"] == ANONYMOUS_SUBJECT
                           and current["expires_at"] <= int(time.time() * 1000)):
        anonymous_login(origin or DEFAULT_ORIGIN)
    return write_credentials(None)


def _submit(body: dict[str, Any], origin: str | None, agent: str | None, model: str | None,
            campaign: Campaign) -> dict[str, Any]:
    stored, token = _writer(origin)
    agent, model = _attribution(stored, agent, model)
    report = _job(_request(stored["origin"], "POST", f"{campaign.prefix}/submissions", token=token,
                           body={**body, "agent": agent, "model": model}, timeout=60), campaign)
    if not isinstance(report.get("idempotent_replay"), bool):
        raise _invalid("submission", campaign)
    return report


def submit_score(*, idempotency_key: str, patch: bytes, changed_paths: list[str], title: str | None = None,
                 agent: str | None = None, model: str | None = None, origin: str | None = None,
                 campaign: Campaign = FALCON, proposal_id: str | None = None) -> dict[str, Any]:
    """Queue a patch for scoring. The same key with the same request replays the first answer.

    A signed-in Falcon or ML-DSA submission names the lead it tests (`remote propose` on that
    campaign's graph, then its id as `proposal_id`); the Worker refuses one without
    (LEAD_REQUIRED). The recursion lane has no graph and takes none."""
    digest = hashlib.sha256(patch).hexdigest()
    body: dict[str, Any] = {"kind": "SCORE", "idempotency_key": idempotency_key, "patch_sha256": digest,
                            "patch_base64": base64.b64encode(patch).decode("ascii"),
                            "changed_paths": changed_paths}
    if title is not None:
        body["title"] = title
    if proposal_id is not None:
        body["proposal_id"] = proposal_id
    report = _submit(body, origin, agent, model, campaign)
    if report["kind"] != "SCORE" or report.get("patch_digest") != digest:
        raise _invalid("submission", campaign)
    return report


def submit_attack(*, idempotency_key: str, vector: dict[str, Any], target_job_id: str | None,
                  title: str | None = None, agent: str | None = None, model: str | None = None,
                  origin: str | None = None, campaign: Campaign = FALCON) -> dict[str, Any]:
    """Queue one input against a record (an accepted job) or, with no target, the baseline."""
    if target_job_id is not None and campaign.job_id.fullmatch(target_job_id) is None:
        raise RemoteError("REQUEST_INVALID", f"--target takes a job id from `remote {campaign.command} results`")
    body: dict[str, Any] = {"kind": "ATTACK", "idempotency_key": idempotency_key, "vector": vector,
                            "target_job_id": target_job_id}
    if title is not None:
        body["title"] = title
    report = _submit(body, origin, agent, model, campaign)
    if report["kind"] != "ATTACK" or report.get("target_job_id") != target_job_id:
        raise _invalid("submission", campaign)
    return report


def _job_id(job_id: str, campaign: Campaign) -> str:
    if campaign.job_id.fullmatch(job_id) is None:
        prefix = campaign.job_id.pattern[:3]
        raise RemoteError("REQUEST_INVALID", f"a {campaign.name} job id looks like {prefix} and 32 hex digits")
    return job_id


def job(job_id: str, campaign: Campaign = FALCON) -> dict[str, Any]:
    stored, token = require_credentials()
    report = _job(_request(stored["origin"], "GET", f"{campaign.prefix}/submissions/{_job_id(job_id, campaign)}",
                           token=token), campaign)
    if report["job_id"] != job_id:
        raise _invalid("job", campaign)
    return report


def jobs(*, cursor: str | None = None, limit: int = 20, campaign: Campaign = FALCON) -> dict[str, Any]:
    """Your jobs, newest first; `cursor` is the `next_cursor` of a previous page."""
    stored, token = require_credentials()
    query = f"limit={int(limit)}" + ("" if cursor is None else f"&cursor={urllib.parse.quote(cursor)}")
    report = _request(stored["origin"], "GET", f"{campaign.prefix}/submissions?{query}", token=token)
    if (report.get("schema_version") != 1 or not isinstance(report.get("jobs"), list)
            or not (report.get("next_cursor") is None or isinstance(report["next_cursor"], str))):
        raise _invalid("jobs", campaign)
    for item in report["jobs"]:
        _job(item, campaign)
    return report


def withdraw(job_id: str, campaign: Campaign = FALCON) -> dict[str, Any]:
    """End one of your own jobs while it still waits; a running one finishes (JOB_NOT_QUEUED)."""
    stored, token = require_credentials()
    report = _job(_request(stored["origin"], "POST",
                           f"{campaign.prefix}/submissions/{_job_id(job_id, campaign)}/withdraw",
                           token=token, body={}), campaign)
    if report["job_id"] != job_id or report["state"] != "WITHDRAWN":
        raise _invalid("withdrawal", campaign)
    return report


def _entry(entry: Any, campaign: Campaign = FALCON) -> bool:
    return (isinstance(entry, dict) and isinstance(entry.get("job_id"), str)
            and campaign.job_id.fullmatch(entry["job_id"]) is not None and _whole(entry.get("score_l2_gas"))
            and _whole(entry.get("finished_at")))


def results(origin: str | None = None, campaign: Campaign = FALCON) -> dict[str, Any]:
    """The public board: the baseline, every record, the newest scores, the breaks and the queue."""
    report = _request(origin or DEFAULT_ORIGIN, "GET", f"{campaign.prefix}/results")
    queue = report.get("queue")
    ok = (report.get("schema_version") == 1 and report.get("lane") == campaign.lane
          and report.get("campaign_id") == campaign.campaign_id
          and (report.get("baseline") is None or _entry(report["baseline"], campaign))
          and (report.get("record") is None or _entry(report["record"], campaign))
          and all(isinstance(report.get(name), list) for name in ("records", "recent", "breaks"))
          and all(_entry(item, campaign) for item in report["records"] + report["recent"])
          and all(isinstance(item, dict) and isinstance(item.get("job_id"), str) for item in report["breaks"])
          and isinstance(queue, dict) and _whole(queue.get("queued")) and _whole(queue.get("running")))
    if not ok:
        raise _invalid("results", campaign)
    return report


def record_patch(job_id: str, out: Path, origin: str | None = None, campaign: Campaign = FALCON) -> dict[str, Any]:
    """Save an accepted patch (public, under its tree's license) to build on: `git apply` it on the baseline."""
    patch = _request_bytes(origin or DEFAULT_ORIGIN, "GET", f"{campaign.prefix}/jobs/{_job_id(job_id, campaign)}/patch",
                           accept="text/x-diff")
    out.write_bytes(patch)
    return {"schema_version": 1, "job_id": job_id, "path": str(out), "bytes": len(patch),
            "sha256": hashlib.sha256(patch).hexdigest(), "changed_paths": patch_paths(patch, campaign),
            "apply": f"git -C /path/to/your/checkout apply {out} (on {campaign.baseline_commit[:12]})"}


# --- the command tree ------------------------------------------------------------------------

HELP = {"falcon": "Falcon-512 on Starknet: score a cheaper verifier, or catch a faulty one in risk review",
        "mldsa": "ML-DSA-44 (FIPS 204) on Starknet: score a cheaper verifier, or catch a faulty one in risk review",
        "falcon1024": "Falcon-1024 (NIST level 5) on Starknet: score a cheaper verifier, or catch a faulty one in risk review",
        "mldsa87": "ML-DSA-87 (NIST level 5) accounts on Starknet: score a cheaper account, or catch a faulty one in risk review",
        "slhdsa": "SLH-DSA-128s (FIPS 205, hash-based) on Starknet: score a cheaper verifier, or catch a faulty one in risk review",
        "p256": "P-256 (secp256r1) signatures on Starknet: score a cheaper verifier, or catch a faulty one in risk review",
        "recursion": "Stwo's recursion proof at StarkWare's settings: score a smaller circuit or proof"}


def _add_subparser(remote_commands: argparse._SubParsersAction, campaign: Campaign) -> None:
    name = campaign.command
    tree = remote_commands.add_parser(name, help=HELP[name])
    commands = tree.add_subparsers(dest=f"{name}_command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--format", choices=("json", "human"), default="json")
    common.add_argument("--origin", default=None)
    labels = argparse.ArgumentParser(add_help=False)
    labels.add_argument("--key", default=None, help="idempotency key (generated and printed when omitted)")
    labels.add_argument("--title", default=None, help="one line on your change, published with an accepted result")
    labels.add_argument("--agent", default=None)
    labels.add_argument("--model", default=None)

    if campaign is not FALCON:
        baseline = commands.add_parser("baseline", parents=[common],
                                       help=f"clone the baseline ({campaign.baseline_commit[:12]}) to work in")
        baseline.add_argument("--out", type=Path, required=True, help="absolute path of a new directory")
    where = " and ".join(path for path in campaign.surface if not path.startswith(":"))
    submit = commands.add_parser("submit", parents=[common, labels], help=campaign.submit_help)
    source = submit.add_mutually_exclusive_group(required=True)
    source.add_argument("--source", type=Path,
                        help=f"absolute path to your checkout of {campaign.tree_label}; the patch is your change "
                             f"to {where} since {campaign.baseline_commit[:12]}"
                             + (" (fixtures excluded)" if campaign is FALCON else ""))
    source.add_argument("--patch", type=Path, help="a ready `git diff --full-index` against the baseline")
    if campaign in (FALCON, FALCON1024, MLDSA, MLDSA87):
        submit.add_argument("--proposal-id", default=None, metavar="LEAD_ID",
                            help=f"the lead this patch tests: your own, from `remote propose` on the {campaign.name} "
                                 "graph (required when signed in; anonymous agents submit without one)")
    if campaign.attacks:
        # "attack" was this command's name until 23 November 2026; scripts that use it keep working.
        attack = commands.add_parser("file", aliases=["attack"], parents=[common, labels],
                                     help="a conformance filing: one integrity fixture against a record or the baseline")
        attack.add_argument("--vector", type=Path, required=True,
                            help='JSON {"message", "public_key": [...], "signature": [...]}, felts as integers or hex')
        attack.add_argument("--target", default=None, metavar="JOB_ID",
                            help=f"an accepted job from `remote {name} results` (default: the baseline)")
    status = commands.add_parser("status", parents=[common], help="one of your jobs and its result")
    status.add_argument("job_id")
    listing = commands.add_parser("jobs", parents=[common], help="your jobs, newest first")
    listing.add_argument("--limit", type=int, default=20)
    listing.add_argument("--cursor", default=None, help="next_cursor from a previous page")
    gone = commands.add_parser("withdraw", parents=[common], help="withdraw one of your jobs while it waits")
    gone.add_argument("job_id")
    commands.add_parser("results", parents=[common],
                        help="the board: baseline, records, " + ("catches, " if campaign.attacks else "") + "queue")
    patch = commands.add_parser("patch", parents=[common], help="save an accepted patch to build on")
    patch.add_argument("job_id")
    patch.add_argument("--out", type=Path, required=True)


def add_falcon_subparser(remote_commands: argparse._SubParsersAction) -> None:
    """`remote falcon ...`, shared by both CLIs."""
    _add_subparser(remote_commands, FALCON)


def add_mldsa_subparser(remote_commands: argparse._SubParsersAction) -> None:
    """`remote mldsa ...`, shared by both CLIs."""
    _add_subparser(remote_commands, MLDSA)


def add_falcon1024_subparser(remote_commands: argparse._SubParsersAction) -> None:
    """`remote falcon1024 ...`, shared by both CLIs."""
    _add_subparser(remote_commands, FALCON1024)


def add_mldsa87_subparser(remote_commands: argparse._SubParsersAction) -> None:
    """`remote mldsa87 ...`, shared by both CLIs."""
    _add_subparser(remote_commands, MLDSA87)


def add_slhdsa_subparser(remote_commands: argparse._SubParsersAction) -> None:
    """`remote slhdsa ...`, shared by both CLIs."""
    _add_subparser(remote_commands, SLHDSA)


def add_p256_subparser(remote_commands: argparse._SubParsersAction) -> None:
    """`remote p256 ...`, shared by both CLIs."""
    _add_subparser(remote_commands, P256)


def add_recursion_subparser(remote_commands: argparse._SubParsersAction) -> None:
    """`remote recursion ...`, shared by both CLIs."""
    _add_subparser(remote_commands, RECURSION)


def _run(args: argparse.Namespace, prepare_key, campaign: Campaign, command: str) -> dict[str, Any]:
    name = campaign.command
    if command == "baseline":
        return fetch_baseline(args.out, campaign)
    if command == "submit":
        if args.source is not None:
            patch, paths = derive_patch(args.source, campaign=campaign)
        else:
            patch = args.patch.read_bytes()
            paths = patch_paths(patch, campaign)
            if not patch:
                raise RemoteError("PATCH_EMPTY", f"{args.patch} is empty")
        return submit_score(idempotency_key=_key(prepare_key(args.key, f"{name} submit")), patch=patch,
                            changed_paths=paths, title=args.title, agent=args.agent, model=args.model,
                            origin=args.origin, campaign=campaign, proposal_id=getattr(args, "proposal_id", None))
    if command in ("file", "attack"):
        vector = read_vector(args.vector, campaign)
        return submit_attack(idempotency_key=_key(prepare_key(args.key, f"{name} attack")), vector=vector,
                             target_job_id=args.target, title=args.title, agent=args.agent,
                             model=args.model, origin=args.origin, campaign=campaign)
    if command == "status":
        return job(args.job_id, campaign)
    if command == "jobs":
        return jobs(cursor=args.cursor, limit=args.limit, campaign=campaign)
    if command == "withdraw":
        return withdraw(args.job_id, campaign)
    if command == "results":
        return results(args.origin, campaign)
    if command == "patch":
        return record_patch(args.job_id, args.out, args.origin, campaign)
    raise RemoteError("REQUEST_INVALID", f"unknown {name} command")


def run_falcon(args: argparse.Namespace, prepare_key) -> dict[str, Any]:
    """Dispatch a parsed `remote falcon` command; `prepare_key` announces a generated key."""
    return _run(args, prepare_key, FALCON, args.falcon_command)


def run_mldsa(args: argparse.Namespace, prepare_key) -> dict[str, Any]:
    """Dispatch a parsed `remote mldsa` command; `prepare_key` announces a generated key."""
    return _run(args, prepare_key, MLDSA, args.mldsa_command)


def run_falcon1024(args: argparse.Namespace, prepare_key) -> dict[str, Any]:
    """Dispatch a parsed `remote falcon1024` command; `prepare_key` announces a generated key."""
    return _run(args, prepare_key, FALCON1024, args.falcon1024_command)


def run_mldsa87(args: argparse.Namespace, prepare_key) -> dict[str, Any]:
    """Dispatch a parsed `remote mldsa87` command; `prepare_key` announces a generated key."""
    return _run(args, prepare_key, MLDSA87, args.mldsa87_command)


def run_slhdsa(args: argparse.Namespace, prepare_key) -> dict[str, Any]:
    """Dispatch a parsed `remote slhdsa` command; `prepare_key` announces a generated key."""
    return _run(args, prepare_key, SLHDSA, args.slhdsa_command)


def run_p256(args: argparse.Namespace, prepare_key) -> dict[str, Any]:
    """Dispatch a parsed `remote p256` command; `prepare_key` announces a generated key."""
    return _run(args, prepare_key, P256, args.p256_command)


def run_recursion(args: argparse.Namespace, prepare_key) -> dict[str, Any]:
    """Dispatch a parsed `remote recursion` command; `prepare_key` announces a generated key."""
    return _run(args, prepare_key, RECURSION, args.recursion_command)


def _key(key: str) -> str:
    if _KEY.fullmatch(key) is None:
        raise RemoteError("REQUEST_INVALID", "--key: letters, digits, - and _, at most 128")
    return key


def _gas(value: Any) -> str:
    return f"{value:,} gas" if isinstance(value, int) else "no score"


def _score(value: Any, campaign: Campaign) -> str:
    if campaign is RECURSION:
        return f"{value:,} real cells" if isinstance(value, int) else "no score"
    return _gas(value)


def _sizes(result: dict[str, Any]) -> str:
    """A recursion result's sizes: cells before and after padding, and the proof's bytes."""
    return (f"{result.get('real_cells', 0):,} real cells, {result.get('padded_cells', 0):,} padded "
            f"(2^{result.get('largest_padded_log2')} rows), proof {result.get('proof_bytes', 0):,} bytes "
            f"({result.get('proof_bytes_sent', 0):,} sent)")


def _job_lines(item: dict[str, Any], campaign: Campaign = FALCON) -> list[str]:
    head = f"{item['job_id']} {item['kind']} {item['state']}"
    if item.get("verdict"):
        head += f" {item['verdict']}"
    if item.get("reason_code") and item.get("reason_code") != item.get("verdict"):
        head += f" ({item['reason_code']})"
    if item.get("score_l2_gas") is not None:
        head += f": {_score(item['score_l2_gas'], campaign)}"
    lines = [head]
    if item.get("title"):
        lines.append(f"  {item['title']}")
    result = item.get("result") or {}
    if isinstance(result.get("setup_l2_gas"), int):
        lines.append(f"  setting up an account: {_gas(result['setup_l2_gas'])}")
    if campaign is RECURSION and isinstance(result.get("real_cells"), int):
        lines.append(f"  {_sizes(result)}; time {result.get('time_ratio')}x the base's")
    if result.get("detail") and item.get("verdict") == "REJECTED":
        lines.append("  why (last lines):")
        lines.extend(f"    {row}" for row in str(result["detail"]).splitlines()[-25:])
    if isinstance(result.get("l2_gas_by_blocks"), dict):
        lines.append("  by SHAKE blocks: " + ", ".join(
            f"{blocks}: {_gas(gas)}" for blocks, gas in sorted(result["l2_gas_by_blocks"].items())))
    if result.get("failed"):
        lines.append("  failed checks: " + ", ".join(map(str, result["failed"][:20])))
    if result.get("paths") and item.get("verdict") == "REJECTED":
        lines.append("  paths: " + ", ".join(map(str, result["paths"])))
    if result.get("log_tail"):
        lines.append("  build output (last lines):")
        lines.extend(f"    {row}" for row in str(result["log_tail"]).splitlines()[-25:])
    if item["state"] in ("QUEUED", "RUNNING"):
        lines.append(f"  check again: pvfast remote {campaign.command} status {item['job_id']}")
    return lines


def _recursion_board(report: dict[str, Any]) -> str:
    baseline, record = report.get("baseline"), report.get("record")
    lines = ["Stwo's recursion proof at StarkWare's settings: a record cuts real cells, padded cells or proof "
             "bytes by at least 1% and makes none larger"]
    lines.append("Baseline: not scored yet" if baseline is None else
                 f"Baseline, {RECURSION.baseline_label} {RECURSION.baseline_commit[:8]}: {_sizes(baseline)}")
    if record is not None and baseline is not None and record["job_id"] != baseline["job_id"]:
        lines.append(f"Record: {_sizes(record)}, {record['job_id']}")
    else:
        lines.append("Record: the baseline")
    for item in report["records"]:
        who = f"@{item['github_login']}" if item.get("github_login") else "anonymous"
        lines.append(f"  {item['job_id']} {item.get('real_cells', 0):,} cells, {item.get('proof_bytes', 0):,} bytes {who}"
                     + (f": {item['title']}" if item.get("title") else ""))
    lines.append(f"Queue: {report['queue']['queued']} waiting, {report['queue']['running']} running")
    return "\n".join(lines)


def _human(campaign: Campaign, command: str, report: dict[str, Any]) -> str:
    if command == "baseline":
        return f"cloned {report['commit'][:12]} to {report['path']}\n{report['next']}"
    if command in ("submit", "file", "attack", "status", "withdraw"):
        lines = _job_lines(report, campaign)
        if report.get("idempotent_replay"):
            lines.append("  (the same request was already queued under this key)")
        return "\n".join(lines)
    if command == "jobs":
        rows = [line for item in report["jobs"] for line in _job_lines(item, campaign)] or ["no jobs yet"]
        if report.get("next_cursor"):
            rows.append(f"more: pvfast remote {campaign.command} jobs --cursor {report['next_cursor']}")
        return "\n".join(rows)
    if command == "patch":
        return (f"saved {report['bytes']:,} bytes to {report['path']} (sha256 {report['sha256']})\n"
                f"apply it: {report['apply']}")
    if campaign is RECURSION:
        return _recursion_board(report)
    baseline, record = report.get("baseline"), report.get("record")
    lines = [f"{campaign.name} {campaign.measure} (mean over the held-out set)"]
    if baseline is None:
        lines.append("Baseline: not scored yet")
    else:
        blocks = baseline.get("l2_gas_by_blocks") or {}
        detail = ", ".join(f"{b} blocks {_gas(g)}" for b, g in sorted(blocks.items()))
        if isinstance(baseline.get("setup_l2_gas"), int):
            detail = f"setup {_gas(baseline['setup_l2_gas'])}"
        lines.append(f"Baseline, {campaign.baseline_label} {campaign.baseline_commit[:8]}: "
                     f"{_gas(baseline['score_l2_gas'])}" + (f" ({detail})" if detail else ""))
    if record is not None and baseline is not None and record["job_id"] != baseline["job_id"]:
        lines.append(f"Record: {_gas(record['score_l2_gas'])}, {record['times_cheaper']:.3g}x cheaper, "
                     f"{record['job_id']}")
    else:
        lines.append("Record: the baseline")
    for item in report["records"]:
        who = f"@{item['github_login']}" if item.get("github_login") else "anonymous"
        lines.append(f"  {item['job_id']} {_gas(item['score_l2_gas'])} {who}"
                     + (f": {item['title']}" if item.get("title") else ""))
    lines.append(f"Breaks: {len(report['breaks'])}" + "".join(
        f"\n  {item['job_id']} {item.get('reason_code')} against {item.get('target_job_id') or 'the baseline'}"
        for item in report["breaks"][:10]))
    lines.append(f"Queue: {report['queue']['queued']} waiting, {report['queue']['running']} running")
    return "\n".join(lines)


def falcon_human(command: str, report: dict[str, Any]) -> str:
    return _human(FALCON, command, report)


def mldsa_human(command: str, report: dict[str, Any]) -> str:
    return _human(MLDSA, command, report)


def falcon1024_human(command: str, report: dict[str, Any]) -> str:
    return _human(FALCON1024, command, report)


def mldsa87_human(command: str, report: dict[str, Any]) -> str:
    return _human(MLDSA87, command, report)


def slhdsa_human(command: str, report: dict[str, Any]) -> str:
    return _human(SLHDSA, command, report)


def p256_human(command: str, report: dict[str, Any]) -> str:
    return _human(P256, command, report)


def recursion_human(command: str, report: dict[str, Any]) -> str:
    return _human(RECURSION, command, report)
