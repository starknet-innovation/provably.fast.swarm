"""Predeclared decision rule for the internal whole-proof lane (internal #292).

Turns verified, paired, contained timings into MEASURED_IMPROVEMENT,
VALID_NOT_FASTER, or INCONCLUSIVE. A gain counts only if every independent
primary session clears the improvement threshold at 95% confidence and the
secondary large-Cairo guard shows no material regression. The estimator is
Yuen's 20% trimmed mean of per-pair log ratios, so a few stalled runs cannot
swing a session the way they swing a plain mean. The parameters stay
provisional until they are fitted to no-op and known-slow controls on the exact
scorer path; `scripts/evaluate_decision_rule.py` does that fit.
"""
from __future__ import annotations

import hashlib
import json
import math
import random
import re
import statistics
from types import MappingProxyType
from typing import Any, Mapping

from .privacy_calibration import canonical_bytes, quiet_log_ratios, t975

DECISION_RULE: Mapping[str, Any] = MappingProxyType({
    "schema": "pf224-internal-decision-rule/1",
    "estimator": "yuen-trimmed-mean-log-ratio",
    "trim": 0.2,
    "confidence": 0.95,
    "improvement_threshold": 0.01,
    # Against the frontier, guard no-op sessions drift by up to 0.5% between sessions
    # (2026-10-02 controls), so a 1% tolerance blocked 39% of unchanged patches.
    "guard_tolerance": 0.02,
    "primary_sessions_required": 2,
    "guard_sessions_required": 1,
    "min_quiet_pairs": 10,
    # A job's primary session may end once this many quiet pairs already put its whole 95%
    # interval above the improvement line. Such a session can only be NOT_FASTER, so stopping
    # never makes a gain likelier; slower and unchanged patches get their verdict sooner.
    "early_stop_min_quiet_pairs": 6,
})
DECISION_RULE_DIGEST = hashlib.sha256(json.dumps(
    dict(DECISION_RULE),
    sort_keys=True,
    separators=(",", ":"),
    allow_nan=False,
).encode("utf-8")).hexdigest()
TRUTH_LABEL = "INTERNAL_DECISION_ON_EXACT_WORKLOAD_HOST_AND_COLD_CLOCK"
SESSION_KEYS = {
    "session_id",
    "session_digest",
    "acquisition_digest",
    "candidate_sha256",
    "host_digest",
    "scorer_digest",
    "workload_digest",
    "pairs",
}
AUTHORITY_SCHEMA = "pf292-internal-decision-authority/1"
AUTHORITY_KEYS = {
    "schema",
    "candidate_sha256",
    "decision_rule_digest",
    "host_digest",
    "decision_fit",
    "primary",
    "guard",
}
FIT_SCHEMA = "pf292-internal-decision-fit-authorization/3"
# Code used only to authenticate retained controls and authorize a fit. These files are not part
# of the timed scorer, so the accepted fit binds them separately from each scorer identity.
FIT_AUTHORIZATION_CODE = (
    "scripts/authorize_decision_fit.py",
    "scripts/evaluate_decision_rule.py",
    "scripts/replay_privacy_calibration.py",
)
FIT_KEYS = {
    "schema",
    "truth_label",
    "decision_rule_digest",
    "host_digest",
    "primary_scorer_digest",
    "primary_workload_digest",
    "primary_max_foreign_cpu_seconds",
    "primary_pairs_per_session",
    "guard_scorer_digest",
    "guard_workload_digest",
    "guard_max_foreign_cpu_seconds",
    "guard_pairs_per_session",
    "control_session_digests",
    "authorization_code",
    "authorization_python_runtime",
}
ROLE_AUTHORITY_KEYS = {
    "scorer_digest",
    "workload_digest",
    "max_foreign_cpu_seconds",
    "session_digests",
}
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
WORKLOAD_SCHEMA = "pf292-internal-workload/1"
EVALUATION_SCHEMA = "pf292-internal-evaluation/1"
# Scorer-identity inputs and parameters that fix each workload's statement, as opposed to the
# measurement path (executables, toolchain, limits), which the scorer digest already binds.
WORKLOAD_INPUTS: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "privacy": ("preparer", "pie", "echo"),
    "cairo-guard": ("preparer", "bootloader", "fibonacci", "echo_program", "task_template"),
})
WORKLOAD_PARAMETERS: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "privacy": ("statement_sha256",),
    "cairo-guard": ("fibonacci_claim_index", "guard_claim_sha256", "security_config_sha256"),
})


def yuen_interval(values: list[float], trim: float) -> dict[str, float]:
    """Trimmed mean with Yuen's winsorized-variance two-sided 95% t-interval."""
    n = len(values)
    cut = int(trim * n)
    kept = n - 2 * cut
    if kept < 2:
        raise ValueError("a trimmed interval needs at least two retained values")
    ordered = sorted(values)
    core = ordered[cut:n - cut]
    center = statistics.fmean(core)
    winsorized = [ordered[cut]] * cut + core + [ordered[n - cut - 1]] * cut
    mean = statistics.fmean(winsorized)
    spread = sum((value - mean) ** 2 for value in winsorized)
    half = t975(kept - 1) * math.sqrt(spread / (kept * (kept - 1)))
    return {"center": center, "low": center - half, "high": center + half, "df": kept - 1}


def judge_logs(logs: list[float], rule: Mapping[str, Any], *, guard: bool) -> dict[str, Any]:
    """One session's verdict from its quiet log ratios."""
    if len(logs) < rule["min_quiet_pairs"]:
        return {"quiet_pairs": len(logs), "verdict": "INSUFFICIENT_PAIRS"}
    interval = yuen_interval(logs, rule["trim"])
    low, center, high = (math.exp(interval[key]) for key in ("low", "center", "high"))
    if guard:
        limit = 1 + rule["guard_tolerance"]
        verdict = "WITHIN" if high <= limit else "REGRESSED" if low > limit else "UNRESOLVED"
    else:
        limit = 1 - rule["improvement_threshold"]
        verdict = "FASTER" if high < limit else "NOT_FASTER" if low > limit else "UNRESOLVED"
    return {"quiet_pairs": len(logs), "verdict": verdict, "ratio": center,
            "ratio_ci95": [low, high], "df": interval["df"]}


def stops_early(logs: list[float], *, min_quiet_pairs: int) -> bool:
    """Whether a primary session with these quiet log ratios may end before `min_quiet_pairs`.

    Only after at least `early_stop_min_quiet_pairs` quiet pairs whose own 95% interval lies
    wholly above the improvement line: the session is already NOT_FASTER on them, and an
    improvement would need the remaining pairs to overturn an interval that excludes it.
    """
    if not DECISION_RULE["early_stop_min_quiet_pairs"] <= len(logs) < min_quiet_pairs:
        return False
    rule = dict(DECISION_RULE)
    rule["min_quiet_pairs"] = len(logs)
    return judge_logs(logs, rule, guard=False)["verdict"] == "NOT_FASTER"


def judge_session(pairs: list[dict[str, Any]], *, max_foreign_cpu_seconds: float,
                  min_quiet_pairs: int, guard: bool, early_stop: bool = False) -> dict[str, Any]:
    """One session's verdict under the fitted pair count and foreign-CPU limit.

    With `early_stop`, a primary session that ended early under `stops_early` is judged on the
    quiet pairs it has, and says so.
    """
    rule = dict(DECISION_RULE)
    rule["min_quiet_pairs"] = min_quiet_pairs
    logs = quiet_log_ratios(pairs, max_foreign_cpu_seconds=max_foreign_cpu_seconds)
    stopped = early_stop and not guard and stops_early(logs, min_quiet_pairs=min_quiet_pairs)
    if stopped:
        rule["min_quiet_pairs"] = len(logs)
    result = judge_logs(logs, rule, guard=guard)
    if stopped:
        result["stopped_early"] = True
    result["required_quiet_pairs"] = min_quiet_pairs
    return result


def improvement_still_possible(pairs: list[dict[str, Any]], fit: Mapping[str, Any]) -> bool:
    """Whether a job whose latest primary session has these pairs can still improve.

    `decide` reports an improvement only when every primary session is FASTER, so once one
    is not, later sessions cannot change that and the evaluator may stop.
    """
    return judge_session(
        pairs, max_foreign_cpu_seconds=fit["primary_max_foreign_cpu_seconds"],
        min_quiet_pairs=fit["primary_pairs_per_session"], guard=False,
    )["verdict"] == "FASTER"


def _validate_sessions(sessions: list[dict[str, Any]], *, label: str) -> list[dict[str, Any]]:
    validated: list[dict[str, Any]] = []
    for record in sessions:
        if not isinstance(record, dict) or set(record) != SESSION_KEYS:
            raise ValueError(f"{label} session has an invalid shape")
        for key in SESSION_KEYS - {"pairs"}:
            if not isinstance(record[key], str) or DIGEST_RE.fullmatch(record[key]) is None:
                raise ValueError(f"{label} session has an invalid {key}")
        if not isinstance(record["pairs"], list):
            raise ValueError(f"{label} session pairs must be a list")
        bound = {key: record[key] for key in SESSION_KEYS - {"session_digest"}}
        try:
            canonical = json.dumps(
                bound,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{label} session is not canonical JSON") from exc
        if hashlib.sha256(canonical).hexdigest() != record["session_digest"]:
            raise ValueError(f"{label} session digest does not bind its evidence")
        validated.append(record)
    return validated


def _canonical_digest(value: Any, *, label: str) -> str:
    try:
        canonical = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} is not canonical JSON") from exc
    return hashlib.sha256(canonical).hexdigest()


def workload_digest(identity: Mapping[str, Any]) -> str:
    """The statement a calibration measured, named from its authenticated scorer identity.

    Sessions of one role share it; the decision authority and its accepted fit pin it per role.
    """
    parameters, inputs = identity["parameters"], identity["inputs"]
    workload = parameters.get("workload", "privacy")
    if workload not in WORKLOAD_INPUTS:
        raise ValueError(f"unknown calibration workload: {workload!r}")
    return _canonical_digest({
        "schema": WORKLOAD_SCHEMA,
        "workload": workload,
        "inputs": {name: inputs[name] for name in WORKLOAD_INPUTS[workload]},
        "parameters": {name: parameters.get(name) for name in WORKLOAD_PARAMETERS[workload]},
    }, label="workload")


def session_record(*, replayed: Mapping[str, Any], identity: Mapping[str, Any],
                   candidate_sha256: str, pairs: list[dict[str, Any]]) -> dict[str, Any]:
    """The decision record of one replayed calibration session.

    The replayed pair records must be the ones replay authenticated; the session identity is
    replay's evidence digest, so a record cannot outlive the evidence it was built from.
    """
    if _canonical_digest(pairs, label="session pairs") != replayed["pairs_digest"]:
        raise ValueError("session pairs differ from the replayed pairs")
    if replayed["scorer_digest"] != hashlib.sha256(canonical_bytes(dict(identity))).hexdigest():
        raise ValueError("session scorer identity is not the replayed one")
    record = {
        "session_id": replayed["session_digest"],
        "acquisition_digest": replayed["acquisition_digest"],
        "candidate_sha256": candidate_sha256,
        "host_digest": replayed["host_digest"],
        "scorer_digest": replayed["scorer_digest"],
        "workload_digest": workload_digest(identity),
        "pairs": pairs,
    }
    record["session_digest"] = _canonical_digest(record, label="decision session")
    return record


def build_authority(*, candidate_sha256: str, fit: Mapping[str, Any],
                    primary: list[dict[str, Any]], guard: list[dict[str, Any]]) -> dict[str, Any]:
    """The decision authority for one candidate, taken from the accepted fit, never the sessions.

    Host, scorer, workload, and foreign-CPU limit per role all come from the evaluator's accepted
    fit, so `decide` compares each session's own evidence against them.
    """
    def role(label: str, records: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "scorer_digest": fit[f"{label}_scorer_digest"],
            "workload_digest": fit[f"{label}_workload_digest"],
            "max_foreign_cpu_seconds": fit[f"{label}_max_foreign_cpu_seconds"],
            "session_digests": [record["session_digest"] for record in records],
        }

    return {
        "schema": AUTHORITY_SCHEMA,
        "candidate_sha256": candidate_sha256,
        "decision_rule_digest": DECISION_RULE_DIGEST,
        "host_digest": fit["host_digest"],
        "decision_fit": dict(fit),
        "primary": role("primary", primary),
        "guard": role("guard", guard),
    }


def authority_digest(authority: Mapping[str, Any]) -> str:
    return _canonical_digest(dict(authority), label="decision authority")


def evaluation_digest(*, scorer_digest: str, guard_scorer_digest: str,
                      decision_fit_digest: str) -> str:
    """The one scorer digest readiness, admission, and claims bind.

    It covers both scorer identities and the accepted fit, so an operator restarted with
    another guard scorer or fit cannot claim work admitted under the old contract.
    """
    digests = (scorer_digest, guard_scorer_digest, decision_fit_digest)
    if any(not isinstance(value, str) or DIGEST_RE.fullmatch(value) is None for value in digests):
        raise ValueError("evaluation contract has an invalid digest")
    return _canonical_digest({
        "schema": EVALUATION_SCHEMA,
        "scorer_digest": scorer_digest,
        "guard_scorer_digest": guard_scorer_digest,
        "decision_fit_digest": decision_fit_digest,
    }, label="evaluation contract")


def validate_fit(fit: Any, expected_fit_artifact_digest: str) -> dict[str, Any]:
    """The accepted fit artifact: exact shape, this rule, and the pinned digest."""
    if not isinstance(fit, dict) or set(fit) != FIT_KEYS or fit["schema"] != FIT_SCHEMA:
        raise ValueError("decision fit has an invalid shape")
    for key in (
        "decision_rule_digest",
        "host_digest",
        "primary_scorer_digest",
        "primary_workload_digest",
        "guard_scorer_digest",
        "guard_workload_digest",
    ):
        if not isinstance(fit[key], str) or DIGEST_RE.fullmatch(fit[key]) is None:
            raise ValueError(f"decision fit has an invalid {key}")
    if (not isinstance(expected_fit_artifact_digest, str)
            or DIGEST_RE.fullmatch(expected_fit_artifact_digest) is None
            or expected_fit_artifact_digest == "0" * 64):
        raise ValueError("decision fit has an invalid expected artifact digest")
    if fit["truth_label"] != "ACCEPTED_INTERNAL_DECISION_FIT":
        raise ValueError("decision fit is not accepted")
    if _canonical_digest(fit, label="decision fit artifact") != expected_fit_artifact_digest:
        raise ValueError("decision fit is not the accepted fit artifact")
    controls = fit["control_session_digests"]
    if (not isinstance(controls, list) or not controls
            or any(not isinstance(value, str) or DIGEST_RE.fullmatch(value) is None
                   for value in controls)
            or len(set(controls)) != len(controls)):
        raise ValueError("decision fit has invalid control session digests")
    authorization_code = fit["authorization_code"]
    if (not isinstance(authorization_code, dict)
            or set(authorization_code) != set(FIT_AUTHORIZATION_CODE)
            or any(not isinstance(value, str) or DIGEST_RE.fullmatch(value) is None
                   for value in authorization_code.values())):
        raise ValueError("decision fit has invalid authorization code")
    runtime_digest = fit["authorization_python_runtime"]
    if not isinstance(runtime_digest, str) or DIGEST_RE.fullmatch(runtime_digest) is None:
        raise ValueError("decision fit has invalid authorization Python runtime")
    for label in ("primary", "guard"):
        fitted_pairs = fit[f"{label}_pairs_per_session"]
        if (isinstance(fitted_pairs, bool) or not isinstance(fitted_pairs, int)
                or fitted_pairs < DECISION_RULE["min_quiet_pairs"] or fitted_pairs > 100_000):
            raise ValueError(f"decision fit has an invalid {label} pair count")
    if fit["decision_rule_digest"] != DECISION_RULE_DIGEST:
        raise ValueError("decision fit does not select this decision rule")
    for label in ("primary", "guard"):
        limit = fit[f"{label}_max_foreign_cpu_seconds"]
        if (isinstance(limit, bool) or not isinstance(limit, (int, float))
                or not math.isfinite(limit) or not 0 <= limit <= 3600):
            raise ValueError(f"decision fit has an invalid {label} foreign CPU limit")
    return fit


def _validate_authority(authority: dict[str, Any], expected_digest: str,
                        expected_fit_artifact_digest: str) -> dict[str, Any]:
    if not isinstance(expected_digest, str) or DIGEST_RE.fullmatch(expected_digest) is None:
        raise ValueError("decision authority has an invalid expected digest")
    if not isinstance(authority, dict) or set(authority) != AUTHORITY_KEYS:
        raise ValueError("decision authority has an invalid shape")
    if authority["schema"] != AUTHORITY_SCHEMA:
        raise ValueError("decision authority has an invalid schema")
    for key in ("candidate_sha256", "decision_rule_digest", "host_digest"):
        if not isinstance(authority[key], str) or DIGEST_RE.fullmatch(authority[key]) is None:
            raise ValueError(f"decision authority has an invalid {key}")
    if authority["decision_rule_digest"] != DECISION_RULE_DIGEST:
        raise ValueError("decision authority does not select this decision rule")
    if _canonical_digest(authority, label="decision authority") != expected_digest:
        raise ValueError("decision authority does not match its evaluator-owned digest")
    for label in ("primary", "guard"):
        role = authority[label]
        if not isinstance(role, dict) or set(role) != ROLE_AUTHORITY_KEYS:
            raise ValueError(f"decision authority has an invalid {label} role")
        for key in ("scorer_digest", "workload_digest"):
            if not isinstance(role[key], str) or DIGEST_RE.fullmatch(role[key]) is None:
                raise ValueError(f"decision authority has an invalid {label} {key}")
        limit = role["max_foreign_cpu_seconds"]
        if isinstance(limit, bool) or not isinstance(limit, (int, float)):
            raise ValueError(f"decision authority has an invalid {label} foreign CPU limit")
        if not math.isfinite(limit) or limit < 0 or limit > 3600:
            raise ValueError(f"decision authority has an invalid {label} foreign CPU limit")
        digests = role["session_digests"]
        if (not isinstance(digests, list)
                or any(not isinstance(value, str) or DIGEST_RE.fullmatch(value) is None
                       for value in digests)
                or len(set(digests)) != len(digests)):
            raise ValueError(f"decision authority has invalid {label} session digests")
    authorized = authority["primary"]["session_digests"] + authority["guard"]["session_digests"]
    if len(set(authorized)) != len(authorized):
        raise ValueError("decision authority reuses a session across workloads")

    fit = validate_fit(authority["decision_fit"], expected_fit_artifact_digest)
    expected_fit = {
        "decision_rule_digest": authority["decision_rule_digest"],
        "host_digest": authority["host_digest"],
        "primary_scorer_digest": authority["primary"]["scorer_digest"],
        "primary_workload_digest": authority["primary"]["workload_digest"],
        "primary_max_foreign_cpu_seconds": authority["primary"]["max_foreign_cpu_seconds"],
        "guard_scorer_digest": authority["guard"]["scorer_digest"],
        "guard_workload_digest": authority["guard"]["workload_digest"],
        "guard_max_foreign_cpu_seconds": authority["guard"]["max_foreign_cpu_seconds"],
    }
    for key, value in expected_fit.items():
        if fit[key] != value:
            raise ValueError(f"decision authority fit does not match {key}")
    return authority


def decide(primary_sessions: list[dict[str, Any]], guard_sessions: list[dict[str, Any]],
           *, authority: dict[str, Any], expected_authority_digest: str,
           expected_fit_artifact_digest: str) -> dict[str, Any]:
    """Classify replayed sessions selected by an evaluator-owned decision authority."""
    selected = _validate_authority(
        authority,
        expected_authority_digest,
        expected_fit_artifact_digest,
    )
    primary_records = _validate_sessions(primary_sessions, label="primary")
    guard_records = _validate_sessions(guard_sessions, label="guard")
    all_records = primary_records + guard_records
    if len({record["session_digest"] for record in all_records}) != len(all_records):
        raise ValueError("decision sessions must be unique")
    if len({record["session_id"] for record in all_records}) != len(all_records):
        raise ValueError("decision session identities must be unique")
    if len({record["acquisition_digest"] for record in all_records}) != len(all_records):
        raise ValueError("decision session acquisitions must be unique")
    for label, records in (("primary", primary_records), ("guard", guard_records)):
        role = selected[label]
        if {record["session_digest"] for record in records} != set(role["session_digests"]):
            raise ValueError(f"{label} sessions do not match the evaluator-owned authority")
        for record in records:
            if record["candidate_sha256"] != selected["candidate_sha256"]:
                raise ValueError(f"{label} session has the wrong candidate_sha256")
            if record["host_digest"] != selected["host_digest"]:
                raise ValueError(f"{label} session has the wrong host_digest")
            for key in ("scorer_digest", "workload_digest"):
                if record[key] != role[key]:
                    raise ValueError(f"{label} session has the wrong {key}")

    def session(record: dict[str, Any], label: str, guard: bool) -> dict[str, Any]:
        role = selected[label]
        result = judge_session(
            record["pairs"], max_foreign_cpu_seconds=role["max_foreign_cpu_seconds"],
            min_quiet_pairs=selected["decision_fit"][f"{label}_pairs_per_session"], guard=guard,
            early_stop=True,
        )
        result["session_id"] = record["session_id"]
        result["session_digest"] = record["session_digest"]
        result["acquisition_digest"] = record["acquisition_digest"]
        result["scorer_digest"] = record["scorer_digest"]
        result["workload_digest"] = record["workload_digest"]
        result["max_foreign_cpu_seconds"] = role["max_foreign_cpu_seconds"]
        return result

    primary = [session(record, "primary", False) for record in primary_records]
    guard = [session(record, "guard", True) for record in guard_records]

    verdicts = {item["verdict"] for item in primary}
    # The evaluator stops once a primary session is not FASTER, since no later session can
    # make the job an improvement. Such a run reports what its sessions show.
    stopped = (0 < len(primary) < DECISION_RULE["primary_sessions_required"]
               and "INSUFFICIENT_PAIRS" not in verdicts and verdicts != {"FASTER"})
    ratios = [item.get("ratio") for item in primary]
    primary_point_estimate = None
    if ((stopped or len(primary) >= DECISION_RULE["primary_sessions_required"])
            and all(isinstance(value, (int, float)) and not isinstance(value, bool)
                    and math.isfinite(value) and value > 0 for value in ratios)):
        # Each session ratio is already the exponentiated trimmed mean of its log ratios.
        # Their geometric mean gives every independent session equal weight without pooling pairs.
        primary_point_estimate = math.exp(statistics.fmean(math.log(value) for value in ratios))

    def outcome(state: str, reason: str) -> dict[str, Any]:
        return {"state": state, "reason_code": reason, "truth_label": TRUTH_LABEL,
                "rule": dict(DECISION_RULE), "decision_authority_digest": expected_authority_digest,
                "decision_fit_artifact_digest": expected_fit_artifact_digest,
                "primary_point_estimate": primary_point_estimate,
                "primary": primary, "guard": guard}

    if stopped:
        # The guard always runs, and a regression rules the candidate out as in a full run.
        if any(item["verdict"] == "REGRESSED" for item in guard):
            return outcome("VALID_NOT_FASTER", "SECONDARY_REGRESSION")
        if verdicts == {"NOT_FASTER"}:
            return outcome("VALID_NOT_FASTER", "STOPPED_NOT_FASTER")
        return outcome("INCONCLUSIVE", "STOPPED_UNRESOLVED")
    if (len(primary) < DECISION_RULE["primary_sessions_required"]
            or "INSUFFICIENT_PAIRS" in verdicts):
        return outcome("INCONCLUSIVE", "INSUFFICIENT_PRIMARY_EVIDENCE")
    if any(item["verdict"] == "REGRESSED" for item in guard):
        return outcome("VALID_NOT_FASTER", "SECONDARY_REGRESSION")
    if verdicts == {"NOT_FASTER"}:
        return outcome("VALID_NOT_FASTER", "NOT_FASTER_IN_EVERY_SESSION")
    if verdicts != {"FASTER"}:
        return outcome("INCONCLUSIVE", "PRIMARY_UNRESOLVED_OR_SPLIT")
    if (len(guard) < DECISION_RULE["guard_sessions_required"]
            or any(item["verdict"] != "WITHIN" for item in guard)):
        return outcome("INCONCLUSIVE", "GUARD_UNRESOLVED")
    return outcome("MEASURED_IMPROVEMENT", "FASTER_IN_EVERY_SESSION")


def resampled_rate(logs: list[float], pairs: int, *, shift: float, rule: Mapping[str, Any],
                   verdict: str, resamples: int, seed: int) -> float:
    """Share of bootstrap sessions of `pairs` draws (logs shifted by `shift`) judged `verdict`."""
    rng = random.Random(seed)
    hits = 0
    for _ in range(resamples):
        drawn = [rng.choice(logs) + shift for _ in range(pairs)]
        hits += judge_logs(drawn, rule, guard=False)["verdict"] == verdict
    return hits / resamples


def resampled_session_rate(sessions: list[list[float]], pairs: int, *, shift: float,
                           rule: Mapping[str, Any], verdict: str, resamples: int,
                           seed: int, guard: bool = False) -> float:
    """Bootstrap sessions first, then pairs, preserving observed between-session shifts.

    With `guard`, each drawn session is judged against the guard tolerance.
    """
    if not sessions or any(not values for values in sessions):
        raise ValueError("session bootstrap needs at least one value in every session")
    rng = random.Random(seed)
    hits = 0
    for _ in range(resamples):
        source = rng.choice(sessions)
        drawn = [rng.choice(source) + shift for _ in range(pairs)]
        hits += judge_logs(drawn, rule, guard=guard)["verdict"] == verdict
    return hits / resamples
