"""Statistics for the internal #224 privacy-proof contained calibration diagnostic.

Not a scorer. It summarizes paired, contained, verifier-checked runs so an operator
can judge whether the timing path reads a no-op candidate as neutral and a known-slow
candidate as slower. Pairs that failed a check never enter an estimate; pairs with
foreign host CPU above the stated limit are reported and kept out of the estimates.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import statistics
from pathlib import Path
from typing import Any

_Z975 = 1.959963984540054
_T975 = (12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
         2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
         2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042)


def t975(df: int) -> float:
    """Two-sided 95% Student-t critical value; Cornish-Fisher expansion past df 30."""
    if df < 1:
        raise ValueError("t critical value needs at least one degree of freedom")
    if df <= len(_T975):
        return _T975[df - 1]
    z = _Z975
    return z + (z**3 + z) / (4 * df) + (5 * z**5 + 16 * z**3 + 3 * z) / (96 * df**2)


def pair_order(index: int) -> tuple[str, str]:
    """Balanced order: even pairs run the baseline first, odd pairs the candidate."""
    return ("baseline", "candidate") if index % 2 == 0 else ("candidate", "baseline")


def acquisition_nonce(acquisition_id: str, index: int) -> bytes:
    """Derive one unpredictable-at-build-time challenge from the minted acquisition ID."""
    if re.fullmatch(r"[0-9a-f]{64}", acquisition_id) is None or index < 0:
        raise ValueError("invalid calibration acquisition identity")
    material = b"pf224/privacy-acquisition/v1\0" + bytes.fromhex(acquisition_id)
    return hashlib.sha256(material + index.to_bytes(8, "big")).digest()[:16]


def foreign_cpu_seconds(host_busy_ticks: int, clock_ticks: int, unit_cpu_usec: int, *,
                        supervisor_cpu_seconds: float) -> float:
    """Host CPU spent outside the unit and its supervisor (can be slightly negative).

    The supervisor's terminal-accounting refresh runs two `systemctl show` calls every 50 ms.
    Its own CPU, with those reaped calls, grows with every proof second, so counting it as
    foreign load made long proofs look noisy on an idle host. PID 1's replies stay counted:
    /proc/1/stat cannot separate them from unrelated systemd work.
    """
    return host_busy_ticks / clock_ticks - unit_cpu_usec / 1_000_000 - supervisor_cpu_seconds


def trimmed_mean(values: list[float], proportion: float = 0.2) -> float:
    ordered = sorted(values)
    cut = int(len(ordered) * proportion)
    return statistics.fmean(ordered[cut:len(ordered) - cut] or ordered)


def robust_outliers(values: list[float], k: float = 3.5) -> list[int]:
    """Indexes more than k scaled MADs from the median (none when MAD is zero)."""
    median = statistics.median(values)
    mad = statistics.median(abs(value - median) for value in values) * 1.4826
    return [index for index, value in enumerate(values) if mad and abs(value - median) > k * mad]


def pairs_for_half_width(log_sd: float, half_width: float, limit: int = 1000) -> int | None:
    """Smallest n whose t interval on the mean log ratio is within +/-half_width."""
    target = math.log1p(half_width)
    for n in range(2, limit + 1):
        if t975(n - 1) * log_sd / math.sqrt(n) <= target:
            return n
    return None


def _positive(value: Any) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and value > 0)


def _timed(pair: dict[str, Any]) -> bool:
    """Both sides carry a finite positive time and a finite foreign-CPU reading."""
    seconds, foreign = pair.get("seconds"), pair.get("foreign_cpu_seconds")
    return (isinstance(seconds, dict) and isinstance(foreign, dict)
            and all(_positive(seconds.get(side)) for side in ("baseline", "candidate"))
            and all(isinstance(foreign.get(side), (int, float)) and not isinstance(foreign.get(side), bool)
                    and math.isfinite(foreign[side]) for side in ("baseline", "candidate")))


def _partition(pairs: list[dict[str, Any]], max_foreign_cpu_seconds: float) -> tuple[list, list, list]:
    passing = [pair for pair in pairs if pair["ok"] is True]
    timed = [pair for pair in passing if _timed(pair)]
    quiet = [pair for pair in timed
             if max(pair["foreign_cpu_seconds"].values()) <= max_foreign_cpu_seconds]
    return passing, timed, quiet


def quiet_log_ratios(pairs: list[dict[str, Any]], *, max_foreign_cpu_seconds: float) -> list[float]:
    """ln(candidate/baseline) for every passing, well-timed, quiet pair, in record order."""
    _passing, _timed_pairs, quiet = _partition(pairs, max_foreign_cpu_seconds)
    return [math.log(p["seconds"]["candidate"] / p["seconds"]["baseline"]) for p in quiet]


def summarize(pairs: list[dict[str, Any]], *, max_foreign_cpu_seconds: float) -> dict[str, Any]:
    """Estimate candidate/baseline time ratios from passing, quiet, well-timed pairs only."""
    passing, timed, quiet = _partition(pairs, max_foreign_cpu_seconds)
    result: dict[str, Any] = {
        "truth_label": "CONTAINED_CALIBRATION_DIAGNOSTIC_NOT_A_SCORE",
        "pairs": len(pairs),
        "passing": len(passing),
        "quiet": len(quiet),
        "failed": [{"index": p["index"], "reason": p["failure"],
                    "failure_class": p.get("failure_class"),
                    "failed_step": p.get("failed_step"),
                    "reason_code": p.get("reason_code")}
                   for p in pairs if p["ok"] is not True],
        "invalid_timing": [p["index"] for p in passing if p not in timed],
        "noisy": [p["index"] for p in timed if p not in quiet],
        "max_foreign_cpu_seconds": max_foreign_cpu_seconds,
    }
    logs = [math.log(p["seconds"]["candidate"] / p["seconds"]["baseline"]) for p in quiet]
    if len(logs) < 2:
        result["estimate"] = None
        return result
    mean = statistics.fmean(logs)
    sd = statistics.stdev(logs)
    half = t975(len(logs) - 1) * sd / math.sqrt(len(logs))
    result["estimate"] = {
        "ratio_geometric_mean": math.exp(mean),
        "ratio_ci95": [math.exp(mean - half), math.exp(mean + half)],
        "ratio_median": math.exp(statistics.median(logs)),
        "ratio_trimmed_mean_20": math.exp(trimmed_mean(logs)),
        "log_ratio_sd": sd,
        "outlier_pairs": [quiet[index]["index"] for index in robust_outliers(logs)],
        "pairs_for_1pct_half_width": pairs_for_half_width(sd, 0.01),
    }
    return result



def setup_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Setup-only (precompute) timing, kept apart from the pair ratio."""
    ok = [record for record in records if record["ok"]]
    medians = {side: statistics.median(r["seconds"] for r in ok if r["side"] == side)
               for side in ("baseline", "candidate") if any(r["side"] == side for r in ok)}
    failed = [{"index": record["index"], "side": record["side"],
               "failed_step": record["side"], "reason": record.get("failure"),
               "failure_class": record.get("failure_class"),
               "reason_code": record.get("reason_code")}
              for record in records if record["ok"] is not True]
    return {"runs": len(records), "ok": len(ok), "failed": failed,
            "median_seconds": medians,
            "ratio_of_medians": (medians["candidate"] / medians["baseline"]
                                 if len(medians) == 2 else None)}

# `statement_sha256` of the pinned privacy statement: the pinned tree's transaction PIE and
# echo program, identical for the 17 fresh nonces in
# docs/evidence/pf292-privacy-statement-20260926/headers.jsonl. Scorer identities carry it as
# the `statement_sha256` parameter, which replay enforces.
PRIVACY_STATEMENT_SHA256 = "e8f00509ebc49a8de3395b41b7a0c5dd7d5cfe2aca402025806109564b3c6d1b"
# Historical contained controls used to fit the first decision rule predate the
# statement field. Only this authenticated scorer identity may inherit the
# evaluator-owned statement pin; every other identity must name it explicitly.
LEGACY_PRIVACY_STATEMENT_BY_SCORER = {
    "d3463b310c9ffb6654a81d4f64329a2e7842d16c377a7b7c80eba2adac3fe3fe":
        PRIVACY_STATEMENT_SHA256,
}
SCORER_SCHEMA = "pf224-privacy-scorer/8"
# Every evaluator-owned code file that can change a pair's outcome or its summary.
SCORER_CODE = (
    "scripts/calibrate_privacy_proof.py",
    "scripts/calibrate_cairo_guard.py",
    "pvfast_lab/privacy_calibration.py",
    "pvfast_lab/executable_runtime.py",
    "pvfast_lab/internal_decision.py",
    "pvfast_lab/privacy_claim_check.py",
    "pvfast_lab/proof_claim_check.py",
    "pvfast_lab/proof_supervision.py",
    "pvfast_lab/oracle_containment.py",
    "pvfast_lab/hardware_counters.py",
    "pvfast_lab/oracle_worker.py",
    "pvfast_lab/supervision.py",
    "pvfast_lab/rust_toolchain.py",
    "pvfast_lab/python_runtime.py",
    "pvfast_lab/cargo_cache.py",
    # The default proof body, built when a patch brings none (internal_candidate_build).
    "proof_workload/pvfast_workload.rs",
)


def canonical_bytes(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            + "\n").encode("ascii")


def scorer_identity(*, inputs: dict[str, str], parameters: dict[str, Any],
                    code_root: Path) -> tuple[bytes, str]:
    """Canonical identity of everything evaluator-owned that decides a result.

    The evaluator-owned worker source and toolchain are included in inputs. A
    candidate's built executable is excluded because it does not exist yet.
    """
    code = {name: hashlib.sha256((code_root / name).read_bytes()).hexdigest()
            for name in SCORER_CODE}
    raw = canonical_bytes({"schema": SCORER_SCHEMA, "inputs": inputs,
                           "parameters": parameters, "code": code})
    return raw, hashlib.sha256(raw).hexdigest()
