"""Run one job read from standard input; its result is the last line of standard output.

    python -m falcon1024_eval.job < job.json

The runner on the evaluator host pipes in one of
    {"kind": "SCORE", "patch_base64": ..., "hidden": {held-out set}, "corpus": [vectors]}
    {"kind": "ATTACK", "patch_base64": ..., "vector": {...}, "max_valid_gas": int | null}
so the container reads no host file and writes none.
"""
from __future__ import annotations

import base64
import json
import sys
import tempfile
from pathlib import Path

from . import attack, score

BASELINE = "/opt/falcon1024/baseline"
FALCON_PY = "/opt/falcon1024/falconpy"
SCHEMAS = {"SCORE": score.SCHEMA, "ATTACK": attack.SCHEMA}


def run(job: dict, root: Path, baseline: str = BASELINE, falcon_py: str = FALCON_PY) -> dict:
    kind = job["kind"]
    if kind not in SCHEMAS:
        raise ValueError(f"unknown job kind {kind!r}")
    patch, out = root / "patch.diff", root / "result.json"
    patch.write_bytes(base64.b64decode(job.get("patch_base64") or "", validate=True))
    common = ["--baseline", baseline, "--patch", str(patch), "--work", str(root / "work"),
              "--out", str(out), "--offline"]
    if kind == "SCORE":
        hidden, corpus = root / "hidden.json", root / "corpus.json"
        hidden.write_text(json.dumps(job["hidden"]))
        corpus.write_text(json.dumps({"cases": job.get("corpus") or []}))
        score.main([*common, "--hidden", str(hidden), "--corpus", str(corpus), "--falcon-py", falcon_py])
    else:
        vector = root / "vector.json"
        vector.write_text(json.dumps(job["vector"]))
        limit = job.get("max_valid_gas")
        extra = ["--max-valid-gas", str(limit)] if isinstance(limit, int) and limit > 0 else []
        attack.main([*common, "--vector", str(vector), *extra])
    if not out.exists():
        return {"schema": SCHEMAS[kind], "verdict": "INFRASTRUCTURE_FAILED", "reason_code": "NO_RESULT"}
    return json.loads(out.read_text())


def main() -> int:
    kind = None
    try:
        job = json.loads(sys.stdin.buffer.read())
        kind = job.get("kind")
        result = run(job, Path(tempfile.mkdtemp(prefix="falcon1024-job-")))
    except Exception as error:  # the evaluator's own failure, never the candidate's
        result = {"schema": SCHEMAS.get(kind, score.SCHEMA), "verdict": "INFRASTRUCTURE_FAILED",
                  "reason_code": "JOB_ERROR", "error": f"{type(error).__name__}: {error}"[:500]}
    sys.stdout.write("\n" + json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
