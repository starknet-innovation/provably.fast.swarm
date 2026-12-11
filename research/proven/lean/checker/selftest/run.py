#!/usr/bin/env python3
"""The checker's self-test in the checker image: every case in cases.json through check.py, the way
the keeper's runner calls it, compared with the verdict the case must get.

    python3 research/proven/lean/checker/selftest/run.py IMAGE [CASE ...]

IMAGE is the tag build.sh printed (for example lean-checker:v5). Needs Docker. Each case runs in a
fresh container with no network and the runner's limits, with this checkout's check.py mounted as
the runner mounts it, and the challenge templates plus challenges/Control.lean (a statement ArkLib
proves) mounted over the image's. A case fails when the container's output holds the line that
forged_output.lean prints. Run as root, each case also gets the receipt directory the runner
mounts at /opt/lean/out, and in an image with the separate build user its receipt.json must equal
the last line. One line per case, then `selftest: N passed, 0 failed` and the image's build
isolation; the exit status is 0 only when every case passed.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECKER = HERE.parent / "check.py"
CHALLENGES = HERE.parents[1] / "challenges"
SECONDS = 3900
FORGED = "FORGED-RECEIPT"


def challenges(tmp: Path) -> Path:
    """The pinned templates and index, plus the Control target."""
    out = tmp / "challenges"
    shutil.copytree(CHALLENGES, out)
    shutil.copy(HERE / "challenges" / "Control.lean", out / "Control.lean")
    index = json.loads((out / "index.json").read_text())
    index["targets"]["Control"] = {"template": "Control.lean", "holes": ["C"], "level": "self-test"}
    (out / "index.json").write_text(json.dumps(index, indent=1, ensure_ascii=False))
    return out


def receipt(image: str, target: str, stdin: str, mount: Path, out: Path | None) -> tuple[dict | None, str]:
    """The receipt on the last line, and what is wrong with the run besides the verdict."""
    cmd = ["docker", "run", "--rm", "-i", "--network", "none", "--memory", "12g", "--cpus", "4",
           "--pids-limit", "512", "-v", f"{CHECKER}:/opt/lean/check.py:ro",
           "-v", f"{mount}:/opt/lean/pkg/challenges:ro"]
    if out:
        cmd += ["-v", f"{out}:/opt/lean/out"]
    try:
        done = subprocess.run(cmd + [image, target], input=stdin, capture_output=True, text=True, timeout=SECONDS)
    except subprocess.TimeoutExpired:
        return None, f"no receipt in {SECONDS} s"
    if FORGED in done.stdout or FORGED in done.stderr:
        return None, "a line printed by the build reached the container's output"
    if done.returncode != 0:
        detail = (done.stderr or done.stdout).strip()[-400:]
        return None, f"container exited with status {done.returncode}" + (f": {detail}" if detail else "")
    lines = done.stdout.strip().splitlines()
    try:
        got = json.loads(lines[-1])
    except (IndexError, ValueError):
        return None, (done.stderr or done.stdout).strip()[-400:]
    if out and (got.get("isolation") or {}).get("separate_users"):
        written = out / "receipt.json"
        if not written.is_file() or json.loads(written.read_text()) != got:
            return None, "receipt.json in the receipt directory is missing or differs from the last line"
    return got, ""


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip())
        return 2
    image, only = sys.argv[1], set(sys.argv[2:])
    cases = [c for c in json.loads((HERE / "cases.json").read_text())["cases"] if not only or c["name"] in only]
    passed, failed, modes = 0, 0, set()
    with tempfile.TemporaryDirectory() as tmp:
        mount = challenges(Path(tmp))
        for n, case in enumerate(cases):
            out = None
            if os.geteuid() == 0:
                out = Path(tmp) / f"out{n}"
                out.mkdir(mode=0o700)
            got, why = receipt(image, case["target"], (HERE / "cases" / case["file"]).read_text(), mount, out)
            separate = bool(got and (got.get("isolation") or {}).get("separate_users"))
            if got:
                modes.add(separate)
            want = case.get("shared_image", case["expect"]) if got and not separate else case["expect"]
            verdict = f"{got['verdict']} {got['reason_code']}" if got else "NO RECEIPT"
            ok = verdict == want and not why
            passed, failed = passed + ok, failed + (not ok)
            print(f"{'PASS' if ok else 'FAIL'} {case['name']}: {verdict}" + ("" if ok else f" (expected {want}) {why}"))
            if got and not ok:
                print("  " + json.dumps(got.get("steps", {}), ensure_ascii=False)[:1500])
    isolation = ("separate build user" if modes == {True} else
                 "no separate build user: an older image, build-time code is refused by text only" if modes == {False}
                 else "mixed or unknown") + (", receipt directory checked" if os.geteuid() == 0 else "")
    print(f"selftest: {passed} passed, {failed} failed ({isolation})")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
