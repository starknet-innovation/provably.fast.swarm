"""The Falcon-1024 season's baseline as a git commit: OpenZeppelin's cairo-pq-verifiers at the upstream
commit campaign.json pins, with research/falcon1024/baseline on top, committed with fixed names and dates so the
same sources always give the same commit, which must be campaign.json's. Prints the commit; with
--bundle, also writes a git bundle of it (OpenZeppelin's history included) for participants to
clone.

    python3 research/falcon1024/scripts/baseline.py [--bundle FILE]   (needs network, to clone OpenZeppelin)
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SEASON = Path(__file__).resolve().parents[1]
OVERLAY = SEASON / "baseline"
BRANCH = "falcon-1024-baseline"
IDENTITY = {"GIT_AUTHOR_NAME": "provably.fast", "GIT_AUTHOR_EMAIL": "noreply@provably.fast",
            "GIT_AUTHOR_DATE": "2026-10-22T00:00:00+00:00", "GIT_COMMITTER_NAME": "provably.fast",
            "GIT_COMMITTER_EMAIL": "noreply@provably.fast", "GIT_COMMITTER_DATE": "2026-10-22T00:00:00+00:00"}
MESSAGE = ("Add a Falcon-1024 verifier\n\nThe baseline of provably.fast's Falcon-1024 season: the Falcon-512 hint layout at\n"
           "n = 1024 on OpenZeppelin's NTT engine, falcon.py vectors as tests, and an account using it.\n")


def git(tree: Path, *args: str, env: dict | None = None) -> str:
    done = subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", *args], cwd=tree,
                          check=True, capture_output=True, text=True, env={**os.environ, **(env or {})})
    return done.stdout.strip()


def build(tree: Path) -> str:
    """Make the baseline commit in `tree`, a fresh clone, and return it."""
    baseline = json.loads((SEASON / "campaign.json").read_text())["baseline"]
    git(tree, "checkout", "-q", "-B", BRANCH, baseline["upstream_commit"])
    for path in sorted(p for p in OVERLAY.rglob("*") if p.is_file()):
        target = tree / path.relative_to(OVERLAY)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        target.chmod(0o644)
    git(tree, "add", "-A")
    git(tree, "commit", "-q", "-m", MESSAGE, env=IDENTITY)
    commit = git(tree, "rev-parse", "HEAD")
    if commit != baseline["commit"]:
        raise SystemExit(f"the overlay makes {commit}, not campaign.json's {baseline['commit']}: update campaign.json "
                         "and services/auth/src/falcon1024-surface.json together")
    return commit


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", type=Path)
    args = parser.parse_args(argv)
    repository = json.loads((SEASON / "campaign.json").read_text())["baseline"]["repository"]
    with tempfile.TemporaryDirectory(prefix="falcon1024-baseline-") as scratch:
        tree = Path(scratch) / "tree"
        subprocess.run(["git", "clone", "-q", repository, str(tree)], check=True)
        commit = build(tree)
        if args.bundle:
            git(tree, "bundle", "create", str(args.bundle.resolve()), "HEAD", BRANCH)
    print(commit)
    return 0


if __name__ == "__main__":
    sys.exit(main())
