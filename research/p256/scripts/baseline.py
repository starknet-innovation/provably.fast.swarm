"""The P-256 season's baseline as a git commit: research/p256/baseline alone (it has no upstream), in
a fresh repository, committed with fixed names and dates so the same sources always give the same
commit, which must be campaign.json's. Prints the commit; with --bundle, also writes a git bundle
of it for participants to clone; with --surface, writes the auth Worker's view of the patch surface
(services/auth/src/p256-surface.json): the commit, where it is served, and the blob of every file
under the surface. Needs no network.

    python3 research/p256/scripts/baseline.py [--bundle FILE] [--surface FILE]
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
BRANCH = "p256-baseline"
IDENTITY = {"GIT_AUTHOR_NAME": "provably.fast", "GIT_AUTHOR_EMAIL": "noreply@provably.fast",
            "GIT_AUTHOR_DATE": "2026-11-05T00:00:00+00:00", "GIT_COMMITTER_NAME": "provably.fast",
            "GIT_COMMITTER_EMAIL": "noreply@provably.fast", "GIT_COMMITTER_DATE": "2026-11-05T00:00:00+00:00"}
MESSAGE = ("Add a P-256 signature verifier\n\nThe baseline of provably.fast's P-256 season: ECDSA verification over P-256\n"
           "(FIPS 186-5) with Starknet's secp256r1 syscalls, Wycheproof's vectors as tests, and an account using it.\n")
# Build outputs a local scarb or snforge run leaves in the overlay; never part of the baseline.
OUTPUTS = {"target", ".snfoundry_cache", "snfoundry_trace", ".DS_Store"}
SURFACE = "crates/p256_verify/src/"


def git(tree: Path, *args: str, env: dict | None = None) -> str:
    # No hooks: a global commit-msg hook would change the message, and so the commit.
    done = subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", "-c",
                           f"core.hooksPath={os.devnull}", *args], cwd=tree, check=True, capture_output=True,
                          text=True, env={**os.environ, **(env or {})})
    return done.stdout.strip()


def sources() -> list[Path]:
    return sorted(p.relative_to(OVERLAY) for p in OVERLAY.rglob("*")
                  if p.is_file() and not OUTPUTS & set(p.relative_to(OVERLAY).parts))


def build(tree: Path) -> str:
    """Make the baseline commit in `tree`, an empty directory, and return it."""
    git(tree, "init", "-q", "-b", BRANCH)
    files = sources()
    for relative in files:
        target = tree / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(OVERLAY / relative, target)
        target.chmod(0o644)
    git(tree, "add", "--", *(p.as_posix() for p in files))
    git(tree, "commit", "-q", "-m", MESSAGE, env=IDENTITY)
    commit = git(tree, "rev-parse", "HEAD")
    pinned = json.loads((SEASON / "campaign.json").read_text())["baseline"]["commit"]
    if commit != pinned:
        raise SystemExit(f"the overlay makes {commit}, not campaign.json's {pinned}: update campaign.json "
                         "and services/auth/src/p256-surface.json together")
    return commit


def surface(tree: Path, commit: str) -> dict:
    blobs = {}
    for line in git(tree, "ls-tree", "-r", commit, "--", SURFACE).splitlines():
        meta, path = line.split("\t", 1)
        blobs[path] = meta.split()[2]
    bundle = json.loads((SEASON / "campaign.json").read_text())["baseline"]["bundle"]
    return {"commit": commit, "repository": bundle, "directories": [SURFACE], "base_blobs": blobs}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--surface", type=Path)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="p256-baseline-") as scratch:
        tree = Path(scratch) / "tree"
        tree.mkdir()
        commit = build(tree)
        if args.bundle:
            git(tree, "bundle", "create", str(args.bundle.resolve()), "HEAD", BRANCH)
        if args.surface:
            args.surface.write_text(json.dumps(surface(tree, commit), indent=2) + "\n")
    print(commit)
    return 0


if __name__ == "__main__":
    sys.exit(main())
