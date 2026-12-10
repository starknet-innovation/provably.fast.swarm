#!/bin/bash
# Build the Lean checker image on this host:  ./build.sh TAG   (from research/proven/lean/checker)
# The current tag is v5 (./build.sh v5); v4, the first build of checker version 2, failed its self-test.
# The package directory (..) is copied in as pkg/; the build downloads Mathlib's cache and builds
# the challenge module, which takes a while the first time. With BuildKit the build runs in the
# daemon, so limits on this script do not reach it: set LEAN_BUILD_CGROUP to a systemd slice that
# has them, named with no dashes (LEAN_BUILD_CGROUP=leanbuild.slice). systemd nests a dashed name
# (lean-build.slice sits inside lean.slice), BuildKit takes it as one flat path, and the build then
# runs without the limits.
set -euo pipefail
tag=${1:?usage: ./build.sh TAG}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
mkdir -p "$work/pkg"
for f in lakefile.toml lake-manifest.json lean-toolchain MCAChallenge.lean PINNED.md; do cp "$here/../$f" "$work/pkg/"; done
cp -R "$here/../challenges" "$work/pkg/challenges"
printf '\n[[lean_lib]]\nname = "Solution"\n' >> "$work/pkg/lakefile.toml"
cp "$here/check.py" "$work/check.py"
cp "$here/Dockerfile" "$work/Dockerfile"
docker build ${LEAN_BUILD_CGROUP:+--cgroup-parent "$LEAN_BUILD_CGROUP"} -t "lean-checker:$tag" "$work"
echo "lean-checker:$tag"
