#!/bin/bash
# Rebuild vendor/micropython.{mjs,wasm}: MicroPython v1.29.0's webassembly port with the sandbox
# variant in this directory, built by the pinned Emscripten image, then the two loader edits
# (patch_loader.py). Needs Docker and about 3 GB of free space in its VM; prints the SHA-256 of the
# generated loader, the edited loader and the wasm. Run from anywhere:
#   bash services/checks/vendor/build/build.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=emscripten/emsdk:6.0.8@sha256:f174124ff798a3ead1abef247d9a849c270b642d552fea500a42565ff210f765
NAME=micropython-sandbox-build-$$
docker run --name "$NAME" -d "$IMAGE" sleep 3600 >/dev/null
trap 'docker rm -f "$NAME" >/dev/null' EXIT
docker exec "$NAME" mkdir -p /src/variant
for file in mpconfigvariant.h mpconfigvariant.mk manifest.py patch_loader.py; do
  docker cp "$HERE/$file" "$NAME:/src/variant/$file"
done
docker exec "$NAME" bash -lc '
  set -euo pipefail
  git clone -q --depth 1 --branch v1.29.0 https://github.com/micropython/micropython.git /src/mp
  test "$(git -C /src/mp rev-parse HEAD)" = 0fd6c573ea815774668bbb16b8e197c8822368b2
  cp -R /src/variant /src/mp/ports/webassembly/variants/sandbox
  make -s -C /src/mp/mpy-cross -j8
  make -s -C /src/mp/ports/webassembly VARIANT=sandbox submodules
  make -s -C /src/mp/ports/webassembly VARIANT=sandbox -j8
  cd /src/mp/ports/webassembly/build-sandbox
  python3 /src/variant/patch_loader.py micropython.mjs micropython.patched.mjs
  sha256sum micropython.mjs micropython.patched.mjs micropython.wasm'
docker cp "$NAME:/src/mp/ports/webassembly/build-sandbox/micropython.patched.mjs" "$HERE/../micropython.mjs"
docker cp "$NAME:/src/mp/ports/webassembly/build-sandbox/micropython.wasm" "$HERE/../micropython.wasm"
