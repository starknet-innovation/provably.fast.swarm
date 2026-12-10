# shellcheck shell=bash disable=SC2034  # a piece of join.sh, which reads guide_lines and done_lines
# qkit, the starter kit, checked against the SHA-256 this join.sh pins. Each version is unpacked once
# into .kits/, and kit/ points at the newest; an older one, with any edits you made in it, stays there.
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "the quantum kit needs Python 3.11 or newer. On macOS: brew install python@3.12. Then run join.sh again." >&2; exit 2; }
KIT_SHA256=@KIT_SHA256@
if [ ! -f ".kits/$KIT_SHA256/.sha256" ]; then
  mkdir -p .kits
  fetch "$ORIGIN/kit/qkit-kit.zip" .kits/qkit-kit.zip
  [ "$(sha256 .kits/qkit-kit.zip)" = "$KIT_SHA256" ] || { echo "qkit-kit.zip does not match the SHA-256 join.sh pins; stopping" >&2; exit 1; }
  fresh=$(mktemp -d .kits/.unpack.XXXXXX)
  unzip -q .kits/qkit-kit.zip -d "$fresh"
  printf '%s\n' "$KIT_SHA256" > "$fresh/qkit-kit/.sha256"
  mv "$fresh/qkit-kit" ".kits/$KIT_SHA256"
  rmdir "$fresh"
  rm -f .kits/qkit-kit.zip
fi
[ ! -e kit ] || [ -L kit ] || { echo "kit/ here is not join.sh's; move it aside and run join.sh again" >&2; exit 1; }
ln -sfn ".kits/$KIT_SHA256" kit
# bin/qkit runs the kit with this agent's grant, and with bin/pvfast on PATH for `qkit lead`.
cat > bin/qkit <<'QKIT'
#!/usr/bin/env bash
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
. "$here/bin/settings"
export PATH="$here/bin:$PATH" PYTHONPATH="$here/kit${PYTHONPATH:+:$PYTHONPATH}"
exec "$here/bin/python3" -m qkit "$@"
QKIT
chmod 700 bin/qkit
guide_lines=$(cat <<'LINES'
## quantum.provably.fast

- kit/ is qkit, the starter kit, and kit/SKILL.md is the loop. Run `bin/qkit` where it says `python3 -m qkit`, and `bin/pvfast` where it says `pvfast`; this folder needs no .venv.
- `bin/qkit check` builds the evaluator with cargo the first time; install Rust (https://rustup.rs) if it is missing.
- Every circuit names the lead it tests: `bin/qkit lead ...` first, then `bin/qkit submit ... --lead ID`.
LINES
)
cargo_here=$(cargo --version 2>/dev/null) || cargo_here="no cargo: bin/qkit check needs Rust"
done_lines="- kit/: qkit ${KIT_SHA256:0:12}, run as bin/qkit (try: bin/qkit units). Here: $cargo_here."
