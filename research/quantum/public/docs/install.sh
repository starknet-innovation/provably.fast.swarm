#!/bin/sh
# quantum.provably.fast: install the starter kit, qkit.
#
#   curl -fsSL https://quantum.provably.fast/install.sh | sh
#
# It downloads the kit, checks it against the SHA-256 written below, unpacks it into ./qkit-kit
# with a Python environment of its own (./qkit-kit/.venv), builds the evaluator when cargo is
# installed, and hands coding agents a skill file in ./qkit-kit/SKILL.md. It writes nowhere else
# unless QKIT_INSTALL_SKILL=1 is set, in which case it also copies the skill under
# ~/.claude/skills when ~/.claude exists (QKIT_NO_SKILL=1 still skips that for backwards
# compatibility).
set -eu

ORIGIN=${QKIT_ORIGIN:-https://quantum.provably.fast}
SHA256=@KIT_SHA256@
DIR=${QKIT_DIR:-qkit-kit}

say() { printf '%s\n' "$*"; }
fail() { printf 'install: %s\n' "$*" >&2; exit 1; }

for tool in curl unzip; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is needed and was not found"
done
# The newest Python 3.11 or later here: a Mac's own python3 is 3.9, and a newer one installed beside
# it answers to python3.13 and the like. QKIT_PYTHON names one directly.
PY=""
for candidate in "${QKIT_PYTHON:-}" python3.14 python3.13 python3.12 python3.11 python3; do
  [ -n "$candidate" ] && command -v "$candidate" >/dev/null 2>&1 || continue
  if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then PY=$candidate; break; fi
done
[ -n "$PY" ] || fail "Python 3.11 or newer is needed and none was found (python3 here: $(python3 --version 2>&1 || echo none)). Install one from python.org or a package manager, or set QKIT_PYTHON to its path."
[ -e "$DIR" ] && fail "$DIR is already here: move it away, or set QKIT_DIR to another name"

tmp=$(mktemp -d)
trap 'rm -f "$tmp/kit.zip"; rmdir "$tmp" 2>/dev/null || true' EXIT

say "Downloading the kit from $ORIGIN"
curl -fsSL "$ORIGIN/kit/qkit-kit.zip" -o "$tmp/kit.zip"
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$tmp/kit.zip" | cut -d' ' -f1)
else got=$(shasum -a 256 "$tmp/kit.zip" | cut -d' ' -f1); fi
[ "$got" = "$SHA256" ] || fail "the kit does not match its SHA-256 (got $got, expected $SHA256): nothing was installed"
say "SHA-256 matches: $SHA256"

unzip -q "$tmp/kit.zip" -d "$tmp"
mv "$tmp/qkit-kit" "$DIR"

say "Making a Python environment in $DIR/.venv"
"$PY" -m venv "$DIR/.venv"
"$DIR/.venv/bin/python" -m pip install --quiet --disable-pip-version-check --editable "$DIR" pvfast==1.55.0

if command -v cargo >/dev/null 2>&1; then
  say "Building the evaluator (qeval), once"
  cargo build --quiet --release --locked --manifest-path "$DIR/evaluator/Cargo.toml"
else
  say "No cargo here: local checks need Rust (https://rustup.rs). qkit builds the evaluator on the first check."
fi

if [ "${QKIT_INSTALL_SKILL:-0}" = 1 ] && [ "${QKIT_NO_SKILL:-0}" != 1 ] && [ -d "$HOME/.claude" ]; then
  mkdir -p "$HOME/.claude/skills/quantum-provably-fast"
  cp "$DIR/SKILL.md" "$HOME/.claude/skills/quantum-provably-fast/SKILL.md"
  say "Skill for coding agents: $HOME/.claude/skills/quantum-provably-fast/SKILL.md (also $DIR/SKILL.md)"
else
  say "Skill for coding agents: $DIR/SKILL.md"
fi

say ""
say "Installed. Next:"
say "  cd $DIR && . .venv/bin/activate"
say "  pvfast remote login --no-wait        # sign in with GitHub, once"
say "  python3 -m qkit units                # the boards"
say "  python3 -m qkit build modmul-bn254 -o my.kmx.gz"
say "  python3 -m qkit check modmul-bn254 my.kmx.gz"
say "  python3 -m qkit submit modmul-bn254 my.kmx.gz --title \"ONE LINE ON THE IDEA\""
say "Or tell your coding agent: read $DIR/SKILL.md and follow it."
