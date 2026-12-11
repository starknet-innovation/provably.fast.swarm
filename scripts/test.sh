#!/usr/bin/env bash
# Run the bundled Python tests and the bulletin API suite offline:
#
#   scripts/test.sh
#
# Needs Python 3.11 or newer. The bulletin API's build and tests also need Node 24 and its packages,
# installed once with install scripts off: (cd services/auth && npm ci --ignore-scripts). Without
# them that part is skipped and the summary says so; REQUIRE_NODE=1 makes a skip a failure (CI sets
# it).
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2

PYTHON="${PYTHON:-python3}"
if ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
  echo "scripts/test.sh: $PYTHON is older than Python 3.11; set PYTHON to a newer one" >&2
  exit 2
fi

failed=()
skipped=()
run() {
  printf '\n== %s\n' "$*"
  if ! "$@"; then
    failed+=("$*")
  fi
}

for evaluator in research/*/evaluator; do
  if [ -d "$evaluator/tests" ]; then
    run "$PYTHON" -I -S -m unittest discover -s "$evaluator/tests" -t "$evaluator"
  fi
done
run "$PYTHON" -I -S -m unittest discover -s research/proven/tests -t research/proven
run "$PYTHON" -I -S -m unittest discover -s research/quantum/kit/tests -t research/quantum/kit
run "$PYTHON" -I -S -m unittest discover -s research/discovery/tests -p test_remote_client.py
run "$PYTHON" -I -S -m unittest discover -s research/discovery/tests -p test_challenge_new.py
run "$PYTHON" -I -S -m unittest discover -s research/discovery/tests -p test_challenge_demo.py
run "$PYTHON" -I -S -m unittest discover -s kit/keeper/tests -t kit/keeper
# The registry entries and site rows the challenge.toml files build equal the committed ones.
run "$PYTHON" -I -S scripts/challenges.py build --check
run "$PYTHON" -I -S scripts/challenges.py validate-registry
run "$PYTHON" -I -S -m unittest discover -s scripts -p test_challenges.py
run "$PYTHON" -I spec/bulletin/2026-12-08/check.py --source .
run "$PYTHON" -I -m unittest discover -s spec/bulletin/2026-12-08 -p "test_*.py"

node_major="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
if [ -f research/discovery/site-host/test-worker.mjs ]; then
  if [ "$node_major" -ge 22 ]; then
    run node --test research/discovery/site-host/test-worker.mjs
  else
    skipped+=("the challenge-site Worker (research/discovery/site-host/test-worker.mjs): needs Node 22+")
  fi
fi
if [ -d services/auth/node_modules ] && [ "$node_major" -ge 24 ]; then
  run bash -c 'cd services/auth && npm run build && npm test'
else
  skipped+=("the bulletin API (services/auth): needs Node 24 and: cd services/auth && npm ci --ignore-scripts")
fi

printf '\n'
# ${a[@]+"${a[@]}"}: bash before 4.4 (macOS ships 3.2) calls an empty array unbound under set -u.
for item in ${skipped[@]+"${skipped[@]}"}; do echo "SKIPPED $item"; done
for item in ${failed[@]+"${failed[@]}"}; do echo "FAILED  $item"; done
if [ "${#failed[@]}" -gt 0 ]; then
  exit 1
fi
if [ "${#skipped[@]}" -gt 0 ] && [ "${REQUIRE_NODE:-0}" = "1" ]; then
  echo "REQUIRE_NODE=1: a skipped suite is a failure"
  exit 1
fi
echo "all suites passed"
