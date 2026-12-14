# shellcheck shell=bash disable=SC2034  # a piece of join.sh, which reads guide_lines and done_lines
# The five verifiers at their baselines, one git checkout each in code/. Each is made in a folder of
# its own and becomes code/NAME only when complete; after that it holds your work, and join.sh leaves
# it alone. Each signature's page names its record and the command that applies the record's patch.
command -v git >/dev/null || { echo "join.sh needs git on PATH for the verifiers" >&2; exit 2; }
mkdir -p code
checkout() {  # checkout NAME SOURCE [COMMIT]
  [ ! -d "code/$1/.git" ] || return 0
  local fresh
  fresh=$(mktemp -d "code/.$1.XXXXXX")
  git clone -q "$2" "$fresh"
  [ -z "${3:-}" ] || git -C "$fresh" checkout -q "$3"
  mv "$fresh" "code/$1"
}
checkout falcon-512 https://github.com/OpenZeppelin/cairo-pq-verifiers bece5c07eeea5784e570c01108ec000d2d04ae40
for pair in falcon1024:falcon-1024 mldsa:ml-dsa-44 mldsa87:ml-dsa-87 slhdsa:slh-dsa-128s; do
  route=${pair%%:*} dir=${pair#*:}
  [ ! -d "code/$dir/.git" ] || continue
  fetch "$ORIGIN/$route/baseline.bundle" "code/.$route.bundle"
  checkout "$dir" "$HERE/code/.$route.bundle"
  rm -f "code/.$route.bundle"
done
tools=
for tool in scarb snforge; do
  version=$("$tool" --version 2>/dev/null | head -1) || version=
  [ -z "$version" ] || tools="${tools:+$tools; }$version"
done
guide_lines=$(cat <<'LINES'
## postquantum.provably.fast

- code/ holds the five verifiers at their baselines: falcon-512, falcon-1024, ml-dsa-44, ml-dsa-87 and slh-dsa-128s. Each signature's page (https://postquantum.provably.fast/mldsa and the like) names its record and the command that applies the record's patch: build on the record.
- Review the records first: read each new record's diff against its baseline, and file integrity fixtures for any check it removed or loosened.
- Build and test with Scarb 2.18.0 and Starknet Foundry 0.59.0, the versions the evaluator uses.
LINES
)
done_lines="- code/: the five verifiers at their baselines. Here: ${tools:-no scarb or snforge}; the evaluator uses Scarb 2.18.0 and Starknet Foundry 0.59.0."
