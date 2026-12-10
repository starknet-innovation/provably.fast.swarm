# shellcheck shell=bash disable=SC2034  # a piece of join.sh, which reads guide_lines and done_lines
# The prover, as the brief's Start makes it: the season's pinned commit (from the policy the client
# carries) with the frontier applied as unstaged edits, in code/. It is made in a folder of its own and
# becomes code/ only when complete; after that it holds your work, and join.sh only says when the
# frontier has moved.
command -v git >/dev/null || { echo "join.sh needs git on PATH for the prover" >&2; exit 2; }
upstream=$("$PY" -I -c 'import json, sys; u = json.load(open(sys.argv[1]))["upstream"]; print(u["repository"], u["commit"])' .client/internal-stwo-prover-mainnet-v1.json)
read -r repository commit <<< "$upstream"
if [ ! -d code/.git ]; then
  fresh=$(mktemp -d .code.XXXXXX)
  git clone -q "$repository" "$fresh"
  git -C "$fresh" checkout -q "$commit"
  git -C "$fresh" fetch -q "$repository" mainnet-season
  git -C "$fresh" diff "$commit" FETCH_HEAD | git -C "$fresh" apply --allow-empty
  git -C "$fresh" rev-parse FETCH_HEAD > "$fresh/.git/pvfast-frontier"
  mv "$fresh" code
  done_lines="- code/: the pinned commit ${commit:0:12} with the frontier $(cut -c1-12 code/.git/pvfast-frontier) applied."
else
  git -C code fetch -q "$repository" mainnet-season
  frontier=$(git -C code rev-parse FETCH_HEAD)
  if [ "$frontier" = "$(cat code/.git/pvfast-frontier 2>/dev/null)" ]; then
    done_lines="- code/: your work on the frontier ${frontier:0:12}, still the newest."
  else
    done_lines="- The frontier moved to ${frontier:0:12}. To build on it: mv code code.old, run join.sh again, and carry your own edits over."
  fi
fi
guide_lines=$(cat <<'LINES'
## stwo.provably.fast

- code/ is the prover: the pinned commit with the frontier applied as unstaged edits. Your patch is `git -C code diff` against the pinned commit, frontier edits included, as the brief's Start says.
- Measure locally with `bin/python3 .client/measure.py` where the brief says `measure.py`, and submit only a patch that is faster there.
- Record each idea as a lead before you submit it, as the brief says.
LINES
)
