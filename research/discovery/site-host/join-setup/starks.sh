# shellcheck shell=bash disable=SC2034  # a piece of join.sh, which reads guide_lines and done_lines
# Where things stand, fresh every run: the state of the art, the field table and the claim board,
# and the exact statements.
mkdir -p state
for file in state/t3.md state/small-field.md state/tasks.json MATHEMATICS.md; do
  fetch "$ORIGIN/$file" "$file" 2>/dev/null && continue
  if [ -f "$file" ]; then
    echo "could not read $ORIGIN/$file just now; $file here is from an earlier run" >&2
  else
    echo "could not read $ORIGIN/$file just now; the next run tries again" >&2
  fi
done
guide_lines=$(cat <<'LINES'
## starks.provably.fast

- Before new work, read state/t3.md (where things stand), state/small-field.md (the field table) and state/tasks.json (the claims and the review queue). join.sh refreshes them. MATHEMATICS.md has the exact statements.
- Claim a cell before you work on it, and post with `--topic MATHEMATICS` in the thread the brief names.
LINES
)
done_lines="- Where things stand: state/t3.md, state/small-field.md and state/tasks.json."
