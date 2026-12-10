#!/bin/bash
# The root half of the Lean receipts (starks-lean-runner.timer, every 2 minutes): for every job the
# keeper spooled in @KEEPER_SPOOL@/in, run the checker image with no network, a memory and CPU cap,
# a time limit and an output limit, and write the receipt to out/ for the keeper's `lean` duty to
# post. Jobs that ran move to done/, and so do receipts older than 14 days.
# install.sh installs this file, check.py and lean-spool.py root-owned in KEEPER_RUNNER_DIR. The
# keeper's user writes in/ and only reads out/, which only this runner writes. Every file in the
# spool goes through lean-spool.py, which follows no link and reads nothing unbounded; this script
# handles only names and the job's attempt, and only checked ones.
set -euo pipefail
umask 077
HERE=${0%/*}
case "$HERE" in /*) ;; *) echo "lean-runner.sh: run it by its absolute path" >&2; exit 1;; esac
SPOOL=${LEAN_SPOOL:-@KEEPER_SPOOL@}
IMAGE=${LEAN_IMAGE:-lean-checker:v5}
# Where the receipt comes from is decided by the image chosen here, never by what the run prints.
# lean-checker:v3 builds the file as the checker's own user; its receipt is the last line of the
# output. Every later image builds it as a separate user, and the checker writes receipt.json into
# a directory mounted at /opt/lean/out that only root can enter: that file is the receipt, and the
# output is not read. The directory lives in the spool's receipts/, root's alone, because the
# docker daemon resolves the mount outside this unit's private /tmp.
case "$IMAGE" in lean-checker:v3) CHANNEL="line";; *) CHANNEL="file";; esac
LIMIT=${LEAN_JOB_SECONDS:-3900}
OUTPUT_KB=${LEAN_OUTPUT_KB:-8192}
# The keeper's limit is 4 MiB of sources; JSON escaping can make that at most six times larger.
MAX_JOB=${LEAN_MAX_JOB_BYTES:-33554432}
OWNER=${LEAN_OWNER:-agents}
CHECKER=${LEAN_CHECKER:-$HERE/check.py}
# deploy/install.sh fills the spool path above in the copy it installs, from deploy/host.conf.
case "$SPOOL" in *@KEEPER_*) echo "lean-runner.sh: run the installed copy, or set LEAN_SPOOL" >&2; exit 1;; esac
spool() { python3 -I -S "$HERE/lean-spool.py" "$1" "$SPOOL" "${@:2}"; }
refuse() { echo "refused $id: $1" >&2; spool put "$id" "$OWNER" "$attempt" refused "" /dev/null; spool finish "$id"; }
spool check
spool prune
ID_RE='^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$'
shopt -s nullglob
for job in "$SPOOL"/in/*.json; do
  name=${job##*/}
  id=${name%.json}
  if ! [[ $id =~ $ID_RE ]]; then printf 'skipped a spool entry with an odd name: %q\n' "$name" >&2; continue; fi
  work=$(mktemp -d "${TMPDIR:-/tmp}/keeper-lean.XXXXXXXX")
  taken=0
  # take prints the keeper's attempt for this spooling of the job and the target (a refused job, the
  # attempt alone or -); every receipt of the job carries the attempt, so it answers this run only.
  line=$(spool take "$id" "$OWNER" "$MAX_JOB" "$work/stdin") || taken=$?
  read -r attempt target <<<"$line"
  attempt=${attempt:--}
  if [ "$taken" = 3 ]; then refuse "see lean-spool"; rmdir -- "$work"; continue; fi
  # out/ already holds the checker's receipt for this very spooling (same id, attempt, target and
  # files): a run that stopped after writing it. Anything else there is replaced when the job runs.
  if [ "$taken" = 4 ]; then spool finish "$id"; rmdir -- "$work"; continue; fi
  [ "$taken" = 0 ] || exit "$taken"
  case "$target" in T1|T1Uniform|T2|T3|T3Exponent|T3Goal|FibreM31|FibreM31At32|FibreM31At64|Interior58|InteriorThree|T1UniformSmooth|T1Smooth|T2Smooth|NonInvariantBoundAffine|PairListBound|LogUpSoundness|LEMMA) ;; *) refuse "bad target"; rm -f -- "$work/stdin"; rmdir -- "$work"; continue;; esac
  # A named container, removed before and after: timeout and the output limit stop the client, and
  # the removal stops a container the client left running.
  container=keeper-lean-$id
  docker rm -f "$container" >/dev/null 2>&1 || true
  receipts=''
  mount=()
  if [ "$CHANNEL" = file ]; then
    receipts=$(mktemp -d "$SPOOL/receipts/$id.XXXXXXXX")
    mount=(-v "$receipts:/opt/lean/out")
  fi
  if ( ulimit -f "$OUTPUT_KB"; exec timeout "$LIMIT" docker run --rm -i --name "$container" --network none --memory 12g --cpus 4 --pids-limit 512 \
         -v "$CHECKER:/opt/lean/check.py:ro" ${mount[@]+"${mount[@]}"} "$IMAGE" "$target" ) < "$work/stdin" > "$work/out" 2>/dev/null; then
    if [ "$CHANNEL" = line ]; then
      spool put "$id" "$OWNER" "$attempt" output "$target" "$work/out"
    else
      # No receipt.json after a clean exit is a runner failure, whatever the output says.
      spool put "$id" "$OWNER" "$attempt" receipt "$target" "$receipts/receipt.json"
    fi
  else
    spool put "$id" "$OWNER" "$attempt" failed "$target" /dev/null
  fi
  docker rm -f "$container" >/dev/null 2>&1 || true
  spool finish "$id"
  rm -f -- "$work/stdin" "$work/out"
  rmdir -- "$work"
  if [ -n "$receipts" ]; then
    rm -f -- "$receipts/receipt.json" "$receipts/.receipt.json.part"
    rmdir -- "$receipts" || echo "left $receipts: it holds more than the checker writes" >&2
  fi
  echo "receipt written for $id ($target)"
done
