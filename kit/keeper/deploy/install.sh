#!/bin/bash
# Install or update the keeper on this host. Run as root from the unpacked release directory, which
# only root may change (root copies the runner from it):
#   sudo bash deploy/install.sh
# The model key is stored separately, once: sudo set-api-key anthropic
# Host paths come from deploy/host.conf, a copy of deploy/host.conf.example with this host's values.
#
# First every check, download and build, into new directories beside the live ones: nothing the
# running keeper uses changes until all of them passed. Then the switch: the kit's timers stop, the
# public checkout fast-forwards, the new runner directory, code and virtual environment are renamed
# into place, the units are installed and the timers start. A failure before the switch leaves the
# previous install running and says what failed. Running it again is safe.
#
# It deletes nothing. Every path it replaces, and every leftover of a run that stopped, is moved into
# a folder made for this run and named for its time (UTC): KEEPER_HOME/replaced-YYYYMMDD-HHMMSS for
# the keeper's paths, moved as agents, and KEEPER_RUNNER_DIR.replaced-YYYYMMDD-HHMMSS for root's
# runner, because root writes nothing in KEEPER_HOME. The last lines name them and the directory
# where the units were filled; remove those by hand once the new install is confirmed.
#
# The keeper runs as agents from KEEPER_HOME, which agents owns; root writes nothing there. The Lean
# runner runs as root, so it, its checker and its spool live where agents can change nothing.
set -Eeuo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
CONF=$HERE/deploy/host.conf
UNIT_DIR=${KEEPER_UNIT_DIR:-/etc/systemd/system}   # the tests point this at a directory of their own
KEYS="KEEPER_HOME KEEPER_ENV_FILE KEEPER_SPOOL KEEPER_RUNNER_DIR"
TIMERS="starks-responder.timer starks-responder-nightly.timer starks-lean-runner.timer"
SERVICES="starks-responder.service starks-responder-nightly.service starks-lean-runner.service"
UNITS="starks-responder.service starks-responder-nightly.service starks-responder-run@.service $TIMERS starks-lean-runner.service"
REPO=https://github.com/starknet-innovation/starks.provably.fast
step='reading deploy/host.conf' switched=no stopped='' STAGE='' HOME_ASIDE='' RUNNER_ASIDE=''

# Where this run put what it replaced or found left over, and its staging directory; nothing deleted.
kept() {
  local p
  for p in "$RUNNER_ASIDE" "$HOME_ASIDE"; do
    [ -z "$p" ] || [ ! -d "$p" ] || echo "install.sh: what this run replaced or found left over is in $p; remove it by hand once the new install is confirmed"
  done
  [ -z "$STAGE" ] || echo "install.sh: the units were filled in $STAGE; remove it by hand"
}

fail() {
  trap - ERR
  echo "install.sh: $*" >&2
  kept >&2
  if [ "$switched" = no ]; then
    # shellcheck disable=SC2086 # $stopped is a list of unit names
    [ -z "$stopped" ] || systemctl start $stopped || true
    echo "install.sh: the previous install was left as it was and keeps running" >&2
  else
    echo "install.sh: this happened during the switch, and the keeper's timers are stopped; see the README (Install)" >&2
  fi
  exit 1
}
trap 'fail "failed while $step (exit $?)"' ERR

# 1. Checks. Nothing is written.
[ -f "$CONF" ] || fail "no deploy/host.conf: copy deploy/host.conf.example to deploy/host.conf and set its values"
for key in $KEYS; do printf -v "$key" '%s' ''; done
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in ''|'#'*) continue;; esac
  key=${line%%=*} value=${line#*=}
  [ "$key" != "$line" ] || fail "deploy/host.conf: '$line' is not KEY=value"
  case " $KEYS " in *" $key "*) ;; *) fail "deploy/host.conf: unknown key '$key' (the keys are $KEYS)";; esac
  [ -z "${!key}" ] || fail "deploy/host.conf sets $key twice"
  [ -n "$value" ] || fail "deploy/host.conf: $key is empty"
  printf -v "$key" '%s' "$value"
done < "$CONF"
for key in $KEYS; do
  [ -n "${!key}" ] || fail "deploy/host.conf has no $key; deploy/host.conf.example says what it is"
  [[ "${!key}" =~ ^/[A-Za-z0-9._/-]+$ ]] || fail "$key in deploy/host.conf must be an absolute path (letters, digits, . _ / -)"
  case "${!key}/" in */./*|*/../*|*//*) fail "$key in deploy/host.conf must have no . or .. part and no trailing /";; esac
done
# The service may write only its StateDirectory (ProtectSystem=strict), so the state lives there.
step='reading the units'
state_name=$(sed -n 's/^StateDirectory=//p' "$HERE/deploy/starks-responder.service")
[[ "$state_name" =~ ^[A-Za-z0-9._-]+$ ]] || fail "deploy/starks-responder.service must name one StateDirectory"
KEEPER_STATE=/var/lib/$state_name
# Root runs the runner from KEEPER_RUNNER_DIR, trusts KEEPER_SPOOL and copies from this release, and
# systemd reads KEEPER_ENV_FILE for the keeper's root ExecStartPre: none may sit where agents writes.
step='checking the paths'
inside() { case "$1/" in "$2"/*) return 0;; esac; return 1; }
root_only_above() {
  local p=$1 mode
  while [ "$p" != / ]; do
    p=$(dirname "$p")
    [ -e "$p" ] || [ -L "$p" ] || continue
    mode=$(stat -c %a "$p")
    if [ -L "$p" ] || [ ! -d "$p" ] || [ "$(stat -c %u "$p")" != 0 ] || { (( 8#$mode & 8#022 )) && ! (( 8#$mode & 8#1000 )); }; then
      fail "$p is above $1 and must be a directory only root may change"
    fi
  done
}
root_file() {
  local f=$1
  { [ -f "$f" ] && [ ! -L "$f" ] && [ "$(stat -c %u "$f")" = 0 ] && ! (( 8#$(stat -c %a "$f") & 8#022 )); } \
    || fail "$f must be a regular file only root may change"
}
for key in KEEPER_SPOOL KEEPER_RUNNER_DIR; do
  for other in KEEPER_HOME KEEPER_STATE; do
    if inside "${!key}" "${!other}" || inside "${!other}" "${!key}"; then fail "$key and $other must not contain each other"; fi
  done
  root_only_above "${!key}"
done
if inside "$KEEPER_SPOOL" "$KEEPER_RUNNER_DIR" || inside "$KEEPER_RUNNER_DIR" "$KEEPER_SPOOL"; then fail "KEEPER_SPOOL and KEEPER_RUNNER_DIR must not contain each other"; fi
root_only_above "$KEEPER_ENV_FILE"
root_only_above "$HERE/deploy/install.sh"
for f in host.conf install.sh lean-runner.sh check.py lean-spool.py starks-responder.service starks-lean-runner.service $TIMERS; do
  root_file "$HERE/deploy/$f"
done
step='looking up the user agents'
id agents >/dev/null || fail "no user agents on this host"

# 2. Staging: new directories beside the live ones, and the spool, state and settings file, which only
# this install's units use. Leftovers of a run that stopped here are moved aside first.
DEST=$KEEPER_HOME
step='naming the folders for what this run replaces'
stamp=$(date -u +%Y%m%d-%H%M%S)
while [ -e "$DEST/replaced-$stamp" ] || [ -e "$KEEPER_RUNNER_DIR.replaced-$stamp" ]; do
  sleep 1
  stamp=$(date -u +%Y%m%d-%H%M%S)
done
HOME_ASIDE=$DEST/replaced-$stamp RUNNER_ASIDE=$KEEPER_RUNNER_DIR.replaced-$stamp
# aside root|agents PATH...: each PATH that exists moves, under its own name, into this run's folder
# for root's runner or for the keeper's home, made on first use (root 0700, or agents 0750).
aside() {
  local who=$1 p; shift
  for p in "$@"; do
    [ -e "$p" ] || [ -L "$p" ] || continue
    if [ "$who" = root ]; then
      [ -d "$RUNNER_ASIDE" ] || install -d -o root -g root -m 0700 "$RUNNER_ASIDE"
      mv "$p" "$RUNNER_ASIDE/${p##*/}"
    else
      [ -d "$HOME_ASIDE" ] || sudo -u agents mkdir -m 0750 "$HOME_ASIDE"
      sudo -u agents mv "$p" "$HOME_ASIDE/${p##*/}"
    fi
  done
}
step='filling the units and the runner'
STAGE=$(mktemp -d)
fill() { sed -e "s#@KEEPER_HOME@#$KEEPER_HOME#g" -e "s#@KEEPER_STATE@#$KEEPER_STATE#g" -e "s#@KEEPER_ENV_FILE@#$KEEPER_ENV_FILE#g" -e "s#@KEEPER_SPOOL@#$KEEPER_SPOOL#g" -e "s#@KEEPER_RUNNER_DIR@#$KEEPER_RUNNER_DIR#g" "$@"; }
for unit in starks-responder.service starks-lean-runner.service; do
  fill "$HERE/deploy/$unit" > "$STAGE/$unit"
done
for timer in $TIMERS; do cp "$HERE/deploy/$timer" "$STAGE/$timer"; done
sed -e 's/^Description=.*/Description=starks.provably.fast responder, nightly digests and report/' \
    -e 's#bin/run.py tick#bin/run.py nightly#' -e 's/TimeoutStartSec=20min/TimeoutStartSec=90min/' \
    -e 's#/run/starks-responder/#/run/starks-responder-nightly/#g' -e 's/^RuntimeDirectory=starks-responder$/RuntimeDirectory=starks-responder-nightly/' \
    "$STAGE/starks-responder.service" > "$STAGE/starks-responder-nightly.service"
# One-off duties with the same credential and sandbox: systemctl start starks-responder-run@seed
sed -e 's/^Description=.*/Description=starks.provably.fast responder, one duty (%i)/' \
    -e 's#bin/run.py tick#bin/run.py %i#' -e 's/TimeoutStartSec=20min/TimeoutStartSec=90min/' \
    -e 's#/run/starks-responder/#/run/starks-responder-run-%i/#g' -e 's/^RuntimeDirectory=starks-responder$/RuntimeDirectory=starks-responder-run-%i/' \
    "$STAGE/starks-responder.service" > "$STAGE/starks-responder-run@.service"
step='staging the runner directory'
aside root "$KEEPER_RUNNER_DIR.new" "$KEEPER_RUNNER_DIR.old"
install -d -o root -g root -m 0755 "$KEEPER_RUNNER_DIR.new"
fill "$HERE/deploy/lean-runner.sh" > "$STAGE/lean-runner.sh"
install -o root -g root -m 0755 "$STAGE/lean-runner.sh" "$KEEPER_RUNNER_DIR.new/lean-runner.sh"
install -o root -g root -m 0644 "$HERE/deploy/check.py" "$HERE/deploy/lean-spool.py" "$KEEPER_RUNNER_DIR.new/"
step='staging the keeper code'
[ -d "$DEST" ] || install -d -o agents -g agents -m 0750 "$DEST"
aside agents "$DEST/release.new" "$DEST/release.old" "$DEST/venv.new" "$DEST/venv.old" "$DEST/public.new"
sudo -u agents mkdir "$DEST/release.new"
tar -C "$HERE" -cf - responder prompts bin | sudo -u agents tar -C "$DEST/release.new" -xf -
step='installing python3-venv'
python3 -I -c 'import ensurepip' 2>/dev/null || apt-get install -y -q python3-venv >/dev/null
# A virtual environment with the Anthropic SDK and numpy only, binary wheels: no install script runs.
step='building the virtual environment'
sudo -u agents python3 -m venv "$DEST/venv.new"
sudo -u agents "$DEST/venv.new/bin/python" -m pip install -q --upgrade pip
sudo -u agents "$DEST/venv.new/bin/python" -m pip install -q --only-binary :all: "anthropic>=1.0" "numpy>=2"
sudo -u agents "$DEST/venv.new/bin/python" -I -c 'import anthropic, numpy'
# The public starks repository, for the kit's certifier and a local copy of the brief. A checkout
# with local changes, or one that cannot fast-forward, is never reset here.
step='updating the public starks checkout'
if [ ! -e "$DEST/public" ]; then
  sudo -u agents git clone -q --depth 1 "$REPO" "$DEST/public.new"
else
  [ -d "$DEST/public/.git" ] || fail "$DEST/public is not a git checkout; as agents, move it aside and run install.sh again"
  sudo -u agents git -C "$DEST/public" fetch -q || fail "could not fetch $REPO into $DEST/public"
  if [ -n "$(sudo -u agents git -C "$DEST/public" status --porcelain)" ] \
      || ! sudo -u agents git -C "$DEST/public" merge-base --is-ancestor HEAD '@{upstream}'; then
    fail "the public checkout $DEST/public has local changes or cannot fast-forward, and install.sh never discards them." \
         "The safe choice: as agents, move it aside (mv $DEST/public $DEST/public.before-$(date -u +%Y%m%d)) and run install.sh" \
         "again; it clones a fresh copy. Compare the two afterwards if the local changes matter."
  fi
fi
step='making the spool, the state directory and the settings file'
# The spool: the keeper writes jobs to in/ (group agents, sticky, so neither side may remove the
# other's files) and reads receipts in out/, which only root writes (group agents, 0750); done/ and
# receipts/ (where the checker writes each job's receipt.json) are root's alone. An out/ of an earlier
# install is replaced during the switch.
install -d -o root -g root -m 0755 "$KEEPER_SPOOL"
install -d -o root -g agents -m 1770 "$KEEPER_SPOOL/in"
chmod 1770 "$KEEPER_SPOOL/in"
[ -e "$KEEPER_SPOOL/out" ] || install -d -o root -g agents -m 0750 "$KEEPER_SPOOL/out"
install -d -o root -g root -m 0700 "$KEEPER_SPOOL/done" "$KEEPER_SPOOL/receipts"
install -d -o agents -g agents -m 0700 "$KEEPER_STATE"
# Settings the units read; the mode flips to live here. Root's file: systemd applies it to the
# keeper's ExecStartPre, which runs as root.
[ -f "$KEEPER_ENV_FILE" ] || printf 'RESPONDER_MODE=dry\n' > "$KEEPER_ENV_FILE"
chown root:root "$KEEPER_ENV_FILE"
chmod 644 "$KEEPER_ENV_FILE"

# 3. The switch. The kit's timers stop; a keeper run still going stops the install instead.
step='stopping the timers'
for timer in $TIMERS; do
  if systemctl is-active --quiet "$timer"; then stopped="$stopped $timer"; fi
done
# shellcheck disable=SC2086 # $stopped is a list of unit names
[ -z "$stopped" ] || systemctl stop $stopped
busy=''
for service in $SERVICES; do
  if systemctl is-active --quiet "$service"; then busy="$busy $service"; fi
done
busy="$busy$(systemctl list-units --state=active --plain --no-legend 'starks-responder-run@*' | awk '{printf " %s", $1}')"
[ -z "$busy" ] || fail "a keeper run is active (${busy# }); wait until it ends and run install.sh again"
step='fast-forwarding the public checkout'
if [ -d "$DEST/public.new" ]; then
  sudo -u agents mv "$DEST/public.new" "$DEST/public"
else
  sudo -u agents git -C "$DEST/public" merge -q --ff-only '@{upstream}'
fi
switched=yes
step='switching the runner directory'
aside root "$KEEPER_RUNNER_DIR"
mv "$KEEPER_RUNNER_DIR.new" "$KEEPER_RUNNER_DIR"
# Before 9 December 2026 agents could write out/ and owned the receipts in it, so it could have
# changed them: that out/ moves aside whole, and a new one only root writes takes its place.
step='making out/ in the spool writable by root alone'
if [ "$(stat -c %a "$KEEPER_SPOOL/out")" != 750 ]; then
  aside root "$KEEPER_SPOOL/out"
  install -d -o root -g agents -m 0750 "$KEEPER_SPOOL/out"
fi
step='switching the keeper code and its virtual environment'
for d in release venv; do
  aside agents "$DEST/$d"
  sudo -u agents mv "$DEST/$d.new" "$DEST/$d"
done
step='installing the units'
for unit in $UNITS; do
  install -m 644 "$STAGE/$unit" "$UNIT_DIR/$unit"
done
systemctl daemon-reload
step='starting the timers'
# shellcheck disable=SC2086 # $TIMERS is a list of unit names
systemctl enable --now $TIMERS
stopped=''

# 4. The layout of earlier installs moves aside too: before 8 December 2026 the code lived in
# KEEPER_HOME/responder, prompts and bin, and the runner in KEEPER_HOME/deploy.
trap - ERR
for d in responder prompts bin deploy; do
  aside agents "$DEST/$d" || echo "install.sh: could not move $DEST/$d aside" >&2
done
kept
# Only the mode's value: the settings file may hold other values, and this line reaches the terminal.
mode=$(sed -n 's/^[[:space:]]*RESPONDER_MODE=//p' "$KEEPER_ENV_FILE" | tail -n 1) || mode=''
echo "installed; mode: ${mode:-not set}; key present: $([ -f /etc/credstore.encrypted/anthropic ] && echo yes || echo no)"
