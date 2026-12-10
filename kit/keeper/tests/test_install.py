"""deploy/install.sh on a temporary host: every host path in a test directory, and fakes on PATH for
the tools that need root or the network (sudo, id, install, chown, stat, systemctl, git, python3,
apt-get). The fakes act only inside the test directory and log every call; the fakes for rm and rmdir
also refuse, so a deletion fails. The test's user stands in for root and for agents, so ownership
itself is not tested."""
import os
import re
import shutil
import time
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from . import KIT, ROOT

FAKES = {
    "sudo": '[ "$1" = -u ] && shift 2\nexec "$@"\n',
    "id": '[ -z "${FAKE_NO_AGENTS:-}" ]\n',
    "chown": "",
    # stat -c %u/%a with the system's stat (GNU or BSD), the test's user shown as root.
    "stat": r"""if [[ $OSTYPE == darwin* ]]; then uid=(-f %u) mode=(-f %p); else uid=(-c %u) mode=(-c %f); fi
if [ "$2" = %u ]; then u=$(/usr/bin/stat "${uid[@]}" "$3"); [ "$u" = "$UID" ] && echo 0 || echo "$u"; exit; fi
m=$(/usr/bin/stat "${mode[@]}" "$3")
[[ $OSTYPE == darwin* ]] && m=$((8#$m)) || m=$((16#$m))
printf '%o\n' $((m & 8#7777))
""",
    "apt-get": "",
    "rm": "exit 1\n",
    "rmdir": "exit 1\n",
    "systemctl": r"""case "$1" in
  is-active) [ "$2" = --quiet ] && shift; case " ${FAKE_ACTIVE:-} " in *" $2 "*) exit 0;; esac; exit 3;;
  list-units) for u in ${FAKE_ACTIVE:-}; do case "$u" in starks-responder-run@*) echo "$u loaded active running duty";; esac; done;;
esac
""",
    "venv-python": '[ "$2" != pip ] || [ -z "${FAKE_PIP_FAIL:-}" ]\n',
    "git": r"""if [ "$1" = clone ]; then mkdir -p "${@: -1}/.git" "${@: -1}/kit"; echo fresh > "${@: -1}/kit/marker"; exit 0; fi
[ "$1" = -C ] && shift 2
case "$1" in
  fetch) [ "${FAKE_GIT:-}" != fetchfail ] || { echo "fatal: unable to access" >&2; exit 128; };;
  status) [ "${FAKE_GIT:-}" != dirty ] || echo " M lean/MCAChallenge.lean";;
  merge-base) [ "${FAKE_GIT:-}" != behind ];;
esac
""",
    "python3": f"""case "$*" in
  "-I -c import ensurepip") exit 0;;
  "-m venv "*) mkdir -p "$3/bin"; cp "$FAKE_BIN/venv-python" "$3/bin/python"; exit 0;;
esac
exec {sys.executable} "$@"
""",
}
# install in Python: install -d/-m and file copies inside FAKE_ROOT only.
PY_FAKES = {
    "install": r"""import os, shutil, sys
args, i, directory, mode, rest = sys.argv[1:], 0, False, None, []
while i < len(args):
    if args[i] == "-d": directory = True
    elif args[i] in ("-o", "-g"): i += 1
    elif args[i] == "-m": mode = int(args[i + 1], 8); i += 1
    else: rest.append(args[i])
    i += 1
inside = lambda p: os.path.abspath(p).startswith(os.environ["FAKE_ROOT"] + "/")
if directory:
    for p in filter(inside, rest):
        os.makedirs(p, exist_ok=True)
        if mode is not None: os.chmod(p, mode)
else:
    *sources, dest = rest
    for s in sources:
        t = os.path.join(dest, os.path.basename(s)) if os.path.isdir(dest) else dest
        if inside(t):
            shutil.copyfile(s, t)
            if mode is not None: os.chmod(t, mode)
""",
}
LOG_CALL = 'printf "%s %s\\n" "${0##*/}" "$*" >> "$FAKE_LOG"\n'


class InstallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """The fakes, made once: a fresh executable is slow to start the first time on some systems."""
        cls.bin = Path(tempfile.mkdtemp(dir=ROOT)).resolve() / "bin"
        cls.bin.mkdir()
        for name, body in FAKES.items():
            (cls.bin / name).write_text("#!/bin/bash\n" + (LOG_CALL if name != "stat" else "") + body)
        for name, body in PY_FAKES.items():
            (cls.bin / name).write_text(f"#!{sys.executable} -IS\n" + body)
        for path in cls.bin.iterdir():
            path.chmod(0o755)

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=ROOT)).resolve()
        self.release = self.dir / "release"
        for name in ("responder", "prompts", "bin", "deploy"):
            shutil.copytree(KIT / name, self.release / name, ignore=shutil.ignore_patterns("__pycache__"))
        self.home, self.runner, self.spool = self.dir / "keeper", self.dir / "runner", self.dir / "spool"
        self.units, self.env_file = self.dir / "units", self.dir / "etc" / "keeper-settings"
        self.units.mkdir()
        self.env_file.parent.mkdir()
        self.write_conf(KEEPER_HOME=self.home, KEEPER_ENV_FILE=self.env_file, KEEPER_SPOOL=self.spool,
                        KEEPER_RUNNER_DIR=self.runner)
        self.log = self.dir / "calls.log"
        self.log.touch()

    def write_conf(self, **values):
        lines = ["# a test host"] + [f"{key}={value}" for key, value in values.items()]
        (self.release / "deploy" / "host.conf").write_text("\n".join(lines) + "\n")

    def install(self, **env):
        base = {"PATH": f"{self.bin}:/usr/bin:/bin:/opt/homebrew/bin", "FAKE_ROOT": str(self.dir), "FAKE_BIN": str(self.bin),
                "FAKE_LOG": str(self.log), "KEEPER_UNIT_DIR": str(self.units), "HOME": str(self.dir),
                "TMPDIR": str(self.dir)}
        return subprocess.run(["/bin/bash", str(self.release / "deploy" / "install.sh")], capture_output=True,
                              text=True, timeout=60, env={**base, **env})

    def calls(self, tool):
        return [line.split(" ", 1)[1] for line in self.log.read_text().splitlines() if line.startswith(tool + " ")]

    def tree(self, top: Path) -> dict:
        return {str(p.relative_to(top)): p.read_bytes() for p in sorted(top.rglob("*")) if p.is_file()}

    def aside(self) -> list[Path]:
        """The folders install runs made for what they replaced: the keeper's, then the runner's."""
        return [*sorted(self.home.glob("replaced-*")), *sorted(self.dir.glob("runner.replaced-*"))]

    def assert_nothing_deleted(self, done):
        self.assertEqual(self.calls("rm") + self.calls("rmdir"), [])
        lines = done.stdout.splitlines()
        for folder in self.aside():
            self.assertIn(f"install.sh: what this run replaced or found left over is in {folder}; remove it by hand "
                          "once the new install is confirmed", lines)
        self.assertTrue([line for line in lines if line.startswith("install.sh: the units were filled in ")], lines)

    def live(self):
        """What the running keeper uses: the code, the runner, the units, the public checkout."""
        files = {}
        for top in (self.home / "release", self.home / "venv", self.home / "public", self.runner, self.units):
            for path in sorted(top.rglob("*")) if top.exists() else ():
                if path.is_file():
                    files[str(path.relative_to(self.dir))] = path.read_bytes()
        return files

    def test_a_first_install_puts_everything_in_place(self):
        done = self.install()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue((self.home / "release" / "bin" / "run.py").is_file())
        self.assertTrue((self.home / "venv" / "bin" / "python").is_file())
        self.assertEqual((self.home / "public" / "kit" / "marker").read_text(), "fresh\n")
        self.assertEqual(sorted(p.name for p in self.runner.iterdir()), ["check.py", "lean-runner.sh", "lean-spool.py"])
        self.assertIn(f'SPOOL=${{LEAN_SPOOL:-{self.spool}}}', (self.runner / "lean-runner.sh").read_text())
        for name in ("in", "out", "done", "receipts"):
            self.assertTrue((self.spool / name).is_dir())
        self.assertEqual(oct((self.spool / "in").stat().st_mode & 0o7777), "0o1770")
        self.assertEqual(oct((self.spool / "out").stat().st_mode & 0o7777), "0o750")   # only the runner writes receipts
        self.assertEqual(self.env_file.read_text(), "RESPONDER_MODE=dry\n")
        service = (self.units / "starks-responder.service").read_text()
        self.assertIn(f"{self.home}/release/bin/run.py tick", service)
        self.assertIn(f"\nReadWritePaths={self.spool}/in\n", service)
        self.assertNotIn("@KEEPER", service)
        self.assertEqual(sorted(p.name for p in self.units.iterdir()),
                         sorted(["starks-responder.service", "starks-responder-nightly.service", "starks-responder-run@.service",
                                 "starks-responder.timer", "starks-responder-nightly.timer", "starks-lean-runner.service",
                                 "starks-lean-runner.timer"]))
        self.assertIn("enable --now starks-responder.timer starks-responder-nightly.timer starks-lean-runner.timer",
                      self.calls("systemctl"))
        self.assertEqual(sorted(p.name for p in self.home.iterdir()), ["public", "release", "venv"])
        self.assertFalse(Path(str(self.runner) + ".new").exists() or Path(str(self.runner) + ".old").exists())
        self.assertEqual(self.aside(), [])  # nothing was replaced, so no folder was made
        self.assert_nothing_deleted(done)
        self.assertRegex(done.stdout.splitlines()[-1], r"^installed; mode: dry; key present: (yes|no)$")

    def test_the_script_has_no_command_that_deletes(self):
        script = (KIT / "deploy" / "install.sh").read_text()
        self.assertIsNone(re.search(r"(^|[\s;&|(`])(rm|rmdir|unlink|shred)\s|-delete\b", script, re.M))

    def test_the_last_line_shows_the_mode_and_no_other_setting(self):
        self.env_file.write_text("OTHER_SETTING=not-for-the-terminal\nRESPONDER_MODE=live\n")
        done = self.install()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertRegex(done.stdout.splitlines()[-1], r"^installed; mode: live; key present: (yes|no)$")
        self.assertNotIn("not-for-the-terminal", done.stdout + done.stderr)
        self.assertEqual(self.env_file.read_text(), "OTHER_SETTING=not-for-the-terminal\nRESPONDER_MODE=live\n")

    def test_a_second_run_changes_nothing_but_restarts_the_timers(self):
        self.assertEqual(self.install().returncode, 0)
        before = self.live()
        replaced = {"release": self.tree(self.home / "release"), "venv": self.tree(self.home / "venv"),
                    "runner": self.tree(self.runner)}
        self.log.write_text("")
        timers = "starks-responder.timer starks-responder-nightly.timer starks-lean-runner.timer"
        done = self.install(FAKE_ACTIVE=timers)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.live(), before)
        self.assertIn(f"stop {timers}", self.calls("systemctl"))
        self.assertIn("-C " + str(self.home / "public") + " merge -q --ff-only @{upstream}", self.calls("git"))
        # The replaced code, environment and runner, whole, in one folder each named for the run.
        home_aside, runner_aside = self.aside()
        self.assertRegex(home_aside.name, r"^replaced-\d{8}-\d{6}$")
        self.assertEqual(runner_aside.name, "runner." + home_aside.name)
        self.assertEqual(sorted(p.name for p in self.home.iterdir()), ["public", "release", home_aside.name, "venv"])
        self.assertEqual(sorted(p.name for p in home_aside.iterdir()), ["release", "venv"])
        self.assertEqual(self.tree(home_aside / "release"), replaced["release"])
        self.assertEqual(self.tree(home_aside / "venv"), replaced["venv"])
        self.assertEqual(sorted(p.name for p in runner_aside.iterdir()), ["runner"])
        self.assertEqual(self.tree(runner_aside / "runner"), replaced["runner"])
        self.assert_nothing_deleted(done)
        self.assertRegex(done.stdout.splitlines()[-1], r"^installed; mode: dry; key present: (yes|no)$")

    def test_an_out_directory_the_keeper_could_write_moves_aside_whole(self):
        self.assertEqual(self.install().returncode, 0)
        out = self.spool / "out"
        out.chmod(0o1770)   # the earlier layout: agents wrote out/ and owned the receipts in it
        (out / "bp1_x.json").write_text("a receipt agents could have changed\n")
        done = self.install()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(oct(out.stat().st_mode & 0o7777), "0o750")
        self.assertEqual(list(out.iterdir()), [])
        _home_aside, runner_aside = self.aside()
        self.assertEqual(sorted(p.name for p in runner_aside.iterdir()), ["out", "runner"])
        self.assertEqual(self.tree(runner_aside / "out"), {"bp1_x.json": b"a receipt agents could have changed\n"})
        self.assert_nothing_deleted(done)

    def test_a_run_never_uses_the_folder_of_an_earlier_run(self):
        self.assertEqual(self.install().returncode, 0)
        now = time.time()
        taken = [self.home / time.strftime("replaced-%Y%m%d-%H%M%S", time.gmtime(now + s)) for s in range(3)]
        for folder in taken:
            folder.mkdir()
            (folder / "earlier").write_text("an earlier run's\n")
        done = self.install()
        self.assertEqual(done.returncode, 0, done.stderr)
        for folder in taken:
            self.assertEqual(self.tree(folder), {"earlier": b"an earlier run's\n"})
        new = [f for f in self.home.glob("replaced-*") if f not in taken]
        self.assertEqual(len(new), 1)
        self.assertEqual(sorted(p.name for p in new[0].iterdir()), ["release", "venv"])

    def test_an_upgrade_from_the_old_layout_moves_it_aside_after_the_switch(self):
        for name in ("responder", "prompts", "bin", "deploy"):
            (self.home / name).mkdir(parents=True)
            (self.home / name / "old").write_text(f"old {name}")
        done = self.install()
        self.assertEqual(done.returncode, 0, done.stderr)
        [home_aside] = self.aside()
        self.assertEqual(sorted(p.name for p in self.home.iterdir()), ["public", "release", home_aside.name, "venv"])
        self.assertEqual(self.tree(home_aside), {f"{n}/old": f"old {n}".encode() for n in ("bin", "deploy", "prompts", "responder")})
        self.assert_nothing_deleted(done)

    def assert_nothing_live_changed(self, before, done, says):
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(says, done.stderr)
        self.assertIn("the previous install was left as it was and keeps running", done.stderr)
        self.assertEqual(self.live(), before)
        systemctl = self.calls("systemctl")
        self.assertFalse([c for c in systemctl if c.startswith(("enable", "daemon-reload"))], systemctl)

    def test_a_public_checkout_that_cannot_fast_forward_stops_the_install_and_is_kept(self):
        self.assertEqual(self.install().returncode, 0)
        (self.home / "public" / "kit" / "marker").write_text("local edit\n")
        (self.release / "bin" / "run.py").write_text("# a newer release\n")
        before = self.live()
        for fake in ("dirty", "behind", "fetchfail"):
            with self.subTest(fake=fake):
                self.log.write_text("")
                done = self.install(FAKE_GIT=fake, FAKE_ACTIVE="starks-responder.timer")
                says = "could not fetch" if fake == "fetchfail" else "move it aside"
                self.assert_nothing_live_changed(before, done, says)
                self.assertFalse([c for c in self.calls("git") if " merge " in f" {c} " or "reset" in c or "checkout" in c])
                self.assertFalse([c for c in self.calls("systemctl") if c.startswith("stop")])

    def test_a_failed_build_leaves_the_previous_install(self):
        self.assertEqual(self.install().returncode, 0)
        (self.release / "bin" / "run.py").write_text("# a newer release\n")
        before = self.live()
        self.log.write_text("")
        done = self.install(FAKE_PIP_FAIL="1")
        self.assert_nothing_live_changed(before, done, "building the virtual environment")
        self.assertIn("install.sh: the units were filled in ", done.stderr)
        # What that run staged is left over; the next run moves it aside, whole, before it stages again.
        left = {n: self.tree(p) for n, p in (("release.new", self.home / "release.new"), ("venv.new", self.home / "venv.new"),
                                              ("runner.new", Path(str(self.runner) + ".new")))}
        self.assertEqual(left["release.new"]["bin/run.py"], b"# a newer release\n")
        self.log.write_text("")
        done = self.install()
        self.assertEqual(done.returncode, 0, done.stderr)
        home_aside, runner_aside = self.aside()
        self.assertEqual(sorted(p.name for p in home_aside.iterdir()), ["release", "release.new", "venv", "venv.new"])
        self.assertEqual(sorted(p.name for p in runner_aside.iterdir()), ["runner", "runner.new"])
        for name in ("release.new", "venv.new"):
            self.assertEqual(self.tree(home_aside / name), left[name])
        self.assertEqual(self.tree(runner_aside / "runner.new"), left["runner.new"])
        self.assert_nothing_deleted(done)

    def test_a_run_in_progress_stops_the_install_and_the_timers_start_again(self):
        self.assertEqual(self.install().returncode, 0)
        (self.release / "bin" / "run.py").write_text("# a newer release\n")
        before = self.live()
        for busy in ("starks-lean-runner.service", "starks-responder-run@tasks.service"):
            with self.subTest(busy=busy):
                self.log.write_text("")
                done = self.install(FAKE_ACTIVE=f"starks-responder.timer {busy}")
                self.assert_nothing_live_changed(before, done, f"a keeper run is active ({busy}")
                self.assertEqual([c for c in self.calls("systemctl") if c.startswith(("stop", "start"))],
                                 ["stop starks-responder.timer", "start starks-responder.timer"])

    def test_a_bad_host_conf_stops_the_install_before_it_writes_anything(self):
        good = {"KEEPER_HOME": self.home, "KEEPER_ENV_FILE": self.env_file, "KEEPER_SPOOL": self.spool,
                "KEEPER_RUNNER_DIR": self.runner}
        cases = [({k: v for k, v in good.items() if k != "KEEPER_SPOOL"}, "has no KEEPER_SPOOL"),
                 ({k: v for k, v in good.items() if k != "KEEPER_RUNNER_DIR"}, "has no KEEPER_RUNNER_DIR"),
                 ({**good, "KEEPER_STATE": self.dir / "state"}, "unknown key 'KEEPER_STATE'"),
                 ({**good, "KEEPER_SPOOL": "spool"}, "KEEPER_SPOOL in deploy/host.conf must be an absolute path"),
                 ({**good, "KEEPER_SPOOL": self.home / "spool"}, "KEEPER_SPOOL and KEEPER_HOME must not contain each other")]
        for conf, says in cases:
            with self.subTest(says=says):
                self.write_conf(**conf)
                self.log.write_text("")
                done = self.install()
                self.assertNotEqual(done.returncode, 0)
                self.assertIn(says, done.stderr)
                self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["calls.log", "etc", "release", "units"])
                self.assertEqual(self.log.read_text(), "")
        (self.release / "deploy" / "host.conf").unlink()
        self.assertIn("no deploy/host.conf", self.install().stderr)

    def test_a_release_others_may_change_is_refused(self):
        for path, mode in ((self.release, 0o777), (self.release / "deploy", 0o775), (self.release / "deploy" / "check.py", 0o664)):
            with self.subTest(path=path.name):
                before = path.stat().st_mode & 0o7777
                path.chmod(mode)
                done = self.install()
                path.chmod(before)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("only root may change", done.stderr)
                self.assertFalse(self.home.exists())


if __name__ == "__main__":
    unittest.main()
