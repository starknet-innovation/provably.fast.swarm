"""The command line: which duties each command runs, and the settings it refuses to start without."""
import contextlib
import io
import json
import os
import subprocess
import sys
from unittest import mock

from . import KIT
from .fakes import KeeperCase
from responder import cli, config


class RecordingDuties:
    """Stands in for Duties and records the order of the calls; `digest` fails on purpose."""
    calls = []

    def __init__(self):
        RecordingDuties.calls = []

    def __getattr__(self, name):
        def duty(*args, **kwargs):
            RecordingDuties.calls.append(name)
            if name == "digest":
                raise RuntimeError("model unavailable")
            return f"{name} done"
        duty.__name__ = name
        return duty


class CliTests(KeeperCase):
    def run_cli(self, *argv):
        out = io.StringIO()
        with mock.patch.object(cli, "Duties", RecordingDuties), contextlib.redirect_stdout(out):
            cli.main(list(argv))
        return RecordingDuties.calls, out.getvalue()

    def test_tick_answers_then_releases_then_hands_off_lean(self):
        self.assertEqual(self.run_cli("tick")[0], ["tick", "release", "lean"])

    def test_nightly_runs_every_duty_even_when_one_fails(self):
        calls, out = self.run_cli("nightly")
        self.assertEqual(calls, ["digest", "summaries", "tasks", "reproduce", "report"])
        self.assertEqual(out, "report done\n")

    def test_an_unknown_duty_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stop:
            cli.main(["post-everything"])
        self.assertEqual(stop.exception.code, 2)

    def test_status_prints_the_state_directory_and_counts(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.main(["status"])
        status = json.loads(out.getvalue())
        self.assertEqual(status["state_dir"], str(config.STATE_DIR))
        self.assertEqual((status["mode"], status["credential"], status["handled"]), ("dry", True, 0))


class RequiredSettingsTests(KeeperCase):
    def start(self, **env):
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import responder.config as c; "
                "print(repr(c.TELEGRAM), c.STATE_DIR, c.KIT_DIR, c.LEAN_SPOOL)")
        return subprocess.run([sys.executable, "-I", "-S", "-c", code, str(KIT)], capture_output=True, text=True,
                              env={"PATH": os.environ.get("PATH", ""), **env})

    def test_the_state_and_kit_paths_have_no_default(self):
        for missing in ("RESPONDER_STATE", "STARKS_KIT"):
            env = {"RESPONDER_STATE": "/tmp/keeper-state", "STARKS_KIT": "/tmp/keeper-kit"}
            del env[missing]
            done = self.start(**env)
            self.assertEqual(done.returncode, 1, missing)
            self.assertIn(f"{missing} is not set", done.stderr)

    def test_the_telegram_link_is_empty_unless_set(self):
        base = {"RESPONDER_STATE": "/tmp/keeper-state", "STARKS_KIT": "/tmp/keeper-kit"}
        self.assertEqual(self.start(**base).stdout, "'' /tmp/keeper-state /tmp/keeper-kit /tmp/keeper-state/lean\n")
        done = self.start(**base, RESPONDER_TELEGRAM_URL="https://t.me/+example")
        self.assertTrue(done.stdout.startswith("'https://t.me/+example' "))

    def test_the_lean_spool_comes_from_the_unit(self):
        done = self.start(RESPONDER_STATE="/tmp/keeper-state", STARKS_KIT="/tmp/keeper-kit", RESPONDER_LEAN_SPOOL="/tmp/keeper-spool")
        self.assertTrue(done.stdout.endswith(" /tmp/keeper-spool\n"), done.stdout)
