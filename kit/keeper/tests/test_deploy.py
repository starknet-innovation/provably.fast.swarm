"""The deploy files: every host placeholder is one install.sh fills, and the Lean target lists agree."""
import re
import unittest

from . import KIT
from responder import config

DEPLOY = KIT / "deploy"
FILLED = {"KEEPER_HOME", "KEEPER_STATE", "KEEPER_ENV_FILE", "KEEPER_SPOOL", "KEEPER_RUNNER_DIR"}


class DeployTests(unittest.TestCase):
    def test_install_fills_every_placeholder_the_units_and_runner_use(self):
        used = set()
        for path in DEPLOY.iterdir():
            if path.is_file() and path.name not in ("install.sh", "host.conf.example"):
                used |= set(re.findall(r"@([A-Z_]+)@", path.read_text()))
        self.assertEqual(used, FILLED)
        install = (DEPLOY / "install.sh").read_text()
        fill = next(line for line in install.splitlines() if line.startswith("fill()"))
        self.assertEqual(set(re.findall(r"s#@([A-Z_]+)@#", fill)), FILLED)

    def test_the_example_host_file_sets_each_key_install_reads(self):
        lines = (DEPLOY / "host.conf.example").read_text().splitlines()
        keys = [line.split("=", 1)[0] for line in lines if line and not line.startswith("#")]
        install = (DEPLOY / "install.sh").read_text()
        wanted = re.search(r'^KEYS="([A-Z_ ]+)"$', install, re.M).group(1).split()
        self.assertEqual(sorted(keys), sorted(wanted))
        # The state directory is the unit's StateDirectory, which install.sh derives.
        self.assertEqual(set(wanted) | {"KEEPER_STATE"}, FILLED)

    def test_the_runner_accepts_the_targets_the_keeper_queues(self):
        runner = (DEPLOY / "lean-runner.sh").read_text()
        accepted = re.search(r'case "\$target" in ([A-Za-z0-9|]+)\)', runner).group(1).split("|")
        self.assertEqual(accepted, [*config.LEAN_TARGETS, "LEMMA"])
