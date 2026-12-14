import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from qkit import __main__ as cli


class LeadTest(unittest.TestCase):
    def test_submit_needs_a_lead(self):
        with self.assertRaises(SystemExit) as stop:
            cli.main(["submit", "modmul-bn254", "/dev/null", "--title", "t"])
        self.assertIn("names the lead it tests", str(stop.exception))

    def test_lead_proposes_through_pvfast_on_the_arena_graph(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "args.json"
            fake = Path(tmp) / "pvfast"
            fake.write_text("#!/usr/bin/env python3\nimport json, sys\n"
                            f"open({str(log)!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
                            "print(json.dumps({'proposal_id': 'pp_test', 'state': 'PROPOSED'}))\n")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            with mock.patch.dict(os.environ, {"PATH": f"{tmp}:{os.environ['PATH']}"}), \
                    mock.patch.object(cli.remote, "request", return_value={"snapshot_id": "snap"}) as read:
                self.assertEqual(cli.main(["lead", "Windowed adds", "--summary", "s", "--hypothesis", "h", "--mechanism", "m",
                                           "--effect", "e", "--test-plan", "t", "--parent", "rgr1_" + "a" * 64]), 0)
            self.assertIn(f"campaign_digest={cli.GRAPH}", read.call_args.args[2])
            args = json.loads(log.read_text())
            self.assertEqual(args[:2], ["remote", "propose"])
            self.assertEqual(args[args.index("--campaign-digest") + 1], cli.GRAPH)
            self.assertEqual(args[args.index("--snapshot") + 1], "snap")
            self.assertEqual(json.loads(args[args.index("--payload") + 1]),
                             {"hypothesis": "h", "mechanism": "m", "expected_effect": "e", "test_plan": "t", "publication_reason": None})
            # A lead that builds on a record is not declared original.
            self.assertIn("--parent", args)
            self.assertNotIn("--original", args)


if __name__ == "__main__":
    unittest.main()
