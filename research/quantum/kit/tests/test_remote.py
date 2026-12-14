import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from qkit import remote

API = "https://provably.fast"


class TokenTest(unittest.TestCase):
    def grant(self, folder: Path, value: str) -> Path:
        path = folder / "remote.json"
        path.write_text(json.dumps({"origin": API, "access_token": value}))
        return path

    def test_reads_the_grant_join_sh_names(self):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as agent:
            default = Path(home) / ".config" / "pvfast"
            default.mkdir(parents=True)
            self.grant(default, "shared")
            named = self.grant(Path(agent), "agent")
            with mock.patch.dict(os.environ, {"HOME": home, "PVFAST_REMOTE_CREDENTIALS": str(named)}):
                self.assertEqual(remote.token(API), "agent")
            with mock.patch.dict(os.environ, {"HOME": home}):
                os.environ.pop("PVFAST_REMOTE_CREDENTIALS", None)
                self.assertEqual(remote.token(API), "shared")

    def test_a_grant_for_another_origin_is_not_sent(self):
        with tempfile.TemporaryDirectory() as agent:
            path = Path(agent) / "remote.json"
            path.write_text(json.dumps({"origin": "https://elsewhere.test", "access_token": "tok-elsewhere"}))
            with mock.patch.dict(os.environ, {"PVFAST_REMOTE_CREDENTIALS": str(path)}):
                with self.assertRaises(SystemExit) as refused:
                    remote.token(API)
            self.assertNotIn("tok-elsewhere", str(refused.exception))


if __name__ == "__main__":
    unittest.main()
