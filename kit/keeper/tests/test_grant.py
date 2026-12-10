"""The keeper's grant file is shared by the tick and the nightly run: one renewal at a time."""
import fcntl
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from responder import platform


class GrantTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.live = "token-0"   # the one token the platform still accepts
        self.calls = []
        (self.dir / "grant.json").write_text(json.dumps(
            {"access_token": "token-0", "expires_at": time.time() + 3600, "agent_instance_id": "house"}))
        patch = mock.patch.object(platform, "_request", self.request)
        patch.start()
        self.addCleanup(patch.stop)

    def request(self, method, path, *, body=None, **_):
        self.calls.append(body)
        held = os.open(self.dir / "grant.lock", os.O_RDWR)
        try:
            with self.assertRaises(BlockingIOError):   # the renewal holds the lock while it asks
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(held)
        if "anonymous_token" in body and body["anonymous_token"] != self.live:
            raise platform.PlatformError(401, "GRANT_EXPIRED")
        self.live = f"token-{len(self.calls)}"
        instance = "house" if "anonymous_token" in body else f"new-{len(self.calls)}"
        return {"access_token": self.live, "expires_in": 7 * 86_400, "agent_instance_id": instance}

    def test_a_second_process_keeps_the_grant_the_first_one_renewed(self):
        tick, nightly = platform.Grant(self.dir), platform.Grant(self.dir)   # both read token-0
        self.assertEqual(tick.token(), "token-1")
        self.assertEqual(nightly.token(), "token-1")
        self.assertEqual(len(self.calls), 1)   # one renewal in place, and no new pseudonym
        self.assertEqual(nightly.data["agent_instance_id"], "house")
        self.assertEqual(os.stat(self.dir / "grant.json").st_mode & 0o777, 0o600)

    def test_a_refused_renewal_still_mints_a_new_grant(self):
        self.live = "ended-elsewhere"
        grant = platform.Grant(self.dir)
        self.assertEqual(grant.token(), "token-2")
        self.assertEqual([("anonymous_token" in body) for body in self.calls], [True, False])


if __name__ == "__main__":
    unittest.main()
