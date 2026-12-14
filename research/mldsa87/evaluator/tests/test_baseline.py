"""The season's baseline is pinned the same everywhere: the overlay, campaign.json, the Worker's patch
surface and the client."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import unittest
from pathlib import Path

SEASON = Path(__file__).resolve().parents[2]
REPO = SEASON.parents[1]
sys.path.insert(0, str(SEASON / "evaluator"))

from mldsa87_eval import policy  # noqa: E402


def blob(path: Path) -> str:
    data = path.read_bytes()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


class Pins(unittest.TestCase):
    def setUp(self):
        self.campaign = json.loads((SEASON / "campaign.json").read_text())
        self.surface = json.loads((REPO / "services" / "auth" / "src" / "mldsa87-surface.json").read_text())

    def test_the_worker_binds_patches_to_the_overlays_files(self):
        overlay = SEASON / "baseline"
        files = {str(p.relative_to(overlay)): blob(p) for p in sorted((overlay / "crates/ml_dsa_87/src").rglob("*.cairo"))}
        self.assertEqual(self.surface["base_blobs"], files)
        self.assertEqual(self.surface["commit"], self.campaign["baseline"]["commit"])
        self.assertEqual(self.surface["repository"], self.campaign["baseline"]["bundle"])
        self.assertEqual(self.surface["directories"], ["crates/ml_dsa_87/src/"])
        self.assertEqual(policy.ALLOWED, ("crates/ml_dsa_87/src/*.cairo", "crates/ml_dsa_87/src/**/*.cairo"))

    def test_the_client_and_the_image_pin_the_same_commits(self):
        client = (REPO / "research" / "discovery" / "pvfast_lab" / "falcon_client.py").read_text()
        block = client[client.index("MLDSA87 = Campaign("):]
        block = block[:block.index("\n\n")]
        self.assertIn(f'baseline_commit="{self.campaign["baseline"]["commit"]}"', block)
        self.assertIn(f'baseline_source="{self.campaign["baseline"]["bundle"]}"', block)
        dockerfile = (SEASON / "evaluator" / "Dockerfile").read_text()
        self.assertEqual(re.search(r"ARG OZ_COMMIT=([0-9a-f]{40})", dockerfile).group(1),
                         self.campaign["baseline"]["upstream_commit"])


if __name__ == "__main__":
    unittest.main()
