"""The starks export (public/export.py) stamps every css and js link with its file's content hash, fills the
counters, and refuses what the open-source export's content rules refuse."""
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("starks_export", ROOT / "public" / "export.py")
export = importlib.util.module_from_spec(spec)
spec.loader.exec_module(export)


class ExportStamp(unittest.TestCase):
    def test_local_and_shared_links_carry_their_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            docs = Path(tmp)
            (docs / "proven.css").write_text("a { color: red }")
            (docs / "index.html").write_text(
                '<link rel="stylesheet" href="proven.css"><link rel="stylesheet" href="kit.css?v=20261111">'
                '<script src="/auth-nav.js"></script><script src="https://cdn.example/x.js"></script><script src="gone.js"></script>')
            self.assertEqual(export.stamp(docs), 3)
            page = (docs / "index.html").read_text()
            local = hashlib.sha256(b"a { color: red }").hexdigest()[:12]
            shared = hashlib.sha256((export.SHARED / "kit.css").read_bytes()).hexdigest()[:12]
            self.assertIn(f'href="proven.css?v={local}"', page)
            self.assertIn(f'href="kit.css?v={shared}"', page)
            self.assertNotIn("20261111", page)
            self.assertIn('src="/auth-nav.js?v=', page)
            self.assertIn('src="https://cdn.example/x.js"', page)
            self.assertIn('src="gone.js"', page)

    def test_the_pages_in_the_tree_all_resolve(self):
        docs = ROOT / "public" / "docs"
        for page in docs.glob("*.html"):
            for m in export.ASSET.finditer(page.read_text()):
                rel = m.group(2).lstrip("/")
                self.assertTrue((docs / rel).is_file() or (export.SHARED / rel).is_file(), f"{page.name}: {m.group(2)} is found nowhere")

    def test_counters_follow_the_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            docs = Path(tmp)
            (docs / "index.html").write_text('<span data-count="problem-posts">1</span> <span data-count="outside-reviews">2</span> '
                                             '<span data-count="accepted">3</span> <span data-count="other">4</span>')
            review = lambda verdict, by: {"verdict": verdict, "by": by}
            record = {"contributions": [
                {"cell": "a", "status": "accepted", "reviews": [review("ok", "x"), review("read", "y"), review("ok", "same operator")]},
                {"cell": "b", "status": "open", "reviews": [review("ok", "Platform-certified")]},
                {"cell": "c", "status": "withdrawn", "reviews": [review("ok", "x")]},
                {"status": "accepted"},
            ] + [{"cell": f"d{i}", "status": "accepted"} for i in range(1200)]}
            export.fill_counters(docs, record)
            self.assertEqual((docs / "index.html").read_text(),
                             '<span data-count="problem-posts">1,202</span> <span data-count="outside-reviews">1</span> '
                             '<span data-count="accepted">1,201</span> <span data-count="other">4</span>')


class ContentRules(unittest.TestCase):
    @unittest.skipUnless((export.OSS / "scrub.toml").is_file(), "the open-source export's rules live in the internal tree only")
    def test_the_mirror_refuses_what_the_oss_content_rules_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            (dest / "planted.md").write_text("A proof about the field.\n")
            self.assertEqual(export.content_rule_hits(dest), [])
            (dest / "planted.md").write_text("A proof about the field.\nBuilt on lean-box.example.ts.net.\n")
            self.assertEqual(export.content_rule_hits(dest), ["planted.md: tailnet-host (content, line 2)"])

    def test_without_the_rules_the_mirror_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(export, "OSS", Path(tmp) / "oss"):
            self.assertEqual(export.content_rule_hits(Path(tmp)), [f"{Path(tmp) / 'oss'}: the content rules are missing, so nothing was checked"])


if __name__ == "__main__":
    unittest.main()
