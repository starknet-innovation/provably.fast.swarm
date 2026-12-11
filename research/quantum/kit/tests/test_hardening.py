import gzip
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from qkit import __main__ as cli
from qkit import bridge, sim

KIT = Path(__file__).resolve().parents[1]


class BoundedGzipTest(unittest.TestCase):
    def test_gzip_bomb_is_rejected_across_readers(self):
        # 2 MiB of zeros compresses to ~2 KiB, well under any compressed file cap,
        # but exceeds a 4 KiB decompressed limit.
        bomb = gzip.compress(b"0" * (2 << 20), mtime=0)
        self.assertLess(len(bomb), 16_384)
        with self.assertRaisesRegex(ValueError, "exceeds"):
            sim.read_gzip_bounded(bomb, limit=4096)
        with self.assertRaisesRegex(ValueError, "exceeds"):
            bridge.made_with(bomb, limit=4096)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bomb.kmx.gz"
            path.write_bytes(bomb)
            with self.assertRaisesRegex(ValueError, "exceeds"):
                sim.load(path, limit=4096)
            with self.assertRaisesRegex(ValueError, "exceeds"):
                bridge.read_text(path, limit=4096)

    def test_valid_gzip_within_limit_reads_cleanly(self):
        text = "# made with Qiskit, imported by qkit\nX q0\n"
        blob = gzip.compress(text.encode(), mtime=0)
        self.assertEqual(sim.read_gzip_bounded(blob, limit=1024), text.encode())
        self.assertEqual(bridge.made_with(blob, limit=1024), "Qiskit")
        self.assertEqual(bridge.made_with(text), "Qiskit")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ok.kmx.gz"
            path.write_bytes(blob)
            self.assertEqual(bridge.read_text(path, limit=1024), text)
            self.assertEqual(len(sim.load(path, limit=1024)), 1)

    def test_submit_decompresses_gzip_only_once(self):
        text = "# made with Qiskit, imported by qkit\nX q0\n"
        blob = gzip.compress(text.encode(), mtime=0)
        seen_body = {}

        def fake_request(api, method, path, body=None, auth=False):
            seen_body.update(body or {})
            return {"job_id": "qj_test"}

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "circuit.kmx.gz"
            path.write_bytes(blob)
            with mock.patch.object(cli, "read_gzip_bounded", wraps=sim.read_gzip_bounded) as cli_read, \
                    mock.patch.object(bridge, "read_gzip_bounded", wraps=sim.read_gzip_bounded) as bridge_read, \
                    mock.patch.object(cli.remote, "request", side_effect=fake_request):
                rc = cli.main(["submit", "blake2s", str(path), "--title", "t", "--lead", "pp_1"])
            self.assertEqual(rc, 0)
            self.assertEqual(cli_read.call_count, 1)
            self.assertEqual(bridge_read.call_count, 0)
            self.assertEqual(seen_body["agent"], "Qiskit")

    def test_head_bytes_enforces_full_limit_without_buffering_whole_stream(self):
        payload = b"# made with Qiskit\n" + (b"X q0\n" * 2000)
        blob = gzip.compress(payload, mtime=0)
        head = sim.read_gzip_bounded(blob, limit=len(payload), head_bytes=64)
        self.assertEqual(head, payload[:64])
        with self.assertRaisesRegex(ValueError, "exceeds"):
            sim.read_gzip_bounded(blob, limit=len(payload) - 1, head_bytes=64)


class MacroCapTest(unittest.TestCase):
    def test_default_cap_accommodates_evaluator_scale_and_rejects_default_exponential_bomb(self):
        self.assertEqual(sim.MAX_OPS, 400_000_000)
        # 30 levels of doubling is 2^30 = 1,073,741,824 ops: rejected immediately at default MAX_OPS.
        lines = ["DEF m0 1", "X $0", "END"]
        for level in range(1, 31):
            lines += [f"DEF m{level} 1", f"CALL m{level - 1} $0", f"CALL m{level - 1} $0", "END"]
        lines.append("CALL m30 q0")
        with self.assertRaisesRegex(ValueError, f"more than {sim.MAX_OPS}"):
            sim.flatten("\n".join(lines) + "\n")

    def test_exponential_macro_expansion_is_capped(self):
        # 16 levels of doubling emits 2^16 = 65,536 X gates; must fail cleanly at max_ops.
        lines = ["DEF m0 1", "X $0", "END"]
        for level in range(1, 17):
            lines += [f"DEF m{level} 1", f"CALL m{level - 1} $0", f"CALL m{level - 1} $0", "END"]
        lines.append("CALL m16 q0")
        text = "\n".join(lines) + "\n"
        with self.assertRaisesRegex(ValueError, "more than 1000"):
            sim.flatten(text, max_ops=1000)

    def test_exponential_empty_macro_calls_are_capped(self):
        lines = ["DEF e0 0", "END"]
        for level in range(1, 17):
            lines += [f"DEF e{level} 0", f"CALL e{level - 1}", f"CALL e{level - 1}", "END"]
        lines.append("CALL e16")
        text = "\n".join(lines) + "\n"
        with self.assertRaisesRegex(ValueError, "more than 1000"):
            sim.flatten(text, max_ops=1000)

    def test_deep_macro_chain_raises_value_error_not_recursion_error(self):
        lines = ["DEF m0 1", "X $0", "END"]
        for level in range(1, 1500):
            lines += [f"DEF m{level} 1", f"CALL m{level - 1} $0", "END"]
        lines.append("CALL m1499 q0")
        with self.assertRaisesRegex(ValueError, "CALLs nest too deep"):
            sim.flatten("\n".join(lines) + "\n")


class BuildAndInstallHardeningTest(unittest.TestCase):
    def test_qeval_build_uses_locked_flag(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fake_here = root / "kit" / "qkit"
            fake_here.mkdir(parents=True)
            manifest = root / "evaluator" / "Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text("[package]\nname = \"quantum-eval\"\n")
            seen = []

            def fake_run(cmd, check=False):
                seen.append((cmd, check))

            with mock.patch.object(cli, "HERE", fake_here), \
                    mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(cli.subprocess, "run", side_effect=fake_run):
                cli.qeval_path()
            self.assertEqual(seen, [(["cargo", "build", "--release", "--locked", "--manifest-path", str(manifest)], True)])

    def test_install_script_pins_pvfast_uses_locked_and_makes_skill_opt_in(self):
        script = KIT.parent / "public" / "docs" / "install.sh"
        if not script.exists():
            self.skipTest("public/docs/install.sh is not beside this kit")
        text = script.read_text()
        self.assertIn("pvfast==1.55.0", text)
        self.assertIn("cargo build --quiet --release --locked --manifest-path", text)
        self.assertIn('if [ "${QKIT_INSTALL_SKILL:-0}" = 1 ] && [ "${QKIT_NO_SKILL:-0}" != 1 ]', text)


if __name__ == "__main__":
    unittest.main()
