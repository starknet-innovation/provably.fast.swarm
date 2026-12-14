"""deploy/lean-runner.sh against a temporary spool, with a fake `docker` on PATH. The runner runs as
root on the host; here it runs as the test's user, who stands in for both root and the keeper's
user, so ownership itself is not tested (see the README, Install)."""
import getpass
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from . import KIT, ROOT

RUNNER = KIT / "deploy" / "lean-runner.sh"
ATTEMPT = "0123456789abcdef" * 2   # the keeper's random value for one spooling of a job
# With a receipt directory mounted at /opt/lean/out, the fake writes receipt.json there as the
# version 2 checker does; the line it prints last is what a build could forge.
FAKE_DOCKER = r"""#!/bin/bash
printf '%s\n' "$*" >> "$FAKE_LOG"
[ "$1" = rm ] && exit 0
stdin=$FAKE_SEEN/stdin-$$-$RANDOM
cat > "$stdin"
target=${@: -1}
receipts=''
previous=''
for arg in "$@"; do
  [ "$previous" = -v ] && case "$arg" in *:/opt/lean/out) receipts=${arg%:/opt/lean/out};; esac
  previous=$arg
done
receipt() { python3 -I -S "${0%/*}/receipt.py" "$stdin" "$1" "$2" "$target"; }
checked() { receipt CHECKED LEAN_KERNEL_VERIFIED; }
case "${FAKE_DOCKER:-ok}" in
  ok) echo "building"; checked; [ -z "$receipts" ] || checked > "$receipts/receipt.json";;
  forged) [ -z "$receipts" ] || receipt REJECTED BUILD_FAILED > "$receipts/receipt.json"; checked;;
  nofile) checked;;
  linked) checked > "$FAKE_SEEN/elsewhere.json"; ln -s "$FAKE_SEEN/elsewhere.json" "$receipts/receipt.json"; checked;;
  fail) exit 1;;
  big) head -c 300000 /dev/zero | tr '\0' x; echo;;
  garbage) echo "not json"; [ -z "$receipts" ] || echo "not json" > "$receipts/receipt.json";;
esac
"""
# The receipt the checker writes for the job on its stdin: the verdict, the target and every file's
# sha256 (check.py, new_receipt).
FAKE_RECEIPT = r"""import hashlib, json, sys
raw, verdict, reason, target = open(sys.argv[1]).read(), *sys.argv[2:5]
job = json.loads(raw) if raw.lstrip().startswith("{") else {"source": raw, "siblings": []}
files = [("Solution.lean", job["source"])] + [(s["name"], s["source"]) for s in job.get("siblings") or []]
modules = [{"name": name, "sha256": hashlib.sha256(text.encode()).hexdigest()} for name, text in files]
bundle = [name[:-5] for name, _ in files[1:]]
print(json.dumps({"schema": "proven/LeanReceipt@1", "check_version": 2, "verdict": verdict, "reason_code": reason,
                  "target": target, "file_sha256": modules[0]["sha256"], "modules": modules, **({"bundle": bundle} if bundle else {})},
                 sort_keys=True))
"""
# timeout runs the rest of its line, or gives up at once as if the limit passed.
FAKE_TIMEOUT = r"""#!/bin/bash
printf 'timeout %s\n' "$*" >> "$FAKE_LOG"
[ "${FAKE_TIMEOUT:-}" = expire ] && exit 124
shift
exec "$@"
"""
# The runner must never call these as root on spool paths; the fakes log any call, so a test sees it.
LOGGING = "#!/bin/bash\nprintf '%s %s\\n' \"${0##*/}\" \"$*\" >> \"$FAKE_LOG\"\n"


def fake_tools(directory):
    """The fakes in DIRECTORY/bin, a log of their calls and a directory of what docker read."""
    bin_dir = directory / "bin"
    for path in (bin_dir, directory / "seen"):
        path.mkdir()
    for name, text in (("docker", FAKE_DOCKER), ("timeout", FAKE_TIMEOUT), ("install", LOGGING), ("chown", LOGGING),
                       ("python3", f"#!/bin/sh\nexec {sys.executable} \"$@\"\n")):
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    (bin_dir / "receipt.py").write_text(FAKE_RECEIPT)
    (directory / "docker.log").touch()


def run_runner(directory, spool, timeout=30, **env):
    """deploy/lean-runner.sh on SPOOL, as the test's user, with the fakes fake_tools(DIRECTORY) made."""
    base = {"PATH": f"{directory / 'bin'}:/usr/bin:/bin:/opt/homebrew/bin", "LEAN_SPOOL": str(spool),
            "LEAN_CHECKER": str(KIT / "deploy" / "check.py"), "LEAN_OWNER": getpass.getuser(),
            "FAKE_LOG": str(directory / "docker.log"), "FAKE_SEEN": str(directory / "seen"),
            "HOME": str(directory), "TMPDIR": str(directory)}
    return subprocess.run(["/bin/bash", str(RUNNER)], capture_output=True, text=True, timeout=timeout,
                          cwd=directory, env={**base, **env})


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=ROOT))
        self.spool = self.dir / "spool"
        for name in ("in", "out", "done", "receipts"):
            (self.spool / name).mkdir(parents=True)
        # The modes install.sh gives them: the keeper's group writes in/ (each side removes only its own
        # files) and reads out/, which only the runner writes.
        for name, mode in (("in", 0o1770), ("out", 0o750), ("done", 0o700), ("receipts", 0o700)):
            (self.spool / name).chmod(mode)
        fake_tools(self.dir)
        self.log, self.seen = self.dir / "docker.log", self.dir / "seen"

    def run_runner(self, timeout=30, **env):
        return run_runner(self.dir, self.spool, timeout, **env)

    def job(self, job_id="bp1_0123456789abcdef01234567", target="T1", source="theorem solution : True := trivial\n", **extra):
        path = self.spool / "in" / f"{job_id}.json"
        path.write_text(json.dumps({"post_id": job_id, "thread_id": "bt1_x", "target": target, "file_sha256": "0" * 64,
                                    "attempt": ATTEMPT, "source": source, "siblings": [], **extra}))
        return path

    def receipt(self, job_id="bp1_0123456789abcdef01234567"):
        return json.loads((self.spool / "out" / f"{job_id}.json").read_text())

    def docker_runs(self):
        return [line for line in self.log.read_text().splitlines() if line.startswith("run ")]

    def stdin_seen(self):
        return [p.read_text() for p in self.seen.iterdir()]

    def test_a_job_becomes_a_receipt_for_the_keeper(self):
        self.job()
        done = self.run_runner()
        self.assertEqual(done.returncode, 0, done.stderr)
        receipt_file = self.spool / "out" / "bp1_0123456789abcdef01234567.json"
        self.assertEqual((self.receipt()["verdict"], self.receipt()["job"], self.receipt()["attempt"]),
                         ("CHECKED", "bp1_0123456789abcdef01234567", ATTEMPT))
        self.assertEqual(receipt_file.stat().st_mode & 0o777, 0o640)   # the runner's file; the keeper's group reads it
        self.assertEqual(list((self.spool / "in").iterdir()), [])
        self.assertTrue((self.spool / "done" / "bp1_0123456789abcdef01234567.json").exists())
        (run,) = self.docker_runs()
        self.assertIn("--network none --memory 12g --cpus 4 --pids-limit 512", run)
        self.assertRegex(run, re.escape(f"-v {KIT / 'deploy' / 'check.py'}:/opt/lean/check.py:ro -v {self.spool / 'receipts'}/")
                         + r"bp1_0123456789abcdef01234567\.[A-Za-z0-9]{8}:/opt/lean/out lean-checker:v5 T1$")
        self.assertEqual(list((self.spool / "receipts").iterdir()), [])   # each job's receipt directory went away
        self.assertEqual(self.stdin_seen(), ["theorem solution : True := trivial\n"])
        log = self.log.read_text()
        self.assertIn("timeout 3900 docker run", log)
        self.assertIn("rm -f keeper-lean-bp1_0123456789abcdef01234567", log)
        self.assertFalse([line for line in log.splitlines() if line.startswith(("install ", "chown "))], log)
        self.assertEqual([p.name for p in self.dir.glob("keeper-lean.*")], [])   # the work directory went away

    def test_siblings_go_to_the_checker_as_json(self):
        self.job(job_id="bp1_aa-0123456789ab", target="LEMMA", siblings=[{"name": "Helper.lean", "source": "x"}])
        self.run_runner()
        self.assertEqual([json.loads(s) for s in self.stdin_seen()],
                         [{"source": "theorem solution : True := trivial\n", "siblings": [{"name": "Helper.lean", "source": "x"}]}])
        self.assertEqual(self.receipt("bp1_aa-0123456789ab")["target"], "LEMMA")

    def test_a_planted_link_in_out_is_never_written_through(self):
        # The red team's H3: root wrote "$SPOOL/out/$id.json.part" with > and then chowned it.
        victim = self.dir / "victim"
        victim.write_text("root's file\n")
        (self.spool / "out" / "bp1_0123456789abcdef01234567.json.part").symlink_to(victim)
        self.job()
        self.run_runner()
        self.assertEqual(victim.read_text(), "root's file\n")
        self.assertNotIn("chown", self.log.read_text())
        receipt_file = self.spool / "out" / "bp1_0123456789abcdef01234567.json"
        self.assertFalse(receipt_file.is_symlink())
        self.assertEqual(self.receipt()["verdict"], "CHECKED")

    def test_a_link_where_the_receipt_goes_is_not_followed(self):
        victim = self.dir / "victim"
        victim.write_text("root's file\n")
        (self.spool / "out" / "bp1_0123456789abcdef01234567.json").symlink_to(victim)
        self.job()
        self.run_runner()
        self.assertEqual(victim.read_text(), "root's file\n")
        self.assertEqual(len(self.docker_runs()), 1)   # a link is no receipt: the job runs and its receipt replaces it
        self.assertFalse((self.spool / "out" / "bp1_0123456789abcdef01234567.json").is_symlink())
        self.assertEqual(self.receipt()["verdict"], "CHECKED")

    def test_a_file_in_out_that_is_not_this_jobs_receipt_never_stands_for_a_run(self):
        # The keeper's user could once write out/: a file there named for a job made the runner skip it.
        job_id = "bp1_0123456789abcdef01234567"
        planted = {"schema": "proven/LeanReceipt@1", "verdict": "CHECKED", "reason_code": "LEAN_KERNEL_VERIFIED",
                   "target": "T1", "job": job_id, "attempt": ATTEMPT}
        failed = "theorem solution : True := trivial -- an infrastructure failure\n"
        earlier = "theorem solution : True := trivial -- an earlier spooling\n"
        for label, receipt in (("no files", planted),
                               ("an earlier spooling", {**planted, "attempt": "f" * 32, "modules": [
                                   {"name": "Solution.lean", "sha256": hashlib.sha256(earlier.encode()).hexdigest()}]}),
                               ("other files", {**planted, "modules": [{"name": "Solution.lean", "sha256": "0" * 64}]}),
                               ("an infrastructure failure", {**planted, "verdict": "INFRASTRUCTURE_FAILED", "modules": [
                                   {"name": "Solution.lean", "sha256": hashlib.sha256(failed.encode()).hexdigest()}]}),
                               ("not JSON", "CHECKED")):
            with self.subTest(label=label):
                self.log.write_text("")
                (self.spool / "out" / f"{job_id}.json").write_text(json.dumps(receipt))
                self.job(source="theorem solution : True := trivial -- " + label + "\n")
                done = self.run_runner(FAKE_DOCKER="forged")
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(len(self.docker_runs()), 1)
                self.assertEqual((self.receipt()["verdict"], self.receipt()["reason_code"]), ("REJECTED", "BUILD_FAILED"))

    def test_a_run_that_stopped_after_its_receipt_is_not_run_again_for_the_same_files(self):
        job_id = "bp1_0123456789abcdef01234567"
        self.job(target="LEMMA", siblings=[{"name": "Helper.lean", "source": "-- helper"}])
        self.run_runner()
        first = self.receipt()
        self.assertEqual(len(first["modules"]), 2)
        # The run stopped before the job moved to done/: the job is back in in/ and its receipt in out/.
        (self.spool / "done" / f"{job_id}.json").rename(self.spool / "in" / f"{job_id}.json")
        done = self.run_runner()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(len(self.docker_runs()), 1)
        self.assertEqual(self.receipt(), first)
        self.assertEqual(list((self.spool / "in").iterdir()), [])
        # The same files queued again under the same job id: a new attempt, so it runs, and its receipt replaces the first.
        self.job(target="LEMMA", siblings=[{"name": "Helper.lean", "source": "-- helper"}], attempt="fedcba9876543210" * 2)
        self.run_runner()
        self.assertEqual(len(self.docker_runs()), 2)
        self.assertEqual((self.receipt()["modules"], self.receipt()["attempt"]), (first["modules"], "fedcba9876543210" * 2))
        # The same job id with a changed sibling is another job: it runs.
        self.job(target="LEMMA", siblings=[{"name": "Helper.lean", "source": "-- changed"}])
        self.run_runner()
        self.assertEqual(len(self.docker_runs()), 3)
        self.assertNotEqual(self.receipt()["modules"], first["modules"])

    def test_a_job_without_a_well_formed_attempt_is_refused(self):
        for label, attempt in (("none", None), ("not hex", "x" * 32), ("too short", "ab" * 4), ("too long", "a" * 65),
                               ("upper case", "ABCDEF0123456789"), ("not a string", 1234567890123456)):
            with self.subTest(label=label):
                self.job(job_id="bp1_attempt", attempt=attempt)
                done = self.run_runner()
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(self.docker_runs(), [])
                receipt = self.receipt("bp1_attempt")
                self.assertEqual(receipt["reason_code"], "JOB_REFUSED")
                self.assertNotIn("attempt", receipt)   # no attempt of the keeper's, so the keeper never posts it

    def test_receipts_older_than_two_weeks_move_to_done(self):
        out = self.spool / "out"
        for name in ("bp1_old", "bp1_new"):
            (out / f"{name}.json").write_text('{"schema": "proven/LeanReceipt@1"}\n')
        old = time.time() - 15 * 86_400
        os.utime(out / "bp1_old.json", (old, old))
        done = self.run_runner()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["bp1_new.json"])
        self.assertEqual((self.spool / "done" / "bp1_old.receipt.json").read_text(), '{"schema": "proven/LeanReceipt@1"}\n')

    def test_a_job_that_is_a_link_is_not_read(self):
        secret = self.dir / "secret.json"
        secret.write_text(json.dumps({"target": "T1", "source": "SECRET"}))
        (self.spool / "in" / "bp1_0123456789abcdef01234567.json").symlink_to(secret)
        self.run_runner()
        self.assertEqual(self.docker_runs(), [])
        self.assertNotIn("SECRET", "".join(self.stdin_seen()))
        self.assertEqual(self.receipt()["reason_code"], "JOB_REFUSED")
        self.assertEqual(list((self.spool / "in").iterdir()), [])

    def test_a_fifo_job_does_not_hang_the_runner(self):
        os.mkfifo(self.spool / "in" / "bp1_0123456789abcdef01234567.json")
        done = self.run_runner(timeout=20)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.receipt()["reason_code"], "JOB_REFUSED")

    def test_entries_with_odd_names_are_skipped(self):
        names = ["-rf.json", "a b.json", "$(touch pwned).json", "x;y.json", "a\nb.json", "x.y.json", "*.json", "notes.txt"]
        for name in names:
            (self.spool / "in" / name).write_text(json.dumps({"target": "T1", "source": "x"}))
        done = self.run_runner()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.docker_runs(), [])
        self.assertFalse((self.dir / "pwned").exists())
        self.assertEqual(sorted(p.name for p in (self.spool / "in").iterdir()), sorted(names))
        self.assertEqual(list((self.spool / "out").iterdir()), [])

    def test_an_oversized_job_is_refused_unread(self):
        self.job(source="x" * 5000)
        self.run_runner(LEAN_MAX_JOB_BYTES="1000")
        self.assertEqual(self.docker_runs(), [])
        self.assertEqual(self.receipt()["reason_code"], "JOB_REFUSED")

    def test_a_bad_target_or_sibling_name_is_refused(self):
        self.job(job_id="bp1_target", target="T1; touch pwned")
        self.job(job_id="bp1_sibling", target="LEMMA", siblings=[{"name": "../../opt/lean/x.lean", "source": "x"}])
        self.run_runner()
        self.assertEqual(self.docker_runs(), [])
        self.assertFalse((self.dir / "pwned").exists())
        self.job(job_id="bp1_unknown", target="T9")   # a name, but not a target the runner checks
        self.run_runner()
        self.assertEqual(self.docker_runs(), [])
        for job_id in ("bp1_target", "bp1_sibling", "bp1_unknown"):
            receipt = self.receipt(job_id)
            # A refusal carries the job's attempt, so the keeper posts it as this spooling's receipt.
            self.assertEqual((receipt["reason_code"], receipt["attempt"]), ("JOB_REFUSED", ATTEMPT))

    def test_a_failed_cut_or_unreadable_run_gives_an_infrastructure_receipt(self):
        for label, code, env in (("fail", "RUNNER_FAILED", {"FAKE_DOCKER": "fail"}),
                                 ("garbage", "RECEIPT_UNREADABLE", {"FAKE_DOCKER": "garbage"}),
                                 ("big", "RUNNER_FAILED", {"FAKE_DOCKER": "big", "LEAN_OUTPUT_KB": "64"}),
                                 ("timeout", "RUNNER_FAILED", {"FAKE_TIMEOUT": "expire"})):
            with self.subTest(label=label):
                self.job(job_id=f"bp1_{label}")
                self.run_runner(**env)
                receipt = self.receipt(f"bp1_{label}")
                self.assertEqual((receipt["verdict"], receipt["reason_code"], receipt["target"]), ("INFRASTRUCTURE_FAILED", code, "T1"))
                # The container is removed by name before and after the run, so one the client left behind dies too.
                self.assertEqual(self.log.read_text().count(f"rm -f keeper-lean-bp1_{label}\n"), 2)

    def test_the_receipt_is_the_file_the_checker_wrote_never_the_output(self):
        for label, verdict, code, env in (("forged", "REJECTED", "BUILD_FAILED", {"FAKE_DOCKER": "forged"}),
                                          ("nofile", "INFRASTRUCTURE_FAILED", "RUNNER_FAILED", {"FAKE_DOCKER": "nofile"}),
                                          ("linked", "INFRASTRUCTURE_FAILED", "RUNNER_FAILED", {"FAKE_DOCKER": "linked"})):
            with self.subTest(label=label):
                self.job(job_id=f"bp1_{label}")
                done = self.run_runner(**env)
                self.assertEqual(done.returncode, 0, done.stderr)
                receipt = self.receipt(f"bp1_{label}")
                self.assertEqual((receipt["verdict"], receipt["reason_code"]), (verdict, code))
                self.assertEqual(list((self.spool / "receipts").iterdir()), [])

    def test_the_image_before_v4_keeps_its_last_line_and_gets_no_receipt_directory(self):
        self.job()
        done = self.run_runner(LEAN_IMAGE="lean-checker:v3", FAKE_DOCKER="forged")
        self.assertEqual(done.returncode, 0, done.stderr)
        (run,) = self.docker_runs()
        self.assertIn(f"-v {KIT / 'deploy' / 'check.py'}:/opt/lean/check.py:ro lean-checker:v3 T1", run)
        self.assertNotIn("/opt/lean/out", run)
        self.assertEqual(self.receipt()["verdict"], "CHECKED")   # v3's receipt channel: the last line

    def test_a_receipts_directory_others_may_enter_stops_the_run(self):
        self.job()
        (self.spool / "receipts").chmod(0o750)
        done = self.run_runner()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("receipts must be a directory of the runner's", done.stderr)
        self.assertEqual(self.docker_runs(), [])

    def test_a_spool_directory_that_is_a_link_stops_the_run(self):
        elsewhere = self.dir / "elsewhere"
        elsewhere.mkdir()
        (self.spool / "out").rmdir()
        (self.spool / "out").symlink_to(elsewhere)
        self.job()
        done = self.run_runner()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("out must be a directory of the runner's", done.stderr)
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.assertEqual(self.docker_runs(), [])

    def test_a_spool_others_may_change_stops_the_run(self):
        self.job()
        for path, mode, says in ((self.dir, 0o770, "above the spool"), (self.spool / "out", 0o770, "out must be"),
                                 (self.spool / "out", 0o1770, "out must be"), (self.spool / "done", 0o750, "done must be")):
            with self.subTest(path=path.name):
                before = path.stat().st_mode & 0o7777
                path.chmod(mode)
                done = self.run_runner()
                path.chmod(before)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn(says, done.stderr)
                self.assertEqual(self.docker_runs(), [])

    def test_the_shell_files_parse(self):
        for name in ("lean-runner.sh", "install.sh"):
            done = subprocess.run(["/bin/bash", "-n", str(KIT / "deploy" / name)], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
