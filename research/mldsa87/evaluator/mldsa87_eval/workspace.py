"""A disposable copy of the pinned baseline, the candidate's patch on top, and our tests in the
account package."""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
from dataclasses import dataclass
from pathlib import Path

SIERRA_GAS = re.compile(r"^\s+sierra gas:\s*(\d+)\s*$")
L2_GAS = re.compile(r"l2_gas:\s*~?(\d+)")
EXPERIMENTAL = 'allowed-libfuncs-list.name = "experimental"'
AUDITED = 'allowed-libfuncs-list.name = "audited"'
MAX_BYTECODE_FELTS = 81_920  # gateway.max_contract_bytecode_size, Starknet 0.14.5
MAX_CLASS_BYTES = 4_089_446  # the gateway's contract class object size limit
ACCOUNT_CONTRACT = "MlDsa87Account"
ACCOUNTS = Path("pq-accounts") / "contracts"
PACKAGE = "pq_accounts"
# Starknet bounds a transaction by gas, not steps; the step limit only has to clear an account's
# setup and a transaction (about 30M steps at the baseline). Each test holds its run in memory
# (about 2 GB at the baseline, 8 GB and more for some candidates), so the threads are bounded too:
# when the sandbox's memory limit kills snforge at MAX_THREADS, the tests run again one at a time.
MAX_N_STEPS = 1_000_000_000
MAX_THREADS = 6
LEAN_THREADS = 1


@dataclass(frozen=True)
class TestOutcome:
    """A test's verdict, its Sierra gas, and the L2 gas Starknet would charge (which adds storage's
    own cost to the Sierra gas)."""
    passed: bool
    gas: int | None
    l2_gas: int | None = None


@dataclass(frozen=True)
class Run:
    returncode: int
    output: str
    tests: dict[str, TestOutcome]
    timed_out: bool = False
    oom_killed: bool = False
    duplicate_tests: bool = False


# The sandbox is its own cgroup: memory.events counts the processes its memory limit killed, a
# child of snforge (scarb's build) as well as snforge itself.
MEMORY_EVENTS = Path("/sys/fs/cgroup/memory.events")


def oom_kills() -> int | None:
    """How many processes the sandbox's memory limit has killed so far, or None outside a sandbox."""
    try:
        for line in MEMORY_EVENTS.read_text().splitlines():
            key, _, value = line.partition(" ")
            if key == "oom_kill":
                return int(value)
    except (OSError, ValueError):
        return None
    return None


def killed(outcome: Run) -> bool:
    """Whether the sandbox's memory limit killed snforge or anything it ran. On 2026-10-27
    fk_e1d9b691's build died at 12 GB three times and read as SNFORGE_NO_RESULTS."""
    return outcome.oom_killed or outcome.returncode == -signal.SIGKILL


def ensure_cache() -> None:
    """Scarb writes lock files into its cache, so each run gets a writable copy of the image's
    read-only seed (MLDSA87_CACHE_SEED) at SCARB_CACHE."""
    seed, cache = os.environ.get("MLDSA87_CACHE_SEED"), os.environ.get("SCARB_CACHE")
    if seed and cache and not Path(cache).exists():
        shutil.copytree(seed, cache, symlinks=True)


def prepare(baseline: Path, root: Path) -> Path:
    """Copy the baseline tree without its VCS data or build outputs."""
    ensure_cache()
    tree = root / "tree"
    if tree.exists():
        raise FileExistsError(tree)
    shutil.copytree(baseline, tree, symlinks=False,
                    ignore=shutil.ignore_patterns(".git", "target", "snfoundry_trace", "node_modules"))
    return tree


def add_tests(tree: Path, tests_source: str) -> None:
    """Our tests are the account package's only tests."""
    tests = tree / ACCOUNTS / "tests"
    if tests.exists():
        shutil.rmtree(tests)
    tests.mkdir()
    (tests / "eval.cairo").write_text(tests_source)


def _env(offline: bool) -> dict[str, str]:
    env = dict(os.environ)
    if offline:
        env["SCARB_OFFLINE"] = "true"
    return env


def parse_snforge(stdout: str, package: str = PACKAGE) -> tuple[dict[str, TestOutcome], bool]:
    """Parse snforge --detailed-resources stdout with a strict column-0 state machine.

    Only accepts `[PASS]`/`[FAIL]` headers anchored at column 0 for `package`, drops active state on
    blank/section/unindented lines (including `Failure data:`), and flags duplicate test entries
    without overwriting earlier verdicts.
    """
    header = re.compile(
        rf"^\[(PASS|FAIL)\]\s+{re.escape(package)}(?:_integrationtest)?::(?:eval::)?([A-Za-z_][A-Za-z0-9_]*)(?:\s|$)"
    )
    tests: dict[str, TestOutcome] = {}
    duplicate = False
    current: str | None = None
    has_sierra = False
    for line in stdout.splitlines():
        match = header.match(line)
        if match:
            name = match.group(2)
            l2 = L2_GAS.search(line)
            l2_gas = int(l2.group(1)) if l2 else None
            if name in tests:
                duplicate = True
                current = None
                has_sierra = False
            else:
                tests[name] = TestOutcome(match.group(1) == "PASS", l2_gas, l2_gas)
                current = name
                has_sierra = False
            continue
        if (not line.strip()
                or line.lstrip().startswith("Failure data:")
                or line.startswith(("Tests:", "Collected ", "Running ", "Failures:"))
                or not line[0].isspace()):
            current = None
            has_sierra = False
            continue
        sierra = SIERRA_GAS.match(line)
        if sierra and current and current in tests:
            if has_sierra:
                duplicate = True
                current = None
                has_sierra = False
            else:
                tests[current] = TestOutcome(tests[current].passed, int(sierra.group(1)), tests[current].l2_gas)
                has_sierra = True
    return tests, duplicate


def snforge(tree: Path, timeout_s: int, offline: bool, threads: int = MAX_THREADS) -> Run:
    """Run our tests and read each test's verdict and Sierra gas."""
    before = oom_kills()
    try:
        done = subprocess.run(["snforge", "test", "-p", PACKAGE, "--detailed-resources", "--max-n-steps",
                               str(MAX_N_STEPS), "--max-threads", str(threads)],
                              cwd=tree, capture_output=True, text=True, timeout=timeout_s,
                              env=_env(offline))
    except subprocess.TimeoutExpired as expired:
        output = (expired.stdout or "") if isinstance(expired.stdout, str) else ""
        return Run(-1, output, {}, timed_out=True)
    tests, duplicate = parse_snforge(done.stdout)
    after = oom_kills()
    return Run(done.returncode, done.stdout + done.stderr, tests,
               oom_killed=before is not None and after is not None and after > before,
               duplicate_tests=duplicate)


def run_tests(tree: Path, timeout_s: int, offline: bool) -> Run:
    """snforge at MAX_THREADS, and once more at LEAN_THREADS if the sandbox's memory limit killed it."""
    outcome = snforge(tree, timeout_s, offline)
    if killed(outcome):
        outcome = snforge(tree, timeout_s, offline, LEAN_THREADS)
    return outcome



def declarable(tree: Path, timeout_s: int, offline: bool) -> tuple[bool, str, dict]:
    """Build the deployable ML-DSA-87 account with Starknet's audited libfuncs, as mainnet requires."""
    manifest = tree / ACCOUNTS / "Scarb.toml"
    text = manifest.read_text()
    deny_lines = re.findall(r"^\s*allowed-libfuncs-deny\b.*$", text, re.M)
    if text.count(EXPERIMENTAL) == 1:
        if deny_lines or "allowed-libfuncs-deny" in text:
            raise RuntimeError("the account manifest already sets allowed-libfuncs-deny")
        updated = text.replace(EXPERIMENTAL, AUDITED + "\nallowed-libfuncs-deny = true")
    elif text.count(AUDITED) == 1 and EXPERIMENTAL not in text:
        if len(deny_lines) == 1 and re.match(r"^\s*allowed-libfuncs-deny\s*=\s*true\s*(?:#.*)?$", deny_lines[0]):
            updated = text
        elif deny_lines or "allowed-libfuncs-deny" in text:
            raise RuntimeError("the account manifest already sets allowed-libfuncs-deny")
        else:
            updated = text.replace(AUDITED, AUDITED + "\nallowed-libfuncs-deny = true")
    else:
        raise RuntimeError("the account manifest no longer names the allowed libfunc list once")
    if AUDITED not in updated or "allowed-libfuncs-deny = true" not in updated:
        raise RuntimeError("failed to enforce audited libfunc deny list in account manifest")
    manifest.write_text(updated)
    try:
        done = subprocess.run(["scarb", "build", "-p", "pq_accounts"], cwd=tree, capture_output=True,
                              text=True, timeout=timeout_s, env=_env(offline))
    except subprocess.TimeoutExpired:
        return False, "DECLARE_BUILD_TIMEOUT", {}
    if done.returncode:
        text = done.stdout + done.stderr
        reason = "LIBFUNC_NOT_AUDITED" if "libfunc" in text.lower() else "DECLARE_BUILD_FAILED"
        return False, reason, {"log_tail": text[-2000:]}
    target = tree / "target" / "dev"
    compiled = next(target.glob(f"pq_accounts_{ACCOUNT_CONTRACT}.compiled_contract_class.json"), None)
    sierra = next(target.glob(f"pq_accounts_{ACCOUNT_CONTRACT}.contract_class.json"), None)
    if compiled is None or sierra is None:
        return False, "DECLARE_ARTIFACT_MISSING", {}
    bytecode = len(json.loads(compiled.read_text()).get("bytecode", []))
    class_bytes = sierra.stat().st_size
    facts = {"casm_bytecode_felts": bytecode, "sierra_class_bytes": class_bytes,
             "max_casm_bytecode_felts": MAX_BYTECODE_FELTS, "max_class_bytes": MAX_CLASS_BYTES}
    if bytecode > MAX_BYTECODE_FELTS or class_bytes > MAX_CLASS_BYTES:
        return False, "CLASS_TOO_LARGE", facts
    return True, "DECLARABLE", facts
