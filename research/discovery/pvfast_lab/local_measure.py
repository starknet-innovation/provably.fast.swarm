#!/usr/bin/env python3
"""Time your prover against the frontier's on this machine, the way the evaluator pairs them.

Usage: python3 measure.py --tools pf-tools --candidate candidate [--pairs 10] [--time PATH]

pf-tools is a frontier checkout built with the three harness binaries; candidate is your
checkout built with privacy_prove_stdout (see "Measure locally" in the brief). It refuses two
provers that cargo built with different RUSTFLAGS, since the ratio would then measure the
flags. After one warm-up pair that is not counted, every pair prepares a fresh statement and
runs both provers, alternating which goes first. It stops if the two proofs differ or yours
does not verify, since the evaluator rejects both. It prints each run's time and peak memory,
then the time ratio with a 95% interval and, when a prover marks where its phases start with
stderr lines `pvfast-phase NAME` (as the evaluator reads them), each phase's median time.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PIE = "crates/privacy_prove/test_data/privacy_tx_cairo_pie.zip"
ECHO = ("crates/cairo-program-runner-lib/resources/compiled_programs/test_programs/"
        "simple_output_compiled.json")
RELEASE = "target/release"
GIB = 1 << 30
CAPS_GIB = (10, 8, 6, 4)
# Two-sided 95% Student t quantiles for 1 to 30 degrees of freedom.
T95 = (12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
       2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
       2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042)
# time -l on macOS reports the peak footprint (what iOS enforces) or max RSS in bytes; GNU
# time -v reports max RSS in KiB.
# A prover's phase markers, the grammar the evaluator stamps: one stderr line each.
PHASE_MARKER = re.compile(rb"pvfast-phase ([a-z][a-z0-9_]{0,31})")
PEAK_PATTERNS = ((r"(\d+)\s+peak memory footprint", 1),
                 (r"(\d+)\s+maximum resident set size", 1),
                 (r"Maximum resident set size \(kbytes\): (\d+)", 1024))


def peak_bytes(report: str) -> int | None:
    for pattern, scale in PEAK_PATTERNS:
        match = re.search(pattern, report)
        if match:
            return int(match.group(1)) * scale
    return None


def timer(program: str | None = None) -> list[str] | None:
    """The time command that reports each run's peak: `program` when given, else /usr/bin/time,
    then gtime or time on PATH (GNU time installed without root, or as Homebrew names it), with
    -l on macOS and -v for GNU time. None when none of them reports a peak."""
    flag = "-l" if sys.platform == "darwin" else "-v"
    found = [program] if program else ["/usr/bin/time", shutil.which("gtime"), shutil.which("time")]
    for candidate in dict.fromkeys(path for path in found if path):
        try:
            probe = subprocess.run([candidate, flag, "true"], capture_output=True, text=True)
        except OSError:
            continue
        if peak_bytes(probe.stderr) is not None:
            return [candidate, flag]
    return None


def build_flags(tree: Path) -> list[str] | None:
    """The RUSTFLAGS cargo built `tree`'s privacy_prove_stdout with, read from the build record
    of the copy in target/release/deps that the binary is; None when cargo left no record of it.
    On 2026-10-11 a participant's candidates were built without the frontier's flags for an
    afternoon and every time ratio read about 25% slow; peaks were unaffected."""
    binary = tree / RELEASE / "privacy_prove_stdout"
    try:
        built = binary.stat()
        for copy in sorted((tree / RELEASE / "deps").glob("privacy_prove_stdout-*")):
            if copy.suffix or copy.stat().st_size != built.st_size:
                continue
            if (copy.stat().st_ino != built.st_ino
                    and copy.read_bytes() != binary.read_bytes()):
                continue
            build = copy.name.rsplit("-", 1)[1]
            record = (tree / RELEASE / ".fingerprint" / f"privacy-prove-{build}"
                      / "bin-privacy_prove_stdout.json")
            flags = json.loads(record.read_text()).get("rustflags")
            return flags if isinstance(flags, list) else None
    except (OSError, ValueError):
        return None
    return None


def prepare(tools: Path, work: Path) -> tuple[Path, Path]:
    statement, preimage = work / "pair.json", work / "pair.preimage.json"
    statement.unlink(missing_ok=True)  # the preparer refuses to overwrite its output
    done = subprocess.run([str(tools / RELEASE / "privacy_prepare_input"), str(tools / PIE),
                           str(tools / ECHO), os.urandom(16).hex(), str(statement)],
                          capture_output=True, text=True)
    if done.returncode != 0:
        sys.exit(f"privacy_prepare_input failed:\n{done.stderr[-2000:]}")
    with statement.open("rb") as handle:
        preimage.write_text(json.dumps(json.loads(handle.readline())["output_preimage"]))
    return statement, preimage


def phase_seconds(starts: list[tuple[str, float]], end: float) -> dict[str, float]:
    """Seconds from each phase marker to the next (the last one to the prover's exit), summed
    per phase: a phase marked twice counts both stretches."""
    durations: dict[str, float] = {}
    for (name, start), (_next, stop) in zip(starts, [*starts[1:], ("", end)]):
        durations[name] = durations.get(name, 0.0) + max(0.0, stop - start)
    return durations


def prove(binary: Path, statement: Path, proof: Path,
          time_command: list[str] | None) -> tuple[float, int | None, dict[str, float]]:
    command = (time_command or []) + [str(binary), str(statement)]
    starts: list[tuple[str, float]] = []
    report: list[bytes] = []
    with proof.open("wb") as out:
        start = time.perf_counter()
        process = subprocess.Popen(command, stdout=out, stderr=subprocess.PIPE)
        assert process.stderr is not None
        # Each marker is timed as it arrives; the rest of stderr is the time report.
        for line in process.stderr:
            marker = PHASE_MARKER.fullmatch(line.rstrip(b"\n"))
            if marker:
                starts.append((marker.group(1).decode("ascii"), time.perf_counter() - start))
            else:
                report.append(line)
        returncode = process.wait()
        seconds = time.perf_counter() - start
    text = b"".join(report).decode(errors="replace")
    if returncode != 0:
        sys.exit(f"{binary} failed:\n{text[-2000:]}")
    return seconds, peak_bytes(text) if time_command else None, phase_seconds(starts, seconds)


def verified(tools: Path, proof: Path, preimage: Path) -> bool:
    done = subprocess.run([str(tools / RELEASE / "privacy_verify"), str(proof), str(preimage)],
                          capture_output=True, text=True)
    return done.stdout.startswith("PRIVACY_VERIFY\tACCEPTED")


def ratio_interval(ratios: list[float]) -> tuple[float, float, float]:
    """Geometric mean of the pair ratios with a 95% t interval on their logs."""
    logs = [math.log(value) for value in ratios]
    mean = statistics.fmean(logs)
    if len(logs) < 2:
        return math.exp(mean), math.nan, math.nan
    quantile = T95[len(logs) - 2] if len(logs) <= len(T95) + 1 else 1.96
    half = quantile * statistics.stdev(logs) / math.sqrt(len(logs))
    return math.exp(mean), math.exp(mean - half), math.exp(mean + half)


def gib(value: int | None) -> str:
    return "  n/a" if value is None else f"{value / GIB:5.2f}"


def run_pair(label: str, first: str, tools: Path, candidate: Path, work: Path,
             time_command: list[str] | None) -> dict:
    statement, preimage = prepare(tools, work)
    runs = {}
    for who in (first, "yours" if first == "frontier" else "frontier"):
        binary = tools / RELEASE / "privacy_prove_stdout" if who == "frontier" else candidate
        runs[who] = prove(binary, statement, work / f"{who}.bin", time_command)
    if (work / "frontier.bin").read_bytes() != (work / "yours.bin").read_bytes():
        sys.exit(f"{label}: your proof differs from the frontier's; the evaluator rejects it")
    if not verified(tools, work / "yours.bin", preimage):
        sys.exit(f"{label}: your proof does not verify; the evaluator rejects it")
    (base_s, base_peak, base_phases), (cand_s, cand_peak, cand_phases) = runs["frontier"], runs["yours"]
    print(f"{label:8}  frontier {base_s:6.2f} s {gib(base_peak)} GiB  "
          f"yours {cand_s:6.2f} s {gib(cand_peak)} GiB  ratio {cand_s / base_s:.4f}  "
          "identical, verified", flush=True)
    return {"ratio": cand_s / base_s, "base_peak": base_peak, "cand_peak": cand_peak,
            "base_phases": base_phases, "cand_phases": cand_phases}


def phase_lines(rows: list[dict]) -> list[str]:
    """Each marked phase's median time on both sides, in the order the phases first appear;
    nothing when neither prover marks its phases."""
    names = list(dict.fromkeys(name for row in rows for side in ("base_phases", "cand_phases")
                               for name in row.get(side, {})))
    if not names:
        return []
    width = max(len(name) for name in names)
    lines = ["phases (median seconds from each `pvfast-phase` marker to the next):"]
    for name in names:
        base = [row["base_phases"][name] for row in rows if name in row.get("base_phases", {})]
        mine = [row["cand_phases"][name] for row in rows if name in row.get("cand_phases", {})]
        cells = [f"frontier {statistics.median(base):6.2f} s" if base else "frontier  unmarked",
                 f"yours {statistics.median(mine):6.2f} s" if mine else "yours  unmarked"]
        if base and mine:
            cells.append(f"{statistics.median(mine) / statistics.median(base) - 1:+.1%}")
        lines.append(f"  {name:{width}}  " + "  ".join(cells))
    return lines


def peak_line(who: str, peaks: list[int]) -> str:
    return (f"{who} {statistics.median(peaks) / GIB:.2f} GiB "
            f"(range {min(peaks) / GIB:.2f} to {max(peaks) / GIB:.2f})")


def host_cautions(pairs: int, system: str | None = None, machine: str | None = None) -> list[str]:
    """What keeps this run from predicting the evaluator: another kind of machine, or too few
    pairs. On 2026-10-15 a 4-pair 0.875 on an arm64 laptop read 1.000 on the evaluator."""
    system = system or platform.system()
    machine = machine or platform.machine()
    cautions = []
    if system != "Linux" or machine.lower() not in ("x86_64", "amd64"):
        cautions.append(f"this host is {system} {machine}; the evaluator is Linux x86-64 with AVX2 "
                        "and 16 cores, and ratios do not carry over between them: screen on an "
                        "x86-64 Linux host before you spend a job")
    if pairs < 10:
        cautions.append(f"{pairs} pair{'' if pairs == 1 else 's'} cannot tell a 1% change from noise; run at least 10 (the "
                        "evaluator times 12 clean pairs in each of two sessions)")
    return cautions


def summarize(rows: list[dict]) -> None:
    ratio, low, high = ratio_interval([row["ratio"] for row in rows])
    interval = f"95% interval {low:.4f} to {high:.4f}" if len(rows) > 1 else "one pair, no interval"
    print(f"\ntime ratio {ratio:.4f} ({interval}) over {len(rows)} pairs")
    for caution in host_cautions(len(rows)):
        print(f"caution: {caution}")
    for line in phase_lines(rows):
        print(line)
    base = [row["base_peak"] for row in rows if row["base_peak"] is not None]
    mine = [row["cand_peak"] for row in rows if row["cand_peak"] is not None]
    if not mine:
        print("peak memory: n/a (needs a time that reports a peak: GNU time on Linux; "
              "pass --time PATH when it is not /usr/bin/time, gtime or time on PATH)")
        return
    # The same binary's peak moves between runs, by several percent on a busy machine:
    # read the ranges before the medians.
    fits = [f"{cap} GiB" for cap in CAPS_GIB if statistics.median(mine) <= cap * GIB]
    print(f"median peak: {peak_line('frontier', base)}, {peak_line('yours', mine)}, "
          f"{statistics.median(mine) / statistics.median(base) - 1:+.1%}; "
          f"fits: {', '.join(fits) or 'no cap'}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--tools", type=Path, required=True,
                        help="frontier checkout built with the three harness binaries")
    parser.add_argument("--candidate", type=Path, required=True,
                        help="your checkout, built with privacy_prove_stdout")
    parser.add_argument("--pairs", type=int, default=10)
    parser.add_argument("--time", dest="time_program",
                        help="the time program that reports each run's peak, when it is not "
                             "/usr/bin/time, gtime or time on PATH (GNU time on Linux)")
    arguments = parser.parse_args()
    candidate = arguments.candidate / RELEASE / "privacy_prove_stdout"
    for binary in ("privacy_prepare_input", "privacy_prove_stdout", "privacy_verify"):
        if not (arguments.tools / RELEASE / binary).is_file():
            sys.exit(f"missing {arguments.tools / RELEASE / binary}: build pf-tools first")
    if not candidate.is_file():
        sys.exit(f"missing {candidate}: build your prover first")
    frontier_flags, your_flags = build_flags(arguments.tools), build_flags(arguments.candidate)
    if None not in (frontier_flags, your_flags) and frontier_flags != your_flags:
        sys.exit(f"your prover was built with RUSTFLAGS {' '.join(your_flags) or '(none)'}, the "
                 f"frontier's with {' '.join(frontier_flags) or '(none)'}; the time ratio would "
                 "measure the flags, not your patch. Rebuild your prover with the frontier's "
                 "RUSTFLAGS, as in the brief's \"Measure locally\".")
    time_command = timer(arguments.time_program)
    if arguments.time_program and time_command is None:
        sys.exit(f"{arguments.time_program} does not report a peak: pass GNU time (-v) on Linux "
                 "or the system time (-l) on macOS")
    for caution in host_cautions(arguments.pairs):
        print(f"caution: {caution}")
    load, cpus = os.getloadavg()[0], os.cpu_count() or 1
    if load > cpus:
        print(f"warning: load average {load:.0f} on {cpus} CPUs; times and peaks will be noisy")
    # Statements are large: keep them next to the checkouts, one pair at a time.
    with tempfile.TemporaryDirectory(prefix="measure-", dir=Path.cwd()) as scratch:
        # The first proofs after a build run cold; the evaluator also warms up before timing.
        run_pair("warm-up", "frontier", arguments.tools, candidate, Path(scratch), time_command)
        rows = [run_pair(f"pair {index + 1}", "frontier" if index % 2 == 0 else "yours",
                         arguments.tools, candidate, Path(scratch), time_command)
                for index in range(arguments.pairs)]
    summarize(rows)


if __name__ == "__main__":
    main()
