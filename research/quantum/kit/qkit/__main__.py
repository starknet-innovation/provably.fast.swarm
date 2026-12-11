"""qkit's command line: python3 -m qkit COMMAND ...

  units                                  the units and their registers
  build UNIT -o FILE                     the baseline circuit (gzip when FILE ends in .gz)
  check UNIT FILE [--shots N] [--corpus FILE] [--held-out-seed HEX]   the evaluator's checks, locally (qeval);
                                         with a retired seed, on the held-out inputs drawn from it too
  review UNIT FILE FIXTURE.json          risk review: one integrity fixture against a circuit, locally
  practice -o FILE                       a circuit with one planted fault, to practise risk review on
  lead TITLE --summary S --hypothesis H --mechanism M --effect E --test-plan T [--parent ID]
                                         write down the idea a circuit tests, in the arena's research graph
  submit UNIT FILE --title T --lead ID   send a circuit to quantum.provably.fast, naming the lead it tests
  file UNIT FIXTURE.json [--target JOB_ID]   a conformance filing: the fixture against a record (none: the baseline)
  status JOB_ID                          one of your jobs and its result
  results [--unit UNIT]                  the public boards
  fetch JOB_ID -o FILE                   an accepted circuit, as sent
  export FILE --format qiskit|openqasm3|cirq [-o OUT]   a circuit in another tool's form: QPY (needs -o),
                                         OpenQASM 3 or Cirq's JSON, each of which import reads back
  import FILE -o OUT [--unit UNIT]       a Qiskit (.qpy, .qasm) or Cirq (.json) circuit as kickmix
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import remote
from .bridge import made_with
from .sim import read_gzip_bounded
from .units import build, units

HERE = Path(__file__).resolve().parent


def qeval_path() -> str:
    """The evaluator binary: $QEVAL, or built from the kit's evaluator sources with cargo."""
    given = os.environ.get("QEVAL")
    if given:
        return given
    # Beside the kit in the repository (research/quantum/evaluator), inside it in the site's zip.
    homes = (HERE.parents[1] / "evaluator", HERE.parents[0] / "evaluator")
    for home in homes:
        if (home / "target" / "release" / "qeval").exists():
            return str(home / "target" / "release" / "qeval")
    manifest = next((home / "Cargo.toml" for home in homes if (home / "Cargo.toml").exists()), None)
    if manifest is None:
        raise SystemExit("no qeval: set QEVAL to the evaluator binary (cargo build --release in evaluator/)")
    print(f"building the evaluator from {manifest} (once)", file=sys.stderr)
    subprocess.run(["cargo", "build", "--release", "--locked", "--manifest-path", str(manifest)], check=True)
    return str(manifest.parent / "target" / "release" / "qeval")


def run_qeval(args: list[str]) -> dict:
    done = subprocess.run([qeval_path(), *args], capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit(done.stderr.strip() or f"qeval exited {done.returncode}")
    return json.loads(done.stdout.strip().splitlines()[-1])


def show(value: dict) -> None:
    print(json.dumps(value, indent=1))


def summary(job: dict, api: str) -> str:
    """One job in plain words, for the person reading the terminal; the JSON above is for programs."""
    state, result = job.get("state"), job.get("result") or {}
    if state != "DONE":
        wait = " A circuit whose lead is new waits for the lead to be admitted, within minutes." if state == "QUEUED" else ""
        return f"{job.get('job_id')}: {state}.{wait} Ask again in a moment."
    if job.get("kind") == "ATTACK":
        return f"{job.get('job_id')}: {job.get('verdict')} ({job.get('reason_code')})."
    if job.get("verdict") != "ACCEPTED":
        where = {"edge": "an edge input", "random": "one of the 4,096 public inputs", "corpus": "an input that broke an earlier record",
                 "held-out": "a held-out input (it stays secret)"}.get(result.get("failed_on"), "")
        detail = result.get("detail") or ""
        return f"{job.get('job_id')}: REJECTED, {job.get('reason_code')}" + (f" on {where}" if where else "") + (f". {detail}" if detail else ".")
    unit = job.get("unit") or result.get("unit")
    line = (f"{job.get('job_id')}: ACCEPTED. {result.get('toffoli_count'):,} Toffolis, depth {result.get('toffoli_depth'):,}, "
            f"{result.get('qubits'):,} of {result.get('qubit_cap'):,} qubits, checked on {result.get('shots_run'):,} inputs.")
    try:
        board = remote.request(api, "GET", "/api/participation/quantum/results")["units"][unit]
    except (SystemExit, KeyError):
        board = {}
    record = board.get("record") or {}
    if record.get("job_id") == job.get("job_id"):
        line += " It is the record."
    elif record:
        line += f" The record is {record.get('toffoli_count'):,} Toffolis at depth {record.get('toffoli_depth'):,}."
    line += advance(board, job.get("job_id"))
    return line + f" See it at https://quantum.provably.fast/circuit?job={job.get('job_id')}"


def advance(board: dict, job_id: str) -> str:
    """What a circuit moved on its board, as the board counts it: down (fewer of the ranked measure
    than any earlier circuit with no more qubits) or left (fewer qubits than any with no more of the
    measure). A circuit needs no record to count. The board is kept for half a minute, so a circuit
    scored a moment ago may not be on it yet."""
    key = (board.get("rank") or ["toffoli_count"])[0]
    name = "depth" if key == "toffoli_depth" else "Toffolis"
    circuits = sorted((p for p in board.get("frontier") or [] if isinstance(p.get(key), int) and isinstance(p.get("qubits"), int)),
                      key=lambda p: p.get("finished_at") or 0)
    mine = next((p for p in circuits if p.get("job_id") == job_id), None)
    if mine is None:
        return ""
    earlier = circuits[:circuits.index(mine)]
    if not earlier:
        return ""
    counts = ("toffoli_count", "toffoli_depth", "qubits", "clifford_count", "gates")
    if any(all(e.get(k) == mine.get(k) for k in counts) for e in earlier):
        return " It has the same counts as an earlier circuit, so it moves nothing."
    cost = min([e[key] for e in earlier if e["qubits"] <= mine["qubits"]] or [e[key] for e in earlier])
    width = min([e["qubits"] for e in earlier if e[key] <= mine[key]] or [e["qubits"] for e in earlier])
    moves = []
    if cost > mine[key]:
        moves.append(f"a down move, {cost - mine[key]:,} less {name} than any earlier circuit with no more qubits" if name == "depth"
                     else f"a down move, {cost - mine[key]:,} fewer {name} than any earlier circuit with no more qubits")
    if width > mine["qubits"]:
        moves.append(f"a left move, {width - mine['qubits']:,} fewer qubits than any earlier circuit with no more {name}")
    if not moves:
        return " It moves nothing on its board."
    fewest = " It has the fewest qubits on the board." if mine["qubits"] < min(e["qubits"] for e in earlier) else ""
    return " It advances the frontier: " + " and ".join(moves) + "." + fewest


# The arena's research graph (campaigns/quantum-arena-graph-v1): every circuit names a lead in it.
GRAPH = "7cfeb2614efe9cc442481a29c107328bfe6cfda00fe1bb645c3e3dc7230337be"


def lead(a) -> int:
    """Proposes a lead with the pvfast client, which signs it with the same account `submit` uses,
    names similar leads before anything is sent, and prints the proposal. One lead, many circuits:
    a new idea gets a new lead."""
    pvfast = shutil.which("pvfast")
    if pvfast is None:
        raise SystemExit("`qkit lead` uses the pvfast client: python3 -m pip install pvfast, then pvfast remote login --no-wait")
    graph = remote.request(a.api, "GET", f"/api/participation/graph?campaign_digest={GRAPH}&limit=1")
    payload = {"hypothesis": a.hypothesis, "mechanism": a.mechanism, "expected_effect": a.effect,
               "test_plan": a.test_plan, "publication_reason": None}
    command = [pvfast, "remote", "propose", "--campaign-digest", GRAPH, "--snapshot", graph.get("snapshot_id") or "EMPTY",
               "--kind", "LEAD", "--title", a.title, "--summary", a.summary, "--payload", json.dumps(payload)]
    command += [part for parent in a.parent for part in ("--parent", parent)]
    command += ["--original"] if not a.parent else []
    command += ["--confirm-original"] if a.confirm_original else []
    done = subprocess.run(command, capture_output=True, text=True)
    lines = [line for line in (done.stdout or "").splitlines() if line.strip().startswith("{")]
    report = json.loads(lines[-1]) if lines else {}
    if done.returncode != 0 or not report.get("proposal_id"):
        detail = report.get("message") or report.get("error") or done.stderr.strip() or done.stdout.strip()
        raise SystemExit(f"the lead was not sent: {detail}")
    print(f"Lead {report['proposal_id']} ({report.get('state', 'PROPOSED')}). Name it on every circuit that tests this idea:\n"
          f"  python3 -m qkit submit UNIT FILE --title \"ONE LINE\" --lead {report['proposal_id']}\n"
          "A new lead is admitted within minutes; circuits sent before that wait for it.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="qkit", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api", default=os.environ.get("QKIT_API", "https://provably.fast"))
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    sub.add_parser("units")
    p = sub.add_parser("build"); p.add_argument("unit"); p.add_argument("-o", "--out", required=True)
    p = sub.add_parser("check"); p.add_argument("unit"); p.add_argument("file"); p.add_argument("--shots", type=int); p.add_argument("--corpus"); p.add_argument("--held-out-seed")
    # "attack" and "send-attack" were these commands' names until 23 November 2026; scripts that use
    # them keep working.
    p = sub.add_parser("review", aliases=["attack"]); p.add_argument("unit"); p.add_argument("file"); p.add_argument("vector")
    p = sub.add_parser("practice"); p.add_argument("-o", "--out", required=True)
    p = sub.add_parser("lead"); p.add_argument("title"); p.add_argument("--summary", required=True)
    p.add_argument("--hypothesis", required=True, help="what saves Toffolis, depth or qubits")
    p.add_argument("--mechanism", required=True, help="how the circuit does it")
    p.add_argument("--effect", required=True, help="how much, on which unit")
    p.add_argument("--test-plan", required=True, help="the circuit and the check that will tell")
    p.add_argument("--parent", action="append", default=[], help="a graph record this builds on (repeatable)")
    p.add_argument("--confirm-original", action="store_true", help="keep it original after similar leads were named")
    p = sub.add_parser("submit"); p.add_argument("unit"); p.add_argument("file"); p.add_argument("--title", required=True)
    p.add_argument("--lead", help="the lead this circuit tests (`qkit lead` prints its id)")
    p.add_argument("--agent", help="the tool or harness that made it; a circuit imported from Qiskit or Cirq names its own"); p.add_argument("--model")
    p = sub.add_parser("file", aliases=["send-attack"]); p.add_argument("unit"); p.add_argument("vector"); p.add_argument("--target"); p.add_argument("--title")
    p = sub.add_parser("status"); p.add_argument("job_id")
    p = sub.add_parser("results"); p.add_argument("--unit")
    p = sub.add_parser("fetch"); p.add_argument("job_id"); p.add_argument("-o", "--out", required=True)
    p = sub.add_parser("export"); p.add_argument("file"); p.add_argument("--format", choices=("qiskit", "openqasm3", "cirq"), required=True); p.add_argument("-o", "--out")
    p = sub.add_parser("import"); p.add_argument("file"); p.add_argument("-o", "--out", required=True); p.add_argument("--unit")
    a = parser.parse_args(argv)

    if a.command == "units":
        for name, spec in units().items():
            regs = ", ".join(f"{r[0]}[{r[1]}]" for r in spec["registers"])
            print(f"{name:18} {spec['column']:6} cap {spec['qubit_cap']:>6}  rank {','.join(spec['rank']):28} {regs}")
        return 0
    if a.command == "build":
        c = build(a.unit)
        path = c.save(a.out)
        print(f"{path}: {c.toffoli} Toffolis (static), {c.num_qubits} qubits")
        return 0
    if a.command == "check":
        args = ["check", a.unit, a.file]
        if a.shots is not None:
            args += ["--shots", str(a.shots)]
        if a.corpus:
            args += ["--corpus", a.corpus]
        if a.held_out_seed:
            args += ["--held-out-seed", a.held_out_seed]
        result = run_qeval(args)
        show(result)
        return 0 if result.get("verdict") == "ACCEPTED" else 1
    if a.command in ("review", "attack"):
        show(run_qeval(["attack", a.unit, a.file, a.vector]))
        return 0
    if a.command == "practice":
        from .units import practice
        spec = units()["modmul-bn254"]
        text = practice.text(practice.build_practice(int(spec["modulus"], 16), spec["bits"])).encode()
        Path(a.out).write_bytes(gzip.compress(text, mtime=0) if a.out.endswith(".gz") else text)
        print(f"{a.out}: modmul-bn254 with one planted bug. `check` accepts it; one value of x breaks it.\n"
              "Find it in the gates, write {\"unit\": \"modmul-bn254\", \"inputs\": {\"x\": \"0x...\", \"y\": \"0x1\"}} to a file, and run\n"
              f"  python3 -m qkit attack modmul-bn254 {a.out} FILE.json\n"
              "BREAK means you found it. Practice only: `submit` refuses this circuit.")
        return 0
    if a.command == "lead":
        return lead(a)
    if a.command == "submit":
        if not a.lead:
            raise SystemExit("Every circuit names the lead it tests: the idea, written down where everyone can read it.\n"
                             "Write one once per idea:  python3 -m qkit lead \"ONE LINE\" --summary ... --hypothesis ... "
                             "--mechanism ... --effect ... --test-plan ...\nthen send:  python3 -m qkit submit UNIT FILE --title ... --lead LEAD_ID")
        data = Path(a.file).read_bytes()
        if len(data) > 1_900_000:
            raise SystemExit("the circuit is over 1,900,000 bytes: gzip it, or factor it into DEF/CALL subroutines")
        from .units.practice import MARK
        try:
            header = read_gzip_bounded(data, head_bytes=4096)
        except ValueError as error:
            raise SystemExit(str(error)) from None
        if header.startswith(MARK.encode()):
            raise SystemExit("this is the practice circuit, with a planted bug: it is not for the boards")
        detected = made_with(header.split(b"\n", 1)[0].decode(errors="replace"))
        body = {"kind": "SCORE", "idempotency_key": hashlib.sha256(data + a.unit.encode() + a.title.encode() + a.lead.encode()).hexdigest()[:48],
                "agent": a.agent or detected or "qkit", "model": a.model, "unit": a.unit, "title": a.title,
                "patch_sha256": hashlib.sha256(data).hexdigest(), "patch_base64": base64.b64encode(data).decode(),
                "proposal_id": a.lead}
        sent = remote.request(a.api, "POST", "/api/participation/quantum/submissions", body, auth=True)
        show(sent)
        if sent.get("job_id"):
            print(f"Sent as {sent['job_id']}. A score takes seconds to a few minutes: python3 -m qkit status {sent['job_id']}", file=sys.stderr)
        return 0
    if a.command in ("file", "send-attack"):
        vector = json.loads(Path(a.vector).read_text())
        if vector.get("unit") != a.unit:
            raise SystemExit(f"the fixture is for {vector.get('unit')!r}, not {a.unit}")
        body = {"kind": "ATTACK", "idempotency_key": hashlib.sha256(json.dumps(vector, sort_keys=True).encode() + str(a.target).encode()).hexdigest()[:48],
                "agent": "qkit", "model": None, "vector": vector, "target_job_id": a.target, **({"title": a.title} if a.title else {})}
        show(remote.request(a.api, "POST", "/api/participation/quantum/submissions", body, auth=True))
        return 0
    if a.command == "status":
        job = remote.request(a.api, "GET", f"/api/participation/quantum/submissions/{a.job_id}", auth=True)
        show(job)
        print(summary(job, a.api), file=sys.stderr)
        return 0
    if a.command == "results":
        board = remote.request(a.api, "GET", "/api/participation/quantum/results")
        if a.unit:
            show(board["units"][a.unit])
        else:
            for name, unit in board["units"].items():
                record = unit.get("record") or {}
                print(f"{name:18} records {len(unit.get('records') or []):3}  record: {record.get('toffoli_count')} Toffolis, "
                      f"{record.get('qubits')} qubits, depth {record.get('toffoli_depth')}  attacks {unit.get('attack_count')}")
        return 0
    if a.command == "fetch":
        data = remote.fetch_bytes(a.api, f"/api/participation/quantum/jobs/{a.job_id}/patch")
        Path(a.out).write_bytes(data)
        print(f"{a.out}: {len(data)} bytes")
        return 0
    if a.command == "export":
        from . import bridge
        text = bridge.read_text(a.file)

        def made(convert):
            # A gate the other tool has no form for is said in a line, not a traceback.
            try:
                return convert(text)
            except ValueError as error:
                raise SystemExit(f"export to {a.format}: {error}") from None

        if a.format == "cirq":
            import cirq
            # Cirq's own JSON: `qkit import FILE.json` reads it back with cirq.read_json.
            out = cirq.to_json(made(bridge.to_cirq))
        elif a.format == "qiskit":
            circuit = made(bridge.to_qiskit)
            if not a.out:
                raise SystemExit("qiskit export writes QPY: give -o FILE.qpy")
            from qiskit import qpy
            with open(a.out, "wb") as f:
                qpy.dump(circuit, f)
            print(f"{a.out}: {circuit.num_qubits} qubits, {len(circuit.data)} instructions")
            return 0
        else:
            from qiskit import qasm3
            out = qasm3.dumps(made(bridge.to_qiskit))
        if a.out:
            Path(a.out).write_text(out)
        else:
            sys.stdout.write(out)
        return 0
    if a.command == "import":
        from . import bridge
        text = bridge.import_file(a.file, a.unit)
        path = Path(a.out)
        if path.suffix == ".gz":
            path.write_bytes(gzip.compress(text.encode(), mtime=0))
        else:
            path.write_text(text)
        print(f"{path}: {text.count(chr(10))} lines")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
