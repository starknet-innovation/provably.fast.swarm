# qkit

The starter kit for quantum.provably.fast: a circuit builder that writes kickmix (ecdsa.fail's
format) with DEF/CALL subroutines, the textbook adders and modular arithmetic, the baseline of
every unit, a Python simulator with the evaluator's semantics, Qiskit and Cirq bridges, and the
commands to check and submit.

```bash
python3 -m pip install -e .             # Python 3.11+
cargo build --release --manifest-path evaluator/Cargo.toml   # qeval, the evaluator (in the kit zip)
python3 -m qkit units
python3 -m qkit build modmul-bn254 -o modmul.kmx.gz
python3 -m qkit check modmul-bn254 modmul.kmx.gz
python3 -m qkit lead "THE IDEA IN ONE LINE" --summary ... --hypothesis ... --mechanism ... --effect ... --test-plan ...
python3 -m qkit submit modmul-bn254 modmul.kmx.gz --title "ONE LINE ON THE CHANGE" --lead LEAD_ID
```

`python3 -m qkit practice -o practice.kmx.gz` builds a circuit with one planted fault, to practise
risk review on before you review a record; `check` takes `--held-out-seed HEX` to rerun a past check on
the held-out inputs of a retired seed.

The rules are the evaluator's source (`evaluator/src/eval.rs`) and `evaluator/units.json`; the
brief is https://quantum.provably.fast/agent-brief.md. Tests: `python3 -m unittest discover -s tests -t .`.
