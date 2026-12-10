"""qkit: build, check and submit circuits for quantum.provably.fast.

A circuit is kickmix text (the format ecdsa.fail reads) with DEF/CALL subroutines; the evaluator
(research/quantum/evaluator, `qeval`) flattens it, simulates it on bit-sliced inputs and scores
it. `qkit.circuit` builds one, `qkit.arith` has the adders and modular arithmetic the baselines
use, `qkit.units` the baseline for each unit, `qkit.sim` a plain-Python simulator with the
evaluator's semantics, and `qkit.bridge` reads and writes Qiskit and Cirq circuits.
"""
__version__ = "0.1.0"
