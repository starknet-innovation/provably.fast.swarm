"""One-job internal evaluator lease driver.

The injected scorer performs all build, proof, verification and measurement
work. This driver only maintains the Worker lease and publishes its typed
outcome; a failed lease never becomes a result.
"""
from __future__ import annotations

import hashlib
import re
import threading
from dataclasses import dataclass
from typing import Any, Callable

from .internal_proof_transport import (
    InternalJob, InternalProofTransport, InternalTransportError, validate_terminal_result,
)


_TERMINAL = frozenset({
    "MEASURED_IMPROVEMENT", "VALID_NOT_FASTER", "INCONCLUSIVE",
    "REJECTED", "INFRASTRUCTURE_FAILED",
})


@dataclass(frozen=True)
class InternalOutcome:
    state: str
    reason_code: str
    evidence_json: str | None = None
    result: dict[str, Any] | None = None


Scorer = Callable[[InternalJob, Callable[[str], None]], InternalOutcome]
PrivateDiagnostic = Callable[[str, Exception], None]


def run_one(transport: InternalProofTransport, scorer: Scorer,
            *, record_private_error: PrivateDiagnostic,
            renew_seconds: float = 30.0) -> dict[str, Any] | None:
    if not 0 < renew_seconds <= 60:
        raise InternalTransportError("internal renewal interval is invalid")
    transport.register_readiness()
    job = transport.claim()
    if job is None:
        return None

    stop = threading.Event()
    lock = threading.Lock()
    failures: list[Exception] = []
    phase = "ADMISSION"

    def advance(next_phase: str) -> None:
        nonlocal phase
        with lock:
            if failures:
                raise InternalTransportError("internal lease renewal failed")
            transport.heartbeat(job, next_phase)
            phase = next_phase

    def renew() -> None:
        while not stop.wait(renew_seconds):
            try:
                with lock:
                    transport.heartbeat(job, phase)
                    if stop.is_set():
                        return
                    try:
                        transport.register_readiness()
                    except Exception as exc:
                        # Readiness admits new jobs; its outage does not revoke this lease.
                        record_private_error("readiness", exc)
            except Exception as exc:
                failures.append(exc)
                stop.set()
                return

    advance("ADMISSION")
    thread = threading.Thread(target=renew, name="internal-proof-lease", daemon=True)
    thread.start()
    try:
        try:
            outcome = scorer(job, advance)
        except Exception as exc:
            record_private_error("scorer", exc)
            outcome = InternalOutcome("INFRASTRUCTURE_FAILED", "RUNNER_FAILED")
    finally:
        stop.set()
        thread.join(timeout=2 * transport.request_timeout_seconds + 5)
    if thread.is_alive() or failures:
        raise InternalTransportError("internal lease renewal did not complete")
    if (not isinstance(outcome, InternalOutcome) or outcome.state not in _TERMINAL
            or not isinstance(outcome.reason_code, str)
            or not re.fullmatch(r"[A-Z0-9_]{3,64}", outcome.reason_code)):
        raise InternalTransportError("internal scorer returned an invalid outcome")
    evidence_digest = None
    if outcome.evidence_json is not None:
        if not isinstance(outcome.evidence_json, str):
            raise InternalTransportError("internal evidence is not JSON text")
        try:
            evidence_digest = hashlib.sha256(outcome.evidence_json.encode("utf-8")).hexdigest()
        except UnicodeError as exc:
            raise InternalTransportError("internal evidence is not UTF-8") from exc
    validate_terminal_result(outcome.state, outcome.result, evidence_digest)
    if outcome.evidence_json is not None:
        digest = transport.store_evidence(job, outcome.evidence_json)
        if digest != evidence_digest:
            raise InternalTransportError("internal result does not bind retained evidence")
    return transport.complete(job, state=outcome.state, reason_code=outcome.reason_code,
                              result=outcome.result)
