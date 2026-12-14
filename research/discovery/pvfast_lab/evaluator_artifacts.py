"""Bounded evidence transport contract shared by the runner and dispatcher."""
from pathlib import PurePosixPath
from typing import Any

from .core import ORACLE_MAX_RAW_SAMPLE_BYTES


MAX_PRIVATE_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_ORACLE_SAMPLE_BYTES = ORACLE_MAX_RAW_SAMPLE_BYTES
MAX_PRIVATE_ARTIFACT_COUNT = 256
MAX_PRIVATE_ARTIFACT_TOTAL_BYTES = MAX_ORACLE_SAMPLE_BYTES + 256 * 1024 * 1024


def private_artifact_limit(name: str) -> int:
    """Evidence transport invariant: only the corpus gets the oracle's raw cap.

    Callers must separately validate canonical paths, ownership and digests,
    and enforce the 896 MiB aggregate and unchanged 256-file bounds. The 640 MiB
    raw cap also covers rejected candidates' larger, protocol-valid responses.
    """
    parts = PurePosixPath(name).parts
    if (len(parts) == 3 and parts[0] == "candidate-evidence"
            and parts[1] not in {".", ".."}
            and parts[2] == "oracle-protocol-samples.bin"):
        return MAX_ORACLE_SAMPLE_BYTES
    return MAX_PRIVATE_ARTIFACT_BYTES


def require_campaign_evidence_capacity(campaign: dict[str, Any]) -> None:
    """Capacity invariant: the full verification corpus must fit before execution.

    This checks transport support, never changes the oracle or truncates samples.
    """
    protocol = campaign.get("oracle_protocol")
    if protocol is None:
        return
    logs = protocol.get("verify_logs")
    if (not isinstance(logs, list) or not logs or len(logs) > 256
            or any(type(n) is not int or not 0 <= n <= 30 for n in logs)):
        raise ValueError("EVIDENCE_CAPACITY_INVALID_PROTOCOL")
    # The oracle retains inputs and both outputs, each four bytes per element.
    required = 3 * 4 * sum(1 << n for n in logs)
    if required > MAX_ORACLE_SAMPLE_BYTES:
        raise ValueError(
            f"EVIDENCE_CAPACITY_EXCEEDED: oracle samples require {required} bytes; "
            f"limit {MAX_ORACLE_SAMPLE_BYTES}"
        )
