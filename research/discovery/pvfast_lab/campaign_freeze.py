from __future__ import annotations

import base64
import copy
import datetime as dt
import difflib
import hashlib
import hmac
import json
import math
import os
import platform
import pwd
import re
import secrets
import stat
import struct
import tempfile
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Sequence

from .core import (
    ORACLE_CRATE_NAME,
    ORACLE_RUNNER_IDENTITY_FILES,
    DEFERRED_ORACLE_TIMING_MODES,
    PHASED_ORACLE_TIMING_MODES,
    STABLE_ORACLE_TIMING_MODES,
    CampaignError,
    InfrastructureError,
    _candidate_execution_workspace,
    _linux_cpu_topology_from_sysfs,
    _parse_canonical_oracle_salt,
    _timed_cpu_service_metrics,
    _validate_calibration_result_for_campaign,
    _verified_artifact_bytes,
    canonical_json_bytes,
    clean_environment,
    current_host_policy,
    edit_policy_digest,
    encode_pinned_runtime_request,
    expand_command,
    load_json,
    parse_snapshot_commitment,
    parse_run_completion,
    pinned_profile_worktree,
    prepare_isolated_cargo_home,
    run_command,
    runner_identity,
    selected_rustc_identity,
    sha256_bytes,
    sha256_file,
    stage_oracle_crate,
    validate_campaign,
    validate_v3_measurement_preflights,
    validate_result,
    worktree_content_identity,
)
from .oracle_worker import (
    OP_CONFIGURE_PINNED_RUNTIME,
    OP_IFFT,
    OP_PREPARED_FFT,
    OP_PREPARED_IFFT,
    OP_PRELOAD_FFT,
    OP_PRELOAD_IFFT,
    OP_RUN_PRELOADED_FFT,
    OP_RUN_PRELOADED_IFFT,
    OP_RUN_DEFERRED_FFT,
    OP_RUN_DEFERRED_IFFT,
    OP_FETCH_PRELOADED_FFT,
    OP_FETCH_PRELOADED_IFFT,
    OP_PREPARE_FFT,
    OP_PREPARE_IFFT,
    OracleRequest,
    generate_protocol_input,
    run_oracle_worker,
    transpose_simd_lanes,
)


CAMPAIGN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
SESSION_ID_RE = re.compile(r"^linux-x86-aa-(01|02|03)$")
PREVIEW_ID_RE = re.compile(r"^linux-x86-preview-01$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
X86_MACHINES = frozenset({"x86_64", "amd64"})
MIN_LOGICAL_CPUS = 16
# The qualified 64 GB host exposes about 61.3 GiB through MemTotal. Keep
# operating-system headroom while admitting that measured machine class.
MIN_MEMORY_BYTES = 60 * 1024**3
REVIEWED_BASE_CAMPAIGN_ID = "stwo-simd-kernel-v3"
REVIEWED_BASE_CAMPAIGN_DIGEST = (
    "902829db2d514dd977aa7c0653debf7c40992d9dba42acc196b84e64ae767b5a"
)
REVIEWED_SUCCESSOR_CAMPAIGN_ID = "stwo-simd-backend-v4"
REVIEWED_SUCCESSOR_CAMPAIGN_DIGEST = (
    "dd35eb7e78c6fd6e636e54737104dbb0fa7ee2ae15afbf7b279dc27953bc5037"
)
REVIEWED_STABLE_CAMPAIGN_ID = "stwo-simd-backend-v5"
REVIEWED_STABLE_CAMPAIGN_DIGEST = (
    "476f70f7307c4e0847dcfdf113667ce2ac999a9df3f7e7b7f09265c7e525f11b"
)
REVIEWED_DEFERRED_OUTPUT_CAMPAIGN_ID = "stwo-simd-backend-v6"
REVIEWED_DEFERRED_OUTPUT_CAMPAIGN_DIGEST = (
    "fd36cd6de8e163d2dfcb27ba3327db5369ca8c6950000065c49c8453f6276354"
)
REVIEWED_REQUEST_BOUND_CAMPAIGN_ID = "stwo-simd-backend-v7"
REVIEWED_REQUEST_BOUND_CAMPAIGN_DIGEST = (
    "5b7e8035f17803d3cab5dfde48a88c0b67ff6d4c9b2ebccae7e53af2899e3b29"
)
REVIEWED_SERVICE_QUALIFIED_CAMPAIGN_ID = "stwo-simd-backend-v8"
REVIEWED_SERVICE_QUALIFIED_CAMPAIGN_DIGEST = (
    "eced3dbbd006878ffe7702d37ad11d687405518ae0d7a9fac135369a4cc59e88"
)
REVIEWED_FAST_COUNTER_CAMPAIGN_ID = "stwo-simd-backend-v9"
REVIEWED_FAST_COUNTER_CAMPAIGN_DIGEST = (
    "e049c5e695c9efdac93c264254c79613cf6d4cd19bdf1602ff2f400b4bf496fb"
)
REVIEWED_FAST_INPUT_CAMPAIGN_ID = "stwo-simd-backend-v10"
REVIEWED_FAST_INPUT_CAMPAIGN_DIGEST = (
    "da71f1a1b968c47fc2d3fad63c2083da26590324b0cc14e99acba7880a76a10f"
)
REVIEWED_LONG_SIGNAL_CAMPAIGN_ID = "stwo-simd-backend-v11"
REVIEWED_LONG_SIGNAL_CAMPAIGN_DIGEST = (
    "0403dcc57f2d065ebf8e1c8e599cc0c7290a7f3492027d682d8dc009513d8de0"
)
REVIEWED_BASE_CAMPAIGNS = {
    REVIEWED_BASE_CAMPAIGN_ID: REVIEWED_BASE_CAMPAIGN_DIGEST,
    REVIEWED_SUCCESSOR_CAMPAIGN_ID: REVIEWED_SUCCESSOR_CAMPAIGN_DIGEST,
    REVIEWED_STABLE_CAMPAIGN_ID: REVIEWED_STABLE_CAMPAIGN_DIGEST,
    REVIEWED_DEFERRED_OUTPUT_CAMPAIGN_ID: (
        REVIEWED_DEFERRED_OUTPUT_CAMPAIGN_DIGEST
    ),
    REVIEWED_REQUEST_BOUND_CAMPAIGN_ID: REVIEWED_REQUEST_BOUND_CAMPAIGN_DIGEST,
    REVIEWED_SERVICE_QUALIFIED_CAMPAIGN_ID: (
        REVIEWED_SERVICE_QUALIFIED_CAMPAIGN_DIGEST
    ),
    REVIEWED_FAST_COUNTER_CAMPAIGN_ID: REVIEWED_FAST_COUNTER_CAMPAIGN_DIGEST,
    REVIEWED_FAST_INPUT_CAMPAIGN_ID: REVIEWED_FAST_INPUT_CAMPAIGN_DIGEST,
    REVIEWED_LONG_SIGNAL_CAMPAIGN_ID: REVIEWED_LONG_SIGNAL_CAMPAIGN_DIGEST,
}
# The Linux campaign id a reviewed base may be frozen into. Invariant: a base
# listed here freezes into nothing else, and a target id listed here is
# produced from nothing else. v3 predates this table: its live output is bound
# by the frozen digest pin below rather than by name, and fixtures freeze it
# under several ids.
REVIEWED_BASE_TARGETS = {
    REVIEWED_SUCCESSOR_CAMPAIGN_ID: "stwo-simd-kernel-linux-x86-v2",
    REVIEWED_STABLE_CAMPAIGN_ID: "stwo-simd-kernel-linux-x86-v3",
    REVIEWED_DEFERRED_OUTPUT_CAMPAIGN_ID: "stwo-simd-kernel-linux-x86-v4",
    REVIEWED_REQUEST_BOUND_CAMPAIGN_ID: "stwo-simd-kernel-linux-x86-v5",
    REVIEWED_SERVICE_QUALIFIED_CAMPAIGN_ID: "stwo-simd-kernel-linux-x86-v6",
    REVIEWED_FAST_COUNTER_CAMPAIGN_ID: "stwo-simd-kernel-linux-x86-v7",
    REVIEWED_FAST_INPUT_CAMPAIGN_ID: "stwo-simd-kernel-linux-x86-v8",
    REVIEWED_LONG_SIGNAL_CAMPAIGN_ID: "stwo-simd-kernel-linux-x86-v9",
}


def _base_target_allowed(base_campaign_id: str, campaign_id: str) -> bool:
    try:
        _check_base_target(base_campaign_id, campaign_id)
    except CampaignError:
        return False
    return True


def _check_base_target(base_campaign_id: str, campaign_id: str) -> None:
    target = REVIEWED_BASE_TARGETS.get(base_campaign_id)
    if target is not None and campaign_id != target:
        raise CampaignError(f"{base_campaign_id} may only be frozen into {target}")
    if target is None and campaign_id in REVIEWED_BASE_TARGETS.values():
        raise CampaignError(f"{campaign_id} may only be frozen from its reviewed base")
# These evaluator-owned constants are the reviewed freeze trust anchors. Their
# identity guarantee assumes SHA-256 collision resistance. Rotating the host
# policy or public key requires a reviewed source change and a new campaign;
# private-key custody remains outside the evaluator and these constants do not
# authorize scoring without the independently signed fresh-replay protocol.
FROZEN_LINUX_X86_CAMPAIGN_ID = "stwo-simd-kernel-linux-x86-v1"
FROZEN_LINUX_X86_CAMPAIGN_DIGEST = (
    "00f56afa78aa6ea49b5a687eda1ccbd1f383628817e3996241b04763f856a63f"
)
FROZEN_LINUX_X86_RECEIPT_DIGEST = (
    "938e8559a9cf628fabee82461c6112ee701756e4634331e1e2e4621e57dfeb5e"
)
FROZEN_LINUX_X86_HOST_POLICY_DIGEST = (
    "18c2d8b9107f54a43079914dab86449cf45ee8b2b9cfaf6c02a8061b5aedacba"
)
FROZEN_LINUX_X86_AUTHORITY_DIGEST = (
    "24315331d8a8f856479d9e7d818a97e20d0aef3daff3bcc0e4af44ac1d49f004"
)
FROZEN_LINUX_X86_SUCCESSOR_ID = "stwo-simd-kernel-linux-x86-v2"
FROZEN_LINUX_X86_SUCCESSOR_DIGEST = (
    "fcefde175fcd45ba5137ad5b177f521c4e44c823f2fd822c18cf7eccd3de1433"
)
FROZEN_LINUX_X86_SUCCESSOR_RECEIPT_DIGEST = (
    "c5515bf855e619aea1c25408535b5881bee90c646ce9203b3ed1795b8af4f87e"
)
FROZEN_LINUX_X86_STABLE_SUCCESSOR_ID = "stwo-simd-kernel-linux-x86-v3"
FROZEN_LINUX_X86_STABLE_SUCCESSOR_DIGEST = (
    "6f37337a987e327548a6dad0a42636eb140e5c0da683ff7d46c5c01b743056cb"
)
FROZEN_LINUX_X86_STABLE_SUCCESSOR_RECEIPT_DIGEST = (
    "2ad02b5460e704056008d504a0cc8d05f16b60b0e55be5ebc3a643acd763a719"
)
FROZEN_LINUX_X86_DEFERRED_OUTPUT_ID = "stwo-simd-kernel-linux-x86-v4"
FROZEN_LINUX_X86_DEFERRED_OUTPUT_DIGEST = (
    "494b19d596aed9d0a24872121768568c6e1786ca4e061faa91ca0cc37ed3b5b4"
)
FROZEN_LINUX_X86_DEFERRED_OUTPUT_RECEIPT_DIGEST = (
    "0f9d543a4f6cdc68fdfe31b35c7e61d5835d0278213162a9c4adaa9e0887fd24"
)
FROZEN_LINUX_X86_REQUEST_BOUND_ID = "stwo-simd-kernel-linux-x86-v5"
FROZEN_LINUX_X86_REQUEST_BOUND_DIGEST = (
    "5167886bff40018960953e2209c2af82a1b722446754f0ddb8c43057dbb3ae02"
)
FROZEN_LINUX_X86_REQUEST_BOUND_RECEIPT_DIGEST = (
    "f1bf645309cff0b48fc09c22c1856936ff89a6b29d53c19c9fc5c067278bcc67"
)
FROZEN_LINUX_X86_SERVICE_QUALIFIED_ID = "stwo-simd-kernel-linux-x86-v6"
FROZEN_LINUX_X86_FAST_COUNTER_ID = "stwo-simd-kernel-linux-x86-v7"
FROZEN_LINUX_X86_FAST_INPUT_ID = "stwo-simd-kernel-linux-x86-v8"
FROZEN_LINUX_X86_LONG_SIGNAL_ID = "stwo-simd-kernel-linux-x86-v9"
FROZEN_LINUX_X86_CAMPAIGNS = {
    FROZEN_LINUX_X86_CAMPAIGN_ID: {
        "campaign_digest": FROZEN_LINUX_X86_CAMPAIGN_DIGEST,
        "receipt_digest": FROZEN_LINUX_X86_RECEIPT_DIGEST,
        "base_campaign_id": REVIEWED_BASE_CAMPAIGN_ID,
    },
    FROZEN_LINUX_X86_SUCCESSOR_ID: {
        "campaign_digest": FROZEN_LINUX_X86_SUCCESSOR_DIGEST,
        "receipt_digest": FROZEN_LINUX_X86_SUCCESSOR_RECEIPT_DIGEST,
        "base_campaign_id": REVIEWED_SUCCESSOR_CAMPAIGN_ID,
    },
    FROZEN_LINUX_X86_STABLE_SUCCESSOR_ID: {
        "campaign_digest": FROZEN_LINUX_X86_STABLE_SUCCESSOR_DIGEST,
        "receipt_digest": FROZEN_LINUX_X86_STABLE_SUCCESSOR_RECEIPT_DIGEST,
        "base_campaign_id": REVIEWED_STABLE_CAMPAIGN_ID,
    },
    FROZEN_LINUX_X86_DEFERRED_OUTPUT_ID: {
        "campaign_digest": FROZEN_LINUX_X86_DEFERRED_OUTPUT_DIGEST,
        "receipt_digest": FROZEN_LINUX_X86_DEFERRED_OUTPUT_RECEIPT_DIGEST,
        "base_campaign_id": REVIEWED_DEFERRED_OUTPUT_CAMPAIGN_ID,
    },
    FROZEN_LINUX_X86_REQUEST_BOUND_ID: {
        "campaign_digest": FROZEN_LINUX_X86_REQUEST_BOUND_DIGEST,
        "receipt_digest": FROZEN_LINUX_X86_REQUEST_BOUND_RECEIPT_DIGEST,
        "base_campaign_id": REVIEWED_REQUEST_BOUND_CAMPAIGN_ID,
    },
}
ACTIVATION_POLICY_VERSION = "linux-x86-aa-v1"
ACTIVATION_PUBLIC_KEY_ENV = "PVFAST_CAMPAIGN_ACTIVATION_PUBLIC_KEY_FILE"
ACTIVATION_AUTHORITY_ALGORITHM = "ed25519-rfc8032-v1"
ACTIVATION_DECISION_NAME = "activation-decision.json"
ACTIVATION_REQUEST_NAME = "activation-decision-request.json"
ACTIVATION_FRESH_REPLAY_NAME = "activation-fresh-replay.json"
ACTIVATION_FRESH_REPLAY_DIRECTORY = "activation-fresh-replay"
ACTIVATION_FRESH_REPLAY_FAILURE_DIRECTORY = "activation-fresh-replay-failures"
ACTIVATION_SESSION_DIRECTORY = "calibration-sessions"
CALIBRATION_RUN_DIRECTORY = "calibration-runs"
CALIBRATION_FAILURE_DIRECTORY = "calibration-failures"
CALIBRATION_PREVIEW_DIRECTORY = "calibration-previews"
CALIBRATION_PREVIEW_FAILURE_DIRECTORY = "calibration-preview-failures"
CALIBRATION_WORKSPACE_NAME = ".calibration-workspace"
CALIBRATION_PREVIEW_WORKSPACE_NAME = ".preview-workspace"
CALIBRATION_RUNNER_FILES = (
    *ORACLE_RUNNER_IDENTITY_FILES,
    "pvfast_lab/campaign_freeze.py",
    "scripts/freeze_linux_x86_campaign.py",
    "scripts/linux_x86_calibration.py",
    "scripts/linux_x86_calibration_controller.sh",
)
FAST_INPUT_CALIBRATION_RUNNER_FILES = (
    *CALIBRATION_RUNNER_FILES,
    "pvfast_lab/supervision.py",
)
NO_CHANGE_PATH = "crates/stwo/src/prover/backend/simd/fft/ifft.rs"
NO_CHANGE_COMMENT = "// provably.fast evaluator-owned Linux x86 A/A calibration\n"
MAX_ACTIVATION_RECORD_BYTES = 2 * 1024 * 1024
MAX_FRESH_REPLAY_AGE_SECONDS = 30 * 60
MAX_CLOCK_SKEW_SECONDS = 60
ED25519_FIELD = 2**255 - 19
ED25519_ORDER = 2**252 + 27742317777372353535851937790883648493
ED25519_D = -121665 * pow(121666, ED25519_FIELD - 2, ED25519_FIELD) % ED25519_FIELD
ED25519_I = pow(2, (ED25519_FIELD - 1) // 4, ED25519_FIELD)
ED25519_BASE_Y = 4 * pow(5, ED25519_FIELD - 2, ED25519_FIELD) % ED25519_FIELD
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def _calibration_principal_uid() -> int:
    """Bind root execution to the canonical local non-root sudo principal.

    A successful return guarantees EUID 0, a named non-root ``SUDO_USER``, a
    canonical numeric ``SUDO_UID``, and equality between that UID and the local
    account resolved for the supplied user name.
    """
    if os.geteuid() != 0:
        raise CampaignError(
            "fresh calibration requires the reviewed root containment controller"
        )
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_user = os.environ.get("SUDO_USER")
    if (
        sudo_uid is None
        or sudo_user is None
        or re.fullmatch(r"[1-9][0-9]{0,9}", sudo_uid) is None
    ):
        raise CampaignError(
            "fresh calibration requires a named non-root sudo principal"
        )
    principal_uid = int(sudo_uid)
    if not 0 < principal_uid < 2**31:
        raise CampaignError(
            "fresh calibration requires a named non-root sudo principal"
        )
    try:
        account_uid = pwd.getpwnam(sudo_user).pw_uid
    except (KeyError, OverflowError) as exc:
        raise CampaignError(
            "fresh calibration sudo principal does not name a local account"
        ) from exc
    if account_uid != principal_uid:
        raise CampaignError("fresh calibration sudo principal identity mismatch")
    return principal_uid


def _safe_relative(value: Any) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise CampaignError("invalid calibration artifact path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise CampaignError("invalid calibration artifact path")
    return value


def _load_canonical_json(path: Path) -> dict[str, Any]:
    from .research_context import ResearchError, read_retained

    try:
        raw = read_retained(path, limit=MAX_ACTIVATION_RECORD_BYTES)
        value = json.loads(raw)
    except (ResearchError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CampaignError("invalid retained campaign activation record") from exc
    if not isinstance(value, dict) or raw != canonical_json_bytes(value):
        raise CampaignError("campaign activation record is not canonical JSON")
    return value


def _write_new(path: Path, payload: dict[str, Any], mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(canonical_json_bytes(payload))
        handle.flush()
        os.fsync(handle.fileno())


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _fsync_retained_tree(path: Path) -> None:
    """Durably retain a closed regular-file tree without following links."""
    try:
        children = list(path.iterdir())
        for child in children:
            if child.is_symlink():
                raise CampaignError("retained evidence tree contains a symbolic link")
            if child.is_dir():
                _fsync_retained_tree(child)
                continue
            if not child.is_file():
                raise CampaignError("retained evidence tree contains a special file")
            descriptor = os.open(
                child, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            )
            try:
                if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                    raise CampaignError(
                        "retained evidence tree contains a special file"
                    )
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        _fsync_directory(path)
    except OSError as exc:
        raise CampaignError("retained evidence tree could not be synchronized") from exc


def _mkdir_campaign_child(root: Path, parent_name: str, child_name: str) -> Path:
    """Create one campaign-owned directory without following a parent link."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    root_descriptor = -1
    parent_descriptor = -1
    try:
        root_descriptor = os.open(root, flags)
        try:
            os.mkdir(parent_name, 0o700, dir_fd=root_descriptor)
        except FileExistsError:
            pass
        parent_descriptor = os.open(parent_name, flags, dir_fd=root_descriptor)
        if not stat.S_ISDIR(os.fstat(parent_descriptor).st_mode):
            raise CampaignError("campaign evidence parent is not a real directory")
        os.mkdir(child_name, 0o700, dir_fd=parent_descriptor)
    except FileExistsError as exc:
        raise CampaignError("calibration session already exists") from exc
    except OSError as exc:
        raise CampaignError("calibration evidence directory is unavailable") from exc
    finally:
        if parent_descriptor >= 0:
            os.close(parent_descriptor)
        if root_descriptor >= 0:
            os.close(root_descriptor)
    return root / parent_name / child_name


def _load_key_file(path: Path, *, private: bool) -> bytes:
    descriptor = -1
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or (private and metadata.st_mode & 0o077):
            raise CampaignError(
                "campaign activation key must be a private regular file"
                if private
                else "campaign activation public key must be a regular file"
            )
        value = os.read(descriptor, 4097)
    except OSError as exc:
        raise CampaignError("campaign activation key is unavailable") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if not value or len(value) > 4096 or b"\0" in value:
        raise CampaignError("campaign activation key encoding is invalid")
    return value


def _derive_public_key_bytes(private_key: bytes) -> bytes:
    seed = _ed25519_private_seed(private_key)
    public_key = _ed25519_public_from_seed(seed)
    encoded = base64.b64encode(ED25519_SPKI_PREFIX + public_key)
    return b"-----BEGIN PUBLIC KEY-----\n" + encoded + b"\n-----END PUBLIC KEY-----\n"


def _derive_public_key(private_key_path: Path) -> bytes:
    return _derive_public_key_bytes(_load_key_file(private_key_path, private=True))


def generate_activation_key(path: Path) -> str:
    private_path = path.absolute()
    public_path = Path(f"{private_path}.pub")
    if private_path.exists() or private_path.is_symlink():
        raise FileExistsError(private_path)
    if public_path.exists() or public_path.is_symlink():
        raise FileExistsError(public_path)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=private_path.parent) as temporary:
        temporary_root = Path(temporary)
        generated_private = temporary_root / "activation-private.pem"
        generated_public = temporary_root / "activation-public.pem"
        private_der = ED25519_PKCS8_PREFIX + secrets.token_bytes(32)
        private_bytes = (
            b"-----BEGIN PRIVATE KEY-----\n"
            + base64.b64encode(private_der)
            + b"\n-----END PRIVATE KEY-----\n"
        )
        generated_private.write_bytes(private_bytes)
        generated_private.chmod(0o600)
        public_bytes = _derive_public_key(generated_private)
        generated_public.write_bytes(public_bytes)
        generated_public.chmod(0o644)
        try:
            os.link(generated_private, private_path)
            os.link(generated_public, public_path)
        except Exception:
            private_path.unlink(missing_ok=True)
            public_path.unlink(missing_ok=True)
            raise
    return hashlib.sha256(public_bytes).hexdigest()


def activation_public_key_digest(path: Path) -> str:
    public_key = _load_key_file(path, private=False)
    _ed25519_public_key(public_key)
    return hashlib.sha256(public_key).hexdigest()


LINUX_MEASUREMENT_QUIET_HOST = {
    "max_load_1m": 1.0,
    "settle_timeout_seconds": 300,
    "poll_interval_seconds": 5,
    "required_consecutive_observations": 2,
    "settle_before_each_block": True,
}


def _physical_cpu_affinity_from_linux_sysfs(
    sysfs_root: Path, allowed_cpus: Sequence[int]
) -> list[int]:
    """Select one allowed logical CPU per physical core from Linux sysfs."""
    try:
        topology = _linux_cpu_topology_from_sysfs(sysfs_root, sorted(allowed_cpus))
    except InfrastructureError as exc:
        raise CampaignError(str(exc)) from exc
    cores: dict[tuple[int, int], int] = {}
    for entry in topology:
        cores.setdefault(
            (entry["physical_package_id"], entry["core_id"]), entry["cpu"]
        )
    affinity = sorted(cores.values())
    if not affinity:
        raise CampaignError("Linux CPU topology has no available physical cores")
    return affinity


def current_linux_physical_cpu_affinity() -> list[int]:
    """Read the host's allowed physical-core affinity without guessing."""
    if platform.system() != "Linux" or not hasattr(os, "sched_getaffinity"):
        raise CampaignError("Linux CPU topology is unavailable")
    return _physical_cpu_affinity_from_linux_sysfs(
        Path("/sys/devices/system/cpu"), sorted(os.sched_getaffinity(0))
    )


def current_linux_physical_cpu_topology(
    affinity: Sequence[int] | None = None,
) -> list[dict[str, int]]:
    """Bind the chosen logical CPUs to their physical package/core identities."""
    selected = (
        list(affinity)
        if affinity is not None
        else current_linux_physical_cpu_affinity()
    )
    try:
        return _linux_cpu_topology_from_sysfs(
            Path("/sys/devices/system/cpu"), selected
        )
    except InfrastructureError as exc:
        raise CampaignError(str(exc)) from exc


def _ed25519_public_key(public_pem: bytes) -> bytes:
    try:
        text = public_pem.decode("ascii")
        lines = text.splitlines()
        if (
            len(lines) != 3
            or lines[0] != "-----BEGIN PUBLIC KEY-----"
            or lines[2] != "-----END PUBLIC KEY-----"
        ):
            raise ValueError
        der = base64.b64decode(lines[1], validate=True)
    except (UnicodeDecodeError, ValueError) as exc:
        raise CampaignError("campaign activation public key is invalid") from exc
    if len(der) != len(ED25519_SPKI_PREFIX) + 32 or not der.startswith(
        ED25519_SPKI_PREFIX
    ):
        raise CampaignError("campaign activation public key is invalid")
    public_key = der[len(ED25519_SPKI_PREFIX) :]
    try:
        authority = _ed25519_decode_point(public_key)
    except ValueError as exc:
        raise CampaignError("campaign activation public key is invalid") from exc
    identity = (0, 1)
    if (
        authority == identity
        or _ed25519_multiply(authority, ED25519_ORDER) != identity
    ):
        raise CampaignError("campaign activation public key is invalid")
    return public_key


def _ed25519_private_seed(private_pem: bytes) -> bytes:
    try:
        text = private_pem.decode("ascii")
        lines = text.splitlines()
        if (
            len(lines) != 3
            or lines[0] != "-----BEGIN PRIVATE KEY-----"
            or lines[2] != "-----END PRIVATE KEY-----"
        ):
            raise ValueError
        der = base64.b64decode(lines[1], validate=True)
    except (UnicodeDecodeError, ValueError) as exc:
        raise CampaignError("campaign activation private key is invalid") from exc
    if len(der) != len(ED25519_PKCS8_PREFIX) + 32 or not der.startswith(
        ED25519_PKCS8_PREFIX
    ):
        raise CampaignError("campaign activation private key is invalid")
    return der[len(ED25519_PKCS8_PREFIX) :]


def _ed25519_recover_x(y: int, sign: int) -> int:
    if y >= ED25519_FIELD:
        raise ValueError
    xx = (y * y - 1) * pow(ED25519_D * y * y + 1, ED25519_FIELD - 2, ED25519_FIELD)
    x = pow(xx, (ED25519_FIELD + 3) // 8, ED25519_FIELD)
    if (x * x - xx) % ED25519_FIELD:
        x = x * ED25519_I % ED25519_FIELD
    if (x * x - xx) % ED25519_FIELD:
        raise ValueError
    if x == 0 and sign == 1:
        raise ValueError
    if x & 1 != sign:
        x = ED25519_FIELD - x
    return x


def _ed25519_decode_point(encoded: bytes) -> tuple[int, int]:
    if len(encoded) != 32:
        raise ValueError
    value = int.from_bytes(encoded, "little")
    y = value & ((1 << 255) - 1)
    point = (_ed25519_recover_x(y, value >> 255), y)
    if _ed25519_encode_point(point) != encoded:
        raise ValueError
    return point


def _ed25519_encode_point(point: tuple[int, int]) -> bytes:
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed25519_add(left: tuple[int, int], right: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = left
    x2, y2 = right
    product = ED25519_D * x1 * x2 * y1 * y2 % ED25519_FIELD
    x3 = (x1 * y2 + x2 * y1) * pow(1 + product, ED25519_FIELD - 2, ED25519_FIELD)
    y3 = (y1 * y2 + x1 * x2) * pow(1 - product, ED25519_FIELD - 2, ED25519_FIELD)
    return x3 % ED25519_FIELD, y3 % ED25519_FIELD


def _ed25519_multiply(point: tuple[int, int], scalar: int) -> tuple[int, int]:
    result = (0, 1)
    addend = point
    while scalar:
        if scalar & 1:
            result = _ed25519_add(result, addend)
        addend = _ed25519_add(addend, addend)
        scalar >>= 1
    return result


def _ed25519_public_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise CampaignError("campaign activation private key is invalid")
    expanded = bytearray(hashlib.sha512(seed).digest()[:32])
    expanded[0] &= 248
    expanded[31] &= 63
    expanded[31] |= 64
    scalar = int.from_bytes(expanded, "little")
    base = (_ed25519_recover_x(ED25519_BASE_Y, 0), ED25519_BASE_Y)
    return _ed25519_encode_point(_ed25519_multiply(base, scalar))


def _ed25519_sign(seed: bytes, message: bytes) -> bytes:
    expanded = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(expanded[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 63
    scalar_bytes[31] |= 64
    scalar = int.from_bytes(scalar_bytes, "little")
    public_key = _ed25519_public_from_seed(seed)
    nonce = int.from_bytes(hashlib.sha512(expanded[32:] + message).digest(), "little")
    nonce %= ED25519_ORDER
    if nonce == 0:
        raise CampaignError("campaign activation decision signing failed")
    base = (_ed25519_recover_x(ED25519_BASE_Y, 0), ED25519_BASE_Y)
    encoded_r = _ed25519_encode_point(_ed25519_multiply(base, nonce))
    challenge = int.from_bytes(
        hashlib.sha512(encoded_r + public_key + message).digest(), "little"
    ) % ED25519_ORDER
    scalar_s = (nonce + challenge * scalar) % ED25519_ORDER
    return encoded_r + scalar_s.to_bytes(32, "little")


def _ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        authority = _ed25519_decode_point(public_key)
        encoded_r = signature[:32]
        point_r = _ed25519_decode_point(encoded_r)
        scalar_s = int.from_bytes(signature[32:], "little")
        if scalar_s >= ED25519_ORDER:
            return False
    except ValueError:
        return False
    identity = (0, 1)
    if (
        authority == identity
        or point_r == identity
        or _ed25519_multiply(authority, ED25519_ORDER) != identity
        or _ed25519_multiply(point_r, ED25519_ORDER) != identity
    ):
        return False
    base = (_ed25519_recover_x(ED25519_BASE_Y, 0), ED25519_BASE_Y)
    challenge = (
        int.from_bytes(
            hashlib.sha512(encoded_r + public_key + message).digest(), "little"
        )
        % ED25519_ORDER
    )
    return _ed25519_multiply(base, scalar_s) == _ed25519_add(
        point_r, _ed25519_multiply(authority, challenge)
    )


def _validate_linux_x86_host(host_policy: Any) -> dict[str, Any]:
    if not isinstance(host_policy, dict):
        raise CampaignError("target host identity is incomplete")
    if (
        host_policy.get("system") != "Linux"
        or str(host_policy.get("machine", "")).lower() not in X86_MACHINES
    ):
        raise CampaignError("campaign requires the target Linux x86_64 host")
    if any(
        not isinstance(host_policy.get(key), str) or host_policy[key] in {"", "unknown"}
        for key in (
            "cpu_model",
            "host_model",
            "kernel_version",
            "cpu_features",
            "power_policy",
        )
    ):
        raise CampaignError("target host identity is incomplete")
    logical_cpus = host_policy.get("logical_cpu_count")
    physical_cpus = host_policy.get("physical_cpu_count")
    memory_bytes = host_policy.get("memory_bytes")
    if (
        not isinstance(physical_cpus, int)
        or isinstance(physical_cpus, bool)
        or physical_cpus < 1
    ):
        raise CampaignError("target host identity is incomplete")
    if (
        not isinstance(logical_cpus, int)
        or isinstance(logical_cpus, bool)
        or logical_cpus < MIN_LOGICAL_CPUS
    ):
        raise CampaignError("target host requires at least 16 dedicated logical CPUs")
    if (
        not isinstance(memory_bytes, int)
        or isinstance(memory_bytes, bool)
        or memory_bytes < MIN_MEMORY_BYTES
    ):
        raise CampaignError("target host requires at least 60 GiB effective memory")
    return host_policy


def _require_current_host(campaign: dict[str, Any]) -> None:
    if current_host_policy() != campaign["measurement"]["host_policy"]:
        raise CampaignError("current host does not match the frozen Linux x86 campaign")


def _receipt_digest(receipt: dict[str, Any]) -> str:
    material = copy.deepcopy(receipt)
    material.pop("receipt_digest", None)
    return sha256_bytes(
        b"provably.fast/linux-x86-campaign-freeze/v2\0" + canonical_json_bytes(material)
    )


def _session_digest(session: dict[str, Any]) -> str:
    material = copy.deepcopy(session)
    material.pop("session_digest", None)
    return sha256_bytes(
        b"provably.fast/linux-x86-calibration-session/v2\0"
        + canonical_json_bytes(material)
    )


def _preview_digest(preview: dict[str, Any]) -> str:
    material = copy.deepcopy(preview)
    material.pop("preview_digest", None)
    return sha256_bytes(
        b"provably.fast/linux-x86-calibration-preview/v1\0"
        + canonical_json_bytes(material)
    )


def _decision_signing_bytes(decision: dict[str, Any]) -> bytes:
    material = copy.deepcopy(decision)
    material.pop("authorization_signature", None)
    material.pop("decision_digest", None)
    return b"provably.fast/linux-x86-campaign-activation/v4\0" + canonical_json_bytes(
        material
    )


def _decision_signature(decision: dict[str, Any], private_key: bytes) -> str:
    seed = _ed25519_private_seed(private_key)
    raw_signature = _ed25519_sign(seed, _decision_signing_bytes(decision))
    return base64.b64encode(raw_signature).decode("ascii")


def _verify_decision_signature(decision: dict[str, Any], public_key: bytes) -> bool:
    try:
        signature = base64.b64decode(
            str(decision.get("authorization_signature", "")), validate=True
        )
    except (ValueError, TypeError):
        return False
    if len(signature) != 64 or base64.b64encode(signature).decode(
        "ascii"
    ) != decision.get("authorization_signature"):
        return False
    return _ed25519_verify(public_key, _decision_signing_bytes(decision), signature)


def _decision_digest(decision: dict[str, Any]) -> str:
    material = copy.deepcopy(decision)
    material.pop("decision_digest", None)
    return sha256_bytes(
        b"provably.fast/linux-x86-campaign-activation-decision/v4\0"
        + canonical_json_bytes(material)
    )


def _request_digest(request: dict[str, Any]) -> str:
    material = copy.deepcopy(request)
    material.pop("request_digest", None)
    return sha256_bytes(
        b"provably.fast/linux-x86-campaign-activation-request/v1\0"
        + canonical_json_bytes(material)
    )


def _fresh_replay_digest(replay: dict[str, Any]) -> str:
    material = copy.deepcopy(replay)
    material.pop("replay_digest", None)
    return sha256_bytes(
        b"provably.fast/linux-x86-activation-fresh-replay/v2\0"
        + canonical_json_bytes(material)
    )


def _validate_receipt(
    campaign: dict[str, Any], receipt: dict[str, Any]
) -> dict[str, Any]:
    expected_keys = {
        "schema_version",
        "truth_label",
        "base_campaign_id",
        "base_campaign_digest",
        "campaign_id",
        "campaign_digest",
        "host_policy",
        "activation_policy_version",
        "authority_algorithm",
        "authority_public_key_sha256",
        "containment_profile",
        "calibration_sessions_required",
        "official_scoring_enabled",
        "receipt_digest",
    }
    campaign_digest = sha256_bytes(canonical_json_bytes(campaign))
    activation = campaign["activation"]
    if (
        not isinstance(receipt, dict)
        or set(receipt) != expected_keys
        or receipt["schema_version"] != 2
        or receipt["truth_label"] != "FROZEN_CAMPAIGN_REQUIRES_AA_CALIBRATION"
        or not isinstance(receipt["base_campaign_id"], str)
        or REVIEWED_BASE_CAMPAIGNS.get(receipt["base_campaign_id"])
        != receipt["base_campaign_digest"]
        or receipt["campaign_id"] != campaign["campaign_id"]
        or not _base_target_allowed(receipt["base_campaign_id"], receipt["campaign_id"])
        or receipt["campaign_digest"] != campaign_digest
        or receipt["host_policy"] != campaign["measurement"]["host_policy"]
        or receipt["activation_policy_version"] != activation["policy_version"]
        or receipt["authority_algorithm"] != activation["authority_algorithm"]
        or receipt["authority_public_key_sha256"]
        != activation["authority_public_key_sha256"]
        or receipt["containment_profile"] != activation["containment_profile"]
        or receipt["calibration_sessions_required"] != activation["sessions_required"]
        or receipt["official_scoring_enabled"] is not False
        or receipt["receipt_digest"] != _receipt_digest(receipt)
    ):
        raise CampaignError("Linux x86 freeze receipt mismatch")
    _validate_linux_x86_host(receipt["host_policy"])
    return receipt


def _private_authority(campaign: dict[str, Any], key_path: Path) -> tuple[bytes, bytes]:
    private_key = _load_key_file(key_path, private=True)
    public_pem = _derive_public_key_bytes(private_key)
    if (
        hashlib.sha256(public_pem).hexdigest()
        != campaign["activation"]["authority_public_key_sha256"]
    ):
        raise CampaignError(
            "campaign activation key does not match the frozen authority"
        )
    _ed25519_public_key(public_pem)
    return private_key, public_pem


def _public_authority(campaign: dict[str, Any], key_path: Path) -> bytes:
    public_pem = _load_key_file(key_path, private=False)
    if (
        hashlib.sha256(public_pem).hexdigest()
        != campaign["activation"]["authority_public_key_sha256"]
    ):
        raise CampaignError(
            "campaign activation public key does not match the frozen authority"
        )
    _ed25519_public_key(public_pem)
    return public_pem


def _calibration_runner(lab_root: Path, campaign: dict[str, Any]) -> dict[str, Any]:
    files = (
        FAST_INPUT_CALIBRATION_RUNNER_FILES
        if campaign["oracle_protocol"].get("input_generation") == "shake256-m31-v1"
        else CALIBRATION_RUNNER_FILES
    )
    return runner_identity(lab_root, files)


def _no_change_patch(source: Path) -> bytes:
    target = source / NO_CHANGE_PATH
    if not target.is_file() or target.is_symlink():
        raise CampaignError("pinned no-change calibration source is unavailable")
    original = target.read_text(encoding="utf-8").splitlines(keepends=True)
    if not original or NO_CHANGE_COMMENT in original:
        raise CampaignError("pinned no-change calibration source is invalid")
    changed = [NO_CHANGE_COMMENT, *original]
    diff = difflib.unified_diff(
        original,
        changed,
        fromfile=f"a/{NO_CHANGE_PATH}",
        tofile=f"b/{NO_CHANGE_PATH}",
        lineterm="\n",
    )
    return "".join(diff).encode("utf-8")


def _load_result(path: Path) -> dict[str, Any]:
    return validate_result(_load_canonical_json(path))


def _oracle_measurement_evidence(
    result: dict[str, Any], artifacts_root: Path
) -> dict[str, Any]:
    entries = [
        artifact
        for artifact in result["artifacts"]
        if artifact["kind"] == "oracle-worker-measurement-evidence"
    ]
    if len(entries) != 1:
        raise CampaignError("calibration result lacks one oracle evidence record")
    raw = _verified_artifact_bytes(
        artifacts_root,
        _safe_relative(entries[0]["path"]),
        entries[0]["sha256"],
        capture_limit=MAX_ACTIVATION_RECORD_BYTES,
    )
    try:
        evidence = json.loads(raw or b"")
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CampaignError("calibration oracle evidence is invalid") from exc
    events = evidence.get("events") if isinstance(evidence, dict) else None
    if (
        not isinstance(evidence, dict)
        or evidence.get("containment_requested") != "cgroup-supervised"
        or not isinstance(events, list)
        or not events
    ):
        raise CampaignError("calibration oracle evidence has no events")
    return evidence


def _oracle_worker_hashes(result: dict[str, Any], artifacts_root: Path) -> set[str]:
    evidence = _oracle_measurement_evidence(result, artifacts_root)
    events = evidence["events"]
    hashes = {event.get("worker_sha256") for event in events if isinstance(event, dict)}
    if len(hashes) != 1 or any(
        not isinstance(value, str) or SHA256_RE.fullmatch(value) is None
        for value in hashes
    ):
        raise CampaignError("no-change calibration used different worker executables")
    return {str(value) for value in hashes}


def _assess_no_change_timed_cpu_service(
    evidence: dict[str, Any], campaign: dict[str, Any]
) -> dict[str, float]:
    policy = campaign["measurement"].get("timed_cpu_service")
    if policy is None:
        return {}
    affinity = campaign["measurement"]["cpu_affinity"]
    duration_floor = campaign["oracle_protocol"][
        "baseline_minimum_timed_seconds"
    ]
    grouped: dict[tuple[str, str], dict[str, dict[str, float]]] = {}
    for event in evidence["events"]:
        if not isinstance(event, dict) or event.get("phase") != "measurement":
            continue
        request_set = event.get("request_set")
        operation = event.get("operation")
        side = event.get("side")
        salt = request_set.get("salt") if isinstance(request_set, dict) else None
        if (
            operation not in campaign["oracle_protocol"]["operations"]
            or side not in ("baseline", "candidate")
            or not isinstance(salt, str)
            or not salt
        ):
            raise CampaignError("no-change timed CPU service event is invalid")
        wall_seconds = event.get("wall_seconds")
        if (
            not isinstance(wall_seconds, (int, float))
            or isinstance(wall_seconds, bool)
            or not math.isfinite(wall_seconds)
            or wall_seconds < duration_floor
        ):
            raise CampaignError("no-change timed window is below the frozen floor")
        try:
            service = _timed_cpu_service_metrics(
                event.get("containment"), wall_seconds, affinity
            )
        except ValueError as exc:
            raise CampaignError("no-change timed CPU service is invalid") from exc
        if service["utilization"] < policy["minimum_baseline_utilization"]:
            raise CampaignError("no-change timed CPU service is below the frozen floor")
        pair = grouped.setdefault((operation, salt), {})
        if side in pair:
            raise CampaignError("no-change timed CPU service pair is duplicated")
        pair[side] = service
    if not grouped or any(set(pair) != {"baseline", "candidate"} for pair in grouped.values()):
        raise CampaignError("no-change timed CPU service pairs are incomplete")
    if any(
        service["upper_effective_cpus"] <= 0
        for pair in grouped.values()
        for service in pair.values()
    ):
        raise CampaignError("no-change timed CPU service is below the frozen floor")
    equivalence_floor = policy["aa_equivalence_floor"]
    # Require every possible true in-clock service ratio to remain inside the
    # frozen band; counter reads outside the score clock cannot help either side.
    lower_ratios = [
        min(
            pair["candidate"]["effective_cpus"] / pair["baseline"]["upper_effective_cpus"],
            pair["baseline"]["effective_cpus"] / pair["candidate"]["upper_effective_cpus"],
        )
        for pair in grouped.values()
    ]
    if any(ratio < equivalence_floor for ratio in lower_ratios):
        raise CampaignError("no-change timed CPU service is label-asymmetric")
    utilizations = [
        service["utilization"]
        for pair in grouped.values()
        for service in pair.values()
    ]
    return {
        "minimum_timed_cpu_utilization": min(utilizations),
        "maximum_timed_cpu_service_deviation": max(1.0 - ratio for ratio in lower_ratios),
    }


def _calibration_output_claims(
    root: Path, session: dict[str, Any]
) -> list[dict[str, Any]]:
    """Load unique, already-validated request/output claims from one session."""
    result = _load_result(root / _safe_relative(session["result_path"]))
    if result["record_digest"] != session["result_record_digest"]:
        raise CampaignError(
            "calibration result identity changed during reference replay"
        )
    artifacts_root = root / _safe_relative(session["artifacts_path"])
    entries = [
        artifact
        for artifact in result["artifacts"]
        if artifact["kind"] == "oracle-worker-measurement-evidence"
    ]
    if len(entries) != 1:
        raise CampaignError("calibration result lacks one oracle evidence record")
    raw = _verified_artifact_bytes(
        artifacts_root,
        _safe_relative(entries[0]["path"]),
        entries[0]["sha256"],
        capture_limit=MAX_ACTIVATION_RECORD_BYTES,
    )
    try:
        evidence = json.loads(raw or b"")
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CampaignError("calibration oracle evidence is invalid") from exc
    claims: dict[tuple[str, ...], dict[str, Any]] = {}
    stable = evidence.get("timing_mode") in STABLE_ORACLE_TIMING_MODES
    for event in evidence["events"]:
        request_set = event["request_set"]
        inputs = tuple(request["input_sha256"] for request in request_set["requests"])
        claim = {
            "operation": event.get("operation", "ifft"),
            "input_layout": request_set.get("input_layout", "natural"),
            "salt": _parse_canonical_oracle_salt(request_set["salt"]),
            "request_ids": tuple(
                request["request_id"] for request in request_set["requests"]
            ),
            "request_operations": tuple(
                request["operation"] for request in request_set["requests"]
            ),
            "input_sha256": inputs,
            "output_sha256": tuple(event["output_sha256"]),
        }
        if stable:
            warmup = request_set["warmup"]
            claim.update(
                {
                    "phase_request_ids": {
                        phase: tuple(request_ids)
                        for phase, request_ids in event[
                            "phase_request_ids"
                        ].items()
                    },
                    "runtime_binding": tuple(event["runtime_binding"]),
                    "warmup": {
                        "salt": _parse_canonical_oracle_salt(warmup["salt"]),
                        "input_layout": warmup["input_layout"],
                        "request_ids": tuple(
                            request["request_id"]
                            for request in warmup["requests"]
                        ),
                        "request_operations": tuple(
                            request["operation"]
                            for request in warmup["requests"]
                        ),
                        "input_sha256": tuple(
                            request["input_sha256"]
                            for request in warmup["requests"]
                        ),
                    },
                    "warmup_output_sha256": tuple(
                        event["warmup_output_sha256"]
                    ),
                }
            )
        previous = claims.setdefault(inputs, claim)
        if previous != claim:
            raise CampaignError("paired calibration output claim changed")
    return list(claims.values())


def _recompute_reference_outputs(
    *,
    source: Path,
    campaign: dict[str, Any],
    lab_root: Path,
    claims: Sequence[dict[str, Any]],
    expected_worker_sha256: str | None,
    workspace_path: Path | None,
) -> dict[tuple[str, ...], tuple[str, ...]]:
    """Rebuild the pinned baseline worker and recompute every retained request."""
    from .oracle_containment import ContainmentError, build_requested_containment

    protocol = campaign["oracle_protocol"]
    expected_runner = _calibration_runner(lab_root, campaign)
    with _candidate_execution_workspace(workspace_path) as temporary_root:
        worktree = temporary_root / "baseline"
        target = temporary_root / "baseline-target"
        # Cargo registry source paths can enter release binaries. Match the
        # measured baseline's private home while still rebuilding from scratch.
        cargo_home = temporary_root / "baseline-cargo-home"
        with pinned_profile_worktree(source, campaign, worktree):
            prepare_isolated_cargo_home(cargo_home)
            stage_oracle_crate(
                worktree, lab_root, campaign["upstream"]["toolchain"], cargo_home=cargo_home,
            )
            content_identity = worktree_content_identity(
                worktree, campaign["upstream"]["commit"]
            )
            rustc, _rustc_identity = selected_rustc_identity(
                campaign["upstream"]["toolchain"], clean_environment({})
            )
            environment = clean_environment(
                {
                    **campaign["measurement"]["environment"],
                    "CARGO_HOME": str(cargo_home),
                    "CARGO_TARGET_DIR": str(target),
                    "RUSTC": str(rustc),
                    "RUSTC_WRAPPER": "",
                    "RUSTC_WORKSPACE_WRAPPER": "",
                }
            )
            build_command = campaign["commands"]["oracle"][
                protocol["build_command_index"]
            ]
            build_argv = expand_command(
                build_command,
                worktree=worktree / ORACLE_CRATE_NAME,
                target_dir=target,
                lab_root=lab_root,
            )
            built = run_command(
                build_argv,
                cwd=worktree / ORACLE_CRATE_NAME,
                env=environment,
                timeout_seconds=campaign["measurement"]["timeout_seconds"],
                max_log_bytes=campaign["measurement"]["max_log_bytes"],
                log_path=temporary_root / "reference-build.log",
            )
            worker = target / "release" / "oracle-worker"
            if (
                built.returncode != 0
                or built.timed_out
                or built.output_exceeded
                or not worker.is_file()
                or worker.is_symlink()
                or (
                    expected_worker_sha256 is not None
                    and sha256_file(worker) != expected_worker_sha256
                )
            ):
                raise CampaignError("pinned calibration reference worker build failed")
            try:
                containment_options: dict[str, Any] = {
                    "cpu_affinity": campaign["measurement"].get(
                        "cpu_affinity", []
                    )
                }
                if "worker_memory_bytes" in protocol:
                    containment_options["memory_bytes"] = protocol[
                        "worker_memory_bytes"
                    ]
                if "cpu_quota_headroom_slots" in protocol:
                    containment_options["quota_headroom_slots"] = protocol[
                        "cpu_quota_headroom_slots"
                    ]
                mode, containment_factory = build_requested_containment(
                    protocol["wall_seconds"],
                    **containment_options,
                )
            except ContainmentError as exc:
                raise CampaignError(
                    "pinned calibration reference containment is unavailable"
                ) from exc
            if mode != campaign["activation"]["containment_profile"]:
                raise CampaignError(
                    "pinned calibration reference containment is weaker"
                )
            recomputed: dict[tuple[str, ...], tuple[str, ...]] = {}
            for claim in claims:
                paired = "operations" in protocol
                timing_mode = protocol.get("timing_mode")
                phased = timing_mode in PHASED_ORACLE_TIMING_MODES
                stable = timing_mode in STABLE_ORACLE_TIMING_MODES
                deferred_completion = timing_mode in DEFERRED_ORACLE_TIMING_MODES
                operation = claim.get("operation", "ifft")
                operations = protocol.get("operations", ["ifft"])
                if operation not in operations:
                    raise CampaignError(
                        "calibration reference operation is not in the campaign"
                    )
                operation_index = operations.index(operation)
                measured_op = {
                    "ifft": (
                        OP_PRELOAD_IFFT
                        if phased
                        else OP_PREPARED_IFFT
                        if paired
                        else OP_IFFT
                    ),
                    "fft": OP_PRELOAD_FFT if phased else OP_PREPARED_FFT,
                }.get(operation)
                if measured_op is None:
                    raise CampaignError("calibration reference operation is invalid")
                measured_requests = [
                    OracleRequest(
                        request_id=request_id,
                        op=measured_op,
                        input_bytes=(
                            transpose_simd_lanes(
                                generate_protocol_input(
                                    protocol,
                                    protocol["measurement_log"],
                                    claim["salt"]
                                    + operation_index
                                    * protocol["requests_per_sample"]
                                    + index,
                                ),
                                protocol["measurement_log"],
                            )
                            if operation == "fft"
                            else generate_protocol_input(
                                protocol,
                                protocol["measurement_log"],
                                claim["salt"]
                                + operation_index
                                * protocol["requests_per_sample"]
                                + index,
                            )
                        ),
                    )
                    for index, request_id in enumerate(claim["request_ids"])
                ]
                expected_operations = (measured_op,) * len(measured_requests)
                if claim.get("request_operations", expected_operations) != (
                    expected_operations
                ):
                    raise CampaignError(
                        "calibration reference request operation changed"
                    )
                expected_layout = (
                    "simd-lane-transposed" if operation == "fft" else "natural"
                )
                if claim.get("input_layout", expected_layout) != expected_layout:
                    raise CampaignError("calibration reference input layout changed")
                observed_inputs = tuple(
                    hashlib.sha256(request.input_bytes).hexdigest()
                    for request in measured_requests
                )
                if observed_inputs != claim["input_sha256"]:
                    raise CampaignError(
                        "calibration reference input regeneration failed"
                    )
                requests = measured_requests
                prefix_count = 0
                timed_count = None
                stable_warmup_count = 0
                if paired:
                    if not measured_requests or measured_requests[0].request_id <= 0:
                        raise CampaignError(
                            "calibration reference request identity is invalid"
                        )
                    prepare_op = {
                        "ifft": OP_PREPARE_IFFT,
                        "fft": OP_PREPARE_FFT,
                    }[operation]
                    prepare_request = OracleRequest(
                        request_id=measured_requests[0].request_id - 1,
                        op=prepare_op,
                        input_bytes=struct.pack("<I", protocol["measurement_log"]),
                    )
                    if phased:
                        run_op = {
                            "ifft": OP_RUN_PRELOADED_IFFT,
                            "fft": OP_RUN_PRELOADED_FFT,
                        }[operation]
                        measured_run_op = (
                            {
                                "ifft": OP_RUN_DEFERRED_IFFT,
                                "fft": OP_RUN_DEFERRED_FFT,
                            }[operation]
                            if deferred_completion
                            else run_op
                        )
                        fetch_op = {
                            "ifft": OP_FETCH_PRELOADED_IFFT,
                            "fft": OP_FETCH_PRELOADED_FFT,
                        }[operation]
                        if stable:
                            phase_ids = claim.get("phase_request_ids")
                            expected_phases = {
                                "configure",
                                "warmup_prepare",
                                "warmup_preload",
                                "warmup_run",
                                "prepare",
                                "preload",
                                "run",
                                "fetch",
                            }
                            if (
                                not isinstance(phase_ids, dict)
                                or set(phase_ids) != expected_phases
                                or any(
                                    not isinstance(values, tuple)
                                    or not values
                                    or any(type(value) is not int for value in values)
                                    for values in phase_ids.values()
                                )
                                or any(
                                    len(phase_ids[name]) != 1
                                    for name in (
                                        "configure",
                                        "warmup_prepare",
                                        "warmup_run",
                                        "prepare",
                                        "run",
                                    )
                                )
                                or phase_ids["preload"] != claim["request_ids"]
                                or len(phase_ids["fetch"])
                                != len(measured_requests)
                                or tuple(claim.get("runtime_binding", ()))
                                != tuple(campaign["measurement"]["cpu_affinity"])
                            ):
                                raise CampaignError(
                                    "stable calibration reference phases changed"
                                )
                            warmup = claim.get("warmup")
                            stable_warmup_count = protocol[
                                "warmup_requests_per_sample"
                            ]
                            if (
                                not isinstance(warmup, dict)
                                or set(warmup)
                                != {
                                    "salt",
                                    "input_layout",
                                    "request_ids",
                                    "request_operations",
                                    "input_sha256",
                                }
                                or warmup["input_layout"] != expected_layout
                                or warmup["request_ids"]
                                != phase_ids["warmup_preload"]
                                or len(warmup["request_ids"])
                                != stable_warmup_count
                                or warmup["request_operations"]
                                != (measured_op,) * stable_warmup_count
                            ):
                                raise CampaignError(
                                    "stable calibration warmup claim changed"
                                )
                            warmup_requests = []
                            for index, request_id in enumerate(
                                warmup["request_ids"]
                            ):
                                input_bytes = generate_protocol_input(
                                    protocol,
                                    protocol["measurement_log"],
                                    warmup["salt"]
                                    + operation_index * stable_warmup_count
                                    + index,
                                )
                                if operation == "fft":
                                    input_bytes = transpose_simd_lanes(
                                        input_bytes,
                                        protocol["measurement_log"],
                                    )
                                warmup_requests.append(
                                    OracleRequest(
                                        request_id=request_id,
                                        op=measured_op,
                                        input_bytes=input_bytes,
                                    )
                                )
                            if tuple(
                                hashlib.sha256(request.input_bytes).hexdigest()
                                for request in warmup_requests
                            ) != warmup["input_sha256"]:
                                raise CampaignError(
                                    "stable calibration warmup regeneration failed"
                                )
                            configure_request = OracleRequest(
                                request_id=phase_ids["configure"][0],
                                op=OP_CONFIGURE_PINNED_RUNTIME,
                                input_bytes=encode_pinned_runtime_request(
                                    campaign["measurement"]["cpu_affinity"]
                                ),
                            )
                            warmup_prepare_request = OracleRequest(
                                request_id=phase_ids["warmup_prepare"][0],
                                op=prepare_op,
                                input_bytes=struct.pack(
                                    "<I", protocol["measurement_log"]
                                ),
                            )
                            warmup_run_request = OracleRequest(
                                request_id=phase_ids["warmup_run"][0],
                                op=run_op,
                                input_bytes=struct.pack(
                                    "<I", stable_warmup_count
                                ),
                            )
                            prepare_request = OracleRequest(
                                request_id=phase_ids["prepare"][0],
                                op=prepare_op,
                                input_bytes=struct.pack(
                                    "<I", protocol["measurement_log"]
                                ),
                            )
                            run_request = OracleRequest(
                                request_id=phase_ids["run"][0],
                                op=measured_run_op,
                                input_bytes=struct.pack(
                                    "<I", len(measured_requests)
                                ),
                            )
                            fetch_requests = [
                                OracleRequest(
                                    request_id=request_id,
                                    op=fetch_op,
                                    input_bytes=struct.pack("<I", index),
                                )
                                for index, request_id in enumerate(
                                    phase_ids["fetch"]
                                )
                            ]
                            requests = [
                                configure_request,
                                warmup_prepare_request,
                                *warmup_requests,
                                warmup_run_request,
                                prepare_request,
                                *measured_requests,
                                run_request,
                                *fetch_requests,
                            ]
                            prefix_count = (
                                4
                                + stable_warmup_count
                                + len(measured_requests)
                            )
                        else:
                            request_base = prepare_request.request_id
                            run_request = OracleRequest(
                                request_id=request_base
                                | (len(measured_requests) + 1),
                                op=measured_run_op,
                                input_bytes=struct.pack(
                                    "<I", len(measured_requests)
                                ),
                            )
                            fetch_requests = [
                                OracleRequest(
                                    request_id=request_base
                                    | (len(measured_requests) + 2 + index),
                                    op=fetch_op,
                                    input_bytes=struct.pack("<I", index),
                                )
                                for index in range(len(measured_requests))
                            ]
                            requests = [
                                prepare_request,
                                *measured_requests,
                                run_request,
                                *fetch_requests,
                            ]
                            prefix_count = 1 + len(measured_requests)
                        timed_count = 1
                    else:
                        requests = [prepare_request, *measured_requests]
                        prefix_count = 1
                try:
                    containment = containment_factory()
                except ContainmentError as exc:
                    raise CampaignError(
                        "pinned calibration reference containment is unavailable"
                    ) from exc
                measured = run_oracle_worker(
                    worker,
                    requests,
                    wall_seconds=protocol["wall_seconds"],
                    containment=containment,
                    untimed_prefix_requests=prefix_count,
                    timed_response_requests=timed_count,
                )
                runtime_responses = []
                warmup_run_responses = []
                if stable:
                    runtime_responses = measured.responses[:1]
                    warmup_preload_end = 2 + stable_warmup_count
                    warmup_run_responses = measured.responses[
                        warmup_preload_end : warmup_preload_end + 1
                    ]
                    preparation_responses = [
                        *measured.responses[1:2],
                        *measured.responses[2:warmup_preload_end],
                        *measured.responses[
                            warmup_preload_end + 1 : warmup_preload_end + 2
                        ],
                        *measured.responses[
                            warmup_preload_end + 2 : prefix_count
                        ],
                    ]
                    run_responses = measured.responses[
                        prefix_count : prefix_count + 1
                    ]
                    measured_responses = measured.responses[prefix_count + 1 :]
                elif phased:
                    preparation_responses = measured.responses[:prefix_count]
                    run_responses = measured.responses[
                        prefix_count : prefix_count + 1
                    ]
                    measured_responses = measured.responses[prefix_count + 1 :]
                else:
                    preparation_responses = measured.responses[:prefix_count]
                    run_responses = []
                    measured_responses = measured.responses[prefix_count:]
                if (
                    measured.status != "COMPLETED"
                    or (
                        expected_worker_sha256 is not None
                        and measured.worker_sha256 != expected_worker_sha256
                    )
                    or len(measured.responses) != len(requests)
                    or any(response.status != 0 for response in measured.responses)
                    or (
                        prefix_count > 0
                        and (
                            any(
                                response.output_bytes != b""
                                for response in preparation_responses
                            )
                            or (
                                phased
                                and (
                                    len(run_responses) != 1
                                    or len(measured_responses)
                                    != len(measured_requests)
                                )
                            )
                        )
                    )
                ):
                    raise CampaignError("pinned calibration reference execution failed")
                if stable:
                    expected_runtime_binding = encode_pinned_runtime_request(
                        campaign["measurement"]["cpu_affinity"]
                    )
                    if (
                        len(runtime_responses) != 1
                        or runtime_responses[0].output_bytes
                        != expected_runtime_binding
                        or len(warmup_run_responses) != 1
                    ):
                        raise CampaignError(
                            "pinned calibration stable runtime replay failed"
                        )
                    try:
                        warmup_commitments = parse_snapshot_commitment(
                            warmup_run_responses[0].output_bytes,
                            expected_count=stable_warmup_count,
                            expected_output_bytes=4
                            * (1 << protocol["measurement_log"]),
                        )
                    except ValueError as exc:
                        raise CampaignError(
                            "pinned calibration warmup commitment is invalid"
                        ) from exc
                    if tuple(
                        item["sha256"] for item in warmup_commitments
                    ) != tuple(claim["warmup_output_sha256"]):
                        raise CampaignError(
                            "pinned calibration warmup output changed during replay"
                        )
                output_digests = tuple(
                    hashlib.sha256(response.output_bytes).hexdigest()
                    for response in measured_responses
                )
                if phased:
                    if deferred_completion:
                        try:
                            parse_run_completion(
                                run_responses[0].output_bytes,
                                expected_count=len(measured_requests),
                            )
                        except ValueError as exc:
                            raise CampaignError(
                                "pinned calibration run completion is invalid"
                            ) from exc
                    else:
                        try:
                            commitments = parse_snapshot_commitment(
                                run_responses[0].output_bytes,
                                expected_count=len(measured_requests),
                                expected_output_bytes=4
                                * (1 << protocol["measurement_log"]),
                            )
                        except ValueError as exc:
                            raise CampaignError(
                                "pinned calibration snapshot commitment is invalid"
                            ) from exc
                        if (
                            tuple(item["sha256"] for item in commitments)
                            != output_digests
                        ):
                            raise CampaignError(
                                "pinned calibration fetch contradicts its timed commitment"
                            )
                recomputed[observed_inputs] = output_digests
            if (
                worktree_content_identity(worktree, campaign["upstream"]["commit"])
                != content_identity
                or _calibration_runner(lab_root, campaign)
                != expected_runner
            ):
                raise CampaignError(
                    "calibration reference sources changed during replay"
                )
    return recomputed


def _verify_calibration_outputs_against_reference(
    *,
    source: Path,
    campaign: dict[str, Any],
    lab_root: Path,
    root: Path,
    sessions: Sequence[dict[str, Any]],
    workspace_path: Path | None,
    require_worker_identity: bool,
) -> None:
    claims = [
        claim
        for session in sessions
        for claim in _calibration_output_claims(root, session)
    ]
    workers = {session["metrics"]["oracle_worker_sha256"] for session in sessions}
    if len(workers) != 1:
        raise CampaignError(
            "calibration sessions used different oracle worker executables"
        )
    recomputed = _recompute_reference_outputs(
        source=source,
        campaign=campaign,
        lab_root=lab_root,
        claims=claims,
        expected_worker_sha256=(
            next(iter(workers)) if require_worker_identity else None
        ),
        workspace_path=workspace_path,
    )
    claimed = {claim["input_sha256"]: claim["output_sha256"] for claim in claims}
    if recomputed != claimed:
        raise CampaignError("calibration oracle outputs contradict rebuilt reference")


def _verify_no_change_patch(
    result: dict[str, Any], artifacts_root: Path, expected_patch: bytes
) -> None:
    patches = [
        artifact for artifact in result["artifacts"] if artifact["kind"] == "patch"
    ]
    if len(patches) != 1:
        raise CampaignError("calibration result lacks one retained no-change patch")
    raw = _verified_artifact_bytes(
        artifacts_root,
        _safe_relative(patches[0]["path"]),
        patches[0]["sha256"],
        capture_limit=10_000_000,
    )
    if raw is None or not hmac.compare_digest(raw, expected_patch):
        raise CampaignError("calibration patch is not the evaluator no-change patch")


def _verify_calibration_runner(
    result: dict[str, Any], calibration_runner: dict[str, Any]
) -> None:
    calibration_files = calibration_runner.get("files", {})
    result_files = result.get("runner", {}).get("files", {})
    if not isinstance(calibration_files, dict) or not isinstance(result_files, dict):
        raise CampaignError("calibration runner identity is invalid")
    if any(
        calibration_files.get(path) != digest for path, digest in result_files.items()
    ):
        raise CampaignError("calibration result used a substituted runner")


def _assess_result(
    result: dict[str, Any],
    campaign: dict[str, Any],
    artifacts_root: Path,
    expected_patch: bytes,
    oracle_request_inventory: set[tuple[str, ...]] | None = None,
    source: Path | None = None,
    *,
    preview_result: bool = False,
) -> dict[str, Any]:
    _validate_calibration_result_for_campaign(
        campaign, result, artifacts_root, oracle_request_inventory, source,
        preview_result=preview_result,
    )
    expected_patch_digest = hashlib.sha256(expected_patch).hexdigest()
    _verify_no_change_patch(result, artifacts_root, expected_patch)
    if (
        result["status"] != "VALID_NOT_FASTER"
        or result["reason_code"] != "IMPROVEMENT_FLOOR_NOT_CLEARED"
        or result["evidence_class"] != "MEASURED_ATTEMPT"
        or result["patch_digest"] != expected_patch_digest
        or result["changed_paths"] != [NO_CHANGE_PATH]
    ):
        raise CampaignError("calibration run is not a valid no-change result")
    required = {
        "edit-surface",
        "visible_checks",
        "reserved_checks",
        "proof_smoke",
        "oracle",
        "oracle-worker-measurement",
        "paired-measurement",
    }
    passed = {
        gate.get("name")
        for gate in result["gates"]
        if isinstance(gate, dict) and gate.get("outcome") == "passed"
    }
    validate_v3_measurement_preflights(
        result["gates"], campaign["measurement"].get("quiet_host")
    )
    if not required.issubset(passed):
        raise CampaignError("calibration result lacks required passing gates")
    measurement = result["measurement"]
    if not isinstance(measurement, dict) or measurement.get("stable") is not True:
        raise CampaignError("calibration result is not stable")
    speedup = measurement.get("speedup")
    floor = campaign["measurement"]["minimum_speedup"]
    if (
        not isinstance(speedup, (int, float))
        or isinstance(speedup, bool)
        or not math.isfinite(speedup)
        or not 1.0 / floor < speedup < floor
    ):
        raise CampaignError("no-change aggregate escaped the frozen equivalence band")
    operation_detail = measurement.get("operation_detail")
    operation_floors = campaign["measurement"].get(
        "per_operation_minimum_speedup"
    )
    if operation_floors is not None:
        operations = campaign["oracle_protocol"]["operations"]
        if (
            not isinstance(operation_detail, dict)
            or set(operation_detail) != set(operations)
        ):
            raise CampaignError("calibration result lacks per-operation evidence")
        for operation in operations:
            operation_floor = operation_floors[operation]
            operation_measurement = operation_detail.get(operation)
            operation_speedup = (
                operation_measurement.get("speedup")
                if isinstance(operation_measurement, dict)
                else None
            )
            if (
                operation_measurement is None
                or operation_measurement.get("stable") is not True
                or not isinstance(operation_speedup, (int, float))
                or isinstance(operation_speedup, bool)
                or not math.isfinite(operation_speedup)
                or not operation_floor
                < operation_speedup
                < 1.0 / operation_floor
            ):
                raise CampaignError(
                    f"no-change {operation} escaped the frozen equivalence band"
                )
    detail = measurement.get("cross_block_detail")
    if not isinstance(detail, list) or len(detail) != 4:
        raise CampaignError("calibration result lacks four mirrored blocks")
    ratios = [block.get("ratio") for block in detail if isinstance(block, dict)]
    limit = campaign["measurement"]["cross_block_max_deviation"]
    if len(ratios) != 4 or any(
        not isinstance(ratio, (int, float))
        or isinstance(ratio, bool)
        or not math.isfinite(ratio)
        or abs(ratio - 1.0) > limit
        for ratio in ratios
    ):
        raise CampaignError("no-change mirrored block escaped the frozen band")
    worker_hashes = _oracle_worker_hashes(result, artifacts_root)
    service_metrics = (
        _assess_no_change_timed_cpu_service(
            _oracle_measurement_evidence(result, artifacts_root), campaign
        )
        if "timed_cpu_service" in campaign["measurement"]
        else {}
    )
    return {
        "speedup": float(speedup),
        "baseline_relative_mad": float(measurement["baseline_relative_mad"]),
        "candidate_relative_mad": float(measurement["candidate_relative_mad"]),
        "max_block_deviation_from_one": max(
            abs(float(ratio) - 1.0) for ratio in ratios
        ),
        "cross_block_agreement": float(measurement["cross_block_agreement"]),
        "oracle_worker_sha256": next(iter(worker_hashes)),
        **service_metrics,
    }


def _validate_session(
    root: Path,
    campaign: dict[str, Any],
    receipt: dict[str, Any],
    digest: str,
    lab_root: Path,
    expected_patch: bytes,
    oracle_request_inventory: set[tuple[str, ...]] | None = None,
    source: Path | None = None,
) -> dict[str, Any]:
    if SHA256_RE.fullmatch(str(digest)) is None:
        raise CampaignError("invalid calibration session digest")
    session = _load_canonical_json(
        root / ACTIVATION_SESSION_DIRECTORY / f"{digest}.json"
    )
    if not isinstance(session, dict):
        raise CampaignError("retained calibration session mismatch")
    expected_keys = {
        "schema_version",
        "truth_label",
        "session_id",
        "campaign_id",
        "campaign_digest",
        "freeze_receipt_digest",
        "result_path",
        "artifacts_path",
        "result_record_digest",
        "patch_digest",
        "runner",
        "outcome",
        "reason",
        "metrics",
        "session_digest",
    }
    session_id = session.get("session_id")
    result_path = _safe_relative(session.get("result_path"))
    artifacts_path = _safe_relative(session.get("artifacts_path"))
    expected_result = f"{CALIBRATION_RUN_DIRECTORY}/{session_id}/artifacts/"
    if (
        set(session) != expected_keys
        or session["schema_version"] != 2
        or session["truth_label"] != "EVALUATOR_OWNED_AA_CALIBRATION_SESSION"
        or not isinstance(session_id, str)
        or SESSION_ID_RE.fullmatch(session_id) is None
        or session["campaign_id"] != campaign["campaign_id"]
        or session["campaign_digest"] != receipt["campaign_digest"]
        or session["freeze_receipt_digest"] != receipt["receipt_digest"]
        or not result_path.startswith(expected_result)
        or artifacts_path != f"{CALIBRATION_RUN_DIRECTORY}/{session_id}/artifacts"
        or SHA256_RE.fullmatch(str(session["result_record_digest"])) is None
        or SHA256_RE.fullmatch(str(session["patch_digest"])) is None
        or session["runner"] != _calibration_runner(lab_root, campaign)
        or session["outcome"] != "PASS"
        or session["reason"] != "NO_CHANGE_REPLAY_PASSED"
        or not isinstance(session["metrics"], dict)
        or session["session_digest"] != digest
        or _session_digest(session) != digest
    ):
        raise CampaignError("retained calibration session mismatch")
    result = _load_result(root / result_path)
    if result["record_digest"] != session["result_record_digest"]:
        raise CampaignError("calibration result identity mismatch")
    if (
        result["candidate_id"] != f"calibration-{session_id}"
        or result["agent_id"] != "evaluator-calibration"
        or result["agent_model"] != "evaluator-owned no-change"
    ):
        raise CampaignError("calibration result is not evaluator-authored")
    _verify_calibration_runner(result, session["runner"])
    metrics = _assess_result(
        result,
        campaign,
        root / artifacts_path,
        expected_patch,
        oracle_request_inventory,
        source,
    )
    if metrics != session["metrics"]:
        raise CampaignError("calibration summary contradicts replayed evidence")
    return session


def validate_activation_attestation(
    campaign: dict[str, Any],
    decision: dict[str, Any],
    *,
    public_pem: bytes,
    freeze_receipt_digest: str | None = None,
) -> dict[str, Any]:
    """Validate the signed GO envelope without relying on calibration paths."""
    campaign = validate_campaign(copy.deepcopy(campaign))
    expected_campaign_digest = sha256_bytes(canonical_json_bytes(campaign))
    expected_keys = {
        "schema_version",
        "truth_label",
        "decision",
        "campaign_id",
        "campaign_digest",
        "freeze_receipt_digest",
        "activation_policy_version",
        "authority_algorithm",
        "authority_public_key_sha256",
        "containment_profile",
        "session_record_digests",
        "activation_request_digest",
        "fresh_replay_digest",
        "fresh_replay_measurement_uid",
        "fresh_replay_signer_uid",
        "fresh_replay_completed_at",
        "signed_at",
        "created_at",
        "authorization_signature",
        "decision_digest",
    }
    sessions = (
        decision.get("session_record_digests") if isinstance(decision, dict) else None
    )
    created_at = decision.get("created_at") if isinstance(decision, dict) else None
    replay_completed_at = (
        decision.get("fresh_replay_completed_at")
        if isinstance(decision, dict)
        else None
    )
    signed_at = decision.get("signed_at") if isinstance(decision, dict) else None
    try:
        parsed_created_at = dt.datetime.fromisoformat(
            str(created_at).removesuffix("Z") + "+00:00"
        )
        parsed_replay_completed_at = dt.datetime.fromisoformat(
            str(replay_completed_at).removesuffix("Z") + "+00:00"
        )
        parsed_signed_at = dt.datetime.fromisoformat(
            str(signed_at).removesuffix("Z") + "+00:00"
        )
    except ValueError:
        parsed_created_at = None
        parsed_replay_completed_at = None
        parsed_signed_at = None
    try:
        public_key = _ed25519_public_key(public_pem)
    except (CampaignError, TypeError):
        public_key = b""
    if (
        not isinstance(decision, dict)
        or set(decision) != expected_keys
        or decision["schema_version"] != 4
        or decision["truth_label"] != "EVALUATOR_OWNED_AA_CALIBRATION_DECISION"
        or decision["decision"] != "GO"
        or decision["campaign_id"] != campaign["campaign_id"]
        or decision["campaign_digest"] != expected_campaign_digest
        or (
            freeze_receipt_digest is not None
            and decision["freeze_receipt_digest"] != freeze_receipt_digest
        )
        or not isinstance(decision["freeze_receipt_digest"], str)
        or SHA256_RE.fullmatch(decision["freeze_receipt_digest"]) is None
        or decision["activation_policy_version"] != ACTIVATION_POLICY_VERSION
        or decision["authority_algorithm"] != ACTIVATION_AUTHORITY_ALGORITHM
        or decision["authority_public_key_sha256"]
        != campaign["activation"]["authority_public_key_sha256"]
        or not isinstance(public_pem, bytes)
        or hashlib.sha256(public_pem).hexdigest()
        != campaign["activation"]["authority_public_key_sha256"]
        or decision["containment_profile"] != "cgroup-supervised"
        or not isinstance(sessions, list)
        or len(sessions) != 3
        or any(not isinstance(value, str) for value in sessions)
        or len(set(sessions)) != 3
        or any(SHA256_RE.fullmatch(value) is None for value in sessions)
        or not isinstance(decision["activation_request_digest"], str)
        or SHA256_RE.fullmatch(decision["activation_request_digest"]) is None
        or not isinstance(decision["fresh_replay_digest"], str)
        or SHA256_RE.fullmatch(decision["fresh_replay_digest"]) is None
        or not isinstance(decision["fresh_replay_measurement_uid"], int)
        or isinstance(decision["fresh_replay_measurement_uid"], bool)
        or not 0 < decision["fresh_replay_measurement_uid"] < 2**31
        or not isinstance(decision["fresh_replay_signer_uid"], int)
        or isinstance(decision["fresh_replay_signer_uid"], bool)
        or not 0 < decision["fresh_replay_signer_uid"] < 2**31
        or decision["fresh_replay_measurement_uid"]
        == decision["fresh_replay_signer_uid"]
        or re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z",
            str(decision["created_at"]),
        )
        is None
        or parsed_created_at is None
        or parsed_created_at.tzinfo != dt.timezone.utc
        or re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z",
            str(replay_completed_at),
        )
        is None
        or parsed_replay_completed_at is None
        or parsed_replay_completed_at.tzinfo != dt.timezone.utc
        or re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z",
            str(signed_at),
        )
        is None
        or parsed_signed_at is None
        or parsed_signed_at.tzinfo != dt.timezone.utc
        or parsed_created_at
        > parsed_replay_completed_at + dt.timedelta(seconds=MAX_CLOCK_SKEW_SECONDS)
        or parsed_replay_completed_at
        > parsed_signed_at + dt.timedelta(seconds=MAX_CLOCK_SKEW_SECONDS)
        or parsed_signed_at - parsed_replay_completed_at
        > dt.timedelta(seconds=MAX_FRESH_REPLAY_AGE_SECONDS)
        or not _verify_decision_signature(decision, public_key)
        or decision["decision_digest"] != _decision_digest(decision)
    ):
        raise CampaignError("Linux x86 activation decision mismatch")
    return decision


def validate_activation_decision(
    campaign: dict[str, Any],
    receipt: dict[str, Any],
    decision: dict[str, Any],
    *,
    root: Path,
    source: Path,
    public_pem: bytes,
    lab_root: Path,
) -> dict[str, Any]:
    campaign = validate_campaign(copy.deepcopy(campaign))
    receipt = _validate_receipt(campaign, receipt)
    decision = validate_activation_attestation(
        campaign,
        decision,
        public_pem=public_pem,
        freeze_receipt_digest=receipt["receipt_digest"],
    )
    request = _load_canonical_json(root / ACTIVATION_REQUEST_NAME)
    _validate_signing_request(campaign, receipt, request)
    if request["request_digest"] != decision["activation_request_digest"]:
        raise CampaignError("activation decision request binding mismatch")
    expected_patch = _no_change_patch(source.resolve())
    sessions = decision["session_record_digests"]
    observed_ids: list[str] = []
    observed_results: set[str] = set()
    observed_workers: set[str] = set()
    observed_requests: set[tuple[str, ...]] = set()
    original_sessions: list[dict[str, Any]] = []
    for digest in sessions:
        session = _validate_session(
            root,
            campaign,
            receipt,
            digest,
            lab_root,
            expected_patch,
            observed_requests,
            source,
        )
        original_sessions.append(session)
        if session["result_record_digest"] in observed_results:
            raise CampaignError("calibration decision reuses a result")
        observed_ids.append(session["session_id"])
        observed_results.add(session["result_record_digest"])
        observed_workers.add(session["metrics"]["oracle_worker_sha256"])
    if observed_ids != ["linux-x86-aa-01", "linux-x86-aa-02", "linux-x86-aa-03"]:
        raise CampaignError("calibration sessions are missing or out of order")
    if len(observed_workers) != 1:
        raise CampaignError(
            "calibration sessions used different oracle worker executables"
        )
    _verify_calibration_outputs_against_reference(
        source=source,
        campaign=campaign,
        lab_root=lab_root,
        root=root,
        sessions=original_sessions,
        workspace_path=None,
        require_worker_identity=False,
    )
    replay = _load_canonical_json(root / ACTIVATION_FRESH_REPLAY_NAME)
    _validate_fresh_replay_receipt(
        campaign,
        receipt,
        replay,
        request_digest=request["request_digest"],
        expected_replay_digest=decision["fresh_replay_digest"],
        signer_uid=decision["fresh_replay_signer_uid"],
        original_session_digests=sessions,
    )
    fresh_sessions, fresh_root = _validate_fresh_replay_bundle(
        root=root,
        campaign=campaign,
        receipt=receipt,
        replay=replay,
        lab_root=lab_root,
        expected_patch=expected_patch,
        oracle_request_inventory=observed_requests,
        source=source,
    )
    fresh_workers = {
        session["metrics"]["oracle_worker_sha256"] for session in fresh_sessions
    }
    if fresh_workers != observed_workers:
        raise CampaignError(
            "original and fresh replay used different oracle workers"
        )
    _verify_calibration_outputs_against_reference(
        source=source,
        campaign=campaign,
        lab_root=lab_root,
        root=fresh_root,
        sessions=fresh_sessions,
        workspace_path=None,
        require_worker_identity=False,
    )
    if (
        replay["measurement_uid"] != decision["fresh_replay_measurement_uid"]
        or replay["completed_at"] != decision["fresh_replay_completed_at"]
    ):
        raise CampaignError("activation fresh replay identity mismatch")
    return decision


def _load_activation_inputs(
    campaign_path: Path, campaign: dict[str, Any]
) -> tuple[Path, dict[str, Any]]:
    root = campaign_path.resolve().parent
    receipt = _validate_receipt(
        campaign, _load_canonical_json(root / "freeze-receipt.json")
    )
    return root, receipt


def _calibration_workspace_path(root: Path) -> Path:
    """Keep original and fresh-replay builds at one evaluator-owned path."""
    campaign_root = (
        root.parent if root.name == ACTIVATION_FRESH_REPLAY_DIRECTORY else root
    )
    return campaign_root / CALIBRATION_WORKSPACE_NAME


def validate_preview_linux_x86_campaign(
    campaign_path: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate the deterministic v11-to-v9 rehearsal without authorizing it.

    Preview validation deliberately omits the reviewed output-digest anchors
    required by ``validate_frozen_linux_x86_campaign``. It still binds the
    rehearsal to the reviewed v11 input, evaluator host, activation authority,
    and deterministic freezer. Its output is evidence for a later anchor
    review, never evidence that formal calibration or scoring is authorized.
    """
    resolved = campaign_path.resolve()
    campaign = validate_campaign(_load_canonical_json(resolved))
    _, receipt = _load_activation_inputs(resolved, campaign)
    if (
        campaign["campaign_id"] != FROZEN_LINUX_X86_LONG_SIGNAL_ID
        or receipt["base_campaign_id"] != REVIEWED_LONG_SIGNAL_CAMPAIGN_ID
        or sha256_bytes(canonical_json_bytes(receipt["host_policy"]))
        != FROZEN_LINUX_X86_HOST_POLICY_DIGEST
        or receipt["authority_public_key_sha256"]
        != FROZEN_LINUX_X86_AUTHORITY_DIGEST
    ):
        raise CampaignError(
            "Linux x86 preview does not match the reviewed rehearsal identity"
        )
    reviewed_base_path = (
        Path(__file__).resolve().parents[1]
        / f"campaigns/{REVIEWED_LONG_SIGNAL_CAMPAIGN_ID}/campaign.json"
    )
    expected_campaign, expected_receipt = freeze_linux_x86_campaign(
        load_json(reviewed_base_path),
        receipt["host_policy"],
        FROZEN_LINUX_X86_LONG_SIGNAL_ID,
        FROZEN_LINUX_X86_AUTHORITY_DIGEST,
        cpu_affinity=campaign["measurement"].get("cpu_affinity"),
        cpu_topology=campaign["measurement"].get("cpu_topology"),
        quiet_host=campaign["measurement"].get("quiet_host"),
    )
    if (
        canonical_json_bytes(campaign) != canonical_json_bytes(expected_campaign)
        or receipt != expected_receipt
    ):
        raise CampaignError(
            "Linux x86 preview is not the reviewed deterministic rehearsal freeze"
        )
    return campaign, receipt


def validate_frozen_linux_x86_campaign(
    campaign_path: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Prove the campaign is exactly one reviewed base-to-Linux derivation.

    A successful return binds the campaign identity and digest, captured host
    policy, calibration-required activation state, public authority identity,
    and receipt digest to evaluator-owned constants and the deterministic
    freezer applied to its checked-in reviewed base. This identity boundary
    assumes SHA-256 collision resistance. It does not prove private-key custody
    or authorize scoring; those guarantees begin at the independently signed
    fresh replay. Rehashing coordinated policy edits is insufficient.
    """
    resolved = campaign_path.resolve()
    campaign = validate_campaign(_load_canonical_json(resolved))
    _, receipt = _load_activation_inputs(resolved, campaign)
    anchors = FROZEN_LINUX_X86_CAMPAIGNS.get(campaign["campaign_id"])
    if (
        anchors is None
        or sha256_bytes(canonical_json_bytes(campaign))
        != anchors["campaign_digest"]
        or receipt["receipt_digest"] != anchors["receipt_digest"]
        or receipt["base_campaign_id"] != anchors["base_campaign_id"]
        or sha256_bytes(canonical_json_bytes(receipt["host_policy"]))
        != FROZEN_LINUX_X86_HOST_POLICY_DIGEST
        or receipt["authority_public_key_sha256"]
        != FROZEN_LINUX_X86_AUTHORITY_DIGEST
    ):
        raise CampaignError(
            "Linux x86 campaign does not match the reviewed trust anchors"
        )
    reviewed_base_path = (
        Path(__file__).resolve().parents[1]
        / f"campaigns/{receipt['base_campaign_id']}/campaign.json"
    )
    expected_campaign, expected_receipt = freeze_linux_x86_campaign(
        load_json(reviewed_base_path),
        receipt["host_policy"],
        campaign["campaign_id"],
        FROZEN_LINUX_X86_AUTHORITY_DIGEST,
        cpu_affinity=campaign["measurement"].get("cpu_affinity"),
        cpu_topology=campaign["measurement"].get("cpu_topology"),
        quiet_host=campaign["measurement"].get("quiet_host"),
    )
    if (
        canonical_json_bytes(campaign) != canonical_json_bytes(expected_campaign)
        or receipt != expected_receipt
    ):
        raise CampaignError(
            "Linux x86 campaign is not the reviewed deterministic freeze"
        )
    return campaign, receipt


def _require_formal_linux_x86_anchor(
    campaign_path: Path, campaign: dict[str, Any]
) -> None:
    """Bind every formal Linux activation to reviewed campaign and receipt bytes.

    Preview calibration uses a separate deterministic input validator and cannot
    establish a formal A/A session or authorize scoring.
    """
    campaign_id = campaign["campaign_id"]
    if (
        campaign_id.startswith("stwo-simd-kernel-linux-x86-v")
        or campaign.get("activation", {}).get("state") == "CALIBRATION_REQUIRED"
    ):
        validate_frozen_linux_x86_campaign(campaign_path)


def require_calibration_authority(
    campaign_path: Path,
    campaign: dict[str, Any],
    *,
    public_key_path: Path | None,
    preview_result: bool = False,
) -> None:
    if preview_result:
        validate_preview_linux_x86_campaign(campaign_path)
    else:
        _require_formal_linux_x86_anchor(campaign_path, campaign)
    if public_key_path is None:
        raise CampaignError("campaign calibration authority is unavailable")
    _load_activation_inputs(campaign_path, campaign)
    _public_authority(campaign, public_key_path.absolute())
    _require_current_host(campaign)


def require_linux_x86_activation(
    campaign_path: Any, campaign: dict[str, Any], *, source: Path
) -> tuple[dict[str, Any], bytes]:
    """Authorize scoring before patch bytes are read.

    The current host, freeze receipt, public-key identity, and signed three-session
    replay must all match the frozen campaign. Candidate processes never receive or
    share filesystem access with the private signing key.
    """
    _require_formal_linux_x86_anchor(Path(campaign_path), campaign)
    key_name = os.environ.get(ACTIVATION_PUBLIC_KEY_ENV)
    if not key_name:
        raise CampaignError(
            "campaign requires evaluator-owned A/A calibration authorization"
        )
    try:
        root, receipt = _load_activation_inputs(Path(campaign_path), campaign)
        public_key_path = Path(key_name).absolute()
        public_pem = _public_authority(campaign, public_key_path)
        _require_current_host(campaign)
        decision = _load_canonical_json(root / ACTIVATION_DECISION_NAME)
        validated = validate_activation_decision(
            campaign,
            receipt,
            decision,
            root=root,
            source=source,
            public_pem=public_pem,
            lab_root=Path(__file__).resolve().parents[1],
        )
        return validated, public_pem
    except (CampaignError, OSError, ValueError) as exc:
        raise CampaignError(
            "campaign requires evaluator-owned A/A calibration authorization"
        ) from exc


def freeze_linux_x86_campaign(
    base_campaign: dict[str, Any],
    host_policy: dict[str, Any],
    campaign_id: str,
    authority_public_key_sha256: str,
    *,
    cpu_affinity: Sequence[int] | None = None,
    cpu_topology: Sequence[dict[str, int]] | None = None,
    quiet_host: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Bind the reviewed challenge, actual Linux host, and activation authority."""
    input_digest = sha256_bytes(canonical_json_bytes(base_campaign))
    base = validate_campaign(copy.deepcopy(base_campaign))
    if REVIEWED_BASE_CAMPAIGNS.get(base["campaign_id"]) != input_digest:
        raise CampaignError("Linux x86 freezing requires a reviewed base campaign")
    if (
        CAMPAIGN_ID_RE.fullmatch(campaign_id) is None
        or campaign_id == base["campaign_id"]
    ):
        raise CampaignError("Linux x86 campaign_id must be a new safe identifier")
    _check_base_target(base["campaign_id"], campaign_id)
    if (
        not isinstance(authority_public_key_sha256, str)
        or SHA256_RE.fullmatch(authority_public_key_sha256) is None
    ):
        raise CampaignError("Linux x86 freezing requires a pinned activation authority")
    _validate_linux_x86_host(host_policy)
    campaign = copy.deepcopy(base)
    campaign["campaign_id"] = campaign_id
    campaign["title"] = (
        "Stwo SIMD FFT/IFFT Linux x86 discovery pilot"
        if base["campaign_id"] == REVIEWED_BASE_CAMPAIGN_ID
        else "Stwo SIMD backend Linux x86 challenge"
    )
    campaign["measurement"]["host_policy"] = copy.deepcopy(host_policy)
    campaign["activation"] = {
        "state": "CALIBRATION_REQUIRED",
        "authority_algorithm": ACTIVATION_AUTHORITY_ALGORITHM,
        "authority_public_key_sha256": authority_public_key_sha256,
        "containment_profile": "cgroup-supervised",
        "policy_version": ACTIVATION_POLICY_VERSION,
        "sessions_required": 3,
    }
    if len({cpu_affinity is None, cpu_topology is None, quiet_host is None}) != 1:
        raise CampaignError(
            "Linux measurement CPU affinity, topology, and quiet-host policy must be supplied together"
        )
    if cpu_affinity is not None:
        campaign["measurement"]["cpu_affinity"] = list(cpu_affinity)
        campaign["measurement"]["cpu_topology"] = copy.deepcopy(cpu_topology)
        campaign["measurement"]["quiet_host"] = copy.deepcopy(quiet_host)
    campaign = validate_campaign(campaign)
    if (
        campaign["challenge"] != base["challenge"]
        or campaign["commands"] != base["commands"]
    ):
        raise CampaignError("Linux campaign changed the frozen challenge or commands")
    if campaign["upstream"] != base["upstream"] or campaign.get(
        "oracle_protocol"
    ) != base.get("oracle_protocol"):
        raise CampaignError("Linux campaign changed upstream or oracle policy")
    receipt = {
        "schema_version": 2,
        "truth_label": "FROZEN_CAMPAIGN_REQUIRES_AA_CALIBRATION",
        "base_campaign_id": base["campaign_id"],
        "base_campaign_digest": input_digest,
        "campaign_id": campaign_id,
        "campaign_digest": sha256_bytes(canonical_json_bytes(campaign)),
        "host_policy": copy.deepcopy(host_policy),
        "activation_policy_version": ACTIVATION_POLICY_VERSION,
        "authority_algorithm": ACTIVATION_AUTHORITY_ALGORITHM,
        "authority_public_key_sha256": authority_public_key_sha256,
        "containment_profile": "cgroup-supervised",
        "calibration_sessions_required": 3,
        "official_scoring_enabled": False,
        "receipt_digest": "",
    }
    receipt["receipt_digest"] = _receipt_digest(receipt)
    return campaign, receipt


def _complete_calibration_preview(
    *,
    campaign_path: Path,
    source: Path,
    preview_id: str,
    public_key_path: Path,
    lab_root: Path,
    root: Path,
    receipt: dict[str, Any],
    campaign: dict[str, Any],
    run_root: Path,
    calibration_runner: dict[str, Any],
) -> dict[str, Any]:
    from .core import run_calibration_candidate

    patch = _no_change_patch(source.resolve())
    patch_path = run_root / "no-change.patch"
    patch_path.write_bytes(patch)
    patch_digest = hashlib.sha256(patch).hexdigest()
    artifacts = run_root / "artifacts"
    result = run_calibration_candidate(
        campaign_path=campaign_path.resolve(),
        source=source.resolve(),
        patch_path=patch_path,
        session_id=preview_id,
        results_path=run_root / "results.jsonl",
        artifacts_root=artifacts,
        lab_root=lab_root,
        public_key_path=public_key_path,
        workspace_path=root / CALIBRATION_PREVIEW_WORKSPACE_NAME,
    )
    result_path = artifacts / result["attempt_id"] / "result.json"
    outcome = "PASS"
    reason = "NO_CHANGE_PREVIEW_PASSED"
    metrics: dict[str, Any] | None
    try:
        metrics = _assess_result(
            result, campaign, artifacts, patch, source=source.resolve(),
            preview_result=True,
        )
    except CampaignError as exc:
        outcome = "NO_GO"
        reason = str(exc)[:240]
        metrics = None
    preview = {
        "schema_version": 1,
        "truth_label": "EVALUATOR_OWNED_PREVIEW_NOT_CALIBRATION",
        "preview_id": preview_id,
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": receipt["campaign_digest"],
        "freeze_receipt_digest": receipt["receipt_digest"],
        "result_path": str(result_path.relative_to(root)),
        "artifacts_path": str(artifacts.relative_to(root)),
        "result_record_digest": result["record_digest"],
        "patch_digest": patch_digest,
        "runner": copy.deepcopy(calibration_runner),
        "outcome": outcome,
        "reason": reason,
        "metrics": metrics,
        "preview_digest": "",
    }
    preview["preview_digest"] = _preview_digest(preview)
    _write_new(run_root / "preview.json", preview)
    _fsync_retained_tree(run_root)
    _fsync_directory(run_root.parent)
    _fsync_directory(root)
    return preview


def _archive_calibration_preview_failure(
    root: Path,
    run_root: Path,
    preview_id: str,
    *,
    campaign: dict[str, Any],
    receipt: dict[str, Any],
    calibration_runner: dict[str, Any],
    reason: str,
) -> dict[str, Any]:
    failure_id = f"{preview_id}-{uuid.uuid4()}"
    failures = root / CALIBRATION_PREVIEW_FAILURE_DIRECTORY
    retained = failures / failure_id
    failure = {
        "schema_version": 1,
        "truth_label": "EVALUATOR_OWNED_PREVIEW_FAILURE_NOT_CALIBRATION",
        "preview_id": preview_id,
        "failure_id": failure_id,
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": receipt["campaign_digest"],
        "freeze_receipt_digest": receipt["receipt_digest"],
        "runner": copy.deepcopy(calibration_runner),
        "outcome": "NO_GO",
        "status": "INFRASTRUCTURE_FAILED",
        "reason": reason[:240],
        "completed_at": dt.datetime.now(dt.timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
        "retained_run_path": str(retained.relative_to(root)),
    }
    try:
        failures.mkdir(parents=True, exist_ok=True, mode=0o700)
        _write_new(run_root / "preview-failure.json", failure, mode=0o600)
        _fsync_retained_tree(run_root)
        os.rename(run_root, retained)
        _fsync_directory(run_root.parent)
        _fsync_directory(failures)
        _fsync_directory(root)
    except (OSError, CampaignError) as exc:
        raise CampaignError(
            "calibration preview failure could not be retained at its known path"
        ) from exc
    return failure


def run_calibration_preview(
    *,
    campaign_path: Path,
    source: Path,
    preview_id: str,
    public_key_path: Path,
    lab_root: Path,
) -> dict[str, Any]:
    """Run one non-authoritative rehearsal outside every activation path."""
    if PREVIEW_ID_RE.fullmatch(preview_id) is None:
        raise CampaignError("calibration preview id must be linux-x86-preview-01")
    campaign, receipt = validate_preview_linux_x86_campaign(campaign_path)
    root = campaign_path.resolve().parent
    _public_authority(campaign, public_key_path)
    _require_current_host(campaign)
    calibration_runner = _calibration_runner(lab_root, campaign)
    run_root = _mkdir_campaign_child(
        root, CALIBRATION_PREVIEW_DIRECTORY, preview_id
    )
    try:
        return _complete_calibration_preview(
            campaign_path=campaign_path,
            source=source,
            preview_id=preview_id,
            public_key_path=public_key_path,
            lab_root=lab_root,
            root=root,
            receipt=receipt,
            campaign=campaign,
            run_root=run_root,
            calibration_runner=calibration_runner,
        )
    except Exception as exc:
        if run_root.is_dir() and not run_root.is_symlink():
            _archive_calibration_preview_failure(
                root,
                run_root,
                preview_id,
                campaign=campaign,
                receipt=receipt,
                calibration_runner=calibration_runner,
                reason=str(exc),
            )
        raise


def _run_calibration_session(
    *,
    campaign_path: Path,
    source: Path,
    session_id: str,
    public_key_path: Path,
    lab_root: Path,
) -> dict[str, Any]:
    """Establish the host/key/receipt invariant before session execution.

    The frozen campaign receipt, pinned public authority, and exact evaluator
    host must all validate before the no-change patch or runner is created.
    """
    if SESSION_ID_RE.fullmatch(session_id) is None:
        raise CampaignError(
            "calibration session id must be linux-x86-aa-01 through -03"
        )
    campaign = validate_campaign(load_json(campaign_path.resolve()))
    _require_formal_linux_x86_anchor(campaign_path, campaign)
    root, receipt = _load_activation_inputs(campaign_path, campaign)
    _public_authority(campaign, public_key_path)
    _require_current_host(campaign)
    calibration_runner = _calibration_runner(lab_root, campaign)
    run_root = _mkdir_campaign_child(root, CALIBRATION_RUN_DIRECTORY, session_id)
    try:
        return _complete_calibration_session(
            campaign_path=campaign_path,
            source=source,
            session_id=session_id,
            public_key_path=public_key_path,
            lab_root=lab_root,
            root=root,
            receipt=receipt,
            campaign=campaign,
            run_root=run_root,
            calibration_runner=calibration_runner,
        )
    except Exception as exc:
        if run_root.is_dir() and not run_root.is_symlink():
            _archive_calibration_failure(
                root,
                run_root,
                session_id,
                campaign=campaign,
                receipt=receipt,
                lab_root=lab_root,
                calibration_runner=calibration_runner,
                status="INFRASTRUCTURE_FAILED",
                reason=str(exc),
            )
        raise


def _complete_calibration_session(
    *,
    campaign_path: Path,
    source: Path,
    session_id: str,
    public_key_path: Path,
    lab_root: Path,
    root: Path,
    receipt: dict[str, Any],
    campaign: dict[str, Any],
    run_root: Path,
    calibration_runner: dict[str, Any],
) -> dict[str, Any]:
    from .core import run_calibration_candidate

    patch = _no_change_patch(source.resolve())
    patch_path = run_root / "no-change.patch"
    patch_path.write_bytes(patch)
    patch_digest = hashlib.sha256(patch).hexdigest()
    artifacts = run_root / "artifacts"
    result = run_calibration_candidate(
        campaign_path=campaign_path.resolve(),
        source=source.resolve(),
        patch_path=patch_path,
        session_id=session_id,
        results_path=run_root / "results.jsonl",
        artifacts_root=artifacts,
        lab_root=lab_root,
        public_key_path=public_key_path,
        workspace_path=_calibration_workspace_path(root),
    )
    result_path = artifacts / result["attempt_id"] / "result.json"
    outcome = "PASS"
    reason = "NO_CHANGE_REPLAY_PASSED"
    metrics: dict[str, Any] | None
    try:
        metrics = _assess_result(
            result, campaign, artifacts, patch, source=source.resolve()
        )
    except CampaignError as exc:
        outcome = "NO_GO"
        reason = str(exc)[:240]
        metrics = None
    session = {
        "schema_version": 2,
        "truth_label": "EVALUATOR_OWNED_AA_CALIBRATION_SESSION",
        "session_id": session_id,
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": receipt["campaign_digest"],
        "freeze_receipt_digest": receipt["receipt_digest"],
        "result_path": str(result_path.relative_to(root)),
        "artifacts_path": str(artifacts.relative_to(root)),
        "result_record_digest": result["record_digest"],
        "patch_digest": patch_digest,
        "runner": copy.deepcopy(calibration_runner),
        "outcome": outcome,
        "reason": reason,
        "metrics": metrics,
        "session_digest": "",
    }
    session["session_digest"] = _session_digest(session)
    if outcome != "PASS":
        return _archive_calibration_failure(
            root,
            run_root,
            session_id,
            campaign=campaign,
            receipt=receipt,
            lab_root=lab_root,
            result=result,
            calibration_runner=calibration_runner,
            status=(
                result["status"]
                if isinstance(result.get("status"), str)
                else "INFRASTRUCTURE_FAILED"
            ),
            reason=reason,
        )
    _write_new(run_root / "calibration-session.json", session)
    _write_new(
        root / ACTIVATION_SESSION_DIRECTORY / f"{session['session_digest']}.json",
        session,
    )
    _fsync_retained_tree(run_root)
    _fsync_directory(run_root.parent)
    _fsync_directory(root / ACTIVATION_SESSION_DIRECTORY)
    _fsync_directory(root)
    return session


def _archive_calibration_failure(
    root: Path,
    run_root: Path,
    session_id: str,
    *,
    campaign: dict[str, Any],
    receipt: dict[str, Any],
    lab_root: Path,
    calibration_runner: dict[str, Any] | None = None,
    result: dict[str, Any] | None = None,
    status: str,
    reason: str,
) -> dict[str, Any]:
    failure_id = f"{session_id}-{uuid.uuid4()}"
    failures = root / CALIBRATION_FAILURE_DIRECTORY
    retained = failures / failure_id
    executed_commands: list[dict[str, Any]] = []
    if isinstance(result, dict):
        gates = result.get("gates")
        for gate in gates if isinstance(gates, list) else []:
            if not isinstance(gate, dict):
                continue
            for key in ("command", "baseline_command", "candidate_command"):
                command = gate.get(key)
                if isinstance(command, list) and all(
                    isinstance(part, str) for part in command
                ):
                    executed_commands.append(
                        {"gate": gate.get("name"), "side": key, "command": command}
                    )
    failure = {
        "schema_version": 2,
        "truth_label": "EVALUATOR_OWNED_AA_CALIBRATION_FAILURE",
        "session_id": session_id,
        "failure_id": failure_id,
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": receipt["campaign_digest"],
        "freeze_receipt_digest": receipt["receipt_digest"],
        "upstream": copy.deepcopy(campaign["upstream"]),
        "toolchain": campaign["upstream"]["toolchain"],
        "command_policy": copy.deepcopy(campaign["commands"]),
        "executed_commands": executed_commands,
        "edit_policy_version": campaign["edit_policy_version"],
        "edit_policy_digest": edit_policy_digest(campaign),
        "host": copy.deepcopy(campaign["measurement"]["host_policy"]),
        "runner": copy.deepcopy(calibration_runner)
        if isinstance(calibration_runner, dict)
        else _calibration_runner(lab_root, campaign),
        "outcome": "NO_GO",
        "status": status,
        "reason": reason[:240],
        "completed_at": dt.datetime.now(dt.timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
        "retained_run_path": str(retained.relative_to(root)),
    }
    try:
        failures.mkdir(parents=True, exist_ok=True, mode=0o700)
        _write_new(run_root / "failure.json", failure, mode=0o600)
        _fsync_retained_tree(run_root)
        os.rename(run_root, retained)
        _fsync_directory(run_root.parent)
        _fsync_directory(failures)
        _fsync_directory(root)
    except (OSError, CampaignError) as exc:
        raise CampaignError(
            "calibration failure could not be retained at its known run path"
        ) from exc
    return failure


def run_calibration_session(
    *,
    campaign_path: Path,
    source: Path,
    session_id: str,
    public_key_path: Path,
    lab_root: Path,
) -> dict[str, Any]:
    """Run one calibration without letting an incomplete attempt consume its ID."""
    if SESSION_ID_RE.fullmatch(session_id) is None:
        raise CampaignError(
            "calibration session id must be linux-x86-aa-01 through -03"
        )
    return _run_calibration_session(
        campaign_path=campaign_path,
        source=source,
        session_id=session_id,
        public_key_path=public_key_path,
        lab_root=lab_root,
    )


def _validate_signing_request(
    campaign: dict[str, Any],
    receipt: dict[str, Any],
    request: dict[str, Any],
) -> dict[str, Any]:
    expected_request_keys = {
        "schema_version",
        "truth_label",
        "decision",
        "request_digest",
    }
    expected_decision_keys = {
        "schema_version",
        "truth_label",
        "decision",
        "campaign_id",
        "campaign_digest",
        "freeze_receipt_digest",
        "activation_policy_version",
        "authority_algorithm",
        "authority_public_key_sha256",
        "containment_profile",
        "session_record_digests",
        "created_at",
    }
    decision = request.get("decision") if isinstance(request, dict) else None
    sessions = (
        decision.get("session_record_digests") if isinstance(decision, dict) else None
    )
    created_at = decision.get("created_at") if isinstance(decision, dict) else None
    try:
        parsed_created_at = dt.datetime.fromisoformat(
            str(created_at).removesuffix("Z") + "+00:00"
        )
    except ValueError:
        parsed_created_at = None
    if (
        not isinstance(request, dict)
        or set(request) != expected_request_keys
        or request["schema_version"] != 1
        or request["truth_label"] != "EVALUATOR_OWNED_AA_CALIBRATION_SIGNING_REQUEST"
        or request["request_digest"] != _request_digest(request)
        or not isinstance(decision, dict)
        or set(decision) != expected_decision_keys
        or decision["schema_version"] != 3
        or decision["truth_label"] != "EVALUATOR_OWNED_AA_CALIBRATION_DECISION"
        or decision["decision"] != "GO"
        or decision["campaign_id"] != campaign["campaign_id"]
        or decision["campaign_digest"] != receipt["campaign_digest"]
        or decision["freeze_receipt_digest"] != receipt["receipt_digest"]
        or decision["activation_policy_version"] != ACTIVATION_POLICY_VERSION
        or decision["authority_algorithm"] != ACTIVATION_AUTHORITY_ALGORITHM
        or decision["authority_public_key_sha256"]
        != campaign["activation"]["authority_public_key_sha256"]
        or decision["containment_profile"] != "cgroup-supervised"
        or not isinstance(sessions, list)
        or len(sessions) != 3
        or any(not isinstance(value, str) for value in sessions)
        or len(set(sessions)) != 3
        or any(SHA256_RE.fullmatch(value) is None for value in sessions)
        or re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z",
            str(created_at),
        )
        is None
        or parsed_created_at is None
        or parsed_created_at.tzinfo != dt.timezone.utc
    ):
        raise CampaignError("Linux x86 activation signing request mismatch")
    return copy.deepcopy(decision)


def _validate_fresh_replay_receipt(
    campaign: dict[str, Any],
    receipt: dict[str, Any],
    replay: dict[str, Any],
    *,
    request_digest: str,
    expected_replay_digest: str,
    signer_uid: int,
    original_session_digests: Sequence[str],
    signing_now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Require canonical campaign/digest/account bindings before signing.

    A signable replay names the independently approved request, the exact
    campaign and host, three retained sessions, and distinct non-root
    measurement and signer identities. Only the private-key boundary supplies
    ``signing_now``; later verification checks ordering without expiring a
    decision that was valid when signed.
    """
    expected_keys = {
        "schema_version",
        "truth_label",
        "outcome",
        "campaign_id",
        "campaign_digest",
        "freeze_receipt_digest",
        "activation_policy_version",
        "containment_profile",
        "host_policy",
        "activation_request_digest",
        "bundle_path",
        "session_record_digests",
        "controller_uid",
        "measurement_uid",
        "signer_uid",
        "completed_at",
        "replay_digest",
    }
    sessions = (
        replay.get("session_record_digests") if isinstance(replay, dict) else None
    )
    completed_at = replay.get("completed_at") if isinstance(replay, dict) else None
    try:
        parsed_completed_at = dt.datetime.fromisoformat(
            str(completed_at).removesuffix("Z") + "+00:00"
        )
    except ValueError:
        parsed_completed_at = None
    if (
        not isinstance(replay, dict)
        or set(replay) != expected_keys
        or replay["schema_version"] != 2
        or replay["truth_label"]
        != "EVALUATOR_OWNED_AA_CALIBRATION_FRESH_REPLAY"
        or replay["outcome"] != "PASS"
        or replay["campaign_id"] != campaign["campaign_id"]
        or replay["campaign_digest"] != receipt["campaign_digest"]
        or replay["freeze_receipt_digest"] != receipt["receipt_digest"]
        or replay["activation_policy_version"] != ACTIVATION_POLICY_VERSION
        or replay["containment_profile"] != "cgroup-supervised"
        or replay["host_policy"] != campaign["measurement"]["host_policy"]
        or replay["activation_request_digest"] != request_digest
        or replay["bundle_path"] != ACTIVATION_FRESH_REPLAY_DIRECTORY
        or not isinstance(sessions, list)
        or len(sessions) != 3
        or any(not isinstance(value, str) for value in sessions)
        or len(set(sessions)) != 3
        or any(SHA256_RE.fullmatch(value) is None for value in sessions)
        or set(sessions).intersection(original_session_digests)
        or not isinstance(replay["controller_uid"], int)
        or isinstance(replay["controller_uid"], bool)
        or replay["controller_uid"] != 0
        or not isinstance(replay["measurement_uid"], int)
        or isinstance(replay["measurement_uid"], bool)
        or not 0 < replay["measurement_uid"] < 2**31
        or not isinstance(replay["signer_uid"], int)
        or isinstance(replay["signer_uid"], bool)
        or not 0 < replay["signer_uid"] < 2**31
        or replay["measurement_uid"] == replay["signer_uid"]
        or replay["signer_uid"] != signer_uid
        or re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z",
            str(completed_at),
        )
        is None
        or parsed_completed_at is None
        or parsed_completed_at.tzinfo != dt.timezone.utc
        or not isinstance(expected_replay_digest, str)
        or SHA256_RE.fullmatch(expected_replay_digest) is None
        or replay["replay_digest"] != expected_replay_digest
        or replay["replay_digest"] != _fresh_replay_digest(replay)
        or (
            signing_now is not None
            and (
                signing_now.tzinfo != dt.timezone.utc
                or parsed_completed_at
                > signing_now + dt.timedelta(seconds=MAX_CLOCK_SKEW_SECONDS)
                or signing_now - parsed_completed_at
                > dt.timedelta(seconds=MAX_FRESH_REPLAY_AGE_SECONDS)
            )
        )
    ):
        raise CampaignError("Linux x86 activation fresh replay mismatch")
    return copy.deepcopy(replay)


def _validate_fresh_replay_bundle(
    *,
    root: Path,
    campaign: dict[str, Any],
    receipt: dict[str, Any],
    replay: dict[str, Any],
    lab_root: Path,
    expected_patch: bytes,
    oracle_request_inventory: set[tuple[str, ...]] | None = None,
    source: Path | None = None,
) -> tuple[list[dict[str, Any]], Path]:
    """Replay every retained fresh-session artifact before authorization."""
    bundle_root = root / _safe_relative(replay.get("bundle_path"))
    if _load_canonical_json(bundle_root / "campaign.json") != campaign:
        raise CampaignError("fresh replay bundle campaign mismatch")
    if _load_canonical_json(bundle_root / "freeze-receipt.json") != receipt:
        raise CampaignError("fresh replay bundle receipt mismatch")
    observed_ids: list[str] = []
    observed_results: set[str] = set()
    observed_workers: set[str] = set()
    observed_requests = (
        oracle_request_inventory
        if oracle_request_inventory is not None
        else set()
    )
    sessions: list[dict[str, Any]] = []
    for digest in replay["session_record_digests"]:
        session = _validate_session(
            bundle_root,
            campaign,
            receipt,
            digest,
            lab_root,
            expected_patch,
            observed_requests,
            source,
        )
        sessions.append(session)
        if session["result_record_digest"] in observed_results:
            raise CampaignError("fresh replay bundle reuses a result")
        observed_ids.append(session["session_id"])
        observed_results.add(session["result_record_digest"])
        observed_workers.add(session["metrics"]["oracle_worker_sha256"])
    if observed_ids != ["linux-x86-aa-01", "linux-x86-aa-02", "linux-x86-aa-03"]:
        raise CampaignError("fresh replay sessions are missing or out of order")
    if len(observed_workers) != 1:
        raise CampaignError("fresh replay sessions used different oracle workers")
    return sessions, bundle_root


def _build_activation_signing_request(
    *,
    campaign_path: Path,
    source: Path,
    session_digests: Sequence[str],
    public_key_path: Path,
    lab_root: Path,
) -> tuple[dict[str, Any], dict[str, Any], Path]:
    """Recompute all retained evidence before any signing authority is accessed."""
    campaign = validate_campaign(load_json(campaign_path.resolve()))
    _require_formal_linux_x86_anchor(campaign_path, campaign)
    root, receipt = _load_activation_inputs(campaign_path, campaign)
    _public_authority(campaign, public_key_path)
    _require_current_host(campaign)
    if len(session_digests) != 3:
        raise CampaignError("activation requires exactly three calibration sessions")
    request_inventory: set[tuple[str, ...]] = set()
    expected_patch = _no_change_patch(source.resolve())
    sessions = [
        _validate_session(
            root,
            campaign,
            receipt,
            digest,
            lab_root,
            expected_patch,
            request_inventory,
            source,
        )
        for digest in session_digests
    ]
    if [session["session_id"] for session in sessions] != [
        "linux-x86-aa-01",
        "linux-x86-aa-02",
        "linux-x86-aa-03",
    ]:
        raise CampaignError("calibration sessions are missing or out of order")
    _verify_calibration_outputs_against_reference(
        source=source,
        campaign=campaign,
        lab_root=lab_root,
        root=root,
        sessions=sessions,
        workspace_path=_calibration_workspace_path(root),
        require_worker_identity=True,
    )
    now = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    decision_material = {
        "schema_version": 3,
        "truth_label": "EVALUATOR_OWNED_AA_CALIBRATION_DECISION",
        "decision": "GO",
        "campaign_id": campaign["campaign_id"],
        "campaign_digest": receipt["campaign_digest"],
        "freeze_receipt_digest": receipt["receipt_digest"],
        "activation_policy_version": ACTIVATION_POLICY_VERSION,
        "authority_algorithm": ACTIVATION_AUTHORITY_ALGORITHM,
        "authority_public_key_sha256": campaign["activation"][
            "authority_public_key_sha256"
        ],
        "containment_profile": "cgroup-supervised",
        "session_record_digests": list(session_digests),
        "created_at": now,
    }
    request = {
        "schema_version": 1,
        "truth_label": "EVALUATOR_OWNED_AA_CALIBRATION_SIGNING_REQUEST",
        "decision": decision_material,
        "request_digest": "",
    }
    request["request_digest"] = _request_digest(request)
    _validate_signing_request(campaign, receipt, request)
    return request, campaign, root


def prepare_activation_decision(
    *,
    campaign_path: Path,
    source: Path,
    session_digests: Sequence[str],
    public_key_path: Path,
    lab_root: Path,
) -> dict[str, Any]:
    """Write a non-authoritative preview after recomputing calibration evidence."""
    request, _campaign, root = _build_activation_signing_request(
        campaign_path=campaign_path,
        source=source,
        session_digests=session_digests,
        public_key_path=public_key_path,
        lab_root=lab_root,
    )
    _write_new(root / ACTIVATION_REQUEST_NAME, request)
    return request


def _replay_fresh_calibration_before_signing(
    *,
    campaign_path: Path,
    source: Path,
    public_key_path: Path,
    lab_root: Path,
    replay_root: Path,
) -> list[str]:
    """Retain three clocked A/A sessions in a credential-free process."""
    campaign = validate_campaign(load_json(campaign_path.resolve()))
    _root, receipt = _load_activation_inputs(campaign_path, campaign)
    _public_authority(campaign, public_key_path)
    _require_current_host(campaign)
    replay_campaign = replay_root / "campaign.json"
    _write_new(replay_campaign, campaign)
    _write_new(replay_root / "freeze-receipt.json", receipt)
    session_digests: list[str] = []
    for session_id in (
        "linux-x86-aa-01",
        "linux-x86-aa-02",
        "linux-x86-aa-03",
    ):
        session = run_calibration_session(
            campaign_path=replay_campaign,
            source=source,
            session_id=session_id,
            public_key_path=public_key_path,
            lab_root=lab_root,
        )
        if session["outcome"] != "PASS":
            raise CampaignError("fresh signing-boundary calibration did not pass")
        session_digest = session.get("session_digest")
        if not isinstance(session_digest, str) or SHA256_RE.fullmatch(
            session_digest
        ) is None:
            raise CampaignError("fresh calibration session digest is invalid")
        session_digests.append(session_digest)
    return session_digests


def _archive_fresh_replay_failure(root: Path, replay_root: Path, reason: str) -> Path:
    failure_id = f"fresh-replay-{uuid.uuid4()}"
    failures = root / ACTIVATION_FRESH_REPLAY_FAILURE_DIRECTORY
    retained = failures / failure_id
    failure = {
        "schema_version": 1,
        "truth_label": "EVALUATOR_OWNED_AA_CALIBRATION_FRESH_REPLAY_FAILURE",
        "failure_id": failure_id,
        "outcome": "NO_GO",
        "reason": reason[:240],
        "completed_at": dt.datetime.now(dt.timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
        "retained_bundle_path": str(retained.relative_to(root)),
    }
    try:
        failures.mkdir(parents=True, exist_ok=True, mode=0o700)
        _write_new(replay_root / "failure.json", failure, mode=0o600)
        _fsync_retained_tree(replay_root)
        os.rename(replay_root, retained)
        _fsync_directory(failures)
        _fsync_directory(root)
    except (OSError, CampaignError) as exc:
        raise CampaignError(
            "fresh replay failure could not be retained at its known bundle path"
        ) from exc
    return retained


def _retire_existing_fresh_replay(
    *,
    root: Path,
    replay_root: Path,
    output_path: Path,
    campaign: dict[str, Any],
    receipt: dict[str, Any],
    request_digest: str,
    signer_uid: int,
    original_session_digests: Sequence[str],
) -> None:
    receipt_exists = output_path.exists() or output_path.is_symlink()
    bundle_exists = replay_root.exists() or replay_root.is_symlink()
    if not receipt_exists and not bundle_exists:
        return
    if output_path.is_symlink() or replay_root.is_symlink():
        raise CampaignError("existing fresh replay path is not safely retryable")
    if receipt_exists and not output_path.is_file():
        raise CampaignError("existing fresh replay receipt is not a regular file")
    if bundle_exists and not replay_root.is_dir():
        raise CampaignError("existing fresh replay bundle is not a directory")

    if receipt_exists:
        still_signable = True
        try:
            existing = _load_canonical_json(output_path)
            _validate_fresh_replay_receipt(
                campaign,
                receipt,
                existing,
                request_digest=request_digest,
                expected_replay_digest=str(existing.get("replay_digest", "")),
                signer_uid=signer_uid,
                original_session_digests=original_session_digests,
                signing_now=dt.datetime.now(dt.timezone.utc),
            )
        except (CampaignError, OSError, ValueError):
            still_signable = False
        if still_signable:
            raise CampaignError("fresh replay receipt already exists")

    if not bundle_exists:
        try:
            replay_root.mkdir(mode=0o700)
        except OSError as exc:
            raise CampaignError("existing fresh replay could not be retired") from exc
    if receipt_exists:
        try:
            os.rename(output_path, replay_root / "retired-replay-receipt.json")
        except OSError as exc:
            raise CampaignError("existing fresh replay could not be retained") from exc
    _archive_fresh_replay_failure(
        root,
        replay_root,
        "stale, invalid, or incomplete fresh replay retired before retry",
    )


def prepare_fresh_replay(
    *,
    campaign_path: Path,
    request_path: Path,
    expected_request_digest: str,
    source: Path,
    public_key_path: Path,
    lab_root: Path,
    signer_uid: int,
    output_path: Path,
) -> dict[str, Any]:
    """Create a signable replay only after every trust invariant passes.

    The canonical request and independently approved digest, campaign and
    receipt bindings, exact host, and distinct non-root account identities are
    checked before credential-free replay execution or receipt creation.
    """
    campaign = validate_campaign(load_json(campaign_path.resolve()))
    _require_formal_linux_x86_anchor(campaign_path, campaign)
    root, receipt = _load_activation_inputs(campaign_path, campaign)
    expected_output = root / ACTIVATION_FRESH_REPLAY_NAME
    if output_path.resolve() != expected_output.resolve():
        raise CampaignError("fresh replay receipt must stay beside its campaign")
    if (
        not isinstance(expected_request_digest, str)
        or SHA256_RE.fullmatch(expected_request_digest) is None
    ):
        raise CampaignError("expected activation request digest is invalid")
    request = _load_canonical_json(request_path.resolve())
    if not hmac.compare_digest(
        str(request.get("request_digest", "")), expected_request_digest
    ):
        raise CampaignError("activation request does not match the approved digest")
    _validate_signing_request(campaign, receipt, request)
    original_session_digests = request["decision"]["session_record_digests"]
    expected_patch = _no_change_patch(source.resolve())
    request_inventory: set[tuple[str, ...]] = set()
    original_sessions = []
    for digest in original_session_digests:
        original_sessions.append(
            _validate_session(
                root,
                campaign,
                receipt,
                digest,
                lab_root,
                expected_patch,
                request_inventory,
                source,
            )
        )
    measurement_uid = _calibration_principal_uid()
    if (
        not isinstance(signer_uid, int)
        or isinstance(signer_uid, bool)
        or not 0 < signer_uid < 2**31
        or signer_uid == measurement_uid
    ):
        raise CampaignError(
            "fresh calibration and private-key signing require distinct non-root accounts"
        )
    replay_root = root / ACTIVATION_FRESH_REPLAY_DIRECTORY
    _retire_existing_fresh_replay(
        root=root,
        replay_root=replay_root,
        output_path=output_path,
        campaign=campaign,
        receipt=receipt,
        request_digest=request["request_digest"],
        signer_uid=signer_uid,
        original_session_digests=original_session_digests,
    )
    try:
        replay_root.mkdir(mode=0o700)
    except OSError as exc:
        raise CampaignError(
            "fresh replay bundle already exists or is unavailable"
        ) from exc
    try:
        session_digests = _replay_fresh_calibration_before_signing(
            campaign_path=campaign_path,
            source=source.resolve(),
            public_key_path=public_key_path.absolute(),
            lab_root=lab_root,
            replay_root=replay_root,
        )
        replay = {
            "schema_version": 2,
            "truth_label": "EVALUATOR_OWNED_AA_CALIBRATION_FRESH_REPLAY",
            "outcome": "PASS",
            "campaign_id": campaign["campaign_id"],
            "campaign_digest": receipt["campaign_digest"],
            "freeze_receipt_digest": receipt["receipt_digest"],
            "activation_policy_version": ACTIVATION_POLICY_VERSION,
            "containment_profile": "cgroup-supervised",
            "host_policy": copy.deepcopy(campaign["measurement"]["host_policy"]),
            "activation_request_digest": request["request_digest"],
            "bundle_path": ACTIVATION_FRESH_REPLAY_DIRECTORY,
            "session_record_digests": session_digests,
            "controller_uid": 0,
            "measurement_uid": measurement_uid,
            "signer_uid": signer_uid,
            "completed_at": dt.datetime.now(dt.timezone.utc)
            .isoformat()
            .replace("+00:00", "Z"),
            "replay_digest": "",
        }
        replay["replay_digest"] = _fresh_replay_digest(replay)
        _validate_fresh_replay_receipt(
            campaign,
            receipt,
            replay,
            request_digest=request["request_digest"],
            expected_replay_digest=replay["replay_digest"],
            signer_uid=signer_uid,
            original_session_digests=original_session_digests,
        )
        fresh_sessions, fresh_root = _validate_fresh_replay_bundle(
            root=root,
            campaign=campaign,
            receipt=receipt,
            replay=replay,
            lab_root=lab_root,
            expected_patch=expected_patch,
            oracle_request_inventory=request_inventory,
            source=source,
        )
        if {
            session["metrics"]["oracle_worker_sha256"]
            for session in fresh_sessions
        } != {
            session["metrics"]["oracle_worker_sha256"]
            for session in original_sessions
        }:
            raise CampaignError(
                "original and fresh replay used different oracle workers"
            )
        _verify_calibration_outputs_against_reference(
            source=source,
            campaign=campaign,
            lab_root=lab_root,
            root=fresh_root,
            sessions=fresh_sessions,
            workspace_path=_calibration_workspace_path(fresh_root),
            require_worker_identity=True,
        )
        _fsync_retained_tree(replay_root)
        _write_new(output_path, replay, mode=0o444)
        _fsync_directory(root)
    except Exception as exc:
        if output_path.is_file() and not output_path.is_symlink():
            try:
                os.rename(
                    output_path, replay_root / "uncommitted-replay-receipt.json"
                )
            except OSError as retain_exc:
                raise CampaignError(
                    "fresh replay receipt could not be retained at its known path"
                ) from retain_exc
        if replay_root.is_dir() and not replay_root.is_symlink():
            _archive_fresh_replay_failure(root, replay_root, str(exc))
        raise
    return replay


def sign_activation_request(
    *,
    campaign_path: Path,
    request_path: Path,
    expected_request_digest: str,
    replay_path: Path,
    expected_replay_digest: str,
    private_key_path_provider: Callable[[], Path],
    output_path: Path,
) -> dict[str, Any]:
    """Establish the offline approval invariant before private-key access.

    The canonical request must match the independently approved digest and the
    complete campaign-bound request schema before the key provider is called.
    This boundary executes no upstream code.
    """
    campaign = validate_campaign(load_json(campaign_path.resolve()))
    _require_formal_linux_x86_anchor(campaign_path, campaign)
    root, receipt = _load_activation_inputs(campaign_path, campaign)
    if replay_path.resolve() != (root / ACTIVATION_FRESH_REPLAY_NAME).resolve():
        raise CampaignError("fresh replay receipt must stay beside its campaign")
    if output_path.resolve() != (root / ACTIVATION_DECISION_NAME).resolve():
        raise CampaignError("activation decision must stay beside its campaign")
    if (
        not isinstance(expected_request_digest, str)
        or SHA256_RE.fullmatch(expected_request_digest) is None
    ):
        raise CampaignError("expected activation request digest is invalid")
    request = _load_canonical_json(request_path.resolve())
    observed_request_digest = (
        request.get("request_digest") if isinstance(request, dict) else None
    )
    if not isinstance(observed_request_digest, str) or not hmac.compare_digest(
        observed_request_digest, expected_request_digest
    ):
        raise CampaignError("activation request does not match the approved digest")
    decision = _validate_signing_request(campaign, receipt, request)
    signer_uid = os.geteuid()
    if signer_uid == 0:
        raise CampaignError("activation signing requires a dedicated non-root account")
    signing_now = dt.datetime.now(dt.timezone.utc)
    replay = _validate_fresh_replay_receipt(
        campaign,
        receipt,
        _load_canonical_json(replay_path.resolve()),
        request_digest=request["request_digest"],
        expected_replay_digest=expected_replay_digest,
        signer_uid=signer_uid,
        original_session_digests=request["decision"]["session_record_digests"],
        signing_now=signing_now,
    )
    decision["schema_version"] = 4
    decision["activation_request_digest"] = request["request_digest"]
    decision["fresh_replay_digest"] = replay["replay_digest"]
    decision["fresh_replay_measurement_uid"] = replay["measurement_uid"]
    decision["fresh_replay_signer_uid"] = replay["signer_uid"]
    decision["fresh_replay_completed_at"] = replay["completed_at"]
    decision["signed_at"] = signing_now.isoformat().replace("+00:00", "Z")
    private_key_path = private_key_path_provider()
    if not isinstance(private_key_path, Path):
        raise CampaignError("campaign activation private key path is invalid")
    private_key, public_pem = _private_authority(campaign, private_key_path)
    decision["authorization_signature"] = _decision_signature(decision, private_key)
    decision["decision_digest"] = _decision_digest(decision)
    if not _verify_decision_signature(decision, _ed25519_public_key(public_pem)):
        raise CampaignError("campaign activation decision signing failed")
    _write_new(output_path, decision)
    _fsync_directory(root)
    return decision


def verify_activation(
    *, campaign_path: Path, source: Path, public_key_path: Path, lab_root: Path
) -> dict[str, Any]:
    campaign = validate_campaign(load_json(campaign_path.resolve()))
    _require_formal_linux_x86_anchor(campaign_path, campaign)
    root, receipt = _load_activation_inputs(campaign_path, campaign)
    public_pem = _public_authority(campaign, public_key_path)
    _require_current_host(campaign)
    return validate_activation_decision(
        campaign,
        receipt,
        _load_canonical_json(root / ACTIVATION_DECISION_NAME),
        root=root,
        source=source,
        public_pem=public_pem,
        lab_root=lab_root,
    )
