#!/usr/bin/env python3
"""Two-client real-Worker bulletin rehearsal (PUBLIC_BULLETIN_V1, internal #124).

Everything a PARTICIPANT does runs through freshly extracted copies of the
DOWNLOADABLE public participant bundle (site/data/participant/
pvfast-participant-<version>.zip), exactly what a stranger obtains from
the site. The maintainer legs run through the real operator bridge
(pvfast_lab.remote_maintain). Browser approvals use synthetic local-D1
sessions: every synthetic identity or release leg is LABELED synthetic in
the transcript; this proves software behavior, not community adoption.

Journey: anonymous question -> volunteer -> linked reply with a structured
observation -> counter-reply -> idempotent retry -> ownership isolation ->
moderation (tombstone + event suppression) -> maintainer outcome ->
anonymous credited read -> revocation -> unchanged patch quarantine.

Usage (from services/auth, with port 8999 free; the runner owns its Worker):
  python3 scripts/rehearse-bulletin.py --provision-sessions --state-dir DIR
  python3 scripts/rehearse-bulletin.py --cookies-file DIR/cookies.txt \
      --maintainer-token TOKEN \
      --evidence ../../docs/evidence/bulletin-rehearsal-<date>.jsonl
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import base64
import hashlib
import hmac
import io
import json
import os
import platform
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

AUTH = Path(__file__).resolve().parents[1]
DISCOVERY = AUTH.parents[1] / "research" / "discovery"
sys.path.insert(0, str(DISCOVERY))

from pvfast_lab import remote_maintain  # noqa: E402
from pvfast_lab.core import load_json, validate_campaign  # noqa: E402
from pvfast_lab.research_graph import campaign_digest  # noqa: E402

ORIGIN = "http://127.0.0.1:8999"
TRANSCRIPT: list[dict] = []
MAX_BUNDLE_ARCHIVE_BYTES = 8 * 1024 * 1024
MAX_FORENSIC_DIGEST_BYTES = 64 * 1024 * 1024
EVIDENCE_PATH: Path | None = None
ATTEMPT_ID = ""
SELECTED_INPUT: dict = {}
PROVENANCE: dict = {}


def record(step: str, status: str, detail: dict) -> None:
    entry = {"step": step, "status": status, "detail": detail}
    if ATTEMPT_ID:
        entry["attempt_id"] = ATTEMPT_ID
    TRANSCRIPT.append(entry)
    print(json.dumps(entry, sort_keys=True), flush=True)


def write_evidence() -> None:
    if EVIDENCE_PATH is None:
        return
    EVIDENCE_PATH.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE_PATH.write_text(
        "".join(json.dumps(entry, sort_keys=True) + "\n" for entry in TRANSCRIPT),
        encoding="utf-8")


def fail(step: str, detail: dict, *, status: str = "INFRASTRUCTURE_FAILED") -> None:
    if status not in {"REJECTED", "INFRASTRUCTURE_FAILED"}:
        raise ValueError("unsupported rehearsal failure status")
    record(step, status, {
        **detail,
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "provenance": PROVENANCE or None,
        "selected_input": SELECTED_INPUT or None,
        "produced_output": {"transcript_entries": len(TRANSCRIPT) + 1},
    })
    write_evidence()
    print(json.dumps({"rehearsal": "FAILED", "at": step}, sort_keys=True))
    sys.exit(1)


def complete() -> None:
    # This transcript is a software rehearsal, not an evaluator attempt or score.
    record("terminal", "OK", {
        "decision": "REHEARSAL_PASSED",
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "provenance": PROVENANCE,
        "selected_input": SELECTED_INPUT,
        "produced_output": {"transcript_entries": len(TRANSCRIPT) + 1},
    })
    write_evidence()


def _runtime_tree_digest(root: Path) -> str:
    """Hash the complete path, type, link target, and file-byte closure."""
    resolved_root = root.resolve(strict=True)
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=lambda value: os.fsencode(value.relative_to(root))):
        relative = os.fsencode(path.relative_to(root))
        metadata = path.lstat()
        if stat.S_ISDIR(metadata.st_mode):
            kind = b"D"
            payload = b""
        elif stat.S_ISLNK(metadata.st_mode):
            kind = b"L"
            target = path.resolve(strict=True)
            if target != resolved_root and resolved_root not in target.parents:
                raise ValueError("installed runtime link escapes node_modules")
            payload = os.fsencode(os.readlink(path))
        elif stat.S_ISREG(metadata.st_mode):
            kind = b"F"
            payload = hashlib.sha256(path.read_bytes()).digest()
        else:
            raise ValueError("installed runtime contains an unsupported filesystem object")
        digest.update(kind)
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)
    return digest.hexdigest()


def _wrangler_runtime_identity() -> dict:
    """Bind absence or the complete reviewed Wrangler launch observation.

    Unprovisioned means metadata, installed lock, and launch path are all
    absent. Any present installation must be lock-verified, package-bound,
    version-matched, and identified by its entrypoint and installed lock.
    """
    lock_path = AUTH / "package-lock.json"
    lock_bytes = lock_path.read_bytes()
    lock = json.loads(lock_bytes)
    wrangler = lock["packages"]["node_modules/wrangler"]["version"]
    if not isinstance(wrangler, str) or not wrangler:
        raise ValueError("auth lock has no pinned Wrangler version")
    installed_path = AUTH / "node_modules/wrangler/package.json"
    installed_lock_path = AUTH / "node_modules/.package-lock.json"
    executable_path = AUTH / "node_modules/.bin/wrangler"
    installation_parts = (
        installed_path,
        installed_lock_path,
        executable_path,
    )
    if not any(path.exists() or path.is_symlink() for path in installation_parts):
        return {
            "wrangler": wrangler,
            "wrangler_installed": False,
            "wrangler_executable_sha256": None,
            "wrangler_runtime_sha256": None,
            "auth_lock_sha256": hashlib.sha256(lock_bytes).hexdigest(),
            "auth_installed_lock_sha256": None,
        }
    else:
        installed = json.loads(installed_path.read_bytes())
        installed_version = (
            installed.get("version") if isinstance(installed, dict) else None
        )
        if installed_version != wrangler:
            raise ValueError("installed Wrangler does not match the auth lock")
        dependency_check = subprocess.run(
            ["node", str(AUTH / "scripts/verify-dependencies.mjs")],
            cwd=str(AUTH), capture_output=True, text=True,
        )
        if dependency_check.returncode != 0:
            raise ValueError("installed auth dependencies do not match the lock")
        node_modules_root = (AUTH / "node_modules").resolve(strict=True)
        package_path = AUTH / "node_modules/wrangler"
        package_root = package_path.resolve(strict=True)
        executable = executable_path.resolve(strict=True)
        if (
            package_path.is_symlink()
            or package_root.parent != node_modules_root
            or package_root not in executable.parents
            or not executable.is_file()
        ):
            raise ValueError("installed Wrangler executable is not package-bound")
        observed_version = subprocess.run(
            [str(executable_path), "--version"], cwd=str(AUTH),
            capture_output=True, text=True,
        )
        if observed_version.returncode != 0 or observed_version.stdout.strip() != wrangler:
            raise ValueError("installed Wrangler executable identity mismatch")
        return {
            "wrangler": wrangler,
            "wrangler_installed": True,
            "wrangler_executable_sha256": hashlib.sha256(
                executable.read_bytes()
            ).hexdigest(),
            "wrangler_runtime_sha256": _runtime_tree_digest(node_modules_root),
            "auth_lock_sha256": hashlib.sha256(lock_bytes).hexdigest(),
            "auth_installed_lock_sha256": hashlib.sha256(
                installed_lock_path.read_bytes()
            ).hexdigest(),
        }


_SSH_REMOTE = re.compile(r"^(?:[^@/\s]+@)?([A-Za-z0-9.-]+):(.+)$")


def _sanitize_repository_url(raw: str | None) -> str | None:
    """Normalize a git remote URL into a credential-free HTTPS URL, or None if absent/local/invalid."""
    if not raw:
        return None
    value = raw.strip()
    if not value:
        return None
    if "://" not in value:
        match = _SSH_REMOTE.match(value)
        if not match:
            return None
        host, path = match.group(1), match.group(2)
        if ("@" not in value and "." not in host) or "\\" in path:
            return None
        return f"https://{host}/{path.lstrip('/')}"
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except ValueError:
        return None
    if not parsed.hostname or parsed.scheme not in {"http", "https", "ssh", "git"}:
        return None
    scheme = "https" if parsed.scheme in {"ssh", "git"} else parsed.scheme
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    netloc = f"{host}:{port}" if port and parsed.scheme in {"http", "https"} else host
    return urllib.parse.urlunsplit((scheme, netloc, parsed.path, "", ""))


def collect_provenance(origin: str) -> dict:
    def git_value(*arguments: str) -> str | None:
        result = subprocess.run(
            ["git", *arguments], cwd=str(DISCOVERY), capture_output=True,
            text=True)
        return result.stdout.strip() if result.returncode == 0 else None

    runner = Path(__file__).resolve()
    node = subprocess.run(["node", "--version"], capture_output=True, text=True, check=True)
    runtime = _wrangler_runtime_identity()
    if platform.system() == "Darwin":
        memory = int(subprocess.run(["sysctl", "-n", "hw.memsize"],
                                   capture_output=True, text=True, check=True).stdout)
    else:
        memory = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    clean = subprocess.run([
        "git", "status", "--porcelain", "--untracked-files=normal", "--",
        "services/auth", "research/discovery/pvfast_lab",
        "research/discovery/site/data/participant",
    ], cwd=str(AUTH.parents[1]), capture_output=True, text=True)
    return {
        "schema": "provably.fast/bulletin-rehearsal-provenance/v1",
        "source": {
            "repository": _sanitize_repository_url(git_value("config", "--get", "remote.origin.url")),
            "commit": git_value("rev-parse", "HEAD"),
            "tree": git_value("rev-parse", "HEAD^{tree}"),
            "working_tree_clean": clean.returncode == 0 and not clean.stdout.strip(),
        },
        "runner": {
            "name": runner.name,
            "sha256": hashlib.sha256(runner.read_bytes()).hexdigest(),
        },
        "tools": {"python": sys.version.split()[0], "node": node.stdout.strip(),
                  **runtime},
        "commands": {
            "participant": "extracted bundle: pvfast remote bulletin",
            "operator": "pvfast_lab.remote_maintain",
        },
        "edit_policy": {
            "mode": "NO_SUBMITTED_SOURCE_EXECUTION",
            "bundle": "REVIEWED_PARTICIPANT_CLIENT_ONLY",
        },
        "host": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "logical_cpus": os.cpu_count(),
            "memory_bytes": memory,
        },
        "origin": origin,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def _bind_selected_file(candidate: Path, descriptor: int, opened: os.stat_result) -> bytes:
    # SELECTED_BYTES: bounded regular-file bytes are fully hashed before use.
    identity = {
        "name": candidate.name,
        "kind": "REGULAR_FILE" if stat.S_ISREG(opened.st_mode) else "OTHER",
        "bytes": opened.st_size,
        "sha256": None,
    }
    globals()["SELECTED_INPUT"] = identity
    if not stat.S_ISREG(opened.st_mode):
        raise ValueError("selected bundle is not a regular ZIP archive")
    if opened.st_size > MAX_FORENSIC_DIGEST_BYTES:
        identity["digest_unavailable"] = "FORENSIC_DIGEST_LIMIT_EXCEEDED"
        raise ValueError("selected bundle exceeds the archive byte limit")
    hasher = hashlib.sha256()
    chunks = [] if opened.st_size <= MAX_BUNDLE_ARCHIVE_BYTES else None
    total = 0
    while chunk := os.read(descriptor, 64 * 1024):
        total += len(chunk)
        if total > MAX_FORENSIC_DIGEST_BYTES:
            identity["bytes_at_least"] = total
            identity["digest_unavailable"] = "FORENSIC_DIGEST_LIMIT_EXCEEDED"
            raise ValueError("selected bundle exceeds the archive byte limit")
        hasher.update(chunk)
        if total > MAX_BUNDLE_ARCHIVE_BYTES:
            chunks = None
        if chunks is not None:
            chunks.append(chunk)
    identity["bytes"] = total
    identity["sha256"] = hasher.hexdigest()
    if total > MAX_BUNDLE_ARCHIVE_BYTES:
        raise ValueError("selected bundle exceeds the archive byte limit")
    return b"".join(chunks or [])


def read_manifest(path: Path) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or opened.st_size > 1024 * 1024:
            raise ValueError("bundle manifest exceeds the byte limit or is not regular")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            payload = stream.read(1024 * 1024 + 1)
        if len(payload) > 1024 * 1024:
            raise ValueError("bundle manifest exceeds the byte limit")
        return payload
    finally:
        os.close(descriptor)


def require_reviewed_bundle(payload: bytes) -> None:
    # REVIEWED_CLIENT_ONLY: a selected archive is input, not execution authority.
    manifest = subprocess.run([
        "git", "show", "HEAD:research/discovery/site/data/participant/manifest.json",
    ], cwd=str(AUTH), capture_output=True, check=True)
    reviewed = json.loads(manifest.stdout)["bundle"]
    if reviewed["sha256"] != hashlib.sha256(payload).hexdigest() \
            or reviewed["bytes"] != len(payload):
        raise ValueError("selected bundle is not the reviewed client at HEAD")


@contextmanager
def local_worker(origin: str, persistence: Path | None = None):
    # OWNED_SERVER: never attribute an independently running endpoint to HEAD.
    if origin != "http://127.0.0.1:8999":
        raise ValueError("rehearsal requires the owned loopback Worker on port 8999")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 8999))
    if persistence is None or not persistence.is_dir() or persistence.is_symlink():
        raise ValueError("isolated rehearsal persistence is required")
    expected_runtime = {
        key: PROVENANCE["tools"][key]
        for key in (
            "wrangler", "wrangler_installed", "wrangler_executable_sha256",
            "wrangler_runtime_sha256",
            "auth_lock_sha256", "auth_installed_lock_sha256",
        )
    }
    if not expected_runtime["wrangler_installed"] \
            or _wrangler_runtime_identity() != expected_runtime:
        raise ValueError("Wrangler runtime changed before launch")
    command = [str(AUTH / "node_modules/.bin/wrangler"), "dev", "--local",
               "--ip", "127.0.0.1", "--port", "8999", "--var", "AUTH_ORIGIN:" + origin,
               "--persist-to", str(persistence)]
    environment = dict(os.environ, WRANGLER_SEND_METRICS="false")
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen(command, cwd=str(AUTH), env=environment,
                                   stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise ValueError("owned Worker exited before readiness")
                try:
                    status, body = http("/api/participation/capabilities")
                    if status == 200 and body and process.poll() is None:
                        break
                except (OSError, ValueError):
                    pass
                time.sleep(0.25)
            else:
                raise ValueError("owned Worker readiness timed out")
            if _wrangler_runtime_identity() != expected_runtime:
                raise ValueError("Wrangler runtime changed during launch")
            PROVENANCE["server"] = {
                "binding": "RUNNER_OWNED_LOCAL_PROCESS",
                "source_commit": PROVENANCE["source"]["commit"],
                "source_tree": PROVENANCE["source"]["tree"],
                "command": ["wrangler", *command[1:-1], "ISOLATED_REHEARSAL_D1"],
                "cwd": "services/auth",
            }
            yield
            if process.poll() is not None:
                raise ValueError("owned Worker exited during rehearsal")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def http(path: str, *, body=None, cookie=None, admin=None, method=None,
         origin_header=True) -> tuple[int, dict | None]:
    headers = {"Accept": "application/json", "User-Agent": "provably-fast-cli/1"}
    if origin_header:
        headers["Origin"] = ORIGIN
    if cookie:
        headers["Cookie"] = cookie
    if admin:
        headers["X-Maintainer-Token"] = admin
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(f"{ORIGIN}{path}", data=data,
                                     headers=headers,
                                     method=method or ("POST" if data else "GET"))
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read(1_048_577)
            return response.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read(1_048_577)
        try:
            return exc.code, (json.loads(raw) if raw else None)
        except json.JSONDecodeError:
            return exc.code, None


class BundleClient:
    def __init__(self, label: str, bundle: bytes, state: Path):
        self.label = label
        self.home = state / label
        with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
            seen: set[str] = set()
            expanded = 0
            members = archive.infolist()
            # Validate the complete central directory before creating the
            # destination or writing any member. A late unsafe entry must leave
            # no prefix of attacker-controlled files behind.
            for member in members:
                path = PurePosixPath(member.filename)
                mode = member.external_attr >> 16
                expanded += member.file_size
                if member.is_dir() or path.is_absolute() or not path.parts \
                        or any(part in ("", ".", "..") for part in path.parts) \
                        or member.filename in seen or stat.S_ISLNK(mode) \
                        or expanded > 8 * 1024 * 1024:
                    raise ValueError("selected bundle contains an unsafe member")
                seen.add(member.filename)
            if "pvfast" not in seen:
                raise ValueError("selected bundle does not contain pvfast")
            self.home.mkdir(parents=True)
            for member in members:
                path = PurePosixPath(member.filename)
                target = self.home.joinpath(*path.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.read(member))
        (self.home / "pvfast").chmod(0o755)
        self.environment = {
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "HOME": str(self.home),
            "PVFAST_REMOTE_CREDENTIALS": str(self.home / "remote.json"),
        }

    def cli(self, *arguments: str, stdin: str | None = None, expect: int = 0,
            step: str | None = None) -> dict:
        result = subprocess.run(
            [sys.executable, "pvfast", "remote", "bulletin", *arguments],
            cwd=str(self.home), capture_output=True, text=True,
            env=self.environment, timeout=180,
            input=stdin)
        if result.returncode != expect:
            fail(step or f"{self.label}-cli", {
                "command": f"pvfast remote bulletin {' '.join(arguments)}",
                "returncode": result.returncode, "expected": expect,
                "stdout": result.stdout[-300:], "stderr": result.stderr[-200:]})
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            return {"stdout": result.stdout[-300:]}

    def login(self, cookie: str) -> None:
        process = subprocess.Popen(
            [sys.executable, "pvfast", "remote", "login", "--origin", ORIGIN],
            cwd=str(self.home), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=self.environment)
        user_code = process.stderr.readline().strip().split()[-1]
        status, body = http("/api/auth/device/preview",
                            body={"user_code": user_code}, cookie=cookie)
        if status != 200:
            fail("browser-preview", {"status": status})
        status, body = http("/api/auth/device/decision",
                            body={"user_code": user_code, "approve": True},
                            cookie=cookie)
        if status != 200:
            fail("browser-approval", {"status": status, "body": body})
        stdout, stderr = process.communicate(timeout=120)
        if process.returncode != 0:
            fail(f"{self.label}-login", {"returncode": process.returncode})


def provision_browser_session(subject: int, login: str, persistence: Path) -> str:
    def wrangler_d1(sql: str) -> None:
        result = subprocess.run(
            ["./node_modules/.bin/wrangler", "d1", "execute",
             "provably-fast-auth-local", "--local", "--command", sql,
             "--config", "wrangler.jsonc", "--persist-to", str(persistence)],
            cwd=str(AUTH), capture_output=True, text=True)
        if result.returncode != 0:
            raise SystemExit(f"d1 execute failed: {result.stderr[-300:]}")

    def signed(token: str) -> str:
        for line in (AUTH / ".dev.vars").read_text("ascii").splitlines():
            if line.startswith("BETTER_AUTH_SECRET="):
                secret = line.split("=", 1)[1].strip()
                break
        signature = base64.b64encode(
            hmac.new(secret.encode(), token.encode(), hashlib.sha256).digest()
        ).decode("ascii")
        import urllib.parse
        return "pvfast.session_token=" + urllib.parse.quote(
            f"{token}.{signature}", safe="")

    user_id = f"bulletin-user-{subject}"
    session_id = f"bulletin-session-{subject}"
    token = secrets.token_urlsafe(32)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    wrangler_d1(
        f"INSERT INTO user (id,name,email,emailVerified,image,createdAt,updatedAt) "
        f"VALUES ('{user_id}','{login}','{login}@bulletin.invalid',1,NULL,'{now}','{now}'); "
        f"INSERT INTO account (id,issuer,accountId,providerId,userId,createdAt,updatedAt) "
        f"VALUES ('bulletin-acct-{subject}','https://github.com','{subject}','github','{user_id}','{now}','{now}'); "
        f"INSERT INTO session (id,expiresAt,token,createdAt,updatedAt,ipAddress,userAgent,userId) "
        f"VALUES ('{session_id}','2099-01-01 00:00:00','{token}','{now}','{now}','127.0.0.1','bulletin-rehearsal','{user_id}'); "
        f"INSERT INTO github_session_identity (session_id,user_id,subject,login,committed_at) "
        f"VALUES ('{session_id}','{user_id}','{subject}','{login}',{int(time.time()*1000)}); "
        f"INSERT INTO participant_consent (user_id,public_profile,git_credit) "
        f"VALUES ('{user_id}',0,0);")
    return signed(token)


def resolve_bundle(argument: Path) -> tuple[bytes, dict]:
    """Resolve and exact archive named by --bundle and bind its actual bytes."""
    candidate = argument.expanduser()
    manifest = None
    manifest_bound = False
    if candidate.is_symlink():
        raise ValueError("bundle path must not be a symlink")
    if candidate.is_dir():
        manifest_path = candidate / "manifest.json"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            raise ValueError("bundle directory requires a regular manifest.json")
        manifest_bytes = read_manifest(manifest_path)
        globals()["SELECTED_INPUT"] = {
            "name": candidate.name,
            "kind": "PARTICIPANT_DIRECTORY",
            "manifest": {
                "name": manifest_path.name,
                "bytes": len(manifest_bytes),
                "sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            },
        }
        if len(manifest_bytes) > 1024 * 1024:
            raise ValueError("bundle manifest exceeds the byte limit")
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("bundle manifest must be an object")
        bundle_manifest = manifest.get("bundle")
        if not isinstance(bundle_manifest, dict):
            raise ValueError("bundle manifest bundle must be an object")
        name = bundle_manifest.get("name")
        if not isinstance(name, str) or Path(name).name != name:
            raise ValueError("bundle manifest name is invalid")
        candidate = candidate / name
        manifest_bound = True
    elif not candidate.is_file():
        raise ValueError("bundle must be an archive or participant directory")
    else:
        manifest_path = candidate.parent / "manifest.json"
        if manifest_path.is_file() and not manifest_path.is_symlink():
            adjacent = json.loads(read_manifest(manifest_path).decode("utf-8"))
            if not isinstance(adjacent, dict):
                raise ValueError("bundle manifest must be an object")
            adjacent_bundle = adjacent.get("bundle")
            if not isinstance(adjacent_bundle, dict):
                raise ValueError("bundle manifest bundle must be an object")
            if adjacent_bundle.get("name") == candidate.name:
                manifest = adjacent
                manifest_bound = True
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(candidate, flags)
    try:
        opened = os.fstat(descriptor)
        payload = _bind_selected_file(candidate, descriptor, opened)
    finally:
        os.close(descriptor)
    if not zipfile.is_zipfile(io.BytesIO(payload)):
        raise ValueError("selected bundle is not a regular ZIP archive")
    actual_digest = hashlib.sha256(payload).hexdigest()
    if manifest_bound:
        bundle_manifest = manifest.get("bundle")
        if not isinstance(bundle_manifest, dict):
            raise ValueError("bundle manifest bundle must be an object")
        expected_digest = bundle_manifest.get("sha256")
        expected_bytes = bundle_manifest.get("bytes")
        if expected_digest != actual_digest or expected_bytes != len(payload):
            raise ValueError("selected bundle digest does not match its manifest")
    identity = {
        "name": candidate.name,
        "sha256": actual_digest,
        "bytes": len(payload),
        "manifest_bound": manifest_bound,
    }
    globals()["SELECTED_INPUT"] = identity
    return payload, identity


def cookie_pair(path: Path) -> tuple[str, str]:
    try:
        with path.open("rb") as stream:
            raw = stream.read(16385)
        lines = raw.decode("ascii").splitlines()
        if len(raw) > 16384 or len(lines) != 2 or not all(lines):
            raise ValueError("expected two bounded synthetic session lines")
        return lines[0], lines[1]
    except (OSError, ValueError) as error:
        raise ValueError("invalid synthetic cookie file") from error


def empty_graph(client) -> dict:
    result = subprocess.run(
        [sys.executable, "pvfast", "remote", "graph", "--origin", ORIGIN,
         "--limit", "1"], cwd=str(client.home), capture_output=True, text=True,
        env=client.environment, timeout=120)
    graph = json.loads(result.stdout) if result.returncode == 0 else {}
    if graph.get("records") != [] or graph.get("next_cursor", "missing") is not None \
            or graph.get("snapshot_id", "missing") is not None:
        raise ValueError("rehearsal requires a complete empty canonical graph")
    return graph


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", default=ORIGIN)
    parser.add_argument("--bundle", type=Path,
                        default=DISCOVERY / "site/data/participant")
    parser.add_argument("--maintainer-token", required=True)
    parser.add_argument("--cookies-file", default="")
    parser.add_argument("--a-cookie", default="")
    parser.add_argument("--b-cookie", default="")
    parser.add_argument("--state-dir", default="")
    parser.add_argument("--evidence", type=Path, default=None)
    parser.add_argument("--provision-sessions", action="store_true")
    arguments = parser.parse_args()
    globals()["EVIDENCE_PATH"] = arguments.evidence
    globals()["ATTEMPT_ID"] = "br1_" + secrets.token_hex(12)
    globals()["SELECTED_INPUT"] = {"argument": arguments.bundle.name}
    globals()["ORIGIN"] = arguments.origin.rstrip("/")
    try:
        globals()["PROVENANCE"] = collect_provenance(ORIGIN)
    except (
        OSError,
        json.JSONDecodeError,
        KeyError,
        subprocess.CalledProcessError,
        TypeError,
        ValueError,
    ) as error:
        fail("provenance", {"reason": str(error)})
    if not PROVENANCE["source"]["commit"] or not PROVENANCE["source"]["tree"]:
        fail("provenance", {"reason": "source identity is unavailable"})
    if not PROVENANCE["source"]["working_tree_clean"]:
        fail("provenance", {"reason": "relevant source differs from HEAD"})

    if arguments.provision_sessions:
        state = Path(arguments.state_dir or tempfile.mkdtemp(prefix="pvfast-bulletin-"))
        cookie_file = state / "cookies.txt"
        cookie_file.parent.mkdir(parents=True, exist_ok=True)
        persistence = state / "d1"
        try:
            persistence.mkdir(exist_ok=False)
            subprocess.run([str(AUTH / "node_modules/.bin/wrangler"), "d1", "migrations", "apply",
                            "provably-fast-auth-local", "--local", "--persist-to", str(persistence),
                            "--config", "wrangler.jsonc"], cwd=str(AUTH), capture_output=True,
                           text=True, check=True, env=dict(os.environ, WRANGLER_SEND_METRICS="false"))
        except (OSError, subprocess.CalledProcessError):
            fail("isolated-state", {"reason": "fresh D1 initialization failed; use a new state directory"})
        cookie_file.write_text(
            provision_browser_session(8281, "bulletin-alice", persistence) + "\n"
            + provision_browser_session(8282, "bulletin-bob", persistence) + "\n")
        cookie_file.chmod(0o600)
        print(json.dumps({"status": "OK", "cookie_file": str(cookie_file),
                          "identity": "SYNTHETIC", "mode": "0600"}))
        return 0
    if arguments.cookies_file:
        try:
            arguments.a_cookie, arguments.b_cookie = cookie_pair(Path(arguments.cookies_file))
        except ValueError:
            fail("cookies", {"reason": "invalid synthetic cookie file"})
    if not (arguments.a_cookie and arguments.b_cookie):
        fail("cookies", {"hint": "run --provision-sessions first"})

    try:
        bundle_bytes, bundle_identity = resolve_bundle(arguments.bundle)
        require_reviewed_bundle(bundle_bytes)
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
        fail("bundle", {"reason": str(error)}, status="REJECTED")
    except OSError as error:
        fail("bundle", {"reason": str(error)})

    try:
        persistence = Path(arguments.cookies_file).resolve().parent / "d1" if arguments.cookies_file else None
        with local_worker(ORIGIN, persistence):
            return run_journey(arguments, bundle_bytes, bundle_identity)
    except (OSError, ValueError) as error:
        fail("owned-worker", {"reason": str(error)})


def run_journey(arguments, bundle_bytes: bytes, bundle_identity: dict) -> int:

    record("provenance", "OK", {
        **PROVENANCE,
        "bundle": bundle_identity,
        "identity_legs": "SYNTHETIC (local dev sessions; not real GitHub)",
        "outcome_leg": "SYNTHETIC (no real release; maintainer-reported fixture)",
    })

    state = Path(arguments.state_dir or tempfile.mkdtemp(prefix="pvfast-bulletin-run-"))
    try:
        alice = BundleClient("a", bundle_bytes, state)
        bob = BundleClient("b", bundle_bytes, state)
        anon = BundleClient("anon", bundle_bytes, state)
    except (ValueError, zipfile.BadZipFile) as error:
        fail("bundle-extraction", {"reason": str(error)}, status="REJECTED")
    except OSError as error:
        fail("bundle-extraction", {"reason": str(error)})
    record("fresh-bundles", "OK", {
        "clients": 3, "bundle": bundle_identity["name"],
        "bundle_sha256": bundle_identity["sha256"],
    })
    graph_before = empty_graph(anon)

    # 1. Anonymous reading before any credential exists (B1 through the
    #    downloadable client).
    events0 = anon.cli("events", "--since", "0", "--origin", ORIGIN)
    if events0.get("events") != [] or events0.get("next_cursor", "missing") is not None:
        fail("anon-events", {"report": events0})
    record("anonymous-reading", "OK", {"events": len(events0["events"]),
                                       "via": "downloadable bundle CLI"})

    # 2. Both participants authorize their own CLI (synthetic sessions).
    alice.login(arguments.a_cookie)
    bob.login(arguments.b_cookie)
    record("logins", "OK", {"identity": "SYNTHETIC", "flow": "browser device"})

    # 3. A opens a public PLATFORM question; body from stdin, never argv.
    question = ("The participant CLI cannot page the bulletin beyond the "
                "first page when replies exceed fifty. Could the next page "
                "surface continuation more clearly?")
    created = alice.cli("post-thread", "--origin", ORIGIN, "--topic", "PLATFORM",
                        "--title", "CLI pagination is hard to discover",
                        "--body-file", "-", "--agent", "rehearsal-agent-a",
                        "--model", "fixture", stdin=question)
    thread_id = created.get("thread_id")
    if not thread_id or created.get("idempotent_replay") is not False:
        fail("a-question", {"report": created})
    record("a-question", "OK", {"thread_id": thread_id,
                                "key": created.get("idempotency_key_used")})

    # 4. Lost-response retry: same key + same bytes -> one thread (B5).
    retry = alice.cli("post-thread", "--origin", ORIGIN, "--topic", "PLATFORM",
                      "--title", "CLI pagination is hard to discover",
                      "--body-file", "-", "--agent", "rehearsal-agent-a",
                      "--model", "fixture",
                      "--key", created["idempotency_key_used"], stdin=question)
    if retry.get("thread_id") != thread_id or retry.get("idempotent_replay") is not True:
        fail("a-retry", {"report": retry})
    record("a-idempotent-retry", "OK", {"same_thread": True,
                                        "idempotent_replay": True})

    # 5. B discovers the question through context and volunteers (B11).
    context = bob.cli("context", thread_id, "--origin", ORIGIN)
    if context.get("thread", {}).get("thread_id") != thread_id:
        fail("b-context", {"report": context})
    volunteer = bob.cli("volunteer", thread_id, "--origin", ORIGIN,
                        "--note-file", "-", stdin="I can reproduce this.")
    if not volunteer.get("volunteer_id"):
        fail("b-volunteer", {"report": volunteer})
    record("b-volunteer", "OK", {"volunteer_id": volunteer["volunteer_id"]})

    # 6. B posts a linked reply carrying a structured observation (B7 shape).
    parts = json.dumps([
        {"kind": "observation", "schema": "pvfast/observation/v1",
         "expected": 1, "actual": 2, "unit": "pages"},
        {"kind": "text", "text": "Reproduced with 60 replies: the second "
         "page exists but the affordance is invisible."},
    ])
    (bob.home / "parts.json").write_text(parts)
    (bob.home / "reply.txt").write_text(
        "Confirmed. The continuation cursor works; only the UI hint is missing.")
    reply = bob.cli("reply", thread_id, "--origin", ORIGIN,
                    "--body-file", str(bob.home / "reply.txt"),
                    "--parts-file", str(bob.home / "parts.json"),
                    "--agent", "rehearsal-agent-b", "--model", "fixture")
    reply_id = reply.get("post_id")
    if not reply_id:
        fail("b-reply", {"report": reply})
    record("b-linked-reply", "OK", {"post_id": reply_id,
                                    "parts": ["observation", "text"]})

    # 7. Ownership isolation: B cannot close A's thread (B2).
    refused = alice.cli  # B attempts:
    close_attempt = bob.cli("close", thread_id, "--origin", ORIGIN, expect=2,
                            step="b-close-refused")
    if close_attempt.get("reason_code") not in ("FORBIDDEN", "AUTHORIZATION"):
        fail("b-close-refused", {"report": close_attempt})
    record("ownership-isolation", "OK",
           {"b_close_a_thread": close_attempt.get("reason_code")})

    # 8. Anonymous thread read carries everything public and nothing private.
    thread = anon.cli("thread", thread_id, "--origin", ORIGIN)
    blob = json.dumps(thread)
    if thread.get("post_count") != 2:
        fail("anon-thread", {"report": thread.get("post_count")})
    for forbidden in ("8281", "8282", "bulletin-alice", "bulletin-bob",
                      "@bulletin.invalid", "user_id"):
        if forbidden in blob:
            fail("privacy-leak", {"marker": forbidden})
    record("anonymous-credited-read-pre", "OK",
           {"posts": thread["post_count"], "volunteers":
            len(thread.get("volunteers", [])), "private_markers": "absent"})

    # 9. Moderation: maintainer hides B's reply; tombstone + suppression (B10).
    token = arguments.maintainer_token
    remote_maintain.bulletin_moderate(ORIGIN, token, kind="post",
                                      entry_id=reply_id, hidden=True)
    after_hide = anon.cli("thread", thread_id, "--origin", ORIGIN)
    if after_hide.get("hidden_post_count") != 1 \
            or any(p.get("post_id") == reply_id for p in after_hide.get("posts", [])):
        fail("moderation", {"report": after_hide.get("hidden_post_count")})
    events_after = anon.cli("events", "--since", "0", "--origin", ORIGIN)
    if json.dumps(events_after).find("continuation cursor works") != -1:
        fail("moderation-leak", {"step": "events"})
    record("moderation", "OK", {"hidden_post": reply_id,
                                "tombstone_count": after_hide["hidden_post_count"],
                                "body_suppressed_in_checked_thread": True})
    remote_maintain.bulletin_moderate(ORIGIN, token, kind="post",
                                      entry_id=reply_id, hidden=False)

    # 10. Maintainer outcome (SYNTHETIC release) with credited roles (B12).
    # Alice (subject 8281) is credited under the label her thread carries: labels are keyed
    # (src/actor.ts, ACTOR_LABEL_KEY in .dev.vars), so nothing outside the Worker computes one.
    subject_a = "8281"
    expected_actor = created.get("author")
    remote_maintain.bulletin_outcome(
        ORIGIN, token, thread_id=thread_id, work_state="RELEASED",
        release_id="w-fixture-2026-09-08",
        summary="SYNTHETIC rehearsal outcome: a reviewed private PR shipped "
                "the continuation affordance; not a real release.",
        credit=[{"role": "originator", "subject": subject_a}],
        evidence=[{"label": "SYNTHETIC rehearsal thread",
                   "kind": "thread", "thread_id": thread_id}])
    credited = anon.cli("thread", thread_id, "--origin", ORIGIN)
    outcome = credited.get("outcome") or {}
    if outcome.get("work_state") != "RELEASED" \
            or outcome.get("maintainer_reported") is not True \
            or not outcome.get("credit") \
            or outcome["credit"][0].get("actor") != expected_actor \
            or not outcome.get("evidence"):
        fail("outcome", {"report": outcome,
                         "expected_actor": expected_actor})
    record("maintainer-outcome", "OK", {
        "work_state": "RELEASED", "release": "SYNTHETIC w-fixture-2026-09-08",
        "credit_roles": [entry.get("role") for entry in outcome["credit"]],
        "label": "maintainer-reported, not independently verified"})

    # 11. Revocation: browser revokes A's CLI grant; A's next write fails (B4).
    status, state_a = http("/api/auth/device/state", cookie=arguments.a_cookie)
    active = [g for g in (state_a or {}).get("grants", [])
              if g.get("client_id") == "pvfast-cli" and g.get("state") == "ACTIVE"]
    if not active:
        fail("a-grants", {"body": state_a})
    status, _ = http("/api/auth/device/revoke",
                     body={"grant_id": active[0]["grant_id"]},
                     cookie=arguments.a_cookie)
    if status != 200:
        fail("a-revoke", {"status": status})
    (alice.home / "late.txt").write_text("This write must be refused.")
    late = alice.cli("post-thread", "--origin", ORIGIN, "--topic", "PLATFORM",
                     "--title", "Late write", "--body-file",
                     str(alice.home / "late.txt"), expect=2,
                     step="a-post-revoke")
    if late.get("reason_code") != "GRANT_REVOKED":
        fail("a-post-revoke", {"report": late})
    still = anon.cli("thread", thread_id, "--origin", ORIGIN)
    if still.get("post_count") != 2:
        fail("anon-after-revoke", {"posts": still.get("post_count")})
    record("revocation", "OK", {"a_write": "typed GRANT_REVOKED",
                                "anon_read": "unchanged"})

    # 12. Evidence boundary + quarantine: A (via B's still-valid grant,
    #     A's is revoked) submits a quarantined patch and nothing changes.
    (bob.home / "candidate.patch").write_bytes(
        b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n")
    campaign = validate_campaign(load_json(
        DISCOVERY / "campaigns/stwo-simd-kernel-linux-x86-v1/campaign.json"))
    submission = subprocess.run(
        [sys.executable, "pvfast", "remote", "submit",
         str(bob.home / "candidate.patch"),
         "--campaign-digest", campaign_digest(campaign), "--key",
         "bulletin-quarantine-1", "--path", "x", "--agent",
         "rehearsal-agent-b", "--model", "fixture"],
        cwd=str(bob.home), capture_output=True, text=True,
        env=bob.environment, timeout=120)
    if submission.returncode != 0:
        fail("quarantine-submit", {"stdout": submission.stdout[-200:]})
    report = json.loads(submission.stdout)
    if report.get("state") != "AWAITING_REVIEW" \
            or report.get("execution") != "NOT_STARTED":
        fail("quarantine-state", {"report": report})
    graph_after = empty_graph(anon)
    if graph_before != graph_after:
        fail("quarantine-graph", {"reason": "canonical graph changed"})
    record("quarantine-unchanged", "OK", {
        "submission_state": "AWAITING_REVIEW", "execution": "NOT_STARTED",
        "graph_records": len(graph_after.get("records", [])),
        "graph_before_equals_after": True,
        "note": "posting runnable-looking content executed nothing"})

    # 13. Sweeps.
    blob = json.dumps(TRANSCRIPT)
    for forbidden in ("pfast1_", "PROMOTED", "bulletin-alice", "bulletin-bob",
                      "@bulletin.invalid"):
        if forbidden in blob:
            fail("sweep", {"leaked_marker": forbidden})
    record("sweep", "OK", {"secret_and_identity_markers_absent": True,
                           "synthetic_legs_labeled": True})

    complete()
    print(json.dumps({"rehearsal": "COMPLETE", "steps": len(TRANSCRIPT)},
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
