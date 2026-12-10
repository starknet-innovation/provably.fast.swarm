"""The Lean runner's file handling, run as root by lean-runner.sh. The keeper's user writes the
spool's in/, so nothing here follows a link there, trusts a name, or reads without a limit. Only the
runner writes out/: the keeper reads its receipts there and records in its own state which it posted.

  check SPOOL                                stop unless the spool and every directory above it are safe
  prune SPOOL                                move every receipt in out/ older than RECEIPT_DAYS to done/
  take SPOOL ID OWNER MAX_BYTES PAYLOAD      read in/ID.json, a regular file of OWNER's of at most
                                             MAX_BYTES; write the checker's stdin to PAYLOAD (a new
                                             file); print the job's attempt and target. Exit 3: the
                                             job is refused, and only its attempt is printed (- when it
                                             has none). Exit 4: out/ID.json is already the checker's
                                             receipt for this very spooling of the job (same id,
                                             attempt, target and files), so it ran
  put SPOOL ID OWNER ATTEMPT KIND TARGET OUTPUT
                                             write out/ID.json, the runner's own file with OWNER's
                                             group and mode 0640, stamped with the job's id and
                                             ATTEMPT (none for -): the receipt.json the checker wrote
                                             (KIND receipt, OUTPUT is that file), the last line of
                                             OUTPUT (KIND output, images without a receipt directory),
                                             or a runner receipt (KIND failed or refused)
  finish SPOOL ID                            move in/ID.json, whatever it is, to done/ without opening it

Python 3.8 or later, standard library only.
"""
import hashlib
import json
import os
import pwd
import re
import secrets
import stat
import sys
import time

JOB_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
TARGET = re.compile(r"[A-Za-z0-9]{1,64}")
# The keeper's random value for one spooling of a job: a job queued again under the same id gets a
# new one, so a receipt answers one run, never a later one.
ATTEMPT = re.compile(r"[0-9a-f]{16,64}")
# MODULE in responder/duties.py and deploy/check.py, with the file extension.
SIBLING = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\.lean")
REFUSED, ALREADY = 3, 4
SCHEMA = "proven/LeanReceipt@1"
# The most a receipt may take: the runner's default output limit (LEAN_OUTPUT_KB, 8192).
RECEIPT_MAX = 8 * 1024 * 1024
# How long a receipt stays in out/ for the keeper, which posts it within minutes or holds it for a
# maintainer; then it moves to done/.
RECEIPT_DAYS = 14


class Refused(Exception):
    """A job the runner will not run; its receipt says JOB_REFUSED."""


class Already(Exception):
    """A job out/ already holds the checker's receipt for, from this very spooling: it ran, and only
    its move to done/ is missing."""


def fail(message):
    print(f"lean-spool: {message}", file=sys.stderr)
    sys.exit(1)


def check(spool):
    """Every directory above the spool is root's or ours and writable by no one else unless sticky;
    the spool is ours and writable by no one else; in/ is ours, writable by the keeper's group only
    with the sticky bit; out/ is ours and writable by no one else; done/ and receipts/ are ours alone."""
    real = os.path.realpath(spool)
    parent = os.path.dirname(real)
    while True:
        st = os.lstat(parent)
        mode = stat.S_IMODE(st.st_mode)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.geteuid()) or (mode & 0o022 and not mode & stat.S_ISVTX):
            fail(f"{parent} is above the spool and someone other than root may change it")
        if parent == "/":
            break
        parent = os.path.dirname(parent)
    rules = {"": 0o022, "in": 0o002, "out": 0o022, "done": 0o077, "receipts": 0o077}
    for name, forbidden in rules.items():
        path = os.path.join(real, name) if name else real
        st = os.lstat(path)
        mode = stat.S_IMODE(st.st_mode)
        shared_unsticky = name == "in" and mode & 0o020 and not mode & stat.S_ISVTX
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or mode & forbidden or shared_unsticky:
            fail(f"{path} must be a directory of the runner's, mode 0755 (spool), 1770 (in), 0750 (out) or 0700 (done, receipts); see install.sh")


def open_dir(spool, name):
    top = os.open(os.path.realpath(spool), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=top)
    finally:
        os.close(top)


def account(owner):
    entry = pwd.getpwnam(owner)
    return entry.pw_uid, entry.pw_gid


def read_job(spool, job_id, owner, max_bytes):
    """The job's bytes, opened without following a link or waiting on a pipe."""
    in_dir = open_dir(spool, "in")
    try:
        fd = os.open(job_id + ".json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC, dir_fd=in_dir)
    except OSError as x:
        raise Refused(f"the job does not open as a plain file ({x.strerror})") from None
    finally:
        os.close(in_dir)
    with os.fdopen(fd, "rb") as job:
        st = os.fstat(job.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise Refused("the job is not a regular file")
        if st.st_uid != account(owner)[0] or st.st_nlink != 1:
            raise Refused(f"the job is not a file of {owner}'s with one name")
        data = job.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise Refused(f"the job is over {max_bytes} bytes")
    return data


def load(data):
    try:
        job = json.loads(data)
    except ValueError:
        raise Refused("the job is not JSON") from None
    if not isinstance(job, dict):
        raise Refused("the job is not a JSON object")
    return job


def parse(job):
    """(target, checker stdin, modules): the file alone, or with the files it imports; the modules as
    the checker's receipt binds them (check.py, job_modules)."""
    target, source, siblings = job.get("target"), job.get("source"), job.get("siblings") or []
    if not isinstance(target, str) or not TARGET.fullmatch(target):
        raise Refused("the target is not a name")
    if not isinstance(source, str):
        raise Refused("the job has no source")
    if not isinstance(siblings, list) or not all(
            isinstance(s, dict) and isinstance(s.get("name"), str) and SIBLING.fullmatch(s["name"])
            and isinstance(s.get("source"), str) for s in siblings):
        raise Refused("a sibling file has no module name or no source")
    siblings = [{"name": s["name"], "source": s["source"]} for s in siblings]
    stdin = json.dumps({"source": source, "siblings": siblings}) if siblings else source
    try:
        modules = [{"name": name, "sha256": hashlib.sha256(text.encode()).hexdigest()}
                   for name, text in [("Solution.lean", source), *((s["name"], s["source"]) for s in siblings)]]
        return target, stdin.encode(), modules
    except UnicodeError:
        raise Refused("the source is not text") from None


def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def ran(spool, job_id, attempt, target, modules):
    """Whether out/ID.json is the checker's verdict on this very spooling of the job: a regular file of
    the runner's (only it writes out/), stamped with this job and this attempt, CHECKED or REJECTED,
    for the same target and the same files. Anything else there, an earlier attempt's receipt or an
    infrastructure failure included, is replaced when the job runs."""
    out_dir = open_dir(spool, "out")
    try:
        fd = os.open(job_id + ".json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC, dir_fd=out_dir)
    except OSError:
        return False
    finally:
        os.close(out_dir)
    with os.fdopen(fd, "rb") as receipt_file:
        st = os.fstat(receipt_file.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            return False
        data = receipt_file.read(RECEIPT_MAX + 1)
    try:
        receipt = json.loads(data)
    except ValueError:
        return False
    return (isinstance(receipt, dict) and receipt.get("schema") == SCHEMA and receipt.get("job") == job_id
            and receipt.get("attempt") == attempt and receipt.get("verdict") in ("CHECKED", "REJECTED") and receipt.get("target") == target
            and receipt.get("modules") == modules)


def take(spool, job_id, owner, max_bytes, payload):
    """Print the job's attempt and target and write the checker's stdin to PAYLOAD. A refused job
    prints its attempt alone, or - when it has none, for the runner's receipt to carry."""
    attempt = None
    try:
        job = load(read_job(spool, job_id, owner, int(max_bytes)))
        if isinstance(job.get("attempt"), str) and ATTEMPT.fullmatch(job["attempt"]):
            attempt = job["attempt"]
        else:
            raise Refused("the job has no attempt: 16 to 64 lowercase hex digits")
        target, stdin, modules = parse(job)
    except Refused:
        print(attempt or "-")
        raise
    if ran(spool, job_id, attempt, target, modules):
        raise Already
    fd = os.open(payload, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        write_all(fd, stdin)
    finally:
        os.close(fd)
    print(attempt, target)


def runner_receipt(reason_code, target):
    receipt = {"schema": SCHEMA, "verdict": "INFRASTRUCTURE_FAILED", "reason_code": reason_code}
    if TARGET.fullmatch(target):
        receipt["target"] = target
    return json.dumps(receipt, separators=(",", ":")).encode() + b"\n"


def checker_receipt(output, target):
    """The checker's last line, if it is a JSON object; the output file is bounded by the runner."""
    with open(output, "rb") as out:
        line = out.read().rstrip(b"\n").rsplit(b"\n", 1)[-1]
    try:
        if isinstance(json.loads(line), dict):
            return line + b"\n"
    except ValueError:
        pass
    return runner_receipt("RECEIPT_UNREADABLE", target)


def file_receipt(path, target):
    """receipt.json from the directory the runner mounted at /opt/lean/out, which only root can enter:
    one JSON object, opened without following a link and read with a limit."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        return runner_receipt("RUNNER_FAILED", target)
    with os.fdopen(fd, "rb") as receipt_file:
        if not stat.S_ISREG(os.fstat(receipt_file.fileno()).st_mode):
            return runner_receipt("RUNNER_FAILED", target)
        data = receipt_file.read(RECEIPT_MAX + 1)
    line = data.rstrip(b"\n")
    try:
        if len(data) <= RECEIPT_MAX and b"\n" not in line and isinstance(json.loads(line), dict):
            return line + b"\n"
    except ValueError:
        pass
    return runner_receipt("RECEIPT_UNREADABLE", target)


def receipt(kind, target, output):
    """The receipt's bytes: the checker's (KIND receipt or output) or the runner's (KIND failed or
    refused)."""
    if kind == "receipt":
        return file_receipt(output, target)
    if kind == "output":
        return checker_receipt(output, target)
    if kind == "failed":
        return runner_receipt("RUNNER_FAILED", target)
    if kind == "refused":
        return runner_receipt("JOB_REFUSED", "")
    fail(f"no receipt kind {kind!r}")


def put(spool, job_id, owner, attempt, data):
    """Stamp the receipt with its job and the attempt (a receipt's own stamps never count), build it in
    a new file in out/ (never an existing name, never through a link), keep it the runner's own with
    the keeper's group and mode 0640, so the keeper reads it and can change nothing, and rename it
    into place."""
    gid = account(owner)[1]
    body = {k: v for k, v in json.loads(data).items() if k not in ("job", "attempt")}
    stamps = {"job": job_id, **({"attempt": attempt} if attempt != "-" else {})}
    data = json.dumps({**body, **stamps}, sort_keys=True).encode() + b"\n"
    out_dir = open_dir(spool, "out")
    try:
        part = f".{job_id}.{secrets.token_hex(8)}.part"
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=out_dir)
        try:
            write_all(fd, data)
            os.fchown(fd, -1, gid)
            os.fchmod(fd, 0o640)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(part, job_id + ".json", src_dir_fd=out_dir, dst_dir_fd=out_dir)
    finally:
        os.close(out_dir)


def prune(spool):
    """Move every receipt in out/ older than RECEIPT_DAYS to done/ as ID.receipt.json. The keeper
    records in its own state which receipts it posted and never writes out/, so the runner keeps the
    directory short; nothing is deleted."""
    out_dir, done_dir = open_dir(spool, "out"), open_dir(spool, "done")
    try:
        cutoff = time.time() - RECEIPT_DAYS * 86_400
        for name in os.listdir(out_dir):
            if not name.endswith(".json") or not JOB_ID.fullmatch(name[:-5]):
                continue
            st = os.stat(name, dir_fd=out_dir, follow_symlinks=False)
            if stat.S_ISREG(st.st_mode) and st.st_mtime < cutoff:
                os.rename(name, name[:-5] + ".receipt.json", src_dir_fd=out_dir, dst_dir_fd=done_dir)
    finally:
        os.close(out_dir)
        os.close(done_dir)


def finish(spool, job_id):
    in_dir, done_dir = open_dir(spool, "in"), open_dir(spool, "done")
    try:
        os.rename(job_id + ".json", job_id + ".json", src_dir_fd=in_dir, dst_dir_fd=done_dir)
    except FileNotFoundError:
        pass
    finally:
        os.close(in_dir)
        os.close(done_dir)


ARGUMENTS = {"check": 1, "prune": 1, "take": 5, "put": 7, "finish": 2}


def main(argv):
    if not argv or argv[0] not in ARGUMENTS or len(argv) - 1 != ARGUMENTS[argv[0]]:
        fail("usage: check SPOOL | prune SPOOL | take SPOOL ID OWNER MAX_BYTES PAYLOAD | "
             "put SPOOL ID OWNER ATTEMPT KIND TARGET OUTPUT | finish SPOOL ID")
    command, args = argv[0], argv[1:]
    if command not in ("check", "prune") and not JOB_ID.fullmatch(args[1]):
        fail("a job id is letters, digits, _ and -, at most 128")
    if command == "put" and args[3] != "-" and not ATTEMPT.fullmatch(args[3]):
        fail("an attempt is 16 to 64 lowercase hex digits, or -")
    try:
        if command == "check":
            check(*args)
        elif command == "prune":
            prune(*args)
        elif command == "take":
            take(*args)
        elif command == "put":
            put(*args[:4], receipt(*args[4:]))
        else:
            finish(*args)
    except Refused as x:
        print(f"lean-spool: refused {args[1]}: {x}", file=sys.stderr)
        sys.exit(REFUSED)
    except Already:
        print(f"lean-spool: {args[1]} already has its receipt", file=sys.stderr)
        sys.exit(ALREADY)


if __name__ == "__main__":
    main(sys.argv[1:])
