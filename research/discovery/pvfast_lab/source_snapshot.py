"""Evaluator-side SOURCE snapshots (internal #348).

The admitter, never the client, derives a SOURCE's ``snapshot_digest``. What
it hashes is fixed by the scheme (``DIGEST_BASIS_BY_SCHEME``): a commit ID is
hashed as is, DOI and arXiv hash the canonical metadata record from Crossref
or the arXiv API, and a URL hashes its retrieved bytes. For DOI and arXiv the
title and authors come from that record, not from the proposer.

Fetching is the SSRF boundary. Only http(s) is followed; every hop, redirects
included, resolves its host once, refuses the hop unless every address is
public, and connects to the address it checked, so a DNS answer cannot change
between the check and the connection. Size, time and redirect count are
bounded. Every refusal is a ``SourceError`` with a stable reason code; the
admitter records it as the proposal's rejection reason.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ElementTree
from dataclasses import dataclass
from typing import Callable

from .remote_client import USER_AGENT
from .research_graph import SOURCE_VALUE_RES, source_commit_digest

MAX_BYTES = 2 * 1024 * 1024
TIMEOUT_SECONDS = 20.0
MAX_REDIRECTS = 3
TITLE_MAX, AUTHORS_MAX, AUTHOR_MAX = 400, 64, 200
_REDIRECTS = {301, 302, 303, 307, 308}
_ATOM = "{http://www.w3.org/2005/Atom}"


class SourceError(RuntimeError):
    def __init__(self, reason_code: str, detail: str, *, transient: bool = False) -> None:
        super().__init__(f"{reason_code}: {detail}")
        self.reason_code = reason_code
        # The far end failed (timeout, unreachable, 429 or 5xx), not the
        # proposal. The admitter decides whether that is worth a retry.
        self.transient = transient


@dataclass(frozen=True)
class Snapshot:
    digest: str
    retained: bytes | None  # None for a commit: there is nothing to keep
    title: str | None       # None when the proposer's title stands
    authors: list[str] | None


_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_IPV4_COMPATIBLE = ipaddress.ip_network("::/96")


def address_allowed(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        # An IPv6 form that carries an IPv4 address is judged by that address:
        # mapped (::ffff:a.b.c.d), NAT64 (64:ff9b::a.b.c.d), whose gateway
        # forwards to it, and the deprecated compatible form (::a.b.c.d).
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in _NAT64 or ip in _IPV4_COMPATIBLE:
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not ip.is_multicast


def _abort(guard: socket.socket, expired: threading.Event) -> None:
    # Per-read timeouts alone let a server drip a byte per read for far longer
    # than the deadline; shutting the socket down ends any blocked read.
    # ``guard`` is a dup of the connection's descriptor: shutdown acts on the
    # socket, not the descriptor, so it also ends reads through the TLS
    # wrapper, which takes the original descriptor over.
    expired.set()
    try:
        guard.shutdown(socket.SHUT_RDWR)
    except OSError:
        # Not lost: expired is already set, so fetch reports SOURCE_TIMEOUT
        # whatever happened. Shutdown fails only once the socket is closed or
        # disconnected, and then no read is left blocked on it.
        return


def _resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise SourceError("SOURCE_UNREACHABLE", "source host does not resolve",
                          transient=True) from exc
    return sorted({info[4][0] for info in infos})


def _resolve_by(deadline: float, resolve: Callable[[str, int], list[str]],
                host: str, port: int) -> list[str]:
    """Run ``resolve`` under the fetch deadline. getaddrinfo cannot be
    interrupted, so it runs in a daemon thread that is abandoned on expiry."""
    # ponytail: an abandoned lookup holds one thread until the system
    # resolver gives up; use an async resolver if those ever pile up.
    outcome: dict[str, object] = {}

    def run() -> None:
        try:
            outcome["value"] = resolve(host, port)
        except BaseException as exc:  # re-raised in the caller's thread
            outcome["error"] = exc

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(max(deadline - time.monotonic(), 0))
    if worker.is_alive():
        raise SourceError("SOURCE_TIMEOUT", "source host did not resolve in time", transient=True)
    if "error" in outcome:
        raise outcome["error"]  # type: ignore[misc]
    return outcome["value"]  # type: ignore[return-value]


def fetch(url: str, *, max_bytes: int = MAX_BYTES, timeout: float = TIMEOUT_SECONDS,
          resolve: Callable[[str, int], list[str]] = _resolve,
          allowed: Callable[[str], bool] = address_allowed,
          tls: ssl.SSLContext | None = None) -> bytes:
    deadline = time.monotonic() + timeout
    context = tls or ssl.create_default_context()
    for _ in range(MAX_REDIRECTS + 1):
        try:
            # Splitting, hostname and port all raise ValueError on malformed
            # input (an unmatched "[", a bad port), from the proposer or from
            # a redirect: that is a refusal, never a crash of the admitter.
            parts = urllib.parse.urlsplit(url)
            hostname, port = parts.hostname, parts.port
        except ValueError as exc:
            raise SourceError("SOURCE_URL_INVALID", "source URL is malformed") from exc
        if parts.scheme not in {"http", "https"} or not hostname:
            raise SourceError("SOURCE_SCHEME_UNSUPPORTED", "only http(s) sources are fetched")
        if parts.username is not None or parts.password is not None:
            raise SourceError("SOURCE_URL_INVALID", "source URL carries credentials")
        port = port or (443 if parts.scheme == "https" else 80)
        addresses = _resolve_by(deadline, resolve, hostname, port)
        # Every answer must be public, not just the first: a mixed answer is
        # how a rebinding host reaches the network behind the admitter.
        if not addresses or not all(allowed(address) for address in addresses):
            raise SourceError("SOURCE_ADDRESS_FORBIDDEN", "source resolves to a non-public address")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SourceError("SOURCE_TIMEOUT", "source did not answer in time", transient=True)
        connection = http.client.HTTPConnection(hostname, port, timeout=remaining)
        expired = threading.Event()
        watchdog: threading.Timer | None = None
        guard: socket.socket | None = None
        try:
            raw = socket.create_connection((addresses[0], port), timeout=remaining)
            guard = raw.dup()
            watchdog = threading.Timer(max(deadline - time.monotonic(), 0), _abort, (guard, expired))
            watchdog.daemon = True
            watchdog.start()
            # Kept here: http.client drops connection.sock once the response
            # owns the stream, and the deadline still applies to every read.
            sock = (context.wrap_socket(raw, server_hostname=hostname)
                    if parts.scheme == "https" else raw)
            connection.sock = sock
            connection.request("GET", urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, "")),
                               headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"})
            response = connection.getresponse()
            if response.status in _REDIRECTS:
                location = response.getheader("Location")
                if not location:
                    raise SourceError("SOURCE_UNAVAILABLE", "redirect without a location")
                url = urllib.parse.urljoin(url, location)
                continue
            if response.status != 200:
                raise SourceError("SOURCE_UNAVAILABLE", f"source answered HTTP {response.status}",
                                  transient=response.status == 429 or response.status >= 500)
            declared = response.getheader("Content-Length")
            if declared is not None and declared.isdigit() and int(declared) > max_bytes:
                raise SourceError("SOURCE_TOO_LARGE", "source exceeds the snapshot size limit")
            body = bytearray()
            while not response.isclosed():  # closed once the declared body is read
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise SourceError("SOURCE_TIMEOUT", "source did not finish in time",
                                      transient=True)
                sock.settimeout(remaining)
                chunk = response.read1(65536)
                if not chunk:
                    break
                body += chunk
                if len(body) > max_bytes:
                    raise SourceError("SOURCE_TOO_LARGE", "source exceeds the snapshot size limit")
            if expired.is_set():
                # A body the watchdog cut off is never a snapshot.
                raise SourceError("SOURCE_TIMEOUT", "source did not finish in time",
                                  transient=True)
            return bytes(body)
        except SourceError:
            raise
        except (OSError, http.client.HTTPException, ValueError) as exc:
            if expired.is_set() or isinstance(exc, TimeoutError):
                raise SourceError("SOURCE_TIMEOUT", "source did not answer in time",
                                  transient=True) from exc
            if isinstance(exc, ValueError):
                # A redirect target http.client cannot encode (non-ASCII,
                # control characters) is the proposer's input, never a crash.
                raise SourceError("SOURCE_URL_INVALID", "source URL cannot be requested") from exc
            raise SourceError("SOURCE_UNREACHABLE", "source could not be retrieved",
                              transient=True) from exc
        finally:
            if watchdog is not None:
                watchdog.cancel()
            if guard is not None:
                guard.close()
            connection.close()
    raise SourceError("SOURCE_UNAVAILABLE", "source redirects too many times")


def _text(value: object, maximum: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = " ".join("".join(c if ord(c) >= 32 else " " for c in value).split())
    return cleaned[:maximum] or None


def _authors(names: list[object]) -> list[str]:
    return [name for name in (_text(raw, AUTHOR_MAX) for raw in names) if name][:AUTHORS_MAX]


def _crossref(raw: bytes, doi: str) -> tuple[str, list[str]]:
    try:
        message = json.loads(raw)["message"]
        titles = message.get("title") or []
        people = message.get("author") or []
        named = message.get("DOI")
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise SourceError("SOURCE_METADATA_INVALID", "Crossref record is malformed") from exc
    if not isinstance(titles, list) or not isinstance(people, list):
        raise SourceError("SOURCE_METADATA_INVALID", "Crossref record is malformed")
    # The digest and metadata are published under the requested DOI, so the
    # record must name that DOI (case-insensitive by definition).
    if not isinstance(named, str) or named.lower() != doi.lower():
        raise SourceError("SOURCE_METADATA_INVALID", "Crossref record names another DOI")
    names = [person.get("name") or " ".join(str(person.get(key, "")) for key in ("given", "family"))
             for person in people if isinstance(person, dict)]
    return _text(titles[0] if titles else None, TITLE_MAX) or doi, _authors(names)


def _arxiv(raw: bytes, identifier: str) -> tuple[str, list[str]]:
    try:
        entries = ElementTree.fromstring(raw).findall(f"{_ATOM}entry")
    except ElementTree.ParseError as exc:
        raise SourceError("SOURCE_METADATA_INVALID", "arXiv record is malformed") from exc
    # An unknown ID still answers 200, with an error entry or none at all. An
    # entry counts only if it names the requested paper: the exact version
    # when one was asked for, otherwise any version of it.
    def names_identifier(item: ElementTree.Element) -> bool:
        listed = (item.findtext(f"{_ATOM}id") or "").rpartition("/abs/")[2]
        return listed == identifier or ("v" not in identifier
                                        and listed.partition("v")[0] == identifier)

    entry = next((item for item in entries if names_identifier(item)), None)
    if entry is None:
        raise SourceError("SOURCE_NOT_FOUND", "arXiv has no record for this identifier")
    names = [author.findtext(f"{_ATOM}name") for author in entry.findall(f"{_ATOM}author")]
    return _text(entry.findtext(f"{_ATOM}title"), TITLE_MAX) or identifier, _authors(names)


def snapshot(scheme: str, value: str, *, fetcher: Callable[[str], bytes] = fetch) -> Snapshot:
    """Derive one source's snapshot. ``fetcher`` is replaced only by tests."""
    pattern = SOURCE_VALUE_RES.get(scheme)
    if pattern is None:
        raise SourceError("SOURCE_SCHEME_UNSUPPORTED", "unsupported source scheme")
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise SourceError("SOURCE_ID_INVALID", "source identifier is malformed")
    if scheme == "GIT_COMMIT":
        return Snapshot(source_commit_digest(value), None, None, None)
    if scheme == "URL":
        raw = fetcher(value)
        return Snapshot(hashlib.sha256(raw).hexdigest(), raw, None, None)
    if scheme == "DOI":
        raw = fetcher("https://api.crossref.org/works/" + urllib.parse.quote(value, safe="/"))
        title, authors = _crossref(raw, value)
    else:
        raw = fetcher("https://export.arxiv.org/api/query?id_list=" + value)
        title, authors = _arxiv(raw, value)
    return Snapshot(hashlib.sha256(raw).hexdigest(), raw, title, authors)
