"""The checks every body passes before the code posts it. The model proposes; this decides.

`publishable` checks any body the keeper is about to post, whoever wrote it; `problems` adds the
checks that only a drafted reply has (the model's own doubt, the daily cap, the thread spacing)."""
import ipaddress
import re
import time
import unicodedata
import urllib.parse

from . import config

ANNOUNCE_MAX_BYTES = 32_000
# What each kind of post may be: its byte limit (a config name), its word limit, and whether the
# text rules (links, maintainer phrases, em dash) apply. Model text and participant text always get
# them; only a maintainer's own announcement file, posted by hand, does not.
KINDS = {
    "reply": ("REPLY_MAX_BYTES", 220, True),         # a drafted reply (the model)
    "summary": ("REPLY_MAX_BYTES", None, True),      # a thread summary (the model)
    "questions": ("REPLY_MAX_BYTES", None, True),    # open questions (the model, laid out by code)
    "digest": ("DIGEST_MAX_BYTES", None, True),      # the state of the art (the model)
    "template": ("REPLY_MAX_BYTES", None, True),     # the closed-cell reply (code, certified numbers)
    "reproduction": ("REPLY_MAX_BYTES", None, True), # a recomputation (code, a participant's file name)
    "receipt": ("REPLY_MAX_BYTES", None, True),      # a Lean receipt or notice (code, checker output)
    "tasks": ("REPLY_MAX_BYTES", None, True),        # the open-task post (code)
    "announce": ("ANNOUNCE_MAX_BYTES", None, False), # a maintainer's file (announce --thread)
}

# A link written out with a scheme; it runs to the next space, angle bracket, quote or backtick,
# and a markdown "](" starts the next one.
SCHEMED = re.compile(r"(?i)[a-z][a-z0-9+.-]*://(?:(?!\]\()[^\s<>\"'`])+")
# Link targets of markdown, autolinks and HTML, which need no "://".
TARGETS = (re.compile(r"\]\(\s*<?([^\s)>]+)"), re.compile(r"(?m)^\s*\[[^\]\n]+\]:\s*<?([^\s>]+)"),
           re.compile(r"(?i)<([a-z][a-z0-9+.-]*:[^\s>]+)>"), re.compile(r"(?i)\b(?:href|src)\s*=\s*[\"']?([^\s\"'>]+)"))
# A host named without a scheme: www.anything, or a name under a common top-level domain. File
# names (.py, .md, .rs, .json, .lean) are not hosts here.
TLDS = ("com net org io co ai app dev xyz info biz me ly gg cc ru cn de uk eu fr site online link "
        "click page fast").split()
BARE = re.compile(r"(?i)(?<![\w.-])((?:www\.[a-z0-9-]+(?:\.[a-z0-9-]+)*|(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
                  r"(?:" + "|".join(TLDS) + r"))(?![\w-])(?:/[^\s<>\"'`]*)?)")
HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")
TRAILING = ".,:;!?'\"*_~"
# The em dash and its two- and three-em forms (the small and vertical ones fold to it).
EM_DASHES = re.compile("[\u2014\u2e3a\u2e3b]")
# Latin look-alikes among Cyrillic and Greek lower-case letters, folded before the phrase check.
CONFUSABLES = str.maketrans("\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u051b\u051d\u04bb\u04cf"
                            "\u043a\u043c\u043d\u0442\u03b1\u03bf\u03b9\u03ba\u03bd\u03c1\u03c4\u03c5\u03c7\u03b5\u03b7\u0131",
                            "aeopcyxijsdqwhlkmhtaoikvptuxeni")


def publishable(body, kind="reply"):
    """Reasons not to post this body as a post of this kind; empty means it may go."""
    limit_name, max_words, text_rules = KINDS[kind]
    limit = ANNOUNCE_MAX_BYTES if limit_name == "ANNOUNCE_MAX_BYTES" else getattr(config, limit_name)
    text = (body or "").strip()
    out = []
    if not text:
        out.append(f"empty {kind}")
    if len(text.encode()) > limit:
        out.append(f"{kind} over the {limit // 1024} KB post limit")
    if max_words and len(text.split()) > max_words:
        out.append(f"{kind} longer than {max_words} words")
    if not text_rules:
        return out
    out += link_problems(text)
    plain = _plain(text)
    for pattern in config.FORBIDDEN:
        for m in re.finditer(pattern, plain):
            out.append(f"says '{m.group(0)}', which only a maintainer may say")
    if EM_DASHES.search(unicodedata.normalize("NFKC", text)) or re.search(r"(?i)&(?:mdash|#8212|#x2014);", text):
        out.append("contains an em dash")
    return list(dict.fromkeys(out))


def problems(draft, thread_id, state):
    """A list of reasons not to post a drafted reply; empty means post."""
    out = publishable(draft.get("reply") or "", "reply")
    if draft.get("needs_human"):
        out.append("the model asked for a human: " + (draft.get("reason") or ""))
    if draft.get("confidence") == "low":
        out.append("low confidence")
    if state.replies_today() >= config.DAILY_MAX_REPLIES:
        out.append("daily reply limit reached")
    if time.time() - state.last_reply_in_thread(thread_id) < config.PER_THREAD_MINUTES * 60:
        out.append(f"replied in this thread less than {config.PER_THREAD_MINUTES} minutes ago")
    return out


def _plain(text):
    """The text as a reader sees it: compatibility forms folded, invisible characters and markdown
    emphasis removed, spaces collapsed, lower case, and Cyrillic and Greek look-alikes as Latin."""
    text = "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")
    return " ".join(re.sub(r"[*_~`]", "", text).split()).casefold().translate(CONFUSABLES)


def link_problems(text):
    """Every link in the text, in any form, that goes outside the allowed hosts."""
    out = []
    folded = "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")
    # Browsers read the ideographic full stops as dots in a host name.
    for variant in (text, folded.translate({0x3002: ".", 0xFF61: "."})):
        for url in _links(variant):
            why = _refused(url)
            if why:
                out.append(why)
    return out


def _links(text):
    """Candidate links: written with a scheme, as markdown, autolink or HTML targets, and bare hosts."""
    found, rest = [], text
    for m in SCHEMED.finditer(text):
        found.append(_trim(m.group(0)))
        # A user name in the authority hides the real host even when "](" splits the run.
        whole = re.match(r"[^\s<>\"'`]*", text[m.start():]).group(0)
        authority = re.split(r"[/?#\\]", whole.split("://", 1)[1], maxsplit=1)[0]
        if "@" in authority:
            found.append(whole)
        rest = rest.replace(m.group(0), " ")
    for pattern in TARGETS:
        for m in pattern.finditer(text):
            target = _trim(m.group(1))
            if target.startswith("//"):
                found.append("https:" + target)
            elif re.match(r"(?i)[a-z][a-z0-9+.-]*:", target):
                found.append(target)
    found += ["https://" + _trim(m.group(1)) for m in BARE.finditer(rest)]
    return found


def _trim(url):
    """Drop the punctuation a renderer leaves out of a link: a trailing period, comma and the like,
    and a closing bracket with no opening one in the link."""
    while url:
        last = url[-1]
        if last in TRAILING or (last in ")]}>" and url.count(last) > url.count({")": "(", "]": "[", "}": "{", ">": "<"}[last])):
            url = url[:-1]
        else:
            break
    return url


def _refused(url):
    """Why this link may not be posted, or None. https only; no user name, port, IP address,
    non-ASCII or punycode host, backslash or percent sign in the host, or dot segment in the path;
    then one entry of config.ALLOWED_LINKS must name it (_listed)."""
    shown = url.split("://", 1)[-1][:60]
    if "\\" in url:
        return f"link with a backslash: {shown}"
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        return f"link that does not parse: {shown}"
    if parts.scheme.lower() != "https":
        return f"link is not https: {url[:60]}"
    if "@" in parts.netloc:
        return f"link with a user name: {shown}"
    if port is not None or parts.netloc.endswith(":"):
        return f"link with a port: {shown}"
    host = parts.hostname or ""
    if not parts.netloc.isascii() or "%" in parts.netloc or any(label.startswith("xn--") for label in host.split(".")):
        return f"link with a non-ASCII, encoded or punycode host: {shown}"
    if _is_ip(host) or not HOST.fullmatch(host):
        return f"link outside the allowed hosts: {shown}"
    segments = [urllib.parse.unquote(s) for s in parts.path.split("/")]
    if any(s in (".", "..") or "/" in s or "\\" in s for s in segments):
        return f"link with a dot or encoded segment in its path: {shown}"
    if config.TELEGRAM and url == config.TELEGRAM:
        return None
    if host not in {entry.partition("/")[0] for entry in config.ALLOWED_LINKS}:
        return f"link outside the allowed hosts: {shown}"
    if not _listed(host, segments[1:], parts):
        return f"link to a page the keeper does not link: {shown}"
    return None


def _listed(host, path, parts):
    """Whether an entry of config.ALLOWED_LINKS names this link: the same host, the same path segment
    by segment (`*` any one, `**` the rest), no query unless the entry names one (then exactly that
    name with a plain value), and at most a plain anchor."""
    if path and path[-1] == "":
        path = path[:-1]
    if parts.fragment and not re.fullmatch(r"[A-Za-z0-9_-]+", parts.fragment):
        return False
    for entry in config.ALLOWED_LINKS:
        name, _, rest = entry.partition("/")
        shape, _, query = rest.partition("?")
        if name != host or not _fits([s for s in shape.split("/") if s], path):
            continue
        wanted = query.partition("=")[0]
        if (re.fullmatch(re.escape(wanted) + r"=[A-Za-z0-9_-]+", parts.query) if query else not parts.query):
            return True
    return False


def _fits(shape, path):
    """A path against an entry's segments: `*` matches one segment, a last `**` any number."""
    if shape and shape[-1] == "**":
        return len(path) >= len(shape) - 1 and _fits(shape[:-1], path[:len(shape) - 1])
    return len(shape) == len(path) and all(s == p or (s == "*" and p) for s, p in zip(shape, path))


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False
