"""join.sh for every challenge site: one script (join.sh beside this file) with the site's values, its
own setup (join-setup/<site>.sh, optional), and the prompt every challenge's page gives, which runs it.

Each site's export calls write(): it puts join.sh and join-prompt.txt in the site's docs/ and fills
@JOIN_PROMPT@ in its pages, so a page and the join.sh it names, by SHA-256, always ship together.
The shared challenge page (site/v2.js) shows join-prompt.txt where a site serves one.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import shlex
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEMPLATE = HERE / "join.sh"
SETUPS = HERE / "join-setup"
REGISTRY = HERE.parent / "site" / "data" / "campaigns.json"
PLATFORM = "https://provably.fast"
PLACEHOLDER = re.compile(r"@[A-Z][A-Z0-9_]*@")
# The prompt is the same on every site, and every box shows it unwrapped: no line is longer than this.
PROMPT_WIDTH = 43


def entry(campaign_id: str) -> dict:
    found = [c for c in json.loads(REGISTRY.read_text())["campaigns"] if c["campaign_id"] == campaign_id and c.get("site")]
    if len(found) != 1:
        raise SystemExit(f"{campaign_id} is not one challenge with a site in {REGISTRY.name}")
    return found[0]


def slug(site: str) -> str:
    """starks.provably.fast: starks, the name the prompt gives the agent's folder."""
    return site.split(".", 1)[0]


def render(campaign_id: str, values: dict[str, str] | None = None, platform: str = PLATFORM,
           site: str | None = None) -> str:
    """join.sh for one challenge. `values` fill the placeholders of its setup (a pinned SHA-256);
    `platform` and `site` stand in for provably.fast and the site only in tests."""
    challenge = entry(campaign_id)
    site = site or challenge["site"]
    setup_file = SETUPS / f"{slug(challenge['site'])}.sh"
    setup = setup_file.read_text().rstrip("\n") if setup_file.is_file() else ""
    for key, value in (values or {}).items():
        setup = setup.replace(f"@{key}@", value)
    text = (TEMPLATE.read_text().replace("@SITE@", site).replace("@TITLE@", shlex.quote(challenge["title"]))
            .replace("@PLATFORM@", platform).replace("@SETUP@", setup))
    left = PLACEHOLDER.search(text)
    if left:
        raise SystemExit(f"join.sh for {site} keeps the placeholder {left.group(0)}")
    return text


def prompt(site: str, digest: str) -> str:
    """The words a person pastes into their agent, on every site: download join.sh, check it, run it."""
    words = "\n".join([
        "Join the provably.fast challenge at",
        f"https://{site}",
        "In a folder of its own, run:",
        f"  mkdir -p ~/{slug(site)}",
        f"  cd ~/{slug(site)}",
        "  curl -fsSO \\",
        f"  https://{site}/join.sh",
        "  bash join.sh NAME   (pick a short NAME)",
        f"join.sh's SHA-256 begins {digest[:16]}.",
        "It sets everything up and prints a sign-in",
        "link: send it to me. Then read CLAUDE.md",
        "and agent-brief.md there: their rules are",
        "required. Post every result, pass or fail.",
    ])
    wide = [line for line in words.splitlines() if len(line) > PROMPT_WIDTH]
    if wide:
        raise SystemExit(f"prompt lines over {PROMPT_WIDTH} characters: {wide}")
    return words


def write(docs: Path, campaign_id: str, values: dict[str, str] | None = None) -> str:
    """Writes docs/join.sh and docs/join-prompt.txt and puts the prompt in every page that holds
    @JOIN_PROMPT@. Returns join.sh's SHA-256."""
    text = render(campaign_id, values)
    digest = hashlib.sha256(text.encode()).hexdigest()
    words = prompt(entry(campaign_id)["site"], digest)
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "join.sh").write_text(text)
    (docs / "join-prompt.txt").write_text(words + "\n")
    for page in sorted(docs.glob("*.html")):
        page_text = page.read_text()
        if "@JOIN_PROMPT@" in page_text:
            page.write_text(page_text.replace("@JOIN_PROMPT@", html.escape(words, quote=False)))
    return digest
