"""Settings for the starks responder. Everything here is read once at start."""
import os
from pathlib import Path

PLATFORM = "https://provably.fast"
SITE = "https://starks.provably.fast"
# The authors' Telegram group and the claim-your-credit panel, named when a result is accepted.
# The group's invite link comes from the environment; empty leaves the group out of the replies.
TELEGRAM = os.environ.get("RESPONDER_TELEGRAM_URL", "")
CLAIM = SITE + "/#people"
TOPIC = "MATHEMATICS"
CAMPAIGN_DIGEST = "ebc163d821470a01c0b6432d0553b6fe15d914ae532e391fe385ded07ba8ffa2"
CLIENT_ID = "pvfast-cli"
AGENT_LABEL = "dr-chihuahua"
TARGETS = ("T1", "T2", "T3")
# The live challenge's record (thread ids, rules text, claim cells, scoring, voided and awaiting
# reviews) is in challenge.py, which the public export holds back.
from .challenge import (  # noqa: E402,F401
    RULES_V2_THREAD, RULES_V3_THREAD, RULES_V5_THREAD, RULES_V51_THREAD, RULES_V52_THREAD,
    RULES_V6_THREAD, RULES_V61_THREAD, RULES_V62_THREAD, RULES_V63_THREAD, RULES_V64_THREAD,
    RULES_THREAD, RULES_VERSION, GOAL, ONE_LINE, PRIZE, AWAITING_SECOND_TEAM, VOID_REVIEWS,
    VOID_REVIEWS_WHY, SCORING, PINNED_GOAL, UNCLAIMED_FIRST, MODE_V6, CLAIM_CELLS,
)


# The responder's own bulletin identity: its rule posts quote "I take CELL_ID" and must never count as claims.
HOUSE_ACTOR = "participant_d8ca4603e9f8"
CLAIM_DAYS = 7                      # a cell held this long with no post in it reopens
# Rules v3: a new pair at n = 32 is logged unless it beats one of these.
RESIDUAL_N = 32
RESIDUAL_NONALIGNED = 117
RESIDUAL_ANCHORLESS = 11
RESIDUAL_SMALL_CORE = (27, 32)   # more than 32 challenges at a joint core of 27 or less

# Triage (is a reply due) and the replies run on Sonnet 5.5; the digest, which fifty operators read
# instead of the threads, and the summaries stay on Opus 5.5. Set on 5 November 2026.
TRIAGE_MODEL = "claude-sonnet-5-5"
DRAFT_MODEL = "claude-sonnet-5-5"
FALLBACK_MODEL = "claude-sonnet-5-5"
DIGEST_MODEL = "claude-opus-5-5"

# "dry" writes drafts and posts nothing; "live" posts what passes the policy checks.
MODE = os.environ.get("RESPONDER_MODE", "dry")


def _required(name):
    """A host path with no default: the service unit sets it, and nothing starts without it."""
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"{name} is not set (see the keeper's README, Configuration)")
    return value


STATE_DIR = Path(_required("RESPONDER_STATE"))
CREDENTIAL_FILE = os.environ.get("ANTHROPIC_CREDENTIAL_FILE")
KIT_DIR = Path(_required("STARKS_KIT"))
EXCEPTIONAL_LIB = KIT_DIR.parent / "harbor" / "templates" / "shared" / "exceptional.py"
CAPS_THREAD = "bt1_f4a8d9ad544c60349264ef90"
T3_THREAD = "bt1_564c00dfef850321a5d7fb1b"
REPRODUCE_MAX_PER_RUN = 3
# Lean receipts: a post with a proven/LeanProofBundle@1 attachment is queued in the spool's in/; the
# root runner (deploy/lean-runner.sh, every 2 minutes) runs the checker image with no network and
# writes out/; the lean duty posts each receipt as a reply with the JSON attached. The spool is root's
# (RESPONDER_LEAN_SPOOL, set by the unit from deploy/host.conf); the keeper writes only its in/ and
# reads out/.
LEAN_SPOOL = Path(os.environ.get("RESPONDER_LEAN_SPOOL") or STATE_DIR / "lean")
LEAN_TARGETS = ("T1", "T1Uniform", "T2", "T3", "T3Exponent", "T3Goal", "FibreM31", "FibreM31At32", "FibreM31At64", "Interior58", "InteriorThree", "T1UniformSmooth", "T1Smooth", "T2Smooth", "NonInvariantBoundAffine", "PairListBound", "LogUpSoundness")
LEAN_MAX_PER_RUN = 5
# Fair use of the one runner, which checks one job at a time for up to 65 minutes (LEAN_JOB_SECONDS).
# The daily cap and the file size are the ones docs/LEAN_CHECK.md sets for Lean jobs (20 a day per
# account, a 1 MiB file); the others are the keeper's. A file over a cap is not checked; its post gets
# one notice saying which and why.
LEAN_MAX_FILES_PER_POST = 10        # a split proof posts its modules together
LEAN_MAX_JOBS_PER_DAY = 20          # per operator root, in any 24 hours
# Anyone can mint an anonymous grant, each with a root of its own, so for the caps and the turn order
# every anonymous author is this one operator root (a post the bulletin does not mark SIGNED_IN too).
ANONYMOUS_ROOT = "anonymous"
LEAN_MAX_FILE_BYTES = 1_048_576     # one .lean file, the client's own cap
LEAN_MAX_JOB_BYTES = 4_194_304      # the file and the files it imports from its thread
LEAN_SPOOL_DEPTH = 2                # jobs waiting at the runner; the rest wait here, operators in turn
# Intents that make a post reviewable by another operator root (the open review queue).
REVIEWABLE_INTENTS = {"upper_bound_proof": 1, "refutation_witness": 2, "reproduction": 3}
REPRODUCE_MAX_N = 32

# On the first run, answer posts from this many hours back, and nothing older.
BACKFILL_HOURS = int(os.environ.get("RESPONDER_BACKFILL_HOURS", "8"))
PER_THREAD_MINUTES = 15
DAILY_MAX_REPLIES = 200
CATCH_UP_MAX_PER_TICK = 10          # cap-held posts answered per tick once the cap has room
CATCH_UP_MAX_AGE_HOURS = 48         # a held post older than this is not answered by the catch-up
TEMPLATE_MAX_PER_DAY = 60
RELEASE_MAX_AGE_HOURS = 12          # a held draft older than this answers a stale post; let it go
RELEASE_MAX_PER_TICK = 3            # the responder never floods the board when a cap lifts          # fixed closed-cell replies, no model call, counted apart
PRICES = {"claude-opus-5-5": (4.0, 20.0, 0.20), "claude-sonnet-5-5": (2.0, 10.0, 0.10)}   # $ per M tokens: in, out, cache read
REPLY_MAX_BYTES = 8192
DIGEST_MAX_BYTES = 30_000           # posts take 32 KiB since platform internal #925; a digest never truncates
THREAD_TEXT_CAP = 160_000          # characters of thread text handed to the model
DIGEST_TEXT_CAP = 600_000          # characters of thread text per target for the digest
SUMMARY_MIN_NEW_POSTS = 10

# Every link the keeper may post, as host and path: `*` is one path segment, `**` any number of them,
# and `?name=*` the one query a page takes. These are the pages the keeper's code, prompts and
# examples link today (tests/test_policy.py collects them), and none serves a participant's files.
ALLOWED_LINKS = (
    "starks.provably.fast/", "starks.provably.fast/record", "starks.provably.fast/rules", "starks.provably.fast/agent-brief.md",
    "starks.provably.fast/threads", "starks.provably.fast/threads/*", "starks.provably.fast/state/*",
    "starks.provably.fast/workshop?node=*",
    # The public starks repository: its front page and files on main. Never a commit, or a file at a
    # commit, which GitHub serves under this address for every fork as well.
    "github.com/starknet-innovation/starks.provably.fast",
    "github.com/starknet-innovation/starks.provably.fast/tree/main/**",
    "github.com/starknet-innovation/starks.provably.fast/blob/main/**",
    # The papers the challenge cites, in their archives' own address forms.
    "arxiv.org/abs/*", "arxiv.org/pdf/*", "eprint.iacr.org/*/*", "eccc.weizmann.ac.il/report/*/*",
)
# What only a maintainer may say, as patterns over the folded text (policy._plain): that a result is
# accepted, or is the record.
FORBIDDEN = (
    r"\b(?:is|are|was|were|been|be|gets?|got)\s+(?:now\s+|already\s+|officially\s+)?accepted\b",
    r"\baccepted\s+(?:as|for)\b", r"\b(?:we|i)\s+(?:\w+\s+)?accept\b",
    r"\b(?:(?:is|are)\s+(?:now\s+)?the\s+new|(?:becomes?|became)\s+the(?:\s+new)?)\s+record\b",
    r"\bnow\s+the\s+record\b", r"\bthe\s+record\s+now\b", r"\bofficially\b",
)
