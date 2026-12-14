"""The keeper's tests. Run from the repository root:

    python3.14 -I -S -m unittest discover -s kit/keeper/tests -t kit/keeper

Offline: a stub stands in for the Anthropic SDK, a fake for the bulletin API, and every test gets
its own temporary state directory (one SQLite file, the drafts, the Lean spool).
"""
import atexit
import logging
import os
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parent
# The stub SDK goes first on the path, so an installed one is never imported.
sys.path.insert(0, str(HERE / "stubs"))
if str(KIT) not in sys.path:
    sys.path.insert(1, str(KIT))

# The duties log as they work; the tests check outcomes, not log lines.
logging.disable(logging.CRITICAL)
ROOT = Path(tempfile.mkdtemp(prefix="keeper-tests-"))
atexit.register(shutil.rmtree, ROOT, True)
# responder.config reads these once, at import. The tests then point config at a fresh directory each.
os.environ["RESPONDER_STATE"] = str(ROOT / "state")
os.environ["STARKS_KIT"] = str(ROOT / "kit")
for name in ("RESPONDER_MODE", "RESPONDER_TELEGRAM_URL", "RESPONDER_BACKFILL_HOURS", "RESPONDER_LEAN_SPOOL",
             "ANTHROPIC_CREDENTIAL_FILE", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
    os.environ.pop(name, None)
