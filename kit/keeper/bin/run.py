"""Launcher for `python -I`: isolated mode adds no directory to sys.path, so this does, explicitly."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from responder.cli import main  # noqa: E402

main()
