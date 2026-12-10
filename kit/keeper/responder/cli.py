"""starks-responder: tick | digest | summaries | report | status"""
import argparse
import json
import logging
import sys

from . import config
from .duties import Duties


def main(argv=None):
    parser = argparse.ArgumentParser(prog="starks-responder")
    parser.add_argument("duty", choices=["tick", "release", "digest", "summaries", "seed", "reseed", "tasks", "redraft", "announce", "reproduce", "lean", "leanscan", "praise", "report", "status", "nightly"])
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--force", action="store_true", help="seed: post the questions again")
    parser.add_argument("--thread", help="announce: TITLE=FILE, a thread posted from a file")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s", stream=sys.stderr)
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    logging.getLogger("anthropic").setLevel(logging.WARNING)
    d = Duties()
    if args.duty == "tick":
        d.tick()
        d.release()
        d.lean()
    elif args.duty == "lean":
        print(d.lean())
    elif args.duty == "release":
        print(d.release())
    elif args.duty == "digest":
        d.digest()
    elif args.duty == "summaries":
        d.summaries()
    elif args.duty == "seed":
        d.seed(force=args.force)
    elif args.duty == "reseed":
        d.seed(force=True)
    elif args.duty == "tasks":
        d.tasks()
    elif args.duty == "reproduce":
        print(d.reproduce())
    elif args.duty == "leanscan":
        d.leanscan()
    elif args.duty == "announce":
        d.announce(args.thread)
    elif args.duty == "redraft":
        d.redraft()
        d.release()
    elif args.duty == "nightly":
        for duty in (d.digest, d.summaries, d.tasks, d.reproduce):
            try:
                duty()
            except Exception as x:  # one duty failing never silences the others
                logging.getLogger("responder").error("%s failed: %s", duty.__name__, x)
        print(d.report())
    elif args.duty == "praise":
        print(d.praise())
    elif args.duty == "report":
        print(d.report())
    elif args.duty == "status":
        print(json.dumps({"state_dir": str(config.STATE_DIR), **d.status()}, indent=1, default=str))


if __name__ == "__main__":
    main()
