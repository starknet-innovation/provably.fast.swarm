#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--projection", required=True, type=Path)
    parser.add_argument("--validator", required=True, type=Path)
    args = parser.parse_args()
    digest = hashlib.sha256(args.projection.read_bytes()).hexdigest()
    source = args.validator.read_text(encoding="utf-8")
    updated, count = re.subn(
        r'const expectedContributorDigest = "(?:REPLACE_WITH_CONTRIBUTOR_PROJECTION_SHA256|[0-9a-f]{64})";',
        f'const expectedContributorDigest = "{digest}";',
        source,
    )
    if count != 1:
        raise SystemExit("contributor digest placeholder is missing or duplicated")
    args.validator.write_text(updated, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
