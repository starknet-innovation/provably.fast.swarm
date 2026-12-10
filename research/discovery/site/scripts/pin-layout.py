#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--layout", type=Path, required=True)
    parser.add_argument("--validator", type=Path, required=True)
    args = parser.parse_args()
    digest = hashlib.sha256(args.layout.read_bytes()).hexdigest()
    source = args.validator.read_text(encoding="utf-8")
    updated, count = re.subn(
        r'expectedLayoutDigest = "[0-9a-f]{64}"',
        f'expectedLayoutDigest = "{digest}"',
        source,
    )
    if count != 1:
        raise SystemExit("layout validator must contain one expectedLayoutDigest")
    args.validator.write_text(updated, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
