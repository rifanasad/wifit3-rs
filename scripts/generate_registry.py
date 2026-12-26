#!/usr/bin/env python3
"""Generate or verify the static Rust driver registry from the pinned baseline.

Usage:
    python3 scripts/generate_registry.py --baseline /path/to/pinned-wifit3 [--check]
"""
from __future__ import annotations

import argparse
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from portgen import registry  # noqa: E402
from generate_audit import write_or_check  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default=os.environ.get("WIFIT3_BASELINE", ""))
    parser.add_argument("--out", default=str(ROOT))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not args.baseline:
        parser.error("--baseline or WIFIT3_BASELINE is required")
    baseline = pathlib.Path(args.baseline).resolve()
    if not baseline.is_dir():
        parser.error(f"baseline directory not found: {baseline}")
    outputs = {
        "crates/wifit3-drivers/src/generated.rs": registry.build_registry_rust(baseline),
    }
    return write_or_check(outputs, pathlib.Path(args.out).resolve(), args.check)


if __name__ == "__main__":
    raise SystemExit(main())
