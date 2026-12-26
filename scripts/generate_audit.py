#!/usr/bin/env python3
"""Generate or verify the Phase 0 audit registers and migration docs.

Usage:
    python3 scripts/generate_audit.py --baseline /path/to/pinned-wifit3 [--check]

The baseline must be an unpacked archive of commit
64be4a3eb8762434f60c7aa3d65e4a51cb464a80. When --check is given nothing is
written; the script fails when a committed file differs from the regenerated
bytes or when an expected output is missing.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from portgen import audit  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--baseline",
        default=os.environ.get("WIFIT3_BASELINE", ""),
        help="path to the pinned upstream tree (or set WIFIT3_BASELINE)",
    )
    parser.add_argument("--out", default=str(ROOT), help="repository root to write into")
    parser.add_argument("--check", action="store_true", help="verify instead of writing")
    args = parser.parse_args()

    if not args.baseline:
        parser.error("--baseline or WIFIT3_BASELINE is required")
    baseline = pathlib.Path(args.baseline).resolve()
    if not baseline.is_dir():
        parser.error(f"baseline directory not found: {baseline}")
    out_root = pathlib.Path(args.out).resolve()

    outputs = audit.generate_audit_outputs(baseline)
    return write_or_check(outputs, out_root, args.check)


def write_or_check(outputs: dict[str, bytes], out_root: pathlib.Path, check: bool) -> int:
    problems: list[str] = []
    for rel, data in sorted(outputs.items()):
        target = out_root / rel
        if check:
            if not target.is_file():
                problems.append(f"missing: {rel}")
                continue
            existing = target.read_bytes()
            if existing != data:
                problems.append(f"differs: {rel}")
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    if check:
        if problems:
            print("audit register check failed:", file=sys.stderr)
            for p in problems:
                print(f"  {p}", file=sys.stderr)
            return 1
        print(f"audit registers match ({len(outputs)} files)")
        return 0
    print(f"wrote {len(outputs)} audit/migration files under {out_root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
