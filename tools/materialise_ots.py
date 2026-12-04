#!/usr/bin/env python3
"""Turn a temporary base64 sidecar into the binary OpenTimestamps proof.

Used only when the proof cannot be pushed as a binary through the text file
API. Safe to run later: if the sidecar is gone, this is a no-op.
"""
from __future__ import annotations

import base64
import hashlib
import sys
from pathlib import Path


def materialise(week: Path) -> int:
    b64 = week / "merkle-root.sha256.ots.b64"
    ots = week / "merkle-root.sha256.ots"
    expect_path = week / "merkle-root.sha256.ots.sha256"
    if not b64.exists():
        print(f"no sidecar at {b64}; nothing to do")
        return 0
    data = base64.b64decode(b64.read_text().strip())
    got = hashlib.sha256(data).hexdigest()
    if expect_path.exists():
        expected = expect_path.read_text().strip().split()[0]
        if got != expected:
            print(f"sha256 mismatch: got {got} expected {expected}", file=sys.stderr)
            return 1
    if ots.exists() and ots.read_bytes() != data:
        print(f"{ots} already exists and does not match the sidecar", file=sys.stderr)
        return 1
    ots.write_bytes(data)
    b64.unlink()
    if expect_path.exists():
        expect_path.unlink()
    print(f"wrote {ots} ({len(data)} bytes, sha256 {got})")
    return 0


def weeks_from(path: Path) -> list[Path]:
    if path.is_file() and path.name.endswith(".ots.b64"):
        return [path.parent]
    found = []
    if (path / "merkle-root.sha256.ots.b64").exists():
        found.append(path)
    found.extend(sorted({side.parent for side in path.glob("*/merkle-root.sha256.ots.b64")}))
    return found


def main() -> int:
    roots = sys.argv[1:] or ["archive"]
    rc = 0
    any_week = False
    for root in roots:
        weeks = weeks_from(Path(root))
        if not weeks:
            print(f"no sidecars under {root}")
            continue
        for week in weeks:
            any_week = True
            rc = max(rc, materialise(week))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
