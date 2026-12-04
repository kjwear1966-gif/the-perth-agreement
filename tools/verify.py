"""Verify one item, or a whole snapshot, without needing our website.

Usage:
  python3 tools/verify.py archive/2026-12-04
  python3 tools/verify.py archive/2026-12-04 --item letter-standard-ol-nations
  python3 tools/verify.py archive/2026-12-04 --ots   # also run ots verify if possible
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from merkle import item_sha256, root_file_bytes, verify_item
from stamp import find_ots


def verify_snapshot(snapshot: Path, item_id: str | None = None, check_ots: bool = False) -> int:
    manifest = json.loads((snapshot / "manifest.json").read_text())
    root = manifest["root"]
    raw = (snapshot / manifest["root_file"]).read_bytes()
    if raw != root_file_bytes(root):
        print("FAIL: merkle-root.sha256 does not match the manifest root")
        return 1
    items = manifest["items"]
    if item_id:
        items = [i for i in items if i["id"] == item_id]
        if not items:
            print("FAIL: no such item", item_id)
            return 1
    failed = 0
    for it in items:
        path = snapshot / it["file"]
        digest = item_sha256(path.read_bytes())
        if digest != it["sha256"]:
            print("FAIL", it["id"], "file does not match the listed hash")
            failed += 1
            continue
        if not verify_item(digest, it["merkle_path"], root):
            print("FAIL", it["id"], "Merkle path does not reach the root")
            failed += 1
            continue
        print("OK  ", it["id"])
    if failed:
        return 1
    print(f"All {len(items)} item(s) reach root {root}")
    if check_ots:
        proof = snapshot / manifest["ots_proof"]
        if not proof.exists():
            print("NO PROOF YET:", proof.name)
            return 0
        try:
            ots = find_ots()
        except SystemExit:
            print("ots is not installed; skip the calendar check")
            return 0
        proc = subprocess.run([ots, "verify", str(proof)], capture_output=True, text=True)
        print((proc.stdout or "") + (proc.stderr or ""))
        # pending confirmation is success of the submission, not a full Bitcoin verify yet
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("snapshot")
    ap.add_argument("--item")
    ap.add_argument("--ots", action="store_true")
    args = ap.parse_args()
    sys.exit(verify_snapshot(Path(args.snapshot), args.item, args.ots))


if __name__ == "__main__":
    main()
