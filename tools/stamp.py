"""Stamp a snapshot's Merkle root with OpenTimestamps. Hashes only."""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from merkle import root_file_bytes
from scan import scan_tree


def find_ots() -> str:
    found = shutil.which("ots")
    if found:
        return found
    local = Path("/workspace/repo-audit/ots-venv/bin/ots")
    if local.exists():
        return str(local)
    raise SystemExit("opentimestamps-client (ots) is not installed")


def stamp_root(snapshot: Path, *, skip_scan: bool = False) -> dict:
    manifest = snapshot / "manifest.json"
    root_file = snapshot / "merkle-root.sha256"
    if not manifest.exists() or not root_file.exists():
        raise SystemExit("snapshot is missing manifest.json or merkle-root.sha256")
    raw = root_file.read_bytes()
    # refuse to stamp if the root file is not the canonical 65-byte form
    if raw != root_file_bytes(raw.decode().strip()):
        raise SystemExit("merkle-root.sha256 is not in canonical form")

    if not skip_scan:
        report = scan_tree(snapshot)
        (snapshot / "scan-report.json").write_text(
            __import__("json").dumps(report, indent=2) + "\n"
        )
        if not report["ok"]:
            raise SystemExit(f"privacy/secrets scan failed: {report['hits']}")

    ots = find_ots()
    proof = snapshot / "merkle-root.sha256.ots"
    if proof.exists():
        return {"status": "already_stamped", "proof": str(proof)}
    # ots stamp writes a sibling .ots file
    proc = subprocess.run([ots, "stamp", str(root_file)], capture_output=True, text=True)
    log = (proc.stdout or "") + (proc.stderr or "")
    (snapshot / "ots-stamp.log").write_text(log)
    if proc.returncode != 0 or not proof.exists():
        raise SystemExit(f"ots stamp failed:\n{log}")
    return {"status": "pending", "proof": str(proof), "log": log}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("snapshot")
    ap.add_argument("--skip-scan", action="store_true")
    args = ap.parse_args()
    result = stamp_root(Path(args.snapshot), skip_scan=args.skip_scan)
    print(result["status"], result["proof"])


if __name__ == "__main__":
    main()
