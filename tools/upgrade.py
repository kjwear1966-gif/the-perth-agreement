"""Upgrade pending OpenTimestamps proofs once Bitcoin has confirmed them."""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stamp import find_ots


def upgrade_proof(proof: Path) -> str:
    ots = find_ots()
    proc = subprocess.run([ots, "upgrade", str(proof)], capture_output=True, text=True)
    log = (proc.stdout or "") + (proc.stderr or "")
    proof.with_suffix(".ots.upgrade.log").write_text(log) if False else None
    (proof.parent / "ots-upgrade.log").write_text(log)
    return log


def upgrade_archive(archive: Path) -> None:
    proofs = sorted(archive.glob("*/merkle-root.sha256.ots"))
    if not proofs:
        print("no proofs found")
        return
    for proof in proofs:
        print("==", proof)
        print(upgrade_proof(proof))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path", help="a snapshot folder, a .ots file, or the archive/ folder")
    args = ap.parse_args()
    p = Path(args.path)
    if p.is_dir() and (p / "merkle-root.sha256.ots").exists():
        print(upgrade_proof(p / "merkle-root.sha256.ots"))
    elif p.suffix == ".ots":
        print(upgrade_proof(p))
    elif p.is_dir():
        upgrade_archive(p)
    else:
        raise SystemExit("nothing to upgrade")


if __name__ == "__main__":
    main()
