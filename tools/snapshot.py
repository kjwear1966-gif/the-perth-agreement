"""Build, scan, stamp or verify a weekly snapshot."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from collect import build_snapshot, awst_now
from scan import scan_tree
from stamp import stamp_root
import json


def main():
    ap = argparse.ArgumentParser(description="The Perth Agreement public-record snapshot")
    ap.add_argument("command", choices=["collect", "scan", "stamp", "all"])
    ap.add_argument("--out", help="snapshot folder, default archive/YYYY-MM-DD")
    ap.add_argument("--archive", default=str(Path(__file__).resolve().parents[1] / "archive"))
    ap.add_argument("--label", default="weekly")
    ap.add_argument("--date")
    ap.add_argument("--offline", action="store_true", help="use local main-site files where possible")
    args = ap.parse_args()
    as_of = args.date or awst_now().strftime("%Y-%m-%d")
    out = Path(args.out) if args.out else Path(args.archive) / as_of

    if args.command in {"collect", "all"}:
        manifest = build_snapshot(out, use_live=not args.offline, as_of=as_of, label=args.label)
        print("collected", manifest["item_count"], "items, root", manifest["root"])
    if args.command in {"scan", "all"}:
        report = scan_tree(out)
        (out / "scan-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print("scan", "PASS" if report["ok"] else "FAIL", "files", report["files_scanned"], "hits", len(report["hits"]))
        if not report["ok"]:
            print(json.dumps(report["hits"], indent=2))
            sys.exit(1)
    if args.command in {"stamp", "all"}:
        result = stamp_root(out)
        print("stamp", result["status"], result["proof"])


if __name__ == "__main__":
    main()
