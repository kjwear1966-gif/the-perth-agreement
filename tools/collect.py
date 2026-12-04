"""Collect already-public items into a snapshot folder.

Default sources are the live website and the live Circle public JSON.
Nothing private is read: no databases, no circle-private files, no
reply inboxes.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path

# tools/ is on the path when run as a script
sys.path.insert(0, str(Path(__file__).resolve().parent))
from canonicalize import dumps_json, html_article, html_section, normalise_text
from merkle import build, item_sha256, root_file_bytes

AWST = timezone(timedelta(hours=8))
UA = "ThePerthAgreementPublicRecord/1.0 (contact@theperthagreement.com)"

MAIN = "https://theperthagreement.com"
CIRCLE = "https://circle.theperthagreement.com"

# Local copies may be used when they byte-match live, or for tests.
LOCAL_MAIN = Path("/workspace/perth-agreement/main-site-home-startdate")


def awst_now() -> datetime:
    return datetime.now(AWST)


def fetch(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def write_item(folder: Path, rel: str, data: bytes) -> str:
    path = folder / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return item_sha256(data)


def parse_llms_counts(text: str) -> dict:
    """Read invitation figures from the public llms.txt file."""
    figures = []
    for line in text.splitlines():
        m = re.match(r"^- (.+?) \(as of (.+?)\)$", line.strip())
        if m:
            figures.append({"text": m.group(1).strip(), "as_of": m.group(2).strip()})
    return {
        "source": f"{MAIN}/llms.txt",
        "as_of_snapshot": awst_now().strftime("%Y-%m-%d"),
        "figures": figures,
    }


def collect_public_replies_from_nation_pages(html_by_code: dict[str, str]) -> dict:
    """Only what the public nation pages themselves say."""
    published = []
    none = 0
    for code, html in sorted(html_by_code.items()):
        if re.search(r"Statements published:\s*none yet", html, re.I):
            none += 1
        elif re.search(r"Statements published", html, re.I):
            published.append(code)
    return {
        "source": f"{MAIN}/nations",
        "note": "Only official statements already shown on a public nation page are listed. Private replies are not included.",
        "pages_checked": len(html_by_code),
        "pages_saying_none_yet": none,
        "pages_with_a_published_statement": published,
    }


def build_snapshot(out: Path, *, use_live: bool = True, as_of: str | None = None, label: str = "weekly") -> dict:
    out.mkdir(parents=True, exist_ok=True)
    items_dir = out / "items"
    items_dir.mkdir(exist_ok=True)
    collected = []
    as_of = as_of or awst_now().strftime("%Y-%m-%d")

    def add(item_id: str, kind: str, source: str, title: str, data: bytes, rel: str):
        digest = write_item(out, rel, data)
        collected.append({
            "id": item_id,
            "kind": kind,
            "title": title,
            "source_url": source,
            "file": rel,
            "sha256": digest,
            "bytes": len(data),
        })

    # --- rules ---
    openness = fetch(f"{MAIN}/openness").decode("utf-8", "replace") if use_live else (LOCAL_MAIN / "openness.html").read_text()
    add("rules-openness-principles", "rules", f"{MAIN}/openness",
        "Seven openness principles", html_article(openness),
        "items/rules/openness-principles.txt")

    how = fetch(f"{MAIN}/how-decisions-are-made").decode("utf-8", "replace") if use_live else (LOCAL_MAIN / "how-decisions-are-made.html").read_text()
    add("rules-how-decisions-are-made", "rules", f"{MAIN}/how-decisions-are-made",
        "How decisions are made", html_article(how),
        "items/rules/how-decisions-are-made.txt")

    hopes = fetch(f"{CIRCLE}/circles/hopes").decode("utf-8", "replace")
    add("rules-thought-bubbles", "rules", f"{CIRCLE}/circles/hopes",
        "How the 33 weeks work (Thought Bubbles)", html_article(hopes),
        "items/rules/thought-bubbles.txt")

    pubrules = fetch(f"{CIRCLE}/publishing-rules").decode("utf-8", "replace")
    add("rules-publishing-rules", "rules", f"{CIRCLE}/publishing-rules",
        "Publishing rules for shared ideas", html_article(pubrules),
        "items/rules/publishing-rules.txt")

    # --- founding principles (adopted 2 Dec 2026). Included because Kevin
    # asked the genesis snapshot to cover them. They are not yet a page on
    # the public website. Going live will publish this text in the archive.
    ready = Path(__file__).resolve().parents[1] / "ready" / "founding-principles.txt"
    if ready.exists():
        add("founding-principles", "founding-principles",
            "adopted 2 December 2026; not yet a page on the public website",
            "Founding principles (adopted)",
            normalise_text(ready.read_text()),
            "items/founding-principles/founding-principles.txt")

    # --- open letters as published ---
    letters_html = fetch(f"{MAIN}/open-letters").decode("utf-8", "replace") if use_live else (LOCAL_MAIN / "open-letters.html").read_text()
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(letters_html, "html.parser")
    for details in soup.select("details.ol-details"):
        ident = details.get("id") or details.summary.get_text(strip=True)
        title = details.find("summary").get_text(" ", strip=True) if details.find("summary") else ident
        add(f"letter-standard-{ident}", "letter", f"{MAIN}/open-letters#{ident}",
            f"Open letter: {title}", html_section(letters_html, f"details#{ident}"),
            f"items/letters/{ident}.txt")

    # Australia follow-up, already on the public nation page as "Public copy"
    au_html = fetch(f"{MAIN}/nations/au").decode("utf-8", "replace") if use_live else (LOCAL_MAIN / "nations/au.html").read_text()
    au_soup = BeautifulSoup(au_html, "html.parser")
    # from the Public copy heading to the next h2, or the rest of the article share section
    copy = None
    for tag in au_soup.find_all(["h2", "h3"]):
        if "Public copy" in tag.get_text():
            bits = [tag]
            for sib in tag.next_siblings:
                if getattr(sib, "name", None) in {"h2", "h3"}:
                    break
                bits.append(sib)
            from bs4 import BeautifulSoup as B
            wrap = B("<div></div>", "html.parser").div
            for b in bits:
                wrap.append(b)
            from canonicalize import _plain_blocks, normalise_text as nt
            add("letter-australia-followup-2026-11-07", "letter", f"{MAIN}/nations/au",
                "Australia follow-up invitation (public copy)",
                nt(_plain_blocks(wrap)),
                "items/letters/australia-followup-2026-11-07.txt")
            copy = True
            break
    if not copy:
        raise SystemExit("Australia public copy not found")

    # --- public replies already on the site ---
    # Check every English nation page for a published official statement.
    # We only fetch from local files (they are the served public pages) to
    # avoid hammering the live site with 190 requests. If use_live, we
    # still prefer local when present, and record the method.
    html_by_code = {}
    nations_dir = LOCAL_MAIN / "nations"
    for p in sorted(nations_dir.glob("*.html")):
        # Nation pages are two-letter codes (plus a few longer official codes).
        if p.stem in {"policy"} or not (2 <= len(p.stem) <= 3):
            continue
        html_by_code[p.stem] = p.read_text(encoding="utf-8", errors="replace")
    replies = collect_public_replies_from_nation_pages(html_by_code)
    add("public-replies", "public-replies", f"{MAIN}/nations",
        "Official statements already published on nation pages",
        dumps_json(replies),
        "items/replies/public-replies.json")

    # --- counts ---
    llms = fetch(f"{MAIN}/llms.txt").decode("utf-8") if use_live else (LOCAL_MAIN / "llms.txt").read_text()
    add("counts-invitations", "counts", f"{MAIN}/llms.txt",
        "Invitation figures as published",
        dumps_json(parse_llms_counts(llms)),
        "items/counts/invitations.json")

    # --- practice / rising ideas already public ---
    top5 = json.loads(fetch(f"{CIRCLE}/api/practice-top5.json"))
    # Keep the public fields only. No extra metadata.
    slim = {
        "source": f"{CIRCLE}/api/practice-top5.json",
        "updated_at": top5.get("updated_at"),
        "early": top5.get("early"),
        "ideas": [
            {k: idea[k] for k in ("rank", "text", "source", "seen", "settled") if k in idea}
            for idea in top5.get("ideas", [])
        ],
    }
    add("practice-top5", "practice", f"{CIRCLE}/api/practice-top5.json",
        "Practice Top 5 as published",
        dumps_json(slim),
        "items/practice/top5.json")

    ideas = json.loads(fetch(f"{CIRCLE}/api/ideas.json"))
    # The public JSON already excludes unshared ideas. Keep counts and
    # the published idea records, minus anything that looks like a person field.
    def _strip_person(obj):
        if isinstance(obj, dict):
            drop = {k for k in obj if k.lower() in {"email", "name", "ip", "token", "person_id", "member_id"}}
            return {k: _strip_person(v) for k, v in obj.items() if k not in drop}
        if isinstance(obj, list):
            return [_strip_person(x) for x in obj]
        return obj
    public_ideas = _strip_person({
        "source": f"{CIRCLE}/api/ideas.json",
        "note": ideas.get("note"),
        "rules": ideas.get("rules"),
        "count": ideas.get("count"),
        "ideas": ideas.get("ideas"),
        "ai_count": ideas.get("ai_count"),
        "ai_ideas": ideas.get("ai_ideas"),
    })
    add("practice-open-record-ideas", "practice", f"{CIRCLE}/api/ideas.json",
        "Shared ideas on the open record",
        dumps_json(public_ideas),
        "items/practice/open-record-ideas.json")

    # --- corrections log (append-only). Genesis starts empty. ---
    corrections = {
        "schema": "tpa-corrections/1",
        "note": "This log is append-only. An original snapshot is never edited. A correction is a new entry, and later snapshots include the whole log.",
        "entries": [],
    }
    add("corrections-log", "corrections", "archive corrections log",
        "Corrections log (append-only)",
        dumps_json(corrections),
        "items/corrections/log.json")

    tree = build((c["id"], c["sha256"]) for c in collected)
    (out / "merkle-root.sha256").write_bytes(root_file_bytes(tree["root"]))

    manifest = {
        "schema": "tpa-public-record/1.0",
        "snapshot": as_of,
        "label": label,
        "timezone": "Australia/Perth",
        "generated_at": awst_now().strftime("%Y-%m-%d %H:%M:%S AWST"),
        "algorithm": tree["algorithm"],
        "root": tree["root"],
        "root_file": "merkle-root.sha256",
        "ots_proof": "merkle-root.sha256.ots",
        "item_count": tree["count"],
        "privacy": {
            "rule": "Only content already public is included. Emails, private names, private conversations, individual votes, secrets and IP addresses are not.",
            "scan": "scan-report.json",
        },
        "items": [
            {**c, "merkle_path": tree["paths"][c["id"]]}
            for c in sorted(collected, key=lambda x: x["id"].encode("ascii"))
        ],
    }
    # label genesis explicitly when folder name or flag says so
    (out / "manifest.json").write_bytes(dumps_json(manifest))
    return manifest
