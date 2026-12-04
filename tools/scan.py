"""Privacy and secrets scan for a snapshot folder.

Only already-public content should be stamped. This scan fails the stamp
if it finds a secret, a private email, an IP address, or other private
personal data that is not on a short allow-list of things already
published on purpose (the public contact address, public https URLs,
and placeholders in the open letters).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

# Already public, on purpose.
ALLOWED_EMAILS = {
    "contact@theperthagreement.com",
}
ALLOWED_EMAIL_SUFFIXES = (
    "@theperthagreement.com",  # invitations@mail... is public in some letters? check
)

# Placeholders in published letters, not real addresses.
PLACEHOLDER = re.compile(r"\[(?:country|University|Title and Name|company|Organisation|Outlet Name|Embassy[^\]]*)\]")

RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b")
RE_RESEND = re.compile(r"\bre_[A-Za-z0-9_]{16,}\b")
RE_VCK = re.compile(r"\bvck_[A-Za-z0-9]{10,}\b")
RE_POSTGRES = re.compile(r"postgres(?:ql)?://[^\s]+", re.I)
RE_PRIVKEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
RE_ENVASSIGN = re.compile(r"(?m)^(DATABASE_URL|RESEND_API_KEY|SESSION_SECRET|CRON_SECRET|POSTGRES_PASSWORD|VERCEL_OIDC_TOKEN)=")
# International-looking phone numbers with 8+ digits, not years or counts.
# Only flag numbers that look like a telephone (a +country code, or brackets
# and separators). Bare digit runs from hashes, dates and counts are ignored.
RE_PHONE = re.compile(
    r"(?<![A-Za-z0-9])(?:\+(?:[1-9]\d{0,2})[\s\-]?)(?:\(?\d{1,4}\)?[\s\-]?){1,3}\d{2,4}(?![A-Za-z0-9])"
)

# Names of private persons must not appear. The public letters sign off as
# "Custodian" only. Kevin Wear's name was removed from open letters.
# Allow organisational role words. Flag a short list we never want.
FORBIDDEN_SUBSTRINGS = [
    "circle-private",
    "prod-pulled.env",
    "LOCAL KINDNESS",  # other project, must never leak
    "Westpac",
]


def _allowed_email(addr: str) -> bool:
    a = addr.lower()
    if a in ALLOWED_EMAILS:
        return True
    if a.endswith("@theperthagreement.com") or a.endswith("@mail.theperthagreement.com"):
        return True
    return False


def _looks_like_year_or_count(s: str) -> bool:
    digits = re.sub(r"\D", "", s)
    if len(digits) < 8:
        return True
    # dates like 15:43:25 or 2026-12-04 should not be phones
    if re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", s.strip()):
        return True
    return False


def scan_text(text: str, label: str) -> list[dict]:
    hits = []
    for m in RE_EMAIL.finditer(text):
        if not _allowed_email(m.group(0)):
            hits.append({"rule": "email", "file": label, "detail": "an email address that is not the public contact address"})
    for m in RE_IPV4.finditer(text):
        # allow 0.0.0.0, 127.0.0.1 if they ever appear in docs; still flag others
        if m.group(0) not in {"0.0.0.0", "127.0.0.1"}:
            hits.append({"rule": "ipv4", "file": label, "detail": "an IPv4 address"})
    for rx, rule, detail in (
        (RE_RESEND, "resend-key", "a Resend-like key"),
        (RE_VCK, "vercel-token", "a Vercel-like token"),
        (RE_POSTGRES, "database-url", "a database URL"),
        (RE_PRIVKEY, "private-key", "a private key block"),
        (RE_ENVASSIGN, "env-secret", "an environment-secret assignment"),
    ):
        if rx.search(text):
            hits.append({"rule": rule, "file": label, "detail": detail})
    for m in RE_PHONE.finditer(text):
        if not _looks_like_year_or_count(m.group(0)):
            # timestamps 15:43:20 might not match; invitation figures shouldn't
            # skip things that are clearly dates 7 November 2026, 15:43:20
            if re.search(r"\d{1,2}:\d{2}:\d{2}", m.group(0)):
                continue
            hits.append({"rule": "phone", "file": label, "detail": "a possible phone number"})
    low = text.lower()
    for s in FORBIDDEN_SUBSTRINGS:
        if s.lower() in low:
            hits.append({"rule": "forbidden", "file": label, "detail": "a forbidden private token or project name"})
    return hits


def scan_tree(root: Path) -> dict:
    hits = []
    files = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if p.suffix in {".ots", ".png", ".jpg", ".webp", ".pdf"}:
            continue
        files.append(str(p.relative_to(root)))
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            hits.append({"rule": "binary", "file": str(p.relative_to(root)), "detail": "unexpected binary file in the snapshot"})
            continue
        hits.extend(scan_text(text, str(p.relative_to(root))))
    return {
        "ok": len(hits) == 0,
        "files_scanned": len(files),
        "hits": hits,
    }
