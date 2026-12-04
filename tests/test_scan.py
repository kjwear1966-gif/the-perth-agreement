import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from scan import scan_text, scan_tree
import tempfile


def test_public_contact_is_allowed():
    hits = scan_text("Write to contact@theperthagreement.com\n", "x")
    assert hits == []


def test_private_email_is_flagged():
    hits = scan_text("secret: person@gmail.com\n", "x")
    assert any(h["rule"] == "email" for h in hits)


def test_resend_key_is_flagged():
    hits = scan_text("re_" + "abc123_def4567890123456" + "\n", "x")
    assert any(h["rule"] == "resend-key" for h in hits)


def test_hex_is_not_a_phone():
    hits = scan_text("6c507ec22a30c725d00835efedc1730a3702cd1f404f97490fbbd5c42568fe94\n", "x")
    assert hits == []


def test_tree_pass_and_fail(tmp_path):
    good = tmp_path / "good"
    good.mkdir()
    (good / "a.txt").write_text("contact@theperthagreement.com\n")
    assert scan_tree(good)["ok"] is True
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "a.txt").write_text("leak@example.com\n")
    assert scan_tree(bad)["ok"] is False
