import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from merkle import build, verify_item, item_sha256, root_file_bytes, sha256_hex


def _items(n, prefix="item-"):
    out = []
    for i in range(n):
        ident = f"{prefix}{i:02d}"
        body = f"canonical body for {ident}\n".encode()
        out.append((ident, item_sha256(body), body))
    return out


def test_even_and_odd_counts_verify():
    for n in (1, 2, 3, 4, 5, 7, 8, 11):
        rows = _items(n)
        tree = build((i, h) for i, h, _ in rows)
        assert tree["count"] == n
        assert len(tree["root"]) == 64
        for ident, h, _ in rows:
            assert verify_item(h, tree["paths"][ident], tree["root"]), (n, ident)


def test_order_is_by_id_not_insertion():
    a = ("zeta", item_sha256(b"z\n"))
    b = ("alpha", item_sha256(b"a\n"))
    t1 = build([a, b])
    t2 = build([b, a])
    assert t1["root"] == t2["root"]
    assert t1["ids"] == ["alpha", "zeta"]


def test_tamper_fails():
    rows = _items(5)
    tree = build((i, h) for i, h, _ in rows)
    ident, h, body = rows[2]
    bad = item_sha256(body + b"x")
    assert not verify_item(bad, tree["paths"][ident], tree["root"])


def test_remove_one_item_others_still_verify():
    """If one item is later taken down, the published path still proves the others."""
    rows = _items(5)
    tree = build((i, h) for i, h, _ in rows)
    removed = rows[1][0]
    for ident, h, _ in rows:
        if ident == removed:
            continue
        assert verify_item(h, tree["paths"][ident], tree["root"])


def test_root_file_is_hex_plus_newline():
    rows = _items(3)
    tree = build((i, h) for i, h, _ in rows)
    raw = root_file_bytes(tree["root"])
    assert raw.endswith(b"\n") and raw.count(b"\n") == 1
    assert raw[:-1].decode() == tree["root"]
    assert len(raw) == 65


def test_unique_ids_required():
    h = item_sha256(b"x\n")
    try:
        build([("same", h), ("same", h)])
    except ValueError:
        return
    raise AssertionError("expected ValueError")
