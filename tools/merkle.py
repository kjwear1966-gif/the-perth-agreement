"""Merkle tree for The Perth Agreement public-record snapshots.

Leaves are the SHA-256 digests of each item's canonical bytes (the same
value `sha256sum` prints). The tree is binary, ordered by item id
(ASCII). If a level has an odd number of nodes, the last node is
duplicated (the same rule Bitcoin uses).

To stop a second-preimage trick, leaves and parent nodes are hashed with
different prefixes:

  leaf_node  = SHA-256( 0x00 || item_sha256_bytes )
  parent     = SHA-256( 0x01 || left_32 || right_32 )

The weekly root that is timestamped is the 64-character lowercase hex of
the Merkle root, plus a single newline (UTF-8). That small file is what
OpenTimestamps sees. Only that 32-byte fingerprint ever leaves our
machines.
"""
from __future__ import annotations

import hashlib
from typing import Iterable

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return sha256_bytes(data).hex()


def item_sha256(canonical: bytes) -> str:
    """Fingerprint of one public item. Same as `sha256sum`."""
    return sha256_hex(canonical)


def _leaf_node(item_sha256_hex: str) -> bytes:
    return sha256_bytes(LEAF_PREFIX + bytes.fromhex(item_sha256_hex))


def _parent(left: bytes, right: bytes) -> bytes:
    return sha256_bytes(NODE_PREFIX + left + right)


def build(items: Iterable[tuple[str, str]]) -> dict:
    """Build a Merkle tree from (item_id, item_sha256_hex) pairs."""
    pairs = sorted(items, key=lambda x: x[0].encode("ascii"))
    if not pairs:
        raise ValueError("a snapshot needs at least one item")
    if len({i for i, _ in pairs}) != len(pairs):
        raise ValueError("item ids must be unique")

    # Each level is a list of (node_bytes, item_indices_on_this_node).
    level: list[tuple[bytes, list[int]]] = [
        (_leaf_node(h), [i]) for i, (_, h) in enumerate(pairs)
    ]
    paths: list[list[dict]] = [[] for _ in pairs]

    while len(level) > 1:
        if len(level) % 2 == 1:
            # Duplicate the last node, but not its item list, so the last
            # item only records one path step (it sits on the left).
            node, _ids = level[-1]
            level.append((node, []))
        nxt: list[tuple[bytes, list[int]]] = []
        for i in range(0, len(level), 2):
            left_node, left_ids = level[i]
            right_node, right_ids = level[i + 1]
            parent = _parent(left_node, right_node)
            for idx in left_ids:
                paths[idx].append({"side": "L", "hash": right_node.hex()})
            for idx in right_ids:
                paths[idx].append({"side": "R", "hash": left_node.hex()})
            nxt.append((parent, left_ids + right_ids))
        level = nxt

    root = level[0][0].hex()
    return {
        "algorithm": {
            "name": "tpa-merkle/1",
            "leaf": "SHA-256(0x00 || item_sha256)",
            "parent": "SHA-256(0x01 || left || right)",
            "odd_level": "duplicate last node",
            "order": "item id, ASCII sort",
        },
        "root": root,
        "count": len(pairs),
        "ids": [i for i, _ in pairs],
        "paths": {pairs[i][0]: paths[i] for i in range(len(pairs))},
    }


def root_file_bytes(root_hex: str) -> bytes:
    """Canonical file that OpenTimestamps stamps."""
    if len(root_hex) != 64 or any(c not in "0123456789abcdef" for c in root_hex):
        raise ValueError("root must be 64 lowercase hex characters")
    return (root_hex + "\n").encode("ascii")


def verify_item(item_sha256_hex: str, path: list[dict], root_hex: str) -> bool:
    """Replay a Merkle path and check it arrives at the published root."""
    node = _leaf_node(item_sha256_hex)
    for step in path:
        sib = bytes.fromhex(step["hash"])
        if step["side"] == "L":
            node = _parent(node, sib)
        elif step["side"] == "R":
            node = _parent(sib, node)
        else:
            raise ValueError("path side must be L or R")
    return node.hex() == root_hex
