"""LocalAnchorStore and anchor document validation (no database, no AWS)."""

from __future__ import annotations

import json

import pytest

from app.audit_anchors import Anchor, AnchorConflictError, LocalAnchorStore, new_anchor

H1, H2 = "a" * 64, "b" * 64


def test_write_then_read_in_seq_order(tmp_path):
    store = LocalAnchorStore(tmp_path / "anchors")
    store.write(new_anchor(20, H2))
    store.write(new_anchor(5, H1))
    assert [(a.seq, a.head_hash) for a in store.read_all()] == [(5, H1), (20, H2)]


def test_missing_folder_means_no_anchors(tmp_path):
    assert LocalAnchorStore(tmp_path / "nope").read_all() == []


def test_never_overwrites_an_anchor(tmp_path):
    store = LocalAnchorStore(tmp_path)
    store.write(new_anchor(5, H1))
    store.write(new_anchor(5, H1))  # same anchor again: harmless no-op
    with pytest.raises(AnchorConflictError):
        store.write(new_anchor(5, H2))
    assert [a.head_hash for a in store.read_all()] == [H1]


def test_unreadable_files_are_ignored(tmp_path):
    store = LocalAnchorStore(tmp_path)
    store.write(new_anchor(1, H1))
    (tmp_path / "000000000002.json").write_text("{broken", encoding="utf-8")
    (tmp_path / "000000000003.json").write_text(json.dumps({"seq": 3}), encoding="utf-8")
    assert [a.seq for a in store.read_all()] == [1]


@pytest.mark.parametrize(
    "doc",
    [
        {"seq": 0, "head_hash": H1, "created_at": "t"},
        {"seq": True, "head_hash": H1, "created_at": "t"},
        {"seq": "5", "head_hash": H1, "created_at": "t"},
        {"seq": 5, "head_hash": H1.upper(), "created_at": "t"},
        {"seq": 5, "head_hash": "a" * 63, "created_at": "t"},
        {"seq": 5, "head_hash": H1, "created_at": 1},
        ["not", "an", "object"],
    ],
)
def test_invalid_anchor_documents_are_rejected(doc):
    with pytest.raises(ValueError):
        Anchor.from_json(json.dumps(doc).encode())


def test_oversized_anchor_is_rejected():
    with pytest.raises(ValueError, match="too large"):
        Anchor.from_json(b" " * 5000)


def test_round_trip():
    anchor = new_anchor(42, H1)
    assert Anchor.from_json(anchor.to_json()) == anchor
