"""Hash chain: canonical hashing and verification logic (no database)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from app.audit_chain import GENESIS_HASH, canonical_bytes, entry_hash, format_ts, verify_rows

T0 = datetime(2026, 11, 30, 12, 0, 0, 123456, tzinfo=UTC)


def make_chain(n: int) -> list[dict]:
    rows: list[dict] = []
    prev = GENESIS_HASH
    for seq in range(1, n + 1):
        row = {
            "seq": seq,
            "ts": T0 + timedelta(seconds=seq),
            "actor": "analyst1" if seq % 2 else "manager1",
            "action": "change.approved",
            "entity": f"change:{seq}",
            "old_value": {"status": "proposed"},
            "new_value": {"status": "approved", "n": seq, "note": "ünïcode ✓"},
            "reason": f"reason {seq}",
            "prev_hash": prev,
        }
        row["entry_hash"] = entry_hash(row)
        prev = row["entry_hash"]
        rows.append(row)
    return rows


def relink(rows: list[dict], start_index: int) -> None:
    """What an attacker with full database access does: recompute every hash after an edit."""
    prev = rows[start_index - 1]["entry_hash"] if start_index else GENESIS_HASH
    for row in rows[start_index:]:
        row["prev_hash"] = prev
        row["entry_hash"] = entry_hash(row)
        prev = row["entry_hash"]


def test_clean_chain_of_100_is_valid():
    rows = make_chain(100)
    result = verify_rows(rows)
    assert result.valid
    assert result.entries_checked == 100
    assert result.head_seq == 100
    assert result.head_hash == rows[-1]["entry_hash"]
    assert result.first_bad_seq is None and result.problem is None


def test_empty_chain_is_valid():
    result = verify_rows([])
    assert result.valid and result.entries_checked == 0 and result.head_hash is None


def test_first_entry_links_to_genesis():
    rows = make_chain(1)
    assert rows[0]["prev_hash"] == GENESIS_HASH == "0" * 64
    assert len(rows[0]["entry_hash"]) == 64 and rows[0]["entry_hash"] == rows[0]["entry_hash"].lower()


@pytest.mark.parametrize(
    ("field", "value"),
    [("actor", "someone-else"), ("reason", "edited"), ("new_value", {"status": "rejected"}), ("ts", T0)],
)
def test_editing_any_field_of_entry_50_is_a_hash_mismatch_at_50(field, value):
    rows = make_chain(100)
    rows[49][field] = value
    result = verify_rows(rows)
    assert not result.valid
    assert (result.first_bad_seq, result.problem) == (50, "hash_mismatch")
    assert result.entries_checked == 50


def test_editing_and_rehashing_one_entry_breaks_the_next_link():
    rows = make_chain(100)
    rows[49]["actor"] = "someone-else"
    rows[49]["entry_hash"] = entry_hash(rows[49])
    result = verify_rows(rows)
    assert (result.first_bad_seq, result.problem) == (51, "broken_link")


def test_deleting_entry_50_is_missing_entry_at_50():
    rows = make_chain(100)
    del rows[49]
    result = verify_rows(rows)
    assert (result.valid, result.first_bad_seq, result.problem) == (False, 50, "missing_entry")


def test_deleting_the_first_entry_is_detected():
    rows = make_chain(5)[1:]
    assert (verify_rows(rows).first_bad_seq, verify_rows(rows).problem) == (1, "missing_entry")


def test_full_rewrite_looks_valid_without_anchors_but_anchor_catches_it():
    original = make_chain(100)
    anchors = {60: original[59]["entry_hash"], 100: original[99]["entry_hash"]}
    rows = [dict(r) for r in original]
    rows[49]["actor"] = "someone-else"
    relink(rows, 49)
    assert verify_rows(rows).valid  # the honest limit of a chain on its own
    result = verify_rows(rows, anchors)
    assert (result.valid, result.first_bad_seq, result.problem) == (False, 60, "anchor_mismatch")


def test_rewrite_after_the_last_anchor_is_not_detected():
    """Entries newer than the last anchor are protected only by the chain (documented limit)."""
    original = make_chain(100)
    rows = [dict(r) for r in original]
    rows[89]["reason"] = "edited"
    relink(rows, 89)
    assert verify_rows(rows, {80: original[79]["entry_hash"]}).valid


def test_removing_the_newest_entries_is_caught_only_by_an_anchor():
    original = make_chain(100)
    truncated = original[:95]
    assert verify_rows(truncated).valid
    result = verify_rows(truncated, {100: original[99]["entry_hash"]})
    assert (result.valid, result.first_bad_seq, result.problem) == (False, 96, "missing_entry")


def test_matching_anchors_are_counted():
    rows = make_chain(10)
    result = verify_rows(rows, {5: rows[4]["entry_hash"], 10: rows[9]["entry_hash"]})
    assert result.valid and result.anchors_checked == 2


def test_padded_char_columns_are_accepted():
    rows = make_chain(3)
    for row in rows:
        row["prev_hash"] += "  "  # CHAR(n) may come back padded
    assert verify_rows(rows).valid


def test_same_data_always_hashes_the_same():
    a = {
        "seq": 7,
        "ts": T0,
        "actor": "a",
        "action": "x",
        "entity": "e:1",
        "old_value": {"b": 1, "a": [1, 2, {"z": None, "y": 1.5}]},
        "new_value": None,
        "reason": "r",
        "prev_hash": GENESIS_HASH,
    }
    b = dict(reversed(list(a.items())))  # different insertion order
    b["old_value"] = {"a": [1, 2, {"y": 1.5, "z": None}], "b": 1}
    assert canonical_bytes(a) == canonical_bytes(b)
    assert entry_hash(a) == entry_hash(b)
    # the same instant in another time zone hashes the same
    c = dict(a, ts=T0.astimezone(timezone(timedelta(hours=5, minutes=30))))
    assert entry_hash(c) == entry_hash(a)


def test_canonical_form_is_compact_sorted_utf8():
    entry = {
        "seq": 1,
        "ts": T0,
        "actor": "ä",
        "action": "a",
        "entity": "e",
        "old_value": None,
        "new_value": {"k": "v"},
        "reason": "r",
        "prev_hash": GENESIS_HASH,
    }
    text = canonical_bytes(entry).decode("utf-8")
    assert text.startswith('{"action":"a","actor":"ä","entity":"e","new_value":{"k":"v"},"old_value":null,')
    assert '"ts":"2026-11-30T12:00:00.123456Z"' in text
    assert " " not in text


def test_timestamps_need_a_time_zone_and_keep_microseconds():
    assert format_ts(datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)) == "2026-01-02T03:04:05.000000Z"
    assert format_ts("2026-01-02T03:04:05.5+01:00") == "2026-01-02T02:04:05.500000Z"
    with pytest.raises(ValueError, match="timezone"):
        format_ts(datetime(2026, 1, 2))  # noqa: DTZ001


def test_result_serialises_for_the_api():
    result = verify_rows(make_chain(2)).to_dict()
    assert result["valid"] is True and result["entries_checked"] == 2 and "checked_at" in result
