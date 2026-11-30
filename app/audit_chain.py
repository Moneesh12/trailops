"""Tamper-evident audit log: canonical hashing and chain verification (pure, no database).

Every audit entry stores ``prev_hash`` (the previous entry's ``entry_hash``; 64 zeros for the first entry) and
``entry_hash = SHA-256(canonical JSON of the entry including prev_hash)``. Changing or deleting any stored
entry breaks the chain at that point, and ``verify_rows`` reports the first entry that is wrong.

Canonical JSON: keys sorted, no whitespace, UTF-8, timestamps as UTC ``YYYY-MM-DDTHH:MM:SS.ffffffZ``. Values
must be hashed exactly as the database returns them (see ``app.db.audit.append_audit``), otherwise a
JSONB round trip (number formatting, key order) would look like tampering.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

GENESIS_HASH = "0" * 64
HASHED_FIELDS = ("seq", "ts", "actor", "action", "entity", "old_value", "new_value", "reason", "prev_hash")

Problem = Literal["hash_mismatch", "broken_link", "missing_entry", "anchor_mismatch"]

PROBLEM_TEXT: dict[str, str] = {
    "hash_mismatch": "the entry's content no longer matches its stored hash (it was edited)",
    "broken_link": "the entry does not point to the previous entry's hash (an entry before it was changed)",
    "missing_entry": "an entry is missing from the sequence (it was deleted)",
    "anchor_mismatch": "the chain no longer matches a hash anchored outside the database (it was rewritten)",
}


def format_ts(value: datetime | str) -> str:
    """UTC ISO 8601 with exactly six fractional digits and a ``Z`` suffix."""
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("audit timestamps must be timezone-aware")
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonical_bytes(entry: Mapping[str, Any]) -> bytes:
    """The exact bytes that are hashed for one entry."""
    payload = {name: entry[name] for name in HASHED_FIELDS}
    payload["seq"] = int(payload["seq"])
    payload["ts"] = format_ts(payload["ts"])
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return text.encode("utf-8")


def entry_hash(entry: Mapping[str, Any]) -> str:
    """SHA-256 of the canonical form, lowercase hex."""
    return hashlib.sha256(canonical_bytes(entry)).hexdigest()


@dataclass
class VerifyResult:
    """Outcome of walking the chain. ``first_bad_seq``/``problem`` are set only when ``valid`` is False."""

    valid: bool
    entries_checked: int
    head_seq: int | None = None
    head_hash: str | None = None
    anchors_checked: int = 0
    first_bad_seq: int | None = None
    problem: Problem | None = None
    detail: str | None = None
    warning: str | None = None
    checked_at: str = field(default_factory=lambda: format_ts(datetime.now(UTC)))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def verify_rows(rows: Iterable[Mapping[str, Any]], anchors: Mapping[int, str] | None = None) -> VerifyResult:
    """Walk entries in ``seq`` order and return the first problem, if any.

    Checks, per entry: no gap in ``seq`` (``missing_entry``), ``prev_hash`` equals the previous entry's
    ``entry_hash`` (``broken_link``), the recomputed hash equals the stored one (``hash_mismatch``), and the
    stored hash equals any anchor kept outside the database for that ``seq`` (``anchor_mismatch``). After the
    walk, an anchor beyond the last entry means the newest entries were removed (``missing_entry``).
    """
    anchors = dict(anchors or {})
    expected_seq = 1
    prev = GENESIS_HASH
    checked = 0
    anchors_checked = 0
    head_seq: int | None = None
    head_hash: str | None = None

    def bad(seq: int, problem: Problem) -> VerifyResult:
        return VerifyResult(
            valid=False,
            entries_checked=checked,
            head_seq=head_seq,
            head_hash=head_hash,
            anchors_checked=anchors_checked,
            first_bad_seq=seq,
            problem=problem,
            detail=f"entry {seq}: {PROBLEM_TEXT[problem]}",
        )

    for row in rows:
        seq = int(row["seq"])
        if seq != expected_seq:
            return bad(expected_seq, "missing_entry")
        checked += 1
        stored_prev = (row.get("prev_hash") or "").strip()
        stored_hash = (row.get("entry_hash") or "").strip()
        if stored_prev != prev:
            return bad(seq, "broken_link")
        if entry_hash({**row, "prev_hash": stored_prev}) != stored_hash:
            return bad(seq, "hash_mismatch")
        if seq in anchors:
            anchors_checked += 1
            if anchors[seq] != stored_hash:
                return bad(seq, "anchor_mismatch")
        prev = stored_hash
        head_seq, head_hash = seq, stored_hash
        expected_seq = seq + 1

    beyond = sorted(s for s in anchors if head_seq is None or s > head_seq)
    if beyond:
        return bad(expected_seq, "missing_entry")
    return VerifyResult(
        valid=True,
        entries_checked=checked,
        head_seq=head_seq,
        head_hash=head_hash,
        anchors_checked=anchors_checked,
    )
