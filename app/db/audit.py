"""The single audit-write function. Every audit entry goes through ``append_audit``."""

from __future__ import annotations

from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from app.audit_chain import GENESIS_HASH, entry_hash

# Constant key for the advisory lock that serialises audit writers.
AUDIT_LOCK_KEY = 7_265_300_001


def _value(row: Any, index: int, name: str) -> Any:
    """Read a column from a tuple row or a dict row (callers use both row factories)."""
    return row[name] if isinstance(row, dict) else row[index]


def append_audit(
    conn: psycopg.Connection,
    actor: str,
    action: str,
    entity: str,
    old: Any,
    new: Any,
    reason: str,
) -> int:
    """Append one hash-chained audit row inside the caller's transaction and return its ``seq``.

    While holding a transaction-scoped advisory lock: read the chain head, set ``seq`` = head + 1 and
    ``prev_hash`` = head's ``entry_hash`` (64 zeros for the first entry), compute ``entry_hash`` and insert.
    Concurrent writers are serialised, so ``seq`` has no gaps and no two entries link to the same parent
    (``UNIQUE (prev_hash)`` enforces that in the database as well). If the caller's transaction rolls back,
    the audit row rolls back with it.

    The hash is computed over the values exactly as PostgreSQL will return them: ``ts`` and the JSONB values
    are first round-tripped through the database (``SELECT now(), %s::jsonb``). Hashing the Python inputs
    instead would make verification report false tampering whenever JSONB normalises a value.

    Deviation from CLAUDE.md 4.3 ("lock the latest row FOR UPDATE"): ``SELECT ... FOR UPDATE`` needs
    UPDATE privilege, which the app role must not have on audit_log, and a latest-row lock alone has a
    READ COMMITTED race. The advisory lock serialises writers instead. See docs/decisions.md.
    """
    if not reason or not reason.strip():
        raise ValueError("audit reason is required")
    if not actor or not action or not entity:
        raise ValueError("audit actor, action and entity are required")
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK_KEY,))
    head = conn.execute("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    if head is None:
        seq, prev_hash = 1, GENESIS_HASH
    else:
        seq = int(_value(head, 0, "seq")) + 1
        prev_hash = str(_value(head, 1, "entry_hash")).strip()
    stored = conn.execute(
        "SELECT now() AS ts, %s::jsonb AS old_value, %s::jsonb AS new_value",
        (Jsonb(old) if old is not None else None, Jsonb(new) if new is not None else None),
    ).fetchone()
    assert stored is not None  # noqa: S101 - a SELECT without FROM always returns one row
    entry = {
        "seq": seq,
        "ts": _value(stored, 0, "ts"),
        "actor": actor,
        "action": action,
        "entity": entity,
        "old_value": _value(stored, 1, "old_value"),
        "new_value": _value(stored, 2, "new_value"),
        "reason": reason,
        "prev_hash": prev_hash,
    }
    conn.execute(
        "INSERT INTO audit_log "
        "(seq, ts, actor, action, entity, old_value, new_value, reason, prev_hash, entry_hash) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (
            seq,
            entry["ts"],
            actor,
            action,
            entity,
            Jsonb(old) if old is not None else None,
            Jsonb(new) if new is not None else None,
            reason,
            prev_hash,
            entry_hash(entry),
        ),
    )
    return seq
