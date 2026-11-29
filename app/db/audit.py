"""The single audit-write function. Every audit entry goes through ``append_audit``."""

from __future__ import annotations

from typing import Any

import psycopg
from psycopg.types.json import Jsonb

# Constant key for the advisory lock that serialises audit writers.
AUDIT_LOCK_KEY = 7_265_300_001


def append_audit(
    conn: psycopg.Connection,
    actor: str,
    action: str,
    entity: str,
    old: Any,
    new: Any,
    reason: str,
) -> int:
    """Append one audit row inside the caller's transaction and return its ``seq``.

    ``seq`` is assigned as latest+1 while holding a transaction-scoped advisory lock, so concurrent
    writers are serialised and the sequence has no gaps. If the caller's transaction rolls back, the
    audit row rolls back with it.

    Deviation from CLAUDE.md 4.3 ("lock the latest row FOR UPDATE"): ``SELECT ... FOR UPDATE`` needs
    UPDATE privilege, which the app role must not have on audit_log, and a latest-row lock alone has a
    READ COMMITTED race. The advisory lock serialises writers instead. See docs/decisions.md.
    """
    if not reason or not reason.strip():
        raise ValueError("audit reason is required")
    if not actor or not action or not entity:
        raise ValueError("audit actor, action and entity are required")
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK_KEY,))
    row = conn.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM audit_log").fetchone()
    seq = int(row[0]) if not isinstance(row, dict) else int(next(iter(row.values())))
    conn.execute(
        "INSERT INTO audit_log (seq, actor, action, entity, old_value, new_value, reason) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s)",
        (
            seq,
            actor,
            action,
            entity,
            Jsonb(old) if old is not None else None,
            Jsonb(new) if new is not None else None,
            reason,
        ),
    )
    return seq
