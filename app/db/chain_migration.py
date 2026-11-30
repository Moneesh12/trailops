"""Python step of migration 006: hash the audit rows that existed before the chain."""

from __future__ import annotations

import logging

import psycopg

from app.audit_chain import GENESIS_HASH, entry_hash
from app.db.audit import append_audit

log = logging.getLogger("trailops.migrate")

COLUMNS = ("seq", "ts", "actor", "action", "entity", "old_value", "new_value", "reason")

FINALIZE_SQL = """
ALTER TABLE audit_log
    ALTER COLUMN prev_hash SET NOT NULL,
    ALTER COLUMN entry_hash SET NOT NULL,
    ADD CONSTRAINT audit_log_entry_hash_key UNIQUE (entry_hash),
    ADD CONSTRAINT audit_log_prev_hash_key UNIQUE (prev_hash),
    ADD CONSTRAINT audit_log_hash_format
        CHECK (entry_hash ~ '^[0-9a-f]{64}$' AND prev_hash ~ '^[0-9a-f]{64}$')
"""


def backfill_audit_chain(conn: psycopg.Connection) -> int:
    """Hash existing entries in ``seq`` order, then enforce the chain columns. Returns rows hashed.

    Runs as the database owner inside the migration's transaction. The append-only trigger is disabled only
    for these UPDATEs and re-enabled before the transaction ends; if anything fails, everything rolls back.
    Entries that existed before this migration can only be trusted from this point on (they were hashed now,
    not when they were written); an ``audit.chain_initialised`` entry records that.
    """
    rows = conn.execute(
        "SELECT seq, ts, actor, action, entity, old_value, new_value, reason FROM audit_log ORDER BY seq"
    ).fetchall()
    conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete")
    prev = GENESIS_HASH
    for row in rows:
        values = dict(row) if isinstance(row, dict) else dict(zip(COLUMNS, row, strict=True))
        digest = entry_hash({**values, "prev_hash": prev})
        conn.execute(
            "UPDATE audit_log SET prev_hash = %s, entry_hash = %s WHERE seq = %s",
            (prev, digest, values["seq"]),
        )
        prev = digest
    conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete")
    conn.execute(FINALIZE_SQL)  # type: ignore[arg-type]
    if rows:
        append_audit(
            conn,
            "system",
            "audit.chain_initialised",
            "audit_log",
            None,
            {"entries_hashed": len(rows)},
            "Migration 006 added the hash chain; earlier entries were hashed at migration time, "
            "so tampering before this point cannot be detected.",
        )
    log.info("audit hash chain initialised over %d existing entries", len(rows))
    return len(rows)
