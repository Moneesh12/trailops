"""Audit-chain integrity against the database: verify, and anchor the head outside it.

CLI (used by ``tasks.py`` and the ``anchor`` Compose service)::

    python -m app.audit_integrity verify          # prints the result as JSON; exit code 1 if tampered
    python -m app.audit_integrity anchor          # anchor the current head once
    python -m app.audit_integrity anchor --loop   # every ANCHOR_INTERVAL_SECONDS
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import psycopg

from app.audit_anchors import Anchor, AnchorStore, LocalAnchorStore, S3AnchorStore, new_anchor
from app.audit_chain import VerifyResult, verify_rows

log = logging.getLogger("trailops.audit_integrity")

CHAIN_COLUMNS = "seq, ts, actor, action, entity, old_value, new_value, reason, prev_hash, entry_hash"
BATCH = 1000


def read_chain(conn: psycopg.Connection, batch: int = BATCH) -> Iterator[dict[str, Any]]:
    """All audit entries in ``seq`` order, fetched in batches (keyset paging), as dicts."""
    last = 0
    names = [c.strip() for c in CHAIN_COLUMNS.split(",")]
    while True:
        rows = conn.execute(
            f"SELECT {CHAIN_COLUMNS} FROM audit_log WHERE seq > %s ORDER BY seq LIMIT %s",  # noqa: S608
            (last, batch),
        ).fetchall()
        if not rows:
            return
        for row in rows:
            item = dict(row) if isinstance(row, dict) else dict(zip(names, row, strict=True))
            yield item
            last = int(item["seq"])


def verify_chain(conn: psycopg.Connection, store: AnchorStore | None = None) -> VerifyResult:
    """Walk the whole chain and compare it with every anchor in ``store``."""
    anchors: dict[int, str] = {}
    warning = None
    if store is not None:
        try:
            for anchor in store.read_all():
                anchors.setdefault(anchor.seq, anchor.head_hash)
        except Exception as exc:  # noqa: BLE001 - the chain is still worth checking without anchors
            log.warning("anchor store unavailable: %s", exc)
            warning = "anchor store unavailable: the chain was checked without anchors"
    result = verify_rows(read_chain(conn), anchors)
    result.warning = warning
    return result


def anchor_once(conn: psycopg.Connection, store: AnchorStore) -> Anchor | None:
    """Anchor the current head, unless the chain is empty, already anchored at that head, or invalid.

    The chain is verified first: anchoring a tampered chain would make the tampering look legitimate.
    Writing an anchor is logged but not audited (an audit entry would move the head and need a new anchor).
    """
    result = verify_chain(conn, store)
    if not result.valid:
        log.error("not anchoring: audit chain invalid (%s at entry %s)", result.problem, result.first_bad_seq)
        return None
    if result.head_seq is None or result.head_hash is None:
        return None
    if result.warning or any(a.seq == result.head_seq for a in store.read_all()):
        return None
    anchor = new_anchor(result.head_seq, result.head_hash)
    store.write(anchor)
    log.info("anchored audit chain head seq=%d hash=%s", anchor.seq, anchor.head_hash[:12])
    return anchor


def default_anchor_store(settings: Any) -> AnchorStore:
    """``var/anchors`` locally; the anchor bucket in aws mode when ANCHOR_BUCKET is set."""
    from app.config import ROOT

    if settings.trailops_mode == "aws" and settings.anchor_bucket:
        return S3AnchorStore(settings.anchor_bucket, settings.anchor_prefix, settings.anchor_retain_days)
    directory = Path(settings.anchor_dir)
    return LocalAnchorStore(directory if directory.is_absolute() else ROOT / directory)


def main(argv: list[str] | None = None) -> int:
    from app.config import get_settings
    from app.db.conn import connect
    from app.logging_utils import configure_logging

    parser = argparse.ArgumentParser(description="Audit chain integrity")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("verify")
    p_anchor = sub.add_parser("anchor")
    p_anchor.add_argument("--loop", action="store_true")
    args = parser.parse_args(argv)
    configure_logging()
    settings = get_settings()
    store = default_anchor_store(settings)

    if args.command == "verify":
        with connect(settings.app_dsn) as conn:
            result = verify_chain(conn, store)
        print(json.dumps(result.to_dict(), indent=2))
        return 0 if result.valid else 1

    while True:
        try:
            with connect(settings.app_dsn) as conn:
                anchor_once(conn, store)
        except psycopg.OperationalError as exc:
            log.warning("database unavailable, will retry: %s", exc)
        if not args.loop:
            return 0
        time.sleep(settings.anchor_interval_seconds)


if __name__ == "__main__":
    sys.exit(main())
