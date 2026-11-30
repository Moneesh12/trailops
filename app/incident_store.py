"""Persist an incident message (insert incident + events + audit) in one transaction."""

from __future__ import annotations

from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from app.db.audit import append_audit
from detector.models import validate_message


def insert_incident(conn: psycopg.Connection, message: dict[str, Any]) -> int | None:
    """Insert an incident message. Returns the new id, or None if its dedupe_key already exists.

    Validates the message first (raises InvalidMessageError). Uses ``ON CONFLICT (dedupe_key) DO NOTHING``
    so replays never create duplicates. Audited as actor ``system``. The caller owns the transaction.
    """
    validate_message(message)
    row = conn.execute(
        "INSERT INTO incidents (dedupe_key, rule_id, rule_type, severity, title, principal_arn, account_id, "
        "region, first_event_time, last_event_time, completed_by_event_id, suggested_changes, "
        "ruleset_hash, rule_version) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (dedupe_key) DO NOTHING RETURNING id",
        (
            message["dedupe_key"], message["rule_id"], message["rule_type"], message["severity"],
            message["title"], message["principal_arn"], message["account_id"], message["region"],
            message["first_event_time"], message["last_event_time"],
            message.get("completed_by_event_id"),
            Jsonb(message.get("suggested_changes", [])),
            message.get("ruleset_hash"),
            message.get("rule_version"),
        ),
    ).fetchone()  # fmt: skip
    if row is None:
        return None
    incident_id = int(row["id"] if isinstance(row, dict) else row[0])
    for ev in message["events"]:
        conn.execute(
            "INSERT INTO incident_events (incident_id, event_id, event_time, event_name, event_source, "
            "source_ip, user_agent, arrival_rank) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
            "ON CONFLICT (incident_id, event_id) DO NOTHING",
            (
                incident_id, ev["event_id"], ev["event_time"], ev["event_name"],
                ev["event_source"], ev["source_ip"], ev["user_agent"], ev.get("arrival_rank"),
            ),
        )  # fmt: skip
    append_audit(
        conn,
        "system",
        "incident.created",
        f"incident:{incident_id}",
        None,
        {"rule_id": message["rule_id"], "severity": message["severity"], "dedupe_key": message["dedupe_key"]},
        "created from detector message",
    )
    return incident_id
