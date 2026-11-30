"""Database access for rule versions: seeding, the active ruleset, drafts. Parameterised SQL only."""

from __future__ import annotations

import hashlib
from typing import Any

import psycopg

from app.db.audit import append_audit
from detector.rulesets import (
    Ruleset,
    bundled_ruleset,
    make_doc,
    parse_rule,
    parse_rule_yaml,
    rule_kind,
    ruleset_from_doc,
)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def seed_rule_versions(conn: psycopg.Connection) -> int:
    """Insert version 1 of every bundled rule as ``active`` (created by ``system``). Idempotent.

    Returns how many rules were created. Each creation is audited in the same transaction.
    """
    created = 0
    for rule_id, entry in bundled_ruleset().doc["rules"].items():
        raw = parse_rule_yaml(entry["yaml"])
        rule = parse_rule(raw)
        row = conn.execute(
            "INSERT INTO rule_versions (rule_id, version, kind, yaml, yaml_sha256, enabled, severity, "
            "status, created_by, activated_by, activated_at) "
            "VALUES (%s, 1, %s, %s, %s, %s, %s, 'active', 'system', 'system', now()) "
            "ON CONFLICT (rule_id, version) DO NOTHING RETURNING id",
            (rule_id, entry["kind"], entry["yaml"], _sha(entry["yaml"]), rule.enabled, rule.severity),
        ).fetchone()
        if row:
            created += 1
            append_audit(
                conn, "system", "rule.version_seeded", f"rule:{rule_id}", None,
                {"version": 1, "status": "active", "yaml_sha256": _sha(entry["yaml"])},
                "initial version from the bundled rule files",
            )  # fmt: skip
    return created


def active_rows(conn: psycopg.Connection) -> list[dict[str, Any]]:
    """The active version row of every rule, ordered by rule id."""
    return conn.execute(
        "SELECT id, rule_id, version, kind, yaml, enabled, severity, created_by, created_at, activated_at "
        "FROM rule_versions WHERE status = 'active' ORDER BY rule_id"
    ).fetchall()


def load_active_ruleset(conn: psycopg.Connection) -> Ruleset:
    """The ruleset made of the active version of every rule (what the detector is supposed to run)."""
    entries = {
        r["rule_id"]: {"kind": r["kind"], "version": r["version"], "yaml": r["yaml"]}
        for r in active_rows(conn)
    }
    if not entries:
        raise LookupError("no active rule versions: run `python tasks.py seed`")
    return ruleset_from_doc(make_doc(entries), origin="database")


def kind_of(text: str) -> str:
    return rule_kind(parse_rule_yaml(text))
