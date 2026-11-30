from __future__ import annotations

import json

import psycopg
import pytest
import yaml

from app.db.conn import connect
from app.rules_repo import active_rows, load_active_ruleset, seed_rule_versions
from detector.adapters.local import LocalFileRuleStore, SpoolSource
from detector.rulesets import bundled_ruleset
from tests.conftest import FIXTURES

pytestmark = pytest.mark.integration


def insert_version(conn, rule_id="R4", version=2, status="draft", **over):
    base = yaml.safe_load(bundled_ruleset().doc["rules"][rule_id]["yaml"])
    text = yaml.safe_dump({**base, **over})
    return conn.execute(
        "INSERT INTO rule_versions (rule_id, version, kind, yaml, yaml_sha256, enabled, severity, status, "
        "created_by) VALUES (%s, %s, 'single', %s, 'x', true, 'high', %s, 'analyst1') RETURNING id",
        (rule_id, version, text, status),
    ).fetchone()["id"]


def test_seed_creates_active_version_one_of_every_rule_and_is_idempotent(db):
    with connect(db.owner_dsn) as conn:
        assert seed_rule_versions(conn) == 8
        assert seed_rule_versions(conn) == 0
        rows = active_rows(conn)
        audited = conn.execute(
            "SELECT count(*) AS n FROM audit_log WHERE action = 'rule.version_seeded'"
        ).fetchone()
    assert [r["rule_id"] for r in rows] == ["C1", "C2", "C3", "R1", "R2", "R3", "R4", "R5"]
    assert {(r["version"], r["created_by"]) for r in rows} == {(1, "system")}
    assert audited["n"] == 8


def test_active_ruleset_from_the_database_equals_the_bundled_hash(db):
    with connect(db.owner_dsn) as conn:
        seed_rule_versions(conn)
        ruleset = load_active_ruleset(conn)
    assert ruleset.hash == bundled_ruleset().hash and ruleset.origin == "database"
    assert set(ruleset.versions.values()) == {1}


def test_load_active_ruleset_without_seed_is_an_error(db):
    with connect(db.owner_dsn) as conn, pytest.raises(LookupError, match="seed"):
        load_active_ruleset(conn)


def test_exactly_one_active_version_per_rule(db):
    with connect(db.owner_dsn) as conn:
        seed_rule_versions(conn)
    with pytest.raises(psycopg.errors.UniqueViolation), connect(db.owner_dsn) as conn:
        insert_version(conn, "R4", 2, "active")
    with connect(db.owner_dsn) as conn:
        insert_version(conn, "R4", 2, "draft")  # drafts are unlimited
        insert_version(conn, "R4", 3, "draft")
        count = conn.execute("SELECT count(*) AS n FROM rule_versions WHERE rule_id='R4'").fetchone()
    assert count["n"] == 3


def test_version_content_is_immutable_but_status_moves_forward(db):
    with connect(db.owner_dsn) as conn:
        seed_rule_versions(conn)
        vid = insert_version(conn, "R4", 2, "draft")
    for stmt in (
        "UPDATE rule_versions SET yaml = 'tampered' WHERE id = %s",
        "UPDATE rule_versions SET severity = 'low' WHERE id = %s",
        "UPDATE rule_versions SET version = 9 WHERE id = %s",
        "UPDATE rule_versions SET created_by = 'someone' WHERE id = %s",
        "DELETE FROM rule_versions WHERE id = %s",
    ):
        with pytest.raises(psycopg.errors.IntegrityConstraintViolation), connect(db.owner_dsn) as conn:
            conn.execute(stmt, (vid,))
    with connect(db.owner_dsn) as conn:  # draft -> superseded is allowed, and then it is final
        conn.execute("UPDATE rule_versions SET status = 'superseded' WHERE id = %s", (vid,))
    with pytest.raises(psycopg.errors.IntegrityConstraintViolation), connect(db.owner_dsn) as conn:
        conn.execute("UPDATE rule_versions SET status = 'active' WHERE id = %s", (vid,))


def test_active_cannot_go_back_to_draft_and_the_activation_swap_works(db):
    with connect(db.owner_dsn) as conn:
        seed_rule_versions(conn)
        vid = insert_version(conn, "R4", 2, "draft")
    with pytest.raises(psycopg.errors.IntegrityConstraintViolation), connect(db.owner_dsn) as conn:
        conn.execute("UPDATE rule_versions SET status = 'draft' WHERE rule_id = 'R4' AND version = 1")
    with connect(db.owner_dsn) as conn:  # supersede the old, activate the new, in one transaction
        conn.execute("UPDATE rule_versions SET status = 'superseded' WHERE rule_id = 'R4' AND version = 1")
        conn.execute(
            "UPDATE rule_versions SET status = 'active', activated_by = 'm', activated_at = now() "
            "WHERE id = %s",
            (vid,),
        )
        active = [(r["rule_id"], r["version"]) for r in active_rows(conn) if r["rule_id"] == "R4"]
    assert active == [("R4", 2)]


def test_app_role_cannot_delete_or_rewrite_history(db):
    with connect(db.owner_dsn) as conn:
        seed_rule_versions(conn)
    for stmt in (
        "DELETE FROM rule_versions",
        "UPDATE rule_backtests SET result = '{}'",
        "DELETE FROM rule_publications",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege), connect(db.app_dsn) as conn:
            conn.execute(stmt)


# ------------------------------------------------------------------ generalised changes table
def test_changes_check_constraints_per_action(db):
    with connect(db.owner_dsn) as conn:
        seed_rule_versions(conn)
        uid = conn.execute(
            "INSERT INTO users (username, role, password_hash) VALUES ('u', 'analyst', 'h') RETURNING id"
        ).fetchone()["id"]
        vid = insert_version(conn, "R4", 2, "draft")
        inc = conn.execute(
            "INSERT INTO incidents (dedupe_key, rule_id, rule_type, severity, title, principal_arn, "
            "first_event_time, last_event_time) "
            "VALUES ('k','R4','single','medium','t','p',now(),now()) RETURNING id"
        ).fetchone()["id"]
    sql = (
        "INSERT INTO changes (action_type, target_user, target_access_key_id, justification, proposed_by, "
        "incident_id, rule_version_id) VALUES (%s, %s, %s, 'j', %s, %s, %s)"
    )
    key = "AKIAIOSFODNN7EXAMPLE"
    with connect(db.owner_dsn) as conn:
        conn.execute(sql, ("deactivate_access_key", "u", key, uid, inc, None))
        conn.execute(sql, ("update_rule", None, None, uid, None, vid))
    bad = [
        ("update_rule", "u", None, uid, None, vid),  # remediation target on a rule change
        ("update_rule", None, None, uid, None, None),  # no rule version
        ("deactivate_access_key", None, None, uid, inc, None),  # no target
        ("deactivate_access_key", "u", key, uid, None, None),  # no incident or problem
        ("deactivate_access_key", "u", key, uid, inc, vid),  # rule version on a remediation
        ("delete_access_key", "u", key, uid, inc, None),
    ]
    for params in bad:
        with pytest.raises(psycopg.errors.CheckViolation), connect(db.owner_dsn) as conn:
            conn.execute(sql, params)


# ------------------------------------------------------------------ incidents record the ruleset
def drain_spool(spool, dsn):
    from app.consumer import process_batch

    process_batch(SpoolSource(spool), dsn)


def test_consumer_stores_ruleset_hash_and_rule_version(db, tmp_path):
    from detector.replay import replay

    store = LocalFileRuleStore(tmp_path / "rules" / "active.json")
    store.publish(bundled_ruleset().doc)
    replay(FIXTURES / "single_r4_new_access_key.json", tmp_path / "spool", store)
    drain_spool(tmp_path / "spool", db.app_dsn)
    with connect(db.owner_dsn) as conn:
        row = conn.execute("SELECT ruleset_hash, rule_version FROM incidents").fetchone()
    assert row == {"ruleset_hash": bundled_ruleset().hash, "rule_version": 1}


def test_old_messages_without_ruleset_fields_store_null(db, tmp_path):
    from detector.replay import replay

    replay(FIXTURES / "single_r4_new_access_key.json", tmp_path / "spool")
    (path,) = (tmp_path / "spool").glob("*.json")
    msg = json.loads(path.read_text())
    msg.pop("ruleset_hash")
    msg.pop("rule_version")
    path.write_text(json.dumps(msg))
    drain_spool(tmp_path / "spool", db.app_dsn)
    with connect(db.owner_dsn) as conn:
        row = conn.execute("SELECT ruleset_hash, rule_version FROM incidents").fetchone()
    assert row == {"ruleset_hash": None, "rule_version": None}
