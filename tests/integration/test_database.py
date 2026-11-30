from __future__ import annotations

import threading

import psycopg
import pytest

from app.db.audit import append_audit
from app.db.conn import connect
from app.db.migrate import migrate
from app.db.seed import seed_users

pytestmark = pytest.mark.integration


def test_migrations_apply_and_are_idempotent(db):
    with connect(db.owner_dsn) as conn:
        names = [r["name"] for r in conn.execute("SELECT name FROM schema_migrations ORDER BY name")]
        tables = {
            r["tablename"]
            for r in conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
        }
    assert names == [
        "001_init.sql",
        "002_explain.sql",
        "003_suggested_changes.sql",
        "004_incident_timings.sql",
        "005_rule_versions.sql",
        "006_audit_hash_chain.sql",
    ]
    assert {
        "users", "problems", "incidents", "incident_events", "incident_notes", "changes", "audit_log",
    } <= tables  # fmt: skip
    assert migrate(db.owner_dsn) == []  # second run applies nothing


def test_indexes_exist(db):
    with connect(db.owner_dsn) as conn:
        idx = {
            r["indexname"]
            for r in conn.execute("SELECT indexname FROM pg_indexes WHERE tablename='incidents'")
        }
    assert {"incidents_status_idx", "incidents_severity_idx", "incidents_created_at_idx"} <= idx


def test_audit_entry_written_in_same_transaction_commit(db):
    with connect(db.owner_dsn) as conn:
        conn.execute("INSERT INTO users (username, role, password_hash) VALUES ('u', 'analyst', 'x')")
        seq = append_audit(conn, "tester", "user.created", "user:u", None, {"username": "u"}, "test")
    assert seq == 1
    with connect(db.owner_dsn) as conn:
        row = conn.execute("SELECT * FROM audit_log").fetchone()
        assert conn.execute("SELECT count(*) AS n FROM users").fetchone()["n"] == 1
    assert row["actor"] == "tester" and row["new_value"] == {"username": "u"} and row["old_value"] is None


def test_rollback_removes_audit_row_and_leaves_no_gap(db):
    with connect(db.owner_dsn) as conn:
        append_audit(conn, "t", "a", "e", None, None, "first")
    with pytest.raises(RuntimeError), connect(db.owner_dsn) as conn:
        conn.execute("INSERT INTO users (username, role, password_hash) VALUES ('rolled', 'analyst', 'x')")
        append_audit(conn, "t", "a", "e", None, None, "doomed")
        raise RuntimeError("boom")
    with connect(db.owner_dsn) as conn:
        assert conn.execute("SELECT count(*) AS n FROM users").fetchone()["n"] == 0
        assert [r["seq"] for r in conn.execute("SELECT seq FROM audit_log ORDER BY seq")] == [1]
        append_audit(conn, "t", "a", "e", None, None, "second")
    with connect(db.owner_dsn) as conn:
        assert [r["seq"] for r in conn.execute("SELECT seq FROM audit_log ORDER BY seq")] == [1, 2]


def test_audit_requires_reason(db):
    with connect(db.owner_dsn) as conn:
        with pytest.raises(ValueError):
            append_audit(conn, "t", "a", "e", None, None, "  ")


def test_seq_gap_free_under_20_concurrent_writers(db):
    errors: list[Exception] = []
    barrier = threading.Barrier(20)

    def worker(i: int) -> None:
        try:
            with connect(db.app_dsn) as conn:
                barrier.wait(timeout=10)
                append_audit(conn, f"w{i}", "concurrent", "e", None, {"i": i}, "load test")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    with connect(db.owner_dsn) as conn:
        seqs = [r["seq"] for r in conn.execute("SELECT seq FROM audit_log ORDER BY seq")]
    assert seqs == list(range(1, 21))


def test_update_and_delete_blocked_by_trigger_even_for_owner(db):
    with connect(db.owner_dsn) as conn:
        append_audit(conn, "t", "a", "e", None, None, "x")
    for stmt in ("UPDATE audit_log SET reason = 'tampered'", "DELETE FROM audit_log", "TRUNCATE audit_log"):
        with pytest.raises(psycopg.errors.IntegrityConstraintViolation), connect(db.owner_dsn) as conn:
            conn.execute(stmt)  # type: ignore[arg-type]
    with connect(db.owner_dsn) as conn:
        assert conn.execute("SELECT reason FROM audit_log").fetchone()["reason"] == "x"


def test_app_role_has_only_insert_select_on_audit_log(db):
    with connect(db.app_dsn) as conn:
        append_audit(conn, "t", "a", "e", None, None, "x")
        assert conn.execute("SELECT count(*) AS n FROM audit_log").fetchone()["n"] == 1
    for stmt in ("UPDATE audit_log SET reason = 'x'", "DELETE FROM audit_log", "TRUNCATE audit_log"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege), connect(db.app_dsn) as conn:
            conn.execute(stmt)  # type: ignore[arg-type]


def test_check_constraints_reject_bad_values(db):
    with pytest.raises(psycopg.errors.CheckViolation), connect(db.owner_dsn) as conn:
        conn.execute("INSERT INTO users (username, role, password_hash) VALUES ('x', 'admin', 'h')")
    with connect(db.owner_dsn) as conn:
        uid = conn.execute(
            "INSERT INTO users (username, role, password_hash) VALUES ('u','analyst','h') RETURNING id"
        ).fetchone()["id"]
    with pytest.raises(psycopg.errors.CheckViolation), connect(db.owner_dsn) as conn:
        conn.execute(
            "INSERT INTO changes (action_type, target_user, target_access_key_id, "
            "justification, proposed_by, incident_id) "
            "VALUES ('delete_access_key', 'u', 'k', 'j', %s, NULL)",
            (uid,),
        )


def test_seed_creates_users_once_with_audit(db):
    users = [("analyst1", "analyst", "pw-a1"), ("manager1", "manager", "pw-m1")]
    with connect(db.owner_dsn) as conn:
        assert seed_users(conn, users) == ["analyst1", "manager1"]
    with connect(db.owner_dsn) as conn:
        assert seed_users(conn, users) == []
        rows = conn.execute("SELECT username, role, password_hash FROM users ORDER BY username").fetchall()
        assert conn.execute("SELECT count(*) AS n FROM audit_log").fetchone()["n"] == 2
    assert [r["role"] for r in rows] == ["analyst", "manager"]
    assert all(r["password_hash"].startswith("$2") and "pw-" not in r["password_hash"] for r in rows)


def test_seed_refuses_empty_password(db):
    with connect(db.owner_dsn) as conn, pytest.raises(ValueError):
        seed_users(conn, [("x", "analyst", "")])


def test_incident_dedupe_key_unique_and_on_conflict_do_nothing(db):
    insert = (
        "INSERT INTO incidents (dedupe_key, rule_id, rule_type, severity, title, principal_arn, "
        "first_event_time, last_event_time) VALUES ('k', 'R4', 'single', 'medium', 't', 'p', now(), now()) "
        "ON CONFLICT (dedupe_key) DO NOTHING RETURNING id"
    )
    with connect(db.owner_dsn) as conn:
        assert conn.execute(insert).fetchone() is not None
        assert conn.execute(insert).fetchone() is None
        assert conn.execute("SELECT count(*) AS n FROM incidents").fetchone()["n"] == 1
