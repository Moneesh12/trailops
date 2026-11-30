"""Part 16: the hash-chained audit log against a real PostgreSQL."""

from __future__ import annotations

import shutil
import threading
import uuid

import psycopg
import pytest
from psycopg import sql
from psycopg.rows import dict_row

from app.audit_anchors import LocalAnchorStore
from app.audit_chain import GENESIS_HASH, entry_hash
from app.audit_integrity import anchor_once, read_chain, verify_chain
from app.db.audit import append_audit
from app.db.conn import connect
from app.db.migrate import MIGRATIONS_DIR, migrate
from tests.integration.conftest import _dsn, app_role_password


def write_entries(dsn: str, n: int, start: int = 0) -> None:
    with connect(dsn) as conn:
        for i in range(start, start + n):
            old, new = {"s": "proposed"}, {"i": i}
            append_audit(conn, f"user{i % 3}", "change.approved", f"change:{i}", old, new, "ok")


def as_owner(dsn: str, statement: str, params: tuple = ()) -> None:
    """What a database admin can do: bypass the append-only trigger and change history."""
    with psycopg.connect(dsn) as conn:
        conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete")
        conn.execute(statement, params)  # type: ignore[arg-type]
        conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete")


def rewrite_from(dsn: str, seq: int) -> None:
    """A full rewrite: change entry ``seq`` and recompute every later hash so the chain is valid again."""
    as_owner(dsn, "UPDATE audit_log SET actor = 'someone-else' WHERE seq = %s", (seq,))
    with psycopg.connect(dsn, row_factory=dict_row) as conn:
        rows = list(read_chain(conn))
        conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete")
        prev = rows[seq - 2]["entry_hash"] if seq > 1 else GENESIS_HASH
        for row in rows[seq - 1 :]:
            digest = entry_hash({**row, "prev_hash": prev})
            conn.execute(
                "UPDATE audit_log SET prev_hash = %s, entry_hash = %s WHERE seq = %s",
                (prev, digest, row["seq"]),
            )
            prev = digest
        conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete")


def verify(dsn: str, store=None):
    with connect(dsn) as conn:
        return verify_chain(conn, store)


# ----------------------------------------------------------------------------- writing


def test_entries_are_chained_from_genesis(db):
    write_entries(db.app_dsn, 3)
    with connect(db.app_dsn) as conn:
        rows = list(read_chain(conn))
    assert rows[0]["prev_hash"] == GENESIS_HASH
    assert rows[1]["prev_hash"] == rows[0]["entry_hash"]
    assert rows[2]["prev_hash"] == rows[1]["entry_hash"]
    for row in rows:
        assert entry_hash(row) == row["entry_hash"]


def test_jsonb_and_timestamp_round_trip_never_looks_like_tampering(db):
    tricky = [
        {"float": 1.0, "small": 0.1, "big": 1e20, "neg": -0.0, "exp": 1.5e-7},
        {"unicode": "ünïcödé ✓ 日本", "quote": 'a "b" \\ c', "nested": {"z": [1, {"y": None}], "a": []}},
        {"bigint": 2**62, "bool": True, "empty": {}},
        ["a", 1, None, 2.5],
        "just a string",
        12345,
        None,
    ]
    with connect(db.app_dsn) as conn:
        for value in tricky:
            append_audit(conn, "t", "x", "e:1", value, {"wrapped": value}, "round trip")
    result = verify(db.app_dsn)
    assert result.valid, result
    assert result.entries_checked == len(tricky)


def test_20_concurrent_writers_produce_a_valid_chain_without_forks(db):
    errors: list[Exception] = []

    def worker(i: int) -> None:
        try:
            write_entries(db.app_dsn, 3, start=i * 10)
        except Exception as exc:  # pragma: no cover - surfaced by the assert below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    result = verify(db.app_dsn)
    assert result.valid and result.entries_checked == 60
    with connect(db.owner_dsn) as conn:
        query = "SELECT count(*) AS n, count(DISTINCT prev_hash) AS d FROM audit_log"
        counts = conn.execute(query).fetchone()
    assert counts["n"] == counts["d"] == 60


def test_database_refuses_a_fork_and_malformed_hashes(db):
    write_entries(db.app_dsn, 2)
    with connect(db.owner_dsn) as conn:
        first = conn.execute("SELECT entry_hash FROM audit_log WHERE seq = 1").fetchone()["entry_hash"]
    insert = (
        "INSERT INTO audit_log (seq, actor, action, entity, reason, prev_hash, entry_hash) "
        "VALUES (3, 'x', 'x', 'x', 'x', %s, %s)"
    )
    with pytest.raises(psycopg.errors.UniqueViolation), psycopg.connect(db.owner_dsn) as conn:
        conn.execute(insert, (first, "a" * 64))  # entry 2 already links to entry 1
    with pytest.raises(psycopg.errors.CheckViolation), psycopg.connect(db.owner_dsn) as conn:
        conn.execute(insert, ("b" * 64, "NOT-HEX".ljust(64, "Z")))


def test_app_role_cannot_rewrite_hashes(db):
    write_entries(db.app_dsn, 1)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), psycopg.connect(db.app_dsn) as conn:
        conn.execute("UPDATE audit_log SET entry_hash = %s", ("c" * 64,))


# ----------------------------------------------------------------------------- tampering


def test_editing_an_entry_is_reported_at_that_entry(db):
    write_entries(db.app_dsn, 60)
    assert verify(db.app_dsn).valid
    as_owner(db.owner_dsn, "UPDATE audit_log SET actor = 'someone-else' WHERE seq = 57")
    result = verify(db.app_dsn)
    assert (result.valid, result.first_bad_seq, result.problem) == (False, 57, "hash_mismatch")


def test_editing_a_jsonb_value_is_reported(db):
    write_entries(db.app_dsn, 10)
    as_owner(db.owner_dsn, """UPDATE audit_log SET new_value = '{"i": 999}' WHERE seq = 4""")
    assert (verify(db.app_dsn).first_bad_seq, verify(db.app_dsn).problem) == (4, "hash_mismatch")


def test_deleting_an_entry_is_reported_as_missing(db):
    write_entries(db.app_dsn, 60)
    as_owner(db.owner_dsn, "DELETE FROM audit_log WHERE seq = 50")
    result = verify(db.app_dsn)
    assert (result.valid, result.first_bad_seq, result.problem) == (False, 50, "missing_entry")


def test_full_rewrite_is_caught_only_by_an_anchor(db, tmp_path):
    store = LocalAnchorStore(tmp_path / "anchors")
    write_entries(db.app_dsn, 40)
    with connect(db.app_dsn) as conn:
        assert anchor_once(conn, store) is not None  # anchors head = 40
    write_entries(db.app_dsn, 5, start=40)
    rewrite_from(db.owner_dsn, 30)
    assert verify(db.app_dsn).valid  # the chain alone cannot see a consistent rewrite
    result = verify(db.app_dsn, store)
    assert (result.valid, result.first_bad_seq, result.problem) == (False, 40, "anchor_mismatch")


def test_deleting_the_newest_entries_is_caught_by_an_anchor(db, tmp_path):
    store = LocalAnchorStore(tmp_path / "anchors")
    write_entries(db.app_dsn, 10)
    with connect(db.app_dsn) as conn:
        anchor_once(conn, store)
    as_owner(db.owner_dsn, "DELETE FROM audit_log WHERE seq > 7")
    assert verify(db.app_dsn).valid
    result = verify(db.app_dsn, store)
    assert (result.first_bad_seq, result.problem) == (8, "missing_entry")


# ----------------------------------------------------------------------------- anchoring


def test_anchor_once_skips_empty_unchanged_and_tampered_chains(db, tmp_path):
    store = LocalAnchorStore(tmp_path / "anchors")
    with connect(db.app_dsn) as conn:
        assert anchor_once(conn, store) is None  # empty chain
    write_entries(db.app_dsn, 3)
    with connect(db.app_dsn) as conn:
        first = anchor_once(conn, store)
        assert first is not None and first.seq == 3
        assert anchor_once(conn, store) is None  # head unchanged
    as_owner(db.owner_dsn, "UPDATE audit_log SET reason = 'edited' WHERE seq = 2")
    write_entries(db.app_dsn, 1, start=3)
    with connect(db.app_dsn) as conn:
        assert anchor_once(conn, store) is None  # never anchor a tampered chain
    assert [a.seq for a in store.read_all()] == [3]


# ----------------------------------------------------------------------------- migration backfill


@pytest.fixture
def pre_chain_db(pg_settings, tmp_path):
    """A database migrated only up to 005 (before the hash chain), with old-style audit rows."""
    name = f"trailops_t_{uuid.uuid4().hex[:12]}"
    admin = _dsn(pg_settings, "postgres")
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    old = tmp_path / "migrations"
    old.mkdir()
    for path in sorted(MIGRATIONS_DIR.glob("00[1-5]_*.sql")):
        shutil.copy(path, old / path.name)
    owner = _dsn(pg_settings, name)
    migrate(owner, directory=old, app_role_password=app_role_password(pg_settings))
    with psycopg.connect(owner) as conn:
        for i in range(1, 26):
            conn.execute(
                "INSERT INTO audit_log (seq, actor, action, entity, old_value, new_value, reason) "
                "VALUES (%s, 'legacy', 'incident.created', %s, NULL, %s::jsonb, 'before the chain')",
                (i, f"incident:{i}", f'{{"n": {i}, "x": 1.0}}'),
            )
    yield owner
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


def test_migration_006_hashes_existing_entries_and_records_it(pre_chain_db):
    assert migrate(pre_chain_db) == ["006_audit_hash_chain.sql"]
    with connect(pre_chain_db) as conn:
        result = verify_chain(conn)
        last = conn.execute("SELECT * FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        nullable = conn.execute(
            "SELECT is_nullable FROM information_schema.columns "
            "WHERE table_name = 'audit_log' AND column_name IN ('prev_hash', 'entry_hash')"
        ).fetchall()
    assert result.valid and result.entries_checked == 26
    assert last["action"] == "audit.chain_initialised"
    assert last["new_value"] == {"entries_hashed": 25}
    assert {r["is_nullable"] for r in nullable} == {"NO"}
    # the append-only trigger is back on after the backfill
    with pytest.raises(psycopg.errors.IntegrityConstraintViolation), psycopg.connect(pre_chain_db) as conn:
        conn.execute("UPDATE audit_log SET reason = 'x' WHERE seq = 1")


def test_migration_006_on_an_empty_log_adds_no_entry(db):
    with connect(db.owner_dsn) as conn:
        assert conn.execute("SELECT count(*) AS n FROM audit_log").fetchone()["n"] == 0


# ----------------------------------------------------------------------------- API


def test_verify_endpoint_requires_auth(client):
    assert client.get("/api/audit/verify").status_code == 401


def test_verify_endpoint_reports_valid_then_tampered(client, auth):
    headers = auth("manager1")  # the login itself writes an audit entry
    write_entries(client.db.app_dsn, 5)
    body = client.get("/api/audit/verify", headers=headers).json()
    with connect(client.db.owner_dsn) as conn:
        total = conn.execute("SELECT count(*) AS n FROM audit_log").fetchone()["n"]
    assert body["valid"] is True
    assert body["entries_checked"] == body["head_seq"] == total
    assert len(body["head_hash"]) == 64 and body["first_bad_seq"] is None
    as_owner(client.db.owner_dsn, "UPDATE audit_log SET actor = 'mallory' WHERE seq = 3")
    body = client.get("/api/audit/verify", headers=headers).json()
    assert (body["valid"], body["first_bad_seq"], body["problem"]) == (False, 3, "hash_mismatch")
    assert "entry 3" in body["detail"]


def test_verify_endpoint_uses_anchors(client, auth):
    headers = auth("analyst1")
    write_entries(client.db.app_dsn, 10)
    with connect(client.db.app_dsn) as conn:
        anchor_once(conn, client.anchor_store)
    rewrite_from(client.db.owner_dsn, 4)
    body = client.get("/api/audit/verify", headers=headers).json()
    assert (body["valid"], body["problem"], body["anchors_checked"]) == (False, "anchor_mismatch", 1)


def test_verify_endpoint_still_checks_the_chain_when_anchors_are_unavailable(client, auth):
    class Broken:
        def read_all(self):
            raise OSError("bucket unreachable")

        def write(self, anchor):  # pragma: no cover
            raise OSError("bucket unreachable")

    client.app.state.anchor_store = Broken()
    body = client.get("/api/audit/verify", headers=auth("analyst1")).json()
    assert body["valid"] is True
    assert "anchor store unavailable" in body["warning"]


def test_audit_list_includes_entry_hash(client, auth):
    body = client.get("/api/audit", headers=auth("analyst1")).json()
    assert len(body["items"][0]["entry_hash"]) == 64


# ----------------------------------------------------------------------------- tamper demo


@pytest.fixture
def demo_settings(db, pg_settings, tmp_path, monkeypatch):
    from app import config, tamper_demo
    from app.config import Settings

    settings = Settings(
        trailops_mode="local",
        postgres_host=pg_settings.postgres_host,
        postgres_port=pg_settings.postgres_port,
        postgres_user=pg_settings.postgres_user,
        postgres_password=pg_settings.postgres_password,
        postgres_db=db.name,
        anchor_dir=str(tmp_path / "anchors"),
    )
    monkeypatch.setattr(config, "get_settings", lambda: settings)
    monkeypatch.setattr(tamper_demo, "_state_file", lambda: tmp_path / "tamper-demo.json")
    return settings


def test_tamper_demo_edit_and_restore(db, demo_settings):
    from app.tamper_demo import run

    write_entries(db.app_dsn, 12)
    out = run("edit")
    assert out["chain_only"]["problem"] == "hash_mismatch"
    assert out["chain_only"]["first_bad_seq"] == 12  # the latest change approval
    write_entries(db.app_dsn, 2, start=12)  # the app keeps working during the demo
    out = run("restore")
    assert out["chain_only"]["valid"] and out["chain_only"]["entries_checked"] == 14


def test_tamper_demo_rewrite_is_caught_by_the_anchor_and_restored(db, demo_settings, tmp_path):
    from app.tamper_demo import run

    write_entries(db.app_dsn, 20)
    with pytest.raises(SystemExit, match="anchor-audit"):
        run("rewrite")  # no anchor yet
    with connect(db.app_dsn) as conn:
        anchor_once(conn, LocalAnchorStore(tmp_path / "anchors"))
    out = run("rewrite", seq=9)
    assert out["chain_only"]["valid"]
    assert (out["with_anchors"]["problem"], out["with_anchors"]["first_bad_seq"]) == ("anchor_mismatch", 20)
    with pytest.raises(SystemExit, match="already|active"):
        run("edit")
    write_entries(db.app_dsn, 3, start=20)
    out = run("restore")
    assert out["with_anchors"]["valid"] and out["with_anchors"]["entries_checked"] == 23


def test_tamper_demo_refuses_outside_local_mode(demo_settings, monkeypatch):
    from app.tamper_demo import run

    monkeypatch.setattr(demo_settings, "trailops_mode", "aws")
    with pytest.raises(SystemExit, match="local mode"):
        run("edit")
