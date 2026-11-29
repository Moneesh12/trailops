from __future__ import annotations

import json

import psycopg
import pytest

from app.consumer import process_batch
from detector.adapters.local import SpoolSink, SpoolSource
from detector.replay import replay
from tests.conftest import FIXTURES

pytestmark = pytest.mark.integration


def counts(dsn: str) -> dict[str, int]:
    with psycopg.connect(dsn) as conn:
        return {
            t: conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0]  # noqa: S608
            for t in ("incidents", "incident_events", "audit_log")
        }


def drain(spool, dsn) -> dict[str, int]:
    total: dict[str, int] = {}
    while True:
        batch = process_batch(SpoolSource(spool), dsn)
        if not batch or set(batch) == {"retry"}:
            return total
        for key, value in batch.items():
            total[key] = total.get(key, 0) + value


def test_attack_replay_creates_four_incidents_with_events_and_audit(db, tmp_path):
    summary = replay(FIXTURES / "scenario_attack.json", tmp_path)
    assert sorted(r for r, _ in summary["incidents"]) == ["C1", "C2", "R2", "R4"]
    result = drain(tmp_path, db.app_dsn)
    assert result == {"inserted": 4}
    assert list(tmp_path.glob("*.json")) == []  # acked
    with psycopg.connect(db.owner_dsn) as conn:
        c1 = conn.execute(
            "SELECT id, severity FROM incidents WHERE rule_id = 'C1'",
        ).fetchone()
        names = [
            r[0]
            for r in conn.execute(
                "SELECT event_name FROM incident_events WHERE incident_id = %s ORDER BY event_time", (c1[0],)
            )
        ]
        actors = {r[0] for r in conn.execute("SELECT DISTINCT actor FROM audit_log")}
    assert c1[1] == "critical" and names == ["CreateUser", "AttachUserPolicy", "CreateAccessKey"]
    assert actors == {"system"}
    assert counts(db.owner_dsn) == {"incidents": 4, "incident_events": 7, "audit_log": 4}


def test_replaying_twice_adds_nothing(db, tmp_path):
    replay(FIXTURES / "scenario_attack.json", tmp_path)
    drain(tmp_path, db.app_dsn)
    before = counts(db.owner_dsn)
    replay(FIXTURES / "scenario_attack.json", tmp_path)  # new detector process -> same messages again
    assert drain(tmp_path, db.app_dsn) == {"duplicate": 4}
    assert counts(db.owner_dsn) == before


def test_benign_scenario_creates_no_incidents(db, tmp_path):
    replay(FIXTURES / "scenario_benign.json", tmp_path)
    assert drain(tmp_path, db.app_dsn) == {}
    assert counts(db.owner_dsn)["incidents"] == 0


@pytest.mark.parametrize(
    "fixture",
    [
        "single_r1_root_login.json",
        "single_r2_stop_logging.json",
        "single_r3_public_bucket.json",
        "single_r4_new_access_key.json",
        "single_r5_open_security_group.json",
        "scenario_c3_open_sg_then_instance.json",
        "malformed.json",
    ],
)
def test_every_fixture_twice_creates_no_duplicates(db, tmp_path, fixture):
    replay(FIXTURES / fixture, tmp_path)
    drain(tmp_path, db.app_dsn)
    first = counts(db.owner_dsn)
    replay(FIXTURES / fixture, tmp_path)
    drain(tmp_path, db.app_dsn)
    assert counts(db.owner_dsn) == first


def test_bad_messages_go_to_rejected_folder(db, tmp_path):
    (tmp_path / "garbage.json").write_text("{not json")
    (tmp_path / "wrong_version.json").write_text(json.dumps({"schema_version": 99}))
    (tmp_path / "no_events.json").write_text(json.dumps({"schema_version": 1, "events": []}))
    result = drain(tmp_path, db.app_dsn)
    assert result == {"rejected": 3}
    rejected = sorted(p.name for p in (tmp_path / "rejected").glob("*.json"))
    assert rejected == ["garbage.json", "no_events.json", "wrong_version.json"]
    reasons = (tmp_path / "rejected" / "wrong_version.json.reason.txt").read_text()
    assert "schema_version" in reasons
    assert counts(db.owner_dsn)["incidents"] == 0


def test_database_outage_leaves_message_for_retry(tmp_path, db):
    replay(FIXTURES / "single_r4_new_access_key.json", tmp_path)
    bad_dsn = db.app_dsn.replace("port=", "port=1") + " connect_timeout=2"  # unreachable port
    batch = process_batch(SpoolSource(tmp_path), bad_dsn)
    assert dict(batch) == {"retry": 1}
    assert len(list(tmp_path.glob("*.json"))) == 1  # still there
    assert drain(tmp_path, db.app_dsn) == {"inserted": 1}


def test_failed_insert_rolls_back_incident_and_audit(db, tmp_path):
    """A message whose event insert fails must leave neither incident nor audit row behind."""
    sink = SpoolSink(tmp_path)
    from detector.parser import parse_file
    from tests.unit.helpers import make_detector

    msg = make_detector().process_events(parse_file(FIXTURES / "single_r4_new_access_key.json"))[0].to_dict()
    msg["events"][0]["event_time"] = "2024-13-45T99:99:99Z"  # passes no validation -> rejected up front
    sink.publish(msg)
    assert drain(tmp_path, db.app_dsn) == {"rejected": 1}
    assert counts(db.owner_dsn) == {"incidents": 0, "incident_events": 0, "audit_log": 0}


def test_arrival_order_and_completing_event_are_stored(db, tmp_path):
    """scenario_attack.json delivers C1's steps as AttachUserPolicy, CreateAccessKey, CreateUser (late)."""
    replay(FIXTURES / "scenario_attack.json", tmp_path)
    drain(tmp_path, db.app_dsn)
    with psycopg.connect(db.owner_dsn) as conn:
        incident_id, completed_by = conn.execute(
            "SELECT id, completed_by_event_id FROM incidents WHERE rule_id = 'C1'"
        ).fetchone()
        rows = conn.execute(
            "SELECT event_name, arrival_rank FROM incident_events WHERE incident_id = %s ORDER BY event_time",
            (incident_id,),
        ).fetchall()
    assert rows == [("CreateUser", 3), ("AttachUserPolicy", 1), ("CreateAccessKey", 2)]
    assert completed_by == "aaaaaaaa-0000-4000-8000-000000000001"  # the CreateUser event id


def test_messages_without_arrival_fields_are_still_accepted(db, tmp_path):
    """Older detectors (or other producers) may omit the optional Part 10 fields."""
    replay(FIXTURES / "single_r4_new_access_key.json", tmp_path)
    for path in tmp_path.glob("*.json"):
        msg = json.loads(path.read_text())
        msg.pop("completed_by_event_id", None)
        for ev in msg["events"]:
            ev.pop("arrival_rank", None)
        path.write_text(json.dumps(msg))
    assert drain(tmp_path, db.app_dsn) == {"inserted": 1}
    with psycopg.connect(db.owner_dsn) as conn:
        assert conn.execute("SELECT arrival_rank FROM incident_events").fetchone() == (None,)


def test_suggested_changes_are_stored(db, tmp_path):
    replay(FIXTURES / "scenario_attack.json", tmp_path)
    drain(tmp_path, db.app_dsn)
    with psycopg.connect(db.owner_dsn) as conn:
        rows = dict(conn.execute("SELECT rule_id, suggested_changes FROM incidents").fetchall())
    assert rows["R2"] == []
    for rule in ("R4", "C1", "C2"):
        (suggestion,) = rows[rule]
        assert suggestion["target_user"] == "backup-svc"
        assert suggestion["target_access_key_id"] == "AKIAIOSFODNN7EXAMPLE"
        assert suggestion["source_event_id"] == "aaaaaaaa-0000-4000-8000-000000000003"


def test_message_with_a_bad_suggestion_is_rejected(db, tmp_path):
    replay(FIXTURES / "single_r4_new_access_key.json", tmp_path)
    (path,) = tmp_path.glob("*.json")
    msg = json.loads(path.read_text())
    msg["suggested_changes"][0]["target_user"] = "x'; DROP TABLE users; --"
    path.write_text(json.dumps(msg))
    assert drain(tmp_path, db.app_dsn) == {"rejected": 1}
