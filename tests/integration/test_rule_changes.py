from __future__ import annotations

import json

import psycopg
import pytest
import yaml

from detector.adapters.local import LocalFileRuleStore
from detector.replay import replay
from detector.rulesets import bundled_ruleset
from tests.conftest import FIXTURES

pytestmark = pytest.mark.integration


# ------------------------------------------------------------------ helpers
def get_yaml(client, h, rule_id: str) -> str:
    return client.get(f"/api/rules/{rule_id}", headers=h).json()["yaml"]


def edited(text: str, **changes) -> str:
    raw = yaml.safe_load(text)
    raw.update(changes)
    return yaml.safe_dump(raw, sort_keys=False)


def run_backtest(client, h, rule_id: str, text: str):
    return client.post(f"/api/rules/{rule_id}/backtest", json={"yaml": text}, headers=h)


def submit(client, h, version_id: int, justification: str = "tighten the rule"):
    body = {"action_type": "update_rule", "rule_version_id": version_id, "justification": justification}
    return client.post("/api/changes", json=body, headers=h)


def propose_rule_change(client, auth, rule_id="R4", who="analyst1", **changes) -> dict:
    """Edit + backtest + submit. Returns the created change."""
    h = auth(who)
    bt = run_backtest(client, h, rule_id, edited(get_yaml(client, h, rule_id), **changes))
    assert bt.status_code == 200, bt.text
    created = submit(client, h, bt.json()["version"]["id"])
    assert created.status_code == 201, created.text
    return created.json()


def approve(client, auth, change_id: int, who="manager1", reason="reviewed the backtest"):
    return client.post(f"/api/changes/{change_id}/approve", json={"reason": reason}, headers=auth(who))


def assert_error(resp, status: int, code: str):
    assert resp.status_code == status, resp.text
    assert resp.json()["error"]["code"] == code


def audit_actions(client, auth, entity: str) -> list[str]:
    items = client.get(f"/api/audit?entity={entity}&page_size=200", headers=auth("analyst1")).json()["items"]
    return [a["action"] for a in reversed(items)]


def db_rows(client, sql: str, params=()):
    with psycopg.connect(client.db.owner_dsn, row_factory=psycopg.rows.dict_row) as conn:
        return conn.execute(sql, params).fetchall()


# ------------------------------------------------------------------ list and detail
def test_rules_list_shows_active_versions_and_sync(client, auth):
    data = client.get("/api/rules", headers=auth("analyst1")).json()
    assert [r["rule_id"] for r in data["items"]] == ["C1", "C2", "C3", "R1", "R2", "R3", "R4", "R5"]
    assert {r["active_version"] for r in data["items"]} == {1}
    assert all(
        r["enabled"] and not r["coverage_gap"] and r["status_label"] == "enabled" for r in data["items"]
    )
    assert data["summary"] == {"total": 8, "enabled": 8, "disabled": 0}
    assert data["sync"]["state"] == "bundled" and not data["sync"]["warning"]
    assert data["sync"]["active_hash"] == bundled_ruleset().hash


def test_rule_detail_has_yaml_frozen_fields_and_history(client, auth):
    detail = client.get("/api/rules/R4", headers=auth("analyst1")).json()
    assert detail["active_version"] == 1 and detail["frozen_fields"] == ["id", "title", "mitre", "runbook"]
    assert yaml.safe_load(detail["yaml"])["id"] == "R4" and detail["pending_change_id"] is None
    assert [(v["version"], v["status"]) for v in detail["versions"]] == [(1, "active")]
    old = client.get("/api/rules/R4/versions/1", headers=auth("analyst1")).json()
    assert old["yaml"] == detail["yaml"]
    assert_error(client.get("/api/rules/R4/versions/9", headers=auth("analyst1")), 404, "not_found")
    assert_error(client.get("/api/rules/NOPE", headers=auth("analyst1")), 404, "not_found")


def test_rules_endpoints_require_auth(client):
    assert_error(client.get("/api/rules"), 401, "unauthorized")
    assert_error(client.post("/api/rules/R4/backtest", json={"yaml": "x"}), 401, "unauthorized")
    assert_error(client.post("/api/rules/publish", json={"reason": "x"}), 401, "unauthorized")


# ------------------------------------------------------------------ validation
@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"severity": "catastrophic"}, "bad severity"),
        ({"title": "Another title"}, "'title' cannot be changed"),
        ({"id": "R1"}, "must stay 'R4'"),
        ({"event_names": []}, "non-empty list"),
        ({"surprise": True}, "unknown keys"),
        ({"conditions": [{"regex": ".*"}]}, "unknown condition"),
    ],
)
def test_invalid_yaml_is_a_422_with_a_clear_error(client, auth, changes, message):
    h = auth("analyst1")
    resp = run_backtest(client, h, "R4", edited(get_yaml(client, h, "R4"), **changes))
    assert_error(resp, 422, "rule_invalid")
    assert message in resp.json()["error"]["message"]


@pytest.mark.parametrize(
    "text",
    [":\n  - [", "- a\n- list\n", "a: &x [1]\nb: *x\n", "a: !!python/object/apply:os.system ['id']\n"],
)
def test_unsafe_or_malformed_yaml_is_rejected(client, auth, text):
    assert_error(run_backtest(client, auth("analyst1"), "R4", text), 422, "rule_invalid")


def test_oversized_yaml_is_rejected_and_nothing_is_stored(client, auth):
    resp = run_backtest(client, auth("analyst1"), "R4", "x: " + "a" * 20000)
    assert_error(resp, 422, "validation_error")
    assert db_rows(client, "SELECT 1 FROM rule_versions WHERE status = 'draft'") == []


def test_identical_proposal_is_refused(client, auth):
    h = auth("analyst1")
    assert_error(run_backtest(client, h, "R4", get_yaml(client, h, "R4")), 422, "no_changes")


def test_backtest_of_unknown_rule_is_404(client, auth):
    assert_error(run_backtest(client, auth("analyst1"), "R99", "id: R99\n"), 404, "not_found")


# ------------------------------------------------------------------ drafts and backtests
def test_backtest_creates_a_draft_and_stores_the_result(client, auth):
    h = auth("analyst1")
    text = edited(get_yaml(client, h, "R4"), severity="critical")
    resp = run_backtest(client, h, "R4", text)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert (
        body["version"]["version"] == 2
        and body["version"]["status"] == "draft"
        and body["version"]["new_draft"]
    )
    bt = body["backtest"]
    assert bt["counts"]["changed"] >= 3 and bt["counts"]["added"] == bt["counts"]["removed"] == 0
    assert bt["examples"]["changed"][0]["changes"] == ["severity: medium -> critical"]
    assert len(bt["corpus_hash"]) == len(bt["current_hash"]) == len(bt["proposed_hash"]) == 64
    assert bt["current_hash"] == bundled_ruleset().hash and bt["proposed_hash"] != bt["current_hash"]
    assert audit_actions(client, auth, "rule:R4")[-2:] == ["rule.draft_created", "rule.backtest_run"]
    # the live rule is untouched
    assert client.get("/api/rules/R4", headers=h).json()["active_version"] == 1


def test_same_yaml_reuses_the_draft_and_new_yaml_makes_a_new_one(client, auth):
    h = auth("analyst1")
    base = get_yaml(client, h, "R4")
    first = run_backtest(client, h, "R4", edited(base, severity="high")).json()
    again = run_backtest(client, h, "R4", edited(base, severity="high")).json()
    other = run_backtest(client, h, "R4", edited(base, severity="critical")).json()
    assert first["version"]["id"] == again["version"]["id"] and not again["version"]["new_draft"]
    assert again["backtest"]["id"] != first["backtest"]["id"]  # every run is stored
    assert other["version"]["version"] == 3
    assert len(db_rows(client, "SELECT 1 FROM rule_backtests")) == 3


def test_disabling_a_rule_shows_removed_incidents(client, auth):
    h = auth("analyst1")
    bt = run_backtest(client, h, "R4", edited(get_yaml(client, h, "R4"), enabled=False)).json()["backtest"]
    assert bt["counts"]["removed"] == 4 and bt["counts"]["added"] == 0
    assert bt["by_rule"]["R4"]["removed"] == 4


def test_backtest_with_an_empty_corpus_is_refused(client, auth):
    for path in client.rule_services.corpus_source.paths[0].iterdir():
        path.unlink()
    h = auth("analyst1")
    resp = run_backtest(client, h, "R4", edited(get_yaml(client, h, "R4"), severity="high"))
    assert_error(resp, 409, "corpus_empty")


def test_backtest_timeout_is_reported(client, auth):
    client.rule_services.backtest_timeout = -1
    h = auth("analyst1")
    resp = run_backtest(client, h, "R4", edited(get_yaml(client, h, "R4"), severity="high"))
    assert_error(resp, 408, "backtest_timeout")
    assert db_rows(client, "SELECT 1 FROM rule_backtests") == []  # nothing stored; the draft rolled back


# ------------------------------------------------------------------ submitting a change
def test_submit_requires_a_backtest(client, auth):
    h = auth("analyst1")
    with psycopg.connect(client.db.owner_dsn) as conn:
        text = edited(get_yaml(client, h, "R4"), severity="high")
        vid = conn.execute(
            "INSERT INTO rule_versions (rule_id, version, kind, yaml, yaml_sha256, enabled, severity, "
            "status, created_by) VALUES ('R4', 2, 'single', %s, 'x', true, 'high', 'draft', 'analyst1') "
            "RETURNING id",
            (text,),
        ).fetchone()[0]
    assert_error(submit(client, h, vid), 409, "backtest_missing")


def test_only_the_author_can_submit_a_draft_and_only_drafts(client, auth):
    h = auth("analyst1")
    vid = run_backtest(client, h, "R4", edited(get_yaml(client, h, "R4"), severity="high")).json()["version"][
        "id"
    ]
    assert_error(submit(client, auth("analyst2"), vid), 403, "forbidden")
    created = submit(client, h, vid)
    assert created.status_code == 201
    assert_error(
        client.post(
            "/api/changes",
            json={"action_type": "update_rule", "rule_version_id": 99999, "justification": "x"},
            headers=h,
        ),
        404,
        "not_found",
    )
    active_id = db_rows(client, "SELECT id FROM rule_versions WHERE rule_id='R4' AND status='active'")[0][
        "id"
    ]
    assert_error(submit(client, h, active_id), 409, "invalid_state")


def test_submitted_change_carries_the_backtest_and_has_no_target(client, auth):
    change = propose_rule_change(client, auth, severity="high")
    assert change["action_type"] == "update_rule" and change["status"] == "proposed"
    assert change["rule_id"] == "R4" and change["rule_version"] == 2
    assert change["target_user"] is None and change["incident_id"] is None
    bt = change["backtest"]
    assert bt["counts"]["changed"] >= 3 and bt["corpus_hash"] and bt["ran_by"] == "analyst1"
    assert yaml.safe_load(change["proposed_yaml"])["severity"] == "high"
    listed = client.get("/api/changes", headers=auth("analyst1")).json()["items"][0]
    assert listed["backtest"]["counts"] == bt["counts"]
    assert "rule.version_activated" not in audit_actions(client, auth, f"change:{change['id']}")


def test_second_open_change_for_the_same_rule_is_refused(client, auth):
    h = auth("analyst1")
    propose_rule_change(client, auth, severity="high")
    vid = run_backtest(client, h, "R4", edited(get_yaml(client, h, "R4"), severity="critical")).json()[
        "version"
    ]["id"]
    assert_error(submit(client, h, vid), 409, "change_exists")


def test_remediation_changes_are_unaffected(client, auth, make_incident):
    iid = make_incident()["C1"]
    body = {
        "incident_id": iid, "action_type": "deactivate_access_key", "target_user": "backup-svc",
        "target_access_key_id": "AKIAIOSFODNN7EXAMPLE", "justification": "key",
    }  # fmt: skip
    created = client.post("/api/changes", json=body, headers=auth("analyst1"))
    assert (
        created.status_code == 201
        and created.json()["backtest"] is None
        and created.json()["rule_id"] is None
    )
    # a remediation change cannot carry rule fields
    assert_error(
        client.post("/api/changes", json={**body, "rule_version_id": 1}, headers=auth("analyst1")),
        422, "validation_error",
    )  # fmt: skip


# ------------------------------------------------------------------ four-eyes
def test_analyst_cannot_approve_a_rule_change(client, auth):
    change = propose_rule_change(client, auth, severity="high")
    assert_error(approve(client, auth, change["id"], "analyst2"), 403, "forbidden")
    assert client.get("/api/rules/R4", headers=auth("analyst1")).json()["active_version"] == 1


def test_manager_cannot_approve_their_own_rule_change(client, auth, remediator):
    change = propose_rule_change(client, auth, who="manager1", severity="high")
    assert_error(approve(client, auth, change["id"], "manager1"), 403, "four_eyes_violation")
    assert client.get("/api/rules/R4", headers=auth("analyst1")).json()["active_version"] == 1
    ok = approve(client, auth, change["id"], "manager2")  # a different manager can
    assert ok.status_code == 200 and ok.json()["status"] == "executed"
    assert remediator.calls == []  # rule changes never call the Remediator


# ------------------------------------------------------------------ approval = activation, atomic and audited
def test_approval_activates_the_version_audits_everything_and_publishes(client, auth, remediator):
    change = propose_rule_change(client, auth, severity="critical")
    resp = approve(client, auth, change["id"])
    assert resp.status_code == 200, resp.text
    done = resp.json()
    assert done["status"] == "executed" and done["decided_by"] == "manager1" and done["executed_at"]
    assert "rule R4 version 2 activated" in done["result"] and "published" in done["result"]
    h = auth("analyst1")
    detail = client.get("/api/rules/R4", headers=h).json()
    assert detail["active_version"] == 2 and yaml.safe_load(detail["yaml"])["severity"] == "critical"
    assert [(v["version"], v["status"]) for v in detail["versions"]] == [(2, "active"), (1, "superseded")]
    assert detail["versions"][0]["activated_by"] == "manager1"
    assert remediator.calls == []
    # exactly one active version per rule, and the others are untouched
    actives = db_rows(client, "SELECT rule_id, version FROM rule_versions WHERE status = 'active'")
    assert len(actives) == 8 and [a["version"] for a in actives if a["rule_id"] != "R4"] == [1] * 7
    # audit trail
    assert audit_actions(client, auth, f"change:{change['id']}") == [
        "change.proposed", "change.approved", "change.executed",
    ]  # fmt: skip
    rule_trail = audit_actions(client, auth, "rule:R4")
    assert rule_trail[-1] == "rule.version_activated" and "rule.backtest_run" in rule_trail
    assert audit_actions(client, auth, "ruleset")[-1] == "rules.published"
    audit = client.get("/api/audit?entity=rule:R4", headers=h).json()["items"][0]
    assert audit["action"] == "rule.version_activated" and audit["reason"] == "reviewed the backtest"
    assert audit["old_value"] == {"version": 1, "status": "active"}
    assert (
        audit["new_value"]["version"] == 2
        and audit["new_value"]["previous_ruleset_hash"] == bundled_ruleset().hash
    )
    # published document == the approved ruleset
    published = client.rule_services.rule_store.load()
    active_hash = client.get("/api/rules", headers=h).json()["sync"]["active_hash"]
    assert published["hash"] == active_hash and published["rules"]["R4"]["version"] == 2


def test_replay_reflects_the_new_rule_after_approval(client, auth, tmp_path):
    approve(client, auth, propose_rule_change(client, auth, severity="critical")["id"])
    store = client.rule_services.rule_store
    summary = replay(FIXTURES / "single_r4_new_access_key.json", tmp_path / "spool", store)
    assert summary["incidents"] == [("R4", "critical")]
    (message,) = (json.loads(p.read_text()) for p in (tmp_path / "spool").glob("*.json"))
    assert message["rule_version"] == 2 and message["ruleset_hash"] == store.load()["hash"]


def test_disabled_rule_is_flagged_as_a_coverage_gap(client, auth):
    approve(client, auth, propose_rule_change(client, auth, enabled=False)["id"])
    data = client.get("/api/rules", headers=auth("analyst1")).json()
    r4 = next(r for r in data["items"] if r["rule_id"] == "R4")
    assert (
        r4["enabled"] is False
        and r4["coverage_gap"] is True
        and r4["status_label"] == "disabled — coverage gap"
    )
    assert data["summary"] == {"total": 8, "enabled": 7, "disabled": 1}
    assert (
        client.get("/api/rules/R4", headers=auth("analyst1")).json()["status_label"]
        == "disabled — coverage gap"
    )


def test_activation_is_atomic_when_the_audit_write_fails(client, auth, monkeypatch):
    import app.rules_service as service

    change = propose_rule_change(client, auth, severity="critical")
    real = service.append_audit

    def failing(conn, actor, action, *args, **kwargs):
        if action == "rule.version_activated":
            raise RuntimeError("audit store down")
        return real(conn, actor, action, *args, **kwargs)

    monkeypatch.setattr(service, "append_audit", failing)
    with pytest.raises(RuntimeError, match="audit store down"):
        approve(client, auth, change["id"])
    monkeypatch.undo()
    assert (
        client.get("/api/rules/R4", headers=auth("analyst1")).json()["active_version"] == 1
    )  # v1 still active
    after = client.get("/api/changes", headers=auth("analyst1")).json()["items"][0]
    assert after["status"] == "proposed" and after["decided_by"] is None
    assert db_rows(client, "SELECT status FROM rule_versions WHERE rule_id='R4' AND version=2") == [
        {"status": "draft"}
    ]
    assert client.rule_services.rule_store.load() is None  # nothing was published
    assert "change.approved" not in audit_actions(client, auth, f"change:{change['id']}")


# ------------------------------------------------------------------ backtest freshness
def test_approval_is_refused_without_a_backtest(client, auth):
    h = auth("analyst1")
    change = propose_rule_change(client, auth, severity="high")
    with psycopg.connect(client.db.owner_dsn) as conn:
        conn.execute("UPDATE changes SET backtest_id = NULL WHERE id = %s", (change["id"],))
    resp = approve(client, auth, change["id"])
    assert_error(resp, 409, "backtest_missing")
    assert client.get("/api/rules/R4", headers=h).json()["active_version"] == 1
    assert client.get("/api/changes", headers=h).json()["items"][0]["status"] == "proposed"


def test_approval_is_refused_when_the_corpus_changed_and_a_rerun_fixes_it(client, auth):
    change = propose_rule_change(client, auth, severity="critical")
    new_file = client.rule_services.corpus_source.paths[0] / "new_activity.json"
    new_file.write_text((FIXTURES / "scenario_attack.json").read_text().replace("aaaaaaaa", "bbbbbbbb"))
    stale = approve(client, auth, change["id"])
    assert_error(stale, 409, "backtest_stale")
    assert "corpus changed" in stale.json()["error"]["message"]
    assert client.get("/api/rules/R4", headers=auth("analyst1")).json()["active_version"] == 1
    rerun = client.post(f"/api/changes/{change['id']}/backtest", headers=auth("analyst2"))
    assert rerun.status_code == 200 and rerun.json()["change"]["backtest"]["id"] != change["backtest"]["id"]
    assert rerun.json()["change"]["backtest"]["corpus_hash"] != change["backtest"]["corpus_hash"]
    assert approve(client, auth, change["id"]).status_code == 200
    assert "change.backtest_rerun" in audit_actions(client, auth, "rule:R4")


def test_approval_is_refused_when_another_rule_change_was_activated_first(client, auth):
    first = propose_rule_change(client, auth, "R4", severity="critical")
    second = propose_rule_change(client, auth, "R5", severity="critical")  # backtested against the same base
    assert approve(client, auth, first["id"]).status_code == 200
    stale = approve(client, auth, second["id"], "manager2")
    assert_error(stale, 409, "backtest_stale")
    assert "active ruleset changed" in stale.json()["error"]["message"]
    assert client.get("/api/rules/R5", headers=auth("analyst1")).json()["active_version"] == 1
    assert client.post(f"/api/changes/{second['id']}/backtest", headers=auth("analyst1")).status_code == 200
    ok = approve(client, auth, second["id"], "manager2")
    assert ok.status_code == 200 and ok.json()["status"] == "executed"
    assert {
        r["rule_id"]: r["version"]
        for r in db_rows(
            client,
            "SELECT rule_id, version FROM rule_versions WHERE status='active' AND rule_id IN ('R4','R5')",
        )
    } == {"R4": 2, "R5": 2}


def test_submit_is_refused_when_the_backtest_is_already_stale(client, auth):
    h = auth("analyst1")
    vid = run_backtest(client, h, "R5", edited(get_yaml(client, h, "R5"), severity="critical")).json()[
        "version"
    ]["id"]
    approve(client, auth, propose_rule_change(client, auth, "R4", severity="critical")["id"])
    assert_error(submit(client, h, vid), 409, "backtest_stale")


def test_rerun_backtest_endpoint_rules(client, auth, make_incident):
    change = propose_rule_change(client, auth, severity="high")
    assert_error(client.post("/api/changes/99999/backtest", headers=auth("analyst1")), 404, "not_found")
    approve(client, auth, change["id"])
    assert_error(
        client.post(f"/api/changes/{change['id']}/backtest", headers=auth("analyst1")),
        409,
        "invalid_transition",
    )
    iid = make_incident()["C1"]
    remediation = client.post(
        "/api/changes",
        json={"incident_id": iid, "action_type": "deactivate_access_key", "target_user": "backup-svc",
              "target_access_key_id": "AKIAIOSFODNN7EXAMPLE", "justification": "key"},
        headers=auth("analyst1"),
    ).json()  # fmt: skip
    assert_error(
        client.post(f"/api/changes/{remediation['id']}/backtest", headers=auth("analyst1")),
        409,
        "invalid_state",
    )


# ------------------------------------------------------------------ reject and rollback
def test_rejected_rule_change_discards_its_draft(client, auth):
    change = propose_rule_change(client, auth, severity="high")
    resp = client.post(
        f"/api/changes/{change['id']}/reject", json={"reason": "not convinced"}, headers=auth("manager1")
    )
    assert resp.status_code == 200 and resp.json()["status"] == "rejected"
    assert db_rows(client, "SELECT status FROM rule_versions WHERE rule_id='R4' AND version=2") == [
        {"status": "superseded"}
    ]
    assert "rule.draft_discarded" in audit_actions(client, auth, "rule:R4")
    assert client.get("/api/rules/R4", headers=auth("analyst1")).json()["active_version"] == 1
    assert_error(approve(client, auth, change["id"], "manager2"), 409, "invalid_transition")


def test_rollback_is_a_new_change_with_its_own_backtest_and_approval(client, auth):
    h = auth("analyst1")
    original = get_yaml(client, h, "R4")
    approve(client, auth, propose_rule_change(client, auth, severity="critical")["id"])
    old = client.get("/api/rules/R4/versions/1", headers=h).json()["yaml"]
    assert old == original
    bt = run_backtest(client, h, "R4", old).json()
    assert bt["backtest"]["counts"]["changed"] >= 3  # rolling back changes the severity back
    created = submit(client, h, bt["version"]["id"], "roll back to version 1").json()
    assert approve(client, auth, created["id"], "manager2").status_code == 200
    detail = client.get("/api/rules/R4", headers=h).json()
    assert detail["active_version"] == bt["version"]["version"] == 3 and detail["yaml"] == original
    assert [(v["version"], v["status"]) for v in detail["versions"]] == [
        (3, "active"),
        (2, "superseded"),
        (1, "superseded"),
    ]


# ------------------------------------------------------------------ publish failure, retry and sync status
def test_failed_publish_is_recorded_and_can_be_retried(client, auth):
    store = client.rule_services.rule_store
    store.fail = True
    change = propose_rule_change(client, auth, severity="critical")
    resp = approve(client, auth, change["id"])
    assert resp.status_code == 200 and resp.json()["status"] == "executed"  # the approval is not lost
    assert "PUBLISH FAILED" in resp.json()["result"] and "rule store unavailable" in resp.json()["result"]
    assert client.get("/api/rules/R4", headers=auth("analyst1")).json()["active_version"] == 2
    sync = client.get("/api/rules", headers=auth("analyst1")).json()["sync"]
    assert sync["state"] == "publish_failed" and sync["warning"] and sync["publication"]["status"] == "failed"
    assert "rules.publish_failed" in audit_actions(client, auth, "ruleset")
    # analysts cannot retry; a manager can, once the store is back
    assert_error(
        client.post("/api/rules/publish", json={"reason": "retry"}, headers=auth("analyst1")),
        403,
        "forbidden",
    )
    store.fail = False
    retried = client.post("/api/rules/publish", json={"reason": "store is back"}, headers=auth("manager1"))
    assert retried.status_code == 200 and retried.json()["publication"]["status"] == "published"
    assert retried.json()["sync"]["state"] == "awaiting_report" and not retried.json()["sync"]["warning"]
    assert store.load()["rules"]["R4"]["version"] == 2
    assert [r["status"] for r in db_rows(client, "SELECT status FROM rule_publications ORDER BY id")] == [
        "failed",
        "published",
    ]


def insert_incident(client, ruleset_hash: str, rule_id="R4", rule_version=1, minutes_from_now=10):
    with psycopg.connect(client.db.owner_dsn) as conn:
        conn.execute(
            "INSERT INTO incidents (dedupe_key, rule_id, rule_type, severity, title, principal_arn, "
            "first_event_time, last_event_time, ruleset_hash, rule_version, created_at) "
            "VALUES (%s, %s, 'single', 'medium', 't', 'p', now(), now(), %s, %s, "
            "now() + make_interval(mins => %s))",
            (
                f"k-{ruleset_hash[:6]}-{minutes_from_now}-{rule_id}",
                rule_id,
                ruleset_hash,
                rule_version,
                minutes_from_now,
            ),
        )


def test_sync_status_compares_approved_published_and_reported(client, auth):
    h = auth("analyst1")
    approve(client, auth, propose_rule_change(client, auth, severity="critical")["id"])
    sync = client.get("/api/rules", headers=h).json()["sync"]
    active_hash = sync["active_hash"]
    assert sync["state"] == "awaiting_report"  # published, no incident after the cache delay yet
    # an incident reported just after the publish may still be from the old cache: still waiting
    insert_incident(client, bundled_ruleset().hash, minutes_from_now=0)
    assert client.get("/api/rules", headers=h).json()["sync"]["state"] == "awaiting_report"
    # a later incident still on the OLD ruleset is a mismatch
    insert_incident(client, bundled_ruleset().hash, minutes_from_now=10)
    data = client.get("/api/rules", headers=h).json()
    assert data["sync"]["state"] == "mismatch" and data["sync"]["warning"]
    assert "approved ruleset is " + active_hash[:12] in data["sync"]["message"]
    r4 = next(r for r in data["items"] if r["rule_id"] == "R4")
    assert (
        r4["version_mismatch"]
        and r4["detector_last_reported"]["rule_version"] == 1
        and r4["active_version"] == 2
    )
    # an incident reported with the approved ruleset puts it back in sync
    insert_incident(client, active_hash, rule_version=2, minutes_from_now=20)
    data = client.get("/api/rules", headers=h).json()
    assert data["sync"]["state"] == "in_sync" and not data["sync"]["warning"]
    assert not next(r for r in data["items"] if r["rule_id"] == "R4")["version_mismatch"]


def test_never_published_approved_ruleset_warns(client, auth):
    change = propose_rule_change(client, auth, severity="critical")
    approve(client, auth, change["id"])
    with psycopg.connect(client.db.owner_dsn) as conn:
        conn.execute("UPDATE rule_publications SET ruleset_hash = %s", ("0" * 64,))
    sync = client.get("/api/rules", headers=auth("analyst1")).json()["sync"]
    assert sync["state"] == "not_published" and sync["warning"]


def test_pending_change_is_shown_on_the_rule(client, auth):
    change = propose_rule_change(client, auth, severity="high")
    h = auth("analyst1")
    r4 = next(r for r in client.get("/api/rules", headers=h).json()["items"] if r["rule_id"] == "R4")
    assert r4["pending_change_id"] == change["id"]
    assert client.get("/api/rules/R4", headers=h).json()["pending_change_id"] == change["id"]


def test_publish_cli_helper_records_publication_without_http(client, auth):
    from app.db.conn import connect
    from app.rules_service import publish_active

    outcome = publish_active(lambda: connect(client.db.owner_dsn), client.rule_services.rule_store, "system")
    assert outcome["status"] == "published" and outcome["ruleset_hash"] == bundled_ruleset().hash
    assert (
        LocalFileRuleStore(client.rule_services.rule_store.inner.path).load()["hash"]
        == outcome["ruleset_hash"]
    )


def test_unpublished_bundled_rules_but_detector_reports_another_ruleset_is_a_mismatch(client, auth):
    h = auth("analyst1")
    assert client.get("/api/rules", headers=h).json()["sync"]["state"] == "bundled"
    insert_incident(client, bundled_ruleset().hash, minutes_from_now=1)  # same ruleset: fine
    assert client.get("/api/rules", headers=h).json()["sync"]["state"] == "bundled"
    insert_incident(client, "f" * 64, rule_version=5, minutes_from_now=2)  # e.g. a stale published file
    sync = client.get("/api/rules", headers=h).json()["sync"]
    assert sync["state"] == "mismatch" and sync["warning"] and "nothing was published" in sync["message"]
