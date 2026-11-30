from __future__ import annotations

import psycopg
import pytest

from tests.integration.conftest import PASSWORDS

pytestmark = pytest.mark.integration

KEY = "AKIAIOSFODNN7EXAMPLE"


def change_body(incident_id: int, **over) -> dict:
    body = {
        "incident_id": incident_id,
        "action_type": "deactivate_access_key",
        "target_user": "backup-svc",
        "target_access_key_id": KEY,
        "justification": "key created by compromised admin",
    }
    body.update(over)
    return body


def assert_error(resp, status: int, code: str) -> None:
    assert resp.status_code == status, resp.text
    body = resp.json()
    assert set(body) == {"error"} and set(body["error"]) == {"code", "message"}
    assert body["error"]["code"] == code


# ------------------------------------------------------------------ health / auth
def test_health_needs_no_auth(client):
    assert client.get("/api/health").json() == {"status": "ok"}


def test_login_success_returns_jwt_and_audits(client):
    resp = client.post("/api/auth/login", json={"username": "analyst1", "password": PASSWORDS["analyst1"]})
    assert resp.status_code == 200
    data = resp.json()
    assert data["token_type"] == "bearer" and data["user"] == {"username": "analyst1", "role": "analyst"}
    headers = {"Authorization": f"Bearer {data['access_token']}"}
    assert client.get("/api/auth/me", headers=headers).json()["username"] == "analyst1"
    audit = client.get("/api/audit", headers=headers).json()["items"]
    assert [a["action"] for a in audit][0] == "login.success"


def test_login_failure_is_401_audited_and_leaks_nothing(client, auth):
    for username in ("analyst1", "nobody"):
        resp = client.post("/api/auth/login", json={"username": username, "password": "wrong"})
        assert_error(resp, 401, "invalid_credentials")
        assert resp.json()["error"]["message"] == "invalid username or password"
    items = client.get("/api/audit", headers=auth("manager1")).json()["items"]
    failures = [a for a in items if a["action"] == "login.failure"]
    assert {a["actor"] for a in failures} == {"analyst1", "nobody"}
    assert "wrong" not in str(items)


def test_login_rate_limit(client):
    for _ in range(5):
        assert (
            client.post("/api/auth/login", json={"username": "analyst1", "password": "bad"}).status_code
            == 401
        )
    assert_error(
        client.post("/api/auth/login", json={"username": "analyst1", "password": PASSWORDS["analyst1"]}),
        429,
        "rate_limited",
    )


def test_login_validation_error_shape(client):
    assert_error(client.post("/api/auth/login", json={"username": "a"}), 422, "validation_error")
    assert_error(
        client.post("/api/auth/login", json={"username": "a", "password": "b", "extra": 1}),
        422,
        "validation_error",
    )


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get", "/api/incidents"),
        ("get", "/api/incidents/1"),
        ("get", "/api/problems"),
        ("get", "/api/changes"),
        ("get", "/api/audit"),
        ("post", "/api/changes/1/approve"),
        ("post", "/api/incidents/1/status"),
    ],
)
def test_endpoints_require_auth(client, method, path):
    assert_error(getattr(client, method)(path), 401, "unauthorized")


def test_garbage_and_wrong_secret_tokens_rejected(client):
    import jwt

    assert_error(
        client.get("/api/incidents", headers={"Authorization": "Bearer garbage"}), 401, "unauthorized"
    )
    forged = jwt.encode(
        {"sub": "manager1", "role": "manager", "exp": 4102444800}, "other-secret-" * 4, algorithm="HS256"
    )
    assert_error(
        client.get("/api/incidents", headers={"Authorization": f"Bearer {forged}"}), 401, "unauthorized"
    )


def test_security_headers_cors_and_docs_local_only(client):
    resp = client.get("/api/health", headers={"Origin": "http://127.0.0.1:5173"})
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in resp.headers["content-security-policy"]
    assert resp.headers["access-control-allow-origin"] == "http://127.0.0.1:5173"
    evil = client.get("/api/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in evil.headers
    assert client.get("/api/docs").status_code == 200


def test_docs_disabled_outside_local_mode(seeded, rule_services):
    from fastapi.testclient import TestClient

    from app.config import Settings
    from app.main import create_app
    from app.remediation import FakeRemediator
    from tests.integration.conftest import TEST_JWT_SECRET

    settings = Settings(jwt_secret=TEST_JWT_SECRET, trailops_mode="aws", app_db_password="x")
    app = create_app(
        settings=settings, dsn=seeded.app_dsn, remediator=FakeRemediator(), rule_services=rule_services
    )
    with TestClient(app) as c:
        assert c.get("/api/docs").status_code == 404
        assert c.get("/api/openapi.json").status_code == 404


# ------------------------------------------------------------------ incidents
def test_incident_list_filters_paging_and_order(client, auth, make_incident):
    ids = make_incident("scenario_attack.json")  # R2, R4, C1, C2
    assert set(ids) == {"R2", "R4", "C1", "C2"}
    h = auth("analyst1")
    data = client.get("/api/incidents", headers=h).json()
    assert data["total"] == 4 and data["page"] == 1
    created = [i["created_at"] for i in data["items"]]
    assert created == sorted(created, reverse=True)
    crit = client.get("/api/incidents?severity=critical", headers=h).json()
    assert {i["rule_id"] for i in crit["items"]} == {"R2", "C1", "C2"}
    assert client.get("/api/incidents?status=investigating", headers=h).json()["total"] == 0
    page2 = client.get("/api/incidents?page=2&page_size=3", headers=h).json()
    assert len(page2["items"]) == 1 and page2["total"] == 4
    assert_error(client.get("/api/incidents?status=bogus", headers=h), 422, "validation_error")
    assert_error(client.get("/api/incidents?page=0", headers=h), 422, "validation_error")


def test_incident_detail_explains_arrival_order(client, auth, make_incident):
    ids = make_incident()  # scenario_attack.json, out of order
    detail = client.get(f"/api/incidents/{ids['C1']}", headers=auth("analyst1")).json()
    assert [(e["event_name"], e["arrival_rank"]) for e in detail["events"]] == [
        ("CreateUser", 3),
        ("AttachUserPolicy", 1),
        ("CreateAccessKey", 2),
    ]
    completing = next(e for e in detail["events"] if e["event_id"] == detail["completed_by_event_id"])
    assert completing["event_name"] == "CreateUser"


def test_incident_detail_has_suggestions_and_existing_changes(client, auth, make_incident):
    iid = make_incident()["C1"]
    h = auth("analyst1")
    detail = client.get(f"/api/incidents/{iid}", headers=h).json()
    (suggestion,) = detail["suggested_changes"]
    assert suggestion["action_type"] == "deactivate_access_key"
    assert (suggestion["target_user"], suggestion["target_access_key_id"]) == ("backup-svc", KEY)
    assert "created by compromised-admin" in suggestion["reason"]
    assert detail["changes"] == []
    body = {k: suggestion[k] for k in ("action_type", "target_user", "target_access_key_id")}
    created = client.post(
        "/api/changes", json={**body, "incident_id": iid, "justification": suggestion["reason"]}, headers=h
    )
    assert created.status_code == 201
    detail = client.get(f"/api/incidents/{iid}", headers=h).json()
    assert [(c["id"], c["status"], c["target_access_key_id"]) for c in detail["changes"]] == [
        (created.json()["id"], "proposed", KEY)
    ]


def test_incident_without_suggestions_returns_empty_list(client, auth, make_incident):
    iid = make_incident()["R2"]
    assert client.get(f"/api/incidents/{iid}", headers=auth("analyst1")).json()["suggested_changes"] == []


def test_incident_detail_includes_attack_techniques(client, auth, make_incident):
    ids = make_incident()
    detail = client.get(f"/api/incidents/{ids['C1']}", headers=auth("analyst1")).json()
    assert [t["id"] for t in detail["mitre"]] == ["T1136.003", "T1098.003", "T1098.001"]
    assert detail["mitre"][0]["url"] == "https://attack.mitre.org/techniques/T1136/003/"
    assert detail["mitre"][0]["tactics"] == ["Persistence"]


def test_incident_detail_has_events_notes_problem(client, auth, make_incident):
    ids = make_incident()
    h = auth("analyst1")
    detail = client.get(f"/api/incidents/{ids['C1']}", headers=h).json()
    assert [e["event_name"] for e in detail["events"]] == [
        "CreateUser",
        "AttachUserPolicy",
        "CreateAccessKey",
    ]
    assert detail["notes"] == [] and detail["problem"] is None and detail["severity"] == "critical"
    assert_error(client.get("/api/incidents/999999", headers=h), 404, "not_found")


def test_incident_workflow_with_reasons_and_audit(client, auth, make_incident):
    iid = make_incident()["C1"]
    h = auth("analyst1")
    url = f"/api/incidents/{iid}/status"
    assert_error(
        client.post(url, json={"status": "resolved", "reason": "skip"}, headers=h), 409, "invalid_transition"
    )
    assert_error(client.post(url, json={"status": "investigating"}, headers=h), 422, "validation_error")
    assert_error(
        client.post(url, json={"status": "investigating", "reason": "  "}, headers=h), 422, "validation_error"
    )
    assert (
        client.post(url, json={"status": "investigating", "reason": "starting triage"}, headers=h).json()[
            "status"
        ]
        == "investigating"
    )
    assert (
        client.post(url, json={"status": "resolved", "reason": "key disabled"}, headers=h).json()["status"]
        == "resolved"
    )
    assert (
        client.post(url, json={"status": "investigating", "reason": "reopen"}, headers=h).json()["status"]
        == "investigating"
    )
    client.post(url, json={"status": "resolved", "reason": "again"}, headers=h)
    assert (
        client.post(url, json={"status": "closed", "reason": "done"}, headers=h).json()["status"] == "closed"
    )
    assert_error(
        client.post(url, json={"status": "investigating", "reason": "nope"}, headers=h),
        409,
        "invalid_transition",
    )
    audit = client.get(f"/api/audit?entity=incident:{iid}", headers=h).json()["items"]
    changes = [a for a in audit if a["action"] == "incident.status_changed"]
    assert len(changes) == 5
    newest = changes[0]
    assert newest["old_value"] == {"status": "resolved"} and newest["new_value"] == {"status": "closed"}
    assert newest["actor"] == "analyst1" and newest["reason"] == "done"


def test_notes_assign_and_link_problem(client, auth, make_incident):
    iid = make_incident()["C2"]
    h = auth("analyst1")
    note = client.post(f"/api/incidents/{iid}/notes", json={"body": "checked CloudTrail"}, headers=h)
    assert note.status_code == 201 and note.json()["author"] == "analyst1"
    assert_error(
        client.post(f"/api/incidents/{iid}/notes", json={"body": ""}, headers=h), 422, "validation_error"
    )
    assert (
        client.post(f"/api/incidents/{iid}/assign", json={"username": "analyst2"}, headers=h).json()[
            "assignee"
        ]
        == "analyst2"
    )
    assert_error(
        client.post(f"/api/incidents/{iid}/assign", json={"username": "ghost"}, headers=h), 404, "not_found"
    )
    problem = client.post("/api/problems", json={"title": "Leaked admin keys"}, headers=h).json()
    linked = client.post(
        f"/api/incidents/{iid}/problem", json={"problem_id": problem["id"]}, headers=h
    ).json()
    assert linked["problem_id"] == problem["id"]
    assert_error(
        client.post(f"/api/incidents/{iid}/problem", json={"problem_id": 9999}, headers=h), 404, "not_found"
    )
    detail = client.get(f"/api/incidents/{iid}", headers=h).json()
    assert detail["problem"]["title"] == "Leaked admin keys" and len(detail["notes"]) == 1
    actions = {
        a["action"] for a in client.get(f"/api/audit?entity=incident:{iid}", headers=h).json()["items"]
    }
    assert {
        "incident.created",
        "incident.note_added",
        "incident.assigned",
        "incident.problem_linked",
    } <= actions


# ------------------------------------------------------------------ problems
def test_problem_lifecycle(client, auth, make_incident):
    h = auth("analyst1")
    created = client.post("/api/problems", json={"title": "Weak IAM hygiene"}, headers=h)
    assert created.status_code == 201
    pid = created.json()["id"]
    assert created.json()["status"] == "open" and created.json()["created_by"] == "analyst1"
    url = f"/api/problems/{pid}/status"
    assert_error(
        client.post(url, json={"status": "closed", "reason": "r"}, headers=h), 409, "invalid_transition"
    )
    assert_error(
        client.post(url, json={"status": "root_cause_identified", "reason": "r"}, headers=h),
        422,
        "validation_error",
    )
    ok = client.post(
        url,
        json={"status": "root_cause_identified", "root_cause": "shared admin creds", "reason": "found"},
        headers=h,
    )
    assert ok.json()["status"] == "root_cause_identified" and ok.json()["root_cause"] == "shared admin creds"
    assert (
        client.post(url, json={"status": "closed", "reason": "fixed"}, headers=h).json()["status"] == "closed"
    )
    iid = make_incident()["R4"]
    client.post(f"/api/incidents/{iid}/problem", json={"problem_id": pid}, headers=h)
    detail = client.get(f"/api/problems/{pid}", headers=h).json()
    assert [i["id"] for i in detail["incidents"]] == [iid] and detail["incident_count"] == 1
    listing = client.get("/api/problems", headers=h).json()
    assert listing["total"] == 1
    assert_error(client.get("/api/problems/9999", headers=h), 404, "not_found")


# ------------------------------------------------------------------ changes + four eyes
def propose(client, auth, iid, who="analyst1", **over):
    return client.post("/api/changes", json=change_body(iid, **over), headers=auth(who))


def test_propose_validation(client, auth, make_incident):
    iid = make_incident()["C1"]
    ok = propose(client, auth, iid)
    assert (
        ok.status_code == 201 and ok.json()["status"] == "proposed" and ok.json()["proposed_by"] == "analyst1"
    )
    assert_error(propose(client, auth, iid, action_type="delete_access_key"), 422, "validation_error")
    assert_error(propose(client, auth, iid, target_access_key_id="short"), 422, "validation_error")
    assert_error(propose(client, auth, iid, target_user="bad user; drop"), 422, "validation_error")
    assert_error(propose(client, auth, 99999), 404, "not_found")
    no_link = {k: v for k, v in change_body(iid).items() if k != "incident_id"}
    assert_error(client.post("/api/changes", json=no_link, headers=auth("analyst1")), 422, "validation_error")


def test_manager_approves_analysts_change_and_it_executes(client, auth, make_incident, remediator):
    iid = make_incident()["C1"]
    cid = propose(client, auth, iid).json()["id"]
    resp = client.post(
        f"/api/changes/{cid}/approve", json={"reason": "confirmed malicious"}, headers=auth("manager1")
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "executed" and body["decided_by"] == "manager1" and body["executed_at"]
    assert "FAKE" in body["result"]
    assert remediator.calls == [("backup-svc", KEY)]
    audit = client.get(f"/api/audit?entity=change:{cid}", headers=auth("analyst1")).json()["items"]
    assert [a["action"] for a in audit] == ["change.executed", "change.approved", "change.proposed"]
    assert audit[1]["reason"] == "confirmed malicious"
    assert client.get("/api/changes?status=executed", headers=auth("analyst1")).json()["total"] == 1


def test_four_eyes_manager_cannot_approve_or_reject_own_change(client, auth, make_incident, remediator):
    iid = make_incident()["C1"]
    cid = propose(client, auth, iid, who="manager1").json()["id"]
    h = auth("manager1")
    assert_error(
        client.post(f"/api/changes/{cid}/approve", json={"reason": "self"}, headers=h),
        403,
        "four_eyes_violation",
    )
    assert_error(
        client.post(f"/api/changes/{cid}/reject", json={"reason": "self"}, headers=h),
        403,
        "four_eyes_violation",
    )
    assert remediator.calls == []
    assert client.get("/api/changes", headers=h).json()["items"][0]["status"] == "proposed"
    ok = client.post(
        f"/api/changes/{cid}/approve", json={"reason": "second manager"}, headers=auth("manager2")
    )
    assert ok.status_code == 200 and ok.json()["status"] == "executed"


def test_analyst_cannot_approve_or_reject(client, auth, make_incident, remediator):
    iid = make_incident()["C1"]
    cid = propose(client, auth, iid).json()["id"]
    for who in ("analyst1", "analyst2"):
        for action in ("approve", "reject"):
            resp = client.post(f"/api/changes/{cid}/{action}", json={"reason": "x"}, headers=auth(who))
            assert_error(resp, 403, "forbidden")
    assert remediator.calls == []


def test_reject_flow_and_double_decision_conflicts(client, auth, make_incident, remediator):
    iid = make_incident()["C1"]
    cid = propose(client, auth, iid).json()["id"]
    h = auth("manager1")
    assert_error(client.post(f"/api/changes/{cid}/reject", json={}, headers=h), 422, "validation_error")
    rejected = client.post(f"/api/changes/{cid}/reject", json={"reason": "not needed"}, headers=h).json()
    assert rejected["status"] == "rejected" and rejected["decision_reason"] == "not needed"
    assert_error(
        client.post(f"/api/changes/{cid}/approve", json={"reason": "late"}, headers=h),
        409,
        "invalid_transition",
    )
    assert_error(client.post("/api/changes/99999/approve", json={"reason": "r"}, headers=h), 404, "not_found")
    cid2 = propose(client, auth, iid).json()["id"]
    client.post(f"/api/changes/{cid2}/approve", json={"reason": "ok"}, headers=h)
    assert_error(
        client.post(f"/api/changes/{cid2}/approve", json={"reason": "again"}, headers=h),
        409,
        "invalid_transition",
    )
    assert len(remediator.calls) == 1


def test_failed_execution_is_recorded_not_raised(seeded, auth_factory=None):
    from fastapi.testclient import TestClient

    from app.config import Settings
    from app.main import create_app
    from app.remediation import FakeRemediator, RemediationNotAllowedError
    from tests.integration.conftest import PASSWORDS, TEST_JWT_SECRET

    settings = Settings(jwt_secret=TEST_JWT_SECRET, trailops_mode="local", app_db_password="x")
    fake = FakeRemediator(fail_with=RemediationNotAllowedError("user not in allow-list"))
    with TestClient(create_app(settings=settings, dsn=seeded.app_dsn, remediator=fake)) as c:

        def token(u):
            r = c.post("/api/auth/login", json={"username": u, "password": PASSWORDS[u]})
            return {"Authorization": f"Bearer {r.json()['access_token']}"}

        with psycopg.connect(seeded.owner_dsn) as conn:
            conn.execute(
                "INSERT INTO incidents (dedupe_key, rule_id, rule_type, severity, title, principal_arn, "
                "first_event_time, last_event_time) VALUES ('k','R4','single','medium','t','p',now(),now())"
            )
        iid = 1
        cid = c.post("/api/changes", json=change_body(iid), headers=token("analyst1")).json()["id"]
        resp = c.post(f"/api/changes/{cid}/approve", json={"reason": "go"}, headers=token("manager1"))
        assert resp.status_code == 200
        assert resp.json()["status"] == "failed" and "RemediationNotAllowedError" in resp.json()["result"]
        assert resp.json()["decided_by"] == "manager1" and resp.json()["executed_at"] is None
        actions = [
            a["action"]
            for a in c.get(f"/api/audit?entity=change:{cid}", headers=token("analyst1")).json()["items"]
        ]
        assert actions == ["change.failed", "change.approved", "change.proposed"]


# ------------------------------------------------------------------ audit
def test_audit_paging_filter_and_gap_free(client, auth, make_incident):
    make_incident()
    h = auth("analyst1")
    everything = client.get("/api/audit?page_size=200", headers=h).json()
    seqs = [a["seq"] for a in everything["items"]]
    assert seqs == sorted(seqs, reverse=True)
    assert sorted(seqs) == list(range(1, everything["total"] + 1))
    page = client.get("/api/audit?page=2&page_size=2", headers=h).json()
    assert len(page["items"]) == 2 and page["total"] == everything["total"]
    assert client.get("/api/audit?entity=incident:nothing", headers=h).json()["total"] == 0


def test_sql_injection_attempts_are_inert(client, auth, make_incident):
    make_incident()
    h = auth("analyst1")
    assert client.get("/api/audit", params={"entity": "x' OR '1'='1"}, headers=h).json()["total"] == 0
    resp = client.post("/api/auth/login", json={"username": "' OR 1=1 --", "password": "x"})
    assert_error(resp, 401, "invalid_credentials")


def test_sql_injection_cannot_drop_tables(client, auth):
    auth("analyst1")
    with psycopg.connect(client.db.owner_dsn) as conn:
        assert conn.execute("SELECT count(*) FROM users").fetchone()[0] == 4


# ------------------------------------------------------------------ SLA (Part 13)
def _age(db, incident_id: int, minutes: int) -> None:
    """Make the incident look ``minutes`` old (owner connection; audit rows are not touched)."""
    with psycopg.connect(db.owner_dsn) as conn:
        conn.execute(
            "UPDATE incidents SET created_at = now() - make_interval(mins => %s) WHERE id = %s",
            (minutes, incident_id),
        )


def test_new_incident_sla_is_on_track(client, auth, make_incident):
    iid = make_incident()["C1"]  # critical: acknowledge 15 min, resolve 240 min
    sla = client.get(f"/api/incidents/{iid}", headers=auth("analyst1")).json()["sla"]
    assert sla["acknowledge"]["status"] == "on_track" and sla["acknowledge"]["target_minutes"] == 15
    assert sla["resolve"]["status"] == "on_track" and sla["resolve"]["done_at"] is None
    listed = client.get("/api/incidents", headers=auth("analyst1")).json()["items"]
    assert all("sla" in i for i in listed)


def test_sla_breach_at_risk_and_met_from_audit(client, auth, make_incident):
    ids = make_incident()
    h = auth("analyst1")
    _age(client.db, ids["C1"], 20)  # never acknowledged, 20 min > 15 -> breached
    _age(client.db, ids["R4"], 200)  # medium: 200 of 240 min used (83 %) -> at risk
    c1 = client.get(f"/api/incidents/{ids['C1']}", headers=h).json()["sla"]
    r4 = client.get(f"/api/incidents/{ids['R4']}", headers=h).json()["sla"]
    assert c1["acknowledge"]["status"] == "breached"
    assert r4["acknowledge"]["status"] == "at_risk"
    client.post(
        f"/api/incidents/{ids['R4']}/status", json={"status": "investigating", "reason": "t"}, headers=h
    )
    sla = client.get(f"/api/incidents/{ids['R4']}", headers=h).json()["sla"]
    assert sla["acknowledge"]["status"] == "met" and sla["acknowledge"]["done_at"] is not None


def test_reopen_restarts_the_resolve_clock(client, auth, make_incident):
    iid = make_incident()["R2"]
    h = auth("analyst1")
    url = f"/api/incidents/{iid}/status"
    for status in ("investigating", "resolved"):
        client.post(url, json={"status": status, "reason": status}, headers=h)
    assert client.get(f"/api/incidents/{iid}", headers=h).json()["sla"]["resolve"]["status"] == "met"
    client.post(url, json={"status": "investigating", "reason": "reopen"}, headers=h)
    sla = client.get(f"/api/incidents/{iid}", headers=h).json()["sla"]
    assert sla["resolve"]["done_at"] is None and sla["resolve"]["status"] == "on_track"
    client.post(url, json={"status": "resolved", "reason": "again"}, headers=h)
    client.post(url, json={"status": "closed", "reason": "done"}, headers=h)
    sla = client.get(f"/api/incidents/{iid}", headers=h).json()["sla"]
    assert sla["resolve"]["status"] == "met" and sla["resolve"]["done_at"] is not None


def test_sla_metrics_endpoint(client, auth, make_incident):
    ids = make_incident()  # 3 critical (R2, C1, C2) + 1 medium (R4)
    h = auth("analyst1")
    _age(client.db, ids["C2"], 30)
    client.post(
        f"/api/incidents/{ids['C1']}/status", json={"status": "investigating", "reason": "t"}, headers=h
    )
    data = client.get("/api/incidents/metrics", headers=h).json()
    crit = data["groups"]["critical"]
    assert crit["incidents"] == 3
    assert crit["acknowledge"]["met"] == 1 and crit["acknowledge"]["breached"] == 1
    assert crit["acknowledge"]["on_track"] + crit["acknowledge"]["at_risk"] == 1
    assert crit["acknowledge"]["median_minutes"] is not None
    assert data["groups"]["all"]["incidents"] == 4
    assert data["targets"]["resolve_minutes"]["critical"] == 240


def test_sla_metrics_require_auth(client):
    assert_error(client.get("/api/incidents/metrics"), 401, "unauthorized")


def test_incident_detail_includes_the_rule_runbook(client, auth, make_incident):
    iid = make_incident()["R2"]
    rb = client.get(f"/api/incidents/{iid}", headers=auth("analyst1")).json()["runbook"]
    assert "CloudTrail trail was stopped or deleted" in rb["summary"]
    assert rb["containment"][0].startswith("Manual: restart logging")
    assert rb["triage"] and isinstance(rb["false_positives"], list)
