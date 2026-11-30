"""Incident endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Query, Request

from app.api.deps import CurrentUser, current_user, db, paging
from app.api.errors import ApiError, not_found
from app.api.schemas import AssignBody, IncidentStatus, LinkProblemBody, NoteBody, Severity, StatusBody
from app.db.audit import append_audit
from app.sla import incident_sla, summarize
from app.workflows import InvalidTransitionError, check_transition
from detector.coverage import runbook_for, techniques_for

router = APIRouter(prefix="/incidents", tags=["incidents"])

_SELECT = (
    "SELECT i.id, i.rule_id, i.rule_type, i.severity, i.title, i.principal_arn, i.account_id, i.region, "
    "i.first_event_time, i.last_event_time, i.status, u.username AS assignee, i.problem_id, "
    "i.created_at, i.updated_at, i.completed_by_event_id, i.ruleset_hash, i.rule_version, "
    "t.acknowledged_at, t.resolved_at "
    "FROM incidents i LEFT JOIN users u ON u.id = i.assignee "
    "LEFT JOIN incident_timings t ON t.incident_id = i.id"
)


def _present(request: Request, row: dict) -> dict:
    """Add the SLA evaluation (computed now, from audit-derived timings)."""
    return {**row, "sla": incident_sla(row, request.app.state.sla_targets, datetime.now(UTC))}


@router.get("")
def list_incidents(
    request: Request,
    status: IncidentStatus | None = None,
    severity: Severity | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    _: CurrentUser = Depends(current_user),
) -> dict:
    """Newest first, optional status/severity filters, paged."""
    where: list[str] = []
    params: list[Any] = []
    if status:
        where.append("i.status = %s")
        params.append(status)
    if severity:
        where.append("i.severity = %s")
        params.append(severity)
    clause = f" WHERE {' AND '.join(where)}" if where else ""
    limit, offset = paging(page, page_size)
    with db(request) as conn:
        total = conn.execute(f"SELECT count(*) AS n FROM incidents i{clause}", params).fetchone()["n"]  # noqa: S608
        items = conn.execute(
            f"{_SELECT}{clause} ORDER BY i.created_at DESC, i.id DESC LIMIT %s OFFSET %s",  # noqa: S608
            [*params, limit, offset],
        ).fetchall()
    return {
        "items": [_present(request, r) for r in items],
        "page": page,
        "page_size": page_size,
        "total": total,
    }


def _load(conn: Any, incident_id: int, request: Request) -> dict:
    row = conn.execute(f"{_SELECT} WHERE i.id = %s", (incident_id,)).fetchone()  # noqa: S608
    if row is None:
        raise not_found("incident")
    return _present(request, row)


@router.get("/metrics")
def sla_metrics(request: Request, _: CurrentUser = Depends(current_user)) -> dict:
    """SLA counts and median times per severity, for all incidents (computed from the audit log)."""
    with db(request) as conn:
        rows = conn.execute(
            "SELECT i.severity, i.created_at, t.acknowledged_at, t.resolved_at "
            "FROM incidents i JOIN incident_timings t ON t.incident_id = i.id"
        ).fetchall()
    return summarize(rows, request.app.state.sla_targets, datetime.now(UTC))


@router.get("/{incident_id}")
def get_incident(incident_id: int, request: Request, _: CurrentUser = Depends(current_user)) -> dict:
    """Incident with its events, notes and linked problem."""
    with db(request) as conn:
        incident = _load(conn, incident_id, request)
        events = conn.execute(
            "SELECT event_id, event_time, event_name, event_source, source_ip, user_agent, arrival_rank "
            "FROM incident_events WHERE incident_id = %s ORDER BY event_time, id",
            (incident_id,),
        ).fetchall()
        notes = conn.execute(
            "SELECT n.id, n.body, n.created_at, u.username AS author FROM incident_notes n "
            "JOIN users u ON u.id = n.author WHERE n.incident_id = %s ORDER BY n.created_at, n.id",
            (incident_id,),
        ).fetchall()
        problem = None
        if incident["problem_id"]:
            problem = conn.execute(
                "SELECT id, title, status FROM problems WHERE id = %s", (incident["problem_id"],)
            ).fetchone()
        extra = conn.execute(
            "SELECT suggested_changes FROM incidents WHERE id = %s", (incident_id,)
        ).fetchone()
        changes = conn.execute(
            "SELECT c.id, c.status, c.target_user, c.target_access_key_id, u.username AS proposed_by "
            "FROM changes c JOIN users u ON u.id = c.proposed_by WHERE c.incident_id = %s ORDER BY c.id",
            (incident_id,),
        ).fetchall()
    mitre = techniques_for(incident["rule_id"])
    return {
        **incident,
        "events": events,
        "notes": notes,
        "problem": problem,
        "mitre": mitre,
        "runbook": runbook_for(incident["rule_id"]),
        "suggested_changes": extra["suggested_changes"],
        "changes": changes,
    }


@router.post("/{incident_id}/status")
def change_status(
    incident_id: int, body: StatusBody, request: Request, user: CurrentUser = Depends(current_user)
) -> dict:
    """Move the incident through its workflow; invalid transitions return 409."""
    with db(request) as conn:
        row = conn.execute("SELECT status FROM incidents WHERE id = %s FOR UPDATE", (incident_id,)).fetchone()
        if row is None:
            raise not_found("incident")
        old = row["status"]
        try:
            check_transition("incident", old, body.status)
        except InvalidTransitionError as exc:
            raise ApiError(409, "invalid_transition", str(exc)) from None
        conn.execute(
            "UPDATE incidents SET status = %s, updated_at = now() WHERE id = %s", (body.status, incident_id)
        )
        append_audit(
            conn, user.username, "incident.status_changed", f"incident:{incident_id}",
            {"status": old}, {"status": body.status}, body.reason,
        )  # fmt: skip
        return _load(conn, incident_id, request)


@router.post("/{incident_id}/notes", status_code=201)
def add_note(
    incident_id: int, body: NoteBody, request: Request, user: CurrentUser = Depends(current_user)
) -> dict:
    with db(request) as conn:
        _load(conn, incident_id, request)
        note = conn.execute(
            "INSERT INTO incident_notes (incident_id, author, body) VALUES (%s, %s, %s) "
            "RETURNING id, body, created_at",
            (incident_id, user.id, body.body),
        ).fetchone()
        append_audit(
            conn, user.username, "incident.note_added", f"incident:{incident_id}", None,
            {"note_id": note["id"]}, "note added",
        )  # fmt: skip
    return {**note, "author": user.username}


@router.post("/{incident_id}/assign")
def assign(
    incident_id: int, body: AssignBody, request: Request, user: CurrentUser = Depends(current_user)
) -> dict:
    with db(request) as conn:
        current = conn.execute(
            "SELECT i.id, u.username AS assignee FROM incidents i LEFT JOIN users u ON u.id = i.assignee "
            "WHERE i.id = %s FOR UPDATE OF i",
            (incident_id,),
        ).fetchone()
        if current is None:
            raise not_found("incident")
        target = conn.execute(
            "SELECT id, username FROM users WHERE username = %s", (body.username,)
        ).fetchone()
        if target is None:
            raise not_found("user")
        conn.execute(
            "UPDATE incidents SET assignee = %s, updated_at = now() WHERE id = %s",
            (target["id"], incident_id),
        )
        append_audit(
            conn, user.username, "incident.assigned", f"incident:{incident_id}",
            {"assignee": current["assignee"]}, {"assignee": target["username"]}, "assignment",
        )  # fmt: skip
        return _load(conn, incident_id, request)


@router.post("/{incident_id}/problem")
def link_problem(
    incident_id: int, body: LinkProblemBody, request: Request, user: CurrentUser = Depends(current_user)
) -> dict:
    with db(request) as conn:
        current = conn.execute(
            "SELECT problem_id FROM incidents WHERE id = %s FOR UPDATE", (incident_id,)
        ).fetchone()
        if current is None:
            raise not_found("incident")
        if conn.execute("SELECT 1 FROM problems WHERE id = %s", (body.problem_id,)).fetchone() is None:
            raise not_found("problem")
        conn.execute(
            "UPDATE incidents SET problem_id = %s, updated_at = now() WHERE id = %s",
            (body.problem_id, incident_id),
        )
        append_audit(
            conn, user.username, "incident.problem_linked", f"incident:{incident_id}",
            {"problem_id": current["problem_id"]}, {"problem_id": body.problem_id}, "linked to problem",
        )  # fmt: skip
        return _load(conn, incident_id, request)
