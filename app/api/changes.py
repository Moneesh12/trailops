"""Change endpoints: propose, approve (four-eyes) and reject. Approval triggers the Remediator."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, Query, Request

from app.api.deps import CurrentUser, current_user, db, paging
from app.api.errors import ApiError, not_found
from app.api.schemas import ChangeCreateBody, ChangeStatus, DecisionBody
from app.db.audit import append_audit
from app.workflows import FourEyesError, InvalidTransitionError, check_can_decide, check_transition

log = logging.getLogger("trailops.changes")
router = APIRouter(prefix="/changes", tags=["changes"])

_SELECT = (
    "SELECT c.id, c.incident_id, c.problem_id, c.action_type, c.target_user, c.target_access_key_id, "
    "c.justification, c.status, p.username AS proposed_by, d.username AS decided_by, c.decision_reason, "
    "c.executed_at, c.result, c.created_at, c.updated_at FROM changes c "
    "JOIN users p ON p.id = c.proposed_by LEFT JOIN users d ON d.id = c.decided_by"
)


def _load(conn: Any, change_id: int) -> dict:
    row = conn.execute(f"{_SELECT} WHERE c.id = %s", (change_id,)).fetchone()  # noqa: S608
    if row is None:
        raise not_found("change")
    return row


@router.get("")
def list_changes(
    request: Request,
    status: ChangeStatus | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    _: CurrentUser = Depends(current_user),
) -> dict:
    where, params = ("WHERE c.status = %s", [status]) if status else ("", [])
    limit, offset = paging(page, page_size)
    with db(request) as conn:
        total = conn.execute(f"SELECT count(*) AS n FROM changes c {where}", params).fetchone()["n"]  # noqa: S608
        items = conn.execute(
            f"{_SELECT} {where} ORDER BY c.created_at DESC, c.id DESC LIMIT %s OFFSET %s",  # noqa: S608
            [*params, limit, offset],
        ).fetchall()
    return {"items": items, "page": page, "page_size": page_size, "total": total}


@router.post("", status_code=201)
def propose_change(
    body: ChangeCreateBody, request: Request, user: CurrentUser = Depends(current_user)
) -> dict:
    with db(request) as conn:
        if (
            body.incident_id
            and conn.execute("SELECT 1 FROM incidents WHERE id = %s", (body.incident_id,)).fetchone() is None
        ):
            raise not_found("incident")
        if (
            body.problem_id
            and conn.execute("SELECT 1 FROM problems WHERE id = %s", (body.problem_id,)).fetchone() is None
        ):
            raise not_found("problem")
        row = conn.execute(
            "INSERT INTO changes (incident_id, problem_id, action_type, target_user, target_access_key_id, "
            "justification, proposed_by) VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (
                body.incident_id, body.problem_id, body.action_type, body.target_user,
                body.target_access_key_id, body.justification, user.id,
            ),
        ).fetchone()  # fmt: skip
        append_audit(
            conn, user.username, "change.proposed", f"change:{row['id']}", None,
            {
                "action_type": body.action_type, "target_user": body.target_user,
                "target_access_key_id": body.target_access_key_id, "status": "proposed",
            },
            body.justification,
        )  # fmt: skip
        return _load(conn, row["id"])


def _decide_checks(conn: Any, change_id: int, user: CurrentUser) -> dict:
    """Lock the change and enforce existence, four-eyes and status. Returns the locked row."""
    row = conn.execute(
        "SELECT c.id, c.status, p.username AS proposer FROM changes c JOIN users p ON p.id = c.proposed_by "
        "WHERE c.id = %s FOR UPDATE OF c",
        (change_id,),
    ).fetchone()
    if row is None:
        raise not_found("change")
    try:
        check_can_decide(user.role, user.username, row["proposer"])
    except FourEyesError as exc:
        raise ApiError(403, "four_eyes_violation", str(exc)) from None
    return row


def _require_manager(user: CurrentUser) -> None:
    if user.role != "manager":
        raise ApiError(403, "forbidden", "only a manager can approve or reject changes")


@router.post("/{change_id}/approve")
def approve_change(
    change_id: int, body: DecisionBody, request: Request, user: CurrentUser = Depends(current_user)
) -> dict:
    """Approve, then execute via the Remediator. Approval is committed before execution runs."""
    _require_manager(user)
    with db(request) as conn:
        row = _decide_checks(conn, change_id, user)
        try:
            check_transition("change", row["status"], "approved")
        except InvalidTransitionError as exc:
            raise ApiError(409, "invalid_transition", str(exc)) from None
        target = conn.execute(
            "UPDATE changes SET status = 'approved', decided_by = %s, decision_reason = %s, "
            "updated_at = now() WHERE id = %s RETURNING target_user, target_access_key_id",
            (user.id, body.reason, change_id),
        ).fetchone()
        append_audit(
            conn, user.username, "change.approved", f"change:{change_id}",
            {"status": "proposed"}, {"status": "approved"}, body.reason,
        )  # fmt: skip
    # Execution happens outside the approval transaction so the approval is never lost.
    try:
        result = request.app.state.remediator.deactivate_access_key(
            target["target_user"], target["target_access_key_id"]
        )
        final, message = "executed", str(result)
    except Exception as exc:  # noqa: BLE001 - any remediation failure is recorded, not raised
        log.warning("change %s execution failed: %s", change_id, type(exc).__name__)
        final, message = "failed", f"{type(exc).__name__}: {exc}"
    message = message[:2000]
    with db(request) as conn:
        conn.execute(
            "UPDATE changes SET status = %s, result = %s, "
            "executed_at = CASE WHEN %s = 'executed' THEN now() ELSE NULL END, updated_at = now() "
            "WHERE id = %s",
            (final, message, final, change_id),
        )
        append_audit(
            conn, "system", f"change.{final}", f"change:{change_id}",
            {"status": "approved"}, {"status": final, "result": message}, message,
        )  # fmt: skip
        return _load(conn, change_id)


@router.post("/{change_id}/reject")
def reject_change(
    change_id: int, body: DecisionBody, request: Request, user: CurrentUser = Depends(current_user)
) -> dict:
    _require_manager(user)
    with db(request) as conn:
        row = _decide_checks(conn, change_id, user)
        try:
            check_transition("change", row["status"], "rejected")
        except InvalidTransitionError as exc:
            raise ApiError(409, "invalid_transition", str(exc)) from None
        conn.execute(
            "UPDATE changes SET status = 'rejected', decided_by = %s, decision_reason = %s, "
            "updated_at = now() WHERE id = %s",
            (user.id, body.reason, change_id),
        )
        append_audit(
            conn, user.username, "change.rejected", f"change:{change_id}",
            {"status": "proposed"}, {"status": "rejected"}, body.reason,
        )  # fmt: skip
        return _load(conn, change_id)
