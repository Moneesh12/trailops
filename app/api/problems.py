"""Problem endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request

from app.api.deps import CurrentUser, current_user, db, paging
from app.api.errors import ApiError, not_found
from app.api.schemas import ProblemCreateBody, ProblemStatusBody
from app.db.audit import append_audit
from app.workflows import InvalidTransitionError, check_transition

router = APIRouter(prefix="/problems", tags=["problems"])

_SELECT = (
    "SELECT p.id, p.title, p.root_cause, p.status, u.username AS created_by, p.created_at, p.updated_at, "
    "(SELECT count(*) FROM incidents i WHERE i.problem_id = p.id) AS incident_count "
    "FROM problems p JOIN users u ON u.id = p.created_by"
)


@router.get("")
def list_problems(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    _: CurrentUser = Depends(current_user),
) -> dict:
    limit, offset = paging(page, page_size)
    with db(request) as conn:
        total = conn.execute("SELECT count(*) AS n FROM problems").fetchone()["n"]
        items = conn.execute(
            f"{_SELECT} ORDER BY p.created_at DESC, p.id DESC LIMIT %s OFFSET %s", (limit, offset)
        ).fetchall()  # noqa: S608
    return {"items": items, "page": page, "page_size": page_size, "total": total}


@router.post("", status_code=201)
def create_problem(
    body: ProblemCreateBody, request: Request, user: CurrentUser = Depends(current_user)
) -> dict:
    with db(request) as conn:
        row = conn.execute(
            "INSERT INTO problems (title, root_cause, created_by) VALUES (%s, %s, %s) RETURNING id",
            (body.title, body.root_cause or None, user.id),
        ).fetchone()
        append_audit(
            conn, user.username, "problem.created", f"problem:{row['id']}", None,
            {"title": body.title, "status": "open"}, "problem created",
        )  # fmt: skip
        return conn.execute(f"{_SELECT} WHERE p.id = %s", (row["id"],)).fetchone()  # noqa: S608


@router.get("/{problem_id}")
def get_problem(problem_id: int, request: Request, _: CurrentUser = Depends(current_user)) -> dict:
    with db(request) as conn:
        problem = conn.execute(f"{_SELECT} WHERE p.id = %s", (problem_id,)).fetchone()  # noqa: S608
        if problem is None:
            raise not_found("problem")
        incidents = conn.execute(
            "SELECT id, rule_id, severity, title, status, created_at FROM incidents "
            "WHERE problem_id = %s ORDER BY created_at DESC, id DESC",
            (problem_id,),
        ).fetchall()
    return {**problem, "incidents": incidents}


@router.post("/{problem_id}/status")
def change_problem_status(
    problem_id: int, body: ProblemStatusBody, request: Request, user: CurrentUser = Depends(current_user)
) -> dict:
    """open -> root_cause_identified (needs a root cause) -> closed; others return 409."""
    with db(request) as conn:
        row = conn.execute(
            "SELECT status, root_cause FROM problems WHERE id = %s FOR UPDATE", (problem_id,)
        ).fetchone()
        if row is None:
            raise not_found("problem")
        try:
            check_transition("problem", row["status"], body.status)
        except InvalidTransitionError as exc:
            raise ApiError(409, "invalid_transition", str(exc)) from None
        root_cause = body.root_cause or row["root_cause"]
        if body.status == "root_cause_identified" and not (root_cause and root_cause.strip()):
            raise ApiError(422, "validation_error", "root_cause is required to identify the root cause")
        conn.execute(
            "UPDATE problems SET status = %s, root_cause = %s, updated_at = now() WHERE id = %s",
            (body.status, root_cause, problem_id),
        )
        append_audit(
            conn, user.username, "problem.status_changed", f"problem:{problem_id}",
            {"status": row["status"], "root_cause": row["root_cause"]},
            {"status": body.status, "root_cause": root_cause}, body.reason,
        )  # fmt: skip
        return conn.execute(f"{_SELECT} WHERE p.id = %s", (problem_id,)).fetchone()  # noqa: S608
