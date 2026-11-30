"""Change endpoints: propose, approve (four-eyes) and reject.

Two kinds of change: ``deactivate_access_key`` (approval runs the Remediator) and ``update_rule`` (approval
activates a backtested rule version atomically and publishes the ruleset; it never calls the Remediator).
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, Query, Request

from app.api.deps import CurrentUser, current_user, db, paging
from app.api.errors import ApiError, not_found
from app.api.schemas import ChangeBody, ChangeCreateBody, ChangeStatus, DecisionBody, RuleChangeBody
from app.db.audit import append_audit
from app.rules_repo import load_active_ruleset
from app.rules_service import (
    RuleServices,
    activate_version,
    latest_backtest,
    publish_active,
    run_backtest,
    serialize_backtest,
    version_row,
)
from app.workflows import FourEyesError, InvalidTransitionError, check_can_decide, check_transition

log = logging.getLogger("trailops.changes")
router = APIRouter(prefix="/changes", tags=["changes"])

_SELECT = (
    "SELECT c.id, c.incident_id, c.problem_id, c.action_type, c.target_user, c.target_access_key_id, "
    "c.justification, c.status, p.username AS proposed_by, d.username AS decided_by, c.decision_reason, "
    "c.executed_at, c.result, c.created_at, c.updated_at, c.rule_version_id, c.backtest_id, "
    "rv.rule_id, rv.version AS rule_version, rv.yaml AS proposed_yaml, rv.status AS rule_version_status, "
    "b.result AS backtest_result, b.ran_by AS backtest_ran_by, b.ran_at AS backtest_ran_at, "
    "b.corpus_hash, b.current_hash, b.proposed_hash FROM changes c "
    "JOIN users p ON p.id = c.proposed_by LEFT JOIN users d ON d.id = c.decided_by "
    "LEFT JOIN rule_versions rv ON rv.id = c.rule_version_id "
    "LEFT JOIN rule_backtests b ON b.id = c.backtest_id"
)


def _shape(row: dict) -> dict:
    """Group the backtest columns into one ``backtest`` object (None for remediation changes)."""
    row = dict(row)
    result = row.pop("backtest_result")
    ran_by, ran_at = row.pop("backtest_ran_by"), row.pop("backtest_ran_at")
    hashes = {k: row.pop(k) for k in ("corpus_hash", "current_hash", "proposed_hash")}
    row["backtest"] = (
        {"id": row["backtest_id"], "ran_by": ran_by, "ran_at": ran_at, **hashes, **result} if result else None
    )
    return row


def _services(request: Request) -> RuleServices:
    return request.app.state.rule_services


def _load(conn: Any, change_id: int) -> dict:
    row = conn.execute(f"{_SELECT} WHERE c.id = %s", (change_id,)).fetchone()  # noqa: S608
    if row is None:
        raise not_found("change")
    return _shape(row)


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
    return {"items": [_shape(i) for i in items], "page": page, "page_size": page_size, "total": total}


@router.post("", status_code=201)
def propose_change(body: ChangeBody, request: Request, user: CurrentUser = Depends(current_user)) -> dict:
    if isinstance(body, RuleChangeBody):
        return _propose_rule_change(body, request, user)
    return _propose_remediation(body, request, user)


def _propose_rule_change(body: RuleChangeBody, request: Request, user: CurrentUser) -> dict:
    """Submit a backtested draft as a change request (no remediation target, no incident)."""
    with db(request) as conn:
        version = version_row(conn, body.rule_version_id, lock=True)
        if version["status"] != "draft":
            raise ApiError(
                409, "invalid_state", f"rule version is {version['status']}: only a draft can be submitted"
            )
        if version["created_by"] != user.username:
            raise ApiError(403, "forbidden", "only the author of a draft can submit it as a change")
        bt = latest_backtest(conn, version["id"])
        if bt is None:
            raise ApiError(409, "backtest_missing", "run a backtest before submitting this rule change")
        if load_active_ruleset(conn).hash != bt["current_hash"]:
            raise ApiError(409, "backtest_stale", "the active ruleset changed since the backtest: re-run it")
        if conn.execute(
            "SELECT 1 FROM changes c JOIN rule_versions rv ON rv.id = c.rule_version_id "
            "WHERE rv.rule_id = %s AND c.action_type = 'update_rule' AND c.status = 'proposed'",
            (version["rule_id"],),
        ).fetchone():
            raise ApiError(409, "change_exists", f"rule {version['rule_id']} already has a proposed change")
        row = conn.execute(
            "INSERT INTO changes (action_type, rule_version_id, backtest_id, justification, proposed_by) "
            "VALUES ('update_rule', %s, %s, %s, %s) RETURNING id",
            (version["id"], bt["id"], body.justification, user.id),
        ).fetchone()
        counts = bt["result"]["counts"]
        append_audit(
            conn, user.username, "change.proposed", f"change:{row['id']}", None,
            {
                "action_type": "update_rule", "rule_id": version["rule_id"], "version": version["version"],
                "status": "proposed", "backtest_id": bt["id"], "counts": counts,
                "corpus_hash": bt["corpus_hash"], "current_hash": bt["current_hash"],
                "proposed_hash": bt["proposed_hash"],
            },
            body.justification,
        )  # fmt: skip
        return _load(conn, row["id"])


def _propose_remediation(body: ChangeCreateBody, request: Request, user: CurrentUser) -> dict:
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
    """Approve a change. Remediation changes run the Remediator after the approval commits; rule changes
    activate the backtested version atomically with the approval and then publish the ruleset."""
    _require_manager(user)
    with db(request) as conn:
        kind = conn.execute("SELECT action_type FROM changes WHERE id = %s", (change_id,)).fetchone()
    if kind is None:
        raise not_found("change")
    if kind["action_type"] == "update_rule":
        return _approve_rule_change(change_id, body, request, user)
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


def _approve_rule_change(change_id: int, body: DecisionBody, request: Request, user: CurrentUser) -> dict:
    """Approve + activate in ONE transaction (all audited), then publish (recorded as published/failed)."""
    services = _services(request)
    with db(request) as conn:
        row = _decide_checks(conn, change_id, user)
        try:
            check_transition("change", row["status"], "approved")
        except InvalidTransitionError as exc:
            raise ApiError(409, "invalid_transition", str(exc)) from None
        change = conn.execute(
            "SELECT id, rule_version_id, backtest_id FROM changes WHERE id = %s", (change_id,)
        ).fetchone()
        ruleset, version = activate_version(conn, services, change, user.username, body.reason)
        result = f"rule {version['rule_id']} version {version['version']} activated"
        conn.execute(
            "UPDATE changes SET status = 'executed', decided_by = %s, decision_reason = %s, result = %s, "
            "executed_at = now(), updated_at = now() WHERE id = %s",
            (user.id, body.reason, result, change_id),
        )
        append_audit(
            conn, user.username, "change.approved", f"change:{change_id}",
            {"status": "proposed"}, {"status": "approved"}, body.reason,
        )  # fmt: skip
        append_audit(
            conn, "system", "change.executed", f"change:{change_id}",
            {"status": "approved"}, {"status": "executed", "result": result, "ruleset_hash": ruleset.hash},
            result,
        )  # fmt: skip
    # The activation is committed. Publishing talks to an external store, so it happens afterwards and
    # its outcome (published or failed) is recorded; a failure never undoes the approval.
    outcome = publish_active(lambda: db(request), services.rule_store, "system", change_id)
    note = (
        f"published (version {outcome['store_version']})"
        if outcome["status"] == "published"
        else f"PUBLISH FAILED: {outcome['error']} (retry from the Rules screen)"
    )
    with db(request) as conn:
        conn.execute(
            "UPDATE changes SET result = %s, updated_at = now() WHERE id = %s",
            (f"{result}; {note}"[:2000], change_id),
        )
        return _load(conn, change_id)


@router.post("/{change_id}/backtest")
def rerun_backtest(change_id: int, request: Request, user: CurrentUser = Depends(current_user)) -> dict:
    """Re-run the backtest of a proposed rule change (after the corpus or the active rules changed)."""
    with db(request) as conn:
        change = conn.execute(
            "SELECT id, action_type, status, rule_version_id FROM changes WHERE id = %s FOR UPDATE",
            (change_id,),
        ).fetchone()
        if change is None:
            raise not_found("change")
        if change["action_type"] != "update_rule":
            raise ApiError(409, "invalid_state", "only rule changes have a backtest")
        if change["status"] != "proposed":
            raise ApiError(409, "invalid_transition", f"change is {change['status']}: its backtest is final")
        version = version_row(conn, change["rule_version_id"])
        bt = run_backtest(conn, _services(request), version, user.username, "change.backtest_rerun")
        conn.execute(
            "UPDATE changes SET backtest_id = %s, updated_at = now() WHERE id = %s", (bt["id"], change_id)
        )
        return {"change": _load(conn, change_id), "backtest": serialize_backtest(bt)}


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
        discarded = conn.execute(
            "UPDATE rule_versions SET status = 'superseded' WHERE status = 'draft' "
            "AND id = (SELECT rule_version_id FROM changes WHERE id = %s) RETURNING rule_id, version",
            (change_id,),
        ).fetchone()
        if discarded:  # a rejected rule change leaves no usable draft behind
            append_audit(
                conn, user.username, "rule.draft_discarded", f"rule:{discarded['rule_id']}",
                {"version": discarded["version"], "status": "draft"},
                {"version": discarded["version"], "status": "superseded"}, body.reason,
            )  # fmt: skip
        return _load(conn, change_id)
