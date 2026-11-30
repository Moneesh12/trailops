"""Rules endpoints: list/detail (active versions), backtest of a proposed edit, publish (retry)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Request

from app.api.deps import CurrentUser, current_user, db
from app.api.errors import ApiError, not_found
from app.api.schemas import DecisionBody, RuleBacktestBody
from app.rules_repo import load_active_ruleset
from app.rules_service import (
    SYNC_GRACE,
    RuleServices,
    active_row,
    check_proposal,
    create_or_reuse_draft,
    publish_active,
    run_backtest,
    serialize_backtest,
    sync_status,
)
from detector.rulesets import FROZEN_FIELDS, parse_rule, parse_rule_yaml

router = APIRouter(prefix="/rules", tags=["rules"])

DISABLED_LABEL = "disabled — coverage gap"


def _services(request: Request) -> RuleServices:
    return request.app.state.rule_services


def _title(text: str) -> str:
    return parse_rule(parse_rule_yaml(text)).title


def _present(
    row: dict[str, Any], last: dict[str, Any] | None, pending: dict[str, Any] | None
) -> dict[str, Any]:
    """One rule as the API shows it: coverage-gap flag and the version the detector last reported."""
    disabled = not row["enabled"]
    mismatch = bool(
        last
        and last["rule_version"] is not None
        and last["rule_version"] != row["version"]
        and row["activated_at"] is not None
        and last["created_at"] > row["activated_at"] + SYNC_GRACE
    )
    return {
        "rule_id": row["rule_id"],
        "kind": row["kind"],
        "title": _title(row["yaml"]),
        "severity": row["severity"],
        "enabled": row["enabled"],
        "coverage_gap": disabled,
        "status_label": DISABLED_LABEL if disabled else "enabled",
        "active_version": row["version"],
        "version_id": row["id"],
        "activated_at": row["activated_at"],
        "created_by": row["created_by"],
        "detector_last_reported": (
            {"rule_version": last["rule_version"], "at": last["created_at"]} if last else None
        ),
        "version_mismatch": mismatch,
        "pending_change_id": pending["change_id"] if pending else None,
    }


@router.get("")
def list_rules(request: Request, _: CurrentUser = Depends(current_user)) -> dict:
    """Active version of every rule, disabled rules flagged as coverage gaps, and the publish/sync status."""
    with db(request) as conn:
        rows = conn.execute("SELECT * FROM rule_versions WHERE status = 'active' ORDER BY rule_id").fetchall()
        last = {
            r["rule_id"]: r
            for r in conn.execute(
                "SELECT DISTINCT ON (rule_id) rule_id, rule_version, ruleset_hash, created_at FROM incidents "
                "WHERE ruleset_hash IS NOT NULL ORDER BY rule_id, id DESC"
            ).fetchall()
        }
        pending = {
            r["rule_id"]: r
            for r in conn.execute(
                "SELECT rv.rule_id, min(c.id) AS change_id FROM changes c "
                "JOIN rule_versions rv ON rv.id = c.rule_version_id "
                "WHERE c.action_type = 'update_rule' AND c.status = 'proposed' GROUP BY rv.rule_id"
            ).fetchall()
        }
        sync = sync_status(conn)
    items = [_present(r, last.get(r["rule_id"]), pending.get(r["rule_id"])) for r in rows]
    return {
        "items": items,
        "summary": {
            "total": len(items),
            "enabled": sum(i["enabled"] for i in items),
            "disabled": sum(i["coverage_gap"] for i in items),
        },
        "sync": sync,
    }


@router.get("/{rule_id}")
def get_rule(rule_id: str, request: Request, _: CurrentUser = Depends(current_user)) -> dict:
    """Active version with its YAML, the editable/frozen field lists and the version history."""
    with db(request) as conn:
        row = active_row(conn, rule_id)
        versions = conn.execute(
            "SELECT id, version, status, created_by, created_at, activated_by, activated_at, severity, "
            "enabled FROM rule_versions WHERE rule_id = %s ORDER BY version DESC",
            (rule_id,),
        ).fetchall()
        pending = conn.execute(
            "SELECT c.id FROM changes c JOIN rule_versions rv ON rv.id = c.rule_version_id "
            "WHERE rv.rule_id = %s AND c.action_type = 'update_rule' AND c.status = 'proposed' LIMIT 1",
            (rule_id,),
        ).fetchone()
    return {
        "rule_id": rule_id,
        "kind": row["kind"],
        "title": _title(row["yaml"]),
        "active_version": row["version"],
        "yaml": row["yaml"],
        "enabled": row["enabled"],
        "coverage_gap": not row["enabled"],
        "status_label": DISABLED_LABEL if not row["enabled"] else "enabled",
        "frozen_fields": list(FROZEN_FIELDS),
        "versions": versions,
        "pending_change_id": pending["id"] if pending else None,
    }


@router.get("/{rule_id}/versions/{version}")
def get_version(rule_id: str, version: int, request: Request, _: CurrentUser = Depends(current_user)) -> dict:
    """One stored version (used to load an older version into the editor, e.g. for a rollback)."""
    with db(request) as conn:
        row = conn.execute(
            "SELECT id, rule_id, version, status, yaml, created_by, created_at, activated_at "
            "FROM rule_versions WHERE rule_id = %s AND version = %s",
            (rule_id, version),
        ).fetchone()
    if row is None:
        raise not_found("rule version")
    return row


@router.post("/{rule_id}/backtest")
def backtest_rule(
    rule_id: str, body: RuleBacktestBody, request: Request, user: CurrentUser = Depends(current_user)
) -> dict:
    """Validate the proposed YAML, save a draft version, and diff current vs proposed rules on the corpus."""
    with db(request) as conn:
        active = active_row(conn, rule_id)
        raw, canonical = check_proposal(rule_id, body.yaml, active["yaml"])
        version, created = create_or_reuse_draft(conn, rule_id, raw, canonical, user.username)
        bt = run_backtest(conn, _services(request), version, user.username, "rule.backtest_run")
        return {
            "version": {
                "id": version["id"],
                "version": version["version"],
                "status": version["status"],
                "created_by": version["created_by"],
                "new_draft": created,
            },
            "backtest": serialize_backtest(bt),
        }


@router.post("/publish")
def publish_rules(body: DecisionBody, request: Request, user: CurrentUser = Depends(current_user)) -> dict:
    """Retry publishing the approved ruleset to the rule store (managers only; idempotent)."""
    if user.role != "manager":
        raise ApiError(403, "forbidden", "only a manager can publish the ruleset")
    outcome = publish_active(lambda: db(request), _services(request).rule_store, user.username)
    with db(request) as conn:
        sync = sync_status(conn)
        load_active_ruleset(conn)
    return {"publication": outcome, "sync": sync, "requested_at": datetime.now(UTC)}
