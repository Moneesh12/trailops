"""Rule change management: drafts, backtests, atomic activation, publishing and sync status.

Everything that touches the database takes an open psycopg connection (the caller owns the transaction)
except ``publish_active``, which needs two short transactions around the external publish call.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from app.api.errors import ApiError, not_found
from app.db.audit import append_audit
from app.rules_repo import load_active_ruleset
from detector.backtest import BacktestTimeoutError, backtest
from detector.corpus import CorpusTooLargeError, corpus_hash, load_corpus
from detector.ports import EventSource, RuleStore
from detector.rules import RuleConfigError
from detector.rulesets import (
    Ruleset,
    bundled_ruleset,
    parse_rule,
    replace_rule,
    validate_proposed_rule,
)

log = logging.getLogger("trailops.rules")

# Serialises activations so two approvals can never interleave and silently invalidate each other's backtest.
RULES_LOCK_KEY = 7_265_300_002
# Incidents reported by the detector shortly after a publish may still use the old rules (cache TTL).
SYNC_GRACE = timedelta(seconds=120)

ConnectionFactory = Callable[[], AbstractContextManager[psycopg.Connection]]


@dataclass
class RuleServices:
    """Collaborators of the rule endpoints (injected so tests and AWS mode can swap them)."""

    rule_store: RuleStore
    corpus_source: EventSource
    backtest_timeout: float = 10.0


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- reads
def active_row(conn: psycopg.Connection, rule_id: str) -> dict[str, Any]:
    sql = "SELECT * FROM rule_versions WHERE rule_id = %s AND status = 'active'"
    row = conn.execute(sql, (rule_id,)).fetchone()
    if row is None:
        raise not_found("rule")
    return row


def version_row(conn: psycopg.Connection, version_id: int, lock: bool = False) -> dict[str, Any]:
    if lock:
        row = conn.execute("SELECT * FROM rule_versions WHERE id = %s FOR UPDATE", (version_id,)).fetchone()
    else:
        row = conn.execute("SELECT * FROM rule_versions WHERE id = %s", (version_id,)).fetchone()
    if row is None:
        raise not_found("rule version")
    return row


def latest_backtest(conn: psycopg.Connection, version_id: int) -> dict[str, Any] | None:
    sql = "SELECT * FROM rule_backtests WHERE rule_version_id = %s ORDER BY id DESC LIMIT 1"
    return conn.execute(sql, (version_id,)).fetchone()


def serialize_backtest(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "rule_version_id": row["rule_version_id"],
        "ran_by": row["ran_by"],
        "ran_at": row["ran_at"],
        "corpus_hash": row["corpus_hash"],
        "current_hash": row["current_hash"],
        "proposed_hash": row["proposed_hash"],
        **row["result"],
    }


# --------------------------------------------------------------------------- drafts and backtests
def check_proposal(rule_id: str, text: str, active_text: str) -> tuple[dict[str, Any], str]:
    """Validate proposed YAML (422 ``rule_invalid`` with the reason); reject a no-op proposal."""
    try:
        raw, canonical = validate_proposed_rule(rule_id, text, active_text)
    except RuleConfigError as exc:
        raise ApiError(422, "rule_invalid", str(exc)) from None
    active_canonical = validate_proposed_rule(rule_id, active_text, active_text)[1]
    if canonical == active_canonical:
        raise ApiError(422, "no_changes", "the proposed rule is identical to the active version")
    return raw, canonical


def create_or_reuse_draft(
    conn: psycopg.Connection, rule_id: str, raw: dict[str, Any], canonical: str, username: str
) -> tuple[dict[str, Any], bool]:
    """The author's existing draft with identical YAML, or a new draft with the next version number."""
    digest = sha256(canonical)
    existing = conn.execute(
        "SELECT * FROM rule_versions WHERE rule_id = %s AND status = 'draft' AND yaml_sha256 = %s "
        "AND created_by = %s ORDER BY version DESC LIMIT 1",
        (rule_id, digest, username),
    ).fetchone()
    if existing:
        return existing, False
    rule = parse_rule(raw)
    next_version = conn.execute(
        "SELECT COALESCE(MAX(version), 0) + 1 AS v FROM rule_versions WHERE rule_id = %s", (rule_id,)
    ).fetchone()["v"]
    row = conn.execute(
        "INSERT INTO rule_versions (rule_id, version, kind, yaml, yaml_sha256, enabled, severity, status, "
        "created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, 'draft', %s) RETURNING *",
        (
            rule_id, next_version, "chain" if "steps" in raw else "single", canonical, digest,
            rule.enabled, rule.severity, username,
        ),
    ).fetchone()  # fmt: skip
    append_audit(
        conn, username, "rule.draft_created", f"rule:{rule_id}", None,
        {"version": next_version, "status": "draft", "yaml_sha256": digest}, "draft saved for backtest",
    )  # fmt: skip
    return row, True


def run_backtest(
    conn: psycopg.Connection,
    services: RuleServices,
    version: dict[str, Any],
    username: str,
    action: str,
) -> dict[str, Any]:
    """Backtest a draft against the active ruleset and the corpus; store the result and audit it."""
    current = load_active_ruleset(conn)
    proposed = replace_rule(current, version["rule_id"], version["yaml"], version["version"])
    try:
        corpus = load_corpus(services.corpus_source)
        if not corpus.events:
            raise ApiError(409, "corpus_empty", "the backtest corpus is empty: run `python tasks.py seed`")
        result = backtest(current, proposed, corpus, services.backtest_timeout)
    except CorpusTooLargeError as exc:
        raise ApiError(422, "corpus_too_large", str(exc)) from None
    except BacktestTimeoutError as exc:
        raise ApiError(408, "backtest_timeout", str(exc)) from None
    stored = {k: v for k, v in result.items() if k not in ("current_hash", "proposed_hash")}
    row = conn.execute(
        "INSERT INTO rule_backtests (rule_version_id, corpus_hash, current_hash, proposed_hash, result, "
        "ran_by) VALUES (%s, %s, %s, %s, %s, %s) RETURNING *",
        (version["id"], corpus.hash, current.hash, proposed.hash, Jsonb(stored), username),
    ).fetchone()
    append_audit(
        conn, username, action, f"rule:{version['rule_id']}", None,
        {
            "version": version["version"], "backtest_id": row["id"], "counts": result["counts"],
            "corpus_hash": corpus.hash, "current_hash": current.hash, "proposed_hash": proposed.hash,
        },
        "backtest before the rule change is proposed",
    )  # fmt: skip
    return row


# ----------------------------------------------------------------- activation (approval transaction)
def staleness(
    conn: psycopg.Connection, services: RuleServices, version: dict[str, Any], bt: dict[str, Any]
) -> list[str]:
    """Reasons the backtest no longer describes what approval would do (empty = fresh)."""
    reasons = []
    if corpus_hash(services.corpus_source) != bt["corpus_hash"]:
        reasons.append("the backtest corpus changed")
    current = load_active_ruleset(conn)
    if current.hash != bt["current_hash"]:
        reasons.append("the active ruleset changed")
    else:
        proposed = replace_rule(current, version["rule_id"], version["yaml"], version["version"])
        if proposed.hash != bt["proposed_hash"]:
            reasons.append("the proposed rule differs from the one that was backtested")
    return reasons


def activate_version(
    conn: psycopg.Connection,
    services: RuleServices,
    change: dict[str, Any],
    approver: str,
    reason: str,
) -> tuple[Ruleset, dict[str, Any]]:
    """Activate the change's draft and supersede the previous version. The caller commits (one transaction).

    Raises 409 ``backtest_missing`` / ``backtest_stale``. Returns the new active ruleset and the version row.
    """
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (RULES_LOCK_KEY,))
    version = version_row(conn, change["rule_version_id"], lock=True)
    if version["status"] != "draft":
        raise ApiError(409, "invalid_state", f"rule version is {version['status']}, not a draft")
    bt = None
    if change["backtest_id"]:
        bt = conn.execute("SELECT * FROM rule_backtests WHERE id = %s", (change["backtest_id"],)).fetchone()
    if bt is None:
        raise ApiError(409, "backtest_missing", "this rule change has no backtest: run a backtest first")
    reasons = staleness(conn, services, version, bt)
    if reasons:
        detail = "; ".join(reasons)
        raise ApiError(409, "backtest_stale", f"backtest is stale ({detail}): re-run the backtest")
    old = active_row(conn, version["rule_id"])
    conn.execute("UPDATE rule_versions SET status = 'superseded' WHERE id = %s", (old["id"],))
    conn.execute(
        "UPDATE rule_versions SET status = 'active', activated_by = %s, activated_at = now() WHERE id = %s",
        (approver, version["id"]),
    )
    conn.execute(
        "UPDATE rule_versions SET status = 'superseded' WHERE rule_id = %s AND status = 'draft' AND id <> %s",
        (version["rule_id"], version["id"]),
    )
    new_ruleset = load_active_ruleset(conn)
    append_audit(
        conn, approver, "rule.version_activated", f"rule:{version['rule_id']}",
        {"version": old["version"], "status": "active"},
        {
            "version": version["version"], "status": "active", "ruleset_hash": new_ruleset.hash,
            "previous_ruleset_hash": bt["current_hash"], "backtest_id": bt["id"],
            "corpus_hash": bt["corpus_hash"],
        },
        reason,
    )  # fmt: skip
    return new_ruleset, version


# --------------------------------------------------------------------------- publishing
def publish_active(
    connect: ConnectionFactory, store: RuleStore, actor: str, change_id: int | None = None
) -> dict[str, Any]:
    """Publish the active ruleset to the RuleStore and record the attempt (published or failed).

    The database already holds the approved version; a failed publish never undoes it. It is recorded and
    can be retried (``POST /api/rules/publish`` or ``python tasks.py publish-rules``).
    """
    with connect() as conn:
        ruleset = load_active_ruleset(conn)
    store_version, error = None, None
    try:
        store_version = store.publish(ruleset.doc)
    except Exception as exc:  # noqa: BLE001 - recorded, never raised: approval must not be lost
        error = f"{type(exc).__name__}: {exc}"[:500]
        log.warning("publishing ruleset %s failed: %s", ruleset.hash[:12], type(exc).__name__)
    status = "failed" if error else "published"
    with connect() as conn:
        row = conn.execute(
            "INSERT INTO rule_publications (ruleset_hash, change_id, status, store_version, error, actor) "
            "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id, created_at",
            (ruleset.hash, change_id, status, store_version, error, actor),
        ).fetchone()
        append_audit(
            conn, actor, f"rules.{'publish_failed' if error else 'published'}", "ruleset", None,
            {
                "ruleset_hash": ruleset.hash, "store_version": store_version, "error": error,
                "change_id": change_id,
            },
            error or "publish the active ruleset to the rule store",
        )  # fmt: skip
    return {
        "id": row["id"], "status": status, "ruleset_hash": ruleset.hash,
        "store_version": store_version, "error": error, "created_at": row["created_at"],
    }  # fmt: skip


# --------------------------------------------------------------------------- sync status (Rules screen)
def sync_status(conn: psycopg.Connection, now: datetime | None = None) -> dict[str, Any]:
    """Approved (active) ruleset vs what was published vs what the detector last reported in an incident."""
    active = load_active_ruleset(conn)
    pub = conn.execute(
        "SELECT id, ruleset_hash, status, store_version, error, actor, created_at FROM rule_publications "
        "ORDER BY id DESC LIMIT 1"
    ).fetchone()
    reported = conn.execute(
        "SELECT ruleset_hash, rule_id, rule_version, created_at FROM incidents "
        "WHERE ruleset_hash IS NOT NULL ORDER BY id DESC LIMIT 1"
    ).fetchone()

    state, warning, message = "in_sync", False, "The detector is running the approved rules."
    if pub is None:
        if active.hash == bundled_ruleset().hash:
            state = "bundled"
            message = "No rule change has been published; the detector uses the bundled (approved) rules."
            if reported is not None and reported["ruleset_hash"] != active.hash:
                state, warning = "mismatch", True
                message = (
                    f"Mismatch: nothing was published, but the detector last reported ruleset "
                    f"{reported['ruleset_hash'][:12]} instead of the approved {active.hash[:12]} "
                    "(a stale published ruleset file or store?)."
                )
        else:
            state, warning = "not_published", True
            message = "An approved ruleset exists but was never published: use Publish."
    elif pub["status"] == "failed":
        state, warning = "publish_failed", True
        message = (
            f"The last publish failed ({pub['error']}). "
            "The approved rules are NOT reaching the detector: retry the publish."
        )
    elif pub["ruleset_hash"] != active.hash:
        state, warning = "not_published", True
        message = "The approved ruleset differs from the last published one: use Publish."
    elif reported is None or reported["created_at"] < pub["created_at"] + SYNC_GRACE:
        state = "awaiting_report"
        message = (
            "Published. No incident has been reported since the cache delay, "
            "so the detector's version cannot be confirmed yet."
        )
    elif reported["ruleset_hash"] != active.hash:
        state, warning = "mismatch", True
        message = (
            f"Mismatch: the detector last reported ruleset {reported['ruleset_hash'][:12]} "
            f"(incident of {reported['rule_id']}, v{reported['rule_version']}) "
            f"but the approved ruleset is {active.hash[:12]}."
        )
    return {
        "state": state,
        "warning": warning,
        "message": message,
        "active_hash": active.hash,
        "publication": pub,
        "detector": reported,
    }


# --------------------------------------------------------------------------- wiring
def default_rule_services(settings: Any) -> RuleServices:
    """Rule store and backtest corpus for the configured mode (local files, or S3 in aws mode)."""
    from app.config import ROOT
    from detector.adapters.local import DirectoriesSource
    from detector.factory import CORPUS_DIR, local_rule_store

    if settings.trailops_mode == "local":
        return RuleServices(
            local_rule_store(ROOT), DirectoriesSource([ROOT / CORPUS_DIR]), settings.backtest_timeout_seconds
        )
    if not (settings.rules_bucket and settings.corpus_bucket):
        raise RuntimeError("aws mode needs RULES_BUCKET and CORPUS_BUCKET")
    from detector.adapters.aws import S3RuleStore, S3Source

    return RuleServices(
        S3RuleStore(settings.rules_bucket, settings.rules_key),
        S3Source(settings.corpus_bucket, settings.corpus_prefix),
        settings.backtest_timeout_seconds,
    )
