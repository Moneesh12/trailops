from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.config import load_yaml_config
from app.sla import SlaConfigError, evaluate, incident_sla, load_targets, summarize

T0 = datetime(2024, 5, 2, 10, 0, tzinfo=UTC)
ONES = {"critical": 1, "high": 1, "medium": 1, "low": 1}


def m(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


def targets():
    return load_targets(load_yaml_config()["sla"])


def test_repo_targets_load():
    t = targets()
    assert t.minutes("acknowledge", "critical") == 15
    assert t.minutes("resolve", "low") == 10080
    assert t.at_risk_ratio == 0.75


@pytest.mark.parametrize(
    "cfg",
    [
        None,
        {},
        {"acknowledge_minutes": {"critical": 15}, "resolve_minutes": {"critical": 60}},
        {"acknowledge_minutes": {**ONES, "critical": 0}, "resolve_minutes": ONES},
        {"acknowledge_minutes": {**ONES, "critical": 60}, "resolve_minutes": {**ONES, "critical": 30}},
        {"acknowledge_minutes": {**ONES, "critical": "15"}, "resolve_minutes": {**ONES, "critical": 60}},
        {"acknowledge_minutes": {**ONES, "critical": True}, "resolve_minutes": ONES},
        {"at_risk_ratio": 1.5, "acknowledge_minutes": ONES, "resolve_minutes": ONES},
    ],
)
def test_invalid_targets_rejected(cfg):
    with pytest.raises(SlaConfigError):
        load_targets(cfg)


@pytest.mark.parametrize(
    ("done", "now", "status"),
    [
        (m(15), m(100), "met"),  # exactly at the due time counts as met
        (m(14), m(100), "met"),
        (m(16), m(100), "breached"),
        (None, m(5), "on_track"),
        (None, m(11.25), "at_risk"),  # 75 % of 15 min
        (None, m(15), "at_risk"),  # due now, not yet past
        (None, m(15.02), "breached"),
    ],
)
def test_evaluate(done, now, status):
    result = evaluate(T0, done, 15, now, 0.75)
    assert result["status"] == status
    assert result["due_at"] == m(15)
    assert result["done_at"] == done


def test_elapsed_uses_completion_time_when_done():
    assert evaluate(T0, m(10), 15, m(500), 0.75)["elapsed_seconds"] == 600
    assert evaluate(T0, None, 15, m(5), 0.75)["elapsed_seconds"] == 300


def test_incident_sla_uses_severity_targets():
    row = {"severity": "high", "created_at": T0, "acknowledged_at": m(30), "resolved_at": None}
    sla = incident_sla(row, targets(), m(1200))
    assert sla["acknowledge"]["status"] == "met" and sla["acknowledge"]["target_minutes"] == 60
    assert sla["resolve"]["status"] == "at_risk" and sla["resolve"]["target_minutes"] == 1440


def test_summarize_counts_and_medians():
    rows = [
        {"severity": "critical", "created_at": T0, "acknowledged_at": m(10), "resolved_at": m(100)},
        {"severity": "critical", "created_at": T0, "acknowledged_at": m(20), "resolved_at": None},
        {"severity": "low", "created_at": T0, "acknowledged_at": None, "resolved_at": None},
    ]
    out = summarize(rows, targets(), m(30))
    crit = out["groups"]["critical"]
    assert crit["incidents"] == 2
    assert crit["acknowledge"] == {
        "met": 1,
        "breached": 1,
        "at_risk": 0,
        "on_track": 0,
        "median_minutes": 15.0,
    }
    assert crit["resolve"]["met"] == 1 and crit["resolve"]["on_track"] == 1
    assert crit["resolve"]["median_minutes"] == 100.0
    assert out["groups"]["low"]["acknowledge"]["on_track"] == 1
    assert out["groups"]["low"]["acknowledge"]["median_minutes"] is None
    assert out["groups"]["all"]["incidents"] == 3
    assert out["groups"]["medium"]["incidents"] == 0
    assert out["targets"]["acknowledge_minutes"]["critical"] == 15
