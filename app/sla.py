"""ITIL SLA evaluation (pure functions). Timings come from the audit log via the ``incident_timings`` view."""

from __future__ import annotations

import statistics
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
METRICS = ("acknowledge", "resolve")


class SlaConfigError(ValueError):
    """Invalid ``sla`` block in trailops.yaml."""


@dataclass(frozen=True)
class SlaTargets:
    """Target minutes per severity for each metric, plus the at-risk threshold (share of the target used)."""

    acknowledge: Mapping[str, int]
    resolve: Mapping[str, int]
    at_risk_ratio: float = 0.75

    def minutes(self, metric: str, severity: str) -> int:
        return (self.acknowledge if metric == "acknowledge" else self.resolve)[severity]


def load_targets(cfg: Mapping[str, Any] | None) -> SlaTargets:
    """Validate the ``sla`` block: positive integer minutes for every severity, resolve >= acknowledge."""
    if not isinstance(cfg, Mapping):
        raise SlaConfigError("trailops.yaml needs an 'sla' block")
    tables: dict[str, dict[str, int]] = {}
    for metric in METRICS:
        raw = cfg.get(f"{metric}_minutes")
        if not isinstance(raw, Mapping) or set(raw) != set(SEVERITIES):
            raise SlaConfigError(
                f"sla.{metric}_minutes needs exactly these severities: {', '.join(SEVERITIES)}"
            )
        for severity, value in raw.items():
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise SlaConfigError(f"sla.{metric}_minutes.{severity} must be a positive integer")
        tables[metric] = dict(raw)
    for severity in SEVERITIES:
        if tables["resolve"][severity] < tables["acknowledge"][severity]:
            raise SlaConfigError(f"sla: resolve target for {severity} is shorter than acknowledge")
    ratio = cfg.get("at_risk_ratio", 0.75)
    if not isinstance(ratio, (int, float)) or not 0 < ratio < 1:
        raise SlaConfigError("sla.at_risk_ratio must be between 0 and 1")
    return SlaTargets(tables["acknowledge"], tables["resolve"], float(ratio))


def evaluate(
    started: datetime, done: datetime | None, target_minutes: int, now: datetime, ratio: float
) -> dict:
    """SLA state of one metric.

    Finished: ``met`` if done at or before the due time, else ``breached``.
    Still open: ``breached`` once past due, ``at_risk`` once ``ratio`` of the target is used,
    else ``on_track``.
    """
    target = timedelta(minutes=target_minutes)
    due = started + target
    end = done or now
    elapsed = max(end - started, timedelta(0))
    if done is not None:
        status = "met" if done <= due else "breached"
    elif now > due:
        status = "breached"
    elif elapsed >= target * ratio:
        status = "at_risk"
    else:
        status = "on_track"
    return {
        "status": status,
        "target_minutes": target_minutes,
        "due_at": due,
        "done_at": done,
        "elapsed_seconds": int(elapsed.total_seconds()),
    }


def incident_sla(row: Mapping[str, Any], targets: SlaTargets, now: datetime) -> dict:
    """Both metrics for a row with ``severity``, ``created_at``, ``acknowledged_at`` and ``resolved_at``."""
    severity = row["severity"]
    return {
        metric: evaluate(
            row["created_at"],
            row["acknowledged_at" if metric == "acknowledge" else "resolved_at"],
            targets.minutes(metric, severity),
            now,
            targets.at_risk_ratio,
        )
        for metric in METRICS
    }


def summarize(rows: Iterable[Mapping[str, Any]], targets: SlaTargets, now: datetime) -> dict:
    """Counts per status and median completion time (minutes) per severity and overall, for each metric."""

    def empty() -> dict:
        return {
            m: {"met": 0, "breached": 0, "at_risk": 0, "on_track": 0, "median_minutes": None} for m in METRICS
        }

    groups: dict[str, dict] = {s: empty() for s in (*SEVERITIES, "all")}
    durations: dict[tuple[str, str], list[float]] = {}
    count = {s: 0 for s in (*SEVERITIES, "all")}
    for row in rows:
        sla = incident_sla(row, targets, now)
        for group in (row["severity"], "all"):
            count[group] += 1
            for metric in METRICS:
                groups[group][metric][sla[metric]["status"]] += 1
                if sla[metric]["done_at"] is not None:
                    durations.setdefault((group, metric), []).append(sla[metric]["elapsed_seconds"] / 60)
    for (group, metric), values in durations.items():
        groups[group][metric]["median_minutes"] = round(statistics.median(values), 1)
    return {
        "targets": {
            "acknowledge_minutes": dict(targets.acknowledge),
            "resolve_minutes": dict(targets.resolve),
        },
        "groups": {g: {"incidents": count[g], **groups[g]} for g in groups},
    }
