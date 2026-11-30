"""Core records: normalised CloudTrail Event and the detector -> app IncidentMessage."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

SCHEMA_VERSION = 1
_HASH = re.compile(r"^[0-9a-f]{64}$")
SEVERITIES = ("low", "medium", "high", "critical")


def format_time(value: datetime) -> str:
    """Format a datetime as UTC ISO-8601 with a trailing Z (second precision)."""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value: str) -> datetime:
    """Parse an ISO-8601 timestamp into an aware UTC datetime. Raises ValueError if invalid."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


@dataclass(frozen=True)
class Event:
    """One normalised CloudTrail record."""

    event_id: str
    event_time: datetime
    event_name: str
    event_source: str = ""
    principal_arn: str = ""
    principal_type: str = ""
    user_name: str = ""
    account_id: str = ""
    region: str = ""
    source_ip: str = ""
    user_agent: str = ""
    error_code: str = ""
    request_parameters: dict[str, Any] = field(default_factory=dict)
    response_elements: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    # Sortable key for when the detector *received* the event (set by Detector.process_event).
    arrival: str = field(default="", compare=False)

    def summary(self) -> dict[str, str]:
        """Event fields carried inside an incident message."""
        return {
            "event_id": self.event_id,
            "event_time": format_time(self.event_time),
            "event_name": self.event_name,
            "event_source": self.event_source,
            "source_ip": self.source_ip,
            "user_agent": self.user_agent,
        }


def make_dedupe_key(rule_id: str, principal_arn: str, window_start: str) -> str:
    """sha256(rule_id|principal_arn|window_start)."""
    return hashlib.sha256(f"{rule_id}|{principal_arn}|{window_start}".encode()).hexdigest()


@dataclass(frozen=True)
class IncidentMessage:
    """Detector -> app message, schema_version 1."""

    rule_id: str
    rule_type: str
    severity: str
    title: str
    principal_arn: str
    account_id: str
    region: str
    first_event_time: str
    last_event_time: str
    window_start: str
    events: tuple[dict[str, str], ...]
    schema_version: int = SCHEMA_VERSION
    completed_by_event_id: str = ""
    suggested_changes: tuple[dict[str, str], ...] = ()
    ruleset_hash: str = ""
    rule_version: int = 0

    @property
    def dedupe_key(self) -> str:
        return make_dedupe_key(self.rule_id, self.principal_arn, self.window_start)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "dedupe_key": self.dedupe_key,
            "rule_id": self.rule_id,
            "rule_type": self.rule_type,
            "severity": self.severity,
            "title": self.title,
            "principal_arn": self.principal_arn,
            "account_id": self.account_id,
            "region": self.region,
            "first_event_time": self.first_event_time,
            "last_event_time": self.last_event_time,
            "events": list(self.events),
            **({"completed_by_event_id": self.completed_by_event_id} if self.completed_by_event_id else {}),
            **({"ruleset_hash": self.ruleset_hash} if self.ruleset_hash else {}),
            **({"rule_version": self.rule_version} if self.rule_version else {}),
            **(
                {"suggested_changes": [dict(s) for s in self.suggested_changes]}
                if self.suggested_changes
                else {}
            ),
        }


class InvalidMessageError(ValueError):
    """Raised when an incident message fails validation."""


_REQUIRED_STR = ("dedupe_key", "rule_id", "rule_type", "severity", "title", "principal_arn")
_OPTIONAL_STR = ("account_id", "region")
_REQUIRED_EVENT = ("event_id", "event_time", "event_name", "event_source", "source_ip", "user_agent")


def validate_message(data: Any) -> dict[str, Any]:
    """Validate an incident message dict (schema_version 1). Returns it or raises InvalidMessageError."""
    if not isinstance(data, dict):
        raise InvalidMessageError("message is not an object")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise InvalidMessageError(f"unsupported schema_version: {data.get('schema_version')!r}")
    for key in _REQUIRED_STR:
        if not isinstance(data.get(key), str) or not data[key]:
            raise InvalidMessageError(f"missing or invalid field: {key}")
    for key in _OPTIONAL_STR:
        if not isinstance(data.get(key), str):
            raise InvalidMessageError(f"missing or invalid field: {key}")
    if data["severity"] not in SEVERITIES:
        raise InvalidMessageError(f"invalid severity: {data['severity']!r}")
    if data["rule_type"] not in ("single", "chain"):
        raise InvalidMessageError(f"invalid rule_type: {data['rule_type']!r}")
    events = data.get("events")
    if not isinstance(events, list) or not events:
        raise InvalidMessageError("events must be a non-empty list")
    for ev in events:
        if not isinstance(ev, dict):
            raise InvalidMessageError("event entry is not an object")
        for key in _REQUIRED_EVENT:
            if not isinstance(ev.get(key), str):
                raise InvalidMessageError(f"event missing field: {key}")
        if not ev["event_id"] or not ev["event_time"]:
            raise InvalidMessageError("event needs event_id and event_time")
        rank = ev.get("arrival_rank")
        if rank is not None and (not isinstance(rank, int) or isinstance(rank, bool) or rank < 1):
            raise InvalidMessageError("arrival_rank must be a positive integer")
        try:
            parse_time(ev["event_time"])
        except ValueError as exc:
            raise InvalidMessageError("bad timestamp in event_time") from exc
    completed_by = data.get("completed_by_event_id")
    if completed_by is not None and (
        not isinstance(completed_by, str) or completed_by not in {ev["event_id"] for ev in events}
    ):
        raise InvalidMessageError("completed_by_event_id must name one of the incident's events")
    ruleset_hash = data.get("ruleset_hash")
    if ruleset_hash is not None and (not isinstance(ruleset_hash, str) or not _HASH.match(ruleset_hash)):
        raise InvalidMessageError("ruleset_hash must be a sha256 hex string")
    rule_version = data.get("rule_version")
    if rule_version is not None and (
        not isinstance(rule_version, int) or isinstance(rule_version, bool) or rule_version < 1
    ):
        raise InvalidMessageError("rule_version must be a positive integer")
    if "suggested_changes" in data:
        from detector.suggestions import validate_suggestions

        problem = validate_suggestions(data["suggested_changes"], {ev["event_id"] for ev in events})
        if problem:
            raise InvalidMessageError(problem)
    for key in ("first_event_time", "last_event_time"):
        value = data.get(key)
        if not isinstance(value, str):
            raise InvalidMessageError(f"missing or invalid field: {key}")
        try:
            parse_time(value)
        except ValueError as exc:
            raise InvalidMessageError(f"bad timestamp in {key}") from exc
    return data
