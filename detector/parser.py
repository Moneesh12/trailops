"""Parse CloudTrail log files into normalised Events. Never crashes on bad records."""

from __future__ import annotations

import gzip
import json
import logging
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from detector.models import Event, parse_time

log = logging.getLogger("trailops.parser")


@dataclass
class ParseStats:
    """Counters for one or more parsed files."""

    total: int = 0
    parsed: int = 0
    skipped: int = 0
    reasons: Counter[str] = field(default_factory=Counter)

    def skip(self, reason: str) -> None:
        self.skipped += 1
        self.reasons[reason] += 1
        log.warning("skipping record: %s", reason)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def parse_record(record: Any, stats: ParseStats | None = None) -> Event | None:
    """Normalise one CloudTrail record. Returns None (and counts a reason) if unusable."""
    stats = stats or ParseStats()
    if not isinstance(record, dict):
        stats.skip("record is not an object")
        return None
    event_id = _as_str(record.get("eventID"))
    if not event_id:
        stats.skip("missing eventID")
        return None
    event_name = _as_str(record.get("eventName"))
    if not event_name:
        stats.skip("missing eventName")
        return None
    raw_time = _as_str(record.get("eventTime"))
    if not raw_time:
        stats.skip("missing eventTime")
        return None
    try:
        event_time = parse_time(raw_time)
    except ValueError:
        stats.skip("invalid eventTime")
        return None
    identity = _as_dict(record.get("userIdentity"))
    account_id = _as_str(record.get("recipientAccountId")) or _as_str(identity.get("accountId"))
    return Event(
        event_id=event_id,
        event_time=event_time,
        event_name=event_name,
        event_source=_as_str(record.get("eventSource")),
        principal_arn=_as_str(identity.get("arn")),
        principal_type=_as_str(identity.get("type")),
        user_name=_as_str(identity.get("userName")),
        account_id=account_id,
        region=_as_str(record.get("awsRegion")),
        source_ip=_as_str(record.get("sourceIPAddress")),
        user_agent=_as_str(record.get("userAgent")),
        error_code=_as_str(record.get("errorCode")),
        request_parameters=_as_dict(record.get("requestParameters")),
        response_elements=_as_dict(record.get("responseElements")),
        raw=record,
    )


def parse_document(data: Any, stats: ParseStats | None = None) -> list[Event]:
    """Parse a decoded ``{"Records": [...]}`` document."""
    stats = stats or ParseStats()
    records = data.get("Records") if isinstance(data, dict) else None
    if not isinstance(records, list):
        stats.skip("document has no Records list")
        return []
    events: list[Event] = []
    for record in records:
        stats.total += 1
        event = parse_record(record, stats)
        if event is not None:
            stats.parsed += 1
            events.append(event)
    return events


def parse_bytes(blob: bytes, stats: ParseStats | None = None) -> list[Event]:
    """Parse raw file bytes (plain or gzipped JSON)."""
    stats = stats or ParseStats()
    try:
        if blob[:2] == b"\x1f\x8b":
            blob = gzip.decompress(blob)
        data = json.loads(blob.decode("utf-8"))
    except (OSError, EOFError, ValueError) as exc:
        stats.skip(f"unreadable file: {type(exc).__name__}")
        return []
    return parse_document(data, stats)


def parse_file(path: Path, stats: ParseStats | None = None) -> list[Event]:
    """Parse a CloudTrail log file from disk."""
    return parse_bytes(Path(path).read_bytes(), stats)
