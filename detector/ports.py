"""Ports (Protocols) for every external dependency. Business logic never imports boto3."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from typing import Protocol

from detector.models import Event


class EventSource(Protocol):
    """Yields raw CloudTrail log files as (name, bytes)."""

    def read_logs(self) -> Iterator[tuple[str, bytes]]: ...


class DedupeStore(Protocol):
    """Atomic 'have we processed this event id?' check."""

    def seen_before(self, event_id: str) -> bool:
        """Return True if already seen; otherwise record it atomically and return False."""
        ...


class ChainStore(Protocol):
    """Per-principal store of events relevant to attack chains, keyed by event time."""

    def add(self, event: Event, ttl_seconds: int) -> None: ...

    def events_for(self, principal_arn: str) -> list[Event]:
        """Stored, unexpired events for the principal sorted by event time."""
        ...

    def purge_before(self, cutoff: datetime) -> None: ...


class IncidentSink(Protocol):
    """Where the detector publishes incident messages."""

    def publish(self, message: dict) -> None: ...


class IncidentSource(Protocol):
    """Where the app consumes incident messages from."""

    def receive(self, max_messages: int = 10) -> list[tuple[str, dict | str]]:
        """Return (receipt, body) pairs. ``body`` is a str if it could not be decoded."""
        ...

    def ack(self, receipt: str) -> None: ...

    def reject(self, receipt: str, reason: str) -> None: ...


class RuleStore(Protocol):
    """Where the active detection ruleset document lives (a file locally, a versioned S3 object in AWS)."""

    def load(self) -> dict | None:
        """The active ruleset document, or None if nothing has been published yet (use the bundled rules)."""
        ...

    def publish(self, doc: dict) -> str:
        """Make ``doc`` the active document; return a store-specific version id (S3 VersionId, file hash)."""
        ...


class Notifier(Protocol):
    """Human-facing alert channel."""

    def notify(self, subject: str, body: str) -> None: ...


class Remediator(Protocol):
    """Executes an approved remediation."""

    def deactivate_access_key(self, user_name: str, access_key_id: str) -> str:
        """Deactivate the key and return a human-readable result. Never deletes."""
        ...
