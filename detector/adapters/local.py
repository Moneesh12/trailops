"""Local (Phase 1) implementations of the ports."""

from __future__ import annotations

import json
import logging
import os
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

from detector.models import Event

log = logging.getLogger("trailops.local")


class LocalFileSource:
    """Reads CloudTrail log files (*.json, *.json.gz) from a folder or a single file."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def read_logs(self) -> Iterator[tuple[str, bytes]]:
        if self.path.is_file():
            files = [self.path]
        else:
            files = sorted([*self.path.glob("*.json"), *self.path.glob("*.json.gz")])
        for file in files:
            yield file.name, file.read_bytes()


class MemoryDedupeStore:
    """In-process dedupe store; ``seen_before`` is atomic under a lock."""

    def __init__(self) -> None:
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def seen_before(self, event_id: str) -> bool:
        with self._lock:
            if event_id in self._seen:
                return True
            self._seen.add(event_id)
            return False


class MemoryChainStore:
    """In-process per-principal event store with TTL measured in event time."""

    def __init__(self) -> None:
        self._events: dict[str, dict[str, Event]] = {}
        self._expiry: dict[str, datetime] = {}
        self._lock = threading.Lock()

    def add(self, event: Event, ttl_seconds: int) -> None:
        with self._lock:
            self._events.setdefault(event.principal_arn, {})[event.event_id] = event
            self._expiry[event.event_id] = event.event_time + timedelta(seconds=ttl_seconds)

    def events_for(self, principal_arn: str) -> list[Event]:
        with self._lock:
            events = list(self._events.get(principal_arn, {}).values())
        return sorted(events, key=lambda e: (e.event_time, e.event_id))

    def purge_before(self, cutoff: datetime) -> None:
        """Drop events whose TTL expired before ``cutoff``."""
        with self._lock:
            for principal, events in list(self._events.items()):
                for event_id in [i for i in events if self._expiry.get(i, cutoff) < cutoff]:
                    del events[event_id]
                    self._expiry.pop(event_id, None)
                if not events:
                    del self._events[principal]


class SpoolSink:
    """Writes each incident message to ``<spool>/<dedupe_key>.json`` atomically."""

    def __init__(self, spool_dir: Path) -> None:
        self.dir = Path(spool_dir)
        self.dir.mkdir(parents=True, exist_ok=True)

    def publish(self, message: dict) -> None:
        target = self.dir / f"{message['dedupe_key']}.json"
        tmp = self.dir / f".{message['dedupe_key']}.tmp"
        tmp.write_text(json.dumps(message, indent=2), encoding="utf-8")
        os.replace(tmp, target)


class SpoolSource:
    """Reads incident messages from the spool folder; bad ones go to ``rejected/``."""

    def __init__(self, spool_dir: Path) -> None:
        self.dir = Path(spool_dir)
        self.rejected_dir = self.dir / "rejected"
        self.dir.mkdir(parents=True, exist_ok=True)

    def receive(self, max_messages: int = 10) -> list[tuple[str, dict | str]]:
        out: list[tuple[str, dict | str]] = []
        for path in sorted(self.dir.glob("*.json"))[:max_messages]:
            try:
                body: dict | str = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                body = "<undecodable>"
            out.append((path.name, body))
        return out

    def ack(self, receipt: str) -> None:
        (self.dir / receipt).unlink(missing_ok=True)

    def reject(self, receipt: str, reason: str) -> None:
        self.rejected_dir.mkdir(parents=True, exist_ok=True)
        src = self.dir / receipt
        if src.exists():
            os.replace(src, self.rejected_dir / receipt)
        stamp = datetime.now(UTC).isoformat()
        (self.rejected_dir / f"{receipt}.reason.txt").write_text(f"{stamp} {reason}\n", encoding="utf-8")


class LogNotifier:
    """Notifier that just logs the alert."""

    def notify(self, subject: str, body: str) -> None:
        log.info("ALERT %s | %s", subject, body)


class LocalFileRuleStore:
    """Active ruleset document as a JSON file (``var/rules/active.json``), written atomically."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def load(self) -> dict | None:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None

    def publish(self, doc: dict) -> str:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)
        return str(doc.get("hash", ""))


class DirectoriesSource:
    """Several folders (and/or files) read as one ``EventSource``; missing paths are skipped."""

    def __init__(self, paths: list[Path]) -> None:
        self.paths = [Path(p) for p in paths]

    def read_logs(self) -> Iterator[tuple[str, bytes]]:
        for path in self.paths:
            if path.exists():
                yield from LocalFileSource(path).read_logs()
