"""Backtest corpus: past CloudTrail log files, read through the ``EventSource`` port and hashed.

Locally the corpus is ``var/corpus/``: ``tasks.py seed`` copies the test fixtures there and every replayed
file is archived there (content-addressed: ``<sha256>.json[.gz]``, so a file is stored once). In AWS the
same code reads the CloudTrail S3 bucket through ``S3Source``.

The corpus *hash* is the sha256 of the sorted list of unique file content hashes; events are processed in
that same order, so a backtest of the same corpus always sees the same events in the same order.
"""

from __future__ import annotations

import hashlib
import logging
import shutil
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from detector.models import Event
from detector.parser import ParseStats, parse_bytes
from detector.ports import EventSource

log = logging.getLogger("trailops.corpus")

MAX_FILES = 500
MAX_BYTES = 50 * 1024 * 1024
MAX_EVENTS = 100_000


class CorpusTooLargeError(ValueError):
    """The corpus exceeds the backtest limits."""


@dataclass(frozen=True)
class Corpus:
    """Parsed corpus: events in deterministic order plus counters and the corpus hash."""

    hash: str
    files: int
    records: int
    skipped: int
    events: tuple[Event, ...]

    def summary(self) -> dict:
        return {
            "hash": self.hash,
            "files": self.files,
            "records": self.records,
            "skipped": self.skipped,
            "events": len(self.events),
        }


def sha256(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def _unique_blobs(source: EventSource) -> list[tuple[str, bytes]]:
    """(sha256, bytes) for every distinct file, sorted by hash; enforces the size limits."""
    blobs: dict[str, bytes] = {}
    total = 0
    for _name, blob in source.read_logs():
        digest = sha256(blob)
        if digest in blobs:
            continue
        total += len(blob)
        if len(blobs) + 1 > MAX_FILES or total > MAX_BYTES:
            raise CorpusTooLargeError(
                f"corpus is larger than {MAX_FILES} files / {MAX_BYTES // (1024 * 1024)} MB"
            )
        blobs[digest] = blob
    return sorted(blobs.items())


def hash_of(digests: Iterable[str]) -> str:
    return sha256("\n".join(sorted(digests)).encode("utf-8"))


def corpus_hash(source: EventSource) -> str:
    """Hash only (no parsing): used to detect that the corpus changed since a backtest ran."""
    return hash_of(d for d, _ in _unique_blobs(source))


def load_corpus(source: EventSource) -> Corpus:
    """Read, hash and parse the corpus. Raises ``CorpusTooLargeError`` past the limits."""
    blobs = _unique_blobs(source)
    stats = ParseStats()
    events: list[Event] = []
    for _digest, blob in blobs:
        events.extend(parse_bytes(blob, stats))
        if len(events) > MAX_EVENTS:
            raise CorpusTooLargeError(f"corpus has more than {MAX_EVENTS} events")
    return Corpus(hash_of(d for d, _ in blobs), len(blobs), stats.total, stats.skipped, tuple(events))


def archive_blob(blob: bytes, original_name: str, dest_dir: Path) -> Path:
    """Store a log file in the archive under its content hash (idempotent)."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    suffix = ".json.gz" if original_name.endswith(".gz") or blob[:2] == b"\x1f\x8b" else ".json"
    target = dest_dir / f"{sha256(blob)}{suffix}"
    if not target.exists():
        tmp = target.with_suffix(".tmp")
        tmp.write_bytes(blob)
        tmp.replace(target)
    return target


def seed_corpus_from(folder: Path, dest_dir: Path) -> int:
    """Copy every ``*.json`` / ``*.json.gz`` in ``folder`` into the archive. Returns how many were new."""
    added = 0
    for path in sorted([*folder.glob("*.json"), *folder.glob("*.json.gz")]):
        before = {p.name for p in dest_dir.glob("*")} if dest_dir.exists() else set()
        target = archive_blob(path.read_bytes(), path.name, dest_dir)
        added += target.name not in before
    return added


def copy_tree(src: Path, dst: Path) -> None:  # pragma: no cover - small helper kept for scripts
    shutil.copytree(src, dst, dirs_exist_ok=True)
