"""Anchors: copies of the audit chain's head hash kept OUTSIDE the database.

A hash chain alone cannot catch someone who edits an entry and then recomputes every later hash. An anchor
``{seq, head_hash}`` written somewhere the database admin cannot rewrite makes that detectable: verification
compares the stored hash at each anchored ``seq`` with the anchor.

Port (``AnchorStore``) with two adapters, like the detector's ports:
- ``LocalAnchorStore``: one JSON file per anchor in ``var/anchors`` (local stand-in; a local file is not
  immutable, so this demonstrates the mechanism, not the protection).
- ``S3AnchorStore``: one object per anchor in a versioned bucket, optionally with S3 Object Lock retention.
  Reads use the EARLIEST version of each object, so a later overwrite cannot replace an anchor.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

log = logging.getLogger("trailops.anchors")

HASH_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_ANCHOR_BYTES = 4096


class AnchorConflictError(Exception):
    """An anchor for this seq already exists with a different hash."""


@dataclass(frozen=True)
class Anchor:
    """The chain head at one point in time."""

    seq: int
    head_hash: str
    created_at: str

    def to_json(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True).encode("utf-8")

    @staticmethod
    def from_json(raw: bytes) -> Anchor:
        """Parse and validate; raises ValueError for anything that is not a well-formed anchor."""
        if len(raw) > MAX_ANCHOR_BYTES:
            raise ValueError("anchor document too large")
        doc = json.loads(raw.decode("utf-8"))
        if not isinstance(doc, dict):
            raise ValueError("anchor must be a JSON object")
        seq, head_hash, created_at = doc.get("seq"), doc.get("head_hash"), doc.get("created_at")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
            raise ValueError("anchor seq must be a positive integer")
        if not isinstance(head_hash, str) or not HASH_RE.match(head_hash):
            raise ValueError("anchor head_hash must be 64 lowercase hex characters")
        if not isinstance(created_at, str):
            raise ValueError("anchor created_at must be a string")
        return Anchor(seq=seq, head_hash=head_hash, created_at=created_at)


def new_anchor(seq: int, head_hash: str) -> Anchor:
    return Anchor(seq=seq, head_hash=head_hash, created_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))


class AnchorStore(Protocol):
    """Where anchors are kept. ``write`` never replaces an existing anchor."""

    def write(self, anchor: Anchor) -> None: ...

    def read_all(self) -> list[Anchor]: ...


def _object_name(seq: int) -> str:
    return f"{seq:012d}.json"


class LocalAnchorStore:
    """Anchors as files in a local folder (Phase 1 / local mode)."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def write(self, anchor: Anchor) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / _object_name(anchor.seq)
        try:
            with open(path, "xb") as fh:  # "x": never overwrite
                fh.write(anchor.to_json())
        except FileExistsError:
            existing = Anchor.from_json(path.read_bytes())
            if existing.head_hash != anchor.head_hash:
                msg = f"anchor for seq {anchor.seq} already exists with another hash"
                raise AnchorConflictError(msg) from None

    def read_all(self) -> list[Anchor]:
        if not self.directory.is_dir():
            return []
        anchors = []
        for path in sorted(self.directory.glob("*.json")):
            try:
                anchors.append(Anchor.from_json(path.read_bytes()))
            except (OSError, ValueError) as exc:
                log.warning("ignoring unreadable anchor %s: %s", path.name, exc)
        return anchors


class S3AnchorStore:
    """Anchors as objects in a versioned S3 bucket (AWS mode), optionally under Object Lock retention.

    Create the bucket with Object Lock enabled (it can only be turned on at creation). ``retain_days`` > 0
    sets GOVERNANCE-mode retention on each anchor: it cannot be deleted or overwritten in place without the
    ``s3:BypassGovernanceRetention`` permission. COMPLIANCE mode (nobody, not even root, can remove it before
    the date) is what a regulated system would use; GOVERNANCE keeps a lab account removable.
    """

    def __init__(self, bucket: str, prefix: str = "audit-anchors/", retain_days: int = 0, client: Any = None):
        import boto3  # AWS adapter only; business logic never imports boto3

        self.bucket = bucket
        self.prefix = prefix
        self.retain_days = retain_days
        self.client = client or boto3.client("s3")

    def write(self, anchor: Anchor) -> None:
        extra: dict[str, Any] = {}
        if self.retain_days > 0:
            extra["ObjectLockMode"] = "GOVERNANCE"
            extra["ObjectLockRetainUntilDate"] = datetime.now(UTC) + timedelta(days=self.retain_days)
        self.client.put_object(
            Bucket=self.bucket,
            Key=self.prefix + _object_name(anchor.seq),
            Body=anchor.to_json(),
            ContentType="application/json",
            **extra,
        )

    def read_all(self) -> list[Anchor]:
        # S3 lists the versions of a key newest first; on a timestamp tie (same second) the later-listed
        # version is the older one, hence "<=".
        earliest: dict[str, dict[str, Any]] = {}
        paginator = self.client.get_paginator("list_object_versions")
        for page in paginator.paginate(Bucket=self.bucket, Prefix=self.prefix):
            for version in page.get("Versions", []):
                key = version["Key"]
                if key not in earliest or version["LastModified"] <= earliest[key]["LastModified"]:
                    earliest[key] = version
        anchors = []
        for key in sorted(earliest):
            version = earliest[key]
            try:
                obj = self.client.get_object(Bucket=self.bucket, Key=key, VersionId=version["VersionId"])
                anchors.append(Anchor.from_json(obj["Body"].read(MAX_ANCHOR_BYTES + 1)))
            except ValueError as exc:
                log.warning("ignoring unreadable anchor %s: %s", key, exc)
        return anchors
