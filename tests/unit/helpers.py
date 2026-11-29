"""Builders shared by detector unit tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from detector.adapters.local import MemoryChainStore, MemoryDedupeStore
from detector.chains import ChainEngine, load_chains
from detector.engine import Detector
from detector.models import Event
from detector.rules import load_single_rules

BASE = datetime(2024, 5, 2, 10, 0, 0, tzinfo=UTC)
ADMIN = "arn:aws:iam::123456789012:user/compromised-admin"


def make_event(name: str, minutes: float = 0, eid: str | None = None, principal: str = ADMIN, **kw) -> Event:
    """Build an Event at BASE + ``minutes``."""
    return Event(
        event_id=eid or f"{name}-{minutes}-{principal[-5:]}",
        event_time=BASE + timedelta(minutes=minutes),
        event_name=name,
        event_source=kw.pop("event_source", "x.amazonaws.com"),
        principal_arn=principal,
        principal_type=kw.pop("principal_type", "IAMUser"),
        account_id="123456789012",
        region="us-east-1",
        source_ip="198.51.100.23",
        user_agent="test",
        **kw,
    )


def make_detector() -> Detector:
    store = MemoryChainStore()
    return Detector(
        dedupe=MemoryDedupeStore(),
        chain_store=store,
        single_rules=load_single_rules(),
        chain_engine=ChainEngine(load_chains(), store),
    )
