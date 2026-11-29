"""Builds a Detector from config (TRAILOPS_MODE=local|aws)."""

from __future__ import annotations

from pathlib import Path

from detector.adapters.local import LogNotifier, MemoryChainStore, MemoryDedupeStore, SpoolSink
from detector.chains import ChainEngine
from detector.engine import Detector
from detector.rules import load_single_rules


def build_local_detector(spool_dir: Path) -> Detector:
    """Detector wired with in-memory stores and a spool-folder sink."""
    store = MemoryChainStore()
    return Detector(
        dedupe=MemoryDedupeStore(),
        chain_store=store,
        single_rules=load_single_rules(),
        chain_engine=ChainEngine([], store),
        sink=SpoolSink(spool_dir),
        notifier=LogNotifier(),
    )
