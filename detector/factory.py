"""Builds a Detector from config (TRAILOPS_MODE=local|aws)."""

from __future__ import annotations

from pathlib import Path

from detector.adapters.local import (
    LocalFileRuleStore,
    LogNotifier,
    MemoryChainStore,
    MemoryDedupeStore,
    SpoolSink,
)
from detector.chains import ChainEngine
from detector.engine import Detector
from detector.ports import RuleStore
from detector.rulesets import RuleProvider, Ruleset

LOCAL_RULES_FILE = Path("var") / "rules" / "active.json"
CORPUS_DIR = Path("var") / "corpus"


def local_rule_store(root: Path) -> LocalFileRuleStore:
    """The file the API publishes the active ruleset to (``var/rules/active.json``)."""
    return LocalFileRuleStore(root / LOCAL_RULES_FILE)


def build_local_detector(spool_dir: Path, rule_store: RuleStore | None = None) -> Detector:
    """Detector wired with in-memory stores and a spool-folder sink, using the active ruleset.

    ``rule_store=None`` means the bundled rules (version 1 of every rule).
    """
    store = MemoryChainStore()
    provider = RuleProvider(rule_store, ttl_seconds=30.0)
    return Detector(
        dedupe=MemoryDedupeStore(),
        chain_store=store,
        single_rules=[],
        chain_engine=ChainEngine([], store),
        sink=SpoolSink(spool_dir),
        notifier=LogNotifier(),
        rules_provider=provider.get,
    )


def active_ruleset(rule_store: RuleStore | None) -> Ruleset:
    """The ruleset a fresh detector would use right now."""
    return RuleProvider(rule_store, ttl_seconds=0).get()
