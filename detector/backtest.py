"""Backtest: run the same corpus through the CURRENT and the PROPOSED ruleset and diff the incidents.

Pure: every run builds a fresh detector with in-memory dedupe and chain stores, no sink, no notifier and no
rule provider, so a backtest can never touch live dedupe/chain state, publish messages or create incidents.
The result is deterministic (no timestamps), so the same corpus and rulesets always give the same result.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from detector.adapters.local import MemoryChainStore, MemoryDedupeStore
from detector.chains import ChainEngine
from detector.corpus import Corpus
from detector.engine import Detector
from detector.models import Event, IncidentMessage
from detector.rulesets import Ruleset

DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_EXAMPLES = 10


class BacktestTimeoutError(RuntimeError):
    """The backtest ran longer than its time limit."""


@dataclass(frozen=True)
class Signature:
    """What makes two incidents with the same (rule_id, dedupe_key) 'the same'."""

    severity: str
    title: str
    event_ids: tuple[str, ...]


def run_ruleset(ruleset: Ruleset, events: tuple[Event, ...], timeout_seconds: float) -> list[IncidentMessage]:
    """Process ``events`` in the given order with a fresh, isolated detector; return the incidents."""
    deadline = time.monotonic() + timeout_seconds
    chain_store = MemoryChainStore()
    detector = Detector(
        dedupe=MemoryDedupeStore(),
        chain_store=chain_store,
        single_rules=list(ruleset.singles),
        chain_engine=ChainEngine(list(ruleset.chains), chain_store),
    )
    out: list[IncidentMessage] = []
    for event in events:
        if time.monotonic() > deadline:
            raise BacktestTimeoutError(f"backtest exceeded {timeout_seconds:g} seconds")
        out.extend(detector.process_event(event))
    return out


def _index(messages: list[IncidentMessage]) -> dict[tuple[str, str], IncidentMessage]:
    return {(m.rule_id, m.dedupe_key): m for m in messages}


def _signature(msg: IncidentMessage) -> Signature:
    return Signature(msg.severity, msg.title, tuple(sorted(e["event_id"] for e in msg.events)))


def _example(msg: IncidentMessage) -> dict[str, Any]:
    return {
        "rule_id": msg.rule_id,
        "dedupe_key": msg.dedupe_key,
        "severity": msg.severity,
        "title": msg.title,
        "principal_arn": msg.principal_arn,
        "first_event_time": msg.first_event_time,
        "events": [e["event_name"] for e in msg.events],
    }


def _changes(before: Signature, after: Signature) -> list[str]:
    out = []
    if before.severity != after.severity:
        out.append(f"severity: {before.severity} -> {after.severity}")
    if before.title != after.title:
        out.append(f"title: {before.title} -> {after.title}")
    if before.event_ids != after.event_ids:
        if len(before.event_ids) != len(after.event_ids):
            out.append(f"events: {len(before.event_ids)} -> {len(after.event_ids)}")
        else:
            out.append("different events (same number)")
    return out


def diff_runs(current: list[IncidentMessage], proposed: list[IncidentMessage]) -> dict[str, Any]:
    """Compare two runs by (rule_id, dedupe_key): added / removed / changed / unchanged, with examples."""
    cur, prop = _index(current), _index(proposed)
    buckets: dict[str, list[dict]] = {"added": [], "removed": [], "changed": [], "unchanged": []}
    by_rule: dict[str, dict[str, int]] = {}

    def count(rule_id: str, bucket: str) -> None:
        by_rule.setdefault(rule_id, {"added": 0, "removed": 0, "changed": 0, "unchanged": 0})[bucket] += 1

    for key in sorted(cur.keys() | prop.keys()):
        rule_id = key[0]
        if key not in cur:
            bucket, item = "added", _example(prop[key])
        elif key not in prop:
            bucket, item = "removed", _example(cur[key])
        elif _signature(cur[key]) != _signature(prop[key]):
            bucket = "changed"
            item = {
                **_example(prop[key]),
                "changes": _changes(_signature(cur[key]), _signature(prop[key])),
            }
        else:
            bucket, item = "unchanged", _example(cur[key])
        buckets[bucket].append(item)
        count(rule_id, bucket)

    return {
        "counts": {
            "current": len(cur),
            "proposed": len(prop),
            **{name: len(items) for name, items in buckets.items()},
        },
        "by_rule": dict(sorted(by_rule.items())),
        "examples": {name: items[:MAX_EXAMPLES] for name, items in buckets.items()},
    }


def backtest(
    current: Ruleset,
    proposed: Ruleset,
    corpus: Corpus,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Run ``corpus`` through both rulesets and return the deterministic diff plus the hashes involved."""
    cur_msgs = run_ruleset(current, corpus.events, timeout_seconds)
    prop_msgs = run_ruleset(proposed, corpus.events, timeout_seconds)
    return {
        "corpus": corpus.summary(),
        "current_hash": current.hash,
        "proposed_hash": proposed.hash,
        **diff_runs(cur_msgs, prop_msgs),
    }
