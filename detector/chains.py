"""Attack-chain engine: ordered steps by the same principal inside an event-time window.

CloudTrail delivery is not ordered, so every relevant event is stored per principal (keyed by *event*
time) and the windows are re-evaluated on each arrival. A late event can therefore still complete a chain.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import yaml

from detector.models import Event, IncidentMessage, format_time
from detector.ports import ChainStore
from detector.rules import (
    RULES_DIR,
    Condition,
    RuleConfigError,
    Runbook,
    Technique,
    check_severity,
    parse_condition,
    parse_mitre,
    parse_runbook,
)
from detector.suggestions import suggest_changes

log = logging.getLogger("trailops.chains")


@dataclass(frozen=True)
class Step:
    """One step of a chain: event names plus optional conditions."""

    event_names: tuple[str, ...]
    conditions: tuple[Condition, ...] = ()

    def matches(self, event: Event) -> bool:
        return event.event_name in self.event_names and all(c.matches(event) for c in self.conditions)

    def failed_conditions(self, event: Event) -> list[str]:
        return [c.why_not(event) for c in self.conditions if not c.matches(event)]

    def describe(self) -> str:
        names = "|".join(self.event_names)
        conds = " and ".join(c.describe() for c in self.conditions)
        return f"{names} ({conds})" if conds else names


@dataclass(frozen=True)
class ChainRule:
    id: str
    title: str
    severity: str
    window: timedelta
    steps: tuple[Step, ...]
    mitre: tuple[Technique, ...] = ()
    runbook: Runbook | None = None

    def relevant(self, event: Event) -> bool:
        """True if the event could be any step of this chain."""
        return any(step.matches(event) for step in self.steps)


def load_chains(path: Path | None = None) -> list[ChainRule]:
    """Load and validate chain rules from YAML."""
    with open(path or RULES_DIR / "chains.yaml", encoding="utf-8") as fh:
        doc = yaml.safe_load(fh) or {}
    chains: list[ChainRule] = []
    for raw in doc.get("chains", []):
        try:
            steps = tuple(
                Step(tuple(s["event_names"]), tuple(parse_condition(c) for c in s.get("conditions", [])))
                for s in raw["steps"]
            )
            if len(steps) < 2:
                raise RuleConfigError(f"chain {raw['id']} needs at least 2 steps")
            chains.append(
                ChainRule(
                    id=raw["id"],
                    title=raw["title"],
                    severity=check_severity(raw["severity"], raw["id"]),
                    window=timedelta(minutes=float(raw["window_minutes"])),
                    steps=steps,
                    mitre=parse_mitre(raw.get("mitre"), raw["id"]),
                    runbook=parse_runbook(raw.get("runbook"), raw["id"]),
                )
            )
        except KeyError as exc:
            raise RuleConfigError(f"chain missing key {exc}: {raw}") from exc
    return chains


def find_matches(chain: ChainRule, events: list[Event]) -> list[list[Event]]:
    """All greedy step sequences (one per possible first event) that fit inside the window.

    ``events`` must be sorted by event time. For each candidate first event, each later step takes
    the earliest unused matching event that is not older than the previous step and within the window.
    """
    matches: list[list[Event]] = []
    for first in events:
        if not chain.steps[0].matches(first):
            continue
        seq = [first]
        for step in chain.steps[1:]:
            prev = seq[-1]
            nxt = next(
                (
                    e
                    for e in events
                    if all(e.event_id != used.event_id for used in seq)
                    and e.event_time >= prev.event_time
                    and e.event_time - first.event_time <= chain.window
                    and step.matches(e)
                ),
                None,
            )
            if nxt is None:
                break
            seq.append(nxt)
        else:
            matches.append(seq)
    return matches


def arrival_ranks(events: list[Event]) -> dict[str, int]:
    """event_id -> 1-based receive order among ``events`` (empty if any arrival is unknown)."""
    if any(not e.arrival for e in events):
        return {}
    return {e.event_id: i for i, e in enumerate(sorted(events, key=lambda e: e.arrival), start=1)}


def chain_incident(chain: ChainRule, seq: list[Event], completed_by: str = "") -> IncidentMessage:
    """Build the incident message for a completed chain."""
    ordered = sorted(seq, key=lambda e: (e.event_time, e.event_id))
    ranks = arrival_ranks(ordered)
    first, last = ordered[0], ordered[-1]
    return IncidentMessage(
        rule_id=chain.id,
        rule_type="chain",
        severity=chain.severity,
        title=chain.title,
        principal_arn=first.principal_arn,
        account_id=first.account_id,
        region=first.region,
        first_event_time=format_time(first.event_time),
        last_event_time=format_time(last.event_time),
        window_start=format_time(seq[0].event_time),
        events=tuple(
            {**e.summary(), **({"arrival_rank": ranks[e.event_id]} if ranks else {})} for e in ordered
        ),
        completed_by_event_id=completed_by,
        suggested_changes=suggest_changes(ordered),
    )


class ChainEngine:
    """Stateful chain evaluator backed by a ChainStore (memory locally, DynamoDB in AWS)."""

    def __init__(self, chains: list[ChainRule], store: ChainStore) -> None:
        self.chains = chains
        self.store = store
        self.ttl_seconds = int(max((c.window for c in chains), default=timedelta(0)).total_seconds())
        self._watermark: datetime | None = None
        self._emitted: set[str] = set()

    def process(self, event: Event) -> list[IncidentMessage]:
        """Store the event if relevant and return any chain incidents it completes."""
        relevant = [c for c in self.chains if c.relevant(event)]
        if not relevant:
            return []
        if not event.principal_arn:
            log.debug("chain engine: event %s has no principal, ignored", event.event_id)
            return []
        self.store.add(event, self.ttl_seconds)
        if self._watermark is None or event.event_time > self._watermark:
            self._watermark = event.event_time
            self.store.purge_before(self._watermark)
        stored = self.store.events_for(event.principal_arn)
        out: list[IncidentMessage] = []
        for chain in relevant:
            for seq in find_matches(chain, stored):
                if all(event.event_id != used.event_id for used in seq):
                    continue  # already reported when its own last event arrived
                msg = chain_incident(chain, seq, completed_by=event.event_id)
                if msg.dedupe_key in self._emitted:
                    continue
                self._emitted.add(msg.dedupe_key)
                out.append(msg)
        return out
