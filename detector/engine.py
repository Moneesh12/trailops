"""Detector core: dedupe -> single rules -> chain rules -> incident messages."""

from __future__ import annotations

import itertools
import logging
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace

from detector.chains import ChainEngine
from detector.models import Event, IncidentMessage, format_time
from detector.ports import ChainStore, DedupeStore, IncidentSink, Notifier
from detector.rules import SingleRule
from detector.rulesets import Ruleset
from detector.suggestions import suggest_changes

log = logging.getLogger("trailops.engine")


@dataclass
class RunStats:
    """Counters for a detector run."""

    events_seen: int = 0
    duplicates: int = 0
    incidents: int = 0
    by_rule: dict[str, int] = field(default_factory=dict)


def single_incident(rule: SingleRule, event: Event) -> IncidentMessage:
    """Build the incident message for a single-event rule hit."""
    when = format_time(event.event_time)
    return IncidentMessage(
        rule_id=rule.id,
        rule_type="single",
        severity=rule.severity,
        title=rule.title,
        principal_arn=event.principal_arn,
        account_id=event.account_id,
        region=event.region,
        first_event_time=when,
        last_event_time=when,
        window_start=when,
        events=({**event.summary(), "arrival_rank": 1},),
        completed_by_event_id=event.event_id,
        suggested_changes=suggest_changes([event]),
    )


class Detector:
    """Runs events through dedupe and the rule engines; publishes incidents to a sink."""

    def __init__(
        self,
        dedupe: DedupeStore,
        chain_store: ChainStore,
        single_rules: list[SingleRule],
        chain_engine: ChainEngine | None = None,
        sink: IncidentSink | None = None,
        notifier: Notifier | None = None,
        rules_provider: Callable[[], Ruleset] | None = None,
    ) -> None:
        self.dedupe = dedupe
        self.single_rules = [r for r in single_rules if r.enabled]
        self.chain_engine = chain_engine or ChainEngine([], chain_store)
        self.sink = sink
        self.notifier = notifier
        self.stats = RunStats()
        self._arrivals = itertools.count()
        self.rules_provider = rules_provider
        self.ruleset_hash = ""
        self.rule_versions: dict[str, int] = {}
        if rules_provider is not None:
            self._apply(rules_provider())

    def _apply(self, ruleset: Ruleset) -> None:
        """Switch to ``ruleset`` (dedupe and chain state are kept; disabled rules are ignored)."""
        self.single_rules = [r for r in ruleset.singles if r.enabled]
        self.chain_engine.set_chains(list(ruleset.chains))
        self.ruleset_hash = ruleset.hash
        self.rule_versions = dict(ruleset.versions)
        log.info("detector now uses ruleset %s", ruleset.hash[:12])

    def _refresh_rules(self) -> None:
        if self.rules_provider is not None:
            ruleset = self.rules_provider()
            if ruleset.hash != self.ruleset_hash:
                self._apply(ruleset)

    def process_event(self, event: Event) -> list[IncidentMessage]:
        """Process one event. Duplicate event ids produce nothing."""
        self.stats.events_seen += 1
        self._refresh_rules()
        event = replace(event, arrival=self._arrival_key())
        if self.dedupe.seen_before(event.event_id):
            self.stats.duplicates += 1
            return []
        messages = [single_incident(r, event) for r in self.single_rules if r.matches(event)]
        messages.extend(self.chain_engine.process(event))
        messages = [self._stamp(m) for m in messages]
        for msg in messages:
            self._emit(msg)
        return messages

    def _stamp(self, msg: IncidentMessage) -> IncidentMessage:
        """Record which ruleset (and rule version) produced the incident; neither affects the dedupe key."""
        if not self.ruleset_hash:
            return msg
        return replace(
            msg, ruleset_hash=self.ruleset_hash, rule_version=self.rule_versions.get(msg.rule_id, 0)
        )

    def _arrival_key(self) -> str:
        """Sortable receive-order key: wall clock (ns) + in-process counter (stable across invocations)."""
        return f"{time.time_ns():020d}-{next(self._arrivals):09d}"

    def process_events(self, events: Iterable[Event]) -> list[IncidentMessage]:
        """Process events in the order given (arrival order, not event-time order)."""
        out: list[IncidentMessage] = []
        for event in events:
            out.extend(self.process_event(event))
        return out

    def _emit(self, msg: IncidentMessage) -> None:
        self.stats.incidents += 1
        self.stats.by_rule[msg.rule_id] = self.stats.by_rule.get(msg.rule_id, 0) + 1
        if self.sink is not None:
            self.sink.publish(msg.to_dict())
        if self.notifier is not None:
            self.notifier.notify(
                f"[{msg.severity.upper()}] {msg.rule_id}: {msg.title}",
                f"principal={msg.principal_arn} first={msg.first_event_time} last={msg.last_event_time}",
            )
