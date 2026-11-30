"""``tasks.py explain <file>``: show *why* the detector did what it did, event by event, in arrival order.

For every event: dedupe result, matched single rules and near misses (name matched but a condition failed),
the chain steps it satisfies, chain progress for its principal, chains it completed, and whether it arrived
late (it happened before events of the same principal that were already received).
Uses the same Detector, rules and chain engine as replay; nothing is published anywhere.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

from app.config import ROOT
from detector.adapters.local import LocalFileSource, MemoryChainStore, MemoryDedupeStore
from detector.chains import ChainEngine, ChainRule
from detector.engine import Detector
from detector.factory import active_ruleset, local_rule_store
from detector.models import Event, IncidentMessage, format_time
from detector.parser import ParseStats, parse_bytes
from detector.rules import SingleRule
from detector.rulesets import Ruleset, bundled_ruleset


@dataclass
class RuleCheck:
    rule_id: str
    title: str
    matched: bool
    reasons: list[str] = field(default_factory=list)  # why it did NOT match (near misses only)


@dataclass
class StepHit:
    chain_id: str
    step: int  # 1-based
    of: int
    description: str
    matched: bool
    reasons: list[str] = field(default_factory=list)


@dataclass
class ChainProgress:
    chain_id: str
    seen_steps: list[int]
    missing: list[str]
    total: int


@dataclass
class IncidentSummary:
    rule_id: str
    rule_type: str
    severity: str
    title: str
    events: list[dict]  # event-time order, each with arrival_rank when known


@dataclass
class EventTrace:
    arrival: int  # 1-based position in the order the detector received events
    event_id: str
    event_time: str
    event_name: str
    principal: str
    duplicate: bool
    late_by: int  # how many already-received events of the same principal happened AFTER this one
    rules: list[RuleCheck] = field(default_factory=list)
    steps: list[StepHit] = field(default_factory=list)
    progress: list[ChainProgress] = field(default_factory=list)
    incidents: list[IncidentSummary] = field(default_factory=list)


@dataclass
class ExplainReport:
    source: str
    records: int
    parsed: int
    skipped: int
    skip_reasons: dict[str, int]
    traces: list[EventTrace]

    @property
    def incident_ids(self) -> list[str]:
        return [i.rule_id for t in self.traces for i in t.incidents]


def _rule_checks(rules: list[SingleRule], event: Event, verbose: bool) -> list[RuleCheck]:
    out = []
    for rule in rules:
        if event.event_name not in rule.event_names:
            if verbose:
                out.append(
                    RuleCheck(rule.id, rule.title, False, [f"event name not in {list(rule.event_names)}"])
                )
            continue
        failed = rule.failed_conditions(event)
        out.append(RuleCheck(rule.id, rule.title, not failed, failed))
    return out


def _step_hits(chains: list[ChainRule], event: Event) -> list[StepHit]:
    out = []
    for chain in chains:
        for i, step in enumerate(chain.steps, start=1):
            if event.event_name in step.event_names:
                failed = step.failed_conditions(event)
                out.append(StepHit(chain.id, i, len(chain.steps), step.describe(), not failed, failed))
    return out


def _progress(chain: ChainRule, stored: list[Event]) -> ChainProgress:
    seen = [i for i, step in enumerate(chain.steps, start=1) if any(step.matches(e) for e in stored)]
    missing = [f"step {i} {step.describe()}" for i, step in enumerate(chain.steps, start=1) if i not in seen]
    return ChainProgress(chain.id, seen, missing, len(chain.steps))


def _summary(msg: IncidentMessage) -> IncidentSummary:
    return IncidentSummary(msg.rule_id, msg.rule_type, msg.severity, msg.title, [dict(e) for e in msg.events])


def explain_events(
    events: list[Event], verbose: bool = False, ruleset: Ruleset | None = None
) -> list[EventTrace]:
    """Run events (in the given arrival order) through a fresh local detector and trace each decision.

    ``ruleset`` defaults to the bundled rules; the command line passes the currently active one.
    """
    ruleset = ruleset or bundled_ruleset()
    rules = [r for r in ruleset.singles if r.enabled]
    chains = [c for c in ruleset.chains if c.enabled]
    store = MemoryChainStore()
    engine = ChainEngine(chains, store)
    detector = Detector(MemoryDedupeStore(), store, rules, chain_engine=engine)
    received: dict[str, list[Event]] = {}
    traces: list[EventTrace] = []
    for position, event in enumerate(events, start=1):
        before = detector.stats.duplicates
        earlier = received.setdefault(event.principal_arn, [])
        late_by = sum(1 for e in earlier if e.event_time > event.event_time) if event.principal_arn else 0
        messages = detector.process_event(event)
        trace = EventTrace(
            arrival=position,
            event_id=event.event_id,
            event_time=format_time(event.event_time),
            event_name=event.event_name,
            principal=event.principal_arn,
            duplicate=detector.stats.duplicates > before,
            late_by=late_by,
        )
        if not trace.duplicate:
            earlier.append(event)
            trace.rules = _rule_checks(rules, event, verbose)
            trace.steps = _step_hits(chains, event)
            hit_chains = {s.chain_id for s in trace.steps if s.matched}
            if hit_chains and event.principal_arn:
                stored = store.events_for(event.principal_arn)
                trace.progress = [_progress(c, stored) for c in chains if c.id in hit_chains]
            trace.incidents = [_summary(m) for m in messages]
        traces.append(trace)
    return traces


def explain_file(path: Path, verbose: bool = False, ruleset: Ruleset | None = None) -> ExplainReport:
    """Parse a CloudTrail file/folder (records kept in file order = arrival order) and explain it."""
    stats = ParseStats()
    events: list[Event] = []
    for _name, blob in LocalFileSource(path).read_logs():
        events.extend(parse_bytes(blob, stats))
    return ExplainReport(
        source=str(path),
        records=stats.total,
        parsed=stats.parsed,
        skipped=stats.skipped,
        skip_reasons=dict(stats.reasons),
        traces=explain_events(events, verbose, ruleset),
    )


def _short(arn: str) -> str:
    return arn.rsplit("/", 1)[-1] if arn else "(no principal)"


def render_text(report: ExplainReport) -> str:
    """Plain-ASCII report (safe on any console)."""
    lines = [
        f"TrailOps explain: {report.source}",
        f"records={report.records} parsed={report.parsed} skipped={report.skipped}"
        + (f" {report.skip_reasons}" if report.skip_reasons else ""),
        "Events are listed in ARRIVAL order (the order the detector received them).",
        "",
    ]
    for t in report.traces:
        late = f"  [LATE: happened before {t.late_by} already-received event(s)]" if t.late_by else ""
        lines.append(f"#{t.arrival} {t.event_time}  {t.event_name}  by {_short(t.principal)}{late}")
        if t.duplicate:
            lines.append("    [duplicate] event id already processed - ignored")
            continue
        for r in t.rules:
            if r.matched:
                lines.append(f"    [match]     {r.rule_id} {r.title}")
            else:
                lines.append(f"    [near miss] {r.rule_id} {r.title}: {'; '.join(r.reasons)}")
        for s in t.steps:
            if s.matched:
                lines.append(f"    [step]      {s.chain_id} step {s.step}/{s.of} {s.description}")
            else:
                name = s.description.split(" (")[0]
                lines.append(
                    f"    [step miss] {s.chain_id} step {s.step}/{s.of} {name}: {'; '.join(s.reasons)}"
                )
        for p in t.progress:
            missing = f", missing {'; '.join(p.missing)}" if p.missing else ""
            lines.append(f"    [progress]  {p.chain_id} {len(p.seen_steps)}/{p.total} steps seen{missing}")
        for inc in t.incidents:
            if inc.rule_type == "chain":
                path = " -> ".join(
                    f"{e['event_name']} {e['event_time'][11:19]}"
                    + (f" (arrived {e['arrival_rank']})" if "arrival_rank" in e else "")
                    for e in inc.events
                )
                lines.append(f"    [COMPLETED] {inc.rule_id} {inc.severity}: {inc.title}")
                lines.append(f"                event-time order: {path}")
            else:
                lines.append(f"    [INCIDENT]  {inc.rule_id} {inc.severity}: {inc.title}")
        if not (t.rules or t.steps):
            lines.append("    no rule or chain step applies")
    ids = report.incident_ids
    lines += ["", f"Incidents: {len(ids)} {ids}"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Explain detector decisions for a CloudTrail file")
    parser.add_argument("file", help="CloudTrail JSON file (.json/.json.gz) or folder")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--verbose", action="store_true", help="also list rules that do not apply")
    args = parser.parse_args(argv)
    path = Path(args.file)
    if not path.exists():
        print(f"not found: {path}", file=sys.stderr)
        return 2
    report = explain_file(path, args.verbose, active_ruleset(local_rule_store(ROOT)))
    if args.json:
        print(json.dumps({**asdict(report), "incidents": report.incident_ids}, indent=2))
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
