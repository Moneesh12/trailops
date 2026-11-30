"""Single-event rules loaded from YAML (detector/rules/single.yaml)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from detector.models import SEVERITIES, Event

RULES_DIR = Path(__file__).resolve().parent / "rules"


class RuleConfigError(ValueError):
    """Raised for a malformed rules file."""


def leaf_values(value: Any) -> Iterator[str]:
    """Yield every string found anywhere inside nested dicts/lists."""
    if isinstance(value, dict):
        for item in value.values():
            yield from leaf_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from leaf_values(item)
    elif isinstance(value, str):
        yield value


@dataclass(frozen=True)
class Condition:
    """Extra match condition: field_equals, params_contain_any or params_suffix."""

    kind: str
    field: str = ""
    value: str = ""
    values: tuple[str, ...] = ()

    def matches(self, event: Event) -> bool:
        if self.kind == "field_equals":
            return getattr(event, self.field, None) == self.value
        if self.kind == "params_contain_any":
            return any(v in self.values for v in leaf_values(event.request_parameters))
        if self.kind == "params_suffix":
            return any(v.endswith(self.value) for v in leaf_values(event.request_parameters))
        raise RuleConfigError(f"unknown condition kind: {self.kind}")

    def describe(self) -> str:
        """Human-readable form of the condition (used by ``tasks.py explain``)."""
        if self.kind == "field_equals":
            return f"{self.field} == {self.value}"
        if self.kind == "params_contain_any":
            return f"request parameters contain one of {', '.join(self.values)}"
        if self.kind == "params_suffix":
            return f"a request parameter ends with '{self.value}'"
        return self.kind

    def why_not(self, event: Event) -> str:
        """Why the condition failed for ``event`` (assumes ``matches`` returned False)."""
        if self.kind == "field_equals":
            return f"needs {self.describe()}, was {getattr(event, self.field, None)!r}"
        return f"needs {self.describe()}"


# Limits that keep a proposed rule small and cheap to evaluate. There is deliberately NO regex condition:
# every matcher is a plain equality / membership / suffix test, so a rule cannot hang the detector (ReDoS).
# If a regex matcher is ever added it must use a linear-time engine or a length/complexity guard.
MAX_LIST_ITEMS = 50
MAX_CONDITIONS = 20
MAX_TEXT_LENGTH = 200
CONDITION_FIELDS = frozenset({
    "event_source", "event_name", "principal_arn", "principal_type", "user_name", "account_id", "region",
    "source_ip", "user_agent", "error_code",
})  # fmt: skip


def text_value(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RuleConfigError(f"{what} must be non-empty text")
    if len(value) > MAX_TEXT_LENGTH:
        raise RuleConfigError(f"{what} is longer than {MAX_TEXT_LENGTH} characters")
    return value


def text_list(value: Any, what: str) -> tuple[str, ...]:
    """A non-empty list of short non-empty strings (bounded)."""
    if not isinstance(value, list) or not value:
        raise RuleConfigError(f"{what} must be a non-empty list")
    if len(value) > MAX_LIST_ITEMS:
        raise RuleConfigError(f"{what} has more than {MAX_LIST_ITEMS} entries")
    return tuple(text_value(v, f"{what} entry") for v in value)


def parse_condition(raw: dict[str, Any]) -> Condition:
    """Build a Condition from its YAML mapping (exactly one known condition per entry)."""
    if not isinstance(raw, dict) or len(raw) != 1:
        raise RuleConfigError(f"each condition must be a mapping with exactly one key, got: {raw!r}")
    if "field_equals" in raw:
        spec = raw["field_equals"]
        if not isinstance(spec, dict) or set(spec) != {"field", "value"}:
            raise RuleConfigError("field_equals needs exactly 'field' and 'value'")
        if spec["field"] not in CONDITION_FIELDS:
            raise RuleConfigError(f"field_equals.field must be one of {sorted(CONDITION_FIELDS)}")
        return Condition(
            "field_equals", field=str(spec["field"]), value=text_value(spec["value"], "field_equals.value")
        )
    if "params_contain_any" in raw:
        return Condition(
            "params_contain_any", values=text_list(raw["params_contain_any"], "params_contain_any")
        )
    if "params_suffix" in raw:
        return Condition("params_suffix", value=text_value(raw["params_suffix"], "params_suffix"))
    raise RuleConfigError(f"unknown condition: {raw}")


def parse_conditions(raw: Any, what: str) -> tuple[Condition, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > MAX_CONDITIONS:
        raise RuleConfigError(f"{what} conditions must be a list of at most {MAX_CONDITIONS}")
    return tuple(parse_condition(c) for c in raw)


def parse_enabled(raw: Any, rule_id: Any) -> bool:
    value = raw.get("enabled", True)
    if not isinstance(value, bool):
        raise RuleConfigError(f"rule {rule_id}: enabled must be true or false")
    return value


def check_keys(raw: dict, allowed: set[str], what: str) -> None:
    unknown = set(raw) - allowed
    if unknown:
        raise RuleConfigError(f"{what}: unknown keys {sorted(unknown)} (allowed: {sorted(allowed)})")


TACTICS = frozenset({
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact",
})  # fmt: skip
_TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


@dataclass(frozen=True)
class Technique:
    """A MITRE ATT&CK (Enterprise) technique or sub-technique a rule maps to (our judgement, not MITRE's)."""

    id: str
    name: str
    tactics: tuple[str, ...]

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"


def parse_mitre(raw: Any, rule_id: Any) -> tuple[Technique, ...]:
    """Validate a rule's required ``mitre`` list."""
    if not isinstance(raw, list) or not raw:
        raise RuleConfigError(f"rule {rule_id} needs a non-empty 'mitre' list")
    out = []
    for item in raw:
        if not isinstance(item, dict) or not _TECHNIQUE_ID.match(str(item.get("id", ""))):
            raise RuleConfigError(f"rule {rule_id}: bad ATT&CK technique id in {item!r}")
        tactics = tuple(item.get("tactics") or ())
        if not item.get("name") or not tactics or not set(tactics) <= TACTICS:
            raise RuleConfigError(f"rule {rule_id}: technique {item['id']} needs a name and valid tactics")
        out.append(Technique(str(item["id"]), str(item["name"]), tactics))
    return tuple(out)


@dataclass(frozen=True)
class Runbook:
    """Analyst guidance for a rule: what it means, how to triage, how to contain, known false positives."""

    summary: str
    triage: tuple[str, ...]
    containment: tuple[str, ...]
    false_positives: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary,
            "triage": list(self.triage),
            "containment": list(self.containment),
            "false_positives": list(self.false_positives),
        }


def _text_list(raw: Any, rule_id: Any, key: str, required: bool) -> tuple[str, ...]:
    if raw is None and not required:
        return ()
    if not isinstance(raw, list) or (required and not raw):
        raise RuleConfigError(
            f"rule {rule_id}: runbook.{key} must be a {'non-empty ' if required else ''}list"
        )
    if not all(isinstance(item, str) and item.strip() for item in raw):
        raise RuleConfigError(f"rule {rule_id}: runbook.{key} entries must be non-empty text")
    return tuple(item.strip() for item in raw)


def parse_runbook(raw: Any, rule_id: Any) -> Runbook:
    """Validate a rule's required ``runbook`` block."""
    if not isinstance(raw, dict):
        raise RuleConfigError(f"rule {rule_id} needs a 'runbook' block")
    summary = raw.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        raise RuleConfigError(f"rule {rule_id}: runbook.summary is required")
    unknown = set(raw) - {"summary", "triage", "containment", "false_positives"}
    if unknown:
        raise RuleConfigError(f"rule {rule_id}: unknown runbook keys {sorted(unknown)}")
    return Runbook(
        summary=" ".join(summary.split()),
        triage=_text_list(raw.get("triage"), rule_id, "triage", True),
        containment=_text_list(raw.get("containment"), rule_id, "containment", True),
        false_positives=_text_list(raw.get("false_positives"), rule_id, "false_positives", False),
    )


def check_severity(severity: Any, rule_id: Any) -> str:
    if severity not in SEVERITIES:
        raise RuleConfigError(f"bad severity {severity!r} in rule {rule_id}")
    return severity


@dataclass(frozen=True)
class SingleRule:
    id: str
    title: str
    severity: str
    event_names: tuple[str, ...]
    conditions: tuple[Condition, ...] = field(default_factory=tuple)
    mitre: tuple[Technique, ...] = field(default_factory=tuple)
    runbook: Runbook | None = None
    enabled: bool = True

    def matches(self, event: Event) -> bool:
        return event.event_name in self.event_names and all(c.matches(event) for c in self.conditions)

    def failed_conditions(self, event: Event) -> list[str]:
        """Reasons for each condition the event does not meet (empty if all pass)."""
        return [c.why_not(event) for c in self.conditions if not c.matches(event)]


SINGLE_KEYS = {"id", "title", "severity", "event_names", "conditions", "mitre", "runbook", "enabled"}


def parse_single_rule(raw: Any) -> SingleRule:
    """Validate one single-event rule mapping (the same schema as the rule files)."""
    if not isinstance(raw, dict):
        raise RuleConfigError("a rule must be a YAML mapping")
    rule_id = raw.get("id")
    try:
        check_keys(raw, SINGLE_KEYS, f"rule {rule_id}")
        return SingleRule(
            id=text_value(raw["id"], "id"),
            title=text_value(raw["title"], "title"),
            severity=check_severity(raw["severity"], rule_id),
            event_names=text_list(raw["event_names"], "event_names"),
            conditions=parse_conditions(raw.get("conditions"), f"rule {rule_id}"),
            mitre=parse_mitre(raw.get("mitre"), rule_id),
            runbook=parse_runbook(raw.get("runbook"), rule_id),
            enabled=parse_enabled(raw, rule_id),
        )
    except KeyError as exc:
        raise RuleConfigError(f"rule {rule_id}: missing key {exc}") from exc


def load_single_rule_dicts(path: Path | None = None) -> list[dict]:
    """The raw rule mappings of a single-rule YAML file (safe_load)."""
    with open(path or RULES_DIR / "single.yaml", encoding="utf-8") as fh:
        doc = yaml.safe_load(fh) or {}
    return list(doc.get("rules", []))


def load_single_rules(path: Path | None = None) -> list[SingleRule]:
    """Load and validate single-event rules from a YAML file (default: the bundled ``single.yaml``)."""
    return [parse_single_rule(raw) for raw in load_single_rule_dicts(path)]
