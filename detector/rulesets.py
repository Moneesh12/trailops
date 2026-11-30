"""Versioned rulesets: the active detection rules as data, with hashes, safe parsing and a cached provider.

A *ruleset document* is what a ``RuleStore`` holds (a file locally, a versioned S3 object in AWS)::

    {"format": 1, "hash": "<sha256>",
     "rules": {"R1": {"kind": "single", "version": 1, "yaml": "<one rule>"}, ...}}

The bundled YAML files (``detector/rules/*.yaml``) are version 1 of every rule and the fallback when no
store has a document, so the Lambda package and every existing test keep working unchanged.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

import yaml

from detector.chains import ChainRule, load_chain_dicts, parse_chain
from detector.ports import RuleStore
from detector.rules import RuleConfigError, SingleRule, load_single_rule_dicts, parse_single_rule

log = logging.getLogger("trailops.rulesets")

DOC_FORMAT = 1
MAX_RULE_YAML_BYTES = 16 * 1024
MAX_DOC_BYTES = 1024 * 1024
FROZEN_FIELDS = (
    "id",
    "title",
    "mitre",
    "runbook",
)  # a proposed version may not change these (Part 11/14 content)
EDITABLE_FIELDS = ("severity", "enabled", "event_names", "conditions", "window_minutes", "steps")


class RulesetError(ValueError):
    """A ruleset document or proposed rule is invalid."""


# --------------------------------------------------------------------------- safe single-rule YAML
def parse_rule_yaml(text: Any) -> dict[str, Any]:
    """Parse the YAML of ONE rule safely: size limit, ``safe_load``, no anchors/aliases, one mapping."""
    if not isinstance(text, str):
        raise RuleConfigError("rule YAML must be text")
    if len(text.encode("utf-8")) > MAX_RULE_YAML_BYTES:
        raise RuleConfigError(f"rule YAML is larger than {MAX_RULE_YAML_BYTES} bytes")
    try:
        # Reject aliases/anchors first: tiny documents can expand enormously ("billion laughs").
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
                raise RuleConfigError("YAML anchors and aliases are not allowed in rules")
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1}, column {mark.column + 1})" if mark else ""
        problem = getattr(exc, "problem", None) or "invalid YAML"
        raise RuleConfigError(f"YAML syntax error{where}: {problem}") from None
    if not isinstance(raw, dict):
        raise RuleConfigError("rule YAML must be a single mapping (key: value)")
    return raw


def rule_kind(raw: Mapping[str, Any]) -> str:
    return "chain" if "steps" in raw else "single"


def parse_rule(raw: Mapping[str, Any]) -> SingleRule | ChainRule:
    """Validate a rule mapping with the same schema as the rule files."""
    return parse_chain(dict(raw)) if rule_kind(raw) == "chain" else parse_single_rule(dict(raw))


def dump_rule(raw: Mapping[str, Any]) -> str:
    """Canonical YAML text of a rule (stable key order, no comments)."""
    return yaml.safe_dump(dict(raw), sort_keys=False, allow_unicode=True, default_flow_style=False)


def validate_proposed_rule(rule_id: str, text: str, current_text: str) -> tuple[dict[str, Any], str]:
    """Validate a proposed version of an existing rule against its current version.

    Returns ``(raw mapping, canonical text)``. Raises ``RuleConfigError`` with a clear message when the
    YAML is invalid, targets another rule, changes the rule type, or changes a frozen field.
    """
    raw = parse_rule_yaml(text)
    current = parse_rule_yaml(current_text)
    if raw.get("id") != rule_id:
        raise RuleConfigError(f"the YAML id must stay '{rule_id}' (got {raw.get('id')!r})")
    if rule_kind(raw) != rule_kind(current):
        raise RuleConfigError("a rule cannot change between single-event and chain")
    for key in FROZEN_FIELDS:
        if raw.get(key) != current.get(key):
            raise RuleConfigError(
                f"'{key}' cannot be changed in this version (editable: {', '.join(EDITABLE_FIELDS)})"
            )
    parse_rule(raw)
    return raw, dump_rule(raw)


# --------------------------------------------------------------------------- ruleset documents
def rules_hash(rules: Mapping[str, Any]) -> str:
    """sha256 over the canonical JSON of the ``rules`` section."""
    blob = json.dumps(rules, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def make_doc(entries: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Build a ruleset document from ``{rule_id: {"kind", "version", "yaml"}}``."""
    rules = {
        rid: {"kind": e["kind"], "version": int(e["version"]), "yaml": e["yaml"]}
        for rid, e in sorted(entries.items())
    }
    return {"format": DOC_FORMAT, "hash": rules_hash(rules), "rules": rules}


@dataclass(frozen=True)
class Ruleset:
    """A validated, ready-to-run set of rules."""

    singles: tuple[SingleRule, ...]
    chains: tuple[ChainRule, ...]
    hash: str
    versions: Mapping[str, int] = field(default_factory=dict)
    origin: str = "bundled"
    doc: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    def rule_ids(self) -> list[str]:
        return [r.id for r in self.singles] + [c.id for c in self.chains]


def ruleset_from_doc(doc: Any, origin: str = "store") -> Ruleset:
    """Validate a ruleset document (format, size, hash, every rule) and build the ruleset."""
    if not isinstance(doc, dict) or doc.get("format") != DOC_FORMAT or not isinstance(doc.get("rules"), dict):
        raise RulesetError("not a ruleset document (format 1)")
    rules = doc["rules"]
    if doc.get("hash") != rules_hash(rules):
        raise RulesetError("ruleset hash does not match its contents")
    singles: list[SingleRule] = []
    chains: list[ChainRule] = []
    versions: dict[str, int] = {}
    for rule_id, entry in rules.items():
        try:
            raw = parse_rule_yaml(entry["yaml"])
            rule = parse_rule(raw)
            if rule.id != rule_id or rule_kind(raw) != entry.get("kind"):
                raise RuleConfigError("id or kind does not match the document entry")
            versions[rule_id] = int(entry["version"])
        except (KeyError, TypeError, ValueError, RuleConfigError) as exc:
            raise RulesetError(f"rule {rule_id}: {exc}") from exc
        (chains if isinstance(rule, ChainRule) else singles).append(rule)
    return Ruleset(tuple(singles), tuple(chains), doc["hash"], versions, origin, doc)


@lru_cache(maxsize=1)
def bundled_ruleset() -> Ruleset:
    """The rules in ``detector/rules/*.yaml`` as version 1 of every rule (the seed and the fallback)."""
    entries: dict[str, dict[str, Any]] = {}
    for kind, raws in (("single", load_single_rule_dicts()), ("chain", load_chain_dicts())):
        for raw in raws:
            entries[raw["id"]] = {"kind": kind, "version": 1, "yaml": dump_rule(raw)}
    return ruleset_from_doc(make_doc(entries), origin="bundled")


def replace_rule(base: Ruleset, rule_id: str, canonical_text: str, version: int) -> Ruleset:
    """A copy of ``base`` where ``rule_id`` is replaced by the given (already validated) text and version."""
    if rule_id not in base.doc["rules"]:
        raise RulesetError(f"unknown rule {rule_id}")
    entries = {rid: dict(e) for rid, e in base.doc["rules"].items()}
    entries[rule_id] = {**entries[rule_id], "version": version, "yaml": canonical_text}
    return ruleset_from_doc(make_doc(entries), origin="proposed")


# --------------------------------------------------------------------------- provider (cached active ruleset)
class RuleProvider:
    """Returns the active ruleset, re-reading the store at most every ``ttl_seconds``.

    Falls back to the bundled rules when the store has no document, and keeps the last good ruleset when the
    store is unreachable or returns something invalid (it never leaves the detector without rules).
    """

    def __init__(
        self,
        store: RuleStore | None,
        ttl_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        fallback: Callable[[], Ruleset] = bundled_ruleset,
    ) -> None:
        self.store = store
        self.ttl = ttl_seconds
        self.clock = clock
        self.fallback = fallback
        self._cached: Ruleset | None = None
        self._loaded_at = 0.0

    def get(self) -> Ruleset:
        now = self.clock()
        if self._cached is not None and now - self._loaded_at < self.ttl:
            return self._cached
        self._loaded_at = now
        if self.store is None:
            self._cached = self.fallback()
            return self._cached
        try:
            doc = self.store.load()
            self._cached = ruleset_from_doc(doc, origin="store") if doc is not None else self.fallback()
        except Exception as exc:  # noqa: BLE001 - any store failure must not stop detection
            log.warning("rule store unavailable or invalid (%s); keeping the last good ruleset", exc)
            self._cached = self._cached or self.fallback()
        return self._cached
