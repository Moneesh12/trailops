from __future__ import annotations

import copy
import json

import pytest
import yaml

from detector.adapters.local import LocalFileRuleStore, MemoryChainStore, MemoryDedupeStore
from detector.chains import ChainEngine
from detector.engine import Detector
from detector.factory import build_local_detector
from detector.models import InvalidMessageError, validate_message
from detector.parser import parse_file
from detector.rules import MAX_LIST_ITEMS, RuleConfigError
from detector.rulesets import (
    MAX_RULE_YAML_BYTES,
    RuleProvider,
    RulesetError,
    bundled_ruleset,
    dump_rule,
    make_doc,
    parse_rule_yaml,
    replace_rule,
    ruleset_from_doc,
    validate_proposed_rule,
)
from tests.unit.helpers import make_event


def current_text(rule_id: str) -> str:
    return bundled_ruleset().doc["rules"][rule_id]["yaml"]


def edited(rule_id: str, **changes) -> str:
    raw = yaml.safe_load(current_text(rule_id))
    raw.update(changes)
    return yaml.safe_dump(raw, sort_keys=False)


def doc_with(rule_id: str, text: str, version: int = 2) -> dict:
    return replace_rule(bundled_ruleset(), rule_id, text, version).doc


# ------------------------------------------------------------------ bundled ruleset and documents
def test_bundled_ruleset_is_version_one_of_every_rule():
    rs = bundled_ruleset()
    assert rs.rule_ids() == ["R1", "R2", "R3", "R4", "R5", "C1", "C2", "C3"]
    assert set(rs.versions.values()) == {1} and rs.origin == "bundled" and len(rs.hash) == 64
    assert bundled_ruleset().hash == rs.hash  # deterministic


def test_document_roundtrip_and_hash_changes_with_content():
    rs = bundled_ruleset()
    again = ruleset_from_doc(json.loads(json.dumps(rs.doc)))
    assert again.hash == rs.hash and again.versions == rs.versions
    changed = replace_rule(rs, "R4", edited("R4", severity="high"), 2)
    assert changed.hash != rs.hash and changed.versions["R4"] == 2
    assert next(r for r in changed.singles if r.id == "R4").severity == "high"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(format=2),
        lambda d: d.update(hash="0" * 64),
        lambda d: d["rules"]["R1"].update(yaml="id: R1\n"),
        lambda d: d["rules"]["R1"].update(kind="chain"),
        lambda d: d["rules"].update(X9=d["rules"]["R1"]),
    ],
)
def test_invalid_documents_are_rejected(mutate):
    doc = copy.deepcopy(bundled_ruleset().doc)
    mutate(doc)
    if "hash" in doc and doc["hash"] != "0" * 64 and doc.get("format") == 1:
        doc["hash"] = make_doc(doc["rules"])[
            "hash"
        ]  # make the hash valid so the *content* check is exercised
    with pytest.raises(RulesetError):
        ruleset_from_doc(doc)
    with pytest.raises(RulesetError):
        ruleset_from_doc("nope")


# ------------------------------------------------------------------ safe YAML parsing and validation
def test_proposed_rule_accepts_editable_changes():
    raw, text = validate_proposed_rule(
        "R4", edited("R4", severity="critical", enabled=False), current_text("R4")
    )
    assert raw["severity"] == "critical" and raw["enabled"] is False
    assert yaml.safe_load(text) == raw  # canonical text round-trips


def test_chain_window_and_steps_are_editable():
    raw = yaml.safe_load(current_text("C2"))
    raw["window_minutes"] = 15
    raw["steps"][1]["event_names"] = ["StopLogging"]
    validate_proposed_rule("C2", yaml.safe_dump(raw, sort_keys=False), current_text("C2"))


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (":\n  - [", "syntax error"),
        ("- just\n- a list\n", "single mapping"),
        ("id: R4\n---\nid: R4\n", "syntax error"),  # multiple documents
        ("a: &x [1]\nb: *x\n", "anchors and aliases"),
        ("a: !!python/object/apply:os.system ['echo hi']\n", "syntax error"),  # safe_load refuses python tags
        ("x" * (MAX_RULE_YAML_BYTES + 1), "larger than"),
    ],
)
def test_unsafe_or_malformed_yaml_is_rejected(text, message):
    with pytest.raises(RuleConfigError, match=message):
        parse_rule_yaml(text)


def test_syntax_error_reports_a_line_number():
    with pytest.raises(RuleConfigError, match=r"line \d+"):
        parse_rule_yaml("id: R4\nevent_names: [CreateAccessKey\n")


def test_billion_laughs_is_rejected_before_expansion():
    bomb = "a: &a [x, x, x, x]\nb: &b [*a, *a, *a, *a]\nc: &c [*b, *b, *b, *b]\nd: [*c, *c, *c, *c]\n"
    with pytest.raises(RuleConfigError, match="anchors"):
        parse_rule_yaml(bomb)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"id": "R1"}, "must stay 'R4'"),
        ({"title": "Something else"}, "'title' cannot be changed"),
        ({"mitre": [{"id": "T1078", "name": "x", "tactics": ["Persistence"]}]}, "'mitre' cannot be changed"),
        ({"runbook": {"summary": "x", "triage": ["a"], "containment": ["b"]}}, "'runbook' cannot be changed"),
        ({"severity": "catastrophic"}, "bad severity"),
        ({"event_names": []}, "non-empty list"),
        ({"event_names": ["A"] * (MAX_LIST_ITEMS + 1)}, "more than"),
        ({"event_names": ["x" * 500]}, "longer than"),
        ({"enabled": "yes"}, "enabled must be true or false"),
        ({"conditions": [{"regex": ".*"}]}, "unknown condition"),
        ({"conditions": [{"field_equals": {"field": "raw", "value": "x"}}]}, "must be one of"),
        ({"conditions": [{"params_suffix": "a", "params_contain_any": ["b"]}]}, "exactly one key"),
        ({"steps": [{"event_names": ["A"]}, {"event_names": ["B"]}]}, "single-event and chain"),
        ({"surprise": 1}, "unknown keys"),
    ],
)
def test_invalid_proposals_return_clear_errors(changes, message):
    with pytest.raises(RuleConfigError, match=message):
        validate_proposed_rule("R4", edited("R4", **changes), current_text("R4"))


def test_chain_specific_validation():
    for changes, message in [
        ({"window_minutes": 0}, "between"),
        ({"window_minutes": 100000}, "between"),
        ({"window_minutes": "soon"}, "must be a number"),
        ({"steps": [{"event_names": ["A"]}]}, "between 2 and"),
    ]:
        raw = yaml.safe_load(current_text("C1"))
        raw.update(changes)
        with pytest.raises(RuleConfigError, match=message):
            validate_proposed_rule("C1", yaml.safe_dump(raw, sort_keys=False), current_text("C1"))


def test_a_rule_cannot_change_type():
    steps = [{"event_names": ["A"]}, {"event_names": ["B"]}]
    chain_like = yaml.safe_dump({**yaml.safe_load(current_text("R4")), "steps": steps})
    with pytest.raises(RuleConfigError, match="single-event and chain"):
        validate_proposed_rule("R4", chain_like, current_text("R4"))


def test_canonical_dump_is_stable():
    raw = yaml.safe_load(current_text("R5"))
    assert dump_rule(raw) == dump_rule(dict(raw)) == current_text("R5")


# ------------------------------------------------------------------ enabled flag
def run(ruleset, events):
    store = MemoryChainStore()
    det = Detector(
        MemoryDedupeStore(), store, list(ruleset.singles), ChainEngine(list(ruleset.chains), store)
    )
    return det.process_events(events)


def test_disabled_single_rule_does_not_fire():
    events = [make_event("CreateAccessKey", 0)]
    assert {m.rule_id for m in run(bundled_ruleset(), events)} == {"R4"}
    off = replace_rule(bundled_ruleset(), "R4", edited("R4", enabled=False), 2)
    assert run(off, events) == []


def test_disabled_chain_does_not_fire_or_store_events():
    events = [make_event("CreateAccessKey", 0), make_event("StopLogging", 5)]
    assert {m.rule_id for m in run(bundled_ruleset(), events)} == {"C2", "R2", "R4"}
    off = replace_rule(bundled_ruleset(), "C2", edited("C2", enabled=False), 2)
    assert {m.rule_id for m in run(off, events)} == {"R2", "R4"}


def test_edited_severity_and_window_change_behaviour():
    events = [make_event("CreateAccessKey", 0), make_event("StopLogging", 40)]
    narrow = replace_rule(bundled_ruleset(), "C2", edited("C2", window_minutes=30), 2)
    assert "C2" not in {m.rule_id for m in run(narrow, events)}
    assert "C2" in {m.rule_id for m in run(bundled_ruleset(), events)}
    loud = replace_rule(bundled_ruleset(), "R4", edited("R4", severity="critical"), 2)
    assert next(m for m in run(loud, events) if m.rule_id == "R4").severity == "critical"


# ------------------------------------------------------------------ provider (cache, fallback, last good)
class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class StubStore:
    def __init__(self, doc=None, fail=False):
        self.doc, self.fail, self.loads = doc, fail, 0

    def load(self):
        self.loads += 1
        if self.fail:
            raise OSError("store down")
        return self.doc

    def publish(self, doc):  # pragma: no cover - not used here
        raise NotImplementedError


def test_provider_falls_back_to_bundled_when_store_is_empty():
    assert RuleProvider(StubStore(None)).get().origin == "bundled"
    assert RuleProvider(None).get().origin == "bundled"


def test_provider_caches_for_ttl_and_then_picks_up_new_rules():
    clock = Clock()
    store = StubStore(doc_with("R4", edited("R4", severity="high")))
    provider = RuleProvider(store, ttl_seconds=30, clock=clock)
    first = provider.get()
    assert first.origin == "store" and first.versions["R4"] == 2
    store.doc = doc_with("R4", edited("R4", severity="critical"), 3)
    clock.now = 29
    assert provider.get().versions["R4"] == 2 and store.loads == 1
    clock.now = 31
    assert provider.get().versions["R4"] == 3 and store.loads == 2


def test_provider_keeps_last_good_ruleset_when_store_fails_or_returns_garbage():
    clock = Clock()
    store = StubStore(doc_with("R4", edited("R4", severity="high")))
    provider = RuleProvider(store, ttl_seconds=10, clock=clock)
    good = provider.get()
    clock.now = 11
    store.fail = True
    assert provider.get().hash == good.hash
    store.fail, store.doc = False, {"format": 1, "hash": "bad", "rules": {}}
    clock.now = 22
    assert provider.get().hash == good.hash


def test_provider_falls_back_to_bundled_if_store_is_broken_from_the_start():
    assert RuleProvider(StubStore(fail=True)).get().origin == "bundled"


# ------------------------------------------------------------------ detector uses the provider live
def test_detector_switches_ruleset_without_losing_state():
    clock = Clock()
    store = StubStore(None)
    provider = RuleProvider(store, ttl_seconds=10, clock=clock)
    chain_store = MemoryChainStore()
    det = Detector(
        MemoryDedupeStore(), chain_store, [], ChainEngine([], chain_store), rules_provider=provider.get
    )
    first = det.process_event(make_event("CreateAccessKey", 0, eid="k1"))
    assert [m.rule_id for m in first] == ["R4"] and first[0].rule_version == 1
    assert first[0].ruleset_hash == bundled_ruleset().hash
    store.doc = doc_with("R4", edited("R4", severity="critical"), 2)
    clock.now = 11
    second = det.process_event(make_event("StopLogging", 5, eid="s1"))
    # chain state survived the switch: C2 still completes with the key stored before the switch
    assert {m.rule_id for m in second} == {"R2", "C2"}
    assert all(m.ruleset_hash == store.doc["hash"] for m in second)
    third = det.process_event(make_event("CreateAccessKey", 50, eid="k2"))
    assert third[0].severity == "critical" and third[0].rule_version == 2


def test_messages_carry_hash_and_version_but_dedupe_key_is_unchanged():
    plain = Detector(MemoryDedupeStore(), MemoryChainStore(), list(bundled_ruleset().singles))
    stamped = build_local_detector_for_test()
    ev = make_event("CreateAccessKey", 0, eid="k1")
    a = plain.process_event(ev)[0]
    b = stamped.process_event(ev)[0]
    assert a.dedupe_key == b.dedupe_key
    msg = b.to_dict()
    assert msg["rule_version"] == 1 and msg["ruleset_hash"] == bundled_ruleset().hash
    assert "ruleset_hash" not in a.to_dict()  # absent when the detector has no ruleset
    assert validate_message(msg) is msg


def build_local_detector_for_test(tmp=None):
    import tempfile
    from pathlib import Path

    return build_local_detector(Path(tempfile.mkdtemp()))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m.update(ruleset_hash="abc"),
        lambda m: m.update(ruleset_hash=5),
        lambda m: m.update(rule_version=0),
        lambda m: m.update(rule_version="2"),
        lambda m: m.update(rule_version=True),
    ],
)
def test_invalid_ruleset_fields_in_messages_are_rejected(mutate):
    msg = copy.deepcopy(
        build_local_detector_for_test().process_event(make_event("CreateAccessKey"))[0].to_dict()
    )
    mutate(msg)
    with pytest.raises(InvalidMessageError):
        validate_message(msg)


# ------------------------------------------------------------------ local file store + local detector
def test_local_file_store_roundtrip_and_missing(tmp_path):
    store = LocalFileRuleStore(tmp_path / "rules" / "active.json")
    assert store.load() is None
    doc = doc_with("R4", edited("R4", severity="high"))
    assert store.publish(doc) == doc["hash"]
    assert store.load() == doc
    assert not list((tmp_path / "rules").glob("*.tmp"))


def test_local_detector_replays_with_the_published_ruleset(tmp_path, fixtures_dir):
    from detector.replay import replay

    store = LocalFileRuleStore(tmp_path / "active.json")
    store.publish(doc_with("R4", edited("R4", enabled=False)))
    with_rules = replay(fixtures_dir / "single_r4_new_access_key.json", tmp_path / "spool1", store)
    assert with_rules["incidents"] == []
    default = replay(fixtures_dir / "single_r4_new_access_key.json", tmp_path / "spool2")  # bundled
    assert default["incidents"] == [("R4", "medium")]


def test_attack_scenario_still_gives_all_incidents_through_the_provider(fixtures_dir, tmp_path):
    det = build_local_detector(tmp_path)
    msgs = det.process_events(parse_file(fixtures_dir / "scenario_attack.json"))
    assert sorted(m.rule_id for m in msgs) == ["C1", "C2", "R2", "R4"]
