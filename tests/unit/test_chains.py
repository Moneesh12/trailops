from __future__ import annotations

import itertools
import random

import pytest

from detector.chains import load_chains
from detector.parser import parse_file
from tests.unit.helpers import ADMIN, make_detector, make_event

ADMIN_POLICY = {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
READ_POLICY = {"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
OPEN_SG = {"ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}


def c1_events(offset: float = 0, principal: str = ADMIN, policy: dict | None = None):
    return [
        make_event("CreateUser", offset + 0, principal=principal),
        make_event(
            "AttachUserPolicy", offset + 5, principal=principal, request_parameters=policy or ADMIN_POLICY
        ),
        make_event("CreateAccessKey", offset + 10, principal=principal),
    ]


def chain_ids(messages):
    return sorted(m.rule_id for m in messages if m.rule_type == "chain")


def test_chain_definitions_loaded():
    chains = {c.id: c for c in load_chains()}
    assert set(chains) == {"C1", "C2", "C3"}
    assert [c.window.total_seconds() / 60 for c in (chains["C1"], chains["C2"], chains["C3"])] == [30, 60, 30]
    assert chains["C1"].severity == "critical" and chains["C3"].severity == "high"


def test_c1_in_order():
    msgs = make_detector().process_events(c1_events())
    assert chain_ids(msgs) == ["C1"]
    c1 = next(m for m in msgs if m.rule_id == "C1")
    assert [e["event_name"] for e in c1.events] == ["CreateUser", "AttachUserPolicy", "CreateAccessKey"]
    assert c1.severity == "critical" and c1.window_start == "2024-05-02T10:00:00Z"
    assert c1.first_event_time == "2024-05-02T10:00:00Z" and c1.last_event_time == "2024-05-02T10:10:00Z"


@pytest.mark.parametrize("order", list(itertools.permutations(range(3))))
def test_c1_any_arrival_order(order):
    events = c1_events()
    msgs = make_detector().process_events([events[i] for i in order])
    assert chain_ids(msgs) == ["C1"]


def test_late_event_completes_chain():
    det = make_detector()
    ev = c1_events()
    assert chain_ids(det.process_events([ev[0], ev[2]])) == []
    assert chain_ids(det.process_event(ev[1])) == ["C1"]


def test_c1_requires_administrator_policy():
    assert chain_ids(make_detector().process_events(c1_events(policy=READ_POLICY))) == []


def test_c1_requires_same_principal():
    other = "arn:aws:iam::123456789012:user/other"
    events = [
        make_event("CreateUser", 0),
        make_event("AttachUserPolicy", 5, request_parameters=ADMIN_POLICY),
        make_event("CreateAccessKey", 10, principal=other),
    ]
    assert chain_ids(make_detector().process_events(events)) == []


def test_c1_window_expiry():
    events = [
        make_event("CreateUser", 0),
        make_event("AttachUserPolicy", 5, request_parameters=ADMIN_POLICY),
        make_event("CreateAccessKey", 31),
    ]
    assert chain_ids(make_detector().process_events(events)) == []
    events[2] = make_event("CreateAccessKey", 30)
    assert chain_ids(make_detector().process_events(events)) == ["C1"]


def test_wrong_step_order_by_event_time_does_not_match():
    events = [
        make_event("CreateAccessKey", 0),
        make_event("AttachUserPolicy", 5, request_parameters=ADMIN_POLICY),
        make_event("CreateUser", 10),
    ]
    assert "C1" not in chain_ids(make_detector().process_events(events))


@pytest.mark.parametrize("second", ["StopLogging", "DeleteTrail"])
def test_c2_both_variants_and_window(second):
    ok = [make_event("CreateAccessKey", 0), make_event(second, 60)]
    assert chain_ids(make_detector().process_events(ok)) == ["C2"]
    late = [make_event("CreateAccessKey", 0), make_event(second, 61)]
    assert chain_ids(make_detector().process_events(late)) == []
    reversed_order = [make_event(second, 70), make_event("CreateAccessKey", 20)]
    assert chain_ids(make_detector().process_events(reversed_order)) == ["C2"]


def test_c3_requires_open_sg():
    ok = [
        make_event("AuthorizeSecurityGroupIngress", 0, request_parameters=OPEN_SG),
        make_event("RunInstances", 20),
    ]
    assert chain_ids(make_detector().process_events(ok)) == ["C3"]
    closed = {"ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}}]}}
    bad = [
        make_event("AuthorizeSecurityGroupIngress", 0, request_parameters=closed),
        make_event("RunInstances", 20),
    ]
    assert chain_ids(make_detector().process_events(bad)) == []
    slow = [
        make_event("AuthorizeSecurityGroupIngress", 0, request_parameters=OPEN_SG),
        make_event("RunInstances", 31),
    ]
    assert chain_ids(make_detector().process_events(slow)) == []


def test_single_incidents_still_created_alongside_chain():
    msgs = make_detector().process_events([make_event("CreateAccessKey", 0), make_event("StopLogging", 5)])
    ids = sorted(m.rule_id for m in msgs)
    assert ids == ["C2", "R2", "R4"]


def test_chain_not_reemitted_for_extra_events():
    det = make_detector()
    msgs = det.process_events(
        [
            make_event("CreateAccessKey", 0),
            make_event("StopLogging", 5),
            make_event("StopLogging", 6, eid="again"),
        ]
    )
    assert chain_ids(msgs) == ["C2"]


def test_events_without_principal_are_ignored_by_chains():
    events = [make_event("CreateAccessKey", 0, principal=""), make_event("StopLogging", 5, principal="")]
    assert chain_ids(make_detector().process_events(events)) == []


def test_store_expires_old_events():
    det = make_detector()
    det.process_event(make_event("CreateAccessKey", 0))
    det.process_event(make_event("CreateAccessKey", 600, eid="much-later"))  # advances the watermark
    stored = det.chain_engine.store.events_for(ADMIN)
    assert [e.event_id for e in stored] == ["much-later"]


def test_attack_scenario_gives_c1_and_c2_in_any_order(fixtures_dir):
    events = parse_file(fixtures_dir / "scenario_attack.json")
    rng = random.Random(1234)
    orders = [list(events), list(reversed(events))]
    for _ in range(25):
        shuffled = list(events)
        rng.shuffle(shuffled)
        orders.append(shuffled)
    for order in orders:
        msgs = make_detector().process_events(order)
        assert chain_ids(msgs) == ["C1", "C2"], [e.event_name for e in order]
        c1 = next(m for m in msgs if m.rule_id == "C1")
        assert [e["event_name"] for e in c1.events] == ["CreateUser", "AttachUserPolicy", "CreateAccessKey"]
        c2 = next(m for m in msgs if m.rule_id == "C2")
        assert [e["event_name"] for e in c2.events] == ["CreateAccessKey", "StopLogging"]
        assert sorted(m.rule_id for m in msgs if m.rule_type == "single") == ["R2", "R4"]


def test_c3_fixture(fixtures_dir):
    msgs = make_detector().process_events(parse_file(fixtures_dir / "scenario_c3_open_sg_then_instance.json"))
    assert chain_ids(msgs) == ["C3"]


def test_benign_scenario_has_no_chains(fixtures_dir):
    assert make_detector().process_events(parse_file(fixtures_dir / "scenario_benign.json")) == []


def test_chain_detection_does_not_depend_on_raw_payload_of_stored_events():
    """A store that round-trips events (like DynamoDB) loses ``raw``; identity must be the event id."""
    from dataclasses import replace

    from detector.adapters.local import MemoryChainStore
    from detector.chains import ChainEngine

    class RoundTripStore(MemoryChainStore):
        def events_for(self, principal_arn):
            return [replace(e, raw={}) for e in super().events_for(principal_arn)]

    engine = ChainEngine(load_chains(), RoundTripStore())
    first = make_event("CreateAccessKey", 0, raw={"original": True})
    second = make_event("StopLogging", 5, raw={"original": True})
    assert engine.process(first) == []
    assert [m.rule_id for m in engine.process(second)] == ["C2"]
