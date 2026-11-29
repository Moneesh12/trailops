from __future__ import annotations

import pytest

from detector.parser import parse_file
from detector.rules import RuleConfigError, load_single_rules
from tests.unit.helpers import make_detector, make_event


def rule_ids(messages):
    return sorted(m.rule_id for m in messages)


@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        ("single_r1_root_login.json", ["R1"]),
        ("single_r2_stop_logging.json", ["R2", "R2"]),
        ("single_r3_public_bucket.json", ["R3", "R3"]),
        ("single_r4_new_access_key.json", ["R4"]),
        ("single_r5_open_security_group.json", ["R5", "R5"]),
    ],
)
def test_each_fixture_triggers_its_rule(fixtures_dir, fixture, expected):
    msgs = make_detector().process_events(parse_file(fixtures_dir / fixture))
    assert rule_ids(msgs) == expected


def test_benign_scenario_gives_zero_detections(fixtures_dir):
    det = make_detector()
    assert det.process_events(parse_file(fixtures_dir / "scenario_benign.json")) == []


def test_r1_requires_root_principal():
    det = make_detector()
    assert det.process_event(make_event("ConsoleLogin", principal_type="IAMUser")) == []
    msgs = det.process_event(make_event("ConsoleLogin", eid="root", principal_type="Root"))
    assert rule_ids(msgs) == ["R1"] and msgs[0].severity == "high"


def test_r5_ignores_private_cidr_and_matches_ipv6():
    det = make_detector()
    private = {"ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}}]}}
    assert det.process_event(make_event("AuthorizeSecurityGroupIngress", request_parameters=private)) == []
    v6 = {"ipPermissions": {"items": [{"ipv6Ranges": {"items": [{"cidrIpv6": "::/0"}]}}]}}
    msgs = det.process_event(make_event("AuthorizeSecurityGroupIngress", eid="v6", request_parameters=v6))
    assert rule_ids(msgs) == ["R5"]


def test_severities():
    sev = {r.id: r.severity for r in load_single_rules()}
    assert sev == {"R1": "high", "R2": "critical", "R3": "high", "R4": "medium", "R5": "high"}


def test_bad_rules_file_rejected(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("rules:\n  - id: X\n    title: t\n    severity: nope\n    event_names: [A]\n")
    with pytest.raises(RuleConfigError):
        load_single_rules(bad)
    missing = tmp_path / "missing.yaml"
    missing.write_text("rules:\n  - id: X\n")
    with pytest.raises(RuleConfigError):
        load_single_rules(missing)
