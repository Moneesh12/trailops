from __future__ import annotations

import copy
import json

import pytest

from detector.explain import explain_events, explain_file, main, render_text
from detector.models import InvalidMessageError, validate_message
from detector.parser import parse_file
from tests.unit.helpers import make_detector, make_event


# ------------------------------------------------------------------ arrival order in messages
def test_chain_message_records_arrival_rank_and_completing_event(fixtures_dir):
    msgs = make_detector().process_events(parse_file(fixtures_dir / "scenario_attack.json"))
    c1 = next(m.to_dict() for m in msgs if m.rule_id == "C1")
    assert [(e["event_name"], e["arrival_rank"]) for e in c1["events"]] == [
        ("CreateUser", 3),
        ("AttachUserPolicy", 1),
        ("CreateAccessKey", 2),
    ]
    completing = next(e for e in c1["events"] if e["event_id"] == c1["completed_by_event_id"])
    assert completing["event_name"] == "CreateUser"
    assert validate_message(c1) is c1


def test_in_order_chain_has_matching_ranks():
    msgs = make_detector().process_events([make_event("CreateAccessKey", 0), make_event("StopLogging", 5)])
    c2 = next(m.to_dict() for m in msgs if m.rule_id == "C2")
    assert [e["arrival_rank"] for e in c2["events"]] == [1, 2]
    assert c2["completed_by_event_id"] == c2["events"][1]["event_id"]


def test_single_incident_is_completed_by_its_own_event():
    msg = make_detector().process_event(make_event("CreateAccessKey", eid="k1"))[0].to_dict()
    assert msg["completed_by_event_id"] == "k1" and msg["events"][0]["arrival_rank"] == 1


def test_arrival_fields_do_not_change_dedupe_key():
    a = make_detector().process_events([make_event("CreateAccessKey", 0), make_event("StopLogging", 5)])
    b = make_detector().process_events([make_event("StopLogging", 5), make_event("CreateAccessKey", 0)])
    key = {m.rule_id: m.dedupe_key for m in a}
    assert {m.rule_id: m.dedupe_key for m in b} == key


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m["events"][0].update(arrival_rank=0),
        lambda m: m["events"][0].update(arrival_rank="1"),
        lambda m: m["events"][0].update(arrival_rank=True),
        lambda m: m.update(completed_by_event_id="not-an-event-of-this-incident"),
        lambda m: m.update(completed_by_event_id=5),
    ],
)
def test_invalid_optional_fields_rejected(mutate):
    msg = copy.deepcopy(make_detector().process_event(make_event("CreateAccessKey"))[0].to_dict())
    mutate(msg)
    with pytest.raises(InvalidMessageError):
        validate_message(msg)


def test_optional_fields_may_be_absent():
    msg = make_detector().process_event(make_event("CreateAccessKey"))[0].to_dict()
    msg.pop("completed_by_event_id")
    msg["events"][0].pop("arrival_rank")
    assert validate_message(msg) is msg


# ------------------------------------------------------------------ explain
def test_explain_attack_scenario(fixtures_dir):
    report = explain_file(fixtures_dir / "scenario_attack.json")
    traces = report.traces
    assert [t.event_name for t in traces] == [
        "StopLogging", "AttachUserPolicy", "DescribeInstances", "CreateAccessKey", "CreateUser",
    ]  # fmt: skip
    assert [t.late_by for t in traces] == [0, 1, 2, 1, 4]
    assert report.incident_ids == ["R2", "R4", "C2", "C1"]
    last = traces[-1]
    assert [i.rule_id for i in last.incidents] == ["C1"]
    assert [p.seen_steps for p in last.progress] == [[1, 2, 3]]
    attach = traces[1]
    assert attach.progress[0].chain_id == "C1" and attach.progress[0].seen_steps == [2]
    assert attach.progress[0].missing[0].startswith("step 1 CreateUser")


def test_explain_benign_reports_near_misses_and_no_incidents(fixtures_dir):
    report = explain_file(fixtures_dir / "scenario_benign.json")
    assert report.incident_ids == []
    login = report.traces[0]
    assert [(r.rule_id, r.matched) for r in login.rules] == [("R1", False)]
    assert "was 'IAMUser'" in login.rules[0].reasons[0]
    sg = next(t for t in report.traces if t.event_name == "AuthorizeSecurityGroupIngress")
    assert [(r.rule_id, r.matched) for r in sg.rules] == [("R5", False)]
    assert [(s.chain_id, s.matched) for s in sg.steps] == [("C3", False)]
    readonly = next(t for t in report.traces if t.event_name == "AttachUserPolicy")
    assert [(s.chain_id, s.step, s.matched) for s in readonly.steps] == [("C1", 2, False)]


def test_explain_marks_duplicates():
    ev = make_event("CreateAccessKey", eid="same")
    traces = explain_events([ev, ev])
    assert [t.duplicate for t in traces] == [False, True]
    assert traces[1].incidents == [] and traces[1].rules == []


def test_verbose_lists_rules_that_do_not_apply():
    (trace,) = explain_events([make_event("ListBuckets")], verbose=True)
    assert {r.rule_id for r in trace.rules} == {"R1", "R2", "R3", "R4", "R5"}
    assert all(not r.matched for r in trace.rules)


def test_text_report_is_ascii_and_tells_the_story(fixtures_dir):
    text = render_text(explain_file(fixtures_dir / "scenario_attack.json"))
    text.encode("ascii")  # safe on any console
    assert "[LATE: happened before 4 already-received event(s)]" in text
    assert "[COMPLETED] C1" in text
    assert "CreateUser 10:00:00 (arrived 3) -> AttachUserPolicy 10:05:00 (arrived 1)" in text
    assert text.rstrip().endswith("Incidents: 4 ['R2', 'R4', 'C2', 'C1']")


def test_cli_json_output(fixtures_dir, capsys):
    assert main([str(fixtures_dir / "scenario_attack.json"), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["incidents"] == ["R2", "R4", "C2", "C1"]
    assert data["traces"][4]["incidents"][0]["rule_id"] == "C1"


def test_cli_missing_file(tmp_path, capsys):
    assert main([str(tmp_path / "nope.json")]) == 2


def test_explain_malformed_file_counts_skips(fixtures_dir):
    report = explain_file(fixtures_dir / "malformed.json")
    assert report.skipped == 5 and report.parsed == 2
