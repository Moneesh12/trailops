from __future__ import annotations

import copy

import pytest

from detector.models import InvalidMessageError, validate_message
from detector.parser import parse_file
from detector.suggestions import suggest_changes, suggestion_for, validate_suggestions
from tests.unit.helpers import make_detector, make_event

KEY = "AKIAIOSFODNN7EXAMPLE"


def key_event(response=None, request=None, **kw):
    return make_event(
        "CreateAccessKey",
        eid=kw.pop("eid", "k1"),
        response_elements=response
        if response is not None
        else {"accessKey": {"userName": "bob", "accessKeyId": KEY}},
        request_parameters=request or {},
        **kw,
    )


def test_suggestion_from_response_elements():
    s = suggestion_for(key_event())
    assert s == {
        "action_type": "deactivate_access_key",
        "target_user": "bob",
        "target_access_key_id": KEY,
        "source_event_id": "k1",
        "reason": s["reason"],
    }
    assert "created by compromised-admin at 2024-05-02T10:00:00Z" in s["reason"]


def test_user_falls_back_to_request_then_caller():
    no_user = {"accessKey": {"accessKeyId": KEY}}
    assert suggestion_for(key_event(no_user, {"userName": "carol"}))["target_user"] == "carol"
    assert suggestion_for(key_event(no_user, user_name="self-service"))["target_user"] == "self-service"


@pytest.mark.parametrize(
    "event",
    [
        key_event(response={}),  # no response (e.g. not logged)
        key_event(response={"accessKey": {"userName": "bob"}}),  # no key id
        key_event(response={"accessKey": {"userName": "bob", "accessKeyId": "short"}}),
        key_event(response={"accessKey": {"userName": "bad user; drop", "accessKeyId": KEY}}),
        key_event(error_code="AccessDenied"),  # the call failed: no key exists
        make_event("StopLogging"),
    ],
)
def test_no_suggestion(event):
    assert suggestion_for(event) is None


def test_one_suggestion_per_distinct_key():
    other = {"accessKey": {"userName": "bob", "accessKeyId": "AKIAI44QH8DHBEXAMPLE"}}
    events = [key_event(), key_event(eid="k2"), key_event(other, eid="k3")]
    assert [s["source_event_id"] for s in suggest_changes(events)] == ["k1", "k3"]


def test_attack_scenario_suggestions(fixtures_dir):
    msgs = {
        m.rule_id: m.to_dict()
        for m in make_detector().process_events(parse_file(fixtures_dir / "scenario_attack.json"))
    }
    assert "suggested_changes" not in msgs["R2"]
    for rule in ("R4", "C1", "C2"):
        (s,) = msgs[rule]["suggested_changes"]
        assert (s["target_user"], s["target_access_key_id"]) == ("backup-svc", KEY)
        assert validate_message(msgs[rule]) is msgs[rule]


def test_malformed_fixture_key_without_response_gets_no_suggestion(fixtures_dir):
    msgs = make_detector().process_events(parse_file(fixtures_dir / "malformed.json"))
    assert all(not m.suggested_changes for m in msgs)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda s: s.update(action_type="delete_access_key"),
        lambda s: s.update(target_access_key_id="nope"),
        lambda s: s.update(target_user="x y"),
        lambda s: s.update(source_event_id="not-in-incident"),
        lambda s: s.pop("reason"),
    ],
)
def test_message_with_invalid_suggestion_is_rejected(mutate):
    msg = copy.deepcopy(make_detector().process_event(key_event())[0].to_dict())
    mutate(msg["suggested_changes"][0])
    with pytest.raises(InvalidMessageError):
        validate_message(msg)


def test_validate_suggestions_shape():
    assert validate_suggestions("nope", set()) == "suggested_changes must be a list"
    assert validate_suggestions([], set()) is None
