from __future__ import annotations

import copy
import hashlib

import pytest

from detector.models import InvalidMessageError, validate_message
from tests.unit.helpers import make_detector, make_event


def sample_message() -> dict:
    msgs = make_detector().process_event(make_event("CreateAccessKey"))
    return msgs[0].to_dict()


def test_message_shape_and_dedupe_key():
    msg = sample_message()
    assert msg["schema_version"] == 1
    assert msg["rule_type"] == "single"
    assert msg["first_event_time"] == msg["last_event_time"] == "2024-05-02T10:00:00Z"
    expected = hashlib.sha256(f"R4|{msg['principal_arn']}|2024-05-02T10:00:00Z".encode()).hexdigest()
    assert msg["dedupe_key"] == expected
    assert set(msg["events"][0]) == {
        "event_id", "event_time", "event_name", "event_source", "source_ip", "user_agent", "arrival_rank",
    }  # fmt: skip
    assert validate_message(msg) is msg


def test_same_event_same_key_different_event_different_key():
    a = sample_message()
    b = sample_message()
    assert a["dedupe_key"] == b["dedupe_key"]
    other = make_detector().process_event(make_event("CreateAccessKey", minutes=5, eid="x"))[0].to_dict()
    assert other["dedupe_key"] != a["dedupe_key"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m.update(schema_version=2),
        lambda m: m.pop("dedupe_key"),
        lambda m: m.update(severity="catastrophic"),
        lambda m: m.update(rule_type="other"),
        lambda m: m.update(events=[]),
        lambda m: m.update(events=["nope"]),
        lambda m: m["events"][0].pop("event_id"),
        lambda m: m.update(first_event_time="yesterday"),
        lambda m: m["events"][0].update(event_time="bad"),
    ],
)
def test_invalid_messages_rejected(mutate):
    msg = copy.deepcopy(sample_message())
    mutate(msg)
    with pytest.raises(InvalidMessageError):
        validate_message(msg)


def test_non_object_rejected():
    with pytest.raises(InvalidMessageError):
        validate_message("not a dict")
