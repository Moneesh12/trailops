from __future__ import annotations

import gzip
import json

from detector.parser import ParseStats, parse_bytes, parse_document, parse_file, parse_record


def good_record(**over):
    rec = {
        "eventID": "e1",
        "eventTime": "2024-05-01T10:00:00Z",
        "eventName": "CreateAccessKey",
        "eventSource": "iam.amazonaws.com",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.1",
        "userAgent": "aws-cli",
        "recipientAccountId": "123456789012",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/a", "userName": "a"},
        "requestParameters": {"userName": "a"},
    }
    rec.update(over)
    return rec


def test_normalises_all_fields():
    ev = parse_record(good_record())
    assert ev is not None
    assert ev.event_id == "e1"
    assert ev.event_time.isoformat() == "2024-05-01T10:00:00+00:00"
    assert ev.principal_arn == "arn:aws:iam::1:user/a"
    assert ev.principal_type == "IAMUser"
    assert ev.user_name == "a"
    assert ev.account_id == "123456789012"
    assert ev.region == "us-east-1"
    assert ev.request_parameters == {"userName": "a"}


def test_non_utc_time_converted_to_utc():
    ev = parse_record(good_record(eventTime="2024-05-01T12:00:00+02:00"))
    assert ev is not None
    assert ev.event_time.isoformat() == "2024-05-01T10:00:00+00:00"


def test_missing_optional_fields_do_not_crash():
    ev = parse_record({"eventID": "e", "eventName": "X", "eventTime": "2024-05-01T10:00:00Z"})
    assert ev is not None
    assert ev.principal_arn == ""
    assert ev.request_parameters == {}


def test_null_request_parameters_become_empty_dict():
    ev = parse_record(good_record(requestParameters=None))
    assert ev is not None and ev.request_parameters == {}


def test_skips_unusable_records_with_reasons():
    stats = ParseStats()
    doc = {
        "Records": [
            good_record(),
            {k: v for k, v in good_record().items() if k != "eventID"},
            {k: v for k, v in good_record(eventID="e2").items() if k != "eventName"},
            good_record(eventID="e3", eventTime="garbage"),
            good_record(eventID="e4", eventTime=None),
            "string",
            None,
        ]
    }
    events = parse_document(doc, stats)
    assert [e.event_id for e in events] == ["e1"]
    assert stats.total == 7 and stats.parsed == 1 and stats.skipped == 6
    assert stats.reasons["missing eventID"] == 1
    assert stats.reasons["missing eventName"] == 1
    assert stats.reasons["invalid eventTime"] == 1
    assert stats.reasons["missing eventTime"] == 1
    assert stats.reasons["record is not an object"] == 2


def test_document_without_records_is_skipped_not_crash():
    stats = ParseStats()
    assert parse_document({"nope": 1}, stats) == []
    assert parse_document([1, 2], stats) == []
    assert stats.skipped == 2


def test_gzip_and_plain_bytes():
    blob = json.dumps({"Records": [good_record()]}).encode()
    assert len(parse_bytes(blob)) == 1
    assert len(parse_bytes(gzip.compress(blob))) == 1


def test_corrupt_bytes_are_counted():
    stats = ParseStats()
    assert parse_bytes(b"\x1f\x8bnot-really-gzip", stats) == []
    assert parse_bytes(b"{broken", stats) == []
    assert stats.skipped == 2


def test_malformed_fixture(fixtures_dir):
    stats = ParseStats()
    events = parse_file(fixtures_dir / "malformed.json", stats)
    assert {e.event_id for e in events} == {
        "dddddddd-0000-4000-8000-000000000001",
        "dddddddd-0000-4000-8000-000000000004",
    }
    assert stats.skipped == 5
