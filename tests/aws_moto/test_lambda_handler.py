from __future__ import annotations

import gzip
import json
import urllib.parse
import zipfile

import pytest

from detector.lambda_handler import build_detector, extract_s3_objects, handler
from detector.package_lambda import build_zip
from tests.aws_moto.conftest import client
from tests.conftest import FIXTURES

pytestmark = pytest.mark.moto


@pytest.fixture
def stack(aws, dedupe_table, chain_table):
    s3, sqs, sns = client("s3"), client("sqs"), client("sns")
    s3.create_bucket(Bucket="trail-bucket")
    incidents = sqs.create_queue(QueueName="incidents")["QueueUrl"]
    alerts_q = sqs.create_queue(QueueName="alerts")["QueueUrl"]
    topic = sns.create_topic(Name="alerts")["TopicArn"]
    arn = sqs.get_queue_attributes(QueueUrl=alerts_q, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn)
    env = {
        "TRAILOPS_DEDUPE_TABLE": dedupe_table,
        "TRAILOPS_CHAIN_TABLE": chain_table,
        "TRAILOPS_INCIDENT_QUEUE_URL": incidents,
        "TRAILOPS_SNS_TOPIC_ARN": topic,
    }
    detector = build_detector(env, {"dynamodb": client("dynamodb"), "sqs": sqs, "sns": sns})
    return {"s3": s3, "sqs": sqs, "incidents": incidents, "alerts": alerts_q, "detector": detector}


def put_log(stack, key: str, records: list[dict], gz: bool = False) -> None:
    body = json.dumps({"Records": records}).encode()
    stack["s3"].put_object(Bucket="trail-bucket", Key=key, Body=gzip.compress(body) if gz else body)


def sqs_event(*keys: str) -> dict:
    return {
        "Records": [
            {
                "messageId": f"m{i}",
                "body": json.dumps(
                    {
                        "Records": [
                            {
                                "s3": {
                                    "bucket": {"name": "trail-bucket"},
                                    "object": {"key": urllib.parse.quote_plus(k)},
                                }
                            }
                        ]
                    }
                ),
            }
            for i, k in enumerate(keys)
        ]
    }


def drain(stack, queue: str) -> list[dict]:
    out = []
    while True:
        msgs = stack["sqs"].receive_message(QueueUrl=queue, MaxNumberOfMessages=10).get("Messages", [])
        if not msgs:
            return out
        for m in msgs:
            out.append(json.loads(m["Body"]))
            stack["sqs"].delete_message(QueueUrl=queue, ReceiptHandle=m["ReceiptHandle"])


def records() -> list[dict]:
    return json.loads((FIXTURES / "scenario_attack.json").read_text())["Records"]


def run(stack, event: dict) -> dict:
    return handler(event, None, detector=stack["detector"], s3_client=stack["s3"])


def test_attack_log_produces_four_incidents_and_alerts(stack):
    put_log(stack, "AWSLogs/123/CloudTrail/us-east-1/2024/05/02/attack.json.gz", records(), gz=True)
    result = run(stack, sqs_event("AWSLogs/123/CloudTrail/us-east-1/2024/05/02/attack.json.gz"))
    assert result == {"batchItemFailures": []}
    messages = drain(stack, stack["incidents"])
    assert sorted(m["rule_id"] for m in messages) == ["C1", "C2", "R2", "R4"]
    assert all(m["schema_version"] == 1 and len(m["dedupe_key"]) == 64 for m in messages)
    alerts = drain(stack, stack["alerts"])
    assert len(alerts) == 4 and any("C1" in a["Subject"] for a in alerts)


def test_reprocessing_the_same_file_creates_no_duplicates(stack):
    put_log(stack, "attack.json", records())
    run(stack, sqs_event("attack.json"))
    assert len(drain(stack, stack["incidents"])) == 4
    run(stack, sqs_event("attack.json"))
    assert drain(stack, stack["incidents"]) == []


def test_late_event_in_a_later_invocation_completes_the_chain(stack):
    recs = {r["eventName"]: r for r in records()}
    put_log(stack, "part1.json", [recs["CreateAccessKey"], recs["CreateUser"]])
    put_log(stack, "part2.json", [recs["StopLogging"]])
    put_log(stack, "part3.json", [recs["AttachUserPolicy"]])  # arrives last, completes C1
    run(stack, sqs_event("part1.json"))
    assert sorted(m["rule_id"] for m in drain(stack, stack["incidents"])) == ["R4"]
    run(stack, sqs_event("part2.json"))
    assert sorted(m["rule_id"] for m in drain(stack, stack["incidents"])) == ["C2", "R2"]
    run(stack, sqs_event("part3.json"))
    assert sorted(m["rule_id"] for m in drain(stack, stack["incidents"])) == ["C1"]


def test_benign_log_creates_nothing(stack):
    benign = json.loads((FIXTURES / "scenario_benign.json").read_text())["Records"]
    put_log(stack, "benign.json", benign)
    run(stack, sqs_event("benign.json"))
    assert drain(stack, stack["incidents"]) == []
    assert drain(stack, stack["alerts"]) == []


def test_missing_object_is_reported_as_batch_item_failure(stack):
    put_log(stack, "ok.json", records())
    result = run(stack, sqs_event("does-not-exist.json", "ok.json"))
    assert result == {"batchItemFailures": [{"itemIdentifier": "m0"}]}
    assert len(drain(stack, stack["incidents"])) == 4  # the good message still processed


def test_url_encoded_keys_are_decoded(stack):
    put_log(stack, "AWSLogs/a b/log+file.json", records())
    run(stack, sqs_event("AWSLogs/a b/log+file.json"))
    assert len(drain(stack, stack["incidents"])) == 4


def test_extract_s3_objects_handles_sns_envelope_and_test_event():
    inner = {"Records": [{"s3": {"bucket": {"name": "b"}, "object": {"key": "k%2Fx"}}}]}
    assert extract_s3_objects(json.dumps({"Type": "Notification", "Message": json.dumps(inner)})) == [
        ("b", "k/x")
    ]
    assert extract_s3_objects(json.dumps({"Service": "Amazon S3", "Event": "s3:TestEvent"})) == []
    assert extract_s3_objects("[]") == []


def test_package_zip_contains_handler_rules_and_no_local_only_modules(tmp_path):
    out = build_zip(tmp_path / "dist" / "detector.zip", skip_deps=True)
    names = set(zipfile.ZipFile(out).namelist())
    assert {
        "detector/lambda_handler.py", "detector/adapters/aws.py",
        "detector/rules/single.yaml", "detector/rules/chains.yaml",
    } <= names  # fmt: skip
    assert "detector/replay.py" not in names
    assert not any(n.endswith(".pyc") or ".env" in n for n in names)
