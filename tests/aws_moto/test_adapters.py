from __future__ import annotations

import gzip
import json
import random
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

import pytest

from detector.adapters.aws import (
    DynamoChainStore,
    DynamoDedupeStore,
    S3Source,
    SnsNotifier,
    SqsSink,
    SqsSource,
)
from detector.chains import ChainEngine, load_chains
from detector.engine import Detector
from detector.parser import parse_file
from detector.rules import load_single_rules
from tests.aws_moto.conftest import client
from tests.conftest import FIXTURES
from tests.unit.helpers import ADMIN, make_event

pytestmark = pytest.mark.moto


# ------------------------------------------------------------------ S3Source
def test_s3_source_reads_plain_and_gzipped_logs(aws):
    s3 = client("s3")
    s3.create_bucket(Bucket="trail-bucket")
    body = (FIXTURES / "scenario_attack.json").read_bytes()
    s3.put_object(Bucket="trail-bucket", Key="AWSLogs/1/CloudTrail/a.json", Body=body)
    s3.put_object(Bucket="trail-bucket", Key="AWSLogs/1/CloudTrail/b.json.gz", Body=gzip.compress(body))
    s3.put_object(Bucket="trail-bucket", Key="AWSLogs/1/CloudTrail/readme.txt", Body=b"ignore me")
    s3.put_object(Bucket="trail-bucket", Key="other/c.json", Body=body)
    source = S3Source("trail-bucket", prefix="AWSLogs/", client=s3)
    logs = dict(source.read_logs())
    assert sorted(logs) == ["AWSLogs/1/CloudTrail/a.json", "AWSLogs/1/CloudTrail/b.json.gz"]
    assert source.read_object("AWSLogs/1/CloudTrail/a.json") == body
    from detector.parser import parse_bytes

    assert [len(parse_bytes(blob)) for blob in logs.values()] == [5, 5]


def test_s3_source_paginates(aws):
    s3 = client("s3")
    s3.create_bucket(Bucket="big")
    for i in range(1100):
        s3.put_object(Bucket="big", Key=f"logs/{i:04d}.json", Body=b'{"Records": []}')
    assert len(list(S3Source("big", "logs/", client=s3).read_logs())) == 1100


# ------------------------------------------------------------------ DynamoDedupeStore
def test_dedupe_conditional_put(dedupe_table, dynamodb):
    store = DynamoDedupeStore(dedupe_table, dynamodb)
    assert store.seen_before("evt-1") is False
    assert store.seen_before("evt-1") is True
    assert store.seen_before("evt-2") is False
    item = dynamodb.get_item(TableName=dedupe_table, Key={"event_id": {"S": "evt-1"}})["Item"]
    assert int(item["expires_at"]["N"]) > datetime.now(UTC).timestamp()  # TTL attribute present


def test_dedupe_only_one_concurrent_writer_wins(dedupe_table):
    store = DynamoDedupeStore(dedupe_table, client("dynamodb"))
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(lambda _: store.seen_before("same-event"), range(32)))
    assert results.count(False) == 1


# ------------------------------------------------------------------ DynamoChainStore
def test_chain_store_returns_events_sorted_by_event_time(chain_table, dynamodb):
    store = DynamoChainStore(chain_table, dynamodb)
    store.add(make_event("StopLogging", 30), 3600)
    store.add(make_event("CreateUser", 0), 3600)
    store.add(make_event("CreateAccessKey", 10), 3600)
    store.add(make_event("CreateUser", 0, principal="arn:aws:iam::123456789012:user/other"), 3600)
    events = store.events_for(ADMIN)
    assert [e.event_name for e in events] == ["CreateUser", "CreateAccessKey", "StopLogging"]
    assert events[0].event_time == datetime(2024, 5, 2, 10, 0, tzinfo=UTC)
    assert [e.event_name for e in store.events_for("arn:aws:iam::123456789012:user/other")] == ["CreateUser"]
    assert store.events_for("nobody") == []


def test_chain_store_round_trips_request_parameters(chain_table, dynamodb):
    store = DynamoChainStore(chain_table, dynamodb)
    params = {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess", "nested": {"a": [1, "b"]}}
    store.add(make_event("AttachUserPolicy", 5, request_parameters=params), 3600)
    assert store.events_for(ADMIN)[0].request_parameters == params


def test_chain_store_hides_expired_items(chain_table, dynamodb):
    store = DynamoChainStore(chain_table, dynamodb)
    store.add(make_event("CreateUser", 0), ttl_seconds=-5)  # already expired (TTL deletion lags in AWS)
    store.add(make_event("CreateAccessKey", 10), ttl_seconds=3600)
    assert [e.event_name for e in store.events_for(ADMIN)] == ["CreateAccessKey"]


def test_chain_store_handles_many_events_across_query_pages(chain_table, dynamodb):
    store = DynamoChainStore(chain_table, dynamodb)
    for i in range(60):
        store.add(make_event("CreateAccessKey", i, eid=f"e{i}"), 3600)
    stored = store.events_for(ADMIN)
    assert len(stored) == 60 and stored == sorted(stored, key=lambda e: e.event_time)


def test_chains_detected_with_dynamo_stores_in_any_order(dedupe_table, chain_table, dynamodb):
    events = parse_file(FIXTURES / "scenario_attack.json")
    rng = random.Random(7)
    for attempt in range(5):
        shuffled = list(events)
        rng.shuffle(shuffled)
        # fresh state per attempt: delete everything from the previous one
        for table, keys in ((dedupe_table, ["event_id"]), (chain_table, ["principal_arn", "sort_key"])):
            for item in dynamodb.scan(TableName=table).get("Items", []):
                dynamodb.delete_item(TableName=table, Key={k: item[k] for k in keys})
        chain_store = DynamoChainStore(chain_table, dynamodb)
        det = Detector(
            dedupe=DynamoDedupeStore(dedupe_table, dynamodb),
            chain_store=chain_store,
            single_rules=load_single_rules(),
            chain_engine=ChainEngine(load_chains(), chain_store),
        )
        ids = sorted(m.rule_id for m in det.process_events(shuffled))
        assert ids == ["C1", "C2", "R2", "R4"], f"attempt {attempt}"


# ------------------------------------------------------------------ SQS
@pytest.fixture
def queues(aws):
    sqs = client("sqs")
    main = sqs.create_queue(QueueName="incidents")["QueueUrl"]
    dlq = sqs.create_queue(QueueName="incidents-dlq")["QueueUrl"]
    return sqs, main, dlq


def test_sqs_sink_and_source_round_trip(queues):
    sqs, main, dlq = queues
    SqsSink(main, sqs).publish({"dedupe_key": "k", "rule_id": "R4"})
    source = SqsSource(main, dlq, sqs, wait_seconds=0)
    ((receipt, body),) = source.receive()
    assert body == {"dedupe_key": "k", "rule_id": "R4"}
    source.ack(receipt)
    assert source.receive() == []


def test_sqs_source_returns_undecodable_bodies_as_text(queues):
    sqs, main, dlq = queues
    sqs.send_message(QueueUrl=main, MessageBody="not json {")
    sqs.send_message(QueueUrl=main, MessageBody="[1, 2]")
    bodies = [b for _, b in SqsSource(main, dlq, sqs, wait_seconds=0).receive()]
    assert sorted(bodies, key=str) == ["[1, 2]", "not json {"]


def test_sqs_reject_forwards_to_dlq_with_reason_and_removes_from_main(queues):
    sqs, main, dlq = queues
    sqs.send_message(QueueUrl=main, MessageBody='{"schema_version": 99}')
    source = SqsSource(main, dlq, sqs, wait_seconds=0)
    ((receipt, _),) = source.receive()
    source.reject(receipt, "invalid message: unsupported schema_version")
    dead = sqs.receive_message(QueueUrl=dlq, MaxNumberOfMessages=1, MessageAttributeNames=["All"])[
        "Messages"
    ][0]
    assert dead["Body"] == '{"schema_version": 99}'
    assert "unsupported schema_version" in dead["MessageAttributes"]["reject_reason"]["StringValue"]
    assert (
        sqs.get_queue_attributes(QueueUrl=main, AttributeNames=["All"])["Attributes"][
            "ApproximateNumberOfMessages"
        ]
        == "0"
    )


def test_sqs_consumer_integration_with_process_batch_shape(queues):
    """SqsSource satisfies the IncidentSource contract used by app.consumer."""
    sqs, main, dlq = queues
    for i in range(12):
        SqsSink(main, sqs).publish({"n": i})
    source = SqsSource(main, dlq, sqs, wait_seconds=0)
    seen = 0
    for _ in range(5):
        batch = source.receive(10)
        for receipt, _body in batch:
            source.ack(receipt)
        seen += len(batch)
    assert seen == 12


# ------------------------------------------------------------------ SNS
def test_sns_notifier_publishes_subject_and_message(aws):
    sns, sqs = client("sns"), client("sqs")
    topic = sns.create_topic(Name="trailops-alerts")["TopicArn"]
    queue = sqs.create_queue(QueueName="alert-capture")["QueueUrl"]
    arn = sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn)
    SnsNotifier(topic, sns).notify("[CRITICAL] C1: Privilege escalation\nnew admin", "principal=x first=y")
    msg = json.loads(sqs.receive_message(QueueUrl=queue)["Messages"][0]["Body"])
    assert msg["Subject"] == "[CRITICAL] C1: Privilege escalation new admin"
    assert msg["Message"] == "principal=x first=y"


def test_sns_subject_is_truncated_to_100_chars(aws):
    sns, sqs = client("sns"), client("sqs")
    topic = sns.create_topic(Name="t2")["TopicArn"]
    queue = sqs.create_queue(QueueName="cap2")["QueueUrl"]
    arn = sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn)
    SnsNotifier(topic, sns).notify("x" * 300, "body")
    msg = json.loads(sqs.receive_message(QueueUrl=queue)["Messages"][0]["Body"])
    assert len(msg["Subject"]) == 100


def test_chain_store_keeps_arrival_order_across_round_trip(chain_table, dynamodb):
    from dataclasses import replace

    store = DynamoChainStore(chain_table, dynamodb)
    store.add(replace(make_event("CreateUser", 0), arrival="00000000000000000002-000000001"), 3600)
    (event,) = store.events_for(ADMIN)
    assert event.arrival == "00000000000000000002-000000001"


def test_chain_store_keeps_response_elements(chain_table, dynamodb):
    store = DynamoChainStore(chain_table, dynamodb)
    response = {"accessKey": {"userName": "backup-svc", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}}
    store.add(make_event("CreateAccessKey", 0, response_elements=response), 3600)
    assert store.events_for(ADMIN)[0].response_elements == response
