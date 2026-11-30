from __future__ import annotations

import json

import pytest
import yaml

from detector.adapters.aws import S3RuleStore
from detector.lambda_handler import build_detector, handler
from detector.rulesets import RuleProvider, bundled_ruleset, replace_rule
from tests.aws_moto.conftest import client
from tests.conftest import FIXTURES

pytestmark = pytest.mark.moto

BUCKET = "trailops-rules"


def edited_doc(rule_id: str, version: int = 2, **changes) -> dict:
    base = bundled_ruleset()
    raw = yaml.safe_load(base.doc["rules"][rule_id]["yaml"])
    raw.update(changes)
    return replace_rule(base, rule_id, yaml.safe_dump(raw, sort_keys=False), version).doc


@pytest.fixture
def versioned_bucket(aws):
    s3 = client("s3")
    s3.create_bucket(Bucket=BUCKET)
    s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    return s3


def test_load_returns_none_when_nothing_published(versioned_bucket):
    assert S3RuleStore(BUCKET, client=versioned_bucket).load() is None


def test_publish_creates_object_versions_and_load_reads_the_latest(versioned_bucket):
    store = S3RuleStore(BUCKET, "rules/active.json", versioned_bucket)
    first, second = edited_doc("R4", 2, severity="high"), edited_doc("R4", 3, severity="critical")
    v1, v2 = store.publish(first), store.publish(second)
    assert v1 and v2 and v1 != v2  # S3 VersionIds
    assert store.load() == second
    versions = versioned_bucket.list_object_versions(Bucket=BUCKET, Prefix="rules/active.json")["Versions"]
    assert len(versions) == 2  # the earlier ruleset is kept for rollback / audit
    head = versioned_bucket.head_object(Bucket=BUCKET, Key="rules/active.json")
    assert head["Metadata"]["ruleset-hash"] == second["hash"]


def test_oversized_object_is_refused(versioned_bucket):
    versioned_bucket.put_object(
        Bucket=BUCKET, Key="rules/active.json", Body=b"x" * (S3RuleStore.MAX_BYTES + 10)
    )
    with pytest.raises(ValueError, match="too large"):
        S3RuleStore(BUCKET, client=versioned_bucket).load()


def test_provider_reads_s3_and_falls_back_to_bundled_then_keeps_last_good(versioned_bucket):
    store = S3RuleStore(BUCKET, client=versioned_bucket)
    assert RuleProvider(store, ttl_seconds=0).get().origin == "bundled"
    doc = edited_doc("R4", severity="high")
    store.publish(doc)
    provider = RuleProvider(store, ttl_seconds=0)
    assert provider.get().hash == doc["hash"]
    versioned_bucket.put_object(
        Bucket=BUCKET, Key="rules/active.json", Body=b'{"format": 1, "hash": "x", "rules": {}}'
    )
    assert provider.get().hash == doc["hash"]  # tampered/invalid object: last good ruleset kept


# ------------------------------------------------------------------ Lambda picks up approved rules
@pytest.fixture
def stack(versioned_bucket, dedupe_table, chain_table):
    sqs, sns = client("sqs"), client("sns")
    incidents = sqs.create_queue(QueueName="incidents")["QueueUrl"]
    topic = sns.create_topic(Name="alerts")["TopicArn"]
    env = {
        "TRAILOPS_DEDUPE_TABLE": dedupe_table,
        "TRAILOPS_CHAIN_TABLE": chain_table,
        "TRAILOPS_INCIDENT_QUEUE_URL": incidents,
        "TRAILOPS_SNS_TOPIC_ARN": topic,
        "TRAILOPS_RULES_BUCKET": BUCKET,
        "TRAILOPS_RULES_TTL_SECONDS": "0",
    }
    clients = {"dynamodb": client("dynamodb"), "sqs": sqs, "sns": sns, "s3": versioned_bucket}
    return {"s3": versioned_bucket, "sqs": sqs, "incidents": incidents, "env": env, "clients": clients}


def drain(stack):
    out = []
    while True:
        msgs = (
            stack["sqs"]
            .receive_message(QueueUrl=stack["incidents"], MaxNumberOfMessages=10)
            .get("Messages", [])
        )
        if not msgs:
            return out
        for m in msgs:
            out.append(json.loads(m["Body"]))
            stack["sqs"].delete_message(QueueUrl=stack["incidents"], ReceiptHandle=m["ReceiptHandle"])


def put_log(stack, key: str, fixture: str):
    stack["s3"].put_object(Bucket=BUCKET, Key=key, Body=(FIXTURES / fixture).read_bytes())


def event_for(key: str) -> dict:
    body = {"Records": [{"s3": {"bucket": {"name": BUCKET}, "object": {"key": key}}}]}
    return {"Records": [{"messageId": "m1", "body": json.dumps(body)}]}


def test_lambda_without_published_rules_uses_the_bundled_ones(stack):
    det = build_detector(stack["env"], stack["clients"])
    put_log(stack, "logs/r4.json", "single_r4_new_access_key.json")
    handler(event_for("logs/r4.json"), None, detector=det, s3_client=stack["s3"])
    (msg,) = drain(stack)
    assert (
        msg["rule_id"] == "R4" and msg["rule_version"] == 1 and msg["ruleset_hash"] == bundled_ruleset().hash
    )


def test_lambda_applies_a_newly_published_ruleset_without_redeploy(stack):
    det = build_detector(stack["env"], stack["clients"])
    store = S3RuleStore(BUCKET, client=stack["s3"])
    put_log(stack, "logs/r4.json", "single_r4_new_access_key.json")
    put_log(stack, "logs/r5.json", "single_r5_open_security_group.json")

    doc = edited_doc("R4", 2, severity="critical")
    store.publish(doc)
    handler(event_for("logs/r4.json"), None, detector=det, s3_client=stack["s3"])
    (msg,) = drain(stack)
    assert (msg["rule_id"], msg["severity"], msg["rule_version"]) == ("R4", "critical", 2)
    assert msg["ruleset_hash"] == doc["hash"]

    off = edited_doc("R5", 2, enabled=False)
    store.publish(off)
    handler(event_for("logs/r5.json"), None, detector=det, s3_client=stack["s3"])
    assert drain(stack) == []  # R5 is disabled in the new ruleset
