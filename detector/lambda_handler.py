"""AWS Lambda entry point: S3 notification (via SQS) -> detector -> DynamoDB / SNS / incidents queue.

Environment variables:
  TRAILOPS_DEDUPE_TABLE, TRAILOPS_CHAIN_TABLE, TRAILOPS_INCIDENT_QUEUE_URL, TRAILOPS_SNS_TOPIC_ARN
  Optional: TRAILOPS_RULES_BUCKET (+ TRAILOPS_RULES_KEY, TRAILOPS_RULES_TTL_SECONDS) to read the active
  ruleset from a versioned S3 object; without it the bundled rules are used.
Returns an SQS partial-batch response so only failed messages are retried (and eventually reach the DLQ).
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any
from urllib.parse import unquote_plus

import boto3

from detector.adapters.aws import (
    DynamoChainStore,
    DynamoDedupeStore,
    S3RuleStore,
    S3Source,
    SnsNotifier,
    SqsSink,
)
from detector.chains import ChainEngine
from detector.engine import Detector
from detector.parser import ParseStats, parse_bytes
from detector.rulesets import RuleProvider

log = logging.getLogger("trailops.lambda")
log.setLevel(logging.INFO)

_detector: Detector | None = None


def build_detector(env: dict[str, str] | None = None, clients: dict[str, Any] | None = None) -> Detector:
    """Wire the detector to its AWS adapters from environment variables."""
    env = env if env is not None else dict(os.environ)
    clients = clients or {}
    dynamodb = clients.get("dynamodb") or boto3.client("dynamodb")
    chain_store = DynamoChainStore(env["TRAILOPS_CHAIN_TABLE"], dynamodb)
    # Active ruleset: a versioned S3 object when TRAILOPS_RULES_BUCKET is set, else the bundled YAML.
    rule_store = None
    if env.get("TRAILOPS_RULES_BUCKET"):
        rule_store = S3RuleStore(
            env["TRAILOPS_RULES_BUCKET"],
            env.get("TRAILOPS_RULES_KEY", "rules/active.json"),
            clients.get("s3"),
        )
    provider = RuleProvider(rule_store, ttl_seconds=float(env.get("TRAILOPS_RULES_TTL_SECONDS", "60")))
    return Detector(
        dedupe=DynamoDedupeStore(env["TRAILOPS_DEDUPE_TABLE"], dynamodb),
        chain_store=chain_store,
        single_rules=[],
        chain_engine=ChainEngine([], chain_store),
        sink=SqsSink(env["TRAILOPS_INCIDENT_QUEUE_URL"], clients.get("sqs")),
        notifier=SnsNotifier(env["TRAILOPS_SNS_TOPIC_ARN"], clients.get("sns")),
        rules_provider=provider.get,
    )


def extract_s3_objects(body: Any) -> list[tuple[str, str]]:
    """(bucket, key) pairs from an S3 notification, optionally wrapped in an SNS envelope or a JSON string."""
    if isinstance(body, str):
        body = json.loads(body)
    if not isinstance(body, dict):
        return []
    if "Message" in body and "Records" not in body:  # SNS envelope
        return extract_s3_objects(body["Message"])
    objects = []
    for rec in body.get("Records", []):
        s3 = rec.get("s3") if isinstance(rec, dict) else None
        if s3:
            objects.append((s3["bucket"]["name"], unquote_plus(s3["object"]["key"])))
    return objects


def process_s3_object(detector: Detector, bucket: str, key: str, s3_client: Any = None) -> int:
    """Download, parse and run one CloudTrail log file. Returns the number of incidents emitted."""
    blob = S3Source(bucket, client=s3_client).read_object(key)
    stats = ParseStats()
    events = parse_bytes(blob, stats)
    messages = detector.process_events(events)
    log.info(
        "s3://%s/%s records=%d parsed=%d skipped=%d incidents=%d",
        bucket, key, stats.total, stats.parsed, stats.skipped, len(messages),
    )  # fmt: skip
    return len(messages)


def handler(
    event: dict, context: Any = None, *, detector: Detector | None = None, s3_client: Any = None
) -> dict:
    """Process an SQS batch whose bodies are S3 notifications (also accepts a bare S3 event)."""
    global _detector  # noqa: PLW0603
    det = detector
    if det is None:
        if _detector is None:
            _detector = build_detector()
        det = _detector
    failures: list[dict[str, str]] = []
    for record in event.get("Records", []):
        message_id = record.get("messageId", "")
        try:
            if "body" in record:
                objects = extract_s3_objects(record["body"])
            else:  # direct S3 invocation
                objects = extract_s3_objects({"Records": [record]})
            for bucket, key in objects:
                process_s3_object(det, bucket, key, s3_client)
        except Exception:
            log.exception("failed to process message %s", message_id)
            if message_id:
                failures.append({"itemIdentifier": message_id})
            else:
                raise
    return {"batchItemFailures": failures}
