"""AWS (Phase 2) implementations of the ports. Written and tested with moto in Phase 1.

Nothing in Phase 1 calls real AWS: tests run under ``moto.mock_aws`` with dummy credentials.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Iterator
from datetime import datetime
from typing import Any

import boto3

from detector.models import Event, format_time, parse_time

log = logging.getLogger("trailops.aws")

DEDUPE_TTL_SECONDS = 7 * 24 * 3600


def _now() -> int:
    return int(time.time())


class S3Source:
    """Reads CloudTrail log files (*.json, *.json.gz) from an S3 bucket/prefix."""

    def __init__(self, bucket: str, prefix: str = "", client: Any = None) -> None:
        self.bucket = bucket
        self.prefix = prefix
        self.client = client or boto3.client("s3")

    def read_object(self, key: str) -> bytes:
        """Download one object (used by the Lambda for the key named in an S3 notification)."""
        return self.client.get_object(Bucket=self.bucket, Key=key)["Body"].read()

    def read_logs(self) -> Iterator[tuple[str, bytes]]:
        paginator = self.client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=self.bucket, Prefix=self.prefix):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if key.endswith((".json", ".json.gz")):
                    yield key, self.read_object(key)


class DynamoDedupeStore:
    """Event-id dedupe via a DynamoDB conditional put (atomic). Key: ``event_id`` (S); TTL: ``expires_at``."""

    def __init__(self, table: str, client: Any = None, ttl_seconds: int = DEDUPE_TTL_SECONDS) -> None:
        self.table = table
        self.client = client or boto3.client("dynamodb")
        self.ttl_seconds = ttl_seconds

    def seen_before(self, event_id: str) -> bool:
        try:
            self.client.put_item(
                TableName=self.table,
                Item={"event_id": {"S": event_id}, "expires_at": {"N": str(_now() + self.ttl_seconds)}},
                ConditionExpression="attribute_not_exists(event_id)",
            )
        except self.client.exceptions.ConditionalCheckFailedException:
            return True
        return False


def _event_to_json(event: Event) -> str:
    return json.dumps(
        {
            "event_id": event.event_id,
            "event_time": format_time(event.event_time),
            "event_name": event.event_name,
            "event_source": event.event_source,
            "principal_arn": event.principal_arn,
            "principal_type": event.principal_type,
            "user_name": event.user_name,
            "account_id": event.account_id,
            "region": event.region,
            "source_ip": event.source_ip,
            "user_agent": event.user_agent,
            "error_code": event.error_code,
            "request_parameters": event.request_parameters,
            "response_elements": event.response_elements,
            "arrival": event.arrival,
        }
    )


def _event_from_json(blob: str) -> Event:
    data = json.loads(blob)
    data["event_time"] = parse_time(data["event_time"])
    return Event(**data)


class DynamoChainStore:
    """Per-principal chain state. Keys: ``principal_arn`` (S, partition) + ``sort_key`` (S, event time + id).

    Items expire ``ttl_seconds`` (the longest chain window) after they were stored, via DynamoDB TTL on
    ``expires_at``. TTL deletion lags, so reads also filter expired items.
    """

    def __init__(self, table: str, client: Any = None) -> None:
        self.table = table
        self.client = client or boto3.client("dynamodb")

    def add(self, event: Event, ttl_seconds: int) -> None:
        self.client.put_item(
            TableName=self.table,
            Item={
                "principal_arn": {"S": event.principal_arn},
                "sort_key": {"S": f"{format_time(event.event_time)}#{event.event_id}"},
                "event": {"S": _event_to_json(event)},
                "expires_at": {"N": str(_now() + ttl_seconds)},
            },
        )

    def events_for(self, principal_arn: str) -> list[Event]:
        events: list[Event] = []
        kwargs: dict[str, Any] = {
            "TableName": self.table,
            "KeyConditionExpression": "principal_arn = :p",
            "ExpressionAttributeValues": {":p": {"S": principal_arn}},
            "ScanIndexForward": True,
            "ConsistentRead": True,
        }
        now = _now()
        while True:
            resp = self.client.query(**kwargs)
            for item in resp.get("Items", []):
                if int(item["expires_at"]["N"]) >= now:
                    events.append(_event_from_json(item["event"]["S"]))
            if "LastEvaluatedKey" not in resp:
                break
            kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
        return sorted(events, key=lambda e: (e.event_time, e.event_id))

    def purge_before(self, cutoff: datetime) -> None:
        """No-op: DynamoDB TTL removes expired items."""


class SqsSink:
    """Publishes incident messages to an SQS queue (the 'incidents' queue)."""

    def __init__(self, queue_url: str, client: Any = None) -> None:
        self.queue_url = queue_url
        self.client = client or boto3.client("sqs")

    def publish(self, message: dict) -> None:
        self.client.send_message(QueueUrl=self.queue_url, MessageBody=json.dumps(message))


class SqsSource:
    """Consumes incident messages from SQS. ``reject`` forwards to the DLQ (with the reason) and deletes."""

    def __init__(self, queue_url: str, dlq_url: str = "", client: Any = None, wait_seconds: int = 5) -> None:
        self.queue_url = queue_url
        self.dlq_url = dlq_url
        self.client = client or boto3.client("sqs")
        self.wait_seconds = wait_seconds
        self._raw: dict[str, str] = {}

    def receive(self, max_messages: int = 10) -> list[tuple[str, dict | str]]:
        resp = self.client.receive_message(
            QueueUrl=self.queue_url,
            MaxNumberOfMessages=max(1, min(max_messages, 10)),
            WaitTimeSeconds=self.wait_seconds,
        )
        out: list[tuple[str, dict | str]] = []
        for msg in resp.get("Messages", []):
            receipt = msg["ReceiptHandle"]
            self._raw[receipt] = msg["Body"]
            try:
                body: dict | str = json.loads(msg["Body"])
                if not isinstance(body, dict):
                    body = msg["Body"]
            except ValueError:
                body = msg["Body"]
            out.append((receipt, body))
        return out

    def ack(self, receipt: str) -> None:
        self.client.delete_message(QueueUrl=self.queue_url, ReceiptHandle=receipt)
        self._raw.pop(receipt, None)

    def reject(self, receipt: str, reason: str) -> None:
        raw = self._raw.pop(receipt, "")
        if self.dlq_url:
            self.client.send_message(
                QueueUrl=self.dlq_url,
                MessageBody=raw or "<unavailable>",
                MessageAttributes={
                    "reject_reason": {"DataType": "String", "StringValue": reason[:500] or "unknown"}
                },
            )
        self.client.delete_message(QueueUrl=self.queue_url, ReceiptHandle=receipt)


class SnsNotifier:
    """Sends an alert email through an SNS topic."""

    def __init__(self, topic_arn: str, client: Any = None) -> None:
        self.topic_arn = topic_arn
        self.client = client or boto3.client("sns")

    def notify(self, subject: str, body: str) -> None:
        clean = re.sub(r"[^\x20-\x7e]", " ", subject).strip()[:100] or "TrailOps alert"
        self.client.publish(TopicArn=self.topic_arn, Subject=clean, Message=body)


class S3RuleStore:
    """Active ruleset document as an object in a **versioned** S3 bucket (Phase 2).

    ``publish`` writes a new object version and returns its ``VersionId``; ``load`` reads the latest
    version and returns None if the object does not exist yet. Enable bucket versioning so every
    published ruleset is kept.
    """

    MAX_BYTES = 1024 * 1024

    def __init__(self, bucket: str, key: str = "rules/active.json", client: Any = None) -> None:
        self.bucket = bucket
        self.key = key
        self.client = client or boto3.client("s3")

    def load(self) -> dict | None:
        try:
            resp = self.client.get_object(Bucket=self.bucket, Key=self.key)
        except self.client.exceptions.NoSuchKey:
            return None
        body = resp["Body"].read(self.MAX_BYTES + 1)
        if len(body) > self.MAX_BYTES:
            raise ValueError("ruleset object is too large")
        return json.loads(body.decode("utf-8"))

    def publish(self, doc: dict) -> str:
        resp = self.client.put_object(
            Bucket=self.bucket,
            Key=self.key,
            Body=json.dumps(doc, sort_keys=True).encode("utf-8"),
            ContentType="application/json",
            Metadata={"ruleset-hash": str(doc.get("hash", ""))},
        )
        return resp.get("VersionId") or str(doc.get("hash", ""))
