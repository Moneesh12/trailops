"""moto fixtures. Every test runs under ``mock_aws``: no real AWS call can happen."""

from __future__ import annotations

import os
from collections.abc import Iterator

import boto3
import pytest
from moto import mock_aws

REGION = "us-east-1"


@pytest.fixture(autouse=True)
def _dummy_credentials_only() -> None:
    assert os.environ["AWS_ACCESS_KEY_ID"] == "testing", "tests must never use real AWS credentials"


@pytest.fixture
def aws() -> Iterator[None]:
    with mock_aws():
        yield


def client(service: str):
    return boto3.client(service, region_name=REGION)


@pytest.fixture
def dynamodb(aws):
    return client("dynamodb")


@pytest.fixture
def dedupe_table(dynamodb) -> str:
    dynamodb.create_table(
        TableName="trailops-dedupe",
        KeySchema=[{"AttributeName": "event_id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "event_id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    return "trailops-dedupe"


@pytest.fixture
def chain_table(dynamodb) -> str:
    dynamodb.create_table(
        TableName="trailops-chains",
        KeySchema=[
            {"AttributeName": "principal_arn", "KeyType": "HASH"},
            {"AttributeName": "sort_key", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "principal_arn", "AttributeType": "S"},
            {"AttributeName": "sort_key", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
    )
    return "trailops-chains"
