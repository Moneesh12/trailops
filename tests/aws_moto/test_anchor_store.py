"""S3AnchorStore under moto: anchors kept outside the database, earliest version wins, Object Lock."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from app.audit_anchors import Anchor, S3AnchorStore, new_anchor
from tests.aws_moto.conftest import client

pytestmark = pytest.mark.moto

BUCKET = "trailops-audit-anchors"
H1, H2, H3 = "1" * 64, "2" * 64, "3" * 64


@pytest.fixture
def locked_bucket(aws):
    s3 = client("s3")
    s3.create_bucket(Bucket=BUCKET, ObjectLockEnabledForBucket=True)  # also turns on versioning
    return s3


def test_write_and_read_anchors(locked_bucket):
    store = S3AnchorStore(BUCKET, client=locked_bucket)
    store.write(new_anchor(10, H1))
    store.write(new_anchor(25, H2))
    anchors = store.read_all()
    assert [(a.seq, a.head_hash) for a in anchors] == [(10, H1), (25, H2)]
    keys = [o["Key"] for o in locked_bucket.list_objects_v2(Bucket=BUCKET)["Contents"]]
    assert keys == ["audit-anchors/000000000010.json", "audit-anchors/000000000025.json"]


def test_a_later_overwrite_cannot_replace_an_anchor(locked_bucket):
    store = S3AnchorStore(BUCKET, client=locked_bucket)
    store.write(new_anchor(10, H1))
    # someone with write access puts a forged anchor under the same key (a new object version)
    forged = Anchor(seq=10, head_hash=H3, created_at="2026-11-30T00:00:00Z")
    locked_bucket.put_object(Bucket=BUCKET, Key="audit-anchors/000000000010.json", Body=forged.to_json())
    assert [(a.seq, a.head_hash) for a in store.read_all()] == [(10, H1)]


def test_deleting_the_latest_version_does_not_remove_the_anchor(locked_bucket):
    store = S3AnchorStore(BUCKET, client=locked_bucket)
    store.write(new_anchor(7, H1))
    locked_bucket.delete_object(Bucket=BUCKET, Key="audit-anchors/000000000007.json")  # adds a delete marker
    assert [a.seq for a in store.read_all()] == [7]


def test_retention_is_set_in_governance_mode(locked_bucket):
    store = S3AnchorStore(BUCKET, retain_days=1, client=locked_bucket)
    store.write(new_anchor(3, H1))
    head = locked_bucket.head_object(Bucket=BUCKET, Key="audit-anchors/000000000003.json")
    assert head["ObjectLockMode"] == "GOVERNANCE"
    assert head["ObjectLockRetainUntilDate"] > datetime.now(UTC)


def test_malformed_objects_are_ignored(locked_bucket):
    store = S3AnchorStore(BUCKET, client=locked_bucket)
    store.write(new_anchor(1, H1))
    locked_bucket.put_object(Bucket=BUCKET, Key="audit-anchors/000000000002.json", Body=b"not json at all")
    bad = json.dumps({"seq": 3, "head_hash": "XYZ", "created_at": "x"}).encode()
    locked_bucket.put_object(Bucket=BUCKET, Key="audit-anchors/000000000003.json", Body=bad)
    assert [a.seq for a in store.read_all()] == [1]


def test_other_prefixes_are_not_read(locked_bucket):
    locked_bucket.put_object(
        Bucket=BUCKET, Key="something-else/000000000001.json", Body=new_anchor(1, H1).to_json()
    )
    assert S3AnchorStore(BUCKET, client=locked_bucket).read_all() == []
