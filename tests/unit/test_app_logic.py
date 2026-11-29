from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

import jwt
import pytest

from app.api.security import LoginRateLimiter, create_token, decode_token, verify_password
from app.logging_utils import REDACTED, RedactingFilter, redact
from app.remediation import FakeRemediator
from app.workflows import (
    FourEyesError,
    InvalidTransitionError,
    can_transition,
    check_can_decide,
    check_transition,
)
from tests.pw import hash_password_for_tests

SECRET = "x" * 40


@pytest.mark.parametrize(
    ("kind", "current", "target", "ok"),
    [
        ("incident", "new", "investigating", True),
        ("incident", "investigating", "resolved", True),
        ("incident", "resolved", "closed", True),
        ("incident", "resolved", "investigating", True),
        ("incident", "new", "resolved", False),
        ("incident", "new", "closed", False),
        ("incident", "investigating", "closed", False),
        ("incident", "closed", "investigating", False),
        ("incident", "new", "new", False),
        ("problem", "open", "root_cause_identified", True),
        ("problem", "root_cause_identified", "closed", True),
        ("problem", "open", "closed", False),
        ("problem", "closed", "open", False),
        ("change", "proposed", "approved", True),
        ("change", "proposed", "rejected", True),
        ("change", "approved", "executed", True),
        ("change", "approved", "failed", True),
        ("change", "proposed", "executed", False),
        ("change", "rejected", "approved", False),
        ("change", "executed", "failed", False),
    ],
)
def test_state_machines(kind, current, target, ok):
    assert can_transition(kind, current, target) is ok
    if ok:
        check_transition(kind, current, target)
    else:
        with pytest.raises(InvalidTransitionError):
            check_transition(kind, current, target)


def test_four_eyes_rule():
    check_can_decide("manager", "manager1", "analyst1")
    with pytest.raises(FourEyesError):
        check_can_decide("manager", "manager1", "manager1")
    with pytest.raises(PermissionError) as exc:
        check_can_decide("analyst", "analyst2", "analyst1")
    assert not isinstance(exc.value, FourEyesError)


def test_jwt_roundtrip_and_claims():
    token = create_token(SECRET, "analyst1", "analyst")
    claims = decode_token(SECRET, token)
    assert claims["sub"] == "analyst1" and claims["role"] == "analyst"
    assert claims["exp"] - claims["iat"] == 30 * 60


def test_jwt_rejects_expired_tampered_and_wrong_secret():
    old = create_token(SECRET, "a", "analyst", now=datetime.now(UTC) - timedelta(minutes=31))
    with pytest.raises(jwt.ExpiredSignatureError):
        decode_token(SECRET, old)
    good = create_token(SECRET, "a", "analyst")
    with pytest.raises(jwt.PyJWTError):
        decode_token("y" * 40, good)
    with pytest.raises(jwt.PyJWTError):
        decode_token(SECRET, good[:-3] + "abc")
    none_alg = jwt.encode(
        {"sub": "a", "role": "manager", "exp": datetime.now(UTC) + timedelta(hours=1)}, None, algorithm="none"
    )
    with pytest.raises(jwt.PyJWTError):
        decode_token(SECRET, none_alg)


def test_verify_password():
    hashed = hash_password_for_tests("correct horse")
    assert verify_password("correct horse", hashed)
    assert not verify_password("wrong", hashed)
    assert not verify_password("anything", None)
    assert not verify_password("anything", "not-a-bcrypt-hash")


def test_rate_limiter_blocks_and_expires():
    now = [0.0]
    limiter = LoginRateLimiter(max_failures=3, window_seconds=60, clock=lambda: now[0])
    for _ in range(3):
        assert not limiter.blocked("k")
        limiter.record_failure("k")
    assert limiter.blocked("k")
    assert not limiter.blocked("other")
    now[0] = 61
    assert not limiter.blocked("k")
    limiter.record_failure("k")
    limiter.reset("k")
    assert not limiter.blocked("k")


@pytest.mark.parametrize(
    "text",
    [
        "Authorization: Bearer abc.def.ghi",
        "headers={'authorization': 'Bearer secret-token-value'}",
        "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2lnbmF0dXJl leaked",
        "login body password=hunter2 ok",
        '{"password": "hunter2"}',
        "JWT_SECRET=supersecretvalue123",
    ],
)
def test_redaction(text):
    out = redact(text)
    assert REDACTED in out
    for leaked in ("hunter2", "secret-token-value", "supersecretvalue123", "c2lnbmF0dXJl", "abc.def.ghi"):
        assert leaked not in out


def test_redaction_filter_on_log_records(caplog):
    logger = logging.getLogger("trailops.redaction-test")
    logger.addFilter(RedactingFilter())
    with caplog.at_level(logging.INFO, logger="trailops.redaction-test"):
        logger.info("got %s", "Authorization: Bearer abc123")
        logger.info("harmless message")
    assert "abc123" not in caplog.text
    assert "harmless message" in caplog.text


def test_fake_remediator_records_and_can_fail():
    fake = FakeRemediator()
    assert "deactivated" in fake.deactivate_access_key("alice", "AKIAEXAMPLE0000000001")
    assert fake.calls == [("alice", "AKIAEXAMPLE0000000001")]
    failing = FakeRemediator(fail_with=RuntimeError("nope"))
    with pytest.raises(RuntimeError):
        failing.deactivate_access_key("a", "b")
