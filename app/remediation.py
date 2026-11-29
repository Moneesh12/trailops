"""Remediators. Phase 1 uses the FakeRemediator; the IAM one is added in Part 8."""

from __future__ import annotations

import logging

log = logging.getLogger("trailops.remediation")


class RemediationNotAllowedError(Exception):
    """The requested remediation is outside the safety allow-list."""


class FakeRemediator:
    """Records calls instead of touching AWS. Optionally raises to simulate failures."""

    def __init__(self, fail_with: Exception | None = None) -> None:
        self.calls: list[tuple[str, str]] = []
        self.fail_with = fail_with

    def deactivate_access_key(self, user_name: str, access_key_id: str) -> str:
        if self.fail_with is not None:
            raise self.fail_with
        self.calls.append((user_name, access_key_id))
        log.info("FAKE deactivate key %s for %s", access_key_id, user_name)
        return f"FAKE: deactivated access key {access_key_id} for user {user_name} (no AWS call made)"
