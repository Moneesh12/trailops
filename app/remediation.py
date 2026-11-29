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


ROOT_NAMES = frozenset({"root", "<root_account>", "root_account"})


class IamRemediator:
    """Deactivates (never deletes) an IAM access key, but only for explicitly allowed lab users.

    Safety rules (CLAUDE.md 2.1), all enforced before any change is made:
      * the user must be in ``allowed_users`` (from trailops.yaml ``remediation.allowed_users``)
      * the user must carry the tag ``trailops-lab=true``
      * the root account is never touched
      * the key must belong to that user
    Anything else raises ``RemediationNotAllowedError``.
    """

    TAG_KEY = "trailops-lab"
    TAG_VALUE = "true"

    def __init__(self, allowed_users: list[str] | tuple[str, ...], client: object | None = None) -> None:
        self.allowed_users = frozenset(allowed_users)
        if client is None:
            import boto3  # local import keeps business logic importable without boto3 configured

            client = boto3.client("iam")
        self.client = client

    def _check_allowed(self, user_name: str) -> None:
        if not user_name or user_name.strip().lower() in ROOT_NAMES:
            raise RemediationNotAllowedError("refusing to act on the root account")
        if user_name not in self.allowed_users:
            raise RemediationNotAllowedError(f"user '{user_name}' is not in remediation.allowed_users")
        try:
            tags = self.client.list_user_tags(UserName=user_name)["Tags"]  # type: ignore[attr-defined]
        except self.client.exceptions.NoSuchEntityException:  # type: ignore[attr-defined]
            raise RemediationNotAllowedError(f"user '{user_name}' does not exist") from None
        if not any(t["Key"] == self.TAG_KEY and t["Value"] == self.TAG_VALUE for t in tags):
            raise RemediationNotAllowedError(
                f"user '{user_name}' is not tagged {self.TAG_KEY}={self.TAG_VALUE}"
            )

    def deactivate_access_key(self, user_name: str, access_key_id: str) -> str:
        self._check_allowed(user_name)
        keys = self.client.list_access_keys(UserName=user_name)["AccessKeyMetadata"]  # type: ignore[attr-defined]
        if not any(k["AccessKeyId"] == access_key_id for k in keys):
            raise RemediationNotAllowedError(
                f"access key {access_key_id} does not belong to user '{user_name}'"
            )
        self.client.update_access_key(  # type: ignore[attr-defined]
            UserName=user_name, AccessKeyId=access_key_id, Status="Inactive"
        )
        log.info("deactivated access key %s for %s", access_key_id, user_name)
        return f"deactivated access key {access_key_id} for IAM user {user_name} (key kept, status Inactive)"
