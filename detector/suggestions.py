"""Suggested remediations derived from an incident's events (a prefill for the analyst, never executed)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from detector.models import Event, format_time

USER_NAME = re.compile(r"^[\w+=,.@-]{1,128}$")  # IAM user name characters
ACCESS_KEY_ID = re.compile(r"^[A-Z0-9]{16,128}$")


def _short(arn: str) -> str:
    return arn.rsplit("/", 1)[-1] if arn else "an unknown principal"


def suggestion_for(event: Event) -> dict[str, str] | None:
    """A deactivate-access-key suggestion for a successful CreateAccessKey event, else None.

    Key id comes from ``responseElements.accessKey`` (CloudTrail never logs the secret). The user is the
    response's ``userName``, else the request's ``userName``, else the caller (a key created for oneself).
    Values that do not look like an IAM user name / access key id are dropped rather than passed on.
    """
    if event.event_name != "CreateAccessKey" or event.error_code:
        return None
    access_key = event.response_elements.get("accessKey")
    if not isinstance(access_key, dict):
        return None
    key_id = access_key.get("accessKeyId")
    user = access_key.get("userName") or event.request_parameters.get("userName") or event.user_name
    if not isinstance(key_id, str) or not ACCESS_KEY_ID.match(key_id):
        return None
    if not isinstance(user, str) or not USER_NAME.match(user):
        return None
    return {
        "action_type": "deactivate_access_key",
        "target_user": user,
        "target_access_key_id": key_id,
        "source_event_id": event.event_id,
        "reason": (
            f"Access key {key_id} for IAM user {user} was created by {_short(event.principal_arn)} "
            f"at {format_time(event.event_time)} (CloudTrail event {event.event_id})."
        ),
    }


def suggest_changes(events: Iterable[Event]) -> tuple[dict[str, str], ...]:
    """One suggestion per distinct access key among ``events`` (in the given order)."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for event in events:
        suggestion = suggestion_for(event)
        if suggestion and suggestion["target_access_key_id"] not in seen:
            seen.add(suggestion["target_access_key_id"])
            out.append(suggestion)
    return tuple(out)


def validate_suggestions(value: Any, event_ids: set[str]) -> str | None:
    """Return an error message if ``value`` is not a valid ``suggested_changes`` list, else None."""
    if not isinstance(value, list):
        return "suggested_changes must be a list"
    for item in value:
        if not isinstance(item, dict) or item.get("action_type") != "deactivate_access_key":
            return "suggested change has an unsupported action_type"
        if not all(isinstance(item.get(k), str) for k in ("target_user", "target_access_key_id", "reason")):
            return "suggested change is missing fields"
        if not USER_NAME.match(item["target_user"]) or not ACCESS_KEY_ID.match(item["target_access_key_id"]):
            return "suggested change has an invalid user or key id"
        if item.get("source_event_id") not in event_ids:
            return "suggested change must reference one of the incident's events"
    return None
