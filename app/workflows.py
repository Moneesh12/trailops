"""State machines for incidents, problems and changes. Pure functions; enforced server-side."""

from __future__ import annotations

from collections.abc import Mapping

INCIDENT_TRANSITIONS: Mapping[str, frozenset[str]] = {
    "new": frozenset({"investigating"}),
    "investigating": frozenset({"resolved"}),
    "resolved": frozenset({"investigating", "closed"}),
    "closed": frozenset(),
}

PROBLEM_TRANSITIONS: Mapping[str, frozenset[str]] = {
    "open": frozenset({"root_cause_identified"}),
    "root_cause_identified": frozenset({"closed"}),
    "closed": frozenset(),
}

CHANGE_TRANSITIONS: Mapping[str, frozenset[str]] = {
    "proposed": frozenset({"approved", "rejected"}),
    "approved": frozenset({"executed", "failed"}),
    "rejected": frozenset(),
    "executed": frozenset(),
    "failed": frozenset(),
}

_MACHINES: Mapping[str, Mapping[str, frozenset[str]]] = {
    "incident": INCIDENT_TRANSITIONS,
    "problem": PROBLEM_TRANSITIONS,
    "change": CHANGE_TRANSITIONS,
}


class InvalidTransitionError(ValueError):
    """Raised when a status change is not allowed (mapped to HTTP 409)."""


class FourEyesError(PermissionError):
    """Raised when someone tries to decide on their own change proposal."""


def can_transition(kind: str, current: str, target: str) -> bool:
    """True if ``current -> target`` is allowed for the given entity kind."""
    return target in _MACHINES[kind].get(current, frozenset())


def check_transition(kind: str, current: str, target: str) -> None:
    """Raise InvalidTransitionError unless ``current -> target`` is allowed."""
    if not can_transition(kind, current, target):
        raise InvalidTransitionError(f"{kind} cannot go from '{current}' to '{target}'")


def check_can_decide(role: str, decider: str, proposer: str) -> None:
    """Four-eyes rule: only a manager may approve/reject, and never their own proposal."""
    if role != "manager":
        raise PermissionError("only a manager can approve or reject changes")
    if decider == proposer:
        raise FourEyesError("you cannot approve or reject your own change")
