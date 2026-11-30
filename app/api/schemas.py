"""Pydantic request bodies. Every body is validated and rejects unknown fields."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

IncidentStatus = Literal["new", "investigating", "resolved", "closed"]
ProblemStatus = Literal["open", "root_cause_identified", "closed"]
ChangeStatus = Literal["proposed", "approved", "rejected", "executed", "failed"]
Severity = Literal["low", "medium", "high", "critical"]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginBody(Body):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class StatusBody(Body):
    status: IncidentStatus
    reason: str = Field(min_length=1, max_length=2000)


class NoteBody(Body):
    body: str = Field(min_length=1, max_length=5000)


class AssignBody(Body):
    username: str = Field(min_length=1, max_length=64)


class LinkProblemBody(Body):
    problem_id: int = Field(ge=1)


class ProblemCreateBody(Body):
    title: str = Field(min_length=1, max_length=200)
    root_cause: str | None = Field(default=None, max_length=5000)


class ProblemStatusBody(Body):
    status: ProblemStatus
    root_cause: str | None = Field(default=None, max_length=5000)
    reason: str = Field(min_length=1, max_length=2000)


class ChangeCreateBody(Body):
    incident_id: int | None = Field(default=None, ge=1)
    problem_id: int | None = Field(default=None, ge=1)
    action_type: Literal["deactivate_access_key"]
    target_user: str = Field(min_length=1, max_length=128, pattern=r"^[\w+=,.@-]+$")
    target_access_key_id: str = Field(min_length=16, max_length=128, pattern=r"^[A-Z0-9]+$")
    justification: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def _needs_link(self) -> ChangeCreateBody:
        if self.incident_id is None and self.problem_id is None:
            raise ValueError("incident_id or problem_id is required")
        return self


class RuleChangeBody(Body):
    """Submit a backtested draft rule version as a change request."""

    action_type: Literal["update_rule"]
    rule_version_id: int = Field(ge=1)
    justification: str = Field(min_length=1, max_length=2000)


class RuleBacktestBody(Body):
    yaml: str = Field(min_length=1, max_length=16384)


# POST /changes accepts either kind of change, told apart by action_type.
ChangeBody = Annotated[ChangeCreateBody | RuleChangeBody, Field(discriminator="action_type")]


class DecisionBody(Body):
    reason: str = Field(min_length=1, max_length=2000)
