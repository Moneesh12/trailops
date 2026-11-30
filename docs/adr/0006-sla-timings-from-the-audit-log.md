# ADR 0006: SLA timings derived from the audit log

Status: accepted (2026-11)

## Context
ITIL metrics (time to acknowledge, time to resolve) need timestamps of status changes. Storing them as extra columns would
create a second copy of the truth that can drift from the audit trail.

## Decision
A view `incident_timings` derives `acknowledged_at` (first move out of `new`) and `resolved_at` (latest move to `resolved`, only
while resolved/closed) from `incident.status_changed` audit entries. SLA status is computed in Python from configurable targets.

## Consequences
- The numbers always agree with the append-only record, and a reopen naturally restarts the resolve clock.
- Computing summaries in Python over all incidents is fine at lab scale; a large deployment would aggregate in SQL.
