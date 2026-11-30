# ADR 0005: New detector output as optional fields, keeping schema_version 1

Status: accepted (2026-11)

## Context
Parts 10 and 12 added information to the detector -> app message (`arrival_rank`, `completed_by_event_id`, `suggested_changes`).
A schema bump would force every producer and consumer to change at once.

## Decision
New fields are additive and optional. `validate_message` checks them strictly when present and accepts messages without them.
None of them feed the `dedupe_key`, so replays stay idempotent.

## Consequences
- Old and new detectors can feed the same app; a test proves messages without the new fields are still accepted.
- Incidents created before a migration have no value for the new columns; the UI says so instead of guessing.
