# ADR 0002: Attack chains evaluated by event time, re-evaluated on every arrival

Status: accepted (2026-11)

## Context
CloudTrail does not deliver events in order. A chain such as C1 (`CreateUser` -> `AttachUserPolicy` -> `CreateAccessKey`)
can arrive in any order, possibly across several log files and Lambda invocations.

## Decision
Every event that can be a step of any chain is stored per principal, keyed by **event time**, with a TTL of the longest window.
On each arrival the windows are re-evaluated over the stored events, so a late event can still complete a chain. A chain is
reported when the event that completes it arrives; identity is the `event_id`. Arrival order is recorded separately
(Part 10) so the console can explain late delivery.

## Consequences
- Detection does not depend on delivery order (tested with random shuffles and with a late event in a later invocation).
- State is needed between invocations (DynamoDB in AWS). Re-evaluation is cheap at lab volumes; at scale the store
  and the matching would need indexing by step.
