# ADR 0004: Approval is committed before the remediation runs

Status: accepted (2026-11)

## Context
Approving a change triggers an external side effect (IAM in Phase 2) that cannot take part in a database transaction.

## Decision
The approval (status `approved`, decider, reason, audit entry) commits first. The Remediator then runs outside the transaction,
and its outcome is stored and audited in a second transaction as `executed` or `failed` with the result text. Errors are recorded,
not raised to the user as a 500.

## Consequences
- An approval is never lost when execution fails, and a failed execution is visible with its reason (runbook: "change execution failed").
- If the API crashes between the two steps the change stays `approved` with no result; the runbook explains how to check and re-propose.
