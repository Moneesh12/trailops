# Decisions

Dependencies outside the allowed list in CLAUDE.md §2.3 (one-line reason each):

- `@vitejs/plugin-react` — required by Vite to compile React JSX/Fast Refresh.
- `@testing-library/user-event` — realistic user interaction in Vitest component tests.
- `typescript-eslint`, `@eslint/js`, `eslint-plugin-react-hooks`, `globals` — required to make eslint understand TypeScript/React.
- `moto[s3,sqs,sns,dynamodb,iam]` extras — moto needs service extras to mock those AWS services.

## Audit seq locking (deviation from CLAUDE.md 4.3)
`append_audit` serialises writers with `pg_advisory_xact_lock` instead of `SELECT ... FOR UPDATE` on the
latest row. Reasons: (1) `FOR UPDATE` requires UPDATE privilege and the app role may only INSERT/SELECT on
`audit_log`; (2) under READ COMMITTED a waiting writer re-reads the stale "latest" row and can pick the same
`seq`. The advisory lock lives for the transaction, so it is released on commit/rollback and the audit
row rolls back with the change it records. Verified by the 20-concurrent-writers integration test.

## Application DB role
Migration `001` creates role `trailops_app` without a password (no secret in git); `tasks.py migrate` sets
its password from `APP_DB_PASSWORD`. The API and consumer connect as this role. Future migrations must
`GRANT` on any new tables.

## Other
- `tasks.py postman` was added (not in the CLAUDE.md command list) so newman runs the same way locally and in CI.
- Web token is stored in `sessionStorage` (cleared with the tab). An httpOnly cookie would be safer against XSS but needs CSRF handling; out of scope for Phase 1.
- newman is not an npm dependency: its tree failed `npm audit --audit-level=high` (faker, qs, jose chains), so `tasks.py postman` runs the official `postman/newman:6.1.3-alpine` Docker image instead. The audit gate stays at `high`.

## Part 10: optional message fields instead of a schema bump
`arrival_rank` (per event) and `completed_by_event_id` are additive and optional, so the message stays `schema_version: 1` and the consumer
still accepts messages without them (tested). Arrival is a property of *this delivery*, so it is not part of `dedupe_key`; when the same
incident is re-delivered with a different arrival order, `ON CONFLICT DO NOTHING` keeps the first recording.
Incidents created before migration `002` have NULL arrival data; the UI says "Arrival order was not recorded".

## Part 12: suggestions are data, never actions
Suggested changes come from CloudTrail `responseElements` (key id) and request/identity fields (user). Values that do not look like an IAM
user name / access key id are dropped by the detector and rejected by `validate_message` (defence in depth: the consumer rejects such a
message to the DLQ). The UI only pre-fills the form; the API validates the submitted change as before and four-eyes approval is unchanged.
Failed `CreateAccessKey` calls (with an `errorCode`) produce no suggestion because no key exists.

## Part 13: SLA timings come from the audit log
`acknowledged_at` / `resolved_at` are computed by the view `incident_timings` from `incident.status_changed` audit entries instead of being
stored as extra columns, so the numbers always agree with the tamper-resistant record. Acknowledge = first move out of `new` (assignment alone
does not count). Resolve = latest move to `resolved` while the incident is resolved/closed; a reopen clears it. The SLA clock starts at
`incidents.created_at` (when the incident was logged), not at the CloudTrail event time. Targets in `trailops.yaml` are our own lab choice.
Summary numbers are computed in Python over all incidents (fine at lab scale; would move to SQL for large volumes).

## Part 14: runbooks live next to the rules
Runbooks are part of each rule's YAML (required and validated) so a new rule cannot ship without guidance, and the generated coverage
document stays in sync. Containment steps must start with "In TrailOps:" or "Manual:" (tested), and in-app steps may only promise what the tool
does (deactivate an access key, link to a problem). The guidance is generic and written by us, not taken from an external playbook.

## Part 15: rule change management (see ADR 0008)
- id, title, ATT&CK mapping and runbook are frozen in proposed versions so the generated coverage document (built from the repo YAML) and the
  runbooks cannot drift from the active rules. Creating new rules is out of scope for this version.
- One open `update_rule` change per rule; activating a rule invalidates other pending backtests (they re-run), enforced by comparing the active
  ruleset hash, so concurrent approvals cannot interleave (advisory lock in the activation transaction).
- The backtest diff has a fourth bucket, *changed* (same rule + dedupe key, different severity/title/events), so a severity edit is not shown as
  a remove + add.
- Corpus files are content-addressed in `var/corpus` (fixtures copied at seed time, every replayed file archived) instead of mounting `tests/` into the API container.
- `var/rules/active.json` is shared by every local stack that mounts `./var` (`tasks.py screenshots` sets it aside while it runs). If a database is reset,
  a stale file can remain: the Rules screen reports it as a mismatch once the detector reports an incident.

## Part 16: tamper-evident audit log
- Locking stays a transaction advisory lock (ADR 0003) instead of the spec's `SELECT ... FOR UPDATE` on the head row: the app role has
  only INSERT/SELECT on `audit_log` and `FOR UPDATE` needs UPDATE. `UNIQUE (prev_hash)` is an extra guard against forks.
- The hash covers the values as PostgreSQL returns them (`SELECT now(), %s::jsonb` before the insert), not the Python inputs.
- Verifying is read-only and not audited (it would grow the log on every click); writing an anchor is logged, not audited (an audit
  entry would move the head and need another anchor).
- Anchors use S3 Object Lock in GOVERNANCE mode so a lab account can be torn down; COMPLIANCE mode is the production choice.
- No new dependencies (hashlib and json from the standard library).
