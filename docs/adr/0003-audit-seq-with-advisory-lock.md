# ADR 0003: Gap-free audit sequence with a transaction advisory lock

Status: accepted (2026-11)

## Context
The spec asked for a gap-free `seq` by locking the latest audit row `FOR UPDATE`. Two problems: `FOR UPDATE` needs `UPDATE`
privilege, which the app role must not have on `audit_log`; and under READ COMMITTED a waiting writer re-reads the stale
"latest" row and can pick the same `seq`.

## Decision
`append_audit` takes `pg_advisory_xact_lock` (released at commit/rollback), then inserts `max(seq) + 1`, in the caller's transaction.

## Consequences
- Proven by an integration test with 20 concurrent writers (sequence 1..20, no gaps) and a rollback test (no audit row, no gap).
- All audit writes are serialised. Fine for this workload; a very write-heavy system would need a different design.
- Recorded as a deviation from the original spec (`docs/decisions.md`).
