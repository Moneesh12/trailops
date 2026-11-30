# ADR 0009: Tamper-evident audit log (hash chain + anchors)

Status: accepted (2026-11)

## Context
The audit log is the evidence of who did what, and the SLA numbers are derived from it (ADR 0006). It was already
append-only for the application: the app role has only `INSERT`/`SELECT`, and a trigger blocks `UPDATE`/`DELETE`/`TRUNCATE`.
But anyone with owner or superuser access can disable the trigger and quietly change history, and nothing would show it.
Regulated environments (for example GxP, the ALCOA+ data-integrity principles) expect records to be *provably* unaltered.
The plan reserved this as an add-on built from a separate spec ("Tamper-Evident Audit Log — Add-on Spec", 2026-11-29).

## Decision
- **Hash chain.** Each entry stores `prev_hash` (the previous entry's `entry_hash`; 64 zeros for entry 1) and
  `entry_hash = SHA-256(canonical JSON of {seq, ts, actor, action, entity, old_value, new_value, reason, prev_hash})`.
  Canonical JSON: sorted keys, no whitespace, UTF-8, timestamps as UTC with six fractional digits. Code: `app/audit_chain.py`.
- **Hash what the database returns.** `append_audit` first round-trips `now()` and the JSONB values through PostgreSQL
  (`SELECT now(), %s::jsonb`) and hashes those, so JSONB normalisation (number formats, key order) can never look like tampering.
  A test writes awkward values (floats, 1e20, -0.0, unicode, nesting) and verifies the chain.
- **Locking stays an advisory lock** (ADR 0003), not the spec's `SELECT … FOR UPDATE`: the app role has no `UPDATE` privilege on
  `audit_log`, which `FOR UPDATE` needs. In addition, `UNIQUE (prev_hash)` makes the database itself refuse two entries that link
  to the same parent (a fork), and a `CHECK` enforces lowercase hex.
- **Migration 006 backfills.** Existing entries are hashed in `seq` order by a Python step that runs inside the migration's
  transaction (same hashing code), with the trigger disabled only for those updates; then the columns become `NOT NULL` and unique,
  and an `audit.chain_initialised` entry records how many entries were hashed. Entries older than the migration are only
  trustworthy from that point on (they were hashed later, not when written) — stated in that entry's reason.
- **Verification** (`GET /api/audit/verify`, `tasks.py verify-audit`, the *Audit integrity* panel) walks the chain once, in
  batches, and reports the first problem: `missing_entry` (a gap in `seq`), `broken_link` (prev_hash ≠ previous hash),
  `hash_mismatch` (content changed) or `anchor_mismatch` (see below). Any signed-in user may run it; it is read-only and not audited.
- **Anchors outside the database.** A chain alone cannot detect a *rewrite*: change an entry, recompute every later hash.
  The `anchor` service copies `{seq, head_hash}` outside the database every 15 minutes through an `AnchorStore` port
  (`var/anchors` locally; an S3 bucket with Object Lock in AWS, reading the **earliest** version of each object so an overwrite
  cannot replace an anchor). Verification compares the stored hash at each anchored `seq`. It refuses to anchor a chain that
  does not verify, and writing an anchor is logged, not audited (an audit entry would move the head).
- **Object Lock mode.** The S3 adapter uses GOVERNANCE retention (removable with a special permission) so a lab account can be
  torn down; a regulated deployment would use COMPLIANCE mode. The AWS part is code + moto tests only.

## Consequences
- Any direct edit or deletion of an audit entry is detected and located; a full rewrite is detected up to the last anchor.
- Limits, stated honestly: it **detects** tampering, it does not prevent it or restore data; entries written after the last
  anchor are protected only by the chain; removing the newest entries is visible only via an anchor; the local anchor folder is
  not immutable (it demonstrates the mechanism); verification reads the whole table (fine at this scale, would need
  checkpointing for millions of rows). It is a learning implementation of GxP-style integrity, not a validated system.
- `tasks.py tamper-demo` (`--rewrite`, `--restore`) shows all of this on a local stack in 30 seconds.
