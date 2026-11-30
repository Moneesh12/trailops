# Architecture

## Flow

`CloudTrail event → detector → incident → investigation → problem → change → approval → automated fix → audit`

```
                      ┌──────────────── detector core (detector/) ────────────────┐
log files ─ EventSource ─► parser ─► dedupe ─► single rules ─┐                     │
 (S3 / local)            (Event)    (event_id)  (YAML)        ├─► IncidentMessage ─► IncidentSink ─► queue / spool
                                              └► chain engine ┘   (schema v1)     │   Notifier ─► SNS / log
                                                  ▲  ChainStore (DynamoDB / memory)
                      └───────────────────────────┴─────────────────────────────────┘
queue / spool ─ IncidentSource ─► consumer ─► PostgreSQL ◄─ FastAPI (/api) ◄─ React console
                                                  ▲                │
                                       audit_log (append-only)     └─ approve ─► Remediator (Fake | IAM)
```

## Ports and adapters

Business logic imports no `boto3`. Protocols live in `detector/ports.py`.

| Port | Local (Phase 1) | AWS (written + moto-tested, used in Phase 2) |
| --- | --- | --- |
| `EventSource` | `LocalFileSource` | `S3Source` |
| `DedupeStore` | `MemoryDedupeStore` | `DynamoDedupeStore` (conditional put, TTL) |
| `ChainStore` | `MemoryChainStore` | `DynamoChainStore` (sorted by event time, TTL = longest window) |
| `IncidentSink` / `IncidentSource` | `SpoolSink` / `SpoolSource` (`var/spool/*.json`, `rejected/`) | `SqsSink` / `SqsSource` (reject → DLQ with reason) |
| `Notifier` | `LogNotifier` | `SnsNotifier` |
| `Remediator` | `FakeRemediator` | `IamRemediator` |
| `RuleStore` (active ruleset document) | `LocalFileRuleStore` (`var/rules/active.json`) | `S3RuleStore` (versioned object) |

`TRAILOPS_MODE=local|aws` selects the implementations (`app/main.py`, `app/consumer.py`; the Lambda is wired in `detector/lambda_handler.py`).

## Detection

- **Parsing** (`detector/parser.py`): plain or gzipped `{"Records": [...]}`; missing fields never crash; unusable records are skipped with a logged reason and a counter.
- **Single rules R1–R5** and **chains C1–C3** are YAML. A chain is an ordered list of steps by the *same principal* inside a window, ordered by **event time**.
- **Out-of-order delivery:** every relevant event is stored per principal keyed by event time and the windows are re-evaluated on each arrival, so a late event
  still completes a chain. Stored events expire after the longest window (TTL). A chain is reported when the event that completes it arrives; identity is the `event_id`.
- **Dedupe:** `DedupeStore.seen_before(event_id)` is atomic. Incidents carry `dedupe_key = sha256(rule_id|principal_arn|window_start)` and the database inserts with
  `ON CONFLICT (dedupe_key) DO NOTHING`, so replays and re-deliveries never create duplicates.

## Explainability (Part 10)

`Detector.process_event` stamps each event with a sortable arrival key (wall-clock ns + counter); the chain stores keep it
(DynamoDB too). Incident messages carry optional `arrival_rank` per event and `completed_by_event_id` (still `schema_version: 1`;
older producers may omit them). Migration `002` stores both; the API returns them; the incident screen's `EventTimeline` sorts by event
time or arrival and explains late delivery. `detector/explain.py` (`tasks.py explain`) re-runs a file through a fresh local detector and
traces every decision, including near misses (`Condition.why_not`). The dedupe key does not depend on arrival, so replays stay idempotent.

## Rule management (Part 15)

Rules are data with versions. `rule_versions` holds every version (immutable content, one active per rule); the bundled YAML is seeded as
version 1. A *ruleset document* (`detector/rulesets.py`) is the active version of every rule plus a sha256 of its contents; the detector gets it
from a `RuleProvider` (cached, falls back to the bundled rules, keeps the last good ruleset if the store fails) and switches rulesets between
events without losing dedupe/chain state. Incident messages carry the optional `ruleset_hash` / `rule_version`.

```
analyst edits YAML ─► POST /rules/{id}/backtest ─► validate (safe_load, schema, frozen fields) ─► draft version
                                                  └► corpus (EventSource) ─► detector × 2 (current, proposed; in-memory, deadline) ─► diff
                                                                                              stored: counts, examples, corpus/ruleset hashes
POST /changes {update_rule} ─► proposed ─► manager (≠ proposer) approves
   one transaction: lock ─► backtest present? fresh? (corpus hash, active hash, proposed hash) ─► supersede old, activate new ─► audit
   after commit:    RuleStore.publish(ruleset) ─► rule_publications (published | failed) ─► detector reads it (cache TTL)
Rules screen: approved version  vs  published  vs  version in the detector's last incident  ─► in sync | awaiting report | mismatch | publish failed
```

Backtests run the *pure* detector core with fresh in-memory stores, no sink, no notifier and no provider, so they cannot touch live dedupe or
chain state or create incidents (tested). The corpus (`detector/corpus.py`) is read through the `EventSource` port (`var/corpus` locally; the
CloudTrail bucket in AWS) and hashed by content, so renaming files does not change it.

## Tamper-evident audit log (Part 16)

```
append_audit (advisory lock) ─► head = last entry ─► SELECT now(), %s::jsonb (values as PG returns them)
   ─► entry_hash = SHA-256(canonical JSON incl. prev_hash = head.entry_hash) ─► INSERT (same transaction as the change)

anchor service (every 15 min) ─► verify chain ─► AnchorStore.write({seq, head_hash})   var/anchors | S3 + Object Lock
GET /api/audit/verify ─► walk chain in seq order + compare anchors ─► valid | first_bad_seq + problem
```

Each entry carries `prev_hash` and `entry_hash` (`app/audit_chain.py`). An edit breaks that entry's hash, a deletion leaves a gap in
`seq`, and a full rewrite (re-hashing everything after an edit) no longer matches the anchors kept outside the database. `UNIQUE (prev_hash)`
lets the database refuse forks. Migration 006 hashed the entries that existed before the chain. See ADR 0009 for the limits.

## Application

- **PostgreSQL** with plain SQL migrations (`app/migrations/NNN_name.sql`, runner records `schema_migrations`). The app connects as role `trailops_app`
  (password set from `APP_DB_PASSWORD` at migrate time, never in git).
- **Workflows** (server-side, invalid transitions → 409): incident `new → investigating → resolved → closed` (+ `resolved → investigating`);
  problem `open → root_cause_identified → closed`; change `proposed → approved|rejected`, `approved → executed|failed`.
- **Four-eyes:** only a manager can approve/reject, never their own proposal. Approval is committed first; the Remediator then runs outside that transaction and
  its result (`executed` or `failed`) is stored and audited in a second transaction, so an approval is never lost when execution fails.
- **Audit log:** all writes go through `append_audit(conn, actor, action, entity, old, new, reason)` in the *same transaction* as the change; `seq` is gap-free
  (writers are serialised with a transaction advisory lock — see `docs/decisions.md` for why not `FOR UPDATE`); the app role has only `INSERT`/`SELECT`; a trigger
  blocks `UPDATE`/`DELETE`/`TRUNCATE`. Logins (success and failure) are audited.
- **API** (`/api`): JWT bearer auth, one error shape `{"error": {"code", "message"}}`, Pydantic validation (unknown fields rejected), CORS to the web origin only,
  security headers, in-memory login rate limit, OpenAPI docs only in local mode, log redaction of passwords/JWTs/Authorization headers.
- **Consumer** (`app/consumer.py`): validates `schema_version`, inserts incident + events in one transaction (audit actor `system`), then acks. Bad messages are
  rejected to `var/spool/rejected/` (DLQ in AWS). Database outages leave the message in place for retry.

## Remediation safety (`app/remediation.py`)

`IamRemediator` only calls `update_access_key(Status="Inactive")` — it never deletes a key. Before acting it requires: user in `remediation.allowed_users`
(`trailops.yaml`), tag `trailops-lab=true`, not root, and the key belongs to that user; otherwise `RemediationNotAllowedError` (the change becomes `failed`).

## Web console

React + Vite + TypeScript, plain CSS. Typed client in `web/src/api.ts`; 401 returns to login; API errors are shown in banners; the header shows user and role.
Screens: Login, Incidents, Incident detail, Problems (list + detail), Changes (approve/reject for managers), Audit log.

## Deployment shape

Local: Docker Compose (`postgres`, `api`, `consumer`, `web`), ports bound to `127.0.0.1`. Phase 2: Lambda (`tasks.py package-lambda`) + the AWS resources in
`docs/aws-setup.md`; the app stays local and switches to `TRAILOPS_MODE=aws`.
