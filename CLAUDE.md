# CLAUDE.md — TrailOps

Single source of truth for this repo. Read it fully at the start of every session.
Section 2 (Rules) overrides everything else. If something is unclear, follow Section 2.4.

---

## 1. What we are building

**TrailOps — CloudTrail Incident & Change Management Platform.**
It detects risky AWS activity from CloudTrail logs, turns it into incidents that a support team
investigates in a web app, links repeat incidents to a root cause (problem), and fixes them through
changes that a *second* person must approve. Every action is written to an audit log.

Flow: `CloudTrail event → detector → incident → investigation → problem → change → approval → automated fix → audit`

Target role: Associate IS Engineer (enterprise application support + full-stack development).
The project must show: cloud integration, ITIL incident/problem/change, SQL, React + TypeScript,
FastAPI, testing at every layer, CI/CD and secure coding. Working, tested and honest beats big.

### 1.1 Two phases
- **Phase 1 — Coding (Parts 0–9).** Fully local. No AWS account, no credentials, no network calls to AWS.
  AWS code is written behind interfaces and tested with `moto` (AWS mock library).
- **Phase 2 — AWS (Parts A1–A5).** Done later with the human present. Not part of an unattended run.

### 1.2 Architecture
```
AWS (Phase 2):
CloudTrail → S3 → SQS (+DLQ) → Lambda detector ─┬→ DynamoDB (event dedupe, chain state)
                                                ├→ SNS email alert
                                                └→ SQS "incidents" queue
Local app (both phases):
incident consumer → PostgreSQL ← FastAPI ← React console
approved change → Remediator → (Phase 1: fake) / (Phase 2: IAM deactivate access key)
```
In Phase 1 the same detector core runs locally: `tasks.py replay <fixture>` feeds sample CloudTrail
events through it, and incidents go to a local spool folder instead of SQS.

### 1.3 Key design rule: ports and adapters
Business logic never imports `boto3`. Every external dependency sits behind a small `typing.Protocol`
with a local implementation (Phase 1) and an AWS implementation (written in Phase 1, used in Phase 2):

| Protocol | Local implementation | AWS implementation |
| --- | --- | --- |
| `EventSource` (log files) | `LocalFileSource` (fixtures folder) | `S3Source` |
| `DedupeStore` | `MemoryDedupeStore` | `DynamoDedupeStore` (conditional put, TTL) |
| `ChainStore` | `MemoryChainStore` | `DynamoChainStore` (TTL = window) |
| `IncidentSink` / `IncidentSource` | `SpoolSink` / `SpoolSource` (`var/spool/*.json`) | `SqsSink` / `SqsSource` |
| `Notifier` | `LogNotifier` | `SnsNotifier` |
| `Remediator` | `FakeRemediator` (records calls) | `IamRemediator` |

Choose the implementation from config (`TRAILOPS_MODE=local|aws`).

---

## 2. Rules (non-negotiable)

### 2.1 AWS safety
- Phase 1 must never call real AWS. Tests set dummy credentials and use `moto`. No real keys anywhere.
- `IamRemediator` may only **deactivate** (never delete) an access key, and only when the target IAM
  user is in `remediation.allowed_users` in config **and** has the tag `trailops-lab=true`. Anything
  else raises `RemediationNotAllowedError`. Never act on the root account. This check is unit-tested.
- No admin credentials. Phase 2 uses a least-privilege role (documented in `docs/aws-setup.md`).

### 2.2 Security and data
- No secrets in git. `.env` is git-ignored; commit `.env.example` with placeholders only.
- Never log passwords, JWTs or `Authorization` headers. Logging redacts them.
- Parameterised SQL only. Validate every request body with Pydantic.
- Local ports bind to `127.0.0.1` only.

### 2.3 Engineering
- Python 3.12 in containers; host CLI works on 3.11+. Node LTS for the web app.
- Pin exact versions; never `latest`. Record them in `docs/versions.md`.
- Cross-platform commands only through `tasks.py` (standard library). The developer is on Windows 11 +
  Docker Desktop (WSL 2). Add `.gitattributes` forcing LF for code and config files.
- Type hints everywhere, dataclasses or Pydantic models for records, `logging` not `print`.
- Small modules, docstrings on public functions. Prefer the standard library.
- Allowed dependencies (Python): fastapi, uvicorn, pydantic, pydantic-settings, psycopg[binary] 3,
  PyJWT, bcrypt, PyYAML, boto3, httpx, pytest, pytest-cov, moto, ruff, pip-audit.
  (Web): react, react-dom, react-router-dom, vite, typescript, vitest, @testing-library/react,
  @testing-library/jest-dom, jsdom, @playwright/test, eslint, newman.
  Anything else: log it in `docs/decisions.md` with a one-line reason before adding.

### 2.4 Working autonomously
- Work through the parts **in order**. Do not wait for approval between parts.
- For each part: build → run its tests → fix until green → update `docs/progress.md` → commit
  (`feat:`, `fix:`, `test:`, `docs:`).
- If blocked or a decision is unclear: write it in `docs/questions.md`, take the simplest safe and
  reversible option, note it, and continue. If no safe option exists, skip that item and move on.
- Never weaken tests, rules or Section 2 to make something pass.
- Do not build non-goals (Section 9).

---

## 3. Detection

### 3.1 Parsing
- Input: CloudTrail log files (`{"Records": [...]}`, possibly gzipped).
- Normalise each record to `Event`: `event_id, event_time (UTC), event_name, event_source,
  principal_arn, principal_type, user_name, account_id, region, source_ip, user_agent,
  error_code, request_parameters (dict), raw (dict)`.
- Missing fields must not crash parsing. Skip unusable records with a logged reason and a counter.
- Deduplicate by `event_id` (`DedupeStore.seen_before(event_id) -> bool`, atomic).

### 3.2 Single-event rules (YAML in `detector/rules/single.yaml`)
| ID | Detects | Match | Severity |
| --- | --- | --- | --- |
| R1 | Root account console login | `ConsoleLogin` and `principal_type == Root` | high |
| R2 | Logging disabled | `StopLogging`, `DeleteTrail` | critical |
| R3 | S3 bucket made public | `PutBucketPolicy`, `PutBucketAcl`, `DeleteBucketPublicAccessBlock` | high |
| R4 | New access key | `CreateAccessKey` | medium |
| R5 | Security group open to internet | `AuthorizeSecurityGroupIngress` with `0.0.0.0/0` or `::/0` in request parameters | high |

Event names and parameter paths stay in YAML. They will be checked against real events in Phase 2.

### 3.3 Attack-chain rules (YAML in `detector/rules/chains.yaml`)
A chain = ordered steps by the **same principal** within a time window, ordered by **event time**.
| ID | Steps | Window | Severity |
| --- | --- | --- | --- |
| C1 | `CreateUser` → `AttachUserPolicy` (policy ARN ends `AdministratorAccess`) → `CreateAccessKey` | 30 min | critical |
| C2 | `CreateAccessKey` → `StopLogging` or `DeleteTrail` | 60 min | critical |
| C3 | `AuthorizeSecurityGroupIngress` (0.0.0.0/0) → `RunInstances` | 30 min | high |

Rules for the chain engine:
- CloudTrail does not deliver events in order. Store relevant events per principal keyed by event time;
  on every relevant event, re-evaluate the window. A late event must still complete a chain.
- Expire stored events after the longest window (TTL).
- Single-rule incidents are still created; chain incidents are separate and list all their events.

### 3.4 Incident message (detector → app), `schema_version: 1`
```json
{
  "schema_version": 1,
  "dedupe_key": "sha256(rule_id|principal_arn|window_start)",
  "rule_id": "C1", "rule_type": "chain", "severity": "critical",
  "title": "Privilege escalation: new admin user with access key",
  "principal_arn": "...", "account_id": "...", "region": "...",
  "first_event_time": "...", "last_event_time": "...",
  "events": [{"event_id": "...", "event_time": "...", "event_name": "...",
              "event_source": "...", "source_ip": "...", "user_agent": "..."}]
}
```
`window_start` for single rules = the event time; for chains = the first step's event time.
The app inserts with `ON CONFLICT (dedupe_key) DO NOTHING`, so replays never create duplicates.

---

## 4. Application

### 4.1 Database (PostgreSQL, plain SQL migrations in `app/migrations/NNN_name.sql`)
- `users(id, username UNIQUE, role CHECK IN ('analyst','manager'), password_hash, created_at)`
- `problems(id, title, root_cause, status, created_by FK, created_at, updated_at)`
- `incidents(id, dedupe_key UNIQUE, rule_id, rule_type, severity, title, principal_arn, account_id,
  region, first_event_time, last_event_time, status, assignee FK NULL, problem_id FK NULL,
  created_at, updated_at)`
- `incident_events(id, incident_id FK, event_id, event_time, event_name, event_source, source_ip,
  user_agent, UNIQUE(incident_id, event_id))`
- `incident_notes(id, incident_id FK, author FK, body, created_at)`
- `changes(id, incident_id FK NULL, problem_id FK NULL, action_type, target_user, target_access_key_id,
  justification, status, proposed_by FK, decided_by FK NULL, decision_reason, executed_at, result,
  created_at, updated_at)` — `action_type` allows only `deactivate_access_key` for now.
- `audit_log(seq BIGINT PRIMARY KEY, ts, actor, action, entity, old_value JSONB, new_value JSONB,
  reason TEXT NOT NULL)`.

Indexes on incidents (status, severity, created_at). A `tasks.py migrate` runner applies files in order
and records them in `schema_migrations`.

### 4.2 Workflows (enforced server-side; invalid transitions return 409)
- Incident: `new → investigating → resolved → closed`; `resolved → investigating` (reopen).
- Problem: `open → root_cause_identified → closed`.
- Change: `proposed → approved | rejected`; `approved → executed | failed`.
- **Four-eyes rule:** only a `manager` can approve or reject, and never their own proposal.
- Every status change, link, approval, execution, login success and login failure requires/records
  a reason where applicable and writes an audit entry.

### 4.3 Audit log (prepare for a later add-on)
- **All** audit writes go through one function: `append_audit(conn, actor, action, entity, old, new, reason)`.
- It runs in the **same transaction** as the change it records.
- `seq` increases 1, 2, 3 with no gaps (lock the latest row `FOR UPDATE` before inserting).
- The app's DB role has only `INSERT`, `SELECT` on `audit_log`; a trigger blocks `UPDATE`/`DELETE`.
- The tamper-evident hash chain was added in Part 16 from its separate spec (see 8, Part 16 and ADR 0009).

### 4.4 API (FastAPI, prefix `/api`, JSON, JWT bearer auth except login and health)
- `POST /auth/login` → JWT (30 min expiry, claims: sub, role). `GET /health`.
- `GET /incidents?status=&severity=&page=` · `GET /incidents/{id}` (with events, notes, linked problem)
- `POST /incidents/{id}/status` `{status, reason}` · `POST /incidents/{id}/notes` `{body}`
- `POST /incidents/{id}/assign` `{username}` · `POST /incidents/{id}/problem` `{problem_id}`
- `GET/POST /problems` · `GET /problems/{id}` · `POST /problems/{id}/status` `{status, root_cause?, reason}`
- `GET /changes?status=` · `POST /changes` `{incident_id|problem_id, action_type, target_user,
  target_access_key_id, justification}`
- `POST /changes/{id}/approve` `{reason}` · `POST /changes/{id}/reject` `{reason}`
  Approval triggers execution through the `Remediator`; result is stored and audited.
- `GET /audit?entity=&page=`
- Errors use one shape: `{"error": {"code": "...", "message": "..."}}`.
- Security: CORS limited to the web origin, security headers, login rate limit (simple in-memory),
  OpenAPI docs only in local mode.

### 4.5 Consumer
`app/consumer.py` reads incident messages from `IncidentSource`, validates `schema_version`, inserts
incident + events in one transaction, audits as actor `system`, then deletes/acks the message. Bad
messages go to `var/spool/rejected/` locally (DLQ in AWS). Runs as its own Compose service.

### 4.6 Seed data
`tasks.py seed`: users `analyst1`, `analyst2`, `manager1` (passwords from `.env`). No fake incidents in
the seed — incidents only come from `replay`.

---

## 5. Web console (React + Vite + TypeScript, `web/`)
Screens (plain CSS, clean and readable, no UI framework):
1. **Login**
2. **Incidents** — table with status/severity filters, severity badges, newest first
3. **Incident detail** — event timeline, notes, status change (reason required), assign, link to
   problem, "Propose change" form
4. **Problems** — list + detail with linked incidents and root cause
5. **Changes** — list; managers see Approve/Reject (reason required); shows execution result
6. **Audit log** — paged table

A typed API client in `web/src/api.ts`. Show the logged-in user and role. Handle 401 by returning to
login, and show API error messages clearly.

---

## 6. Testing (every layer)
- **pytest unit (no Docker):** parser (missing fields, gzip), dedupe, each single rule, each chain
  including **out-of-order arrival** and window expiry, incident message schema, state machines,
  four-eyes rule, remediation allow-list, log redaction.
- **pytest integration (Postgres in Docker):** migrations, API endpoints with auth and roles, audit
  entry written in the same transaction (roll back → no audit row), `seq` gap-free under 20 concurrent
  writes, `ON CONFLICT` dedupe on replay.
- **moto tests:** S3Source, DynamoDedupeStore (conditional put), DynamoChainStore, SqsSink/Source,
  SnsNotifier, IamRemediator (allowed and refused cases).
- **Vitest + React Testing Library:** login form, incidents table filters, approval buttons shown only
  to managers, error display.
- **Playwright E2E (one main journey):** replay fixture → analyst1 logs in → opens the C1 incident →
  proposes a change → manager1 approves → change shows `executed` (FakeRemediator) → audit log shows
  the entries.
- **Postman:** `postman/trailops.postman_collection.json` + environment file; run with newman in CI
  (login, list, detail, propose, approve, forbidden self-approval).
- Report coverage; do not invent coverage numbers in docs.

### 6.1 Fixtures (`tests/fixtures/`)
Realistic CloudTrail records written by hand: one file per single rule, `scenario_attack.json`
(triggers C1 and C2, with events deliberately **out of order**), `scenario_benign.json` (normal
activity, must produce zero incidents), and one malformed file. Mark in a README that fixture
shapes must be compared with real events in Phase 2.

---

## 7. Repository layout
```
trailops/
  CLAUDE.md  README.md  tasks.py  docker-compose.yml  trailops.yaml
  .env.example  .gitignore  .gitattributes
  detector/            # core: parser, rules engine, chain engine, ports; lambda_handler.py
    rules/single.yaml  rules/chains.yaml
    adapters/          # local + aws implementations
  app/                 # FastAPI api, consumer, remediation, db, migrations/
  web/                 # React + Vite + TS, tests, playwright/
  postman/
  tests/unit/  tests/integration/  tests/aws_moto/  tests/fixtures/
  docs/  progress.md  questions.md  decisions.md  versions.md  architecture.md
         runbook.md  postmortem-template.md  aws-setup.md  results.md
  var/                 # git-ignored: spool/
```

`tasks.py` commands: `setup`, `up`, `down`, `migrate`, `seed`, `replay <file>`, `test`
(`--integration`, `--moto`), `test-web`, `e2e`, `lint`, `scan`, `demo-local`, `package-lambda`.

---

## 8. Build plan

### Phase 1 — Coding (unattended is fine)
Tick each box in `docs/progress.md` when its exit check passes.

- [ ] **Part 0 — Skeleton.** Layout, `tasks.py`, Compose (postgres, api, consumer, web), `.env.example`,
  ruff/eslint config, `.gitattributes`, `docs/` files. *Exit:* `tasks.py up` starts everything;
  `/api/health` returns ok.
- [ ] **Part 1 — Detection core.** Parser, dedupe port, single rules from YAML, fixtures, local
  adapters. *Exit:* unit tests pass; benign scenario gives zero detections.
- [ ] **Part 2 — Chain engine.** C1–C3 with event-time windows and out-of-order handling.
  *Exit:* `scenario_attack.json` produces C1 and C2 regardless of record order (test shuffles it).
- [ ] **Part 3 — Database.** Migrations, runner, roles/trigger, `append_audit`, seed.
  *Exit:* integration tests for audit transaction, gap-free seq, blocked UPDATE/DELETE.
- [ ] **Part 4 — API.** Auth, incidents, problems, changes, audit, workflows, four-eyes, error shape,
  security settings. *Exit:* API integration tests pass, including forbidden self-approval.
- [ ] **Part 5 — Local pipeline.** Spool sink/source, consumer, `replay`, FakeRemediator wired to
  approval. *Exit:* `tasks.py demo-local` replays the attack scenario and incidents appear via the API;
  replaying twice adds nothing.
- [ ] **Part 6 — Web console.** All six screens. *Exit:* the full journey works by hand in the browser.
- [ ] **Part 7 — Web tests + E2E + Postman.** *Exit:* Vitest, Playwright and newman all pass locally.
- [ ] **Part 8 — AWS adapters (code only).** S3Source, Dynamo stores, SQS, SNS, IamRemediator,
  `lambda_handler.py`, `package-lambda`. *Exit:* moto tests pass; no test touches real AWS.
- [ ] **Part 9 — CI and docs.** GitHub Actions: ruff + pytest (Postgres service) + moto tests, web
  lint/typecheck/Vitest/build, Playwright + newman job, pip-audit, npm audit (high), gitleaks.
  README (what, why, architecture, how to run, screenshots placeholder, limitations), runbook
  ("DLQ alarm fired", "change execution failed"), postmortem template, architecture doc.
  *Exit:* CI green; README run steps work from a clean clone.

#### Phase 1 extensions (added after Parts 0–9, requested by the human)
- [x] **Part 10 — Explainable detections.** The detector records **arrival order** (when it received each event)
  next to event time. Incident messages may carry optional fields: per event `arrival_rank` (1 = received first
  among that incident's events) and `completed_by_event_id` (the event whose arrival created the incident).
  Still `schema_version: 1` (additive, optional). `tasks.py explain <file>` prints, per event in arrival order:
  dedupe result, which single rules matched (and near misses: name matched but a condition failed, with the
  reason), which chain steps it satisfies, chain progress (steps seen / missing) and chains it completed, flagging
  late arrivals. `--json` for machine output. Migration `002` stores `arrival_rank` and `completed_by_event_id`;
  the incident detail screen shows the timeline by event time or by arrival and explains out-of-order delivery.
  *Exit:* tests at every layer; `explain` on `scenario_attack.json` shows C1 completed by the late `CreateUser`.
- [x] **Part 11 — MITRE ATT&CK mapping and coverage.** Every rule and chain in the YAML carries a required
  `mitre` list (technique id, name, tactics; validated on load). `tasks.py coverage` generates
  `docs/detection-coverage.md` from the YAML: technique → tactics → rules, which fixture triggers each rule
  (computed by running the detector over `tests/fixtures/`), and a curated **known gaps** list
  (`detector/rules/coverage_gaps.yaml`) of relevant cloud techniques we do *not* detect. A test fails if the
  committed document is out of date. The incident detail API/screen shows the incident's techniques linking to
  attack.mitre.org. Mappings are our judgement and are labelled as such; no detection-rate claims.
  *Exit:* tests pass; coverage doc generated and checked for drift.
- [x] **Part 12 — Suggested changes (smart prefill).** The parser keeps `responseElements`. For every
  `CreateAccessKey` event in an incident the detector derives a suggested change
  `{action_type: deactivate_access_key, target_user, target_access_key_id, source_event_id, reason}` (user from
  the response, else request parameters, else the caller; key id from the response; invalid values are dropped).
  Incident messages carry them as optional `suggested_changes` (still `schema_version: 1`). Migration `003`
  stores them; the incident detail API returns them plus the changes already proposed for the incident. The
  "Propose change" form offers "Use suggestion" (fills user, key and a justification; the analyst still reviews
  and submits; a key that already has a change is marked as such). Server-side validation and four-eyes are
  unchanged: a suggestion is only a prefill. *Exit:* tests at every layer.
- [x] **Part 13 — ITIL SLA metrics.** Per-severity targets in `trailops.yaml` (`sla.acknowledge_minutes`,
  `sla.resolve_minutes`; validated). Timings come from the **audit log** (the source of truth) through a view
  `incident_timings` (migration `004`): acknowledged = first transition out of `new`; resolved = latest transition
  to `resolved` while the incident is `resolved`/`closed` (a reopen restarts the clock). Each incident gets an SLA
  status per metric: `met`, `breached`, `at_risk` (≥ 75 % of the target used, still open) or `on_track`. The
  incidents list and detail API include it; `GET /api/incidents/metrics` returns counts and median times per
  severity. The Incidents screen shows an SLA column and a one-line summary; the detail screen shows due times.
  No new screens (non-goal: dashboards). Targets are our choice, labelled as such. *Exit:* tests at every layer.
- [x] **Part 14 — Rule runbooks.** Every rule and chain in the YAML carries a required `runbook`
  (`summary`, ordered `triage` steps, ordered `containment` steps, optional `false_positives`; validated on
  load). Containment steps say whether they are done **in TrailOps** (propose a change) or **manually** outside it
  (TrailOps only automates deactivating an access key). The incident detail API returns the runbook for the
  incident's rule and the screen shows it; the generated coverage document gets a runbook section (still
  drift-checked). Guidance is ours and generic; it does not replace an organisation's own procedures.
  *Exit:* tests at every layer.

- [x] **Part 15 — Detection rules as change-managed artifacts, with backtest.** Editing an *existing* rule
  (R1–R5, C1–C3: severity, enabled, event names, conditions, window, steps; id/title/ATT&CK mapping/runbook are
  frozen) is a change request. Every version is stored (`rule_versions`: rule_id, version, yaml, created_by, status
  draft/active/superseded; exactly one active version per rule; content immutable). `POST /api/rules/{id}/backtest`
  validates the YAML (same schema as the rule files; 422 `rule_invalid`; `yaml.safe_load`, size cap, no anchors,
  bounded lists, no regex), saves a draft and runs a **backtest**: the pure detector over a corpus read through the
  `EventSource` port (locally `var/corpus`: fixtures copied at seed time + every replayed file), with the CURRENT and
  the PROPOSED ruleset, diffed by rule_id + dedupe_key into added / removed / changed / unchanged; stored with the
  corpus hash and both ruleset hashes. A change `update_rule` reuses the change workflow and four-eyes; approval is
  refused (409) without a backtest (`backtest_missing`) or when the corpus or active ruleset changed since
  (`backtest_stale`), and then activates the version and supersedes the old one **in one transaction** with
  `append_audit`; it never calls the Remediator. The detector reads the active ruleset through a `RuleStore` port
  (`var/rules/active.json` locally, a versioned S3 object in AWS) with a short cache; the bundled YAML is version 1
  and the fallback. After the commit the ruleset is published and the attempt recorded as published/failed
  (`POST /api/rules/publish`, `tasks.py publish-rules` retry); incident messages carry the optional `ruleset_hash` /
  `rule_version` so the Rules screen can show approved vs published vs what the detector last reported, with a
  mismatch warning. Disabled rules show "disabled — coverage gap". Rollback = proposing an older version as a new
  change. Migration `005`. UI: Rules list, rule detail (YAML editor, Run backtest, diff, Submit as change), backtest
  results on Changes. *Exit:* tests at every layer; one Playwright journey; Postman requests.

- [x] **Part 16 — Tamper-evident audit log** (from "Tamper-Evident Audit Log — Add-on Spec", 2026-11-29). Every audit
  entry stores `prev_hash` and `entry_hash = SHA-256(canonical JSON of the entry incl. prev_hash)` (genesis = 64 zeros);
  canonical JSON = sorted keys, no whitespace, UTF-8, UTC timestamps with microseconds, hashed over the values as PostgreSQL
  returns them. `append_audit` keeps the advisory lock (ADR 0003; the app role has no UPDATE, so no `FOR UPDATE`);
  `UNIQUE (prev_hash)` refuses forks. Migration `006` backfills existing rows in the same transaction and records
  `audit.chain_initialised`. `GET /api/audit/verify` (any signed-in user) reports `valid` or the first bad entry with
  `hash_mismatch` / `broken_link` / `missing_entry` / `anchor_mismatch`. Anchors of the head hash are kept outside the
  database through an `AnchorStore` port (`var/anchors`; S3 with Object Lock, earliest version wins) by an `anchor` service
  every 15 min; a tampered chain is never anchored. UI: Audit integrity panel. Tasks: `verify-audit`, `anchor-audit`,
  `tamper-demo` (`--rewrite`, `--restore`, local only). *Exit:* tests at every layer, including tamper / delete / rewrite /
  truncate, 20 concurrent writers, JSONB round trip and the backfill.

If time runs short, cut in this order: Problems screen polish → C3 → Postman → Vitest breadth.
Never cut: dedupe, out-of-order chains, four-eyes, audit-in-transaction, remediation allow-list, E2E.

### Phase 2 — AWS (human present; do not start unattended)
- [ ] **A1 Setup** (follow and complete `docs/aws-setup.md`): budget alert, multi-region trail,
  S3 bucket, SQS + DLQ + alarm, DynamoDB tables with TTL, SNS email, incidents queue, IAM roles,
  tagged lab user `trailops-lab=true`.
- [ ] **A2 Deploy** the detector Lambda (`package-lambda`), S3→SQS→Lambda trigger; switch app to
  `TRAILOPS_MODE=aws`.
- [ ] **A3 Verify** event names and fields against real CloudTrail events; fix YAML and fixtures.
- [ ] **A4 Live journey:** risky action → email → incident → approve → key deactivated in AWS.
- [ ] **A5 Validate and measure** with Stratus Red Team (3–4 cheap techniques, always `stratus cleanup`):
  techniques detected / run, event-to-alert latency, duplicates after reprocessing. Write only measured
  numbers to `docs/results.md`.

---

## 9. Non-goals
AI/ML features, Terraform/IaC, Cognito, CloudFront, Kubernetes, first-seen baselines, multi-account,
dashboards beyond the six screens, email templates.

## 10. Definition of done (Phase 1)
- `tasks.py demo-local` runs the full journey from a clean clone on Windows + Docker Desktop.
- All tests pass locally and in CI; ruff, eslint, typecheck, pip-audit, npm audit and gitleaks clean.
- Replaying any fixture twice creates no duplicates; benign scenario creates no incidents.
- A manager cannot approve their own change; every action appears in the audit log.
- README, runbook and `docs/progress.md` are current. No invented results anywhere.

## 11. End of each part
Run tests → update `docs/progress.md` (done / next / open issues) → commit. At the end of the run,
write a short summary at the top of `docs/progress.md`: what is done, what was skipped and why,
and what the human must check first.
