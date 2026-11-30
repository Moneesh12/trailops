# Progress

## Summary (written at the end of the Phase 1 run, 2026-11-29)

**Done:** Parts 0-9 of Phase 1 (everything local; no real AWS was ever called, no real credentials exist anywhere).
Detector (parser, R1-R5, C1-C3 with out-of-order handling, dedupe), PostgreSQL schema with an append-only audit log, FastAPI with
four-eyes approval, consumer + local spool pipeline, React console (six screens), Vitest/Playwright/newman tests, AWS adapters tested with moto
(S3, DynamoDB, SQS, SNS, IAM remediator, Lambda handler + packaging), GitHub Actions CI, README, runbook, architecture and AWS setup docs.
Measured: 190 Python tests pass (90 % line coverage of `detector` + `app`), 26 Vitest tests, 1 Playwright journey, newman 18 requests / 36 assertions - all green locally.

**Extensions (2026-11-29/30, requested by the human):** Part 10 explainable detections, 11 MITRE ATT&CK coverage, 12 suggested changes,
13 ITIL SLA metrics, 14 rule runbooks, then a polish pass (reproducible screenshots, threat model, SECURITY.md, ADRs, README rewrite).
Part 15 (2026-11-30): detection rules as change-managed artifacts with backtest (see below).
Now: 421 Python tests, 85 Vitest, two Playwright journeys and newman (34 requests, 66 assertions) pass locally.

**Not done / skipped (and why):**
- **Phase 2 (AWS, steps A1-A5) was not started** - by design; it needs a human and a real AWS account. `docs/aws-setup.md` is a checklist, not a record of work done.
- **CI has never run on GitHub** (this folder has no remote). The workflow file is validated as YAML and every step was run locally, but the first real run may need small fixes.
- `npm audit --audit-level=high` is clean: newman now runs from its pinned official Docker image instead of npm (see `docs/questions.md`, `docs/decisions.md`). The gate was not relaxed.
- Screenshots in the README are a placeholder.
- **gitleaks was not run locally** (not installed); I only checked by hand that no `.env` is tracked and no generated secret value appears in committed files. CI runs gitleaks.

**Check these first:**
1. `docs/questions.md` - the port 5433 note.
2. Run `python tasks.py demo-local`, then try the journey in the browser (README "Run it"), including a manager trying to approve their own change.
3. Push to GitHub and watch the first CI run (pip-audit, npm audit and gitleaks results especially).
4. Everything in the fixtures and YAML rules is **unverified against real CloudTrail events** - compare in Phase 2 step A3 before trusting any detection claim.
5. Deviations from CLAUDE.md are in `docs/decisions.md` (advisory lock instead of `FOR UPDATE` on the audit row; `tasks.py postman` added).

## Checklist
- [x] Part 0 - Skeleton
- [x] Part 1 - Detection core
- [x] Part 2 - Chain engine
- [x] Part 3 - Database
- [x] Part 4 - API
- [x] Part 5 - Local pipeline
- [x] Part 6 - Web console
- [x] Part 7 - Web tests + E2E + Postman
- [x] Part 8 - AWS adapters (code only)
- [x] Part 9 - CI and docs (README run steps verified from a clean clone)
- [x] Part 10 - Explainable detections (extension)
- [x] Part 11 - MITRE ATT&CK mapping and coverage (extension)
- [x] Part 12 - Suggested changes / smart prefill (extension)
- [x] Part 13 - ITIL SLA metrics (extension)
- [x] Part 14 - Rule runbooks (extension)
- [x] Part 15 - Detection rules as change-managed artifacts, with backtest (extension)
- [x] Part 16 - Tamper-evident audit log: hash chain + anchors (extension)

## Log

### Part 0 - done
`tasks.py up` starts postgres/api/consumer/web; `/api/health` ok. Host Postgres port is 5433 (5432 was taken on the dev machine).

### Part 1 - done
Parser, ports, YAML single rules R1-R5, local adapters, replay, fixtures. 38 unit tests; benign scenario = 0 incidents.

### Part 2 - done
Chain engine C1-C3 (YAML), event-time windows, out-of-order handling, TTL purge by event-time watermark. `scenario_attack.json` gives C1 and C2 for
25 random shuffles plus reversed order. Decision: events with an `errorCode` still count (a denied attempt is still suspicious).

### Part 3 - done
Migration `001_init.sql` (all tables, indexes, CHECKs, audit trigger incl. TRUNCATE, app role `trailops_app` with INSERT/SELECT only on `audit_log`),
migration runner, `append_audit`, seed. Integration tests: audit in the same transaction / rollback, 20 concurrent writers gap-free, UPDATE/DELETE blocked, ON CONFLICT dedupe.
Deviation: advisory lock instead of `FOR UPDATE` on the latest audit row (the app role may not UPDATE; see `docs/decisions.md`).

### Part 4 - done
JWT auth (30 min), incidents/problems/changes/audit endpoints, server-side state machines (409), four-eyes (403 `four_eyes_violation`), single error shape, CORS,
security headers, in-memory login rate limit, docs only in local mode, log redaction. Approval commits first, then the Remediator runs; the result is stored and audited.

### Part 5 - done
Consumer validates, inserts incident + events + audit (actor `system`) in one transaction, acks; bad messages go to `var/spool/rejected/` with a reason file; DB outages are retried.
`tasks.py demo-local` replays the attack scenario twice: C1, C2, R2, R4 appear once each via the API; the second replay adds nothing.

### Part 6 - done
React + Vite + TS console with six screens, typed client, 401 returns to login, errors shown in banners, user + role in the header. Token in `sessionStorage`.

### Part 7 - done
26 Vitest tests; one Playwright journey (replay -> analyst proposes -> manager approves -> executed -> audit entries); newman 18 requests / 36 assertions incl. forbidden self-approval.
`tasks.py postman` was added as an extra command.

### Part 8 - done
S3Source, DynamoDedupeStore, DynamoChainStore, SqsSink/SqsSource (reject -> DLQ), SnsNotifier, IamRemediator (allow-list + tag + never root + key must belong to user; only deactivates),
`lambda_handler.py`, `package-lambda`. moto tests cover each adapter and both allowed and refused remediation. The moto tests found a real bug (chain engine compared events by full equality, which
breaks when a store drops `raw`); fixed to use `event_id`, regression test added.
Known limitation: dedupe claims an event id before incidents are published, so a crash in between can lose that incident on retry.

### Part 9 - done
GitHub Actions workflow (ruff, pytest with a Postgres service, moto, web lint/typecheck/Vitest/build, Playwright + newman, pip-audit, npm audit, gitleaks), README, runbook
("DLQ alarm fired", "change execution failed"), postmortem template, architecture and AWS setup docs, results (measured numbers only), pinned versions (Python base image pinned to an exact patch version).
Dependency audit: pip-audit and npm audit clean (newman runs from a pinned Docker image, not npm).

Clean-clone check (2026-11-29): `git clone` into a temp folder, `python tasks.py setup`, then `python tasks.py demo-local` -> stack up, 4 incidents (C1, C2, R2, R4) once each, second replay added nothing.
Measured coverage: 90 % of `detector` + `app` lines with all 190 Python tests (not a target, just a report).

### Part 10 - done (extension, 2026-11-29)
Arrival order is recorded by the detector and carried as optional `arrival_rank` / `completed_by_event_id` (schema stays v1); migration `002`;
`tasks.py explain <file>` (text or `--json`, `--verbose`) traces every decision incl. near misses and late arrivals; incident screen timeline can be
viewed by event time or arrival and explains out-of-order delivery. Tests: 212 Python (new unit, integration and moto cases), 31 Vitest, Playwright journey passes.
Checked live: replayed `scenario_c3_open_sg_then_instance.json`, incident screen showed "Delivered out of order ... AuthorizeSecurityGroupIngress happened 1st but arrived 2nd".
Note: incidents in an existing local DB created before this part show no arrival data (dedupe prevents re-inserting them); `docker compose down -v` then `tasks.py demo-local` gives a fresh demo.

### Part 11 - done (extension, 2026-11-29)
Required `mitre` list on every rule/chain (validated: technique id format, name, known tactics). `tasks.py coverage` generates
`docs/detection-coverage.md` (by tactic, by technique, by rule incl. which fixture triggers it, known gaps from `detector/rules/coverage_gaps.yaml`);
a unit test fails if it drifts. Incident detail API/screen shows techniques linking to attack.mitre.org. 228 Python tests, 33 Vitest pass.
Mappings are my judgement (labelled in the YAML and the document) - worth a human review.
Also fixed a test-isolation bug: integration tests set the cluster-wide `trailops_app` password to a test value, which broke a running dev stack
sharing the same Postgres (login 500). Tests now reuse `APP_DB_PASSWORD` when it is configured.

### Part 12 - done (extension, 2026-11-29)
Parser keeps `responseElements`; `detector/suggestions.py` derives deactivate-access-key suggestions from `CreateAccessKey` events (validated, failed calls skipped);
optional `suggested_changes` in the message (schema v1); migration `003`; incident detail API returns suggestions plus the incident's existing changes;
"Use suggestion" pre-fills the Propose-change form. Fixtures `scenario_attack.json` / `single_r4_new_access_key.json` now carry realistic `responseElements`
(AWS documentation example key ids). 250 Python tests, 38 Vitest, Playwright journey pass.
Also fixed a race in the Playwright journey: it asserted on the audit table before the filtered result replaced the old one (exposed by a larger local DB).

### Part 13 - done (extension, 2026-11-30)
SLA targets per severity in `trailops.yaml` (validated); view `incident_timings` (migration `004`) derives acknowledge/resolve times from the audit log;
`app/sla.py` evaluates met / breached / at risk / on track; incidents list + detail carry `sla`; `GET /api/incidents/metrics` gives counts and medians per severity;
Incidents screen has an SLA column + summary line, detail screen shows due times and time left. 274 Python tests, 53 Vitest, Playwright and newman (36/36) pass.
Live check: the local demo incidents (never acknowledged) show as breached, as expected.

### Part 14 - done (extension, 2026-11-30)
Required `runbook` (summary, triage, containment, false positives) on every rule/chain, validated on load; containment steps tagged "In TrailOps" or "Manual"
(tested); incident detail API returns the runbook and the screen shows it as a card; the generated coverage document has a Runbooks section (drift-checked).
289 Python tests, 56 Vitest, Playwright pass. Runbook text is my own generic guidance - worth a human read before showing it.

### Polish - done (2026-11-30)
`tasks.py screenshots` regenerates `docs/screenshots/*.png` on a throw-away compose project (your stack and data are kept), README rewritten for
reviewers (hero screenshot, highlights with links to the tests that prove them, gallery, 10-minute code tour), `docs/threat-model.md` (STRIDE with
mitigations and residual risk), `SECURITY.md`, `docs/adr/` (7 decision records). Small UI fixes found in the screenshots: badges no longer wrap,
monospace ids no longer break mid-word, change justification in normal font.
Still not possible from here: CI badges (no GitHub remote yet) and a demo GIF (needs ffmpeg or manual recording).

### Part 15 - done (extension, 2026-11-30): detection rules as change-managed artifacts, with backtest
Built in six committed steps. **A** loader split (`parse_single_rule` / `parse_chain`, `enabled` flag, size/list caps, no regex, `safe_load` + no aliases),
`RuleStore` port with `LocalFileRuleStore` and a versioned `S3RuleStore` (moto-tested), `RuleProvider` (cache, bundled fallback, last-good on failure), detector switches
rulesets without losing state, incident messages carry `ruleset_hash` / `rule_version`; the Lambda reads the S3 ruleset when `TRAILOPS_RULES_BUCKET` is set.
**B** corpus (content-addressed `var/corpus`, hash, limits; fixtures copied at seed time; replay archives raw files) and the pure, deterministic backtest
(added / removed / changed / unchanged, deadline, isolation tests). **C** migration `005` (`rule_versions` with one-active index and immutability trigger, `rule_backtests`,
`rule_publications`, generalised `changes`, ruleset fields on incidents), seeded version 1. **D** `GET /api/rules`, `/rules/{id}`, `POST /rules/{id}/backtest`,
`update_rule` changes with four-eyes, approval refused with 409 `backtest_missing` / `backtest_stale`, atomic activation + audit, publish after commit with
published/failed record and retry (`POST /api/rules/publish`, `tasks.py publish-rules`), sync status (in sync / awaiting report / mismatch / publish failed / not published).
**E** Rules screens (list with sync banner and "disabled — coverage gap", rule detail with YAML editor, backtest diff, submit as change, rollback by loading an older
version) and backtest results on Changes with re-run. **F** Playwright journey (edit R4 → backtest → submit → manager approves → active → replay uses the new rule),
Postman requests, ADR 0008, README, architecture, threat model, aws-setup (rules bucket + IAM), runbook, screenshots.
Found while building: the screenshot stack shared `var/rules/active.json` with the dev stack (now set aside during `tasks.py screenshots`), which also led to flagging
"detector reports a different ruleset although nothing was published" as a mismatch.
Not done / limits: only existing rules can be edited (spec); the corpus locally is small (fixtures + replays); nothing was run against real AWS (S3 store is moto-tested only);
the open `npm audit` item for the dev-only `newman` chain in `docs/questions.md` is unchanged.

### Part 16 - done (extension, 2026-11-30): tamper-evident audit log
Built from "Tamper-Evident Audit Log — Add-on Spec" (2026-11-29), with these deviations, all recorded in ADR 0009:
- Locking stays the advisory lock (the app role has no UPDATE privilege, which `FOR UPDATE` needs); `UNIQUE (prev_hash)` added so the
  database itself refuses a fork.
- Hashes are computed over the values as PostgreSQL returns them (round trip before insert), so JSONB normalisation can never cause a false alarm.
- Migration 006 backfills existing rows in the same transaction (Python step, trigger disabled only for those updates) and records
  `audit.chain_initialised`; the dev database's 268 entries were hashed this way and verify as valid.
- Extra problem type `anchor_mismatch` (rewrite caught by an anchor); removing the newest entries is reported as `missing_entry` via an anchor.
- Anchors through an `AnchorStore` port: `var/anchors` (local stand-in, not immutable) and `S3AnchorStore` (Object Lock GOVERNANCE,
  earliest object version wins; moto-tested only, no AWS touched). A new `anchor` Compose service writes one every 15 minutes and refuses
  to anchor an invalid chain. Verify runs are not audited (read-only).
Tests: 19 unit (hashing/verify), 13 unit (anchor store), 21 integration (tamper / delete / rewrite / truncate, 20 concurrent writers,
JSONB round trip, fork refused, backfill, API, tamper demo), 6 moto, 9 Vitest, Playwright journey checks the panel, 2 Postman requests.
Measured: 480 Python tests pass (92 % line coverage), 94 Vitest, 2 Playwright journeys, newman 36 requests / 73 assertions.
Live demo on the dev stack: edit caught at the exact entry; rewrite invisible to the chain alone but caught by the anchor; restore valid.

## Phase 2 (AWS) - status as of 2026-11-30

Done by hand in a dedicated sandbox account, with the human present (console steps; see `docs/aws-a1-commands.md` for the equivalent CLI):
- **A1** trail, trail bucket (30-day expiry), S3 -> SQS notification, queue + DLQ, DynamoDB tables with TTL, SNS email, incidents queue + DLQ, versioned rules bucket, tagged lab user with no permissions, DLQ alarms.
- **A2** detector Lambda (`package-lambda` zip, SQS trigger with partial batch response), narrow app identity; the local app runs with `TRAILOPS_MODE=aws` (compose now reads the mode from `.env`).
- **A3 (partly)** real CloudTrail records parsed with nothing skipped (37 of 37 in the first file); real R3 and R4 detections matched the fixtures' field names. Full comparison of every rule's event names is not done.
- **A4** live journey worked once: `CreateAccessKey` on the lab user -> R4 incident -> suggested change -> analyst proposed -> manager approved -> key `Inactive` in IAM.
- **A5 not done** (Stratus Red Team measurements). Nothing in `docs/results.md` is a benchmark.

Findings and open items:
- The first real detections were the owner's own setup actions as root (R3 on a bucket policy, R4 on a key). R3 fires on any `PutBucketPolicy`, so it flags harmless policy edits by design.
- Real console user agents arrive wrapped in square brackets; the parser keeps them as is.
- The Lambda logs a harmless `AccessDenied` for `s3:ListBucket` on the rules bucket until the first ruleset is published (S3 reports a missing object that way); it falls back to the bundled rules.
- The local database still contains the demo fixture incidents next to the real ones, so the SLA summary shows them as breached.
- Teardown (`docs/aws-setup.md`) is still to do when the lab is finished.
