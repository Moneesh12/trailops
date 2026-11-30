# TrailOps — CloudTrail Incident & Change Management

TrailOps detects risky AWS activity in CloudTrail logs, turns it into **incidents** that a support team investigates in a web
app, links repeat incidents to a root cause (**problem**), and fixes them through **changes** that a *second person* must approve.
Every action is written to an append-only **audit log**.

```
CloudTrail event → detector → incident → investigation → problem → change → approval → automated fix → audit
```

A portfolio project for an Associate IS Engineer role (enterprise application support + full-stack development): cloud integration
behind ports/adapters, ITIL incident/problem/change, SQL, React + TypeScript, FastAPI, tests at every layer, CI/CD and secure coding.

> **Status:** Phase 1 (everything local, AWS code tested with `moto`) is complete. **Phase 2 (real AWS) has not been started** — no real
> AWS account, credentials or network calls are used anywhere in this repository. See [Limitations](#limitations).

![Incident detail: SLA, MITRE ATT&CK techniques and the runbook for a privilege-escalation chain](docs/screenshots/03-incident-detail.png)

## Highlights

- **Out-of-order attack chains.** CloudTrail delivers events out of order; chains are evaluated by *event time* and re-checked on every
  arrival, so a late event still completes the chain — and the console explains it ("CreateUser happened 1st but arrived 3rd").
  *Proof:* 25 random shuffles in [`tests/unit/test_chains.py`](tests/unit/test_chains.py), a late event across Lambda invocations in
  [`tests/aws_moto/test_lambda_handler.py`](tests/aws_moto/test_lambda_handler.py).
- **Four-eyes change management.** Only a manager can approve, never their own proposal; enforced server-side, tested at API, UI and
  Postman level. Approval commits before remediation runs, so a failed fix is recorded, not lost ([ADR 0004](docs/adr/0004-approval-commits-before-remediation.md)).
- **Audit log you can rely on.** Every action is written in the same transaction as the change, with a gap-free sequence under 20 concurrent
  writers, and the database blocks `UPDATE`/`DELETE`/`TRUNCATE` ([`tests/integration/test_database.py`](tests/integration/test_database.py)).
- **Tamper-evident audit trail.** Every audit entry carries a SHA-256 hash of itself and of the entry before it, and the latest hash is
  copied outside the database every 15 minutes. If a database admin edits, deletes or rewrites history, verification names the exact entry
  (`python tasks.py tamper-demo` shows it in 30 seconds) — GxP / ALCOA+-style data integrity ([ADR 0009](docs/adr/0009-tamper-evident-audit-log.md)).
- **ITIL SLA metrics from the audit trail.** Time to acknowledge / resolve per severity, `on track` → `at risk` → `breached`, derived from the
  audit log rather than a second copy of the truth ([ADR 0006](docs/adr/0006-sla-timings-from-the-audit-log.md)).
- **Detection content as reviewed data.** Rules carry MITRE ATT&CK mappings and runbooks in YAML; a generated
  [coverage document](docs/detection-coverage.md) lists what is covered, which fixture proves it, and the **known gaps**.
- **Safe remediation.** Only *deactivates* access keys, only for allow-listed users tagged `trailops-lab=true`, never root — moto-tested for
  allowed and refused cases; Phase 2 IAM policy is least-privilege ([`docs/aws-setup.md`](docs/aws-setup.md)).
- **Detection rules under change management.** Editing a rule is a change request: it is **backtested** on past events (current vs
  proposed rules, diffed into added / removed / changed), needs a *different* manager's approval, and only then is the new version
  activated atomically and published to the detector — with a warning if the detector is not running the approved version
  ([ADR 0008](docs/adr/0008-rules-as-change-managed-artifacts.md)).
- **Verified on real AWS.** The live path ran once in a sandbox account: a real `CreateAccessKey` → Lambda detector → email alert →
  incident → analyst proposes, manager approves → key `Inactive` in IAM ([`docs/progress.md`](docs/progress.md)).
- **Honest numbers.** 480 Python tests (92 % line coverage), 94 Vitest, two Playwright journeys and a Postman collection (36 requests)
  pass, and CI is green; nothing in the docs is an invented metric ([`docs/results.md`](docs/results.md)).

## Screenshots

Generated reproducibly by `python tasks.py screenshots` on a throw-away stack.

| | |
| --- | --- |
| ![Incidents list with SLA column](docs/screenshots/02-incidents.png) Incidents with severity, SLA status and summary | ![Out-of-order timeline](docs/screenshots/04-out-of-order-timeline.png) Timeline by event time or arrival, late event highlighted |
| ![Suggested change prefilled](docs/screenshots/06-suggested-change.png) Suggested change pre-filled from the CloudTrail response | ![Runbook](docs/screenshots/05-runbook.png) Runbook: triage, containment (in TrailOps / manual), false positives |
| ![Manager approval](docs/screenshots/07-approval.png) Manager approval with a required reason | ![Executed change](docs/screenshots/08-executed.png) Executed change with the remediator result |
| ![Audit log](docs/screenshots/09-audit-log.png) Audit log: every step, actor and reason | ![Login](docs/screenshots/01-login.png) Login |
| ![Rules](docs/screenshots/10-rules.png) Rules: approved version, coverage gaps, publish/sync status | ![Backtest](docs/screenshots/11-backtest-diff.png) Backtest of a proposed rule edit: added / removed / changed |

## Run it (Windows 11 + Docker Desktop, or Linux/macOS)

Prerequisites: Docker (with Compose), Python 3.11+ and Node (LTS) on the host. Everything goes through `tasks.py` (standard library only).

```powershell
python tasks.py setup        # venv, dependencies, .env with random secrets (git-ignored), npm ci
python tasks.py demo-local   # start the stack, replay the attack scenario twice, show incidents via the API
```

Then open <http://127.0.0.1:5173> and sign in as `analyst1` or `manager1` (passwords are in your local `.env`).
Postgres is published on host port **5433** (container 5432); all ports bind to `127.0.0.1` only.

The journey to try: open the **C1 – Privilege escalation** incident → *Use suggestion* in **Propose change** → submit → log out → log in as
`manager1` → **Changes** → approve with a reason → status becomes `executed` (the FakeRemediator records the call) → **Audit log** shows every
step. A manager cannot approve their own proposal.

| Command | What it does |
| --- | --- |
| `python tasks.py setup` | create venv, install deps, create `.env`, `npm ci` |
| `python tasks.py up` / `down` | start / stop the Compose stack (migrations + seed run automatically on `up`) |
| `python tasks.py migrate` / `seed` | apply SQL migrations / create `analyst1`, `analyst2`, `manager1` |
| `python tasks.py replay tests/fixtures/scenario_attack.json` | feed a CloudTrail file through the local detector |
| `python tasks.py demo-local` | full local demo; replaying twice adds nothing |
| `python tasks.py explain <file>` (`--json`, `--verbose`) | explain every detector decision, event by event in arrival order |
| `python tasks.py coverage` (`--check`) | regenerate (or verify) the ATT&CK coverage document |
| `python tasks.py test` (`--integration`, `--moto`, `--all`) | pytest unit / Postgres integration / moto / everything with coverage |
| `python tasks.py test-web` | Vitest + React Testing Library |
| `python tasks.py e2e` | Playwright journey against the running stack |
| `python tasks.py postman` | newman runs `postman/trailops.postman_collection.json` |
| `python tasks.py publish-rules` | re-publish the approved ruleset to the rule store (after a failed publish) |
| `python tasks.py verify-audit` / `anchor-audit` | verify the audit hash chain (exit 1 if tampered) / anchor its head now |
| `python tasks.py tamper-demo` (`--rewrite`, `--restore`) | local demo: tamper with one audit entry like a DB admin could, watch it get caught, undo |
| `python tasks.py screenshots` | regenerate `docs/screenshots/` on a throw-away stack (your data is kept) |
| `python tasks.py lint` / `scan` | ruff + eslint + typecheck / dependency audits |
| `python tasks.py package-lambda` | build `var/dist/trailops-detector.zip` for Phase 2 |

## Features

**Detection** — single-event rules R1–R5 and attack chains C1–C3 are YAML (`detector/rules/`). Chains are evaluated by *event time* and
tolerate out-of-order delivery; a replay never creates duplicate incidents (event-id dedupe in the detector,
`ON CONFLICT (dedupe_key) DO NOTHING` in the database).

**Explainable detections** — `python tasks.py explain tests/fixtures/scenario_attack.json` walks through every event in the order the
detector *received* it: which rules matched, near misses with the failed condition, chain steps and progress, late arrivals, and which
event completed each chain.

```
#5 2024-05-02T10:00:00Z  CreateUser  by compromised-admin  [LATE: happened before 4 already-received event(s)]
    [step]      C1 step 1/3 CreateUser
    [progress]  C1 3/3 steps seen
    [COMPLETED] C1 critical: Privilege escalation: new admin user with access key
                event-time order: CreateUser 10:00:00 (arrived 3) -> AttachUserPolicy 10:05:00 (arrived 1) -> CreateAccessKey 10:10:00 (arrived 2)
```

**MITRE ATT&CK coverage** — every rule and chain is mapped to ATT&CK techniques in its YAML (our judgement, labelled as such).
[docs/detection-coverage.md](docs/detection-coverage.md) is generated from the rules (a test fails if it drifts): coverage by tactic and
technique, which fixture triggers each rule, and a **known gaps** list of cloud techniques TrailOps does *not* detect and why.

**Suggested changes** — when an incident contains a `CreateAccessKey`, the detector reads the new key id and user from the CloudTrail
`responseElements` and suggests "deactivate this key". *Use suggestion* only fills the form; the analyst reviews and submits, and a
second person must approve. Keys that already have an open change are marked.

**ITIL SLA tracking** — per-severity targets for *time to acknowledge* and *time to resolve* (`trailops.yaml`, our own lab targets), derived
from the audit log (view `incident_timings`); a reopen restarts the resolve clock. `GET /api/incidents/metrics` returns counts and medians.

**Rules as change-managed artifacts** — the **Rules** screen lists the active version of every rule (disabled ones are flagged
*disabled — coverage gap*). Open a rule, edit its YAML (severity, enabled, event names, conditions, window, steps), and **Run backtest**:
the detector runs over a corpus of past events (`var/corpus`: the fixtures plus every replayed file) with the current and the proposed
rules and shows which incidents would be added, removed or changed. **Submit as change**; a different manager approves it (four-eyes).
Approval is refused if there is no backtest or if the corpus or active rules changed since it ran. On approval the new version is
activated and the old one superseded in one transaction with the audit entries, then the ruleset is published (the detector reads it
through a `RuleStore`: a file locally, a versioned S3 object in AWS). The Rules screen compares the approved version with the version
the detector last reported and warns on a mismatch; a failed publish can be retried. Rolling back is proposing an older version as a new change.

**Tamper-evident audit log** — the **Audit log** screen has an *Audit integrity* panel: "Valid — 1,240 entries checked", or
"Tampered — entry #57: hash mismatch". Each entry stores `prev_hash` and `entry_hash = SHA-256(canonical JSON of the entry + prev_hash)`,
so editing an entry breaks its hash and deleting one leaves a gap. Someone could still edit an entry and *recompute every later hash*;
that is caught by **anchors** — the head hash copied every 15 minutes outside the database (`var/anchors` locally, S3 with Object Lock in
AWS). Try it on a running stack:

```
python tasks.py tamper-demo            # edit one entry as a DB admin  -> TAMPERED at entry #N: hash_mismatch
python tasks.py tamper-demo --restore
python tasks.py anchor-audit           # anchor the head now
python tasks.py tamper-demo --rewrite  # edit AND re-hash the rest     -> chain alone: VALID, with anchors: anchor_mismatch
python tasks.py tamper-demo --restore
```

It detects tampering; it does not prevent it or restore data (see the limits in ADR 0009).

**Rule runbooks** — every rule carries guidance in its YAML: what it means, ordered triage steps, containment steps marked *in TrailOps*
(a proposed change with four-eyes approval) or *manual*, and common false positives. Generic guidance, written by us.

## Architecture

```
AWS (Phase 2):
CloudTrail → S3 → SQS (+DLQ) → Lambda detector ─┬→ DynamoDB (event dedupe, chain state)
                                                ├→ SNS email alert
                                                └→ SQS "incidents" queue
Local app (both phases):
incident consumer → PostgreSQL ← FastAPI ← React console
approved change → Remediator → (Phase 1: FakeRemediator) / (Phase 2: IAM deactivate access key)
```

Business logic never imports `boto3`: every external dependency is a small `Protocol` with a local implementation (Phase 1) and an AWS one
(moto-tested now, used in Phase 2); `TRAILOPS_MODE=local|aws` chooses. In Phase 1 `tasks.py replay <fixture>` feeds sample CloudTrail files
through the same detector and incidents go to a spool folder instead of SQS. More: [docs/architecture.md](docs/architecture.md),
decisions: [docs/adr/](docs/adr/README.md).

## Code tour (10 minutes)

| Look at | Why |
| --- | --- |
| [`detector/chains.py`](detector/chains.py) | event-time chain matching, out-of-order handling, arrival ranks |
| [`detector/rules/chains.yaml`](detector/rules/chains.yaml) | a rule as data: steps, window, ATT&CK mapping, runbook |
| [`app/db/audit.py`](app/db/audit.py) + [`app/migrations/001_init.sql`](app/migrations/001_init.sql) | gap-free audit in the caller's transaction, append-only trigger, least-privilege role |
| [`app/api/changes.py`](app/api/changes.py) | four-eyes approval, approve-then-execute, failures recorded |
| [`app/remediation.py`](app/remediation.py) | the IAM safety rules (allow-list, tag, never root, never delete) |
| [`app/sla.py`](app/sla.py) + [`app/migrations/004_incident_timings.sql`](app/migrations/004_incident_timings.sql) | ITIL SLA from the audit log |
| [`web/src/EventTimeline.tsx`](web/src/EventTimeline.tsx) | the out-of-order explanation in the UI |
| [`detector/backtest.py`](detector/backtest.py) + [`detector/rulesets.py`](detector/rulesets.py) | isolated, deterministic backtest; versioned rulesets, hashes, safe rule parsing, cached provider |
| [`app/rules_service.py`](app/rules_service.py) | draft → backtest → atomic activation, staleness checks, publish + sync status |
| [`tests/integration/test_database.py`](tests/integration/test_database.py) | 20 concurrent audit writers, rollback leaves no gap |
| [`app/audit_chain.py`](app/audit_chain.py) + [`app/db/audit.py`](app/db/audit.py) | canonical hashing, chain verification, hashing what the DB returns |

## Tests

| Layer | Where | Notes |
| --- | --- | --- |
| Unit (no Docker) | `tests/unit` | parser, dedupe, every rule, chains incl. out-of-order + expiry, message schema, state machines, four-eyes, log redaction, explain, coverage, SLA, runbooks |
| Integration (Postgres) | `tests/integration` | migrations, API with auth/roles, audit in the same transaction, gap-free `seq` under 20 concurrent writers, blocked UPDATE/DELETE, replay dedupe, SLA from audit, hash chain: edit / delete / rewrite / truncate detected, JSONB round trip, migration backfill |
| moto | `tests/aws_moto` | S3, DynamoDB (conditional put, chain store), SQS, SNS, IAM remediator (allowed and refused), Lambda handler, audit anchors (Object Lock, earliest version wins) |
| Web | `web/src/**/*.test.tsx` | Vitest + React Testing Library |
| E2E | `web/playwright` | the main incident → change journey and the rule-change journey (edit, backtest, approve, replay uses the new rule) |
| API | `postman/` | newman collection incl. forbidden self-approval |

Measured on 2026-11-30 (`python tasks.py test --all`): 480 passed, 92 % line coverage of `detector` + `app`. Web: 94 Vitest tests.
Postman: 36 requests, 73 assertions. Coverage is reported, not a target.

## Security

No secrets in git (`.env` is ignored, `.env.example` has placeholders). Parameterised SQL only; Pydantic validates every body and rejects unknown
fields. JWT (30 min), bcrypt, login rate limit, CORS limited to the web origin, security headers, OpenAPI docs only in local mode. Logs redact
passwords, JWTs and `Authorization` headers. CI runs ruff (incl. bandit rules), pytest (Postgres service), moto tests, ESLint/typecheck/Vitest/build,
Playwright + newman, `pip-audit`, `npm audit` and gitleaks. The STRIDE review — what is mitigated, where, and what risk remains — is in
[docs/threat-model.md](docs/threat-model.md); reporting: [SECURITY.md](SECURITY.md).

## Limitations

- Backtests run on a small local corpus (hand-written fixtures plus replayed files); they show the mechanism, not real-world alert volume.
  Approved rules are not retroactive, and the ruleset is published only after the approval commits (a failed publish is recorded and retryable).
- **Real AWS: one verified run, no measurements.** The live path worked once in a sandbox account and real records parsed cleanly, but only
  some rules were seen on real events (Phase 2 A3 is partial) and no detection rate or latency has been measured (A5 not done) — see
  [docs/results.md](docs/results.md).
- Detection covers 5 single-event rules and 3 chains; there is no baselining, multi-account support or ML.
- Dedupe claims an event id before incidents are published; a crash between those two steps could lose that incident on retry (acceptable for a lab, noted for Phase 2).
- The login rate limit is in-memory (per API process). Tokens are kept in `sessionStorage`.
- The Postman collection runs through newman's official Docker image (pinned), so Docker is needed for `python tasks.py postman`.
- The audit hash chain detects tampering but cannot prevent or undo it; entries newer than the last anchor are protected only by the chain, and
  the local anchor folder is not immutable (S3 Object Lock is the real control, built and moto-tested but not deployed).

## Operations

[docs/runbook.md](docs/runbook.md) ("DLQ alarm fired", "change execution failed"), [docs/postmortem-template.md](docs/postmortem-template.md),
[docs/aws-setup.md](docs/aws-setup.md) (Phase 2 checklist, not yet executed).

## Repository layout

```
detector/   parser, rules + chain engine, explain, coverage, suggestions, ports, local/AWS adapters, lambda_handler.py   rules/*.yaml
app/        FastAPI api, consumer, remediation, SLA, db (migrations, audit)
web/        React + Vite + TypeScript console, Vitest tests, Playwright journey, screenshot script
postman/    collection + environment      tests/  unit, integration, aws_moto, fixtures
docs/       architecture, adr/, threat model, detection coverage, runbook, postmortem template, aws-setup, results, progress, decisions, questions
```
