# TrailOps — CloudTrail Incident & Change Management

TrailOps detects risky AWS activity in CloudTrail logs, turns it into **incidents** that a support team investigates in a web
app, links repeat incidents to a root cause (**problem**), and fixes them through **changes** that a *second person* must approve.
Every action is written to an append-only **audit log**.

```
CloudTrail event → detector → incident → investigation → problem → change → approval → automated fix → audit
```

It is a portfolio project for an Associate IS Engineer role (enterprise application support + full-stack development). It shows:
cloud integration (behind ports/adapters), ITIL incident/problem/change, SQL, React + TypeScript, FastAPI, tests at every layer,
CI/CD and secure coding.

> **Status:** Phase 1 (everything local, tested with `moto`) is complete. **Phase 2 (real AWS) has not been started** — no real AWS
> account, credentials or network calls are used anywhere in this repository. See [Limitations](#limitations).

## Why it is built this way

- **Honest and tested over big.** Every rule, chain, workflow and safety check has a test; fixtures that have not been compared with real
  CloudTrail events are labelled as such.
- **Ports and adapters.** Business logic never imports `boto3`. Each external dependency (log source, dedupe, chain state, incident queue,
  notifier, remediator) is a small `Protocol` with a local implementation (Phase 1) and an AWS implementation (written and tested with moto now,
  used in Phase 2). `TRAILOPS_MODE=local|aws` chooses.
- **Safety first.** The remediator can only *deactivate* (never delete) an access key, only for allow-listed IAM users tagged
  `trailops-lab=true`, never root. Approval needs a second person (four-eyes). The audit entry is written in the same DB transaction as the change.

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

In Phase 1 the same detector core runs locally: `tasks.py replay <fixture>` feeds sample CloudTrail files through it and incidents go to a
spool folder (`var/spool`) instead of SQS. More detail: [docs/architecture.md](docs/architecture.md).

**Explainable detections** — `python tasks.py explain tests/fixtures/scenario_attack.json` walks through every event in the
order the detector *received* it: which rules matched, near misses with the failed condition, chain steps and progress, late arrivals,
and which event completed each chain. The incident screen shows the same story: timeline by event time or by arrival, with the late event
that completed the chain highlighted.

```
#5 2024-05-02T10:00:00Z  CreateUser  by compromised-admin  [LATE: happened before 4 already-received event(s)]
    [step]      C1 step 1/3 CreateUser
    [progress]  C1 3/3 steps seen
    [COMPLETED] C1 critical: Privilege escalation: new admin user with access key
                event-time order: CreateUser 10:00:00 (arrived 3) -> AttachUserPolicy 10:05:00 (arrived 1) -> CreateAccessKey 10:10:00 (arrived 2)
```

**MITRE ATT&CK coverage** — every rule and chain is mapped to ATT&CK techniques in its YAML (our judgement, labelled as such).
[docs/detection-coverage.md](docs/detection-coverage.md) is generated from the rules (`python tasks.py coverage`; a test fails if it drifts) and shows
coverage by tactic and technique, which fixture triggers each rule, and a **known gaps** list of cloud techniques TrailOps does *not* detect and why.
The incident screen links each incident's techniques to attack.mitre.org.

**Suggested changes** — when an incident contains a `CreateAccessKey`, the detector reads the new key id and user from the CloudTrail
`responseElements` and suggests "deactivate this key". On the incident screen *Use suggestion* fills the Propose-change form (user, key,
justification with the evidence); the analyst still reviews and submits, and a second person must approve. Keys that already have an open change are marked.

**ITIL SLA tracking** — per-severity targets for *time to acknowledge* and *time to resolve* (`trailops.yaml`, our own lab
targets). Timings are derived from the **audit log** (view `incident_timings`), so they cannot drift from what actually happened; a reopen
restarts the resolve clock. Each incident is `on track`, `at risk` (75 % of the target used), `met` or `breached`; the Incidents screen shows an
SLA column and a one-line summary (breaches, risks, median times), the detail screen shows due times. `GET /api/incidents/metrics` returns the numbers.

**Rule runbooks** — every rule and chain carries analyst guidance in its YAML: what it means, ordered triage steps, containment steps
marked *in TrailOps* (a proposed change with four-eyes approval) or *manual* (outside the tool), and common false positives. The incident
screen shows the runbook for that incident; [docs/detection-coverage.md](docs/detection-coverage.md) lists them all. Guidance is generic and ours.

**Detection** — single-event rules R1–R5 and attack chains C1–C3 are YAML (`detector/rules/`). Chains are evaluated by *event time* and
tolerate out-of-order delivery (a late event still completes a chain); a replay never creates duplicate incidents (event-id dedupe in the
detector, `ON CONFLICT (dedupe_key) DO NOTHING` in the database).

## Run it (Windows 11 + Docker Desktop, or Linux/macOS)

Prerequisites: Docker (with Compose), Python 3.11+ and Node (LTS) on the host. Everything goes through `tasks.py` (standard library only).

```powershell
python tasks.py setup        # venv, dependencies, .env with random secrets (git-ignored), npm ci
python tasks.py demo-local   # start the stack, replay the attack scenario twice, show incidents via the API
```

Then open <http://127.0.0.1:5173> and sign in as `analyst1` or `manager1` (passwords are in your local `.env`).
Postgres is published on host port **5433** (container 5432), all ports bind to `127.0.0.1` only.

The journey to try: open the **C1 – Privilege escalation** incident → *Propose change* (deactivate access key `AKIAIOSFODNN7EXAMPLE` of user
`backup-svc`) → log out → log in as `manager1` → **Changes** → Approve with a reason → status becomes `executed` (the FakeRemediator records the call)
→ **Audit log** shows every step. A manager cannot approve their own proposal.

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
| `python tasks.py lint` / `scan` | ruff + eslint + typecheck / dependency audits |
| `python tasks.py package-lambda` | build `var/dist/trailops-detector.zip` for Phase 2 |

## Tests

| Layer | Where | Notes |
| --- | --- | --- |
| Unit (no Docker) | `tests/unit` | parser, dedupe, every rule, chains incl. out-of-order + expiry, message schema, state machines, four-eyes, log redaction |
| Integration (Postgres) | `tests/integration` | migrations, API with auth/roles, audit in the same transaction, gap-free `seq` under 20 concurrent writers, blocked UPDATE/DELETE, replay dedupe |
| moto | `tests/aws_moto` | S3, DynamoDB (conditional put, chain store), SQS, SNS, IAM remediator (allowed and refused), Lambda handler |
| Web | `web/src/**/*.test.tsx` | Vitest + React Testing Library |
| E2E | `web/playwright` | one main journey |
| API | `postman/` | newman collection incl. forbidden self-approval |

Measured on 2026-11-30 (`pytest tests`): 289 passed. Web: 56 Vitest tests.
Coverage numbers are reported by CI; they are not targets.

## Repository layout

```
detector/   parser, rules + chain engine, ports, local/AWS adapters, lambda_handler.py   rules/*.yaml
app/        FastAPI api, consumer, remediation, db (migrations, audit)
web/        React + Vite + TypeScript console, Vitest tests, Playwright journey
postman/    collection + environment      tests/  unit, integration, aws_moto, fixtures
docs/       architecture, runbook, postmortem template, aws-setup, progress, decisions, questions
```

## Security notes

No secrets in git (`.env` is ignored, `.env.example` has placeholders). Parameterised SQL only; Pydantic validates every body and rejects unknown
fields. JWT (30 min), bcrypt, login rate limit, CORS limited to the web origin, security headers, OpenAPI docs only in local mode. Logs redact
passwords, JWTs and Authorization headers. The app's DB role has only `INSERT`/`SELECT` on `audit_log` and a trigger blocks `UPDATE`/`DELETE`/`TRUNCATE`.
CI runs ruff, pytest (Postgres service), moto tests, ESLint/typecheck/Vitest/build, Playwright + newman, `pip-audit`, `npm audit` and gitleaks.

## Limitations

- **No real AWS yet.** Event names and parameter paths in the YAML rules, and all fixtures, are written from knowledge of the CloudTrail format and
  have **not** been compared with real events (Phase 2, step A3). No detection rate, latency or accuracy has been measured — see [docs/results.md](docs/results.md).
- Detection covers 5 single-event rules and 3 chains; there is no baselining, multi-account support or ML.
- Dedupe claims an event id before incidents are published; a crash between those two steps could lose that incident on retry (acceptable for a lab, noted for Phase 2).
- The login rate limit is in-memory (per API process). Tokens are kept in `sessionStorage`.
- Open dependency-audit item: a dev-only advisory in `newman`'s dependency tree — see [docs/questions.md](docs/questions.md).
- The audit log is append-only but not yet tamper-evident; a hash-chain add-on is planned as a separate spec.

## Screenshots

_Placeholder — add screenshots of the Incidents list, Incident detail (timeline) and Changes (approval) screens here._

## Operations

[docs/runbook.md](docs/runbook.md) ("DLQ alarm fired", "change execution failed"), [docs/postmortem-template.md](docs/postmortem-template.md),
[docs/aws-setup.md](docs/aws-setup.md) (Phase 2 checklist, not yet executed).
