# Threat model (TrailOps itself)

How TrailOps could be attacked or misused, what stops it today, and what is left. Written for Phase 1 (local) with
notes for Phase 2 (AWS). STRIDE is used as a checklist. "Residual" is the honest remainder, not a to-do list we pretend is done.

## What we protect

| Asset | Why it matters |
| --- | --- |
| The **remediation capability** (deactivate IAM access keys) | Misused, it could lock out legitimate users or services. |
| The **audit log** | It is the evidence of who did what and the source of the SLA numbers. |
| **Incident data** (principal ARNs, IPs, user agents, request parameters) | Sensitive security telemetry about the AWS account. |
| **User credentials, JWT secret, DB passwords** | Give access to everything above. |

## Trust boundaries

```
 CloudTrail logs (attacker-influenced fields) ──► detector ──► spool / SQS ──► consumer ──► PostgreSQL
                                                                                              ▲
 browser (analyst / manager) ──HTTPS in prod, JWT──► FastAPI (app DB role) ────────────────────┘
                                                        │
                                                        └──► Remediator ──► AWS IAM (Phase 2, least privilege)
```

Untrusted input enters in two places: **CloudTrail records** (an attacker controls fields such as `userAgent`,
`requestParameters`, user names) and **HTTP requests** to the API.

## STRIDE

| | Threat | Mitigation in TrailOps (where) | Residual risk |
| --- | --- | --- | --- |
| **S**poofing | Forged or stolen JWT | HS256 with a random ≥ 32-char secret (`app/main.py` refuses shorter), algorithm pinned so `alg=none` fails (`tests/unit/test_app_logic.py`), 30-min expiry, user re-checked in the DB on every request (`app/api/deps.py`) | No token revocation list; token lives in `sessionStorage`, so an XSS bug could steal it until it expires |
| Spoofing | Password guessing | bcrypt hashes, constant-cost check for unknown users, login rate limit per client + username, every failure audited (`app/api/auth.py`, `app/api/security.py`) | Rate limit is in memory: per process and reset on restart |
| **T**ampering | Editing or deleting audit entries | Trigger blocks `UPDATE`/`DELETE`/`TRUNCATE`; the app role has only `INSERT`/`SELECT` on `audit_log`; entries are written in the same transaction as the change (`app/migrations/001_init.sql`, `tests/integration/test_database.py`) | The database owner / a superuser can still disable the trigger and edit rows, but the hash chain makes that **detectable** (Part 16, below); it does not prevent it |
| Tampering | Injecting fake incidents into the spool / queue | Every message is schema-validated, including optional fields and suggestion patterns; bad ones go to `rejected/` / DLQ (`detector/models.py::validate_message`, `app/consumer.py`) | Anyone who can write to the local spool folder (or, in AWS, send to the queue) can create plausible incidents; queue access must be IAM-restricted in Phase 2 |
| Tampering | SQL injection | Parameterised SQL only; dynamic SQL is limited to fixed fragments (reviewed `noqa: S608` lines); injection attempts tested (`tests/integration/test_api.py`) | - |
| **R**epudiation | "I didn't approve that" | Every status change, approval, execution and login (success and failure) is audited with actor and reason, gap-free sequence (`app/db/audit.py`) | Shared accounts would defeat this; seed users are for the lab only |
| **I**nformation disclosure | Secrets in logs or git | Log redaction of passwords, JWTs and `Authorization` headers (`app/logging_utils.py`, tested); `.env` git-ignored; gitleaks in CI | gitleaks has not run on GitHub yet (no remote) |
| Information disclosure | Data exposed on the network | Ports bound to `127.0.0.1`; CORS limited to the web origin; OpenAPI docs only in local mode; generic 500 errors | Local HTTP only; TLS is needed before any non-local deployment |
| Information disclosure | Stored XSS via attacker-controlled log fields shown in the console | React escapes all text; no `dangerouslySetInnerHTML`; API responses carry `Content-Security-Policy: default-src 'none'` | The Vite dev server that serves the console sets no CSP (a production build behind a hardened server would) |
| **D**enial of service | Huge or malformed log files | Parser skips bad records with counters; the Lambda reports per-message failures so one bad file does not block a batch | No file-size limit; in-memory rate-limiter state grows with distinct usernames |
| **E**levation of privilege | An analyst approving changes / a manager approving their own | Role and four-eyes checks on the server, not just hidden buttons (`app/workflows.py`, `app/api/changes.py`, tests for 403 cases) | Two colluding managers can approve each other's changes |
| Elevation of privilege | Abusing remediation to act on arbitrary IAM users or root | `IamRemediator` only deactivates (never deletes), only for users in `remediation.allowed_users` **and** tagged `trailops-lab=true`, never root, and only keys that belong to that user (`app/remediation.py`, moto tests); Phase 2 IAM policy allows `UpdateAccessKey` only on the lab user with the tag condition (`docs/aws-setup.md`) | Anyone who can edit `trailops.yaml` and tag users can widen the allow-list: treat both as change-controlled |
| Elevation of privilege | Suggested changes as an injection path | Suggestions are validated (IAM user / key id patterns, must reference the incident's own event) and are only a form prefill; the normal propose → four-eyes flow still applies (`detector/suggestions.py`) | An analyst could still accept a misleading suggestion; the approver is the control |

## Rule management (Part 15)

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| A rule edit weakens detection (disable or loosen) | A rule edit is a change: backtest shows what disappears, a *different* manager must approve, everything is audited; disabled rules are flagged "coverage gap" on the Rules screen | Two colluding managers; the backtest corpus is small, so "no difference" proves little |
| Approving a change that was reviewed against different data | Approval is refused (409) if the corpus hash or the active ruleset hash changed since the backtest | None known; the check runs inside the approval transaction under an advisory lock |
| Malicious YAML (YAML bomb, code execution tags, huge input) | `yaml.safe_load`, 16 KB cap, anchors/aliases rejected before parsing, bounded lists/lengths, unknown keys rejected; no regex matcher exists, so no ReDoS | A new matcher type would need the same review |
| Slow or huge backtest used for denial of service | Deadline per run, corpus limits (500 files / 50 MB / 100k events), only authenticated users | A user can still trigger many backtests (no per-user rate limit) |
| Stored rule versions edited afterwards | DB trigger: version content immutable, DELETE blocked; app role cannot delete history | A database owner can disable triggers (same as the audit log) |
| Published ruleset replaced in the store (S3 object overwritten) | The document carries a sha256 of its contents and is verified on load; invalid documents are ignored (last good / bundled rules kept); bucket versioning keeps history; only the app identity may write it (Phase 2 IAM) | The hash detects corruption, not a forger who writes a *valid* document: write access to the object is equivalent to editing rules; treat it as change-controlled |
| Approved rules silently not reaching the detector | Publish outcome is recorded and retryable; the Rules screen compares approved vs published vs the ruleset hash in the detector's last incident and warns | Only detectable after the detector reports an incident |

## Tamper-evident audit log (Part 16)

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| An admin edits or deletes an audit entry directly in the database | Hash chain: verify reports the exact entry (`hash_mismatch`, `missing_entry`, `broken_link`) — `app/audit_chain.py`, ADR 0009 | Detection only: the original data is not restored |
| An admin edits an entry and recomputes every later hash (a valid-looking new chain) | The head hash is anchored outside the database every 15 min; a rewrite no longer matches (`anchor_mismatch`) | Entries newer than the last anchor are protected only by the chain; the local anchor folder is not immutable (S3 Object Lock is the real control) |
| Removing the newest entries (cutting the tail) | An anchor beyond the last remaining entry reports `missing_entry` | Not visible between anchors |
| Two writers linking to the same parent (a fork) | Advisory lock serialises writers; `UNIQUE (prev_hash)` makes the database refuse a fork | - |
| Anchoring a chain that was already tampered with | The anchor job verifies first and refuses | - |
| Overwriting an S3 anchor | Object Lock retention + verification reads the earliest object version | GOVERNANCE mode can be bypassed with `s3:BypassGovernanceRetention`; COMPLIANCE mode for real deployments |

## Out of scope for Phase 1
Multi-tenant isolation, SSO, TLS termination, secrets management beyond `.env`, backups, and hardening the host or Docker.

## Review triggers
Revisit this document when: TrailOps runs anywhere other than `127.0.0.1`, a new remediation action is added, the audit hash chain is
built, or Phase 2 connects to a real AWS account.
