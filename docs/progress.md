# Progress

## Summary (updated at end of run)
_Build in progress â€” Phase 1 only. See checklist below._

## Checklist
- [ ] Part 0 â€” Skeleton
- [ ] Part 1 â€” Detection core
- [ ] Part 2 â€” Chain engine
- [ ] Part 3 â€” Database
- [ ] Part 4 â€” API
- [ ] Part 5 â€” Local pipeline
- [ ] Part 6 â€” Web console
- [ ] Part 7 â€” Web tests + E2E + Postman
- [ ] Part 8 â€” AWS adapters (code only)
- [ ] Part 9 â€” CI and docs

## Log

### Part 0 — done
`tasks.py up` starts postgres/api/consumer/web; `/api/health` ok. Host Postgres port is 5433 (5432 was taken).

### Part 1 — done
Parser, ports, YAML single rules R1–R5, local adapters, replay, fixtures. 38 unit tests pass; benign = 0 incidents.
Next: Part 2 (chain engine C1–C3). Open: fixtures not yet compared with real CloudTrail (Phase 2).

### Part 2 — done
Chain engine C1–C3 (YAML), event-time windows, out-of-order handling, TTL purge by event-time watermark.
61 unit tests pass, including 25 random shuffles + reversed order of `scenario_attack.json` (C1 and C2 every time).
Decision: events with an `errorCode` still count (a denied attempt is still suspicious). Next: Part 3 (database).

### Part 3 — done
Migration `001_init.sql` (all tables, indexes, CHECKs, audit trigger incl. TRUNCATE, app role `trailops_app` with INSERT/SELECT only on audit_log),
migration runner, `append_audit`, seed. 12 integration tests pass (audit in same txn / rollback, 20 concurrent writers gap-free, UPDATE/DELETE blocked, ON CONFLICT dedupe).
Deviation: advisory lock instead of `FOR UPDATE` on the latest audit row (see `docs/decisions.md`). Next: Part 4 (API).

### Part 4 — done
FastAPI app: JWT auth (30 min), incidents/problems/changes/audit endpoints, server-side state machines (409), four-eyes
(403 `four_eyes_violation`), single error shape, CORS to web origin, security headers, in-memory login rate limit, docs only in local mode,
log redaction. Approval commits first, then the Remediator runs; result stored and audited (`executed`/`failed`).
135 tests pass (94 unit + 41 integration incl. 29 API tests). Live check: login against the container works.
Note: Starlette TestClient prints a deprecation warning about `httpx2` (not an allowed dependency) - ignored.
Next: Part 5 (consumer + local pipeline).

### Part 5 — done
Consumer (`app/consumer.py`): validates, inserts incident + events + audit (actor `system`) in one transaction, acks; bad messages -> `var/spool/rejected/` with a reason file;
DB outages leave the message for retry. `tasks.py demo-local` replays the attack scenario twice: C1, C2, R2, R4 appear once each via the API; second replay adds nothing.
148 tests pass. Postgres connections now have a 5 s connect timeout. Next: Part 6 (web console).

### Part 6 — done
React + Vite + TS console with the six screens (Login, Incidents, Incident detail, Problems list+detail, Changes, Audit log), typed client `web/src/api.ts`,
401 -> back to login, API errors shown in banners, logged-in user + role in the header. `tsc`, `eslint`, `vite build` clean.
Verified by hand in the browser pane: login as analyst1, incident list, incident detail (timeline in event-time order). The propose -> approve -> audit part of the journey is
covered by the Playwright E2E in Part 7 (not clicked through by hand). Token is kept in sessionStorage (cleared when the tab closes). Next: Part 7.

### Part 7 — done
- Vitest + React Testing Library: 26 tests (login form + errors, incidents filters/paging/errors, approval buttons only for managers and disabled on own proposals, API client error handling/401).
- Playwright: one main journey passes (`python tasks.py e2e`): replay -> analyst1 opens C1 -> proposes -> manager1 approves -> `executed` (FakeRemediator) -> audit log entries. This also covers the journey clicked through in a real browser.
- Postman/newman (`python tasks.py postman`, added as an extra command): 18 requests, 36 assertions, all pass (login, list, detail, propose, approve, forbidden self-approval/rejection, 401/403/409/422 error shapes, audit).
Note: E2E/Postman re-use the running local DB and are safe to repeat (each run creates a new change); they need the replayed attack fixture. Next: Part 8 (AWS adapters, moto).

### Part 8 — done
S3Source, DynamoDedupeStore (conditional put + TTL), DynamoChainStore (sorted by event time + TTL), SqsSink/SqsSource (reject -> DLQ with reason), SnsNotifier,
IamRemediator (allow-list + `trailops-lab=true` tag + never root + key must belong to user; only `update_access_key(Inactive)`, never delete), `detector/lambda_handler.py`
(S3 notification via SQS, partial-batch failures), `tasks.py package-lambda` (zip with Linux PyYAML wheel). `TRAILOPS_MODE=aws` wiring for the API remediator and the consumer source.
moto tests cover every adapter incl. allowed + refused remediation cases; no test touches real AWS (dummy credentials are forced in `tests/conftest.py`).
190 tests pass in total. The moto tests caught a real bug: the chain engine compared events by full equality, which breaks when a store round-trips events (DynamoDB drops `raw`); it now compares by `event_id` (regression unit test added).
Known limitation (documented for Phase 2): dedupe claims an event id before incidents are published, so a crash between the claim and the publish can lose that incident on retry.
Next: Part 9 (CI and docs).
