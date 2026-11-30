# Runbook

Scenarios for the on-call support engineer. Phase 1 runs locally; the AWS wording applies once Phase 2 is deployed.
Never log or paste passwords, JWTs or access keys into tickets.

## "DLQ alarm fired"

**Meaning:** one or more messages could not be processed and landed in a dead-letter queue (AWS), or in `var/spool/rejected/` (local).
There are two DLQ sources:
- *Detector DLQ* — the S3-notification queue → Lambda failed repeatedly (bad file, permissions, DynamoDB/SQS error).
- *Incident DLQ* — the consumer rejected an incident message (undecodable, wrong `schema_version`, missing fields).

**Triage**
1. Check the alarm's queue name to know which DLQ it is. Note the message count and the time of the first message.
2. Look at one message without deleting it (AWS: SQS console "Poll for messages"; local: open the file in `var/spool/rejected/`).
   Rejected incident messages carry a reason (`reject_reason` message attribute / `<file>.reason.txt`).
3. Classify the cause:
   - **Undecodable / invalid message** → a producer bug. Compare with the schema in `CLAUDE.md` §3.4 and `detector/models.py::validate_message`.
     Fix the producer; the bad message cannot be repaired in place.
   - **Lambda error** → read the Lambda logs (CloudWatch) for the `failed to process message` entry and stack trace. Common causes: object missing/unreadable
     (S3 permissions), DynamoDB throttling, malformed log file (the parser skips bad records, so a whole-file failure points at infrastructure).
   - **Database outage** → consumer logs `database error ... will retry`; messages are *not* rejected for this. Restore Postgres; they are processed on the next poll.
4. Fix the root cause first, then **redrive**: move messages from the DLQ back to the source queue (SQS "Start DLQ redrive"; local: move the file back to `var/spool/`).
   Redrive is safe: events are deduped (`event_id`) and incidents use `ON CONFLICT (dedupe_key) DO NOTHING`, so re-processing creates no duplicates.
5. If messages are genuinely garbage, record why in the ticket, then purge them. Keep one example for the postmortem.
6. Confirm the alarm returns to OK and incidents appear in the console. Open a problem record if the same cause repeats; use `docs/postmortem-template.md` for a significant miss.

**Known limitation:** the detector claims an event id before publishing incidents; if the Lambda crashed in between, a redrive will skip that event.
If an expected incident is missing after a crash, re-deliver the S3 file only after deleting that event id from the dedupe table.

## "Change execution failed"

**Meaning:** a manager approved a change, but the Remediator could not complete it. The change shows status `failed` with the error in **Result**; the
approval itself is recorded (audit `change.approved`, then `change.failed`). Nothing was deleted: remediation only ever *deactivates* an access key.

**Triage**
1. Open **Changes**, find the change, and read **Result** (also the audit log: filter entity `change:<id>`).
2. Match the message:
   - `RemediationNotAllowedError: user '<x>' is not in remediation.allowed_users` → the target is outside the safety allow-list. This is working as designed.
     Do not widen the list casually: confirm the user is a lab user, then add it to `trailops.yaml` (`remediation.allowed_users`) via a reviewed change.
   - `... is not tagged trailops-lab=true` → the IAM user lacks the lab tag. Tag it only if it really is a lab identity.
   - `... refusing to act on the root account` → never remediate root through TrailOps. Handle it manually in AWS with the account owner.
   - `... does not belong to user` → the access key id in the change does not match the user. Propose a corrected change.
   - `AccessDenied` / throttling from IAM → the app role lacks `iam:UpdateAccessKey`/`iam:ListUserTags`/`iam:ListAccessKeys` for that user (see `docs/aws-setup.md`) or AWS is throttling; retry later.
3. A `failed` change is final (workflow: `approved → executed|failed`). Fix the cause, then **propose a new change** (a second person must approve it again).
4. If the key must be disabled *now* (active compromise) and the tool cannot do it, deactivate it manually in IAM under the incident's authority, add a note to the incident,
   and record what you did in the new change's justification so the audit trail is complete.
5. If a change is stuck in `approved` (no `executed`/`failed`), the API crashed between approval and execution. Check the API logs, confirm in IAM whether the key is Inactive,
   and propose a new change if it is not.

## "Rules sync: publish failed / mismatch" (Rules screen)

**Meaning:** an approved rule change is active in the database, but the detector may not be running it. Approval is never lost when publishing
fails; the outcome is recorded (`rule_publications`, audit `rules.publish_failed`).

1. Read the banner on **Rules**: *publish failed* (the store write failed; the error is shown), *not published*, or *mismatch* (the detector's last
   incident carried a different ruleset hash than the approved one).
2. **Publish failed:** fix the cause (store unreachable, missing permission on the rules object, bucket versioning), then a manager uses **Retry publish**
   with a reason, or run `python tasks.py publish-rules`. Retrying is safe: it re-publishes the same approved ruleset.
3. **Mismatch right after a publish** is normal for up to the cache delay (30–60 s) and is shown as "awaiting report" for two minutes; after that it is a warning.
   Check that the detector reads the same store (`var/rules/active.json` locally; `TRAILOPS_RULES_BUCKET`/`KEY` on the Lambda), that no old process keeps running,
   and that the document hash in the store equals the approved hash shown on the banner.
4. If the store holds a ruleset nobody approved (hash not in `rule_publications`), treat it as a security incident: restore the approved object
   version (S3 versioning), then investigate who had write access.
5. Until it is fixed, remember the detector may be running older rules: compare against the *Detector last reported* column per rule.

## "Rule change approval refused: backtest stale / missing"

The corpus or the active rules changed after the backtest ran (for example another rule change was activated first). Open **Changes**, use
**Re-run backtest** on the proposed change, review the new diff, and approve again. A change without any backtest cannot be approved.

## "Audit integrity check failed" (Audit log screen / `tasks.py verify-audit`)

**Meaning:** the audit log's hash chain no longer matches: an entry was edited, deleted or rewritten outside the application.
The app role cannot do that, so it was someone with database owner/superuser access (or a restore from an old backup).
Treat it as a **security incident**: the evidence trail itself is in question.

1. Do not "fix" the chain. Note the result exactly: `first_bad_seq`, `problem`, `checked_at`. Entries before `first_bad_seq` are intact.
2. `hash_mismatch` → that entry's content was changed. `missing_entry` → it was deleted (or the newest entries were cut, if an anchor
   is beyond the end). `broken_link` → an entry before it was changed and re-hashed. `anchor_mismatch` → the chain was rewritten
   after that anchor was taken.
3. Find out who had owner access at that time (database logs, `pg_stat_activity` history, cloud audit logs); preserve them.
4. Compare with the anchors (`var/anchors` locally; the anchor bucket in AWS, earliest object versions) and with backups to
   reconstruct the original entries. Record everything in a problem record and a postmortem.
5. If it was the local `tamper-demo`, run `python tasks.py tamper-demo --restore`.

## Quick checks

| Symptom | Check |
| --- | --- |
| Console shows no incidents | Consumer running? (`docker compose logs consumer`), spool/queue non-empty? rejected folder? |
| Everyone gets 401 | Token expired (30 min) → sign in again; `JWT_SECRET` changed → all tokens invalid |
| 429 on login | Login rate limit (5 failures/min per client+username); wait a minute |
| API 500 | `docker compose logs api` (secrets are redacted) |
