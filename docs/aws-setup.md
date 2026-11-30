# AWS setup (Phase 2) — checklist, NOT yet executed

> **Status: not started.** Phase 1 never calls AWS. Do this section only with a human present, in a **dedicated lab/sandbox AWS account**,
> never in an account that holds real workloads. Every step below must be completed and checked off by that human (plan steps A1–A5 in `CLAUDE.md`).
> Nothing here creates admin credentials: TrailOps uses the least-privilege roles below. Replace `<ACCOUNT_ID>`, `<REGION>` and names with your own.
> Never commit keys, ARNs of real accounts, or the generated `.env`.

## A1 — Setup checklist

- [ ] **Budget alert first.** AWS Budgets → monthly cost budget (e.g. a few USD) with email alerts at 50 % / 80 % / 100 %. Turn on free-tier usage alerts.
- [ ] **Multi-region trail** (`trailops-trail`) writing management events to the S3 bucket below, log file validation on, a tag `project=trailops`.
- [ ] **S3 bucket** for CloudTrail logs (block all public access, default encryption, bucket policy allowing only `cloudtrail.amazonaws.com`; optional lifecycle expiry after 30 days).
- [ ] **SQS notification queue** (`trailops-s3-events`) + **DLQ** (`trailops-s3-events-dlq`, redrive after 3 receives) and a **CloudWatch alarm** on DLQ `ApproximateNumberOfMessagesVisible > 0` → SNS email. Allow S3 → SQS via the queue policy (source = the bucket ARN) and configure the bucket's *ObjectCreated* notification for prefix `AWSLogs/`.
- [ ] **DynamoDB tables** (on-demand billing, TTL enabled on `expires_at`):
  - `trailops-dedupe` — partition key `event_id` (S)
  - `trailops-chains` — partition key `principal_arn` (S), sort key `sort_key` (S)
- [ ] **SNS topic** `trailops-alerts` with an email subscription (confirm it).
- [ ] **Incidents queue** `trailops-incidents` + DLQ `trailops-incidents-dlq` (redrive after 3 receives) + DLQ alarm.
- [ ] **IAM roles/policies** (below).
- [ ] **Rules bucket** `trailops-rules` with **versioning enabled** and block public access, holding the single object `rules/active.json`
  (the published ruleset). The TrailOps app writes it; the detector Lambda reads it. Set `RULES_BUCKET` / `CORPUS_BUCKET` for the app and
  `TRAILOPS_RULES_BUCKET` for the Lambda. The backtest corpus is the CloudTrail bucket (`CORPUS_BUCKET`, prefix `AWSLogs/`).
- [ ] *(Optional, Part 16)* **Audit anchor bucket** `trailops-audit-anchors-<ACCOUNT_ID>` created **with Object Lock enabled** (only
  possible at creation; this also turns on versioning). Set `ANCHOR_BUCKET` (and `ANCHOR_RETAIN_DAYS`, default 1) for the app. Anchors
  use GOVERNANCE retention so the lab can still be torn down; use COMPLIANCE mode only in a real deployment (nobody can delete those
  objects before the date, not even root). App permissions: `s3:PutObject`, `s3:GetObject`, `s3:GetObjectVersion`,
  `s3:ListBucketVersions` and `s3:PutObjectRetention` on that bucket. Not done in the lab run of 2026-11-30.
- [ ] **Lab IAM user** `trailops-lab-user` with tag `trailops-lab=true`, one access key for testing, **no permissions** (so a leaked key is harmless). Add the user name to `remediation.allowed_users` in `trailops.yaml`.

## Least-privilege policies (templates)

**Detector Lambda execution role** (`trailops-detector-role`) — trust `lambda.amazonaws.com`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
     "Resource": "arn:aws:logs:<REGION>:<ACCOUNT_ID>:log-group:/aws/lambda/trailops-detector:*"},
    {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::<TRAIL_BUCKET>/AWSLogs/*"},
    {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
     "Resource": "arn:aws:sqs:<REGION>:<ACCOUNT_ID>:trailops-s3-events"},
    {"Effect": "Allow", "Action": ["sqs:SendMessage"], "Resource": "arn:aws:sqs:<REGION>:<ACCOUNT_ID>:trailops-incidents"},
    {"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:Query"],
     "Resource": ["arn:aws:dynamodb:<REGION>:<ACCOUNT_ID>:table/trailops-dedupe",
                  "arn:aws:dynamodb:<REGION>:<ACCOUNT_ID>:table/trailops-chains"]},
    {"Effect": "Allow", "Action": ["sns:Publish"], "Resource": "arn:aws:sns:<REGION>:<ACCOUNT_ID>:trailops-alerts"},
    {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::trailops-rules/rules/active.json"}
  ]
}
```

**TrailOps app identity** (the local consumer + remediator; use a dedicated IAM user or role with short-lived credentials, never admin):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
     "Resource": "arn:aws:sqs:<REGION>:<ACCOUNT_ID>:trailops-incidents"},
    {"Effect": "Allow", "Action": ["sqs:SendMessage"], "Resource": "arn:aws:sqs:<REGION>:<ACCOUNT_ID>:trailops-incidents-dlq"},
    {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": "arn:aws:s3:::trailops-rules/rules/active.json"},
    {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::trailops-rules/rules/active.json"},
    {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": "arn:aws:s3:::<TRAIL_BUCKET>", "Condition": {"StringLike": {"s3:prefix": ["AWSLogs/*"]}}},
    {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::<TRAIL_BUCKET>/AWSLogs/*"},
    {"Effect": "Allow", "Action": ["iam:ListUserTags", "iam:ListAccessKeys"],
     "Resource": "arn:aws:iam::<ACCOUNT_ID>:user/trailops-lab-user"},
    {"Effect": "Allow", "Action": ["iam:UpdateAccessKey"],
     "Resource": "arn:aws:iam::<ACCOUNT_ID>:user/trailops-lab-user",
     "Condition": {"StringEquals": {"aws:ResourceTag/trailops-lab": "true"}}}
  ]
}
```

The two `trailops-rules` statements are the only write path for detection rules (see the threat model): keep them to that one object.
It deliberately has **no** `iam:DeleteAccessKey`, no `iam:*` wildcard and no resource other than the lab user. (The application also enforces the allow-list, the tag and "never root" itself.)

## A2–A5 (after A1 is complete)

- [ ] **A2 Deploy:** `python tasks.py package-lambda` → create Lambda `trailops-detector` (python3.12, handler `detector.lambda_handler.handler`) with the role above and env vars
  `TRAILOPS_DEDUPE_TABLE`, `TRAILOPS_CHAIN_TABLE`, `TRAILOPS_INCIDENT_QUEUE_URL`, `TRAILOPS_SNS_TOPIC_ARN`; SQS trigger on `trailops-s3-events` with *partial batch response* enabled.
  Set the app to `TRAILOPS_MODE=aws` with `INCIDENT_QUEUE_URL` / `INCIDENT_DLQ_URL` in `.env`.
- [ ] **A3 Verify** event names and parameter paths in `detector/rules/*.yaml` and the fixtures against **real** CloudTrail events; fix the YAML and `tests/fixtures`.
- [ ] **A4 Live journey:** risky action → email → incident → approve → key `Inactive` in AWS.
- [ ] **A5 Validate and measure** with Stratus Red Team (3–4 cheap techniques; always run `stratus cleanup`): techniques detected / run, event-to-alert latency, duplicates after reprocessing.
  Write **only measured** numbers to `docs/results.md`.

## Teardown
Delete the Lambda, queues, tables, topic, trail, bucket contents + bucket, lab user + keys, and the budget when finished; confirm in Cost Explorer that spend is zero.
