# ADR 0001: Ports and adapters for every AWS dependency

Status: accepted (2026-11)

## Context
Phase 1 must run with no AWS account and never call real AWS, but the same detector must later run as a Lambda against S3,
DynamoDB, SQS and SNS, and remediation must later call IAM.

## Decision
Business logic depends only on small `typing.Protocol` ports (`detector/ports.py`): `EventSource`, `DedupeStore`, `ChainStore`,
`IncidentSink`/`IncidentSource`, `Notifier`, `Remediator`. Each has a local implementation (files, memory, spool folder, log,
fake) and an AWS implementation (`detector/adapters/aws.py`, `app/remediation.py`). `TRAILOPS_MODE=local|aws` picks them.
Business logic never imports `boto3`.

## Consequences
- The whole pipeline is testable on a laptop; AWS adapters are tested with `moto` and dummy credentials only.
- Swapping SQS for another queue is one adapter. The cost is a little indirection and two implementations to keep in step.
- The moto tests caught a real bug that the local store hid (events round-tripped through DynamoDB lost a field the chain engine compared on).
