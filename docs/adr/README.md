# Architecture decision records

Short records of the decisions that shape TrailOps (context, decision, consequences).

| # | Decision |
| --- | --- |
| [0001](0001-ports-and-adapters-for-aws.md) | Ports and adapters for every AWS dependency |
| [0002](0002-chains-evaluated-by-event-time.md) | Attack chains evaluated by event time, re-evaluated on every arrival |
| [0003](0003-audit-seq-with-advisory-lock.md) | Gap-free audit sequence with a transaction advisory lock |
| [0004](0004-approval-commits-before-remediation.md) | Approval is committed before the remediation runs |
| [0005](0005-additive-optional-message-fields.md) | New detector output as optional fields, keeping schema_version 1 |
| [0006](0006-sla-timings-from-the-audit-log.md) | SLA timings derived from the audit log |
| [0007](0007-detection-content-as-validated-yaml.md) | Detection content as validated YAML with generated documentation |
| [0008](0008-rules-as-change-managed-artifacts.md) | Detection rules as change-managed artifacts, with backtest |
| [0009](0009-tamper-evident-audit-log.md) | Tamper-evident audit log: hash chain plus anchors outside the database |

Smaller decisions and the dependency log are in [../decisions.md](../decisions.md).
