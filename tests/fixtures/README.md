# Test fixtures

Hand-designed CloudTrail log files (`{"Records": [...]}`) used by unit, integration and E2E tests.

| File | Purpose |
| --- | --- |
| `single_r1_root_login.json` … `single_r5_open_security_group.json` | one file per single-event rule (R1–R5) |
| `scenario_attack.json` | triggers chains C1 and C2; records are deliberately **out of event-time order** |
| `scenario_c3_open_sg_then_instance.json` | triggers chain C3 (also out of order) |
| `scenario_benign.json` | normal activity; must produce **zero** incidents |
| `malformed.json` | valid record mixed with unusable ones (missing id/name, bad time, non-objects) |

> **Warning:** these shapes are written from knowledge of the CloudTrail record format and have **not** been
> compared with real events yet. In Phase 2 (step A3) compare event names and request-parameter paths with
> real CloudTrail events and fix the YAML rules and these fixtures accordingly.

All account IDs, ARNs and IPs are fictional (`123456789012`, documentation IP ranges).
