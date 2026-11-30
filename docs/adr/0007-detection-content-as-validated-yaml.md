# ADR 0007: Detection content as validated YAML with generated documentation

Status: accepted (2026-11)

## Context
Rules, chains, ATT&CK mappings, runbooks and known gaps change more often than code and should be reviewable by non-developers.

## Decision
All of it lives in `detector/rules/*.yaml`. Loading validates it strictly (severities, technique ids and tactics, runbook
structure). `docs/detection-coverage.md` is **generated** from it, including which fixture triggers each rule, and a test fails
if the committed document is out of date.

## Consequences
- A rule cannot ship without an ATT&CK mapping and a runbook, and the documentation cannot silently drift.
- Mappings and runbooks are our judgement and are labelled as such; they still need review against real events in Phase 2.
