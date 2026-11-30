# ADR 0008: Detection rules as change-managed artifacts, with backtest

Status: accepted (2026-11)

## Context
Detection rules decide what the SOC sees. Editing them by changing files and redeploying skips review, has no record of
what changed or why, and gives no idea what the edit does to alert volume. ITIL change management should apply to the
rules themselves, and the detector (a Lambda in AWS) must pick up approved rules without a redeploy.

## Decision
- **Versions as data.** `rule_versions` stores every version of every rule (YAML text, author, status
  draft/active/superseded). A unique partial index allows exactly one active version per rule and a trigger makes the
  content immutable (only `status` moves forward). The bundled YAML files are seeded as version 1 and stay the fallback.
- **Edits are changes.** A new `update_rule` action reuses the change workflow and four-eyes: the proposer cannot
  approve, only a manager can. It never calls the Remediator.
- **Backtest before approval.** The same pure detector runs twice over a corpus (the current vs the proposed ruleset,
  in-memory stores, no sink, a deadline) and the incidents are diffed by `(rule_id, dedupe_key)` into added / removed /
  changed / unchanged. The result is stored with the corpus hash and both ruleset hashes.
- **Staleness is a 409.** Approval re-computes the corpus hash and the active ruleset hash; if either differs from the
  backtest it is refused (`backtest_stale`) and the backtest can be re-run. No backtest at all is `backtest_missing`.
- **Atomic activation.** Approval, activation (supersede old, activate new), the change result and all audit entries
  commit in one transaction, serialised by an advisory lock so two activations cannot interleave.
- **Delivery through a port.** The detector reads the active ruleset from a `RuleStore` (file locally, versioned S3
  object in AWS) via a cached provider that keeps the last good ruleset on failure. Publishing happens *after* the
  commit and is recorded as published/failed, with a retry endpoint and `tasks.py publish-rules`; a failed publish never
  undoes an approval (same reasoning as ADR 0004).
- **Visibility.** Incident messages carry the optional `ruleset_hash` / `rule_version` (not part of the dedupe key), so
  the Rules screen can compare approved vs published vs last reported and warn on a mismatch.
- **Scope kept small.** Only existing rules can be edited; id, title, ATT&CK mapping and runbook are frozen so the generated
  coverage document and runbooks stay valid. There is deliberately no regex matcher (no ReDoS surface); YAML is parsed with
  `safe_load`, size-capped, and anchors/aliases are rejected.

## Consequences
- A rule edit leaves a reviewable trail: author, backtest, approver, reason, hashes, publication.
- The backtest is only as good as the corpus: locally that is the hand-written fixtures plus replayed files, so it
  demonstrates the mechanism; the UI says "no difference does not prove safety". In AWS the CloudTrail bucket is the corpus.
- Approved rules are not retroactive: incidents already created are unchanged; only the backtest shows what a rule would have done.
- One open rule change per rule at a time; activating one rule invalidates other pending backtests (they must be re-run).
- Between commit and publish there is a short window (and a cache delay) where the approved ruleset is not yet live; the
  sync status makes that visible instead of hiding it.
