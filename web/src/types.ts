export type Role = "analyst" | "manager";
export type Severity = "low" | "medium" | "high" | "critical";
export type IncidentStatus = "new" | "investigating" | "resolved" | "closed";
export type ProblemStatus = "open" | "root_cause_identified" | "closed";
export type ChangeStatus = "proposed" | "approved" | "rejected" | "executed" | "failed";

export interface User {
  username: string;
  role: Role;
}

export interface Page<T> {
  items: T[];
  page: number;
  page_size: number;
  total: number;
}

export interface Incident {
  id: number;
  rule_id: string;
  rule_type: "single" | "chain";
  severity: Severity;
  title: string;
  principal_arn: string;
  account_id: string;
  region: string;
  first_event_time: string;
  last_event_time: string;
  status: IncidentStatus;
  assignee: string | null;
  problem_id: number | null;
  created_at: string;
  updated_at: string;
  /** ITIL SLA evaluation (computed by the API from the audit log). */
  sla?: IncidentSla;
}

export interface SlaMetric {
  status: "met" | "breached" | "at_risk" | "on_track";
  target_minutes: number;
  due_at: string;
  done_at: string | null;
  elapsed_seconds: number;
}

export interface IncidentSla {
  acknowledge: SlaMetric;
  resolve: SlaMetric;
}

interface SlaCounts {
  met: number;
  breached: number;
  at_risk: number;
  on_track: number;
  median_minutes: number | null;
}

export interface SlaSummary {
  targets: { acknowledge_minutes: Record<Severity, number>; resolve_minutes: Record<Severity, number> };
  groups: Record<Severity | "all", { incidents: number; acknowledge: SlaCounts; resolve: SlaCounts }>;
}

export interface IncidentEvent {
  event_id: string;
  event_time: string;
  event_name: string;
  event_source: string;
  source_ip: string;
  user_agent: string;
  /** 1 = received first among this incident's events; null if not recorded. */
  arrival_rank: number | null;
}

export interface Note {
  id: number;
  body: string;
  author: string;
  created_at: string;
}

export interface IncidentDetail extends Incident {
  events: IncidentEvent[];
  notes: Note[];
  problem: { id: number; title: string; status: ProblemStatus } | null;
  /** The event whose arrival created this incident; null if not recorded. */
  completed_by_event_id: string | null;
  /** MITRE ATT&CK techniques mapped to this incident's rule (our mapping). */
  mitre: Technique[];
  /** Remediations derived from the incident's events (prefill only). */
  suggested_changes: SuggestedChange[];
  /** Changes already proposed for this incident. */
  changes: IncidentChangeRef[];
  /** Analyst guidance for the incident's rule; null for an unknown rule. */
  runbook: Runbook | null;
}

export interface Runbook {
  summary: string;
  triage: string[];
  containment: string[];
  false_positives: string[];
}

export interface SuggestedChange {
  action_type: "deactivate_access_key";
  target_user: string;
  target_access_key_id: string;
  source_event_id: string;
  reason: string;
}

export interface IncidentChangeRef {
  id: number;
  status: ChangeStatus;
  target_user: string;
  target_access_key_id: string;
  proposed_by: string;
}

export interface Technique {
  id: string;
  name: string;
  tactics: string[];
  url: string;
}

export interface Problem {
  id: number;
  title: string;
  root_cause: string | null;
  status: ProblemStatus;
  created_by: string;
  created_at: string;
  updated_at: string;
  incident_count: number;
}

export interface ProblemDetail extends Problem {
  incidents: Pick<Incident, "id" | "rule_id" | "severity" | "title" | "status" | "created_at">[];
}

export type ChangeAction = "deactivate_access_key" | "update_rule";

export interface Change {
  id: number;
  incident_id: number | null;
  problem_id: number | null;
  action_type: ChangeAction;
  target_user: string | null;
  target_access_key_id: string | null;
  /** update_rule changes only: */
  rule_id?: string | null;
  rule_version?: number | null;
  rule_version_id?: number | null;
  proposed_yaml?: string | null;
  backtest?: Backtest | null;
  justification: string;
  status: ChangeStatus;
  proposed_by: string;
  decided_by: string | null;
  decision_reason: string | null;
  executed_at: string | null;
  result: string | null;
  created_at: string;
  updated_at: string;
}

export interface ProposeChangeInput {
  incident_id?: number;
  problem_id?: number;
  action_type: "deactivate_access_key";
  target_user: string;
  target_access_key_id: string;
  justification: string;
}

export interface AuditEntry {
  seq: number;
  ts: string;
  actor: string;
  action: string;
  entity: string;
  old_value: unknown;
  new_value: unknown;
  reason: string;
  /** SHA-256 of this entry and the previous entry's hash (tamper-evident chain). */
  entry_hash?: string;
}

export type IntegrityProblem = "hash_mismatch" | "broken_link" | "missing_entry" | "anchor_mismatch";

/** Result of GET /audit/verify: the hash chain walked and compared with the anchors kept outside the DB. */
export interface AuditIntegrity {
  valid: boolean;
  entries_checked: number;
  head_seq: number | null;
  head_hash: string | null;
  anchors_checked: number;
  first_bad_seq: number | null;
  problem: IntegrityProblem | null;
  detail: string | null;
  warning: string | null;
  checked_at: string;
}

// ---- detection rules as change-managed artifacts -------------------------------------------------

export interface BacktestExample {
  rule_id: string;
  dedupe_key: string;
  severity: Severity;
  title: string;
  principal_arn: string;
  first_event_time: string;
  events: string[];
  /** only for "changed": what differs, e.g. "severity: medium -> critical" */
  changes?: string[];
}

export type BacktestBucket = "added" | "removed" | "changed" | "unchanged";

export interface Backtest {
  id: number;
  ran_by: string;
  ran_at: string;
  corpus_hash: string;
  current_hash: string;
  proposed_hash: string;
  corpus: { hash: string; files: number; records: number; skipped: number; events: number };
  counts: { current: number; proposed: number } & Record<BacktestBucket, number>;
  by_rule: Record<string, Record<BacktestBucket, number>>;
  examples: Record<BacktestBucket, BacktestExample[]>;
}

export interface RuleSummary {
  rule_id: string;
  kind: "single" | "chain";
  title: string;
  severity: Severity;
  enabled: boolean;
  coverage_gap: boolean;
  /** "enabled" or "disabled — coverage gap" */
  status_label: string;
  active_version: number;
  version_id: number;
  activated_at: string | null;
  created_by: string;
  detector_last_reported: { rule_version: number | null; at: string } | null;
  version_mismatch: boolean;
  pending_change_id: number | null;
}

export type SyncState =
  | "bundled"
  | "in_sync"
  | "awaiting_report"
  | "mismatch"
  | "publish_failed"
  | "not_published";

export interface SyncStatus {
  state: SyncState;
  warning: boolean;
  message: string;
  active_hash: string;
  publication: {
    id: number;
    ruleset_hash: string;
    status: "published" | "failed";
    store_version: string | null;
    error: string | null;
    actor: string;
    created_at: string;
  } | null;
  detector: { ruleset_hash: string; rule_id: string; rule_version: number | null; created_at: string } | null;
}

export interface RulesResponse {
  items: RuleSummary[];
  summary: { total: number; enabled: number; disabled: number };
  sync: SyncStatus;
}

export interface RuleVersionInfo {
  id: number;
  version: number;
  status: "draft" | "active" | "superseded";
  created_by: string;
  created_at: string;
  activated_by: string | null;
  activated_at: string | null;
  severity: Severity;
  enabled: boolean;
}

export interface RuleDetail {
  rule_id: string;
  kind: "single" | "chain";
  title: string;
  active_version: number;
  yaml: string;
  enabled: boolean;
  coverage_gap: boolean;
  status_label: string;
  frozen_fields: string[];
  versions: RuleVersionInfo[];
  pending_change_id: number | null;
}

export interface BacktestResponse {
  version: { id: number; version: number; status: string; created_by: string; new_draft: boolean };
  backtest: Backtest;
}
