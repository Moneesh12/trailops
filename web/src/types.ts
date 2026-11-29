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

export interface Change {
  id: number;
  incident_id: number | null;
  problem_id: number | null;
  action_type: "deactivate_access_key";
  target_user: string;
  target_access_key_id: string;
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
}
