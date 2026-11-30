import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";

import type { Backtest, Change, Incident, Page, RuleSummary, SyncStatus } from "./types";

export function renderWithRouter(ui: ReactElement, route = "/") {
  return render(<MemoryRouter initialEntries={[route]}>{ui}</MemoryRouter>);
}

export function page<T>(items: T[], extra: Partial<Page<T>> = {}): Page<T> {
  return { items, page: 1, page_size: 20, total: items.length, ...extra };
}

export function incident(over: Partial<Incident> = {}): Incident {
  return {
    id: 1,
    rule_id: "C1",
    rule_type: "chain",
    severity: "critical",
    title: "Privilege escalation: new admin user with access key",
    principal_arn: "arn:aws:iam::123456789012:user/compromised-admin",
    account_id: "123456789012",
    region: "us-east-1",
    first_event_time: "2024-05-02T10:00:00Z",
    last_event_time: "2024-05-02T10:10:00Z",
    status: "new",
    assignee: null,
    problem_id: null,
    created_at: "2024-05-02T10:11:00Z",
    updated_at: "2024-05-02T10:11:00Z",
    ...over,
  };
}

export function change(over: Partial<Change> = {}): Change {
  return {
    id: 7,
    incident_id: 1,
    problem_id: null,
    action_type: "deactivate_access_key",
    target_user: "backup-svc",
    target_access_key_id: "AKIAIOSFODNN7EXAMPLE",
    justification: "key created by compromised admin",
    status: "proposed",
    proposed_by: "analyst1",
    decided_by: null,
    decision_reason: null,
    executed_at: null,
    result: null,
    created_at: "2024-05-02T10:20:00Z",
    updated_at: "2024-05-02T10:20:00Z",
    ...over,
  };
}

export function backtest(over: Partial<Backtest> = {}): Backtest {
  return {
    id: 1,
    ran_by: "analyst1",
    ran_at: "2026-11-30T10:00:00Z",
    corpus_hash: "c".repeat(64),
    current_hash: "a".repeat(64),
    proposed_hash: "b".repeat(64),
    corpus: { hash: "c".repeat(64), files: 9, records: 30, skipped: 5, events: 25 },
    counts: { current: 16, proposed: 16, added: 0, removed: 0, changed: 4, unchanged: 12 },
    by_rule: { R4: { added: 0, removed: 0, changed: 4, unchanged: 0 } },
    examples: {
      added: [],
      removed: [],
      changed: [
        {
          rule_id: "R4",
          dedupe_key: "k1",
          severity: "critical",
          title: "New IAM access key created",
          principal_arn: "arn:aws:iam::123456789012:user/compromised-admin",
          first_event_time: "2024-05-02T10:10:00Z",
          events: ["CreateAccessKey"],
          changes: ["severity: medium -> critical"],
        },
      ],
      unchanged: [],
    },
    ...over,
  };
}

export function rule(over: Partial<RuleSummary> = {}): RuleSummary {
  return {
    rule_id: "R4",
    kind: "single",
    title: "New IAM access key created",
    severity: "medium",
    enabled: true,
    coverage_gap: false,
    status_label: "enabled",
    active_version: 1,
    version_id: 7,
    activated_at: "2026-11-29T10:00:00Z",
    created_by: "system",
    detector_last_reported: null,
    version_mismatch: false,
    pending_change_id: null,
    ...over,
  };
}

export function sync(over: Partial<SyncStatus> = {}): SyncStatus {
  return {
    state: "bundled",
    warning: false,
    message: "No rule change has been published; the detector uses the bundled (approved) rules.",
    active_hash: "a".repeat(64),
    publication: null,
    detector: null,
    ...over,
  };
}
