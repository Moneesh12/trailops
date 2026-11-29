import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";

import type { Change, Incident, Page } from "./types";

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
