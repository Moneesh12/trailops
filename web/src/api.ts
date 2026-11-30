import type {
  AuditEntry,
  AuditIntegrity,
  Backtest,
  BacktestResponse,
  Change,
  ChangeStatus,
  Incident,
  IncidentDetail,
  IncidentStatus,
  Page,
  Problem,
  ProblemDetail,
  ProblemStatus,
  ProposeChangeInput,
  RuleDetail,
  RulesResponse,
  Severity,
  SyncStatus,
  SlaSummary,
  User,
} from "./types";

/** Error returned by the API ({"error": {"code", "message"}}) or a network failure (status 0). */
export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

let token: string | null = null;
let onUnauthorized: (() => void) | null = null;

export function setToken(value: string | null): void {
  token = value;
}

/** Register the callback run when an authenticated request gets a 401 (token expired/invalid). */
export function setUnauthorizedHandler(handler: (() => void) | null): void {
  onUnauthorized = handler;
}

interface RequestOptions {
  method?: "GET" | "POST";
  body?: unknown;
  query?: Record<string, string | number | undefined>;
  /** Login must not trigger the global "session expired" handling. */
  skipUnauthorizedHandler?: boolean;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(options.query ?? {})) {
    if (value !== undefined && value !== "") params.set(key, String(value));
  }
  const qs = params.toString();
  const headers: Record<string, string> = { Accept: "application/json" };
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;

  let response: Response;
  try {
    response = await fetch(`/api${path}${qs ? `?${qs}` : ""}`, {
      method: options.method ?? "GET",
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
  } catch {
    throw new ApiError(0, "network_error", "Cannot reach the server. Check your connection and try again.");
  }

  if (response.ok) return (await response.json()) as T;

  let code = "error";
  let message = `Request failed (${response.status})`;
  try {
    const data = (await response.json()) as { error?: { code?: string; message?: string } };
    if (data.error?.code) code = data.error.code;
    if (data.error?.message) message = data.error.message;
  } catch {
    // non-JSON error body: keep the generic message
  }
  if (response.status === 401 && token && !options.skipUnauthorizedHandler) onUnauthorized?.();
  throw new ApiError(response.status, code, message);
}

export interface LoginResult {
  access_token: string;
  user: User;
}

export const api = {
  login: (username: string, password: string) =>
    request<LoginResult>("/auth/login", {
      method: "POST",
      body: { username, password },
      skipUnauthorizedHandler: true,
    }),
  listIncidents: (q: { status?: IncidentStatus | ""; severity?: Severity | ""; page?: number }) =>
    request<Page<Incident>>("/incidents", { query: q }),
  getIncident: (id: number) => request<IncidentDetail>(`/incidents/${id}`),
  slaSummary: () => request<SlaSummary>("/incidents/metrics"),
  listRules: () => request<RulesResponse>("/rules"),
  getRule: (id: string) => request<RuleDetail>(`/rules/${id}`),
  getRuleVersion: (id: string, version: number) =>
    request<{ yaml: string; version: number }>(`/rules/${id}/versions/${version}`),
  backtestRule: (id: string, yaml: string) =>
    request<BacktestResponse>(`/rules/${id}/backtest`, { method: "POST", body: { yaml } }),
  submitRuleChange: (ruleVersionId: number, justification: string) =>
    request<Change>("/changes", {
      method: "POST",
      body: { action_type: "update_rule", rule_version_id: ruleVersionId, justification },
    }),
  rerunChangeBacktest: (changeId: number) =>
    request<{ change: Change; backtest: Backtest }>(`/changes/${changeId}/backtest`, { method: "POST" }),
  publishRules: (reason: string) =>
    request<{ publication: { status: string; error: string | null }; sync: SyncStatus }>("/rules/publish", {
      method: "POST",
      body: { reason },
    }),
  changeIncidentStatus: (id: number, status: IncidentStatus, reason: string) =>
    request<Incident>(`/incidents/${id}/status`, { method: "POST", body: { status, reason } }),
  addNote: (id: number, body: string) =>
    request<unknown>(`/incidents/${id}/notes`, { method: "POST", body: { body } }),
  assignIncident: (id: number, username: string) =>
    request<Incident>(`/incidents/${id}/assign`, { method: "POST", body: { username } }),
  linkProblem: (id: number, problemId: number) =>
    request<Incident>(`/incidents/${id}/problem`, { method: "POST", body: { problem_id: problemId } }),
  listProblems: (page = 1) => request<Page<Problem>>("/problems", { query: { page } }),
  createProblem: (title: string, rootCause?: string) =>
    request<Problem>("/problems", { method: "POST", body: { title, root_cause: rootCause || undefined } }),
  getProblem: (id: number) => request<ProblemDetail>(`/problems/${id}`),
  changeProblemStatus: (id: number, status: ProblemStatus, reason: string, rootCause?: string) =>
    request<Problem>(`/problems/${id}/status`, {
      method: "POST",
      body: { status, reason, root_cause: rootCause || undefined },
    }),
  listChanges: (q: { status?: ChangeStatus | ""; page?: number }) =>
    request<Page<Change>>("/changes", { query: q }),
  proposeChange: (input: ProposeChangeInput) =>
    request<Change>("/changes", { method: "POST", body: input }),
  approveChange: (id: number, reason: string) =>
    request<Change>(`/changes/${id}/approve`, { method: "POST", body: { reason } }),
  rejectChange: (id: number, reason: string) =>
    request<Change>(`/changes/${id}/reject`, { method: "POST", body: { reason } }),
  listAudit: (q: { entity?: string; page?: number }) => request<Page<AuditEntry>>("/audit", { query: q }),
  verifyAudit: () => request<AuditIntegrity>("/audit/verify"),
};
