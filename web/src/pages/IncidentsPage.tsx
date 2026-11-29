import { useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../api";
import { ErrorBanner, Loading, Pager, SeverityBadge, StatusBadge, formatTime } from "../components";
import { useLoad } from "../hooks";
import { SlaBadge, SlaSummaryLine } from "../Sla";
import type { IncidentStatus, Severity } from "../types";

const STATUSES: IncidentStatus[] = ["new", "investigating", "resolved", "closed"];
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export default function IncidentsPage() {
  const [status, setStatus] = useState<IncidentStatus | "">("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [page, setPage] = useState(1);
  const { data, error, loading } = useLoad(
    () => api.listIncidents({ status, severity, page }),
    `${status}|${severity}|${page}`,
  );
  // The summary is extra information: if it fails, the table still works.
  const summary = useLoad(() => api.slaSummary(), "sla");

  return (
    <section>
      <h1>Incidents</h1>
      <div className="filters">
        <label>
          Status
          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value as IncidentStatus | "");
              setPage(1);
            }}
          >
            <option value="">All</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label>
          Severity
          <select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value as Severity | "");
              setPage(1);
            }}
          >
            <option value="">All</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
      </div>
      {summary.data && <SlaSummaryLine summary={summary.data} />}
      <ErrorBanner message={error} />
      <Loading loading={loading && !data} />
      {data && (
        <>
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Severity</th>
                <th>Rule</th>
                <th>Title</th>
                <th>Principal</th>
                <th>Status</th>
                <th>SLA</th>
                <th>Assignee</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {data.items.length === 0 && (
                <tr>
                  <td colSpan={9} className="muted">
                    No incidents match these filters.
                  </td>
                </tr>
              )}
              {data.items.map((inc) => (
                <tr key={inc.id}>
                  <td>{inc.id}</td>
                  <td>
                    <SeverityBadge severity={inc.severity} />
                  </td>
                  <td>{inc.rule_id}</td>
                  <td>
                    <Link to={`/incidents/${inc.id}`}>{inc.title}</Link>
                  </td>
                  <td className="mono small">{inc.principal_arn.split("/").pop() || inc.principal_arn}</td>
                  <td>
                    <StatusBadge status={inc.status} />
                  </td>
                  <td>
                    <SlaBadge sla={inc.sla} />
                  </td>
                  <td>{inc.assignee ?? "—"}</td>
                  <td>{formatTime(inc.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pager page={data.page} pageSize={data.page_size} total={data.total} onPage={setPage} />
        </>
      )}
    </section>
  );
}
