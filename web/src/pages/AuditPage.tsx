import { useState } from "react";
import type { FormEvent } from "react";

import AuditIntegrityPanel from "../AuditIntegrityPanel";
import { api } from "../api";
import { ErrorBanner, Loading, Pager, formatTime } from "../components";
import { useLoad } from "../hooks";

function compact(value: unknown): string {
  return value === null || value === undefined ? "" : JSON.stringify(value);
}

export default function AuditPage() {
  const [entityInput, setEntityInput] = useState("");
  const [entity, setEntity] = useState("");
  const [page, setPage] = useState(1);
  const { data, error, loading } = useLoad(() => api.listAudit({ entity, page }), `${entity}|${page}`);

  function applyFilter(event: FormEvent) {
    event.preventDefault();
    setEntity(entityInput.trim());
    setPage(1);
  }

  return (
    <section>
      <h1>Audit log</h1>
      <AuditIntegrityPanel />
      <form className="filters" onSubmit={applyFilter} aria-label="Audit filter">
        <label>
          Entity
          <input
            value={entityInput}
            onChange={(e) => setEntityInput(e.target.value)}
            placeholder="e.g. incident:5 or change:2"
          />
        </label>
        <button type="submit">Filter</button>
      </form>
      <ErrorBanner message={error} />
      <Loading loading={loading && !data} />
      {data && (
        <>
          <table aria-label="Audit entries">
            <thead>
              <tr>
                <th>#</th>
                <th>Time</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Entity</th>
                <th>Change</th>
                <th>Reason</th>
                <th>Hash</th>
              </tr>
            </thead>
            <tbody>
              {data.items.length === 0 && (
                <tr>
                  <td colSpan={8} className="muted">
                    No audit entries.
                  </td>
                </tr>
              )}
              {data.items.map((a) => (
                <tr key={a.seq}>
                  <td>{a.seq}</td>
                  <td>{formatTime(a.ts)}</td>
                  <td>{a.actor}</td>
                  <td>{a.action}</td>
                  <td className="mono small">{a.entity}</td>
                  <td className="mono small">
                    {compact(a.old_value)}
                    {a.old_value !== null && a.new_value !== null ? " → " : ""}
                    {compact(a.new_value)}
                  </td>
                  <td>{a.reason}</td>
                  <td className="mono small" title={a.entry_hash}>
                    {a.entry_hash ? a.entry_hash.slice(0, 10) : ""}
                  </td>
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
