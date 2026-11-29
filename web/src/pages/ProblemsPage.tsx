import { useState } from "react";
import type { FormEvent } from "react";
import { Link } from "react-router-dom";

import { api } from "../api";
import { ErrorBanner, Field, Loading, Pager, StatusBadge, formatTime } from "../components";
import { errorMessage, useLoad } from "../hooks";

export default function ProblemsPage() {
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useLoad(() => api.listProblems(page), String(page));
  const [title, setTitle] = useState("");
  const [rootCause, setRootCause] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  async function create(event: FormEvent) {
    event.preventDefault();
    setFormError(null);
    try {
      await api.createProblem(title.trim(), rootCause.trim());
      setTitle("");
      setRootCause("");
      reload();
    } catch (err) {
      setFormError(errorMessage(err));
    }
  }

  return (
    <section>
      <h1>Problems</h1>
      <ErrorBanner message={error} />
      <Loading loading={loading && !data} />
      {data && (
        <>
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Title</th>
                <th>Status</th>
                <th>Incidents</th>
                <th>Created by</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {data.items.length === 0 && (
                <tr>
                  <td colSpan={6} className="muted">
                    No problems yet.
                  </td>
                </tr>
              )}
              {data.items.map((p) => (
                <tr key={p.id}>
                  <td>{p.id}</td>
                  <td>
                    <Link to={`/problems/${p.id}`}>{p.title}</Link>
                  </td>
                  <td>
                    <StatusBadge status={p.status} />
                  </td>
                  <td>{p.incident_count}</td>
                  <td>{p.created_by}</td>
                  <td>{formatTime(p.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pager page={data.page} pageSize={data.page_size} total={data.total} onPage={setPage} />
        </>
      )}
      <form className="card" onSubmit={create} aria-label="New problem">
        <h2>New problem</h2>
        <ErrorBanner message={formError} />
        <Field label="Title">
          <input value={title} onChange={(e) => setTitle(e.target.value)} required />
        </Field>
        <Field label="Suspected root cause (optional)">
          <textarea value={rootCause} onChange={(e) => setRootCause(e.target.value)} />
        </Field>
        <button type="submit" className="primary">
          Create problem
        </button>
      </form>
    </section>
  );
}
