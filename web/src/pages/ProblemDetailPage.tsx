import { useState } from "react";
import type { FormEvent } from "react";
import { Link, useParams } from "react-router-dom";

import { api } from "../api";
import { ErrorBanner, Field, Loading, SeverityBadge, StatusBadge, formatTime } from "../components";
import { errorMessage, useLoad } from "../hooks";
import type { ProblemStatus } from "../types";

const NEXT: Record<ProblemStatus, ProblemStatus[]> = {
  open: ["root_cause_identified"],
  root_cause_identified: ["closed"],
  closed: [],
};

export default function ProblemDetailPage() {
  const id = Number(useParams().id);
  const { data, error, reload } = useLoad(() => api.getProblem(id), String(id));
  const [nextStatus, setNextStatus] = useState("");
  const [rootCause, setRootCause] = useState("");
  const [reason, setReason] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);

  if (error && !data) return <ErrorBanner message={error} />;
  if (!data) return <Loading loading />;
  const options = NEXT[data.status];

  async function submit(event: FormEvent) {
    event.preventDefault();
    setActionError(null);
    try {
      await api.changeProblemStatus(id, nextStatus as ProblemStatus, reason, rootCause.trim());
      setNextStatus("");
      setReason("");
      setRootCause("");
      reload();
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  return (
    <section>
      <p>
        <Link to="/problems">← Problems</Link>
      </p>
      <h1>
        #{data.id} {data.title}
      </h1>
      <p>
        <StatusBadge status={data.status} /> created by {data.created_by} on {formatTime(data.created_at)}
      </p>
      <h2>Root cause</h2>
      <p>{data.root_cause ?? <span className="muted">Not identified yet.</span>}</p>

      <h2>Linked incidents</h2>
      <ul aria-label="Linked incidents">
        {data.incidents.length === 0 && <li className="muted">No incidents linked.</li>}
        {data.incidents.map((i) => (
          <li key={i.id}>
            <SeverityBadge severity={i.severity} /> <Link to={`/incidents/${i.id}`}>#{i.id} {i.title}</Link>{" "}
            <StatusBadge status={i.status} />
          </li>
        ))}
      </ul>

      <form className="card" onSubmit={submit} aria-label="Change problem status">
        <h2>Change status</h2>
        <ErrorBanner message={actionError} />
        {options.length === 0 ? (
          <p className="muted">This problem is closed.</p>
        ) : (
          <>
            <Field label="New status">
              <select value={nextStatus} onChange={(e) => setNextStatus(e.target.value)} required>
                <option value="">Select…</option>
                {options.map((s) => (
                  <option key={s} value={s}>
                    {s.replace(/_/g, " ")}
                  </option>
                ))}
              </select>
            </Field>
            {nextStatus === "root_cause_identified" && (
              <Field label="Root cause">
                <textarea value={rootCause} onChange={(e) => setRootCause(e.target.value)} required />
              </Field>
            )}
            <Field label="Reason">
              <textarea value={reason} onChange={(e) => setReason(e.target.value)} required />
            </Field>
            <button type="submit" className="primary">
              Update status
            </button>
          </>
        )}
      </form>
    </section>
  );
}
