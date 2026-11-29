import { useState } from "react";
import type { FormEvent } from "react";
import { Link, useParams } from "react-router-dom";

import { api } from "../api";
import { EventTimeline } from "../EventTimeline";
import { SlaLine } from "../Sla";
import { RunbookCard } from "../RunbookCard";
import { SuggestedChanges } from "../SuggestedChanges";
import { ErrorBanner, Field, Loading, SeverityBadge, StatusBadge, TechniqueList, formatTime } from "../components";
import { errorMessage, useLoad } from "../hooks";
import type { IncidentStatus } from "../types";

// Mirrors the server workflow (the server stays authoritative and returns 409 otherwise).
const NEXT: Record<IncidentStatus, IncidentStatus[]> = {
  new: ["investigating"],
  investigating: ["resolved"],
  resolved: ["investigating", "closed"],
  closed: [],
};

export default function IncidentDetailPage() {
  const id = Number(useParams().id);
  const incident = useLoad(() => api.getIncident(id), String(id));
  const problems = useLoad(() => api.listProblems(1), "problems");
  const [actionError, setActionError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [nextStatus, setNextStatus] = useState("");
  const [statusReason, setStatusReason] = useState("");
  const [noteBody, setNoteBody] = useState("");
  const [assignee, setAssignee] = useState("");
  const [problemId, setProblemId] = useState("");
  const [targetUser, setTargetUser] = useState("");
  const [keyId, setKeyId] = useState("");
  const [justification, setJustification] = useState("");

  async function run(action: () => Promise<unknown>, done: string, reset?: () => void) {
    setActionError(null);
    setNotice(null);
    try {
      await action();
      reset?.();
      setNotice(done);
      incident.reload();
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  if (incident.error && !incident.data) return <ErrorBanner message={incident.error} />;
  if (!incident.data) return <Loading loading />;
  const inc = incident.data;
  const options = NEXT[inc.status];

  return (
    <section>
      <p>
        <Link to="/incidents">← Incidents</Link>
      </p>
      <h1>
        #{inc.id} {inc.title}
      </h1>
      <p>
        <SeverityBadge severity={inc.severity} /> <StatusBadge status={inc.status} /> rule {inc.rule_id} (
        {inc.rule_type})
      </p>
      <dl className="meta">
        <dt>Principal</dt>
        <dd className="mono">{inc.principal_arn || "—"}</dd>
        <dt>Account / region</dt>
        <dd>
          {inc.account_id || "—"} / {inc.region || "—"}
        </dd>
        <dt>First / last event</dt>
        <dd>
          {formatTime(inc.first_event_time)} → {formatTime(inc.last_event_time)}
        </dd>
        <dt>Assignee</dt>
        <dd>{inc.assignee ?? "unassigned"}</dd>
        {inc.sla && (
          <>
            <dt>SLA acknowledge</dt>
            <dd>
              <SlaLine name="acknowledge" metric={inc.sla.acknowledge} />
            </dd>
            <dt>SLA resolve</dt>
            <dd>
              <SlaLine name="resolve" metric={inc.sla.resolve} />
            </dd>
          </>
        )}
        <dt>MITRE ATT&amp;CK</dt>
        <dd>
          <TechniqueList techniques={inc.mitre ?? []} />
        </dd>
        <dt>Problem</dt>
        <dd>
          {inc.problem ? <Link to={`/problems/${inc.problem.id}`}>#{inc.problem.id} {inc.problem.title}</Link> : "none"}
        </dd>
      </dl>

      <ErrorBanner message={actionError ?? incident.error} />
      {notice && (
        <div role="status" className="notice">
          {notice}
        </div>
      )}

      <RunbookCard runbook={inc.runbook ?? null} />

      <h2>Event timeline</h2>
      <EventTimeline events={inc.events} completedBy={inc.completed_by_event_id} />

      <div className="grid">
        <form
          className="card"
          aria-label="Change status"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            void run(
              () => api.changeIncidentStatus(id, nextStatus as IncidentStatus, statusReason),
              `Status changed to ${nextStatus}`,
              () => {
                setNextStatus("");
                setStatusReason("");
              },
            );
          }}
        >
          <h3>Change status</h3>
          {options.length === 0 ? (
            <p className="muted">This incident is closed.</p>
          ) : (
            <>
              <Field label="New status">
                <select value={nextStatus} onChange={(e) => setNextStatus(e.target.value)} required>
                  <option value="">Select…</option>
                  {options.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Reason">
                <textarea value={statusReason} onChange={(e) => setStatusReason(e.target.value)} required />
              </Field>
              <button type="submit" className="primary">
                Update status
              </button>
            </>
          )}
        </form>

        <form
          className="card"
          aria-label="Assign"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            void run(() => api.assignIncident(id, assignee.trim()), `Assigned to ${assignee.trim()}`, () =>
              setAssignee(""),
            );
          }}
        >
          <h3>Assign</h3>
          <Field label="Username">
            <input value={assignee} onChange={(e) => setAssignee(e.target.value)} required />
          </Field>
          <button type="submit">Assign</button>
        </form>

        <form
          className="card"
          aria-label="Link to problem"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            void run(() => api.linkProblem(id, Number(problemId)), "Linked to problem", () => setProblemId(""));
          }}
        >
          <h3>Link to problem</h3>
          <Field label="Problem">
            <select value={problemId} onChange={(e) => setProblemId(e.target.value)} required>
              <option value="">Select…</option>
              {problems.data?.items.map((p) => (
                <option key={p.id} value={p.id}>
                  #{p.id} {p.title}
                </option>
              ))}
            </select>
          </Field>
          <button type="submit">Link</button>
          <p className="muted">
            <Link to="/problems">Create a new problem</Link>
          </p>
        </form>

        <form
          className="card"
          aria-label="Propose change"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            void run(
              () =>
                api.proposeChange({
                  incident_id: id,
                  action_type: "deactivate_access_key",
                  target_user: targetUser.trim(),
                  target_access_key_id: keyId.trim(),
                  justification,
                }),
              "Change proposed; a manager must approve it.",
              () => {
                setTargetUser("");
                setKeyId("");
                setJustification("");
              },
            );
          }}
        >
          <h3>Propose change</h3>
          <p className="muted">Action: deactivate access key (never deletes). Needs a second person to approve.</p>
          <SuggestedChanges
            suggestions={inc.suggested_changes ?? []}
            changes={inc.changes ?? []}
            onUse={(s) => {
              setTargetUser(s.target_user);
              setKeyId(s.target_access_key_id);
              setJustification(s.reason);
              setNotice(null);
            }}
          />
          <Field label="Target IAM user">
            <input value={targetUser} onChange={(e) => setTargetUser(e.target.value)} required />
          </Field>
          <Field label="Access key ID">
            <input value={keyId} onChange={(e) => setKeyId(e.target.value)} required />
          </Field>
          <Field label="Justification">
            <textarea value={justification} onChange={(e) => setJustification(e.target.value)} required />
          </Field>
          <button type="submit" className="primary">
            Propose change
          </button>
        </form>
      </div>

      <h2>Notes</h2>
      <ul className="notes" aria-label="Notes">
        {inc.notes.length === 0 && <li className="muted">No notes yet.</li>}
        {inc.notes.map((n) => (
          <li key={n.id}>
            <strong>{n.author}</strong> <span className="muted">{formatTime(n.created_at)}</span>
            <div>{n.body}</div>
          </li>
        ))}
      </ul>
      <form
        className="card"
        aria-label="Add note"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          void run(() => api.addNote(id, noteBody), "Note added", () => setNoteBody(""));
        }}
      >
        <Field label="New note">
          <textarea value={noteBody} onChange={(e) => setNoteBody(e.target.value)} required />
        </Field>
        <button type="submit">Add note</button>
      </form>
    </section>
  );
}
