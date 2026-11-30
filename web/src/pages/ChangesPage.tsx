import { useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../api";
import { useAuth } from "../auth";
import { ErrorBanner, Loading, Pager, StatusBadge, formatTime } from "../components";
import { errorMessage, useLoad } from "../hooks";
import { BacktestDiff } from "../BacktestDiff";
import type { Change, ChangeStatus } from "../types";

const STATUSES: ChangeStatus[] = ["proposed", "approved", "rejected", "executed", "failed"];

/** Re-run the backtest of a proposed rule change (needed when the corpus or the active rules changed). */
function RerunBacktest({ changeId, onDone }: { changeId: number; onDone: () => void }) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function rerun() {
    setError(null);
    setBusy(true);
    try {
      await api.rerunChangeBacktest(changeId);
      onDone();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <button type="button" disabled={busy} onClick={() => void rerun()} aria-label={`Re-run backtest for change ${changeId}`}>
        Re-run backtest
      </button>
      {error && (
        <div role="alert" className="error-banner">
          {error}
        </div>
      )}
    </div>
  );
}

function DecisionCell({ change, onDone }: { change: Change; onDone: () => void }) {
  const { user } = useAuth();
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string | null>(null);
  if (user?.role !== "manager" || change.status !== "proposed") return null;
  const own = change.proposed_by === user.username;

  async function decide(kind: "approve" | "reject") {
    setError(null);
    if (!reason.trim()) {
      setError("A reason is required.");
      return;
    }
    try {
      await (kind === "approve" ? api.approveChange(change.id, reason.trim()) : api.rejectChange(change.id, reason.trim()));
      setReason("");
      onDone();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <div className="decision">
      <input
        aria-label={`Reason for change ${change.id}`}
        placeholder="Reason (required)"
        value={reason}
        onChange={(e) => setReason(e.target.value)}
        disabled={own}
      />
      <button
        type="button"
        className="primary"
        aria-label={`Approve change ${change.id}`}
        disabled={own}
        title={own ? "You cannot approve your own change (four-eyes rule)" : undefined}
        onClick={() => void decide("approve")}
      >
        Approve
      </button>
      <button
        type="button"
        aria-label={`Reject change ${change.id}`}
        disabled={own}
        title={own ? "You cannot reject your own change (four-eyes rule)" : undefined}
        onClick={() => void decide("reject")}
      >
        Reject
      </button>
      {own && <div className="muted small">Your own proposal: another manager must decide.</div>}
      {error && (
        <div role="alert" className="error-banner">
          {error}
        </div>
      )}
    </div>
  );
}

export default function ChangesPage() {
  const [status, setStatus] = useState<ChangeStatus | "">("");
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useLoad(() => api.listChanges({ status, page }), `${status}|${page}`);

  return (
    <section>
      <h1>Changes</h1>
      <div className="filters">
        <label>
          Status
          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value as ChangeStatus | "");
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
      </div>
      <ErrorBanner message={error} />
      <Loading loading={loading && !data} />
      {data && (
        <>
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Action</th>
                <th>Target</th>
                <th>Status</th>
                <th>Proposed by</th>
                <th>Decision</th>
                <th>Result</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.items.length === 0 && (
                <tr>
                  <td colSpan={8} className="muted">
                    No changes.
                  </td>
                </tr>
              )}
              {data.items.map((c) => (
                <tr key={c.id}>
                  <td>{c.id}</td>
                  <td>
                    {c.action_type === "update_rule" ? (
                      <>
                        update rule{" "}
                        <Link to={`/rules/${c.rule_id}`}>
                          {c.rule_id} → v{c.rule_version}
                        </Link>
                      </>
                    ) : (
                      "deactivate access key"
                    )}
                    {c.incident_id && (
                      <div className="small">
                        for <Link to={`/incidents/${c.incident_id}`}>incident #{c.incident_id}</Link>
                      </div>
                    )}
                  </td>
                  <td className="mono small">
                    {c.action_type === "update_rule" ? (
                      <div className="muted justification">{c.justification}</div>
                    ) : (
                      <>
                        {c.target_user}
                        <br />
                        {c.target_access_key_id}
                        <div className="muted justification">{c.justification}</div>
                      </>
                    )}
                    {c.action_type === "update_rule" && c.backtest && (
                      <details className="backtest-details">
                        <summary>
                          Backtest: +{c.backtest.counts.added} −{c.backtest.counts.removed} ~{c.backtest.counts.changed} ={" "}
                          {c.backtest.counts.unchanged}
                        </summary>
                        <BacktestDiff backtest={c.backtest} />
                      </details>
                    )}
                    {c.action_type === "update_rule" && c.status === "proposed" && (
                      <RerunBacktest changeId={c.id} onDone={reload} />
                    )}
                  </td>
                  <td>
                    <StatusBadge status={c.status} />
                  </td>
                  <td>{c.proposed_by}</td>
                  <td className="small">
                    {c.decided_by ? (
                      <>
                        {c.decided_by}: {c.decision_reason}
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="small">
                    {c.result ?? "—"}
                    {c.executed_at && <div className="muted">{formatTime(c.executed_at)}</div>}
                  </td>
                  <td>
                    <DecisionCell change={c} onDone={reload} />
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
