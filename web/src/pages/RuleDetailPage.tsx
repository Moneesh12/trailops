import { useState } from "react";
import type { FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { api } from "../api";
import { BacktestDiff } from "../BacktestDiff";
import { ErrorBanner, Field, Loading, StatusBadge, formatTime } from "../components";
import { errorMessage, useLoad } from "../hooks";
import type { BacktestResponse } from "../types";

export default function RuleDetailPage() {
  const ruleId = useParams().id ?? "";
  const navigate = useNavigate();
  const { data, error } = useLoad(() => api.getRule(ruleId), ruleId);
  const [edited, setEdited] = useState<string | null>(null);
  const [ran, setRan] = useState<{ text: string; response: BacktestResponse } | null>(null);
  const [justification, setJustification] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (error && !data) return <ErrorBanner message={error} />;
  if (!data) return <Loading loading />;

  const text = edited ?? data.yaml;
  const backtestIsCurrent = ran !== null && ran.text === text;
  const unchanged = text.trim() === data.yaml.trim();

  async function runBacktest() {
    setActionError(null);
    setBusy(true);
    try {
      setRan({ text, response: await api.backtestRule(ruleId, text) });
    } catch (err) {
      setRan(null);
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function loadVersion(version: number) {
    setActionError(null);
    try {
      setEdited((await api.getRuleVersion(ruleId, version)).yaml);
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!ran || !backtestIsCurrent) return;
    setActionError(null);
    setBusy(true);
    try {
      await api.submitRuleChange(ran.response.version.id, justification.trim());
      navigate("/changes");
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <p>
        <Link to="/rules">← Rules</Link>
      </p>
      <h1>
        {data.rule_id} — {data.title}
      </h1>
      <p>
        <span className={`badge ${data.coverage_gap ? "sev-critical" : "status-resolved"}`}>{data.status_label}</span> active
        version <strong>v{data.active_version}</strong> ({data.kind === "chain" ? "attack chain" : "single-event rule"})
      </p>
      {data.pending_change_id && (
        <p className="notice" role="status">
          A change for this rule is already pending: <Link to="/changes">change #{data.pending_change_id}</Link>. Another can be submitted
          after it is decided.
        </p>
      )}

      <div className="card">
        <h2>Edit rule</h2>
        <p className="muted small">
          Editable: severity, enabled, event names, conditions, window and steps. Fixed in this version: {data.frozen_fields.join(", ")}.
          Nothing changes until the edit is backtested, submitted and approved by a different manager.
        </p>
        <ErrorBanner message={actionError} />
        <label className="field">
          <span>Rule YAML</span>
          <textarea
            className="yaml-editor mono"
            aria-label="Rule YAML"
            spellCheck={false}
            value={text}
            onChange={(e) => setEdited(e.target.value)}
          />
        </label>
        <div className="button-row">
          <button type="button" className="primary" disabled={busy || unchanged} onClick={() => void runBacktest()}>
            {busy ? "Running…" : "Run backtest"}
          </button>
          <button type="button" disabled={edited === null} onClick={() => { setEdited(null); setRan(null); }}>
            Reset to active version
          </button>
        </div>
        {unchanged && <p className="muted small">Change something in the YAML to enable the backtest.</p>}
      </div>

      {ran && (
        <div className="card">
          <h2>
            Backtest of draft v{ran.response.version.version}
            {ran.response.version.new_draft ? "" : " (existing draft)"}
          </h2>
          <BacktestDiff backtest={ran.response.backtest} />
          {!backtestIsCurrent && (
            <p className="error-banner" role="alert">
              You edited the YAML after this backtest. Run the backtest again before submitting.
            </p>
          )}
          <form onSubmit={submit} aria-label="Submit as change">
            <Field label="Justification">
              <textarea value={justification} onChange={(e) => setJustification(e.target.value)} required />
            </Field>
            <button type="submit" className="primary" disabled={busy || !backtestIsCurrent || !justification.trim()}>
              Submit as change
            </button>
            <span className="muted small"> A different manager must approve it.</span>
          </form>
        </div>
      )}

      <h2>Versions</h2>
      <table aria-label="Rule versions">
        <thead>
          <tr>
            <th>Version</th>
            <th>Status</th>
            <th>Severity</th>
            <th>Enabled</th>
            <th>Created</th>
            <th>Activated</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {data.versions.map((v) => (
            <tr key={v.id}>
              <td>v{v.version}</td>
              <td>
                <StatusBadge status={v.status} />
              </td>
              <td>{v.severity}</td>
              <td>{v.enabled ? "yes" : "no"}</td>
              <td className="small">
                {v.created_by}, {formatTime(v.created_at)}
              </td>
              <td className="small">{v.activated_at ? `${v.activated_by}, ${formatTime(v.activated_at)}` : "—"}</td>
              <td>
                {v.version !== data.active_version && (
                  <button type="button" onClick={() => void loadVersion(v.version)} aria-label={`Load version ${v.version} into the editor`}>
                    Load into editor
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="muted small">
        Rolling back means loading an older version into the editor and submitting it as a new change, with its own backtest and approval.
      </p>
    </section>
  );
}
