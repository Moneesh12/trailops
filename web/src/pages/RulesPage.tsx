import { Link } from "react-router-dom";

import { api } from "../api";
import { ErrorBanner, Loading, SeverityBadge, formatTime } from "../components";
import { useLoad } from "../hooks";
import { SyncBanner } from "../SyncBanner";
import type { RuleSummary } from "../types";

function DetectorCell({ rule }: { rule: RuleSummary }) {
  const last = rule.detector_last_reported;
  if (!last || last.rule_version === null) return <span className="muted">no incident yet</span>;
  return (
    <span className={rule.version_mismatch ? "mismatch" : undefined}>
      v{last.rule_version} <span className="muted small">({formatTime(last.at)})</span>
      {rule.version_mismatch && (
        <span className="badge sev-high" title="the detector last reported an older version than the approved one">
          mismatch
        </span>
      )}
    </span>
  );
}

export default function RulesPage() {
  const { data, error, loading, reload } = useLoad(() => api.listRules(), "rules");

  return (
    <section>
      <h1>Detection rules</h1>
      <p className="muted">
        Editing a rule is a change request: it is backtested on past events, a different manager must approve it, and only then does
        the new version become active.
      </p>
      <ErrorBanner message={error} />
      <Loading loading={loading && !data} />
      {data && (
        <>
          <SyncBanner sync={data.sync} onChanged={reload} />
          {data.summary.disabled > 0 && (
            <p className="error-banner" role="alert">
              {data.summary.disabled} rule{data.summary.disabled === 1 ? " is" : "s are"} disabled: detection coverage gap.
            </p>
          )}
          <table aria-label="Rules">
            <thead>
              <tr>
                <th>Rule</th>
                <th>Title</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Approved version</th>
                <th>Detector last reported</th>
                <th>Pending change</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((r) => (
                <tr key={r.rule_id} className={r.coverage_gap ? "gap" : undefined}>
                  <td>
                    <Link to={`/rules/${r.rule_id}`}>{r.rule_id}</Link>
                    <div className="muted small">{r.kind === "chain" ? "chain" : "single event"}</div>
                  </td>
                  <td>{r.title}</td>
                  <td>
                    <SeverityBadge severity={r.severity} />
                  </td>
                  <td>
                    <span className={`badge ${r.coverage_gap ? "sev-critical" : "status-resolved"}`}>{r.status_label}</span>
                  </td>
                  <td>
                    v{r.active_version}
                    <div className="muted small">
                      {r.created_by === "system" ? "initial" : `by ${r.created_by}`}
                      {r.activated_at ? `, ${formatTime(r.activated_at)}` : ""}
                    </div>
                  </td>
                  <td>
                    <DetectorCell rule={r} />
                  </td>
                  <td>
                    {r.pending_change_id ? <Link to="/changes">change #{r.pending_change_id}</Link> : <span className="muted">—</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </section>
  );
}
