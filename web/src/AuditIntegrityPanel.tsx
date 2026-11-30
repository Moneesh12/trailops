import { useState } from "react";

import { api } from "./api";
import { ErrorBanner, formatTime } from "./components";
import { useLoad } from "./hooks";
import type { AuditIntegrity, IntegrityProblem } from "./types";

const PROBLEM_LABEL: Record<IntegrityProblem, string> = {
  hash_mismatch: "hash mismatch: the entry was edited",
  broken_link: "broken link: an earlier entry was changed",
  missing_entry: "missing entry: it was deleted",
  anchor_mismatch: "anchor mismatch: the chain was rewritten",
};

function shortHash(hash: string | null): string {
  return hash ? `${hash.slice(0, 12)}…` : "—";
}

function Summary({ result }: { result: AuditIntegrity }) {
  if (result.valid) {
    return (
      <>
        <p>
          <span className="badge status-executed">Valid</span>{" "}
          {result.entries_checked === 0
            ? "The audit log is empty."
            : `${result.entries_checked} entries checked, ${result.anchors_checked} anchor(s) matched.`}
        </p>
        {result.head_seq !== null && (
          <p className="muted small">
            Head: entry #{result.head_seq}, hash <code title={result.head_hash ?? ""}>{shortHash(result.head_hash)}</code>
          </p>
        )}
      </>
    );
  }
  return (
    <>
      <p>
        <span className="badge status-failed">Tampered</span>{" "}
        <strong>
          Entry #{result.first_bad_seq}: {result.problem ? PROBLEM_LABEL[result.problem] : "unknown problem"}
        </strong>
      </p>
      {result.detail && <p className="small">{result.detail}</p>}
      <p className="muted small">
        Entries before #{result.first_bad_seq} are intact. Treat this as a security incident; see the runbook
        (&quot;Audit integrity check failed&quot;).
      </p>
    </>
  );
}

/** Walks the hash-chained audit log on the server and shows whether any entry was changed or deleted. */
export default function AuditIntegrityPanel() {
  const [run, setRun] = useState(0);
  const { data, error, loading } = useLoad(() => api.verifyAudit(), String(run));

  return (
    <section className="card" aria-label="Audit integrity">
      <h2>Audit integrity</h2>
      <p className="muted small">
        Every entry stores a SHA-256 hash of itself and of the entry before it, and the latest hash is copied
        outside the database. Editing, deleting or rewriting history breaks the chain.
      </p>
      <ErrorBanner message={error} />
      {data && <Summary result={data} />}
      {data?.warning && <p className="small">⚠ {data.warning}</p>}
      <p className="small">
        <button type="button" onClick={() => setRun((n) => n + 1)} disabled={loading}>
          {loading ? "Verifying…" : "Verify now"}
        </button>{" "}
        {data && <span className="muted">Checked {formatTime(data.checked_at)}</span>}
      </p>
    </section>
  );
}
