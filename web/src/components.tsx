import type { ReactNode } from "react";

import type { Technique } from "./types";

export function formatTime(value: string | null | undefined): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`badge sev-${severity}`}>{severity}</span>;
}

export function StatusBadge({ status }: { status: string }) {
  return <span className={`badge status-${status}`}>{status.replace(/_/g, " ")}</span>;
}

export function ErrorBanner({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <div role="alert" className="error-banner">
      {message}
    </div>
  );
}

export function Loading({ loading }: { loading: boolean }) {
  return loading ? <p className="muted">Loading…</p> : null;
}

export function Pager({
  page,
  pageSize,
  total,
  onPage,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (page: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <div className="pager">
      <button type="button" disabled={page <= 1} onClick={() => onPage(page - 1)}>
        Previous
      </button>
      <span>
        Page {page} of {pages} ({total} total)
      </span>
      <button type="button" disabled={page >= pages} onClick={() => onPage(page + 1)}>
        Next
      </button>
    </div>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
    </label>
  );
}

/** ATT&CK technique links (opens attack.mitre.org in a new tab). */
export function TechniqueList({ techniques }: { techniques: Technique[] }) {
  if (techniques.length === 0) return <span className="muted">none mapped</span>;
  return (
    <ul className="techniques" aria-label="MITRE ATT&CK techniques">
      {techniques.map((t) => (
        <li key={t.id}>
          <a href={t.url} target="_blank" rel="noopener noreferrer" title={t.tactics.join(", ")}>
            <span className="mono">{t.id}</span> {t.name}
          </a>{" "}
          <span className="muted small">({t.tactics.join(", ")})</span>
        </li>
      ))}
    </ul>
  );
}
