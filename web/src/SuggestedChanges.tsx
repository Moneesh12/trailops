import { Link } from "react-router-dom";

import type { IncidentChangeRef, SuggestedChange } from "./types";

// A change in one of these states already covers the key; a rejected/failed one can be proposed again.
const OPEN_STATES = new Set(["proposed", "approved", "executed"]);

/**
 * Suggested remediations derived from the incident's events. "Use suggestion" only fills the form;
 * the analyst still reviews and submits, and a second person must approve.
 */
export function SuggestedChanges({
  suggestions,
  changes,
  onUse,
}: {
  suggestions: SuggestedChange[];
  changes: IncidentChangeRef[];
  onUse: (suggestion: SuggestedChange) => void;
}) {
  if (suggestions.length === 0 && changes.length === 0) return null;
  return (
    <div className="suggestions">
      {suggestions.length > 0 && (
        <ul aria-label="Suggested changes">
          {suggestions.map((s) => {
            const existing = changes.find(
              (c) => c.target_access_key_id === s.target_access_key_id && OPEN_STATES.has(c.status),
            );
            return (
              <li key={s.target_access_key_id}>
                <div>
                  <strong>Suggested:</strong> deactivate <span className="mono">{s.target_access_key_id}</span> of{" "}
                  <span className="mono">{s.target_user}</span>
                </div>
                <div className="muted small">{s.reason}</div>
                {existing ? (
                  <div className="small">
                    Already covered by <Link to="/changes">change #{existing.id}</Link> ({existing.status}).
                  </div>
                ) : (
                  <button type="button" onClick={() => onUse(s)} aria-label={`Use suggestion for ${s.target_access_key_id}`}>
                    Use suggestion
                  </button>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {changes.length > 0 && (
        <p className="small" data-testid="incident-changes">
          Changes for this incident:{" "}
          {changes.map((c, i) => (
            <span key={c.id}>
              {i > 0 && ", "}
              <Link to="/changes">
                #{c.id} {c.target_access_key_id}
              </Link>{" "}
              ({c.status})
            </span>
          ))}
        </p>
      )}
    </div>
  );
}
