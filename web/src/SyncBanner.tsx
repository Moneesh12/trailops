import { useState } from "react";

import { api } from "./api";
import { useAuth } from "./auth";
import { formatTime } from "./components";
import { errorMessage } from "./hooks";
import type { SyncStatus } from "./types";

const LABEL: Record<SyncStatus["state"], string> = {
  bundled: "bundled rules",
  in_sync: "in sync",
  awaiting_report: "published, awaiting a report",
  mismatch: "mismatch",
  publish_failed: "publish failed",
  not_published: "not published",
};

/**
 * Approved rules vs published vs what the detector last reported (from the ruleset hash in incident messages).
 * Managers can (re)publish the approved ruleset; that is safe to repeat.
 */
export function SyncBanner({ sync, onChanged }: { sync: SyncStatus; onChanged: () => void }) {
  const { user } = useAuth();
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function publish() {
    setError(null);
    if (!reason.trim()) {
      setError("A reason is required to publish.");
      return;
    }
    setBusy(true);
    try {
      const result = await api.publishRules(reason.trim());
      if (result.publication.status === "failed") setError(`Publish failed: ${result.publication.error}`);
      else setReason("");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className={`sync-banner ${sync.warning ? "warn" : "ok"}`} role={sync.warning ? "alert" : "status"} data-testid="sync-banner">
      <div>
        <strong>Rules sync: {LABEL[sync.state]}.</strong> {sync.message}
      </div>
      <div className="muted small">
        Approved ruleset <span className="mono">{sync.active_hash.slice(0, 12)}</span>
        {sync.publication && (
          <>
            {" "}
            · last publish {sync.publication.status} {formatTime(sync.publication.created_at)}
          </>
        )}
        {sync.detector ? (
          <>
            {" "}
            · detector last reported <span className="mono">{sync.detector.ruleset_hash.slice(0, 12)}</span> (
            {sync.detector.rule_id} v{sync.detector.rule_version ?? "?"}, {formatTime(sync.detector.created_at)})
          </>
        ) : (
          " · the detector has not reported a ruleset yet"
        )}
      </div>
      {user?.role === "manager" && (
        <div className="publish-row">
          <input
            aria-label="Reason to publish"
            placeholder="Reason (required)"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
          <button type="button" onClick={() => void publish()} disabled={busy}>
            {sync.state === "publish_failed" || sync.state === "not_published" ? "Retry publish" : "Re-publish"}
          </button>
        </div>
      )}
      {error && (
        <div role="alert" className="error-banner">
          {error}
        </div>
      )}
    </div>
  );
}
