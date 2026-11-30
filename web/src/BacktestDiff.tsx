import { SeverityBadge, formatTime } from "./components";
import type { Backtest, BacktestBucket, BacktestExample } from "./types";

const BUCKETS: { key: BacktestBucket; label: string; hint: string }[] = [
  { key: "added", label: "Added", hint: "new incidents the proposed rule would create" },
  { key: "removed", label: "Removed", hint: "incidents the current rule creates but the proposed one would not" },
  { key: "changed", label: "Changed", hint: "same incident, different severity or events" },
  { key: "unchanged", label: "Unchanged", hint: "identical under both rules" },
];

function shortHash(hash: string): string {
  return hash.slice(0, 12);
}

function Example({ example }: { example: BacktestExample }) {
  return (
    <li>
      <SeverityBadge severity={example.severity} /> <strong>{example.rule_id}</strong> {example.title}
      <div className="muted small">
        {example.principal_arn.split("/").pop() || "(no principal)"} · {formatTime(example.first_event_time)} ·{" "}
        {example.events.join(" → ")}
      </div>
      {example.changes && example.changes.length > 0 && <div className="small">{example.changes.join("; ")}</div>}
    </li>
  );
}

/** Result of a backtest: counts, per-rule breakdown, examples, and the corpus / ruleset hashes it ran on. */
export function BacktestDiff({ backtest }: { backtest: Backtest }) {
  const { counts, corpus } = backtest;
  const affected = Object.entries(backtest.by_rule).filter(
    ([, c]) => c.added > 0 || c.removed > 0 || c.changed > 0,
  );
  return (
    <div className="backtest" aria-label="Backtest result">
      <p className="backtest-summary" data-testid="backtest-summary">
        Current rules: <strong>{counts.current}</strong> incidents · proposed rules: <strong>{counts.proposed}</strong>{" "}
        incidents
      </p>
      <ul className="diff-counts" aria-label="Backtest counts">
        {BUCKETS.map((b) => (
          <li key={b.key} className={`diff-${b.key}`} title={b.hint}>
            <span className="diff-n">{counts[b.key]}</span> {b.label.toLowerCase()}
          </li>
        ))}
      </ul>
      <p className="muted small">
        Corpus: {corpus.files} files, {corpus.events} events ({corpus.skipped} records skipped) · corpus{" "}
        <span className="mono" title={backtest.corpus_hash}>
          {shortHash(backtest.corpus_hash)}
        </span>{" "}
        · current rules{" "}
        <span className="mono" title={backtest.current_hash}>
          {shortHash(backtest.current_hash)}
        </span>{" "}
        · proposed rules{" "}
        <span className="mono" title={backtest.proposed_hash}>
          {shortHash(backtest.proposed_hash)}
        </span>{" "}
        · run by {backtest.ran_by} at {formatTime(backtest.ran_at)}
      </p>
      {affected.length > 0 && (
        <table aria-label="Backtest per rule">
          <thead>
            <tr>
              <th>Rule</th>
              <th>Added</th>
              <th>Removed</th>
              <th>Changed</th>
            </tr>
          </thead>
          <tbody>
            {affected.map(([ruleId, c]) => (
              <tr key={ruleId}>
                <td>{ruleId}</td>
                <td>{c.added}</td>
                <td>{c.removed}</td>
                <td>{c.changed}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {BUCKETS.map((b) =>
        backtest.examples[b.key].length > 0 ? (
          <details key={b.key} open={b.key !== "unchanged"}>
            <summary>
              {b.label} ({counts[b.key]}
              {counts[b.key] > backtest.examples[b.key].length ? `, first ${backtest.examples[b.key].length} shown` : ""}
              )
            </summary>
            <ul className="examples">
              {backtest.examples[b.key].map((ex) => (
                <Example key={`${ex.rule_id}-${ex.dedupe_key}`} example={ex} />
              ))}
            </ul>
          </details>
        ) : null,
      )}
      {counts.added === 0 && counts.removed === 0 && counts.changed === 0 && (
        <p className="notice" role="status">
          No difference on this corpus. That does not prove the change is safe: the corpus only holds past events.
        </p>
      )}
    </div>
  );
}
