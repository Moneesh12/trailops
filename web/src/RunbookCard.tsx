import type { Runbook } from "./types";

/** Splits "In TrailOps: ..." / "Manual: ..." prefixes into a badge. */
function Step({ text }: { text: string }) {
  const match = /^(In TrailOps|Manual):\s*(.*)$/.exec(text);
  if (!match) return <>{text}</>;
  const inApp = match[1] === "In TrailOps";
  return (
    <>
      <span className={`badge ${inApp ? "status-new" : ""}`}>{inApp ? "in TrailOps" : "manual"}</span> {match[2]}
    </>
  );
}

/** Analyst guidance for the incident's rule (generic, from the rule YAML). */
export function RunbookCard({ runbook }: { runbook: Runbook | null }) {
  if (!runbook) return null;
  return (
    <section className="card runbook" aria-label="Runbook">
      <h2>Runbook</h2>
      <p>{runbook.summary}</p>
      <h3>Triage</h3>
      <ol aria-label="Triage steps">
        {runbook.triage.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ol>
      <h3>Containment</h3>
      <ol aria-label="Containment steps">
        {runbook.containment.map((step) => (
          <li key={step}>
            <Step text={step} />
          </li>
        ))}
      </ol>
      {runbook.false_positives.length > 0 && (
        <>
          <h3>Common false positives</h3>
          <ul aria-label="Common false positives">
            {runbook.false_positives.map((fp) => (
              <li key={fp}>{fp}</li>
            ))}
          </ul>
        </>
      )}
      <p className="muted small">Generic guidance; follow your organisation&apos;s own procedures where they differ.</p>
    </section>
  );
}
