import { formatTime } from "./components";
import type { IncidentSla, SlaMetric, SlaSummary } from "./types";

const LABEL: Record<SlaMetric["status"], string> = {
  met: "met",
  breached: "breached",
  at_risk: "at risk",
  on_track: "on track",
};

/** "45s", "12m", "3h 5m", "2d 4h". */
export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${Math.max(0, Math.round(seconds))}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return minutes % 60 ? `${hours}h ${minutes % 60}m` : `${hours}h`;
  const days = Math.floor(hours / 24);
  return hours % 24 ? `${days}d ${hours % 24}h` : `${days}d`;
}

/** The metric that matters now: acknowledge until it is done, then resolve. */
export function currentMetric(sla: IncidentSla): ["acknowledge" | "resolve", SlaMetric] {
  return sla.acknowledge.done_at ? ["resolve", sla.resolve] : ["acknowledge", sla.acknowledge];
}

export function SlaBadge({ sla }: { sla?: IncidentSla }) {
  if (!sla) return <span className="muted">—</span>;
  const [name, metric] = currentMetric(sla);
  const short = name === "acknowledge" ? "ack" : "resolve";
  return (
    <span
      className={`badge sla-${metric.status}`}
      title={`${name}: target ${formatDuration(metric.target_minutes * 60)}, due ${formatTime(metric.due_at)}`}
    >
      {short} {LABEL[metric.status]}
    </span>
  );
}

/** One line per metric for the incident detail screen. */
export function SlaLine({ name, metric }: { name: string; metric: SlaMetric }) {
  const target = formatDuration(metric.target_minutes * 60);
  let text: string;
  if (metric.done_at) {
    text = `${metric.status === "met" ? "met" : "breached"}: done in ${formatDuration(metric.elapsed_seconds)} (target ${target})`;
  } else if (metric.status === "breached") {
    text = `breached: was due ${formatTime(metric.due_at)} (target ${target})`;
  } else {
    const left = metric.target_minutes * 60 - metric.elapsed_seconds;
    text = `${LABEL[metric.status]}: due ${formatTime(metric.due_at)}, ${formatDuration(left)} left (target ${target})`;
  }
  return (
    <span data-testid={`sla-${name}`}>
      <span className={`badge sla-${metric.status}`}>{LABEL[metric.status]}</span> {text}
    </span>
  );
}

/** One-line SLA summary above the incidents table (all incidents, all severities). */
export function SlaSummaryLine({ summary }: { summary: SlaSummary }) {
  const all = summary.groups.all;
  const breached = all.acknowledge.breached + all.resolve.breached;
  const atRisk = all.acknowledge.at_risk + all.resolve.at_risk;
  const median = (m: number | null) => (m === null ? "n/a" : formatDuration(m * 60));
  return (
    <p className="sla-summary" data-testid="sla-summary">
      <strong>SLA</strong> ({all.incidents} incidents): <span className="badge sla-breached">{breached} breached</span>{" "}
      <span className="badge sla-at_risk">{atRisk} at risk</span> · median time to acknowledge{" "}
      {median(all.acknowledge.median_minutes)} · median time to resolve {median(all.resolve.median_minutes)}
    </p>
  );
}
