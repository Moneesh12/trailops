import { useState } from "react";

import { formatTime } from "./components";
import type { IncidentEvent } from "./types";

type Order = "event" | "arrival";

function ordinal(n: number): string {
  const suffix = n % 100 >= 11 && n % 100 <= 13 ? "th" : ({ 1: "st", 2: "nd", 3: "rd" } as Record<number, string>)[n % 10] ?? "th";
  return `${n}${suffix}`;
}

/**
 * Event timeline that can be read by event time (when it happened) or by arrival (when the detector received it),
 * and explains out-of-order delivery. ``events`` must be in event-time order (as the API returns them).
 */
export function EventTimeline({ events, completedBy }: { events: IncidentEvent[]; completedBy: string | null }) {
  const [order, setOrder] = useState<Order>("event");
  const hasArrival = events.length > 0 && events.every((e) => e.arrival_rank !== null && e.arrival_rank !== undefined);

  const timeRank = new Map(events.map((e, i) => [e.event_id, i + 1]));
  // An event is "late" when something that happened after it was received before it.
  const late = new Set(
    hasArrival
      ? events
          .filter((e, i) => events.slice(i + 1).some((later) => (later.arrival_rank ?? 0) < (e.arrival_rank ?? 0)))
          .map((e) => e.event_id)
      : [],
  );
  const outOfOrder = late.size > 0;
  const completing = events.find((e) => e.event_id === completedBy);
  const shown =
    order === "arrival" && hasArrival
      ? [...events].sort((a, b) => (a.arrival_rank ?? 0) - (b.arrival_rank ?? 0))
      : events;

  return (
    <div className="timeline-wrap">
      {hasArrival && events.length > 1 && (
        <div className="segmented" role="group" aria-label="Timeline order">
          <button type="button" aria-pressed={order === "event"} onClick={() => setOrder("event")}>
            By event time
          </button>
          <button type="button" aria-pressed={order === "arrival"} onClick={() => setOrder("arrival")}>
            By arrival
          </button>
        </div>
      )}

      {hasArrival && events.length > 1 && (
        <p className={outOfOrder ? "explain warn" : "explain"} data-testid="order-explanation">
          {outOfOrder ? (
            <>
              <strong>Delivered out of order.</strong> CloudTrail sent these events in a different order than they
              happened. The detector keeps them by event time, so the chain was still detected
              {completing && timeRank.get(completing.event_id) && completing.arrival_rank ? (
                <>
                  {" "}
                  when <strong>{completing.event_name}</strong> arrived: it happened{" "}
                  {ordinal(timeRank.get(completing.event_id)!)} but arrived {ordinal(completing.arrival_rank)}.
                </>
              ) : (
                "."
              )}
            </>
          ) : (
            <>Events arrived in the order they happened.</>
          )}
        </p>
      )}
      {!hasArrival && events.length > 1 && (
        <p className="muted small">Arrival order was not recorded for this incident.</p>
      )}

      <ol className="timeline" aria-label="Event timeline">
        {shown.map((ev) => (
          <li key={ev.event_id} className={late.has(ev.event_id) ? "late" : undefined}>
            <time>{formatTime(ev.event_time)}</time> <strong>{ev.event_name}</strong>
            <span className="muted">
              {" "}
              {ev.event_source} · {ev.source_ip || "no ip"}
            </span>{" "}
            {hasArrival && <span className="badge">arrived {ordinal(ev.arrival_rank!)}</span>}{" "}
            {late.has(ev.event_id) && <span className="badge sev-high">late</span>}{" "}
            {ev.event_id === completedBy && events.length > 1 && (
              <span className="badge status-resolved">completed the chain</span>
            )}
          </li>
        ))}
      </ol>
    </div>
  );
}
