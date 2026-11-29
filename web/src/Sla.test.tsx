import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { SlaBadge, SlaLine, SlaSummaryLine, currentMetric, formatDuration } from "./Sla";
import type { IncidentSla, SlaMetric, SlaSummary } from "./types";

function metric(over: Partial<SlaMetric> = {}): SlaMetric {
  return {
    status: "on_track",
    target_minutes: 15,
    due_at: "2024-05-02T10:15:00Z",
    done_at: null,
    elapsed_seconds: 300,
    ...over,
  };
}

function sla(ack: Partial<SlaMetric>, resolve: Partial<SlaMetric> = {}): IncidentSla {
  return { acknowledge: metric(ack), resolve: metric({ target_minutes: 240, due_at: "2024-05-02T14:00:00Z", ...resolve }) };
}

describe("formatDuration", () => {
  it.each([
    [45, "45s"],
    [720, "12m"],
    [3600, "1h"],
    [11100, "3h 5m"],
    [86400 * 2 + 3600 * 4, "2d 4h"],
    [86400 * 7, "7d"],
  ])("%i seconds -> %s", (seconds, text) => {
    expect(formatDuration(seconds)).toBe(text);
  });
});

describe("SlaBadge", () => {
  it("shows the acknowledge metric until the incident is acknowledged", () => {
    render(<SlaBadge sla={sla({ status: "breached" })} />);
    expect(screen.getByText("ack breached")).toHaveClass("badge", "sla-breached");
  });

  it("switches to the resolve metric once acknowledged", () => {
    const s = sla({ status: "met", done_at: "2024-05-02T10:05:00Z" }, { status: "at_risk" });
    expect(currentMetric(s)[0]).toBe("resolve");
    render(<SlaBadge sla={s} />);
    expect(screen.getByText("resolve at risk")).toHaveClass("sla-at_risk");
  });

  it("copes with incidents without SLA data", () => {
    render(<SlaBadge />);
    expect(screen.getByText("—")).toBeInTheDocument();
  });
});

describe("SlaLine", () => {
  it("describes a met metric with the time it took", () => {
    render(<SlaLine name="acknowledge" metric={metric({ status: "met", done_at: "2024-05-02T10:12:00Z", elapsed_seconds: 720 })} />);
    expect(screen.getByTestId("sla-acknowledge")).toHaveTextContent("met: done in 12m (target 15m)");
  });

  it("shows time left for an open metric", () => {
    render(<SlaLine name="resolve" metric={metric({ status: "at_risk", target_minutes: 240, elapsed_seconds: 200 * 60 })} />);
    expect(screen.getByTestId("sla-resolve")).toHaveTextContent("at risk: due 2024-05-02 10:15:00Z, 40m left (target 4h)");
  });

  it("shows when a breached open metric was due", () => {
    render(<SlaLine name="acknowledge" metric={metric({ status: "breached", elapsed_seconds: 1800 })} />);
    expect(screen.getByTestId("sla-acknowledge")).toHaveTextContent("breached: was due 2024-05-02 10:15:00Z");
  });
});

describe("SlaSummaryLine", () => {
  it("sums breaches and risks across both metrics and shows medians", () => {
    const counts = (o: object) => ({ met: 0, breached: 0, at_risk: 0, on_track: 0, median_minutes: null, ...o });
    const summary = {
      targets: { acknowledge_minutes: {}, resolve_minutes: {} },
      groups: {
        all: {
          incidents: 5,
          acknowledge: counts({ breached: 2, at_risk: 1, median_minutes: 12 }),
          resolve: counts({ breached: 1, median_minutes: null }),
        },
      },
    } as unknown as SlaSummary;
    render(<SlaSummaryLine summary={summary} />);
    const line = screen.getByTestId("sla-summary");
    expect(line).toHaveTextContent("SLA (5 incidents): 3 breached 1 at risk");
    expect(line).toHaveTextContent("median time to acknowledge 12m · median time to resolve n/a");
  });
});
