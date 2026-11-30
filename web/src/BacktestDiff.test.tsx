import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { BacktestDiff } from "./BacktestDiff";
import { backtest } from "./test-utils";

describe("BacktestDiff", () => {
  it("shows current vs proposed totals and the four counts", () => {
    render(<BacktestDiff backtest={backtest()} />);
    expect(screen.getByTestId("backtest-summary")).toHaveTextContent(
      "Current rules: 16 incidents · proposed rules: 16 incidents",
    );
    const counts = within(screen.getByRole("list", { name: "Backtest counts" })).getAllByRole("listitem");
    expect(counts.map((li) => li.textContent)).toEqual(["0 added", "0 removed", "4 changed", "12 unchanged"]);
  });

  it("lists changed examples with what changed, and the per-rule table", () => {
    render(<BacktestDiff backtest={backtest()} />);
    expect(screen.getByText("severity: medium -> critical")).toBeInTheDocument();
    expect(screen.getByText(/compromised-admin/)).toBeInTheDocument();
    const table = screen.getByRole("table", { name: "Backtest per rule" });
    expect(within(table).getByRole("row", { name: /R4 0 0 4/ })).toBeInTheDocument();
  });

  it("shows corpus info and short hashes with the full hash on hover", () => {
    render(<BacktestDiff backtest={backtest()} />);
    expect(screen.getByText(/9 files, 25 events \(5 records skipped\)/)).toBeInTheDocument();
    expect(screen.getByText("a".repeat(12))).toHaveAttribute("title", "a".repeat(64));
    expect(screen.getByText("b".repeat(12))).toBeInTheDocument();
  });

  it("says when examples are truncated", () => {
    const many = backtest({ counts: { current: 30, proposed: 30, added: 0, removed: 0, changed: 25, unchanged: 5 } });
    render(<BacktestDiff backtest={many} />);
    expect(screen.getByText(/Changed \(25, first 1 shown\)/)).toBeInTheDocument();
  });

  it("warns that no difference does not prove safety", () => {
    const none = backtest({
      counts: { current: 4, proposed: 4, added: 0, removed: 0, changed: 0, unchanged: 4 },
      by_rule: {},
      examples: { added: [], removed: [], changed: [], unchanged: [] },
    });
    render(<BacktestDiff backtest={none} />);
    expect(screen.getByRole("status")).toHaveTextContent("No difference on this corpus");
    expect(screen.queryByRole("table", { name: "Backtest per rule" })).not.toBeInTheDocument();
  });

  it("shows added and removed incidents", () => {
    const ex = backtest().examples.changed[0];
    const b = backtest({
      counts: { current: 1, proposed: 1, added: 1, removed: 1, changed: 0, unchanged: 0 },
      examples: {
        added: [{ ...ex, changes: undefined, title: "New one" }],
        removed: [{ ...ex, changes: undefined, title: "Gone" }],
        changed: [],
        unchanged: [],
      },
    });
    render(<BacktestDiff backtest={b} />);
    expect(screen.getByText("New one")).toBeInTheDocument();
    expect(screen.getByText("Gone")).toBeInTheDocument();
    expect(screen.getByText("Added (1)")).toBeInTheDocument();
    expect(screen.getByText("Removed (1)")).toBeInTheDocument();
  });
});
