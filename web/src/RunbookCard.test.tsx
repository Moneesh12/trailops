import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { RunbookCard } from "./RunbookCard";

const runbook = {
  summary: "Within 30 minutes the same principal created an admin user with an access key.",
  triage: ["Check for approved provisioning.", "List what the new key did."],
  containment: [
    "In TrailOps: use the suggested change to deactivate the new access key.",
    "Manual: detach AdministratorAccess from the new user.",
  ],
  false_positives: ["Bootstrap scripts."],
};

describe("RunbookCard", () => {
  it("shows summary, ordered triage and containment steps and false positives", () => {
    render(<RunbookCard runbook={runbook} />);
    const card = screen.getByRole("region", { name: "Runbook" });
    expect(card).toHaveTextContent(runbook.summary);
    const triage = within(screen.getByRole("list", { name: "Triage steps" })).getAllByRole("listitem");
    expect(triage.map((li) => li.textContent)).toEqual(runbook.triage);
    expect(within(screen.getByRole("list", { name: "Common false positives" })).getByText("Bootstrap scripts.")).toBeInTheDocument();
  });

  it("marks where each containment step happens", () => {
    render(<RunbookCard runbook={runbook} />);
    const steps = within(screen.getByRole("list", { name: "Containment steps" })).getAllByRole("listitem");
    expect(within(steps[0]).getByText("in TrailOps")).toHaveClass("badge");
    expect(steps[0]).toHaveTextContent("use the suggested change to deactivate the new access key.");
    expect(steps[0]).not.toHaveTextContent("In TrailOps:");
    expect(within(steps[1]).getByText("manual")).toHaveClass("badge");
  });

  it("omits the false-positive list when there is none, and renders nothing without a runbook", () => {
    const { rerender, container } = render(<RunbookCard runbook={{ ...runbook, false_positives: [] }} />);
    expect(screen.queryByRole("list", { name: "Common false positives" })).not.toBeInTheDocument();
    rerender(<RunbookCard runbook={null} />);
    expect(container).toBeEmptyDOMElement();
  });
});
