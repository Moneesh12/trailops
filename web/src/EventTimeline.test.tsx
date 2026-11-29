import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { EventTimeline } from "./EventTimeline";
import type { IncidentEvent } from "./types";

function ev(name: string, time: string, rank: number | null, id = name): IncidentEvent {
  return {
    event_id: id,
    event_time: time,
    event_name: name,
    event_source: "iam.amazonaws.com",
    source_ip: "198.51.100.23",
    user_agent: "aws-cli",
    arrival_rank: rank,
  };
}

// C1 from scenario_attack.json: happened CreateUser -> Attach -> Key, arrived Attach, Key, CreateUser.
const C1 = [
  ev("CreateUser", "2024-05-02T10:00:00Z", 3),
  ev("AttachUserPolicy", "2024-05-02T10:05:00Z", 1),
  ev("CreateAccessKey", "2024-05-02T10:10:00Z", 2),
];

function names() {
  return within(screen.getByRole("list", { name: "Event timeline" }))
    .getAllByRole("listitem")
    .map((li) => li.querySelector("strong")?.textContent);
}

describe("EventTimeline", () => {
  it("shows event-time order by default and explains the late event", () => {
    render(<EventTimeline events={C1} completedBy="CreateUser" />);
    expect(names()).toEqual(["CreateUser", "AttachUserPolicy", "CreateAccessKey"]);
    const note = screen.getByTestId("order-explanation");
    expect(note).toHaveTextContent("Delivered out of order");
    expect(note).toHaveTextContent("when CreateUser arrived: it happened 1st but arrived 3rd");
    const first = screen.getAllByRole("listitem")[0];
    expect(first).toHaveClass("late");
    expect(within(first).getByText("late")).toBeInTheDocument();
    expect(within(first).getByText("completed the chain")).toBeInTheDocument();
    expect(within(first).getByText("arrived 3rd")).toBeInTheDocument();
  });

  it("switches to arrival order", async () => {
    render(<EventTimeline events={C1} completedBy="CreateUser" />);
    await userEvent.click(screen.getByRole("button", { name: "By arrival" }));
    expect(screen.getByRole("button", { name: "By arrival" })).toHaveAttribute("aria-pressed", "true");
    expect(names()).toEqual(["AttachUserPolicy", "CreateAccessKey", "CreateUser"]);
    await userEvent.click(screen.getByRole("button", { name: "By event time" }));
    expect(names()).toEqual(["CreateUser", "AttachUserPolicy", "CreateAccessKey"]);
  });

  it("says so when events arrived in order", () => {
    const inOrder = [ev("CreateAccessKey", "2024-05-02T10:00:00Z", 1), ev("StopLogging", "2024-05-02T10:05:00Z", 2)];
    render(<EventTimeline events={inOrder} completedBy="StopLogging" />);
    expect(screen.getByTestId("order-explanation")).toHaveTextContent("Events arrived in the order they happened.");
    expect(screen.queryByText("late")).not.toBeInTheDocument();
  });

  it("degrades gracefully when arrival order was not recorded", () => {
    const legacy = C1.map((e) => ({ ...e, arrival_rank: null }));
    render(<EventTimeline events={legacy} completedBy={null} />);
    expect(screen.queryByRole("group", { name: "Timeline order" })).not.toBeInTheDocument();
    expect(screen.getByText("Arrival order was not recorded for this incident.")).toBeInTheDocument();
    expect(names()).toEqual(["CreateUser", "AttachUserPolicy", "CreateAccessKey"]);
  });

  it("keeps single-event incidents simple", () => {
    render(<EventTimeline events={[ev("ConsoleLogin", "2024-05-01T09:00:00Z", 1)]} completedBy="ConsoleLogin" />);
    expect(screen.queryByRole("group", { name: "Timeline order" })).not.toBeInTheDocument();
    expect(screen.queryByTestId("order-explanation")).not.toBeInTheDocument();
    expect(screen.queryByText("completed the chain")).not.toBeInTheDocument();
  });
});
