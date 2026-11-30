import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "../api";
import { backtest, change, page, renderWithRouter } from "../test-utils";
import type { Role } from "../types";
import ChangesPage from "./ChangesPage";

const mocks = vi.hoisted(() => ({
  listChanges: vi.fn(),
  approveChange: vi.fn(),
  rejectChange: vi.fn(),
  rerunChangeBacktest: vi.fn(),
  user: { username: "manager1", role: "manager" as Role },
}));

vi.mock("../api", async (importOriginal) => {
  const original = await importOriginal<typeof import("../api")>();
  return {
    ...original,
    api: {
      ...original.api,
      listChanges: mocks.listChanges,
      approveChange: mocks.approveChange,
      rejectChange: mocks.rejectChange,
      rerunChangeBacktest: mocks.rerunChangeBacktest,
    },
  };
});
vi.mock("../auth", () => ({ useAuth: () => ({ user: mocks.user, login: vi.fn(), logout: vi.fn() }) }));

function asUser(username: string, role: Role) {
  mocks.user = { username, role };
}

describe("ChangesPage approvals", () => {
  beforeEach(() => {
    mocks.listChanges.mockReset().mockResolvedValue(page([change()]));
    mocks.approveChange.mockReset();
    mocks.rejectChange.mockReset();
    mocks.rerunChangeBacktest.mockReset();
    asUser("manager1", "manager");
  });

  it("shows Approve and Reject to managers", async () => {
    renderWithRouter(<ChangesPage />);
    expect(await screen.findByRole("button", { name: "Approve change 7" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Reject change 7" })).toBeEnabled();
  });

  it("hides Approve and Reject from analysts", async () => {
    asUser("analyst2", "analyst");
    renderWithRouter(<ChangesPage />);
    await screen.findByText("backup-svc", { exact: false });
    expect(screen.queryByRole("button", { name: /Approve change/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Reject change/ })).not.toBeInTheDocument();
  });

  it("shows no decision buttons for changes that are no longer proposed", async () => {
    mocks.listChanges.mockResolvedValue(
      page([change({ status: "executed", decided_by: "manager1", decision_reason: "ok", result: "FAKE: deactivated" })]),
    );
    renderWithRouter(<ChangesPage />);
    expect(await screen.findByText(/FAKE: deactivated/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Approve change/ })).not.toBeInTheDocument();
  });

  it("disables the buttons on a manager's own proposal (four-eyes)", async () => {
    mocks.listChanges.mockResolvedValue(page([change({ proposed_by: "manager1" })]));
    renderWithRouter(<ChangesPage />);
    expect(await screen.findByRole("button", { name: "Approve change 7" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Reject change 7" })).toBeDisabled();
    expect(screen.getByText(/another manager must decide/)).toBeInTheDocument();
  });

  it("requires a reason before approving", async () => {
    renderWithRouter(<ChangesPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Approve change 7" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("A reason is required.");
    expect(mocks.approveChange).not.toHaveBeenCalled();
  });

  it("approves with the reason and reloads", async () => {
    mocks.approveChange.mockResolvedValue(change({ status: "executed" }));
    renderWithRouter(<ChangesPage />);
    await userEvent.type(await screen.findByLabelText("Reason for change 7"), "confirmed malicious");
    await userEvent.click(screen.getByRole("button", { name: "Approve change 7" }));
    await vi.waitFor(() => expect(mocks.approveChange).toHaveBeenCalledWith(7, "confirmed malicious"));
    await vi.waitFor(() => expect(mocks.listChanges).toHaveBeenCalledTimes(2));
  });

  it("rejects with the reason", async () => {
    mocks.rejectChange.mockResolvedValue(change({ status: "rejected" }));
    renderWithRouter(<ChangesPage />);
    await userEvent.type(await screen.findByLabelText("Reason for change 7"), "not needed");
    await userEvent.click(screen.getByRole("button", { name: "Reject change 7" }));
    await vi.waitFor(() => expect(mocks.rejectChange).toHaveBeenCalledWith(7, "not needed"));
  });

  it("shows the server's error when approval is refused", async () => {
    mocks.approveChange.mockRejectedValue(new ApiError(403, "four_eyes_violation", "you cannot approve or reject your own change"));
    renderWithRouter(<ChangesPage />);
    await userEvent.type(await screen.findByLabelText("Reason for change 7"), "go");
    await userEvent.click(screen.getByRole("button", { name: "Approve change 7" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("cannot approve or reject your own change");
  });

  it("shows the execution result and status", async () => {
    mocks.listChanges.mockResolvedValue(
      page([change({ status: "failed", result: "RemediationNotAllowedError: user not allowed" })]),
    );
    renderWithRouter(<ChangesPage />);
    expect(await screen.findByText(/RemediationNotAllowedError/)).toBeInTheDocument();
    expect(screen.getByText("failed", { selector: ".badge" })).toHaveClass("status-failed");
  });
});


function ruleChange(over = {}) {
  return change({
    id: 21,
    incident_id: null,
    action_type: "update_rule",
    target_user: null,
    target_access_key_id: null,
    rule_id: "R4",
    rule_version: 2,
    rule_version_id: 9,
    justification: "R4 should be critical for admin keys",
    backtest: backtest(),
    ...over,
  });
}

describe("ChangesPage rule changes", () => {
  beforeEach(() => {
    mocks.listChanges.mockReset().mockResolvedValue(page([ruleChange()]));
    mocks.approveChange.mockReset();
    mocks.rerunChangeBacktest.mockReset();
    asUser("manager1", "manager");
  });

  it("shows the rule, version and the backtest summary of an update_rule change", async () => {
    renderWithRouter(<ChangesPage />);
    expect(await screen.findByRole("link", { name: "R4 → v2" })).toHaveAttribute("href", "/rules/R4");
    expect(screen.getByText("update rule", { exact: false })).toBeInTheDocument();
    expect(screen.getByText(/R4 should be critical for admin keys/)).toBeInTheDocument();
    const summary = screen.getByText(/Backtest: \+0 −0 ~4 = 12/);
    await userEvent.click(summary);
    expect(screen.getByText("severity: medium -> critical")).toBeVisible();
    expect(screen.queryByText("AKIA", { exact: false })).not.toBeInTheDocument(); // no key target on a rule change
  });

  it("lets a different manager approve it with a reason", async () => {
    mocks.approveChange.mockResolvedValue(ruleChange({ status: "executed" }));
    renderWithRouter(<ChangesPage />);
    await userEvent.type(await screen.findByLabelText("Reason for change 21"), "backtest looks right");
    await userEvent.click(screen.getByRole("button", { name: "Approve change 21" }));
    await vi.waitFor(() => expect(mocks.approveChange).toHaveBeenCalledWith(21, "backtest looks right"));
  });

  it("shows the stale-backtest refusal and re-runs the backtest on request", async () => {
    mocks.approveChange.mockRejectedValue(
      new ApiError(409, "backtest_stale", "backtest is stale (the backtest corpus changed): re-run the backtest"),
    );
    mocks.rerunChangeBacktest.mockResolvedValue({ change: ruleChange(), backtest: backtest() });
    renderWithRouter(<ChangesPage />);
    await userEvent.type(await screen.findByLabelText("Reason for change 21"), "go");
    await userEvent.click(screen.getByRole("button", { name: "Approve change 21" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("backtest is stale");
    await userEvent.click(screen.getByRole("button", { name: "Re-run backtest for change 21" }));
    await vi.waitFor(() => expect(mocks.rerunChangeBacktest).toHaveBeenCalledWith(21));
    await vi.waitFor(() => expect(mocks.listChanges).toHaveBeenCalledTimes(2));
  });

  it("disables decisions on the proposer's own rule change (four-eyes)", async () => {
    mocks.listChanges.mockResolvedValue(page([ruleChange({ proposed_by: "manager1" })]));
    renderWithRouter(<ChangesPage />);
    expect(await screen.findByRole("button", { name: "Approve change 21" })).toBeDisabled();
  });

  it("does not offer a backtest re-run once the change is decided", async () => {
    mocks.listChanges.mockResolvedValue(page([ruleChange({ status: "executed", result: "rule R4 version 2 activated; published" })]));
    renderWithRouter(<ChangesPage />);
    expect(await screen.findByText(/rule R4 version 2 activated/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Re-run backtest/ })).not.toBeInTheDocument();
  });
});
