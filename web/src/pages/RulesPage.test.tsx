import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "../api";
import { renderWithRouter, rule, sync } from "../test-utils";
import type { Role, RulesResponse } from "../types";
import RulesPage from "./RulesPage";

const mocks = vi.hoisted(() => ({
  listRules: vi.fn(),
  publishRules: vi.fn(),
  user: { username: "manager1", role: "manager" as Role },
}));

vi.mock("../api", async (importOriginal) => {
  const original = await importOriginal<typeof import("../api")>();
  return { ...original, api: { ...original.api, listRules: mocks.listRules, publishRules: mocks.publishRules } };
});
vi.mock("../auth", () => ({ useAuth: () => ({ user: mocks.user, login: vi.fn(), logout: vi.fn() }) }));

function response(over: Partial<RulesResponse> = {}): RulesResponse {
  return {
    items: [rule(), rule({ rule_id: "R5", title: "Security group opened", severity: "high" })],
    summary: { total: 2, enabled: 2, disabled: 0 },
    sync: sync(),
    ...over,
  };
}

describe("RulesPage", () => {
  beforeEach(() => {
    mocks.listRules.mockReset().mockResolvedValue(response());
    mocks.publishRules.mockReset();
    mocks.user = { username: "manager1", role: "manager" };
  });

  it("lists rules with their approved version and links to the detail page", async () => {
    renderWithRouter(<RulesPage />);
    const table = await screen.findByRole("table", { name: "Rules" });
    expect(within(table).getByRole("link", { name: "R4" })).toHaveAttribute("href", "/rules/R4");
    expect(within(table).getAllByText("v1")).toHaveLength(2);
    expect(within(table).getAllByText("no incident yet")).toHaveLength(2);
  });

  it("shows 'disabled — coverage gap' for disabled rules and a summary warning", async () => {
    mocks.listRules.mockResolvedValue(
      response({
        items: [
          rule({ enabled: false, coverage_gap: true, status_label: "disabled — coverage gap", active_version: 2 }),
        ],
        summary: { total: 1, enabled: 0, disabled: 1 },
      }),
    );
    renderWithRouter(<RulesPage />);
    expect(await screen.findByText("disabled — coverage gap")).toHaveClass("badge");
    expect(screen.getByText(/1 rule is disabled: detection coverage gap/)).toBeInTheDocument();
  });

  it("compares the approved version with the one the detector last reported, warning on a mismatch", async () => {
    mocks.listRules.mockResolvedValue(
      response({
        items: [
          rule({
            active_version: 3,
            version_mismatch: true,
            detector_last_reported: { rule_version: 2, at: "2026-11-30T12:00:00Z" },
          }),
        ],
        summary: { total: 1, enabled: 1, disabled: 0 },
        sync: sync({ state: "mismatch", warning: true, message: "Mismatch: the detector last reported ruleset aaaa." }),
      }),
    );
    renderWithRouter(<RulesPage />);
    const row = (await screen.findByRole("link", { name: "R4" })).closest("tr")!;
    expect(within(row).getByText("v3")).toBeInTheDocument();
    expect(within(row).getByText("v2")).toBeInTheDocument();
    expect(within(row).getByText("mismatch")).toBeInTheDocument();
    expect(screen.getByTestId("sync-banner")).toHaveAttribute("role", "alert");
    expect(screen.getByTestId("sync-banner")).toHaveTextContent(
      "Rules sync: mismatch. Mismatch: the detector last reported",
    );
  });

  it("shows a pending change link", async () => {
    mocks.listRules.mockResolvedValue(response({ items: [rule({ pending_change_id: 12 })] }));
    renderWithRouter(<RulesPage />);
    expect(await screen.findByRole("link", { name: "change #12" })).toHaveAttribute("href", "/changes");
  });

  it("lets a manager retry a failed publish, with a reason", async () => {
    mocks.listRules.mockResolvedValue(
      response({
        sync: sync({ state: "publish_failed", warning: true, message: "The last publish failed (OSError)." }),
      }),
    );
    mocks.publishRules.mockResolvedValue({ publication: { status: "published", error: null }, sync: sync() });
    renderWithRouter(<RulesPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Retry publish" }));
    expect(await screen.findByText("A reason is required to publish.")).toBeInTheDocument();
    expect(mocks.publishRules).not.toHaveBeenCalled();
    await userEvent.type(screen.getByLabelText("Reason to publish"), "store is back");
    await userEvent.click(screen.getByRole("button", { name: "Retry publish" }));
    await vi.waitFor(() => expect(mocks.publishRules).toHaveBeenCalledWith("store is back"));
    await vi.waitFor(() => expect(mocks.listRules).toHaveBeenCalledTimes(2));
  });

  it("shows the failure when the retry fails again", async () => {
    mocks.publishRules.mockResolvedValue({ publication: { status: "failed", error: "OSError: down" }, sync: sync() });
    renderWithRouter(<RulesPage />);
    await userEvent.type(await screen.findByLabelText("Reason to publish"), "try");
    await userEvent.click(screen.getByRole("button", { name: "Re-publish" }));
    expect(await screen.findByText("Publish failed: OSError: down")).toBeInTheDocument();
  });

  it("hides publishing from analysts", async () => {
    mocks.user = { username: "analyst1", role: "analyst" };
    renderWithRouter(<RulesPage />);
    await screen.findByRole("table", { name: "Rules" });
    expect(screen.queryByLabelText("Reason to publish")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /publish/i })).not.toBeInTheDocument();
  });

  it("shows API errors", async () => {
    mocks.listRules.mockRejectedValue(new ApiError(500, "internal_error", "internal server error"));
    renderWithRouter(<RulesPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("internal server error");
  });
});
