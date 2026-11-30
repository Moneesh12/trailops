import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "../api";
import { backtest, renderWithRouter } from "../test-utils";
import type { RuleDetail } from "../types";
import RuleDetailPage from "./RuleDetailPage";

const mocks = vi.hoisted(() => ({
  getRule: vi.fn(),
  getRuleVersion: vi.fn(),
  backtestRule: vi.fn(),
  submitRuleChange: vi.fn(),
}));

vi.mock("../api", async (importOriginal) => {
  const original = await importOriginal<typeof import("../api")>();
  return { ...original, api: { ...original.api, ...mocks } };
});

const ACTIVE_YAML = "id: R4\ntitle: New IAM access key created\nseverity: medium\n";

function detail(over: Partial<RuleDetail> = {}): RuleDetail {
  return {
    rule_id: "R4",
    kind: "single",
    title: "New IAM access key created",
    active_version: 2,
    yaml: ACTIVE_YAML,
    enabled: true,
    coverage_gap: false,
    status_label: "enabled",
    frozen_fields: ["id", "title", "mitre", "runbook"],
    pending_change_id: null,
    versions: [
      { id: 9, version: 2, status: "active", created_by: "analyst1", created_at: "2026-11-30T09:00:00Z", activated_by: "manager1", activated_at: "2026-11-30T09:30:00Z", severity: "medium", enabled: true },
      { id: 7, version: 1, status: "superseded", created_by: "system", created_at: "2026-11-29T09:00:00Z", activated_by: "system", activated_at: "2026-11-29T09:00:00Z", severity: "medium", enabled: true },
    ],
    ...over,
  };
}

function response(version = 3) {
  return {
    version: { id: 11, version, status: "draft", created_by: "analyst1", new_draft: true },
    backtest: backtest(),
  };
}

function renderPage() {
  return renderWithRouter(
    <Routes>
      <Route path="/rules/:id" element={<RuleDetailPage />} />
      <Route path="/changes" element={<div>Changes screen</div>} />
    </Routes>,
    "/rules/R4",
  );
}

async function edit(text: string) {
  const editor = await screen.findByLabelText("Rule YAML");
  await userEvent.clear(editor);
  await userEvent.click(editor);
  await userEvent.paste(text);
}

describe("RuleDetailPage", () => {
  beforeEach(() => {
    mocks.getRule.mockReset().mockResolvedValue(detail());
    mocks.getRuleVersion.mockReset();
    mocks.backtestRule.mockReset().mockResolvedValue(response());
    mocks.submitRuleChange.mockReset().mockResolvedValue({ id: 5 });
  });

  it("shows the active YAML, the frozen fields and the version history", async () => {
    renderPage();
    expect(await screen.findByLabelText("Rule YAML")).toHaveValue(ACTIVE_YAML);
    expect(screen.getByText(/Fixed in this version: id, title, mitre, runbook/)).toBeInTheDocument();
    const rows = within(screen.getByRole("table", { name: "Rule versions" })).getAllByRole("row");
    expect(rows).toHaveLength(3);
    expect(within(rows[1]).queryByRole("button")).not.toBeInTheDocument(); // the active version has no load button
    expect(within(rows[2]).getByRole("button", { name: "Load version 1 into the editor" })).toBeInTheDocument();
  });

  it("only allows a backtest once the YAML was changed, and shows no submit form before it", async () => {
    renderPage();
    const run = await screen.findByRole("button", { name: "Run backtest" });
    expect(run).toBeDisabled();
    expect(screen.queryByRole("form", { name: "Submit as change" })).not.toBeInTheDocument();
    await edit(ACTIVE_YAML.replace("medium", "critical"));
    expect(run).toBeEnabled();
  });

  it("runs the backtest with the edited YAML and shows the diff", async () => {
    renderPage();
    const changed = ACTIVE_YAML.replace("medium", "critical");
    await edit(changed);
    await userEvent.click(screen.getByRole("button", { name: "Run backtest" }));
    expect(await screen.findByText("Backtest of draft v3")).toBeInTheDocument();
    expect(mocks.backtestRule).toHaveBeenCalledWith("R4", changed);
    expect(screen.getByTestId("backtest-summary")).toBeInTheDocument();
    expect(screen.getByText("severity: medium -> critical")).toBeInTheDocument();
  });

  it("shows the API's validation error for invalid YAML and no diff", async () => {
    mocks.backtestRule.mockRejectedValue(new ApiError(422, "rule_invalid", "rule R4: bad severity 'nope'"));
    renderPage();
    await edit(ACTIVE_YAML.replace("medium", "nope"));
    await userEvent.click(screen.getByRole("button", { name: "Run backtest" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("bad severity 'nope'");
    expect(screen.queryByTestId("backtest-summary")).not.toBeInTheDocument();
  });

  it("submits the backtested draft as a change with a justification, then goes to Changes", async () => {
    renderPage();
    await edit(ACTIVE_YAML.replace("medium", "critical"));
    await userEvent.click(screen.getByRole("button", { name: "Run backtest" }));
    const form = await screen.findByRole("form", { name: "Submit as change" });
    const submit = within(form).getByRole("button", { name: "Submit as change" });
    expect(submit).toBeDisabled(); // a justification is required
    await userEvent.type(within(form).getByLabelText("Justification"), "R4 is too quiet for admin keys");
    await userEvent.click(submit);
    await vi.waitFor(() => expect(mocks.submitRuleChange).toHaveBeenCalledWith(11, "R4 is too quiet for admin keys"));
    expect(await screen.findByText("Changes screen")).toBeInTheDocument();
  });

  it("blocks submitting after the YAML was edited again and asks for a new backtest", async () => {
    renderPage();
    await edit(ACTIVE_YAML.replace("medium", "critical"));
    await userEvent.click(screen.getByRole("button", { name: "Run backtest" }));
    await screen.findByRole("form", { name: "Submit as change" });
    await userEvent.type(screen.getByLabelText("Justification"), "because");
    await userEvent.type(screen.getByLabelText("Rule YAML"), "# edited again");
    expect(await screen.findByText(/You edited the YAML after this backtest/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Submit as change" })).toBeDisabled();
  });

  it("shows API errors on submit (for example a stale backtest)", async () => {
    mocks.submitRuleChange.mockRejectedValue(
      new ApiError(409, "backtest_stale", "the active ruleset changed since the backtest: re-run it"),
    );
    renderPage();
    await edit(ACTIVE_YAML.replace("medium", "critical"));
    await userEvent.click(screen.getByRole("button", { name: "Run backtest" }));
    await userEvent.type(await screen.findByLabelText("Justification"), "because");
    await userEvent.click(screen.getByRole("button", { name: "Submit as change" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("active ruleset changed");
  });

  it("loads an older version into the editor (rollback) and can reset to the active one", async () => {
    mocks.getRuleVersion.mockResolvedValue({ version: 1, yaml: "id: R4\nseverity: low\n" });
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Load version 1 into the editor" }));
    await vi.waitFor(() => expect(screen.getByLabelText("Rule YAML")).toHaveValue("id: R4\nseverity: low\n"));
    expect(mocks.getRuleVersion).toHaveBeenCalledWith("R4", 1);
    await userEvent.click(screen.getByRole("button", { name: "Reset to active version" }));
    expect(screen.getByLabelText("Rule YAML")).toHaveValue(ACTIVE_YAML);
  });

  it("points to a pending change and flags a disabled rule", async () => {
    mocks.getRule.mockResolvedValue(
      detail({ pending_change_id: 4, enabled: false, coverage_gap: true, status_label: "disabled — coverage gap" }),
    );
    renderPage();
    expect(await screen.findByRole("link", { name: "change #4" })).toHaveAttribute("href", "/changes");
    expect(screen.getByText("disabled — coverage gap")).toBeInTheDocument();
  });

  it("shows a load error", async () => {
    mocks.getRule.mockRejectedValue(new ApiError(404, "not_found", "rule not found"));
    renderPage();
    expect(await screen.findByRole("alert")).toHaveTextContent("rule not found");
  });
});
