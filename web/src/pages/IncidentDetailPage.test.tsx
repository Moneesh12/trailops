import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { incident, page, renderWithRouter } from "../test-utils";
import type { IncidentDetail } from "../types";
import IncidentDetailPage from "./IncidentDetailPage";

const mocks = vi.hoisted(() => ({ getIncident: vi.fn(), listProblems: vi.fn(), proposeChange: vi.fn() }));

vi.mock("../api", async (importOriginal) => {
  const original = await importOriginal<typeof import("../api")>();
  return { ...original, api: { ...original.api, ...mocks } };
});

const KEY = "AKIAIOSFODNN7EXAMPLE";
const REASON = "Access key AKIAIOSFODNN7EXAMPLE for IAM user backup-svc was created by compromised-admin.";

function detail(): IncidentDetail {
  return {
    ...incident({ id: 3 }),
    events: [],
    notes: [],
    problem: null,
    completed_by_event_id: null,
    mitre: [],
    suggested_changes: [
      { action_type: "deactivate_access_key", target_user: "backup-svc", target_access_key_id: KEY, source_event_id: "e3", reason: REASON },
    ],
    changes: [],
    runbook: null,
  };
}

describe("IncidentDetailPage propose-change prefill", () => {
  beforeEach(() => {
    mocks.getIncident.mockReset().mockResolvedValue(detail());
    mocks.listProblems.mockReset().mockResolvedValue(page([]));
    mocks.proposeChange.mockReset().mockResolvedValue({});
  });

  it("fills the form from the suggestion and submits only when the analyst clicks Propose", async () => {
    renderWithRouter(
      <Routes>
        <Route path="/incidents/:id" element={<IncidentDetailPage />} />
      </Routes>,
      "/incidents/3",
    );
    const form = await screen.findByRole("form", { name: "Propose change" });
    await userEvent.click(within(form).getByRole("button", { name: `Use suggestion for ${KEY}` }));
    expect(within(form).getByLabelText("Target IAM user")).toHaveValue("backup-svc");
    expect(within(form).getByLabelText("Access key ID")).toHaveValue(KEY);
    expect(within(form).getByLabelText("Justification")).toHaveValue(REASON);
    expect(mocks.proposeChange).not.toHaveBeenCalled();

    await userEvent.click(within(form).getByRole("button", { name: "Propose change" }));
    await vi.waitFor(() =>
      expect(mocks.proposeChange).toHaveBeenCalledWith({
        incident_id: 3,
        action_type: "deactivate_access_key",
        target_user: "backup-svc",
        target_access_key_id: KEY,
        justification: REASON,
      }),
    );
  });
});
