import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { SuggestedChanges } from "./SuggestedChanges";
import { renderWithRouter } from "./test-utils";
import type { IncidentChangeRef, SuggestedChange } from "./types";

const KEY = "AKIAIOSFODNN7EXAMPLE";
const suggestion: SuggestedChange = {
  action_type: "deactivate_access_key",
  target_user: "backup-svc",
  target_access_key_id: KEY,
  source_event_id: "e3",
  reason: "Access key AKIAIOSFODNN7EXAMPLE for IAM user backup-svc was created by compromised-admin.",
};

function change(status: IncidentChangeRef["status"], id = 5): IncidentChangeRef {
  return { id, status, target_user: "backup-svc", target_access_key_id: KEY, proposed_by: "analyst1" };
}

describe("SuggestedChanges", () => {
  it("offers the suggestion and passes it on when used", async () => {
    const onUse = vi.fn();
    renderWithRouter(<SuggestedChanges suggestions={[suggestion]} changes={[]} onUse={onUse} />);
    expect(screen.getByText(/created by compromised-admin/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: `Use suggestion for ${KEY}` }));
    expect(onUse).toHaveBeenCalledWith(suggestion);
  });

  it("marks a key that already has an open change instead of offering it again", () => {
    renderWithRouter(<SuggestedChanges suggestions={[suggestion]} changes={[change("proposed")]} onUse={vi.fn()} />);
    expect(screen.queryByRole("button", { name: /Use suggestion/ })).not.toBeInTheDocument();
    expect(screen.getByText(/Already covered by/)).toHaveTextContent("change #5 (proposed)");
    expect(screen.getByTestId("incident-changes")).toHaveTextContent(`#5 ${KEY} (proposed)`);
  });

  it("offers the suggestion again after a rejected or failed change", () => {
    renderWithRouter(
      <SuggestedChanges suggestions={[suggestion]} changes={[change("rejected", 5), change("failed", 6)]} onUse={vi.fn()} />,
    );
    expect(screen.getByRole("button", { name: `Use suggestion for ${KEY}` })).toBeInTheDocument();
  });

  it("renders nothing when there is nothing to suggest or show", () => {
    const { container } = renderWithRouter(<SuggestedChanges suggestions={[]} changes={[]} onUse={vi.fn()} />);
    expect(container).toBeEmptyDOMElement();
  });
});
