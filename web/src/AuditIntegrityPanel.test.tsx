import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "./api";
import AuditIntegrityPanel from "./AuditIntegrityPanel";
import type { AuditIntegrity } from "./types";

const mocks = vi.hoisted(() => ({ verifyAudit: vi.fn() }));

vi.mock("./api", async (importOriginal) => {
  const original = await importOriginal<typeof import("./api")>();
  return { ...original, api: { ...original.api, verifyAudit: mocks.verifyAudit } };
});

function result(over: Partial<AuditIntegrity> = {}): AuditIntegrity {
  return {
    valid: true,
    entries_checked: 1240,
    head_seq: 1240,
    head_hash: "ab12cd34ef56" + "0".repeat(52),
    anchors_checked: 3,
    first_bad_seq: null,
    problem: null,
    detail: null,
    warning: null,
    checked_at: "2026-11-30T12:00:00.000000Z",
    ...over,
  };
}

describe("AuditIntegrityPanel", () => {
  beforeEach(() => {
    mocks.verifyAudit.mockReset().mockResolvedValue(result());
  });

  it("verifies on load and shows an intact chain", async () => {
    render(<AuditIntegrityPanel />);
    const panel = screen.getByRole("region", { name: "Audit integrity" });
    expect(await within(panel).findByText("Valid")).toBeInTheDocument();
    expect(panel).toHaveTextContent("1240 entries checked, 3 anchor(s) matched.");
    expect(panel).toHaveTextContent("Head: entry #1240, hash ab12cd34ef56…");
    expect(mocks.verifyAudit).toHaveBeenCalledTimes(1);
  });

  it("shows exactly which entry was tampered with and how", async () => {
    mocks.verifyAudit.mockResolvedValue(
      result({
        valid: false,
        first_bad_seq: 57,
        problem: "hash_mismatch",
        detail: "entry 57: the entry's content no longer matches its stored hash (it was edited)",
      }),
    );
    render(<AuditIntegrityPanel />);
    expect(await screen.findByText("Tampered")).toBeInTheDocument();
    expect(screen.getByText("Entry #57: hash mismatch: the entry was edited")).toBeInTheDocument();
    expect(screen.getByText(/Entries before #57 are intact/)).toBeInTheDocument();
  });

  it.each([
    ["broken_link", "broken link: an earlier entry was changed"],
    ["missing_entry", "missing entry: it was deleted"],
    ["anchor_mismatch", "anchor mismatch: the chain was rewritten"],
  ] as const)("explains %s", async (problem, text) => {
    mocks.verifyAudit.mockResolvedValue(result({ valid: false, first_bad_seq: 8, problem }));
    render(<AuditIntegrityPanel />);
    expect(await screen.findByText(`Entry #8: ${text}`)).toBeInTheDocument();
  });

  it("re-runs the check on demand", async () => {
    render(<AuditIntegrityPanel />);
    await screen.findByText("Valid");
    mocks.verifyAudit.mockResolvedValue(result({ valid: false, first_bad_seq: 3, problem: "missing_entry" }));
    await userEvent.click(screen.getByRole("button", { name: "Verify now" }));
    expect(await screen.findByText("Tampered")).toBeInTheDocument();
    expect(mocks.verifyAudit).toHaveBeenCalledTimes(2);
  });

  it("shows a warning when anchors could not be read", async () => {
    mocks.verifyAudit.mockResolvedValue(
      result({ warning: "anchor store unavailable: the chain was checked without anchors" }),
    );
    render(<AuditIntegrityPanel />);
    expect(await screen.findByText(/anchor store unavailable/)).toBeInTheDocument();
  });

  it("handles an empty log", async () => {
    mocks.verifyAudit.mockResolvedValue(result({ entries_checked: 0, head_seq: null, head_hash: null }));
    render(<AuditIntegrityPanel />);
    expect(await screen.findByText(/The audit log is empty/)).toBeInTheDocument();
  });

  it("shows API errors", async () => {
    mocks.verifyAudit.mockRejectedValue(new ApiError(500, "internal_error", "Internal server error"));
    render(<AuditIntegrityPanel />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Internal server error");
  });
});
