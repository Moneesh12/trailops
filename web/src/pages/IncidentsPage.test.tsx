import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "../api";
import { incident, page, renderWithRouter } from "../test-utils";
import IncidentsPage from "./IncidentsPage";

const listIncidents = vi.hoisted(() => vi.fn());

vi.mock("../api", async (importOriginal) => {
  const original = await importOriginal<typeof import("../api")>();
  return { ...original, api: { ...original.api, listIncidents } };
});

describe("IncidentsPage", () => {
  beforeEach(() => {
    listIncidents.mockReset();
  });

  it("lists incidents with severity badges and links", async () => {
    listIncidents.mockResolvedValue(
      page([incident({ id: 3, severity: "critical" }), incident({ id: 4, rule_id: "R4", severity: "medium", title: "New IAM access key created" })]),
    );
    renderWithRouter(<IncidentsPage />);
    expect(await screen.findByRole("link", { name: /Privilege escalation/ })).toHaveAttribute("href", "/incidents/3");
    expect(screen.getByText("critical", { selector: ".badge" })).toHaveClass("badge", "sev-critical");
    expect(screen.getByText("medium", { selector: ".badge" })).toHaveClass("sev-medium");
    expect(screen.getByRole("link", { name: "New IAM access key created" })).toBeInTheDocument();
  });

  it("re-queries with the selected status and severity filters", async () => {
    listIncidents.mockResolvedValue(page([incident()]));
    renderWithRouter(<IncidentsPage />);
    await screen.findByRole("link", { name: /Privilege/ });
    expect(listIncidents).toHaveBeenLastCalledWith({ status: "", severity: "", page: 1 });

    await userEvent.selectOptions(screen.getByLabelText("Status"), "investigating");
    await userEvent.selectOptions(screen.getByLabelText("Severity"), "high");
    await vi.waitFor(() =>
      expect(listIncidents).toHaveBeenLastCalledWith({ status: "investigating", severity: "high", page: 1 }),
    );
  });

  it("resets to page 1 when a filter changes", async () => {
    listIncidents.mockResolvedValue(page([incident()], { page: 2, total: 45 }));
    renderWithRouter(<IncidentsPage />);
    await screen.findByText(/Page 2 of 3/);
    await userEvent.click(screen.getByRole("button", { name: "Next" }));
    await vi.waitFor(() => expect(listIncidents).toHaveBeenLastCalledWith({ status: "", severity: "", page: 3 }));
    await userEvent.selectOptions(screen.getByLabelText("Severity"), "low");
    await vi.waitFor(() => expect(listIncidents).toHaveBeenLastCalledWith({ status: "", severity: "low", page: 1 }));
  });

  it("shows an empty state", async () => {
    listIncidents.mockResolvedValue(page([]));
    renderWithRouter(<IncidentsPage />);
    expect(await screen.findByText("No incidents match these filters.")).toBeInTheDocument();
  });

  it("displays API errors clearly", async () => {
    listIncidents.mockRejectedValue(new ApiError(500, "internal_error", "internal server error"));
    renderWithRouter(<IncidentsPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("internal server error");
  });
});
