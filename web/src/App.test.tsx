import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AppRoutes } from "./App";
import { AuthProvider } from "./auth";

vi.mock("./api", async (importOriginal) => {
  const original = await importOriginal<typeof import("./api")>();
  const { incident, page } = await import("./test-utils");
  return { ...original, api: { ...original.api, listIncidents: vi.fn().mockResolvedValue(page([incident()])) } };
});

function renderApp(route: string) {
  return render(
    <MemoryRouter initialEntries={[route]}>
      <AuthProvider>
        <AppRoutes />
      </AuthProvider>
    </MemoryRouter>,
  );
}

describe("routing and session", () => {
  beforeEach(() => sessionStorage.clear());

  it("sends anonymous visitors to the login screen", () => {
    renderApp("/incidents");
    expect(screen.getByRole("form", { name: "Login" })).toBeInTheDocument();
  });

  it("shows the logged-in user and role, and logging out returns to login", async () => {
    sessionStorage.setItem(
      "trailops.session",
      JSON.stringify({ token: "t", user: { username: "manager1", role: "manager" } }),
    );
    renderApp("/incidents");
    expect(await screen.findByTestId("whoami")).toHaveTextContent("manager1 (manager)");
    await userEvent.click(screen.getByRole("button", { name: "Log out" }));
    expect(await screen.findByRole("form", { name: "Login" })).toBeInTheDocument();
    expect(sessionStorage.getItem("trailops.session")).toBeNull();
  });
});
