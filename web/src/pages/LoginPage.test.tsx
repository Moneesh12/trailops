import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "../api";
import { AuthProvider } from "../auth";
import { renderWithRouter } from "../test-utils";
import LoginPage from "./LoginPage";

const login = vi.hoisted(() => vi.fn());

vi.mock("../api", async (importOriginal) => {
  const original = await importOriginal<typeof import("../api")>();
  return { ...original, api: { ...original.api, login } };
});

function renderLogin() {
  return renderWithRouter(
    <AuthProvider>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/incidents" element={<div>Incidents screen</div>} />
      </Routes>
    </AuthProvider>,
    "/login",
  );
}

describe("LoginPage", () => {
  beforeEach(() => {
    login.mockReset();
    sessionStorage.clear();
  });

  it("renders username and password fields", () => {
    renderLogin();
    expect(screen.getByLabelText("Username")).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toHaveAttribute("type", "password");
    expect(screen.getByRole("button", { name: "Sign in" })).toBeInTheDocument();
  });

  it("submits credentials and goes to the incidents screen", async () => {
    login.mockResolvedValue({ access_token: "tok", user: { username: "analyst1", role: "analyst" } });
    renderLogin();
    await userEvent.type(screen.getByLabelText("Username"), "analyst1");
    await userEvent.type(screen.getByLabelText("Password"), "secret");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByText("Incidents screen");
    expect(login).toHaveBeenCalledWith("analyst1", "secret");
  });

  it("shows the API error message when login fails", async () => {
    login.mockRejectedValue(new ApiError(401, "invalid_credentials", "invalid username or password"));
    renderLogin();
    await userEvent.type(screen.getByLabelText("Username"), "analyst1");
    await userEvent.type(screen.getByLabelText("Password"), "wrong");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid username or password");
    expect(screen.queryByText("Incidents screen")).not.toBeInTheDocument();
  });

  it("shows a rate-limit message and re-enables the button", async () => {
    login.mockRejectedValue(new ApiError(429, "rate_limited", "too many failed logins, try again later"));
    renderLogin();
    await userEvent.type(screen.getByLabelText("Username"), "a");
    await userEvent.type(screen.getByLabelText("Password"), "b");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("too many failed logins");
    await waitFor(() => expect(screen.getByRole("button", { name: "Sign in" })).toBeEnabled());
  });
});
