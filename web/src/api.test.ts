import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError, api, setToken, setUnauthorizedHandler } from "./api";

function mockFetch(status: number, body: unknown) {
  const fn = vi.fn().mockResolvedValue({
    ok: status >= 200 && status < 300,
    status,
    json: () => Promise.resolve(body),
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

describe("api client", () => {
  beforeEach(() => {
    setToken(null);
    setUnauthorizedHandler(null);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("sends the bearer token and query string", async () => {
    const fetchMock = mockFetch(200, { items: [], page: 1, page_size: 20, total: 0 });
    setToken("abc");
    await api.listIncidents({ status: "new", severity: "", page: 2 });
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/incidents?status=new&page=2");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer abc");
  });

  it("turns the API error shape into an ApiError", async () => {
    mockFetch(409, { error: { code: "invalid_transition", message: "incident cannot go from 'new' to 'closed'" } });
    const err = await api.changeIncidentStatus(1, "closed", "why").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 409, code: "invalid_transition" });
    expect((err as ApiError).message).toContain("cannot go from");
  });

  it("calls the unauthorized handler on 401 when logged in", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    setToken("expired");
    mockFetch(401, { error: { code: "unauthorized", message: "invalid or expired token" } });
    await expect(api.listIncidents({})).rejects.toBeInstanceOf(ApiError);
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it("does not trigger the handler for a failed login", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    setToken("something");
    mockFetch(401, { error: { code: "invalid_credentials", message: "invalid username or password" } });
    await expect(api.login("a", "b")).rejects.toMatchObject({ code: "invalid_credentials" });
    expect(handler).not.toHaveBeenCalled();
  });

  it("reports network failures clearly", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("fetch failed")));
    await expect(api.listChanges({})).rejects.toMatchObject({ status: 0, code: "network_error" });
  });

  it("copes with a non-JSON error body", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({ ok: false, status: 502, json: () => Promise.reject(new Error("not json")) }),
    );
    await expect(api.listAudit({})).rejects.toMatchObject({ status: 502, message: "Request failed (502)" });
  });
});
