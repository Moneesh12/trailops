import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

function password(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set (run via: python tasks.py e2e)`);
  return value;
}

async function login(page: Page, username: string, secret: string) {
  await page.goto("/login");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(secret);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByTestId("whoami")).toContainText(username);
}

async function approvedVersion(page: Page, ruleId: string): Promise<number> {
  await page.goto("/rules");
  const row = page.getByRole("row").filter({ has: page.getByRole("link", { name: ruleId, exact: true }) });
  const text = await row.getByRole("cell").nth(4).innerText();
  return Number(/v(\d+)/.exec(text)![1]);
}

function replayR4(): string {
  const python = process.env.E2E_PYTHON;
  if (!python) throw new Error("E2E_PYTHON is not set (run via: python tasks.py e2e)");
  return execFileSync(python, ["-m", "detector.replay", "tests/fixtures/single_r4_new_access_key.json"], {
    cwd: REPO_ROOT,
    env: { ...process.env, PYTHONPATH: REPO_ROOT },
    encoding: "utf-8",
  });
}

test("analyst edits R4, backtests, submits; manager approves; the new version is active and replay reflects it", async ({
  page,
}) => {
  const justification = `E2E: change R4 severity ${Date.now()}`;

  // 1. analyst1 edits R4 and runs the backtest
  await login(page, "analyst1", password("SEED_ANALYST1_PASSWORD"));
  const before = await approvedVersion(page, "R4");
  await page.getByRole("link", { name: "R4", exact: true }).click();
  const editor = page.getByLabel("Rule YAML");
  const current = await editor.inputValue();
  const target = /severity: high/.test(current) ? "critical" : "high"; // always a real change, even on re-runs
  await editor.fill(current.replace(/severity: \w+/, `severity: ${target}`));
  await page.getByRole("button", { name: "Run backtest" }).click();

  // 2. the diff shows R4's incidents changing severity
  await expect(page.getByText(/Backtest of draft v\d+/)).toBeVisible();
  await expect(page.getByTestId("backtest-summary")).toBeVisible();
  const counts = page.getByRole("list", { name: "Backtest counts" });
  await expect(counts.getByRole("listitem").nth(2)).toContainText("changed");
  await expect(counts.getByRole("listitem").nth(2)).not.toContainText("0 changed");
  await expect(page.getByText(new RegExp(`severity: \\w+ -> ${target}`)).first()).toBeVisible();

  // 3. submit as a change; it appears on the Changes screen with its backtest
  await page.getByRole("form", { name: "Submit as change" }).getByLabel("Justification").fill(justification);
  await page.getByRole("button", { name: "Submit as change" }).click();
  await expect(page).toHaveURL(/\/changes$/);
  const analystRow = page.getByRole("row").filter({ hasText: justification });
  await expect(analystRow).toContainText("update rule");
  await expect(analystRow).toContainText("proposed");
  await expect(analystRow).toContainText("Backtest:");
  await expect(page.getByRole("button", { name: /Approve change/ })).toHaveCount(0); // analysts cannot decide
  const changeId = (await analystRow.getByRole("cell").first().innerText()).trim();
  await page.getByRole("button", { name: "Log out" }).click();

  // 4. a different person (manager1) approves
  await login(page, "manager1", password("SEED_MANAGER1_PASSWORD"));
  await page.getByRole("link", { name: "Changes" }).click();
  const row = page.getByRole("row").filter({ hasText: justification });
  await row.getByLabel(`Reason for change ${changeId}`).fill("Backtest reviewed: only R4 severities change");
  await row.getByRole("button", { name: `Approve change ${changeId}` }).click();
  await expect(row.locator(".badge.status-executed")).toHaveText("executed");
  await expect(row).toContainText(/activated/);
  await expect(row).toContainText(/published/);

  // 5. the new version is the active one
  expect(await approvedVersion(page, "R4")).toBeGreaterThan(before);
  await page.getByRole("link", { name: "R4", exact: true }).click();
  await expect(page.getByLabel("Rule YAML")).toHaveValue(new RegExp(`severity: ${target}`));

  // 6. replay (a fresh detector reading the published ruleset) uses the new rule
  expect(replayR4()).toContain(`('R4', '${target}')`);

  // 7. the audit log records the activation
  await page.getByRole("link", { name: "Audit log" }).click();
  await page.getByPlaceholder("e.g. incident:5 or change:2").fill("rule:R4");
  await page.getByRole("button", { name: "Filter" }).click();
  await expect(page.getByRole("table", { name: "Audit entries" }).getByRole("row").filter({ hasText: "rule.version_activated" }).first()).toContainText("manager1");
});
