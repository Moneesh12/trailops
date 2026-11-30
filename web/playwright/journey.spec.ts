import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

const C1_TITLE = "Privilege escalation: new admin user with access key";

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

test("replayed C1 incident -> analyst proposes -> manager approves -> executed -> audit trail", async ({ page }) => {
  const justification = `E2E: key created by compromised admin ${Date.now()}`;

  // 1. analyst1 opens the C1 incident (created by `tasks.py replay tests/fixtures/scenario_attack.json`)
  await login(page, "analyst1", password("SEED_ANALYST1_PASSWORD"));
  await expect(page.getByTestId("whoami")).toContainText("analyst");
  await page.getByRole("link", { name: C1_TITLE }).click();
  await expect(page.getByRole("heading", { name: new RegExp(C1_TITLE) })).toBeVisible();

  // timeline shows the three chain steps in event-time order even though the log was out of order
  const steps = page.getByRole("list", { name: "Event timeline" }).getByRole("listitem");
  await expect(steps).toHaveCount(3);
  await expect(steps.nth(0)).toContainText("CreateUser");
  await expect(steps.nth(1)).toContainText("AttachUserPolicy");
  await expect(steps.nth(2)).toContainText("CreateAccessKey");

  // 2. propose a change
  const form = page.getByRole("form", { name: "Propose change" });
  await form.getByLabel("Target IAM user").fill("backup-svc");
  await form.getByLabel("Access key ID").fill("AKIAIOSFODNN7EXAMPLE");
  await form.getByLabel("Justification").fill(justification);
  await form.getByRole("button", { name: "Propose change" }).click();
  await expect(page.getByRole("status")).toContainText("Change proposed");

  // analyst sees the change but no approval buttons
  await page.getByRole("link", { name: "Changes" }).click();
  const analystRow = page.getByRole("row").filter({ hasText: justification });
  await expect(analystRow).toContainText("proposed");
  await expect(page.getByRole("button", { name: /Approve change/ })).toHaveCount(0);
  const changeId = (await analystRow.getByRole("cell").first().innerText()).trim();
  await page.getByRole("button", { name: "Log out" }).click();

  // 3. manager1 approves with a reason
  await login(page, "manager1", password("SEED_MANAGER1_PASSWORD"));
  await page.getByRole("link", { name: "Changes" }).click();
  const row = page.getByRole("row").filter({ hasText: justification });
  await row.getByLabel(`Reason for change ${changeId}`).fill("Confirmed malicious key creation");
  await row.getByRole("button", { name: `Approve change ${changeId}` }).click();

  // 4. executed by the FakeRemediator
  await expect(row.locator(".badge")).toHaveText("executed");
  await expect(row).toContainText("FAKE: deactivated access key AKIAIOSFODNN7EXAMPLE");
  await expect(row).toContainText("manager1: Confirmed malicious key creation");

  // 5. audit log shows the entries
  await page.getByRole("link", { name: "Audit log" }).click();
  await page.getByPlaceholder("e.g. incident:5 or change:2").fill(`change:${changeId}`);
  await page.getByRole("button", { name: "Filter" }).click();
  const audit = page.getByRole("table", { name: "Audit entries" });
  // Wait for the filtered result (the unfiltered table stays visible until it arrives).
  await expect(audit.locator("tbody tr")).toHaveCount(3);
  await expect(audit.locator("tbody tr").filter({ hasText: `change:${changeId}` })).toHaveCount(3);
  await expect(audit.getByRole("row").filter({ hasText: "change.proposed" })).toContainText("analyst1");
  await expect(audit.getByRole("row").filter({ hasText: "change.approved" })).toContainText("manager1");
  await expect(audit.getByRole("row").filter({ hasText: "change.executed" })).toContainText("system");

  // 6. the hash-chained audit log verifies as intact (Part 16), including the entries just written
  const integrity = page.getByRole("region", { name: "Audit integrity" });
  await integrity.getByRole("button", { name: "Verify now" }).click();
  await expect(integrity.locator(".badge")).toHaveText("Valid");
  await expect(integrity).toContainText(/\d+ entries checked/);
});
