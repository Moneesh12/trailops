import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

// Captures README screenshots on a fresh stack (python tasks.py screenshots). Not part of the test suite.
const OUT = "../docs/screenshots";
const C1_TITLE = "Privilege escalation: new admin user with access key";

function password(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set (run via: python tasks.py screenshots)`);
  return value;
}

async function login(page: Page, username: string, secret: string) {
  await page.goto("/login");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(secret);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByTestId("whoami")).toContainText(username);
}

test("capture README screenshots", async ({ page }) => {
  await page.goto("/login");
  await page.screenshot({ path: `${OUT}/01-login.png` });

  await login(page, "analyst1", password("SEED_ANALYST1_PASSWORD"));
  // wait until the consumer has stored the replayed incidents
  await expect(async () => {
    await page.reload();
    await expect(page.getByRole("link", { name: C1_TITLE })).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 60_000 });
  await expect(page.getByTestId("sla-summary")).toBeVisible();
  await page.screenshot({ path: `${OUT}/02-incidents.png` });

  await page.getByRole("link", { name: C1_TITLE }).click();
  await expect(page.getByTestId("order-explanation")).toBeVisible();
  // acknowledge the incident so the SLA line shows a met metric
  const statusForm = page.getByRole("form", { name: "Change status" });
  await statusForm.getByLabel("New status").selectOption("investigating");
  await statusForm.getByLabel("Reason").fill("Triage started: admin user created by compromised-admin");
  await statusForm.getByRole("button", { name: "Update status" }).click();
  await expect(page.getByRole("status")).toContainText("Status changed");
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: `${OUT}/03-incident-detail.png` });
  await page.locator(".timeline-wrap").screenshot({ path: `${OUT}/04-out-of-order-timeline.png` });
  await page.getByRole("region", { name: "Runbook" }).screenshot({ path: `${OUT}/05-runbook.png` });

  const form = page.getByRole("form", { name: "Propose change" });
  await form.getByRole("button", { name: /Use suggestion for/ }).click();
  await form.screenshot({ path: `${OUT}/06-suggested-change.png` });
  await form.getByRole("button", { name: "Propose change" }).click();
  await expect(page.getByRole("status")).toContainText("Change proposed");
  await page.getByRole("button", { name: "Log out" }).click();

  await login(page, "manager1", password("SEED_MANAGER1_PASSWORD"));
  await page.getByRole("link", { name: "Changes" }).click();
  const row = page.getByRole("row").filter({ hasText: "AKIAIOSFODNN7EXAMPLE" });
  const changeId = (await row.getByRole("cell").first().innerText()).trim();
  await row.getByLabel(`Reason for change ${changeId}`).fill("Confirmed malicious key creation");
  await page.screenshot({ path: `${OUT}/07-approval.png` });
  await row.getByRole("button", { name: `Approve change ${changeId}` }).click();
  await expect(row.locator(".badge")).toHaveText("executed");
  await page.screenshot({ path: `${OUT}/08-executed.png` });

  await page.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByRole("table", { name: "Audit entries" })).toContainText("change.executed");
  await page.screenshot({ path: `${OUT}/09-audit-log.png` });

  // detection rules as change-managed artifacts: list, then an edit with its backtest diff
  await page.getByRole("link", { name: "Rules" }).click();
  await expect(page.getByRole("table", { name: "Rules" })).toBeVisible();
  await expect(page.getByTestId("sync-banner")).toBeVisible();
  await page.screenshot({ path: `${OUT}/10-rules.png` });
  await page.getByRole("link", { name: "R4", exact: true }).click();
  const editor = page.getByLabel("Rule YAML");
  const current = await editor.inputValue();
  await editor.fill(current.replace(/severity: \w+/, "severity: critical"));
  await page.getByRole("button", { name: "Run backtest" }).click();
  await expect(page.getByTestId("backtest-summary")).toBeVisible();
  await page.locator(".card").filter({ has: page.getByTestId("backtest-summary") }).screenshot({
    path: `${OUT}/11-backtest-diff.png`,
  });
});
