import { expect, test, type Page } from "@playwright/test";

// UI smoke test on the demo build (fixture snapshot e2e/demo.fixture.json), served with the production
// security headers. Fails on any console error, which includes CSP violations (e.g. an inline style that
// `style-src 'self'` blocks) and React runtime errors.

function trackErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("pageerror", (e) => errors.push(String(e)));
  return errors;
}

const card = (page: Page, title: string) => page.locator("article", { hasText: title });

test("feed renders, story clusters fold into one card, no CSP or runtime errors", async ({ page }) => {
  const errors = trackErrors(page);
  await page.goto("/");
  await expect(card(page, "Fortinet FortiOS authentication bypass")).toBeVisible();

  const lead = card(page, "Fortinet warns of new FortiOS zero-day");
  await expect(lead).toBeVisible();
  await expect(lead.getByText("+2 sumber")).toBeVisible();
  // the other outlets' copies are folded into the lead card, not listed separately
  await expect(card(page, "Fortinet Confirms Active Exploitation")).toHaveCount(0);

  await lead.locator("header").click();
  const detail = page.getByText(/Diberitakan juga oleh \(2\)/);
  await expect(detail).toBeVisible();
  await page.keyboard.press("Escape");

  expect(errors).toEqual([]);
});

test("settings shows source health", async ({ page }) => {
  const errors = trackErrors(page);
  await page.goto("/");
  await page.getByRole("button", { name: /Pengaturan/ }).first().click();
  await expect(page.getByRole("heading", { name: "Kesehatan sumber" })).toBeVisible();
  await expect(page.getByLabel("Pengaturan").getByText("NVD")).toBeVisible();
  expect(errors).toEqual([]);
});

test("category tabs load their items", async ({ page }) => {
  const errors = trackErrors(page);
  await page.goto("/");
  await page.getByRole("navigation", { name: "Kategori" }).filter({ visible: true }).getByRole("button", { name: /Lowongan/ }).click();
  await expect(card(page, "Senior Penetration Tester")).toBeVisible();
  await page.getByRole("navigation", { name: "Kategori" }).filter({ visible: true }).getByRole("button", { name: /Bisnis/ }).click();
  await expect(card(page, "IHSG Ditutup Melemah")).toBeVisible();
  expect(errors).toEqual([]);
});
