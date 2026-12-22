import { expect, test, type Page } from "@playwright/test";

// UI smoke test on the demo build (fixture snapshot e2e/fixtures), served with the production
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

const open = async (page: Page, hash: string) => {
  await page.goto(`/#${hash}`);
  // The hash alone does not reload a page that is already open.
  await page.reload();
};

test("an old CVE is back on top when a Metasploit module comes out", async ({ page }) => {
  const errors = trackErrors(page);
  await page.goto("/#tab=cve");
  const first = page.locator("article").first();
  await expect(first).toContainText("Acme Router command injection");
  await expect(first).toContainText("Modul Metasploit terbit");
  await first.locator("header").click();
  const detail = page.getByRole("dialog", { name: "Detail item" });
  await expect(detail.getByText("use exploit/linux/http/acme_router_rce")).toBeVisible();
  expect(errors).toEqual([]);
});

test("Cek Stack: from pasted scan to saved engagement", async ({ page }) => {
  const errors = trackErrors(page);
  await open(page, "page=stack");
  await page.getByLabel("Hasil scan atau daftar software").fill("Nmap scan report for web.example (10.0.0.5)\n80/tcp open http Apache httpd 2.4.49\n443/tcp open ssl/http Fortinet FortiGate 7.0.5");
  await expect(page.getByText("2 komponen terbaca")).toBeVisible();
  const finding = page.locator("article", { hasText: "CVE-2021-41773" });
  await expect(finding).toContainText("Versi terdampak");
  await expect(finding).toContainText("10.0.0.5:80");
  // Fixed in 2.4.60, so 2.4.49 is affected; the OpenSSH CVEs of the snapshot belong to nothing in this stack.
  await expect(page.locator("article", { hasText: "CVE-2024-38474" })).toBeVisible();
  await expect(page.locator("article", { hasText: "CVE-2016-6210" })).toHaveCount(0);

  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: ".md", exact: true }).click();
  expect((await download).suggestedFilename()).toMatch(/^cek-stack-.*\.md$/);

  await page.getByRole("button", { name: "Simpan sebagai engagement" }).click();
  await page.getByLabel("Nama engagement").fill("Klien Uji");
  await page.getByRole("button", { name: "Simpan", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Klien Uji" })).toBeVisible();
  await page.getByRole("button", { name: "Stack baru" }).click();
  await expect(page.getByRole("button", { name: /Klien Uji.*2 komponen/ })).toBeVisible();
  expect(errors).toEqual([]);
});

test("bug bounty programs: open one and follow it", async ({ page }) => {
  const errors = trackErrors(page);
  await open(page, "page=programs&id=h1:acme");
  await expect(page.getByText("*.acme.example", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Salin 2 domain root" })).toBeVisible();
  await page.getByRole("button", { name: /Ikuti.*Acme/ }).click();
  await expect(page.getByRole("button", { name: /Acme/, pressed: true })).toBeVisible();
  await page.getByLabel("Cari program").fill("globex");
  await expect(page.getByText("Acme Corp")).toHaveCount(0);
  expect(errors).toEqual([]);
});

test("trends lead to the feed", async ({ page }) => {
  const errors = trackErrors(page);
  await open(page, "page=trends");
  await expect(page.getByRole("img", { name: /Masuk CISA KEV: 12 minggu ini/ })).toBeVisible();
  await page.getByRole("button", { name: /Acme Router/ }).click();
  await expect(page.getByRole("dialog", { name: "Detail item" })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: /Path traversal/ }).click();
  await expect(page).toHaveURL(/tags=cwe-22/);
  expect(errors).toEqual([]);
});

test("a filter can be saved and opened again", async ({ page }) => {
  const errors = trackErrors(page);
  await open(page, "tab=cve&kev=1");
  await page.getByRole("button", { name: "Simpan filter" }).filter({ visible: true }).click();
  await page.getByLabel("Nama filter").fill("KEV saja");
  await page.getByRole("button", { name: "Simpan", exact: true }).click();
  await page.getByRole("button", { name: "Hapus filter CISA KEV" }).filter({ visible: true }).click();
  await expect(card(page, "Laravel framework XSS")).toBeVisible();
  await page.getByRole("button", { name: /KEV saja/ }).filter({ visible: true }).click();
  await expect(page).toHaveURL(/kev=1/);
  await expect(card(page, "Fortinet FortiOS authentication bypass")).toBeVisible();
  expect(errors).toEqual([]);
});
