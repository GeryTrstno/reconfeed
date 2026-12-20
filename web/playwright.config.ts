import { defineConfig, devices } from "@playwright/test";

// UI smoke test against the demo build (static snapshot, no Worker/D1), served with the production CSP.
// `npm run e2e` builds it first.
export default defineConfig({
  testDir: "e2e",
  timeout: 20_000,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? "github" : "list",
  use: { baseURL: "http://localhost:4173", trace: "off" },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } } },
    { name: "mobile", use: { ...devices["Pixel 7"] } },
  ],
  webServer: { command: "node e2e/serve.mjs dist-demo 4173", url: "http://localhost:4173", reuseExistingServer: !process.env.CI },
});
