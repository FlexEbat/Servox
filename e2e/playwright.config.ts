import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: ".",
  testMatch: "**/*.spec.ts",
  workers: 1,
  reporter: process.env.CI
    ? "list"
    : [
        ["list"],
        ["html", { outputFolder: "playwright-report", open: "never" }],
      ],
  globalSetup: "./global-setup.ts",
  use: {
    browserName: "chromium",
    screenshot: process.env.CI ? "off" : "only-on-failure",
    trace: process.env.CI ? "off" : "retain-on-failure",
  },
});
