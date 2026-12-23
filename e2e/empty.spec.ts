import { test, expect } from "@playwright/test";
import { fixtureEnv } from "./server";
import { accessibility } from "./components";
test("S0B.5: read-only empty instance serves the real shell in Chromium without console or CSP errors", async ({
  page,
  request,
}) => {
  const origin = fixtureEnv("PW_SERVOX_EMPTY");
  expect(origin).not.toBe(fixtureEnv("PW_SERVOX_MAIN"));
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) =>
      console.error("CSP violation: " + e.effectiveDirective),
    );
  });
  expect((await request.get(origin + "/healthz")).status()).toBe(200);
  const r = await page.goto(origin + "/");
  expect(r?.status()).toBe(200);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(page.getByRole("status")).toHaveText("Сервис отвечает");
  for (const theme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: theme as "light" | "dark" });
    await page.getByRole("combobox", { name: "Тема" }).selectOption(theme);
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await accessibility(page);
  }
  expect(errors).toEqual([]);
});
