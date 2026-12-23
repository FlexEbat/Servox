import { startServer, fixtureEnv } from "./server";
import { test, expect } from "@playwright/test";
import { accessibility, examples } from "./components";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { access } from "node:fs/promises";

import { join } from "node:path";
import { fileURLToPath } from "node:url";
let origin: string, dataDir: string;
test.beforeAll(() => {
  origin = fixtureEnv("PW_SERVOX_MAIN");
  dataDir = fixtureEnv("PW_SERVOX_MAIN_DIR");
});
test("S0A.2 S0A.9 S0A.11 S0A.14: real shell, liveness, theme, fallback and accessibility", async ({
  page,
  request,
}) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });
  const h = await request.get(origin + "/healthz");
  expect(h.status()).toBe(200);
  expect(h.headers()["x-frame-options"]).toBe("DENY");
  const notFound = await request.get(origin + "/api/v1/missing");
  expect(notFound.status()).toBe(404);
  expect((await notFound.json()).error.code).toBe("not_found");
  await page.goto(origin + "/nested/route");
  await expect(page.getByRole("status")).toHaveText("Сервис отвечает");
  await page.keyboard.press("Tab");
  await expect(page.locator("a.skip")).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("main")).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(
    page.getByRole("button", { name: "Проверить связь" }),
  ).toBeFocused();
  await page.keyboard.press("Space");
  await expect(page.getByRole("status")).toHaveText("Сервис отвечает");
  for (const theme of ["light", "dark"]) {
    await page.getByRole("combobox", { name: "Тема" }).selectOption(theme);
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await page.setViewportSize({ width: 320, height: 680 });
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(320);
    await accessibility(page);
  }
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect(errors).toEqual([]);
});

test("S0A.14: real primitive renderers, contrast and layout in both themes", async ({
  page,
}) => {
  test.setTimeout(100000);
  const errors = await examples(page, origin);
  for (const theme of ["light", "dark"]) {
    await page.getByRole("combobox", { name: "Тема" }).selectOption(theme);
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await page.setViewportSize({ width: 320, height: 680 });
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(320);
    await expect(
      page.getByText("Item name", { exact: true }).last(),
    ).toBeVisible();
    await accessibility(page);
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.evaluate(() => {
      document.documentElement.style.zoom = "2";
    });
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(1280);
    await page.evaluate(() => {
      document.documentElement.style.zoom = "";
    });
    await expect(page.locator(".xterm-rows")).toContainText(
      "Example console output",
    );
  }
  expect(errors).toEqual([]);
});
test("S0A.14: control contracts, keyboard focus, virtual log, local terminal and editor", async ({
  page,
}) => {
  test.setTimeout(90000);
  const errors = await examples(page, origin);
  const by = (s: string) => page.getByRole("button", { name: s, exact: true });
  await page.getByLabel("Example name").fill("demo");
  await expect(page.getByLabel("Example name")).not.toHaveAttribute(
    "aria-invalid",
    "true",
  );
  await by("Show password").click();
  await expect(page.getByLabel("Example password")).toHaveAttribute(
    "type",
    "text",
  );
  await page.getByLabel("Schedule expression").fill("valid");
  await expect(page.getByText("Upcoming")).toBeVisible();
  await page.getByLabel("Schedule expression").fill("invalid");
  await expect(page.getByLabel("Schedule expression")).toHaveAttribute(
    "aria-invalid",
    "true",
  );
  const start = page.getByRole("tab", { name: "First tab" });
  await start.focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "Last tab" })).toBeFocused();
  await page.keyboard.press("Home");
  await expect(start).toBeFocused();
  const table = page.getByRole("table", { name: "Inventory" });
  await table.getByRole("button", { name: "Item name" }).click();
  await expect(table.locator("tbody tr").first()).toContainText("Alpha");
  await page.getByLabel("Select page", { exact: true }).check();
  await expect(page.getByLabel("Select two", { exact: true })).toBeChecked();
  await page
    .getByRole("navigation", { name: "Data pages", exact: true })
    .getByRole("button", { name: "Next page" })
    .click();
  await expect(table.locator("tbody tr")).toHaveCount(1);
  await by("Open panel").focus();
  await page.keyboard.press("Enter");
  const dlg = page.getByRole("dialog", { name: "Information panel" });
  await expect(dlg).toBeVisible();
  await expect(by("First action")).toBeFocused();
  await page.keyboard.press("Shift+Tab");
  await expect(by("Close panel")).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(by("First action")).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(by("Open panel")).toBeFocused();
  await page.keyboard.press("Tab");
  await page.keyboard.press("Space");
  const submit = by("Remove sample");
  await expect(submit).toBeDisabled();
  await page.getByLabel("Confirmation phrase").fill("remove");
  await expect(submit).toBeDisabled();
  await page.getByLabel("Confirmation phrase").fill("REMOVE");
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(page.getByTestId("confirm-count")).toHaveText("1");
  await expect(by("Open confirmation")).toBeFocused();
  await by("Show explanation").focus();
  await expect(page.getByRole("tooltip")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("tooltip")).toBeHidden();
  const log = page.getByRole("region", { name: "Sample logs" });
  await expect(log).toContainText("Record 399");
  expect(await log.locator(".log-line").count()).toBeLessThan(35);
  await page.getByLabel("Find record").fill("unique needle");
  await expect(log.locator(".log-line")).toHaveCount(1);
  await page.getByLabel("Log stream").selectOption("stderr");
  await expect(log).toContainText("No matching records");
  await page.getByLabel("Wrap logs").check();
  await expect(log).toHaveClass(/wrapped/);
  const editor = page.getByRole("textbox", { name: "Sample editor" });
  await editor.fill("key: value");
  await expect(page.getByTestId("editor-text")).toHaveText("key: value");
  await by("Change language").click();
  await by("Toggle read only").click();
  await expect(editor).toHaveAttribute("contenteditable", "false");
  await by("Reconnect").click();
  await expect(by("Reconnect")).toBeDisabled();
  await by("Reader mode").click();
  await expect(page.locator(".reader-output")).toContainText(
    "Example console output",
  );
  await page.getByRole("textbox", { name: "Console input" }).fill("hello");
  await by("Send input").click();
  await expect(page.getByTestId("sent")).toHaveText(JSON.stringify("hello\r"));
  await by("Pipe").click();
  await expect(page.getByTestId("sent")).toHaveText(JSON.stringify("|"));
  await by("Reader mode").click();
  await page.keyboard.press("Escape");
  await expect(by("Leave console")).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(by("Requests")).toBeFocused();
  await page.keyboard.press("Space");
  await expect(by("Requests")).toHaveAttribute("aria-pressed", "false");
  expect(errors).toEqual([]);
});

test("S0A.3: invalid process configuration exits 1 before opening storage or listening", async () => {
  if (!dataDir) throw new Error("Missing isolated test data");
  for (const [key, value] of [
    ["SERVOX_LISTEN", "127.0.0.1:0"],
    ["SERVOX_LISTEN", "0.0.0.0:8080"],
    ["SERVOX_LISTEN", "bad address:8080"],
    ["SERVOX_MAX_BODY_BYTES", "0"],
    ["SERVOX_BEHIND_PROXY", "true"],
    ["SERVOX_ALLOW_INSECURE_HTTP", "false"],
  ]) {
    const dir = join(dataDir, "not-created");
    const proc = spawn(
      fileURLToPath(new URL("../bin/servox-e2e", import.meta.url)),
      ["serve"],
      {
        env: { PATH: process.env.PATH, SERVOX_DATA_DIR: dir, [key]: value },
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    let stdout = "",
      stderr = "";
    proc.stdout.on("data", (v) => (stdout += v.toString()));
    proc.stderr.on("data", (v) => (stderr += v.toString()));
    const [code] = await once(proc, "close");
    expect(code).toBe(1);
    expect(stdout).toBe("");
    expect(stderr).toContain(key);
    await expect(access(dir)).rejects.toMatchObject({ code: "ENOENT" });
  }
});

test("S0A.14 BUG-3: mobile reading order and keyboard order agree", async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 680 });
  await page.goto(origin + "/");
  const nav = page.getByRole("link", { name: "Обзор" }),
    theme = page.getByRole("combobox", { name: "Тема" });
  await page.keyboard.press("Tab");
  await expect(page.locator("a.skip")).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(nav).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(theme).toBeFocused();
  const n = await nav.boundingBox(),
    t = await theme.boundingBox();
  expect(n).not.toBeNull();
  expect(t).not.toBeNull();
  if (!n || !t) throw new Error("Missing mobile header controls");
  expect(n.y + n.height).toBeLessThanOrEqual(t.y);
});

for (const stage of ["before", "after"] as const) {
  test(
    "S0A.14 BUG-4: switching local terminal samples isolates input and output " +
      stage +
      " async mount",
    async ({ page }) => {
      let release = () => {};
      const pending = new Promise<void>((ok) => (release = ok));
      const errors = await examples(
        page,
        origin,
        stage === "before" ? pending : undefined,
      );
      const by = (text: string) =>
        page.getByRole("button", { name: text, exact: true });
      if (stage === "before")
        await expect(page.locator(".xterm-screen")).toHaveCount(0);
      await by("Reconnect").click();
      await by("Reader mode").click();
      const field = page.getByRole("textbox", { name: "Console input" });
      await field.fill("unsent A draft");
      await by("Control").click();
      await expect(by("Control")).toHaveAttribute("aria-pressed", "true");
      await by(
        stage === "before" ? "Choose console B" : "Queue A and switch",
      ).click();
      await expect(field).toHaveValue("");
      await expect(by("Control")).toHaveAttribute("aria-pressed", "false");
      await expect(page.locator(".reader-output")).toHaveText("Only session B");
      release();
      await expect(page.locator(".xterm-screen")).toBeAttached();
      await by("Reader mode").click();
      await expect(page.locator(".xterm-rows")).toContainText("Only session B");
      await expect(page.locator(".xterm-rows")).not.toContainText(
        "Pending data A",
      );
      await expect(page.locator(".xterm-rows")).not.toContainText(
        "Example console output",
      );
      await by("Reader mode").click();
      await field.fill("new B input");
      await by("Send input").click();
      await expect(page.getByTestId("sent")).toHaveText(
        JSON.stringify("new B input\r"),
      );
      expect(errors).toEqual([]);
    },
  );
}

test("S0A.10 BUG-6: real binary accepts the HTTPS scheme of its configured TLS terminator", async ({
  request,
}) => {
  const proxy = await startServer({
    SERVOX_BEHIND_PROXY: "1",
    SERVOX_TRUSTED_PROXIES: "127.0.0.1/32",
  });
  try {
    const headers = {
      Host: "panel.example",
      Origin: "https://panel.example",
      "X-Forwarded-Proto": "https",
      "X-Servox-Request": "1",
      Cookie: "servox_session=test",
    };
    expect((await request.get(proxy.origin + "/healthz")).status()).toBe(200);
    const valid = await request.post(proxy.origin + "/api/v1/example", {
      headers,
    });
    expect(valid.status()).toBe(404);
    expect((await valid.json()).error.code).toBe("not_found");
    expect(
      (
        await request.post(proxy.origin + "/api/v1/example", {
          headers: { ...headers, Origin: "https://other.example" },
        })
      ).status(),
    ).toBe(403);
    expect(
      (await request.post(origin + "/api/v1/example", { headers })).status(),
    ).toBe(403);
  } finally {
    await proxy.stop();
  }
});
