import { expect, test } from "@playwright/test";
import { randomBytes } from "node:crypto";
import { startServer } from "./server";
import { code } from "./otp";
import { accessibility } from "./components";
test.use({ trace: "off", screenshot: "off", video: "off" });
test("S3.12: a real account issues a token and reads its audit and security settings", async ({
  page,
  request,
}) => {
  const srv = await startServer({}, true);
  try {
    const api = srv.origin + "/api/v1/",
      browser = page.context().request;
    const headers = { Origin: srv.origin, "X-Servox-Request": "1" };
    const password = randomBytes(24).toString("base64url");
    const post = (path: string, data: Record<string, string>) =>
      browser.post(api + path, { headers, data });
    expect(
      (
        await post("setup", {
          token: srv.setupToken,
          username: "screenowner",
          password,
        })
      ).status(),
    ).toBe(201);
    expect(
      (
        await post("auth/login", { username: "screenowner", password })
      ).status(),
    ).toBe(200);
    const enrollment = await post("me/totp/setup", {});
    expect(enrollment.status()).toBe(200);
    const { manual_key: seed } = await enrollment.json();
    expect((await post("me/totp/enable", { code: code(seed) })).status()).toBe(
      200,
    );
    await page.goto(srv.origin + "/profile");
    await page.getByRole("link", { name: "Управление токенами API" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Токены API",
    );
    const name = "Журнал соединений";
    await page.getByRole("textbox", { name: "Название токена" }).fill(name);
    const created = page.waitForResponse(
      (r) => r.url() === api + "tokens" && r.request().method() === "POST",
    );
    await page
      .getByRole("button", { name: "Создать токен", exact: true })
      .click();
    expect((await created).status()).toBe(201);
    const receipt = page.getByRole("textbox", { name: "Значение токена" });
    await expect(receipt).toBeVisible();
    const token = await receipt.inputValue();
    expect(token.startsWith("svx_") && token.length === 47).toBe(true);
    await page.getByRole("button", { name: "Токен сохранён" }).click();
    await expect(receipt).toHaveCount(0);
    await expect(
      page.getByRole("listitem").filter({ hasText: name }),
    ).toBeVisible();
    expect(
      (
        await request.get(api + "auth/me", {
          headers: { Authorization: "Bearer " + token },
        })
      ).status(),
    ).toBe(200);
    await accessibility(page);
    const entries = page.waitForResponse(
      (r) =>
        new URL(r.url()).pathname === "/api/v1/audit" &&
        r.request().method() === "GET",
    );
    await page.goto(srv.origin + "/audit");
    const envelope = await entries;
    expect(envelope.status()).toBe(200);
    const payload = await envelope.json();
    expect(
      payload.items.some(
        (x: { action: string; result: string }) =>
          x.action === "token.create" && x.result === "ok",
      ),
    ).toBe(true);
    expect(JSON.stringify(payload).includes(token)).toBe(false);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Журнал аудита",
    );
    await accessibility(page);
    const policy = page.waitForResponse(
      (r) =>
        new URL(r.url()).pathname === "/api/v1/settings" &&
        r.request().method() === "GET",
    );
    await page.goto(srv.origin + "/settings");
    expect((await policy).status()).toBe(200);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await accessibility(page);
  } finally {
    await srv.stop();
  }
});
