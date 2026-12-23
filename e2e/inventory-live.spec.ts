import { expect, test } from "@playwright/test";
import { randomBytes } from "node:crypto";
import { startServer } from "./server";
import { code } from "./otp";
import { accessibility } from "./components";

test.use({ trace: "off", screenshot: "off", video: "off" });

test("S4.1 BUG-38: a real private catalog retains an offline card and never navigates to its address", async ({
  page,
}) => {
  const srv = await startServer({}, true);
  try {
    let foreign = 0;
    await page.context().route("**/*", async (r) => {
      if (new URL(r.request().url()).origin !== srv.origin) {
        foreign++;
        return r.abort();
      }
      return r.continue();
    });
    const api = srv.origin + "/api/v1/";
    const browser = page.context().request;
    const headers = { Origin: srv.origin, "X-Servox-Request": "1" };
    const post = (path: string, data: Record<string, string>) =>
      browser.post(api + path, { data, headers });
    const password = randomBytes(24).toString("base64url");
    expect(
      (
        await post("setup", {
          token: srv.setupToken,
          username: "cardowner",
          password,
        })
      ).status(),
    ).toBe(201);
    expect(
      (await post("auth/login", { username: "cardowner", password })).status(),
    ).toBe(200);
    const enrollment = await post("me/totp/setup", {});
    expect(enrollment.status()).toBe(200);
    const { manual_key } = await enrollment.json();
    const enabled = await post("me/totp/enable", { code: code(manual_key) });
    expect(enabled.status()).toBe(200);
    const { recovery_codes } = await enabled.json();

    await page.goto(srv.origin + "/servers");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Каталог серверов",
    );
    await page
      .getByRole("button", { name: "Добавить карточку", exact: true })
      .click();
    const name = "Северный архив",
      host = "Bu\u0308cher.example.invalid";
    await page.getByLabel("Название карточки", { exact: true }).fill(name);
    await page.getByLabel("Адрес узла", { exact: true }).fill(host);
    await page.getByLabel("Порт", { exact: true }).fill("2222");
    const submitted = page.waitForResponse(
      (r) => r.url() === api + "servers" && r.request().method() === "POST",
    );
    await page
      .getByRole("button", { name: "Создать карточку", exact: true })
      .click();
    const created = await submitted;
    expect(created.status()).toBe(201);
    const { id, host: storedHost } = await created.json();
    expect(storedHost).toBe("bücher.example.invalid");
    const notes = "  Первая строка\n\tВторая строка  ",
      renamed = "Новый архив";
    const seeded = await browser.patch(api + "servers/" + id, {
      headers,
      data: { description: notes },
    });
    expect(seeded.status()).toBe(200);
    await page.goto(srv.origin + "/servers");
    const detail = page.getByRole("link", { name, exact: true });
    await expect(detail).toHaveAttribute("href", "/servers/" + id);
    await detail.click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Карточка сервера",
    );
    await expect(
      page.getByText("Доступность не проверялась", { exact: true }).first(),
    ).toBeVisible();
    expect(
      await page
        .locator("a[href]")
        .evaluateAll((els) =>
          els.some((el) => el.getAttribute("href")?.includes(".invalid")),
        ),
    ).toBe(false);
    await accessibility(page);
    await page
      .getByRole("button", { name: "Изменить карточку", exact: true })
      .click();
    const editor = page.getByRole("dialog", { name: "Изменить карточку" });
    await expect(editor.getByLabel("Описание", { exact: true })).toHaveValue(
      notes,
    );
    await editor.getByLabel("Название карточки", { exact: true }).fill(renamed);
    const update = page.waitForResponse(
      (r) =>
        r.url() === api + "servers/" + id && r.request().method() === "PATCH",
    );
    await editor
      .getByRole("button", { name: "Сохранить изменения", exact: true })
      .click();
    const updated = await update;
    expect(updated.status()).toBe(200);
    expect(updated.request().postDataJSON()).toEqual({ name: renamed });
    expect((await updated.json()).description).toBe(notes);
    await expect(editor).toBeHidden();
    const until = new Date(Date.now() + 24 * 3600 * 1000);
    const local = new Date(until.getTime() - until.getTimezoneOffset() * 60000)
      .toISOString()
      .slice(0, 16);
    await page.getByLabel("Обслуживание до", { exact: true }).fill(local);
    const changed = page.waitForResponse(
      (r) =>
        r.url() === api + "servers/" + id + "/maintenance" &&
        r.request().method() === "PUT",
    );
    await page
      .getByRole("button", { name: "Сохранить период", exact: true })
      .click();
    expect((await changed).status()).toBe(200);
    const read = await browser.get(api + "servers/" + id);
    expect((await read.json()).maintenance_until).not.toBeNull();
    expect(
      (
        await post("auth/step-up", { password, code: recovery_codes[0] })
      ).status(),
    ).toBe(200);
    expect(
      (
        await browser.delete(api + "servers/" + id, {
          headers,
          data: { mode: "forget", confirm_name: renamed },
        })
      ).status(),
    ).toBe(204);
    await page.goto(srv.origin + "/servers");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Каталог серверов",
    );
    await expect(
      page.getByRole("link", { name: renamed, exact: true }),
    ).toHaveCount(0);
    expect((await browser.get(api + "servers/" + id)).status()).toBe(404);
    expect(foreign).toBe(0);
  } finally {
    await srv.stop();
  }
});
