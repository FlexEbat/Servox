import { expect, test, type Page } from "@playwright/test";
import { code } from "./otp";
import { randomBytes } from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { startServer } from "./server";
import { accessibility } from "./components";
test.use({ trace: "off", screenshot: "off" });
async function field(page: Page, label: string, v: string) {
  const el = page.getByRole("main").getByLabel(label, { exact: true });
  await el.focus();
  await page.keyboard.insertText(v);
}
async function button(page: Page, label: string) {
  await page
    .getByRole("main")
    .getByRole("button", { name: label, exact: true })
    .focus();
  await page.keyboard.press("Enter");
}
test("S2.13: keyboard setup, login, two factors, profile and administration", async ({
  page,
}) => {
  test.setTimeout(120000);
  const srv = await startServer({}, true);
  const username = "fixtureowner",
    password = "sample e2e profile pass";
  try {
    expect(srv.setupToken.length).toBeGreaterThan(20);
    await page.goto(srv.origin + "/setup");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Первоначальная настройка",
    );
    await page.keyboard.press("Tab");
    await expect(page.locator("a.skip")).toBeFocused();
    await page.keyboard.press("Enter");
    await page.keyboard.press("Tab");
    await expect(
      page.getByLabel("Код первоначальной настройки", { exact: true }),
    ).toBeFocused();
    await page.keyboard.insertText(srv.setupToken);
    await field(page, "Имя пользователя", username);
    await field(page, "Пароль", password);
    await accessibility(page);
    await button(page, "Создать первого администратора");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Вход");
    await field(page, "Имя пользователя", "missing-person");
    await field(page, "Пароль", "sample mismatch");
    await button(page, "Войти");
    await expect(page.getByRole("alert")).toHaveText(
      "Неверные данные для входа",
    );
    await page.getByLabel("Имя пользователя", { exact: true }).fill(username);
    await field(page, "Пароль", "sample mismatch");
    await button(page, "Войти");
    await expect(page.getByRole("alert")).toHaveText(
      "Неверные данные для входа",
    );
    await field(page, "Пароль", password);
    await button(page, "Войти");
    await button(page, "Получить ключ");
    await expect(page.getByRole("img", { name: /QR-код/ })).toBeVisible();
    const manual = page.getByRole("textbox", {
      name: "Ключ для ручного ввода",
    });
    await manual.focus();
    await page.keyboard.press("Control+a");
    const seed = await manual.inputValue();
    expect(
      await manual.evaluate((el) => (el as HTMLInputElement).selectionEnd),
    ).toBe(seed.length);
    await field(page, "Одноразовый код", code(seed));
    await accessibility(page);
    await button(page, "Подтвердить код");
    const sheet = page.getByRole("textbox", { name: "Коды восстановления" });
    await sheet.focus();
    await page.keyboard.press("Control+a");
    const sheetValue = await sheet.inputValue();
    expect(
      await sheet.evaluate((el) => (el as HTMLTextAreaElement).selectionEnd),
    ).toBe(sheetValue.length);
    const recovery = sheetValue.split("\n");
    expect(recovery).toHaveLength(10);
    await button(page, "Коды сохранены");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Мой профиль",
    );
    await expect(page.getByText("Этот сеанс", { exact: true })).toBeVisible();
    await page
      .getByLabel("Отображаемое имя", { exact: true })
      .fill("Тестовый профиль");
    await page
      .getByRole("region", { name: "Настройки профиля" })
      .getByRole("combobox", { name: "Тема" })
      .selectOption("light");
    await button(page, "Сохранить");
    await expect(
      page.getByRole("status").filter({ hasText: "Изменения сохранены" }),
    ).toBeVisible();
    await accessibility(page);
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    await button(page, "Выйти");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Вход");
    await field(page, "Имя пользователя", username);
    await field(page, "Пароль", password);
    await button(page, "Войти");
    await expect(page).toHaveURL(/\/login\/totp/);
    await field(page, "Код приложения или восстановления", recovery[0]);
    await button(page, "Подтвердить код");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Мой профиль",
    );
    await page.getByRole("link", { name: "Пользователи" }).focus();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Пользователи",
    );
    await field(page, "Пароль", password);
    await field(page, "Код приложения или восстановления", recovery[1]);
    await button(page, "Подтвердить");
    await expect(
      page.getByRole("status").filter({ hasText: "Изменения сохранены" }),
    ).toBeVisible();
    await field(page, "Имя пользователя", "fixtureviewer");
    await button(page, "Создать пользователя");
    await expect(
      page.getByRole("button", { name: "fixtureviewer", exact: true }),
    ).toBeVisible();
    await accessibility(page);
    await button(page, "fixtureviewer");
    await expect(
      page.getByRole("heading", {
        name: "Изменить пользователя: fixtureviewer",
      }),
    ).toBeVisible();
    const before = await page.evaluate(() => [
      ...Object.keys(localStorage),
      ...Object.keys(sessionStorage),
    ]);
    expect(before.every((k) => k === "servox.theme")).toBeTruthy();
  } finally {
    await srv.stop();
  }
});
test("S2.11: owner CLI works while the panel is serving and refuses a missing or wrong master", async () => {
  const s = await startServer({}, true);
  const binary = fileURLToPath(new URL("../bin/servox-e2e", import.meta.url));
  const run = promisify(execFile);
  try {
    const env = {
      PATH: process.env.PATH,
      SERVOX_DATA_DIR: s.dataDir,
      SERVOX_MASTER_KEY_FILE: s.keyFile,
    };
    const a = await run(binary, ["admin", "create", "--json", "fixturecli"], {
      env,
    });
    const result = JSON.parse(a.stdout);
    expect(result.user.must_change_password).toBeTruthy();
    expect(result.temporary_password.length).toBeGreaterThan(20);
    expect(a.stderr).not.toContain(result.temporary_password);
    for (const verb of ["reset-password", "unlock", "disable-2fa"]) {
      const r = await run(binary, ["admin", verb, "fixturecli"], { env });
      expect(r.stderr).toContain(verb);
    }
    await expect(
      run(binary, ["admin", "unlock", "fixturecli"], {
        env: {
          ...env,
          SERVOX_MASTER_KEY_FILE: "",
          SERVOX_MASTER_KEY: Buffer.alloc(32, 99).toString("base64"),
        },
      }),
    ).rejects.toMatchObject({ code: 1 });
  } finally {
    await s.stop();
  }
});

test("S2.13 BUG-31: overview and direct sign-in keep live account navigation", async ({
  page,
}) => {
  const s = await startServer({}, true);
  const post = (path: string, data: unknown) =>
    page.request.post(s.origin + "/api/v1" + path, {
      data,
      headers: { Origin: s.origin, "X-Servox-Request": "1" },
    });
  const pw = "sample navigation password";
  try {
    await page.goto(s.origin + "/");
    await expect(
      page.getByRole("link", { name: "Войти", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("link", { name: "Мой профиль", exact: true }),
    ).toHaveCount(0);
    expect(
      (
        await post("/setup", {
          token: s.setupToken,
          username: "routeowner",
          password: pw,
        })
      ).status(),
    ).toBe(201);
    expect(
      (
        await post("/auth/login", { username: "routeowner", password: pw })
      ).status(),
    ).toBe(200);
    const enroll = async () => {
      const r = await post("/me/totp/setup", {});
      expect(r.status()).toBe(200);
      const seed = (await r.json()).manual_key as string;
      const enabled = await post("/me/totp/enable", { code: code(seed) });
      expect(enabled.status()).toBe(200);
      return (await enabled.json()).recovery_codes as string[];
    };
    const recovery = await enroll();
    await page.goto(s.origin + "/profile");
    await page.getByRole("link", { name: "Обзор", exact: true }).click();
    await expect(
      page.getByRole("link", { name: "Мой профиль", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("link", { name: "Войти", exact: true }),
    ).toHaveCount(0);
    await page.getByRole("link", { name: "Пользователи", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Пользователи",
    );
    await page.goto(s.origin + "/login?next=%2Fusers");
    await expect(page).toHaveURL(s.origin + "/users");
    await page.goto(s.origin + "/login?next=%2Flogin");
    await expect(page).toHaveURL(s.origin + "/profile");
    expect(
      (
        await post("/auth/step-up", { password: pw, code: recovery[0] })
      ).status(),
    ).toBe(200);
    expect(
      (
        await post("/users", {
          username: "routeviewer",
          password: pw,
          role: "viewer",
        })
      ).status(),
    ).toBe(201);
    expect((await post("/auth/logout", {})).status()).toBe(204);
    expect(
      (
        await post("/auth/login", { username: "routeviewer", password: pw })
      ).status(),
    ).toBe(200);
    const changed = await page.request.put(s.origin + "/api/v1/me/password", {
      headers: { Origin: s.origin, "X-Servox-Request": "1" },
      data: { password: pw, new_password: pw + " new" },
    });
    expect(changed.status()).toBe(204);
    await enroll();
    await page.goto(s.origin + "/");
    await expect(
      page.getByRole("link", { name: "Мой профиль", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("link", { name: "Пользователи", exact: true }),
    ).toHaveCount(0);
    expect((await page.request.get(s.origin + "/api/v1/users")).status()).toBe(
      403,
    );
    expect((await post("/auth/logout", {})).status()).toBe(204);
    await page.reload();
    await expect(
      page.getByRole("link", { name: "Войти", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("link", { name: "Мой профиль", exact: true }),
    ).toHaveCount(0);
  } finally {
    await s.stop();
  }
});

test("owner can make enrollment optional without disabling existing factors", async ({
  page,
}) => {
  const srv = await startServer({}, true);
  const api = srv.origin + "/api/v1/";
  const request = page.context().request;
  const headers = { Origin: srv.origin, "X-Servox-Request": "1" };
  const post = (path: string, data: Record<string, string>) =>
    request.post(api + path, { headers, data });
  const account = {
    username: "enrollmentowner",
    password: randomBytes(24).toString("base64url"),
  };
  try {
    expect(
      (await post("setup", { ...account, token: srv.setupToken })).status(),
    ).toBe(201);
    expect(
      (await (await post("auth/login", account)).json()).needs_enrollment,
    ).toBe(true);
    expect((await request.get(api + "servers")).status()).toBe(403);
    const binary = fileURLToPath(new URL("../bin/servox-e2e", import.meta.url));
    await promisify(execFile)(binary, ["admin", "mfa-enrollment", "optional"], {
      env: {
        PATH: process.env.PATH,
        SERVOX_DATA_DIR: srv.dataDir,
        SERVOX_MASTER_KEY_FILE: srv.keyFile,
      },
    });
    expect((await request.get(api + "auth/me")).status()).toBe(401);
    await page.goto(srv.origin + "/servers");
    await field(page, "Имя пользователя", account.username);
    await field(page, "Пароль", account.password);
    await button(page, "Войти");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Каталог серверов",
    );
    expect((await request.get(api + "servers")).status()).toBe(200);
    expect(
      (
        await request.patch(api + "settings", {
          headers,
          data: { "auth.require_2fa": true },
        })
      ).status(),
    ).toBe(403);
    await page.goto(srv.origin + "/profile");
    await page.getByRole("button", { name: "Настроить второй фактор" }).click();
    await expect(
      page.getByRole("button", { name: "Получить ключ" }),
    ).toBeVisible();
    const enrolled = await (await post("me/totp/setup", {})).json();
    const activated = await post("me/totp/enable", {
      code: code(enrolled.manual_key),
    });
    expect(activated.status()).toBe(200);
    const codes = (await activated.json()).recovery_codes;
    expect(
      (
        await post("auth/step-up", {
          password: account.password,
          code: codes[0],
        })
      ).status(),
    ).toBe(200);
    await page.goto(srv.origin + "/settings");
    await page
      .getByRole("checkbox", { name: "Требовать второй фактор" })
      .check();
    await page.getByRole("button", { name: "Сохранить политики" }).click();
    await expect(page).toHaveURL(/\/login\?next=%2Fsettings$/);
    expect((await request.get(api + "auth/me")).status()).toBe(401);
    const next = await (await post("auth/login", account)).json();
    expect(next.needs_totp).toBe(true);
    expect((await request.get(api + "servers")).status()).toBe(401);
    expect((await post("auth/totp", { code: codes[1] })).status()).toBe(200);
    expect((await request.get(api + "servers")).status()).toBe(200);
  } finally {
    await srv.stop();
  }
});
