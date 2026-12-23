import { expect, test, type Page, type Route } from "@playwright/test";
import { accessibility } from "./components";
import { fixtureEnv } from "./server";
test.use({ trace: "off", screenshot: "off", video: "off" });
test.afterEach(async ({ page }) => {
  if (!page.isClosed()) await page.goto("about:blank");
});
type Role = "viewer" | "operator" | "admin";
const standard = {
  id: "100",
  username: "demo-operator",
  role: "admin" as Role,
  display_name: "Демонстрация",
  email: "",
  locale: "ru",
  theme: "dark",
  timezone: "UTC",
  auth_source: "local",
  totp_enabled: true,
  must_change_password: false,
};
const policies: Record<string, number | boolean> = {
  "retention.jobs_days": 90,
  "retention.job_output_days": 30,
  "retention.audit_days": 365,
  "retention.alerts_days": 180,
  "retention.metrics_raw_hours": 48,
  "retention.metrics_rollup_days": 30,
  "retention.metrics_other_days": 7,
  "retention.terminal_rec_days": 30,
  "session.idle_minutes": 60,
  "session.absolute_hours": 12,
  "auth.require_2fa": true,
  "auth.local_login_enabled": true,
};
const cleanProvider = {
  enabled: true,
  issuer: "https://identity.example.invalid",
  client_id: "sample-client",
  scopes: ["openid", "profile"],
  name_claim: "name",
  group_claim: "groups",
  group_roles: { "Ops Team": "operator" },
  auto_create: false,
  allowed_email_domains: ["example.invalid"],
  trust_idp_mfa: false,
  has_client_secret: true,
  verified: false,
};
const row = {
  id: "31",
  at: "2030-01-03T08:30:00Z",
  actor_type: "user",
  actor_name: "sample actor",
  actor_id: "100",
  action: "settings.change",
  entity_type: "settings",
  entity_id: null,
  server_id: "10",
  ip: "",
  result: "ok",
  details: { http_status: 200, unknown_field: "unlisted sample" },
  prev_hash: "aaaa",
  hash: "bbbb",
};
const metadata = {
  id: "9",
  user_id: "100",
  name: "Sample reader",
  role: "viewer",
  prefix: "sample09",
  ip_allowlist: [],
  expires_at: "2090-01-01T00:00:00Z",
  created_at: "2030-01-01T00:00:00Z",
  last_used_at: "",
  revoked_at: "",
};
type Handle = (path: string, method: string, route: Route) => Promise<boolean>;
async function stub(
  page: Page,
  opts: {
    role?: Role;
    source?: string;
    guest?: boolean;
    restricted?: boolean;
    local?: boolean;
    oidc?: boolean;
    custom?: Handle;
  } = {},
) {
  const origin = fixtureEnv("PW_SERVOX_MAIN");
  const deniedPaths: string[] = [];
  const safety = { unsafeURL: false, unexpected: 0 };
  await page.route(origin + "/api/v1/**", async (route) => {
    const req = route.request(),
      u = new URL(req.url()),
      p = u.pathname.slice("/api/v1".length),
      m = req.method();
    if (
      req.url().includes("svx_") ||
      u.searchParams.has("client_secret") ||
      u.searchParams.has("token")
    ) {
      safety.unsafeURL = true;
      await route.abort();
      return;
    }
    if (await opts.custom?.(p, m, route)) return;
    const json = async (x: unknown, status = 200) => {
      await route.fulfill({ status, json: x });
    };
    if (p === "/setup/status")
      return json({
        needs_setup: false,
        oidc_enabled: opts.oidc,
        local_login_enabled: opts.local,
      });
    if (p === "/auth/me") {
      if (opts.guest)
        return json(
          {
            error: { code: "unauthenticated", field: "" },
            request_id: "sample",
          },
          401,
        );
      return json({
        user: {
          ...standard,
          role: opts.role ?? "admin",
          auth_source: opts.source ?? "local",
        },
        needs_enrollment: !!opts.restricted,
        policies: { require_2fa: true },
        step_up_until: "",
      });
    }
    if (p === "/me/sessions" && m === "GET")
      return json({ items: [], total: 0 });
    if (
      opts.guest ||
      opts.restricted ||
      (opts.role &&
        opts.role !== "admin" &&
        (p === "/audit" || p.startsWith("/settings")))
    )
      deniedPaths.push(p);
    if (p === "/audit" && m === "GET") return json({ items: [row], total: 1 });
    if (p === "/audit/verify" && m === "GET")
      return json({ ok: true, ok_through: 31, first_broken: 0 });
    if (p === "/tokens" && m === "GET")
      return json({ items: [metadata], total: 1 });
    if (p === "/settings" && m === "GET") return json(policies);
    if (p === "/settings/oidc" && m === "GET") return json(cleanProvider);
    safety.unexpected++;
    await route.abort();
  });
  return { origin, deniedPaths, safety };
}
function latch() {
  let release!: () => void;
  const wait = new Promise<void>((r) => {
    release = r;
  });
  return { release, wait };
}
const region = (page: Page, name: string) =>
  page.getByRole("region", { name, exact: true });
test("S3.12: routes preserve roles, enrollment and the public login choices", async ({
  page,
}) => {
  const f = await stub(page, { role: "viewer" });
  await page.goto(f.origin + "/profile");
  await expect(
    page.getByRole("link", { name: "Управление токенами API" }),
  ).toHaveAttribute("href", "/tokens");
  await expect(page.locator("header a[href='/audit']")).toHaveCount(0);
  for (const path of ["/audit", "/settings"]) {
    await page.goto(f.origin + path);
    await expect(page.getByRole("alert")).toHaveText("Доступ запрещён");
  }
  expect(f.deniedPaths).toEqual([]);
  await page.unrouteAll();
  const restricted = await stub(page, { restricted: true });
  await page.goto(restricted.origin + "/tokens");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "Настроить второй фактор",
  );
  await expect(page.locator("header a[href='/settings']")).toHaveCount(0);
  expect(restricted.deniedPaths).toEqual([]);
  await page.unrouteAll();
  const guest = await stub(page, { guest: true, local: false, oidc: true });
  await page.goto(guest.origin + "/login?next=%2Faudit%3Fview%3Ddemo");
  await expect(
    page.getByRole("link", { name: "Войти через единый вход (OIDC)" }),
  ).toHaveAttribute("href", "/api/v1/auth/oidc/start?next=%2Faudit");
  await expect(page.getByLabel("Пароль", { exact: true })).toHaveCount(0);
  await page.goto(guest.origin + "/settings");
  await expect(page).toHaveURL(/\/login\?next=%2Fsettings$/);
  expect(guest.deniedPaths).toEqual([]);
  await page.unrouteAll();
  const old = await stub(page, { guest: true });
  await page.goto(old.origin + "/login");
  await expect(page.getByLabel("Пароль", { exact: true })).toBeVisible();
  await expect(page.locator("a[href*='/auth/oidc/start']")).toHaveCount(0);
});
test("BUG-32: an active OIDC session stays on the second factor until the server confirms it", async ({
  page,
}) => {
  let attempts = 0;
  let earlyReads = 0;
  let verified = false;
  const allow = latch();
  const f = await stub(page, {
    source: "oidc",
    custom: async (p, m, route) => {
      if (p === "/auth/oidc/callback") {
        await route.fulfill({
          status: 303,
          headers: { Location: "/login/totp?next=%2Fsettings" },
        });
        return true;
      }
      if (p === "/auth/totp" && m === "POST") {
        ++attempts;
        if (attempts === 1) {
          await route.fulfill({
            status: 401,
            json: {
              error: { code: "invalid_credentials", field: "code" },
              request_id: "sample",
            },
          });
        } else {
          await allow.wait;
          verified = true;
          await route.fulfill({ status: 204 });
        }
        return true;
      }
      if (p.startsWith("/settings") && !verified) ++earlyReads;
      return false;
    },
  });
  const challenge = /\/login\/totp\?next=%2Fsettings$/;
  try {
    await page.goto(f.origin + "/api/v1/auth/oidc/callback");
    const code = page.getByLabel("Код приложения или восстановления");
    await expect(code).toBeVisible();
    await expect(page).toHaveURL(challenge);
    await code.fill("111111");
    const confirm = page.getByRole("button", { name: "Подтвердить код" });
    await confirm.click();
    await expect(code).toHaveAttribute("aria-invalid", "true");
    await expect(page).toHaveURL(challenge);
    await code.fill("222222");
    await confirm.click();
    await expect.poll(() => attempts).toBe(2);
    await expect(page).toHaveURL(challenge);
    expect(earlyReads).toBe(0);
    allow.release();
    await expect(page).toHaveURL(/\/settings$/);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      "Настройки безопасности",
    );
    expect(earlyReads).toBe(0);
    expect(f.safety).toEqual({ unsafeURL: false, unexpected: 0 });
  } finally {
    allow.release();
  }
});
test("BUG-36: the audit screen shows only trusted role labels", async ({
  page,
}) => {
  const f = await stub(page, {
    custom: async (p, m, route) => {
      if (p !== "/audit" || m !== "GET") return false;
      await route.fulfill({
        json: {
          total: 2,
          items: [
            {
              ...row,
              action: "user.role_changed",
              details: { old_role: "admin", new_role: "viewer" },
            },
            {
              ...row,
              id: "32",
              action: "user.role_changed",
              details: { old_role: "admin", new_role: "unlisted-raw-role" },
            },
          ],
        },
      });
      return true;
    },
  });
  await page.goto(f.origin + "/audit");
  const events = region(page, "События");
  const summaries = events.getByText("Сведения о событии");
  await expect(summaries).toHaveCount(2);
  for (const summary of await summaries.all()) await summary.click();
  const valid = events.getByRole("listitem").first();
  await expect(valid.getByText("Прежняя роль", { exact: true })).toBeVisible();
  await expect(valid.getByText("Администратор", { exact: true })).toBeVisible();
  await expect(valid.getByText("Новая роль", { exact: true })).toBeVisible();
  await expect(valid.getByText("Наблюдатель", { exact: true })).toBeVisible();
  const invalid = events.getByRole("listitem").last();
  await expect(invalid.getByText("Прежняя роль", { exact: true })).toHaveCount(
    0,
  );
  await expect(events.getByText("unlisted-raw-role")).toHaveCount(0);
});
test("S3.5 S3.12: exact audit filters, pagination, read-only details and verification", async ({
  page,
}) => {
  const queries: URLSearchParams[] = [];
  let broken = false;
  const hold = latch();
  const f = await stub(page, {
    custom: async (p, m, r) => {
      if (p === "/audit" && m === "GET") {
        queries.push(new URL(r.request().url()).searchParams);
        if (queries.length === 1) await hold.wait;
        await r.fulfill({ json: { items: [row], total: 41 } });
        return true;
      }
      if (p === "/audit/verify") {
        await r.fulfill({
          json: broken
            ? { ok: false, ok_through: 30, first_broken: 31 }
            : { ok: true, ok_through: 31, first_broken: 0 },
        });
        return true;
      }
      return false;
    },
  });
  try {
    await page.goto(f.origin + "/audit");
    const events = region(page, "События");
    await expect(events).toHaveAttribute("aria-busy", "true");
    await expect(events.getByText("События не найдены")).toHaveCount(0);
    hold.release();
    await expect(
      events.getByText("settings.change", { exact: true }),
    ).toBeVisible();
    await page.getByLabel("Действие", { exact: true }).fill("settings.change");
    await page.getByLabel("Имя участника").fill("sample actor");
    await page.getByLabel("Идентификатор сервера").fill("10");
    await page.getByLabel("Результат", { exact: true }).selectOption("ok");
    await page.getByLabel("С", { exact: true }).fill("2030-01-02T10:00");
    await page.getByLabel("По", { exact: true }).fill("2030-01-03T09:00");
    await page.getByRole("button", { name: "Применить фильтры" }).click();
    await expect.poll(() => queries.length).toBe(2);
    const q = queries[1];
    expect(q.get("action")).toBe("settings.change");
    expect(q.get("actor")).toBe("sample actor");
    expect(q.get("server")).toBe("10");
    expect(q.get("result")).toBe("ok");
    expect(q.get("from")).toMatch(/Z$/);
    expect(q.get("to")).toMatch(/Z$/);
    await events.getByRole("button", { name: "Следующая страница" }).click();
    await expect.poll(() => queries.at(-1)?.get("offset")).toBe("20");
    await events.getByText("Сведения о событии").click();
    await expect(
      events.getByText("Статус HTTP", { exact: true }),
    ).toBeVisible();
    await expect(events.getByText("unlisted sample")).toHaveCount(0);
    await page.getByRole("button", { name: "Проверить цепочку" }).click();
    await expect(
      page.getByText("Цепочка проверена. Последняя проверенная запись: 31."),
    ).toBeVisible();
    broken = true;
    await page.getByRole("button", { name: "Проверить цепочку" }).click();
    await expect(page.getByRole("alert")).toContainText(
      "Первая проблемная запись: 31.",
    );
    expect(f.safety).toEqual({ unsafeURL: false, unexpected: 0 });
  } finally {
    hold.release();
  }
});
test("S3.6 S3.12: viewer's own tokens, one-time reveal, dismiss, pagehide and safe revoke", async ({
  page,
}) => {
  let creates = 0,
    deletes = 0;
  let sent: Record<string, unknown> = {};
  let revoked = false;
  const f = await stub(page, {
    role: "viewer",
    custom: async (p, m, r) => {
      if (p === "/tokens" && m === "GET") {
        await r.fulfill({
          json: {
            items: [
              {
                ...metadata,
                revoked_at: revoked ? "2030-01-01T09:00:00Z" : "",
              },
              {
                ...metadata,
                id: "11",
                user_id: "200",
                name: "Another account",
              },
            ],
            total: 2,
          },
        });
        return true;
      }
      if (p === "/tokens" && m === "POST") {
        creates++;
        sent = r.request().postDataJSON();
        await r.fulfill({
          status: 201,
          json: { item: metadata, token: "svx_" + "x".repeat(43) },
        });
        return true;
      }
      if (p === "/tokens/9" && m === "DELETE") {
        deletes++;
        revoked = true;
        await r.fulfill({ status: 204 });
        return true;
      }
      return false;
    },
  });
  await page.goto(f.origin + "/tokens");
  await expect(page.getByText("Sample reader", { exact: true })).toBeVisible();
  await expect(page.getByText("Another account")).toHaveCount(0);
  expect(
    await page.getByLabel("Роль токена").locator("option").allTextContents(),
  ).toEqual(["Наблюдатель"]);
  const name = page.getByLabel("Название токена", { exact: true }),
    create = page.getByRole("button", { name: "Создать токен", exact: true }),
    value = page.getByLabel("Значение токена");
  await name.fill("Metric reader");
  await page.getByLabel("Разрешённые сети (CIDR)").fill("192.0.2.0/24");
  await create.click();
  await expect(value).toBeVisible();
  expect(
    await value.evaluate(
      (el) =>
        (el as HTMLInputElement).readOnly &&
        (el as HTMLInputElement).value.length === 47,
    ),
  ).toBe(true);
  expect(sent).toEqual({
    name: "Metric reader",
    role: "viewer",
    ip_allowlist: ["192.0.2.0/24"],
  });
  expect(
    await page.evaluate(() =>
      [...Object.values(localStorage), ...Object.values(sessionStorage)].some(
        (x) => x.includes("svx_"),
      ),
    ),
  ).toBe(false);
  await page.getByRole("button", { name: "Токен сохранён" }).click();
  await expect(value).toHaveCount(0);
  await expect(create).toBeFocused();
  await name.fill("Ephemeral reader");
  await create.click();
  await expect(value).toBeVisible();
  await page.evaluate(() =>
    window.dispatchEvent(
      new PageTransitionEvent("pagehide", { persisted: true }),
    ),
  );
  await expect(value).toHaveCount(0);
  await page.evaluate(() =>
    window.dispatchEvent(
      new PageTransitionEvent("pageshow", { persisted: true }),
    ),
  );
  const revoke = page.getByRole("button", {
    name: "Отозвать токен",
    exact: true,
  });
  await revoke.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(revoke).toBeFocused();
  expect(deletes).toBe(0);
  await revoke.click();
  await dialog.getByLabel("Название для подтверждения").fill("Sample reader");
  await dialog.getByRole("button", { name: "Отозвать токен" }).click();
  await expect(page.getByText("Токен отозван.", { exact: true })).toBeVisible();
  expect(creates).toBe(2);
  expect(deletes).toBe(1);
  expect(f.safety).toEqual({ unsafeURL: false, unexpected: 0 });
});
test("S3.10 S3.11 BUG-37: OIDC-only step-up, bounded partial settings, write-only secret and honest metadata test", async ({
  page,
}) => {
  let cur = { ...policies };
  let provider = { ...cleanProvider };
  let patches: Record<string, unknown>[] = [];
  const writes: {
    hasSecret: boolean;
    isExpectedReplacement: boolean;
    writesReadonly: boolean;
    groups: unknown;
  }[] = [];
  const pendingSaves = [latch(), latch()];
  let tests = 0;
  let rejectNextSave = false;
  const f = await stub(page, {
    source: "oidc",
    custom: async (p, m, r) => {
      if (p === "/settings") {
        if (m === "PATCH") {
          const v = r.request().postDataJSON();
          patches.push(v);
          cur = { ...cur, ...v };
        }
        await r.fulfill({ json: cur });
        return true;
      }
      if (p === "/settings/oidc") {
        if (m === "PUT") {
          const v = r.request().postDataJSON();
          writes.push({
            hasSecret: Object.hasOwn(v, "client_secret"),
            isExpectedReplacement: v.client_secret === "fixture-only",
            writesReadonly:
              Object.hasOwn(v, "verified") ||
              Object.hasOwn(v, "has_client_secret"),
            groups: v.group_roles,
          });
          const pending = pendingSaves[writes.length - 1];
          if (pending) await pending.wait;
          if (rejectNextSave) {
            rejectNextSave = false;
            await r.fulfill({
              status: 403,
              json: {
                error: { code: "step_up_required", field: "" },
                request_id: "sample",
              },
            });
            return true;
          }
          provider = {
            ...provider,
            client_id: v.client_id,
            group_roles: v.group_roles,
          };
        }
        await r.fulfill({
          json: { ...provider, client_secret: "discarded-sample" },
        });
        return true;
      }
      if (p === "/settings/oidc/test" && m === "POST") {
        tests++;
        await r.fulfill({ json: { ok: true } });
        return true;
      }
      return false;
    },
  });
  await page.goto(f.origin + "/settings");
  await expect(
    page.getByRole("link", { name: "Подтвердить личность через OIDC" }),
  ).toHaveAttribute(
    "href",
    "/api/v1/auth/oidc/start?step_up=1&next=%2Fsettings",
  );
  await expect(page.getByLabel("Пароль", { exact: true })).toHaveCount(0);
  const jobs = page.getByLabel("История заданий, дней");
  await jobs.fill("0");
  await page.getByRole("button", { name: "Сохранить политики" }).click();
  await expect(jobs).toHaveAttribute("aria-invalid", "true");
  expect(patches).toHaveLength(0);
  await jobs.fill("100");
  await page.getByRole("button", { name: "Сохранить политики" }).click();
  await expect(page.getByText("Политики сохранены.")).toBeVisible();
  expect(patches).toEqual([{ "retention.jobs_days": 100 }]);
  await expect(
    page.getByLabel("Разрешать вход по локальному паролю"),
  ).toBeDisabled();
  const issuer = region(page, "Провайдер единого входа (OIDC)");
  const secret = issuer.getByLabel("Новый секрет клиента", { exact: true });
  await expect(secret).toHaveValue("");
  await issuer.getByLabel("Идентификатор клиента").fill("other-demo");
  await issuer.getByRole("button", { name: "Сохранить OIDC" }).click();
  await expect.poll(() => writes.length).toBe(1);
  try {
    expect(writes[0]).toEqual({
      hasSecret: false,
      isExpectedReplacement: false,
      writesReadonly: false,
      groups: { "Ops Team": "operator" },
    });
    await expect(secret).toBeDisabled();
    await expect(issuer.getByLabel("Идентификатор клиента")).toBeDisabled();
  } finally {
    pendingSaves[0].release();
  }
  await secret.fill("fixture-only");
  await issuer.getByRole("button", { name: "Сохранить OIDC" }).click();
  await expect.poll(() => writes.length).toBe(2);
  try {
    expect(writes[1].hasSecret).toBe(true);
    expect(writes[1].isExpectedReplacement).toBe(true);
    await expect(secret).toBeDisabled();
    await expect(secret).toHaveValue("");
  } finally {
    pendingSaves[1].release();
  }
  await issuer
    .getByRole("button", { name: "Проверить сохранённые настройки" })
    .click();
  await expect(
    issuer.getByText(
      "Метаданные доступны. Это не подтверждает вход пользователя.",
    ),
  ).toBeVisible();
  await expect(
    issuer.getByText("Вход через текущую конфигурацию ещё не подтверждён."),
  ).toBeVisible();
  await expect(
    page.getByLabel("Разрешать вход по локальному паролю"),
  ).toBeDisabled();
  expect(tests).toBe(1);
  rejectNextSave = true;
  await secret.fill("fixture-only-retry");
  await issuer.getByRole("button", { name: "Сохранить OIDC" }).click();
  await expect(issuer.getByRole("alert")).toContainText("введите его заново");
  await expect(secret).toHaveValue("");
  await page.goto(f.origin + "/profile");
  await expect(
    page.getByRole("region", { name: "Сменить пароль", exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("link", { name: "Подтвердить личность через OIDC" }),
  ).toHaveAttribute(
    "href",
    "/api/v1/auth/oidc/start?step_up=1&next=%2Fprofile",
  );
  expect(f.safety).toEqual({ unsafeURL: false, unexpected: 0 });
});
test("S3.12: delayed failure, retry and genuine empty token list", async ({
  page,
}) => {
  let calls = 0;
  const slow = latch();
  const f = await stub(page, {
    role: "operator",
    custom: async (p, m, r) => {
      if (p !== "/tokens" || m !== "GET") return false;
      calls++;
      if (calls === 1) {
        await slow.wait;
        await r.fulfill({
          status: 503,
          json: {
            error: { code: "internal_error", field: "" },
            request_id: "demo",
          },
        });
      } else await r.fulfill({ json: { items: [], total: 0 } });
      return true;
    },
  });
  try {
    await page.goto(f.origin + "/tokens");
    const list = region(page, "Выданные токены");
    await expect(list).toHaveAttribute("aria-busy", "true");
    await expect(list.getByText("Токенов пока нет")).toHaveCount(0);
    slow.release();
    await expect(list.getByRole("alert")).toBeVisible();
    await list.getByRole("button", { name: "Обновить" }).click();
    await expect(list.getByText("Токенов пока нет")).toBeVisible();
    await page.getByLabel("Роль токена").selectOption("operator");
    await expect(
      region(page, "Подтвердите личность").getByLabel("Пароль", {
        exact: true,
      }),
    ).toBeVisible();
    await expect(
      page.getByLabel("Роль токена").locator("option[value='admin']"),
    ).toHaveCount(0);
  } finally {
    slow.release();
  }
});
test("S3.12: three identity screens reflow with no axe violations in both themes", async ({
  page,
}) => {
  test.setTimeout(90000);
  const f = await stub(page);
  await page.setViewportSize({ width: 320, height: 780 });
  for (const [path, visible] of [
    ["/audit", "settings.change"],
    ["/tokens", "Sample reader"],
    ["/settings", "Вход через текущую конфигурацию ещё не подтверждён."],
  ]) {
    await page.goto(f.origin + path);
    await page.getByText(visible, { exact: true }).waitFor();
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
    const h = await page.getByRole("heading", { level: 1 }).innerText();
    await expect(page).toHaveTitle("Servox · " + h);
    for (const scheme of ["light", "dark"]) {
      await page.locator("header select").selectOption(scheme);
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth),
      ).toBeLessThanOrEqual(320);
      await accessibility(page);
    }
  }
  expect(f.safety).toEqual({ unsafeURL: false, unexpected: 0 });
});
