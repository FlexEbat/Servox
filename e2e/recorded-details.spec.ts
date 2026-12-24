import { test, expect, type Page, type Route } from "@playwright/test";
import { accessibility } from "./components";
import { fixtureEnv } from "./server";
test.use({ trace: "off", screenshot: "off", video: "off" });
test.afterEach(async ({ page }) => {
  if (!page.isClosed()) await page.goto("about:blank");
});
const fingerprint = "SHA256:" + "A".repeat(43),
  key = { key_type: "ssh-ed25519", fingerprint };
const firstRevision = "a".repeat(64),
  nextRevision = "b".repeat(64);
const facts = {
  os_id: "debian",
  os_version: "12.4",
  kernel: "6.1.0-21-amd64",
  arch: "x86_64",
};
type KeyReply = (r: Route) => Promise<void>;
async function stub(
  page: Page,
  opts: {
    role?: "viewer" | "operator" | "admin";
    source?: "local" | "oidc";
    fresh?: boolean;
    facts?: unknown;
    archive?: boolean;
    authFailure?: boolean;
  } = {},
) {
  const root = fixtureEnv("PW_SERVOX_MAIN");
  const state = {
    foreign: 0,
    unexpected: 0,
    details: 0,
    steps: 0,
    fresh: !!opts.fresh,
    authFails: !!opts.authFailure,
    endpointRevision: firstRevision as unknown,
    port: 2207,
    successfulObservations: 0,
    calls: [] as { method: string; body: unknown; noBearer: boolean }[],
    respond: null as KeyReply | null,
  };
  async function fail(r: Route, status: number, code: string) {
    await r.fulfill({
      status,
      json: {
        error: { code, field: "PRIVATE-DIAGNOSTIC" },
        request_id: "PRIVATE-DIAGNOSTIC",
      },
    });
  }
  const base = {
    name: "Локальный образец",
    host: "127.0.0.1",
    port: 2207,
    group_id: null,
    country: "",
    description: "Тестовая локальная карточка",
    tags: [],
    status: "unknown",
    maintenance_until: null as string | null,
    inventory_only: !opts.archive,
  };
  await page.route("**/*", async (r) => {
    if (new URL(r.request().url()).origin !== root) {
      state.foreign++;
      await r.abort();
    } else await r.continue();
  });
  await page.route(root + "/api/v1/**", async (r) => {
    const req = r.request(),
      path = new URL(req.url()).pathname.slice(7),
      m = req.method();
    if (path === "/setup/status")
      return r.fulfill({ json: { needs_setup: false } });
    if (path === "/auth/me")
      return r.fulfill({
        json: {
          user: {
            id: "7",
            role: opts.role ?? "admin",
            username: "sample",
            display_name: "Пример",
            email: "",
            theme: "dark",
            locale: "ru",
            timezone: "UTC",
            auth_source: opts.source ?? "local",
            disabled: false,
            totp_enabled: true,
            must_change_password: false,
          },
          needs_enrollment: false,
          policies: { require_2fa: true },
          step_up_until: state.fresh
            ? new Date(Date.now() + 300000).toISOString()
            : "",
        },
      });
    if (path === "/auth/step-up" && m === "POST") {
      state.steps++;
      if (state.authFails) return fail(r, 401, "PRIVATE-DIAGNOSTIC");
      state.fresh = true;
      return r.fulfill({ status: 204 });
    }
    if (path === "/groups") return r.fulfill({ json: { items: [], total: 0 } });
    if ((path === "/servers/41" || path === "/servers/42") && m === "GET") {
      state.details++;
      return r.fulfill({
        json: {
          ...base,
          id: path.slice(9),
          port: state.port,
          endpoint_revision: opts.archive ? "" : state.endpointRevision,
          ...(opts.facts !== undefined ? { recorded_facts: opts.facts } : {}),
          last_error: "PRIVATE-DIAGNOSTIC",
        },
      });
    }
    if (path === "/servers/41/maintenance" && m === "PUT") {
      base.maintenance_until = req.postDataJSON().until;
      return r.fulfill({ json: { ...base, id: "41" } });
    }
    if (path === "/servers/hostkey-scan") {
      state.calls.push({
        method: m,
        body: req.postDataJSON(),
        noBearer: !req.headers().authorization,
      });
      if (req.postDataJSON().endpoint_revision !== state.endpointRevision)
        return fail(r, 409, "conflict_state");
      state.successfulObservations++;
      if (state.respond) return state.respond(r);
      return r.fulfill({ json: { ...key, extra: "PRIVATE-DIAGNOSTIC" } });
    }
    state.unexpected++;
    return fail(r, 404, "not_found");
  });
  return { root, state, fail };
}
const tab = (page: Page, name: string) =>
  page.getByRole("tab", { name, exact: true });
const request = (page: Page) =>
  page.getByRole("button", { name: "Запросить отпечаток", exact: true });

test("Recorded facts are historical, allowlisted and keyboard-readable; viewer maintenance is read-only", async ({
  page,
}) => {
  const f = await stub(page, {
    role: "viewer",
    archive: true,
    facts: { ...facts, last_error: "PRIVATE-DIAGNOSTIC" },
  });
  await page.goto(f.root + "/servers/41");
  const first = tab(page, "Обзор");
  await expect(first).toHaveAttribute("aria-selected", "true");
  await first.focus();
  await page.keyboard.press("ArrowRight");
  await expect(tab(page, "Записанные сведения")).toBeFocused();
  const panel = page.getByRole("tabpanel", {
    name: "Записанные сведения",
    exact: true,
  });
  await expect(
    panel.getByText("Записано ранее, не проверено.", { exact: false }),
  ).toBeVisible();
  for (const x of Object.values(facts))
    await expect(panel.getByText(x, { exact: true })).toBeVisible();
  await expect(tab(page, "Ключ узла")).toHaveCount(0);
  await page.keyboard.press("End");
  await expect(tab(page, "Обслуживание")).toBeFocused();
  await expect(
    page.getByText("Вам доступен просмотр", { exact: false }),
  ).toBeVisible();
  await expect(page.getByText("Не назначен", { exact: true })).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Сохранить период" }),
  ).toHaveCount(0);
  await page.keyboard.press("Home");
  await expect(first).toBeFocused();
  await expect(page.getByText("Доступность не проверялась")).toBeVisible();
  await expect(page.getByText("PRIVATE-DIAGNOSTIC")).toHaveCount(0);
  expect(f.state.details).toBe(1);
  expect(f.state.calls).toEqual([]);
  expect(f.state.foreign).toBe(0);
});
test("Empty and partial facts never infer live data; a metadata-only mutation keeps an existing projection", async ({
  page,
}) => {
  const f = await stub(page, {
    role: "operator",
    facts: {
      os_id: "ubuntu",
      os_version: "PRIVATE-DIAGNOSTIC",
      kernel: 5,
      arch: "x86_64\u202e",
    },
  });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Записанные сведения").click();
  await expect(page.getByText("ubuntu", { exact: true })).toBeVisible();
  await expect(page.getByText("Не записано", { exact: true })).toHaveCount(3);
  await expect(page.getByText("PRIVATE-DIAGNOSTIC")).toHaveCount(0);
  await tab(page, "Обслуживание").click();
  const future = await page.evaluate(() => {
    const d = new Date(Date.now() + 86400000);
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
      .toISOString()
      .slice(0, 16);
  });
  await page.getByLabel("Обслуживание до").fill(future);
  await page.getByRole("button", { name: "Сохранить период" }).click();
  await expect(page.getByText("Период обслуживания обновлён.")).toBeVisible();
  await tab(page, "Записанные сведения").click();
  await expect(page.getByText("ubuntu", { exact: true })).toBeVisible();
  await expect(tab(page, "Ключ узла")).toHaveCount(0);
  await page.unrouteAll();
  const empty = await stub(page, { role: "admin", archive: true });
  await page.goto(empty.root + "/servers/42");
  await tab(page, "Записанные сведения").click();
  await expect(
    page.getByText("Сведения не записаны", { exact: true }),
  ).toBeVisible();
  await expect(tab(page, "Ключ узла")).toHaveCount(0);
  expect(f.state.foreign + empty.state.foreign).toBe(0);
});
test("One explicit cookie-session request for the selected card; no pinning, persistence or automatic retries", async ({
  page,
}) => {
  const f = await stub(page, { fresh: true });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Ключ узла").click();
  const pane = page.getByRole("tabpanel", { name: "Ключ узла", exact: true });
  await expect(pane.getByText("127.0.0.1", { exact: true })).toBeVisible();
  await expect(pane.getByText("2207", { exact: true })).toBeVisible();
  await expect(pane.getByRole("textbox")).toHaveCount(0);
  await expect(pane.getByRole("link")).toHaveCount(0);
  expect(f.state.calls).toEqual([]);
  let release!: () => void;
  const hold = new Promise<void>((r) => (release = r));
  f.state.respond = async (r) => {
    await hold;
    await r.fulfill({ json: { ...key, diagnostic: "PRIVATE-DIAGNOSTIC" } });
  };
  await request(page).click();
  try {
    await expect(pane.getByText("Ожидаем отпечаток…")).toBeVisible();
    await expect(request(page)).toBeDisabled();
    await request(page).dispatchEvent("click");
    expect(f.state.calls).toEqual([
      {
        method: "POST",
        body: { server_id: "41", endpoint_revision: firstRevision },
        noBearer: true,
      },
    ]);
  } finally {
    release();
  }
  await expect(pane.getByText(fingerprint, { exact: true })).toBeVisible();
  await expect(pane.getByText("ssh-ed25519", { exact: true })).toBeVisible();
  await expect(pane.getByRole("status")).toHaveText(
    "Отпечаток получен. Ключ не проверен и не закреплён.",
  );
  await expect(page.getByText("PRIVATE-DIAGNOSTIC")).toHaveCount(0);
  expect(
    await page.evaluate(
      (text) =>
        !location.href.includes(text) &&
        ![localStorage, sessionStorage].some((storage) =>
          Object.values(storage).some((x) => String(x).includes(text)),
        ),
      fingerprint,
    ),
  ).toBe(true);
  await tab(page, "Обзор").click();
  await expect(page.getByText("Доступность не проверялась")).toBeVisible();
  await tab(page, "Ключ узла").click();
  await expect(page.getByText(fingerprint)).toHaveCount(0);
  expect(f.state.calls).toHaveLength(1);
  f.state.respond = async (r) => f.fail(r, 403, "outbound_denied");
  await request(page).click();
  await expect(pane.getByRole("alert")).toHaveText(
    "Политика панели не разрешает соединение с сохранённым адресом этой карточки.",
  );
  await expect(page.getByText(fingerprint)).toHaveCount(0);
  f.state.respond = async (r) =>
    r.fulfill({ json: { ...key, fingerprint: "PRIVATE-DIAGNOSTIC" } });
  await request(page).click();
  await expect(pane.getByRole("alert")).toHaveText(
    "Не удалось получить отпечаток. Данные ключа не показаны.",
  );
  await expect(page.getByText("PRIVATE-DIAGNOSTIC")).toHaveCount(0);
  f.state.respond = async (r) => f.fail(r, 502, "hostkey_check_failed");
  await request(page).click();
  await expect(pane.getByRole("alert")).toHaveText(
    "Не удалось проверить ключ узла",
  );
  await expect(page.getByText(fingerprint)).toHaveCount(0);
  expect(f.state.calls).toHaveLength(4);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});
test("Expired local identity is confirmed separately and never resumes the key request automatically", async ({
  page,
}) => {
  const f = await stub(page, { authFailure: true });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Ключ узла").click();
  await request(page).click();
  const step = page.getByRole("region", {
    name: "Подтвердите личность",
    exact: true,
  });
  await expect(step).toBeVisible();
  expect(f.state.calls).toEqual([]);
  const verify = step.getByRole("button", { name: "Подтвердить", exact: true });
  await step.getByLabel("Пароль", { exact: true }).fill("synthetic-only");
  await step
    .getByLabel("Код приложения или восстановления", { exact: true })
    .fill("000000");
  await verify.click();
  await expect(step.getByRole("alert")).toHaveText(
    "Запрос не выполнен. Повторите попытку.",
  );
  await expect(page.getByText("PRIVATE-DIAGNOSTIC")).toHaveCount(0);
  f.state.authFails = false;
  await step.getByLabel("Пароль", { exact: true }).fill("synthetic-only");
  await verify.click();
  await expect(step).toBeHidden();
  await expect(request(page)).toBeFocused();
  await expect(
    page.getByText("Личность подтверждена.", { exact: false }),
  ).toBeVisible();
  expect(f.state.steps).toBe(2);
  expect(f.state.calls).toEqual([]);
  await request(page).click();
  await expect(page.getByText(fingerprint, { exact: true })).toBeVisible();
  expect(f.state.calls).toHaveLength(1);
  expect(f.state.foreign).toBe(0);
});
test("Server-rejected OIDC freshness and late responses cannot leave an old fingerprint visible", async ({
  page,
}) => {
  const f = await stub(page, { source: "oidc", fresh: true });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Ключ узла").click();
  await request(page).click();
  await expect(page.getByText(fingerprint)).toBeVisible();
  f.state.respond = async (r) => f.fail(r, 403, "step_up_required");
  await request(page).click();
  await expect(
    page.getByRole("link", { name: "Подтвердить личность через OIDC" }),
  ).toHaveAttribute(
    "href",
    "/api/v1/auth/oidc/start?step_up=1&next=%2Fservers%2F41",
  );
  await expect(page.getByText(fingerprint)).toHaveCount(0);
  await expect(page.locator("input[type=password]:visible")).toHaveCount(0);
  await request(page).click();
  expect(f.state.calls).toHaveLength(2);
  await page.goto(f.root + "/servers/42");
  await tab(page, "Ключ узла").click();
  await expect(page.getByText(fingerprint)).toHaveCount(0);
  let release!: () => void;
  const hold = new Promise<void>((r) => (release = r));
  f.state.respond = async (r) => {
    await hold;
    await r.fulfill({ json: key }).catch(() => undefined);
  };
  await request(page).click();
  try {
    await expect(page.getByText("Ожидаем отпечаток…")).toBeVisible();
    await tab(page, "Обзор").click();
  } finally {
    release();
  }
  await tab(page, "Ключ узла").click();
  await expect(page.getByText(fingerprint)).toHaveCount(0);
  expect(f.state.calls.map((c) => c.body)).toEqual([
    { server_id: "41", endpoint_revision: firstRevision },
    { server_id: "41", endpoint_revision: firstRevision },
    { server_id: "42", endpoint_revision: firstRevision },
  ]);
  expect(f.state.foreign).toBe(0);
});
test("Detail tabs, historical values and the untrusted fingerprint reflow in both themes", async ({
  page,
}) => {
  const f = await stub(page, { fresh: true, facts });
  await page.setViewportSize({ width: 320, height: 780 });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Записанные сведения").click();
  for (const name of ["Записанные сведения", "Обслуживание", "Ключ узла"]) {
    await tab(page, name).click();
    if (name === "Ключ узла") {
      await request(page).click();
      await expect(page.getByText(fingerprint)).toBeVisible();
    }
    for (const theme of ["dark", "light"]) {
      await page.getByLabel("Тема", { exact: true }).selectOption(theme);
      await accessibility(page);
      expect(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
      ).toBe(true);
    }
  }
  for (const width of [768, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    await expect(tab(page, "Ключ узла")).toBeVisible();
    await expect(page.getByText(fingerprint, { exact: true })).toBeVisible();
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
  }
  await page.evaluate(() => {
    window.dispatchEvent(
      new PageTransitionEvent("pagehide", { persisted: true }),
    );
    window.dispatchEvent(
      new PageTransitionEvent("pageshow", { persisted: true }),
    );
  });
  await expect(page.getByText(fingerprint)).toHaveCount(0);
  expect(f.state.calls).toHaveLength(1);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("BUG-45: a changed saved endpoint requires a new detail snapshot and a separate explicit request", async ({
  page,
}) => {
  const f = await stub(page, { fresh: true });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Ключ узла").click();
  const pane = page.getByRole("tabpanel", { name: "Ключ узла", exact: true });
  await expect(pane.getByText("2207", { exact: true })).toBeVisible();
  expect(f.state.calls).toEqual([]);
  f.state.port = 2208;
  f.state.endpointRevision = nextRevision;
  await request(page).click();
  await expect(pane.getByRole("alert")).toHaveText(
    "Данные адреса карточки устарели. Обновите карточку перед новым запросом.",
  );
  await expect(pane.getByText(fingerprint)).toHaveCount(0);
  expect(f.state.calls.map((c) => c.body)).toEqual([
    { server_id: "41", endpoint_revision: firstRevision },
  ]);
  expect(f.state.successfulObservations).toBe(0);
  await expect(tab(page, "Ключ узла")).toBeFocused();
  await page.setViewportSize({ width: 320, height: 780 });
  for (const theme of ["dark", "light"]) {
    await page.getByLabel("Тема", { exact: true }).selectOption(theme);
    await accessibility(page);
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
  }
  await tab(page, "Обзор").click();
  await tab(page, "Ключ узла").click();
  await expect(request(page)).toHaveCount(0);
  expect(f.state.details).toBe(1);
  const refresh = pane.getByRole("button", {
    name: "Обновить карточку",
    exact: true,
  });
  await refresh.click();
  await expect(pane.getByText("2208", { exact: true })).toBeVisible();
  await expect(tab(page, "Ключ узла")).toBeFocused();
  await expect(pane.getByText("2207", { exact: true })).toHaveCount(0);
  await expect(pane.getByText(fingerprint)).toHaveCount(0);
  expect(f.state.details).toBe(2);
  expect(f.state.calls).toHaveLength(1);
  await request(page).click();
  await expect(pane.getByText(fingerprint, { exact: true })).toBeVisible();
  expect(f.state.calls.map((c) => c.body)).toEqual([
    { server_id: "41", endpoint_revision: firstRevision },
    { server_id: "41", endpoint_revision: nextRevision },
  ]);
  expect(f.state.successfulObservations).toBe(1);
  // A later rejection must also clear an already visible observation.
  f.state.port = 2209;
  f.state.endpointRevision = "c".repeat(64);
  await request(page).click();
  await expect(pane.getByRole("alert")).toBeVisible();
  await expect(pane.getByText(fingerprint)).toHaveCount(0);
  await expect(request(page)).toHaveCount(0);
  expect(f.state.successfulObservations).toBe(1);
  expect(f.state.calls.map((c) => c.body)).toEqual([
    { server_id: "41", endpoint_revision: firstRevision },
    { server_id: "41", endpoint_revision: nextRevision },
    { server_id: "41", endpoint_revision: nextRevision },
  ]);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("Missing or malformed endpoint revisions and narrow mutation replies require refreshing before inspection", async ({
  page,
}) => {
  const f = await stub(page, { fresh: true });
  f.state.endpointRevision = undefined;
  await page.goto(f.root + "/servers/41");
  await tab(page, "Ключ узла").click();
  const refresh = page.getByRole("button", {
    name: "Обновить карточку",
    exact: true,
  });
  await expect(request(page)).toHaveCount(0);
  f.state.endpointRevision = "A".repeat(64);
  await refresh.click();
  await expect(refresh).toBeVisible();
  await expect(request(page)).toHaveCount(0);
  expect(f.state.calls).toEqual([]);
  f.state.endpointRevision = firstRevision;
  await refresh.click();
  await expect(request(page)).toBeEnabled();
  await tab(page, "Обслуживание").click();
  const future = await page.evaluate(() => {
    const d = new Date(Date.now() + 86400000);
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
      .toISOString()
      .slice(0, 16);
  });
  await page.getByLabel("Обслуживание до").fill(future);
  await page.getByRole("button", { name: "Сохранить период" }).click();
  await expect(page.getByText("Период обслуживания обновлён.")).toBeVisible();
  await tab(page, "Ключ узла").click();
  await expect(request(page)).toHaveCount(0);
  expect(f.state.calls).toEqual([]);
  expect(f.state.details).toBe(3);
  f.state.endpointRevision = nextRevision;
  await refresh.click();
  await expect(request(page)).toBeEnabled();
  expect(f.state.details).toBe(4);
  expect(f.state.calls).toEqual([]);
  await request(page).click();
  await expect(page.getByText(fingerprint, { exact: true })).toBeVisible();
  expect(f.state.calls.map((c) => c.body)).toEqual([
    { server_id: "41", endpoint_revision: nextRevision },
  ]);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});
