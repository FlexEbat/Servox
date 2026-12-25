import { test, expect, type Page, type Route } from "@playwright/test";
import { accessibility } from "./components";
import { fixtureEnv } from "./server";
import type { Server, Group } from "../web/src/routes/inventory/model";
test.use({ trace: "off", screenshot: "off", video: "off" });
test.afterEach(async ({ page }) => {
  if (!page.isClosed()) await page.goto("about:blank");
});
const origin = () => fixtureEnv("PW_SERVOX_MAIN");
const record: Server = {
  id: "41",
  name: "Северный архив",
  host: "archive.example.invalid",
  port: 22,
  group_id: "3",
  country: "NL",
  description: "Заметка <b>текстом</b>",
  tags: ["core", "lab"],
  status: "unknown",
  maintenance_until: null,
  inventory_only: true,
};
const legacy: Server = {
  ...record,
  id: "42",
  name: "Архивная строка",
  host: "older.example.invalid",
  status: "offline",
  inventory_only: false,
};
type Body = Record<string, unknown>;
type Access = "admin" | "operator" | "viewer" | "guest" | "restricted";
async function fixture(
  page: Page,
  opts: {
    role?: Access;
    oidc?: boolean;
    fresh?: boolean;
    total?: number;
    empty?: boolean;
    custom?: (p: string, m: string, r: Route) => Promise<boolean>;
  } = {},
) {
  const state = {
    rows: opts.empty ? [] : [structuredClone(record), structuredClone(legacy)],
    groups: [{ id: "3", name: "Север", position: 4 }] as Group[],
    tags: ["core", "lab"],
    writes: [] as { p: string; m: string; b: Body }[],
    queries: [] as string[],
    api: [] as string[],
    unexpected: [] as string[],
    external: 0,
    revisions: {
      "41": "a".repeat(64),
      "42": "b".repeat(64),
      "43": "c".repeat(64),
    } as Record<string, string>,
  };
  await page.route("**/*", async (route) => {
    if (new URL(route.request().url()).origin !== origin()) {
      state.external++;
      await route.abort();
    } else await route.continue();
  });
  await page.route(origin() + "/api/v1/**", async (route) => {
    const req = route.request(),
      u = new URL(req.url()),
      p = u.pathname.slice(7),
      m = req.method(),
      b = (req.postDataJSON() ?? {}) as Body;
    state.api.push(p);
    const json = async (x: unknown, status = 200) =>
      route.fulfill({ status, json: x });
    const error = (code: string, status: number, field = "") =>
      route.fulfill({
        status,
        headers: { "X-Request-ID": "sample" },
        json: { error: { code, field }, request_id: "sample" },
      });
    if (p === "/setup/status") return json({ needs_setup: false });
    if (p === "/auth/me") {
      if (opts.role === "guest") return error("unauthenticated", 401);
      return json({
        user: {
          id: "7",
          username: "sample",
          role: opts.role === "restricted" ? "admin" : (opts.role ?? "admin"),
          display_name: "Пример",
          email: "",
          theme: "dark",
          locale: "ru",
          timezone: "UTC",
          auth_source: opts.oidc ? "oidc" : "local",
          disabled: false,
          totp_enabled: true,
          must_change_password: false,
        },
        needs_enrollment: opts.role === "restricted",
        policies: { require_2fa: true },
        step_up_until: opts.fresh
          ? new Date(Date.now() + 300000).toISOString()
          : "",
      });
    }
    if (m !== "GET") state.writes.push({ p, m, b });
    if (p === "/servers" && m === "GET") state.queries.push(u.search);
    if (await opts.custom?.(p, m, route)) return;
    if (p === "/groups" && m === "GET")
      return json({ items: state.groups, total: state.groups.length });
    if (p === "/tags" && m === "GET")
      return json({ items: state.tags, total: state.tags.length });
    if (p === "/servers" && m === "GET") {
      let rows = state.rows.filter(
        (x) =>
          (!u.searchParams.get("q") ||
            x.name.includes(u.searchParams.get("q")!)) &&
          (!u.searchParams.get("country") ||
            x.country === u.searchParams.get("country")) &&
          (!u.searchParams.get("tag") ||
            x.tags.includes(u.searchParams.get("tag")!)) &&
          (!u.searchParams.get("group_id") ||
            x.group_id === u.searchParams.get("group_id")) &&
          (!u.searchParams.get("status") ||
            x.status === u.searchParams.get("status")),
      );
      const total = rows.length && opts.total ? opts.total : rows.length;
      if (u.searchParams.get("page") === "2") rows = rows.slice(-1);
      return json({ items: rows, total });
    }
    if (p === "/servers" && m === "POST") {
      const item = {
        ...record,
        ...b,
        id: "50",
        status: "unknown",
        inventory_only: true,
      } as Server;
      state.rows.unshift(item);
      return json(item, 201);
    }
    if (p === "/servers/maintenance" && m === "PUT") {
      const targets = b.targets as {
        server_id: string;
        endpoint_revision: string;
      }[];
      const selected = targets.map((t) =>
        state.rows.find(
          (item) =>
            item.id === t.server_id &&
            item.inventory_only &&
            state.revisions[item.id] === t.endpoint_revision,
        ),
      );
      if (selected.some((x) => !x)) return error("conflict_state", 409);
      const until =
        b.until === null
          ? null
          : new Date(String(b.until)).toISOString().replace(/\.000Z$/, "Z");
      const items = selected.map((item, i) => {
        if (!item) throw Error();
        item.maintenance_until = until;
        state.revisions[item.id] = String.fromCharCode(100 + i).repeat(64);
        return item;
      });
      return json({ items: [...items].reverse(), total: items.length });
    }
    if (/^\/servers\/\d+$/.test(p)) {
      const id = p.split("/")[2],
        i = state.rows.findIndex((x) => x.id === id);
      if (i < 0) return error("not_found", 404);
      if (m === "GET")
        return json({
          ...state.rows[i],
          endpoint_revision: state.rows[i].inventory_only
            ? (state.revisions[id] ?? "d".repeat(64))
            : "",
          host_key: state.rows[i].host_key ?? {
            fingerprint: "",
            key_type: "",
            pinned_at: "",
          },
        });
      if (m === "PATCH") {
        Object.assign(state.rows[i], b);
        return json(state.rows[i]);
      }
      if (m === "DELETE") {
        state.rows.splice(i, 1);
        return route.fulfill({ status: 204 });
      }
    }
    if (/^\/servers\/\d+\/maintenance$/.test(p) && m === "PUT") {
      const item = state.rows.find((x) => x.id === p.split("/")[2]);
      if (!item) return error("not_found", 404);
      item.maintenance_until = b.until as string | null;
      return json(item);
    }
    if (p === "/groups" && m === "POST") {
      const g = { id: "8", name: String(b.name), position: Number(b.position) };
      state.groups.push(g);
      return json(g, 201);
    }
    if (/^\/groups\/\d+$/.test(p)) {
      const i = state.groups.findIndex((g) => g.id === p.split("/")[2]);
      if (i < 0) return error("not_found", 404);
      if (m === "PATCH") {
        Object.assign(state.groups[i], b);
        return json(state.groups[i]);
      }
      if (m === "DELETE") {
        state.groups.splice(i, 1);
        return route.fulfill({ status: 204 });
      }
    }
    state.unexpected.push(p);
    return error("not_found", 404);
  });
  return state;
}
const heading = (page: Page, name: string) =>
  page.getByRole("heading", { level: 1, name });
const button = (page: Page, name: string) =>
  page.getByRole("button", { name, exact: true });
test("Catalog filters, pagination, page-local selection and inert address text", async ({
  page,
}) => {
  const s = await fixture(page, { role: "viewer", total: 21 });
  await page.goto(origin() + "/servers");
  await expect(heading(page, "Каталог серверов")).toBeVisible();
  const first = page
    .getByRole("row")
    .filter({ has: page.getByRole("link", { name: record.name }) });
  await expect(first.getByText("Доступность не проверялась")).toBeVisible();
  await expect(first.getByText(record.host)).toBeVisible();
  await expect(page.locator("a[href*='example.invalid']")).toHaveCount(0);
  await expect(button(page, "Добавить карточку")).toHaveCount(0);
  await expect(button(page, "Изменить обслуживание выбранных")).toHaveCount(0);
  const all = page.getByRole("checkbox", {
    name: "Выбрать карточки на этой странице",
  });
  await page
    .getByRole("checkbox", { name: "Выбрать карточку «" + record.name + "»" })
    .check();
  await expect(all).toHaveJSProperty("indeterminate", true);
  await all.check();
  await expect(page.getByText("Выбрано на странице: 2")).toBeVisible();
  await button(page, "Следующая страница").click();
  await expect(page.getByText("Страница 2 из 2")).toBeVisible();
  await expect(page.getByText("Выбрано на странице: 0")).toBeVisible();
  expect(new URLSearchParams(s.queries.at(-1)).get("page")).toBe("2");
  const filters = page.getByRole("region", { name: "Фильтры каталога" });
  await filters.getByRole("searchbox").fill("%_ядро");
  await filters.getByLabel("Секция", { exact: true }).selectOption("3");
  await filters.getByLabel("Страна", { exact: true }).selectOption("NL");
  await filters.getByLabel("Тег", { exact: true }).selectOption("core");
  await filters
    .getByLabel("Доступность", { exact: true })
    .selectOption("offline");
  await button(page, "Применить фильтры").click();
  await expect(page.getByText("Нет карточек по этим фильтрам")).toBeVisible();
  expect(Object.fromEntries(new URLSearchParams(s.queries.at(-1)))).toEqual({
    q: "%_ядро",
    group_id: "3",
    country: "NL",
    tag: "core",
    status: "offline",
    page: "1",
    limit: "20",
  });
  await button(page, "Сбросить фильтры").click();
  await page.getByRole("link", { name: record.name }).click();
  await expect(heading(page, "Карточка сервера")).toBeVisible();
  await expect(
    page.getByText(record.description, { exact: true }),
  ).toBeVisible();
  await expect(button(page, "Изменить карточку")).toHaveCount(0);
  await expect(button(page, "Сохранить период")).toHaveCount(0);
  await expect(button(page, "Забыть карточку")).toHaveCount(0);
  expect(s.writes).toEqual([]);
  expect(s.external).toBe(0);
  expect(s.unexpected).toEqual([]);
});
test("Administrator creates and edits catalog metadata; section removal preserves cards", async ({
  page,
}) => {
  const s = await fixture(page, { fresh: true });
  await page.goto(origin() + "/servers");
  await button(page, "Добавить карточку").click();
  let dlg = page.getByRole("dialog", { name: "Добавить карточку" });
  await dlg.getByLabel("Название карточки").fill("Лабораторный архив");
  await dlg.getByLabel("Адрес узла").fill("https://lab.invalid");
  await dlg
    .getByRole("button", { name: "Проверить данные", exact: true })
    .click();
  await expect(dlg.getByLabel("Адрес узла")).toBeFocused();
  expect(s.writes).toEqual([]);
  await dlg.getByLabel("Адрес узла").fill("[2001:db8::4]");
  await dlg.getByLabel("Порт", { exact: true }).fill("2201");
  await dlg.getByLabel("Секция", { exact: true }).selectOption("3");
  await dlg.getByLabel("Страна").selectOption("NL");
  await dlg.getByLabel("Теги", { exact: true }).fill("lab, core");
  await dlg
    .getByRole("button", { name: "Проверить данные", exact: true })
    .click();
  expect(s.writes).toEqual([]);
  await dlg.getByRole("button", { name: "Создать карточку" }).click();
  await expect(dlg).toBeHidden();
  await expect(button(page, "Добавить карточку")).toBeFocused();
  await expect(
    page.getByText("Карточка создана.", { exact: false }),
  ).toBeVisible();
  expect(s.writes.at(-1)).toEqual({
    p: "/servers",
    m: "POST",
    b: {
      name: "Лабораторный архив",
      host: "[2001:db8::4]",
      port: 2201,
      group_id: "3",
      country: "NL",
      description: "",
      tags: ["lab", "core"],
    },
  });
  await button(page, "Добавить секцию").click();
  dlg = page.getByRole("dialog");
  await dlg.getByLabel("Название секции").fill("Лаборатория");
  await dlg.getByLabel("Порядок секции").fill("12");
  await dlg.getByRole("button", { name: "Сохранить", exact: true }).click();
  await expect(page.getByLabel("Выбранная секция")).toHaveValue("8");
  await button(page, "Изменить секцию").click();
  await dlg.getByLabel("Название секции").fill("Новая секция");
  await dlg.getByRole("button", { name: "Сохранить", exact: true }).click();
  await expect(dlg).toBeHidden();
  expect(s.writes.at(-1)).toEqual({
    p: "/groups/8",
    m: "PATCH",
    b: { name: "Новая секция" },
  });
  await button(page, "Удалить секцию").click();
  await dlg.getByLabel("Точное название секции").fill("Новая секция");
  await dlg.getByRole("button", { name: "Удалить секцию" }).click();
  await expect(dlg).toBeHidden();
  await expect(page.getByRole("link", { name: record.name })).toBeVisible();
  await page
    .getByRole("table")
    .getByRole("link", { name: "Лабораторный архив" })
    .click();
  await button(page, "Изменить карточку").click();
  dlg = page.getByRole("dialog");
  await dlg.getByLabel("Секция", { exact: true }).selectOption("");
  await dlg.getByLabel("Теги", { exact: true }).fill("");
  await dlg.getByLabel("Описание").fill("Проверено вручную");
  await dlg.getByRole("button", { name: "Сохранить изменения" }).click();
  await expect(page.getByText("Изменения сохранены.")).toBeVisible();
  expect(s.writes.at(-1)).toEqual({
    p: "/servers/50",
    m: "PATCH",
    b: { group_id: null, tags: [], description: "Проверено вручную" },
  });
  expect(s.external).toBe(0);
  expect(s.unexpected).toEqual([]);
});
test("Operator changes only the local maintenance period; archived records remain read-only", async ({
  page,
}) => {
  const s = await fixture(page, { role: "operator" });
  await page.goto(origin() + "/servers/41");
  await expect(button(page, "Изменить карточку")).toHaveCount(0);
  await expect(button(page, "Забыть карточку")).toHaveCount(0);
  await page.getByRole("tab", { name: "Обслуживание" }).click();
  await button(page, "Сохранить период").click();
  await expect(page.getByLabel("Обслуживание до")).toHaveAttribute(
    "aria-invalid",
    "true",
  );
  expect(s.writes).toEqual([]);
  const future = await page.evaluate(() => {
    const d = new Date(Date.now() + 86400000);
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
      .toISOString()
      .slice(0, 16);
  });
  await page.getByLabel("Обслуживание до").fill(future);
  await button(page, "Сохранить период").click();
  await expect(page.getByText("Период обслуживания обновлён.")).toBeVisible();
  expect(s.writes.at(-1)?.p).toBe("/servers/41/maintenance");
  expect(s.writes.at(-1)?.m).toBe("PUT");
  await expect(page.locator("time")).toHaveCount(1);
  await button(page, "Снять период").click();
  await expect(page.locator("time")).toHaveCount(0);
  expect(s.writes.at(-1)?.b).toEqual({ until: null });
  await page.goto(origin() + "/servers/42");
  await expect(
    page.getByText("Архивная запись. Доступен только просмотр."),
  ).toBeVisible();
  await expect(page.getByText("Сохранённая пометка: недоступен")).toBeVisible();
  await page.getByRole("tab", { name: "Обслуживание" }).click();
  await expect(button(page, "Сохранить период")).toHaveCount(0);
  await expect(page.locator("a[href*='example.invalid']")).toHaveCount(0);
  expect(s.unexpected).toEqual([]);
  expect(s.external).toBe(0);
});
test("Forgetting requires fresh identity and exact name; Escape restores focus and busy keeps the card", async ({
  page,
}) => {
  let busy = true;
  const s = await fixture(page, {
    fresh: true,
    custom: async (p, m, r) => {
      if (p === "/servers/41" && m === "DELETE" && busy) {
        busy = false;
        await r.fulfill({
          status: 409,
          json: {
            error: { code: "server_busy", field: "" },
            request_id: "sample",
          },
        });
        return true;
      }
      return false;
    },
  });
  await page.goto(origin() + "/servers/41");
  const trigger = button(page, "Забыть карточку");
  await trigger.focus();
  await page.keyboard.press("Enter");
  const dlg = page.getByRole("dialog", { name: "Забыть карточку" });
  const confirm = dlg.getByRole("button", { name: "Забыть карточку" });
  await expect(confirm).toBeDisabled();
  await dlg
    .getByLabel("Точное название карточки")
    .fill(record.name.toLowerCase());
  await expect(confirm).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(dlg).toBeHidden();
  await expect(trigger).toBeFocused();
  expect(s.writes).toEqual([]);
  await trigger.click();
  await dlg.getByLabel("Точное название карточки").fill(record.name);
  await confirm.click();
  await expect(dlg.getByRole("alert")).toHaveText("Сервер занят");
  expect(s.writes[0]).toEqual({
    p: "/servers/41",
    m: "DELETE",
    b: { mode: "forget", confirm_name: record.name },
  });
  await dlg.getByRole("button", { name: "Отмена" }).click();
  await expect(page.getByRole("heading", { name: record.name })).toBeVisible();
  await trigger.click();
  await dlg.getByLabel("Точное название карточки").fill(record.name);
  await confirm.click();
  await expect(heading(page, "Каталог серверов")).toBeVisible();
  await expect(page.getByRole("link", { name: record.name })).toHaveCount(0);
  expect(s.external).toBe(0);
  expect(s.unexpected).toEqual([]);
});
test("Expired OIDC step-up offers only same-panel reauthentication, not host credentials", async ({
  page,
}) => {
  const s = await fixture(page, { oidc: true, fresh: false });
  await page.goto(origin() + "/servers/41");
  await button(page, "Забыть карточку").click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(
    page.getByText("Сначала подтвердите личность", { exact: false }),
  ).toBeFocused();
  await expect(
    page.getByRole("link", { name: "Подтвердить личность через OIDC" }),
  ).toHaveAttribute(
    "href",
    "/api/v1/auth/oidc/start?step_up=1&next=%2Fservers%2F41",
  );
  await expect(page.locator('input[type="password"]:visible')).toHaveCount(0);
  expect(s.writes).toEqual([]);
  expect(s.external).toBe(0);
});
test("Restricted and guest sessions never query the catalog", async ({
  page,
}) => {
  const r = await fixture(page, { role: "restricted" });
  await page.goto(origin() + "/servers/41");
  await expect(heading(page, "Настроить второй фактор")).toBeVisible();
  await expect(
    page.getByRole("link", { name: "Каталог серверов" }),
  ).toHaveCount(0);
  expect(r.api.some((p) => /\/(servers|groups|tags)/.test(p))).toBe(false);
  await page.unrouteAll();
  const g = await fixture(page, { role: "guest" });
  await page.goto(origin() + "/servers");
  await expect(page).toHaveURL(origin() + "/login?next=%2Fservers");
  await expect(
    page.getByRole("link", { name: "Каталог серверов" }),
  ).toHaveCount(0);
  expect(g.api.some((p) => /\/(servers|groups|tags)/.test(p))).toBe(false);
});
test("Pending, failure, retry and genuine empty are distinct catalog states", async ({
  page,
}) => {
  let release!: () => void;
  const wait = new Promise<void>((r) => (release = r));
  let first = true;
  const s = await fixture(page, {
    empty: true,
    custom: async (p, m, r) => {
      if (p === "/servers" && m === "GET" && first) {
        first = false;
        await wait;
        await r.fulfill({
          status: 503,
          json: {
            error: { code: "private_error_detail", field: "private_detail" },
            request_id: "sample",
          },
        });
        return true;
      }
      return false;
    },
  });
  await page.goto(origin() + "/servers");
  const region = page.getByRole("region", { name: "Карточки", exact: true });
  await expect(region).toHaveAttribute("aria-busy", "true");
  await expect(region.getByText("Карточек пока нет")).toHaveCount(0);
  release();
  await expect(region.getByRole("alert")).toHaveText(
    "Не удалось выполнить действие. Повторите попытку.",
  );
  await expect(region.getByText("Карточек пока нет")).toHaveCount(0);
  await button(page, "Обновить карточки").click();
  await expect(region.getByText("Карточек пока нет")).toBeVisible();
  await expect(region).toHaveAttribute("aria-busy", "false");
  expect(s.external).toBe(0);
});
test("Catalog reflows in both themes with keyboard section navigation and accessible forms", async ({
  page,
}) => {
  const s = await fixture(page, { fresh: true });
  await page.setViewportSize({ width: 320, height: 780 });
  await page.goto(origin() + "/servers");
  await expect(page.getByRole("table")).toBeVisible();
  const summary = page.locator(".mobile-sections > summary");
  await summary.focus();
  await page.keyboard.press("Enter");
  await expect(
    page.getByRole("link", { name: "Каталог серверов" }),
  ).toHaveAttribute("aria-current", "page");
  await page.getByRole("link", { name: "Каталог серверов" }).focus();
  await page.keyboard.press("Escape");
  await expect(summary).toBeFocused();
  for (const theme of ["dark", "light"]) {
    await page.getByLabel("Тема", { exact: true }).selectOption(theme);
    await accessibility(page);
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
  }
  await button(page, "Добавить карточку").click();
  await accessibility(page);
  const dlg = page.getByRole("dialog");
  expect(await dlg.evaluate((e) => e.scrollWidth <= e.clientWidth + 1)).toBe(
    true,
  );
  await page.keyboard.press("Escape");
  await expect(button(page, "Добавить карточку")).toBeFocused();
  await page.getByRole("link", { name: record.name }).click();
  await expect(
    page.getByText(record.description, { exact: true }),
  ).toBeVisible();
  for (const theme of ["light", "dark"]) {
    await page.getByLabel("Тема", { exact: true }).selectOption(theme);
    await accessibility(page);
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
  }
  for (const width of [768, 1440]) {
    await page.setViewportSize({ width, height: 880 });
    await expect(
      page.getByRole("link", { name: "Каталог серверов" }),
    ).toBeVisible();
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
  }
  expect(s.unexpected).toEqual([]);
  expect(s.external).toBe(0);
});

test("Stored archive is read-only even for an administrator; stale step-up cannot forget a record", async ({
  page,
}) => {
  const s = await fixture(page, {
    fresh: true,
    oidc: true,
    custom: async (p, m, route) => {
      if (p !== "/servers/41" || m !== "DELETE") return false;
      await route.fulfill({
        status: 403,
        json: {
          error: { code: "step_up_required", field: "" },
          request_id: "sample",
        },
      });
      return true;
    },
  });
  await page.goto(origin() + "/servers/42");
  await expect(
    page.getByText("Архивная запись. Доступен только просмотр."),
  ).toBeVisible();
  for (const name of [
    "Изменить карточку",
    "Сохранить период",
    "Забыть карточку",
  ])
    await expect(button(page, name)).toHaveCount(0);
  await page.goto(origin() + "/servers/41");
  await button(page, "Забыть карточку").click();
  const dlg = page.getByRole("dialog");
  await dlg.getByLabel("Точное название карточки").fill(record.name);
  await dlg.getByRole("button", { name: "Забыть карточку" }).click();
  await expect(dlg).toBeHidden();
  await expect(
    page.getByRole("link", { name: "Подтвердить личность через OIDC" }),
  ).toHaveAttribute(
    "href",
    "/api/v1/auth/oidc/start?step_up=1&next=%2Fservers%2F41",
  );
  await expect(
    page.getByText("Сначала подтвердите личность", { exact: false }),
  ).toBeFocused();
  await button(page, "Забыть карточку").click();
  await expect(dlg).toBeHidden();
  expect(s.writes).toHaveLength(1);
  expect(s.rows).toHaveLength(2);
  expect(s.external).toBe(0);
});

test("BUG-38: renaming an existing card preserves its multiline description and normalizes its name", async ({
  page,
}) => {
  const s = await fixture(page);
  const notes = "  Первая строка\n\tВторая строка  ";
  s.rows[0].description = notes;
  await page.goto(origin() + "/servers/41");
  await button(page, "Изменить карточку").click();
  const dlg = page.getByRole("dialog");
  await expect(dlg.getByLabel("Описание")).toHaveValue(notes);
  await dlg.getByLabel("Название карточки").fill("e\u0301".repeat(64));
  await dlg.getByRole("button", { name: "Сохранить изменения" }).click();
  await expect(dlg).toBeHidden({ timeout: 2000 });
  expect(s.writes).toEqual([
    { p: "/servers/41", m: "PATCH", b: { name: "é".repeat(64) } },
  ]);
  expect(s.rows[0].description).toBe(notes);
  await page.goto(origin() + "/servers");
  await button(page, "Изменить секцию").click();
  const group = page.getByRole("dialog");
  await group.getByLabel("Название секции").fill("e\u0301".repeat(64));
  await group.getByRole("button", { name: "Сохранить", exact: true }).click();
  await expect(group).toBeHidden({ timeout: 2000 });
  expect(s.groups[0].name).toBe("é".repeat(64));
  expect(s.external).toBe(0);
});

function holding(method: string, target: string, firstFailure = false) {
  let release!: () => void,
    held = true;
  const wait = new Promise<void>((ok) => {
    release = ok;
  });
  return {
    release,
    custom: async (p: string, m: string, r: Route) => {
      if (!held || p !== target || m !== method) return false;
      held = false;
      await wait;
      if (firstFailure) {
        await r.fulfill({
          status: 400,
          json: {
            error: { code: "name_invalid", field: "name" },
            request_id: "fixture",
          },
        });
        return true;
      }
      return false;
    },
  };
}

test("BUG-39: card metadata fields lock while saving and restore the draft and focus after rejection", async ({
  page,
}) => {
  const gate = holding("PATCH", "/servers/41", true);
  const s = await fixture(page, { custom: gate.custom });
  await page.goto(origin() + "/servers/41");
  await button(page, "Изменить карточку").click();
  const dlg = page.getByRole("dialog");
  await dlg.getByLabel("Название карточки").fill("Новая запись");
  await dlg.getByRole("button", { name: "Сохранить изменения" }).click();
  try {
    await expect.poll(() => s.writes.length).toBe(1);
    for (const name of [
      "Название карточки",
      "Адрес узла",
      "Порт",
      "Секция",
      "Страна",
      "Теги",
      "Описание",
    ])
      await expect(dlg.getByLabel(name, { exact: true })).toBeDisabled({
        timeout: 1500,
      });
  } finally {
    gate.release();
  }
  await expect(dlg.getByLabel("Название карточки")).toBeFocused();
  await expect(dlg.getByLabel("Название карточки")).toHaveValue("Новая запись");
  await dlg.getByLabel("Название карточки").fill("Исправлено");
  await dlg.getByRole("button", { name: "Сохранить изменения" }).click();
  await expect(dlg).toBeHidden();
  expect(s.rows[0].name).toBe("Исправлено");
  expect(s.writes).toHaveLength(2);
  expect(s.external).toBe(0);
});
test("BUG-39: section name and order remain locked until their change is saved", async ({
  page,
}) => {
  const gate = holding("PATCH", "/groups/3");
  const s = await fixture(page, { custom: gate.custom });
  await page.goto(origin() + "/servers");
  await button(page, "Изменить секцию").click();
  const dlg = page.getByRole("dialog");
  await dlg.getByLabel("Название секции").fill("Новый раздел");
  await dlg.getByRole("button", { name: "Сохранить", exact: true }).click();
  try {
    await expect.poll(() => s.writes.length).toBe(1);
    await expect(dlg.getByLabel("Название секции")).toBeDisabled({
      timeout: 1500,
    });
    await expect(dlg.getByLabel("Порядок секции")).toBeDisabled();
  } finally {
    gate.release();
  }
  await expect(dlg).toBeHidden();
  expect(s.groups[0].name).toBe("Новый раздел");
  expect(s.external).toBe(0);
});
test("BUG-39: maintenance deadline cannot be replaced while its request is pending", async ({
  page,
}) => {
  const gate = holding("PUT", "/servers/41/maintenance");
  const s = await fixture(page, { custom: gate.custom, role: "operator" });
  await page.goto(origin() + "/servers/41");
  await page.getByRole("tab", { name: "Обслуживание" }).click();
  const input = page.getByLabel("Обслуживание до");
  const future = await page.evaluate(() => {
    const d = new Date(Date.now() + 86400000);
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
      .toISOString()
      .slice(0, 16);
  });
  await input.fill(future);
  await button(page, "Сохранить период").click();
  try {
    await expect.poll(() => s.writes.length).toBe(1);
    await expect(input).toBeDisabled({ timeout: 1500 });
    await expect(input).toHaveValue(future);
    await expect(
      page.getByRole("tab", { name: "Обзор", exact: true }),
    ).toBeDisabled();
  } finally {
    gate.release();
  }
  await expect(input).toBeEnabled();
  await expect(
    page.getByRole("tab", { name: "Обзор", exact: true }),
  ).toBeEnabled();
  await expect(input).toHaveValue("");
  expect(s.rows[0].maintenance_until).toBe(s.writes[0].b.until);
  expect(s.external).toBe(0);
});

test("A pinned catalog endpoint is read-only while local metadata remains editable", async ({
  page,
}) => {
  const f = await fixture(page, { fresh: true });
  f.rows[0].host_key = {
    fingerprint: "SHA256:" + "A".repeat(43),
    key_type: "ssh-ed25519",
    pinned_at: "2026-01-01T00:00:00Z",
  };
  await page.goto(origin() + "/servers/41");
  await button(page, "Изменить карточку").click();
  const modal = page.getByRole("dialog", {
    name: "Изменить карточку",
    exact: true,
  });
  await expect(modal.getByLabel("Адрес узла")).toBeDisabled();
  await expect(modal.getByLabel("Порт", { exact: true })).toBeDisabled();
  await modal.getByLabel("Название карточки").fill("Локальная метка");
  await modal
    .getByRole("button", { name: "Сохранить изменения", exact: true })
    .click();
  await expect(modal).toBeHidden();
  expect(f.writes).toEqual([
    { p: "/servers/41", m: "PATCH", b: { name: "Локальная метка" } },
  ]);
  expect(f.external).toBe(0);
});

test("The direct card wizard is admin-only and reviews local metadata before creating", async ({
  page,
}) => {
  const f = await fixture(page, { fresh: true });
  await page.goto(origin() + "/servers/new");
  await expect(
    page.getByRole("heading", { level: 1, name: "Новая карточка сервера" }),
  ).toBeVisible();
  await page.getByLabel("Название карточки").fill("Мастер");
  await page.getByLabel("Адрес узла").fill("sample.example.invalid");
  await button(page, "Проверить данные").click();
  await expect(
    page.getByText("sample.example.invalid", { exact: true }),
  ).toBeVisible();
  expect(f.writes).toEqual([]);
  await button(page, "Вернуться к данным").click();
  await expect(page.getByLabel("Адрес узла")).toHaveValue(
    "sample.example.invalid",
  );
  await button(page, "Проверить данные").click();
  await button(page, "Создать карточку").click();
  await expect(
    page.getByText("Карточка сохранена.", { exact: false }),
  ).toBeVisible();
  expect(f.writes).toHaveLength(1);
  expect(f.writes[0].p).toBe("/servers");
  expect(f.external).toBe(0);
  await page.unrouteAll();
  const r = await fixture(page, { role: "viewer" });
  await page.goto(origin() + "/servers/new");
  await expect(page.getByLabel("Адрес узла")).toHaveCount(0);
  await expect(
    page.getByText("Доступ запрещён", { exact: false }),
  ).toBeVisible();
  expect(r.writes).toEqual([]);
  expect(r.external).toBe(0);
});

const wizardRevision = "a".repeat(64),
  wizardNext = "b".repeat(64);
const wizardProof = {
  fingerprint: "SHA256:" + "A".repeat(43),
  key_type: "ssh-ed25519",
};
const wizardUnpinned = { fingerprint: "", key_type: "", pinned_at: "" };
const wizardPin = { ...wizardProof, pinned_at: "2026-02-01T10:00:00Z" };

async function enterWizard(page: Page, name = "Мастер доверия") {
  await page.goto(origin() + "/servers/new");
  await page.getByLabel("Название карточки").fill(name);
  await page.getByLabel("Адрес узла").fill("127.0.0.1");
  await button(page, "Проверить данные").click();
  await button(page, "Создать карточку").click();
}

test("Local add wizard resumes saved card and requires manual fingerprint proof and pin confirmation", async ({
  page,
}) => {
  let pinned = false;
  let f: Awaited<ReturnType<typeof fixture>>;
  f = await fixture(page, {
    fresh: true,
    custom: async (p, m, r) => {
      if (p === "/servers/50" && m === "GET") {
        await r.fulfill({
          json: {
            ...f.rows.find((x) => x.id === "50"),
            host_key: pinned ? wizardPin : wizardUnpinned,
            endpoint_revision: pinned ? wizardNext : wizardRevision,
          },
        });
        return true;
      }
      if (p === "/servers/hostkey-scan" && m === "POST") {
        await r.fulfill({ json: { ...wizardProof, keys: [wizardProof] } });
        return true;
      }
      if (p === "/servers/50/hostkey/accept" && m === "POST") {
        pinned = true;
        await r.fulfill({ json: { old: wizardUnpinned, new: wizardProof } });
        return true;
      }
      return false;
    },
  });
  await enterWizard(page);
  await expect(page).toHaveURL(origin() + "/servers/new?card=50");
  await expect(button(page, "Запросить отпечаток")).toBeVisible();
  expect(f.writes.map((x) => x.p)).toEqual(["/servers"]);
  await page.reload();
  await expect(button(page, "Запросить отпечаток")).toBeVisible();
  expect(f.writes.map((x) => x.p)).toEqual(["/servers"]);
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
  await button(page, "Запросить отпечаток").click();
  await page.getByRole("radio").check();
  await button(page, "Закрепить ключ").click();
  const dialog = page.getByRole("dialog", {
    name: "Закрепить ключ",
    exact: true,
  });
  await expect(
    dialog.getByRole("button", { name: "Подтвердить отпечаток" }),
  ).toBeDisabled();
  await dialog
    .getByLabel("Ожидаемый отпечаток SHA256")
    .fill(wizardProof.fingerprint);
  await dialog.getByRole("button", { name: "Подтвердить отпечаток" }).click();
  await expect(
    page.getByText("Сохранённый закреплённый ключ", { exact: true }),
  ).toBeVisible();
  await expect(button(page, "Запросить отпечаток")).toHaveCount(0);
  expect(f.writes.map((x) => x.p)).toEqual([
    "/servers",
    "/servers/hostkey-scan",
    "/servers/50/hostkey/accept",
  ]);
  expect(f.writes[1].b).toEqual({
    server_id: "50",
    endpoint_revision: wizardRevision,
  });
  expect(f.writes[2].b).toEqual({
    endpoint_revision: wizardRevision,
    ...wizardProof,
    previous_fingerprint: "",
    previous_key_type: "",
  });
  await page
    .getByRole("link", { name: "Завершить мастер", exact: true })
    .click();
  await expect(page).toHaveURL(origin() + "/servers/50");
  expect(f.external).toBe(0);
  expect(f.unexpected).toEqual([]);
});

test("Cancel before saving or finish unpinned never checks an endpoint", async ({
  page,
}) => {
  let f: Awaited<ReturnType<typeof fixture>>;
  f = await fixture(page, {
    fresh: true,
    custom: async (p, m, r) => {
      if (p === "/servers/50" && m === "GET") {
        await r.fulfill({
          json: {
            ...f.rows.find((x) => x.id === "50"),
            host_key: wizardUnpinned,
            endpoint_revision: wizardRevision,
          },
        });
        return true;
      }
      return false;
    },
  });
  await page.goto(origin() + "/servers/new");
  await page.getByLabel("Название карточки").fill("Отмена");
  await button(page, "Отмена").click();
  await expect(page).toHaveURL(origin() + "/servers");
  expect(f.writes).toEqual([]);
  await enterWizard(page);
  await expect(button(page, "Запросить отпечаток")).toBeVisible();
  await page
    .getByRole("link", { name: "Завершить мастер", exact: true })
    .click();
  await expect(page).toHaveURL(origin() + "/servers/50");
  expect(f.writes.map((x) => x.p)).toEqual(["/servers"]);
  expect(f.external).toBe(0);
});

test("Ambiguous creation is never replayed after reload", async ({ page }) => {
  let f: Awaited<ReturnType<typeof fixture>>;
  f = await fixture(page, {
    fresh: true,
    custom: async (p, m, r) => {
      if (p === "/servers" && m === "POST") {
        f.rows.unshift({
          ...record,
          ...r.request().postDataJSON(),
          id: "50",
          inventory_only: true,
        });
        await r.abort("failed");
        return true;
      }
      return false;
    },
  });
  await enterWizard(page);
  await expect(page).toHaveURL(origin() + "/servers/new?pending=1");
  await expect(
    page.getByText("Результат сохранения неизвестен.", { exact: true }),
  ).toBeVisible();
  await expect(button(page, "Создать карточку")).toHaveCount(0);
  await page.reload();
  await expect(
    page.getByText("Результат сохранения неизвестен.", { exact: true }),
  ).toBeVisible();
  expect(f.writes.map((x) => x.p)).toEqual(["/servers"]);
  expect(f.rows.filter((x) => x.id === "50")).toHaveLength(1);
  await page
    .getByRole("link", { name: "Проверить каталог", exact: true })
    .click();
  await expect(page).toHaveURL(origin() + "/servers");
  expect(f.external).toBe(0);
});

test("Wizard definite duplicate-name rejection permits corrected metadata only on a new click", async ({
  page,
}) => {
  let first = true;
  let f: Awaited<ReturnType<typeof fixture>>;
  f = await fixture(page, {
    fresh: true,
    custom: async (p, m, r) => {
      if (p === "/servers" && m === "POST" && first) {
        first = false;
        await r.fulfill({
          status: 409,
          headers: { "X-Request-ID": "fixture" },
          json: {
            error: { code: "name_taken", field: "name" },
            request_id: "fixture",
          },
        });
        return true;
      }
      if (p === "/servers/50" && m === "GET") {
        await r.fulfill({
          json: {
            ...f.rows.find((x) => x.id === "50"),
            host_key: wizardUnpinned,
            endpoint_revision: wizardRevision,
          },
        });
        return true;
      }
      return false;
    },
  });
  await enterWizard(page, "Повтор");
  await expect(
    page.getByText("Название уже используется", { exact: false }),
  ).toBeVisible();
  await expect(page).toHaveURL(origin() + "/servers/new");
  expect(f.writes).toHaveLength(1);
  await page.getByLabel("Название карточки").fill("Исправлено");
  await button(page, "Проверить данные").click();
  await button(page, "Создать карточку").click();
  await expect(page).toHaveURL(origin() + "/servers/new?card=50");
  expect(f.writes.map((x) => x.p)).toEqual(["/servers", "/servers"]);
  expect(f.rows.filter((x) => x.id === "50")).toHaveLength(1);
  expect(f.external).toBe(0);
});

test("Wizard pending reload and double click keep one creation request", async ({
  page,
}) => {
  let finish!: () => void;
  const wait = new Promise<void>((ok) => {
    finish = ok;
  });
  let f: Awaited<ReturnType<typeof fixture>>;
  f = await fixture(page, {
    fresh: true,
    custom: async (p, m, r) => {
      if (p === "/servers" && m === "POST") {
        f.rows.unshift({
          ...record,
          ...r.request().postDataJSON(),
          id: "50",
          inventory_only: true,
        });
        await wait;
        try {
          await r.fulfill({ status: 201, json: f.rows[0] });
        } catch {
          /* Old page can disconnect while a create is pending. */
        }
        return true;
      }
      return false;
    },
  });
  try {
    await enterWizard(page);
    await expect(page).toHaveURL(origin() + "/servers/new?pending=1");
    await expect(button(page, "Создать карточку")).toBeDisabled();
    await expect.poll(() => f.writes.length).toBe(1);
    // Browser reload does not resubmit a pending creation, even if the
    // old request already wrote a row and its response was not received.
    await page.reload();
    await expect(
      page.getByText("Результат сохранения неизвестен.", { exact: true }),
    ).toBeVisible();
    await expect(button(page, "Создать карточку")).toHaveCount(0);
    expect(f.writes.map((x) => x.p)).toEqual(["/servers"]);
    expect(f.rows.filter((x) => x.id === "50")).toHaveLength(1);
  } finally {
    finish();
  }
});

test("Wizard malformed successful create response requires checking catalog", async ({
  page,
}) => {
  let f: Awaited<ReturnType<typeof fixture>>;
  f = await fixture(page, {
    fresh: true,
    custom: async (p, m, r) => {
      if (p === "/servers" && m === "POST") {
        f.rows.unshift({
          ...record,
          ...r.request().postDataJSON(),
          id: "50",
          inventory_only: true,
        });
        await r.fulfill({
          status: 201,
          json: { id: "50", inventory_only: true },
        });
        return true;
      }
      return false;
    },
  });
  await enterWizard(page);
  await expect(page).toHaveURL(origin() + "/servers/new?pending=1");
  await expect(
    page.getByText("Результат сохранения неизвестен.", { exact: true }),
  ).toBeVisible();
  expect(f.writes.map((x) => x.p)).toEqual(["/servers"]);
  expect(f.api.filter((p) => p === "/servers/50")).toEqual([]);
});

test("Wizard step-up, denied policy and stale revision require separate explicit actions", async ({
  page,
}) => {
  let revision = wizardRevision;
  let scans = 0;
  const opts: {
    fresh: boolean;
    custom: (p: string, m: string, r: Route) => Promise<boolean>;
  } = {
    fresh: false,
    custom: async (p, m, r) => {
      if (p === "/servers/41" && m === "GET") {
        await r.fulfill({
          json: {
            ...record,
            host_key: wizardUnpinned,
            endpoint_revision: revision,
          },
        });
        return true;
      }
      if (p === "/auth/step-up" && m === "POST") {
        opts.fresh = true;
        await r.fulfill({ status: 204 });
        return true;
      }
      if (p === "/servers/hostkey-scan" && m === "POST") {
        scans++;
        if (scans === 1)
          await r.fulfill({
            status: 403,
            json: {
              error: { code: "outbound_denied", field: "" },
              request_id: "fixture",
            },
          });
        else if (scans === 2) {
          revision = wizardNext;
          await r.fulfill({
            status: 409,
            json: {
              error: { code: "conflict_state", field: "" },
              request_id: "fixture",
            },
          });
        } else
          await r.fulfill({ json: { ...wizardProof, keys: [wizardProof] } });
        return true;
      }
      return false;
    },
  };
  const f = await fixture(page, opts);
  await page.goto(origin() + "/servers/new?card=41");
  await button(page, "Запросить отпечаток").click();
  await expect(
    page.getByText("Сначала подтвердите личность в панели.", { exact: false }),
  ).toBeVisible();
  expect(scans).toBe(0);
  await page
    .getByLabel("Пароль", { exact: true })
    .fill("synthetic-local-only-panel");
  await page
    .getByLabel("Код приложения или восстановления", { exact: true })
    .fill("000000");
  await button(page, "Подтвердить").click();
  await expect(
    page.getByText("Личность подтверждена.", { exact: false }),
  ).toBeVisible();
  expect(scans).toBe(0);
  await button(page, "Запросить отпечаток").click();
  await expect(
    page.getByText("Политика панели не разрешает соединение", { exact: false }),
  ).toBeVisible();
  expect(scans).toBe(1);
  await button(page, "Запросить отпечаток").click();
  await expect(
    page.getByText("Данные адреса карточки устарели.", { exact: false }),
  ).toBeVisible();
  await expect(button(page, "Запросить отпечаток")).toHaveCount(0);
  expect(scans).toBe(2);
  expect(f.api.filter((p) => p === "/servers/41")).toHaveLength(1);
  await button(page, "Обновить карточку").click();
  await expect(button(page, "Запросить отпечаток")).toBeVisible();
  expect(scans).toBe(2);
  expect(f.api.filter((p) => p === "/servers/41")).toHaveLength(2);
  await button(page, "Запросить отпечаток").click();
  await expect(page.getByRole("radio")).toBeVisible();
  expect(
    f.writes.filter((x) => x.p === "/servers/hostkey-scan").map((x) => x.b),
  ).toEqual([
    { server_id: "41", endpoint_revision: wizardRevision },
    { server_id: "41", endpoint_revision: wizardRevision },
    { server_id: "41", endpoint_revision: wizardNext },
  ]);
  expect(f.writes.some((x) => x.p.includes("hostkey/accept"))).toBe(false);
  expect(f.external).toBe(0);
  expect(f.unexpected).toEqual([]);
});

test("Wizard managed or malformed trust projection cannot start a key check", async ({
  page,
}) => {
  const f = await fixture(page, {
    fresh: true,
    custom: async (p, m, r) => {
      if (p === "/servers/41" && m === "GET") {
        await r.fulfill({
          json: {
            ...record,
            host_key: { fingerprint: "malformed" },
            endpoint_revision: wizardRevision,
          },
        });
        return true;
      }
      return false;
    },
  });
  await page.goto(origin() + "/servers/new?card=42");
  await expect(
    page.getByText("Архивная запись. Доступен только просмотр.", {
      exact: true,
    }),
  ).toBeVisible();
  await expect(button(page, "Запросить отпечаток")).toHaveCount(0);
  await page.goto(origin() + "/servers/new?card=41");
  await expect(
    page.getByText("Сведения о ключе пока недоступны.", { exact: false }),
  ).toBeVisible();
  await expect(button(page, "Запросить отпечаток")).toHaveCount(0);
  expect(f.writes).toEqual([]);
});

test("Wizard auth redirect preserves only the safe pending or saved marker", async ({
  page,
}) => {
  const f = await fixture(page, { role: "guest" });
  for (const [input, expected] of [
    ["?card=41", "/servers/new?card=41"],
    ["?pending=1", "/servers/new?pending=1"],
    ["?card=41&next=//external.example.invalid", "/servers/new?pending=1"],
  ]) {
    await page.goto(origin() + "/servers/new" + input);
    await expect(page).toHaveURL(
      origin() + "/login?next=" + encodeURIComponent(expected),
    );
  }
  expect(f.writes).toEqual([]);
  expect(f.api.filter((p) => p.startsWith("/servers/"))).toEqual([]);
  expect(f.external).toBe(0);
});

for (const status of ["host_key_mismatch", "offline", "unknown"] as const) {
  test(
    "Wizard resumed pinned card reports saved identity and " + status,
    async ({ page }) => {
      const f = await fixture(page, {
        fresh: true,
        custom: async (p, m, r) => {
          if (p === "/servers/41" && m === "GET") {
            await r.fulfill({
              json: {
                ...record,
                status,
                host_key: wizardPin,
                endpoint_revision: wizardRevision,
              },
            });
            return true;
          }
          return false;
        },
      });
      await page.goto(origin() + "/servers/new?card=41");
      if (status === "host_key_mismatch") {
        await expect(page.getByRole("alert")).toContainText(
          "Ранее полученный ключ отличался от сохранённого.",
        );
        await expect(
          page.getByText("Сохранённая пометка: ключ узла изменился", {
            exact: true,
          }),
        ).toBeVisible();
      } else if (status === "offline") {
        await expect(
          page.getByText("Сохранённая пометка: недоступен", { exact: true }),
        ).toBeVisible();
        await expect(
          page.getByText(
            "Старая пометка не описывает текущее состояние узла.",
            { exact: true },
          ),
        ).toBeVisible();
      } else {
        await expect(
          page.getByText("Доступность не проверялась", { exact: true }),
        ).toBeVisible();
        await expect(
          page.getByText(
            "Это запись в каталоге, а не результат проверки узла.",
            { exact: true },
          ),
        ).toBeVisible();
      }
      await expect(
        page.getByText("Сохранённый закреплённый ключ", { exact: true }),
      ).toBeVisible();
      await expect(
        page.getByText(wizardProof.fingerprint, { exact: true }),
      ).toBeVisible();
      await expect(button(page, "Запросить отпечаток")).toHaveCount(0);
      expect(f.writes).toEqual([]);
      expect(f.api.filter((p) => p === "/servers/41")).toHaveLength(1);
      await page
        .getByRole("link", { name: "Завершить мастер", exact: true })
        .click();
      await expect(page).toHaveURL(origin() + "/servers/41");
      expect(f.writes).toEqual([]);
      expect(f.external).toBe(0);
    },
  );
}

const secondLocal = {
  ...record,
  id: "43",
  name: "Вторая локальная запись",
  host: "second.example.invalid",
  port: 2208,
  maintenance_until: "2026-01-02T10:00:00Z",
};
const bulkButton = (page: Page) =>
  button(page, "Изменить обслуживание выбранных");
const bulkDialog = (page: Page) =>
  page.getByRole("dialog", {
    name: "Обслуживание выбранных карточек",
    exact: true,
  });
const chooseRow = (page: Page, name: string) =>
  page.getByRole("checkbox", {
    name: "Выбрать карточку «" + name + "»",
    exact: true,
  });
const bulkAction = (page: Page) =>
  bulkDialog(page).getByLabel("Действие с периодом", { exact: true });
const bulkApply = (page: Page) =>
  bulkDialog(page).getByRole("button", {
    name: "Применить к выбранным",
    exact: true,
  });

test("An operator reviews the exact selected local snapshots and explicitly sets or clears the entire page-local group", async ({
  page,
}) => {
  const f = await fixture(page, { role: "operator" });
  f.rows.push({ ...secondLocal });
  await page.goto(origin() + "/servers");
  await expect(bulkButton(page)).toBeDisabled();
  await chooseRow(page, record.name).check();
  await chooseRow(page, legacy.name).check();
  await expect(bulkButton(page)).toBeDisabled();
  await expect(
    page.getByText(
      "Обслуживание можно изменить только для выбранных локальных карточек.",
      { exact: true },
    ),
  ).toBeVisible();
  expect(f.api.filter((p) => /^\/servers\/\d+$/.test(p))).toEqual([]);
  await chooseRow(page, legacy.name).uncheck();
  await chooseRow(page, secondLocal.name).check();
  // A saved name/address can change after the list was displayed; review is authoritative.
  f.rows[0].name = "Уточнённая локальная карточка";
  f.rows[0].host = "updated.example.invalid";
  f.rows[0].port = 2222;
  f.revisions["41"] = "f".repeat(64);
  await page.setViewportSize({ width: 320, height: 780 });
  await bulkButton(page).click();
  const dlg = bulkDialog(page);
  await expect(
    dlg.getByText("Уточнённая локальная карточка", { exact: true }),
  ).toBeVisible();
  await expect(
    dlg.getByText("updated.example.invalid", { exact: true }),
  ).toBeVisible();
  await expect(dlg.getByText("2222", { exact: true })).toBeVisible();
  await expect(dlg.getByText(secondLocal.name, { exact: true })).toBeVisible();
  await expect(
    dlg.locator("time[datetime='2026-01-02T10:00:00Z']"),
  ).toBeVisible();
  await expect(dlg.getByText(record.name, { exact: true })).toHaveCount(0);
  await expect(bulkApply(page)).toBeDisabled();
  expect(f.api.filter((p) => /^\/servers\/\d+$/.test(p)).sort()).toEqual([
    "/servers/41",
    "/servers/43",
  ]);
  expect(f.writes).toEqual([]);
  for (const theme of ["dark", "light"]) {
    // Theme control is behind the dialog; exercise the current theme and later reopen in the other.
    if (theme === "light") {
      await page.keyboard.press("Escape");
      await expect(dlg).toBeHidden();
      await expect(bulkButton(page)).toBeFocused();
      expect(f.writes).toEqual([]);
      await page.getByLabel("Тема", { exact: true }).selectOption(theme);
      await bulkButton(page).click();
      await expect(
        dlg.getByText("Уточнённая локальная карточка", { exact: true }),
      ).toBeVisible();
    }
    await accessibility(page);
    expect(await dlg.evaluate((e) => e.scrollWidth <= e.clientWidth + 1)).toBe(
      true,
    );
  }
  await bulkAction(page).selectOption("set");
  const date = dlg.getByLabel("Обслуживание до", { exact: true });
  await date.fill("2000-01-01T12:00");
  await bulkApply(page).click();
  await expect(
    dlg.getByText("Введите время в будущем, не более чем на 30 дней вперёд.", {
      exact: true,
    }),
  ).toBeVisible();
  expect(f.writes).toEqual([]);
  const future = await page.evaluate(() => {
    const d = new Date(Date.now() + 24 * 60 * 60 * 1000);
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
      .toISOString()
      .slice(0, 16);
  });
  await date.fill(future);
  const expected = await page.evaluate(
    (v) => new Date(v).toISOString(),
    future,
  );
  await bulkApply(page).click();
  await expect(dlg).toBeHidden();
  await expect(
    page.getByText("Период обновлён для 2 карточек.", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("Выбрано на странице: 0", { exact: true }),
  ).toBeVisible();
  expect(f.writes).toEqual([
    {
      p: "/servers/maintenance",
      m: "PUT",
      b: {
        targets: [
          { server_id: "41", endpoint_revision: "f".repeat(64) },
          { server_id: "43", endpoint_revision: "c".repeat(64) },
        ],
        until: expected,
      },
    },
  ]);
  await chooseRow(page, "Уточнённая локальная карточка").check();
  await chooseRow(page, secondLocal.name).check();
  await bulkButton(page).click();
  await expect(dlg.getByText(secondLocal.name, { exact: true })).toBeVisible();
  await bulkAction(page).selectOption("clear");
  await expect(date).toHaveCount(0);
  await bulkApply(page).click();
  await expect(dlg).toBeHidden();
  await expect(
    page.getByText("Период обновлён для 2 карточек.", { exact: true }),
  ).toBeVisible();
  expect(f.writes.at(-1)).toEqual({
    p: "/servers/maintenance",
    m: "PUT",
    b: {
      targets: [
        { server_id: "41", endpoint_revision: "d".repeat(64) },
        { server_id: "43", endpoint_revision: "e".repeat(64) },
      ],
      until: null,
    },
  });
  expect(f.external).toBe(0);
  expect(f.unexpected).toEqual([]);
});

test("A malformed selected detail clears the full selection and requires an explicit local refresh", async ({
  page,
}) => {
  let malformed = true;
  const f = await fixture(page, {
    role: "operator",
    custom: async (p, m, r) => {
      if (p !== "/servers/43" || m !== "GET" || !malformed) return false;
      await r.fulfill({
        json: {
          ...secondLocal,
          endpoint_revision: "invalid",
          private_key: "PRIVATE-DIAGNOSTIC",
        },
      });
      return true;
    },
  });
  f.rows.push({ ...secondLocal });
  await page.goto(origin() + "/servers");
  await chooseRow(page, record.name).check();
  await chooseRow(page, secondLocal.name).check();
  await bulkButton(page).click();
  await expect(
    page.getByText(
      "Не удалось подтвердить все выбранные карточки. Обновите каталог и выберите их заново.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(bulkDialog(page)).toBeHidden();
  await expect(
    page.getByText("PRIVATE-DIAGNOSTIC", { exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByText("Выбрано на странице: 0", { exact: true }),
  ).toBeVisible();
  await expect(chooseRow(page, record.name)).toBeDisabled();
  expect(f.queries).toHaveLength(1);
  expect(f.writes).toEqual([]);
  malformed = false;
  await button(page, "Обновить каталог").click();
  await expect(chooseRow(page, record.name)).toBeEnabled();
  expect(f.queries).toHaveLength(2);
  await chooseRow(page, record.name).check();
  await chooseRow(page, secondLocal.name).check();
  await bulkButton(page).click();
  await expect(
    bulkDialog(page).getByText(secondLocal.name, { exact: true }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  expect(f.writes).toEqual([]);
  expect(f.external).toBe(0);
});

test("A pending group cannot be changed or replayed; stale or partial completion requires refresh and re-selection", async ({
  page,
}) => {
  let outcome: "stale" | "partial" = "stale",
    release!: () => void;
  const hold = new Promise<void>((ok) => (release = ok));
  const f = await fixture(page, {
    role: "operator",
    custom: async (p, m, r) => {
      if (p !== "/servers/maintenance" || m !== "PUT") return false;
      if (outcome === "stale") {
        await hold;
        await r.fulfill({
          status: 409,
          headers: { "X-Request-ID": "sample" },
          json: {
            error: { code: "conflict_state", field: "PRIVATE-DIAGNOSTIC" },
            request_id: "sample",
          },
        });
      } else await r.fulfill({ json: { items: [record], total: 2 } });
      return true;
    },
  });
  f.rows.push({ ...secondLocal });
  await page.goto(origin() + "/servers");
  await chooseRow(page, record.name).check();
  await chooseRow(page, secondLocal.name).check();
  await bulkButton(page).click();
  await bulkAction(page).selectOption("clear");
  await bulkApply(page).click();
  try {
    await expect.poll(() => f.writes.length).toBe(1);
    await expect(bulkAction(page)).toBeDisabled();
    await expect(bulkApply(page)).toBeDisabled();
    await page.keyboard.press("Escape");
    await expect(bulkDialog(page)).toBeVisible();
    await bulkApply(page).dispatchEvent("click");
    expect(f.writes).toHaveLength(1);
  } finally {
    release();
  }
  await expect(bulkDialog(page)).toBeHidden();
  await expect(
    page.getByText(
      "Состояние выбранных карточек изменилось. Обновите каталог и выберите их заново.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(
    page.getByText("PRIVATE-DIAGNOSTIC", { exact: true }),
  ).toHaveCount(0);
  await expect(button(page, "Обновить каталог")).toBeFocused();
  await expect(bulkButton(page)).toBeDisabled();
  expect(f.queries).toHaveLength(1);
  outcome = "partial";
  await button(page, "Обновить каталог").click();
  await expect(chooseRow(page, record.name)).toBeEnabled();
  await chooseRow(page, record.name).check();
  await chooseRow(page, secondLocal.name).check();
  await bulkButton(page).click();
  await bulkAction(page).selectOption("clear");
  await bulkApply(page).click();
  await expect(
    page.getByText(
      "Результат группового изменения не подтверждён. Обновите каталог и проверьте состояние карточек.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(chooseRow(page, record.name)).toBeDisabled();
  expect(f.writes).toHaveLength(2);
  expect(f.queries).toHaveLength(2);
  expect(f.external).toBe(0);
});

for (const malformed of ["html", "broken_json"] as const) {
  test(`BUG-55: committed group with intermediary ${malformed} response requires reconciliation`, async ({
    page,
  }) => {
    let f: Awaited<ReturnType<typeof fixture>>;
    f = await fixture(page, {
      role: "operator",
      custom: async (p, m, r) => {
        if (p !== "/servers/maintenance" || m !== "PUT") return false;
        for (const row of f.rows.filter(
          (x) => x.id === "41" || x.id === "43",
        )) {
          row.maintenance_until = null;
          f.revisions[row.id] = "d".repeat(64);
        }
        await r.fulfill({
          status: 400,
          headers: { "X-Request-ID": "intermediary" },
          contentType: malformed === "html" ? "text/html" : "application/json",
          body:
            malformed === "html"
              ? "<html>intermediary failure</html>"
              : "{broken json",
        });
        return true;
      },
    });
    f.rows[0].maintenance_until = secondLocal.maintenance_until;
    f.rows.push({ ...secondLocal });
    await page.goto(origin() + "/servers");
    await chooseRow(page, record.name).check();
    await chooseRow(page, secondLocal.name).check();
    await bulkButton(page).click();
    await expect(bulkDialog(page).locator("time")).toHaveCount(2);
    await bulkAction(page).selectOption("clear");
    await bulkApply(page).click();
    await expect(bulkDialog(page)).toBeHidden();
    await expect(
      page.getByText(
        "Результат группового изменения не подтверждён. Обновите каталог и проверьте состояние карточек.",
        { exact: true },
      ),
    ).toBeVisible();
    await expect(chooseRow(page, record.name)).toBeDisabled();
    expect(f.writes).toHaveLength(1);
    expect(f.queries).toHaveLength(1);
    await button(page, "Обновить каталог").click();
    await chooseRow(page, record.name).check();
    await chooseRow(page, secondLocal.name).check();
    await bulkButton(page).click();
    await expect(
      bulkDialog(page).getByText("Не назначен", { exact: true }),
    ).toHaveCount(2);
    await page.keyboard.press("Escape");
    expect(f.writes).toHaveLength(1);
    expect(f.external).toBe(0);
  });
}

test("BUG-56: committed wizard create with uncorrelated rejection does not permit another create", async ({
  page,
}) => {
  let f: Awaited<ReturnType<typeof fixture>>;
  f = await fixture(page, {
    fresh: true,
    custom: async (p, m, r) => {
      if (p === "/servers" && m === "POST") {
        f.rows.unshift({
          ...record,
          ...r.request().postDataJSON(),
          id: "50",
          inventory_only: true,
        });
        await r.fulfill({
          status: 409,
          headers: { "X-Request-ID": "intermediary" },
          json: {
            error: { code: "name_taken", field: "name" },
            request_id: "unrelated",
          },
        });
        return true;
      }
      return false;
    },
  });
  await enterWizard(page);
  await expect(page).toHaveURL(origin() + "/servers/new?pending=1");
  await expect(
    page.getByText("Результат сохранения неизвестен.", { exact: true }),
  ).toBeVisible();
  await expect(button(page, "Создать карточку")).toHaveCount(0);
  await page.reload();
  await expect(
    page.getByText("Результат сохранения неизвестен.", { exact: true }),
  ).toBeVisible();
  expect(f.writes.map((x) => x.p)).toEqual(["/servers"]);
  expect(f.rows.filter((x) => x.id === "50")).toHaveLength(1);
  expect(f.external).toBe(0);
});
