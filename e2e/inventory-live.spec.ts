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
      .getByRole("button", { name: "Проверить данные", exact: true })
      .click();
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
    await page.getByRole("tab", { name: "Обслуживание" }).click();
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
    // A real panel with the default-empty inspection allowlist must not probe
    // this DNS card even after a fresh administrator step-up.
    await page.reload();
    let inspections = 0,
      factsInspections = 0;
    page.on("request", (request) => {
      if (
        request.url() === api + "servers/hostkey-scan" &&
        request.method() === "POST"
      )
        inspections++;
      if (
        request.method() === "POST" &&
        request.url().endsWith("/facts/inspect")
      )
        factsInspections++;
    });
    await page.getByRole("tab", { name: "Записанные сведения" }).click();
    const recorded = await browser.get(api + "servers/" + id);
    expect(recorded.status()).toBe(200);
    const shown = await recorded.json();
    expect(shown.endpoint_revision).toMatch(/^[a-f0-9]{64}$/);
    expect(shown.facts_available).toBe(false);
    expect(shown.recorded_facts_at).toBe("");
    await expect(
      page.getByRole("button", { name: "Получить сведения", exact: true }),
    ).toHaveCount(0);
    expect(factsInspections).toBe(0);
    // An unpinned card cannot be used to prepare a local service-key draft,
    // even for the freshly elevated owner; never show an actionable tab.
    expect(
      (await browser.get(api + "servers/" + id + "/service-key")).status(),
    ).toBe(409);
    await expect(
      page.getByRole("tab", { name: "Локальная заготовка ключа" }),
    ).toHaveCount(0);
    // A real loopback HTTP panel with default-empty startup policy refuses
    // the HTTPS-only proof endpoint, without resolving the synthetic name.
    expect(
      (
        await post("servers/" + id + "/service-key/verify", {
          endpoint_revision: shown.endpoint_revision,
          confirm_name: shown.name,
          expected_fingerprint:
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        })
      ).status(),
    ).toBe(403);

    expect(shown.recorded_facts).toEqual({
      os_id: "",
      os_version: "",
      kernel: "",
      arch: "",
    });
    await page.getByRole("tab", { name: "Ключ узла" }).click();
    const inspect = page.getByRole("button", { name: "Запросить отпечаток" });
    await expect(inspect).toBeVisible();
    expect(inspections).toBe(0);
    // The visible card's endpoint changes through a separate request. A stale
    // click must fail before any connection. The explicit refresh is read-only.
    const reconfigured = await browser.patch(api + "servers/" + id, {
      headers,
      data: { port: 2333 },
    });
    expect(reconfigured.status()).toBe(200);
    const staleResponse = page.waitForResponse(
      (r) =>
        r.url() === api + "servers/hostkey-scan" &&
        r.request().method() === "POST",
    );
    await inspect.click();
    const stale = await staleResponse;
    expect(stale.status()).toBe(409);
    expect(stale.request().postDataJSON()).toEqual({
      server_id: id,
      endpoint_revision: shown.endpoint_revision,
    });
    expect((await stale.json()).error.code).toBe("conflict_state");
    await expect(page.getByRole("alert")).toContainText(
      "Данные адреса карточки устарели. Обновите карточку перед новым запросом.",
    );
    await expect(inspect).toHaveCount(0);
    expect(inspections).toBe(1);
    const refreshedResponse = page.waitForResponse(
      (r) =>
        r.url() === api + "servers/" + id && r.request().method() === "GET",
    );
    await page
      .getByRole("button", { name: "Обновить карточку", exact: true })
      .click();
    const refreshed = await refreshedResponse;
    expect(refreshed.status()).toBe(200);
    const fresh = await refreshed.json();
    expect(fresh.port).toBe(2333);
    expect(fresh.endpoint_revision).toMatch(/^[a-f0-9]{64}$/);
    expect(fresh.endpoint_revision).not.toBe(shown.endpoint_revision);
    await expect(inspect).toBeVisible();
    expect(inspections).toBe(1);
    const inspection = page.waitForResponse(
      (r) =>
        r.url() === api + "servers/hostkey-scan" &&
        r.request().method() === "POST",
    );
    await inspect.click();
    const refused = await inspection;
    expect(refused.status()).toBe(403);
    expect(refused.request().postDataJSON()).toEqual({
      server_id: id,
      endpoint_revision: fresh.endpoint_revision,
    });
    expect((await refused.json()).error.code).toBe("outbound_denied");
    await expect(page.getByRole("alert")).toContainText(
      "Политика панели не разрешает соединение с сохранённым адресом этой карточки.",
    );
    expect(inspections).toBe(2);
    const untouched = await browser.get(api + "servers/" + id);
    expect((await untouched.json()).status).toBe("unknown");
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

    // The real local wizard uses the committed create response and detail
    // snapshot; the actual default-empty policy must refuse its optional
    // explicit inspection, with no DNS or SSH to the saved synthetic name.
    await page.goto(srv.origin + "/servers/new");
    await page
      .getByLabel("Название карточки", { exact: true })
      .fill("Локальный мастер");
    await page
      .getByLabel("Адрес узла", { exact: true })
      .fill("Wizard.example.invalid");
    await page
      .getByRole("button", { name: "Проверить данные", exact: true })
      .click();
    const wizardCreated = page.waitForResponse(
      (r) => r.url() === api + "servers" && r.request().method() === "POST",
    );
    await page
      .getByRole("button", { name: "Создать карточку", exact: true })
      .click();
    const wizardResponse = await wizardCreated;
    expect(wizardResponse.status()).toBe(201);
    const wizard = await wizardResponse.json();
    await expect(page).toHaveURL(srv.origin + "/servers/new?card=" + wizard.id);
    await expect(inspect).toBeVisible();
    expect(inspections).toBe(2);
    await page.reload();
    await expect(inspect).toBeVisible();
    expect(inspections).toBe(2);
    const wizardDetail = await (
      await browser.get(api + "servers/" + wizard.id)
    ).json();
    expect(wizardDetail.host).toBe("wizard.example.invalid");
    expect(wizardDetail.endpoint_revision).toMatch(/^[a-f0-9]{64}$/);
    const wizardRefused = page.waitForResponse(
      (r) =>
        r.url() === api + "servers/hostkey-scan" &&
        r.request().method() === "POST",
    );
    await inspect.click();
    const wizardDenied = await wizardRefused;
    expect(wizardDenied.status()).toBe(403);
    expect((await wizardDenied.json()).error.code).toBe("outbound_denied");
    expect(wizardDenied.request().postDataJSON()).toEqual({
      server_id: wizard.id,
      endpoint_revision: wizardDetail.endpoint_revision,
    });
    expect(inspections).toBe(3);
    await page
      .getByRole("link", { name: "Завершить мастер", exact: true })
      .click();
    await expect(page).toHaveURL(srv.origin + "/servers/" + wizard.id);
    const retained = await (
      await browser.get(api + "servers/" + wizard.id)
    ).json();
    expect(retained.host_key).toEqual({
      fingerprint: "",
      key_type: "",
      pinned_at: "",
    });
    expect(retained.status).toBe("unknown");
    const catalog = await (await browser.get(api + "servers")).json();
    expect(catalog.total).toBe(1);

    // One explicit page-scoped maintenance batch is also purely local.
    // The test uses the real private panel/SQLite, no mocked API or host I/O.
    const extraName = "Вторая локальная карточка";
    const extraResponse = await browser.post(api + "servers", {
      headers,
      data: { name: extraName, host: "second.example.invalid", port: 2222 },
    });
    expect(extraResponse.status()).toBe(201);
    const extra = await extraResponse.json();
    const names = ["Локальный мастер", extraName];
    const ids = [wizard.id, extra.id];
    const readCards = async () =>
      Promise.all(
        ids.map(async (id) => {
          const r = await browser.get(api + "servers/" + id);
          expect(r.status()).toBe(200);
          return r.json();
        }),
      );
    const openBatch = async () => {
      await expect(page.getByRole("heading", { level: 1 })).toHaveText(
        "Каталог серверов",
      );
      for (const name of names)
        await page
          .getByRole("checkbox", {
            name: "Выбрать карточку «" + name + "»",
            exact: true,
          })
          .check();
      await page
        .getByRole("button", {
          name: "Изменить обслуживание выбранных",
          exact: true,
        })
        .click();
      const dlg = page.getByRole("dialog", {
        name: "Обслуживание выбранных карточек",
        exact: true,
      });
      for (const name of names)
        await expect(dlg.getByText(name, { exact: true })).toBeVisible();
      return dlg;
    };
    const submitBatch = async (dlg: ReturnType<typeof page.getByRole>) => {
      const response = page.waitForResponse(
        (r) =>
          r.url() === api + "servers/maintenance" &&
          r.request().method() === "PUT",
      );
      await dlg
        .getByRole("button", { name: "Применить к выбранным", exact: true })
        .click();
      return response;
    };
    await page.goto(srv.origin + "/servers");
    const initial = await readCards();
    const dialog = await openBatch();
    await dialog
      .getByLabel("Действие с периодом", { exact: true })
      .selectOption("set");
    await dialog.getByLabel("Обслуживание до", { exact: true }).fill(local);
    const batch = await submitBatch(dialog);
    expect(batch.status()).toBe(200);
    const targetBody = batch.request().postDataJSON();
    expect(targetBody.targets).toHaveLength(2);
    expect(targetBody.targets).toEqual(
      expect.arrayContaining(
        initial.map((v) => ({
          server_id: v.id,
          endpoint_revision: v.endpoint_revision,
        })),
      ),
    );
    expect(Date.parse(targetBody.until)).toBe(
      Date.parse(new Date(local).toISOString()),
    );
    await expect(dialog).toBeHidden();
    const afterSet = await readCards();
    for (const row of afterSet) {
      expect(Date.parse(row.maintenance_until)).toBe(
        Date.parse(targetBody.until),
      );
      expect(row.status).toBe("unknown");
      expect(row.host_key).toEqual({
        fingerprint: "",
        key_type: "",
        pinned_at: "",
      });
    }
    const staleDialog = await openBatch();
    await staleDialog
      .getByLabel("Действие с периодом", { exact: true })
      .selectOption("clear");
    const separatelyChanged = await browser.put(
      api + "servers/" + extra.id + "/maintenance",
      {
        headers,
        data: { until: new Date(Date.now() + 48 * 3600 * 1000).toISOString() },
      },
    );
    expect(separatelyChanged.status()).toBe(200);
    const beforeStale = await readCards();
    const staleBatch = await submitBatch(staleDialog);
    expect(staleBatch.status()).toBe(409);
    const staleFailure = await staleBatch.json();
    expect(staleFailure.error.code).toBe("conflict_state");
    expect(staleFailure.request_id).toBeTruthy();
    expect(staleBatch.headers()["x-request-id"]).toBe(staleFailure.request_id);
    expect(staleBatch.headers()["content-type"]).toMatch(
      /^application\/json(?:;|$)/i,
    );
    const afterStale = await readCards();
    expect(
      afterStale.map((v) => [v.maintenance_until, v.endpoint_revision]),
    ).toEqual(
      beforeStale.map((v) => [v.maintenance_until, v.endpoint_revision]),
    );
    await expect(staleDialog).toBeHidden();
    await expect(
      page.getByText(
        "Состояние выбранных карточек изменилось. Обновите каталог и выберите их заново.",
        { exact: true },
      ),
    ).toBeVisible();
    await page
      .getByRole("button", { name: "Обновить каталог", exact: true })
      .click();
    const clearDialog = await openBatch();
    await clearDialog
      .getByLabel("Действие с периодом", { exact: true })
      .selectOption("clear");
    const clearBatch = await submitBatch(clearDialog);
    expect(clearBatch.status()).toBe(200);
    expect(clearBatch.request().postDataJSON().until).toBeNull();
    await expect(clearDialog).toBeHidden();
    for (const row of await readCards()) {
      expect(row.maintenance_until).toBeNull();
      expect(row.status).toBe("unknown");
    }
    expect(inspections).toBe(3);
    expect(factsInspections).toBe(0);
    expect(foreign).toBe(0);
  } finally {
    await srv.stop();
  }
});
