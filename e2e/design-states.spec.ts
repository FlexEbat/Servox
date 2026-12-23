import { expect, test, type Page } from "@playwright/test";
import { fixtureEnv } from "./server";
test.use({ trace: "off", screenshot: "off" });

const owner = {
  id: "visual-owner",
  username: "demo-owner",
  role: "admin",
  display_name: "Demo",
  email: "",
  locale: "ru",
  theme: "dark",
  timezone: "UTC",
  disabled: false,
  totp_enabled: true,
  must_change_password: false,
};
const person = {
  ...owner,
  id: "visual-member",
  username: "demo-member",
  role: "viewer",
};
const session = {
  id: "visual-session",
  current: true,
  ip: "",
  user_agent: "Fixture",
  last_seen_at: "2030-01-03T08:30:00Z",
};
const samples = [
  {
    path: "/users",
    endpoint: "/users",
    region: "Выбрать пользователя",
    loading: "Загружаем пользователей…",
    empty: "Нет пользователей",
    row: person.username,
    item: person,
    action: "Удалить пользователя",
    phrase: person.username,
  },
  {
    path: "/profile",
    endpoint: "/me/sessions",
    region: "Мои сеансы",
    loading: "Загружаем сеансы…",
    empty: "Нет активных сеансов",
    row: "Этот сеанс",
    item: session,
    action: "Отключить второй фактор",
    phrase: owner.username,
  },
];
type Response = { status: number; body: Record<string, unknown> };
async function intercept(
  page: Page,
  endpoint: string,
  respond: () => Promise<Response>,
) {
  const origin = fixtureEnv("PW_SERVOX_MAIN");
  const writes: string[] = [];
  await page.route(origin + "/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/api/v1".length);
    if (request.method() !== "GET") {
      writes.push(request.method() + " " + path);
      await route.abort(); // No mocked or real destructive operation is dispatched.
    } else if (path === "/setup/status") {
      await route.fulfill({ json: { needs_setup: false } });
    } else if (path === "/auth/me") {
      await route.fulfill({
        json: {
          user: owner,
          needs_enrollment: false,
          policies: { require_2fa: false },
          step_up_until: "",
        },
      });
    } else if (path === endpoint) {
      const result = await respond();
      await route.fulfill({ status: result.status, json: result.body });
    } else {
      throw new Error("Unexpected presentation request: " + path);
    }
  });
  return { origin, writes };
}
function deferred() {
  let release!: () => void;
  const wait = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { wait, release };
}

for (const sample of samples) {
  test(
    "Signal Desk: loading, data, error, retry and genuine empty " + sample.path,
    async ({ page }) => {
      const gates = [deferred(), deferred(), deferred()];
      let calls = 0;
      const { origin, writes } = await intercept(
        page,
        sample.endpoint,
        async () => {
          const i = calls++;
          if (!gates[i]) throw new Error("Unexpected list reload");
          await gates[i].wait;
          if (i === 1)
            return {
              status: 503,
              body: {
                error: { code: "internal_error", field: "" },
                request_id: "fixture",
              },
            };
          return {
            status: 200,
            body: {
              items: i === 0 ? [sample.item] : [],
              total: i === 0 ? 1 : 0,
            },
          };
        },
      );
      const panel = page.getByRole("region", {
        name: sample.region,
        exact: true,
      });
      const empty = panel.getByText(sample.empty, { exact: true });
      const loading = async () => {
        await expect(panel).toHaveAttribute("aria-busy", "true");
        await expect(panel.getByRole("status")).toHaveText(sample.loading);
        await expect(empty).toHaveCount(0);
        await expect(panel.getByRole("alert")).toHaveCount(0);
      };
      try {
        await page.goto(origin + sample.path);
        await loading();
        gates[0].release();
        await expect(
          panel.getByText(sample.row, { exact: true }),
        ).toBeVisible();
        await expect(panel).toHaveAttribute("aria-busy", "false");
        await expect(empty).toHaveCount(0);

        await page.reload();
        await loading();
        gates[1].release();
        await expect(panel.getByRole("alert")).toHaveText(
          "Запрос не выполнен. Повторите попытку.",
        );
        await expect(panel).toHaveAttribute("aria-busy", "false");
        await expect(empty).toHaveCount(0);
        await panel.getByRole("button", { name: "Обновить" }).click();
        await loading();
        gates[2].release();
        await expect(empty).toBeVisible();
        await expect(panel).toHaveAttribute("aria-busy", "false");
        await expect(panel.getByRole("status")).toHaveCount(0);
        expect(calls).toBe(3);
        expect(writes).toEqual([]);
      } finally {
        for (const gate of gates) gate.release();
      }
    },
  );

  test(
    "Signal Desk: keyboard confirmation and cancel make no mutations " +
      sample.path,
    async ({ page }) => {
      const { origin, writes } = await intercept(
        page,
        sample.endpoint,
        async () => ({ status: 200, body: { items: [sample.item], total: 1 } }),
      );
      await page.goto(origin + sample.path);
      if (sample.path === "/users")
        await page
          .getByRole("button", { name: person.username, exact: true })
          .click();
      const trigger = page.getByRole("button", {
        name: sample.action,
        exact: true,
      });
      await trigger.focus();
      await page.keyboard.press("Enter");
      const dialog = page.getByRole("dialog");
      await expect(dialog).toBeVisible();
      const phrase = dialog.getByRole("textbox", {
        name: "Имя для подтверждения",
      });
      const cancel = dialog.getByRole("button", { name: "Отмена" });
      const confirm = dialog.getByRole("button", {
        name: sample.action,
        exact: true,
      });
      await expect(phrase).toBeFocused();
      await expect(confirm).toBeDisabled();
      await page.keyboard.press("Shift+Tab");
      await expect(cancel).toBeFocused();
      await page.keyboard.press("Tab");
      await expect(phrase).toBeFocused();
      await phrase.fill(sample.phrase);
      await expect(confirm).toBeEnabled();
      await page.keyboard.press("Escape");
      await expect(dialog).toHaveCount(0);
      await expect(trigger).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(phrase).toBeFocused();
      await expect(phrase).toHaveValue("");
      await page.keyboard.press("Shift+Tab");
      await expect(cancel).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(dialog).toHaveCount(0);
      await expect(trigger).toBeFocused();
      expect(writes).toEqual([]);
    },
  );
}
