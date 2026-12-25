import { test, expect, type Page, type Route } from "@playwright/test";
import { accessibility } from "./components";
import { fixtureEnv } from "./server";
test.use({ trace: "off", screenshot: "off", video: "off" });
test.afterEach(async ({ page }) => {
  if (!page.isClosed()) await page.goto("about:blank");
});
const fingerprint = "SHA256:" + "A".repeat(43),
  key = { key_type: "ssh-ed25519", fingerprint };
const keys = [
  key,
  ...[
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
  ].map((key_type, i) => ({
    key_type,
    fingerprint: "SHA256:" + String.fromCharCode(67 + i).repeat(42) + "A",
  })),
];
const proof = (list = keys.slice(0, 1)) => ({ ...list[0], keys: list });

const servicePublic =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
const serviceFingerprint = "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA";
const absentService = {
  state: "absent",
  public_key: "",
  fingerprint: "",
  created_at: "",
  proof_available: false,
  last_proof: null,
};
const localService = {
  state: "local_only",
  public_key: servicePublic,
  fingerprint: serviceFingerprint,
  created_at: "2026-02-01T10:00:00Z",
  proof_available: false,
  last_proof: null,
};
const verifiableService = { ...localService, proof_available: true };
const acceptedServiceProof = {
  outcome: "verified",
  checked_at: "2026-03-01T10:00:00.123456789Z",
};
const uncertainServiceProof = {
  outcome: "unconfirmed",
  checked_at: "2026-03-01T10:00:01.123456789Z",
};
const candidatePublic =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgEA";
const candidateFingerprint =
  "SHA256:oIVTIburEfZKUwOmv9YkLGMk4rLhYLrW27NcxmLbxTU";
const currentForCandidate = {
  ...localService,
  created_at: "2026-02-01T10:00:00.123456789Z",
};
const absentCandidate = {
  ...absentService,
  current_fingerprint: serviceFingerprint,
  current_created_at: currentForCandidate.created_at,
  promote_available: false,
};
const stagedCandidate = {
  ...absentCandidate,
  state: "local_only",
  public_key: candidatePublic,
  fingerprint: candidateFingerprint,
  created_at: "2026-03-01T10:00:00.123456789Z",
  proof_available: true,
};
const acceptedCandidateProof = () => ({
  outcome: "verified",
  checked_at: new Date(Date.now() - 1500)
    .toISOString()
    .replace(/Z$/, "000000Z"),
});
const provedCandidate = () => ({
  ...stagedCandidate,
  last_proof: acceptedCandidateProof(),
  promote_available: true,
});
const firstRevision = "a".repeat(64),
  nextRevision = "b".repeat(64);
const facts = {
  os_id: "debian",
  os_version: "12.4",
  kernel: "6.1.0-21-amd64",
  arch: "x86_64",
};
const factsAt = "2026-02-01T10:00:00.123456789Z";
const newFacts = {
  os_id: "ubuntu",
  os_version: "24.04",
  kernel: "6.8.0-41-generic",
  arch: "aarch64",
};
const newFactsAt = "2026-05-01T12:30:00.987654321Z";
const emptyPin = { fingerprint: "", key_type: "", pinned_at: "" };
const olderPin = {
  fingerprint: "SHA256:" + "B".repeat(42) + "A",
  key_type: "ssh-ed25519",
  pinned_at: "2026-01-01T00:00:00Z",
};
type KeyReply = (r: Route) => Promise<void>;
async function stub(
  page: Page,
  opts: {
    role?: "viewer" | "operator" | "admin";
    source?: "local" | "oidc";
    fresh?: boolean;
    facts?: unknown;
    factsAt?: unknown;
    factsAvailable?: unknown;
    archive?: boolean;
    authFailure?: boolean;
    hostKey?: unknown;
    secure?: boolean;
    insecure?: boolean;
    topology?: unknown;
    recordedStatus?: string;
    serviceKey?: unknown;
    candidate?: unknown;
  } = {},
) {
  const localRoot = fixtureEnv("PW_SERVOX_MAIN");
  const root = opts.secure
    ? "https://panel.example.invalid"
    : opts.insecure
      ? "http://panel.invalid"
      : localRoot;
  const state = {
    foreign: 0,
    unexpected: 0,
    details: 0,
    steps: 0,
    fresh: !!opts.fresh,
    authFails: !!opts.authFailure,
    recordedFacts: opts.facts as unknown,
    recordedFactsAt: opts.factsAt as unknown,
    recordedStatus: opts.recordedStatus ?? "unknown",
    factsAvailable: opts.factsAvailable as unknown,
    factRequests: [] as { body: unknown; noBearer: boolean }[],
    factsReply: null as KeyReply | null,
    maintenanceReply: null as KeyReply | null,
    hostKey: (opts.hostKey ?? emptyPin) as unknown,
    serviceKey: (opts.serviceKey ?? absentService) as unknown,
    serviceReads: 0,
    serviceWrites: [] as { method: string; body: unknown; noBearer: boolean }[],
    serviceReply: null as KeyReply | null,
    serviceProofs: [] as { body: unknown; noBearer: boolean }[],
    serviceProofReply: null as KeyReply | null,
    candidateKey: (opts.candidate ?? absentCandidate) as unknown,
    candidateReads: 0,
    candidateWrites: [] as {
      action: string;
      method: string;
      body: unknown;
      noBearer: boolean;
    }[],
    candidateReply: null as KeyReply | null,
    candidateReadReply: null as KeyReply | null,
    candidateProofOutcome: "verified" as "verified" | "unconfirmed",
    accepts: [] as { body: unknown; noBearer: boolean }[],
    acceptReply: null as KeyReply | null,
    verifications: [] as { body: unknown; noBearer: boolean }[],
    verifyReply: null as KeyReply | null,
    endpointRevision: firstRevision as unknown,
    port: 2207,
    lastAccessCheck: undefined as unknown,
    successfulObservations: 0,
    calls: [] as { method: string; body: unknown; noBearer: boolean }[],
    respond: null as KeyReply | null,
  };
  async function fail(r: Route, status: number, code: string) {
    await r.fulfill({
      status,
      headers: { "X-Request-ID": "PRIVATE-DIAGNOSTIC" },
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
    } else if (opts.secure || opts.insecure) {
      // Fulfill virtual test origins only from the local SPA fixture; never visit or resolve a synthetic host.
      const u = new URL(r.request().url()),
        response = await r.fetch({
          url: localRoot + u.pathname + u.search,
          maxRedirects: 0,
        });
      await r.fulfill({ response });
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
          host_key: opts.archive ? emptyPin : state.hostKey,
          status: state.recordedStatus,
          last_access_check: state.lastAccessCheck,
          ...(opts.topology !== undefined
            ? { jump_topology: opts.topology }
            : {}),
          endpoint_revision: opts.archive ? "" : state.endpointRevision,
          ...(state.recordedFacts !== undefined
            ? { recorded_facts: state.recordedFacts }
            : {}),
          ...(state.recordedFactsAt !== undefined
            ? { recorded_facts_at: state.recordedFactsAt }
            : {}),
          ...(state.factsAvailable !== undefined
            ? { facts_available: state.factsAvailable }
            : {}),
          last_error: "PRIVATE-DIAGNOSTIC",
        },
      });
    }
    if (path === "/servers/41/maintenance" && m === "PUT") {
      base.maintenance_until = req.postDataJSON().until;
      if (state.maintenanceReply) return state.maintenanceReply(r);
      return r.fulfill({ json: { ...base, id: "41" } });
    }
    if (path === "/servers/41/facts/inspect" && m === "POST") {
      state.factRequests.push({
        body: req.postDataJSON(),
        noBearer: !req.headers().authorization,
      });
      if (state.factsReply) return state.factsReply(r);
      state.recordedFacts = newFacts;
      state.recordedFactsAt = newFactsAt;
      state.endpointRevision = nextRevision;
      return r.fulfill({
        json: { recorded_facts: newFacts, recorded_facts_at: newFactsAt },
      });
    }
    if (path === "/servers/41/verify-access" && m === "POST") {
      state.verifications.push({
        body: req.postDataJSON(),
        noBearer: !req.headers().authorization,
      });
      if (state.verifyReply) return state.verifyReply(r);
      return r.fulfill({ json: { verified: true } });
    }
    if (
      path === "/servers/41/service-key/candidate" ||
      path === "/servers/41/service-key/candidate/verify" ||
      path === "/servers/41/service-key/candidate/promote"
    ) {
      if (m === "GET" && path.endsWith("/candidate")) {
        state.candidateReads++;
        if (state.candidateReadReply) return state.candidateReadReply(r);
        return r.fulfill({
          json: {
            ...(state.candidateKey as object),
            endpoint_revision: state.endpointRevision,
          },
        });
      }
      const action = path.endsWith("/verify")
        ? "verify"
        : path.endsWith("/promote")
          ? "promote"
          : m === "DELETE"
            ? "discard"
            : "issue";
      const body = req.postDataJSON();
      state.candidateWrites.push({
        action,
        method: m,
        body,
        noBearer: !req.headers().authorization,
      });
      if (state.candidateReply) return state.candidateReply(r);
      if (body.endpoint_revision !== state.endpointRevision)
        return fail(r, 409, "conflict_state");
      state.endpointRevision = String.fromCharCode(
        97 + state.candidateWrites.length,
      ).repeat(64);
      if (action === "issue") state.candidateKey = stagedCandidate;
      if (action === "discard") state.candidateKey = absentCandidate;
      if (action === "verify")
        state.candidateKey = {
          ...stagedCandidate,
          last_proof:
            state.candidateProofOutcome === "verified"
              ? acceptedCandidateProof()
              : uncertainServiceProof,
          promote_available: state.candidateProofOutcome === "verified",
        };
      if (action === "promote") {
        state.serviceKey = {
          ...currentForCandidate,
          public_key: candidatePublic,
          fingerprint: candidateFingerprint,
          created_at: stagedCandidate.created_at,
          last_proof: null,
        };
        state.candidateKey = {
          ...absentCandidate,
          current_fingerprint: candidateFingerprint,
          current_created_at: stagedCandidate.created_at,
        };
      }
      return r.fulfill({
        json: {
          ...(state.candidateKey as object),
          endpoint_revision: state.endpointRevision,
        },
      });
    }
    if (path === "/servers/41/service-key/verify" && m === "POST") {
      const body = req.postDataJSON();
      state.serviceProofs.push({
        body,
        noBearer: !req.headers().authorization,
      });
      if (state.serviceProofReply) return state.serviceProofReply(r);
      if (body.endpoint_revision !== state.endpointRevision)
        return fail(r, 409, "conflict_state");
      const last_proof =
        state.serviceProofs.length === 1
          ? acceptedServiceProof
          : uncertainServiceProof;
      state.serviceKey = { ...verifiableService, last_proof };
      state.endpointRevision =
        state.serviceProofs.length === 1 ? nextRevision : "c".repeat(64);
      return r.fulfill({ json: last_proof });
    }
    if (
      path === "/servers/41/service-key" ||
      path === "/servers/42/service-key"
    ) {
      if (m === "GET") {
        state.serviceReads++;
        if (state.serviceReply) return state.serviceReply(r);
        return r.fulfill({
          json: {
            ...(state.serviceKey as object),
            endpoint_revision: state.endpointRevision,
          },
        });
      }
      state.serviceWrites.push({
        method: m,
        body: req.postDataJSON(),
        noBearer: !req.headers().authorization,
      });
      if (state.serviceReply) return state.serviceReply(r);
      if (req.postDataJSON().endpoint_revision !== state.endpointRevision)
        return fail(r, 409, "conflict_state");
      state.serviceKey = m === "POST" ? localService : absentService;
      state.endpointRevision = m === "POST" ? nextRevision : "c".repeat(64);
      return r.fulfill({
        json: {
          ...(state.serviceKey as object),
          endpoint_revision: state.endpointRevision,
        },
      });
    }
    if (path === "/servers/41/hostkey/accept" && m === "POST") {
      const body = req.postDataJSON();
      state.accepts.push({ body, noBearer: !req.headers().authorization });
      if (state.acceptReply) return state.acceptReply(r);
      const old = state.hostKey;
      const chosen = { key_type: body.key_type, fingerprint: body.fingerprint };
      state.hostKey = { ...chosen, pinned_at: "2026-02-01T00:00:00Z" };
      state.endpointRevision = nextRevision;
      return r.fulfill({ json: { old, new: chosen } });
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
      return r.fulfill({ json: { ...proof(), extra: "PRIVATE-DIAGNOSTIC" } });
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
const keyChoice = (page: Page, type: string) =>
  page.getByRole("radio", { name: new RegExp(type) });
const selectSingle = async (page: Page) => {
  const radio = keyChoice(page, "ssh-ed25519");
  await expect(radio).not.toBeChecked();
  await radio.check();
};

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
  await expect(
    page.getByText("Сохранённая пометка: неизвестно", { exact: true }),
  ).toBeVisible();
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
    await r.fulfill({ json: { ...proof(), diagnostic: "PRIVATE-DIAGNOSTIC" } });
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
    r.fulfill({ json: { ...proof(), fingerprint: "PRIVATE-DIAGNOSTIC" } });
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
    await r.fulfill({ json: proof() }).catch(() => undefined);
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

test("A local administrator accepts only an independently typed full fingerprint, then reloads stored trust without another inspection", async ({
  page,
}) => {
  const f = await stub(page, { fresh: true });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Ключ узла").click();
  await expect(
    page.getByText("Ключ не закреплён.", { exact: true }),
  ).toBeVisible();
  expect(f.state.accepts).toEqual([]);
  await request(page).click();
  await expect(page.getByText(fingerprint, { exact: true })).toBeVisible();
  await selectSingle(page);
  await page
    .getByRole("button", { name: "Закрепить ключ", exact: true })
    .click();
  const modal = page.getByRole("dialog", {
    name: "Закрепить ключ",
    exact: true,
  });
  await expect(modal.getByText(fingerprint, { exact: true })).toBeVisible();
  await page.setViewportSize({ width: 320, height: 780 });
  await accessibility(page);
  expect(await modal.evaluate((e) => e.scrollWidth <= e.clientWidth + 1)).toBe(
    true,
  );
  const typed = modal.getByLabel("Ожидаемый отпечаток SHA256", { exact: true });
  const confirm = modal.getByRole("button", {
    name: "Подтвердить отпечаток",
    exact: true,
  });
  await expect(typed).toHaveValue("");
  await expect(confirm).toBeDisabled();
  await typed.fill(fingerprint.slice(0, -1));
  await expect(confirm).toBeDisabled();
  await typed.fill(fingerprint + " ");
  await expect(confirm).toBeDisabled();
  expect(f.state.accepts).toEqual([]);
  await typed.fill(fingerprint);
  await page.keyboard.press("Escape");
  await expect(modal).toBeHidden();
  expect(f.state.accepts).toEqual([]);
  await expect(
    page.getByRole("button", { name: "Закрепить ключ", exact: true }),
  ).toBeFocused();
  await page
    .getByRole("button", { name: "Закрепить ключ", exact: true })
    .click();
  await expect(typed).toHaveValue("");
  await typed.fill(fingerprint);
  await confirm.click();
  await expect(modal).toBeHidden();
  await expect(
    page.getByText("Сохранённый ключ", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText(fingerprint, { exact: true })).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Закрепить ключ", exact: true }),
  ).toHaveCount(0);
  expect(f.state.details).toBe(2);
  expect(f.state.calls).toHaveLength(1);
  expect(f.state.accepts).toEqual([
    {
      body: {
        endpoint_revision: firstRevision,
        fingerprint,
        key_type: "ssh-ed25519",
        previous_fingerprint: "",
        previous_key_type: "",
      },
      noBearer: true,
    },
  ]);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("An observed host-key mismatch never replaces the stored pin silently; a stale accept clears the proposal", async ({
  page,
}) => {
  const f = await stub(page, { fresh: true, hostKey: olderPin });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Ключ узла").click();
  await expect(
    page.getByText(olderPin.fingerprint, { exact: true }),
  ).toBeVisible();
  await request(page).click();
  await expect(
    page.getByText("Предложенный ключ отличается от сохранённого.", {
      exact: true,
    }),
  ).toBeVisible();
  expect(f.state.accepts).toEqual([]);
  await selectSingle(page);
  const replace = page.getByRole("button", {
    name: "Заменить ключ",
    exact: true,
  });
  await replace.click();
  const modal = page.getByRole("dialog", {
    name: "Заменить ключ",
    exact: true,
  });
  await expect(
    modal.getByText(olderPin.fingerprint, { exact: true }),
  ).toBeVisible();
  await expect(modal.getByText(fingerprint, { exact: true })).toBeVisible();
  await modal
    .getByLabel("Ожидаемый отпечаток SHA256", { exact: true })
    .fill(fingerprint);
  f.state.acceptReply = (r) => f.fail(r, 409, "host_key_mismatch");
  await modal
    .getByRole("button", { name: "Подтвердить отпечаток", exact: true })
    .click();
  await expect(modal).toBeHidden();
  await expect(
    page.getByRole("button", { name: "Обновить карточку", exact: true }),
  ).toBeVisible();
  await expect(page.getByText(fingerprint, { exact: true })).toHaveCount(0);
  await expect(replace).toHaveCount(0);
  expect(f.state.accepts).toEqual([
    {
      body: {
        endpoint_revision: firstRevision,
        fingerprint,
        key_type: "ssh-ed25519",
        previous_fingerprint: olderPin.fingerprint,
        previous_key_type: olderPin.key_type,
      },
      noBearer: true,
    },
  ]);
  expect(f.state.calls).toHaveLength(1);
  expect(f.state.details).toBe(1);
  await page
    .getByRole("button", { name: "Обновить карточку", exact: true })
    .click();
  await expect(
    page.getByText(olderPin.fingerprint, { exact: true }),
  ).toBeVisible();
  await expect(replace).toHaveCount(0);
  expect(f.state.accepts).toHaveLength(1);
  expect(f.state.calls).toHaveLength(1);
  expect(f.state.foreign).toBe(0);
});

test("A rejected step-up during trust acceptance discards the proof and typed confirmation", async ({
  page,
}) => {
  const f = await stub(page, { fresh: true });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Ключ узла").click();
  await request(page).click();
  await selectSingle(page);
  await page
    .getByRole("button", { name: "Закрепить ключ", exact: true })
    .click();
  const modal = page.getByRole("dialog");
  await modal
    .getByLabel("Ожидаемый отпечаток SHA256", { exact: true })
    .fill(fingerprint);
  f.state.acceptReply = (r) => f.fail(r, 403, "step_up_required");
  await modal
    .getByRole("button", { name: "Подтвердить отпечаток", exact: true })
    .click();
  await expect(modal).toBeHidden();
  await expect(page.getByText(fingerprint, { exact: true })).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Закрепить ключ", exact: true }),
  ).toHaveCount(0);
  await page
    .getByLabel("Пароль", { exact: true })
    .fill("synthetic-local-password");
  await page
    .getByLabel("Код приложения или восстановления", { exact: true })
    .fill("123456");
  await page.getByRole("button", { name: "Подтвердить", exact: true }).click();
  await expect(request(page)).toBeFocused();
  expect(f.state.accepts).toHaveLength(1);
  expect(f.state.calls).toHaveLength(1);
  await expect(
    page.getByRole("button", { name: "Закрепить ключ", exact: true }),
  ).toHaveCount(0);
  expect(f.state.foreign).toBe(0);
});

test("Access verification is available only through the secure pinned-card administrator flow", async ({
  page,
}) => {
  const noTLS = await stub(page, { fresh: true, hostKey: olderPin });
  await page.goto(noTLS.root + "/servers/41");
  await expect(tab(page, "Проверка доступа")).toHaveCount(0);
  await tab(page, "Ключ узла").click();
  await expect(
    page.getByText("Проверка доступа доступна только через HTTPS.", {
      exact: true,
    }),
  ).toBeVisible();
  expect(noTLS.state.verifications).toEqual([]);
  await page.unrouteAll();
  const viewer = await stub(page, {
    role: "viewer",
    secure: true,
    fresh: true,
    hostKey: olderPin,
  });
  await page.goto(viewer.root + "/servers/41");
  await expect(tab(page, "Проверка доступа")).toHaveCount(0);
  expect(viewer.state.foreign).toBe(0);
  expect(viewer.state.verifications).toEqual([]);
  await page.unrouteAll();
  const f = await stub(page, { secure: true, hostKey: olderPin });
  await page.goto(f.root + "/servers/41");
  const access = tab(page, "Проверка доступа");
  await access.click();
  const begin = page.getByRole("button", {
    name: "Ввести данные доступа",
    exact: true,
  });
  await expect(page.getByLabel("Пароль узла", { exact: true })).toHaveCount(0);
  await begin.click();
  await expect(page.getByLabel("Пароль узла", { exact: true })).toHaveCount(0);
  await page.getByLabel("Пароль", { exact: true }).fill("synthetic-only-panel");
  await page
    .getByLabel("Код приложения или восстановления", { exact: true })
    .fill("000000");
  await page.getByRole("button", { name: "Подтвердить", exact: true }).click();
  await expect(begin).toBeFocused();
  expect(f.state.verifications).toEqual([]);
  await begin.click();
  const password = page.getByLabel("Пароль узла", { exact: true }),
    username = page.getByLabel("Имя пользователя узла", { exact: true });
  await expect(password).toHaveAttribute("type", "password");
  await expect(password).toHaveAttribute("autocomplete", "off");
  await expect(password).toHaveValue("");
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
  await username.fill("sample");
  const secret = "  synthetic-only-node  ";
  await password.fill(secret);
  let release!: () => void;
  const wait = new Promise<void>((ok) => (release = ok));
  f.state.verifyReply = async (r) => {
    await wait;
    await r.fulfill({ json: { verified: true } });
  };
  await page
    .getByRole("button", { name: "Проверить доступ один раз", exact: true })
    .click();
  try {
    await expect.poll(() => f.state.verifications.length).toBe(1);
    await expect(password).toHaveCount(0);
    expect(f.state.verifications).toEqual([
      {
        body: {
          endpoint_revision: firstRevision,
          username: "sample",
          method: "password",
          password: secret,
        },
        noBearer: true,
      },
    ]);
  } finally {
    release();
  }
  await expect(
    page.getByText("Доступ подтверждён в момент проверки.", { exact: true }),
  ).toBeVisible();
  await expect(password).toHaveCount(0);
  expect(
    await page.evaluate(
      (text) =>
        !location.href.includes(text) &&
        ![sessionStorage, localStorage].some((s) =>
          Object.values(s).some((v) => String(v).includes(text)),
        ),
      secret,
    ),
  ).toBe(true);
  await expect(page.getByText(secret, { exact: true })).toHaveCount(0);
  expect(f.state.calls).toEqual([]);
  expect(f.state.verifications).toHaveLength(1);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("The explicitly selected key file is write-only, and rejection never retries or retains credentials", async ({
  page,
}) => {
  const f = await stub(page, { secure: true, fresh: true, hostKey: olderPin });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Проверка доступа").click();
  const begin = page.getByRole("button", {
    name: "Ввести данные доступа",
    exact: true,
  });
  await begin.click();
  const username = page.getByLabel("Имя пользователя узла", { exact: true }),
    method = page.getByLabel("Способ проверки", { exact: true });
  await username.fill("sample");
  await method.selectOption("key");
  await page.setViewportSize({ width: 320, height: 780 });
  await accessibility(page);
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  const keyfile = page.getByLabel("Файл приватного ключа", { exact: true });
  const pass = page.getByLabel("Фраза ключа", { exact: true });
  await expect(pass).toHaveAttribute("type", "password");
  await keyfile.setInputFiles({
    name: "synthetic.pem",
    mimeType: "application/octet-stream",
    buffer: Buffer.alloc(16385, 65),
  });
  await pass.fill("discard-me");
  await page
    .getByRole("button", { name: "Проверить доступ один раз", exact: true })
    .click();
  await expect(page.getByRole("alert")).toBeVisible();
  expect(f.state.verifications).toEqual([]);
  await expect(keyfile).toHaveCount(0);
  await begin.click();
  await username.fill("sample");
  await method.selectOption("key");
  await expect(pass).toHaveValue("");
  const raw = "synthetic-key-fixture\n";
  await keyfile.setInputFiles({
    name: "synthetic-private.pem",
    mimeType: "application/octet-stream",
    buffer: Buffer.from(raw),
  });
  await pass.fill("  sample phrase  ");
  f.state.verifyReply = (r) => f.fail(r, 403, "step_up_required");
  await page
    .getByRole("button", { name: "Проверить доступ один раз", exact: true })
    .click();
  await expect(keyfile).toHaveCount(0);
  await expect(page.getByLabel("Пароль", { exact: true })).toBeVisible();
  expect(f.state.verifications).toEqual([
    {
      body: {
        endpoint_revision: firstRevision,
        username: "sample",
        method: "key",
        private_key: raw,
        passphrase: "  sample phrase  ",
      },
      noBearer: true,
    },
  ]);
  await page.getByLabel("Пароль", { exact: true }).fill("synthetic-only-panel");
  await page
    .getByLabel("Код приложения или восстановления", { exact: true })
    .fill("000000");
  await page.getByRole("button", { name: "Подтвердить", exact: true }).click();
  await expect(begin).toBeFocused();
  expect(f.state.verifications).toHaveLength(1);
  await begin.click();
  await method.selectOption("key");
  await expect(pass).toHaveValue("");
  await expect(keyfile).toHaveValue("");
  await tab(page, "Обзор").click();
  await tab(page, "Проверка доступа").click();
  await expect(keyfile).toHaveCount(0);
  expect(f.state.verifications).toHaveLength(1);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("Historical topology and an imported online marker never imply a current connection", async ({
  page,
}) => {
  const f = await stub(page, {
    archive: true,
    recordedStatus: "online",
    topology: {
      jump_server_id: "42",
      topology_state: "recorded_valid",
      dependent_count: 2,
      raw: "PRIVATE-DIAGNOSTIC",
    },
  });
  await page.goto(f.root + "/servers/41");
  await expect(
    page.getByText("Сохранённая пометка: доступен", { exact: true }),
  ).toBeVisible();
  await tab(page, "Записанные сведения").click();
  await expect(
    page.getByText("Записанная топология", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText("№42", { exact: true })).toBeVisible();
  await expect(page.getByText("Связь записана", { exact: true })).toBeVisible();
  await expect(page.getByText("2", { exact: true })).toBeVisible();
  await expect(
    page.getByText("PRIVATE-DIAGNOSTIC", { exact: true }),
  ).toHaveCount(0);
  expect(f.state.calls).toEqual([]);
  expect(f.state.verifications).toEqual([]);
  expect(f.state.foreign).toBe(0);
});

test("A stale or changed pinned key closes the secure credential form until an explicit card refresh", async ({
  page,
}) => {
  const f = await stub(page, { secure: true, fresh: true, hostKey: olderPin });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Проверка доступа").click();
  const begin = page.getByRole("button", {
    name: "Ввести данные доступа",
    exact: true,
  });
  await begin.click();
  const user = page.getByLabel("Имя пользователя узла", { exact: true }),
    pass = page.getByLabel("Пароль узла", { exact: true });
  await user.fill("sample");
  await pass.fill("synthetic-stale-secret");
  f.state.verifyReply = (r) => f.fail(r, 409, "host_key_mismatch");
  await page
    .getByRole("button", { name: "Проверить доступ один раз", exact: true })
    .click();
  await expect(page.getByRole("alert")).toHaveText(
    "Ключ узла не совпал с закреплённым. Проверка остановлена. Обновите карточку и независимо проверьте отпечаток.",
  );
  await expect(tab(page, "Обзор")).toBeFocused();
  await expect(tab(page, "Проверка доступа")).toHaveCount(0);
  await expect(pass).toHaveCount(0);
  expect(f.state.verifications).toHaveLength(1);
  f.state.endpointRevision = nextRevision;
  await page
    .getByRole("button", { name: "Обновить карточку", exact: true })
    .click();
  await tab(page, "Проверка доступа").click();
  await expect(pass).toHaveCount(0);
  expect(f.state.verifications).toHaveLength(1);
  await begin.click();
  await expect(pass).toHaveValue("");
  await pass.fill("synthetic-canceled-secret");
  await page.getByRole("button", { name: "Отмена", exact: true }).click();
  await expect(begin).toBeFocused();
  await expect(pass).toHaveCount(0);
  await begin.click();
  await expect(pass).toHaveValue("");
  expect(f.state.verifications).toHaveLength(1);
  expect(f.state.calls).toEqual([]);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("A signed five-key list allows one explicit keyboard choice and pins exactly that nonpreferred key", async ({
  page,
}) => {
  const f = await stub(page, { fresh: true });
  f.state.respond = (r) =>
    r.fulfill({ json: { ...proof(keys), extra: "PRIVATE-DIAGNOSTIC" } });
  await page.setViewportSize({ width: 320, height: 780 });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Ключ узла").click();
  await request(page).click();
  const pane = page.getByRole("tabpanel", { name: "Ключ узла", exact: true });
  await expect(pane.getByRole("radio")).toHaveCount(5);
  for (const key of keys) {
    await expect(
      pane.getByText(key.fingerprint, { exact: true }),
    ).toBeVisible();
    await expect(keyChoice(page, key.key_type)).not.toBeChecked();
  }
  const accept = page.getByRole("button", {
    name: "Закрепить ключ",
    exact: true,
  });
  await expect(accept).toHaveCount(0);
  expect(f.state.accepts).toEqual([]);
  const first = keyChoice(page, keys[0].key_type),
    selected = keyChoice(page, keys[1].key_type);
  await first.focus();
  await page.keyboard.press("Space");
  await expect(first).toBeChecked();
  await page.keyboard.press("ArrowDown");
  await expect(selected).toBeFocused();
  await expect(selected).toBeChecked();
  await expect(first).not.toBeChecked();
  for (const theme of ["dark", "light"]) {
    await page.getByLabel("Тема", { exact: true }).selectOption(theme);
    await accessibility(page);
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
  }
  await accept.click();
  const modal = page.getByRole("dialog", {
    name: "Закрепить ключ",
    exact: true,
  });
  await expect(
    modal.getByText(keys[1].fingerprint, { exact: true }),
  ).toBeVisible();
  await expect(
    modal.getByText(keys[0].fingerprint, { exact: true }),
  ).toHaveCount(0);
  const typed = modal.getByLabel("Ожидаемый отпечаток SHA256", { exact: true }),
    confirm = modal.getByRole("button", {
      name: "Подтвердить отпечаток",
      exact: true,
    });
  await expect(typed).toHaveValue("");
  await typed.fill(keys[0].fingerprint);
  await expect(confirm).toBeDisabled();
  await typed.fill(keys[1].fingerprint);
  await confirm.click();
  await expect(modal).toBeHidden();
  await expect(
    page.getByText(keys[1].fingerprint, { exact: true }),
  ).toBeVisible();
  await expect(pane.getByRole("radio")).toHaveCount(0);
  expect(f.state.accepts).toEqual([
    {
      body: {
        endpoint_revision: firstRevision,
        ...keys[1],
        previous_fingerprint: "",
        previous_key_type: "",
      },
      noBearer: true,
    },
  ]);
  expect(f.state.calls).toHaveLength(1);
  expect(f.state.details).toBe(2);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("A remembered nonpreferred key matches the complete list and choosing it does not offer a trust replacement", async ({
  page,
}) => {
  const f = await stub(page, {
    fresh: true,
    hostKey: { ...keys[3], pinned_at: "2026-01-01T00:00:00Z" },
  });
  f.state.respond = (r) => r.fulfill({ json: proof(keys) });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Ключ узла").click();
  await request(page).click();
  await expect(
    page.getByText("Сохранённый ключ найден среди полученных ключей.", {
      exact: true,
    }),
  ).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
  const replace = page.getByRole("button", {
    name: "Заменить ключ",
    exact: true,
  });
  await keyChoice(page, keys[3].key_type).check();
  await expect(replace).toHaveCount(0);
  await keyChoice(page, keys[4].key_type).check();
  await expect(replace).toBeVisible();
  await replace.click();
  const modal = page.getByRole("dialog", {
    name: "Заменить ключ",
    exact: true,
  });
  await expect(
    modal.getByText(keys[3].fingerprint, { exact: true }),
  ).toBeVisible();
  await expect(
    modal.getByText(keys[4].fingerprint, { exact: true }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(modal).toBeHidden();
  expect(f.state.accepts).toEqual([]);
  expect(f.state.calls).toHaveLength(1);
  expect(f.state.foreign).toBe(0);
});

test("Incomplete or malformed key projections and a stale card discard the entire list and chosen trust action", async ({
  page,
}) => {
  const f = await stub(page, { fresh: true });
  f.state.respond = (r) => r.fulfill({ json: proof(keys) });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Ключ узла").click();
  await request(page).click();
  await keyChoice(page, keys[2].key_type).check();
  const pane = page.getByRole("tabpanel", { name: "Ключ узла", exact: true }),
    accept = page.getByRole("button", { name: "Закрепить ключ", exact: true });
  await expect(accept).toBeVisible();
  for (const invalid of [
    key,
    { ...key, keys: [] },
    { ...key, keys: [key, key] },
    { ...key, keys: [key, { ...keys[1], fingerprint: "PRIVATE-DIAGNOSTIC" }] },
    { ...keys[1], keys: [key, keys[1]] },
    { ...key, keys: [key, keys[3], keys[1]] },
  ]) {
    f.state.respond = (r) => r.fulfill({ json: invalid });
    await request(page).click();
    await expect(pane.getByRole("alert")).toHaveText(
      "Не удалось получить отпечаток. Данные ключа не показаны.",
    );
    await expect(pane.getByRole("radio")).toHaveCount(0);
    await expect(accept).toHaveCount(0);
    for (const key of keys)
      await expect(
        pane.getByText(key.fingerprint, { exact: true }),
      ).toHaveCount(0);
    await expect(
      page.getByText("PRIVATE-DIAGNOSTIC", { exact: true }),
    ).toHaveCount(0);
  }
  f.state.respond = (r) => r.fulfill({ json: proof(keys) });
  await request(page).click();
  await expect(pane.getByRole("radio")).toHaveCount(5);
  await expect(accept).toHaveCount(0);
  await keyChoice(page, keys[2].key_type).check();
  f.state.endpointRevision = nextRevision;
  f.state.port = 2208;
  await request(page).click();
  await expect(pane.getByRole("radio")).toHaveCount(0);
  await expect(accept).toHaveCount(0);
  await expect(pane.getByRole("alert")).toHaveText(
    "Данные адреса карточки устарели. Обновите карточку перед новым запросом.",
  );
  await pane
    .getByRole("button", { name: "Обновить карточку", exact: true })
    .click();
  await expect(pane.getByText("2208", { exact: true })).toBeVisible();
  await expect(pane.getByRole("radio")).toHaveCount(0);
  const callsBefore = f.state.calls.length;
  await request(page).click();
  await expect(pane.getByRole("radio")).toHaveCount(5);
  for (const key of keys)
    await expect(keyChoice(page, key.key_type)).not.toBeChecked();
  expect(f.state.calls).toHaveLength(callsBefore + 1);
  expect(f.state.calls.at(-1)?.body).toEqual({
    server_id: "41",
    endpoint_revision: nextRevision,
  });
  expect(f.state.accepts).toEqual([]);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

const serviceTab = (page: Page) => tab(page, "Локальная заготовка ключа");
const serviceLoad = (page: Page) =>
  page.getByRole("button", { name: "Загрузить заготовку", exact: true });
const serviceCreate = (page: Page) =>
  page.getByRole("button", {
    name: "Создать локальную заготовку",
    exact: true,
  });
const serviceDiscard = (page: Page) =>
  page.getByRole("button", {
    name: "Удалить локальную заготовку",
    exact: true,
  });

test("The HTTPS administrator explicitly issues and discards a local-only draft using exact confirmations and refreshed revisions", async ({
  page,
}) => {
  const f = await stub(page, { secure: true, fresh: true, hostKey: olderPin });
  await page.goto(f.root + "/servers/41");
  await serviceTab(page).click();
  expect(f.state.serviceReads).toBe(0);
  await serviceLoad(page).click();
  await expect(
    page.getByText("Локальная заготовка отсутствует.", { exact: true }),
  ).toBeVisible();
  expect(f.state.serviceReads).toBe(1);
  await serviceCreate(page).click();
  const issue = page.getByRole("dialog", {
    name: "Создать локальную заготовку",
    exact: true,
  });
  const name = issue.getByLabel("Точное название карточки", { exact: true }),
    create = issue.getByRole("button", {
      name: "Создать заготовку",
      exact: true,
    });
  await expect(name).toHaveValue("");
  await expect(create).toBeDisabled();
  await name.fill("Локальный образец ");
  await expect(create).toBeDisabled();
  expect(f.state.serviceWrites).toEqual([]);
  await name.fill("Локальный образец");
  await create.click();
  await expect.poll(() => f.state.serviceWrites.length).toBe(1);
  expect(f.state.serviceWrites[0]).toEqual({
    method: "POST",
    body: {
      endpoint_revision: firstRevision,
      confirm_name: "Локальный образец",
    },
    noBearer: true,
  });
  await expect.poll(() => f.state.details).toBe(2);
  await expect(serviceTab(page)).toHaveAttribute("aria-selected", "true");
  await expect(issue).toBeHidden();
  await expect(
    page.getByText("Локальная заготовка создана.", { exact: true }),
  ).toBeVisible();
  expect(f.state.details).toBe(2);
  expect(f.state.serviceReads).toBe(1);
  expect(f.state.serviceWrites).toEqual([
    {
      method: "POST",
      body: {
        endpoint_revision: firstRevision,
        confirm_name: "Локальный образец",
      },
      noBearer: true,
    },
  ]);
  await serviceLoad(page).click();
  await expect(page.getByText(servicePublic, { exact: true })).toBeVisible();
  await expect(
    page.getByText(serviceFingerprint, { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText(
      "Панель хранит ключ локально и не устанавливает его на узле.",
      { exact: true },
    ),
  ).toBeVisible();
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
  await serviceDiscard(page).click();
  const discard = page.getByRole("dialog", {
    name: "Удалить локальную заготовку",
    exact: true,
  });
  const discardName = discard.getByLabel("Точное название карточки", {
      exact: true,
    }),
    digest = discard.getByLabel("Точный отпечаток заготовки SHA256", {
      exact: true,
    }),
    remove = discard.getByRole("button", {
      name: "Удалить заготовку",
      exact: true,
    });
  await expect(digest).toHaveValue("");
  await discardName.fill("Локальный образец");
  await digest.fill(serviceFingerprint.slice(0, -1));
  await expect(remove).toBeDisabled();
  await digest.fill(serviceFingerprint);
  await accessibility(page);
  expect(
    await discard.evaluate((e) => e.scrollWidth <= e.clientWidth + 1),
  ).toBe(true);
  await page.keyboard.press("Escape");
  await expect(discard).toBeHidden();
  await expect(serviceDiscard(page)).toBeFocused();
  expect(f.state.serviceWrites).toHaveLength(1);
  await serviceDiscard(page).click();
  await expect(discardName).toHaveValue("");
  await expect(digest).toHaveValue("");
  await discardName.fill("Локальный образец");
  await digest.fill(serviceFingerprint);
  await remove.click();
  await expect(discard).toBeHidden();
  await expect(
    page.getByText("Локальная заготовка удалена.", { exact: true }),
  ).toBeVisible();
  expect(f.state.details).toBe(3);
  expect(f.state.serviceWrites).toEqual([
    {
      method: "POST",
      body: {
        endpoint_revision: firstRevision,
        confirm_name: "Локальный образец",
      },
      noBearer: true,
    },
    {
      method: "DELETE",
      body: {
        endpoint_revision: nextRevision,
        confirm_name: "Локальный образец",
        expected_fingerprint: serviceFingerprint,
      },
      noBearer: true,
    },
  ]);
  await serviceLoad(page).click();
  await expect(
    page.getByText("Локальная заготовка отсутствует.", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText(servicePublic, { exact: true })).toHaveCount(0);
  expect(f.state.calls).toEqual([]);
  expect(f.state.verifications).toEqual([]);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("Service draft metadata is admin-only and HTTP never offers creation or deletion", async ({
  page,
}) => {
  const http = await stub(page, {
    fresh: true,
    hostKey: olderPin,
    serviceKey: localService,
  });
  await page.goto(http.root + "/servers/41");
  expect(
    await page.evaluate(() => ({
      secure: window.isSecureContext,
      digest: typeof globalThis.crypto?.subtle?.digest === "function",
    })),
  ).toEqual({ secure: true, digest: true });
  await serviceTab(page).click();
  await serviceLoad(page).click();
  await expect(page.getByText(servicePublic, { exact: true })).toBeVisible();
  await expect(
    page.getByText(
      "Создание, удаление и проверка заготовки доступны только через HTTPS.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(serviceCreate(page)).toHaveCount(0);
  await expect(serviceDiscard(page)).toHaveCount(0);
  expect(http.state.serviceWrites).toEqual([]);
  await page.unrouteAll();
  for (const opts of [
    { role: "viewer" as const, hostKey: olderPin },
    { role: "operator" as const, hostKey: olderPin },
    { archive: true, hostKey: olderPin },
    { hostKey: emptyPin },
  ]) {
    const f = await stub(page, { ...opts, secure: true, fresh: true });
    await page.goto(f.root + "/servers/41");
    await expect(serviceTab(page)).toHaveCount(0);
    expect(f.state.serviceReads).toBe(0);
    expect(f.state.serviceWrites).toEqual([]);
    expect(f.state.foreign).toBe(0);
    await page.unrouteAll();
  }
});

test("Loading a draft requires fresh identity and rejects malformed or stale public material without any mutation", async ({
  page,
}) => {
  const f = await stub(page, { secure: true, hostKey: olderPin });
  await page.goto(f.root + "/servers/41");
  await serviceTab(page).click();
  await serviceLoad(page).click();
  await expect(page.getByLabel("Пароль", { exact: true })).toBeVisible();
  expect(f.state.serviceReads).toBe(0);
  await page.getByLabel("Пароль", { exact: true }).fill("synthetic-only-panel");
  await page
    .getByLabel("Код приложения или восстановления", { exact: true })
    .fill("000000");
  await page.getByRole("button", { name: "Подтвердить", exact: true }).click();
  await expect(serviceLoad(page)).toBeVisible();
  expect(f.state.details).toBe(2);
  expect(f.state.serviceReads).toBe(0);
  for (const malformed of [
    {
      ...localService,
      endpoint_revision: firstRevision,
      private_key: "PRIVATE-DIAGNOSTIC",
    },
    {
      ...localService,
      endpoint_revision: firstRevision,
      fingerprint: "SHA256:" + "A".repeat(43),
    },
    {
      ...localService,
      endpoint_revision: firstRevision,
      public_key: servicePublic + " comment",
    },
  ]) {
    f.state.serviceReply = (r) => r.fulfill({ json: malformed });
    await serviceLoad(page).click();
    await expect(page.getByRole("alert")).toHaveText(
      "Не удалось получить подтверждённое состояние локальной заготовки.",
    );
    await expect(serviceCreate(page)).toHaveCount(0);
    await expect(serviceDiscard(page)).toHaveCount(0);
    await expect(page.getByText(servicePublic, { exact: true })).toHaveCount(0);
    await expect(
      page.getByText("PRIVATE-DIAGNOSTIC", { exact: true }),
    ).toHaveCount(0);
  }
  f.state.serviceReply = (r) =>
    r.fulfill({ json: { ...localService, endpoint_revision: nextRevision } });
  await serviceLoad(page).click();
  await expect(page.getByRole("alert")).toHaveText(
    "Состояние локальной заготовки изменилось. Обновите карточку и подтвердите действие заново.",
  );
  await expect(serviceTab(page)).toHaveCount(0);
  expect(f.state.serviceWrites).toEqual([]);
  expect(f.state.foreign).toBe(0);
});

test("A local draft blocks pin replacement, and mismatch allows explicit discard but not issue", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    fresh: true,
    hostKey: olderPin,
    serviceKey: localService,
    recordedStatus: "host_key_mismatch",
  });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Ключ узла").click();
  await request(page).click();
  await selectSingle(page);
  await page
    .getByRole("button", { name: "Заменить ключ", exact: true })
    .click();
  await expect(
    page.getByText(
      "Сначала явно удалите локальную заготовку ключа на соответствующей вкладке.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(f.state.accepts).toEqual([]);
  expect(f.state.serviceReads).toBe(1);
  expect(f.state.serviceWrites).toEqual([]);
  await serviceTab(page).click();
  await serviceLoad(page).click();
  await expect(serviceDiscard(page)).toBeVisible();
  await expect(serviceCreate(page)).toHaveCount(0);
  await serviceDiscard(page).click();
  const dlg = page.getByRole("dialog");
  await dlg
    .getByLabel("Точное название карточки", { exact: true })
    .fill("Локальный образец");
  await dlg
    .getByLabel("Точный отпечаток заготовки SHA256", { exact: true })
    .fill(serviceFingerprint);
  f.state.serviceReply = (r) => f.fail(r, 409, "conflict_state");
  await dlg
    .getByRole("button", { name: "Удалить заготовку", exact: true })
    .click();
  await expect.poll(() => f.state.serviceWrites.length).toBe(1);
  expect(f.state.serviceWrites[0]).toEqual({
    method: "DELETE",
    body: {
      endpoint_revision: firstRevision,
      confirm_name: "Локальный образец",
      expected_fingerprint: serviceFingerprint,
    },
    noBearer: true,
  });
  await expect(dlg).toBeHidden();
  await expect(page.getByRole("alert")).toHaveText(
    "Состояние локальной заготовки изменилось. Обновите карточку и подтвердите действие заново.",
  );
  await expect(serviceTab(page)).toHaveCount(0);
  expect(f.state.serviceWrites).toHaveLength(1);
  expect(f.state.accepts).toEqual([]);
  expect(f.state.foreign).toBe(0);
});

test("Nontrustworthy HTTP refuses draft metadata and replacement before a request, without blocking an initial pin", async ({
  page,
}) => {
  const f = await stub(page, {
    insecure: true,
    fresh: true,
    hostKey: olderPin,
    serviceKey: localService,
  });
  await page.goto(f.root + "/servers/41");
  expect(
    await page.evaluate(() => ({
      secure: window.isSecureContext,
      digest: typeof globalThis.crypto?.subtle?.digest === "function",
    })),
  ).toEqual({ secure: false, digest: false });
  await serviceTab(page).click();
  const hint = page.getByText(
    "HTTPS требуется для проверки публичного ключа.",
    { exact: true },
  );
  await expect(hint).toBeVisible();
  await expect(serviceLoad(page)).toHaveCount(0);
  await expect(serviceCreate(page)).toHaveCount(0);
  await expect(serviceDiscard(page)).toHaveCount(0);
  await expect(page.getByText(servicePublic, { exact: true })).toHaveCount(0);
  await expect(page.getByText(serviceFingerprint, { exact: true })).toHaveCount(
    0,
  );
  expect(f.state.serviceReads).toBe(0);
  await tab(page, "Ключ узла").click();
  await expect(hint).toBeVisible();
  await request(page).click();
  await selectSingle(page);
  await expect(
    page.getByRole("button", { name: "Заменить ключ", exact: true }),
  ).toHaveCount(0);
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(f.state.serviceReads).toBe(0);
  expect(f.state.serviceWrites).toEqual([]);
  expect(f.state.accepts).toEqual([]);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
  await page.unrouteAll();
  const initial = await stub(page, { insecure: true, fresh: true });
  await page.goto(initial.root + "/servers/41");
  await expect(serviceTab(page)).toHaveCount(0);
  await tab(page, "Ключ узла").click();
  await request(page).click();
  await selectSingle(page);
  await page
    .getByRole("button", { name: "Закрепить ключ", exact: true })
    .click();
  await expect(
    page.getByRole("dialog", { name: "Закрепить ключ", exact: true }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  expect(initial.state.serviceReads).toBe(0);
  expect(initial.state.serviceWrites).toEqual([]);
  expect(initial.state.accepts).toEqual([]);
  expect(initial.state.foreign).toBe(0);
});

test("Durable access observation remains historical and refreshes after explicit verification", async ({
  page,
}) => {
  const f = await stub(page, { secure: true, fresh: true, hostKey: olderPin });
  await page.goto(f.root + "/servers/41");
  await tab(page, "Проверка доступа").click();
  const begin = page.getByRole("button", {
    name: "Ввести данные доступа",
    exact: true,
  });
  const submit = async () => {
    await begin.click();
    await page
      .getByLabel("Имя пользователя узла", { exact: true })
      .fill("sample");
    await page
      .getByLabel("Пароль узла", { exact: true })
      .fill("synthetic-local-only");
    await page
      .getByRole("button", { name: "Проверить доступ один раз", exact: true })
      .click();
  };
  f.state.verifyReply = async (r) => {
    f.state.lastAccessCheck = {
      state: "unconfirmed",
      at: "2026-02-01T10:00:00.000000000Z",
    };
    await f.fail(r, 502, "auth_failed");
  };
  await submit();
  await expect(
    page.getByText("Вход не был подтверждён", { exact: false }),
  ).toBeVisible();
  await expect(
    page.getByText("Проверка доступа не пройдена.", { exact: true }),
  ).toBeVisible();
  await expect(page.getByLabel("Пароль узла", { exact: true })).toHaveCount(0);
  expect(f.state.verifications).toHaveLength(1);
  await page.setViewportSize({ width: 320, height: 780 });
  await accessibility(page);
  f.state.verifyReply = async (r) => {
    f.state.lastAccessCheck = {
      state: "verified",
      at: "2026-02-01T10:00:01.000000000Z",
    };
    await r.fulfill({ json: { verified: true } });
  };
  await submit();
  await expect(
    page.getByText("Доступность не проверялась", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("Доступ подтверждён в момент проверки.", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("Вход был подтверждён", { exact: false }),
  ).toBeVisible();
  await expect(
    page.getByText("Сохранённая пометка: отказ во входе", { exact: true }),
  ).toHaveCount(0);
  expect(f.state.verifications).toHaveLength(2);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

for (const code of ["conflict_state", "host_key_mismatch"] as const) {
  test(
    "Stale pin invalidates verified access history: " + code,
    async ({ page }) => {
      const f = await stub(page, {
        secure: true,
        fresh: true,
        hostKey: olderPin,
      });
      f.state.lastAccessCheck = {
        state: "verified",
        at: "2026-02-01T10:00:00.000000000Z",
      };
      await page.goto(f.root + "/servers/41");
      const history = page.getByText("Вход был подтверждён", { exact: false });
      await expect(history).toBeVisible();
      await tab(page, "Проверка доступа").click();
      await page
        .getByRole("button", { name: "Ввести данные доступа", exact: true })
        .click();
      await page
        .getByLabel("Имя пользователя узла", { exact: true })
        .fill("sample");
      await page
        .getByLabel("Пароль узла", { exact: true })
        .fill("synthetic-local-only");
      f.state.verifyReply = async (r) => {
        if (code === "conflict_state") {
          f.state.hostKey = { ...key, pinned_at: "2026-02-01T11:00:00Z" };
          f.state.endpointRevision = nextRevision;
          f.state.lastAccessCheck = undefined;
        }
        await f.fail(r, 409, code);
      };
      await page
        .getByRole("button", { name: "Проверить доступ один раз", exact: true })
        .click();
      await expect(page.getByRole("alert")).toBeVisible();
      await expect(history).toHaveCount(0);
      await expect(tab(page, "Проверка доступа")).toHaveCount(0);
      await expect(page.getByLabel("Пароль узла", { exact: true })).toHaveCount(
        0,
      );
      expect(f.state.details).toBe(1);
      expect(f.state.verifications).toHaveLength(1);
      await page
        .getByRole("button", {
          name: "Обновить сохранённое состояние",
          exact: true,
        })
        .click();
      await expect(tab(page, "Проверка доступа")).toBeVisible();
      if (code === "conflict_state") await expect(history).toHaveCount(0);
      else await expect(history).toBeVisible();
      expect(f.state.details).toBe(2);
      expect(f.state.verifications).toHaveLength(1);
      expect(f.state.foreign).toBe(0);
      expect(f.state.unexpected).toBe(0);
    },
  );
}

const factsTab = (page: Page) => tab(page, "Записанные сведения");
const factsBegin = (page: Page) =>
  page.getByRole("button", { name: "Получить сведения", exact: true });
const factsSubmit = (page: Page) =>
  page.getByRole("button", { name: "Получить сведения один раз", exact: true });

test("An explicitly allowed HTTPS facts check requires fresh identity and displays only the reloaded saved OS facts", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    hostKey: olderPin,
    facts,
    factsAt,
    factsAvailable: true,
  });
  await page.goto(f.root + "/servers/41");
  await factsTab(page).click();
  const pane = page.getByRole("tabpanel", {
    name: "Записанные сведения",
    exact: true,
  });
  await expect(pane.locator('time[datetime="' + factsAt + '"]')).toBeVisible();
  await expect(pane.getByText("debian", { exact: true })).toBeVisible();
  expect(f.state.factRequests).toEqual([]);
  await factsBegin(page).click();
  await expect(pane.getByLabel("Пароль узла", { exact: true })).toHaveCount(0);
  await page.getByLabel("Пароль", { exact: true }).fill("synthetic-panel");
  await page
    .getByLabel("Код приложения или восстановления", { exact: true })
    .fill("000000");
  await page.getByRole("button", { name: "Подтвердить", exact: true }).click();
  await expect(factsBegin(page)).toBeFocused();
  expect(f.state.factRequests).toEqual([]);
  await factsBegin(page).click();
  const user = pane.getByLabel("Имя пользователя узла", { exact: true }),
    pass = pane.getByLabel("Пароль узла", { exact: true });
  await expect(pass).toHaveAttribute("type", "password");
  await expect(pass).toHaveValue("");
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
  await user.fill("sample");
  const secret = "  synthetic-only-facts  ";
  await pass.fill(secret);
  let release!: () => void;
  const wait = new Promise<void>((ok) => (release = ok));
  f.state.factsReply = async (r) => {
    await wait;
    f.state.recordedFacts = newFacts;
    f.state.recordedFactsAt = newFactsAt;
    f.state.endpointRevision = nextRevision;
    await r.fulfill({
      json: { recorded_facts: newFacts, recorded_facts_at: newFactsAt },
    });
  };
  await factsSubmit(page).click();
  try {
    await expect.poll(() => f.state.factRequests.length).toBe(1);
    await expect(pass).toHaveCount(0);
    expect(f.state.factRequests).toEqual([
      {
        body: {
          endpoint_revision: firstRevision,
          username: "sample",
          method: "password",
          password: secret,
        },
        noBearer: true,
      },
    ]);
    await expect(pane.getByText("debian", { exact: true })).toBeVisible();
    expect(f.state.details).toBe(1);
  } finally {
    release();
  }
  await expect(pane.getByText("ubuntu", { exact: true })).toBeVisible();
  await expect(
    pane.locator('time[datetime="' + newFactsAt + '"]'),
  ).toBeVisible();
  await expect(
    pane.getByText("Сохранённые сведения обновлены.", { exact: true }),
  ).toBeVisible();
  await expect(pane.getByText("debian", { exact: true })).toHaveCount(0);
  expect(f.state.details).toBe(2);
  expect(f.state.factRequests).toHaveLength(1);
  expect(f.state.verifications).toEqual([]);
  expect(f.state.calls).toEqual([]);
  expect(
    await page.evaluate(
      (text) =>
        !location.href.includes(text) &&
        ![sessionStorage, localStorage].some((s) =>
          Object.values(s).some((v) => String(v).includes(text)),
        ),
      secret,
    ),
  ).toBe(true);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("Historical facts remain read-only when the inspection capability, role, HTTPS or pin is absent", async ({
  page,
}) => {
  for (const opts of [
    {
      role: "viewer" as const,
      secure: true,
      hostKey: olderPin,
      factsAvailable: true,
    },
    {
      role: "operator" as const,
      secure: true,
      hostKey: olderPin,
      factsAvailable: true,
    },
    { archive: true, secure: true, hostKey: olderPin, factsAvailable: true },
    { secure: true, hostKey: emptyPin, factsAvailable: true },
    { secure: true, hostKey: olderPin, factsAvailable: false },
    { secure: true, hostKey: olderPin, factsAvailable: "true" },
    {
      secure: true,
      hostKey: olderPin,
      factsAvailable: true,
      recordedStatus: "host_key_mismatch",
    },
    { hostKey: olderPin, factsAvailable: true },
  ]) {
    const f = await stub(page, {
      ...opts,
      facts,
      factsAt: "archive" in opts && opts.archive ? "" : factsAt,
      fresh: true,
    });
    await page.goto(f.root + "/servers/41");
    await factsTab(page).click();
    const obsolete =
      opts.hostKey === emptyPin ||
      ("recordedStatus" in opts && opts.recordedStatus === "host_key_mismatch");
    if (obsolete) {
      await expect(page.getByText("debian", { exact: true })).toHaveCount(0);
      await expect(
        page.locator('time[datetime="' + factsAt + '"]'),
      ).toHaveCount(0);
    } else
      await expect(page.getByText("debian", { exact: true })).toBeVisible();
    await expect(factsBegin(page)).toHaveCount(0);
    expect(f.state.factRequests).toEqual([]);
    expect(f.state.foreign).toBe(0);
    await page.unrouteAll();
  }
});

test("A fixed facts-check failure clears a selected local key file and does not imply updated historical data", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    fresh: true,
    hostKey: olderPin,
    facts,
    factsAt,
    factsAvailable: true,
  });
  await page.goto(f.root + "/servers/41");
  await factsTab(page).click();
  await factsBegin(page).click();
  await page
    .getByLabel("Имя пользователя узла", { exact: true })
    .fill("sample");
  await page.getByLabel("Способ проверки", { exact: true }).selectOption("key");
  const file = page.getByLabel("Файл приватного ключа", { exact: true }),
    phrase = page.getByLabel("Фраза ключа", { exact: true });
  const raw = "synthetic-facts-key\n";
  await file.setInputFiles({
    name: "synthetic.pem",
    mimeType: "application/octet-stream",
    buffer: Buffer.from(raw),
  });
  await phrase.fill("  sample phrase  ");
  f.state.factsReply = (r) => f.fail(r, 502, "facts_check_failed");
  await factsSubmit(page).click();
  await expect(
    page.getByText("Не удалось получить сведения о системе", { exact: true }),
  ).toBeVisible();
  await expect(file).toHaveCount(0);
  await expect(page.getByText("debian", { exact: true })).toBeVisible();
  await expect(page.locator('time[datetime="' + factsAt + '"]')).toBeVisible();
  await expect(
    page.getByText("Сохранённые сведения обновлены.", { exact: true }),
  ).toHaveCount(0);
  expect(f.state.factRequests).toEqual([
    {
      body: {
        endpoint_revision: firstRevision,
        username: "sample",
        method: "key",
        private_key: raw,
        passphrase: "  sample phrase  ",
      },
      noBearer: true,
    },
  ]);
  expect(f.state.details).toBe(1);
  await factsBegin(page).click();
  await page.getByLabel("Способ проверки", { exact: true }).selectOption("key");
  await expect(file).toHaveValue("");
  await expect(phrase).toHaveValue("");
  await tab(page, "Обзор").click();
  await factsTab(page).click();
  await expect(file).toHaveCount(0);
  expect(f.state.factRequests).toHaveLength(1);
  expect(f.state.foreign).toBe(0);
});

test("Malformed or stale facts completion requires a local refresh and never trusts a bare POST result", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    fresh: true,
    hostKey: olderPin,
    facts,
    factsAt,
    factsAvailable: true,
  });
  await page.goto(f.root + "/servers/41");
  await factsTab(page).click();
  async function submitDemo() {
    await factsBegin(page).click();
    await page
      .getByLabel("Имя пользователя узла", { exact: true })
      .fill("sample");
    await page
      .getByLabel("Пароль узла", { exact: true })
      .fill("synthetic-only-facts");
    await factsSubmit(page).click();
  }
  // Even a well-formed response cannot replace saved data without the new matching detail revision.
  f.state.factsReply = (r) =>
    r.fulfill({
      json: { recorded_facts: newFacts, recorded_facts_at: newFactsAt },
    });
  await submitDemo();
  await expect(
    page.getByText(
      "Не удалось подтвердить обновление сведений. Обновите карточку.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(
    page.getByText("Сохранённые сведения обновлены.", { exact: true }),
  ).toHaveCount(0);
  await expect(page.getByText("ubuntu", { exact: true })).toHaveCount(0);
  await expect(factsBegin(page)).toHaveCount(0);
  expect(f.state.details).toBe(2);
  expect(f.state.factRequests).toHaveLength(1);
  await page
    .getByRole("button", { name: "Обновить карточку", exact: true })
    .click();
  await expect(factsBegin(page)).toBeVisible();
  expect(f.state.factRequests).toHaveLength(1);
  f.state.factsReply = (r) =>
    r.fulfill({
      json: {
        recorded_facts: { ...newFacts, raw: "PRIVATE-DIAGNOSTIC" },
        recorded_facts_at: newFactsAt,
      },
    });
  await submitDemo();
  await expect(
    page.getByText(
      "Не удалось подтвердить обновление сведений. Обновите карточку.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(
    page.getByText("PRIVATE-DIAGNOSTIC", { exact: true }),
  ).toHaveCount(0);
  await expect(factsBegin(page)).toHaveCount(0);
  expect(f.state.factRequests).toHaveLength(2);
  await page
    .getByRole("button", { name: "Обновить карточку", exact: true })
    .click();
  await factsTab(page).click();
  await expect(factsBegin(page)).toBeVisible();
  f.state.factsReply = (r) => f.fail(r, 409, "host_key_mismatch");
  await submitDemo();
  await expect(page.getByRole("alert")).toContainText("Ключ");
  await expect(factsBegin(page)).toHaveCount(0);
  expect(f.state.factRequests).toHaveLength(3);
  expect(f.state.foreign).toBe(0);
});

for (const malformed of ["html", "broken_json"] as const) {
  test(`BUG-57: a committed facts observation followed by ${malformed} requires reconciliation`, async ({
    page,
  }) => {
    const f = await stub(page, {
      secure: true,
      fresh: true,
      hostKey: olderPin,
      facts,
      factsAt,
      factsAvailable: true,
    });
    await page.goto(f.root + "/servers/41");
    await factsTab(page).click();
    await factsBegin(page).click();
    await page
      .getByLabel("Имя пользователя узла", { exact: true })
      .fill("sample");
    await page
      .getByLabel("Пароль узла", { exact: true })
      .fill("synthetic-facts");
    f.state.factsReply = async (r) => {
      f.state.recordedFacts = newFacts;
      f.state.recordedFactsAt = newFactsAt;
      f.state.endpointRevision = nextRevision;
      await r.fulfill({
        status: 400,
        headers: { "X-Request-ID": "intermediary" },
        contentType: malformed === "html" ? "text/html" : "application/json",
        body:
          malformed === "html" ? "<html>proxy failure</html>" : "{broken json",
      });
    };
    await factsSubmit(page).click();
    await expect(
      page.getByText(
        "Не удалось подтвердить обновление сведений. Обновите карточку.",
        { exact: true },
      ),
    ).toBeVisible();
    await expect(factsBegin(page)).toHaveCount(0);
    expect(f.state.details).toBe(1);
    expect(f.state.factRequests).toHaveLength(1);
    await page
      .getByRole("button", { name: "Обновить карточку", exact: true })
      .click();
    await factsTab(page).click();
    await expect(page.getByText("ubuntu", { exact: true })).toBeVisible();
    await expect(
      page.locator('time[datetime="' + newFactsAt + '"]'),
    ).toBeVisible();
    expect(f.state.details).toBe(2);
    expect(f.state.factRequests).toHaveLength(1);
    expect(f.state.foreign).toBe(0);
  });
}

for (const status of ["host_key_mismatch", "unknown"] as const) {
  test(`BUG-58: narrow maintenance response ${status} cannot retain old timed facts`, async ({
    page,
  }) => {
    const f = await stub(page, {
      secure: true,
      fresh: true,
      hostKey: olderPin,
      facts,
      factsAt,
      factsAvailable: true,
    });
    await page.goto(f.root + "/servers/41");
    await factsTab(page).click();
    await expect(
      page.locator('time[datetime="' + factsAt + '"]'),
    ).toBeVisible();
    f.state.maintenanceReply = async (r) => {
      f.state.recordedFacts = {
        os_id: "",
        os_version: "",
        kernel: "",
        arch: "",
      };
      f.state.recordedFactsAt = "";
      f.state.endpointRevision = nextRevision;
      f.state.hostKey =
        status === "host_key_mismatch"
          ? olderPin
          : { ...key, pinned_at: "2026-02-02T00:00:00Z" };
      f.state.recordedStatus = status;
      f.state.factsAvailable = status === "unknown";
      await r.fulfill({
        json: {
          id: "41",
          name: "Локальный образец",
          host: "127.0.0.1",
          port: 2207,
          group_id: null,
          country: "",
          description: "",
          tags: [],
          status,
          maintenance_until: r.request().postDataJSON().until,
          inventory_only: true,
        },
      });
    };
    await tab(page, "Обслуживание").click();
    const deadline = new Date(Date.now() + 24 * 60 * 60 * 1000);
    await page
      .getByLabel("Обслуживание до", { exact: true })
      .fill(
        new Date(deadline.getTime() - deadline.getTimezoneOffset() * 60000)
          .toISOString()
          .slice(0, 16),
      );
    await page
      .getByRole("button", { name: "Сохранить период", exact: true })
      .click();
    await factsTab(page).click();
    await expect(page.getByText(facts.kernel, { exact: true })).toHaveCount(0);
    await expect(page.locator('time[datetime="' + factsAt + '"]')).toHaveCount(
      0,
    );
    await expect(factsBegin(page)).toHaveCount(0);
    expect(f.state.details).toBe(1);
    await page
      .getByRole("button", {
        name: "Обновить сохранённое состояние",
        exact: true,
      })
      .click();
    await expect.poll(() => f.state.details).toBe(2);
    await expect(page.getByText(facts.kernel, { exact: true })).toHaveCount(0);
    await expect(page.locator('time[datetime="' + factsAt + '"]')).toHaveCount(
      0,
    );
    if (status === "unknown") await expect(factsBegin(page)).toBeVisible();
    else await expect(factsBegin(page)).toHaveCount(0);
    expect(f.state.factRequests).toEqual([]);
    expect(f.state.calls).toEqual([]);
    expect(f.state.foreign).toBe(0);
  });
}

test("BUG-58: a matching observation on a concurrently replaced pin is not a successful completion of the old request", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    fresh: true,
    hostKey: olderPin,
    facts,
    factsAt,
    factsAvailable: true,
  });
  await page.goto(f.root + "/servers/41");
  await factsTab(page).click();
  await factsBegin(page).click();
  await page
    .getByLabel("Имя пользователя узла", { exact: true })
    .fill("sample");
  await page.getByLabel("Пароль узла", { exact: true }).fill("synthetic-facts");
  f.state.factsReply = async (r) => {
    f.state.recordedFacts = newFacts;
    f.state.recordedFactsAt = newFactsAt;
    f.state.endpointRevision = nextRevision;
    f.state.hostKey = { ...key, pinned_at: "2026-02-02T00:00:00Z" };
    await r.fulfill({
      json: { recorded_facts: newFacts, recorded_facts_at: newFactsAt },
    });
  };
  await factsSubmit(page).click();
  await expect(
    page.getByText(
      "Не удалось подтвердить обновление сведений. Обновите карточку.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(
    page.getByText("Сохранённые сведения обновлены.", { exact: true }),
  ).toHaveCount(0);
  await expect(factsBegin(page)).toHaveCount(0);
  expect(f.state.details).toBe(2);
  expect(f.state.factRequests).toHaveLength(1);
  await page
    .getByRole("button", { name: "Обновить карточку", exact: true })
    .click();
  await expect(factsBegin(page)).toBeVisible();
  expect(f.state.factRequests).toHaveLength(1);
  expect(f.state.foreign).toBe(0);
});

const serviceVerify = (page: Page) =>
  page.getByRole("button", { name: "Однократно проверить ключ", exact: true });
const serviceProofModal = (page: Page) =>
  page.getByRole("dialog", { name: "Однократно проверить ключ", exact: true });
const serviceProofSubmit = (page: Page) =>
  serviceProofModal(page).getByRole("button", {
    name: "Проверить ключ один раз",
    exact: true,
  });
const proofAccepted = (page: Page) =>
  page.getByText("Ключ принят при последней проверке", { exact: false });
const proofUnconfirmed = (page: Page) =>
  page.getByText("Принятие ключа не подтверждено", { exact: false });
async function typeServiceProof(page: Page) {
  await serviceVerify(page).click();
  const dlg = serviceProofModal(page);
  await dlg
    .getByLabel("Точное название карточки", { exact: true })
    .fill("Локальный образец");
  await dlg
    .getByLabel("Точный отпечаток заготовки SHA256", { exact: true })
    .fill(serviceFingerprint);
}
test("One explicit service key proof checks only the chosen public digest and shows the correlated committed historical result", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    hostKey: olderPin,
    serviceKey: verifiableService,
  });
  await page.goto(f.root + "/servers/41");
  await serviceTab(page).click();
  await serviceLoad(page).click();
  await expect(page.getByLabel("Пароль", { exact: true })).toBeVisible();
  expect(f.state.serviceReads).toBe(0);
  expect(f.state.serviceProofs).toEqual([]);
  await page.getByLabel("Пароль", { exact: true }).fill("synthetic-only-panel");
  await page
    .getByLabel("Код приложения или восстановления", { exact: true })
    .fill("000000");
  await page.getByRole("button", { name: "Подтвердить", exact: true }).click();
  await expect(serviceLoad(page)).toBeVisible();
  expect(f.state.details).toBe(2);
  expect(f.state.serviceReads).toBe(0);
  await serviceLoad(page).click();
  await expect(serviceVerify(page)).toBeVisible();
  await expect(proofAccepted(page)).toHaveCount(0);
  await serviceVerify(page).focus();
  await page.keyboard.press("Enter");
  const dlg = serviceProofModal(page);
  await expect(
    dlg.getByText(olderPin.fingerprint, { exact: true }),
  ).toBeVisible();
  await expect(
    dlg.getByText(serviceFingerprint, { exact: true }),
  ).toBeVisible();
  await expect(
    dlg.getByLabel("Точное название карточки", { exact: true }),
  ).toHaveValue("");
  await expect(serviceProofSubmit(page)).toBeDisabled();
  await dlg
    .getByLabel("Точное название карточки", { exact: true })
    .fill("Локальный образец ");
  await dlg
    .getByLabel("Точный отпечаток заготовки SHA256", { exact: true })
    .fill(serviceFingerprint);
  await expect(serviceProofSubmit(page)).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(dlg).toBeHidden();
  await expect(serviceVerify(page)).toBeFocused();
  expect(f.state.serviceProofs).toEqual([]);
  await serviceVerify(page).click();
  await expect(
    dlg.getByLabel("Точное название карточки", { exact: true }),
  ).toHaveValue("");
  await expect(
    dlg.getByLabel("Точный отпечаток заготовки SHA256", { exact: true }),
  ).toHaveValue("");
  await dlg
    .getByLabel("Точное название карточки", { exact: true })
    .fill("Локальный образец");
  await dlg
    .getByLabel("Точный отпечаток заготовки SHA256", { exact: true })
    .fill(serviceFingerprint.slice(0, -1));
  await expect(serviceProofSubmit(page)).toBeDisabled();
  await dlg
    .getByLabel("Точный отпечаток заготовки SHA256", { exact: true })
    .fill(serviceFingerprint);
  await page.setViewportSize({ width: 320, height: 780 });
  await accessibility(page);
  expect(await dlg.evaluate((e) => e.scrollWidth <= e.clientWidth + 1)).toBe(
    true,
  );
  let release!: () => void;
  const hold = new Promise<void>((resolve) => (release = resolve));
  f.state.serviceReply = async (r) => {
    await hold;
    await r.fulfill({
      json: {
        ...(f.state.serviceKey as object),
        endpoint_revision: f.state.endpointRevision,
      },
    });
  };
  await serviceProofSubmit(page).click();
  await expect.poll(() => f.state.serviceReads).toBe(2);
  expect(f.state.details).toBe(3);
  await expect(proofAccepted(page)).toHaveCount(0);
  expect(f.state.serviceProofs).toEqual([
    {
      body: {
        endpoint_revision: firstRevision,
        confirm_name: "Локальный образец",
        expected_fingerprint: serviceFingerprint,
      },
      noBearer: true,
    },
  ]);
  release();
  await expect(dlg).toBeHidden();
  await expect(proofAccepted(page)).toBeVisible();
  await expect(
    page.locator('time[datetime="' + acceptedServiceProof.checked_at + '"]'),
  ).toBeVisible();
  await expect(serviceTab(page)).toBeFocused();
  for (const theme of ["dark", "light"]) {
    await page.getByLabel("Тема", { exact: true }).selectOption(theme);
    await accessibility(page);
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
  }
  f.state.serviceReply = null;
  await typeServiceProof(page);
  await serviceProofSubmit(page).click();
  await expect(proofUnconfirmed(page)).toBeVisible();
  await expect(proofAccepted(page)).toHaveCount(0);
  await expect(
    page.locator('time[datetime="' + uncertainServiceProof.checked_at + '"]'),
  ).toBeVisible();
  expect(f.state.serviceProofs).toEqual([
    {
      body: {
        endpoint_revision: firstRevision,
        confirm_name: "Локальный образец",
        expected_fingerprint: serviceFingerprint,
      },
      noBearer: true,
    },
    {
      body: {
        endpoint_revision: nextRevision,
        confirm_name: "Локальный образец",
        expected_fingerprint: serviceFingerprint,
      },
      noBearer: true,
    },
  ]);
  expect(f.state.serviceReads).toBe(3);
  expect(f.state.details).toBe(4);
  expect(f.state.serviceWrites).toEqual([]);
  expect(f.state.calls).toEqual([]);
  expect(f.state.verifications).toEqual([]);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("Service key proof is gated by fresh HTTPS admin, verified current pin and explicit owner capability", async ({
  page,
}) => {
  for (const opts of [
    { secure: true, role: "viewer" as const, hostKey: olderPin },
    { secure: true, role: "operator" as const, hostKey: olderPin },
    { secure: true, archive: true, hostKey: olderPin },
    { secure: true, hostKey: emptyPin },
  ]) {
    const f = await stub(page, {
      ...opts,
      fresh: true,
      serviceKey: verifiableService,
    });
    await page.goto(f.root + "/servers/41");
    await expect(serviceTab(page)).toHaveCount(0);
    expect(f.state.serviceReads).toBe(0);
    expect(f.state.serviceProofs).toEqual([]);
    expect(f.state.foreign).toBe(0);
    await page.unrouteAll();
  }
  for (const opts of [
    { serviceKey: verifiableService },
    { secure: true, serviceKey: localService },
    {
      secure: true,
      recordedStatus: "host_key_mismatch",
      serviceKey: { ...verifiableService, last_proof: acceptedServiceProof },
    },
    { secure: true, serviceKey: absentService },
  ]) {
    const f = await stub(page, { ...opts, fresh: true, hostKey: olderPin });
    await page.goto(f.root + "/servers/41");
    await serviceTab(page).click();
    await serviceLoad(page).click();
    if (opts.serviceKey.state === "absent")
      await expect(
        page.getByText("Локальная заготовка отсутствует.", { exact: true }),
      ).toBeVisible();
    else
      await expect(
        page.getByText(servicePublic, { exact: true }),
      ).toBeVisible();
    await expect(serviceVerify(page)).toHaveCount(0);
    await expect(proofAccepted(page)).toHaveCount(0);
    expect(f.state.serviceProofs).toEqual([]);
    expect(f.state.foreign).toBe(0);
    await page.unrouteAll();
  }
});

for (const mode of [
  "malformed",
  "stale",
  "mismatch",
  "correlation",
  "pin changed",
  "draft changed",
  "uncorrelated error",
  "reconcile unavailable",
  "same revision",
] as const) {
  test(`Service key proof ${mode} fails closed and never automatically retries`, async ({
    page,
  }) => {
    const f = await stub(page, {
      secure: true,
      fresh: true,
      hostKey: olderPin,
      serviceKey: { ...verifiableService, last_proof: acceptedServiceProof },
    });
    await page.goto(f.root + "/servers/41");
    await serviceTab(page).click();
    await serviceLoad(page).click();
    await expect(proofAccepted(page)).toBeVisible();
    await typeServiceProof(page);
    f.state.serviceProofReply = async (r) => {
      if (mode === "malformed")
        return r.fulfill({
          json: { ...uncertainServiceProof, raw: "PRIVATE-DIAGNOSTIC" },
        });
      if (mode === "stale") return f.fail(r, 409, "conflict_state");
      if (mode === "mismatch") return f.fail(r, 409, "host_key_mismatch");
      if (mode === "uncorrelated error")
        return r.fulfill({
          status: 403,
          json: {
            error: { code: "step_up_required", field: "PRIVATE-DIAGNOSTIC" },
            request_id: "unknown",
          },
        });
      if (mode !== "same revision") f.state.endpointRevision = nextRevision;
      if (mode === "reconcile unavailable")
        f.state.serviceReply = (r) => f.fail(r, 403, "step_up_required");
      f.state.serviceKey = {
        ...verifiableService,
        last_proof:
          mode === "correlation" ? acceptedServiceProof : uncertainServiceProof,
        ...(mode === "draft changed"
          ? { created_at: "2026-02-02T10:00:00Z" }
          : {}),
      };
      if (mode === "pin changed")
        f.state.hostKey = { ...key, pinned_at: "2026-02-02T00:00:00Z" };
      return r.fulfill({ json: uncertainServiceProof });
    };
    await serviceProofSubmit(page).click();
    await expect(page.getByRole("alert")).toHaveText(
      mode === "stale"
        ? "Состояние локальной заготовки изменилось. Обновите карточку и подтвердите действие заново."
        : mode === "mismatch"
          ? "Ключ узла не совпал с закреплённым. Обновите карточку; результат проверки заготовки не подтверждён."
          : "Результат действия не подтверждён. Обновите карточку и проверьте состояние заготовки.",
    );
    await expect(serviceTab(page)).toHaveCount(0);
    await expect(proofAccepted(page)).toHaveCount(0);
    await expect(proofUnconfirmed(page)).toHaveCount(0);
    await expect(
      page.getByText("PRIVATE-DIAGNOSTIC", { exact: true }),
    ).toHaveCount(0);
    expect(f.state.serviceProofs).toHaveLength(1);
    expect(f.state.serviceWrites).toEqual([]);
    await page
      .getByRole("button", { name: "Обновить карточку", exact: true })
      .click();
    await serviceTab(page).click();
    await expect(serviceVerify(page)).toHaveCount(0);
    expect(f.state.serviceProofs).toHaveLength(1);
    expect(f.state.foreign).toBe(0);
    expect(f.state.unexpected).toBe(0);
  });
}

test("A service key proof requiring a new step-up clears the old confirmation and requires a separate explicit action", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    fresh: true,
    hostKey: olderPin,
    serviceKey: { ...verifiableService, last_proof: acceptedServiceProof },
  });
  await page.goto(f.root + "/servers/41");
  await serviceTab(page).click();
  await serviceLoad(page).click();
  await expect(proofAccepted(page)).toBeVisible();
  await typeServiceProof(page);
  f.state.fresh = false;
  f.state.serviceProofReply = (r) => f.fail(r, 403, "step_up_required");
  await serviceProofSubmit(page).click();
  await expect(serviceProofModal(page)).toBeHidden();
  await expect(proofAccepted(page)).toHaveCount(0);
  await expect(page.getByLabel("Пароль", { exact: true })).toBeVisible();
  expect(f.state.serviceProofs).toHaveLength(1);
  await page.getByLabel("Пароль", { exact: true }).fill("synthetic-only-panel");
  await page
    .getByLabel("Код приложения или восстановления", { exact: true })
    .fill("000000");
  await page.getByRole("button", { name: "Подтвердить", exact: true }).click();
  await expect(serviceLoad(page)).toBeVisible();
  await expect(serviceVerify(page)).toHaveCount(0);
  expect(f.state.serviceReads).toBe(1);
  expect(f.state.serviceProofs).toHaveLength(1);
  await serviceLoad(page).click();
  await expect(serviceVerify(page)).toBeVisible();
  await serviceVerify(page).click();
  await expect(
    serviceProofModal(page).getByLabel("Точное название карточки", {
      exact: true,
    }),
  ).toHaveValue("");
  await expect(
    serviceProofModal(page).getByLabel("Точный отпечаток заготовки SHA256", {
      exact: true,
    }),
  ).toHaveValue("");
  await expect(serviceProofSubmit(page)).toBeDisabled();
  await page.keyboard.press("Escape");
  expect(f.state.serviceProofs).toHaveLength(1);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("An authoritative mismatch refresh and narrow maintenance update discard the previously displayed service proof", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    fresh: true,
    hostKey: olderPin,
    serviceKey: { ...verifiableService, last_proof: acceptedServiceProof },
  });
  await page.goto(f.root + "/servers/41");
  await serviceTab(page).click();
  await serviceLoad(page).click();
  await expect(proofAccepted(page)).toBeVisible();
  f.state.recordedStatus = "host_key_mismatch";
  await page
    .getByRole("button", {
      name: "Обновить сохранённое состояние",
      exact: true,
    })
    .click();
  await expect(proofAccepted(page)).toHaveCount(0);
  await expect(serviceVerify(page)).toHaveCount(0);
  await serviceLoad(page).click();
  await expect(serviceDiscard(page)).toBeVisible();
  await expect(proofAccepted(page)).toHaveCount(0);
  await expect(serviceVerify(page)).toHaveCount(0);
  await tab(page, "Обслуживание").click();
  const deadline = new Date(Date.now() + 24 * 60 * 60 * 1000);
  await page
    .getByLabel("Обслуживание до", { exact: true })
    .fill(
      new Date(deadline.getTime() - deadline.getTimezoneOffset() * 60000)
        .toISOString()
        .slice(0, 16),
    );
  await page
    .getByRole("button", { name: "Сохранить период", exact: true })
    .click();
  await expect(serviceTab(page)).toHaveCount(0);
  await expect(proofAccepted(page)).toHaveCount(0);
  expect(f.state.serviceProofs).toEqual([]);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

const candidateLoad = (page: Page) =>
  page.getByRole("button", { name: "Загрузить состояние замены", exact: true });
const candidateIssue = (page: Page) =>
  page.getByRole("button", { name: "Подготовить новый ключ", exact: true });
const candidateVerify = (page: Page) =>
  page.getByRole("button", {
    name: "Однократно проверить новый ключ",
    exact: true,
  });
const candidatePromote = (page: Page) =>
  page.getByRole("button", {
    name: "Заменить текущий ключ локально",
    exact: true,
  });
const candidateDiscard = (page: Page) =>
  page.getByRole("button", { name: "Отменить подготовку замены", exact: true });
const candidateDialog = (page: Page) => page.getByRole("dialog");
async function candidateConfirm(
  page: Page,
  kind: "issue" | "verify" | "promote" | "discard",
) {
  const button =
    kind === "issue"
      ? candidateIssue(page)
      : kind === "verify"
        ? candidateVerify(page)
        : kind === "promote"
          ? candidatePromote(page)
          : candidateDiscard(page);
  await button.click();
  const dlg = candidateDialog(page);
  await dlg
    .getByLabel("Точное название карточки", { exact: true })
    .fill("Локальный образец");
  await dlg
    .getByLabel("Точный отпечаток текущего ключа SHA256", { exact: true })
    .fill(serviceFingerprint);
  if (kind !== "issue")
    await dlg
      .getByLabel("Точный отпечаток нового ключа SHA256", { exact: true })
      .fill(candidateFingerprint);
}
const candidateSubmit = (
  page: Page,
  kind: "issue" | "verify" | "promote" | "discard",
) =>
  candidateDialog(page).getByRole("button", {
    name:
      kind === "issue"
        ? "Создать новый ключ локально"
        : kind === "verify"
          ? "Проверить новый ключ один раз"
          : kind === "promote"
            ? "Подтвердить локальную замену"
            : "Удалить только новый ключ",
    exact: true,
  });
const candidateAccepted = (page: Page) =>
  page.getByText("Новый ключ принят при проверке", { exact: false });
const candidateUnconfirmed = (page: Page) =>
  page.getByText("Принятие нового ключа не подтверждено", { exact: false });
async function openCandidate(page: Page, root: string) {
  await page.goto(root + "/servers/41");
  await serviceTab(page).click();
  await expect(candidateLoad(page)).toHaveCount(0);
  await serviceLoad(page).click();
  await expect(candidateLoad(page)).toBeVisible();
  await candidateLoad(page).click();
}

test("Candidate staging, signed proof and local replacement each require separate exact confirmation and authoritative reconciliation", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    fresh: true,
    hostKey: olderPin,
    serviceKey: currentForCandidate,
  });
  await page.goto(f.root + "/servers/41");
  await serviceTab(page).click();
  await expect(candidateLoad(page)).toHaveCount(0);
  await serviceLoad(page).click();
  await expect(candidateLoad(page)).toBeVisible();
  expect(f.state.candidateReads).toBe(0);
  await candidateLoad(page).click();
  await expect(candidateIssue(page)).toBeVisible();
  expect(f.state.candidateReads).toBe(1);
  await candidateIssue(page).focus();
  await page.keyboard.press("Enter");
  const dlg = candidateDialog(page);
  await expect(
    dlg.getByText(serviceFingerprint, { exact: true }),
  ).toBeVisible();
  await expect(candidateSubmit(page, "issue")).toBeDisabled();
  await dlg
    .getByLabel("Точное название карточки", { exact: true })
    .fill("Локальный образец");
  await dlg
    .getByLabel("Точный отпечаток текущего ключа SHA256", { exact: true })
    .fill(serviceFingerprint.slice(0, -1));
  await expect(candidateSubmit(page, "issue")).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(dlg).toBeHidden();
  await expect(candidateIssue(page)).toBeFocused();
  expect(f.state.candidateWrites).toEqual([]);
  await candidateConfirm(page, "issue");
  let release!: () => void;
  const hold = new Promise<void>((resolve) => (release = resolve));
  f.state.candidateReadReply = async (r) => {
    await hold;
    await r.fulfill({
      json: {
        ...(f.state.candidateKey as object),
        endpoint_revision: f.state.endpointRevision,
      },
    });
  };
  await candidateSubmit(page, "issue").click();
  await expect.poll(() => f.state.candidateReads).toBe(2);
  expect(f.state.details).toBe(2);
  expect(f.state.serviceReads).toBe(2);
  await expect(
    page.getByText(
      "Новая локальная заготовка создана. Текущий ключ сохранён.",
      { exact: true },
    ),
  ).toHaveCount(0);
  release();
  await expect(candidateVerify(page)).toBeVisible();
  await expect(page.getByText(servicePublic, { exact: true })).toBeVisible();
  await expect(page.getByText(candidatePublic, { exact: true })).toBeVisible();
  await expect(serviceDiscard(page)).toHaveCount(0);
  await expect(candidatePromote(page)).toHaveCount(0);
  await expect(
    page.getByText(
      "Новая локальная заготовка создана. Текущий ключ сохранён.",
      { exact: true },
    ),
  ).toBeVisible();
  f.state.candidateReadReply = null;
  await candidateConfirm(page, "verify");
  await expect(
    dlg.getByText(olderPin.fingerprint, { exact: true }),
  ).toBeVisible();
  await dlg
    .getByLabel("Точный отпечаток нового ключа SHA256", { exact: true })
    .fill(candidateFingerprint.slice(1));
  await expect(candidateSubmit(page, "verify")).toBeDisabled();
  await dlg
    .getByLabel("Точный отпечаток нового ключа SHA256", { exact: true })
    .fill(candidateFingerprint);
  await page.setViewportSize({ width: 320, height: 780 });
  await accessibility(page);
  expect(await dlg.evaluate((e) => e.scrollWidth <= e.clientWidth + 1)).toBe(
    true,
  );
  await candidateSubmit(page, "verify").click();
  await expect(candidateAccepted(page)).toBeVisible();
  await expect(candidatePromote(page)).toBeVisible();
  await expect(page.getByText(servicePublic, { exact: true })).toBeVisible();
  await expect(page.getByText(candidatePublic, { exact: true })).toBeVisible();
  for (const theme of ["dark", "light"]) {
    await page.getByLabel("Тема", { exact: true }).selectOption(theme);
    await accessibility(page);
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
  }
  await candidateConfirm(page, "promote");
  await expect(
    dlg.getByText(serviceFingerprint, { exact: true }),
  ).toBeVisible();
  await expect(
    dlg.getByText(candidateFingerprint, { exact: true }),
  ).toBeVisible();
  await candidateSubmit(page, "promote").click();
  await expect(
    page.getByText(
      "Локальный ключ заменён. Доступ на удалённом узле не изменялся панелью.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(page.getByText(servicePublic, { exact: true })).toHaveCount(0);
  await expect(page.getByText(candidatePublic, { exact: true })).toBeVisible();
  await expect(candidateAccepted(page)).toHaveCount(0);
  await expect(candidateIssue(page)).toBeVisible();
  await expect(serviceDiscard(page)).toBeVisible();
  const base = {
    confirm_name: "Локальный образец",
    current_fingerprint: serviceFingerprint,
  };
  expect(f.state.candidateWrites).toEqual([
    {
      action: "issue",
      method: "POST",
      body: { ...base, endpoint_revision: firstRevision },
      noBearer: true,
    },
    {
      action: "verify",
      method: "POST",
      body: {
        ...base,
        endpoint_revision: nextRevision,
        candidate_fingerprint: candidateFingerprint,
      },
      noBearer: true,
    },
    {
      action: "promote",
      method: "POST",
      body: {
        ...base,
        endpoint_revision: "c".repeat(64),
        candidate_fingerprint: candidateFingerprint,
      },
      noBearer: true,
    },
  ]);
  expect(f.state.details).toBe(4);
  expect(f.state.serviceReads).toBe(4);
  expect(f.state.candidateReads).toBe(4);
  expect(f.state.serviceWrites).toEqual([]);
  expect(f.state.serviceProofs).toEqual([]);
  expect(f.state.calls).toEqual([]);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("A mismatch still permits explicit local candidate discard but not proof or replacement", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    fresh: true,
    hostKey: olderPin,
    recordedStatus: "host_key_mismatch",
    serviceKey: currentForCandidate,
    candidate: provedCandidate(),
  });
  await openCandidate(page, f.root);
  await expect(candidateDiscard(page)).toBeVisible();
  await expect(candidateVerify(page)).toHaveCount(0);
  await expect(candidatePromote(page)).toHaveCount(0);
  await expect(candidateAccepted(page)).toHaveCount(0);
  await expect(serviceDiscard(page)).toHaveCount(0);
  await candidateConfirm(page, "discard");
  await candidateSubmit(page, "discard").click();
  await expect(
    page.getByText("Подготовка замены отменена. Текущий ключ сохранён.", {
      exact: true,
    }),
  ).toBeVisible();
  await expect(page.getByText(servicePublic, { exact: true })).toBeVisible();
  await expect(page.getByText(candidatePublic, { exact: true })).toHaveCount(0);
  await expect(serviceDiscard(page)).toBeVisible();
  await expect(candidateIssue(page)).toHaveCount(0);
  expect(f.state.candidateWrites).toEqual([
    {
      action: "discard",
      method: "DELETE",
      body: {
        endpoint_revision: firstRevision,
        confirm_name: "Локальный образец",
        current_fingerprint: serviceFingerprint,
        candidate_fingerprint: candidateFingerprint,
      },
      noBearer: true,
    },
  ]);
  expect(f.state.calls).toEqual([]);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("Candidate workflow is HTTPS-only, requires a current draft and honors proof and promotion capabilities", async ({
  page,
}) => {
  for (const opts of [
    { serviceKey: currentForCandidate },
    { insecure: true, serviceKey: currentForCandidate },
    { secure: true, serviceKey: absentService },
    { secure: true, role: "viewer" as const, serviceKey: currentForCandidate },
  ]) {
    const f = await stub(page, { ...opts, fresh: true, hostKey: olderPin });
    await page.goto(f.root + "/servers/41");
    if (opts.role === "viewer") await expect(serviceTab(page)).toHaveCount(0);
    else {
      await serviceTab(page).click();
      if (opts.insecure) await expect(serviceLoad(page)).toHaveCount(0);
      else {
        await serviceLoad(page).click();
        if (opts.serviceKey.state === "absent")
          await expect(
            page.getByText("Локальная заготовка отсутствует.", { exact: true }),
          ).toBeVisible();
        else
          await expect(
            page.getByText(servicePublic, { exact: true }),
          ).toBeVisible();
      }
    }
    await expect(candidateLoad(page)).toHaveCount(0);
    expect(f.state.candidateReads).toBe(0);
    expect(f.state.foreign).toBe(0);
    await page.unrouteAll();
  }
  for (const candidate of [
    { ...stagedCandidate, proof_available: false },
    { ...provedCandidate(), promote_available: false },
  ]) {
    const f = await stub(page, {
      secure: true,
      fresh: true,
      hostKey: olderPin,
      serviceKey: currentForCandidate,
      candidate,
    });
    await openCandidate(page, f.root);
    await expect(candidateDiscard(page)).toBeVisible();
    await expect(candidatePromote(page)).toHaveCount(0);
    if (!candidate.proof_available)
      await expect(candidateVerify(page)).toHaveCount(0);
    else {
      await expect(candidateVerify(page)).toBeVisible();
      await expect(candidateAccepted(page)).toBeVisible();
    }
    expect(f.state.candidateWrites).toEqual([]);
    expect(f.state.foreign).toBe(0);
    await page.unrouteAll();
  }
});

test("An unconfirmed candidate proof never authorizes or automatically retries local promotion", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    fresh: true,
    hostKey: olderPin,
    serviceKey: currentForCandidate,
    candidate: stagedCandidate,
  });
  await openCandidate(page, f.root);
  f.state.candidateProofOutcome = "unconfirmed";
  await candidateConfirm(page, "verify");
  await candidateSubmit(page, "verify").click();
  await expect(candidateUnconfirmed(page)).toBeVisible();
  await expect(candidatePromote(page)).toHaveCount(0);
  await expect(page.getByText(servicePublic, { exact: true })).toBeVisible();
  await expect(page.getByText(candidatePublic, { exact: true })).toBeVisible();
  expect(f.state.candidateWrites).toHaveLength(1);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

for (const failure of [
  "stale",
  "malformed",
  "unmatched candidate",
  "pin changed",
  "current changed",
  "uncorrelated error",
  "same revision",
] as const) {
  test(`Candidate proof ${failure} never displays success or replays automatically`, async ({
    page,
  }) => {
    const f = await stub(page, {
      secure: true,
      fresh: true,
      hostKey: olderPin,
      serviceKey: currentForCandidate,
      candidate: stagedCandidate,
    });
    await openCandidate(page, f.root);
    await candidateConfirm(page, "verify");
    f.state.candidateReply = async (r) => {
      if (failure === "stale") return f.fail(r, 409, "conflict_state");
      if (failure === "malformed")
        return r.fulfill({
          json: {
            ...provedCandidate(),
            endpoint_revision: nextRevision,
            private: "PRIVATE-DIAGNOSTIC",
          },
        });
      if (failure === "uncorrelated error")
        return r.fulfill({
          status: 403,
          json: {
            error: { code: "step_up_required", field: "PRIVATE-DIAGNOSTIC" },
            request_id: "unknown",
          },
        });
      if (failure !== "same revision") f.state.endpointRevision = nextRevision;
      const offered = provedCandidate();
      f.state.candidateKey =
        failure === "unmatched candidate" ? stagedCandidate : offered;
      if (failure === "pin changed")
        f.state.hostKey = { ...key, pinned_at: "2026-02-02T10:00:00Z" };
      if (failure === "current changed")
        f.state.serviceKey = {
          ...currentForCandidate,
          created_at: stagedCandidate.created_at,
        };
      return r.fulfill({
        json: {
          ...offered,
          endpoint_revision: f.state.endpointRevision,
        },
      });
    };
    await candidateSubmit(page, "verify").click();
    await expect(page.getByRole("alert")).toHaveText(
      failure === "stale"
        ? "Состояние подготовки замены изменилось или подтверждение истекло. Обновите карточку и подтвердите действие заново."
        : "Результат действия с новым ключом не подтверждён. Обновите карточку и заново загрузите состояние замены.",
    );
    await expect(serviceTab(page)).toHaveCount(0);
    await expect(candidateAccepted(page)).toHaveCount(0);
    await expect(candidatePromote(page)).toHaveCount(0);
    await expect(
      page.getByText("PRIVATE-DIAGNOSTIC", { exact: true }),
    ).toHaveCount(0);
    expect(f.state.candidateWrites).toHaveLength(1);
    await page
      .getByRole("button", { name: "Обновить карточку", exact: true })
      .click();
    await serviceTab(page).click();
    await expect(candidateLoad(page)).toHaveCount(0);
    expect(f.state.candidateWrites).toHaveLength(1);
    expect(f.state.foreign).toBe(0);
    expect(f.state.unexpected).toBe(0);
  });
}

test("Candidate confirmation requiring server step-up loses both draft projections and cannot resume automatically", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    fresh: true,
    hostKey: olderPin,
    serviceKey: currentForCandidate,
    candidate: stagedCandidate,
  });
  await openCandidate(page, f.root);
  await candidateConfirm(page, "verify");
  f.state.fresh = false;
  f.state.candidateReply = (r) => f.fail(r, 403, "step_up_required");
  await candidateSubmit(page, "verify").click();
  await expect(page.getByLabel("Пароль", { exact: true })).toBeVisible();
  await expect(candidateLoad(page)).toHaveCount(0);
  await expect(page.getByText(candidatePublic, { exact: true })).toHaveCount(0);
  expect(f.state.candidateWrites).toHaveLength(1);
  await page.getByLabel("Пароль", { exact: true }).fill("synthetic-only-panel");
  await page
    .getByLabel("Код приложения или восстановления", { exact: true })
    .fill("000000");
  await page.getByRole("button", { name: "Подтвердить", exact: true }).click();
  await expect(serviceLoad(page)).toBeVisible();
  await expect(candidateLoad(page)).toHaveCount(0);
  expect(f.state.serviceReads).toBe(1);
  expect(f.state.candidateReads).toBe(1);
  expect(f.state.candidateWrites).toHaveLength(1);
  await serviceLoad(page).click();
  await expect(candidateLoad(page)).toBeVisible();
  await candidateLoad(page).click();
  await candidateVerify(page).click();
  await expect(
    candidateDialog(page).getByLabel("Точное название карточки", {
      exact: true,
    }),
  ).toHaveValue("");
  await expect(
    candidateDialog(page).getByLabel("Точный отпечаток текущего ключа SHA256", {
      exact: true,
    }),
  ).toHaveValue("");
  await expect(
    candidateDialog(page).getByLabel("Точный отпечаток нового ключа SHA256", {
      exact: true,
    }),
  ).toHaveValue("");
  await expect(candidateSubmit(page, "verify")).toBeDisabled();
  await page.keyboard.press("Escape");
  expect(f.state.candidateWrites).toHaveLength(1);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});

test("Candidate expiry and an unchanged-revision local refresh require renewed explicit review rather than retaining promotion authority", async ({
  page,
}) => {
  const f = await stub(page, {
    secure: true,
    fresh: true,
    hostKey: olderPin,
    serviceKey: currentForCandidate,
    candidate: provedCandidate(),
  });
  await openCandidate(page, f.root);
  await expect(candidatePromote(page)).toBeVisible();
  f.state.candidateKey = { ...provedCandidate(), promote_available: false };
  await page
    .getByRole("button", {
      name: "Обновить сохранённое состояние",
      exact: true,
    })
    .click();
  await expect(candidateLoad(page)).toHaveCount(0);
  await expect(candidateAccepted(page)).toHaveCount(0);
  expect(f.state.details).toBe(2);
  expect(f.state.candidateReads).toBe(1);
  await serviceLoad(page).click();
  await candidateLoad(page).click();
  await expect(candidateAccepted(page)).toBeVisible();
  await expect(candidatePromote(page)).toHaveCount(0);
  f.state.candidateKey = {
    ...provedCandidate(),
    last_proof: acceptedServiceProof,
  };
  await candidateLoad(page).click();
  await expect(
    page.getByText(
      "По часам браузера срок подтверждения истёк или ещё не наступил. Обновите состояние замены; панель проверит актуальность.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(candidatePromote(page)).toHaveCount(0);
  expect(f.state.candidateWrites).toEqual([]);
  expect(f.state.foreign).toBe(0);
  expect(f.state.unexpected).toBe(0);
});
