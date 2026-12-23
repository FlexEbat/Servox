import { expect, test, vi } from "vitest";
import { api, APIError, health } from "./api";
import { ru, t } from "../i18n/ru";
test("S0A.2: checks the real liveness endpoint without caching or following redirects", async () => {
  const run = vi
    .fn<typeof fetch>()
    .mockResolvedValue(new Response(null, { status: 200 }));
  expect(await health(undefined, run)).toBe(true);
  expect(run).toHaveBeenCalledWith(
    "/healthz",
    expect.objectContaining({
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      headers: { "X-Servox-Request": "1" },
    }),
  );
  run.mockResolvedValue(new Response(null, { status: 503 }));
  expect(await health(undefined, run)).toBe(false);
});
test("S0A.8: default dictionary values are visible text", () => {
  for (const key of Object.keys(ru) as (keyof typeof ru)[])
    expect(t("ru", key).trim().length).toBeGreaterThan(0);
});

test("S0A.10: JSON client never leaves its namespace and preserves error fields", async () => {
  const run = vi
    .fn<typeof fetch>()
    .mockResolvedValue(new Response(null, { status: 204 }));
  expect(
    await api("/resource", { method: "PUT", body: { x: 1 } }, run),
  ).toBeUndefined();
  expect(run).toHaveBeenCalledWith(
    "/api/v1/resource",
    expect.objectContaining({
      body: '{"x":1}',
      redirect: "error",
      credentials: "same-origin",
      headers: { "X-Servox-Request": "1", "Content-Type": "application/json" },
    }),
  );
  for (const route of [
    "https://other.invalid",
    "//other.invalid",
    "/../../elsewhere",
  ]) {
    await expect(api(route, {}, run)).rejects.toThrow(TypeError);
  }
  expect(run).toHaveBeenCalledTimes(1);
  const error = {
    error: { code: "forbidden", field: "name" },
    request_id: "id",
  };
  run.mockResolvedValue(new Response(JSON.stringify(error), { status: 403 }));
  await expect(api("/x", {}, run)).rejects.toMatchObject({
    name: "APIError",
    status: 403,
    detail: error,
  });
  run.mockResolvedValue(new Response("not JSON", { status: 500 }));
  await expect(api("/x", {}, run)).rejects.toBeInstanceOf(APIError);
});
