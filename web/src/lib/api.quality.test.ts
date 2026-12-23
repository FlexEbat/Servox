import { afterEach, expect, test, vi } from "vitest";
import { api, health } from "./api";

afterEach(() => vi.unstubAllGlobals());

test("default transport preserves query, success payload, empty response and signal", async () => {
  const run = vi.fn<typeof fetch>();
  vi.stubGlobal("fetch", run);
  const controller = new AbortController();
  run
    .mockResolvedValueOnce(Response.json({ items: ["one"] }))
    .mockResolvedValueOnce(new Response(null, { status: 205 }))
    .mockResolvedValueOnce(new Response(null, { status: 200 }));
  expect(await api("/items?limit=1")).toEqual({ items: ["one"] });
  expect(run).toHaveBeenNthCalledWith(
    1,
    "/api/v1/items?limit=1",
    expect.objectContaining({
      method: "GET",
      headers: { "X-Servox-Request": "1" },
    }),
  );
  expect(await api("/empty", { signal: controller.signal })).toBeUndefined();
  expect(await health(controller.signal)).toBe(true);
  expect(run).toHaveBeenNthCalledWith(
    3,
    "/healthz",
    expect.objectContaining({ signal: controller.signal }),
  );
});

test("incomplete or empty error envelopes use the transport request ID", async () => {
  for (const [body, id] of [
    [{ error: { code: "x", field: "" } }, "transport-id"],
    [null, ""],
    [{ error: null, request_id: "ignored" }, ""],
    [{ error: { code: 1, field: 0 }, request_id: "bad" }, ""],
  ] as const) {
    const headers = id ? { "X-Request-ID": id } : undefined;
    const run = vi
      .fn<typeof fetch>()
      .mockResolvedValue(Response.json(body, { status: 400, headers }));
    await expect(api("/items", {}, run)).rejects.toMatchObject({
      name: "APIError",
      status: 400,
      detail: { error: { code: "invalid_json", field: "" }, request_id: id },
    });
  }
});
