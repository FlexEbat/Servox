import { expect, it, vi } from "vitest";
import { APIError } from "../../lib/api";
import {
  serviceDraft,
  serviceDigestAvailable,
  serviceMutation,
  serviceFault,
} from "./service-key-data";
const revision = "a".repeat(64),
  public_key =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f",
  fingerprint = "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA",
  absent = {
    state: "absent",
    public_key: "",
    fingerprint: "",
    created_at: "",
    endpoint_revision: revision,
  },
  present = {
    state: "local_only",
    public_key,
    fingerprint,
    created_at: "2026-02-01T10:00:00Z",
    endpoint_revision: revision,
  };
it("projects only exact absent or local-only public metadata with canonical wire format and matching digest", async () => {
  expect(await serviceDraft(absent)).toEqual(absent);
  expect(await serviceDraft(present)).toEqual(present);
  expect(
    await serviceDraft({ ...present, created_at: "2000-02-29T12:00:00Z" }),
  ).not.toBeNull();
  for (const created_at of [
    "1900-02-29T12:00:00Z",
    "2026-02-01T10:00:00+24:00",
    "2026-02-01T10:00:00+00:60",
  ])
    expect(await serviceDraft({ ...present, created_at })).toBeNull();

  expect(
    await serviceDraft({
      ...present,
      created_at: "2024-02-29T23:59:59.123456789+03:30",
    }),
  ).not.toBeNull();
  for (const x of [
    undefined,
    null,
    [],
    5,
    {},
    { ...absent, state: "installed" },
    { ...absent, endpoint_revision: "bad" },
    { ...absent, public_key: "raw" },
    { ...absent, fingerprint: "raw" },
    { ...absent, created_at: "raw" },
    { ...present, extra: "untrusted" },
    { ...present, public_key: public_key + " comment" },
    { ...present, public_key: public_key.replace("ssh-ed25519 ", "ssh-rsa ") },
    { ...present, public_key: public_key.replace("AAAA", "BBBB") },
    { ...present, public_key: public_key + "\n" },
    { ...present, fingerprint: "SHA256:" + "A".repeat(43) },
    { ...present, fingerprint: "raw" },
    { ...present, created_at: "2025-02-29T12:00:00Z" },
    { ...present, created_at: "2026-04-31T12:00:00Z" },
    { ...present, created_at: "2026-03-01T24:00:00Z" },
    { ...present, created_at: "raw" },
    { ...present, public_key: public_key.replace("AAAAIAAB", "AAAAJAAB") },
    { ...present, public_key: "ssh-ed25519 " + "A".repeat(68) },
  ])
    expect(await serviceDraft(x)).toBeNull();
});
it("requires the exact name, state, revision and complete expected fingerprint for each mutation", async () => {
  const a = await serviceDraft(absent),
    p = await serviceDraft(present);
  expect(serviceMutation("issue", a, "Sample", "Sample", "")).toEqual({
    endpoint_revision: revision,
    confirm_name: "Sample",
  });
  expect(
    serviceMutation("discard", p, "Sample", "Sample", fingerprint),
  ).toEqual({
    endpoint_revision: revision,
    confirm_name: "Sample",
    expected_fingerprint: fingerprint,
  });
  for (const v of [
    serviceMutation("issue", null, "Sample", "Sample", ""),
    serviceMutation("issue", p, "Sample", "Sample", ""),
    serviceMutation("discard", a, "Sample", "Sample", fingerprint),
    serviceMutation("issue", a, "", "", ""),
    serviceMutation("issue", a, "Sample", "Sample ", ""),
    serviceMutation("discard", p, "Sample", "Sample", fingerprint.slice(0, -1)),
    serviceMutation("discard", p, "Sample", "sample", fingerprint),
  ])
    expect(v).toBeNull();
});
it("only exposes fixed failure text for known code/status pairs", () => {
  for (const [status, code] of [
    [400, "confirmation_required"],
    [400, "invalid_json"],
    [400, "fingerprint_invalid"],
    [401, "unauthenticated"],
    [403, "forbidden"],
    [403, "step_up_required"],
    [404, "not_found"],
    [409, "conflict_state"],
  ] as const) {
    expect(
      serviceFault(
        new APIError(status, {
          error: { code, field: "PRIVATE" },
          request_id: "PRIVATE",
        }),
      ),
    ).not.toBe("serviceGenericError");
  }
  expect(serviceFault(Error("PRIVATE"))).toBe("serviceGenericError");
  expect(
    serviceFault(
      new APIError(500, {
        error: { code: "confirmation_required", field: "PRIVATE" },
        request_id: "PRIVATE",
      }),
    ),
  ).toBe("serviceGenericError");
});

it("fails closed if the public digest cannot be checked", async () => {
  const reject = vi
    .spyOn(crypto.subtle, "digest")
    .mockRejectedValueOnce(Error("synthetic digest failure"));
  try {
    expect(await serviceDraft(present)).toBeNull();
    expect(reject).toHaveBeenCalledOnce();
  } finally {
    reject.mockRestore();
  }
});

it("requires both a trustworthy context and working public digest capability", () => {
  const digest = () => Promise.resolve(new ArrayBuffer(32));
  expect(serviceDigestAvailable(true, digest)).toBe(true);
  expect(serviceDigestAvailable(false, digest)).toBe(false);
  expect(serviceDigestAvailable(true, undefined)).toBe(false);
  expect(serviceDigestAvailable(true, "not a function")).toBe(false);
});
