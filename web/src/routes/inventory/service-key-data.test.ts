import { expect, it, vi } from "vitest";
import { APIError } from "../../lib/api";
import {
  serviceDraft,
  serviceProof,
  matchesServiceProof,
  serviceDigestAvailable,
  serviceMutation,
  serviceFault,
} from "./service-key-data";
import type { Server } from "./model";
import type { ServiceDraft } from "./service-key-data";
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
    proof_available: false,
    last_proof: null,
  },
  present = {
    state: "local_only",
    public_key,
    fingerprint,
    created_at: "2026-02-01T10:00:00Z",
    endpoint_revision: revision,
    proof_available: true,
    last_proof: null,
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
    { ...absent, proof_available: true },
    {
      ...absent,
      last_proof: {
        outcome: "verified",
        checked_at: "2026-03-01T10:00:00.123456789Z",
      },
    },
    { ...present, proof_available: "true" },
    {
      ...present,
      last_proof: { outcome: "verified", checked_at: "2026-03-01T10:00:00Z" },
    },
    { ...present, last_proof: undefined },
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
  expect(serviceMutation("verify", p, "Sample", "Sample", fingerprint)).toEqual(
    {
      endpoint_revision: revision,
      confirm_name: "Sample",
      expected_fingerprint: fingerprint,
    },
  );
  const denied = await serviceDraft({ ...present, proof_available: false });
  expect(
    serviceMutation("verify", denied, "Sample", "Sample", fingerprint),
  ).toBeNull();
  expect(
    serviceMutation("discard", denied, "Sample", "Sample", fingerprint),
  ).not.toBeNull();
  for (const v of [
    serviceMutation("verify", a, "Sample", "Sample", fingerprint),
    serviceMutation("verify", p, "Sample", "Sample", fingerprint.slice(1)),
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
    [403, "outbound_denied"],
    [409, "host_key_mismatch"],
    [429, "rate_limited"],
    [502, "hostkey_check_failed"],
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

const proof = {
  outcome: "verified" as const,
  checked_at: "2026-03-01T10:00:00.123456789Z",
};
it("projects complete closed historical proof records only with exact UTC nanoseconds and valid calendar values", async () => {
  expect(serviceProof(proof)).toEqual(proof);
  const unconfirmed = { ...proof, outcome: "unconfirmed" };
  expect(serviceProof(unconfirmed)).toEqual(unconfirmed);
  expect(await serviceDraft({ ...present, last_proof: proof })).toEqual({
    ...present,
    last_proof: proof,
  });
  for (const x of [
    undefined,
    null,
    [],
    "verified",
    {},
    { ...proof, outcome: "unknown" },
    { ...proof, output: "raw" },
    { ...proof, checked_at: "2026-03-01T10:00:00Z" },
    { ...proof, checked_at: "2026-03-01T10:00:00.12345678Z" },
    { ...proof, checked_at: "2026-02-29T10:00:00.123456789Z" },
    { ...proof, checked_at: "0000-03-01T10:00:00.123456789Z" },
    { ...proof, checked_at: "2026-03-01T10:00:00.123456789+00:00" },
    { ...proof, checked_at: proof.checked_at + "\u2028" },
  ])
    expect(serviceProof(x)).toBeNull();
});
it("correlates a changed card revision with the same saved pin, endpoint, draft and exact committed historical proof", async () => {
  const prior: Server = {
    id: "41",
    name: "Sample",
    host: "127.0.0.1",
    port: 2207,
    group_id: null,
    country: "",
    description: "",
    tags: [],
    status: "unknown",
    maintenance_until: null,
    inventory_only: true,
    endpoint_revision: revision,
    host_key: {
      fingerprint: "SHA256:" + "A".repeat(43),
      key_type: "ssh-ed25519",
      pinned_at: "2026-02-01T10:00:00Z",
    },
  };
  const next = { ...prior, endpoint_revision: "b".repeat(64) };
  const oldDraft = (await serviceDraft(present))!;
  const newDraft = (await serviceDraft({
    ...present,
    endpoint_revision: next.endpoint_revision,
    last_proof: proof,
  }))!;
  const matches = (
    card: Server,
    draft: ServiceDraft | null,
    previous: Server = prior,
    old: ServiceDraft | null = oldDraft,
  ) => matchesServiceProof(previous, card, old, draft, proof);
  expect(matches(next, newDraft)).toBe(true);
  for (const card of [
    { ...next, id: "42" },
    { ...next, name: "Other" },
    { ...next, host: "127.0.0.2" },
    { ...next, port: 22 },
    { ...next, inventory_only: false },
    { ...next, status: "host_key_mismatch" as const },
    { ...next, endpoint_revision: revision },
    { ...next, endpoint_revision: "bad" },
    { ...next, host_key: undefined },
    {
      ...next,
      host_key: {
        ...prior.host_key!,
        fingerprint: "SHA256:" + "B".repeat(42) + "A",
      },
    },
    { ...next, host_key: { ...prior.host_key!, key_type: "ssh-rsa" } },
    {
      ...next,
      host_key: { ...prior.host_key!, pinned_at: "2026-02-02T10:00:00Z" },
    },
  ])
    expect(matches(card, newDraft)).toBe(false);
  for (const draft of [
    null,
    { ...newDraft, state: "absent" as const },
    { ...newDraft, endpoint_revision: revision },
    { ...newDraft, fingerprint: "different" },
    { ...newDraft, public_key: "different" },
    { ...newDraft, created_at: "2026-02-02T00:00:00Z" },
    { ...newDraft, last_proof: null },
    { ...newDraft, last_proof: { ...proof, outcome: "unconfirmed" as const } },
    {
      ...newDraft,
      last_proof: { ...proof, checked_at: "2026-03-01T10:00:00.123456780Z" },
    },
  ])
    expect(matches(next, draft)).toBe(false);
  expect(matches(next, newDraft, { ...prior, inventory_only: false })).toBe(
    false,
  );
  expect(
    matches(next, newDraft, { ...prior, status: "host_key_mismatch" }),
  ).toBe(false);
  expect(matches(next, newDraft, { ...prior, endpoint_revision: "" })).toBe(
    false,
  );
  expect(matches(next, newDraft, prior, { ...oldDraft, state: "absent" })).toBe(
    false,
  );
  expect(matches(next, newDraft, { ...prior, host_key: undefined })).toBe(
    false,
  );
  expect(matches(next, newDraft, prior, null)).toBe(false);
  expect(
    matches(next, newDraft, prior, { ...oldDraft, proof_available: false }),
  ).toBe(false);
  expect(
    matches(next, newDraft, prior, {
      ...oldDraft,
      endpoint_revision: "c".repeat(64),
    }),
  ).toBe(false);
});
