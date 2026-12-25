import { expect, it } from "vitest";
import { APIError } from "../../lib/api";
import {
  recordedFacts,
  recordedFactsTime,
  factsObservation,
  matchesFactsObservation,
  recordedAccessCheck,
  keyObservation,
  keyObservations,
  inspectionFault,
  detailCard,
  recordedInstant,
  endpointRevision,
  storedHostKey,
  pinProposal,
  recordedTopology,
  topologyLabel,
  topologyStates,
} from "./detail-data";
it("only displays allowlisted and bounded recorded values with no control or free text", () => {
  const none = { os_id: "", os_version: "", kernel: "", arch: "" };
  for (const v of [
    undefined,
    null,
    5,
    [],
    {},
    {
      os_id: "secret.raw",
      os_version: "v12",
      kernel: "bad <value>",
      arch: "amd64\n",
      last_error: "not public",
    },
  ])
    expect(recordedFacts(v)).toEqual(none);
  const facts = {
    os_id: "debian",
    os_version: "12.4",
    kernel: "6.1.0-21-amd64",
    arch: "x86_64",
  };
  expect(recordedFacts({ ...facts, hidden: "do not render" })).toEqual(facts);
  expect(
    recordedFacts({
      os_id: "debian",
      os_version: [],
      kernel: "1.2\n",
      arch: "x86_64\u202e",
    }),
  ).toEqual({ ...none, os_id: "debian" });
  expect(
    recordedFacts({
      os_id: "a".repeat(33),
      os_version: "1".repeat(33),
      kernel: "1.2-" + "a".repeat(65),
      arch: "b".repeat(33),
    }),
  ).toEqual(none);
});
it("only projects a recognized key type and a canonical unpadded SHA256 fingerprint", () => {
  const good = {
    key_type: "ssh-ed25519",
    fingerprint: "SHA256:" + "A".repeat(43),
  };
  for (const key_type of [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
  ])
    expect(keyObservation({ ...good, key_type, notes: "ignored" })).toEqual({
      ...good,
      key_type,
    });
  for (const v of [
    undefined,
    null,
    [],
    1,
    {},
    { ...good, key_type: "ssh-unknown" },
    { ...good, fingerprint: 7 },
    { ...good, fingerprint: good.fingerprint + "=" },
    { ...good, fingerprint: good.fingerprint.slice(0, -1) + "B" },
    { ...good, fingerprint: good.fingerprint.slice(0, -1) + "\n" },
    { ...good, fingerprint: "raw server error" },
  ])
    expect(keyObservation(v)).toBeNull();
});
it("only exposes fixed failure text for known code/status pairs", () => {
  const known = [
    [400, "invalid_json"],
    [400, "server_id_invalid"],
    [401, "unauthenticated"],
    [403, "forbidden"],
    [403, "step_up_required"],
    [403, "outbound_denied"],
    [404, "not_found"],
    [409, "conflict_state"],
    [429, "rate_limited"],
    [502, "hostkey_check_failed"],
  ] as const;
  for (const [status, code] of known) {
    const e = new APIError(status, {
      error: { code, field: "hidden-field" },
      request_id: "hidden-id",
    });
    expect(inspectionFault(e)).not.toBe("keyGenericError");
  }
  for (const e of [
    new Error("raw error"),
    new APIError(500, {
      error: { code: "outbound_denied", field: "secret" },
      request_id: "not public",
    }),
    new APIError(404, {
      error: { code: "not for display", field: "" },
      request_id: "",
    }),
  ])
    expect(inspectionFault(e)).toBe("keyGenericError");
});

it("keeps historical facts on narrow mutation replies but discards unexpected properties and malformed timestamps", () => {
  const core = {
      id: "41",
      name: "Тест",
      host: "127.0.0.1",
      port: 22,
      group_id: null,
      country: "",
      description: "",
      tags: [],
      status: "unknown" as const,
      maintenance_until: null,
      inventory_only: true,
    },
    facts = {
      os_id: "debian",
      os_version: "12",
      kernel: "6.1",
      arch: "x86_64",
    };
  const initial = detailCard({ ...core, recorded_facts: facts });
  expect(initial.recorded_facts).toEqual(facts);
  const extra = {
    ...core,
    status: "offline" as const,
    inventory_only: false,
    last_error: "do not retain",
    credentials: "do not retain",
  };
  expect(detailCard(extra, initial.recorded_facts)).toEqual({
    ...core,
    status: "offline",
    inventory_only: false,
    recorded_facts: facts,
    endpoint_revision: "",
  });
  for (const v of [
    "2030-01-03T08:30:00Z",
    "2030-01-03T08:30:00.123456789+00:00",
  ])
    expect(recordedInstant(v)).toBe(v);
  for (const v of [
    undefined,
    null,
    "raw",
    "2030-55-03T08:30:00Z",
    "2030-01-03T08:30:00Z\n",
    "x".repeat(36),
  ])
    expect(recordedInstant(v)).toBe("");
});

it("uses only a strict revision from the current local DTO, never a previous snapshot", () => {
  const revision = "0123456789abcdef".repeat(4);
  expect(endpointRevision(revision)).toBe(revision);
  for (const v of [
    undefined,
    null,
    123,
    {},
    [],
    "",
    "A".repeat(64),
    "a".repeat(63),
    "b".repeat(65),
    revision + "\n",
    revision.slice(0, 63) + "\n",
    " " + revision.slice(1),
  ])
    expect(endpointRevision(v)).toBe("");
  const card = {
    id: "41",
    name: "Sample",
    host: "127.0.0.1",
    port: 2207,
    group_id: null,
    country: "",
    description: "",
    tags: [],
    status: "unknown" as const,
    maintenance_until: null,
    inventory_only: true,
  };
  expect(
    detailCard({ ...card, endpoint_revision: revision }).endpoint_revision,
  ).toBe(revision);
  expect(
    detailCard({ ...card, inventory_only: false, endpoint_revision: revision })
      .endpoint_revision,
  ).toBe("");
  expect(detailCard(card).endpoint_revision).toBe("");
  expect(
    detailCard({ ...card, endpoint_revision: "malformed" }).endpoint_revision,
  ).toBe("");
});

it("rejects malformed or unavailable stored trust and only proposes a different independently confirmed canonical observation", () => {
  const now = "2026-01-01T00:00:00Z",
    observation = {
      fingerprint: "SHA256:" + "A".repeat(43),
      key_type: "ssh-ed25519",
    },
    old = { fingerprint: "", key_type: "", pinned_at: "" };
  const rev = "a".repeat(64),
    pin = { ...observation, pinned_at: now };
  expect(storedHostKey(old)).toEqual(old);
  const card = {
    id: "41",
    name: "Sample",
    host: "127.0.0.1",
    port: 22,
    group_id: null,
    country: "",
    description: "",
    tags: [],
    status: "host_key_mismatch" as const,
    maintenance_until: null,
    inventory_only: true,
    endpoint_revision: rev,
    host_key: pin,
  };
  expect(detailCard(card).host_key).toEqual(pin);
  expect(detailCard(card).status).toBe("host_key_mismatch");
  expect(
    detailCard({ ...card, inventory_only: false }).host_key,
  ).toBeUndefined();
  expect(detailCard({ ...card, host_key: undefined }).host_key).toBeUndefined();

  expect(storedHostKey({ ...pin, raw: "ignored" })).toEqual(pin);
  for (const input of [
    undefined,
    null,
    {},
    [],
    { ...pin, pinned_at: "" },
    { ...pin, key_type: "raw" },
    { ...old, pinned_at: now },
    { ...pin, fingerprint: "PRIVATE" },
    { ...pin, pinned_at: "n/a" },
  ])
    expect(storedHostKey(input)).toBeUndefined();
  expect(pinProposal(rev, old, observation, observation.fingerprint)).toEqual({
    endpoint_revision: rev,
    ...observation,
    previous_fingerprint: "",
    previous_key_type: "",
  });
  const previous = { ...pin, fingerprint: "SHA256:" + "B".repeat(42) + "A" };
  expect(
    pinProposal(rev, previous, observation, observation.fingerprint),
  ).toEqual({
    endpoint_revision: rev,
    ...observation,
    previous_fingerprint: previous.fingerprint,
    previous_key_type: previous.key_type,
  });
  for (const result of [
    pinProposal("", old, observation, observation.fingerprint),
    pinProposal(rev, undefined, observation, observation.fingerprint),
    pinProposal(rev, pin, observation, observation.fingerprint),
    pinProposal(rev, old, null, ""),
    pinProposal(rev, old, observation, observation.fingerprint + " "),
  ])
    expect(result).toBeNull();
});

it("only displays bounded recorded topology and ignores opaque diagnostic fields", () => {
  for (const topology_state of topologyStates) {
    const valid = { jump_server_id: "42", topology_state, dependent_count: 2 };
    expect(recordedTopology({ ...valid, error: "not rendered" })).toEqual(
      valid,
    );
    expect(topologyLabel(topology_state)).toBeTruthy();
  }
  expect(
    recordedTopology({
      jump_server_id: null,
      topology_state: "direct",
      dependent_count: 0,
    }),
  ).toEqual({
    jump_server_id: null,
    topology_state: "direct",
    dependent_count: 0,
  });
  for (const v of [
    undefined,
    null,
    {},
    [],
    { jump_server_id: "0", topology_state: "direct", dependent_count: 0 },
    { jump_server_id: 42, topology_state: "direct", dependent_count: 0 },
    { jump_server_id: "42\n", topology_state: "direct", dependent_count: 0 },
    { jump_server_id: null, topology_state: "unsupported", dependent_count: 0 },
    { jump_server_id: null, topology_state: "direct", dependent_count: -1 },
    { jump_server_id: null, topology_state: "direct", dependent_count: 1.2 },
    { jump_server_id: null, topology_state: "direct", dependent_count: "2" },
  ])
    expect(recordedTopology(v)).toBeUndefined();
  const a = {
    id: "42",
    name: "Sample",
    host: "sample.invalid",
    port: 22,
    group_id: null,
    country: "",
    description: "",
    tags: [],
    status: "online" as const,
    maintenance_until: null,
    inventory_only: false,
    jump_topology: {
      jump_server_id: null,
      topology_state: "direct" as const,
      dependent_count: 0,
    },
  };
  expect(detailCard(a).jump_topology).toEqual(a.jump_topology);
  expect(detailCard(a).status).toBe("online");
  expect(detailCard({ ...a, inventory_only: true }).status).toBe("unknown");
});

it("requires a complete ordered list of unique supported key types matching the advertised preferred key", () => {
  const types = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
  ];
  const keys = types.map((key_type, i) => ({
    key_type,
    fingerprint: "SHA256:" + String.fromCharCode(65 + i).repeat(42) + "A",
  }));
  const first = keys[0];
  expect(keyObservations({ ...first, keys: [first] })).toEqual([first]);
  expect(
    keyObservations({
      ...first,
      keys: keys.map((k) => ({ ...k, opaque: "not rendered" })),
      raw: "not rendered",
    }),
  ).toEqual(keys);
  expect(keyObservations({ ...keys[2], keys: [keys[2], keys[4]] })).toEqual([
    keys[2],
    keys[4],
  ]);
  for (const invalid of [
    undefined,
    null,
    [],
    5,
    {},
    first,
    { ...first, keys: null },
    { ...first, keys: [] },
    { ...first, keys: "not-array" },
    { ...first, keys: [...keys, first] },
    { ...first, keys: [first, first] },
    { ...first, keys: [first, { ...first, fingerprint: keys[1].fingerprint }] },
    { ...first, keys: [first, { ...keys[1], fingerprint: "raw diagnostic" }] },
    { ...first, keys: [first, { ...keys[1], key_type: "ssh-unknown" }] },
    { ...first, keys: [first, null] },
    { ...first, keys: [first, keys[3], keys[2]] },
    { ...keys[1], keys: [first, keys[1]] },
    { ...first, fingerprint: keys[1].fingerprint, keys: [first] },
    { ...first, fingerprint: 17, keys: [first] },
  ])
    expect(keyObservations(invalid)).toBeNull();
});

it("accepts only fixed historical access outcomes with canonical UTC instants", () => {
  const at = "2026-02-01T10:00:00.000000000Z";
  for (const state of ["verified", "unconfirmed"]) {
    expect(recordedAccessCheck({ state, at, private: "ignored" })).toEqual({
      state,
      at,
    });
  }
  for (const invalid of [
    undefined,
    null,
    [],
    {},
    { state: "auth_failed", at },
    { state: "verified", at: "" },
    { state: "verified", at: "0000-01-01T10:00:00.000000000Z" },
    { state: "verified", at: "2026-02-01T10:00:00Z" },
    { state: "verified", at: "2026-02-31T10:00:00.000000000Z" },
    { state: "verified", at: "2026-02-01T10:00:00.000000000+00:00" },
  ]) {
    expect(recordedAccessCheck(invalid)).toBeUndefined();
  }
  const card = {
    id: "41",
    name: "Sample",
    host: "127.0.0.1",
    port: 22,
    group_id: null,
    country: "",
    description: "",
    tags: [],
    status: "unknown" as const,
    maintenance_until: null,
    inventory_only: true,
    endpoint_revision: "a".repeat(64),
    host_key: {
      fingerprint: "SHA256:" + "A".repeat(43),
      key_type: "ssh-ed25519",
      pinned_at: at,
    },
    last_access_check: { state: "verified" as const, at },
  };
  expect(detailCard(card).last_access_check).toEqual({ state: "verified", at });
  for (const endpoint_revision of ["", "invalid", undefined])
    expect(
      detailCard({ ...card, endpoint_revision }).last_access_check,
    ).toBeUndefined();
  expect(
    detailCard({ ...card, inventory_only: false }).last_access_check,
  ).toBeUndefined();
  expect(
    detailCard({ ...card, host_key: undefined }).last_access_check,
  ).toBeUndefined();
  expect(
    detailCard({ ...card, last_access_check: undefined }).last_access_check,
  ).toBeUndefined();
});

it("accepts only canonical valid UTC observation times and exact complete public facts results", () => {
  const values = {
    os_id: "debian",
    os_version: "12.4",
    kernel: "6.1.0-21-amd64",
    arch: "x86_64",
  };
  for (const at of [
    "2026-02-01T10:00:00Z",
    "2024-02-29T23:59:59.123456789Z",
    "2026-02-01T10:00:00.1Z",
  ]) {
    const result = { recorded_facts: values, recorded_facts_at: at };
    expect(recordedFactsTime(at)).toBe(at);
    expect(factsObservation(result)).toEqual(result);
  }
  for (const v of [
    undefined,
    null,
    "",
    1,
    "2026-02-31T12:00:00Z",
    "2026-02-01T24:00:00Z",
    "0000-01-01T00:00:00Z",
    "2026-02-01T10:00:00+00:00",
    "2026-02-01T10:00:00Z\n",
    "2026-02-01T10:00:00Z\u2028",
    "PRIVATE-DIAGNOSTIC",
  ])
    expect(recordedFactsTime(v)).toBe("");
  const valid = {
    recorded_facts: values,
    recorded_facts_at: "2026-02-01T10:00:00Z",
  };
  for (const raw of [
    null,
    undefined,
    [],
    5,
    {},
    { ...valid, extra: "PRIVATE-DIAGNOSTIC" },
    { ...valid, recorded_facts_at: "" },
    { ...valid, recorded_facts: { ...values, raw: "PRIVATE-DIAGNOSTIC" } },
    { ...valid, recorded_facts: { ...values, kernel: "" } },
    { ...valid, recorded_facts: { ...values, os_id: "raw" } },
    { ...valid, recorded_facts: { os_id: "debian", arch: "x86_64" } },
    { ...valid, recorded_facts: null },
  ])
    expect(factsObservation(raw)).toBeNull();
  const card = {
    id: "41",
    name: "Sample",
    host: "127.0.0.1",
    port: 22,
    group_id: null,
    country: "",
    description: "",
    tags: [],
    status: "unknown" as const,
    maintenance_until: null,
    inventory_only: true,
    endpoint_revision: "b".repeat(64),
    host_key: {
      fingerprint: "SHA256:" + "A".repeat(43),
      key_type: "ssh-ed25519",
      pinned_at: "2026-01-01T00:00:00Z",
    },
  };
  const initial = detailCard({ ...card, ...valid, facts_available: true });
  expect(initial.recorded_facts).toEqual(values);
  expect(initial.recorded_facts_at).toBe(valid.recorded_facts_at);
  expect(initial.facts_available).toBe(true);
  expect(
    matchesFactsObservation(initial, valid, "a".repeat(64), card.host_key),
  ).toBe(true);
  expect(
    matchesFactsObservation(
      initial,
      valid,
      card.endpoint_revision,
      card.host_key,
    ),
  ).toBe(false);
  expect(
    matchesFactsObservation(
      { ...initial, endpoint_revision: "" },
      valid,
      "a".repeat(64),
      card.host_key,
    ),
  ).toBe(false);
  expect(
    matchesFactsObservation(
      { ...initial, recorded_facts_at: "" },
      valid,
      "a".repeat(64),
      card.host_key,
    ),
  ).toBe(false);
  expect(
    matchesFactsObservation(
      { ...initial, recorded_facts: { ...values, arch: "aarch64" } },
      valid,
      "a".repeat(64),
      card.host_key,
    ),
  ).toBe(false);
  expect(
    detailCard(card, initial.recorded_facts, initial.recorded_facts_at)
      .recorded_facts_at,
  ).toBeUndefined();
  expect(
    detailCard({
      ...card,
      recorded_facts: { os_id: "debian", os_version: "", kernel: "", arch: "" },
      recorded_facts_at: "",
    }).recorded_facts?.os_id,
  ).toBe("debian");
  for (const bad of [
    { ...card, ...valid, recorded_facts_at: "bad", facts_available: true },
    {
      ...card,
      ...valid,
      recorded_facts: { ...values, arch: "bad" },
      facts_available: true,
    },
    {
      ...card,
      recorded_facts_at: valid.recorded_facts_at,
      facts_available: true,
    },
  ]) {
    const projected = detailCard(bad);
    expect(
      Object.values(projected.recorded_facts ?? {}).every((v) => v === ""),
    ).toBe(true);
    expect(projected.recorded_facts_at).toBeUndefined();
    expect(projected.facts_available).toBeUndefined();
  }
  for (const v of [
    { ...card, ...valid, facts_available: false },
    { ...card, ...valid, facts_available: true, inventory_only: false },
    { ...card, ...valid, facts_available: true, endpoint_revision: "" },
    { ...card, ...valid, facts_available: true, host_key: undefined },
    {
      ...card,
      ...valid,
      facts_available: true,
      status: "host_key_mismatch" as const,
    },
  ])
    expect(detailCard(v).facts_available).toBeUndefined();
});

it("BUG-58: a timed observation requires the authoritative current pinned revision", () => {
  const fields = {
    os_id: "debian",
    os_version: "12",
    kernel: "6.1.0-42-amd64",
    arch: "x86_64",
  };
  const at = "2026-02-01T10:00:00Z";
  const base = {
    id: "41",
    name: "Fixture",
    host: "127.0.0.1",
    port: 22,
    group_id: null,
    country: "",
    description: "",
    tags: [],
    status: "unknown" as const,
    maintenance_until: null,
    inventory_only: true,
  };
  const pin = {
    fingerprint: "SHA256:" + "A".repeat(43),
    key_type: "ssh-ed25519",
    pinned_at: "2026-01-01T00:00:00Z",
  };
  const detail = {
    ...base,
    endpoint_revision: "b".repeat(64),
    host_key: pin,
    recorded_facts: fields,
    recorded_facts_at: at,
    facts_available: true,
  };
  const initial = detailCard(detail);
  expect(initial.recorded_facts_at).toBe(at);
  for (const row of [
    { ...base, status: "host_key_mismatch" as const },
    base,
    { ...base, endpoint_revision: "c".repeat(64), host_key: pin },
  ]) {
    const narrow = detailCard(
      row,
      initial.recorded_facts,
      initial.recorded_facts_at,
    );
    expect(narrow.recorded_facts_at).toBeUndefined();
    expect(narrow.recorded_facts?.kernel).toBe("");
  }
  for (const row of [
    { ...detail, endpoint_revision: "" },
    { ...detail, host_key: undefined },
    { ...detail, host_key: { fingerprint: "", key_type: "", pinned_at: "" } },
    { ...detail, status: "host_key_mismatch" as const },
    { ...detail, inventory_only: false },
  ]) {
    const projected = detailCard(row);
    expect(projected.recorded_facts_at).toBeUndefined();
    expect(projected.recorded_facts?.kernel).toBe("");
    expect(projected.facts_available).toBeUndefined();
    expect(
      matchesFactsObservation(
        row,
        { recorded_facts: fields, recorded_facts_at: at },
        "a".repeat(64),
        pin,
      ),
    ).toBe(false);
  }
  for (const prior of [
    undefined,
    { ...pin, fingerprint: "" },
    { ...pin, fingerprint: "SHA256:" + "B".repeat(43) },
    { ...pin, key_type: "ssh-rsa" },
    { ...pin, pinned_at: "2026-01-02T00:00:00Z" },
  ])
    expect(
      matchesFactsObservation(
        initial,
        { recorded_facts: fields, recorded_facts_at: at },
        "a".repeat(64),
        prior,
      ),
    ).toBe(false);
  const legacy = {
    ...base,
    inventory_only: false,
    recorded_facts: fields,
    recorded_facts_at: "",
  };
  expect(detailCard(legacy).recorded_facts).toEqual(fields);
  expect(
    detailCard({ ...base, inventory_only: false }, fields, "").recorded_facts,
  ).toEqual(fields);
});
