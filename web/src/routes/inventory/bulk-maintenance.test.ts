import { expect, it } from "vitest";
import { api, APIError } from "../../lib/api";
import {
  selectedPageIDs,
  reviewCard,
  bulkPayload,
  bulkCompleted,
  bulkFault,
} from "./bulk-maintenance";
const a = {
  id: "41",
  name: "Sample A",
  host: "sample-a.example.invalid",
  port: 22,
  inventory_only: true,
  maintenance_until: null,
  endpoint_revision: "a".repeat(64),
  group_id: null,
  country: "",
  description: "",
  tags: [],
  status: "unknown",
};
const b = {
  ...a,
  id: "42",
  name: "Sample B",
  host: "sample-b.example.invalid",
  port: 2208,
  endpoint_revision: "b".repeat(64),
  maintenance_until: "2026-01-02T10:00:00Z",
};
it("accepts only a unique bounded page-local selection and never skips an archived row", () => {
  expect(selectedPageIDs([a, b], ["42", "41"])).toEqual(["41", "42"]);
  expect(selectedPageIDs([a, b], ["42"])).toEqual(["42"]);
  for (const [items, ids] of [
    [[a, b], []],
    [
      [a, b],
      ["41", "41"],
    ],
    [[a, b], ["43"]],
    [
      [a, { ...b, inventory_only: false }],
      ["41", "42"],
    ],
    [[a, b], ["0"]],
    [[a, b], ["01"]],
    [[a, b], ["1000000000000000"]],
    [[a, a], ["41"]],
    [
      Array.from({ length: 21 }, (_, i) => ({ ...a, id: String(i + 1) })),
      Array.from({ length: 21 }, (_, i) => String(i + 1)),
    ],
  ] as const)
    expect(selectedPageIDs(items, ids)).toBeNull();
  expect(
    selectedPageIDs([{ ...a, id: "999999999999999" }], ["999999999999999"]),
  ).toEqual(["999999999999999"]);
});
it("reviews exactly one authoritative local snapshot and retains only bounded presentation data", () => {
  expect(reviewCard({ ...a, private_key: "PRIVATE-DIAGNOSTIC" }, "41")).toEqual(
    {
      id: a.id,
      name: a.name,
      host: a.host,
      port: a.port,
      maintenance_until: null,
      endpoint_revision: a.endpoint_revision,
    },
  );
  expect(reviewCard(b, "42")?.maintenance_until).toBe(b.maintenance_until);
  for (const raw of [
    null,
    undefined,
    [],
    4,
    {},
    { ...a, id: "42" },
    { ...a, inventory_only: false },
    { ...a, endpoint_revision: "bad" },
    { ...a, name: "" },
    { ...a, name: "\u202ehidden" },
    { ...a, name: "a".repeat(65) },
    { ...a, host: "https://sample.invalid" },
    { ...a, host: "" },
    { ...a, port: 0 },
    { ...a, port: 65536 },
    { ...a, port: 22.5 },
    { ...a, maintenance_until: "PRIVATE-DIAGNOSTIC" },
    { ...a, maintenance_until: undefined },
  ])
    expect(reviewCard(raw, "41")).toBeNull();
  expect(reviewCard(a, "0")).toBeNull();
});
it("builds only the exact complete set/clear payload after an explicit valid date and selection", () => {
  const targets = [reviewCard(a, "41")!, reviewCard(b, "42")!];
  const now = Date.parse("2026-01-01T10:00:00Z"),
    until = "2026-01-02T12:00:00Z";
  const expected = [
    { server_id: "41", endpoint_revision: a.endpoint_revision },
    { server_id: "42", endpoint_revision: b.endpoint_revision },
  ];
  expect(bulkPayload(targets, "set", until, now)).toEqual({
    targets: expected,
    until: "2026-01-02T12:00:00.000Z",
  });
  expect(bulkPayload(targets, "clear", "", now)).toEqual({
    targets: expected,
    until: null,
  });
  for (const result of [
    bulkPayload([], "clear", "", now),
    bulkPayload([targets[0], targets[0]], "clear", "", now),
    bulkPayload([{ ...targets[0], id: "0" }], "clear", "", now),
    bulkPayload(
      [{ ...targets[0], endpoint_revision: "bad" }],
      "clear",
      "",
      now,
    ),
    bulkPayload(targets, "", "", now),
    bulkPayload(targets, "set", "", now),
    bulkPayload(targets, "set", "2026-01-01T09:00:00Z", now),
    bulkPayload(targets, "set", "2026-02-02T12:00:00Z", now),
    bulkPayload(
      Array.from({ length: 21 }, (_, i) => ({
        ...targets[0],
        id: String(i + 1),
      })),
      "clear",
      "",
      now,
    ),
  ])
    expect(result).toBeNull();
});
it("only confirms a complete unique closed response for the requested deadline", () => {
  const targets = [reviewCard(a, "41")!, reviewCard(b, "42")!],
    until = "2026-01-02T12:00:00.000Z";
  const clean = <T extends { endpoint_revision: string }>({
    endpoint_revision: _,
    ...v
  }: T) => v;
  const first = { ...clean(a), maintenance_until: "2026-01-02T12:00:00Z" },
    second = { ...clean(b), maintenance_until: "2026-01-02T12:00:00Z" };
  expect(
    bulkCompleted({ items: [second, first], total: 2 }, targets, until),
  ).toBe(true);
  expect(
    bulkCompleted(
      {
        items: [
          { ...first, maintenance_until: null },
          { ...second, maintenance_until: null },
        ],
        total: 2,
      },
      targets,
      null,
    ),
  ).toBe(true);
  expect(
    bulkCompleted(
      {
        items: [
          { ...first, maintenance_until: "2026-01-02T13:00:00+01:00" },
          second,
        ],
        total: 2,
      },
      targets,
      until,
    ),
  ).toBe(true);
  for (const raw of [
    null,
    [],
    {},
    { items: [first, second], total: 1 },
    { items: [first], total: 2 },
    { items: [first, first], total: 2 },
    { items: [first, { ...second, id: "43" }], total: 2 },
    { items: [first, { ...second, inventory_only: false }], total: 2 },
    { items: [first, { ...second, maintenance_until: null }], total: 2 },
    {
      items: [
        first,
        { ...second, maintenance_until: "2026-01-02T12:00:00.000000001Z" },
      ],
      total: 2,
    },
    { items: [first, { ...second, name: "Other" }], total: 2 },
    { items: [first, { ...second, host: "other.example.invalid" }], total: 2 },
    { items: [first, { ...second, port: 22 }], total: 2 },
    { items: [first, { ...second, group_id: 0 }], total: 2 },
    { items: [first, { ...second, country: 5 }], total: 2 },
    { items: [first, { ...second, description: null }], total: 2 },
    { items: [first, { ...second, tags: null }], total: 2 },
    { items: [first, { ...second, tags: [7] }], total: 2 },
    { items: [first, { ...second, status: "online" }], total: 2 },
    {
      items: [first, { ...second, private_key: "PRIVATE-DIAGNOSTIC" }],
      total: 2,
    },
    { items: [first, second], total: 2, extra: true },
  ])
    expect(bulkCompleted(raw, targets, until)).toBe(false);
  expect(
    bulkCompleted({ items: [first, second], total: 2 }, targets, null),
  ).toBe(false);
  expect(
    bulkCompleted({ items: [first, second], total: 2 }, targets, "bad"),
  ).toBe(false);
});
it("rejects noncanonical ID suffixes and normalized calendar dates", () => {
  for (const suffix of ["\n", "\r", "\u2028", "\u2029"]) {
    const id = a.id + suffix;
    expect(selectedPageIDs([{ ...a, id }], [id])).toBeNull();
  }
  for (const maintenance_until of [
    "2026-02-29T10:00:00Z",
    "2024-02-30T10:00:00Z",
    "2026-04-31T10:00:00Z",
    "2026-01-02T24:00:00Z",
    "2026-01-02T10:00:00Z\u2028",
    "2026-01-02T10:00:00Z\u2029",
  ])
    expect(reviewCard({ ...a, maintenance_until }, a.id)).toBeNull();
  for (const maintenance_until of [
    "2024-02-29T23:59:59.123456789Z",
    "2000-02-29T12:00:00+01:30",
    "0000-02-29T00:00:00Z",
  ])
    expect(
      reviewCard({ ...a, maintenance_until }, a.id)?.maintenance_until,
    ).toBe(maintenance_until);
  expect(
    reviewCard({ ...a, maintenance_until: "1900-02-29T00:00:00Z" }, a.id),
  ).toBeNull();
  const { endpoint_revision: _, ...row } = a;
  expect(
    bulkCompleted(
      {
        items: [{ ...row, maintenance_until: "2026-02-31T10:00:00Z" }],
        total: 1,
      },
      [reviewCard(a, a.id)!],
      "2026-03-03T10:00:00.000Z",
    ),
  ).toBe(false);
});
it("only shows fixed safe outcome categories", () => {
  const err = (status: number, code: string) =>
    new APIError(
      status,
      {
        error: { code, field: "PRIVATE" },
        request_id: "PRIVATE",
      },
      true,
    );
  expect(bulkFault(err(409, "conflict_state"))).toBe("bulkStale");
  expect(bulkFault(err(400, "invalid_json"))).toBe("bulkRejected");
  expect(bulkFault(err(400, "until_invalid"))).toBe("bulkRejected");
  expect(bulkFault(err(401, "unauthenticated"))).toBe("bulkRejected");
  expect(bulkFault(err(403, "forbidden"))).toBe("bulkRejected");
  expect(bulkFault(err(500, "conflict_state"))).toBe("bulkUncertain");
  expect(bulkFault(Error("PRIVATE"))).toBe("bulkUncertain");
  expect(
    bulkFault(
      new APIError(400, {
        error: { code: "invalid_json", field: "targets" },
        request_id: "header-only",
      }),
    ),
  ).toBe("bulkUncertain");
});

it("BUG-55: only a complete correlated JSON rejection proves the batch failed", async () => {
  const envelope = {
    error: { code: "invalid_json", field: "targets" },
    request_id: "sample",
  };
  const classify = async (
    body: string,
    status = 400,
    contentType = "application/json; charset=utf-8",
    requestID = "sample",
  ) => {
    try {
      await api(
        "/servers/maintenance",
        { method: "PUT" },
        async () =>
          new Response(body, {
            status,
            headers: { "Content-Type": contentType, "X-Request-ID": requestID },
          }),
      );
      throw Error("fixture expected a failure");
    } catch (e) {
      expect(e).toBeInstanceOf(APIError);
      return bulkFault(e);
    }
  };
  expect(await classify(JSON.stringify(envelope))).toBe("bulkRejected");
  for (const [body, type, header] of [
    ["<html>intermediary failure</html>", "text/html", "sample"],
    ["{broken json", "application/json", "sample"],
    ["", "application/json", "sample"],
    [
      JSON.stringify({ ...envelope, extra: true }),
      "application/json",
      "sample",
    ],
    [
      JSON.stringify({
        ...envelope,
        error: { ...envelope.error, extra: true },
      }),
      "application/json",
      "sample",
    ],
    [JSON.stringify({ ...envelope, request_id: "" }), "application/json", ""],
    [JSON.stringify(envelope), "application/json", "different"],
    [JSON.stringify(envelope), "application/json", ""],
    [JSON.stringify(envelope), "text/html", "sample"],
    [
      JSON.stringify({ error: { code: "invalid_json" }, request_id: "sample" }),
      "application/json",
      "sample",
    ],
  ])
    expect(await classify(body, 400, type, header)).toBe("bulkUncertain");
  expect(await classify(JSON.stringify(envelope), 500)).toBe("bulkUncertain");
  expect(
    await classify(
      JSON.stringify({
        ...envelope,
        error: { code: "conflict_state", field: "" },
      }),
      409,
    ),
  ).toBe("bulkStale");
  expect(
    await classify(
      JSON.stringify({
        ...envelope,
        error: { code: "conflict_state", field: "" },
      }),
      409,
      "application/json",
      "different",
    ),
  ).toBe("bulkUncertain");
});
