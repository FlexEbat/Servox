import { describe, expect, it } from "vitest";
import { APIError } from "../../lib/api";
import {
  blankFilters,
  catalogQuery,
  countries,
  draftFrom,
  validateDraft,
  changes,
  durationISO,
  validHost,
  routeID,
  issue,
  groupName,
  statusText,
  recordedStatuses,
  storedStatus,
  selectedOnPage,
} from "./model";

describe("offline catalog values", () => {
  it("only recognizes decimal card routes, and only sends populated API filters", () => {
    for (const s of ["/servers/1", "/servers/9223372036854775807"])
      expect(routeID(s)).toBe(s.slice(9));
    for (const s of [
      "/servers",
      "/servers/0",
      "/servers/01",
      "/servers/new",
      "/servers/2/other",
    ])
      expect(routeID(s)).toBe("");
    expect([...catalogQuery(blankFilters(), 1).entries()]).toEqual([
      ["page", "1"],
      ["limit", "20"],
    ]);
    const q = catalogQuery(
      {
        ...blankFilters(),
        q: "%_ядро",
        group_id: "2",
        country: "NL",
        tag: "core",
        status: "offline",
      },
      2,
    );
    expect(q.get("q")).toBe("%_ядро");
    expect(q.get("page")).toBe("2");
    expect(q.get("status")).toBe("offline");
    expect(selectedOnPage(["1", "2"], ["2", "3"], true)).toEqual([
      "1",
      "2",
      "3",
    ]);
    expect(selectedOnPage(["1", "2"], ["2", "3"], false)).toEqual(["1"]);
  });
  it("validates Unicode catalog names locally, including IDNA byte limits and hidden input", () => {
    const label = "é".repeat(57),
      nfdLabel = "e\u0301".repeat(57);
    const longest = [label, label, label, "a".repeat(61)].join(".");
    for (const host of [
      "bücher.example",
      "Bu\u0308cher.example",
      "BÜCHER.example.",
      "  Bücher.example  ",
      "xn--bcher-kva.example",
      "учёт.example",
      "bücher。example",
      "node.123",
      "0123.example",
      "a".repeat(63) + ".example",
      label + ".example",
      longest,
      [nfdLabel, nfdLabel, nfdLabel, "a".repeat(61)].join("."),
    ]) {
      expect(validHost(host), host).toBe(true);
    }
    for (const host of [
      "a".repeat(64) + ".example",
      "é".repeat(58) + ".example",
      longest + "a",
      "-bücher.example",
      "bücher-.example",
      "ab--cd.example",
      "xn--a.example",
      "xn--.example",
      "x..example",
      "x.example..",
      "db_name.example",
      "０.１.２.３",
      "127.1",
      "01.2.3.4",
      "bücher.example:22",
      "foo://bücher.example",
      "user@bücher.example",
      "bücher.example/path",
      "bücher.example?x",
      "bücher.example#z",
      "fe80::1%net",
      "[2001:db8::1]:22",
    ]) {
      expect(validHost(host), host).toBe(false);
    }
    for (const c of [
      "\u0000",
      "\u0009",
      "\u00ad",
      "\u200b",
      "\u200d",
      "\u2066",
      "\u202e",
      "\u034f",
      "\ufe0f",
      "\ufeff",
    ]) {
      for (const host of [
        c + "bücher.example",
        "bü" + c + "cher.example",
        "bücher.example" + c,
      ]) {
        expect(validHost(host)).toBe(false);
        expect(
          validateDraft({ ...draftFrom(), name: "Тест", host }),
        ).toMatchObject({ field: "host" });
      }
    }
    const original = " Bu\u0308cher.example ";
    expect(
      validateDraft({ ...draftFrom(), name: "Тест", host: original }),
    ).toMatchObject({ value: { host: original.trim() } });
  });
  it("keeps literal addresses offline; accepts assigned countries and canonicalizes form values", () => {
    expect(countries).toHaveLength(249);
    expect(new Set(countries).size).toBe(249);
    for (const h of [
      "site.example.invalid",
      "192.0.2.1",
      "2001:db8::1",
      "[2001:db8::1]",
      "node",
      "host-name.",
    ])
      expect(validHost(h)).toBe(true);
    for (const h of [
      "",
      " ",
      "https://example.invalid",
      "host:123",
      "a/b",
      "a@b",
      "2001:db8::1%net",
      "[2001:db8::1]:22",
      "a..b",
      "-bad",
      "999.1.1.1",
      "[broken]",
      "a".repeat(254),
    ])
      expect(validHost(h)).toBe(false);
    const raw = {
      ...draftFrom(),
      name: " Каталог ",
      host: "demo.invalid",
      port: "2200",
      country: "NL",
      tags: "core, lab\ncore",
      group_id: "1",
      description: "Заметка",
    };
    const r = validateDraft(raw);
    expect(r).toEqual({
      value: {
        name: "Каталог",
        host: "demo.invalid",
        port: 2200,
        country: "NL",
        tags: ["core", "lab"],
        group_id: "1",
        description: "Заметка",
      },
    });
    if (!("value" in r)) throw Error();
    expect(changes(r.value, r.value)).toEqual({});
    expect(
      changes({ ...r.value, group_id: null, tags: [], country: "" }, r.value),
    ).toEqual({ country: "", group_id: null, tags: [] });
    expect(changes(r.value)).toEqual(r.value);
    const server = {
      ...r.value,
      id: "20",
      status: "unknown" as const,
      maintenance_until: null,
      inventory_only: true,
    };
    expect(draftFrom(server)).toEqual({
      ...raw,
      name: "Каталог",
      tags: "core, lab",
    });
    expect(draftFrom({ ...server, group_id: null }).group_id).toBe("");
    for (const [key, value] of [
      ["name", " "],
      ["name", "a".repeat(65)],
      ["name", "a\u0007"],
      ["host", "x/y"],
      ["port", "0"],
      ["port", "65536"],
      ["port", "1.5"],
      ["country", "ZZ"],
      ["description", "abc\u0000"],
      ["description", "a".repeat(501)],
      ["tags", "Upper"],
      ["tags", "a".repeat(33)],
      ["tags", Array.from({ length: 21 }, (_, i) => "t" + i).join(",")],
      ["group_id", "0"],
    ]) {
      expect(validateDraft({ ...raw, [key]: value })).toMatchObject({
        field: key,
      });
    }
  });
  it("keeps errors localized and maintenance strictly in its window", () => {
    const now = Date.parse("2030-01-01T12:00Z");
    expect(durationISO("2030-01-01T12:01Z", now)).toBe(
      "2030-01-01T12:01:00.000Z",
    );
    for (const s of ["", "invalid", "2030-01-01T12:00Z", "2030-02-01T12:00Z"])
      expect(durationISO(s, now)).toBe("");
    expect(groupName(null, [])).toBe("Без секции");
    expect(groupName("4", [])).toContain("4");
    expect(groupName("4", [{ id: "4", name: "Тест", position: 0 }])).toBe(
      "Тест",
    );
    expect(statusText("offline")).toContain("пометка");
    expect(statusText("host_key_mismatch")).toContain("ключ узла изменился");
    expect(statusText("unknown")).toContain("не проверялась");
    const error = (c: string, f = "") =>
      new APIError(400, {
        error: { code: c, field: f },
        request_id: "fixture",
      });
    expect(issue(error("name_taken", "name"))).toEqual({
      field: "name",
      text: "Название уже используется",
    });
    expect(
      issue(error("description_invalid", "description")).text,
    ).not.toContain("description");
    expect(issue(error("port_out_of_range")).text).toContain("Порт");
    expect(issue(error("tag_invalid", "tags")).field).toBe("tags");
    expect(issue(error("server_busy")).text).not.toBe("");
    expect(issue(error("bad_detail", "secret_detail")).text).not.toContain(
      "detail",
    );
    expect(issue(null).field).toBe("");
  });
});

it("BUG-38: normalizes catalog names before counting but preserves valid free text", () => {
  const base = {
    ...draftFrom(),
    name: "  " + "e\u0301".repeat(64) + "  ",
    host: "node.invalid",
    description: "  e\u0301\r\n\tline\r  ",
  };
  const result = validateDraft(base);
  expect(result).toHaveProperty("value");
  if (!("value" in result)) throw Error();
  expect(result.value.name).toBe("é".repeat(64));
  for (const name of ["a\nb", "a\tb"]) {
    expect(validateDraft({ ...base, name })).toMatchObject({ field: "name" });
  }
  expect(validateDraft({ ...base, name: "\t x \n" })).toHaveProperty(
    "value.name",
    "x",
  );
  expect(result.value.description).toBe("  e\u0301\n\tline\n  ");
  for (const character of [
    "\u0000",
    "\u0007",
    "\u001b",
    "\u007f",
    "\u009b",
    "\u202e",
  ]) {
    expect(
      validateDraft({ ...base, description: "a" + character + "b" }),
    ).toMatchObject({ field: "description" });
    expect(
      validateDraft({ ...base, name: "a" + character + "b" }),
    ).toMatchObject({ field: "name" });
  }
  expect(
    validateDraft({ ...base, description: "\r\n".repeat(500) }),
  ).toHaveProperty("value");
  expect(
    validateDraft({ ...base, description: "e\u0301".repeat(251) }),
  ).toMatchObject({ field: "description" });
});

it("only names assigned historical statuses and never labels a local card online", () => {
  for (const status of recordedStatuses) {
    expect(storedStatus(status, false)).toBe(status);
    expect(statusText(status, true)).toContain("Сохранённая пометка:");
  }
  for (const status of ["online", "provisioning", "error", "auth_failed"])
    expect(storedStatus(status, true)).toBe("unknown");
  expect(storedStatus(null, false)).toBe("unknown");
  expect(storedStatus("unexpected", true)).toBe("unknown");
});
