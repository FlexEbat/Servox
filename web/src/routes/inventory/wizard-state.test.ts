import { expect, it } from "vitest";
import { APIError } from "../../lib/api";
import {
  wizardResume,
  wizardPath,
  createdCardID,
  definiteCreateRejection,
  validWizardCard,
} from "./wizard-state";

it("resumes only a canonical local card id or an explicit uncertain creation", () => {
  expect(wizardResume("")).toEqual({ kind: "draft" });
  expect(wizardPath({ kind: "draft" })).toBe("/servers/new");
  expect(wizardPath({ kind: "saved", id: "1&next=//invalid.example" })).toBe(
    "/servers/new?pending=1",
  );
  expect(wizardPath(wizardResume("?pending=1"))).toBe("/servers/new?pending=1");
  for (const id of ["1", "42", "9223372036854775807"]) {
    expect(wizardResume("?card=" + id)).toEqual({ kind: "saved", id });
    expect(wizardPath(wizardResume("?card=" + id))).toBe(
      "/servers/new?card=" + id,
    );
  }
  for (const search of [
    "?card=0",
    "?card=01",
    "?card=-1",
    "?card=9223372036854775808",
    "?card=100000000000000000000",
    "?card=%31",
    "?card=1&card=2",
    "?card=1&pending=1",
    "?next=//invalid.example",
    "?pending=0",
    "?card=1\n",
    "?",
  ]) {
    expect(wizardResume(search)).toEqual({ kind: "uncertain" });
    expect(wizardPath(wizardResume(search))).toBe("/servers/new?pending=1");
  }
});

it("accepts only a complete valid local create result as authority to resume", () => {
  const local = {
    id: "42",
    inventory_only: true,
    name: "Fixture",
    host: "127.0.0.1",
    port: 2222,
    group_id: null,
    country: "",
    description: "",
    tags: [],
    status: "unknown",
    maintenance_until: null,
  };
  expect(createdCardID(local)).toBe("42");
  expect(
    validWizardCard({
      ...local,
      inventory_only: false,
      status: "offline",
      maintenance_until: "2026-02-01T10:00:00Z",
    }),
  ).toBe(true);
  expect(createdCardID({ ...local, group_id: "3", tags: ["a"] })).toBe("42");
  for (const v of [
    undefined,
    null,
    [],
    1,
    {},
    { id: "42", inventory_only: true },
    { ...local, inventory_only: false },
    { ...local, inventory_only: "true" },
    { ...local, name: 7 },
    { ...local, host: "https://bad.example" },
    { ...local, port: "22" },
    { ...local, status: "unrecognized" },
    { ...local, maintenance_until: 17 },
    { ...local, id: 42 },
    { ...local, id: "../42" },
    { ...local, id: "1\n" },
    { ...local, name: "" },
    { ...local, host: 5 },
    { ...local, port: 0 },
    { ...local, port: 70000 },
    { ...local, port: 1.5 },
    { ...local, group_id: 0 },
    { ...local, country: null },
    { ...local, description: null },
    { ...local, tags: null },
    { ...local, tags: [2] },
    { ...local, status: "online" },
    { ...local, maintenance_until: "tomorrow" },
  ])
    expect(createdCardID(v)).toBe("");
});

it("never authorizes a repeat after ambiguous or malformed create outcomes", () => {
  const err = (status: number, code: string) =>
    new APIError(
      status,
      {
        error: { code, field: "name" },
        request_id: "fixture",
      },
      true,
    );
  for (const code of [
    "name_invalid",
    "host_invalid",
    "port_out_of_range",
    "group_id_invalid",
    "country_invalid",
    "description_invalid",
    "tag_invalid",
    "tags_out_of_range",
    "name_required",
    "name_too_long",
    "host_required",
    "host_too_long",
    "description_too_long",
  ])
    expect(definiteCreateRejection(err(400, code))).toBe(true);
  expect(definiteCreateRejection(err(409, "name_taken"))).toBe(true);
  for (const e of [
    new Error(),
    null,
    err(500, "name_taken"),
    err(502, "host_invalid"),
    err(400, "invalid_json"),
    err(400, "unknown"),
    err(409, "conflict_state"),
    err(401, "unauthenticated"),
    new APIError(409, {
      error: { code: "name_taken", field: "name" },
      request_id: "",
    }),
    new APIError(409, {
      error: { code: "name_taken", field: "name" },
      request_id: "uncorrelated",
    }),
  ])
    expect(definiteCreateRejection(e)).toBe(false);
});
