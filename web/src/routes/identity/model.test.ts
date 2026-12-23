import { describe, expect, it } from "vitest";
import { APIError } from "../../lib/api";
import {
  dateISO,
  displayTime,
  fromMapping,
  lines,
  oidcLink,
  paginationLabels,
  reason,
  toMapping,
  tr,
} from "./model";
describe("identity display contracts", () => {
  it("propagates only local paths, not search data, into OIDC links", () => {
    expect(oidcLink("/audit?view=local")).toBe(
      "/api/v1/auth/oidc/start?next=%2Faudit",
    );
    expect(oidcLink("//external.invalid", true)).toBe(
      "/api/v1/auth/oidc/start?step_up=1&next=%2Fprofile",
    );
  });
  it("formats dates and fails safely on invalid input or timezone", () => {
    expect(dateISO("2030-01-03T08:30:00Z")).toBe("2030-01-03T08:30:00.000Z");
    expect(dateISO("")).toBe("");
    expect(dateISO("not a date")).toBe("");
    expect(displayTime("", "ru", "UTC")).toBe(tr("notProvided"));
    expect(displayTime("2030-01-03T08:30:00Z", "ru", "UTC")).toContain("2030");
    expect(displayTime("2030-01-03T08:30:00Z", "ru", "invalid-zone")).toBe(
      "2030-01-03T08:30:00.000Z",
    );
  });
  it("preserves spaces and case in distinct OIDC groups; checks conflicts", () => {
    expect(lines(" Ops Team\r\nOps Team\n Дежурные \n")).toEqual([
      "Ops Team",
      "Дежурные",
    ]);
    const groups = {
      admin: "Team Leads",
      operator: "constructor",
      viewer: "__proto__",
    };
    const map = toMapping(groups)!;
    expect(Object.hasOwn(map, "__proto__")).toBe(true);
    expect(fromMapping(map)).toEqual(groups);
    expect(toMapping({ ...groups, admin: "constructor" })).toBeNull();
    expect(fromMapping({ invalid: "unsupported" as never })).toEqual({
      admin: "",
      operator: "",
      viewer: "",
    });
  });
  it("does not render a raw or unknown backend error", () => {
    const err = (code: string) =>
      new APIError(400, { error: { code, field: "" }, request_id: "test" });
    expect(reason(err("setting_invalid"))).toBe(tr("error.setting_invalid"));
    expect(reason(err("unknown_input_value"))).toBe(tr("authProblem"));
    expect(reason(new Error("raw"))).toBe(tr("authProblem"));
    expect(paginationLabels().position(2, 5)).toBe("Страница 2 из 5");
  });
});
