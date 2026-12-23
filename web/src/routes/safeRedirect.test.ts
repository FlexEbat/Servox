import { expect, test } from "vitest";
import { safeRedirect } from "./safeRedirect";
test("S2.13 safe local navigation", () => {
  for (const v of [
    null,
    12,
    "",
    "abc",
    "//host",
    "/a/..//other",
    "/a\\b",
    "/\n",
    "/" + "a".repeat(2048),
  ])
    expect(safeRedirect(v, "/profile")).toBe("/profile");
  expect(safeRedirect("/a/b/../c?q=yes#box")).toBe("/a/c?q=yes");
  expect(safeRedirect("/")).toBe("/");
});
