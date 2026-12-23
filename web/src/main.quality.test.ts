import { afterEach, beforeEach, expect, test, vi } from "vitest";
const { mount } = vi.hoisted(() => ({ mount: vi.fn() }));
vi.mock("svelte", () => ({ mount }));
vi.mock("./Root.svelte", () => ({ default: {} }));
beforeEach(() => {
  vi.resetModules();
  mount.mockReset();
});
afterEach(() => vi.unstubAllGlobals());
test("mounts the shell into the app element", async () => {
  const target = {};
  const getElementById = vi.fn(() => target);
  vi.stubGlobal("document", { getElementById });
  await import("./main");
  expect(getElementById).toHaveBeenCalledWith("app");
  expect(mount).toHaveBeenCalledExactlyOnceWith(expect.anything(), { target });
});
test("fails explicitly when the host page has no app element", async () => {
  vi.stubGlobal("document", { getElementById: () => null });
  await expect(import("./main")).rejects.toThrow(
    "Missing application mount point",
  );
  expect(mount).not.toHaveBeenCalled();
});
