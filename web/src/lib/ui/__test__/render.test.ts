import { expect, test } from "vitest";
import { render } from "svelte/server";
import Suite from "./Suite.test.svelte";
test("S0A.14: real primitive tree renders; invalid fields retain their error and tabbable controls expose focus state", () => {
  const { body, head } = render(Suite);
  expect(head).toContain("Servox");
  for (const text of [
    "Component contracts",
    "Sample history",
    "Compact history",
    "Sample logs",
    "Sample console",
    "Inventory",
    "Name is required",
    "Time range",
    "Loading sample",
    "Close panel",
    "Remove sample",
    "Loading records",
    "No rows",
  ]) {
    expect(body).toContain(text);
  }
  expect(body).toMatch(/aria-invalid="true"/);
  expect(body).toMatch(/aria-describedby="[^"]+-error"/);
  expect(body).toMatch(/role="tab"[^>]+tabindex="0"[^>]+aria-selected="true"/);
  expect(body).toMatch(/role="tab"[^>]+tabindex="-1"/);
  expect(body).toContain('role="tooltip"');
  expect(body).toContain('aria-label="Console keys"');
});
