import { expect, type Page } from "@playwright/test";
import { readFile, readdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import AxeBuilder from "@axe-core/playwright";
const root = new URL("../bin/ui-test/", import.meta.url);
export const tags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
// Only this browser context intercepts fixture assets. No test route ships in the Go binary.
export async function examples(
  page: Page,
  origin: string,
  holdTerminal?: Promise<void>,
) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) =>
      console.error(
        "CSP " + e.effectiveDirective + " " + e.sourceFile + ":" + e.lineNumber,
      ),
    );
  });
  const upstream = await page.request.get(origin + "/");
  const headers = upstream.headers();
  const doc = await upstream.text();
  const policy = headers["content-security-policy"];
  const nonce = /nonce-([a-zA-Z0-9]+)/.exec(policy)?.[1];
  expect(nonce).toBeTruthy();
  expect(doc).toContain('nonce="' + nonce + '"');
  expect(policy).not.toContain("unsafe-inline");
  const css = (await readdir(new URL("assets/", root))).filter((x) =>
    x.endsWith(".css"),
  );
  await page.route(origin + "/__test_assets__/**", async (route) => {
    const name = new URL(route.request().url()).pathname.slice(
      "/__test_assets__/".length,
    );
    if (!/^(?:assets\/)?[a-zA-Z0-9._-]+\.(?:js|css)$/.test(name))
      return route.abort();
    if (holdTerminal && name.startsWith("assets/xterm-")) await holdTerminal;
    const url = new URL(name, root);
    await route.fulfill({
      body: await readFile(fileURLToPath(url)),
      contentType: name.endsWith(".js") ? "application/javascript" : "text/css",
      headers: { "X-Content-Type-Options": "nosniff" },
    });
  });
  await page.route(origin + "/__components", (route) =>
    route.fulfill({
      status: 200,
      headers: {
        "Content-Security-Policy": policy,
        "Content-Type": "text/html; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
      },
      body:
        '<!doctype html><html lang="en" data-theme="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="servox-style" nonce="' +
        nonce +
        '"><title>Components</title>' +
        css
          .map(
            (f) =>
              '<link rel="stylesheet" href="/__test_assets__/assets/' +
              f +
              '">',
          )
          .join("") +
        '</head><body><div id="app"></div><script src="/__test_assets__/fixture.js" type="module"></script></body></html>',
    }),
  );
  await page.goto(origin + "/__components", { waitUntil: "domcontentloaded" });
  await expect(
    page.getByRole("heading", { name: "Component contracts" }),
  ).toBeVisible();
  if (!holdTerminal) await expect(page.locator(".xterm-screen")).toBeAttached();
  await expect(page.locator(".chart canvas")).toHaveCount(2);
  await expect(page.locator(".cm-content")).toBeVisible();
  return errors;
}
export async function accessibility(page: Page) {
  const result = await new AxeBuilder({ page }).withTags(tags).analyze();
  expect(
    result.violations.map((v) => ({
      rule: v.id,
      nodes: v.nodes.map((n) => [n.target, n.failureSummary]),
    })),
  ).toEqual([]);
}
