import { test, expect } from "@playwright/test";
import { fixtureEnv } from "./server";
test("S0B.6: actual HTTP surface rejects foreign origins and oversized bodies and supplies security headers", async ({
  request,
}) => {
  const origin = fixtureEnv("PW_SERVOX_MAIN"),
    url = origin + "/api/v1/test-only";
  const headers = {
    Origin: origin,
    "X-Servox-Request": "1",
    Cookie: "servox_session=test",
  };
  const control = await request.post(url, { headers, data: "{}" });
  expect(control.status()).toBe(404);
  const cross = await request.post(url, {
    headers: { ...headers, Origin: "https://other.invalid" },
    data: "{}",
  });
  expect(cross.status()).toBe(403);
  expect((await cross.json()).error.code).toBe("forbidden");
  const large = await request.post(url, { headers, data: "x".repeat(4097) });
  expect(large.status()).toBe(413);
  expect((await large.json()).error.code).toBe("body_too_large");
  const html = await request.get(origin + "/");
  const asset = /src="(\/assets\/[^"]+\.js)"/.exec(await html.text())?.[1];
  expect(asset).toBeTruthy();
  for (const r of [
    html,
    await request.get(origin + asset),
    control,
    cross,
    large,
    await request.get(origin + "/not-a-file.css"),
  ]) {
    const h = r.headers();
    for (const [k, v] of Object.entries({
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "x-frame-options": "DENY",
      "cross-origin-opener-policy": "same-origin",
      "cross-origin-resource-policy": "same-origin",
      "permissions-policy":
        "camera=(), microphone=(), geolocation=(), payment=()",
    }))
      expect(h[k], k).toBe(v);
    const csp = h["content-security-policy"];
    for (const rule of [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self'",
      "img-src 'self' data:",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "connect-src 'self'",
      "frame-ancestors 'none'",
    ])
      expect(csp).toContain(rule);
    expect(csp).not.toContain("unsafe-inline");
    expect(h["x-request-id"]).toBeTruthy();
  }
});
