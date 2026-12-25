import { expect, it } from "vitest";
import { api, APIError } from "../../lib/api";
import {
  validAccessUser,
  boundedSecret,
  passwordRequest,
  keyRequest,
  proofAccepted,
  accessFault,
  factsFault,
} from "./access-data";
it("validates the username and exact UTF-8 byte limit without trimming a secret", () => {
  for (const x of ["a", "_", "test-01", "a".repeat(32)])
    expect(validAccessUser(x)).toBe(true);
  for (const x of [
    "",
    "A",
    "a".repeat(33),
    "1sample",
    "sample\n",
    "sample a",
    "а",
    "x@sample",
  ])
    expect(validAccessUser(x)).toBe(false);
  expect(boundedSecret("", 10)).toBe(false);
  expect(boundedSecret("", 10, true)).toBe(true);
  expect(boundedSecret("é", 2)).toBe(true);
  expect(boundedSecret("é", 1)).toBe(false);
  for (const s of ["\u0000", "\uFFFD", "\uD800", "\uDC00"])
    expect(boundedSecret(s, 10)).toBe(false);
  expect(boundedSecret("😀", 4)).toBe(true);
  const revision = "a".repeat(64),
    secret = "  sample  ";
  expect(passwordRequest(revision, "sample", secret)).toEqual({
    endpoint_revision: revision,
    username: "sample",
    method: "password",
    password: secret,
  });
  for (const v of [
    passwordRequest(null, "sample", "x"),
    passwordRequest(revision, "invalid name", "x"),
    passwordRequest(revision, "sample", ""),
    passwordRequest(revision, "sample", "é".repeat(513)),
  ])
    expect(v).toBeNull();
  const raw = "synthetic-key\n",
    phrase = "  sample phrase ";
  expect(keyRequest(revision, "sample", raw, phrase)).toEqual({
    endpoint_revision: revision,
    username: "sample",
    method: "key",
    private_key: raw,
    passphrase: phrase,
  });
  expect(keyRequest(revision, "sample", raw, "")?.passphrase).toBe("");
  for (const v of [
    keyRequest(null, "sample", raw, ""),
    keyRequest(revision, "bad name", raw, ""),
    keyRequest(revision, "sample", "", ""),
    keyRequest(revision, "sample", "é".repeat(8193), ""),
    keyRequest(revision, "sample", raw, "é".repeat(513)),
  ])
    expect(v).toBeNull();
});
it("only accepts explicit verified true and fixed known fault categories", () => {
  expect(proofAccepted({ verified: true })).toBe(true);
  for (const v of [
    null,
    undefined,
    [],
    true,
    {},
    { verified: 1 },
    { verified: false },
    { verified: "true" },
    { verified: true, unexpected: "ignored" },
  ])
    expect(proofAccepted(v)).toBe(false);
  for (const [status, code] of [
    [400, "invalid_json"],
    [400, "username_invalid"],
    [400, "credential_invalid"],
    [401, "unauthenticated"],
    [403, "forbidden"],
    [403, "outbound_denied"],
    [403, "step_up_required"],
    [404, "not_found"],
    [409, "conflict_state"],
    [409, "host_key_mismatch"],
    [429, "rate_limited"],
    [502, "hostkey_check_failed"],
    [502, "unreachable"],
  ] as const)
    expect(
      accessFault(
        new APIError(status, {
          error: { code, field: "PRIVATE" },
          request_id: "PRIVATE",
        }),
      ),
    ).not.toBe("accessFailed");
  expect(
    accessFault(
      new APIError(502, {
        error: { code: "auth_failed", field: "PRIVATE" },
        request_id: "PRIVATE",
      }),
    ),
  ).toBe("accessFailed");
  expect(
    accessFault(
      new APIError(500, {
        error: { code: "unknown", field: "PRIVATE" },
        request_id: "PRIVATE",
      }),
    ),
  ).toBe("accessFailed");
  expect(accessFault(Error("PRIVATE"))).toBe("accessFailed");
});

it("separates known facts-check failures from uncertain outcomes without raw peer details", () => {
  const fault = (status: number, code: string) =>
    new APIError(
      status,
      {
        error: { code, field: "PRIVATE" },
        request_id: "PRIVATE",
      },
      true,
    );
  expect(factsFault(fault(502, "facts_check_failed"))).toBe(
    "error.facts_check_failed",
  );
  expect(factsFault(fault(502, "auth_failed"))).toBe("error.auth_failed");
  expect(factsFault(fault(502, "hostkey_check_failed"))).toBe(
    "error.hostkey_check_failed",
  );
  expect(factsFault(fault(409, "conflict_state"))).toBe("keyStale");
  expect(factsFault(fault(403, "step_up_required"))).toBe("keyStep");
  expect(factsFault(fault(500, "facts_check_failed"))).toBe(
    "factsRefreshUnconfirmed",
  );
  expect(factsFault(Error("PRIVATE"))).toBe("factsRefreshUnconfirmed");
});

it("BUG-57: an intermediary response is not a confirmed facts refusal", async () => {
  const envelope = {
    error: { code: "invalid_json", field: "" },
    request_id: "sample",
  };
  async function classify(
    body: string,
    type: string,
    id: string,
    status = 400,
  ) {
    try {
      await api(
        "/servers/41/facts/inspect",
        { method: "POST" },
        async () =>
          new Response(body, {
            status,
            headers: { "Content-Type": type, "X-Request-ID": id },
          }),
      );
      throw Error("fixture expected refusal");
    } catch (e) {
      expect(e).toBeInstanceOf(APIError);
      return factsFault(e);
    }
  }
  expect(
    await classify(JSON.stringify(envelope), "application/json", "sample"),
  ).toBe("accessBad");
  for (const [body, type, id] of [
    ["<html>intermediary</html>", "text/html", "sample"],
    ["{broken json", "application/json", "sample"],
    [JSON.stringify(envelope), "application/json", "different"],
    [
      JSON.stringify({ ...envelope, extra: true }),
      "application/json",
      "sample",
    ],
    [JSON.stringify(envelope), "text/html", "sample"],
  ])
    expect(await classify(body, type, id)).toBe("factsRefreshUnconfirmed");
  expect(
    await classify(
      JSON.stringify({
        ...envelope,
        error: { code: "facts_check_failed", field: "" },
      }),
      "application/json",
      "wrong",
      502,
    ),
  ).toBe("factsRefreshUnconfirmed");
});
