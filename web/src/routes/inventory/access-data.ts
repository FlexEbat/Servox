import { APIError } from "../../lib/api";
import type { TextKey } from "../../i18n/ru";
import { endpointRevision } from "./detail-data";
export const validAccessUser = (x: string) =>
  x.length >= 1 &&
  x.length <= 32 &&
  /^[a-z_][a-z0-9_-]*$/.test(x) &&
  !/[\r\n]/.test(x);
export const boundedSecret = (x: string, max: number, empty = false) =>
  (empty || x.length > 0) &&
  !/[\u0000\uFFFD\uD800-\uDFFF]/u.test(x) &&
  new TextEncoder().encode(x).length <= max;
export function passwordRequest(
  revision: unknown,
  username: string,
  password: string,
) {
  const endpoint_revision = endpointRevision(revision);
  return endpoint_revision &&
    validAccessUser(username) &&
    boundedSecret(password, 1024)
    ? { endpoint_revision, username, method: "password" as const, password }
    : null;
}
export function keyRequest(
  revision: unknown,
  username: string,
  private_key: string,
  passphrase: string,
) {
  const endpoint_revision = endpointRevision(revision);
  return endpoint_revision &&
    validAccessUser(username) &&
    boundedSecret(private_key, 16384) &&
    boundedSecret(passphrase, 1024, true)
    ? {
        endpoint_revision,
        username,
        method: "key" as const,
        private_key,
        passphrase,
      }
    : null;
}
export function proofAccepted(response: unknown): boolean {
  return (
    response !== null &&
    typeof response === "object" &&
    !Array.isArray(response) &&
    "verified" in response &&
    response.verified === true &&
    Object.keys(response).length === 1
  );
}
const faults: ReadonlyMap<string, TextKey> = new Map([
  ["400:invalid_json", "accessBad"],
  ["400:username_invalid", "accessBad"],
  ["400:credential_invalid", "accessBad"],
  ["401:unauthenticated", "keySession"],
  ["403:forbidden", "keyForbidden"],
  ["403:outbound_denied", "keyPolicyDenied"],
  ["403:step_up_required", "keyStep"],
  ["404:not_found", "keyMissing"],
  ["409:conflict_state", "keyStale"],
  ["409:host_key_mismatch", "accessPinChanged"],
  ["429:rate_limited", "keyLimit"],
  ["502:auth_failed", "accessFailed"],
  ["502:hostkey_check_failed", "error.hostkey_check_failed"],
  ["502:unreachable", "keyUnreachable"],
]);
export function factsFault(e: unknown): TextKey {
  // An intermediary, malformed response or synthetic fallback can follow a
  // committed observation. Only a documented correlated wire refusal is definite.
  if (!(e instanceof APIError) || !e.hasWireEnvelope)
    return "factsRefreshUnconfirmed";
  if (e.status === 502) {
    if (e.detail.error.code === "facts_check_failed")
      return "error.facts_check_failed";
    if (e.detail.error.code === "auth_failed") return "error.auth_failed";
  }
  const key = accessFault(e);
  return key === "accessFailed" ? "factsRefreshUnconfirmed" : key;
}
export function accessFault(e: unknown): TextKey {
  return e instanceof APIError
    ? (faults.get(e.status + ":" + e.detail.error.code) ?? "accessFailed")
    : "accessFailed";
}
