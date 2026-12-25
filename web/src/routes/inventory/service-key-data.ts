import { APIError } from "../../lib/api";
import type { TextKey } from "../../i18n/ru";
import type { Server } from "./model";
import {
  endpointRevision,
  keyObservation,
  recordedInstant,
  recordedFactsTime,
  storedHostKey,
} from "./detail-data";
export function serviceDigestAvailable(
  secure: boolean,
  digest: unknown,
): boolean {
  return secure && typeof digest === "function";
}
export type ServiceDraftAction = "issue" | "discard";
export type ServiceAction = ServiceDraftAction | "verify";
export type ServiceProof = {
  outcome: "verified" | "unconfirmed";
  checked_at: string;
};
export type ServiceDraft = {
  state: "absent" | "local_only";
  public_key: string;
  fingerprint: string;
  created_at: string;
  endpoint_revision: string;
  proof_available: boolean;
  last_proof: ServiceProof | null;
};
const fields = [
  "state",
  "public_key",
  "fingerprint",
  "created_at",
  "endpoint_revision",
  "proof_available",
  "last_proof",
];
const ed25519Header = [
  0, 0, 0, 11, 115, 115, 104, 45, 101, 100, 50, 53, 53, 49, 57, 0, 0, 0, 32,
];
function timestamp(raw: unknown): string {
  const value = recordedInstant(raw);
  if (!value) return "";
  const y = Number(value.slice(0, 4)),
    m = Number(value.slice(5, 7)),
    d = Number(value.slice(8, 10)),
    hour = Number(value.slice(11, 13));
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (
    m < 1 ||
    m > 12 ||
    d < 1 ||
    d > days[m - 1] ||
    hour > 23 ||
    Number(value.slice(14, 16)) > 59 ||
    Number(value.slice(17, 19)) > 59
  )
    return "";
  // recordedInstant already rejects out-of-range RFC3339 offsets through Date.parse.
  return value;
}
// Exact historical proof contract: no details from the endpoint and no inferred state.
export function serviceProof(raw: unknown): ServiceProof | null {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw))
    return null;
  const x = raw as Record<string, unknown>;
  if (
    Object.keys(x).length !== 2 ||
    !Object.hasOwn(x, "outcome") ||
    !Object.hasOwn(x, "checked_at") ||
    (x.outcome !== "verified" && x.outcome !== "unconfirmed")
  )
    return null;
  const at = recordedFactsTime(x.checked_at);
  return at.length === 30 ? { outcome: x.outcome, checked_at: at } : null;
}
// Public metadata only. Refuse rather than display a partial or unexpectedly widened response.
export async function serviceDraft(raw: unknown): Promise<ServiceDraft | null> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw))
    return null;
  const x = raw as Record<string, unknown>;
  if (
    Object.keys(x).length !== fields.length ||
    !fields.every((k) => Object.hasOwn(x, k))
  )
    return null;
  const revision = endpointRevision(x.endpoint_revision);
  if (!revision || typeof x.proof_available !== "boolean") return null;
  const last_proof = serviceProof(x.last_proof);
  if (x.last_proof !== null && !last_proof) return null;
  if (x.state === "absent")
    return x.public_key === "" &&
      x.fingerprint === "" &&
      x.created_at === "" &&
      !x.proof_available &&
      !last_proof
      ? {
          state: "absent",
          public_key: "",
          fingerprint: "",
          created_at: "",
          endpoint_revision: revision,
          proof_available: false,
          last_proof: null,
        }
      : null;
  if (
    x.state !== "local_only" ||
    typeof x.public_key !== "string" ||
    x.public_key.length !== 80 ||
    !/^ssh-ed25519 [A-Za-z0-9+/]{68}$/.test(x.public_key)
  )
    return null;
  const observed = keyObservation({
      key_type: "ssh-ed25519",
      fingerprint: x.fingerprint,
    }),
    created_at = timestamp(x.created_at);
  if (!observed || !created_at) return null;
  try {
    const encoded = x.public_key.slice(12),
      decoded = atob(encoded);
    // Exactly 68 base64 alphabet characters have 408 bits: 51 bytes, no padding or spare bits.
    const bytes = new Uint8Array(51);
    for (let i = 0; i < bytes.length; i++) bytes[i] = decoded.charCodeAt(i);
    if (!ed25519Header.every((value, i) => bytes[i] === value)) return null;
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    const fingerprint =
      "SHA256:" + btoa(String.fromCharCode(...hash)).replace(/=+$/, "");
    if (fingerprint !== observed.fingerprint) return null;
    return {
      state: "local_only",
      public_key: x.public_key,
      fingerprint,
      created_at,
      endpoint_revision: revision,
      proof_available: x.proof_available,
      last_proof,
    };
  } catch {
    return null;
  }
}
export function serviceMutation(
  action: ServiceAction,
  draft: ServiceDraft | null,
  name: string,
  typedName: string,
  typedFingerprint: string,
) {
  if (
    !draft ||
    !name ||
    typedName !== name ||
    !endpointRevision(draft.endpoint_revision)
  )
    return null;
  const base = {
    endpoint_revision: draft.endpoint_revision,
    confirm_name: typedName,
  };
  if (action === "issue") return draft.state === "absent" ? base : null;
  return draft.state === "local_only" &&
    (action === "discard" || draft.proof_available) &&
    typedFingerprint === draft.fingerprint &&
    !!keyObservation({ key_type: "ssh-ed25519", fingerprint: typedFingerprint })
    ? { ...base, expected_fingerprint: typedFingerprint }
    : null;
}
// Only a fresh detail and public draft read may confirm the committed proof.
export function matchesServiceProof(
  before: Server,
  after: Server,
  oldDraft: ServiceDraft | null,
  newDraft: ServiceDraft | null,
  expected: ServiceProof,
): boolean {
  const priorRevision = endpointRevision(before.endpoint_revision),
    prior = storedHostKey(before.host_key),
    pin = storedHostKey(after.host_key),
    revision = endpointRevision(after.endpoint_revision);
  return (
    before.inventory_only === true &&
    (before.status === "unknown" || before.status === "offline") &&
    !!priorRevision &&
    !!prior?.fingerprint &&
    !!pin?.fingerprint &&
    pin.fingerprint === prior.fingerprint &&
    pin.key_type === prior.key_type &&
    pin.pinned_at === prior.pinned_at &&
    after.inventory_only === true &&
    after.id === before.id &&
    after.name === before.name &&
    after.host === before.host &&
    after.port === before.port &&
    (after.status === "unknown" || after.status === "offline") &&
    !!revision &&
    revision !== priorRevision &&
    oldDraft?.state === "local_only" &&
    oldDraft.proof_available &&
    oldDraft.endpoint_revision === priorRevision &&
    newDraft?.state === "local_only" &&
    newDraft.endpoint_revision === revision &&
    newDraft.fingerprint === oldDraft.fingerprint &&
    newDraft.public_key === oldDraft.public_key &&
    newDraft.created_at === oldDraft.created_at &&
    newDraft.last_proof?.outcome === expected.outcome &&
    newDraft.last_proof.checked_at === expected.checked_at
  );
}
const faults: ReadonlyMap<string, TextKey> = new Map([
  ["400:confirmation_required", "serviceConfirmation"],
  ["400:invalid_json", "serviceInvalid"],
  ["400:fingerprint_invalid", "serviceInvalid"],
  ["401:unauthenticated", "keySession"],
  ["403:forbidden", "keyForbidden"],
  ["403:step_up_required", "keyStep"],
  ["403:outbound_denied", "keyPolicyDenied"],
  ["404:not_found", "keyMissing"],
  ["409:conflict_state", "serviceStale"],
  ["409:host_key_mismatch", "serviceProofMismatch"],
  ["429:rate_limited", "keyLimit"],
  ["502:hostkey_check_failed", "error.hostkey_check_failed"],
]);
export function serviceFault(e: unknown): TextKey {
  return e instanceof APIError
    ? (faults.get(e.status + ":" + e.detail.error.code) ??
        "serviceGenericError")
    : "serviceGenericError";
}
