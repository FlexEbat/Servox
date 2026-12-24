import { APIError } from "../../lib/api";
import type { TextKey } from "../../i18n/ru";
import type { Server } from "./model";
export interface RecordedFacts {
  os_id: string;
  os_version: string;
  kernel: string;
  arch: string;
}
export const factLabels = [
  ["os_id", "factOS"],
  ["os_version", "factVersion"],
  ["kernel", "factKernel"],
  ["arch", "factArch"],
] as const;
const systems = new Set(
  "debian ubuntu rocky almalinux rhel centos fedora alpine arch opensuse opensuse-leap opensuse-tumbleweed sles amzn linuxmint ol raspbian".split(
    " ",
  ),
);
const architectures = new Set(
  "x86_64 amd64 aarch64 arm64 armv7l armv6l i386 i486 i586 i686 ppc64le s390x riscv64".split(
    " ",
  ),
);
const object = (v: unknown): Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : {};
const read = (source: Record<string, unknown>, key: string, max: number) => {
  const s = source[key];
  return Object.hasOwn(source, key) &&
    typeof s === "string" &&
    s.length <= max &&
    !/[^\x20-\x7e]/.test(s)
    ? s
    : "";
};
// The detail API projects only these historical fields. Never render an opaque
// diagnostic or arbitrary data just because it appeared alongside that projection.
export function recordedFacts(input: unknown): RecordedFacts {
  const s = object(input),
    os = read(s, "os_id", 32),
    version = read(s, "os_version", 32),
    kernel = read(s, "kernel", 64),
    arch = read(s, "arch", 32);
  return {
    os_id: systems.has(os) ? os : "",
    os_version: /^[0-9]{1,6}(\.[0-9]{1,6}){0,3}$/.test(version) ? version : "",
    kernel:
      /^[0-9]{1,6}(\.[0-9]{1,6}){1,3}([+_.-][A-Za-z0-9]{1,16}){0,6}$/.test(
        kernel,
      )
        ? kernel
        : "",
    arch: architectures.has(arch) ? arch : "",
  };
}
export function endpointRevision(value: unknown): string {
  return typeof value === "string" &&
    value.length === 64 &&
    !/[^0-9a-f]/.test(value)
    ? value
    : "";
}
// Do not retain unknown top-level properties on the card, including a raw diagnostic
// or credentials if a mismatched server were ever to return them.
export function detailCard(v: Server, previous?: RecordedFacts): Server {
  return {
    id: v.id,
    name: v.name,
    host: v.host,
    port: v.port,
    group_id: v.group_id,
    country: v.country,
    description: v.description,
    tags: v.tags,
    status: v.status === "offline" ? "offline" : "unknown",
    maintenance_until: v.maintenance_until,
    inventory_only: v.inventory_only === true,
    // A detail refresh is authoritative. Never reuse a previous revision on a narrow mutation response.
    endpoint_revision:
      v.inventory_only === true ? endpointRevision(v.endpoint_revision) : "",
    recorded_facts: recordedFacts(
      v.recorded_facts === undefined ? previous : v.recorded_facts,
    ),
  };
}
export function recordedInstant(v: unknown): string {
  return typeof v === "string" &&
    v.length <= 35 &&
    /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})$/.test(
      v,
    ) &&
    !/[\r\n]/.test(v) &&
    Number.isFinite(Date.parse(v))
    ? v
    : "";
}
const types = new Set([
  "ssh-ed25519",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp521",
  "ssh-rsa",
]);
export type Observation = { key_type: string; fingerprint: string };
export function keyObservation(input: unknown): Observation | null {
  const s = object(input),
    key_type = read(s, "key_type", 32),
    fingerprint = read(s, "fingerprint", 50);
  // An OpenSSH SHA256 fingerprint is 32 bytes in standard unpadded base64.
  if (
    !types.has(key_type) ||
    !/^SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]$/.test(fingerprint)
  )
    return null;
  return { key_type, fingerprint };
}
const faults: ReadonlyMap<string, TextKey> = new Map([
  ["400:invalid_json", "keyInvalid"],
  ["400:server_id_invalid", "keyInvalid"],
  ["401:unauthenticated", "keySession"],
  ["403:forbidden", "keyForbidden"],
  ["403:step_up_required", "keyStep"],
  ["403:outbound_denied", "keyPolicyDenied"],
  ["404:not_found", "keyMissing"],
  ["409:conflict_state", "keyStale"],
  ["429:rate_limited", "keyLimit"],
  ["502:hostkey_check_failed", "error.hostkey_check_failed"],
]);
export function inspectionFault(e: unknown): TextKey {
  return e instanceof APIError
    ? (faults.get(e.status + ":" + e.detail.error.code) ?? "keyGenericError")
    : "keyGenericError";
}
