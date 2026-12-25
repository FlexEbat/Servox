import { APIError } from "../../lib/api";
import type { TextKey } from "../../i18n/ru";
import { storedStatus, type Server } from "./model";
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
export function detailCard(
  v: Server,
  previous?: RecordedFacts,
  previousAt?: string,
): Server {
  const local = v.inventory_only === true,
    revision = local ? endpointRevision(v.endpoint_revision) : "",
    pin = local ? storedHostKey(v.host_key) : undefined;
  const omitted =
    v.recorded_facts === undefined && v.recorded_facts_at === undefined;
  const rawFacts = omitted ? previous : v.recorded_facts,
    rawAt = omitted ? previousAt : v.recorded_facts_at;
  const currentPinned =
    local &&
    !!revision &&
    !!pin?.fingerprint &&
    (v.status === "unknown" || v.status === "offline");
  // A timed observation belongs to an authoritative current pinned snapshot,
  // never to an earlier card retained across a narrow mutation response.
  const facts = projectFacts(rawFacts, rawAt, currentPinned && !omitted);
  return {
    id: v.id,
    name: v.name,
    host: v.host,
    port: v.port,
    group_id: v.group_id,
    country: v.country,
    description: v.description,
    tags: v.tags,
    status: storedStatus(v.status, v.inventory_only === true),
    maintenance_until: v.maintenance_until,
    inventory_only: v.inventory_only === true,
    // A detail refresh is authoritative. Never reuse a previous revision on a narrow mutation response.
    endpoint_revision: revision,
    ...(pin ? { host_key: pin } : {}),
    ...(recordedTopology(v.jump_topology)
      ? { jump_topology: recordedTopology(v.jump_topology) }
      : {}),
    ...(local &&
    revision &&
    pin?.fingerprint &&
    recordedAccessCheck(v.last_access_check)
      ? { last_access_check: recordedAccessCheck(v.last_access_check) }
      : {}),
    recorded_facts: facts.value,
    ...(facts.at ? { recorded_facts_at: facts.at } : {}),
    ...(currentPinned && facts.valid && v.facts_available === true
      ? { facts_available: true }
      : {}),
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
// Timed OS observations use UTC, real calendar values and an opaque nanosecond suffix.
export function recordedFactsTime(raw: unknown): string {
  const value = recordedInstant(raw);
  if (!value || !value.endsWith("Z") || value.startsWith("0000")) return "";
  return new Date(value).toISOString().slice(0, 19) === value.slice(0, 19)
    ? value
    : "";
}
export type FactsObservation = {
  recorded_facts: RecordedFacts;
  recorded_facts_at: string;
};
export function factsObservation(raw: unknown): FactsObservation | null {
  const x = object(raw),
    detail = object(x.recorded_facts),
    value = recordedFacts(x.recorded_facts),
    at = recordedFactsTime(x.recorded_facts_at);
  if (
    Object.keys(x).length !== 2 ||
    !Object.hasOwn(x, "recorded_facts") ||
    !Object.hasOwn(x, "recorded_facts_at") ||
    Object.keys(detail).length !== factLabels.length ||
    !factLabels.every(
      ([field]) => Object.hasOwn(detail, field) && !!value[field],
    ) ||
    !at
  )
    return null;
  return { recorded_facts: value, recorded_facts_at: at };
}
function projectFacts(
  raw: unknown,
  at: unknown,
  currentPinned: boolean,
): { value: RecordedFacts; at: string; valid: boolean } {
  // Existing imported facts without a timestamp remain historical, including partial values.
  if (at === undefined || at === "")
    return { value: recordedFacts(raw), at: "", valid: true };
  const verified = currentPinned
    ? factsObservation({
        recorded_facts: raw,
        recorded_facts_at: at,
      })
    : null;
  return verified
    ? {
        value: verified.recorded_facts,
        at: verified.recorded_facts_at,
        valid: true,
      }
    : { value: recordedFacts(undefined), at: "", valid: false };
}
export function matchesFactsObservation(
  card: Server,
  expected: FactsObservation,
  priorRevision: string,
  priorPin: StoredHostKey | undefined,
): boolean {
  const pin = storedHostKey(card.host_key),
    revision = endpointRevision(card.endpoint_revision),
    actual = factsObservation({
      recorded_facts: card.recorded_facts,
      recorded_facts_at: card.recorded_facts_at,
    });
  return (
    card.inventory_only === true &&
    !!revision &&
    revision !== priorRevision &&
    !!pin?.fingerprint &&
    !!priorPin?.fingerprint &&
    pin.fingerprint === priorPin.fingerprint &&
    pin.key_type === priorPin.key_type &&
    pin.pinned_at === priorPin.pinned_at &&
    (card.status === "unknown" || card.status === "offline") &&
    !!actual &&
    actual.recorded_facts_at === expected.recorded_facts_at &&
    factLabels.every(
      ([field]) =>
        actual.recorded_facts[field] === expected.recorded_facts[field],
    )
  );
}
export interface RecordedAccessCheck {
  state: "verified" | "unconfirmed";
  at: string;
}
export function recordedAccessCheck(
  v: unknown,
): RecordedAccessCheck | undefined {
  const x = object(v);
  if (x.state !== "verified" && x.state !== "unconfirmed") return undefined;
  const at = recordedInstant(x.at);
  if (
    !at ||
    at.startsWith("0000") ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z$/.test(at)
  )
    return undefined;
  if (new Date(at).toISOString().slice(0, 23) !== at.slice(0, 23))
    return undefined;
  return { state: x.state, at };
}
const typeOrder = [
  "ssh-ed25519",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp521",
  "ssh-rsa",
];
const types = new Set(typeOrder);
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
// Do not accept a legacy preferred-only response or show a partially valid list.
export function keyObservations(input: unknown): Observation[] | null {
  const preferred = keyObservation(input),
    raw = object(input).keys;
  if (
    !preferred ||
    !Array.isArray(raw) ||
    raw.length < 1 ||
    raw.length > typeOrder.length
  )
    return null;
  const keys: Observation[] = [];
  let previous = -1;
  for (const entry of raw) {
    const value = keyObservation(entry);
    if (!value) return null;
    const order = typeOrder.indexOf(value.key_type);
    if (order <= previous) return null;
    previous = order;
    keys.push(value);
  }
  if (
    keys[0].key_type !== preferred.key_type ||
    keys[0].fingerprint !== preferred.fingerprint
  )
    return null;
  return keys;
}
export type StoredHostKey = Observation & { pinned_at: string };
export function storedHostKey(input: unknown): StoredHostKey | undefined {
  const s = object(input);
  if (s.fingerprint === "" && s.key_type === "" && s.pinned_at === "")
    return { fingerprint: "", key_type: "", pinned_at: "" };
  const key = keyObservation(s),
    pinned_at = recordedInstant(s.pinned_at);
  return key && pinned_at ? { ...key, pinned_at } : undefined;
}
export function pinProposal(
  revision: unknown,
  old: unknown,
  proof: unknown,
  typed: string,
) {
  const endpoint_revision = endpointRevision(revision),
    previous = storedHostKey(old),
    observed = keyObservation(proof);
  if (
    !endpoint_revision ||
    !previous ||
    !observed ||
    typed !== observed.fingerprint ||
    (previous.fingerprint === observed.fingerprint &&
      previous.key_type === observed.key_type)
  )
    return null;
  return {
    endpoint_revision,
    ...observed,
    previous_fingerprint: previous.fingerprint,
    previous_key_type: previous.key_type,
  };
}
export const topologyStates = [
  "direct",
  "recorded_valid",
  "jump_invalid",
  "jump_unreachable",
  "jump_disabled",
] as const;
export type TopologyState = (typeof topologyStates)[number];
export type RecordedTopology = {
  jump_server_id: string | null;
  topology_state: TopologyState;
  dependent_count: number;
};
const topologyLabels: Record<TopologyState, TextKey> = {
  direct: "topologyDirect",
  recorded_valid: "topologyValid",
  jump_invalid: "topologyInvalid",
  jump_unreachable: "topologyUnavailable",
  jump_disabled: "topologyDisabled",
};
export function topologyLabel(state: TopologyState): TextKey {
  return topologyLabels[state];
}
export function recordedTopology(value: unknown): RecordedTopology | undefined {
  const x = object(value),
    id = x.jump_server_id,
    count = x.dependent_count,
    state = x.topology_state;
  if (
    (id !== null &&
      (typeof id !== "string" ||
        !/^[1-9][0-9]{0,18}$/.test(id) ||
        /[\r\n]/.test(id))) ||
    typeof count !== "number" ||
    !Number.isSafeInteger(count) ||
    count < 0 ||
    typeof state !== "string" ||
    !topologyStates.some((v) => v === state)
  )
    return undefined;
  return {
    jump_server_id: id,
    dependent_count: count,
    topology_state: state as TopologyState,
  };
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
  ["409:host_key_mismatch", "pinProofChanged"],
  ["429:rate_limited", "keyLimit"],
  ["502:hostkey_check_failed", "error.hostkey_check_failed"],
  ["502:unreachable", "keyUnreachable"],
]);
export function inspectionFault(e: unknown): TextKey {
  return e instanceof APIError
    ? (faults.get(e.status + ":" + e.detail.error.code) ?? "keyGenericError")
    : "keyGenericError";
}
