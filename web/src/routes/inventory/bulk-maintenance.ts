import { APIError } from "../../lib/api";
import type { TextKey } from "../../i18n/ru";
import { endpointRevision, recordedInstant } from "./detail-data";
import { durationISO, inventoryName, validHost, type Server } from "./model";

export type BulkReview = {
  id: string;
  name: string;
  host: string;
  port: number;
  maintenance_until: string | null;
  endpoint_revision: string;
};
export type BulkAction = "" | "set" | "clear";
export type BulkResult =
  { kind: "success"; count: number } | { kind: "failed"; reason: TextKey };
const cap = 20;
const object = (value: unknown): Record<string, unknown> | null =>
  value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
function canonicalID(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,14}(?![\s\S])/.test(value);
}
function distinctIDs(ids: readonly string[]): boolean {
  return (
    ids.length >= 1 &&
    ids.length <= cap &&
    new Set(ids).size === ids.length &&
    ids.every(canonicalID)
  );
}
// Selection is scoped to the current page; never drop a selected archived/missing card.
export function selectedPageIDs(
  items: readonly Pick<Server, "id" | "inventory_only">[],
  selected: readonly string[],
): string[] | null {
  if (!distinctIDs(selected)) return null;
  const rows = items.filter((item) => selected.includes(item.id));
  const ids = rows.map((item) => item.id);
  return ids.length === selected.length &&
    distinctIDs(ids) &&
    rows.every((item) => item.inventory_only === true)
    ? ids
    : null;
}
// Date.parse tolerates out-of-calendar days and 24:00:00. The server
// requires a real RFC3339 calendar instant, though legacy offsets are valid.
function maintenanceInstant(value: unknown): string {
  const instant = recordedInstant(value);
  if (!instant || instant.slice(11, 13) === "24") return "";
  const date = instant.slice(0, 10);
  const day = new Date(`${date}T00:00:00Z`).getUTCDate();
  return day === Number(date.slice(8, 10)) ? instant : "";
}
function identity(
  raw: unknown,
  id: string,
): Omit<BulkReview, "endpoint_revision"> | null {
  const x = object(raw);
  if (
    !x ||
    !canonicalID(id) ||
    x.id !== id ||
    x.inventory_only !== true ||
    typeof x.name !== "string" ||
    !x.name ||
    inventoryName(x.name) !== x.name ||
    typeof x.host !== "string" ||
    x.host !== x.host.trim() ||
    !validHost(x.host) ||
    typeof x.port !== "number" ||
    !Number.isInteger(x.port) ||
    x.port < 1 ||
    x.port > 65535
  )
    return null;
  const deadline =
    x.maintenance_until === null
      ? null
      : maintenanceInstant(x.maintenance_until);
  if (deadline === "") return null;
  return {
    id,
    name: x.name,
    host: x.host,
    port: x.port,
    maintenance_until: deadline,
  };
}
export function reviewCard(raw: unknown, id: string): BulkReview | null {
  const local = identity(raw, id),
    revision = endpointRevision(object(raw)?.endpoint_revision);
  return local && revision ? { ...local, endpoint_revision: revision } : null;
}
function validReviews(review: readonly BulkReview[]): boolean {
  return (
    distinctIDs(review.map((item) => item.id)) &&
    review.every((item) => !!endpointRevision(item.endpoint_revision))
  );
}
export function bulkPayload(
  review: readonly BulkReview[],
  action: BulkAction,
  date: string,
  now = Date.now(),
) {
  if (!validReviews(review) || !action) return null;
  const until = action === "clear" ? null : durationISO(date, now);
  if (until === "") return null;
  return {
    targets: review.map((item) => ({
      server_id: item.id,
      endpoint_revision: item.endpoint_revision,
    })),
    until,
  };
}
const fields = [
  "id",
  "name",
  "host",
  "port",
  "group_id",
  "country",
  "description",
  "tags",
  "status",
  "maintenance_until",
  "inventory_only",
];
function closedMetadata(x: Record<string, unknown>): boolean {
  return (
    Object.keys(x).length === fields.length &&
    fields.every((key) => Object.hasOwn(x, key)) &&
    (x.group_id === null || canonicalID(x.group_id)) &&
    typeof x.country === "string" &&
    typeof x.description === "string" &&
    Array.isArray(x.tags) &&
    x.tags.every((tag) => typeof tag === "string") &&
    (x.status === "unknown" ||
      x.status === "offline" ||
      x.status === "host_key_mismatch")
  );
}
function sameDeadline(actual: string | null, expected: string | null): boolean {
  if (actual === null || expected === null) return actual === expected;
  // Browser datetime-local has at most millisecond precision. Do not equate
  // a different nonzero submillisecond server deadline via Date.parse truncation.
  const fraction = actual.match(/\.(\d{4,9})(?:Z|[+-])/);
  return (
    (!fraction || !/[1-9]/.test(fraction[1].slice(3))) &&
    Date.parse(actual) === Date.parse(expected)
  );
}
export function bulkCompleted(
  raw: unknown,
  review: readonly BulkReview[],
  until: string | null,
): boolean {
  const x = object(raw);
  if (
    !validReviews(review) ||
    !x ||
    Object.keys(x).length !== 2 ||
    !Array.isArray(x.items) ||
    x.total !== review.length ||
    x.items.length !== review.length
  )
    return false;
  const seen = new Set<string>();
  for (const entry of x.items) {
    const row = object(entry);
    if (
      !row ||
      !canonicalID(row.id) ||
      seen.has(row.id) ||
      !closedMetadata(row)
    )
      return false;
    const target = review.find((item) => item.id === row.id),
      actual = identity(row, row.id);
    if (
      !target ||
      !actual ||
      actual.name !== target.name ||
      actual.host !== target.host ||
      actual.port !== target.port ||
      !sameDeadline(actual.maintenance_until, until)
    )
      return false;
    seen.add(actual.id);
  }
  return true;
}
export function bulkFault(e: unknown): TextKey {
  if (e instanceof APIError && e.hasWireEnvelope) {
    if (e.status === 409 && e.detail.error.code === "conflict_state")
      return "bulkStale";
    if (
      (e.status === 400 &&
        (e.detail.error.code === "invalid_json" ||
          e.detail.error.code === "until_invalid")) ||
      (e.status === 401 && e.detail.error.code === "unauthenticated") ||
      (e.status === 403 && e.detail.error.code === "forbidden")
    )
      return "bulkRejected";
  }
  return "bulkUncertain";
}
