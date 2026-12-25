import { APIError } from "../../lib/api";
import {
  inventoryName,
  validHost,
  recordedStatuses,
  type Server,
} from "./model";

export type WizardResume =
  { kind: "draft" } | { kind: "uncertain" } | { kind: "saved"; id: string };

function canonicalCardID(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^[1-9][0-9]{0,18}/.exec(value)?.[0] === value &&
    (value.length < 19 || value <= "9223372036854775807")
  );
}

// Only non-secret state is persisted in the URL. Invalid or ambiguous input
// never returns to a blank create form.
export function wizardResume(search: string): WizardResume {
  if (search === "") return { kind: "draft" };
  const id = search.startsWith("?card=") ? search.slice(6) : "";
  return canonicalCardID(id) ? { kind: "saved", id } : { kind: "uncertain" };
}
export function wizardPath(state: WizardResume): string {
  return state.kind === "draft"
    ? "/servers/new"
    : state.kind === "saved" && canonicalCardID(state.id)
      ? "/servers/new?card=" + state.id
      : "/servers/new?pending=1";
}
// A response must describe a full saved card, not merely a plausible id.
// The wizard obtains the actual trust snapshot through a separate detail GET.
export function validWizardCard(value: unknown): value is Server {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  return (
    canonicalCardID(row.id) &&
    typeof row.inventory_only === "boolean" &&
    typeof row.name === "string" &&
    !!inventoryName(row.name) &&
    typeof row.host === "string" &&
    validHost(row.host) &&
    typeof row.port === "number" &&
    Number.isInteger(row.port) &&
    row.port >= 1 &&
    row.port <= 65535 &&
    (row.group_id === null || canonicalCardID(row.group_id)) &&
    typeof row.country === "string" &&
    typeof row.description === "string" &&
    Array.isArray(row.tags) &&
    row.tags.every((x) => typeof x === "string") &&
    recordedStatuses.some((status) => status === row.status) &&
    (row.maintenance_until === null ||
      typeof row.maintenance_until === "string")
  );
}
export function createdCardID(value: unknown): string {
  return validWizardCard(value) &&
    value.inventory_only === true &&
    value.status === "unknown" &&
    value.maintenance_until === null
    ? value.id
    : "";
}

const createValidation = new Set([
  "name_invalid",
  "host_invalid",
  "port_out_of_range",
  "group_id_invalid",
  "country_invalid",
  "description_invalid",
  "tag_invalid",
  "tags_out_of_range",
  "name_required",
  "name_too_long",
  "host_required",
  "host_too_long",
  "description_too_long",
]);

// A generic HTTP error or malformed envelope may follow a committed write.
// Only fixed, documented validation/duplicate-name refusals permit an edit
// and another user-initiated create. Never retry automatically.
export function definiteCreateRejection(error: unknown): boolean {
  return (
    error instanceof APIError &&
    !!error.detail.request_id &&
    ((error.status === 400 && createValidation.has(error.detail.error.code)) ||
      (error.status === 409 && error.detail.error.code === "name_taken"))
  );
}
