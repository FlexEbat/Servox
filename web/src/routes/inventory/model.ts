import type {
  RecordedFacts,
  StoredHostKey,
  RecordedTopology,
  RecordedAccessCheck,
} from "./detail-data";
import { APIError } from "../../lib/api";
import { ru, type TextKey } from "../../i18n/ru";
import { tr } from "../identity/model";

export interface Group {
  id: string;
  name: string;
  position: number;
}
export interface CardValues {
  name: string;
  host: string;
  port: number;
  group_id: string | null;
  country: string;
  description: string;
  tags: string[];
}
export const recordedStatuses = [
  "unknown",
  "offline",
  "host_key_mismatch",
  "provisioning",
  "online",
  "error",
  "auth_failed",
] as const;
export type RecordedStatus = (typeof recordedStatuses)[number];
export function storedStatus(status: unknown, local: boolean): RecordedStatus {
  if (
    status === "unknown" ||
    status === "offline" ||
    status === "host_key_mismatch"
  )
    return status;
  if (
    !local &&
    (status === "provisioning" ||
      status === "online" ||
      status === "error" ||
      status === "auth_failed")
  )
    return status;
  return "unknown";
}
export interface Server extends CardValues {
  id: string;
  status: RecordedStatus;
  maintenance_until: string | null;
  inventory_only: boolean;
  recorded_facts?: RecordedFacts;
  recorded_facts_at?: string;
  facts_available?: boolean;
  endpoint_revision?: string;
  host_key?: StoredHostKey;
  jump_topology?: RecordedTopology;
  last_access_check?: RecordedAccessCheck;
}
export interface Draft {
  name: string;
  host: string;
  port: string;
  group_id: string;
  country: string;
  description: string;
  tags: string;
}
export type Feedback = { field: string; text: string };
export type Filters = {
  q: string;
  group_id: string;
  country: string;
  tag: string;
  status: string;
};
export const blankFilters = (): Filters => ({
  q: "",
  group_id: "",
  country: "",
  tag: "",
  status: "",
});
export function catalogQuery(filters: Filters, page: number) {
  const q = new URLSearchParams({ page: String(page), limit: "20" });
  for (const [k, v] of Object.entries(filters))
    if (v.trim()) q.set(k, v.trim());
  return q;
}
export function routeID(path: string) {
  return /^\/servers\/([1-9][0-9]*)$/.exec(path)?.[1] ?? "";
}
// Assigned ISO 3166-1 alpha-2 codes. Country names come from the browser's local ICU data.
export const countries =
  "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW".split(
    " ",
  );
export function groupName(id: string | null, groups: Group[]) {
  return id
    ? (groups.find((g) => g.id === id)?.name ?? tr("invGroupNumber", { id }))
    : tr("invNoGroup");
}
const statusLabels: Record<RecordedStatus, TextKey> = {
  unknown: "invStoredUnknown",
  offline: "invOffline",
  host_key_mismatch: "invMismatch",
  provisioning: "invStoredProvisioning",
  online: "invStoredOnline",
  error: "invStoredError",
  auth_failed: "invStoredAuthFailed",
};
export function statusText(s: RecordedStatus, managed = false) {
  const status = storedStatus(s, !managed);
  return tr(
    !managed && status === "unknown" ? "invUnknown" : statusLabels[status],
  );
}
export function selectedOnPage(old: string[], ids: string[], add: boolean) {
  const set = new Set(old);
  for (const id of ids)
    if (add) set.add(id);
    else set.delete(id);
  return [...set];
}
export function draftFrom(item?: Server): Draft {
  return {
    name: item?.name ?? "",
    host: item?.host ?? "",
    port: String(item?.port ?? 22),
    group_id: item?.group_id ?? "",
    country: item?.country ?? "",
    description: item?.description ?? "",
    tags: item?.tags.join(", ") ?? "",
  };
}
export function validHost(raw: string) {
  // Reject hidden input before trimming: JS trim and IDNA can silently erase it.
  if (/[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/u.test(raw)) return false;
  const s = raw.trim().normalize("NFC");
  if (!s || s.length > 506 || [...s].length > 253 || /[\s/%?@#\\]/.test(s))
    return false;
  if (s.includes(":") || s.includes("[") || s.includes("]")) {
    try {
      const literal = s.startsWith("[") ? s : "[" + s + "]";
      if (!literal.endsWith("]")) return false;
      return new URL("http://" + literal).hostname.startsWith("[");
    } catch {
      return false;
    }
  }
  if (/^[.\d]+$/.test(s)) {
    const parts = s.split(".");
    return (
      parts.length === 4 &&
      parts.every((p) => /^(?:0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)
    );
  }
  const name = s.replace(/\.$/, "").toLowerCase();
  const labels = name
    .normalize("NFKC")
    .replace(/\u3002/g, ".")
    .split(".");
  if (
    labels.some(
      (l) =>
        !l ||
        l.startsWith("-") ||
        l.endsWith("-") ||
        (/^..--/u.test(l) && !l.startsWith("xn--")),
    )
  )
    return false;
  try {
    // Parsing is local: no DNS or I/O. The reserved suffix keeps numeric last
    // labels out of the WHATWG IPv4 parser; its IDNA dot also validates A-labels.
    const host = new URL("http://" + name + "\u3002example").hostname;
    const ascii = host.slice(0, -".example".length);
    return (
      host.endsWith(".example") &&
      ascii.length <= 253 &&
      !/^[.\d]+$/.test(ascii) &&
      ascii
        .split(".")
        .every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))
    );
  } catch {
    return false;
  }
}
const bad = (field: string, key: TextKey): Feedback => ({
  field,
  text: tr(key),
});
// Names use NFC; descriptions retain their Unicode and surrounding spaces.
const lineEndings = (text: string) => text.replace(/\r\n?/g, "\n");
const unsafeText = (text: string) =>
  /[\p{Cc}\p{Cf}]/u.test(text.replace(/[\n\t]/g, ""));
export function inventoryName(raw: string): string {
  const text = lineEndings(raw);
  const name = text.trim().normalize("NFC");
  return name &&
    [...name].length <= 64 &&
    !unsafeText(text) &&
    !/[\n\t]/.test(name)
    ? name
    : "";
}
export function validateDraft(v: Draft): { value: CardValues } | Feedback {
  const name = inventoryName(v.name),
    host = v.host.trim(),
    description = lineEndings(v.description),
    tags = [
      ...new Set(
        v.tags
          .split(/[,\n]/)
          .map((s) => s.trim())
          .filter(Boolean),
      ),
    ],
    port = Number(v.port);
  if (!name) return bad("name", "invBadName");
  if (!validHost(v.host)) return bad("host", "invBadHost");
  if (
    !/^\d+$/.test(v.port) ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  )
    return bad("port", "invBadPort");
  if (v.group_id && !/^[1-9][0-9]*$/.test(v.group_id))
    return bad("group_id", "invBadGroup");
  if (v.country && !countries.includes(v.country))
    return bad("country", "invBadCountry");
  if ([...description].length > 500 || unsafeText(description))
    return bad("description", "invBadDesc");
  if (
    tags.length > 20 ||
    tags.some((s) => !/^([a-z0-9][a-z0-9_-]{0,31})$/.test(s))
  )
    return bad("tags", "invBadTags");
  return {
    value: {
      name,
      host,
      port,
      group_id: v.group_id || null,
      country: v.country,
      description,
      tags,
    },
  };
}
export function changes(
  value: CardValues,
  old?: CardValues,
): Partial<CardValues> {
  return !old
    ? value
    : Object.fromEntries(
        Object.entries(value).filter(
          ([k, v]) =>
            JSON.stringify(v) !== JSON.stringify(old[k as keyof CardValues]),
        ),
      );
}
export function durationISO(v: string, now = Date.now()) {
  const ms = Date.parse(v);
  return Number.isFinite(ms) && ms > now && ms <= now + 30 * 86400000
    ? new Date(ms).toISOString()
    : "";
}
const fieldKeys: Record<string, [string, TextKey]> = {
  name: ["name", "invBadName"],
  host: ["host", "invBadHost"],
  port: ["port", "invBadPort"],
  country: ["country", "invBadCountry"],
  description: ["description", "invBadDesc"],
  tag: ["tags", "invBadTags"],
  tags: ["tags", "invBadTags"],
  group_id: ["group_id", "invBadGroup"],
  position: ["position", "invBadPosition"],
  until: ["until", "invMaintError"],
};
export function issue(e: unknown): Feedback {
  if (e instanceof APIError) {
    const c = e.detail.error.code;
    const inferred = c.replace(
      /_(required|invalid|too_long|out_of_range)$/,
      "",
    );
    if (Object.hasOwn(fieldKeys, inferred)) {
      const [f, k] = fieldKeys[inferred];
      return bad(f, k);
    }
    const exact = [
      "name_taken",
      "not_found",
      "forbidden",
      "confirmation_required",
      "server_busy",
      "conflict_state",
      "step_up_required",
      "invalid_json",
    ];
    if (exact.includes(c) && Object.hasOwn(ru, "error." + c))
      return bad(c === "name_taken" ? "name" : "", ("error." + c) as TextKey);
  }
  return bad("", "invProblem");
}

const names = new Intl.DisplayNames("ru", { type: "region" });
export const countryChoices = countries.map((value) => ({
  value,
  label: value + " · " + names.of(value),
}));
