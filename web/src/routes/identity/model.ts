import { APIError } from "../../lib/api";
import { ru, t, errorText, type TextKey } from "../../i18n/ru";
import { safeRedirect } from "../safeRedirect";
import type { Person } from "../types";
export type Role = Person["role"];
export const roles: readonly Role[] = ["viewer", "operator", "admin"];
export const tr = (key: TextKey, vars: Record<string, string | number> = {}) =>
  t("ru", key, vars);
export function reason(e: unknown): string {
  return e instanceof APIError &&
    Object.hasOwn(ru, "error." + e.detail.error.code)
    ? errorText("ru", e.detail.error.code)
    : tr("authProblem");
}
export function oidcLink(path: string, elevated = false): string {
  const local = safeRedirect(path, "/profile").split("?")[0];
  const query = new URLSearchParams();
  if (elevated) query.set("step_up", "1");
  query.set("next", local);
  return "/api/v1/auth/oidc/start?" + query;
}
export function dateISO(local: string): string {
  const d = new Date(local);
  return local && Number.isFinite(d.getTime()) ? d.toISOString() : "";
}
export function displayTime(iso: string, locale: string, zone: string): string {
  const d = new Date(iso);
  if (!Number.isFinite(d.getTime())) return tr("notProvided");
  try {
    return d.toLocaleString(locale, { timeZone: zone });
  } catch {
    return d.toISOString();
  }
}
export function lines(raw: string): string[] {
  return [
    ...new Set(
      raw
        .split(/[\r\n]+/)
        .map((x) => x.trim())
        .filter(Boolean),
    ),
  ];
}
export function toMapping(
  groups: Record<Role, string>,
): Record<string, Role> | null {
  const values = new Map<string, Role>();
  for (const role of roles)
    for (const group of lines(groups[role])) {
      if (values.has(group)) return null;
      values.set(group, role);
    }
  return Object.fromEntries(values);
}
export function fromMapping(
  mapping: Record<string, Role>,
): Record<Role, string> {
  const result: Record<Role, string[]> = {
    viewer: [],
    operator: [],
    admin: [],
  };
  for (const [group, role] of Object.entries(mapping))
    if (roles.includes(role)) result[role].push(group);
  return {
    admin: result.admin.join("\n"),
    operator: result.operator.join("\n"),
    viewer: result.viewer.join("\n"),
  };
}
export const numeric = [
  ["retention.jobs_days", "retJobs", 1, 3650],
  ["retention.job_output_days", "retOutput", 1, 3650],
  ["retention.audit_days", "retAudit", 30, 3650],
  ["retention.alerts_days", "retAlerts", 1, 3650],
  ["retention.metrics_raw_hours", "retRaw", 6, 720],
  ["retention.metrics_rollup_days", "retRollup", 1, 730],
  ["retention.metrics_other_days", "retOther", 1, 365],
  ["retention.terminal_rec_days", "retTerm", 1, 365],
  ["session.idle_minutes", "sessionIdle", 5, 1440],
  ["session.absolute_hours", "sessionAbsolute", 1, 168],
] as const satisfies readonly (readonly [string, TextKey, number, number])[];
export const flags = [
  ["auth.require_2fa", "require2fa"],
  ["auth.local_login_enabled", "localLogin"],
] as const;
export type NumericKey = (typeof numeric)[number][0];
export type FlagKey = (typeof flags)[number][0];
export type Policies = Record<NumericKey, number> & Record<FlagKey, boolean>;
export type Phase = "loading" | "ready" | "failed";
export interface PageData<T> {
  items: T[];
  total: number;
}
export interface AuditRow {
  id: string | null;
  at: string;
  actor_type: string;
  actor_name: string;
  actor_id: string | null;
  action: string;
  entity_type: string;
  entity_id: string | null;
  server_id: string | null;
  ip: string;
  result: "ok" | "denied" | "error";
  details?: { http_status?: number; old_role?: Role; new_role?: Role };
  prev_hash: string;
  hash: string;
}
export interface TokenRow {
  id: string;
  user_id: string;
  name: string;
  prefix: string;
  role: Role;
  ip_allowlist: string[];
  expires_at: string;
  last_used_at: string;
  revoked_at: string;
  created_at: string;
}
export interface OIDC {
  enabled: boolean;
  issuer: string;
  client_id: string;
  scopes: string[];
  name_claim: string;
  group_claim: string;
  group_roles: Record<string, Role>;
  auto_create: boolean;
  allowed_email_domains: string[];
  trust_idp_mfa: boolean;
  has_client_secret: boolean;
  verified: boolean;
}
export function paginationLabels() {
  return {
    navigation: tr("pageLabel"),
    previous: tr("prevPage"),
    next: tr("nextPage"),
    position: (current: number, total: number) =>
      tr("pagePosition", { current, total }),
  };
}
