import type { TextKey } from "../i18n/ru";
export interface Person {
  id: string;
  username: string;
  role: "viewer" | "operator" | "admin";
  auth_source?: "local" | "oidc";
  display_name: string;
  email: string;
  locale: string;
  theme: string;
  timezone: string;
  disabled: boolean;
  totp_enabled: boolean;
  must_change_password: boolean;
}
export interface Me {
  user: Person;
  needs_enrollment: boolean;
  policies: { require_2fa: boolean };
  step_up_until: string;
}
export interface Field {
  key: string;
  label: TextKey;
  secret?: boolean;
  auto?:
    "username" | "current-password" | "new-password" | "one-time-code" | "off";
  choices?: readonly string[];
}
export type Values = Record<string, string>;
