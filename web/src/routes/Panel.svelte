<script lang="ts">
  import { onMount } from "svelte";
  import AppShell from "../lib/ui/AppShell.svelte";
  import Catalog from "./inventory/Catalog.svelte";
  import NewCard from "./inventory/NewCard.svelte";
  import { wizardPath, wizardResume } from "./inventory/wizard-state";
  import InventoryDetail from "./inventory/Detail.svelte";
  import { routeID } from "./inventory/model";
  import Audit from "./audit/Audit.svelte";
  import Tokens from "./tokens/Tokens.svelte";
  import Settings from "./settings/Settings.svelte";
  import AuthForm from "./AuthForm.svelte";
  import FormField from "../lib/ui/FormField.svelte";
  import RecoverySheet from "./RecoverySheet.svelte";
  import Setup from "./setup/Setup.svelte";
  import Login from "./login/Login.svelte";
  import Profile from "./profile/Profile.svelte";
  import Users from "./users/Users.svelte";
  import { api, APIError } from "../lib/api";
  import { t, errorText, type TextKey } from "../i18n/ru";
  import { safeRedirect } from "./safeRedirect";
  import type { Me, Field, Values } from "./types";
  let { path }: { path: string } = $props();
  let screen = $state<TextKey>("load"),
    me = $state<Me>(),
    oidcEnabled = $state(false),
    localLoginEnabled = $state(true),
    enrollment = $state<{ manual_key: string; qr: string }>(),
    codes = $state<string[]>([]),
    problem = $state("");
  const tr = (s: TextKey) => t("ru", s);
  const pwFields: Field[] = [
    {
      key: "password",
      label: "password",
      secret: true,
      auto: "current-password",
    },
    {
      key: "new_password",
      label: "new_password",
      secret: true,
      auto: "new-password",
    },
  ];
  const otp: Field = { key: "code", label: "code", auto: "one-time-code" };
  const candidate = safeRedirect(
    new URLSearchParams(location.search).get("next"),
    "/profile",
  );
  const next = ["/login", "/login/totp", "/setup"].includes(
    candidate.split("?")[0],
  )
    ? "/profile"
    : candidate;
  const withNext = (p: string) => p + "?next=" + encodeURIComponent(next);
  async function current() {
    const v = await api<Me>("/auth/me");
    if (!v) throw new Error();
    me = v;
    if (v.user.must_change_password) screen = "changePw";
    else if (v.needs_enrollment) screen = "enroll";
    else if (path === "/users" || path === "/audit" || path === "/settings") {
      if (v.user.role === "admin")
        screen =
          path === "/users" ? "users" : path === "/audit" ? "audit" : "settings";
      else {
        screen = "authProblem";
        problem = errorText("ru", "forbidden");
      }
    } else if (path === "/servers/new") {
      if (v.user.role === "admin") screen = "inventoryNew";
      else {
        screen = "authProblem";
        problem = errorText("ru", "forbidden");
      }
    } else if (path === "/servers" || routeID(path)) {
      screen = path === "/servers" ? "inventory" : "inventoryCard";
    } else if (path === "/tokens") {
      screen = "tokens";
    } else if (path === "/profile") {
      screen = "profile";
    } else {
      location.assign(next);
    }
  }
  async function initialize() {
    screen = "load";
    problem = "";
    try {
      const status = await api<{
        needs_setup: boolean;
        oidc_enabled?: boolean;
        local_login_enabled?: boolean;
      }>("/setup/status");
      oidcEnabled = status?.oidc_enabled === true;
      localLoginEnabled = status?.local_login_enabled !== false;
      if (path === "/") {
        // Keep the overview public. Only a real session determines private links.
        if (status && !status.needs_setup) me = await api<Me>("/auth/me");
        return;
      }
      if (status?.needs_setup) {
        screen = "setup";
        return;
      }
      if (path === "/login/totp") {
        // An OIDC step-up keeps its existing session until the local factor
        // succeeds. Only the server handling /auth/totp can finish the flow.
        screen = "second";
        return;
      }
      await current();
    } catch (e) {
      if (path === "/") {
        me = undefined;
        return;
      }
      if (e instanceof APIError && e.status === 401) {
        if (path === "/login" || path === "/setup") {
          screen = "login";
          return;
        }
        const returnPath =
          path === "/servers/new"
            ? wizardPath(wizardResume(location.search))
            : path;
        location.replace("/login?next=" + encodeURIComponent(returnPath));
        return;
      }
      screen = "authProblem";
      problem = tr("authProblem");
    }
  }
  onMount(() => {
    void initialize();
  });
  async function login(v: Values) {
    const a = await api<{ needs_totp?: boolean }>("/auth/login", {
      method: "POST",
      body: v,
    });
    if (a?.needs_totp) {
      location.assign(withNext("/login/totp"));
      return;
    }
    await current();
  }
  async function setup(v: Values) {
    await api("/setup", { method: "POST", body: v });
    if (path === "/setup" || path === "/login") {
      screen = "login";
    } else {
      location.assign(withNext("/login"));
    }
  }
  async function second(v: Values) {
    await api("/auth/totp", { method: "POST", body: v });
    await current();
  }
  async function change(v: Values) {
    await api("/me/password", { method: "PUT", body: v });
    await current();
  }
  async function start() {
    enrollment = await api<{ manual_key: string; qr: string }>("/me/totp/setup", {
      method: "POST",
    });
  }
  async function enable(v: Values) {
    const r = await api<{ recovery_codes: string[] }>("/me/totp/enable", {
      method: "POST",
      body: v,
    });
    enrollment = undefined;
    codes = r?.recovery_codes ?? [];
    screen = "recoveryTitle";
  }
  async function logout() {
    await api("/auth/logout", { method: "POST" });
    me = undefined;
    enrollment = undefined;
    codes = [];
    location.assign("/login");
  }
  let nav = $derived([
    { href: "/", label: tr("overview"), current: path === "/" },
    ...(me
      ? [
          {
            href: "/profile",
            label: tr("profile"),
            current: path === "/profile",
          },
          ...(!me.user.must_change_password && !me.needs_enrollment
            ? [
                {
                  href: "/servers",
                  label: tr("inventory"),
                  current:
                    path === "/servers" ||
                    path === "/servers/new" ||
                    !!routeID(path),
                },
              ]
            : []),
          ...(me.user.role === "admin" &&
          !me.user.must_change_password &&
          !me.needs_enrollment
            ? (["users", "audit", "settings"] as const).map((item) => ({
                href: "/" + item,
                label: tr(item),
                current: path === "/" + item,
              }))
            : []),
        ]
      : []),
  ]);
</script>
{#if path==='/'}
<AppShell {nav} signedIn={!!me} locale={me?.user.locale} profileTheme={me?.user.theme}/>
{:else}<AppShell {nav} section={tr(screen)} locale={me?.user.locale} profileTheme={me?.user.theme}>{#snippet content()}
<div class={["account", ["profile","users","audit","tokens","settings","inventory","inventoryCard","inventoryNew"].includes(screen) ? "workspace" : "task"]}><h1>{tr(screen)}</h1>
{#if screen==='load'}<p role="status">{tr('load')}</p>
{:else if screen==='setup'}<Setup submit={setup}/>
{:else if screen==='login'}<Login submit={login} {oidcEnabled} {localLoginEnabled} {next}/>
{:else if screen==='second'}<Login factor submit={second}/>
{:else if screen==='changePw'}<p>{tr('tempHint')}</p><AuthForm fields={pwFields} label="changePw" submit={change}/>
{:else if screen==='enroll'}<p>{tr('enrollHint')}</p>
{#if !enrollment}<AuthForm fields={[]} label="startEnroll" submit={start}/>{:else}
<img class="auth-qr" src={enrollment.qr} alt={tr('qrAlt')} width="240" height="240"/><FormField label={tr('manualKey')}>{#snippet children(id,help)}<input {id} value={enrollment?.manual_key??''} aria-describedby={help} readonly spellcheck={false} autocomplete="off"/>{/snippet}</FormField><AuthForm fields={[{...otp,label:'totpOnly'}]} label="confirmCode" submit={enable}/>{/if}
{:else if screen==='recoveryTitle'}<RecoverySheet {codes} dismiss={()=>{codes=[];location.assign(next)}}/>
{:else if screen==='profile'&&me}<Profile {me} reload={current} enroll={()=>{enrollment=undefined;screen='enroll'}} {logout}/>
{:else if screen==='users'&&me}<Users {me}/>
{:else if screen==='inventory'&&me}<Catalog {me}/>
{:else if screen==='inventoryNew'&&me}<NewCard {me}/>
{:else if screen==='inventoryCard'&&me}<InventoryDetail {me} id={routeID(path)}/>
{:else if screen==='audit'&&me}<Audit {me}/>
{:else if screen==='tokens'&&me}<Tokens {me}/>
{:else if screen==='settings'&&me}<Settings {me}/>
{:else}<p role="alert">{problem}</p><button onclick={()=>void initialize()}>{tr('refresh')}</button>{/if}
{#if me&&screen!=='profile'&&screen!=='recoveryTitle'}<div class="session-exit"><AuthForm fields={[]} label="signout" tone="secondary" submit={logout}/></div>{/if}
</div>{/snippet}</AppShell>{/if}
