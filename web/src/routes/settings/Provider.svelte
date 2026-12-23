<script lang="ts">
  import { onMount } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Input from "../../lib/ui/Input.svelte";
  import Checkbox from "../../lib/ui/Checkbox.svelte";
  import PasswordInput from "../../lib/ui/PasswordInput.svelte";
  import Textarea from "../../lib/ui/Textarea.svelte";
  import EmptyState from "../../lib/ui/EmptyState.svelte";
  import Skeleton from "../../lib/ui/Skeleton.svelte";
  import ConfirmDialog from "../../lib/ui/ConfirmDialog.svelte";
  import Toast from "../../lib/ui/Toast.svelte";
  import { api } from "../../lib/api";
  import type { Me } from "../types";
  import {
    tr,
    reason,
    roles,
    fromMapping,
    toMapping,
    lines,
    type OIDC,
    type Role,
    type Phase,
  } from "../identity/model";
  let {
    me,
    onverified,
  }: { me: Me; onverified: (v: boolean | undefined) => void } = $props();
  const textFields = [
    ["issuer", "oidcIssuer"],
    ["client_id", "oidcClient"],
    ["name_claim", "oidcNameClaim"],
    ["group_claim", "oidcGroupClaim"],
  ] as const;
  const toggles = [
    ["enabled", "oidcEnabled"],
    ["auto_create", "oidcAuto"],
    ["trust_idp_mfa", "oidcMfa"],
  ] as const;
  const groupLabels: Record<
    Role,
    "groupAdmin" | "groupOperator" | "groupViewer"
  > = { admin: "groupAdmin", operator: "groupOperator", viewer: "groupViewer" };
  let phase = $state<Phase>("loading"),
    readError = $state(""),
    base = $state<OIDC>(),
    draft = $state({
      issuer: "",
      client_id: "",
      name_claim: "",
      group_claim: "",
      enabled: false,
      auto_create: false,
      trust_idp_mfa: false,
    });
  let scopeText = $state(""),
    domains = $state(""),
    groups = $state<Record<Role, string>>({
      admin: "",
      operator: "",
      viewer: "",
    }),
    secret = $state(""),
    secretWrap = $state<HTMLDivElement>();
  let saving = $state(false),
    testing = $state(false),
    saveError = $state(""),
    testError = $state(""),
    notice = $state(""),
    testNotice = $state(""),
    field = $state(""),
    confirm = $state(false);
  function forget() {
    const el = secretWrap?.querySelector("input");
    if (el) el.value = "";
    secret = "";
  }
  function accept(v: OIDC | undefined) {
    if (
      !v ||
      typeof v.enabled !== "boolean" ||
      typeof v.has_client_secret !== "boolean" ||
      typeof v.verified !== "boolean"
    )
      throw new Error();
    // Keep only the public representation; never reflect unknown or write-only fields.
    const pub: OIDC = {
      enabled: v.enabled,
      issuer: v.issuer || "",
      client_id: v.client_id || "",
      scopes: v.scopes ?? [],
      name_claim: v.name_claim || "",
      group_claim: v.group_claim || "",
      group_roles: v.group_roles ?? {},
      auto_create: v.auto_create,
      allowed_email_domains: v.allowed_email_domains ?? [],
      trust_idp_mfa: v.trust_idp_mfa,
      has_client_secret: v.has_client_secret,
      verified: v.verified,
    };
    base = pub;
    draft = {
      enabled: pub.enabled,
      issuer: pub.issuer,
      client_id: pub.client_id,
      name_claim: pub.name_claim,
      group_claim: pub.group_claim,
      auto_create: pub.auto_create,
      trust_idp_mfa: pub.trust_idp_mfa,
    };
    scopeText = pub.scopes.join(" ");
    domains = pub.allowed_email_domains.join("\n");
    groups = fromMapping(pub.group_roles);
    onverified(pub.verified && pub.enabled);
  }
  async function load() {
    phase = "loading";
    readError = "";
    onverified(undefined);
    try {
      accept(await api<OIDC>("/settings/oidc"));
      phase = "ready";
    } catch (e) {
      readError = reason(e);
      phase = "failed";
    }
  }
  onMount(() => {
    void load();
    window.addEventListener("pagehide", forget);
    return () => {
      window.removeEventListener("pagehide", forget);
      forget();
    };
  });
  function payload() {
    return {
      enabled: draft.enabled,
      issuer: draft.issuer.trim(),
      client_id: draft.client_id.trim(),
      name_claim: draft.name_claim.trim(),
      group_claim: draft.group_claim.trim(),
      scopes: [...new Set(scopeText.trim().split(/\s+/).filter(Boolean))],
      group_roles: toMapping(groups),
      auto_create: draft.auto_create,
      allowed_email_domains: lines(domains),
      trust_idp_mfa: draft.trust_idp_mfa,
    };
  }
  function prepare() {
    if (saving || testing || !base) return;
    field = "";
    saveError = "";
    testNotice = "";
    testError = "";
    notice = "";
    const values = payload();
    if (values.enabled || values.issuer) {
      let valid = false;
      try {
        const url = new URL(values.issuer);
        valid =
          url.protocol === "https:" &&
          !!url.hostname &&
          !url.username &&
          !url.password &&
          !url.search &&
          !url.hash;
      } catch {
        valid = false;
      }
      if (!valid) {
        field = "issuer";
        saveError = tr("oidcIssuerInvalid");
        return;
      }
    }
    if (values.enabled && !values.client_id) {
      field = "client_id";
      saveError = tr("oidcClientRequired");
      return;
    }
    if (values.enabled && !values.scopes.includes("openid")) {
      field = "scopes";
      saveError = tr("oidcScopesInvalid");
      return;
    }
    if (!values.group_roles) {
      const seen = new Set<string>();
      const duplicateRole = roles.find((role) =>
        lines(groups[role]).some((name) => {
          if (seen.has(name)) return true;
          seen.add(name);
          return false;
        }),
      );
      field = "group_" + duplicateRole;
      saveError = tr("duplicateGroup");
      return;
    }
    if (
      (base.enabled && !values.enabled) ||
      (!base.trust_idp_mfa && values.trust_idp_mfa)
    ) {
      confirm = true;
      return;
    }
    void persist();
  }
  async function persist() {
    if (saving || testing) return;
    saving = true;
    saveError = "";
    const hadSecret = !!secret;
    try {
      const response = api<OIDC>("/settings/oidc", {
        method: "PUT",
        body: { ...payload(), ...(secret ? { client_secret: secret } : {}) },
      });
      // The request is serialized. Do not retain the write-only value in the
      // DOM while waiting for the server to accept or reject this submission.
      forget();
      accept(await response);
      confirm = false;
      notice = tr("oidcSaved");
      testNotice = "";
      testError = "";
    } catch (e) {
      saveError = reason(e) + (hadSecret ? " " + tr("secretRetry") : "");
      if (hadSecret) confirm = false;
    } finally {
      forget();
      saving = false;
    }
  }
  async function testProvider() {
    if (testing || saving) return;
    testing = true;
    testError = "";
    testNotice = "";
    try {
      const result = await api<{ ok: boolean }>("/settings/oidc/test", {
        method: "POST",
      });
      if (!result?.ok) throw new Error();
      testNotice = tr("oidcTestOk");
    } catch (e) {
      testError = reason(e);
    } finally {
      testing = false;
    }
  }
</script>
<Card title={tr('oidcTitle')} busy={phase==='loading'||saving}>
{#if phase==='loading'}<Skeleton label={tr('oidcLoading')}/>{:else if phase==='failed'}<p role="alert">{readError}</p><button class="secondary" onclick={()=>void load()}>{tr('refresh')}</button>
{:else if base}{#if !base.enabled&&!base.issuer}<EmptyState title={tr('noProvider')} detail={tr('noProviderHint')}/>{:else}<p>{tr(base.verified?'oidcVerified':'oidcUnverified')}</p>{/if}<form class="identity-fields" onsubmit={e=>{e.preventDefault();prepare()}} novalidate>
{#each toggles as [key,label] (key)}<FormField label={tr(label)}>{#snippet children(id,help,bad)}<Checkbox {id} disabled={saving} checked={draft[key]} onchange={v=>draft[key]=v} invalid={bad} describedBy={help}/>{/snippet}</FormField>{/each}
{#each textFields as [key,label] (key)}<FormField label={tr(label)} error={field===key?saveError:''}>{#snippet children(id,help,bad)}<Input {id} disabled={saving} type={key==='issuer'?'url':'text'} value={draft[key]} onchange={v=>draft[key]=v} invalid={bad} describedBy={help} autocomplete="off"/>{/snippet}</FormField>{/each}
<div bind:this={secretWrap}><FormField label={tr('oidcSecret')} hint={tr(base.has_client_secret?'oidcSecretSet':'oidcSecretNone')}>{#snippet children(id,help,bad)}<PasswordInput {id} disabled={saving} value={secret} onchange={v=>secret=v} showLabel={tr('showValue')} hideLabel={tr('hideValue')} invalid={bad} describedBy={help} autocomplete="off"/>{/snippet}</FormField></div>
<FormField label={tr('oidcScopes')} hint={tr('scopeHint')} error={field==='scopes'?saveError:''}>{#snippet children(id,help,bad)}<Input {id} disabled={saving} value={scopeText} onchange={v=>scopeText=v} invalid={bad} describedBy={help} autocomplete="off"/>{/snippet}</FormField>
<FormField label={tr('oidcDomains')} hint={tr('onePerLine')}>{#snippet children(id,help,bad)}<Textarea {id} disabled={saving} value={domains} onchange={v=>domains=v} invalid={bad} describedBy={help} rows={2}/>{/snippet}</FormField>
{#each roles as role (role)}<FormField label={tr(groupLabels[role])} hint={tr('onePerLine')} error={field==='group_'+role?saveError:''}>{#snippet children(id,help,bad)}<Textarea {id} disabled={saving} value={groups[role]} onchange={v=>groups[role]=v} invalid={bad} describedBy={help} rows={2}/>{/snippet}</FormField>{/each}
{#if saveError&&!field&&!confirm}<p class="identity-wide" role="alert">{saveError}</p>{/if}<div class="identity-actions identity-wide"><button type="submit" disabled={saving||testing} aria-busy={saving}>{tr('oidcSave')}</button></div></form>
{#if notice}<Toast message={notice} dismissLabel={tr('dismissNotice')} ondismiss={()=>notice=''}/>{/if}
<div class="management-actions"><p>{tr('oidcTestHint')}</p><button class="secondary" type="button" disabled={testing||saving} aria-busy={testing} onclick={()=>void testProvider()}>{tr('oidcTest')}</button></div>{#if testNotice}<p role="status">{testNotice}</p>{/if}{#if testError}<p role="alert">{testError}</p>{/if}
{/if}
<ConfirmDialog open={confirm} title={tr('confirmOidc')} description={tr('confirmAccountHint')} phrase={me.user.username} inputLabel={tr('confirmAccountName')} confirmLabel={tr('oidcSave')} cancelLabel={tr('cancel')} busy={saving} failure={confirm?saveError:''} oncancel={()=>{confirm=false;saveError='';forget()}} onconfirm={()=>void persist()}/></Card>
