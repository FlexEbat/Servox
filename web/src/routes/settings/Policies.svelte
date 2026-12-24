<script lang="ts">
  import { onMount } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Checkbox from "../../lib/ui/Checkbox.svelte";
  import Skeleton from "../../lib/ui/Skeleton.svelte";
  import ConfirmDialog from "../../lib/ui/ConfirmDialog.svelte";
  import Toast from "../../lib/ui/Toast.svelte";
  import { api } from "../../lib/api";
  import type { Me } from "../types";
  import {
    flags,
    numeric,
    tr,
    reason,
    type Policies,
    type Phase,
  } from "../identity/model";
  let { me, verified }: { me: Me; verified?: boolean } = $props();
  let phase = $state<Phase>("loading"),
    readError = $state(""),
    base = $state<Policies>(),
    text = $state<Record<string, string>>({}),
    checked = $state<Record<string, boolean>>({});
  let busy = $state(false),
    saveError = $state(""),
    field = $state(""),
    notice = $state(""),
    confirm = $state(false),
    pending = $state<Partial<Policies>>({});
  const groups = ["retentionGroup", "sessionGroup"] as const;
  let dirty = $derived(
    !!base &&
      (numeric.some(([k]) => text[k] !== String(base?.[k])) ||
        flags.some(([k]) => checked[k] !== base?.[k])),
  );
  function accept(v: Policies | undefined) {
    if (
      !v ||
      numeric.some(([k]) => !Number.isInteger(v[k])) ||
      flags.some(([k]) => typeof v[k] !== "boolean")
    )
      throw new Error();
    base = v;
    text = Object.fromEntries(numeric.map(([k]) => [k, String(v[k])]));
    checked = Object.fromEntries(flags.map(([k]) => [k, v[k]]));
  }
  async function load() {
    phase = "loading";
    readError = "";
    try {
      accept(await api<Policies>("/settings"));
      phase = "ready";
    } catch (e) {
      readError = reason(e);
      phase = "failed";
    }
  }
  onMount(() => {
    void load();
  });
  function prepare() {
    if (busy || !base) return;
    notice = "";
    saveError = "";
    field = "";
    const changes: Partial<Policies> = {};
    for (const [k, , min, max] of numeric) {
      const val = Number(text[k]);
      if (!text[k]?.trim() || !Number.isInteger(val) || val < min || val > max) {
        field = k;
        saveError = tr("boundInvalid", { min, max });
        return;
      }
      if (val !== base[k]) changes[k] = val;
    }
    for (const [k] of flags) if (checked[k] !== base[k]) changes[k] = checked[k];
    if (changes["auth.local_login_enabled"] === false && verified !== true) {
      field = "auth.local_login_enabled";
      saveError = tr("error.oidc_not_verified");
      return;
    }
    if (!Object.keys(changes).length) return;
    pending = changes;
    if (
      changes["auth.require_2fa"] === false ||
      changes["auth.local_login_enabled"] === false
    ) {
      confirm = true;
      return;
    }
    void persist();
  }
  async function persist() {
    if (busy) return;
    busy = true;
    saveError = "";
    try {
      accept(
        await api<Policies>("/settings", { method: "PATCH", body: pending }),
      );
      if ("auth.require_2fa" in pending) {
        location.replace("/login?next=%2Fsettings");
        return;
      }
      confirm = false;
      pending = {};
      notice = tr("policySaved");
    } catch (e) {
      saveError = reason(e);
    } finally {
      busy = false;
    }
  }
</script>
<Card title={tr('policyTitle')} busy={phase==='loading'||busy}>
{#if phase==='loading'}<Skeleton label={tr('policyLoading')}/>
{:else if phase==='failed'}<p role="alert">{readError}</p><button class="secondary" onclick={()=>void load()}>{tr('refresh')}</button>
{:else}<form class="identity-form" onsubmit={e=>{e.preventDefault();prepare()}} novalidate>
{#each groups as group (group)}<fieldset class="identity-group"><legend>{tr(group)}</legend><div class="identity-fields">
{#each numeric.filter(([k])=>k.startsWith(group==='retentionGroup'?'retention.':'session.')) as [k,label,min,max] (k)}
<FormField label={tr(label)} hint={tr('boundHint',{min,max})} error={field===k?saveError:''}>{#snippet children(id,help,bad)}<input {id} type="number" step="1" required {min} {max} value={text[k]} oninput={e=>text[k]=e.currentTarget.value} aria-invalid={bad||undefined} aria-describedby={help}/>{/snippet}</FormField>{/each}
{#if group==='sessionGroup'}{#each flags as [k,label] (k)}<FormField label={tr(label)} hint={k==='auth.local_login_enabled'?tr('localDisableHint'):tr('enrollmentPolicyHint')} error={field===k?saveError:''}>{#snippet children(id,help,bad)}<Checkbox {id} checked={checked[k]} onchange={v=>checked[k]=v} disabled={k==='auth.local_login_enabled'&&base?.[k]===true&&verified!==true} invalid={bad} describedBy={help}/>{/snippet}</FormField>{/each}{/if}
</div></fieldset>{/each}
{#if saveError&&!field&&!confirm}<p role="alert">{saveError}</p>{/if}<div class="identity-actions"><button type="submit" disabled={busy||!dirty} aria-busy={busy}>{tr('savePolicy')}</button></div></form>{/if}
{#if notice}<Toast message={notice} dismissLabel={tr('dismissNotice')} ondismiss={()=>notice=''}/>{/if}
<ConfirmDialog open={confirm} title={tr('confirmPolicy')} description={tr('confirmAccountHint')} phrase={me.user.username} inputLabel={tr('confirmAccountName')} confirmLabel={tr('savePolicy')} cancelLabel={tr('cancel')} {busy} failure={confirm?saveError:''} oncancel={()=>{confirm=false;saveError='';pending={}}} onconfirm={()=>void persist()}/></Card>
