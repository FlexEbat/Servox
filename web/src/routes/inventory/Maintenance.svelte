<script lang="ts">
  import { tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import { api } from "../../lib/api";
  import { tr } from "../identity/model";
  import { durationISO, issue, type Server } from "./model";
  let {
    item,
    changed,
    onbusy,
  }: {
    item: Server;
    changed: (v: Server) => void;
    onbusy?: (busy: boolean) => void;
  } = $props();
  let until = $state(""),
    error = $state(""),
    bad = $state(false),
    saving = $state(false),
    notice = $state("");
  let field = $state<HTMLInputElement>();
  async function set(clear: boolean) {
    if (saving || item.inventory_only !== true) return;
    const iso = clear ? null : durationISO(until);
    error = "";
    notice = "";
    bad = false;
    if (!clear && !iso) {
      error = tr("invMaintError");
      bad = true;
      field?.focus();
      return;
    }
    saving = true;
    onbusy?.(true);
    try {
      const r = await api<Server>("/servers/" + item.id + "/maintenance", {
        method: "PUT",
        body: { until: iso },
      });
      if (!r || r.id !== item.id) throw Error();
      changed(r);
      until = "";
      notice = tr("invMaintSaved");
    } catch (e) {
      const f = issue(e);
      error = f.text;
      bad = f.field === "until";
    } finally {
      saving = false;
      onbusy?.(false);
    }
    if (bad) {
      await tick();
      field?.focus();
    }
  }
</script>
<Card title={tr('invMaintenance')}><form class="identity-form" onsubmit={e=>{e.preventDefault();void set(false)}}>
<FormField label={tr('invMaintUntil')} hint={tr('invMaintHint')} error={bad?error:''}>{#snippet children(id,hint,invalid)}<input {id} disabled={saving} bind:this={field} type="datetime-local" value={until} oninput={e=>until=e.currentTarget.value} aria-invalid={invalid||undefined} aria-describedby={hint}/>{/snippet}</FormField>
<div class="identity-actions"><button type="submit" disabled={saving} aria-busy={saving}>{tr('invMaintSave')}</button><button type="button" class="secondary" disabled={saving||!item.maintenance_until} onclick={()=>void set(true)}>{tr('invMaintClear')}</button></div>
{#if error&&!bad}<p role="alert">{error}</p>{/if}{#if notice}<p role="status">{notice}</p>{/if}</form></Card>
