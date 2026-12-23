<script lang="ts">
  import { tick } from "svelte";
  import Modal from "../../lib/ui/Modal.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Input from "../../lib/ui/Input.svelte";
  import Select from "../../lib/ui/Select.svelte";
  import { api } from "../../lib/api";
  import { tr } from "../identity/model";
  import {
    countryChoices,
    validateDraft,
    draftFrom,
    changes,
    issue,
    routeID,
    type Server,
    type Group,
    type Feedback,
  } from "./model";
  let {
    open,
    item,
    groups,
    oncancel,
    onsave,
  }: {
    open: boolean;
    item?: Server;
    groups: Group[];
    oncancel: () => void;
    onsave: (item: Server) => void;
  } = $props();
  let v = $state(draftFrom()),
    problem = $state<Feedback>({ field: "", text: "" }),
    busy = $state(false),
    form = $state<HTMLFormElement>();
  $effect(() => {
    if (open) {
      v = draftFrom(item);
      problem = { field: "", text: "" };
    }
  });
  let options = $derived([
    { value: "", label: tr("invNoGroup") },
    ...groups.map((g) => ({ value: g.id, label: g.name })),
  ]);
  const countries = [{ value: "", label: tr("invNoCountry") }, ...countryChoices];
  function err(field: string) {
    return problem.field === field ? problem.text : "";
  }
  async function stateIssue(f: Feedback) {
    problem = f;
    await tick();
    form?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }
  async function save() {
    if (busy || !open || (item && item.inventory_only !== true)) return;
    const check = validateDraft(v);
    if ("field" in check) {
      await stateIssue(check);
      return;
    }
    const body = changes(check.value, item);
    if (!Object.keys(body).length) {
      problem = { field: "", text: tr("invNoChanges") };
      return;
    }
    problem = { field: "", text: "" };
    busy = true;
    let rejection: Feedback | undefined;
    try {
      const result = await api<Server>(
        item ? "/servers/" + item.id : "/servers",
        { method: item ? "PATCH" : "POST", body },
      );
      if (!result || !routeID("/servers/" + result.id)) throw Error();
      onsave(result);
    } catch (e) {
      rejection = issue(e);
    } finally {
      busy = false;
    }
    if (rejection) await stateIssue(rejection);
  }
</script>
<Modal {open} title={tr(item?'invEdit':'invNew')} {busy} closeLabel={tr('cancel')} onclose={oncancel}>
<p>{tr('invAddHint')}</p>
<form class="identity-fields" bind:this={form} onsubmit={e=>{e.preventDefault();void save()}}>
<FormField label={tr('invName')} error={err('name')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={v.name} onchange={x=>v.name=x} invalid={bad} describedBy={hint} autocomplete="off"/>{/snippet}</FormField>
<FormField label={tr('invHost')} hint={tr('invAddressHint')} error={err('host')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={v.host} onchange={x=>v.host=x} invalid={bad} describedBy={hint} autocomplete="off"/>{/snippet}</FormField>
<FormField label={tr('invPort')} error={err('port')}>{#snippet children(id,hint,bad)}<input {id} disabled={busy} type="text" inputmode="numeric" value={v.port} oninput={e=>v.port=e.currentTarget.value} aria-invalid={bad||undefined} aria-describedby={hint}/>{/snippet}</FormField>
<FormField label={tr('invGroup')} error={err('group_id')}>{#snippet children(id,hint,bad)}<Select {id} disabled={busy} value={v.group_id} choices={options} onchange={x=>v.group_id=x} invalid={bad} describedBy={hint}/>{/snippet}</FormField>
<FormField label={tr('invCountry')} error={err('country')}>{#snippet children(id,hint,bad)}<Select {id} disabled={busy} value={v.country} choices={countries} onchange={x=>v.country=x} invalid={bad} describedBy={hint}/>{/snippet}</FormField>
<FormField label={tr('invTags')} hint={tr('invTagsHint')} error={err('tags')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={v.tags} onchange={x=>v.tags=x} invalid={bad} describedBy={hint} autocomplete="off"/>{/snippet}</FormField>
<div class="identity-wide"><FormField label={tr('invDescription')} error={err('description')}>{#snippet children(id,hint,bad)}<textarea {id} disabled={busy} rows="2" value={v.description} oninput={e=>v.description=e.currentTarget.value} aria-invalid={bad||undefined} aria-describedby={hint}></textarea>{/snippet}</FormField></div>
{#if problem.text&&!['name','host','port','group_id','country','tags','description'].includes(problem.field)}<p role="alert" class="identity-wide">{problem.text}</p>{/if}
<div class="identity-actions identity-wide"><button type="submit" disabled={busy} aria-busy={busy}>{tr(item?'invSave':'invCreate')}</button></div>
</form>
</Modal>
