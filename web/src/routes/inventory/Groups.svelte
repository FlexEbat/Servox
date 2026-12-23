<script lang="ts">
  import { tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import Modal from "../../lib/ui/Modal.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Input from "../../lib/ui/Input.svelte";
  import Select from "../../lib/ui/Select.svelte";
  import ConfirmDialog from "../../lib/ui/ConfirmDialog.svelte";
  import EmptyState from "../../lib/ui/EmptyState.svelte";
  import { api } from "../../lib/api";
  import { tr } from "../identity/model";
  import { inventoryName, issue, type Group, type Feedback } from "./model";
  let {
    groups,
    refresh,
  }: { groups: Group[]; refresh: (deleted?: string) => Promise<void> } = $props();
  let newGroupButton = $state<HTMLButtonElement>();
  let selected = $state(""),
    mode = $state<"create" | "edit" | "delete" | null>(null),
    target = $state<Group>(),
    name = $state(""),
    position = $state("0"),
    problem = $state<Feedback>({ field: "", text: "" }),
    busy = $state(false),
    notice = $state(""),
    form = $state<HTMLFormElement>();
  let options = $derived(groups.map((g) => ({ value: g.id, label: g.name })));
  let current = $derived(groups.find((x) => x.id === selected) ?? groups[0]);
  function open(kind: typeof mode) {
    if (busy) return;
    target = kind === "create" ? undefined : current;
    name = target?.name ?? "";
    position = String(target?.position ?? 0);
    notice = "";
    problem = { field: "", text: "" };
    mode = kind;
  }
  async function flag(f: Feedback) {
    problem = f;
    await tick();
    form?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }
  async function submit() {
    if (!mode || busy) return;
    const value = inventoryName(name),
      pos = Number(position),
      deleting = mode === "delete";
    if (!deleting) {
      if (!value) {
        await flag({ field: "name", text: tr("invBadName") });
        return;
      }
      if (!/^\d+$/.test(position) || !Number.isInteger(pos) || pos > 1000000) {
        await flag({ field: "position", text: tr("invBadPosition") });
        return;
      }
    }
    const body = {
      ...(target?.name === value ? {} : { name: value }),
      ...(target?.position === pos ? {} : { position: pos }),
    };
    if (!deleting && !Object.keys(body).length) {
      problem = { field: "", text: tr("invNoChanges") };
      return;
    }
    busy = true;
    let rejection: Feedback | undefined;
    problem = { field: "", text: "" };
    try {
      const path = target ? "/groups/" + target.id : "/groups";
      const result = await api<Group>(
        path,
        deleting
          ? { method: "DELETE" }
          : { method: target ? "PATCH" : "POST", body },
      );
      if (!deleting && !result) throw Error();
      selected = result?.id ?? "";
      await refresh(deleting ? target?.id : undefined);
      mode = null;
      notice = tr("invGroupSaved");
    } catch (e) {
      rejection = issue(e);
    } finally {
      busy = false;
    }
    if (rejection) await flag(rejection);
    else if (deleting && !groups.length) {
      await tick();
      newGroupButton?.focus();
    }
  }
</script>
<Card title={tr('invGroupAdmin')}><p>{tr('invGroupHelp')}</p>
{#if groups.length}<FormField label={tr('invSingle')}>{#snippet children(id,hint,bad)}<Select {id} disabled={busy} value={current?.id??''} choices={options} onchange={x=>selected=x} describedBy={hint} invalid={bad}/>{/snippet}</FormField>{:else}<EmptyState title={tr('invGroupEmpty')}/>{/if}
<div class="identity-actions"><button type="button" class="secondary" bind:this={newGroupButton} disabled={busy} onclick={()=>open('create')}>{tr('invGroupNew')}</button>
{#if current}<button type="button" class="secondary" disabled={busy} onclick={()=>open('edit')}>{tr('invGroupEdit')}</button><button type="button" class="danger-outline" disabled={busy} onclick={()=>open('delete')}>{tr('invGroupDelete')}</button>{/if}</div>
{#if notice}<p role="status">{notice}</p>{/if}</Card>
<Modal open={mode==='edit'||mode==='create'} title={tr(mode==='edit'?'invGroupEdit':'invGroupNew')} {busy} closeLabel={tr('cancel')} onclose={()=>mode=null}>
<form class="identity-form" bind:this={form} onsubmit={e=>{e.preventDefault();void submit()}}>
<FormField label={tr('invGroupName')} error={problem.field==='name'?problem.text:''}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={name} onchange={x=>name=x} describedBy={hint} invalid={bad} autocomplete="off"/>{/snippet}</FormField>
<FormField label={tr('invGroupPosition')} hint={tr('invGroupPositionHint')} error={problem.field==='position'?problem.text:''}>{#snippet children(id,hint,bad)}<input {id} disabled={busy} type="text" inputmode="numeric" value={position} oninput={e=>position=e.currentTarget.value} aria-invalid={bad||undefined} aria-describedby={hint}/>{/snippet}</FormField>
{#if problem.text&&!['name','position'].includes(problem.field)}<p role="alert">{problem.text}</p>{/if}<div><button type="submit" disabled={busy} aria-busy={busy}>{tr('save')}</button></div></form></Modal>
<ConfirmDialog open={mode==='delete'} title={tr('invGroupDelete')} description={tr('invGroupConfirm')} phrase={target?.name??''} inputLabel={tr('invGroupPhrase')} confirmLabel={tr('invGroupDelete')} cancelLabel={tr('cancel')} {busy} failure={problem.text} oncancel={()=>mode=null} onconfirm={()=>void submit()}/>
