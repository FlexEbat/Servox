<script lang="ts">
  import { onMount, tick } from "svelte";
  import Modal from "../../lib/ui/Modal.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Select from "../../lib/ui/Select.svelte";
  import { api } from "../../lib/api";
  import { tr, displayTime } from "../identity/model";
  import {
    reviewCard,
    bulkPayload,
    bulkCompleted,
    bulkFault,
    type BulkReview,
    type BulkAction,
    type BulkResult,
  } from "./bulk-maintenance";
  let {
    ids,
    locale,
    zone,
    oncancel,
    onresult,
  }: {
    ids: readonly string[];
    locale: string;
    zone: string;
    oncancel: () => void;
    onresult: (result: BulkResult) => void;
  } = $props();
  let review = $state<BulkReview[]>([]),
    loading = $state(true),
    saving = $state(false),
    action = $state<BulkAction>(""),
    until = $state(""),
    bad = $state(false),
    dateField = $state<HTMLInputElement>(),
    reviewHeading = $state<HTMLElement>();
  let active: AbortController | undefined,
    live = false,
    mutating = false;
  const choices = [
    { value: "", label: tr("bulkActionNone") },
    { value: "set", label: tr("bulkSet") },
    { value: "clear", label: tr("bulkClear") },
  ];
  function finish(outcome: BulkResult) {
    if (!live) return;
    live = false;
    mutating = false;
    active?.abort();
    active = undefined;
    saving = false;
    onresult(outcome);
  }
  async function load() {
    const controller = new AbortController();
    active = controller;
    try {
      const responses = await Promise.all(
        ids.map(async (id) =>
          reviewCard(
            await api<unknown>("/servers/" + id, { signal: controller.signal }),
            id,
          ),
        ),
      );
      if (!live) return;
      if (!responses.every((item): item is BulkReview => item !== null)) {
        finish({ kind: "failed", reason: "bulkReviewFailed" });
        return;
      }
      review = responses;
      if (review.length !== ids.length) {
        finish({ kind: "failed", reason: "bulkReviewFailed" });
        return;
      }
      loading = false;
      await tick();
      if (live) reviewHeading?.focus();
    } catch {
      if (live) finish({ kind: "failed", reason: "bulkReviewFailed" });
    } finally {
      if (active === controller) active = undefined;
    }
  }
  onMount(() => {
    live = true;
    void load();
    const hide = () => {
      if (live)
        finish({
          kind: "failed",
          reason: mutating ? "bulkUncertain" : "bulkReviewFailed",
        });
    };
    window.addEventListener("pagehide", hide);
    return () => {
      window.removeEventListener("pagehide", hide);
      live = false;
      active?.abort();
      active = undefined;
    };
  });
  function choose(value: string) {
    if (saving) return;
    action = value === "set" ? "set" : value === "clear" ? "clear" : "";
    until = "";
    bad = false;
  }
  async function submit() {
    if (!live || loading || saving || !action) return;
    const body = bulkPayload(review, action, until);
    if (!body) {
      if (action === "set") {
        bad = true;
        await tick();
        dateField?.focus();
      } else finish({ kind: "failed", reason: "bulkReviewFailed" });
      return;
    }
    bad = false;
    saving = true;
    mutating = true;
    const controller = new AbortController();
    active = controller;
    try {
      const response = await api<unknown>("/servers/maintenance", {
        method: "PUT",
        body,
        signal: controller.signal,
      });
      if (!live) return;
      mutating = false;
      finish(
        bulkCompleted(response, review, body.until)
          ? { kind: "success", count: review.length }
          : { kind: "failed", reason: "bulkUncertain" },
      );
    } catch (e) {
      if (live) {
        mutating = false;
        finish({ kind: "failed", reason: bulkFault(e) });
      }
    }
  }
  function cancel() {
    if (saving) return;
    live = false;
    active?.abort();
    active = undefined;
    oncancel();
  }
</script>
<Modal open={true} title={tr('bulkTitle')} busy={saving} closeLabel={tr('cancel')} onclose={cancel}>
{#if loading}<p role="status">{tr('bulkLoading')}</p>
{:else}
<p>{tr('bulkReview')}</p><h3 tabindex="-1" bind:this={reviewHeading}>{tr('bulkCount',{count:review.length})}</h3>
<ol class="identity-stack">{#each review as item (item.id)}<li><strong>{item.name}</strong><dl class="identity-facts"><div><dt>{tr('invHost')}</dt><dd><code>{item.host}</code></dd></div><div><dt>{tr('invPort')}</dt><dd>{item.port}</dd></div><div><dt>{tr('bulkCurrentDeadline')}</dt><dd>{#if item.maintenance_until}<time datetime={item.maintenance_until} title={item.maintenance_until}>{displayTime(item.maintenance_until,locale,zone)}</time>{:else}{tr('invMaintNone')}{/if}</dd></div></dl></li>{/each}</ol>
<form class="identity-form" onsubmit={e=>{e.preventDefault();void submit()}}>
<FormField label={tr('bulkAction')}>{#snippet children(id,hint,invalid)}<Select {id} disabled={saving} value={action} {choices} onchange={choose} describedBy={hint} {invalid}/>{/snippet}</FormField>
{#if action==='set'}<FormField label={tr('invMaintUntil')} hint={tr('invMaintHint')} error={bad?tr('invMaintError'):''}>{#snippet children(id,hint,invalid)}<input {id} type="datetime-local" bind:this={dateField} disabled={saving} value={until} oninput={e=>{until=e.currentTarget.value;bad=false}} aria-invalid={invalid||undefined} aria-describedby={hint}/>{/snippet}</FormField>{/if}
<div class="identity-actions"><button type="submit" disabled={!action||saving} aria-busy={saving}>{tr('bulkSubmit')}</button></div>
</form>
{/if}
</Modal>
