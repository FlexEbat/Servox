<script lang="ts">
  import { tick } from "svelte";
  import Modal from "../../lib/ui/Modal.svelte";
  import Card from "../../lib/ui/Card.svelte";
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
    type CardValues,
    groupName,
  } from "./model";
  let {
    open,
    item,
    groups,
    oncancel,
    onsave,
    standalone = false,
    createCard,
  }: {
    open: boolean;
    item?: Server;
    groups: Group[];
    oncancel: () => void;
    onsave: (item: Server) => void;
    standalone?: boolean;
    createCard?: (body: Partial<CardValues>) => Promise<Server | undefined>;
  } = $props();
  let v = $state(draftFrom()),
    problem = $state<Feedback>({ field: "", text: "" }),
    busy = $state(false),
    form = $state<HTMLFormElement>(),
    review = $state<CardValues>(),
    reviewHeading = $state<HTMLElement>();
  let locked = $derived(
    !!item && (!item.host_key || !!item.host_key.fingerprint),
  );
  $effect(() => {
    if (open) {
      v = draftFrom(item);
      problem = { field: "", text: "" };
      review = undefined;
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
    review = undefined;
    await tick();
    form?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }
  async function back() {
    review = undefined;
    await tick();
    form?.querySelector<HTMLInputElement>("input")?.focus();
  }
  async function save() {
    if (busy || !open || (item && item.inventory_only !== true)) return;
    const check = validateDraft(v);
    if ("field" in check) {
      await stateIssue(check);
      return;
    }
    if (!item && !review) {
      review = check.value;
      problem = { field: "", text: "" };
      await tick();
      reviewHeading?.focus();
      return;
    }
    const body = changes(review ?? check.value, item);
    if (locked) {
      delete body.host;
      delete body.port;
    }
    if (!Object.keys(body).length) {
      problem = { field: "", text: tr("invNoChanges") };
      return;
    }
    problem = { field: "", text: "" };
    busy = true;
    let rejection: Feedback | undefined;
    try {
      const result =
        !item && createCard
          ? await createCard(body)
          : await api<Server>(item ? "/servers/" + item.id : "/servers", {
              method: item ? "PATCH" : "POST",
              body,
            });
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
{#snippet content()}
<p>{tr('invAddHint')}</p>{#if !item}<p>{tr(standalone?(review?'invWizardThreeTwo':'invWizardThreeOne'):(review?'invWizardStepTwo':'invWizardStepOne'))}</p>{/if}
<form class="identity-fields" bind:this={form} onsubmit={e=>{e.preventDefault();void save()}}>
{#if review}<div class="identity-wide"><h3 tabindex="-1" bind:this={reviewHeading}>{tr('invWizardReview')}</h3><dl class="identity-facts"><div><dt>{tr('invName')}</dt><dd>{review.name}</dd></div><div><dt>{tr('invHost')}</dt><dd><code>{review.host}</code></dd></div><div><dt>{tr('invPort')}</dt><dd>{review.port}</dd></div><div><dt>{tr('invGroup')}</dt><dd>{groupName(review.group_id,groups)}</dd></div><div><dt>{tr('invCountry')}</dt><dd>{review.country||tr('invNoCountry')}</dd></div><div><dt>{tr('invTags')}</dt><dd>{review.tags.join(', ')||tr('invNoTags')}</dd></div><div><dt>{tr('invDescription')}</dt><dd>{review.description||tr('notProvided')}</dd></div></dl><p>{tr(standalone?'invWizardThreeReviewHint':'invWizardReviewHint')}</p></div>
{:else}
{#if locked}<p class="identity-wide">{tr(item?.host_key?'pinLocked':'pinLockUnknown')}</p>{/if}
<FormField label={tr('invName')} error={err('name')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={v.name} onchange={x=>v.name=x} invalid={bad} describedBy={hint} autocomplete="off"/>{/snippet}</FormField>
<FormField label={tr('invHost')} hint={tr('invAddressHint')} error={err('host')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy||locked} value={v.host} onchange={x=>v.host=x} invalid={bad} describedBy={hint} autocomplete="off"/>{/snippet}</FormField>
<FormField label={tr('invPort')} error={err('port')}>{#snippet children(id,hint,bad)}<input {id} disabled={busy||locked} type="text" inputmode="numeric" value={v.port} oninput={e=>v.port=e.currentTarget.value} aria-invalid={bad||undefined} aria-describedby={hint}/>{/snippet}</FormField>
<FormField label={tr('invGroup')} error={err('group_id')}>{#snippet children(id,hint,bad)}<Select {id} disabled={busy} value={v.group_id} choices={options} onchange={x=>v.group_id=x} invalid={bad} describedBy={hint}/>{/snippet}</FormField>
<FormField label={tr('invCountry')} error={err('country')}>{#snippet children(id,hint,bad)}<Select {id} disabled={busy} value={v.country} choices={countries} onchange={x=>v.country=x} invalid={bad} describedBy={hint}/>{/snippet}</FormField>
<FormField label={tr('invTags')} hint={tr('invTagsHint')} error={err('tags')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={v.tags} onchange={x=>v.tags=x} invalid={bad} describedBy={hint} autocomplete="off"/>{/snippet}</FormField>
<div class="identity-wide"><FormField label={tr('invDescription')} error={err('description')}>{#snippet children(id,hint,bad)}<textarea {id} disabled={busy} rows="2" value={v.description} oninput={e=>v.description=e.currentTarget.value} aria-invalid={bad||undefined} aria-describedby={hint}></textarea>{/snippet}</FormField></div>
{/if}
{#if problem.text&&!['name','host','port','group_id','country','tags','description'].includes(problem.field)}<p role="alert" class="identity-wide">{problem.text}</p>{/if}
<div class="identity-actions identity-wide">{#if standalone}<button type="button" class="secondary" disabled={busy} onclick={oncancel}>{tr('cancel')}</button>{/if}{#if review}<button type="button" class="secondary" disabled={busy} onclick={()=>void back()}>{tr('invWizardBack')}</button>{/if}<button type="submit" disabled={busy} aria-busy={busy}>{tr(item?'invSave':review?'invCreate':'invWizardReview')}</button></div>
</form>
{/snippet}
{#if standalone}<Card title={tr('invNew')} {busy}>{@render content()}</Card>
{:else}<Modal {open} title={tr(item?'invEdit':'invNew')} {busy} closeLabel={tr('cancel')} onclose={oncancel}>{@render content()}</Modal>{/if}
