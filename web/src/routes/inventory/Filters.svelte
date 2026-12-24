<script lang="ts">
  import Card from "../../lib/ui/Card.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Input from "../../lib/ui/Input.svelte";
  import Select from "../../lib/ui/Select.svelte";
  import { tr } from "../identity/model";
  import {
    blankFilters,
    countryChoices,
    statusText,
    recordedStatuses,
    type Filters,
    type Group,
  } from "./model";
  let {
    groups,
    tags,
    apply,
    applied,
  }: {
    groups: Group[];
    tags: string[];
    apply: (f: Filters) => void;
    applied: Filters;
  } = $props();
  let draft = $state(blankFilters());
  $effect(() => {
    draft = { ...applied };
  });
  $effect(() => {
    if (draft.group_id && !groups.some((g) => g.id === draft.group_id))
      draft.group_id = "";
    if (draft.tag && !tags.includes(draft.tag)) draft.tag = "";
  });
  let sections = $derived([
    { value: "", label: tr("invAllSections") },
    ...groups.map((g) => ({ value: g.id, label: g.name })),
  ]);
  let tagOptions = $derived([
    { value: "", label: tr("invAllTags") },
    ...tags.map((value) => ({ value, label: value })),
  ]);
  const countries = [
    { value: "", label: tr("invAllCountries") },
    ...countryChoices,
  ];
  const statuses = [
    { value: "", label: tr("invAllStatuses") },
    ...recordedStatuses.map((value) => ({
      value,
      label: statusText(value, true),
    })),
  ];
  function clear() {
    draft = blankFilters();
    apply({ ...draft });
  }
</script>
<Card title={tr('invFilters')}><form class="identity-fields" onsubmit={e=>{e.preventDefault();apply({...draft})}}>
<FormField label={tr('invSearch')}>{#snippet children(id,hint,bad)}<Input {id} type="search" value={draft.q} onchange={x=>draft.q=x} maxlength={253} describedBy={hint} invalid={bad}/>{/snippet}</FormField>
<FormField label={tr('invGroup')}>{#snippet children(id,hint,bad)}<Select {id} value={draft.group_id} choices={sections} onchange={x=>draft.group_id=x} describedBy={hint} invalid={bad}/>{/snippet}</FormField>
<FormField label={tr('invCountry')}>{#snippet children(id,hint,bad)}<Select {id} value={draft.country} choices={countries} onchange={x=>draft.country=x} describedBy={hint} invalid={bad}/>{/snippet}</FormField>
<FormField label={tr('invTag')}>{#snippet children(id,hint,bad)}<Select {id} value={draft.tag} choices={tagOptions} onchange={x=>draft.tag=x} describedBy={hint} invalid={bad}/>{/snippet}</FormField>
<FormField label={tr('invStatus')}>{#snippet children(id,hint,bad)}<Select {id} value={draft.status} choices={statuses} onchange={x=>draft.status=x} describedBy={hint} invalid={bad}/>{/snippet}</FormField>
<div class="identity-actions identity-wide"><button type="submit">{tr('filterApply')}</button><button type="button" class="secondary" onclick={clear}>{tr('filterClear')}</button></div></form></Card>
