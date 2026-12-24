<script lang="ts">
  import { tr } from "../identity/model";
  import {
    groupName,
    statusText,
    selectedOnPage,
    type Server,
    type Group,
  } from "./model";
  let { items, groups }: { items: Server[]; groups: Group[] } = $props();
  let selected = $state<string[]>([]);
  const selector = $props.id();
  let pageSelector = $state<HTMLInputElement>();
  function unselect() {
    selected = [];
    pageSelector?.focus();
  }
  let all = $derived(
    items.length > 0 && items.every((x) => selected.includes(x.id)),
  );
  let some = $derived(items.some((x) => selected.includes(x.id)));
  const labels = [
    "invName",
    "invGroup",
    "invCountry",
    "invTags",
    "invStatus",
  ] as const;
</script>
<div class="inventory-selection">
<label for={selector}><input id={selector} bind:this={pageSelector} type="checkbox" checked={all} indeterminate={some&&!all} onchange={e=>selected=selectedOnPage(selected,items.map(x=>x.id),e.currentTarget.checked)}/>{tr('invChoosePage')}</label>
<span role="status">{tr('invSelected',{count:selected.length})}</span>
{#if selected.length}<button type="button" class="secondary" onclick={unselect}>{tr('invUnselect')}</button>{/if}</div>
<p class="inventory-hint">{tr('invSelectedScope')}</p>
<div class="data-grid inventory-table"><table><caption class="sr-only">{tr('invCaption')}</caption><thead><tr><th scope="col">{tr('invSelectTitle')}</th>{#each labels as key (key)}<th scope="col">{tr(key)}</th>{/each}</tr></thead>
<tbody>{#each items as item (item.id)}<tr><td><span class="mobile-label" aria-hidden="true">{tr('invSelectTitle')}</span><input type="checkbox" aria-label={tr('invChooseRow',{name:item.name})} checked={selected.includes(item.id)} onchange={e=>selected=selectedOnPage(selected,[item.id],e.currentTarget.checked)}/></td>
<td><span class="mobile-label" aria-hidden="true">{tr('invName')}</span><div><a class="inventory-name" href={'/servers/'+item.id}>{item.name}</a><span class="inventory-host">{item.host}</span></div></td>
<td><span class="mobile-label" aria-hidden="true">{tr('invGroup')}</span>{groupName(item.group_id,groups)}</td>
<td><span class="mobile-label" aria-hidden="true">{tr('invCountry')}</span>{item.country||tr('invNoCountry')}</td>
<td><span class="mobile-label" aria-hidden="true">{tr('invTags')}</span><span>{item.tags.join(', ')||tr('invNoTags')}</span></td>
<td><span class="mobile-label" aria-hidden="true">{tr('invStatus')}</span><span class="inventory-state">{statusText(item.status,!item.inventory_only)}</span></td></tr>{/each}</tbody></table></div>
