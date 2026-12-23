<script lang="ts">
  import type { Snippet } from "svelte";
  let {
    label,
    items,
    active,
    onchange,
    panel,
  }: {
    label: string;
    items: ReadonlyArray<{ id: string; label: string; disabled?: boolean }>;
    active: string;
    onchange: (id: string) => void;
    panel: Snippet<[string]>;
  } = $props();
  const base = $props.id();
  let root: HTMLDivElement;
  function key(e: KeyboardEvent, i: number) {
    const allowed = items
      .map((x, i) => (x.disabled ? -1 : i))
      .filter((n) => n >= 0);
    let ix = allowed.indexOf(i);
    if (ix < 0) return;
    switch (e.key) {
      case "ArrowRight":
        ix = (ix + 1) % allowed.length;
        break;
      case "ArrowLeft":
        ix = (ix + allowed.length - 1) % allowed.length;
        break;
      case "Home":
        ix = 0;
        break;
      case "End":
        ix = allowed.length - 1;
        break;
      default:
        return;
    }
    e.preventDefault();
    const n = allowed[ix];
    onchange(items[n].id);
    root.querySelector<HTMLButtonElement>('[data-tab="' + n + '"]')?.focus();
  }
</script>
<div bind:this={root}><div role="tablist" aria-label={label} class="tab-list">{#each items as item,i (item.id)}<button type="button" id={base+'-tab-'+i} data-tab={i} role="tab" class="secondary" tabindex={active===item.id?0:-1} aria-selected={active===item.id} aria-controls={base+'-panel-'+i} disabled={item.disabled} onclick={()=>onchange(item.id)} onkeydown={e=>key(e,i)}>{item.label}</button>{/each}</div>{#each items as item,i (item.id)}<div role="tabpanel" tabindex="0" id={base+'-panel-'+i} aria-labelledby={base+'-tab-'+i} hidden={active!==item.id}>{#if active===item.id}{@render panel(item.id)}{/if}</div>{/each}</div>
