<script lang="ts">
  import type { Snippet } from "svelte";
  let {
    title,
    detail,
    action,
  }: { title: string; detail?: string; action?: Snippet } = $props();
</script>
<div class="empty-state"><strong>{title}</strong>{#if detail}<p>{detail}</p>{/if}{#if action}{@render action()}{/if}</div>
