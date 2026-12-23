<script lang="ts">
  import type { Snippet } from "svelte";
  let { label, children }: { label: string; children: Snippet } = $props();
</script>
<div role="group" class="toolbar" aria-label={label}>{@render children()}</div>
