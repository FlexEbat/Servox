<script lang="ts">
  let { label, rows = 3 }: { label: string; rows?: number } = $props();
</script>
<div class="skeleton" role="status"><span class="sr-only">{label}</span>{#each Array.from({length:Math.max(1,Math.min(12,Math.floor(rows)))}) as _,i (i)}<span class="skeleton-line" aria-hidden="true"></span>{/each}</div>
