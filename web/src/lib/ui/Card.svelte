<script lang="ts">
  import type { Snippet } from "svelte";
  let {
    title,
    children,
    busy,
  }: { title: string; children: Snippet; busy?: boolean } = $props();
  const id = $props.id();
</script>
<section class="card" aria-labelledby={id} aria-busy={busy}>
  <h2 {id}>{title}</h2>
  <div class="card-body">{@render children()}</div>
</section>
