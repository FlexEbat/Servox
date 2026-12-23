<script lang="ts">
  import type { Snippet } from "svelte";
  let { title, children }: { title: string; children: Snippet } = $props();
  const id = $props.id();
</script>
<section class="card" aria-labelledby={id}>
  <h2 {id}>{title}</h2>
  <div class="card-body">{@render children()}</div>
</section>
