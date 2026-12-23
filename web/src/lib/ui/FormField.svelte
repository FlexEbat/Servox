<script lang="ts">
  import type { Snippet } from "svelte";
  let {
    label,
    hint = "",
    error = "",
    children,
  }: {
    label: string;
    hint?: string;
    error?: string;
    children: Snippet<[string, string | undefined, boolean]>;
  } = $props();
  const id = $props.id();
  let help = $derived(
    [hint && id + "-hint", error && id + "-error"].filter(Boolean).join(" ") ||
      undefined,
  );
</script>
<div class="field">
  <label for={id}>{label}</label>
  {@render children(id,help,!!error)}
  {#if hint}<small id={id+'-hint'}>{hint}</small>{/if}
  {#if error}<small id={id+'-error'} role="alert">{error}</small>{/if}
</div>
