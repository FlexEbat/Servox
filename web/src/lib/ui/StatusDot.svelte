<script lang="ts">
  let {
    state,
    label,
  }: { state: "checking" | "online" | "offline"; label: string } = $props();
</script>
<span class="result" role="status"><i class={state} aria-hidden="true"></i>{label}</span>
