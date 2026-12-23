<script lang="ts">
  let {
    label,
    tone = "neutral",
  }: { label: string; tone?: "neutral" | "positive" | "warning" | "critical" } =
    $props();
</script>
<span class={'badge '+tone}>{label}</span>
