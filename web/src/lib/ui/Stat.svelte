<script lang="ts">
  let {
    label,
    value,
    detail,
  }: { label: string; value: string; detail?: string } = $props();
</script>
<dl class="stat"><dt>{label}</dt><dd>{value}{#if detail}<small>{detail}</small>{/if}</dd></dl>
