<script lang="ts">
  let {
    label,
    value,
    max = 100,
  }: { label: string; value?: number; max?: number } = $props();
  const id = $props.id();
</script>
<div class="field"><label for={id}>{label}</label><progress {id} value={value===undefined?undefined:Math.max(0,Math.min(value,max))} {max}></progress></div>
