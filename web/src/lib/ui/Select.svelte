<script lang="ts">
  let {
    id,
    value,
    choices,
    onchange,
    describedBy,
    invalid = false,
    disabled = false,
  }: {
    id: string;
    value: string;
    choices: ReadonlyArray<{ value: string; label: string }>;
    onchange: (value: string) => void;
    describedBy?: string;
    invalid?: boolean;
    disabled?: boolean;
  } = $props();
</script>
<select {id} {value} {disabled} aria-describedby={describedBy} aria-invalid={invalid || undefined} onchange={(e)=>onchange(e.currentTarget.value)}>
  {#each choices as item (item.value)}<option value={item.value}>{item.label}</option>{/each}
</select>
