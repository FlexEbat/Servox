<script lang="ts">
  let {
    id,
    values,
    choices,
    onchange,
    describedBy,
    invalid = false,
    disabled = false,
  }: {
    id: string;
    values: readonly string[];
    choices: ReadonlyArray<{ value: string; label: string }>;
    onchange: (v: string[]) => void;
    describedBy?: string;
    invalid?: boolean;
    disabled?: boolean;
  } = $props();
</script>
<select {id} multiple {disabled} aria-invalid={invalid||undefined} aria-describedby={describedBy} onchange={e=>onchange(Array.from(e.currentTarget.selectedOptions,o=>o.value))}>{#each choices as c (c.value)}<option value={c.value} selected={values.includes(c.value)}>{c.label}</option>{/each}</select>
