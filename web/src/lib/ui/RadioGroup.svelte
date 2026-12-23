<script lang="ts">
  let {
    id,
    label,
    value,
    choices,
    onchange,
    describedBy,
    invalid = false,
    disabled = false,
  }: {
    id: string;
    label: string;
    value: string;
    choices: ReadonlyArray<{ value: string; label: string }>;
    onchange: (v: string) => void;
    describedBy?: string;
    invalid?: boolean;
    disabled?: boolean;
  } = $props();
</script>
<fieldset class="choice-list" {disabled} role="radiogroup" aria-invalid={invalid||undefined} aria-describedby={describedBy}><legend>{label}</legend>{#each choices as c,i (c.value)}<label><input id={i===0?id:id+'-'+i} type="radio" name={id} value={c.value} checked={value===c.value} onchange={()=>onchange(c.value)} />{c.label}</label>{/each}</fieldset>
