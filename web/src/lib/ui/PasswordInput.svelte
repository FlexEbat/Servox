<script lang="ts">
  let {
    id,
    value = "",
    onchange,
    showLabel,
    hideLabel,
    describedBy,
    invalid = false,
    disabled = false,
    autocomplete = "current-password",
  }: {
    id: string;
    value?: string;
    onchange: (s: string) => void;
    showLabel: string;
    hideLabel: string;
    describedBy?: string;
    invalid?: boolean;
    disabled?: boolean;
    autocomplete?: import("svelte/elements").HTMLInputAttributes["autocomplete"];
  } = $props();
  let visible = $state(false);
</script>
<div class="inline-controls"><input {id} {value} type={visible?'text':'password'} {autocomplete} {disabled} aria-invalid={invalid||undefined} aria-describedby={describedBy} oninput={e=>onchange(e.currentTarget.value)} /><button type="button" class="secondary" aria-controls={id} aria-pressed={visible} {disabled} onclick={()=>visible=!visible}>{visible?hideLabel:showLabel}</button></div>
