<script lang="ts">
  let {
    id,
    value = "",
    onchange,
    type = "text",
    describedBy,
    invalid = false,
    disabled = false,
    required = false,
    autocomplete,
    maxlength,
  }: {
    id: string;
    value?: string;
    onchange: (s: string) => void;
    type?: "text" | "email" | "search" | "url";
    describedBy?: string;
    invalid?: boolean;
    disabled?: boolean;
    required?: boolean;
    autocomplete?: import("svelte/elements").HTMLInputAttributes["autocomplete"];
    maxlength?: number;
  } = $props();
</script>
<input {id} {value} {type} {disabled} {required} {autocomplete} {maxlength} aria-describedby={describedBy} aria-invalid={invalid||undefined} oninput={e=>onchange(e.currentTarget.value)} />
