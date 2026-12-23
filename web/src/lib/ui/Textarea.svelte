<script lang="ts">
  let {
    id,
    value = "",
    onchange,
    describedBy,
    invalid = false,
    disabled = false,
    rows = 4,
    readonly = false,
  }: {
    id: string;
    value?: string;
    onchange: (s: string) => void;
    describedBy?: string;
    invalid?: boolean;
    disabled?: boolean;
    rows?: number;
    readonly?: boolean;
  } = $props();
</script>
<textarea {id} {value} {rows} {disabled} {readonly} aria-invalid={invalid||undefined} aria-describedby={describedBy} oninput={e=>onchange(e.currentTarget.value)}></textarea>
