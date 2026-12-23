<script lang="ts">
  let {
    id,
    checked,
    onchange,
    describedBy,
    invalid = false,
    disabled = false,
  }: {
    id: string;
    checked: boolean;
    onchange: (v: boolean) => void;
    describedBy?: string;
    invalid?: boolean;
    disabled?: boolean;
  } = $props();
</script>
<input {id} type="checkbox" role="switch" {checked} {disabled} aria-invalid={invalid||undefined} aria-describedby={describedBy} onchange={e=>onchange(e.currentTarget.checked)} />
