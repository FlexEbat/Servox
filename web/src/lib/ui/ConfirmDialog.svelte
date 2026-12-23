<script lang="ts">
  import Modal from "./Modal.svelte";
  import FormField from "./FormField.svelte";
  import Input from "./Input.svelte";
  import Button from "./Button.svelte";
  let {
    open,
    title,
    description,
    phrase,
    inputLabel,
    confirmLabel,
    cancelLabel,
    onconfirm,
    oncancel,
  }: {
    open: boolean;
    title: string;
    description: string;
    phrase: string;
    inputLabel: string;
    confirmLabel: string;
    cancelLabel: string;
    onconfirm: () => void;
    oncancel: () => void;
  } = $props();
  let typed = $state(""),
    sent = $state(false);
  $effect(() => {
    if (open && phrase) {
      typed = "";
      sent = false;
    }
  });
  function submit() {
    if (!sent && phrase && typed === phrase) {
      sent = true;
      onconfirm();
    }
  }
</script>
<Modal {open} {title} closeLabel={cancelLabel} onclose={oncancel}>
<p>{description}</p><p><code>{phrase}</code></p><FormField label={inputLabel}>{#snippet children(id,hint,invalid)}<Input {id} value={typed} onchange={s=>typed=s} describedBy={hint} {invalid} autocomplete="off"/>{/snippet}</FormField>
<Button variant="danger" label={confirmLabel} disabled={!phrase||typed!==phrase||sent} onclick={submit}/>
</Modal>
