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
    busy = false,
    failure = "",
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
    busy?: boolean;
    failure?: string;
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
  $effect(() => {
    if (failure) sent = false;
  });
  function submit() {
    if (!sent && !busy && phrase && typed === phrase) {
      sent = true;
      onconfirm();
    }
  }
</script>
<Modal {open} {title} {busy} closeLabel={cancelLabel} onclose={oncancel}>
<p>{description}</p><p><code>{phrase}</code></p><FormField label={inputLabel}>{#snippet children(id,hint,invalid)}<Input {id} value={typed} onchange={s=>typed=s} describedBy={hint} {invalid} autocomplete="off"/>{/snippet}</FormField>
{#if failure}<p role="alert">{failure}</p>{/if}
<Button variant="danger" label={confirmLabel} loading={busy} disabled={!phrase||typed!==phrase||sent} onclick={submit}/>
</Modal>
