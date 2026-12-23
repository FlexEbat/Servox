<script lang="ts">
  import { tick, type Snippet } from "svelte";
  let {
    open,
    title,
    closeLabel,
    busy = false,
    onclose,
    children,
  }: {
    open: boolean;
    title: string;
    closeLabel: string;
    busy?: boolean;
    onclose: () => void;
    children: Snippet;
  } = $props();
  const titleID = $props.id();
  let dlg: HTMLDialogElement;
  let restore: HTMLElement | null = null;
  $effect(() => {
    if (!dlg) return;
    if (open && !dlg.open) {
      restore =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null;
      dlg.showModal();
    } else if (!open && dlg.open) {
      dlg.close();
      const to = restore;
      restore = null;
      void tick().then(() => {
        if (to?.isConnected) to.focus();
      });
    }
  });
  function trap(e: KeyboardEvent) {
    if (e.key !== "Tab") return;
    const nodes = Array.from(
      dlg.querySelectorAll<HTMLElement>(
        'button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),a[href],[tabindex="0"]',
      ),
    ).filter((n) => n.getClientRects().length);
    const first = nodes[0],
      last = nodes[nodes.length - 1];
    if (!first) return;
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }
</script>
<dialog bind:this={dlg} aria-labelledby={titleID} aria-busy={busy||undefined} oncancel={e=>{e.preventDefault();if(!busy)onclose()}} onkeydown={trap}>
<div class="dialog-body"><h2 id={titleID}>{title}</h2>{@render children()}<button type="button" class="secondary" disabled={busy} onclick={onclose}>{closeLabel}</button></div>
</dialog>
