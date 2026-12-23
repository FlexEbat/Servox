<script lang="ts">
  let {
    from,
    to,
    onchange,
    labels,
  }: {
    from: string;
    to: string;
    onchange: (v: { from: string; to: string }) => void;
    labels: { group: string; from: string; to: string; invalid: string };
  } = $props();
  const id = $props.id();
  let invalid = $derived(!!from && !!to && from > to);
</script>
<fieldset class="range"><legend>{labels.group}</legend><label>{labels.from}<input type="datetime-local" value={from} aria-invalid={invalid||undefined} aria-describedby={invalid?id:undefined} onchange={e=>onchange({from:e.currentTarget.value,to})} /></label><label>{labels.to}<input type="datetime-local" value={to} aria-invalid={invalid||undefined} aria-describedby={invalid?id:undefined} onchange={e=>onchange({from,to:e.currentTarget.value})} /></label>{#if invalid}<span {id} role="alert">{labels.invalid}</span>{/if}</fieldset>
