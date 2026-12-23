<script lang="ts">
  let {
    id,
    seconds,
    onchange,
    labels,
    describedBy,
    invalid = false,
  }: {
    id: string;
    seconds: number | null;
    onchange: (v: number | null) => void;
    labels: { unit: string; seconds: string; minutes: string; hours: string };
    describedBy?: string;
    invalid?: boolean;
  } = $props();
  let scale = $state(1);
  function quantity(s: string) {
    const n = Number(s) * scale;
    onchange(s !== "" && Number.isSafeInteger(n) && n >= 0 ? n : null);
  }
</script>
<div class="inline-controls"><input {id} type="number" min="0" step="any" value={seconds===null?'':seconds/scale} aria-invalid={invalid||undefined} aria-describedby={describedBy} oninput={e=>quantity(e.currentTarget.value)} /><select aria-label={labels.unit} value={scale} onchange={e=>scale=Number(e.currentTarget.value)}><option value="1">{labels.seconds}</option><option value="60">{labels.minutes}</option><option value="3600">{labels.hours}</option></select></div>
