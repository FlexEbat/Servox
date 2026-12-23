<script lang="ts">
  let {
    id,
    value,
    onchange,
    preview,
    locale,
    timezone,
    labels,
    describedBy,
    invalid = false,
  }: {
    id: string;
    value: string;
    onchange: (v: string) => void;
    preview: (
      expression: string,
      signal: AbortSignal,
    ) => Promise<readonly Date[]>;
    locale: string;
    timezone?: string;
    labels: { upcoming: string; loading: string; invalid: string; empty: string };
    describedBy?: string;
    invalid?: boolean;
  } = $props();
  let instants = $state<readonly Date[]>([]),
    phase = $state<"loading" | "ready" | "invalid" | "empty">("empty");
  $effect(() => {
    const expression = value.trim(),
      load = preview;
    instants = [];
    if (!expression) {
      phase = "empty";
      return;
    }
    const abort = new AbortController();
    phase = "loading";
    const timer = setTimeout(async () => {
      try {
        const result = await load(expression, abort.signal);
        if (!abort.signal.aborted) {
          instants = result;
          phase = result.length ? "ready" : "empty";
        }
      } catch {
        if (!abort.signal.aborted) phase = "invalid";
      }
    }, 150);
    return () => {
      abort.abort();
      clearTimeout(timer);
    };
  });
</script>
<div class="cron-field"><input {id} {value} maxlength="100" aria-invalid={invalid||phase==='invalid'||undefined} aria-describedby={[describedBy,id+'-preview'].filter(Boolean).join(' ')} oninput={e=>onchange(e.currentTarget.value)} /><div id={id+'-preview'} aria-live="polite">{#if phase==='ready'}<span>{labels.upcoming}</span><ol>{#each instants as instant,i (i)}<li><time datetime={instant.toISOString()} title={instant.toISOString()}>{new Intl.DateTimeFormat(locale,{dateStyle:'short',timeStyle:'short',timeZone:timezone}).format(instant)}</time></li>{/each}</ol>{:else}{labels[phase]}{/if}</div></div>
