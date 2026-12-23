<script lang="ts">
  import { tick } from "svelte";
  type Entry = { id: number; stream: "stdout" | "stderr"; text: string };
  let {
    entries,
    labels,
  }: {
    entries: readonly Entry[];
    labels: {
      title: string;
      search: string;
      stream: string;
      all: string;
      stdout: string;
      stderr: string;
      follow: string;
      wrap: string;
      empty: string;
    };
  } = $props();
  let query = $state(""),
    stream = $state("all"),
    wrap = $state(false),
    follow = $state(true),
    scroll = $state(0),
    height = $state(240),
    width = $state(0),
    view: HTMLDivElement;
  let revision = $state(0);
  const measured = new Map<string, number>();
  const line = 24;
  let filtered = $derived(
    entries.filter(
      (e) =>
        (stream === "all" || e.stream === stream) &&
        (!query ||
          e.text.toLocaleLowerCase().includes(query.toLocaleLowerCase())),
    ),
  );
  const key = (id: number) => [id, Math.round(width), wrap].join(":");
  let offsets = $derived.by(() => {
    void revision;
    let n = 0;
    const a = [0];
    for (const e of filtered) {
      n += measured.get(key(e.id)) ?? line;
      a.push(n);
    }
    return a;
  });
  function at(y: number) {
    let lo = 0,
      hi = filtered.length;
    while (lo < hi) {
      const m = (lo + hi) >> 1;
      if (offsets[m + 1] <= y) lo = m + 1;
      else hi = m;
    }
    return lo;
  }
  let start = $derived(Math.max(0, at(scroll) - 4)),
    end = $derived(Math.min(filtered.length, at(scroll + height) + 6));
  function measure(id: number) {
    return (node: HTMLElement) => {
      const observer = new ResizeObserver(([r]) => {
        const h = Math.max(
          line,
          r.borderBoxSize?.[0]?.blockSize ?? node.offsetHeight,
        );
        const k = key(id);
        if (measured.get(k) !== h) {
          measured.set(k, h);
          revision++;
        }
      });
      observer.observe(node);
      return () => observer.disconnect();
    };
  }
  function spacer(n: number) {
    return (node: HTMLElement) => {
      node.style.height = n + "px";
    };
  }
  $effect(() => {
    const n = entries.length;
    const tail = entries[n - 1]?.id;
    if (follow && view && tail !== undefined) {
      void tick().then(() => {
        if (follow && view) view.scrollTop = view.scrollHeight;
      });
    }
  });
  $effect(() => {
    void query;
    void stream;
    if (view) view.scrollTop = 0;
  });
</script>
<div class="log-viewer"><div class="toolbar"><label>{labels.search}<input type="search" bind:value={query}/></label><label>{labels.stream}<select bind:value={stream}><option value="all">{labels.all}</option><option value="stdout">{labels.stdout}</option><option value="stderr">{labels.stderr}</option></select></label><label><input type="checkbox" bind:checked={follow}/>{labels.follow}</label><label><input type="checkbox" bind:checked={wrap}/>{labels.wrap}</label></div>
<!-- svelte-ignore a11y_no_noninteractive_tabindex (This independent scroll region needs keyboard access even where overflow is not natively tabbable.) -->
<div class={['log-window',{wrapped:wrap}]} role="region" aria-label={labels.title} tabindex="0" bind:this={view} bind:clientHeight={height} bind:clientWidth={width} onscroll={()=>scroll=view.scrollTop}>
<div aria-hidden="true" {@attach spacer(offsets[start]??0)}></div>{#each filtered.slice(start,end) as item (item.id)}<div class="log-line" {@attach measure(item.id)}><span class="log-stream">{labels[item.stream]}</span> <span>{item.text}</span></div>{/each}<div aria-hidden="true" {@attach spacer((offsets.at(-1)??0)-(offsets[end]??0))}></div>{#if !filtered.length}<p>{labels.empty}</p>{/if}
</div></div>
