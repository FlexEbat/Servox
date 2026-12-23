<script lang="ts">
  import { onMount } from "svelte";
  import type UPlot from "uplot";
  import "uplot/dist/uPlot.min.css";
  type Series = {
    label: string;
    values: readonly (number | null)[];
    area?: boolean;
  };
  let {
    title,
    x,
    series,
    legendLabel,
    emptyLabel,
    compact = false,
  }: {
    title: string;
    x: readonly number[];
    series: readonly Series[];
    legendLabel: string;
    emptyLabel: string;
    compact?: boolean;
  } = $props();
  let host: HTMLDivElement,
    ctor = $state.raw<typeof UPlot>(),
    instance = $state.raw<UPlot>(),
    themeRev = $state(0),
    hidden = $state<string[]>([]);
  onMount(() => {
    let alive = true;
    void import("uplot").then((m) => {
      if (alive) ctor = m.default;
    });
    const refresh = () => themeRev++;
    const m = new MutationObserver(refresh);
    m.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"],
    });
    const query = matchMedia("(prefers-color-scheme: dark)");
    query.addEventListener("change", refresh);
    return () => {
      alive = false;
      m.disconnect();
      query.removeEventListener("change", refresh);
    };
  });
  $effect(() => {
    const P = ctor;
    void themeRev;
    if (!P || !host || !x.length || !series.length) return;
    const c = getComputedStyle(host);
    const color = (name: string) => c.getPropertyValue(name).trim();
    const height = compact ? 48 : 184;
    const options: UPlot.Options = {
      width: Math.max(1, host.clientWidth),
      height,
      legend: { show: false },
      cursor: { show: !compact },
      select: { show: false, left: 0, top: 0, width: 0, height: 0 },
      scales: { x: { time: true } },
      axes: compact
        ? [{ show: false }, { show: false }]
        : [
            { stroke: color("--muted"), grid: { stroke: color("--border") } },
            { stroke: color("--muted"), grid: { stroke: color("--border") } },
          ],
      series: [
        {},
        ...series.map((s, i) => ({
          label: s.label,
          stroke: color("--chart-" + (i % 4)),
          fill: s.area ? color("--chart-fill-" + (i % 4)) : undefined,
          width: 2,
          points: { show: false },
        })),
      ],
    };
    const data: UPlot.AlignedData = [
      [...x],
      ...series.map((s) => x.map((_, i) => s.values[i] ?? null)),
    ];
    const p = new P(options, data, host);
    instance = p;
    const ro = new ResizeObserver(() =>
      p.setSize({ width: Math.max(1, host.clientWidth), height }),
    );
    ro.observe(host);
    return () => {
      ro.disconnect();
      p.destroy();
      instance = undefined;
    };
  });
  $effect(() => {
    if (instance)
      series.forEach((s, i) =>
        instance?.setSeries(i + 1, { show: !hidden.includes(s.label) }),
      );
  });
  function toggle(label: string) {
    hidden = hidden.includes(label)
      ? hidden.filter((x) => x !== label)
      : [...hidden, label];
  }
</script>
<figure class={['chart',{compact}]}><figcaption class={{'sr-only':compact}}>{title}</figcaption><div bind:this={host} aria-hidden="true"></div>{#if !x.length||!series.length}<span>{emptyLabel}</span>{/if}
{#if !compact}<div class="chart-legend" role="group" aria-label={legendLabel}>{#each series as s (s.label)}<button type="button" class="secondary" aria-pressed={!hidden.includes(s.label)} onclick={()=>toggle(s.label)}>{s.label}</button>{/each}</div>{/if}
<ul class="sr-only">{#each series as s (s.label)}<li>{s.label}: {s.values.at(-1)??emptyLabel}</li>{/each}</ul></figure>
