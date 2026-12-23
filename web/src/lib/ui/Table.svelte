<script lang="ts">
  import Pagination from "./Pagination.svelte";
  type Row = { id: string; cells: Record<string, string | number | null> };
  let {
    caption,
    columns,
    rows,
    selected,
    onselect,
    pageSize = 20,
    locale = "ru",
    labels,
  }: {
    caption: string;
    columns: ReadonlyArray<{ key: string; label: string }>;
    rows: readonly Row[];
    selected: readonly string[];
    onselect: (ids: string[]) => void;
    pageSize?: number;
    locale?: string;
    labels: {
      empty: string;
      selectPage: string;
      selectRow: (id: string) => string;
      navigation: string;
      previous: string;
      next: string;
      position: (at: number, total: number) => string;
    };
  } = $props();
  const uid = $props.id();
  let sort = $state(""),
    direction = $state<1 | -1>(1),
    page = $state(1);
  let perPage = $derived(Math.max(1, Math.floor(pageSize))),
    totalPages = $derived(Math.max(1, Math.ceil(rows.length / perPage))),
    current = $derived(Math.min(page, totalPages));
  let ordered = $derived.by(() => {
    const data = [...rows];
    if (!sort) return data;
    const collator = new Intl.Collator(locale, {
      numeric: true,
      sensitivity: "base",
    });
    return data.sort((a, b) => {
      const x = a.cells[sort],
        y = b.cells[sort];
      return (
        direction *
        (typeof x === "number" && typeof y === "number"
          ? x - y
          : collator.compare(String(x ?? ""), String(y ?? "")))
      );
    });
  });
  let visible = $derived(
      ordered.slice((current - 1) * perPage, current * perPage),
    ),
    all = $derived(
      visible.length > 0 && visible.every((r) => selected.includes(r.id)),
    ),
    some = $derived(visible.some((r) => selected.includes(r.id)));
  function order(key: string) {
    direction = sort === key && direction === 1 ? -1 : 1;
    sort = key;
    page = 1;
  }
  function set(ids: string[], checked: boolean) {
    const result = new Set(selected);
    for (const id of ids) {
      if (checked) result.add(id);
      else result.delete(id);
    }
    onselect([...result]);
  }
</script>
<div class="data-grid"><table><caption>{caption}</caption><thead><tr><th scope="col"><label class="sr-only" for={uid+'-page'}>{labels.selectPage}</label><input id={uid+'-page'} type="checkbox" checked={all} indeterminate={some&&!all} disabled={!visible.length} aria-label={labels.selectPage} onchange={e=>set(visible.map(r=>r.id),e.currentTarget.checked)} /></th>{#each columns as c (c.key)}<th scope="col" aria-sort={sort===c.key?(direction===1?'ascending':'descending'):'none'}><button type="button" class="secondary" onclick={()=>order(c.key)}>{c.label}</button></th>{/each}</tr></thead><tbody>{#each visible as row (row.id)}<tr><td><input type="checkbox" checked={selected.includes(row.id)} aria-label={labels.selectRow(row.id)} onchange={e=>set([row.id],e.currentTarget.checked)} /></td>{#each columns as c (c.key)}<td><span class="mobile-label" aria-hidden="true">{c.label}</span>{row.cells[c.key]??''}</td>{/each}</tr>{:else}<tr><td colspan={columns.length+1}>{labels.empty}</td></tr>{/each}</tbody></table><Pagination page={current} pages={totalPages} onchange={n=>page=n} {labels}/></div>
