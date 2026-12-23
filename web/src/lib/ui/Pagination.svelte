<script lang="ts">
  let {
    page,
    pages,
    onchange,
    labels,
  }: {
    page: number;
    pages: number;
    onchange: (n: number) => void;
    labels: {
      navigation: string;
      previous: string;
      next: string;
      position: (at: number, total: number) => string;
    };
  } = $props();
  let count = $derived(Math.max(1, pages));
</script>
<nav class="pagination" aria-label={labels.navigation}><button type="button" class="secondary" disabled={page<=1} onclick={()=>onchange(page-1)}>{labels.previous}</button><span aria-live="polite">{labels.position(page,count)}</span><button type="button" class="secondary" disabled={page>=count} onclick={()=>onchange(page+1)}>{labels.next}</button></nav>
