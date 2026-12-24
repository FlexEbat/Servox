<script lang="ts">
  import Card from "../../lib/ui/Card.svelte";
  import EmptyState from "../../lib/ui/EmptyState.svelte";
  import { tr } from "../identity/model";
  import { recordedFacts, factLabels, type RecordedFacts } from "./detail-data";
  let { value }: { value?: RecordedFacts } = $props();
  let facts = $derived(recordedFacts(value)),
    hasFacts = $derived(Object.values(facts).some(Boolean));
</script>
<Card title={tr('factsTitle')}><p class="catalog-source-note">{tr('factsSource')}</p>
{#if hasFacts}<dl class="identity-facts catalog-history">{#each factLabels as label (label[0])}<div><dt>{tr(label[1])}</dt><dd>{facts[label[0]]||tr('factsMissing')}</dd></div>{/each}</dl>{:else}<EmptyState title={tr('factsEmpty')} detail={tr('factsEmptyHint')}/>{/if}
</Card>
