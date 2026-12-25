<script lang="ts">
  import Card from "../../lib/ui/Card.svelte";
  import EmptyState from "../../lib/ui/EmptyState.svelte";
  import { tr, displayTime } from "../identity/model";
  import {
    recordedFacts,
    recordedFactsTime,
    factLabels,
    type RecordedFacts,
  } from "./detail-data";
  let {
    value,
    at,
    locale,
    zone,
  }: { value?: RecordedFacts; at?: string; locale: string; zone: string } =
    $props();
  let facts = $derived(recordedFacts(value)),
    hasFacts = $derived(Object.values(facts).some(Boolean)),
    time = $derived(recordedFactsTime(at));
</script>
<Card title={tr('factsTitle')}><p class="catalog-source-note">{tr('factsSource')}</p>
{#if hasFacts}{#if time}<dl class="identity-facts"><div><dt>{tr('factsRecordedAt')}</dt><dd><time datetime={time} title={time}>{displayTime(time,locale,zone)}</time></dd></div></dl>{:else}<p>{tr('factsLegacyTime')}</p>{/if}<dl class="identity-facts catalog-history">{#each factLabels as label (label[0])}<div><dt>{tr(label[1])}</dt><dd>{facts[label[0]]||tr('factsMissing')}</dd></div>{/each}</dl>{:else}<EmptyState title={tr('factsEmpty')} detail={tr('factsEmptyHint')}/>{/if}
</Card>
