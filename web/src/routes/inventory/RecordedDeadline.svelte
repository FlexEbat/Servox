<script lang="ts">
  import { recordedInstant } from "./detail-data";
  import Card from "../../lib/ui/Card.svelte";
  import { tr, displayTime } from "../identity/model";
  let {
    until,
    locale,
    zone,
    readOnly,
  }: { until: string | null; locale: string; zone: string; readOnly: boolean } =
    $props();
  let date = $derived(recordedInstant(until));
</script>
<Card title={tr('maintRecorded')}><p>{tr('maintRecordedHint')}</p><dl class="identity-facts"><div><dt>{tr('invMaintUntil')}</dt><dd>{#if date}<details class="session-time"><summary title={date}><time datetime={date}>{displayTime(date,locale,zone)}</time></summary><span>{date}</span></details>{#if Date.parse(date)<=Date.now()}{tr('invMaintPast')}{/if}{:else}{tr(until===null?'invMaintNone':'notProvided')}{/if}</dd></div></dl>{#if readOnly}<p>{tr('maintReadOnly')}</p>{/if}</Card>
