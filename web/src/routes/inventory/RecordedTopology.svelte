<script lang="ts">
  import Card from "../../lib/ui/Card.svelte";
  import { tr } from "../identity/model";
  import {
    recordedTopology,
    topologyLabel,
    type RecordedTopology,
  } from "./detail-data";
  let { value }: { value?: RecordedTopology } = $props();
  let topology = $derived(recordedTopology(value));
</script>
<Card title={tr('topologyTitle')}><p>{tr('topologyHint')}</p>
{#if topology}<dl class="identity-facts"><div><dt>{tr('topologyRelation')}</dt><dd>{tr(topologyLabel(topology.topology_state))}</dd></div><div><dt>{tr('topologyJump')}</dt><dd>{topology.jump_server_id?tr('topologyID',{id:topology.jump_server_id}):tr('notProvided')}</dd></div><div><dt>{tr('topologyDependents')}</dt><dd>{topology.dependent_count}</dd></div></dl>{:else}<p>{tr('topologyEmpty')}</p>{/if}</Card>
