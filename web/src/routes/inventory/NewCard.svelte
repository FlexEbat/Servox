<script lang="ts">
  import { onMount, tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import Skeleton from "../../lib/ui/Skeleton.svelte";
  import CardEditor from "./CardEditor.svelte";
  import { api } from "../../lib/api";
  import { tr, type Phase, type PageData } from "../identity/model";
  import { routeID, type Group, type Server } from "./model";
  let groups = $state<Group[]>([]),
    phase = $state<Phase>("loading"),
    created = $state<Server>(),
    status = $state<HTMLElement>();
  let generation = 0;
  async function load() {
    const at = ++generation;
    phase = "loading";
    try {
      const data = await api<PageData<Group>>("/groups");
      if (at !== generation) return;
      if (
        !data ||
        !Array.isArray(data.items) ||
        data.items.some((x) => !routeID("/servers/" + x.id))
      )
        throw Error();
      groups = data.items;
      phase = "ready";
    } catch {
      if (at === generation) phase = "failed";
    }
  }
  onMount(() => {
    void load();
    return () => {
      generation++;
    };
  });
  async function saved(v: Server) {
    created = v;
    await tick();
    status?.focus();
  }
</script>
<a class="identity-link" href="/servers">{tr('invBack')}</a>
<div class="identity-stack">
{#if phase==='loading'}<Card title={tr('invNew')} busy={true}><Skeleton label={tr('invRefsLoading')}/></Card>
{:else if phase==='failed'}<Card title={tr('invNew')}><p role="alert">{tr('invRefsFailed')}</p><button class="secondary" onclick={()=>void load()}>{tr('invRefRetry')}</button></Card>
{:else if created}<Card title={tr('invNew')}><p role="status" tabindex="-1" bind:this={status}>{tr('invCreated')} <a href={'/servers/'+created.id}>{created.name}</a></p><p>{tr('invWizardReviewHint')}</p></Card>
{:else}<CardEditor open={true} standalone={true} {groups} oncancel={()=>location.assign('/servers')} onsave={saved}/>{/if}
</div>
