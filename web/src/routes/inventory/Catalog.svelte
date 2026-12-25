<script lang="ts">
  import { onMount, tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import EmptyState from "../../lib/ui/EmptyState.svelte";
  import Skeleton from "../../lib/ui/Skeleton.svelte";
  import Pagination from "../../lib/ui/Pagination.svelte";
  import { api } from "../../lib/api";
  import {
    tr,
    paginationLabels,
    type Phase,
    type PageData,
  } from "../identity/model";
  import type { Me } from "../types";
  import {
    routeID,
    blankFilters,
    catalogQuery,
    issue,
    type Group,
    type Server,
    type Filters as FilterValues,
  } from "./model";
  import Filters from "./Filters.svelte";
  import Rows from "./Rows.svelte";
  import Groups from "./Groups.svelte";
  import CardEditor from "./CardEditor.svelte";
  import type { BulkResult } from "./bulk-maintenance";
  let { me }: { me: Me } = $props();
  let records = $state<Server[]>([]),
    groups = $state<Group[]>([]),
    tags = $state<string[]>([]),
    filters = $state(blankFilters()),
    page = $state(1),
    total = $state(0),
    phase = $state<Phase>("loading"),
    refPhase = $state<Phase>("loading"),
    resultsFocus = $state<HTMLDivElement>(),
    failure = $state(""),
    editing = $state(false),
    created = $state<Server>(),
    resetKey = $state(0),
    bulkFailure = $state(""),
    bulkNotice = $state(""),
    bulkRefreshButton = $state<HTMLButtonElement>();
  let mayMaintain = $derived(
    (me.user.role === "operator" || me.user.role === "admin") &&
      !me.needs_enrollment &&
      !me.user.must_change_password &&
      (me.user.auth_source === "local" || me.user.auth_source === "oidc"),
  );
  let ticket = 0,
    rticket = 0;
  async function load() {
    const rev = ++ticket;
    phase = "loading";
    failure = "";
    try {
      const p = await api<PageData<Server>>(
        "/servers?" + catalogQuery(filters, page),
      );
      if (rev !== ticket) return;
      if (
        !p ||
        !Array.isArray(p.items) ||
        !Number.isInteger(p.total) ||
        p.total < 0 ||
        p.items.some((i) => !routeID("/servers/" + i.id))
      )
        throw Error();
      records = p.items;
      total = p.total;
      const last = Math.max(1, Math.ceil(total / 20));
      if (page > last) {
        page = last;
        void load();
        return;
      }
      phase = "ready";
      bulkFailure = "";
    } catch (e) {
      if (rev === ticket) {
        failure = issue(e).text;
        phase = "failed";
      }
    }
  }
  async function refs() {
    const rev = ++rticket;
    if (refPhase === "failed") refPhase = "loading";
    try {
      const [g, t] = await Promise.all([
        api<PageData<Group>>("/groups"),
        api<PageData<string>>("/tags"),
      ]);
      if (rev !== rticket) return;
      if (
        !g ||
        !t ||
        !Array.isArray(g.items) ||
        g.items.some((x) => !routeID("/servers/" + x.id)) ||
        !Array.isArray(t.items)
      )
        throw Error();
      groups = g.items;
      tags = t.items;
      refPhase = "ready";
    } catch {
      if (rev === rticket) refPhase = "failed";
    }
  }
  async function bulkResult(result: BulkResult) {
    bulkNotice = "";
    if (result.kind === "success") {
      bulkNotice = tr("bulkSaved", { count: result.count });
      await load();
      await tick();
      resultsFocus?.focus();
    } else {
      bulkFailure = tr(result.reason);
      await tick();
      bulkRefreshButton?.focus();
    }
  }
  async function refreshBulk() {
    await load();
    await tick();
    resultsFocus?.focus();
  }
  async function jump(n: number) {
    page = n;
    await load();
    await tick();
    resultsFocus?.focus();
  }
  function apply(v: FilterValues) {
    filters = v;
    page = 1;
    void load();
  }
  async function groupUpdated(deleted?: string) {
    if (deleted && filters.group_id === deleted) {
      filters = blankFilters();
      page = 1;
      resetKey++;
    }
    await Promise.all([refs(), load()]);
  }
  function added(item: Server) {
    editing = false;
    created = item;
    void refs();
    void load();
  }
  onMount(() => {
    void refs();
    void load();
    return () => {
      ticket++;
      rticket++;
    };
  });
</script>
<p>{tr('invIntro')}</p>
<div class="identity-stack">
{#if refPhase==='loading'}<Card title={tr('invLoadingTools')} busy={true}><Skeleton label={tr('invRefsLoading')}/></Card>
{:else if refPhase==='failed'}<Card title={tr('invLoadingTools')}><p role="alert">{tr('invRefsFailed')}</p><button class="secondary" onclick={()=>void refs()}>{tr('invRefRetry')}</button></Card>
{:else}{#key resetKey}<Filters {groups} {tags} {apply} applied={filters}/>{/key}{/if}
<Card title={tr('invList')} busy={phase==='loading'}>
{#if me.user.role==='admin'}<div class="identity-actions"><button disabled={refPhase!=='ready'} onclick={()=>{created=undefined;editing=true}}>{tr('invNew')}</button><a class="identity-link" href="/servers/new">{tr('invWizardOpen')}</a></div>{/if}
{#if created}<p role="status">{tr('invCreated')} <a href={'/servers/'+created.id}>{created.name}</a></p>{/if}
{#if bulkNotice}<p role="status">{bulkNotice}</p>{/if}{#if bulkFailure}<p role="alert">{bulkFailure}</p><button type="button" class="secondary" bind:this={bulkRefreshButton} disabled={phase==='loading'} onclick={()=>void refreshBulk()}>{tr('bulkRefresh')}</button>{/if}
{#if phase==='loading'}<Skeleton label={tr('invLoading')}/>{:else if phase==='failed'}<p role="alert">{failure}</p><button class="secondary" onclick={()=>void load()}>{tr('invListRetry')}</button>
{:else if !records.length}<EmptyState title={tr(Object.values(filters).some(Boolean)?'invNoResults':'invEmpty')} detail={tr(Object.values(filters).some(Boolean)?'invNoResultsHint':'invEmptyHint')}/>
{:else}<div tabindex="-1" role="group" aria-label={tr('invCaption')} bind:this={resultsFocus}><Rows items={records} {groups} {mayMaintain} bulkLocked={!!bulkFailure} locale={me.user.locale} zone={me.user.timezone} onBulkResult={bulkResult}/></div>{#if total>20}<Pagination {page} pages={Math.ceil(total/20)} labels={paginationLabels()} onchange={n=>void jump(n)}/>{/if}{/if}</Card>
{#if me.user.role==='admin'&&refPhase==='ready'}<Groups {groups} refresh={groupUpdated}/><CardEditor open={editing} {groups} oncancel={()=>editing=false} onsave={added}/>{/if}
</div>
