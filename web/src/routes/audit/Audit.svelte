<script lang="ts">
  import { onMount } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Input from "../../lib/ui/Input.svelte";
  import Select from "../../lib/ui/Select.svelte";
  import TimeRange from "../../lib/ui/TimeRange.svelte";
  import Skeleton from "../../lib/ui/Skeleton.svelte";
  import EmptyState from "../../lib/ui/EmptyState.svelte";
  import Pagination from "../../lib/ui/Pagination.svelte";
  import { api } from "../../lib/api";
  import {
    tr,
    reason,
    dateISO,
    displayTime,
    paginationLabels,
    roles,
    type AuditRow,
    type PageData,
    type Phase,
  } from "../identity/model";
  import type { Me } from "../types";
  let { me }: { me: Me } = $props();
  const blank = () => ({
    action: "",
    actor: "",
    server: "",
    result: "",
    from: "",
    to: "",
  });
  const filterFields = [
    ["action", "auditAction"],
    ["actor", "auditActor"],
    ["server", "auditServer"],
  ] as const;
  const pageSize = 20;
  const results = [
    { value: "", label: tr("anyResult") },
    { value: "ok", label: tr("resultOk") },
    { value: "denied", label: tr("resultDenied") },
    { value: "error", label: tr("resultError") },
  ];
  let draft = $state(blank()),
    applied = $state(blank()),
    offset = $state(0),
    phase = $state<Phase>("loading"),
    problem = $state(""),
    rows = $state<AuditRow[]>([]),
    total = $state(0),
    invalidServer = $state(false);
  let verification = $state<"idle" | "loading" | "ready" | "failed">("idle"),
    verifyProblem = $state(""),
    chain = $state<{ ok: boolean; ok_through: number; first_broken: number }>();
  let revision = 0;
  async function load() {
    const rev = ++revision;
    phase = "loading";
    problem = "";
    const query = new URLSearchParams({
      limit: String(pageSize),
      offset: String(offset),
    });
    for (const [k, v] of Object.entries(applied)) if (v) query.set(k, v);
    try {
      const res = await api<PageData<AuditRow>>("/audit?" + query);
      if (rev !== revision) return;
      if (!res || !Array.isArray(res.items) || !Number.isInteger(res.total))
        throw new Error();
      rows = res.items;
      total = res.total;
      phase = "ready";
    } catch (e) {
      if (rev === revision) {
        problem = reason(e);
        phase = "failed";
      }
    }
  }
  function apply() {
    invalidServer =
      !!draft.server.trim() && !/^[1-9][0-9]*$/.test(draft.server.trim());
    if (invalidServer || (draft.from && draft.to && draft.from > draft.to))
      return;
    applied = {
      action: draft.action.trim(),
      actor: draft.actor.trim(),
      server: draft.server.trim(),
      result: draft.result,
      from: dateISO(draft.from),
      to: dateISO(draft.to),
    };
    offset = 0;
    void load();
  }
  async function verify() {
    if (verification === "loading") return;
    verification = "loading";
    chain = undefined;
    verifyProblem = "";
    try {
      const v = await api<{
        ok: boolean;
        ok_through: number;
        first_broken: number;
      }>("/audit/verify");
      if (
        !v ||
        typeof v.ok !== "boolean" ||
        !Number.isInteger(v.ok_through) ||
        !Number.isInteger(v.first_broken)
      )
        throw new Error();
      chain = v;
      verification = "ready";
    } catch (e) {
      verifyProblem = reason(e);
      verification = "failed";
    }
  }
  onMount(() => {
    void load();
    return () => {
      revision++;
    };
  });
</script>
<p>{tr('auditIntro')}</p>
<div class="identity-stack">
<Card title={tr('auditFilters')}><form class="identity-fields" onsubmit={e=>{e.preventDefault();apply()}}>
{#each filterFields as [key,label] (key)}<FormField label={tr(label)} error={key==='server'&&invalidServer?tr('serverInvalid'):''}>{#snippet children(id,help,invalid)}<Input {id} value={draft[key]} onchange={v=>{draft[key]=v;if(key==='server')invalidServer=false}} describedBy={help} {invalid} autocomplete="off"/>{/snippet}</FormField>{/each}
<FormField label={tr('auditResult')}>{#snippet children(id,help,invalid)}<Select {id} value={draft.result} choices={results} onchange={v=>draft.result=v} {invalid} describedBy={help}/>{/snippet}</FormField>
<div class="identity-wide"><TimeRange from={draft.from} to={draft.to} onchange={v=>{draft.from=v.from;draft.to=v.to}} labels={{group:tr('auditPeriod'),from:tr('periodFrom'),to:tr('periodTo'),invalid:tr('rangeInvalid')}}/><p>{tr('datesLocal')}</p></div>
<div class="identity-actions identity-wide"><button type="submit">{tr('filterApply')}</button><button type="button" class="secondary" onclick={()=>{draft=blank();apply()}}>{tr('filterClear')}</button></div>
</form></Card>
<Card title={tr('auditEvents')} busy={phase==='loading'}>
{#if phase==='loading'}<Skeleton label={tr('auditLoading')} rows={3}/>
{:else if phase==='failed'}<p role="alert">{problem}</p><button class="secondary" onclick={()=>void load()}>{tr('refresh')}</button>
{:else if !rows.length}<EmptyState title={tr('auditEmpty')} detail={tr('auditEmptyHint')}/>
{:else}<ol class="record-list identity-records">{#each rows as row,i (row.id??i)}<li>
<div class="event-index"><time datetime={row.at} title={row.at}>{displayTime(row.at,me.user.locale,me.user.timezone)}</time><strong>{row.action}</strong><span>{row.actor_name||tr('notProvided')}</span><span class={['role-badge',row.result==='ok'?'result-ok':'result-problem']}>{tr(row.result==='ok'?'resultOk':row.result==='denied'?'resultDenied':'resultError')}</span></div>
<details class="record-details"><summary>{tr('eventDetails')}</summary><dl class="identity-facts">
{#each [['eventId',row.id],['eventTime',row.at],['actorType',row.actor_type],['eventActorId',row.actor_id],['eventTarget',[row.entity_type,row.entity_id].filter(Boolean).join(' · ')],['serverScope',row.server_id],['eventIP',row.ip],['eventPrev',row.prev_hash],['eventHash',row.hash]] as kv (kv[0])}<div><dt>{tr(kv[0] as 'eventId'|'eventTime'|'actorType'|'eventActorId'|'eventTarget'|'serverScope'|'eventIP'|'eventPrev'|'eventHash')}</dt><dd>{kv[1]||tr('notProvided')}</dd></div>{/each}
{#if typeof row.details?.http_status==='number' && Number.isInteger(row.details.http_status) && row.details.http_status>=100 && row.details.http_status<=599}<div><dt>{tr('httpStatus')}</dt><dd>{row.details.http_status}</dd></div>{/if}
{#if row.action==='user.role_changed' && row.details?.old_role && row.details.new_role && roles.includes(row.details.old_role) && roles.includes(row.details.new_role) && row.details.old_role!==row.details.new_role}<div><dt>{tr('previousAuditRole')}</dt><dd>{tr(row.details.old_role)}</dd></div><div><dt>{tr('newAuditRole')}</dt><dd>{tr(row.details.new_role)}</dd></div>{/if}
</dl></details></li>{/each}</ol>{/if}
{#if phase==='ready'&&total>pageSize}<Pagination page={Math.floor(offset/pageSize)+1} pages={Math.ceil(total/pageSize)} labels={paginationLabels()} onchange={n=>{offset=(n-1)*pageSize;void load()}}/>{/if}
</Card>
<Card title={tr('auditVerify')} busy={verification==='loading'}><p>{tr('verifyHint')}</p>
{#if verification==='loading'}<p class="record-loading" role="status">{tr('verifyRunning')}</p>
{:else if verification==='failed'}<p role="alert">{verifyProblem}</p>
{:else if chain?.ok}<p role="status">{chain.ok_through?tr('verifyOk',{id:chain.ok_through}):tr('verifyNoEntries')}</p>
{:else if chain}<p role="alert">{tr('verifyBroken',{id:chain.first_broken})}</p>
{:else}<p>{tr('verifyIdle')}</p>{/if}
<button type="button" class="secondary" disabled={verification==='loading'} onclick={()=>void verify()}>{tr('verifyRun')}</button></Card>
</div>
