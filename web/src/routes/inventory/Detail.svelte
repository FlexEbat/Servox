<script lang="ts">
  import { onMount, tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import Skeleton from "../../lib/ui/Skeleton.svelte";
  import ConfirmDialog from "../../lib/ui/ConfirmDialog.svelte";
  import ConfirmStep from "../ConfirmStep.svelte";
  import CardEditor from "./CardEditor.svelte";
  import Maintenance from "./Maintenance.svelte";
  import { api, APIError } from "../../lib/api";
  import { tr, displayTime, type Phase, type PageData } from "../identity/model";
  import type { Me } from "../types";
  import {
    groupName,
    statusText,
    issue,
    routeID,
    type Group,
    type Server,
  } from "./model";
  let { id, me }: { id: string; me: Me } = $props();
  let item = $state<Server>(),
    groups = $state<Group[]>([]),
    gPhase = $state<Phase>("loading"),
    phase = $state<Phase>("loading"),
    problem = $state(""),
    edit = $state(false),
    remove = $state(false),
    busy = $state(false),
    failure = $state(""),
    step = $state(false),
    notice = $state(""),
    fresh = $state(""),
    verifyHeading = $state<HTMLElement>(),
    forgetButton = $state<HTMLButtonElement>();
  let gen = 0,
    gGen = 0;
  let admin = $derived(me.user.role === "admin" && item?.inventory_only === true),
    operator = $derived(
      (me.user.role === "operator" || me.user.role === "admin") &&
        item?.inventory_only === true,
    );
  async function load() {
    const rev = ++gen;
    phase = "loading";
    try {
      const v = await api<Server>("/servers/" + id);
      if (rev !== gen) return;
      if (!v || v.id !== id) throw Error();
      item = v;
      phase = "ready";
    } catch (e) {
      if (rev === gen) {
        problem = issue(e).text;
        phase = "failed";
      }
    }
  }
  async function loadGroups() {
    const rev = ++gGen;
    gPhase = "loading";
    try {
      const g = await api<PageData<Group>>("/groups");
      if (rev !== gGen) return;
      if (
        !g ||
        !Array.isArray(g.items) ||
        g.items.some((x) => !routeID("/servers/" + x.id))
      )
        throw Error();
      groups = g.items;
      gPhase = "ready";
    } catch {
      if (rev === gGen) gPhase = "failed";
    }
  }
  onMount(() => {
    fresh = me.step_up_until;
    void load();
    void loadGroups();
    return () => {
      gen++;
      gGen++;
    };
  });
  function edited(v: Server) {
    item = v;
    edit = false;
    notice = tr("invChanged");
  }
  async function startForget() {
    if (!admin) return;
    failure = "";
    notice = "";
    if (Date.parse(fresh) > Date.now()) {
      step = false;
      remove = true;
    } else {
      step = true;
      await tick();
      verifyHeading?.focus();
    }
  }
  async function confirmed() {
    try {
      const s = await api<Me>("/auth/me");
      if (
        !s ||
        s.user.id !== me.user.id ||
        s.user.role !== "admin" ||
        s.needs_enrollment ||
        s.user.must_change_password
      )
        throw Error();
      fresh = s.step_up_until;
      if (!(Date.parse(fresh) > Date.now())) throw Error();
      step = false;
      await tick();
      forgetButton?.focus();
    } catch (e) {
      failure = issue(e).text;
    }
  }
  async function forget() {
    if (!item || !admin || busy) return;
    busy = true;
    failure = "";
    try {
      await api("/servers/" + id, {
        method: "DELETE",
        body: { mode: "forget", confirm_name: item.name },
      });
      location.assign("/servers");
    } catch (e) {
      if (e instanceof APIError && e.detail.error.code === "step_up_required") {
        remove = false;
        fresh = "";
        step = true;
        await tick();
        verifyHeading?.focus();
      } else failure = issue(e).text;
    } finally {
      busy = false;
    }
  }
</script>
<a class="identity-link" href="/servers">{tr('invBack')}</a>
<div class="identity-stack">
{#if phase==='loading'}<Card title={tr('invRecord')} busy={true}><Skeleton label={tr('invCardLoading')}/></Card>
{:else if phase==='failed'||!item}<Card title={tr('invRecord')}><p role="alert">{problem}</p><button class="secondary" onclick={()=>void load()}>{tr('invCardRetry')}</button></Card>
{:else}<Card title={item.name}><p class="inventory-state">{statusText(item.status)}</p><p>{tr(item.status==='offline'?'invOfflineHint':'invStatusHint')}</p>
{#if item.inventory_only!==true}<p>{tr('invReadonly')}</p>{/if}
<dl class="identity-facts">
<div><dt>{tr('invHost')}</dt><dd><code>{item.host}</code></dd></div><div><dt>{tr('invPort')}</dt><dd>{item.port}</dd></div>
<div><dt>{tr('invGroup')}</dt><dd>{groupName(item.group_id,groups)}</dd></div><div><dt>{tr('invCountry')}</dt><dd>{item.country||tr('invNoCountry')}</dd></div>
<div><dt>{tr('invTags')}</dt><dd>{item.tags.join(', ')||tr('invNoTags')}</dd></div><div><dt>{tr('invMaintenance')}</dt><dd>{#if item.maintenance_until}<details class="session-time"><summary title={item.maintenance_until}><time datetime={item.maintenance_until}>{displayTime(item.maintenance_until,me.user.locale,me.user.timezone)}</time></summary><span>{item.maintenance_until}</span></details>{#if Date.parse(item.maintenance_until)<=Date.now()}{tr('invMaintPast')}{/if}{:else}{tr('invMaintNone')}{/if}</dd></div>
<div class="identity-wide"><dt>{tr('invDescription')}</dt><dd>{item.description||tr('notProvided')}</dd></div></dl>
{#if gPhase==='failed'}<p role="alert">{tr('invRefsFailed')}</p><button class="secondary" onclick={()=>void loadGroups()}>{tr('invRefRetry')}</button>{:else if gPhase==='loading'}<p role="status">{tr('invGroupLoad')}</p>{/if}
{#if admin}<button type="button" class="secondary" disabled={gPhase!=='ready'} onclick={()=>{edit=true;notice=''}}>{tr('invEdit')}</button>{/if}{#if notice}<p role="status">{notice}</p>{/if}</Card>
{#if operator}<Maintenance {item} changed={v=>item=v}/>{/if}
{#if admin}<Card title={tr('invForgetArea')}><p>{tr('invForgetHelp')}</p><button type="button" class="danger-outline" bind:this={forgetButton} onclick={()=>void startForget()}>{tr('invForget')}</button>
{#if step}<p tabindex="-1" bind:this={verifyHeading}>{tr('invVerifyFirst')}</p>{#if failure}<p role="alert">{failure}</p>{/if}<ConfirmStep {me} onconfirmed={confirmed}/>{/if}</Card>
<CardEditor open={edit} {item} {groups} oncancel={()=>edit=false} onsave={edited}/>
{#if !step}<ConfirmDialog open={remove} title={tr('invForget')} description={tr('invForgetHelp')} phrase={item.name} inputLabel={tr('invForgetPhrase')} confirmLabel={tr('invForget')} cancelLabel={tr('cancel')} {busy} failure={failure} oncancel={()=>remove=false} onconfirm={()=>void forget()}/>{/if}{/if}{/if}
</div>
