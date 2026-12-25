<script lang="ts">
  import { onMount, tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import Skeleton from "../../lib/ui/Skeleton.svelte";
  import CardEditor from "./CardEditor.svelte";
  import KeyInspection from "./KeyInspection.svelte";
  import { api } from "../../lib/api";
  import { tr, type PageData } from "../identity/model";
  import type { Me } from "../types";
  import {
    routeID,
    statusText,
    type Group,
    type Server,
    type CardValues,
  } from "./model";
  import { detailCard, endpointRevision } from "./detail-data";
  import {
    createdCardID,
    definiteCreateRejection,
    wizardPath,
    wizardResume,
    validWizardCard,
  } from "./wizard-state";

  let { me }: { me: Me } = $props();
  let phase = $state<
      | "groupsLoading"
      | "editing"
      | "groupsFailed"
      | "cardLoading"
      | "saved"
      | "cardFailed"
      | "uncertain"
    >("groupsLoading"),
    groups = $state<Group[]>([]),
    savedID = $state(""),
    item = $state<Server>(),
    fresh = $state(""),
    status = $state<HTMLElement>(),
    staleReason = $state<"keyStale" | "pinProofChanged">("keyStale");
  let generation = 0,
    live = false,
    creating = false;
  const eligible = $derived(
    me.user.role === "admin" &&
      me.needs_enrollment === false &&
      me.user.must_change_password === false &&
      (me.user.auth_source === "local" || me.user.auth_source === "oidc"),
  );
  async function focusStep() {
    await tick();
    if (live) status?.focus();
  }
  async function loadGroups() {
    const at = ++generation;
    phase = "groupsLoading";
    try {
      const data = await api<PageData<Group>>("/groups");
      if (!live || at !== generation) return;
      if (
        !data ||
        !Array.isArray(data.items) ||
        data.items.some((x) => !routeID("/servers/" + x.id))
      )
        throw Error();
      groups = data.items;
      phase = "editing";
    } catch {
      if (live && at === generation) phase = "groupsFailed";
    }
  }
  async function loadSaved() {
    const id = savedID,
      at = ++generation;
    phase = "cardLoading";
    item = undefined;
    try {
      const v = await api<Server>("/servers/" + id);
      if (!live || at !== generation || savedID !== id) return;
      if (!validWizardCard(v) || v.id !== id) throw Error();
      item = detailCard(v);
      staleReason = "keyStale";
      phase = "saved";
    } catch {
      if (live && at === generation) phase = "cardFailed";
    }
    if (live && at === generation) await focusStep();
  }
  async function createCard(
    body: Partial<CardValues>,
  ): Promise<Server | undefined> {
    if (!live || !eligible || phase !== "editing" || creating) throw Error();
    // Mark the possibly committed creation BEFORE sending it. Reload/back
    // must not open another editor when a write's outcome is unknown.
    try {
      history.replaceState(null, "", wizardPath({ kind: "uncertain" }));
    } catch {
      phase = "uncertain";
      void focusStep();
      throw Error();
    }
    creating = true;
    try {
      const v = await api<Server>("/servers", { method: "POST", body });
      if (!live || phase !== "editing" || !createdCardID(v)) throw Error();
      return v;
    } catch (e) {
      if (live && phase === "editing" && definiteCreateRejection(e)) {
        try {
          history.replaceState(null, "", wizardPath({ kind: "draft" }));
        } catch {
          phase = "uncertain";
        }
      } else if (live) phase = "uncertain";
      if (live && phase === "uncertain") void focusStep();
      throw e;
    } finally {
      creating = false;
    }
  }
  function saved(v: Server) {
    if (!live || phase !== "editing") return;
    const id = createdCardID(v);
    if (!id) {
      phase = "uncertain";
      void focusStep();
      return;
    }
    savedID = id;
    try {
      history.replaceState(null, "", wizardPath({ kind: "saved", id }));
    } catch {
      // The response confirmed an id, but resume navigation failed. Do not
      // return to the editor; expose only the known card and catalog links.
      phase = "cardFailed";
      void focusStep();
      return;
    }
    void loadSaved();
  }
  function invalidateEndpoint(
    serverID: string,
    shown: string,
    reason: "keyStale" | "pinProofChanged" = "keyStale",
  ) {
    if (
      item?.id !== serverID ||
      endpointRevision(item.endpoint_revision) !== shown
    )
      return;
    item = {
      ...item,
      host_key: undefined,
      endpoint_revision: "",
      last_access_check: undefined,
    };
    staleReason = reason;
    void focusStep();
  }
  async function renew() {
    fresh = "";
    const v = await api<Me>("/auth/me");
    if (
      !live ||
      !v ||
      v.user.id !== me.user.id ||
      v.user.role !== "admin" ||
      v.needs_enrollment !== false ||
      v.user.must_change_password !== false ||
      !(Date.parse(v.step_up_until) > Date.now())
    )
      throw Error();
    fresh = v.step_up_until;
  }
  onMount(() => {
    live = true;
    fresh = me.step_up_until;
    const resume = wizardResume(location.search);
    if (resume.kind === "draft") void loadGroups();
    else if (resume.kind === "saved") {
      savedID = resume.id;
      void loadSaved();
    } else {
      phase = "uncertain";
      void focusStep();
    }
    const hide = () => {
      live = false;
      generation++;
      if (creating) phase = "uncertain";
    };
    const show = (event: PageTransitionEvent) => {
      live = true;
      if (event.persisted) {
        if (savedID) void loadSaved();
        else if (phase === "groupsLoading") void loadGroups();
        else if (phase === "uncertain") void focusStep();
      }
    };
    window.addEventListener("pagehide", hide);
    window.addEventListener("pageshow", show);
    return () => {
      window.removeEventListener("pagehide", hide);
      window.removeEventListener("pageshow", show);
      hide();
    };
  });
</script>
<a class="identity-link" href="/servers">{tr('invBack')}</a>
<div class="identity-stack">
{#if phase==='groupsLoading'}<Card title={tr('invNew')} busy={true}><Skeleton label={tr('invRefsLoading')}/></Card>
{:else if phase==='groupsFailed'}<Card title={tr('invNew')}><p role="alert">{tr('invRefsFailed')}</p><button class="secondary" onclick={()=>void loadGroups()}>{tr('invRefRetry')}</button></Card>
{:else if phase==='editing'}<CardEditor open={true} standalone={true} {groups} {createCard} oncancel={()=>location.assign('/servers')} onsave={saved}/>
{:else if phase==='uncertain'}<Card title={tr('invNew')}><p role="alert" tabindex="-1" bind:this={status}>{tr('invWizardUnknown')}</p><p>{tr('invWizardUnknownHint')}</p><a class="identity-link" href="/servers">{tr('invWizardCheckCatalog')}</a></Card>
{:else if phase==='cardLoading'}<Card title={tr('invWizardThreeTrust')} busy={true}><Skeleton label={tr('invCardLoading')}/></Card>
{:else if phase==='cardFailed'}<Card title={tr('invWizardThreeTrust')}><p role="alert" tabindex="-1" bind:this={status}>{tr('invWizardCardFailed')}</p><button type="button" class="secondary" onclick={()=>void loadSaved()}>{tr('keyRefreshCard')}</button><p><a class="identity-link" href={'/servers/'+savedID}>{tr('invWizardFinish')}</a></p><p>{tr('invWizardLeaveHint')}</p></Card>
{:else if item}
  <Card title={tr('invWizardThreeTrust')}>
    <p role="status" tabindex="-1" bind:this={status}>{tr('invWizardSaved')} <a href={'/servers/'+savedID}>{item.name}</a></p>
    {#if item.inventory_only===true&&item.host_key?.fingerprint&&endpointRevision(item.endpoint_revision)}
      <p>{tr('invWizardPinned')}</p><dl class="identity-facts"><div><dt>{tr('pinTitle')}</dt><dd><code>{item.host_key.key_type}</code><br/><code>{item.host_key.fingerprint}</code></dd></div></dl>
      <p class="inventory-state">{statusText(item.status)}</p>
      {#if item.status==='host_key_mismatch'}<p role="alert">{tr('invMismatchHint')}</p>
      {:else}<p>{tr(item.status==='offline'?'invOfflineHint':'invStatusHint')}</p>{/if}

    {:else if item.inventory_only!==true}<p>{tr('invReadonly')}</p>
    {:else if item.host_key&&!item.host_key.fingerprint&&endpointRevision(item.endpoint_revision)}<p>{tr('invWizardPinOptional')}</p>{/if}
    <p>{tr('invWizardLeaveHint')}</p>
    <a class="identity-link" href={'/servers/'+savedID}>{tr('invWizardFinish')}</a>
  </Card>
  {#if eligible&&item.inventory_only===true&&!item.host_key?.fingerprint&&(item.host_key||!endpointRevision(item.endpoint_revision))}
    {#key item.id+':'+endpointRevision(item.endpoint_revision)}
      <KeyInspection item={item} {me} {fresh} invalidate={()=>fresh=''} {renew} stale={invalidateEndpoint} refresh={loadSaved} {staleReason}/>
    {/key}
  {:else if item.inventory_only===true&&(!item.host_key||!endpointRevision(item.endpoint_revision))}
    <Card title={tr('keyTitle')}><p role="status">{tr('invWizardPinUnavailable')}</p><button type="button" class="secondary" onclick={()=>void loadSaved()}>{tr('keyRefreshCard')}</button></Card>
  {/if}
{/if}
</div>
