<script lang="ts">
  import { onMount, tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import ConfirmStep from "../ConfirmStep.svelte";
  import { api } from "../../lib/api";
  import { tr } from "../identity/model";
  import type { TextKey } from "../../i18n/ru";
  import type { Me } from "../types";
  import type { Server } from "./model";
  import {
    keyObservation,
    endpointRevision,
    inspectionFault,
    type Observation,
  } from "./detail-data";
  let {
    item,
    me,
    fresh,
    invalidate,
    renew,
    stale,
    refresh,
  }: {
    item: Server;
    me: Me;
    fresh: string;
    invalidate: () => void;
    renew: () => Promise<void>;
    stale: (serverID: string, shown: string) => void;
    refresh: () => Promise<void>;
  } = $props();
  let mode = $state<"idle" | "pending" | "step" | "observed" | "failed">("idle"),
    observed = $state<Observation | null>(null),
    message = $state<TextKey | null>(null);
  let button = $state<HTMLButtonElement>(),
    guide = $state<HTMLElement>();
  let active: AbortController | undefined,
    revision = 0,
    live = false;
  let shown = $derived(endpointRevision(item.endpoint_revision));
  let eligible = $derived(
    item.inventory_only === true &&
      me.user.role === "admin" &&
      !me.user.must_change_password &&
      !me.needs_enrollment,
  );
  function discard() {
    revision++;
    active?.abort();
    active = undefined;
    observed = null;
    mode = "idle";
    message = null;
  }
  onMount(() => {
    live = true;
    const hide = () => {
      live = false;
      discard();
    };
    const show = () => {
      live = true;
    };
    window.addEventListener("pagehide", hide);
    window.addEventListener("pageshow", show);
    return () => {
      window.removeEventListener("pagehide", hide);
      window.removeEventListener("pageshow", show);
      hide();
    };
  });
  async function requireStep() {
    invalidate();
    mode = "step";
    message = null;
    observed = null;
    await tick();
    if (live) guide?.focus();
  }
  async function confirmed() {
    const at = revision;
    try {
      await renew();
      if (!live || at !== revision || !eligible) return;
      mode = "idle";
      message = "keyStepReady";
      await tick();
      button?.focus();
    } catch (e) {
      if (live && at === revision) {
        observed = null;
        message = inspectionFault(e);
      }
    }
  }
  async function inspect() {
    if (!live || !eligible || !shown || mode === "pending") return;
    // A selected tab, a completed step-up and a retryable failure never issue a request.
    observed = null;
    message = null;
    if (!(Date.parse(fresh) > Date.now())) {
      await requireStep();
      return;
    }
    const at = ++revision,
      serverID = item.id,
      sentRevision = shown;
    const controller = new AbortController();
    active = controller;
    mode = "pending";
    try {
      const response = await api<unknown>("/servers/hostkey-scan", {
        method: "POST",
        body: { server_id: serverID, endpoint_revision: sentRevision },
        signal: controller.signal,
      });
      if (
        !live ||
        at !== revision ||
        !eligible ||
        item.id !== serverID ||
        shown !== sentRevision
      )
        return;
      const value = keyObservation(response);
      if (!value) throw Error();
      observed = value;
      mode = "observed";
    } catch (e) {
      if (
        !live ||
        at !== revision ||
        !eligible ||
        item.id !== serverID ||
        shown !== sentRevision
      )
        return;
      observed = null;
      const key = inspectionFault(e);
      if (key === "keyStale") {
        discard();
        stale(serverID, sentRevision);
        return;
      }
      if (key === "keyStep") {
        await requireStep();
        return;
      }
      mode = "failed";
      message = key;
    } finally {
      if (at === revision) active = undefined;
    }
  }
</script>
<Card title={tr('keyTitle')} busy={mode==='pending'}>
<p>{tr('keyIntro')}</p>
<dl class="identity-facts catalog-endpoint"><div><dt>{tr('keyTarget')}</dt><dd>{item.name}</dd></div><div><dt>{tr('invHost')}</dt><dd><code>{item.host}</code></dd></div><div><dt>{tr('invPort')}</dt><dd>{item.port}</dd></div></dl>
<p>{tr('keyPolicy')}</p>
{#if !shown}<p role="alert">{tr('keyStale')}</p><button type="button" class="secondary" onclick={()=>void refresh()}>{tr('keyRefreshCard')}</button>{:else}
<button type="button" bind:this={button} aria-disabled={mode==='pending'} aria-busy={mode==='pending'} onclick={()=>void inspect()}>{tr('keyRequest')}</button>
{#if mode==='pending'}<p role="status">{tr('keyBusy')}</p>
{:else if mode==='step'}<p class="catalog-source-note" tabindex="-1" bind:this={guide}>{tr(me.user.auth_source==='oidc'?'keyStepOidc':'keyStep')}</p>{#if message}<p role="alert">{tr(message)}</p>{/if}<ConfirmStep {me} boundedErrors onconfirmed={confirmed}/>
{:else if mode==='failed'&&message}<p role="alert">{tr(message)}</p>
{:else if mode==='observed'&&observed}<div class="catalog-observation"><p role="status">{tr('keySuccess')}</p><dl class="identity-facts"><div><dt>{tr('keyType')}</dt><dd><code>{observed.key_type}</code></dd></div><div><dt>{tr('keyFingerprint')}</dt><dd><code>{observed.fingerprint}</code></dd></div></dl><p>{tr('keyTrust')}</p></div>
{:else if message}<p role="status">{tr(message)}</p>{/if}{/if}</Card>
