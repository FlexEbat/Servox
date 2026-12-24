<script lang="ts">
  import { onMount, tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import Modal from "../../lib/ui/Modal.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Input from "../../lib/ui/Input.svelte";
  import ConfirmStep from "../ConfirmStep.svelte";
  import { api } from "../../lib/api";
  import {
    serviceDraft,
    serviceFault,
    serviceDigestAvailable,
  } from "./service-key-data";
  import { tr } from "../identity/model";
  import type { TextKey } from "../../i18n/ru";
  import type { Me } from "../types";
  import type { Server } from "./model";
  import {
    keyObservations,
    endpointRevision,
    pinProposal,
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
    staleReason,
  }: {
    item: Server;
    me: Me;
    fresh: string;
    invalidate: () => void;
    renew: () => Promise<void>;
    stale: (
      serverID: string,
      shown: string,
      reason?: "keyStale" | "pinProofChanged",
    ) => void;
    refresh: () => Promise<void>;
    staleReason: "keyStale" | "pinProofChanged";
  } = $props();
  let mode = $state<"idle" | "pending" | "step" | "observed" | "failed">("idle"),
    observed = $state<Observation[] | null>(null),
    selectedType = $state(""),
    message = $state<TextKey | null>(null),
    pinOpen = $state(false),
    pinBusy = $state(false),
    pinChecking = $state(false),
    replaceBlocked = $state(false),
    typed = $state("");
  let button = $state<HTMLButtonElement>(),
    guide = $state<HTMLElement>(),
    blockHeading = $state<HTMLElement>();
  let active: AbortController | undefined,
    revision = 0,
    live = false;
  let shown = $derived(endpointRevision(item.endpoint_revision));
  const choiceName = $props.id();
  const canVerifyService = serviceDigestAvailable(
    window.isSecureContext,
    globalThis.crypto?.subtle?.digest,
  );
  const digestHint: TextKey = window.isSecureContext
    ? "serviceCryptoUnavailable"
    : "serviceHTTPSVerify";
  let saved = $derived(item.host_key),
    selected = $derived(
      observed?.find((entry) => entry.key_type === selectedType),
    ),
    pinnedMatch = $derived(
      !!saved?.fingerprint &&
        !!observed?.some(
          (entry) =>
            entry.fingerprint === saved?.fingerprint &&
            entry.key_type === saved?.key_type,
        ),
    ),
    mismatch = $derived(!!saved?.fingerprint && !!observed && !pinnedMatch),
    canPin = $derived(
      !!selected &&
        !replaceBlocked &&
        (!saved?.fingerprint || canVerifyService) &&
        !!pinProposal(shown, saved, selected, selected.fingerprint),
    ),
    pendingPin = $derived(pinProposal(shown, saved, selected, typed)),
    pinLabel: TextKey = $derived(saved?.fingerprint ? "pinReplace" : "pinAccept");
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
    selectedType = "";
    pinOpen = false;
    pinBusy = false;
    pinChecking = false;
    replaceBlocked = false;
    typed = "";
    mode = "idle";
    message = null;
  }
  onMount(() => {
    live = true;
    const hide = () => {
      const wasAccepting = pinBusy;
      live = false;
      discard();
      if (wasAccepting) stale(item.id, shown);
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
    selectedType = "";
    typed = "";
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
        selectedType = "";
        message = inspectionFault(e);
      }
    }
  }
  async function inspect() {
    if (
      !live ||
      !eligible ||
      !shown ||
      mode === "pending" ||
      pinOpen ||
      pinBusy ||
      pinChecking
    )
      return;
    // A selected tab, a completed step-up and a retryable failure never issue a request.
    observed = null;
    selectedType = "";
    replaceBlocked = false;
    typed = "";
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
      const value = keyObservations(response);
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
      selectedType = "";
      const key = inspectionFault(e);
      if (key === "keyStale" || key === "pinProofChanged") {
        discard();
        stale(serverID, sentRevision, key);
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
  function choose(keyType: string) {
    if (
      !live ||
      !eligible ||
      !saved ||
      pinBusy ||
      pinChecking ||
      pinOpen ||
      mode !== "observed" ||
      !observed?.some((entry) => entry.key_type === keyType)
    )
      return;
    selectedType = keyType;
    typed = "";
  }
  async function openPin() {
    if (!live || !eligible || !canPin || pinBusy || pinChecking || pinOpen)
      return;
    typed = "";
    if (!saved?.fingerprint) {
      pinOpen = true;
      return;
    }
    if (
      !serviceDigestAvailable(
        window.isSecureContext,
        globalThis.crypto?.subtle?.digest,
      )
    ) {
      replaceBlocked = true;
      message = digestHint;
      await tick();
      blockHeading?.focus();
      return;
    }
    if (!(Date.parse(fresh) > Date.now())) {
      discard();
      await requireStep();
      return;
    }
    // An explicit replacement cannot proceed while a local draft exists or its status is unknown.
    const at = ++revision,
      serverID = item.id,
      sent = shown,
      controller = new AbortController();
    active = controller;
    pinChecking = true;
    message = null;
    try {
      const raw = await api<unknown>("/servers/" + serverID + "/service-key", {
        signal: controller.signal,
      });
      const draft = await serviceDraft(raw);
      if (
        !live ||
        at !== revision ||
        !eligible ||
        item.id !== serverID ||
        shown !== sent
      )
        return;
      if (!draft) throw Error();
      if (draft.endpoint_revision !== sent) {
        discard();
        stale(serverID, sent);
        return;
      }
      if (draft.state === "local_only") {
        replaceBlocked = true;
        message = "serviceDiscardFirst";
        await tick();
        blockHeading?.focus();
        return;
      }
      pinOpen = true;
    } catch (e) {
      if (
        !live ||
        at !== revision ||
        !eligible ||
        item.id !== serverID ||
        shown !== sent
      )
        return;
      const fault = serviceFault(e);
      discard();
      if (fault === "keyStep") {
        await requireStep();
        return;
      }
      if (fault === "serviceStale") {
        stale(serverID, sent);
        return;
      }
      mode = "failed";
      message = fault;
      await tick();
      button?.focus();
    } finally {
      if (at === revision) {
        active = undefined;
        pinChecking = false;
      }
    }
  }
  function closePin() {
    if (pinBusy) return;
    typed = "";
    pinOpen = false;
  }
  async function acceptPin() {
    if (!live || !eligible || !pinOpen || pinBusy || !pendingPin) return;
    if (!(Date.parse(fresh) > Date.now())) {
      discard();
      await requireStep();
      return;
    }
    const body = pendingPin,
      serverID = item.id,
      at = ++revision,
      sentRevision = shown;
    const controller = new AbortController();
    active = controller;
    pinBusy = true;
    typed = "";
    try {
      await api("/servers/" + serverID + "/hostkey/accept", {
        method: "POST",
        body,
        signal: controller.signal,
      });
      if (
        !live ||
        at !== revision ||
        !eligible ||
        serverID !== item.id ||
        shown !== sentRevision
      )
        return;
      // The detail GET, not a local optimistic value, describes the committed pin.
      discard();
      await refresh();
    } catch (e) {
      if (
        !live ||
        at !== revision ||
        serverID !== item.id ||
        shown !== sentRevision
      )
        return;
      const fault = inspectionFault(e);
      discard();
      if (fault === "keyStale" || fault === "pinProofChanged") {
        stale(serverID, sentRevision, fault);
        return;
      }
      if (fault === "keyStep") {
        await requireStep();
        return;
      }
      mode = "failed";
      message = fault;
      await tick();
      button?.focus();
    } finally {
      if (at === revision) {
        active = undefined;
        pinBusy = false;
        typed = "";
      }
    }
  }
</script>
<Card title={tr('keyTitle')} busy={mode==='pending'||pinBusy||pinChecking}>
<p>{tr('keyIntro')}</p>
<dl class="identity-facts catalog-endpoint"><div><dt>{tr('keyTarget')}</dt><dd>{item.name}</dd></div><div><dt>{tr('invHost')}</dt><dd><code>{item.host}</code></dd></div><div><dt>{tr('invPort')}</dt><dd>{item.port}</dd></div></dl>
<p>{tr('keyPolicy')}</p>{#if saved?.fingerprint&&(location.protocol!=='https:'||!window.isSecureContext)}<p>{tr('accessTLS')}</p>{/if}{#if saved?.fingerprint&&!canVerifyService}<p>{tr(digestHint)}</p>{/if}
<div class="catalog-source-note"><h3>{tr('pinTitle')}</h3>{#if saved?.fingerprint}<dl class="identity-facts"><div><dt>{tr('keyType')}</dt><dd><code>{saved.key_type}</code></dd></div><div><dt>{tr('keyFingerprint')}</dt><dd><code>{saved.fingerprint}</code></dd></div><div><dt>{tr('pinAt')}</dt><dd><time datetime={saved.pinned_at}>{saved.pinned_at}</time></dd></div></dl>{:else}<p>{tr(saved?'pinNone':'pinUnknown')}</p>{/if}</div>
{#if !shown}<p role="alert">{tr(staleReason)}</p><button type="button" class="secondary" onclick={()=>void refresh()}>{tr('keyRefreshCard')}</button>{:else}
<button type="button" bind:this={button} aria-disabled={mode==='pending'||pinBusy||pinChecking} aria-busy={mode==='pending'||pinBusy||pinChecking} onclick={()=>void inspect()}>{tr('keyRequest')}</button>
{#if mode==='pending'}<p role="status">{tr('keyBusy')}</p>
{:else if mode==='step'}<p class="catalog-source-note" tabindex="-1" bind:this={guide}>{tr(me.user.auth_source==='oidc'?'keyStepOidc':'keyStep')}</p>{#if message}<p role="alert">{tr(message)}</p>{/if}<ConfirmStep {me} boundedErrors onconfirmed={confirmed}/>
{:else if mode==='failed'&&message}<p role="alert">{tr(message)}</p>
{:else if mode==='observed'&&observed}<div class="catalog-observation">
{#if mismatch}<p role="alert">{tr(observed.length===1?'pinMismatch':'pinMismatchList')}</p>
{:else if pinnedMatch}<p role="status">{tr(observed.length===1?'pinMatch':'pinMatchList')}</p>
{:else if !saved}<p role="status">{tr('keyObservedUnknown')}</p>
{:else}<p role="status">{tr(observed.length===1?'keySuccess':'keySuccessList',{count:observed.length})}</p>{/if}
<p>{tr('keyChoiceHint')}</p>
<fieldset class="catalog-key-options" disabled={!saved||pinBusy||pinChecking||pinOpen}><legend>{tr('keyChoose')}</legend>
{#each observed as entry,index (entry.key_type)}
<label class="catalog-key-choice"><input type="radio" name={choiceName} value={entry.key_type} checked={selectedType===entry.key_type} onchange={()=>choose(entry.key_type)}/>
<span class="catalog-key-text"><code>{entry.key_type}</code><code>{entry.fingerprint}</code><span class="catalog-key-notes">{#if index===0}<span>{tr('keyPreferred')}</span>{/if}{#if saved?.fingerprint===entry.fingerprint&&saved?.key_type===entry.key_type}<span>{tr('keySavedChoice')}</span>{/if}</span></span></label>
{/each}</fieldset>
<p>{tr('keyTrust')}</p>{#if saved?.fingerprint}<p>{tr('servicePinHint')}</p>{/if}{#if pinChecking}<p role="status">{tr('servicePinChecking')}</p>{/if}{#if replaceBlocked&&message}<p role="alert" tabindex="-1" bind:this={blockHeading}>{tr(message)}</p>{/if}{#if selected&&saved?.fingerprint===selected.fingerprint&&saved?.key_type===selected.key_type}<p>{tr('keyAlreadyPinned')}</p>{/if}
{#if canPin&&saved&&selected}<button type="button" class="secondary" disabled={pinChecking||pinBusy} onclick={()=>void openPin()}>{tr(pinLabel)}</button>
<Modal open={pinOpen} title={tr(pinLabel)} busy={pinBusy} closeLabel={tr('cancel')} onclose={closePin}>{#if pinOpen}
<p>{tr('pinIndependent')}</p><p>{tr('pinChangeHint')}</p>
<dl class="identity-facts"><div><dt>{tr('pinPrevious')}</dt><dd>{#if saved.fingerprint}<code>{saved.fingerprint}</code><br/><code>{saved.key_type}</code>{:else}{tr('pinNone')}{/if}</dd></div><div><dt>{tr('pinProposed')}</dt><dd><code>{selected.fingerprint}</code><br/><code>{selected.key_type}</code></dd></div></dl>
<FormField label={tr('pinExpected')}>{#snippet children(id,hint,bad)}<Input {id} value={typed} onchange={x=>typed=x} disabled={pinBusy} invalid={bad} describedBy={hint} maxlength={128} autocomplete="off"/>{/snippet}</FormField>
<button type="button" disabled={!pendingPin||pinBusy} aria-busy={pinBusy} onclick={()=>void acceptPin()}>{tr('pinConfirm')}</button>
{/if}</Modal>{/if}</div>
{:else if message}<p role="status">{tr(message)}</p>{/if}{/if}</Card>
