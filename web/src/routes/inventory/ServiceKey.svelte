<script lang="ts">
  import { onMount, tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import Modal from "../../lib/ui/Modal.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Input from "../../lib/ui/Input.svelte";
  import ConfirmStep from "../ConfirmStep.svelte";
  import { api } from "../../lib/api";
  import { tr } from "../identity/model";
  import { endpointRevision } from "./detail-data";
  import {
    serviceDraft,
    serviceDigestAvailable,
    serviceMutation,
    serviceFault,
    type ServiceDraft,
    type ServiceAction,
  } from "./service-key-data";
  import type { TextKey } from "../../i18n/ru";
  import type { Me } from "../types";
  import type { Server } from "./model";
  let {
    item,
    me,
    fresh,
    notice,
    invalidate,
    renew,
    refresh,
    changed,
    stale,
  }: {
    item: Server;
    me: Me;
    fresh: string;
    notice: TextKey | null;
    invalidate: () => void;
    renew: () => Promise<void>;
    refresh: () => Promise<void>;
    changed: (action: ServiceAction) => Promise<void>;
    stale: (id: string, shown: string, reason: TextKey) => void;
  } = $props();
  let mode = $state<"idle" | "loading" | "ready" | "step" | "failed">("idle"),
    draft = $state<ServiceDraft | null>(null),
    action = $state<ServiceAction | null>(null),
    message = $state<TextKey | null>(null),
    busy = $state(false),
    typedName = $state(""),
    typedFingerprint = $state(""),
    loadButton = $state<HTMLButtonElement>(),
    guide = $state<HTMLElement>();
  let active: AbortController | undefined,
    revision = 0,
    live = false,
    mutationInFlight = false;
  let shown = $derived(endpointRevision(item.endpoint_revision));
  let eligible = $derived(
    item.inventory_only === true &&
      !!item.host_key?.fingerprint &&
      !!shown &&
      me.user.role === "admin" &&
      !me.user.must_change_password &&
      !me.needs_enrollment &&
      (me.user.auth_source === "local" || me.user.auth_source === "oidc"),
  );
  function publicVerification() {
    return serviceDigestAvailable(
      window.isSecureContext,
      globalThis.crypto?.subtle?.digest,
    );
  }
  let digestAvailable = $state(publicVerification());
  const digestHint: TextKey = window.isSecureContext
    ? "serviceCryptoUnavailable"
    : "serviceHTTPSVerify";
  let secure = $derived(location.protocol === "https:" && window.isSecureContext);
  let allowed = $derived(
    eligible &&
      secure &&
      digestAvailable &&
      !!draft &&
      draft.endpoint_revision === shown,
  );
  let canCreate = $derived(
    allowed && draft?.state === "absent" && item.status !== "host_key_mismatch",
  );
  let canDiscard = $derived(allowed && draft?.state === "local_only");
  let pending = $derived(
    action
      ? serviceMutation(action, draft, item.name, typedName, typedFingerprint)
      : null,
  );
  function clear() {
    mutationInFlight = false;
    revision++;
    active?.abort();
    active = undefined;
    draft = null;
    action = null;
    typedName = "";
    typedFingerprint = "";
    mode = "idle";
    busy = false;
    message = null;
  }
  onMount(() => {
    live = true;
    const hide = () => {
      const uncertain = mutationInFlight,
        id = item.id,
        sent = shown;
      live = false;
      clear();
      if (uncertain) stale(id, sent, "serviceUncertain");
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
  async function step() {
    clear();
    invalidate();
    mode = "step";
    await tick();
    if (live) guide?.focus();
  }
  async function confirmed() {
    const at = revision;
    try {
      await renew();
      if (!live || at !== revision || !eligible) return;
      // Step-up never resumes a read or a previously confirmed mutation.
      await refresh();
    } catch (e) {
      if (live && at === revision) message = serviceFault(e);
    }
  }
  function current(at: number, id: string, sent: string) {
    return (
      live && at === revision && eligible && item.id === id && shown === sent
    );
  }
  function requireDigest() {
    if (publicVerification()) return true;
    digestAvailable = false;
    clear();
    return false;
  }
  async function load() {
    if (
      !live ||
      !eligible ||
      busy ||
      mode === "loading" ||
      action ||
      !requireDigest()
    )
      return;
    clear();
    if (!(Date.parse(fresh) > Date.now())) {
      await step();
      return;
    }
    const at = ++revision,
      id = item.id,
      sent = shown,
      controller = new AbortController();
    active = controller;
    mode = "loading";
    try {
      const raw = await api<unknown>("/servers/" + id + "/service-key", {
        signal: controller.signal,
      });
      const value = await serviceDraft(raw);
      if (!current(at, id, sent)) return;
      if (!value) throw Error();
      if (value.endpoint_revision !== sent) {
        clear();
        stale(id, sent, "serviceStale");
        return;
      }
      draft = value;
      mode = "ready";
      await tick();
      loadButton?.focus();
    } catch (e) {
      if (!current(at, id, sent)) return;
      const fault = serviceFault(e);
      clear();
      if (fault === "keyStep") {
        await step();
        return;
      }
      if (fault === "serviceStale") {
        stale(id, sent, fault);
        return;
      }
      mode = "failed";
      message = fault;
      await tick();
      loadButton?.focus();
    } finally {
      if (at === revision) active = undefined;
    }
  }
  function cancel() {
    if (busy) return;
    action = null;
    typedName = "";
    typedFingerprint = "";
  }
  async function begin(kind: ServiceAction) {
    if (
      !live ||
      busy ||
      action ||
      mode !== "ready" ||
      (kind === "issue" ? !canCreate : !canDiscard)
    )
      return;
    if (!(Date.parse(fresh) > Date.now())) {
      await step();
      return;
    }
    if (!requireDigest()) return;
    typedName = "";
    typedFingerprint = "";
    action = kind;
  }
  async function submit() {
    if (
      !live ||
      busy ||
      !action ||
      !pending ||
      (action === "issue" ? !canCreate : !canDiscard)
    )
      return;
    if (!(Date.parse(fresh) > Date.now())) {
      await step();
      return;
    }
    if (!requireDigest()) return;
    const kind = action,
      body = pending,
      at = ++revision,
      id = item.id,
      sent = shown,
      controller = new AbortController();
    active = controller;
    mutationInFlight = true;
    busy = true;
    typedName = "";
    typedFingerprint = "";
    message = null;
    try {
      const raw = await api<unknown>("/servers/" + id + "/service-key", {
        method: kind === "issue" ? "POST" : "DELETE",
        body,
        signal: controller.signal,
      });
      const value = await serviceDraft(raw);
      if (!current(at, id, sent)) return;
      mutationInFlight = false;
      // A mutation must describe the expected state and a fresh committed revision.
      if (
        !value ||
        value.state !== (kind === "issue" ? "local_only" : "absent") ||
        value.endpoint_revision === sent
      ) {
        clear();
        stale(id, sent, "serviceUncertain");
        return;
      }
      clear();
      await changed(kind);
    } catch (e) {
      if (!current(at, id, sent)) return;
      const fault = serviceFault(e);
      clear();
      if (fault === "keyStep") {
        await step();
        return;
      }
      stale(
        id,
        sent,
        fault === "serviceGenericError" ? "serviceUncertain" : fault,
      );
    } finally {
      if (at === revision) {
        active = undefined;
        busy = false;
      }
    }
  }
</script>
<Card title={tr('serviceTitle')} busy={mode==='loading'||busy}>
<p>{tr('serviceIntro')}</p>
{#if !digestAvailable}<p>{tr(digestHint)}</p>{:else}
{#if !secure}<p>{tr('serviceTLS')}</p>{/if}
{#if item.status==='host_key_mismatch'}<p>{tr('serviceMismatch')}</p>{/if}
{#if notice}<p role="status">{tr(notice)}</p>{/if}
{#if mode==='step'}
<p tabindex="-1" bind:this={guide}>{tr(me.user.auth_source==='oidc'?'serviceReauthOidc':'serviceReauth')}</p>{#if message}<p role="alert">{tr(message)}</p>{/if}<ConfirmStep {me} boundedErrors onconfirmed={confirmed}/>
{:else if mode==='loading'}<p role="status">{tr('serviceLoading')}</p>
{:else}
{#if message}<p role="alert">{tr(message)}</p>{/if}
{#if draft}
{#if draft.state==='absent'}<p>{tr('serviceAbsent')}</p>
{:else}<p>{tr('serviceLocal')}</p><dl class="identity-facts"><div class="identity-wide"><dt>{tr('servicePublic')}</dt><dd><code>{draft.public_key}</code></dd></div><div class="identity-wide"><dt>{tr('serviceFingerprint')}</dt><dd><code>{draft.fingerprint}</code></dd></div><div><dt>{tr('serviceCreatedAt')}</dt><dd><time datetime={draft.created_at}>{draft.created_at}</time></dd></div></dl><p>{tr('serviceDiscardHint')}</p>{/if}
{/if}
<div class="identity-actions"><button type="button" class="secondary" bind:this={loadButton} disabled={busy||!!action} onclick={()=>void load()}>{tr('serviceLoad')}</button>
{#if canCreate}<button type="button" disabled={busy} onclick={()=>void begin('issue')}>{tr('serviceCreate')}</button>{/if}
{#if canDiscard}<button type="button" class="danger-outline" disabled={busy} onclick={()=>void begin('discard')}>{tr('serviceDiscard')}</button>{/if}</div>
<Modal open={!!action} title={tr(action==='discard'?'serviceDiscard':'serviceCreate')} {busy} closeLabel={tr('cancel')} onclose={cancel}>
{#if action}<p>{tr(action==='discard'?'serviceDiscardHint':'serviceCreateHint')}</p><p><strong>{item.name}</strong></p>
<FormField label={tr('invForgetPhrase')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={typedName} onchange={x=>typedName=x} invalid={bad} describedBy={hint} maxlength={256} autocomplete="off"/>{/snippet}</FormField>
{#if action==='discard'&&draft}<p><code>{draft.fingerprint}</code></p><FormField label={tr('serviceExpected')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={typedFingerprint} onchange={x=>typedFingerprint=x} invalid={bad} describedBy={hint} maxlength={128} autocomplete="off"/>{/snippet}</FormField>{/if}
<button type="button" class={action==='discard'?'danger-outline':undefined} disabled={!pending||busy} aria-busy={busy} onclick={()=>void submit()}>{tr(action==='discard'?'serviceDiscardConfirm':'serviceCreateConfirm')}</button>{/if}
</Modal>
{/if}
{/if}
</Card>
