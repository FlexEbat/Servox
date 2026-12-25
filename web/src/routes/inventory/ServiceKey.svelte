<script lang="ts">
  import { onMount, tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import Modal from "../../lib/ui/Modal.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Input from "../../lib/ui/Input.svelte";
  import ConfirmStep from "../ConfirmStep.svelte";
  import Candidate from "./Candidate.svelte";
  import {
    candidateBound,
    type CandidateDraft,
    type CandidateAction,
  } from "./candidate-data";
  import { api, APIError } from "../../lib/api";
  import { tr, displayTime } from "../identity/model";
  import { endpointRevision } from "./detail-data";
  import {
    serviceDraft,
    serviceDigestAvailable,
    serviceMutation,
    serviceProof,
    matchesServiceProof,
    serviceFault,
    type ServiceDraft,
    type ServiceAction,
    type ServiceDraftAction,
  } from "./service-key-data";
  import type { TextKey } from "../../i18n/ru";
  import type { Me } from "../types";
  import type { Server } from "./model";
  let {
    item,
    me,
    fresh,
    notice,
    initialDraft,
    initialCandidate,
    candidateNotice,
    invalidate,
    renew,
    refresh,
    changed,
    proofCompleted,
    candidateCompleted,
    stale,
  }: {
    item: Server;
    me: Me;
    fresh: string;
    notice: TextKey | null;
    initialDraft: ServiceDraft | null;
    initialCandidate: CandidateDraft | null;
    candidateNotice: TextKey | null;
    invalidate: () => void;
    renew: () => Promise<void>;
    refresh: () => Promise<void>;
    changed: (action: ServiceDraftAction) => Promise<void>;
    proofCompleted: (
      id: string,
      shown: string,
      card: Server,
      value: ServiceDraft,
    ) => void;
    candidateCompleted: (
      id: string,
      shown: string,
      card: Server,
      newCurrent: ServiceDraft,
      newCandidate: CandidateDraft,
      action: CandidateAction,
    ) => void;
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
    guide = $state<HTMLElement>(),
    candidateSeed = $state<CandidateDraft | null>(null),
    candidatePresent = $state<CandidateDraft["state"] | null>(null),
    candidateBusy = $state(false);
  let active: AbortController | undefined,
    revision = 0,
    live = false,
    mutationInFlight: { id: string; revision: string } | undefined;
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
  let canDiscard = $derived(
    allowed && draft?.state === "local_only" && candidatePresent !== "local_only",
  );
  let canVerify = $derived(
    allowed &&
      draft?.state === "local_only" &&
      draft?.proof_available === true &&
      (item.status === "unknown" || item.status === "offline"),
  );
  function actionAllowed(kind: ServiceAction) {
    return kind === "issue"
      ? canCreate
      : kind === "discard"
        ? canDiscard
        : canVerify;
  }
  let pending = $derived(
    action
      ? serviceMutation(action, draft, item.name, typedName, typedFingerprint)
      : null,
  );
  function clear() {
    mutationInFlight = undefined;
    revision++;
    active?.abort();
    active = undefined;
    draft = null;
    candidateSeed = null;
    candidatePresent = null;
    candidateBusy = false;
    action = null;
    typedName = "";
    typedFingerprint = "";
    mode = "idle";
    busy = false;
    message = null;
  }
  onMount(() => {
    live = true;
    if (
      initialDraft &&
      eligible &&
      digestAvailable &&
      initialDraft.endpoint_revision === shown
    ) {
      draft = initialDraft;
      if (
        initialCandidate &&
        secure &&
        candidateBound(initialCandidate, initialDraft, shown)
      )
        candidateSeed = initialCandidate;
      mode = "ready";
    }
    const hide = () => {
      const uncertain = mutationInFlight;
      live = false;
      clear();
      if (uncertain) stale(uncertain.id, uncertain.revision, "serviceUncertain");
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
      candidateBusy ||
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
      candidateBusy ||
      action ||
      mode !== "ready" ||
      !actionAllowed(kind)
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
      candidateBusy ||
      !action ||
      !pending ||
      !actionAllowed(action)
    )
      return;
    if (!(Date.parse(fresh) > Date.now())) {
      await step();
      return;
    }
    if (!requireDigest()) return;
    const kind = action,
      previous = item,
      previousDraft = draft,
      body = pending,
      at = ++revision,
      id = item.id,
      sent = shown,
      controller = new AbortController();
    active = controller;
    mutationInFlight = { id, revision: sent };
    busy = true;
    typedName = "";
    typedFingerprint = "";
    message = null;
    let reconciling = false;
    try {
      const raw = await api<unknown>(
        "/servers/" + id + "/service-key" + (kind === "verify" ? "/verify" : ""),
        {
          method: kind === "discard" ? "DELETE" : "POST",
          body,
          signal: controller.signal,
        },
      );
      if (!current(at, id, sent)) return;
      if (kind === "verify") {
        const observed = serviceProof(raw);
        if (!observed) {
          clear();
          stale(id, sent, "serviceUncertain");
          return;
        }
        // Never announce an uncorrelated mutation reply. Read both authoritative
        // projections and publish only a matching committed, historical result.
        reconciling = true;
        const card = await api<Server>("/servers/" + id, {
          signal: controller.signal,
        });
        if (!current(at, id, sent)) return;
        if (!card || card.id !== id) throw Error();
        const value = await serviceDraft(
          await api<unknown>("/servers/" + id + "/service-key", {
            signal: controller.signal,
          }),
        );
        if (!current(at, id, sent)) return;
        if (
          !value ||
          !matchesServiceProof(previous, card, previousDraft, value, observed)
        ) {
          clear();
          stale(id, sent, "serviceUncertain");
          return;
        }
        clear();
        proofCompleted(id, sent, card, value);
        return;
      }
      const value = await serviceDraft(raw);
      if (!current(at, id, sent)) return;
      mutationInFlight = undefined;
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
      const fault =
        kind === "verify" &&
        (reconciling || !(e instanceof APIError) || !e.hasWireEnvelope)
          ? "serviceUncertain"
          : serviceFault(e);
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
<div class="identity-stack">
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
{:else}<p>{tr('serviceLocal')}</p><dl class="identity-facts"><div class="identity-wide"><dt>{tr('servicePublic')}</dt><dd><code>{draft.public_key}</code></dd></div><div class="identity-wide"><dt>{tr('serviceFingerprint')}</dt><dd><code>{draft.fingerprint}</code></dd></div><div><dt>{tr('serviceCreatedAt')}</dt><dd><time datetime={draft.created_at}>{draft.created_at}</time></dd></div></dl><p>{tr('serviceDiscardHint')}</p>
{#if secure}<p>{tr(candidatePresent==='local_only'?'candidateRemovalBlocked':'candidateRemovalHint')}</p>{/if}
{#if draft.last_proof && draft.endpoint_revision===shown && !busy && (item.status==='unknown'||item.status==='offline')}
<dl class="identity-facts"><div class="identity-wide"><dt>{tr('serviceProofTitle')}</dt><dd><span role="status">{tr(draft.last_proof.outcome==='verified'?'serviceProofAccepted':'serviceProofUnconfirmed')} <time datetime={draft.last_proof.checked_at} title={draft.last_proof.checked_at}>{displayTime(draft.last_proof.checked_at,me.user.locale,me.user.timezone)}</time></span></dd></div></dl><p>{tr('serviceProofHistory')}</p>
{/if}
{#if !draft.proof_available&&item.status!=='host_key_mismatch'}<p>{tr('serviceVerifyUnavailable')}</p>{/if}
{/if}
{/if}
<div class="identity-actions"><button type="button" class="secondary" bind:this={loadButton} disabled={busy||candidateBusy||!!action} onclick={()=>void load()}>{tr('serviceLoad')}</button>
{#if canCreate}<button type="button" disabled={busy||candidateBusy} onclick={()=>void begin('issue')}>{tr('serviceCreate')}</button>{/if}
{#if canVerify}<button type="button" disabled={busy||candidateBusy} onclick={()=>void begin('verify')}>{tr('serviceVerify')}</button>{/if}
{#if canDiscard}<button type="button" class="danger-outline" disabled={busy||candidateBusy} onclick={()=>void begin('discard')}>{tr('serviceDiscard')}</button>{/if}</div>
<Modal open={!!action} title={tr(action==='verify'?'serviceVerify':action==='discard'?'serviceDiscard':'serviceCreate')} {busy} closeLabel={tr('cancel')} onclose={cancel}>
{#if action}<p>{tr(action==='verify'?'serviceVerifyHint':action==='discard'?'serviceDiscardHint':'serviceCreateHint')}</p><p><strong>{item.name}</strong></p>
{#if action==='verify'}<dl class="identity-facts"><div><dt>{tr('invHost')}</dt><dd><code>{item.host}</code></dd></div><div><dt>{tr('invPort')}</dt><dd>{item.port}</dd></div><div class="identity-wide"><dt>{tr('serviceProofPin')}</dt><dd><code>{item.host_key?.fingerprint}</code></dd></div></dl>{/if}
<FormField label={tr('invForgetPhrase')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={typedName} onchange={x=>typedName=x} invalid={bad} describedBy={hint} maxlength={256} autocomplete="off"/>{/snippet}</FormField>
{#if action!=='issue'&&draft}<p><code>{draft.fingerprint}</code></p><FormField label={tr('serviceExpected')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={typedFingerprint} onchange={x=>typedFingerprint=x} invalid={bad} describedBy={hint} maxlength={128} autocomplete="off"/>{/snippet}</FormField>{/if}
<button type="button" class={action==='discard'?'danger-outline':undefined} disabled={!pending||busy} aria-busy={busy} onclick={()=>void submit()}>{tr(action==='verify'?'serviceVerifyConfirm':action==='discard'?'serviceDiscardConfirm':'serviceCreateConfirm')}</button>{/if}
</Modal>
{/if}
{/if}
</Card>
{#if draft?.state==='local_only'&&allowed}
<Candidate {item} {me} {fresh} current={draft} initial={candidateSeed} notice={candidateNotice}
disabled={busy||!!action||mode!=='ready'} onstep={step} onbusy={value=>candidateBusy=value}
onstate={value=>candidatePresent=value} {stale} completed={candidateCompleted}/>
{/if}
</div>
