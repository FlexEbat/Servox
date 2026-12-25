<script lang="ts">
  import { onMount, tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import Modal from "../../lib/ui/Modal.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Input from "../../lib/ui/Input.svelte";
  import { api } from "../../lib/api";
  import { tr, displayTime } from "../identity/model";
  import { endpointRevision } from "./detail-data";
  import {
    serviceDraft,
    serviceDigestAvailable,
    type ServiceDraft,
  } from "./service-key-data";
  import {
    candidateDraft,
    candidateBound,
    candidateAllowed,
    candidateMutation,
    candidatePromotionFresh,
    matchesCandidateMutation,
    candidateFault,
    type CandidateAction,
    type CandidateDraft,
  } from "./candidate-data";
  import type { TextKey } from "../../i18n/ru";
  import type { Me } from "../types";
  import type { Server } from "./model";

  let {
    item,
    me,
    fresh,
    current,
    initial,
    notice,
    disabled,
    onstep,
    onbusy,
    onstate,
    stale,
    completed,
  }: {
    item: Server;
    me: Me;
    fresh: string;
    current: ServiceDraft;
    initial: CandidateDraft | null;
    notice: TextKey | null;
    disabled: boolean;
    onstep: () => Promise<void>;
    onbusy: (value: boolean) => void;
    onstate: (value: CandidateDraft["state"] | null) => void;
    stale: (id: string, shown: string, reason: TextKey) => void;
    completed: (
      id: string,
      shown: string,
      card: Server,
      newCurrent: ServiceDraft,
      newCandidate: CandidateDraft,
      action: CandidateAction,
    ) => void;
  } = $props();
  const actions: CandidateAction[] = ["issue", "verify", "promote", "discard"];
  const labels: Record<
    CandidateAction,
    { title: TextKey; confirm: TextKey; hint: TextKey }
  > = {
    issue: {
      title: "candidateIssue",
      confirm: "candidateIssueConfirm",
      hint: "candidateIssueHint",
    },
    discard: {
      title: "candidateDiscard",
      confirm: "candidateDiscardConfirm",
      hint: "candidateDiscardHint",
    },
    verify: {
      title: "candidateVerify",
      confirm: "candidateVerifyConfirm",
      hint: "candidateVerifyHint",
    },
    promote: {
      title: "candidatePromote",
      confirm: "candidatePromoteConfirm",
      hint: "candidatePromoteHint",
    },
  };
  let draft = $state<CandidateDraft | null>(null),
    action = $state<CandidateAction | null>(null),
    loading = $state(false),
    busy = $state(false),
    fault = $state<TextKey | null>(null),
    typedName = $state(""),
    typedCurrent = $state(""),
    typedCandidate = $state(""),
    loadButton = $state<HTMLButtonElement>(),
    wallClock = $state(Date.now());
  let generation = 0,
    live = false,
    controller: AbortController | undefined,
    flight: { id: string; revision: string } | undefined;
  let shown = $derived(endpointRevision(item.endpoint_revision));
  function secureDigest() {
    return (
      location.protocol === "https:" &&
      serviceDigestAvailable(
        window.isSecureContext,
        globalThis.crypto?.subtle?.digest,
      )
    );
  }
  let digest = $state(secureDigest());
  let eligible = $derived(
    digest &&
      !!shown &&
      current.state === "local_only" &&
      current.endpoint_revision === shown &&
      item.inventory_only === true &&
      !!item.host_key?.fingerprint &&
      me.user.role === "admin" &&
      me.needs_enrollment === false &&
      me.user.must_change_password === false &&
      (me.user.auth_source === "local" || me.user.auth_source === "oidc"),
  );
  let bound = $derived(eligible && candidateBound(draft, current, shown));
  let pending = $derived(
    action
      ? candidateMutation(
          action,
          draft,
          current,
          item.name,
          typedName,
          typedCurrent,
          typedCandidate,
        )
      : null,
  );
  function allowed(kind: CandidateAction) {
    return (
      bound &&
      candidateAllowed(kind, draft, item.status) &&
      (kind !== "promote" || candidatePromotionFresh(draft, wallClock))
    );
  }
  function clear() {
    flight = undefined;
    ++generation;
    controller?.abort();
    controller = undefined;
    draft = null;
    action = null;
    loading = false;
    busy = false;
    typedName = "";
    typedCurrent = "";
    typedCandidate = "";
    fault = null;
    onstate(null);
    onbusy(false);
  }
  function selectDraft(value: CandidateDraft) {
    draft = value;
    onstate(value.state);
  }
  onMount(() => {
    live = true;
    if (initial && eligible && candidateBound(initial, current, shown))
      selectDraft(initial);
    const hide = () => {
      const uncertain = flight;
      live = false;
      clear();
      if (uncertain)
        stale(uncertain.id, uncertain.revision, "candidateUncertain");
    };
    const show = () => {
      live = true;
    };
    const timer = window.setInterval(() => (wallClock = Date.now()), 1000);
    window.addEventListener("pagehide", hide);
    window.addEventListener("pageshow", show);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("pagehide", hide);
      window.removeEventListener("pageshow", show);
      hide();
    };
  });
  function still(at: number, id: string, revision: string) {
    return (
      live &&
      at === generation &&
      eligible &&
      item.id === id &&
      shown === revision
    );
  }
  function requireDigest() {
    if (secureDigest()) return true;
    digest = false;
    clear();
    return false;
  }
  async function step() {
    clear();
    await onstep();
  }
  async function load() {
    if (
      !live ||
      !eligible ||
      disabled ||
      busy ||
      loading ||
      action ||
      !requireDigest()
    )
      return;
    clear();
    if (!(Date.parse(fresh) > Date.now())) {
      await step();
      return;
    }
    const at = ++generation,
      id = item.id,
      revision = shown,
      abort = new AbortController();
    controller = abort;
    loading = true;
    onbusy(true);
    try {
      const value = await candidateDraft(
        await api<unknown>("/servers/" + id + "/service-key/candidate", {
          signal: abort.signal,
        }),
      );
      if (!still(at, id, revision)) return;
      if (!value) {
        fault = "candidateFailed";
        return;
      }
      if (!candidateBound(value, current, revision)) {
        clear();
        stale(id, revision, "candidateStale");
        return;
      }
      selectDraft(value);
    } catch (e) {
      if (!still(at, id, revision)) return;
      const reason = candidateFault(e);
      clear();
      if (reason === "keyStep") {
        await step();
        return;
      }
      if (reason === "candidateStale" || reason === "serviceProofMismatch") {
        stale(id, revision, reason);
        return;
      }
      fault = reason === "candidateUncertain" ? "candidateFailed" : reason;
      await tick();
      loadButton?.focus();
    } finally {
      if (at === generation) {
        controller = undefined;
        loading = false;
        onbusy(false);
      }
    }
  }
  function cancel() {
    if (busy) return;
    action = null;
    typedName = "";
    typedCurrent = "";
    typedCandidate = "";
    onbusy(false);
  }
  async function begin(kind: CandidateAction) {
    if (
      !live ||
      disabled ||
      busy ||
      loading ||
      action ||
      !allowed(kind) ||
      !requireDigest()
    )
      return;
    if (!(Date.parse(fresh) > Date.now())) {
      await step();
      return;
    }
    typedName = "";
    typedCurrent = "";
    typedCandidate = "";
    action = kind;
    onbusy(true);
  }
  async function submit() {
    if (
      !live ||
      disabled ||
      busy ||
      !action ||
      !draft ||
      !pending ||
      !allowed(action) ||
      !requireDigest()
    )
      return;
    if (!(Date.parse(fresh) > Date.now())) {
      await step();
      return;
    }
    if (action === "promote" && !candidatePromotionFresh(draft, Date.now())) {
      cancel();
      fault = "candidateProofExpired";
      return;
    }
    const kind = action,
      body = pending,
      previous = item,
      oldCurrent = current,
      oldCandidate = draft,
      id = item.id,
      revision = shown,
      at = ++generation,
      abort = new AbortController(),
      base = "/servers/" + id + "/service-key";
    controller = abort;
    flight = { id, revision };
    busy = true;
    typedName = "";
    typedCurrent = "";
    typedCandidate = "";
    fault = null;
    let reconciling = false;
    try {
      const result = await candidateDraft(
        await api<unknown>(
          base +
            "/candidate" +
            (kind === "verify"
              ? "/verify"
              : kind === "promote"
                ? "/promote"
                : ""),
          {
            method: kind === "discard" ? "DELETE" : "POST",
            body,
            signal: abort.signal,
          },
        ),
      );
      if (!still(at, id, revision)) return;
      if (!result || result.endpoint_revision === revision) throw Error();
      reconciling = true;
      const card = await api<Server>("/servers/" + id, { signal: abort.signal });
      if (!still(at, id, revision)) return;
      if (!card || card.id !== id) throw Error();
      const savedCurrent = await serviceDraft(
        await api<unknown>(base, { signal: abort.signal }),
      );
      if (!still(at, id, revision)) return;
      if (!savedCurrent) throw Error();
      const savedCandidate = await candidateDraft(
        await api<unknown>(base + "/candidate", { signal: abort.signal }),
      );
      if (!still(at, id, revision)) return;
      if (
        !savedCandidate ||
        !matchesCandidateMutation(
          kind,
          previous,
          card,
          oldCurrent,
          oldCandidate,
          result,
          savedCurrent,
          savedCandidate,
        )
      )
        throw Error();
      clear();
      completed(id, revision, card, savedCurrent, savedCandidate, kind);
    } catch (e) {
      if (!still(at, id, revision)) return;
      const reason = reconciling ? "candidateUncertain" : candidateFault(e);
      clear();
      if (reason === "keyStep") {
        await step();
        return;
      }
      stale(id, revision, reason);
    } finally {
      if (at === generation) {
        controller = undefined;
        busy = false;
        onbusy(false);
      }
    }
  }
</script>
<Card title={tr('candidateTitle')} busy={loading||busy}>
<p>{tr('candidateIntro')}</p>
{#if !digest}<p>{tr('serviceHTTPSVerify')}</p>{:else}
{#if notice}<p role="status">{tr(notice)}</p>{/if}
{#if loading}<p role="status">{tr('candidateLoading')}</p>{/if}
{#if fault}<p role="alert">{tr(fault)}</p>{/if}
{#if draft&&bound}
<dl class="identity-facts"><div class="identity-wide"><dt>{tr('candidateCurrent')}</dt><dd><code>{draft.current_fingerprint}</code></dd></div></dl>
{#if draft.state==='absent'}<p>{tr('candidateAbsent')}</p>{:else}
<p>{tr('candidateReady')}</p>
<dl class="identity-facts"><div class="identity-wide"><dt>{tr('candidatePublic')}</dt><dd><code>{draft.public_key}</code></dd></div><div class="identity-wide"><dt>{tr('candidateFingerprint')}</dt><dd><code>{draft.fingerprint}</code></dd></div><div><dt>{tr('serviceCreatedAt')}</dt><dd><time datetime={draft.created_at}>{displayTime(draft.created_at,me.user.locale,me.user.timezone)}</time></dd></div></dl>
{#if draft.last_proof&&!busy&&(item.status==='unknown'||item.status==='offline')}
<dl class="identity-facts"><div class="identity-wide"><dt>{tr('candidateProofTitle')}</dt><dd><span role="status">{tr(draft.last_proof.outcome==='verified'?'candidateProofAccepted':'candidateProofUnconfirmed')} <time datetime={draft.last_proof.checked_at} title={draft.last_proof.checked_at}>{displayTime(draft.last_proof.checked_at,me.user.locale,me.user.timezone)}</time></span></dd></div></dl>
<p>{tr('serviceProofHistory')}</p>
{/if}
{#if allowed('promote')}<p>{tr('candidateProofExpiry')}</p>{:else if draft.promote_available}<p>{tr('candidateProofExpired')}</p>{:else}<p>{tr('candidatePromoteUnavailable')}</p>{/if}
{#if !allowed('verify')}<p>{tr('candidateProofUnavailable')}</p>{/if}
{/if}
{/if}
<div class="identity-actions">
<button type="button" class="secondary" bind:this={loadButton} disabled={disabled||loading||busy||!!action} onclick={()=>void load()}>{tr('candidateLoad')}</button>
{#each actions as kind}
{#if allowed(kind)}<button type="button" class={kind==='discard'?'danger-outline':kind==='verify'?'secondary':undefined} disabled={disabled||loading||busy} onclick={()=>void begin(kind)}>{tr(labels[kind].title)}</button>{/if}
{/each}
</div>
<Modal open={!!action} title={tr(action?labels[action].title:'candidateTitle')} {busy} closeLabel={tr('cancel')} onclose={cancel}>
{#if action&&draft}
<p>{tr(labels[action].hint)}</p><p><strong>{item.name}</strong></p>
{#if action==='verify'||action==='promote'}<dl class="identity-facts"><div><dt>{tr('invHost')}</dt><dd><code>{item.host}</code></dd></div><div><dt>{tr('invPort')}</dt><dd>{item.port}</dd></div><div class="identity-wide"><dt>{tr('serviceProofPin')}</dt><dd><code>{item.host_key?.fingerprint}</code></dd></div></dl>{/if}
<FormField label={tr('invForgetPhrase')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={typedName} onchange={x=>typedName=x} invalid={bad} describedBy={hint} maxlength={256} autocomplete="off"/>{/snippet}</FormField>
<p><code>{draft.current_fingerprint}</code></p>
<FormField label={tr('candidateCurrentExpected')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={typedCurrent} onchange={x=>typedCurrent=x} invalid={bad} describedBy={hint} maxlength={128} autocomplete="off"/>{/snippet}</FormField>
{#if action!=='issue'}<p><code>{draft.fingerprint}</code></p><FormField label={tr('candidateExpected')}>{#snippet children(id,hint,bad)}<Input {id} disabled={busy} value={typedCandidate} onchange={x=>typedCandidate=x} invalid={bad} describedBy={hint} maxlength={128} autocomplete="off"/>{/snippet}</FormField>{/if}
{#if action==='promote'&&!candidatePromotionFresh(draft,wallClock)}<p role="status">{tr('candidateProofExpired')}</p>{/if}
<button type="button" class={action==='discard'?'danger-outline':undefined} disabled={!pending||busy||!allowed(action)} aria-busy={busy} onclick={()=>void submit()}>{tr(labels[action].confirm)}</button>
{/if}
</Modal>
{/if}
</Card>
