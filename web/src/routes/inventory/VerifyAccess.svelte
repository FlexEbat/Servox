<script lang="ts">
  import { onMount, tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Select from "../../lib/ui/Select.svelte";
  import ConfirmStep from "../ConfirmStep.svelte";
  import { api, APIError } from "../../lib/api";
  import { tr } from "../identity/model";
  import {
    endpointRevision,
    factsObservation,
    type FactsObservation,
  } from "./detail-data";
  import {
    keyRequest,
    passwordRequest,
    boundedSecret,
    validAccessUser,
    proofAccepted,
    accessFault,
    factsFault,
  } from "./access-data";
  import type { TextKey } from "../../i18n/ru";
  import type { Me } from "../types";
  import type { Server } from "./model";
  let {
    item,
    me,
    fresh,
    invalidate,
    renew,
    stale,
    observed,
    purpose = "access",
    factsObserved,
    begun,
  }: {
    item: Server;
    me: Me;
    fresh: string;
    invalidate: () => void;
    renew: () => Promise<void>;
    stale: (id: string, shown: string, reason: TextKey) => void;
    observed: (id: string, shown: string) => Promise<void>;
    purpose?: "access" | "facts";
    factsObserved?: (
      id: string,
      shown: string,
      result: FactsObservation,
    ) => Promise<void>;
    begun?: () => void;
  } = $props();
  let mode = $state<"idle" | "step" | "form" | "pending" | "done" | "failed">(
      "idle",
    ),
    message = $state<TextKey | null>(null),
    method = $state<"password" | "key">("password"),
    username = $state(""),
    password = $state<HTMLInputElement>(),
    file = $state<HTMLInputElement>(),
    phrase = $state<HTMLInputElement>(),
    first = $state<HTMLInputElement>(),
    startButton = $state<HTMLButtonElement>(),
    guide = $state<HTMLElement>();
  let active: AbortController | undefined,
    revision = 0,
    live = false,
    factsInFlight = false;
  let shown = $derived(endpointRevision(item.endpoint_revision));
  let eligible = $derived(
    location.protocol === "https:" &&
      window.isSecureContext &&
      item.inventory_only === true &&
      !!item.host_key?.fingerprint &&
      !!shown &&
      me.user.role === "admin" &&
      !me.user.must_change_password &&
      !me.needs_enrollment &&
      (me.user.auth_source === "local" || me.user.auth_source === "oidc") &&
      (purpose === "access" ||
        (item.facts_available === true &&
          item.status !== "host_key_mismatch" &&
          !!factsObserved)),
  );
  const methods = [
    { value: "password", label: tr("accessPasswordMethod") },
    { value: "key", label: tr("accessKeyMethod") },
  ];
  function clear() {
    if (password) password.value = "";
    if (file) file.value = "";
    if (phrase) phrase.value = "";
  }
  function reset() {
    factsInFlight = false;
    revision++;
    active?.abort();
    active = undefined;
    clear();
    username = "";
    method = "password";
    mode = "idle";
    message = null;
  }
  onMount(() => {
    live = true;
    const hide = () => {
      const uncertain = live && factsInFlight,
        serverID = item.id,
        sent = shown;
      live = false;
      reset();
      if (uncertain) stale(serverID, sent, "factsRefreshUnconfirmed");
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
  $effect(() => {
    if (mode !== "form") return;
    const remaining = Date.parse(fresh) - Date.now();
    const timer = window.setTimeout(
      () => {
        if (live && mode === "form") void step();
      },
      Math.max(
        0,
        Math.min(Number.isFinite(remaining) ? remaining : 0, 2147483647),
      ),
    );
    return () => window.clearTimeout(timer);
  });
  async function step() {
    reset();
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
      mode = "idle";
      await tick();
      startButton?.focus();
    } catch (e) {
      if (live && at === revision) message = accessFault(e);
    }
  }
  async function begin() {
    if (!live || !eligible || mode === "pending" || mode === "form") return;
    begun?.();
    reset();
    if (!(Date.parse(fresh) > Date.now())) {
      await step();
      return;
    }
    mode = "form";
    await tick();
    if (live) first?.focus();
  }
  function chooseMethod(value: string) {
    clear();
    method = value === "key" ? "key" : "password";
  }
  async function cancel() {
    reset();
    await tick();
    if (live) startButton?.focus();
  }
  function fail(key: TextKey) {
    clear();
    username = "";
    method = "password";
    mode = "failed";
    message = key;
    void tick().then(() => {
      if (live) startButton?.focus();
    });
  }
  async function submit() {
    if (!live || !eligible || mode !== "form") return;
    if (!(Date.parse(fresh) > Date.now())) {
      await step();
      return;
    }
    const name = username,
      kind = method,
      serverID = item.id,
      sent = shown,
      at = ++revision;
    let selected = kind === "key" ? file?.files?.item(0) : undefined;
    let secret = kind === "password" ? (password?.value ?? "") : "",
      passphrase = kind === "key" ? (phrase?.value ?? "") : "";
    clear();
    username = "";
    method = "password";
    mode = "pending";
    message = null;
    const controller = new AbortController();
    active = controller;
    let body: ReturnType<typeof passwordRequest> | ReturnType<typeof keyRequest> =
      null;
    try {
      if (!validAccessUser(name)) {
        fail("accessBad");
        return;
      }
      if (kind === "password") {
        body = passwordRequest(sent, name, secret);
        secret = "";
      } else {
        if (
          !selected ||
          selected.size === 0 ||
          selected.size > 16384 ||
          !boundedSecret(passphrase, 1024, true)
        ) {
          fail("accessBad");
          return;
        }
        const bytes = new Uint8Array(await selected.arrayBuffer());
        selected = undefined;
        try {
          if (
            !live ||
            at !== revision ||
            !eligible ||
            shown !== sent ||
            item.id !== serverID
          )
            return;
          if (!(Date.parse(fresh) > Date.now())) {
            await step();
            return;
          }
          body = keyRequest(
            sent,
            name,
            new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
              bytes,
            ),
            passphrase,
          );
        } finally {
          bytes.fill(0);
          passphrase = "";
        }
      }
      if (!body) {
        fail("accessBad");
        return;
      }
      if (
        !live ||
        at !== revision ||
        !eligible ||
        shown !== sent ||
        item.id !== serverID
      )
        return;
      // Keep the body only for this one explicit request; the DOM is already cleared.
      factsInFlight = purpose === "facts";
      const request = api<unknown>(
        "/servers/" +
          serverID +
          (purpose === "facts" ? "/facts/inspect" : "/verify-access"),
        {
          method: "POST",
          body,
          signal: controller.signal,
        },
      );
      body = null;
      const response = await request;
      if (
        !live ||
        at !== revision ||
        !eligible ||
        shown !== sent ||
        item.id !== serverID
      )
        return;
      if (purpose === "facts") {
        factsInFlight = false;
        const result = factsObservation(response);
        if (!result || !factsObserved) {
          reset();
          stale(serverID, sent, "factsRefreshUnconfirmed");
          return;
        }
        // Only a freshly reloaded saved card is authoritative. Never render the response directly.
        await factsObserved(serverID, sent, result);
        return;
      }
      if (!proofAccepted(response)) throw Error();
      mode = "done";
      void observed(serverID, sent);
      await tick();
      startButton?.focus();
    } catch (e) {
      if (!live || at !== revision || shown !== sent || item.id !== serverID)
        return;
      factsInFlight = false;
      const key = purpose === "facts" ? factsFault(e) : accessFault(e);
      if (key === "keyStep") {
        await step();
        return;
      }
      if (
        key === "keyStale" ||
        key === "accessPinChanged" ||
        key === "factsRefreshUnconfirmed"
      ) {
        reset();
        stale(serverID, sent, key);
        return;
      }
      fail(key);
      if (
        purpose === "access" &&
        e instanceof APIError &&
        e.status === 502 &&
        e.detail.error.code === "auth_failed"
      )
        void observed(serverID, sent);
    } finally {
      body = null;
      secret = "";
      passphrase = "";
      selected = undefined;
      if (at === revision) active = undefined;
    }
  }
</script>
<Card title={tr(purpose==='facts'?'factsInspectTitle':'accessTitle')} busy={mode==='pending'}>
<p>{tr(purpose==='facts'?'factsInspectIntro':'accessIntro')}</p><dl class="identity-facts catalog-endpoint"><div><dt>{tr('keyTarget')}</dt><dd>{item.name}</dd></div><div><dt>{tr('invHost')}</dt><dd><code>{item.host}</code></dd></div><div><dt>{tr('invPort')}</dt><dd>{item.port}</dd></div><div><dt>{tr('pinTitle')}</dt><dd><code>{item.host_key?.fingerprint??''}</code></dd></div></dl>
{#if item.status==='host_key_mismatch'}<p>{tr('accessMismatchWarning')}</p>{/if}
<p>{tr('accessNoSave')}</p>
{#if mode==='step'}<p tabindex="-1" bind:this={guide}>{tr(purpose==='facts'?(me.user.auth_source==='oidc'?'factsReauthOidc':'factsReauth'):(me.user.auth_source==='oidc'?'accessReauthOidc':'accessReauth'))}</p>{#if message}<p role="alert">{tr(message)}</p>{/if}<ConfirmStep {me} boundedErrors onconfirmed={confirmed}/>
{:else if mode==='form'}
<form class="identity-fields" autocomplete="off" onsubmit={e=>{e.preventDefault();void submit()}}>
<FormField label={tr('accessUser')} hint={tr('accessUserHint')}>{#snippet children(id,hint,bad)}<input {id} bind:this={first} value={username} oninput={e=>username=e.currentTarget.value} autocomplete="off" spellcheck={false} autocapitalize="off" maxlength="32" aria-describedby={hint} aria-invalid={bad||undefined}/>{/snippet}</FormField>
<FormField label={tr('accessMethod')}>{#snippet children(id,hint,bad)}<Select {id} value={method} choices={methods} onchange={chooseMethod} invalid={bad} describedBy={hint}/>{/snippet}</FormField>
{#if method==='password'}<div class="identity-wide"><FormField label={tr('accessPassword')}>{#snippet children(id,hint,bad)}<input {id} bind:this={password} type="password" autocomplete="off" spellcheck={false} autocapitalize="off" maxlength="1024" aria-describedby={hint} aria-invalid={bad||undefined}/>{/snippet}</FormField></div>
{:else}
<div class="identity-wide"><FormField label={tr('accessKeyFile')} hint={tr('accessKeyHint')}>{#snippet children(id,hint,bad)}<input {id} type="file" bind:this={file} aria-describedby={hint} aria-invalid={bad||undefined}/>{/snippet}</FormField></div>
<div class="identity-wide"><FormField label={tr('accessPassphrase')}>{#snippet children(id,hint,bad)}<input {id} bind:this={phrase} type="password" autocomplete="off" spellcheck={false} autocapitalize="off" maxlength="1024" aria-describedby={hint} aria-invalid={bad||undefined}/>{/snippet}</FormField></div>{/if}
<div class="identity-actions identity-wide"><button type="submit">{tr(purpose==='facts'?'factsSubmit':'accessSubmit')}</button><button type="button" class="secondary" onclick={()=>void cancel()}>{tr('cancel')}</button></div>
</form>
{:else if mode==='pending'}<p role="status">{tr(purpose==='facts'?'factsWorking':'accessWorking')}</p>
{:else}
{#if mode==='done'}<p role="status">{tr('accessDone')}</p><p>{tr('accessDoneHint')}</p>{:else if mode==='failed'&&message}<p role="alert">{tr(message)}</p>{/if}
<button type="button" class="secondary" bind:this={startButton} onclick={()=>void begin()}>{tr(purpose==='facts'?'factsBegin':'accessBegin')}</button>
{/if}
</Card>
