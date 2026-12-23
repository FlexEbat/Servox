<script lang="ts">
  import { onMount, tick } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import FormField from "../../lib/ui/FormField.svelte";
  import Input from "../../lib/ui/Input.svelte";
  import Select from "../../lib/ui/Select.svelte";
  import Textarea from "../../lib/ui/Textarea.svelte";
  import Skeleton from "../../lib/ui/Skeleton.svelte";
  import EmptyState from "../../lib/ui/EmptyState.svelte";
  import Pagination from "../../lib/ui/Pagination.svelte";
  import ConfirmDialog from "../../lib/ui/ConfirmDialog.svelte";
  import Toast from "../../lib/ui/Toast.svelte";
  import ConfirmStep from "../ConfirmStep.svelte";
  import { api, APIError } from "../../lib/api";
  import type { Me } from "../types";
  import {
    dateISO,
    displayTime,
    lines,
    paginationLabels,
    reason,
    roles,
    tr,
    type PageData,
    type Phase,
    type Role,
    type TokenRow,
  } from "../identity/model";
  let { me }: { me: Me } = $props();
  const limit = 20;
  let available = $derived(roles.slice(0, roles.indexOf(me.user.role) + 1));
  let name = $state(""),
    role = $state<Role>("viewer"),
    expiry = $state(""),
    networks = $state(""),
    phase = $state<Phase>("loading"),
    listError = $state(""),
    offset = $state(0),
    total = $state(0),
    items = $state<TokenRow[]>([]);
  let creating = $state(false),
    createError = $state(""),
    invalid = $state(""),
    oneTime = $state(""),
    secretField = $state<HTMLInputElement>(),
    revealGroup = $state<HTMLElement>(),
    createButton = $state<HTMLButtonElement>();
  let removing = $state<TokenRow>(),
    revoking = $state(false),
    revokeError = $state(""),
    notice = $state("");
  let noticeTarget = $state<HTMLDivElement>();
  let revision = 0,
    exposureEpoch = 0,
    alive = false;
  function forget() {
    if (secretField) secretField.value = "";
    oneTime = "";
  }
  async function acknowledge() {
    forget();
    await tick();
    createButton?.focus();
  }
  onMount(() => {
    alive = true;
    void load();
    const hide = () => {
      alive = false;
      revision++;
      exposureEpoch++;
      forget();
    };
    const show = (e: PageTransitionEvent) => {
      if (e.persisted) {
        alive = true;
        void load();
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
  async function load() {
    const rev = ++revision;
    phase = "loading";
    listError = "";
    try {
      const p = await api<PageData<TokenRow>>(
        "/tokens?limit=" + limit + "&offset=" + offset,
      );
      if (rev !== revision || !alive) return;
      if (!p || !Array.isArray(p.items) || !Number.isInteger(p.total))
        throw new Error();
      const allowed =
        me.user.role === "admin"
          ? p.items
          : p.items.filter((row) => row.user_id === me.user.id);
      items = allowed;
      total = allowed.length === p.items.length ? p.total : allowed.length;
      phase = "ready";
    } catch (e) {
      if (rev === revision && alive) {
        listError = reason(e);
        phase = "failed";
      }
    }
  }
  async function create() {
    if (creating || oneTime) return;
    invalid = "";
    createError = "";
    notice = "";
    const dt = dateISO(expiry),
      now = Date.now();
    if (!name.trim()) {
      invalid = "name";
      createError = tr("tokenNameRequired");
      return;
    }
    if (!available.includes(role)) {
      invalid = "role";
      createError = tr("tokenRoleInvalid");
      return;
    }
    if (
      expiry &&
      (!dt || Date.parse(dt) <= now || Date.parse(dt) > now + 365 * 86400000)
    ) {
      invalid = "expires_at";
      createError = tr("tokenExpiryInvalid");
      return;
    }
    const nets = lines(networks),
      epoch = exposureEpoch;
    creating = true;
    try {
      const result = await api<{ item: TokenRow; token: string }>("/tokens", {
        method: "POST",
        body: {
          name: name.trim(),
          role,
          ...(dt ? { expires_at: dt } : {}),
          ...(nets.length ? { ip_allowlist: nets } : {}),
        },
      });
      if (!alive || epoch !== exposureEpoch) return;
      if (
        !result ||
        typeof result.token !== "string" ||
        !/^svx_[a-zA-Z0-9_-]{43}$/.test(result.token)
      )
        throw new Error();
      oneTime = result.token;
      name = "";
      role = "viewer";
      expiry = "";
      networks = "";
      offset = 0;
      void load();
      await tick();
      revealGroup?.focus();
    } catch (e) {
      if (alive) {
        createError = reason(e);
        if (e instanceof APIError) {
          const c = e.detail.error.code;
          invalid =
            c === "token_name_taken"
              ? "name"
              : c === "cidr_invalid"
                ? "ip_allowlist"
                : e.detail.error.field;
        }
      }
    } finally {
      creating = false;
    }
  }
  async function revoke() {
    if (!removing || revoking) return;
    revoking = true;
    revokeError = "";
    try {
      await api("/tokens/" + encodeURIComponent(removing.id), {
        method: "DELETE",
      });
      removing = undefined;
      notice = tr("tokenRevokedNotice");
      await load();
      await tick();
      noticeTarget?.focus();
    } catch (e) {
      revokeError = reason(e);
    } finally {
      revoking = false;
    }
  }
</script>
<p>{tr('tokensHint')}</p>
<div class="identity-stack">
{#if oneTime}<div class="one-time-panel" bind:this={revealGroup} tabindex="-1"><Card title={tr('tokenReveal')}><FormField label={tr('tokenValue')} hint={tr('tokenRevealHint')}>{#snippet children(id,help)}<input {id} bind:this={secretField} type="text" value={oneTime} readonly autocomplete="off" spellcheck={false} aria-describedby={help}/>{/snippet}</FormField><button type="button" onclick={()=>void acknowledge()}>{tr('tokenDismiss')}</button></Card></div>{/if}
<Card title={tr('tokenList')} busy={phase==='loading'}><p>{tr(me.user.role==='admin'?'scopeAdmin':'scopeOwn')}</p>
{#if phase==='loading'}<Skeleton label={tr('tokenLoading')}/>{:else if phase==='failed'}<p role="alert">{listError}</p><button class="secondary" onclick={()=>void load()}>{tr('refresh')}</button>
{:else if !items.length}<EmptyState title={tr('tokenEmpty')} detail={tr('tokenEmptyHint')}/>
{:else}<ul class="record-list identity-records">{#each items as item (item.id)}<li><div class="token-row"><strong>{item.name}</strong><span class="role-badge">{tr(item.role)}</span><span>{tr(item.revoked_at?'tokenRevoked':Date.parse(item.expires_at)<=Date.now()?'tokenExpired':'tokenActive')}</span></div>
<dl class="identity-facts"><div><dt>{tr('tokenPrefix')}</dt><dd><code>{item.prefix.slice(0,8)}</code></dd></div>{#if me.user.role==='admin'}<div><dt>{tr('tokenOwner')}</dt><dd>{item.user_id}</dd></div>{/if}
{#each [['tokenCreated',item.created_at],['tokenExpiry',item.expires_at],['tokenLastUsed',item.last_used_at],['tokenRevokedAt',item.revoked_at]] as entry (entry[0])}{#if entry[1]}<div><dt>{tr(entry[0] as 'tokenCreated'|'tokenExpiry'|'tokenLastUsed'|'tokenRevokedAt')}</dt><dd><details class="session-time"><summary title={entry[1]}><time datetime={entry[1]}>{displayTime(entry[1],me.user.locale,me.user.timezone)}</time></summary><span>{entry[1]}</span></details></dd></div>{:else if entry[0]==='tokenLastUsed'}<div><dt>{tr('tokenLastUsed')}</dt><dd>{tr('tokenNeverUsed')}</dd></div>{/if}{/each}
{#if item.ip_allowlist?.length}<div><dt>{tr('tokenCidrs')}</dt><dd>{item.ip_allowlist.join(', ')}</dd></div>{/if}</dl>
{#if !item.revoked_at}<button class="danger-outline" type="button" onclick={()=>{revokeError='';removing=item}}>{tr('tokenRevoke')}</button>{/if}</li>{/each}</ul>{/if}
{#if phase==='ready'&&total>limit}<Pagination page={Math.floor(offset/limit)+1} pages={Math.ceil(total/limit)} labels={paginationLabels()} onchange={n=>{offset=(n-1)*limit;void load()}}/>{/if}
</Card>
{#if notice}<div bind:this={noticeTarget} tabindex="-1" role="group" aria-label={notice}><Toast message={notice} dismissLabel={tr('dismissNotice')} ondismiss={()=>notice=''}/></div>{/if}
<Card title={tr('createToken')}><form class="identity-fields" onsubmit={e=>{e.preventDefault();void create()}}>
<FormField label={tr('tokenName')} error={invalid==='name'?createError:''}>{#snippet children(id,help,bad)}<Input {id} value={name} onchange={v=>name=v} invalid={bad} describedBy={help} autocomplete="off"/>{/snippet}</FormField>
<FormField label={tr('tokenRole')} error={invalid==='role'?createError:''} hint={tr('tokenRoleHint')}>{#snippet children(id,help,bad)}<Select {id} value={role} choices={available.map(r=>({value:r,label:tr(r)}))} onchange={v=>{if(available.includes(v as Role))role=v as Role}} invalid={bad} describedBy={help}/>{/snippet}</FormField>
<FormField label={tr('tokenExpiry')} hint={tr('tokenExpiryHint')} error={invalid==='expires_at'?createError:''}>{#snippet children(id,help,bad)}<input {id} type="datetime-local" value={expiry} oninput={e=>expiry=e.currentTarget.value} aria-invalid={bad||undefined} aria-describedby={help}/>{/snippet}</FormField>
<FormField label={tr('tokenCidrs')} hint={tr('tokenCidrHint')} error={invalid==='ip_allowlist'?createError:''}>{#snippet children(id,help,bad)}<Textarea {id} value={networks} onchange={v=>networks=v} rows={2} invalid={bad} describedBy={help}/>{/snippet}</FormField>
{#if createError&&!['name','role','expires_at','ip_allowlist'].includes(invalid)}<p role="alert" class="identity-wide">{createError}</p>{/if}
<div class="identity-actions identity-wide"><button type="submit" disabled={creating||!!oneTime} aria-busy={creating} bind:this={createButton}>{tr('createToken')}</button></div></form></Card>
{#if role!=='viewer'}<ConfirmStep {me}/>{/if}
<ConfirmDialog open={!!removing} title={tr('tokenRevoke')} description={tr('tokenRevokeHint')} phrase={removing?.name??''} inputLabel={tr('tokenRevokePhrase')} confirmLabel={tr('tokenRevoke')} cancelLabel={tr('cancel')} busy={revoking} failure={revokeError} oncancel={()=>removing=undefined} onconfirm={()=>void revoke()}/>
</div>
