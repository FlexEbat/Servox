<script lang="ts">
  import { onMount } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import ConfirmDialog from "../../lib/ui/ConfirmDialog.svelte";
  import AuthForm from "../AuthForm.svelte";
  import ConfirmStep from "../ConfirmStep.svelte";
  import RecoverySheet from "../RecoverySheet.svelte";
  import { api, APIError } from "../../lib/api";
  import { t, errorText, type TextKey } from "../../i18n/ru";
  import type { Me, Values } from "../types";
  let {
    me,
    reload,
    enroll,
    logout,
  }: {
    me: Me;
    reload: () => Promise<void>;
    enroll: () => void;
    logout: () => Promise<void>;
  } = $props();
  const tr = (s: TextKey) => t("ru", s);
  type Session = {
    id: string;
    current: boolean;
    ip: string;
    user_agent: string;
    last_seen_at: string;
  };
  let sessions = $state<Session[]>([]),
    offset = $state(0),
    total = $state(0),
    message = $state(""),
    problem = $state(""),
    codes = $state<string[]>([]),
    confirmOff = $state(false);
  let phase = $state<"loading" | "ready" | "failed">("loading");
  let listVersion = 0;
  async function load() {
    const version = ++listVersion;
    phase = "loading";
    problem = "";
    try {
      const v = await api<{ items: Session[]; total: number }>(
        "/me/sessions?offset=" + offset + "&limit=20",
      );
      if (version !== listVersion) return;
      if (!v || !Array.isArray(v.items)) throw new Error();
      sessions = v.items;
      total = v.total;
      phase = "ready";
    } catch (e) {
      if (version !== listVersion) return;
      phase = "failed";
      problem =
        e instanceof APIError
          ? errorText("ru", e.detail.error.code)
          : tr("authProblem");
    }
  }
  onMount(() => {
    void load();
  });
  async function save(v: Values) {
    await api("/me", { method: "PATCH", body: v });
    await reload();
    message = tr("done");
  }
  let disabling = $state(false),
    disableFailure = $state("");
  async function disableFactor() {
    if (disabling) return;
    disabling = true;
    disableFailure = "";
    try {
      await api("/me/totp/disable", { method: "POST" });
      location.assign("/login");
    } catch (e) {
      disableFailure =
        e instanceof APIError
          ? errorText("ru", e.detail.error.code)
          : tr("authProblem");
    } finally {
      disabling = false;
    }
  }
  async function end(s: Session) {
    await api("/me/sessions/" + s.id, { method: "DELETE" });
    if (s.current) {
      location.assign("/login");
      return;
    }
    await load();
  }
</script>
<p class="identity-line"><strong>{me.user.username}</strong><span class="role-badge">{tr(me.user.role)}</span></p>
<p class="identity-access"><a href="/tokens">{tr('tokensFromProfile')}</a></p>
<div class="profile-grid">
  <Card title={tr('profilePrefs')}>
    <AuthForm fields={[{key:'display_name',label:'display_name'},{key:'locale',label:'locale',choices:['ru','en']},{key:'theme',label:'theme',choices:['system','dark','light']},{key:'timezone',label:'timezone'}]} initial={{display_name:me.user.display_name,locale:me.user.locale,theme:me.user.theme,timezone:me.user.timezone}} label="save" submit={save}/>
    {#if message}<p role="status">{message}</p>{/if}
  </Card>
  {#if me.user.auth_source!=='oidc'}<Card title={tr('changePw')}>
    <AuthForm fields={[{key:'password',label:'password',secret:true,auto:'current-password'},{key:'new_password',label:'new_password',secret:true,auto:'new-password'}]} label="changePw" submit={async body=>{await api('/me/password',{method:'PUT',body});message=tr('done');await load()}}/>
  </Card>
  {/if}
  {#if me.user.totp_enabled}
    <ConfirmStep {me}/>
    <Card title={tr('recoveryTitle')}>
      <AuthForm fields={[]} label="regen" tone="secondary" submit={async()=>{codes=(await api<{recovery_codes:string[]}>('/me/recovery-codes',{method:'POST'}))?.recovery_codes??[]}}/>
      {#if codes.length}<RecoverySheet {codes} dismiss={()=>codes=[]}/>{/if}
      <div class="management-actions">
        <button type="button" class="danger-outline" onclick={()=>{disableFailure='';confirmOff=true}}>{tr('disableFactor')}</button>
        <ConfirmDialog open={confirmOff} title={tr('disableFactor')} description={tr('confirmAccountHint')} phrase={me.user.username} inputLabel={tr('confirmAccountName')} confirmLabel={tr('disableFactor')} cancelLabel={tr('cancel')} busy={disabling} failure={disableFailure} oncancel={()=>confirmOff=false} onconfirm={()=>void disableFactor()}/>
      </div>
    </Card>
  {:else}
    <div><button class="secondary" onclick={enroll}>{tr('enroll')}</button></div>
  {/if}
</div>
<div class="profile-sessions"><Card title={tr('mySessions')} busy={phase==='loading'}>
  {#if phase==='loading'}
    <p class="record-loading" role="status">{tr('sessionsLoading')}</p>
  {:else if phase==='failed'}
    <p role="alert">{problem}</p><button class="secondary" onclick={()=>void load()}>{tr('refresh')}</button>
  {:else if !sessions.length}
    <p>{tr('noSessions')}</p>
  {:else}
    <ul class="record-list">
      {#each sessions as s (s.id)}
        <li class="session-row">
          <div class="session-data">
            <strong>{tr(s.current?'thisSession':'sessionDetails')}</strong>
            <span class="session-device">{s.ip} · {s.user_agent}</span>
            <details class="session-time"><summary title={s.last_seen_at}><time datetime={s.last_seen_at}>{new Date(s.last_seen_at).toLocaleString(me.user.locale,{timeZone:me.user.timezone})}</time></summary><span>{s.last_seen_at}</span></details>
          </div>
          <AuthForm fields={[]} label="endSession" tone="danger-outline" submit={()=>end(s)}/>
        </li>
      {/each}
    </ul>
  {/if}
  {#if phase==='ready' && (offset>0 || offset+20<total)}<div class="pagination">
    {#if offset>0}<button class="secondary" onclick={()=>{offset-=20;void load()}}>{tr('prevPage')}</button>{/if}
    {#if offset+20<total}<button class="secondary" onclick={()=>{offset+=20;void load()}}>{tr('nextPage')}</button>{/if}
  </div>{/if}
</Card></div>
<div class="session-exit"><AuthForm fields={[]} label="signout" tone="secondary" submit={logout}/></div>
