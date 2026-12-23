<script lang="ts">
  import { onMount } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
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
  async function load() {
    problem = "";
    try {
      const v = await api<{ items: Session[]; total: number }>(
        "/me/sessions?offset=" + offset + "&limit=20",
      );
      sessions = v?.items ?? [];
      total = v?.total ?? 0;
    } catch (e) {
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
  async function end(s: Session) {
    await api("/me/sessions/" + s.id, { method: "DELETE" });
    if (s.current) {
      location.assign("/login");
      return;
    }
    await load();
  }
</script>
<p>{me.user.username} · {tr(me.user.role)}</p>
<Card title={tr('profilePrefs')}><AuthForm fields={[{key:'display_name',label:'display_name'},{key:'locale',label:'locale',choices:['ru','en']},{key:'theme',label:'theme',choices:['system','dark','light']},{key:'timezone',label:'timezone'}]} initial={{display_name:me.user.display_name,locale:me.user.locale,theme:me.user.theme,timezone:me.user.timezone}} label="save" submit={save}/>{#if message}<p role="status">{message}</p>{/if}</Card>
<Card title={tr('changePw')}><AuthForm fields={[{key:'password',label:'password',secret:true,auto:'current-password'},{key:'new_password',label:'new_password',secret:true,auto:'new-password'}]} label="changePw" submit={async body=>{await api('/me/password',{method:'PUT',body});message=tr('done');await load()}}/></Card>
{#if me.user.totp_enabled}<ConfirmStep/><Card title={tr('recoveryTitle')}><AuthForm fields={[]} label="regen" submit={async()=>{codes=(await api<{recovery_codes:string[]}>('/me/recovery-codes',{method:'POST'}))?.recovery_codes??[]}}/>{#if codes.length}<RecoverySheet {codes} dismiss={()=>codes=[]}/>{/if}
{#if confirmOff}<p>{tr('confirmDanger')}</p><AuthForm fields={[]} label="disableFactor" submit={async()=>{await api('/me/totp/disable',{method:'POST'});location.assign('/login')}}/><button onclick={()=>confirmOff=false}>{tr('cancel')}</button>{:else}<button onclick={()=>confirmOff=true}>{tr('disableFactor')}</button>{/if}</Card>{:else}<button onclick={enroll}>{tr('enroll')}</button>{/if}
<Card title={tr('mySessions')}>{#if problem}<p role="alert">{problem}</p><button onclick={()=>void load()}>{tr('refresh')}</button>{:else if !sessions.length}<p>{tr('noSessions')}</p>{:else}<ul>{#each sessions as s (s.id)}<li><strong>{tr(s.current?'thisSession':'sessionDetails')}</strong> {s.ip} · {s.user_agent} · <time datetime={s.last_seen_at} title={s.last_seen_at}>{new Date(s.last_seen_at).toLocaleString(me.user.locale,{timeZone:me.user.timezone})}</time><AuthForm fields={[]} label="endSession" submit={()=>end(s)}/></li>{/each}</ul>{/if}
{#if offset>0}<button onclick={()=>{offset-=20;void load()}}>{tr('prevPage')}</button>{/if}{#if offset+20<total}<button onclick={()=>{offset+=20;void load()}}>{tr('nextPage')}</button>{/if}</Card>
<AuthForm fields={[]} label="signout" submit={logout}/>
