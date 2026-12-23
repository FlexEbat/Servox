<script lang="ts">
  import { onMount } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import ConfirmDialog from "../../lib/ui/ConfirmDialog.svelte";
  import AuthForm from "../AuthForm.svelte";
  import ConfirmStep from "../ConfirmStep.svelte";
  import { api, APIError } from "../../lib/api";
  import { t, errorText, type TextKey } from "../../i18n/ru";
  import type { Me, Person, Values } from "../types";
  let { me }: { me: Me } = $props();
  const tr = (s: TextKey) => t("ru", s);
  let people = $state<Person[]>([]),
    selected = $state<Person>(),
    temp = $state(""),
    notice = $state(""),
    problem = $state(""),
    offset = $state(0),
    total = $state(0),
    pending = $state<TextKey>();
  let phase = $state<"loading" | "ready" | "failed">("loading");
  let listVersion = 0;
  async function load() {
    const version = ++listVersion;
    phase = "loading";
    problem = "";
    try {
      const v = await api<{ items: Person[]; total: number }>(
        "/users?offset=" + offset + "&limit=20",
      );
      if (version !== listVersion) return;
      if (!v || !Array.isArray(v.items)) throw new Error();
      people = v.items;
      total = v.total;
      phase = "ready";
      if (selected) selected = people.find((u) => u.id === selected?.id);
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
  async function create(v: Values) {
    temp = "";
    const a = await api<{ temporary_password: string }>("/users", {
      method: "POST",
      body: v,
    });
    temp = a?.temporary_password ?? "";
    await load();
  }
  async function change(v: Values) {
    if (!selected) return;
    await api("/users/" + selected.id, {
      method: "PATCH",
      body: { ...v, disabled: v.disabled === "yes" },
    });
    notice = tr("done");
    await load();
  }
  let acting = $state(false),
    actionFailure = $state("");
  function openAction(op: TextKey) {
    if (acting) return;
    actionFailure = "";
    pending = op;
  }
  async function confirmAction() {
    if (acting || !pending) return;
    acting = true;
    actionFailure = "";
    try {
      await action(pending);
    } catch (e) {
      actionFailure =
        e instanceof APIError
          ? errorText("ru", e.detail.error.code)
          : tr("authProblem");
    } finally {
      acting = false;
    }
  }
  async function action(op: TextKey) {
    if (!selected) return;
    const path = "/users/" + selected.id,
      tail =
        op === "unlock"
          ? "/unlock"
          : op === "resetPw"
            ? "/reset-password"
            : op === "resetFactor"
              ? "/totp-reset"
              : "";
    const v = await api<{ temporary_password?: string }>(path + tail, {
      method: op === "removeUser" ? "DELETE" : "POST",
    });
    temp = v?.temporary_password ?? "";
    notice = tr("done");
    pending = undefined;
    await load();
  }
</script>
<p>{tr('userEditHint')} <a class="jump-link" href="#user-confirmation">{tr('stepTitle')}</a></p>
<div class="people-grid">
  <Card title={tr('selectUser')} busy={phase==='loading'}>
    {#if phase==='loading'}
      <p class="record-loading" role="status">{tr('usersLoading')}</p>
    {:else if phase==='failed'}
      <p role="alert">{problem}</p><button class="secondary" onclick={()=>void load()}>{tr('refresh')}</button>
    {:else if !people.length}
      <p>{tr('noUsers')}</p>
    {:else}
      <ul class="record-list">
        {#each people as u (u.id)}
          <li class="person-row">
            <button type="button" class="pick-person" aria-controls="user-detail" aria-current={selected?.id===u.id?'true':undefined} onclick={()=>{selected=u;pending=undefined;temp='';notice=''}}>{u.username}</button>
            <span class="person-meta">
              <span class="role-badge">{tr(u.role)}</span>
              <span class={["person-state", {blocked: u.disabled}]}>{tr(u.disabled?'disabled':'accessOpen')}</span>
            </span>
          </li>
        {/each}
      </ul>
    {/if}
    {#if phase==='ready' && (offset>0 || offset+20<total)}<div class="pagination">
      {#if offset>0}<button class="secondary" onclick={()=>{offset-=20;void load()}}>{tr('prevPage')}</button>{/if}
      {#if offset+20<total}<button class="secondary" onclick={()=>{offset+=20;void load()}}>{tr('nextPage')}</button>{/if}
    </div>{/if}
  </Card>
  <div class="person-details" id="user-detail">
    {#if selected}{#key selected.id}
      <Card title={tr('editUser')+': '+selected.username}>
        <AuthForm fields={[{key:'display_name',label:'display_name'},{key:'email',label:'email'},{key:'role',label:'role',choices:['viewer','operator','admin']},{key:'disabled',label:'disabled',choices:['no','yes']}]} initial={{display_name:selected.display_name,email:selected.email,role:selected.role,disabled:selected.disabled?'yes':'no'}} label="save" submit={change}/>
        <div class="management-actions">
          {#each ['unlock','resetPw','resetFactor','removeUser'] as op (op)}
            <button type="button" class={op==='removeUser'?'danger-outline':'secondary'} aria-disabled={acting||undefined} onclick={()=>openAction(op as TextKey)}>{tr(op as TextKey)}</button>
          {/each}
        </div>
      </Card>
    {/key}{:else if phase==='ready' && people.length}
      <div class="detail-hint"><Card title={tr('editUser')}><p>{tr('chooseUserHint')}</p></Card></div>
    {/if}
  </div>
</div>
<ConfirmDialog open={!!pending && !!selected} title={pending?tr(pending):tr('confirmDanger')} description={tr('confirmAccountHint')} phrase={selected?.username??''} inputLabel={tr('confirmAccountName')} confirmLabel={pending?tr(pending):tr('confirm')} cancelLabel={tr('cancel')} busy={acting} failure={actionFailure} oncancel={()=>pending=undefined} onconfirm={()=>void confirmAction()}/>
{#if notice}<p class="action-notice" role="status">{notice}</p>{/if}
<div class="people-tools">
  <div id="user-confirmation" tabindex="-1"><ConfirmStep {me}/></div>
  <Card title={tr('createUser')}>
    <AuthForm fields={[{key:'username',label:'username',auto:'off'},{key:'display_name',label:'display_name'},{key:'role',label:'role',choices:['viewer','operator','admin']}]} initial={{role:'viewer'}} label="createUser" submit={create}/>
  </Card>
</div>
{#if temp}<div class="temporary-notice"><Card title={tr('temporary')}>
  <p>{tr('noteTemp')}</p><code>{temp}</code><button onclick={()=>temp=''}>{tr('savedCodes')}</button>
</Card></div>{/if}
