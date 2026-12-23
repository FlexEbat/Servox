<script lang="ts">
  import { onMount } from "svelte";
  import Card from "../../lib/ui/Card.svelte";
  import AuthForm from "../AuthForm.svelte";
  import ConfirmStep from "../ConfirmStep.svelte";
  import { api, APIError } from "../../lib/api";
  import { t, errorText, type TextKey } from "../../i18n/ru";
  import type { Person, Values } from "../types";
  const tr = (s: TextKey) => t("ru", s);
  let people = $state<Person[]>([]),
    selected = $state<Person>(),
    temp = $state(""),
    notice = $state(""),
    problem = $state(""),
    offset = $state(0),
    total = $state(0),
    pending = $state<TextKey>();
  async function load() {
    problem = "";
    try {
      const v = await api<{ items: Person[]; total: number }>(
        "/users?offset=" + offset + "&limit=20",
      );
      people = v?.items ?? [];
      total = v?.total ?? 0;
      if (selected) selected = people.find((u) => u.id === selected?.id);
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
<p>{tr('userEditHint')}</p><ConfirmStep/>
<Card title={tr('createUser')}><AuthForm fields={[{key:'username',label:'username',auto:'off'},{key:'display_name',label:'display_name'},{key:'role',label:'role',choices:['viewer','operator','admin']}]} initial={{role:'viewer'}} label="createUser" submit={create}/></Card>
{#if temp}<Card title={tr('temporary')}><p>{tr('noteTemp')}</p><code>{temp}</code><button onclick={()=>temp=''}>{tr('savedCodes')}</button></Card>{/if}
<Card title={tr('selectUser')}>{#if problem}<p role="alert">{problem}</p><button onclick={()=>void load()}>{tr('refresh')}</button>{:else if !people.length}<p>{tr('noUsers')}</p>{:else}<ul>{#each people as u (u.id)}<li><button onclick={()=>{selected=u;pending=undefined;temp='';notice=''}}>{u.username}</button> · {tr(u.role)}</li>{/each}</ul>{/if}
{#if offset>0}<button onclick={()=>{offset-=20;void load()}}>{tr('prevPage')}</button>{/if}{#if offset+20<total}<button onclick={()=>{offset+=20;void load()}}>{tr('nextPage')}</button>{/if}
</Card>
{#if selected}{#key selected.id}<Card title={tr('editUser')+': '+selected.username}><AuthForm fields={[{key:'display_name',label:'display_name'},{key:'email',label:'email'},{key:'role',label:'role',choices:['viewer','operator','admin']},{key:'disabled',label:'disabled',choices:['no','yes']}]} initial={{display_name:selected.display_name,email:selected.email,role:selected.role,disabled:selected.disabled?'yes':'no'}} label="save" submit={change}/>
{#if pending}<p>{tr('confirmDanger')}</p><AuthForm fields={[]} label={pending} submit={()=>action(pending!)}/><button onclick={()=>pending=undefined}>{tr('cancel')}</button>
{:else}{#each ['unlock','resetPw','resetFactor','removeUser'] as op (op)}<button onclick={()=>pending=op as TextKey}>{tr(op as TextKey)}</button>{/each}{/if}</Card>{/key}{/if}
{#if notice}<p role="status">{notice}</p>{/if}
