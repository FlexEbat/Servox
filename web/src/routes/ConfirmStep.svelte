<script lang="ts">
  import AuthForm from "./AuthForm.svelte";
  import Card from "../lib/ui/Card.svelte";
  import { api } from "../lib/api";
  import { t } from "../i18n/ru";
  import type { Me } from "./types";
  import { oidcLink } from "./identity/model";
  let { me, onconfirmed }: { me: Me; onconfirmed?: () => void | Promise<void> } =
    $props();
  let done = $state(false);
</script>
<Card title={t('ru','stepTitle')}>
{#if me.user.auth_source==='oidc'}<p>{t('ru','oidcStepHint')}</p><a class="identity-link" href={oidcLink(location.pathname,true)}>{t('ru','oidcStep')}</a>
{:else}<p>{t('ru','stepHint')}</p><AuthForm fields={[{key:'password',label:'password',secret:true,auto:'current-password'},{key:'code',label:'code',auto:'one-time-code'}]} label="confirm" submit={async body=>{await api('/auth/step-up',{method:'POST',body});done=true;await onconfirmed?.()}}/>{#if done}<p role="status">{t('ru','done')}</p>{/if}{/if}</Card>
