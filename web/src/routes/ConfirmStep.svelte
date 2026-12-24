<script lang="ts">
  import AuthForm from "./AuthForm.svelte";
  import Card from "../lib/ui/Card.svelte";
  import { api, APIError } from "../lib/api";
  import { t, ru } from "../i18n/ru";
  import type { Me, Values } from "./types";
  import { oidcLink } from "./identity/model";
  let {
    me,
    onconfirmed,
    boundedErrors = false,
  }: {
    me: Me;
    boundedErrors?: boolean;
    onconfirmed?: () => void | Promise<void>;
  } = $props();
  let done = $state(false);
  async function verify(body: Values) {
    try {
      await api("/auth/step-up", { method: "POST", body });
    } catch (e) {
      if (
        !boundedErrors ||
        (e instanceof APIError &&
          Object.hasOwn(ru, "error." + e.detail.error.code) &&
          ["", "password", "code"].includes(e.detail.error.field))
      )
        throw e;
      throw new Error();
    }
    done = true;
    await onconfirmed?.();
  }
</script>
<Card title={t('ru','stepTitle')}>
{#if me.user.auth_source==='oidc'}<p>{t('ru','oidcStepHint')}</p><a class="identity-link" href={oidcLink(location.pathname,true)}>{t('ru','oidcStep')}</a>
{:else}<p>{t('ru','stepHint')}</p><AuthForm fields={[{key:'password',label:'password',secret:true,auto:'current-password'},{key:'code',label:'code',auto:'one-time-code'}]} label="confirm" submit={verify}/>{#if done}<p role="status">{t('ru','done')}</p>{/if}{/if}</Card>
