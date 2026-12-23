<script lang="ts">
  import AuthForm from "../AuthForm.svelte";
  import { t } from "../../i18n/ru";
  import type { Values } from "../types";
  import { oidcLink } from "../identity/model";
  let {
    submit,
    factor = false,
    oidcEnabled = false,
    localLoginEnabled = true,
    next = "/profile",
  }: {
    submit: (v: Values) => Promise<void>;
    factor?: boolean;
    oidcEnabled?: boolean;
    localLoginEnabled?: boolean;
    next?: string;
  } = $props();
</script>
{#if factor}<AuthForm fields={[{key:'code',label:'code',auto:'one-time-code'}]} label="confirmCode" {submit}/><a href="/login">{t('ru','login')}</a>
{:else}{#if localLoginEnabled}<p>{t('ru','loginHint')}</p><AuthForm fields={[{key:'username',label:'username',auto:'username'},{key:'password',label:'password',secret:true,auto:'current-password'}]} label="signin" {submit}/>{/if}
{#if oidcEnabled}<a class="identity-link" href={oidcLink(next)}>{t('ru','oidcSignIn')}</a>{:else if !localLoginEnabled}<p role="status">{t('ru','noLoginMethods')}</p>{/if}{/if}
