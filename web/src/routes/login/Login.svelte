<script lang="ts">
  import AuthForm from "../AuthForm.svelte";
  import { t } from "../../i18n/ru";
  import type { Values } from "../types";
  let {
    submit,
    factor = false,
  }: { submit: (v: Values) => Promise<void>; factor?: boolean } = $props();
</script>
{#if factor}<AuthForm fields={[{key:'code',label:'code',auto:'one-time-code'}]} label="confirmCode" {submit}/><a href="/login">{t('ru','login')}</a>
{:else}<p>{t('ru','loginHint')}</p><AuthForm fields={[{key:'username',label:'username',auto:'username'},{key:'password',label:'password',secret:true,auto:'current-password'}]} label="signin" {submit}/>{/if}
