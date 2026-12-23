<script lang="ts">
  import AuthForm from "../AuthForm.svelte";
  import { t } from "../../i18n/ru";
  import type { Values } from "../types";
  let { submit }: { submit: (v: Values) => Promise<void> } = $props();
</script>
<p>{t('ru','firstHint')}</p><AuthForm fields={[{key:'token',label:'token',secret:true,auto:'off'},{key:'username',label:'username',auto:'username'},{key:'password',label:'password',secret:true,auto:'new-password'}]} label="createAdmin" {submit}/>
