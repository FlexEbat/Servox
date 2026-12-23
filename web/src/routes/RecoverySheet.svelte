<script lang="ts">
  import FormField from "../lib/ui/FormField.svelte";
  import { t } from "../i18n/ru";
  let { codes, dismiss }: { codes: string[]; dismiss: () => void } = $props();
</script>
<div class="recovery-field"><FormField label={t('ru','recoveryTitle')} hint={t('ru','keepCodes')}>{#snippet children(id,help)}
<textarea {id} aria-describedby={help} value={codes.join('\n')} rows={10} readonly spellcheck={false} autocomplete="off"></textarea>
{/snippet}</FormField></div><button onclick={dismiss}>{t('ru','savedCodes')}</button>
