<script lang="ts">
  import type { Me } from "../types";
  import { tr } from "../identity/model";
  import ConfirmStep from "../ConfirmStep.svelte";
  import Policies from "./Policies.svelte";
  import Provider from "./Provider.svelte";
  let { me }: { me: Me } = $props();
  let verified = $state<boolean | undefined>();
</script>
<p>{tr('securityHint')} <a class="jump-link" href="#settings-confirm">{tr('stepTitle')}</a></p>
<div class="identity-stack"><Policies {me} {verified}/><Provider {me} onverified={v=>verified=v}/><div id="settings-confirm" tabindex="-1"><ConfirmStep {me}/></div></div>
