<script lang="ts">
  import AppShell from "./lib/ui/AppShell.svelte";
  import Panel from "./routes/Panel.svelte";
  import { routeID } from "./routes/inventory/model";
  const path = window.location.pathname;
</script>
{#if ['/','/setup','/login','/login/totp','/profile','/users','/audit','/tokens','/settings','/servers','/servers/new'].includes(path)||!!routeID(path)}<Panel {path}/>{:else}<AppShell/>{/if}
