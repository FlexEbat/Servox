<script lang="ts">
  import AppShell from "./lib/ui/AppShell.svelte";
  import Panel from "./routes/Panel.svelte";
  const path = window.location.pathname;
</script>
{#if ['/','/setup','/login','/login/totp','/profile','/users','/audit','/tokens','/settings'].includes(path)}<Panel {path}/>{:else}<AppShell/>{/if}
