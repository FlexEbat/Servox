<script lang="ts">
  let {
    message,
    critical = false,
    dismissLabel,
    ondismiss,
  }: {
    message: string;
    critical?: boolean;
    dismissLabel: string;
    ondismiss: () => void;
  } = $props();
</script>
<div class="toast"><span role={critical?'alert':'status'}>{message}</span><button type="button" class="secondary" onclick={ondismiss}>{dismissLabel}</button></div>
