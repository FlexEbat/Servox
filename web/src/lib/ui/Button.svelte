<script lang="ts">
  let {
    label,
    onclick,
    loading = false,
    disabled = false,
    variant = "primary",
  }: {
    label: string;
    onclick: () => void;
    loading?: boolean;
    disabled?: boolean;
    variant?: "primary" | "secondary" | "danger";
  } = $props();
</script>
<button type="button" class={variant} {onclick} disabled={disabled || loading} aria-busy={loading}>{label}</button>
