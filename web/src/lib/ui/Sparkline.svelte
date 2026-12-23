<script lang="ts">
  import Chart from "./Chart.svelte";
  let {
    label,
    x,
    values,
    area = false,
    emptyLabel,
  }: {
    label: string;
    x: readonly number[];
    values: readonly (number | null)[];
    area?: boolean;
    emptyLabel: string;
  } = $props();
</script>
<Chart title={label} {x} series={[{label,values,area}]} legendLabel={label} {emptyLabel} compact/>
