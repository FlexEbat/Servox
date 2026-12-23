<script lang="ts">
  let { label, text }: { label: string; text: string } = $props();
  const id = $props.id();
  let visible = $state(false);
</script>
<span class="hint"><button type="button" class="secondary" aria-describedby={id} onfocus={()=>visible=true} onblur={()=>visible=false} onmouseenter={()=>visible=true} onmouseleave={()=>visible=false} onkeydown={e=>{if(e.key==='Escape')visible=false}}>{label}</button><span {id} role="tooltip" hidden={!visible}>{text}</span></span>
