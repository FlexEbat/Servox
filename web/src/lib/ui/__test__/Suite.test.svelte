<script lang="ts">
  import { tick } from "svelte";
  import AppShell from "../AppShell.svelte";
  import Badge from "../Badge.svelte";
  import Button from "../Button.svelte";
  import Card from "../Card.svelte";
  import Chart from "../Chart.svelte";
  import Checkbox from "../Checkbox.svelte";
  import CodeEditor from "../CodeEditor.svelte";
  import ConfirmDialog from "../ConfirmDialog.svelte";
  import CronInput from "../CronInput.svelte";
  import DurationInput from "../DurationInput.svelte";
  import EmptyState from "../EmptyState.svelte";
  import FormField from "../FormField.svelte";
  import Hint from "../Hint.svelte";
  import Input from "../Input.svelte";
  import LogViewer from "../LogViewer.svelte";
  import Modal from "../Modal.svelte";
  import MultiSelect from "../MultiSelect.svelte";
  import Pagination from "../Pagination.svelte";
  import PasswordInput from "../PasswordInput.svelte";
  import Progress from "../Progress.svelte";
  import RadioGroup from "../RadioGroup.svelte";
  import Select from "../Select.svelte";
  import Skeleton from "../Skeleton.svelte";
  import Sparkline from "../Sparkline.svelte";
  import Stat from "../Stat.svelte";
  import StatusDot from "../StatusDot.svelte";
  import Switch from "../Switch.svelte";
  import Table from "../Table.svelte";
  import Tabs from "../Tabs.svelte";
  import Terminal from "../Terminal.svelte";
  import Textarea from "../Textarea.svelte";
  import TimeRange from "../TimeRange.svelte";
  import Toast from "../Toast.svelte";
  import Toolbar from "../Toolbar.svelte";
  const choices = [
    { value: "a", label: "Alpha" },
    { value: "b", label: "Beta" },
  ];
  const pageLabels = {
    navigation: "Data pages",
    previous: "Previous page",
    next: "Next page",
    position: (n: number, m: number) => n + " / " + m,
  };
  let name = $state(""),
    password = $state(""),
    description = $state(""),
    choice = $state("a"),
    multiple = $state(["a"]),
    enabled = $state(false),
    checked = $state(false),
    radio = $state("a"),
    seconds = $state<number | null>(60),
    cron = $state(""),
    range = $state({ from: "2026-01-01T10:00", to: "2026-01-01T11:00" }),
    tab = $state("a"),
    selection = $state<string[]>([]),
    page = $state(1),
    notice = $state(true);
  let modal = $state(false),
    confirm = $state(false),
    count = $state(0),
    mode = $state<"shell" | "yaml">("shell"),
    readonly = $state(false),
    code = $state("sample text"),
    terminalSession = $state("A"),
    extraFrames = $state<{ seq: number; data: string }[]>([]),
    connected = $state(false),
    sent = $state(""),
    shellOutput = $state("");
  const entries = Array.from({ length: 400 }, (_, i) => ({
    id: i,
    stream: i % 3 === 0 ? ("stderr" as const) : ("stdout" as const),
    text: "Record " + i + " " + (i === 55 ? "unique needle" : "stable value"),
  }));
  const times = [1700000000, 1700000060, 1700000120],
    data = [7, 12, 8];
  const rows = [
    { id: "one", cells: { name: "Zulu", amount: 3 } },
    { id: "two", cells: { name: "Alpha", amount: 1 } },
    { id: "three", cells: { name: "Beta", amount: 2 } },
  ];
</script>
<AppShell nav={[{href:'/',label:'Overview',current:true}]} search={{label:'Find item',submit:'Search items',onquery:(q)=>shellOutput=q}} userMenu={{label:'Account menu',items:[{label:'Choose account',action:()=>shellOutput='selected'}]}}>
{#snippet content()}<h1>Component contracts</h1><p data-testid="shell-output">{shellOutput}</p>
<Card title="Fields"><div>
<FormField label="Example name" hint="Short name" error={name?'':'Name is required'}>{#snippet children(id,help,invalid)}<Input {id} {invalid} describedBy={help} value={name} onchange={s=>name=s}/>{/snippet}</FormField>
<FormField label="Example password" >{#snippet children(id,help,invalid)}<PasswordInput {id} {invalid} describedBy={help} value={password} onchange={s=>password=s} showLabel="Show password" hideLabel="Hide password"/>{/snippet}</FormField>
<FormField label="Description" >{#snippet children(id,help,invalid)}<Textarea {id} {invalid} describedBy={help} value={description} onchange={s=>description=s}/>{/snippet}</FormField>
<FormField label="Single choice" >{#snippet children(id,help,invalid)}<Select {id} {invalid} describedBy={help} value={choice} {choices} onchange={s=>choice=s}/>{/snippet}</FormField>
<FormField label="Multiple choices" >{#snippet children(id,help,invalid)}<MultiSelect {id} {invalid} describedBy={help} values={multiple} {choices} onchange={s=>multiple=s}/>{/snippet}</FormField>
<FormField label="Enable option" >{#snippet children(id,help,invalid)}<Switch {id} {invalid} describedBy={help} checked={enabled} onchange={s=>enabled=s}/>{/snippet}</FormField>
<FormField label="Opt in" >{#snippet children(id,help,invalid)}<Checkbox {id} {invalid} describedBy={help} {checked} onchange={s=>checked=s}/>{/snippet}</FormField>
<RadioGroup id="kind" label="Kind" value={radio} {choices} onchange={s=>radio=s}/>
<FormField label="Duration" >{#snippet children(id,help,invalid)}<DurationInput {id} {invalid} describedBy={help} {seconds} onchange={s=>seconds=s} labels={{unit:'Duration unit',seconds:'Seconds',minutes:'Minutes',hours:'Hours'}}/>{/snippet}</FormField>
<FormField label="Schedule expression" >{#snippet children(id,help,invalid)}<CronInput {id} {invalid} describedBy={help} value={cron} onchange={s=>cron=s} preview={async (expression)=>{if(expression==='invalid')throw new Error('Rejected');return [new Date(1700000000000)]}} locale="en" timezone="UTC" labels={{upcoming:'Upcoming',loading:'Loading preview',invalid:'Invalid schedule',empty:'No preview'}}/>{/snippet}</FormField>
<TimeRange from={range.from} to={range.to} onchange={s=>range=s} labels={{group:'Time range',from:'From time',to:'To time',invalid:'End precedes start'}}/>
</div></Card>
<Tabs label="Views" items={[{id:'a',label:'First tab'},{id:'x',label:'Unavailable tab',disabled:true},{id:'b',label:'Last tab'}]} active={tab} onchange={v=>tab=v}>{#snippet panel(id)}<p>Panel {id}</p>{/snippet}</Tabs>
<Table caption="Inventory" columns={[{key:'name',label:'Item name'},{key:'amount',label:'Amount'}]} {rows} selected={selection} onselect={v=>selection=v} pageSize={2} locale="en" labels={{...pageLabels,empty:'No rows',selectPage:'Select page',selectRow:(id)=>'Select '+id}}/>
<Table caption="Empty table" columns={[{key:'x',label:'Empty column'}]} rows={[]} selected={[]} onselect={()=>{}} labels={{...pageLabels,navigation:'Empty table pages',empty:'No rows',selectPage:'Select empty page',selectRow:(id)=>'Select '+id}}/>
<Pagination {page} pages={2} onchange={p=>page=p} labels={{...pageLabels,navigation:'Other pages',previous:'Earlier',next:'Later'}}/>
<Toolbar label="Actions"><Button label="Open panel" onclick={()=>modal=true}/><Button label="Open confirmation" onclick={()=>confirm=true}/><Button label="Busy" loading onclick={()=>{}}/></Toolbar>
<Modal open={modal} title="Information panel" closeLabel="Close panel" onclose={()=>modal=false}><Button label="First action" onclick={()=>modal=false}/></Modal>
<ConfirmDialog open={confirm} title="Confirm removal" description="Only change the local sample." phrase="REMOVE" inputLabel="Confirmation phrase" confirmLabel="Remove sample" cancelLabel="Cancel removal" oncancel={()=>confirm=false} onconfirm={()=>{count++;confirm=false}}/>
<p data-testid="confirm-count">{count}</p>
<Stat label="Observed" value="8" detail="Examples"/><Progress label="Loading records" value={40}/><Badge label="Healthy" tone="positive"/><StatusDot state="online" label="Available"/>
{#if notice}<Toast message="Saved locally" dismissLabel="Dismiss notification" ondismiss={()=>notice=false}/>{/if}
<Hint label="Show explanation" text="Keyboard explanation"/><EmptyState title="Nothing here" detail="Add your first item"/><Skeleton label="Loading sample" rows={2}/>
<Toolbar label="Editor controls"><button type="button" class="secondary" onclick={()=>mode=mode==='shell'?'yaml':'shell'}>Change language</button><button type="button" class="secondary" aria-pressed={readonly} onclick={()=>readonly=!readonly}>Toggle read only</button></Toolbar>
<CodeEditor label="Sample editor" value={code} language={mode} {readonly} onchange={v=>code=v}/><p data-testid="editor-text">{code}</p>
<LogViewer {entries} labels={{title:'Sample logs',search:'Find record',stream:'Log stream',all:'All output',stdout:'Standard output',stderr:'Standard error',follow:'Follow logs',wrap:'Wrap logs',empty:'No matching records'}}/>
<Toolbar label="Console sample sessions"><button type="button" class="secondary" onclick={()=>terminalSession="A"}>Choose console A</button><button type="button" class="secondary" onclick={()=>terminalSession="B"}>Choose console B</button><button type="button" class="secondary" onclick={async()=>{extraFrames=[{seq:1,data:("Pending data A\r\n").repeat(300)}];await tick();terminalSession="B"}}>Queue A and switch</button></Toolbar>
<Terminal session={terminalSession} frames={terminalSession==="A"?[{seq:0,data:'Example console output\r\n\x1b[38;2;80;150;200mColored text\x1b[0m'},...extraFrames]:[{seq:0,data:"Only session B"}]} {connected} oninput={s=>sent=s} onreconnect={()=>connected=true} labels={{title:'Sample console',keys:'Console keys',reader:'Reader mode',input:'Console input',send:'Send input',reconnect:'Reconnect',leave:'Leave console',connected:'Connected',disconnected:'Disconnected',esc:'Escape',ctrl:'Control',tab:'Tab',up:'Up',down:'Down',left:'Left',right:'Right',pipe:'Pipe'}}/>
<p data-testid="sent">{JSON.stringify(sent)}</p>
<Chart title="Sample history" x={times} series={[{label:'Requests',values:data,area:true},{label:'Responses',values:[2,5,4]}]} legendLabel="Chart series" emptyLabel="No observations"/><Sparkline label="Compact history" x={times} values={data} area emptyLabel="No trend"/>
{/snippet}</AppShell>
