<script lang="ts">
  import FormField from "../lib/ui/FormField.svelte";
  import Input from "../lib/ui/Input.svelte";
  import PasswordInput from "../lib/ui/PasswordInput.svelte";
  import Select from "../lib/ui/Select.svelte";
  import { t, errorText, type TextKey } from "../i18n/ru";
  import { APIError } from "../lib/api";
  import type { Field, Values } from "./types";
  let {
    fields,
    label,
    initial = {},
    tone = "primary",
    submit,
  }: {
    fields: Field[];
    label: TextKey;
    initial?: Values;
    tone?: "primary" | "secondary" | "danger" | "danger-outline";
    submit: (v: Values) => Promise<void>;
  } = $props();
  let values = $state<Values>({}),
    busy = $state(false),
    message = $state(""),
    invalid = $state("");
  const tr = (s: TextKey) => t("ru", s);
  async function send() {
    if (busy) return;
    busy = true;
    message = "";
    invalid = "";
    try {
      await submit({ ...initial, ...values });
      values = {};
    } catch (e) {
      if (e instanceof APIError) {
        invalid = e.detail.error.field || fields[0]?.key || "";
        const field = fields.find((f) => f.key === invalid);
        message = errorText(
          "ru",
          e.detail.error.code,
          field ? tr(field.label) : invalid,
        );
      } else {
        invalid = fields[0]?.key || "";
        message = tr("authProblem");
      }
    } finally {
      for (const f of fields) if (f.secret) values[f.key] = "";
      busy = false;
    }
  }
</script>
<form class="auth-form" onsubmit={e=>{e.preventDefault();void send()}}>
{#each fields as f (f.key)}<FormField label={tr(f.label)} error={invalid===f.key?message:''}>{#snippet children(id,help,bad)}
{#if f.secret}<PasswordInput {id} value={values[f.key]??initial[f.key]??''} onchange={v=>values[f.key]=v} describedBy={help} invalid={bad} autocomplete={f.auto??'off'} showLabel={tr('showValue')} hideLabel={tr('hideValue')}/>
{:else if f.choices}<Select {id} value={values[f.key]??initial[f.key]??f.choices[0]} choices={f.choices.map(value=>({value,label:tr(value as TextKey)}))} onchange={v=>values[f.key]=v} describedBy={help} invalid={bad}/>
{:else}<Input {id} value={values[f.key]??initial[f.key]??''} onchange={v=>values[f.key]=v} describedBy={help} invalid={bad} autocomplete={f.auto??'off'}/>{/if}
{/snippet}</FormField>{/each}
{#if message&&!fields.some(f=>f.key===invalid)}<p role="alert">{message}</p>{/if}
<button type="submit" class={tone} disabled={busy} aria-busy={busy}>{tr(label)}</button></form>
