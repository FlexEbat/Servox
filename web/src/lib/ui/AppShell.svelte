<script lang="ts">
  import { onMount } from "svelte";
  import { t as translate, type TextKey } from "../../i18n/ru";
  import { type Snippet } from "svelte";
  let {
    locale = "ru",
    profileTheme,
    section,
    signedIn = false,
    nav,
    search,
    userMenu,
    content,
  }: {
    locale?: string;
    profileTheme?: string;
    section?: string;
    signedIn?: boolean;
    nav?: ReadonlyArray<{ href: string; label: string; current?: boolean }>;
    search?: { label: string; submit: string; onquery: (q: string) => void };
    userMenu?: {
      label: string;
      items: ReadonlyArray<{ label: string; action: () => void }>;
    };
    content?: Snippet;
  } = $props();
  const t = (key: TextKey, vars: Record<string, string | number> = {}) =>
    translate(locale, key, vars);
  let q = $state(""),
    menuOpen = $state(false);

  import { health } from "../api";
  import Button from "./Button.svelte";
  import Card from "./Card.svelte";
  import StatusDot from "./StatusDot.svelte";
  import FormField from "./FormField.svelte";
  import Select from "./Select.svelte";
  let many = $derived((nav?.length ?? 0) >= 3);
  let shell = $state<HTMLDetailsElement>();
  function closeSections(e: KeyboardEvent) {
    if (
      e.key === "Escape" &&
      shell?.open &&
      shell.contains(document.activeElement)
    ) {
      shell.open = false;
      shell.querySelector("summary")?.focus();
    }
  }
  let themes = $derived(
    (["dark", "light", "system"] as const).map((value) => ({
      value,
      label: t(value),
    })),
  );

  type Theme = "dark" | "light" | "system";
  let theme = $state<Theme>("dark");
  let status = $state<"checking" | "online" | "offline">("checking");
  let active: AbortController | undefined;
  async function check() {
    active?.abort();
    const controller = new AbortController();
    active = controller;
    status = "checking";
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const ok = await health(controller.signal);
      if (active === controller) status = ok ? "online" : "offline";
    } catch {
      if (active === controller) status = "offline";
    } finally {
      clearTimeout(timer);
    }
  }
  function applyTheme(value: Theme) {
    theme = value;
    document.documentElement.dataset.theme = value;
  }
  function changeTheme(value: string) {
    if (value !== "dark" && value !== "light" && value !== "system") return;
    applyTheme(value);
    try {
      localStorage.setItem("servox.theme", value);
    } catch {
      /* Storage is optional. */
    }
  }
  $effect(() => {
    if (profileTheme) changeTheme(profileTheme);
  });
  onMount(() => {
    try {
      const stored = localStorage.getItem("servox.theme");
      if (stored === "dark" || stored === "light" || stored === "system")
        applyTheme(stored);
    } catch {
      /* Restricted browser storage does not prevent rendering. */
    }
    void check();
    return () => {
      const previous = active;
      active = undefined;
      previous?.abort();
    };
  });
</script>
<svelte:window onkeydown={closeSections}/>
<svelte:head><title>{t('title',{section:section??t('overview')})}</title></svelte:head>
<a class="skip" href="#content">{t('skip')}</a>
<header><div class="bar">
  <strong class="brand"><span class="mark" aria-hidden="true"></span>{t('brand')}</strong>
  <nav aria-label={t('navigation')} class={many?'desktop-sections':''}>
    {#each nav??[{href:'/',label:t('overview'),current:true}] as item (item.href)}
      <a href={item.href} aria-current={item.current?'page':undefined}>{item.label}</a>
    {/each}
  </nav>
  {#if many&&nav}<details class="mobile-sections" bind:this={shell}><summary>{t('invNavSections')}</summary><nav aria-label={t('navigation')}>{#each nav as item (item.href)}<a href={item.href} aria-current={item.current?'page':undefined}>{item.label}</a>{/each}</nav></details>{/if}
  {#if search}<form class="shell-search" role="search" onsubmit={e=>{e.preventDefault();search?.onquery(q)}}><label>{search.label}<input type="search" bind:value={q}/></label><button type="submit">{search.submit}</button></form>{/if}
  {#if userMenu}<div class="shell-menu"><button type="button" class="secondary" aria-expanded={menuOpen} onclick={()=>menuOpen=!menuOpen}>{userMenu.label}</button>{#if menuOpen}<ul>{#each userMenu.items as item (item.label)}<li><button type="button" class="secondary" onclick={()=>{menuOpen=false;item.action()}}>{item.label}</button></li>{/each}</ul>{/if}</div>{/if}
  <div class="theme"><FormField label={t('theme')}>
    {#snippet children(id,help,invalid)}
      <Select {id} value={theme} choices={themes} onchange={changeTheme} describedBy={help} {invalid} />
    {/snippet}
  </FormField></div>
</div></header>
<main id="content" tabindex="-1">
  {#if content}{@render content()}{:else}
    <div class="overview">
      <h1>{t('headline')}</h1>
      <p class="page-lede">{t('description')}</p>
      <div class="health-strip"><Card title={t('service')}>
        <StatusDot state={status} label={t(status)} />
        <Button label={t(status==='offline'?'retry':'check')} loading={status==='checking'} variant="secondary" onclick={()=>void check()} />
      </Card></div>
      {#if !signedIn}<p class="overview-access"><a href="/login">{t('signin')}<span class="direction" aria-hidden="true">→</span></a></p>{/if}
    </div>
  {/if}
</main>
