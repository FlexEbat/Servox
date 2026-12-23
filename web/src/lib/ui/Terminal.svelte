<script lang="ts">
  import { tick } from "svelte";
  import type { Terminal as XT } from "@xterm/xterm";
  import "@xterm/xterm/css/xterm.css";
  type Frame = { seq: number; data: string };
  type Labels = {
    title: string;
    keys: string;
    reader: string;
    input: string;
    send: string;
    reconnect: string;
    leave: string;
    connected: string;
    disconnected: string;
    esc: string;
    ctrl: string;
    tab: string;
    up: string;
    down: string;
    left: string;
    right: string;
    pipe: string;
  };
  let {
    frames,
    connected,
    oninput,
    onreconnect,
    labels,
    session = "default",
  }: {
    frames: readonly Frame[];
    connected: boolean;
    oninput: (s: string) => void;
    onreconnect: () => void;
    labels: Labels;
    session?: string;
  } = $props();
  let host: HTMLDivElement,
    leave: HTMLButtonElement,
    term = $state.raw<XT>(),
    reader = $state(false),
    ctrl = $state(false),
    draft = $state(""),
    last = -1,
    boundSession: string | undefined;
  let readable = $derived(
    frames
      .slice(-80)
      .map((f) =>
        f.data
          .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
          .replace(/[\x00-\x08\x0b-\x1f\x7f]/g, ""),
      )
      .join("")
      .slice(-6000),
  );
  function send(input: string) {
    if (!connected || boundSession !== session) return;
    if (ctrl && input.length === 1) {
      const code = input.toUpperCase().charCodeAt(0);
      ctrl = false;
      if (code >= 64 && code <= 95) {
        oninput(String.fromCharCode(code - 64));
        return;
      }
    }
    oninput(input);
  }
  function theme() {
    if (!term) return;
    const s = getComputedStyle(host);
    term.options.theme = {
      background: s.getPropertyValue("--surface").trim(),
      foreground: s.getPropertyValue("--fg").trim(),
      cursor: s.getPropertyValue("--accent").trim(),
    };
    term.refresh(0, term.rows - 1);
  }
  function trustedDocument(doc: Document, nonce: string) {
    return new Proxy(doc, {
      get(target, key) {
        if (key === "createElement")
          return (name: string, opts?: ElementCreationOptions) => {
            const el = target.createElement(name, opts);
            if (name.toLowerCase() === "style") el.nonce = nonce;
            return el;
          };
        const v = Reflect.get(target, key, target);
        return typeof v === "function" ? v.bind(target) : v;
      },
    });
  }
  // An emulator owns its pending write queue. A new session gets a new
  // emulator; resetting one in place would allow deferred writes to cross.
  $effect(() => {
    const key = session;
    boundSession = key;
    draft = "";
    ctrl = false;
    last = -1;
    let alive = true,
      cleanup = () => {};
    void (async () => {
      const [{ Terminal }, { FitAddon }] = await Promise.all([
        import("@xterm/xterm"),
        import("@xterm/addon-fit"),
      ]);
      if (!alive || key !== session) return;
      const nonce = document.querySelector<HTMLElement>(
        'meta[name="servox-style"]',
      )?.nonce;
      const x = new Terminal({
        convertEol: true,
        minimumContrastRatio: 4.7,
        scrollback: 1000,
        disableStdin: !connected,
        fontFamily: "ui-monospace, monospace",
        ...(nonce ? { documentOverride: trustedDocument(document, nonce) } : {}),
      });
      const fit = new FitAddon();
      x.loadAddon(fit);
      x.open(host);
      x.textarea?.setAttribute("aria-label", labels.input);
      term = x;
      theme();
      const resize = () => {
        if (host.clientWidth > 0 && host.clientHeight > 0) fit.fit();
      };
      const observer = new ResizeObserver(resize);
      observer.observe(host);
      resize();
      // xterm pauses its DOM row renderer offscreen. Recolor the background and
      // existing ANSI cells together, never a new background under stale text.
      let visible = false;
      const paintTheme = () => {
        if (visible) theme();
      };
      const viewport = new IntersectionObserver(([entry]) => {
        visible = entry.isIntersecting;
        paintTheme();
      });
      viewport.observe(host);
      const colors = new MutationObserver(paintTheme);
      colors.observe(document.documentElement, {
        attributes: true,
        attributeFilter: ["data-theme"],
      });
      const media = matchMedia("(prefers-color-scheme: dark)");
      media.addEventListener("change", paintTheme);
      x.attachCustomKeyEventHandler((e) => {
        if (e.type === "keydown" && e.key === "Escape") {
          e.preventDefault();
          leave?.focus();
          return false;
        }
        return true;
      });
      const sub = x.onData((v) => {
        if (alive && key === session) send(v);
      });
      cleanup = () => {
        sub.dispose();
        observer.disconnect();
        colors.disconnect();
        viewport.disconnect();
        media.removeEventListener("change", paintTheme);
        const element = x.element;
        x.dispose();
        element?.remove();
      };
    })();
    return () => {
      alive = false;
      cleanup();
      term = undefined;
    };
  });
  $effect(() => {
    const x = term;
    if (!x || session !== boundSession) return;
    for (const f of frames) {
      if (f.seq > last) {
        x.write(f.data);
        last = f.seq;
      }
    }
  });
  $effect(() => {
    if (term) term.options.disableStdin = !connected;
  });
  function leaveInput() {
    const focusable = Array.from(
      document.querySelectorAll<HTMLElement>(
        'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex="0"]',
      ),
    ).filter((el) => el.getClientRects().length > 0);
    const i = focusable.indexOf(leave);
    if (i >= 0 && i + 1 < focusable.length) focusable[i + 1].focus();
    else leave.blur();
  }
  function changeReader() {
    reader = !reader;
    if (!reader) void tick().then(() => term?.focus());
  }
</script>
<section class="terminal-panel" aria-label={labels.title}><div class="toolbar"><span role="status">{connected?labels.connected:labels.disconnected}</span><button type="button" class="secondary" aria-pressed={reader} onclick={changeReader}>{labels.reader}</button><button type="button" class="secondary" disabled={connected} onclick={onreconnect}>{labels.reconnect}</button></div>
<div class="term-host" bind:this={host} hidden={reader}></div>
{#if reader}<pre class="reader-output" aria-live="polite" aria-label={labels.title}>{readable}</pre><form onsubmit={e=>{e.preventDefault();if(connected){send(draft+'\r');draft=''}}}><label>{labels.input}<input bind:value={draft} disabled={!connected}/></label><button type="submit" disabled={!connected}>{labels.send}</button></form>{/if}
<div class="terminal-keys" role="group" aria-label={labels.keys}><button type="button" disabled={!connected} aria-pressed={ctrl} onclick={()=>ctrl=!ctrl}>{labels.ctrl}</button>{#each [[labels.esc,'\x1b'],[labels.tab,'\t'],[labels.up,'\x1b[A'],[labels.down,'\x1b[B'],[labels.left,'\x1b[D'],[labels.right,'\x1b[C'],[labels.pipe,'|']] as key (key[0])}<button type="button" class="secondary" disabled={!connected} onclick={()=>send(key[1])}>{key[0]}</button>{/each}</div>
<button type="button" class="secondary terminal-leave" bind:this={leave} onclick={leaveInput}>{labels.leave}</button></section>
