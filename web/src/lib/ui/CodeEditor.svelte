<script lang="ts">
  import { onMount } from "svelte";
  import type { EditorView as View } from "@codemirror/view";
  import type { Compartment as Box } from "@codemirror/state";
  let {
    value,
    language = "shell",
    readonly = false,
    label,
    onchange,
  }: {
    value: string;
    language?: "shell" | "yaml";
    readonly?: boolean;
    label: string;
    onchange: (text: string) => void;
  } = $props();
  let host: HTMLDivElement,
    view = $state.raw<View>(),
    langBox: Box,
    modeBox: Box;
  let api: typeof import("@codemirror/state");
  let vm: typeof import("@codemirror/view");
  let modes: Record<"shell" | "yaml", import("@codemirror/state").Extension>;
  let applying = false;
  onMount(() => {
    let alive = true;
    void (async () => {
      const [state, views, kit, yamlModule, legacy, langs] = await Promise.all([
        import("@codemirror/state"),
        import("@codemirror/view"),
        import("codemirror"),
        import("@codemirror/lang-yaml"),
        import("@codemirror/legacy-modes/mode/shell"),
        import("@codemirror/language"),
      ]);
      if (!alive) return;
      api = state;
      vm = views;
      modes = {
        shell: langs.StreamLanguage.define(legacy.shell),
        yaml: yamlModule.yaml(),
      };
      langBox = new state.Compartment();
      modeBox = new state.Compartment();
      const shadow = host.attachShadow({ mode: "open" });
      const container = document.createElement("div");
      shadow.append(container);
      const nonce = document.querySelector<HTMLElement>(
        'meta[name="servox-style"]',
      )?.nonce;
      view = new views.EditorView({
        root: shadow,
        parent: container,
        state: state.EditorState.create({
          doc: value,
          extensions: [
            kit.basicSetup,
            langBox.of(modes[language]),
            modeBox.of([
              state.EditorState.readOnly.of(readonly),
              views.EditorView.editable.of(!readonly),
            ]),
            views.EditorView.lineWrapping,
            views.EditorView.contentAttributes.of({ "aria-label": label }),
            views.EditorView.theme({
              "&": { color: "var(--fg)", backgroundColor: "var(--surface)" },
              ".cm-content": { fontFamily: "ui-monospace,monospace" },
              ".cm-gutters": {
                color: "var(--muted)",
                backgroundColor: "var(--page)",
              },
            }),
            ...(nonce ? [views.EditorView.cspNonce.of(nonce)] : []),
            views.EditorView.updateListener.of((u) => {
              if (u.docChanged && !applying) onchange(u.state.doc.toString());
            }),
          ],
        }),
      });
    })();
    return () => {
      alive = false;
      view?.destroy();
      view = undefined;
    };
  });
  $effect(() => {
    const v = view;
    if (!v) return;
    v.dispatch({
      effects: [
        langBox.reconfigure(modes[language]),
        modeBox.reconfigure([
          api.EditorState.readOnly.of(readonly),
          vm.EditorView.editable.of(!readonly),
          vm.EditorView.contentAttributes.of({
            "aria-label": label,
            "aria-readonly": String(readonly),
          }),
        ]),
      ],
    });
  });
  $effect(() => {
    const v = view;
    if (!v || v.state.doc.toString() === value) return;
    applying = true;
    try {
      v.dispatch({ changes: { from: 0, to: v.state.doc.length, insert: value } });
    } finally {
      applying = false;
    }
  });
</script>
<div class="code-editor" bind:this={host}></div>
