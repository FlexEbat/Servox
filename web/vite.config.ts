import { defineConfig } from "vitest/config";
import { compile } from "svelte/compiler";

// This skeleton uses Svelte's shipped compiler directly. All CSS is external so
// application markup never needs an unsafe-inline policy.
export default defineConfig(({ mode }) => ({
  build:
    mode === "component-test"
      ? {
          outDir: "../bin/ui-test",
          emptyOutDir: true,
          rollupOptions: {
            input: "src/lib/ui/__test__/mount.ts",
            output: {
              entryFileNames: "fixture.js",
              assetFileNames: "assets/[name]-[hash][extname]",
            },
          },
        }
      : {},
  base: mode === "component-test" ? "/__test_assets__/" : "/",
  plugins: [
    {
      // xterm 6.0's CoreBrowserService ignores its own documentOverride due to
      // operator precedence. Keep stylesheet creation scoped to the instance's
      // nonced document, and apply renderer-generated cell colors via CSSOM.
      // Fail closed on dependency changes: recheck the integration after upgrades.
      name: "servox-xterm-style-contract",
      enforce: "pre",
      transform(code, id) {
        if (
          !id
            .replaceAll(String.fromCharCode(92), "/")
            .endsWith("/@xterm/xterm/lib/xterm.mjs")
        )
          return null;
        const changes = [
          [
            'this._document??typeof window<"u"?window.document:null',
            'this._document??(typeof window<"u"?window.document:null)',
          ],
          [
            't.setAttribute("style",`${t.getAttribute("style")||""}${e};`)',
            "t.style.cssText+=`;${e};`",
          ],
        ] as const;
        for (const [before, after] of changes) {
          if (code.split(before).length !== 2)
            throw new Error("Review xterm CSP integration for this version");
          code = code.replace(before, after);
        }
        return { code, map: null };
      },
    },
    {
      name: "servox-svelte",
      enforce: "pre",
      transform(source, id, options) {
        if (!id.endsWith(".svelte")) return null;
        const output = compile(source, {
          filename: id,
          generate: options?.ssr ? "server" : "client",
          dev: false,
          css: "external",
        });
        if (output.css?.code)
          throw new Error("Component CSS must be in the external stylesheet");
        return { code: output.js.code, map: output.js.map };
      },
    },
  ],
  resolve: {
    conditions: ["svelte", "browser", "module", "development|production"],
  },
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
    coverage: {
      provider: "v8",
      // Vitest includes unloaded sources matched by this explicit inventory.
      include: ["src/**/*.ts"],
      // Component harnesses exercise the built UI in Playwright, not production JS.
      exclude: ["**/*.test.ts", "**/__test__/**"],
      reporter: ["text", "json-summary", "json"],
      reportsDirectory: "../bin/coverage-web",
      thresholds: {
        perFile: true,
        lines: 90,
        statements: 90,
        functions: 90,
        branches: 90,
        "src/i18n/**/*.ts": {
          lines: 100,
          statements: 100,
          functions: 100,
          branches: 100,
        },
      },
    },
  },
}));
