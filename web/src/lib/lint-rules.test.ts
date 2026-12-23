import { ESLint } from "eslint";
import { expect, test } from "vitest";
test("S0A.13: production rules inspect TypeScript, component markup and component scripts", async () => {
  const lint = new ESLint();
  for (const [file, source] of [
    ["src/sample.ts", "const sample='https://panel/Форма'"],
    ["src/sample.svelte", "<p>Пример</p>"],
    ["src/sample.ts", "// TO" + "DO finish this\nconst x=1;"],
    ["src/sample.ts", "/* FIX" + "ME someday */ const x=1"],
    ["src/sample.ts", "throw new Error('not implemented')"],
    ["src/sample.ts", "window.sessionStorage.setItem('secret','v')"],
    ["src/sample.ts", "window.eval('1')"],
    ["src/sample.ts", "new Function('return 1')"],
    ["src/sample.svelte", "<!-- TO" + "DO finish this --><p>Example</p>"],
    ["src/sample.test.ts", "describe.only('a',()=>{})"],
    ["src/sample.test.ts", "xit('case',()=>{})"],
    ["src/sample.ts", "const x: string='x'; document.write(x)"],
    ["src/sample.ts", "localStorage.setItem('api_token','x')"],
    ["src/sample.svelte", "<p>{@html value}</p>"],
    ["src/sample.svelte", "<script>document.body.innerHTML='x'</script>"],
    ["src/sample.svelte", "<button onclick={() => eval('1')}>ok</button>"],
    ["src/sample.test.ts", "test.skip('case', () => {})"],
  ]) {
    const [result] = await lint.lintText(source, { filePath: file });
    expect(result.errorCount, file + ":" + source).toBeGreaterThan(0);
  }
  const [ok] = await lint.lintText(
    "const stored=localStorage.getItem('servox.theme');",
    { filePath: "src/sample.ts" },
  );
  expect(ok.errorCount).toBe(0);
});
