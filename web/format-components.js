// Format TypeScript blocks with the project's pinned Prettier; no additional plugin.
import { readFile, writeFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import { format } from "prettier";
const write = process.argv.includes("--write");
async function walk(dir) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const file = join(dir, entry.name);
    if (entry.isDirectory()) {
      await walk(file);
      continue;
    }
    if (!file.endsWith(".svelte")) continue;
    await check(file);
  }
}
async function check(file) {
  const input = await readFile(file, "utf8");
  const match = /<script lang="ts">([\s\S]*?)<\/script>/.exec(input);
  if (!match) return;
  const script = await format(match[1], { parser: "typescript" });
  const styled = script
    .trimEnd()
    .split("\n")
    .map((l) => (l ? "  " + l : ""))
    .join("\n");
  const output =
    input.slice(0, match.index) +
    '<script lang="ts">\n' +
    styled +
    "\n</script>\n" +
    input.slice(match.index + match[0].length).trimStart();
  if (output === input) return;
  if (write) await writeFile(file, output);
  else {
    console.error(file + " needs formatting");
    process.exitCode = 1;
  }
}
const selected = process.argv.slice(2).filter((arg) => arg !== "--write");
if (selected.length) {
  for (const file of selected) await check(file);
} else {
  await walk("src");
}
