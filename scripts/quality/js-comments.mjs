// Ask TypeScript for actual trivia. Template strings and regex literals never
// turn into coverage annotations merely because their text looks like a comment.
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
const require = createRequire(new URL("../../web/package.json", import.meta.url));
const ts = require("typescript");
const source = readFileSync(0, "utf8");
const file = ts.createSourceFile("source.ts", source, ts.ScriptTarget.Latest, true);
const found = new Map();
function inspectToken(node) {
  const pos = node.getFullStart();
  for (const range of [
    ...(ts.getLeadingCommentRanges(source, pos) ?? []),
    ...(ts.getTrailingCommentRanges(source, node.end) ?? []),
  ]) {
    const {line, character} = file.getLineAndCharacterOfPosition(range.pos);
    found.set(range.pos, {Line: line+1, Column: character+1, Text: source.slice(range.pos,range.end)});
  }
  for (const child of node.getChildren(file)) inspectToken(child);
}
inspectToken(file);
process.stdout.write(JSON.stringify([...found.values()]));
