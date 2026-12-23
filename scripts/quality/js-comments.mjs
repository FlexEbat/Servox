// Ask TypeScript for actual trivia. Template strings and regex literals never
// turn into coverage annotations merely because their text looks like a comment.
import { inspectTypeScript, syntax as ts } from "../../web/tooling-syntax.js";
import { readFileSync } from "node:fs";
const source = readFileSync(0, "utf8");
const found = new Map();
inspectTypeScript("source.ts", [source], (_, file) => {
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
});
process.stdout.write(JSON.stringify([...found.values()]));
