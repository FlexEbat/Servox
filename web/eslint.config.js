import ts from "typescript";
import { parse } from "svelte/compiler";

// Check source before compilation so an unsafe Svelte tag cannot disappear
// into generated JS and so TypeScript-only files are checked without a plugin.
const processor = {
  preprocess(source) {
    return [JSON.stringify(source) + ";"];
  },
  postprocess(groups) {
    return groups.flat();
  },
};
function violations(source, name) {
  const out = [];
  const note = (msg, position = 0) => out.push({ msg, position });
  const literalAllowed = /\/i18n\/|\.(?:test|spec)\./.test(name);
  function textLiteral(text, pos) {
    if (
      !literalAllowed &&
      typeof text === "string" &&
      /\p{Script=Cyrillic}/u.test(text)
    )
      note("Put visible text in the default-language dictionary.", pos);
  }
  const unfinished = /\b(?:TODO|FIXME)\b/u;
  const isTest = /(?:\.test\.|\.spec\.)/.test(name);
  for (const match of source.matchAll(/<!--([\s\S]*?)-->/g))
    if (unfinished.test(match[1]))
      note("Remove the unfinished work marker.", match.index);
  const inputs = [];
  if (name.endsWith(".svelte")) {
    let parsed;
    try {
      parsed = parse(source, { modern: true });
    } catch {
      note("Svelte source cannot be parsed.");
      return out;
    }
    const walk = (n) => {
      if (!n || typeof n !== "object") return;
      if (
        typeof n.type === "string" &&
        n.type.endsWith("Expression") &&
        typeof n.start === "number"
      ) {
        inputs.push(source.slice(n.start, n.end));
        return;
      }
      if (n.type === "Text" || n.type === "Literal")
        textLiteral(n.data ?? n.value, n.start);
      if (n.type === "HtmlTag") note("Raw HTML is forbidden.", n.start);
      for (const v of Object.values(n)) {
        if (Array.isArray(v)) {
          for (const p of v) walk(p);
        } else if (v && typeof v === "object") walk(v);
      }
    };
    walk(parsed.fragment);
    for (const s of [parsed.instance, parsed.module])
      if (s) inputs.push(source.slice(s.content.start, s.content.end));
  } else inputs.push(source);
  for (const snippet of inputs) {
    const tree = ts.createSourceFile(
      name,
      snippet,
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.TS,
    );
    const comments = new Set();
    function visitComments(position) {
      for (const range of [
        ...(ts.getLeadingCommentRanges(snippet, position) ?? []),
        ...(ts.getTrailingCommentRanges(snippet, position) ?? []),
      ]) {
        if (comments.has(range.pos)) continue;
        comments.add(range.pos);
        if (unfinished.test(snippet.slice(range.pos, range.end)))
          note("Remove the unfinished work marker.", range.pos);
      }
    }
    const unrooted = (expr) =>
      expr.getText(tree).replace(/^(?:(?:window|globalThis)\??\.)+/, "");
    const check = (node) => {
      if (
        ts.isStringLiteralLike(node) ||
        ts.isTemplateHead(node) ||
        ts.isTemplateMiddle(node) ||
        ts.isTemplateTail(node)
      )
        textLiteral(node.text, node.getStart(tree));
      visitComments(node.pos);
      visitComments(node.end);
      if (
        !isTest &&
        (ts.isStringLiteral(node) ||
          ts.isNoSubstitutionTemplateLiteral(node)) &&
        /\b(?:not implemented|unimplemented)\b/i.test(node.text)
      )
        note("Remove the unfinished placeholder.", node.getStart(tree));
      if (
        isTest &&
        ts.isCallExpression(node) &&
        ["fit", "fdescribe", "xit", "xtest", "xdescribe"].includes(
          unrooted(node.expression),
        )
      )
        note("Do not exclude tests.", node.getStart(tree));
      if (
        ts.isPropertyAccessExpression(node) ||
        ts.isElementAccessExpression(node)
      ) {
        const prop = ts.isPropertyAccessExpression(node)
          ? node.name.text
          : node.argumentExpression?.text;
        if (
          prop === "innerHTML" ||
          prop === "outerHTML" ||
          (unrooted(node.expression) === "document" && prop === "write")
        )
          note(
            "Do not inject markup or write to the document.",
            node.getStart(tree),
          );
        if (
          isTest &&
          ["only", "skip", "todo", "fixme", "skipIf", "runIf"].includes(prop)
        )
          note("Do not exclude tests.", node.getStart(tree));
        if (
          ["localStorage", "sessionStorage"].includes(unrooted(node.expression))
        ) {
          const parent = node.parent;
          const allow =
            ts.isCallExpression(parent) &&
            ["getItem", "setItem", "removeItem"].includes(prop) &&
            ts.isStringLiteral(parent.arguments[0] ?? node) &&
            ["servox.theme", "servox.terminalFontSize"].includes(
              parent.arguments[0].text,
            );
          if (!allow)
            note(
              "Persistent storage is restricted to approved display preferences.",
              node.getStart(tree),
            );
        }
      }
      if (
        (ts.isCallExpression(node) || ts.isNewExpression(node)) &&
        ["eval", "Function"].includes(unrooted(node.expression))
      )
        note("Dynamic code evaluation is forbidden.", node.getStart(tree));
      ts.forEachChild(node, check);
    };
    check(tree);
  }
  return out;
}
const rule = {
  meta: { type: "problem", schema: [] },
  create(ctx) {
    return {
      ExpressionStatement(node) {
        if (typeof node.expression.value !== "string") return;
        const source = node.expression.value;
        for (const { msg, position } of violations(source, ctx.filename)) {
          const line = source.slice(0, position).split("\n").length;
          ctx.report({ node, message: `Line ${line}: ${msg}` });
        }
      },
    };
  },
};
export default [
  { ignores: ["dist/**", "node_modules/**"] },
  {
    files: ["src/**/*.{ts,svelte}", "*.spec.ts", "components.ts"],
    plugins: {
      servox: { processors: { source: processor }, rules: { safe: rule } },
    },
    processor: "servox/source",
    rules: { "servox/safe": "error" },
  },
];
