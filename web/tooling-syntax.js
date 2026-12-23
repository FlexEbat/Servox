import { API } from "typescript/sync";
import * as syntax from "typescript/ast";

export { syntax };

// Parse only supplied source text. Release each retained file and the native
// parser even when a rule rejects a snippet. No project or plugin is loaded.
export function inspectTypeScript(name, sources, visit) {
  const api = new API();
  try {
    for (const source of sources) {
      const file = api.createSourceFile(name, source, {
        scriptKind: syntax.ScriptKind.TS,
      });
      try {
        visit(source, file.sourceFile);
      } finally {
        file.dispose();
      }
    }
  } finally {
    api.close();
  }
}
