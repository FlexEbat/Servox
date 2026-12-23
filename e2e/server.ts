import { spawn } from "node:child_process";
import { once } from "node:events";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
export async function startServer(
  overrides: Record<string, string> = {},
  captureSetup = false,
) {
  const reserve = createServer();
  reserve.listen(0, "127.0.0.1");
  await once(reserve, "listening");
  const bound = reserve.address();
  if (!bound || typeof bound === "string")
    throw new Error("Cannot allocate a test port");
  const listen = "127.0.0.1:" + bound.port;
  await new Promise<void>((ok, fail) =>
    reserve.close((e) => (e ? fail(e) : ok())),
  );
  const root = await mkdtemp(join(tmpdir(), "servox-e2e-"));
  const dataDir = join(root, "state");
  const keyFile = join(root, "master.key");
  await writeFile(keyFile, randomBytes(32).toString("base64"), {
    mode: 0o600,
    flag: "wx",
  });
  const child = spawn(
    fileURLToPath(new URL("../bin/servox-e2e", import.meta.url)),
    ["serve"],
    {
      env: {
        PATH: process.env.PATH,
        SERVOX_DATA_DIR: dataDir,
        SERVOX_MASTER_KEY_FILE: keyFile,
        SERVOX_LISTEN: listen,
        ...overrides,
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  const stop = async () => {
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, "exit");
      child.kill("SIGTERM");
      await exited;
    }
    await rm(root, { recursive: true });
  };
  let setupToken = "";
  try {
    await new Promise<void>((ok, fail) => {
      const timer = setTimeout(
        () => fail(new Error("Server startup timed out")),
        15000,
      );
      child.once("error", (e) => {
        clearTimeout(timer);
        fail(e);
      });
      child.once("exit", (code) => {
        clearTimeout(timer);
        fail(new Error("Server exited: " + code));
      });
      let stdout = "";
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (chunk) => {
        if (stdout === "ready") return;
        stdout += chunk;
        if (stdout.includes('"server listening"')) {
          if (captureSetup) {
            for (const line of stdout.trim().split("\n")) {
              const event = JSON.parse(line);
              if (typeof event.setup_token === "string")
                setupToken = event.setup_token;
            }
          }
          stdout = "ready";
          clearTimeout(timer);
          ok();
        }
      });
    });
    return { origin: "http://" + listen, dataDir, keyFile, setupToken, stop };
  } catch (e) {
    await stop();
    throw e;
  }
}

export function fixtureEnv(
  key: "PW_SERVOX_MAIN" | "PW_SERVOX_EMPTY" | "PW_SERVOX_MAIN_DIR",
): string {
  const v = process.env[key];
  if (!v) throw new Error("Missing isolated Playwright server: " + key);
  return v;
}
