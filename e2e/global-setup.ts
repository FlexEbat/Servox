import { startServer } from "./server";
export default async function setup() {
  const main = await startServer({ SERVOX_MAX_BODY_BYTES: "4096" });
  try {
    const empty = await startServer({ SERVOX_MAX_BODY_BYTES: "4096" });
    process.env.PW_SERVOX_MAIN = main.origin;
    process.env.PW_SERVOX_EMPTY = empty.origin;
    process.env.PW_SERVOX_MAIN_DIR = main.dataDir;
    return async () => {
      try {
        await empty.stop();
      } finally {
        await main.stop();
      }
    };
  } catch (e) {
    await main.stop();
    throw e;
  }
}
