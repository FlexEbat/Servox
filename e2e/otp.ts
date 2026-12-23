import { createHmac } from "node:crypto";

// RFC 6238 interoperability check using only the ephemeral enrollment key from
// this test's own loopback server and Node's standard HMAC implementation.
export function code(seed: string) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of seed) {
    const i = alphabet.indexOf(ch);
    if (i < 0) throw new Error("Invalid fixture key");
    bits += i.toString(2).padStart(5, "0");
  }
  const key = Buffer.from(
    (bits.match(/.{8}/g) ?? []).map((b) => parseInt(b, 2)),
  );
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac[mac.length - 1] & 15;
  return ((mac.readUInt32BE(offset) & 0x7fffffff) % 1000000)
    .toString()
    .padStart(6, "0");
}
