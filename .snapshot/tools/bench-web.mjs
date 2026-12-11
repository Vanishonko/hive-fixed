// The same benchmark as `hive bench`, in the browser's own modules.
//
// This is the fair comparison: identical work (sign + AES-GCM seal, then decrypt +
// ECDSA verify), identical inputs, same machine. What differs is the runtime.
//
//   node tools/bench-web.mjs [n]

import { deriveServer } from "../clients/web/src/core/crypto.js";
import { Identity } from "../clients/web/src/core/identity.js";
import { decodeRow, sealEvent } from "../clients/web/src/net/protocol.js";

const n = Number(process.argv[2] ?? 1000);

const secret = new Uint8Array(32).fill(1);
const server = await deriveServer(secret);
const identity = await Identity.generate();
const room = await server.roomFor("bench");

// ---- seal
const t0 = performance.now();
const sealed = [];
for (let i = 0; i < n; i++) {
  sealed.push(
    await sealEvent(server, identity, room, { k: "msg", t: `message ${i} with a little bit of text` }),
  );
}
const seal = performance.now() - t0;

// ---- open + verify
const rows = sealed.map((s, i) => ({
  id: i + 1,
  server: server.id,
  room,
  iv: s.iv,
  ct: s.ct,
  created_at: new Date().toISOString(),
}));

const t1 = performance.now();
let ok = 0;
for (const row of rows) {
  const decoded = await decodeRow(server, room, row);
  if (decoded.trusted) ok++;
}
const open = performance.now() - t1;

const per = (ms) => (ms / n).toFixed(3);
const rate = (ms) => Math.round(n / (ms / 1000)).toLocaleString("en-US");

console.log(`node (web client modules), ${n} messages`);
console.log(`  seal (sign+encrypt)   ${seal.toFixed(2).padStart(8)} ms total  ${per(seal).padStart(7)} ms/msg  ${rate(seal).padStart(8)}/s`);
console.log(`  open (decrypt+verify) ${open.toFixed(2).padStart(8)} ms total  ${per(open).padStart(7)} ms/msg  ${rate(open).padStart(8)}/s`);
console.log(`  verified ${ok}/${n}`);
