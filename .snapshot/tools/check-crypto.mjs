// Verifies clients/web/src/core against the shared fixtures.
//
// The point is parity: Rust, the browser app and this Node script all have to
// agree on the same bytes, because a disagreement means one client cannot read
// what another wrote. Run with:
//
//   node tools/check-crypto.mjs
//
// Exits non-zero on the first failure, so it works as a pre-commit check.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { b64u, hex, unb64u } from "../clients/web/src/core/b64.js";
import { canon, signingPayload } from "../clients/web/src/core/canon.js";
import { deriveServer, seal, unseal } from "../clients/web/src/core/crypto.js";

const here = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(
  readFileSync(join(here, "..", "clients", "rust", "hive-core", "tests", "vectors.json"), "utf8"),
);

let checks = 0;
const failures = [];

function check(name, actual, expected) {
  checks++;
  if (actual !== expected) {
    failures.push({ name, actual, expected });
    console.error(`FAIL ${name}\n  expected: ${expected}\n  actual:   ${actual}`);
  }
}

function ok(name, condition, detail = "") {
  checks++;
  if (!condition) {
    failures.push({ name, actual: detail, expected: "truthy" });
    console.error(`FAIL ${name} ${detail}`);
  }
}

// ---------------------------------------------------------------- base64url

// Round-trip across every length that exercises the 1- and 2-byte tails, and
// compare against Node's own encoder so the hand-rolled one cannot be subtly off.
for (let n = 0; n <= 64; n++) {
  const bytes = new Uint8Array(n);
  for (let i = 0; i < n; i++) bytes[i] = (i * 37 + 11) & 0xff;

  const mine = b64u(bytes);
  const node = Buffer.from(bytes).toString("base64url");
  check(`b64u length ${n}`, mine, node);

  const back = unb64u(mine);
  check(`unb64u round-trip length ${n}`, hex(back), hex(bytes));
}

// Padded and standard-alphabet input must still decode.
check("unb64u accepts padding", hex(unb64u("aGk=")), hex(new TextEncoder().encode("hi")));
check("unb64u accepts standard base64", hex(unb64u("a+b/")), hex(new Uint8Array([0x6b, 0xe6, 0xff])));

// ---------------------------------------------------------------- canon

check("canon sorts keys", canon({ b: 1, a: 2 }), '{"a":2,"b":1}');
check("canon drops undefined keys", canon({ a: 1, b: undefined }), '{"a":1}');
check("canon recurses", canon({ z: { b: 1, a: 2 }, a: [] }), '{"a":[],"z":{"a":2,"b":1}}');
check("canon nulls undefined array items", canon([1, undefined, 2]), "[1,null,2]");
check("canon keeps strings escaped", canon({ t: 'a"b\nc' }), '{"t":"a\\"b\\nc"}');
check("canon handles scalars", canon(42) + canon(true) + canon(null), "42truenull");
check(
  "signing payload joins with |",
  signingPayload({ k: "msg", b: 1, a: 2 }, "S", "R"),
  '{"a":2,"b":1,"k":"msg"}|S|R',
);

// ---------------------------------------------------------------- derivation

const d = vectors.derivation;
const secret = unb64u(d.secret_b64u);
const keys = await deriveServer(secret);

check("server id", keys.id, d.id);
check("meta room", keys.metaRoom, d.meta_room);
check("server proof", keys.proof, d.proof);
check("pid", keys.pid, d.pid);
check("write token", keys.wt0, d.wt0);
check("knock room", keys.knockRoom, d.knock_room);
check("knock token", keys.knockToken, d.knock_token);
check("aes key", hex(keys.keyRaw), d.aes_key_hex);
check("kx key", hex(keys.kxRaw), d.kx_key_hex);
check("channel room", await keys.roomFor(d.channel_id), d.room_general);

// ---------------------------------------------------------------- envelope

const opened = await unseal(keys.key, vectors.sealed.aad, vectors.sealed.iv_b64u, vectors.sealed.ct_b64u);
check("unseal browser payload", JSON.stringify(opened), vectors.sealed.plaintext_json);

const unzipped = await unseal(
  keys.key,
  vectors.sealed_zip.aad,
  vectors.sealed_zip.iv_b64u,
  vectors.sealed_zip.ct_b64u,
);
check("unseal deflated browser payload", JSON.stringify(unzipped), vectors.sealed_zip.plaintext_json);

// Sealing with the fixture's iv must reproduce the fixture's ciphertext: that is
// AES-GCM being deterministic, and it proves the seal path matches too.
const resealed = await seal(keys.key, vectors.sealed.aad, JSON.parse(vectors.sealed.plaintext_json), {
  iv: unb64u(vectors.sealed.iv_b64u),
});
check("resealed ciphertext matches", resealed.ct, vectors.sealed.ct_b64u);

// A wrong aad must fail closed.
let aadRejected = false;
try {
  await unseal(keys.key, "hive/saved/other", vectors.sealed.iv_b64u, vectors.sealed.ct_b64u);
} catch {
  aadRejected = true;
}
ok("wrong aad is rejected", aadRejected);

// ---------------------------------------------------------------- report

if (failures.length) {
  console.error(`\n${failures.length} of ${checks} checks FAILED`);
  process.exit(1);
}
console.log(`${checks} checks passed: base64url, canon, derivation, envelope, aad`);
