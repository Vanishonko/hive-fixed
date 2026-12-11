// Reads rows that some other client wrote and checks them with the browser's own
// modules — the strongest interop test available without a browser.
//
// A Rust client that only agrees with itself proves nothing; this proves the web
// client's real crypto and canonical-JSON code can decrypt and verify a row the
// Rust binary sealed and signed.
//
//   HIVE_SUPABASE_URL=... HIVE_SUPABASE_KEY=... \
//   node tools/verify-interop.mjs <server-secret> [channel]
//
// Exits non-zero if any row fails to decrypt or verify.

import { b64u, unb64u } from "../clients/web/src/core/b64.js";
import { canon } from "../clients/web/src/core/canon.js";
import { deriveServer, unseal } from "../clients/web/src/core/crypto.js";

const [fragment, channel = "general"] = process.argv.slice(2);
if (!fragment) {
  console.error("usage: node tools/verify-interop.mjs <server-secret> [channel]");
  process.exit(2);
}

const url = process.env.HIVE_SUPABASE_URL;
const key = process.env.HIVE_SUPABASE_KEY;
if (!url || !key) {
  console.error("set HIVE_SUPABASE_URL and HIVE_SUPABASE_KEY");
  process.exit(2);
}

const server = await deriveServer(unb64u(fragment));
const room = await server.roomFor(channel);

const query = new URLSearchParams({
  room: `eq.${room}`,
  select: "id,room,iv,ct,created_at",
  order: "id.desc",
  limit: "20",
});

const res = await fetch(`${url}/rest/v1/messages?${query}`, {
  headers: { apikey: key, Authorization: `Bearer ${key}` },
});
if (!res.ok) {
  console.error(`backend ${res.status}: ${await res.text()}`);
  process.exit(1);
}
const rows = await res.json();
if (!rows.length) {
  console.error("no rows found — wrong secret or channel?");
  process.exit(1);
}

let ok = 0;
let failed = 0;

for (const row of rows.reverse()) {
  let event;
  try {
    event = await unseal(server.key, room, row.iv, row.ct);
  } catch (e) {
    console.log(`  #${row.id} NOT DECRYPTABLE: ${e.message}`);
    failed++;
    continue;
  }

  const { sig, ...rest } = event;
  const payload = canon(rest) + "|" + server.id + "|" + room;

  const publicKey = await crypto.subtle.importKey(
    "raw",
    unb64u(event.pk),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  const sigOk = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    unb64u(sig),
    new TextEncoder().encode(payload),
  );

  // The uid has to be the hash of the signing key, not a name the sender chose.
  const pubHash = new Uint8Array(await crypto.subtle.digest("SHA-256", unb64u(event.pk)));
  const uidOk = b64u(pubHash).slice(0, 22) === event.s;

  if (sigOk && uidOk) {
    ok++;
    console.log(`  #${row.id} VERIFIED  ${event.s}  ${event.t ?? "<no text>"}`);
  } else {
    failed++;
    console.log(`  #${row.id} FAILED    sig=${sigOk} uid=${uidOk}`);
  }
}

console.log(`\n${ok} verified, ${failed} failed — checked by the web client's own modules`);
process.exit(failed ? 1 : 0);
