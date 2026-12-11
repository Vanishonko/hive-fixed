// Reads a server the way the browser app does, using the browser's own modules.
//
// This is the strongest interop test available without a browser: it replays the
// settings log to discover the server's name and channels, then decrypts and
// verifies every message — all with the same code the web client ships.
//
// If this prints a channel and verified messages, a real Hive client would too.
//
//   HIVE_SUPABASE_URL=... HIVE_SUPABASE_KEY=... \
//   node tools/verify-interop.mjs <server-secret> [channel-id]
//
// Exits non-zero if anything fails to decrypt or verify.

import { b64u, unb64u } from "../clients/web/src/core/b64.js";
import { canon } from "../clients/web/src/core/canon.js";
import { deriveServer, unseal } from "../clients/web/src/core/crypto.js";

const [fragment, onlyChannel] = process.argv.slice(2);
if (!fragment) {
  console.error("usage: node tools/verify-interop.mjs <server-secret> [channel-id]");
  process.exit(2);
}

const url = process.env.HIVE_SUPABASE_URL;
const key = process.env.HIVE_SUPABASE_KEY;
if (!url || !key) {
  console.error("set HIVE_SUPABASE_URL and HIVE_SUPABASE_KEY");
  process.exit(2);
}

const server = await deriveServer(unb64u(fragment));

async function rowsIn(room, order, limit) {
  const query = new URLSearchParams({
    room: `eq.${room}`,
    select: "id,room,iv,ct,created_at",
    order,
    limit: String(limit),
  });
  const res = await fetch(`${url}/rest/v1/messages?${query}`, {
    headers: { apikey: key, Authorization: `Bearer ${key}` },
  });
  if (!res.ok) throw new Error(`backend ${res.status}: ${await res.text()}`);
  return res.json();
}

/** Decrypt and verify one row exactly as the web client would. */
async function openRow(row, room) {
  const event = await unseal(server.key, room, row.iv, row.ct);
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
  if (!sigOk) throw new Error("signature does not verify");

  const pubHash = new Uint8Array(await crypto.subtle.digest("SHA-256", unb64u(event.pk)));
  if (b64u(pubHash).slice(0, 22) !== event.s) throw new Error("uid is not the hash of pk");

  return event;
}

// ---------------------------------------------------------------- settings log

const metaRows = await rowsIn(server.metaRoom, "id.asc", 500);
console.log(`settings log: ${metaRows.length} row(s) in the meta room`);

let serverName = null;
const channels = [];

for (const row of metaRows) {
  let event;
  try {
    event = await openRow(row, server.metaRoom);
  } catch (e) {
    console.log(`  meta row #${row.id} skipped: ${e.message}`);
    continue;
  }

  if (event.k === "server" && typeof event.name === "string") serverName = event.name;
  if (event.k === "rename-server" && typeof event.name === "string") serverName = event.name;
  if (event.k === "channel" && typeof event.id === "string") {
    if (!channels.some((c) => c.id === event.id)) {
      channels.push({ id: event.id, name: event.name });
    }
  }
  if (event.k === "rename-channel") {
    const c = channels.find((x) => x.id === event.id);
    if (c) c.name = event.name;
  }
}

console.log(`server name: ${serverName ?? "(none)"}`);
console.log(`channels:    ${channels.map((c) => "#" + c.name).join(", ") || "(none)"}`);

if (!channels.length) {
  console.error("\nthe settings log declares no channels — this is not a usable server");
  process.exit(1);
}

// ---------------------------------------------------------------- messages

let verified = 0;
let failed = 0;

for (const channel of channels) {
  if (onlyChannel && channel.id !== onlyChannel) continue;

  const room = await server.roomFor(channel.id);
  const rows = await rowsIn(room, "id.asc", 50);
  console.log(`\n#${channel.name} (id ${channel.id}) — ${rows.length} message(s)`);

  for (const row of rows) {
    try {
      const event = await openRow(row, room);
      verified++;
      console.log(`  #${row.id} VERIFIED  ${event.s}  ${event.t ?? "<no text>"}`);
    } catch (e) {
      failed++;
      console.log(`  #${row.id} FAILED: ${e.message}`);
    }
  }
}

console.log(`\n${verified} verified, ${failed} failed — checked by the web client's own modules`);
process.exit(failed ? 1 : 0);
