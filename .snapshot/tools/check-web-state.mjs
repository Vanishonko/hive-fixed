// Integration check for the web client's state layer, without a browser.
//
// It exercises the real modules end to end: seal a settings log and a message
// with the browser's own crypto, feed them back through replay and decoding, and
// assert the result. This is the layer that a browser smoke test would otherwise
// be the only way to cover.
//
//   node tools/check-web-state.mjs

import { b64u } from "../clients/web/src/core/b64.js";
import { deriveServer } from "../clients/web/src/core/crypto.js";
import { Identity } from "../clients/web/src/core/identity.js";
import { decodeRow, readRoom, sealEvent, verifyEvent } from "../clients/web/src/net/protocol.js";
import { mergeMessages, replaySettings } from "../clients/web/src/state/replay.js";

let checks = 0;
const failures = [];

function check(name, actual, expected) {
  checks++;
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    failures.push(name);
    console.error(`FAIL ${name}\n  expected ${JSON.stringify(expected)}\n  actual   ${JSON.stringify(actual)}`);
  }
}

function ok(name, condition, detail = "") {
  checks++;
  if (!condition) {
    failures.push(name);
    console.error(`FAIL ${name} ${detail}`);
  }
}

const secret = new Uint8Array(32).fill(7);
const server = await deriveServer(secret);
const identity = await Identity.generate();
const now = () => new Date().toISOString();

/** Turn a sealed event into the row the database would store. */
function row(event, id) {
  return {
    id,
    server: server.id,
    room: server.metaRoom,
    iv: event.iv,
    ct: event.ct,
    created_at: now(),
  };
}

// ---------------------------------------------------------------- settings log

const nameEvent = await sealEvent(server, identity, server.metaRoom, {
  k: "server",
  name: "Integration Test",
});
const channelEvent = await sealEvent(server, identity, server.metaRoom, {
  k: "channel",
  id: "chan-aaaa",
  name: "general",
});

const metaRows = [row(nameEvent, 1), row(channelEvent, 2)];

const replayed = await replaySettings(server, metaRows);
check("server name replays", replayed.name, "Integration Test");
check("channel count", replayed.channels.length, 1);
check("channel name", replayed.channels[0].name, "general");
check("channel room is derived", replayed.channels[0].room, await server.roomFor("chan-aaaa"));
check("no rows skipped", replayed.skipped, 0);

// A rename must win over the original.
const renameEvent = await sealEvent(server, identity, server.metaRoom, {
  k: "rename-channel",
  id: "chan-aaaa",
  name: "lobby",
});
const renamed = await replaySettings(server, [...metaRows, row(renameEvent, 3)]);
check("rename applies", renamed.channels[0].name, "lobby");
check("id is stable across rename", renamed.channels[0].id, "chan-aaaa");

// A corrupt row must not take the log down.
const broken = { ...row(channelEvent, 4), ct: b64u(new Uint8Array(40)) };
const survivor = await replaySettings(server, [...metaRows, broken]);
check("good rows survive a corrupt one", survivor.channels.length, 1);
ok("corrupt row is counted", survivor.skipped === 1, `skipped=${survivor.skipped}`);

// ---------------------------------------------------------------- messages

const room = await server.roomFor("chan-aaaa");
const message = await sealEvent(server, identity, room, { k: "msg", t: "hello world" });
const trimmed = await sealEvent(server, identity, room, { k: "msg", t: "a".repeat(9000) });

const fakeRest = {
  rows: async () => [message, trimmed].map((e, i) => ({
    id: 10 + i,
    server: server.id,
    room,
    iv: e.iv,
    ct: e.ct,
    created_at: now(),
  })),
};

const decoded = await readRoom(server, fakeRest, room, { limit: 10 });
check("both messages decode", decoded.length, 2);
ok("first verifies", decoded[0].trusted, decoded[0].why);
check("text survives", decoded[0].text, "hello world");
ok("long message verifies", decoded[1].trusted, decoded[1].why);
check("long message survives", decoded[1].text.length, 9000);

// A tampered row must decode as untrusted, with a reason, not vanish.
const tampered = { ...fakeRest.rows()[0], ct: b64u(new Uint8Array(50)) };
const bad = await decodeRow(server, room, tampered);
ok("tampered row is untrusted", bad.trusted === false);
ok("tampered row explains itself", bad.why.length > 0, bad.why);

// A row from a different room must not open.
let crossRoomRejected = false;
try {
  await decodeRow(server, await server.roomFor("other"), fakeRest.rows()[0]);
} catch {
  crossRoomRejected = true;
}
ok("cross-room row is rejected", crossRoomRejected);

// verifyEvent must reject a signature over a different room.
let wrongRoomRejected = false;
try {
  const event = await sealEvent(server, identity, room, { k: "msg", t: "x" });
  await verifyEvent(event.event, server.id, await server.roomFor("elsewhere"), now());
} catch {
  wrongRoomRejected = true;
}
ok("signature is bound to its room", wrongRoomRejected);

// ---------------------------------------------------------------- merge

const merged = mergeMessages(
  [{ id: 3 }, { id: 1 }],
  [{ id: 2 }, { id: 3, text: "updated" }],
);
check("merge sorts by id", merged.map((m) => m.id), [1, 2, 3]);
check("merge keeps the newer copy", merged[2].text, "updated");

// ---------------------------------------------------------------- report

if (failures.length) {
  console.error(`\n${failures.length} of ${checks} checks FAILED`);
  process.exit(1);
}
console.log(`${checks} checks passed: settings replay, decode, verify, cross-room, merge`);
