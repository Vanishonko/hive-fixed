// The event layer: everything that turns bytes into a trusted event.
//
// One direction, always:
//   row -> layer -> unseal -> verify -> event
// A failure at any step is loud, because a client that silently drops rows is how
// tampering goes unnoticed.

import { b64u, unb64u } from "../core/b64.js";
import { canon, signingPayload } from "../core/canon.js";
import { seal, unseal } from "../core/crypto.js";
import { parseLayer } from "../core/layer.js";
import { uidOf, verifySignature } from "../core/identity.js";

/** How far an event's `ts` may drift from the row's `created_at`. */
export const TS_SKEW_MS = 10 * 60 * 1000;

/** The database's limit on `ct`. Longer payloads are sealed compressed. */
export const CT_MAX = 12_000;

/**
 * Decrypt one row. Does not verify the signature.
 * @returns {Promise<object>} the event
 */
export async function openRow(server, room, row) {
  const layer = parseLayer(row.iv);

  if (layer.kind === "plaintext") return JSON.parse(row.ct);

  if (layer.kind !== "epoch" || layer.epoch !== 0) {
    throw new Error(
      layer.kind === "channel"
        ? "private-channel row: needs that channel's key"
        : layer.kind === "key-exchange"
          ? "key-exchange row: carries a key event, not a message"
          : `row sealed under server key epoch ${layer.epoch}: needs the epoch key ring`,
    );
  }

  return unseal(server.key, room, layer.iv, row.ct);
}

/**
 * Check an event's signature and freshness against the row it arrived in.
 *
 * @param {object} event
 * @param {string} serverId
 * @param {string} room
 * @param {string} createdAt  the database's timestamp for the row
 * @returns {Promise<{uid: string, nonce: string, kind: string, ts: number}>}
 */
export async function verifyEvent(event, serverId, room, createdAt) {
  if (!event || typeof event !== "object") throw new Error("event is not an object");
  if (event.v !== 2) throw new Error("unsigned: not event version 2");

  const { sig } = event;
  if (typeof sig !== "string") throw new Error("unsigned: no sig");
  if (typeof event.pk !== "string") throw new Error("bad: no pk");
  if (typeof event.s !== "string" || !/^[A-Za-z0-9_-]{22}$/.test(event.s)) {
    throw new Error("bad: s is not a uid");
  }
  if (typeof event.nc !== "string" || event.nc.length < 8 || event.nc.length > 40) {
    throw new Error("bad: nc length");
  }
  if (typeof event.ts !== "number") throw new Error("bad: ts must be a number");

  const drift = Math.abs(event.ts - Date.parse(createdAt));
  if (drift > TS_SKEW_MS) throw new Error(`stale: ts is ${drift} ms from the row`);

  const publicRaw = unb64u(event.pk);
  const derived = await uidOf(publicRaw);
  if (derived !== event.s) {
    throw new Error(`bad: pk belongs to ${derived}, event claims ${event.s}`);
  }

  // The signature covers everything except itself.
  const { sig: _omit, ...rest } = event;
  await verifySignature(publicRaw, signingPayload(rest, serverId, room), sig);

  return {
    uid: event.s,
    nonce: event.nc,
    kind: typeof event.k === "string" ? event.k : "msg",
    ts: event.ts,
  };
}

/**
 * Sign and seal an event.
 *
 * @param {object} server   from deriveServer
 * @param {import("../core/identity.js").Identity} identity
 * @param {string} room
 * @param {object} body     the payload, without s/v/nc/ts/pk/sig
 * @param {{zip?: boolean}} [options]
 */
export async function sealEvent(server, identity, room, body, { zip = false } = {}) {
  const event = {
    ...body,
    s: identity.uid,
    v: 2,
    nc: b64u(crypto.getRandomValues(new Uint8Array(12))),
    ts: Date.now(),
    pk: identity.publicB64,
  };

  event.sig = await identity.sign(signingPayload(event, server.id, room));

  // Key order inside the sealed JSON is irrelevant: a verifier re-canonicalises
  // before checking, which is the whole point of `canon`.
  const plain = await seal(server.key, room, event, { zip });
  if (plain.ct.length <= CT_MAX || zip) return { event, ...plain };

  // Too long uncompressed: compress once, matching upstream's `rowFor`.
  const squeezed = await seal(server.key, room, event, { zip: true });
  if (squeezed.ct.length > CT_MAX) {
    throw new Error(`event is ${squeezed.ct.length} characters sealed, over the ${CT_MAX} limit`);
  }
  return { event, ...squeezed };
}

/**
 * Decode and verify a single row into a display message. Never throws: a bad row
 * comes back untrusted, with the reason.
 *
 * @returns {Promise<{id: number, at: string, uid: string, text: string, trusted: boolean, why: string, event?: object, row: object}>}
 */
export async function decodeRow(server, room, row) {
  const base = {
    id: row.id,
    at: row.created_at,
    uid: "????????",
    text: "",
    trusted: false,
    why: "",
    row,
  };

  try {
    const event = await openRow(server, room, row);
    const verified = await verifyEvent(event, server.id, room, row.created_at);
    return {
      ...base,
      uid: verified.uid,
      text: typeof event.t === "string" ? event.t : "",
      trusted: true,
      event,
    };
  } catch (e) {
    return { ...base, why: e.message };
  }
}

/**
 * Read a room: fetch, decrypt, verify. Bad rows come back with `trusted: false`
 * rather than being dropped.
 *
 * @param {{id: string}} server  from deriveServer
 * @param {object} rest          a Rest instance
 * @param {string} room
 * @param {{limit?: number, order?: string}} [options]
 */
export async function readRoom(server, rest, room, { limit = 60, order = "id.desc" } = {}) {
  const rows = await rest.rows(room, { order, limit });
  const out = [];
  for (const row of rows) out.push(await decodeRow(server, room, row));
  return out;
}
