// Replaying a server from its rows.
//
// A server's name and channels live in one special room as an append-only log of
// signed events (upstream `applyMeta`, app.js:2635). Replay is the heart of the
// data model: the same rows in the same order must produce the same server on
// every client, which is why this module is pure and has no I/O.

import { openRow, verifyEvent } from "../net/protocol.js";

/**
 * @typedef {object} Channel
 * @property {string} id     random id, stable across renames
 * @property {string} name   display name
 * @property {string} room   derived room this channel's messages live in
 */

/**
 * Replay the meta log into a server name and channel list.
 *
 * Mirrors the parts of `applyMeta` a reader needs: `channel` adds, `rename-channel`
 * renames, ids are stable, and a row that fails to decrypt or verify is skipped
 * rather than taking the whole server down with it.
 *
 * @param {{id: string, metaRoom: string, roomFor: (id: string) => Promise<string>}} server
 * @param {Array<object>} rows  meta-room rows, oldest first
 * @returns {Promise<{name: string|null, channels: Channel[], skipped: number}>}
 */
export async function replaySettings(server, rows) {
  let name = null;
  const channels = [];
  let skipped = 0;

  for (const row of rows) {
    let event;
    try {
      event = await openRow(server, server.metaRoom, row);
      await verifyEvent(event, server.id, server.metaRoom, row.created_at);
    } catch {
      skipped++;
      continue;
    }

    switch (event.k) {
      case "server":
      case "rename-server":
        if (typeof event.name === "string" && event.name.trim()) name = event.name;
        break;

      case "channel": {
        if (typeof event.id !== "string") break;
        if (channels.some((c) => c.id === event.id)) break; // first definition wins
        channels.push({
          id: event.id,
          name: typeof event.name === "string" ? event.name : event.id,
          room: await server.roomFor(event.id),
        });
        break;
      }

      case "rename-channel": {
        const channel = channels.find((c) => c.id === event.id);
        if (channel && typeof event.name === "string") channel.name = event.name;
        break;
      }

      default:
        // Topics, categories, ordering, roles: recognised as valid events, not
        // needed by this client yet.
        break;
    }
  }

  return { name, channels, skipped };
}

/**
 * Merge newly read rows into a message list, keeping it ordered by row id and
 * free of duplicates. Row id is the ordering key because it is the only
 * monotonic one the database guarantees.
 *
 * @param {Array<object>} existing
 * @param {Array<object>} incoming
 * @returns {Array<object>}
 */
export function mergeMessages(existing, incoming) {
  const byId = new Map();
  for (const m of existing) byId.set(m.id, m);
  for (const m of incoming) byId.set(m.id, m);

  return [...byId.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}
