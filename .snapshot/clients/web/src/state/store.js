// The store: the only mutable state in the app, and the only place that talks to
// both the network and the UI.
//
// Everything is one-way: an action mutates state and calls `emit()`, and the UI
// re-reads. Nothing outside this file holds state, so "who changed this" always
// has the same answer.

import { deriveServerFromFragment } from "../core/crypto.js";
import { Identity } from "../core/identity.js";
import { Rest } from "../net/rest.js";
import { decodeRow, readRoom, sealEvent } from "../net/protocol.js";
import { mergeMessages, replaySettings } from "./replay.js";

/** @typedef {"idle"|"connecting"|"ready"|"error"} Status */

export class Store {
  /**
   * @param {{url: string, anonKey: string}} config
   */
  constructor(config) {
    this.rest = new Rest(config);

    /** @type {Status} */
    this.status = "idle";
    this.error = null;

    this.identity = null;
    this.server = null;
    this.serverName = null;
    /** @type {Array<{id: string, name: string, room: string}>} */
    this.channels = [];
    this.current = null;
    /** @type {Array<object>} ascending by row id */
    this.messages = [];
    this.busy = false;

    this.listeners = new Set();
    this.pollTimer = null;
  }

  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  emit() {
    for (const fn of this.listeners) fn(this);
  }

  /** Highest row id seen, the cursor for "what did I miss". */
  get cursor() {
    return this.messages.length ? this.messages[this.messages.length - 1].id : 0;
  }

  /**
   * Open a server from the `#fragment` of its invite link.
   * @param {string} fragment
   */
  async connect(fragment) {
    this.status = "connecting";
    this.error = null;
    this.emit();

    try {
      this.identity ??= await Identity.loadOrCreate();
      const server = await deriveServerFromFragment(fragment);

      // The settings log decides whether this is a server at all.
      const metaRows = await this.rest.oldest(server.metaRoom, 500);
      const { name, channels } = await replaySettings(server, metaRows);

      this.server = server;
      this.serverName = name;
      this.channels = channels;
      this.messages = [];
      this.current = null;

      if (!channels.length) {
        throw new Error(
          "This server's settings log declares no channels, so there is nothing to show.",
        );
      }

      await this.select(channels[0].id);
      this.status = "ready";
      this.startPolling();
    } catch (e) {
      this.status = "error";
      this.error = e.message;
      this.stopPolling();
    }

    this.emit();
  }

  /** @param {string} channelId */
  async select(channelId) {
    const channel = this.channels.find((c) => c.id === channelId);
    if (!channel || !this.server) return;

    this.current = channel;
    this.messages = [];
    this.emit();

    try {
      const rows = await readRoom(this.server, this.rest, channel.room, { limit: 60 });
      // The API returns newest first; the UI wants oldest first.
      this.messages = rows.reverse();
    } catch (e) {
      this.error = e.message;
    }

    this.emit();
  }

  /** @param {string} text */
  async send(text) {
    const trimmed = text.trim();
    if (!trimmed || !this.server || !this.current) return;

    this.busy = true;
    this.error = null;
    this.emit();

    try {
      this.identity ??= await Identity.loadOrCreate();

      const { event, iv, ct } = await sealEvent(
        this.server,
        this.identity,
        this.current.room,
        { k: "msg", t: trimmed },
      );

      const row = await this.rest.insert({
        server: this.server.id,
        room: this.current.room,
        iv,
        ct,
      });

      // Show it immediately, verified through the same path as any other row, so
      // there is no second code path that could disagree with the first.
      const decoded = await decodeRow(this.server, this.current.room, row);
      this.messages = mergeMessages(this.messages, [decoded]);
      void event;
    } catch (e) {
      this.error = e.message;
    }

    this.busy = false;
    this.emit();
  }

  startPolling(intervalMs = 4000) {
    this.stopPolling();
    this.pollTimer = setInterval(() => this.poll().catch(() => {}), intervalMs);
  }

  stopPolling() {
    if (this.pollTimer) clearInterval(this.pollTimer);
    this.pollTimer = null;
  }

  /**
   * Fetch rows newer than the cursor.
   *
   * Polling rather than a websocket for now: it is the same `since` query the
   * realtime reconnect path uses, so the realtime client will slot in behind this
   * method without touching the UI.
   */
  async poll() {
    if (!this.server || !this.current || this.status !== "ready") return;

    const rows = await this.rest.since(this.current.room, this.cursor, 200);
    if (!rows.length) return;

    const decoded = [];
    for (const row of rows) {
      decoded.push(await decodeRow(this.server, this.current.room, row));
    }

    this.messages = mergeMessages(this.messages, decoded);
    this.emit();
  }
}
