# Supabase Realtime wire protocol (Hive) — implementation spec for a Rust client

**Target sources (read-only):**
- `upstream-hive/mcp/realtime.mjs` — Hive's own minimal Phoenix client (Node 22 `WebSocket`), used by the MCP
  server's waits, bot presence, claude-channel watch and demo-users join.
- `upstream-hive/app.js` — the browser app's Realtime usage (via `supabase-js`, pinned below).
- Supporting consumers: `upstream-hive/tools/bot-presence.mjs`, `mcp/hive-mcp.mjs`,
  `tools/claude-channel.mjs`, `tools/demo-users.mjs`.
- Test doubles: `upstream-hive/mcp/fake-realtime.mjs`, `upstream-hive/mcp/test.mjs`,
  `upstream-hive/tools/claude-bot.test.mjs`.

**Provenance of the protocol facts in this document** (important: there is no packet capture in the repo):

| Layer | What is authoritative | Notes |
|---|---|---|
| Endpoint / envelope / query params / error codes / payload shapes | Supabase "Realtime Protocol" docs, updated 2026-12-03: <https://supabase.com/docs/guides/realtime/protocol> | Server-updated; two protocol versions 1.0.0 (JSON object) and 2.0.0 (JSON array + binary). |
| What Hive's MCP client actually puts on the wire | `mcp/realtime.mjs` (literal construction sites) + `tools/claude-bot.test.mjs` assertions against an in-process fake server | Verified by tests, **not** against the live project. `docs/reports/2026-11-18-botpush.md:207-211` says so explicitly. |
| What the browser app actually puts on the wire | `@supabase/realtime-js@2.118.0` source (dependency of the pinned `@supabase/supabase-js@2.118.0` in `upstream-hive/index.html:17`) | The app's frames are built by the library, not by `app.js`. Reconstructed examples below are marked as such. |
| Server replies / INSERT payload | Fake server in `mcp/fake-realtime.mjs` (mirrors realtime-js), plus the protocol docs | Fake server is intentionally simplified; see "unverified" list at the end. |

Line references are `upstream-hive/<path>:<line>` unless a file is named inline. JSON object key order below
comes from the construction sites; key order is never semantically significant.

---

## 0. TL;DR for the Rust implementer

- Speak **vsn 1.0.0** (JSON object envelopes). That is what Hive's MCP client does, what its tests exercise,
  and it is the server default. Everything you need for message sync is text JSON. Avoid vsn 2.0.0 unless you
  also want binary broadcast frames (see §2.3).
- One WebSocket per Supabase project; one `phx_join` per topic; multiplex channels with a `topic -> channel`
  map; one `join_ref` per channel and one shared monotonic `ref` counter per socket.
- Heartbeat `{"topic":"phoenix","event":"heartbeat","payload":{},"ref":"<ref>"}` every **25 s**; no reply
  before the next one ⇒ declare the socket dead, close, reconnect.
- Message rows arrive as `postgres_changes` / `INSERT` events; the row is at
  **`payload.data.record`** on the wire (realtime-js renames it to `.new` for app callbacks). `payload.ids`
  contains server-assigned subscription ids from the join reply — match them.
- Realtime has **no replay**. After reconnect, read what you missed from PostgREST by cursor, then continue.

---

## 1. Connection setup

### 1.1 Full WebSocket URL

Hive stores a Supabase project base URL and publishable ("anon") key:
`upstream-hive/config.js:4-6` (`window.CHAT_CONFIG = { supabaseUrl, supabaseAnonKey }`;
MCP reads `HIVE_SUPABASE_URL` / `HIVE_SUPABASE_KEY`, else `supabaseUrl` / `supabaseKey` in its config,
else `../config.js` — `mcp/hive-mcp.mjs:11-13, 501-513`).

Endpoint built by `RealtimeSocket.endpoint()` (`mcp/realtime.mjs:33-35`):

```js
this.url.replace(/^http/i, "ws").replace(/\/+$/, "")
  + "/realtime/v1/websocket?apikey=" + encodeURIComponent(this.apikey)
  + "&vsn=1.0.0"
```

So, for `supabaseUrl = https://<ref>.supabase.co`:

```
wss://<ref>.supabase.co/realtime/v1/websocket?apikey=<publishable-key>&vsn=1.0.0
```

- Scheme derives from the base URL (`http*` → `ws*`); HTTPS base ⇒ `wss://`.
- Trailing slashes of the base URL are stripped; the path is exactly `/realtime/v1/websocket`.
- `apikey` is percent-encoded (`encodeURIComponent`). Query parameter order is irrelevant.
- Self-hosted Realtime (not used by Hive) would be `/socket/websocket` (protocol docs).
- Hive's app path builds the same URL through `supabase-js`: `new URL('realtime/v1', baseUrl)` then
  protocol `http*` → `ws*` (`@supabase/supabase-js@2.118.0/src/SupabaseClient.ts:326-327`), then
  `@supabase/phoenix` appends `/websocket`, `params` (`apikey`) and `vsn`
  (`@supabase/phoenix@0.4.5/assets/js/phoenix/socket.js:221-228`).

**Test-verified literal**: the fake server and test assert the exact path and query
(`tools/claude-bot.test.mjs:916`):

```
/realtime/v1/websocket?apikey=sb_publishable_test&vsn=1.0.0
```

`mcp/fake-realtime.mjs:26-30` rejects upgrades whose path is not `/realtime/v1/websocket` or whose
`apikey` query param differs from the configured key (HTTP 401), then can be told to refuse upgrades with
another status (`upgradeStatus`, e.g. 402 — `mcp/fake-realtime.mjs:30`, exercised in `mcp/test.mjs:2966-2978`).

### 1.2 Query parameters

| Param | Required | Values | Notes |
|---|---|---|---|
| `apikey` | yes | project publishable/anon key | Also the fallback auth if the join payload has no `access_token`. |
| `vsn` | yes in practice | `1.0.0` or `2.0.0` | Protocol docs: default `1.0.0`. Hive MCP sends `1.0.0` (`mcp/realtime.mjs:34`). The app's library default is `2.0.0` (`@supabase/realtime-js@2.118.0/src/lib/constants.ts:14-16`; supabase-js does not override it — `src/SupabaseClient.ts:678-683`). |
| `log_level` | no | e.g. `info` | Server-side logging only (`realtime-js` adds it only if a log level option is set). |

### 1.3 Handshake and authentication

- Plain WebSocket upgrade. **No `Authorization` header**, no subprotocol, no cookies. The publishable key
  travels in the URL query and (optionally) in the join payload's `access_token`.
- Upgrade can fail before the WebSocket opens: 401 (bad key), 402/429 (project restricted / over quota),
  5xx. `mcp/realtime.mjs:65-74` cannot see the HTTP status (Node's `WebSocket` only reports close/error) and
  sniffs the close reason text against `LIMIT_RE` (see §9). With `tokio-tungstenite` you should classify the
  `Error::Http(response)` status directly — an improvement over the JS client.
- A close **before** the socket ever opened = handshake failed (offline/DNS/refused); a close **after** open
  = socket drop. Hive logs the distinction (`mcp/realtime.mjs:70-72`) and retries the same way.

### 1.4 Socket topology

- One WebSocket per Supabase project per process/tab, multiplexing every channel.
  - MCP: `sharedSocket({url, apikey})`, keyed by `url + "|" + apikey` (`mcp/realtime.mjs:241-251`), so the
    MCP waits, bot presence, `claude-channel.mjs watch` and `demo-users.mjs join` share one socket
    (`mcp/realtime.mjs:1-5`, `mcp/README.md:169-170`).
  - App: one `supabase-js` client (`app.js:705-717`), therefore one library socket for all servers/channels
    in that tab (`app.js:778` per server; also DM inbox `app.js:23215`, join lobby `app.js:4721`).
- Channels are independent: each has its own `join_ref`, join config, state and (for `postgres_changes`) a
  list of server-assigned subscription ids.
- Only text frames are used in vsn 1.0.0. vsn 2.0.0 may use binary frames for broadcasts (§2.3).

---

## 2. Phoenix message envelope

### 2.1 vsn 1.0.0 — JSON object (what Hive MCP uses; recommended for Rust)

Five fields:

| Field | Type | Meaning |
|---|---|---|
| `topic` | string | Wire topic; `"phoenix"` for heartbeats; must start with `realtime:` for Hive channels. |
| `event` | string | `phx_join`, `phx_reply`, `phx_leave`, `heartbeat`, `postgres_changes`, `system`, `presence`, `presence_state`, `presence_diff`, `broadcast`, `access_token`, `phx_error`, `phx_close`. |
| `payload` | object | Event-specific JSON. |
| `ref` | string | Per-push unique id (Hive: decimal string from one per-socket counter, `mcp/realtime.mjs:37`). Replies echo it. |
| `join_ref` | string | The `ref` of this channel's `phx_join`. Required on channel pushes, absent on heartbeat. |

Server→client pushes under vsn 1.0.0 are encoded by Phoenix's V1 serializer as a map with **only**
`topic`, `event`, `payload`, `ref` — i.e. **`join_ref` is omitted in server output**. Client output (Hive
sends `join_ref` on joins/tracks/leaves) is accepted. Reference:
`Phoenix.Socket.V1.JSONSerializer.encode_v1_fields_only/1` (`Map.take([:topic, :event, :payload, :ref])`) and
`decode!` requiring a map
(`phoenixframework/phoenix`, `lib/phoenix/socket/serializers/v1_json_serializer.ex`; the vsn 2 counterpart
`v2_json_serializer.ex` encodes `[join_ref, ref, topic, event, payload]`). Corollary for Rust: match join
replies / INSERT events by `topic` (+`ref` for replies), never require `join_ref` on incoming frames.

### 2.2 vsn 2.0.0 — JSON array (what the Hive browser app sends)

Text frames are JSON arrays with fixed element order (protocol docs, "2.0.0"):

```
[join_ref, ref, topic, event, payload]
```

Example (documented):

```json
[null, "26", "phoenix", "heartbeat", {}]
```

Binary frames (kinds 3 = USER_BROADCAST_PUSH, 4 = USER_BROADCAST) exist only for broadcasts; see §8.2.

### 2.3 Choosing a version in Rust

Request `vsn=1.0.0` (object envelopes). Rationale:

1. Hive's own non-browser client (`mcp/realtime.mjs`) does exactly that and its tests pin the format
   (`tools/claude-bot.test.mjs:916-928`); `mcp/fake-realtime.mjs` is a faithful object-JSON peer.
2. All Hive-relevant events here are JSON anyway (postgres_changes, system, presence, join replies).
3. The only thing v2 adds that Hive uses is binary broadcast encoding for typing/ack in the browser app
   (§8.2) — irrelevant for message-row delivery.

If you later want to parse app-generated traffic or use v2, decode **both**: an untagged enum
(`Frame::V1(Struct)` / `Frame::V2(Array5)`) is cheap and also makes the client resilient to a server-side
default change. For v2, map `[join_ref, ref, topic, event, payload]` positionally.

### 2.4 Reference values

- `ref` is a decimal string. Hive MCP: one counter per socket, `String(++this.ref)` (`mcp/realtime.mjs:37`),
  used for joins, presence pushes, leaves and heartbeats. The browser library: per-socket counter
  (`@supabase/phoenix@0.4.5/assets/js/phoenix/socket.js:657-662`). Refs only need to be unique per socket
  while outstanding; replies echo them.
- `join_ref` = the ref of the channel's join push (`mcp/realtime.mjs:164-165, 224, 226, 233`). It stays the
  same for the lifetime of that join, including after rejoin (new `phx_join` gets a new ref → new join_ref).
- Hive MCP ignores `join_ref` on incoming frames and correlates by `topic`/`ref`
  (`mcp/realtime.mjs:180`: `m.event === "phx_reply" && m.ref === this.joinRef`).

---

## 3. Channel / topic naming in Hive

Wire topics must start with `realtime:`. Hive MCP prepends it itself (`mcp/realtime.mjs:42`, `const full =
"realtime:" + topic`); the browser library prepends it in `RealtimeClient.channel()` (`app.js:778` passes the
logical name `hive:<...>`; `@supabase/realtime-js@2.118.0/src/RealtimeClient.ts:471-476`).

Ids: `s.id` is the 64-hex public server id (derived from the invite secret); `s.pid` is the protected-server
id (64 hex); `room` is a 64-hex per-channel/per-inbox room hash (`setup.sql:10-17` constrains
`server`/`room` to `^[0-9a-f]{64}$`). Presence is not required for row delivery.

| Wire topic | Producer | Join config | Source |
|---|---|---|---|
| `realtime:hive:<server-id[0..24]>` | app: presence + INSERT rows per server (one channel per server, also per DM/group DM and while waiting in a join lobby) | presence key = per-device random id, `postgres_changes`: INSERT `public.messages` `server=eq.<server-id>` (+ second filter `server=eq.<pid>` when protected) | `app.js:775-796`; DM inbox `app.js:23212-23215`; lobby `app.js:4720-4721` |
| `realtime:hive:<server-id[0..24]>` | bot presence (`tools/bot-presence.mjs`): same topic as the app's channel, presence only, key `bot-<random>` per run | presence track/untrack; `postgres_changes: []` | `mcp/hive-mcp.mjs:4752-4753`; `tools/bot-presence.mjs:79, 83-88, 103-105`; test `mcp/test.mjs:2957-2959`, `tools/claude-bot.test.mjs:917-919, 967-968` |
| `realtime:hive-rows:<server-id-64hex>` | MCP waits / bots / jira-bot / presence keep-alive | INSERT `public.messages` `server=eq.<server-id>` and `server=eq.<pid>`, presence disabled | `mcp/hive-mcp.mjs:1986`; test `mcp/test.mjs:2885-2887` |
| `realtime:hive-lobby:<room-64hex>` | `hive_add_server` waiting to be let into a protected server | INSERT `public.messages` `room=eq.<room>`, no presence | `mcp/hive-mcp.mjs:2965` |
| `realtime:hive-watch:<room-64hex>` | `tools/claude-channel.mjs watch` | INSERT `room=eq.<room>` | `tools/claude-channel.mjs:269-272` |
| `realtime:demo-join:<server-id>` | `tools/demo-users.mjs join` | INSERT `server=eq.<id>` | `tools/demo-users.mjs:431-433` |

Notes:
- The app's per-server channel is created in `addServer()` for every joined server
  (`app.js:2526-2555`), so a tab with N servers holds N channels (plus inbox/lobby ones). The app's presence
  key (`me`) is a random 9-char id persisted per server in `localStorage` (`app.js:2529-2530`), not the
  signing uid.
- The app truncates the server id to its first 24 characters for `hive:<...>`; this keeps the wire topic short
  and is the naming both the app and bots rely on (`mcp/hive-mcp.mjs:4724-4725`). MCP row topics use the full
  64-hex id.
- Topic names are arbitrary strings server-side; the `realtime:` prefix is required by Supabase conventions
  and by `RealtimeClient.channel()`'s duplicate detection; the docs' examples all use it.

---

## 4. `phx_join` and the `postgres_changes` configuration

### 4.1 Join push

A join is a normal channel push with `event: "phx_join"`, `ref === join_ref`, and a payload containing
`config` and (optionally) `access_token`. The payload fields Hive uses:

```
payload.config =
{
  broadcast: { ack: false, self: false },
  presence:  { key: <presence key or "">, enabled: <bool> },
  postgres_changes: [ { event, schema, table, filter } , ... ],
  private: false
}
```

`mcp/realtime.mjs:155-166` builds exactly this (see `PG` constant at line 23:
`{ event: "INSERT", schema: "public", table: "messages" }`). The browser library adds default
`broadcast/presence/private` values and computes
`presence.enabled = bindings.presence.length > 0 || config.presence.enabled === true`
(`@supabase/realtime-js@2.118.0/src/phoenix/channelAdapter.ts:138-149` and
`src/RealtimeChannel.ts:422-460`).

Optional fields the server also accepts (documented, not used by Hive): `postgres_changes[].select`
(column subset), `postgres_changes_options` (`wait`, `timeout`), `broadcast.replay`,
`broadcast.replication_ready`, `private: true` for private channels. Hive uses only public channels.

### 4.2 Literal frames — MCP client (vsn 1.0.0, object envelope)

**CAPTURE A — join push, `mcp/realtime.mjs:161-166` (constructed frame; literal output of its
`JSON.stringify`).** Placeholders in `<...>`; filter array is one entry per requested filter:

```json
{"topic":"realtime:hive-rows:<server-id-64hex>","event":"phx_join","ref":"1","join_ref":"1","payload":{"config":{"broadcast":{"ack":false,"self":false},"presence":{"key":"","enabled":false},"postgres_changes":[{"event":"INSERT","schema":"public","table":"messages","filter":"server=eq.<server-id-64hex>"},{"event":"INSERT","schema":"public","table":"messages","filter":"server=eq.<pid-64hex>"}],"private":false},"access_token":"<publishable-key>"}}
```

This exact shape is asserted in `mcp/test.mjs:2883-2887` (`topic`, two `INSERT`/`public`/`messages`
bindings, filters `server=eq.<id>` and `server=eq.<pid>`, `presence.enabled === false`,
`access_token === KEY`) and in `tools/claude-bot.test.mjs:917-919` for the presence-only variant
(`presence.key = "bot-k1"`, `enabled: true`, `postgres_changes: []`).

**CAPTURE B — presence-only join for the app's `hive:` topic, `tools/claude-bot.test.mjs:911,917-919`
(expected frame).** Config generated by `RealtimeTopic.config()` (`mcp/realtime.mjs:155-160`); for a bot:

```json
{"topic":"realtime:hive:<server-id[0..24]>","event":"phx_join","ref":"1","join_ref":"1","payload":{"config":{"broadcast":{"ack":false,"self":false},"presence":{"key":"bot-k1","enabled":true},"postgres_changes":[],"private":false},"access_token":"sb_publishable_test"}}
```

### 4.3 Reconstructed frame — browser app (vsn 2.0.0, array envelope)

**RECONSTRUCTED (not literal in `app.js`): built by `@supabase/realtime-js@2.118.0` from `app.js:775-796`
and the pinned library source; marked as reconstruction on purpose.** `app.js` calls
`sb.channel("hive:" + serverId.slice(0, 24), { config: { presence: { key: me }, broadcast: { self: false } } })`
then `.on("postgres_changes", {...})` twice. The library turns that into:

```json
["1","1","realtime:hive:<server-id[0..24]>","phx_join",{"config":{"broadcast":{"ack":false,"self":false},"presence":{"key":"<device-presence-key>","enabled":true},"postgres_changes":[{"event":"INSERT","schema":"public","table":"messages","filter":"server=eq.<server-id-64hex>"},{"event":"INSERT","schema":"public","table":"messages","filter":"server=eq.<pid-64hex>"}],"private":false},"access_token":"<publishable-key>","version":"realtime-js/2.118.0"}]
```

(`version` is merged into the join payload by the library's auth path
`@supabase/realtime-js@2.118.0/src/RealtimeClient.ts:673-688`; it is informational and the server ignores
unknown payload keys. `presence.enabled` is true because `app.js:782` registers a `presence` binding.
Depending on auth timing, the very first join may omit both `access_token` and `version` and rely on the URL
`apikey`; subsequent joins/rejoins carry them. None of this is visible to `app.js` — the library builds it.)

### 4.4 Join reply

On success the server answers with `phx_reply` whose `payload.response.postgres_changes` is an array of
subscription descriptors with **server-assigned numeric `id`s**, in the order of the requested bindings:

```ts
{ status: "ok" | "error",
  response: { postgres_changes?: [ { id: number, event: string, schema: string, table: string, filter?: string } ] } }
```

**CAPTURE C — join reply, `mcp/fake-realtime.mjs:54-60` (fake server's literal frame; mirrors realtime-js
behavior).**

```json
{"topic":"realtime:hive-rows:<server-id-64hex>","event":"phx_reply","ref":"1","join_ref":"1","payload":{"status":"ok","response":{"postgres_changes":[{"id":1,"event":"INSERT","schema":"public","table":"messages","filter":"server=eq.<server-id-64hex>"},{"id":2,"event":"INSERT","schema":"public","table":"messages","filter":"server=eq.<pid-64hex>"}]}}}
```

Handling requirements extracted from Hive:
- `status: "ok"`; then verify the returned bindings. Hive MCP only checks *count* (`mcp/realtime.mjs:182-187`)
  and drops/reconnects on mismatch. The browser library checks fields `event/schema/table/filter` per index
  and, on mismatch, unsubscribes and reports
  `"mismatch between server and client bindings for postgres changes"`
  (`@supabase/realtime-js@2.118.0/src/RealtimeChannel.ts:498-541`).
- `postgres_changes` may be absent/`undefined` when the channel requested none (`mcp/realtime.mjs:183-187`,
  `fake-realtime.mjs:59`; library treats absence as immediately subscribed).
- Keep the returned ids: they are what later arrives in `payload.ids` on INSERT events. Correlate by index
  (server keeps request order); the fake server also echoes `filter` back, the docs only promise
  `id/event/schema/table`.
- Under vsn 1.0.0 this reply is an object without `join_ref`; match by `topic` + `ref`.
- Join rejection: `status: "error"`, `response.reason` (strings like `"<ErrorCode>: <human message>"`, or
  `"Unknown Error on Channel"`). The server deliberately delays the error reply; do not tight-loop
  (docs "Join errors"). See §9 for the code table and what to retry.

### 4.5 `system` message = database subscription readiness

When the `postgres_changes` extension has attached, the server sends an unsolicited `system` event on the
channel topic (event table says no ref/join_ref needed; servers send `ref: null`):

**CAPTURE D — system ok, `mcp/fake-realtime.mjs:60` (fake server literal).**

```json
{"topic":"realtime:hive-rows:<server-id-64hex>","event":"system","ref":null,"payload":{"extension":"postgres_changes","status":"ok","message":"Subscribed to PostgreSQL","channel":"hive-rows:<server-id-64hex>"}}
```

(The fake computes `channel` as the topic without `realtime:`; the protocol docs' example uses the short
channel name. Treat `channel` as informative only.)

Hive MCP readiness (`mcp/realtime.mjs:172-178, 200-208`):
- Join ok + `postgres_changes` returned → `joined = true`; then mails "live" on `system` with
  `extension === "postgres_changes" && status === "ok"`, or anyway after `readyMs = 5000` (fallback for
  older Realtime servers; `fake-realtime.mjs` has a `noSystem` switch).
- A `system` with `status === "error"` on a `postgres_changes` extension (or before ready) ⇒ drop socket and
  reconnect (with limit classification); after ready, a channel-level server message is just logged
  (the server follows it with `phx_close`, which then drops the socket).
- The browser library doesn't wait for `system`; it treats the join reply as subscription confirmation
  (`@supabase/realtime-js@2.118.0/src/RealtimeChannel.ts:474-484`).

Order observed/assumed: `phx_join` → `phx_reply ok` → `system ok` → rows. Do not deliver rows as "live" until
the join is accepted (and, for catch-up correctness, until `system ok` or the 5 s fallback).

### 4.6 Access token in the join

`payload.access_token` is the Supabase auth token. Hive has no session in the app
(`auth: { persistSession: false, autoRefreshToken: false }`, `app.js:710-712`) and none in MCP, so it is the
**publishable key** (`mcp/realtime.mjs:159, 165`; `hive-mcp.mjs:1977`; asserted in
`mcp/test.mjs:2887`/`claude-bot.test.mjs:919`). If omitted, the server falls back to the connection's
`apikey` (protocol docs).

Rust: send it if you have it; either way auth is satisfied by `apikey` for Hive's public channels. See §7 for
refresh semantics and a caveat about `sb_*` tokens.

---

## 5. Heartbeat and liveness

Hive MCP sends one heartbeat frame every **25 000 ms** on topic `phoenix`
(`mcp/realtime.mjs:26, 102-107`; same interval as realtime-js's default `HEARTBEAT_INTERVAL: 25000`,
`@supabase/realtime-js@2.118.0/src/RealtimeClient.ts:44-49, 818-819`). Protocol docs: send at least every
25 s or the server times the connection out.

**CAPTURE E — heartbeat, `mcp/realtime.mjs:102-107` (constructed frame, literal output).**

```json
{"topic":"phoenix","event":"heartbeat","payload":{},"ref":"3"}
```

**CAPTURE F — heartbeat reply, `mcp/fake-realtime.mjs:61` (fake server literal).**

```json
{"topic":"phoenix","event":"phx_reply","ref":"3","payload":{"status":"ok","response":{}}}
```

Rules Hive enforces:
- Track the ref of the heartbeat you sent. Any `phoenix` / `phx_reply` with that `ref` clears it
  (`mcp/realtime.mjs:112`). Real server replies with `status: "ok"`.
- If the next heartbeat tick finds the previous one still unanswered, **close the socket and reconnect**
  ("no heartbeat reply", `mcp/realtime.mjs:104`; realtime-js behaves the same:
  `@supabase/phoenix@0.4.5/assets/js/phoenix/socket.js:664-714`).
- Heartbeats are independent of channel joins: they are what detects a half-dead socket (a mobile phone
  waking up, a silently dead TCP connection). A stalled *database feed* on a healthy socket is explicitly
  **not** detected by heartbeats — Hive accepts that risk on purpose
  (`docs/reports/2026-11-18-botpush.md:236-238`).
- Heartbeats start when the socket opens; Hive stops the interval when the socket closes (`mcp/realtime.mjs:60-62,
  66-68`).

vsn 2.0.0 form (docs): `[null, "26", "phoenix", "heartbeat", {}]`; the reply is an array with the same `ref`.

---

## 6. `postgres_changes` INSERT — where the row is

### 6.1 Wire payload

The server pushes event `postgres_changes` on the channel topic:

```
payload = {
  ids:   [ <number>, ... ],          // which subscriptions (join-reply ids) this event matches
  data:  {
    schema: "public",
    table:  "messages",
    commit_timestamp: <string>,
    type:   "INSERT" | "UPDATE" | "DELETE" | "*",
    columns: [ { name: <string>, type: <string>, type_modifier?: number, flags?: string[] }, ... ],
    record: { <column>: <value>, ... },        // ← THE NEW ROW lives here
    old_record?: { ... },                       // UPDATE/DELETE only
    errors: <string | null>                     // delivery/decoding error, or null
  }
}
```

- **The row is `payload.data.record`.** Older/alternative shapes used `payload.data.new`; Hive's client reads
  `d.record || d.new` (`mcp/realtime.mjs:210-215`). The browser library maps `record` → callback field `new`
  (and `old_record` → `old`) after type conversion, and calls app callbacks with
  `{ schema, table, commit_timestamp, eventType: type, new, old, errors }`
  (`@supabase/realtime-js@2.118.0/src/RealtimeChannel.ts:1301-1322, 1371-1387`). That is why `app.js:780-781`
  uses `(p) => h.row(p.new)`.
- Hive only asks for `event: "INSERT"` (`mcp/realtime.mjs:23`); `UPDATE`/`DELETE` never arrive on its
  channels. Its row handler additionally drops anything whose `type` is not `INSERT` or whose
  `table` is not `messages` (`mcp/realtime.mjs:213`).
- `columns` gives PG type names (`int8`, `timestamptz`, `text`, …). Hive does not need them: it uses the
  values in `record` as-is. (`realtime-js` uses them to convert strings to numbers/booleans/JSON.)
- `ids` is the correlation key: an incoming INSERT whose `ids` do not include a binding's id must not be
  dispatched to that binding. realtime-js filters on `payload.ids.includes(bindId)`
  (`RealtimeChannel.ts:1273-1282`). Hive MCP skips this check because each of its channels has at most two
  mutually exclusive `server=eq.*` filters — for a Rust client, implementing the check is cheap and correct.
- `errors` non-null (or `record` missing) means the row wasn't delivered. Hive treats that as a "hole": it
  does **not** use the event and instead reads once from PostgREST (`mcp/realtime.mjs:214-216`;
  `mcp/hive-mcp.mjs:2021-2023`).

### 6.2 Literal frames

**CAPTURE G — INSERT event, `mcp/fake-realtime.mjs:70-80` (fake server literal; object envelope, vsn 1.0.0).**
The fake sends `commit_timestamp: new Date().toISOString()` and a `record` whose `created_at` is normalized to
PostgREST style by `realtimeTime()` (`mcp/fake-realtime.mjs:21`); `columns: []` and `errors: null` are
simplifications:

```json
{"topic":"realtime:hive-rows:<server-id-64hex>","event":"postgres_changes","ref":null,"payload":{"ids":[1],"data":{"schema":"public","table":"messages","commit_timestamp":"2026-11-18T10:00:00.123Z","type":"INSERT","columns":[],"record":{"id":42,"server":"<server-id-64hex>","room":"<room-64hex>","iv":"<iv>","ct":"<ct>","created_at":"2026-11-18 10:00:00.123456+00"},"errors":null}}}
```

**RECONSTRUCTED — browser app variant (vsn 2.0.0 array; built by realtime-js, not literal in `app.js`):**

```json
["1",null,"realtime:hive:<server-id[0..24]>","postgres_changes",{"ids":[106243155],"data":{"schema":"public","table":"messages","commit_timestamp":"2026-11-19T00:22:40.877Z","type":"INSERT","columns":[{"name":"id","type":"int8"},{"name":"server","type":"text"},{"name":"room","type":"text"},{"name":"iv","type":"text"},{"name":"ct","type":"text"},{"name":"created_at","type":"timestamptz"}],"record":{"id":46,"server":"<server-id-64hex>","room":"<room-64hex>","iv":"<iv>","ct":"<ct>","created_at":"2026-11-03T09:32:55+00:00"},"errors":null}}]
```

The protocol docs' own example (a full array form, UPDATE) documents the element order and payload:
`[null, null, "realtime:chat-room", "postgres_changes", { ids, data }]`. `join_ref` there is `null`; do not
rely on it for row events.

### 6.3 The row itself

Hive's table (`upstream-hive/setup.sql:10-17`):

| column | type | notes |
|---|---|---|
| `id` | `bigint generated always as identity primary key` | row id; the app's replay cursor |
| `server` | `text` check `^[0-9a-f]{64}$` | 64-hex server id |
| `room` | `text` check `^[0-9a-f]{64}$` | 64-hex channel/inbox room hash |
| `iv` | `text`, length 8–32 | AES-GCM IV (`"e<epoch>:"`/`"c<ver>.<ch>:"` prefixes possible) |
| `ct` | `text`, length 1–12000 | ciphertext / plain-JSON for open channels |
| `created_at` | `timestamptz`, default `now()` | |

Later setup files may add `expires_at` (disappearing messages); `app.js:774` selects
`id,server,room,iv,ct,created_at`; MCP `ROW` is the same (`mcp/hive-mcp.mjs:591`).

Realtime only delivers rows of a table in the `supabase_realtime` publication
(`setup.sql:41-44`), and the row is complete only because the anon role has
`for select ... using (true)` (`setup.sql:30-32`). Without that SELECT policy the event arrives without its
record. Hive's validation of a delivered record (`mcp/hive-mcp.mjs:2012-2020`):
`id` is a positive integer (or ≤18-digit string), `server` ∈ {server id, protected server id},
`room` matches `^[0-9a-f]{64}$`, `iv`/`ct` are non-empty strings, `created_at` parses. Values are otherwise
used untouched; `created_at` is normalized to PostgREST's text form (`tsNorm`, `mcp/hive-mcp.mjs:1966-1974`)
so event rows and read rows sort identically.

Caveats:
- `created_at` formatting differs by producer: the fake server mimics PostgREST
  (`"2026-11-18 10:00:00.123456+00"`); protocol docs show ISO (`"2025-11-19T00:22:40.877Z"`). Parse both;
  trim microseconds, normalize `+00` ↔ `+00:00` ↔ `Z`.
- `id` can exceed JavaScript's safe integer range in theory (bigint). In Rust keep it as `i64`/`u64`
  (`serde_json::Number`), never `f64`.
- Row order on the socket is not guaranteed to match row-id order for events from different commits and is
  not a replacement for the catch-up cursor.

---

## 7. Access token handling

### 7.1 In the join

`payload.access_token = <token>` (`mcp/realtime.mjs:165`). For Hive it is the publishable key because neither
the app nor the MCP server has a Supabase session. If the key is absent, the server uses the connection
`apikey` (protocol docs).

### 7.2 Refreshing on a live channel

The server accepts a channel push `event: "access_token"` with `payload: { access_token }` to rotate the token
without rejoining. No reply on success; on failure the server emits a `system` error and closes the channel
(protocol docs, "Access token refresh").

vsn 2.0.0 form (documented):

```json
["10","1","realtime:my-channel","access_token",{"access_token":"<jwt>"}]
```

vsn 1.0.0 equivalent (object form; **RECONSTRUCTED from the documented payload shape**, not present in Hive
code — Hive never refreshes because its key is static):

```json
{"topic":"realtime:hive:<server-id[0..24]>","event":"access_token","ref":"10","join_ref":"1","payload":{"access_token":"<jwt>"}}
```

Reference implementation in the browser library: on auth change it updates the join payload and, if the
channel is already joined, pushes `access_token` (`@supabase/realtime-js@2.118.0/src/RealtimeClient.ts:673-688`).

### 7.3 Hive's situation (and a caveat for Rust)

- App: `auth: { persistSession: false, autoRefreshToken: false }` (`app.js:710-712`) ⇒ no session; the
  library's `accessToken` callback falls back to the API key
  (`@supabase/supabase-js@2.118.0/src/SupabaseClient.ts:626-628`). No refresh ever needed.
- MCP: static publishable key; no refresh.
- Protocol docs state that access tokens with the `sb_*` prefix are silently ignored by the server. Hive's
  publishable key is `sb_publishable_…`, so the join `access_token` may be ignored and the connection's
  `apikey` query param carries the auth. Hive's own report flags "the access token check for
  postgres_changes with the publishable key" as untested against a live project
  (`docs/reports/2026-11-18-botpush.md:207-211`). For a Rust client this is not a risk: always send
  `apikey` in the URL (required), and treat `access_token` as optional/compatible.
- Never log the full URL: it contains the key (`mcp/realtime.mjs:16`; `tools/bot-presence.mjs:28`).

---

## 8. Presence and broadcast (secondary; not needed for message rows)

### 8.1 Presence

The app's and bots' `hive:` channels enable presence in the join config
(`presence: { key, enabled: true }`). After the join is accepted, the client sends a `presence` push, then
re-sends the latest payload after every reconnect. Hive's payload is the sealed `{iv, ct}` blob (only those
two fields; see `app.js:782-789`, `mcp/realtime.mjs:220-228`).

**CAPTURE H — track, `mcp/realtime.mjs:220-225` + `tools/claude-bot.test.mjs:920-925` (constructed frame,
literal output; asserted "exactly `{iv, ct}`" and `join_ref` = join ref):**

```json
{"topic":"realtime:hive:<server-id[0..24]>","event":"presence","ref":"2","join_ref":"1","payload":{"type":"presence","event":"track","payload":{"iv":"<iv>","ct":"<ct>"}}}
```

**CAPTURE I — untrack, `mcp/realtime.mjs:225-227` (constructed frame):**

```json
{"topic":"realtime:hive:<server-id[0..24]>","event":"presence","ref":"3","join_ref":"1","payload":{"type":"presence","event":"untrack"}}
```

Server replies with `phx_reply status ok` (fake server `mcp/fake-realtime.mjs:63`; Hive's client ignores it).
Server pushes presence state as JSON channel events (documented shapes):

- `presence_state`: `{ "<key>": { "metas": [ { "phx_ref": "...", ...custom } ] }, ... }`
- `presence_diff`: `{ "joins": { ... }, "leaves": { ... } }`

The app consumes these through the library (`ch.presenceState()`), keeps the **last meta** of each key and
expects `{iv, ct}` (`app.js:782-789`, `app.js:9581-9615`). Bots do not need the inbound presence events at
all; `tools/bot-presence.mjs` only tracks/untracks. Re-track after every socket reconnect
(`app.js:792-796` callback on `SUBSCRIBED` re-tracks when it has a payload; `tests` verify this in
`tools/claude-bot.test.mjs:929-938`).

Rust: implement presence only if the client must imitate an app member; it is orthogonal to row sync.

### 8.2 Broadcast (typing/ack)

The app sends `typing` and `ack` broadcasts (`app.js:790-791, 825-829`) and receives them via library
callbacks. Under the app's vsn 2.0.0 these are **binary** frames (kinds 3/4, protocol docs "Binary frames");
under vsn 1.0.0 a broadcast is a normal text JSON frame:

```
{"topic":"realtime:hive:<...>","event":"broadcast","payload":{"type":"broadcast","event":"typing","payload":{"iv":"<iv>","ct":"<ct>"}},"ref":"<ref>","join_ref":"<join_ref>"}   (object form, client→server; RECONSTRUCTED from library payload shape)
```

Decision for Rust: ignore/drop binary frames (`Message::Binary`) unless app-parity typing/receipts are
required; a message-row client never needs broadcasts. If the Rust client joins a topic with vsn 1.0.0 it
will receive JSON broadcast objects and can dispatch them by `payload.event`.

---

## 9. Error events and failure classification

Protocol docs, "Error handling" — errors arrive on four paths. Hive's behaviour is below.

### 9.1 WebSocket close before join

Upgrade refused or connection died pre-handshake. Node/Hive cannot see the HTTP status; it classifies the
close reason text with `LIMIT_RE`
(`/quota|exceed|restrict|too.?many|rate.?limit|limit.?reached|billing|payment|402|429/i`,
`mcp/realtime.mjs:22, 70-74`). A "limited" error raises the minimum reconnect delay to 15 min
(`mcp/realtime.mjs:20, 83-89`). Rust with `tokio-tungstenite` should inspect the HTTP status of a rejected
upgrade (`401` bad key, `402`/`429` project restricted, `5xx`) and map it the same way.

### 9.2 `phx_reply` with `status: "error"` (join refused / push rejected)

Payload: `{"status":"error","response":{"reason":"<ErrorCode>: <message>"}}`
(documented; fake server literal: `{"status":"error","response":{"reason":"Unauthorized"}}`,
`mcp/fake-realtime.mjs:56`). Join errors are the important case:

| Category | Example codes (docs) | Hive action |
|---|---|---|
| Auth — expired | `InvalidJWTExpiration` | refresh token, rejoin |
| Auth — invalid | `MalformedJWT`, `JwtSignatureError`, `Unauthorized` | do not retry blindly |
| Rate limit | `ConnectionRateLimitReached`, `ClientJoinRateLimitReached`, `ChannelRateLimitReached` | back off (Hive treats reason matching `LIMIT_RE` as limited → ≥15 min) |
| Database/pool | `InitializingProjectConnection`, `IncreaseConnectionPool`, `DatabaseLackOfConnections`, `UnableToConnectToProject` | retry with backoff |
| Config | `TopicNameRequired`, `TenantNotFound`, `RealtimeDisabledForTenant`, `RealtimeDisabledForConfiguration` | do not retry |
| Transient | `RealtimeRestarting` | retry with backoff |

Hive MCP's handler: any non-ok join reply drops the whole socket and reconnects with backoff, classifying
the reason text (`mcp/realtime.mjs:193-196`). The protocol docs warn the server already delays join-error
replies, so the client must not hammer joins.

### 9.3 `system` events

Payload: `{ message, status: "ok" | "error" | "timeout", extension, channel }`.

- `extension: "postgres_changes"`, `status: "ok"`, `message: "Subscribed to PostgreSQL"` → subscription live
  (CAPTURE D).
- `extension: "postgres_changes"`, `status: "error"` → subscription problem; per docs it does **not** close
  the channel (Realtime retries some cases every 5–10 s). Hive's MCP, not needing a degraded channel, drops
  and reconnects (`mcp/realtime.mjs:202-207`).
- `extension: "system"`, `status: "error"` → channel-level error; **always followed by `phx_close`** per
  docs. Messages include `"Too many messages per second"`, `"Too many presence messages per second"`,
  `"Client presence rate limit exceeded"`, `"Track message size exceeded"`, `"Token has expired"`,
  `"Server requested disconnect"`, `"Replication connection was not established in time"`. Hive treats it as
  reconnect-worthy when the channel wasn't ready, otherwise logs and lets the following close handle it.

### 9.4 `phx_error` and `phx_close` (server → client channel events)

Documented frames (vsn 2.0.0 arrays; empty payload):

```json
["3","3","realtime:avatar-stack-demo","phx_error",{}]
["3","3","realtime:avatar-stack-demo","phx_close",{}]
```

vsn 1.0.0 object forms are the same with `{"topic":..., "event":"phx_error"|"phx_close", "payload":{}, "ref":"..."}`
(**RECONSTRUCTED**; the V1 server encoder omits `join_ref`).

Meaning and Hive handling:
- `phx_error` — the channel process terminated unexpectedly. Rust: mark the channel down; Hive MCP
  additionally drops the whole socket and reconnects (`mcp/realtime.mjs:199`); realtime-js reports
  `CHANNEL_ERROR` and schedules a rejoin (1 s, 2 s, 5 s, then 10 s) on the same socket.
- `phx_close` — channel closed by the server. Hive MCP drops the socket unless it is leaving on purpose
  (`mcp/realtime.mjs:199`, guard `!this.left && this.sock.ws`); realtime-js reports `CLOSED`.
- Both are often preceded by a `system` error explaining why (rate limit, token, disconnect request); use it
  to decide whether to throttle/refresh before rejoining.

### 9.5 Local failure modes Hive explicitly handles

| Failure | Detection | Hive behaviour |
|---|---|---|
| Heartbeat unanswered | next 25 s tick while ref pending | drop socket, reconnect (`mcp/realtime.mjs:104`) |
| Socket closed/errored | `close` event | channels → down; reconnect with backoff (`mcp/realtime.mjs:65-74`) |
| Join accepted but bindings wrong | count mismatch (MCP) / field mismatch (library) | drop/rejoin; log `"the server didn't take the database subscription"` / "mismatch…" (`mcp/realtime.mjs:182-187`) |
| Event without a usable row | `errors` truthy or no `record` | count a "hole", trigger one REST catch-up read (`mcp/realtime.mjs:214-216`; `mcp/hive-mcp.mjs:2021-2023`) |
| Stalled feed on a live socket | none | accepted limitation; only reconnect re-reads (`docs/reports/2026-11-18-botpush.md:236-238`) |
| Project over quota (402/429) | HTTP status / close reason | >15 min backoff, never poll (`mcp/realtime.mjs:20, 83-89`; test `mcp/test.mjs:2966-2978`) |

---

## 10. Reconnect and catch-up behaviour

Realtime does **not** replay `postgres_changes`. Every client that cannot afford to miss rows must catch up
out-of-band after a (re)connect. Hive has two independent implementations:

### 10.1 MCP socket (`mcp/realtime.mjs`)

- Backoff array: `2, 4, 8, 16, 32, 64, 128, 300` seconds (`BACKOFF`, `mcp/realtime.mjs:19`), capped at the
  last value, **±10 % jitter** (`jitter = 0.1`, `mcp/realtime.mjs:26, 87`).
- A "limited" error (reason matches `LIMIT_RE`) raises the wait to at least **15 min**
  (`LIMITED_MS`, `mcp/realtime.mjs:20, 85`).
- Never before `holdUntil()` — the MCP process's REST brake (402/429) end time (`mcp/realtime.mjs:86`;
  `hive-mcp.mjs:1977`).
- `tries` resets to 0 and `lastError` clears only when a channel goes **live** (`setReady`,
  `mcp/realtime.mjs:172-178`), so a socket that opens but never gets a live subscription keeps backing off.
- On `open`, **all** channels join again (`mcp/realtime.mjs:56-63`); on close, all channels emit `"down"`
  (`mcp/realtime.mjs:65-74`); on join/rejoin, a new `join_ref` is issued.
- `tries`/backoff only advance on failures; `release()` resets `tries = 0` (`mcp/realtime.mjs:116-123`).
- Socket closes when the last channel is released (after letting the leave frame out) or on `stop()`
  (untrack → `phx_leave` → wait 50 ms → close 1000, `mcp/realtime.mjs:116-138`; tested in
  `tools/claude-bot.test.mjs:944-954`).
- Consumers observe `"down" → "live"` transitions and re-run their catch-up: the MCP waits read once from
  PostgREST after the subscription is live again (`mcp/hive-mcp.mjs:1987-1997`, README `mcp/README.md:174-186`).

### 10.2 MCP feed completeness (what "catch up" means for the Rust client)

`mcp/hive-mcp.mjs:1946-2103`:

- Subscriptions are per server: topic `realtime:hive-rows:<id>`, INSERT on `public.messages`, filters
  `server=eq.<id>` + `server=eq.<pid>` (`hive-mcp.mjs:1986`).
- Events land in a bounded per-server buffer (`FEED_ROWS = 1000`, `hive-mcp.mjs:1962`), deduped by row id
  (`feedAdd`, `hive-mcp.mjs:2027-2043`).
- Completeness state is a *live period* plus a **cover** key (`created_at` text key):
  `feed.period` increments on each live transition; a catch-up read made while that same period is live and
  returning fewer than `CATCH_LIMIT = 500` rows (`hive-mcp.mjs:1963`) sets `cover` to the cursor it read from
  (`feedCatchUp`, `hive-mcp.mjs:2069-2081`).
- Catch-up request (`hive-mcp.mjs:2073-2075`):

  ```
  GET <supabaseUrl>/rest/v1/messages
      ?select=id,server,room,iv,ct,created_at
      &server=in.(<server-id>,<pid>)
      &created_at=gt.<cursor>
      &order=created_at.asc,id.asc
      &limit=500
  headers: apikey: <publishable-key>, Content-Type: application/json
  ```

  (`hive-mcp.mjs:579` shows the REST base and header usage; `ROW` at `:591`.) Pages are looped while full.
- A waiter whose cursor is older than the buffer's cover (first wait in this process, after a reconnect, after
  an event without a row) performs exactly that one read, *after* the subscription went live; rows already in
  the buffer are merged/deduped. Rows that arrived on the socket are used as-is, with no request
  (`mcp/README.md:174-180`; test `mcp/test.mjs:2921-2929` asserts "one catch-up read after a reconnect").
- A subscription no wait used for 30 min is closed (`FEED_IDLE_MS`, `hive-mcp.mjs:1964, 1999-2010`).
- Because a Hive reset deletes rows (no INSERT event), the reset counter is re-fetched after each reconnect
  (`hive-mcp.mjs:1988-1992, 641-648`).

### 10.3 Browser app (`app.js`)

- Reconnect delays come from the app option `realtime: { reconnectAfterMs: netReconnectMs }`
  (`app.js:713`); `netReconnectMs` maps attempt `tries` to `[1000, 2000, 5000, 10000, 30000]` then 60 000 ms,
  and never less than the REST-brake remaining time (`app.js:765-770`).
- Channel-level joins are retried by the library: on join error/timeout/phx_error it rejoins the channel after
  1 s, 2 s, 5 s, then 10 s (`rejoinAfterMs`, `@supabase/phoenix@0.4.5/assets/js/phoenix/socket.js:133-139,
  .../channel.js:46-88`); on a new socket every channel rejoins immediately (socket `onOpen` → `rejoin()` for
  errored channels; library `RealtimeChannel.subscribe`, `.../src/RealtimeChannel.ts:422-496`).
- Status callback (`app.js:792-796`) mirrors the library states `SUBSCRIBED`, `TIMED_OUT`, `CLOSED`,
  `CHANNEL_ERROR`; the UI shows "connected" / "reconnecting…" / "connecting…"
  (`app.js:11429-11439`). Only `SUBSCRIBED` triggers catch-up (`connStatus`, `app.js:14139-14144`).
- On `SUBSCRIBED`, the app runs `catchUp(s)` (messages + settings log) and `catchUpThreads(s)`, then re-asks
  receipts (`askAcks`, re-sends its own read receipts — `app.js:14135-14142`).
- Catch-up reads are **by row id**, never `created_at` (`app.js:799-812, 9530-9548`):
  `GET /rest/v1/messages?select=id,server,room,iv,ct,created_at&room=eq.<room>&id=gt.<lastId>&order=id.asc&limit=1000`
  (`PAGE = 1000`, `HISTORY = 200`, `app.js:47-49`).
- **Cursor invariant**: the per-channel cursor (`box.lastId`) advances only in catch-up/history reads, never
  on live rows (`app.js:9531-9533`), so a live row arriving right after a reconnect cannot make catch-up skip
  rows before it.
- Catch-ups on focus/visibility/online happen only when something may have been missed: network online, socket
  not `SUBSCRIBED`, tab hidden ≥20 s, or last catch-up >2 min; coalesced to at most one per 3 s
  (`app.js:9550-9570, 30961-30970, 13861`).

### 10.4 Rust rules distilled

1. Treat "join accepted + (`system ok` or 5 s)" as **live**; only then run the catch-up read.
2. Keep a durable per-scope cursor (MCP: `created_at` text + row id tiebreak; app: row id). Rows seen live
   must **not** advance it.
3. On every down→live transition, run exactly one catch-up read from the last acknowledged cursor, merge +
   dedupe by row id, then resume live delivery.
4. If an event arrives with `errors != null` or without `record`, mark the buffer incomplete and do one
   catch-up read from the cursor (Hive calls these "holes").
5. Backoff as in §10.1; do not poll while down; classify 402/429/rate limits into a long wait.
6. A socket open without a live subscription is still a failure — keep backing off.

---

## 11. End-to-end wire trace (vsn 1.0.0, Hive MCP semantics)

```
client                                                        server
  |--- WS GET wss://<ref>.supabase.co/realtime/v1/websocket?apikey=KEY&vsn=1.0.0 -->
  |<-- 101 Switching Protocols ----------------------------------------------------
  |--- {"topic":"realtime:hive-rows:<sid>","event":"phx_join","ref":"1","join_ref":"1",
  |     "payload":{"config":{"broadcast":{"ack":false,"self":false},
  |     "presence":{"key":"","enabled":false},
  |     "postgres_changes":[{"event":"INSERT","schema":"public","table":"messages",
  |     "filter":"server=eq.<sid>"}, ...],"private":false},
  |     "access_token":"KEY"}} ------------------------------------------------->
  |<-- {"topic":"realtime:hive-rows:<sid>","event":"phx_reply","ref":"1","join_ref":"1",
  |     "payload":{"status":"ok","response":{"postgres_changes":[{"id":1,...}]}}} --
  |<-- {"topic":"realtime:hive-rows:<sid>","event":"system","ref":null,
  |     "payload":{"extension":"postgres_changes","status":"ok",
  |                "message":"Subscribed to PostgreSQL","channel":"hive-rows:<sid>"}} -
  |            ... read missed rows via PostgREST since cursor (now that live) ...
  |--- {"topic":"phoenix","event":"heartbeat","payload":{},"ref":"2"} --------------->
  |<-- {"topic":"phoenix","event":"phx_reply","ref":"2","payload":{"status":"ok","response":{}}}
  |<-- {"topic":"realtime:hive-rows:<sid>","event":"postgres_changes","ref":null,
  |     "payload":{"ids":[1],"data":{"schema":"public","table":"messages",
  |     "type":"INSERT","record":{...},"errors":null, ...}}} ----------------------
  |            ... on close / stale heartbeat / error: mark down, backoff, redo from join ...
  |--- {"topic":"realtime:hive-rows:<sid>","event":"phx_leave","payload":{},
  |     "ref":"9","join_ref":"1"} ------------------------------------------------->
  |<-- {"topic":"realtime:hive-rows:<sid>","event":"phx_reply","ref":"9", ...}
  |--- WS Close 1000 --------------------------------------------------------------
```

---

## 12. Numbered checklist — implement in Rust with `tokio-tungstenite`

### A. Configuration and connection

1. **Config**: `supabase_url` (e.g. `https://<ref>.supabase.co`), `publishable_key`, optional label. Trim
   trailing `/`. Never log the final URL (it contains the key).
2. **Build the endpoint**: replace leading `http` with `ws` on the base URL, append
   `/realtime/v1/websocket`, then query `apikey=<percent-encoded key>&vsn=1.0.0`. Use `url::Url` +
   `percent-encoding` rather than string concatenation.
3. **Connect** with `tokio_tungstenite::connect_async` (TLS via `rustls` or `native-tls`); request no
   subprotocol. Treat `Error::Http(status)` distinctly: 401 = bad key (don't loop), 402/429 = quota/brake
   (long wait), 5xx = retry. Treat a TCP/TLS failure as offline → backoff.
4. **One socket per (url, key)**; multiplex channels in a `HashMap<String /*wire topic*/, Channel>`. Reuse
   it for every server/channel in the process, like `sharedSocket` (`mcp/realtime.mjs:241-251`).

### B. Framing

5. **Ref allocator**: one socket-wide `u64` (or `AtomicU64`); `ref` and `join_ref` are decimal strings. Each
   push takes a fresh `ref`; `join_ref` is the ref of that channel's *current* `phx_join` and is copied into
   every channel push (presence, leave, access_token).
6. **Encoder (vsn 1.0.0)**: JSON object `{topic, event, payload, ref, join_ref?}`; omit `join_ref` for
   heartbeats; include it on all channel pushes. Send text frames only.
7. **Tolerant decoder**: accept both vsn shapes — object (`join_ref` optional) and 5-element array
   `[join_ref, ref, topic, event, payload]` — e.g. `#[serde(untagged)] enum Frame`. Also accept a numeric
   `ref` (coerce to string). Ignore unknown events. Drop/handle binary frames explicitly (`tokio_tungstenite`
   may hand you `Message::Binary` only for vsn 2.0.0 broadcasts).
8. **Ping/Pong**: answer WebSocket pings (tungstenite queues Pong automatically; keep polling the stream).
   Do not confuse WS ping/pong with Phoenix `heartbeat`.

### C. Channels and joins

9. **Desired subscriptions**: represent each channel as `{ wire_topic, config, bindings: Vec<Binding>, state,
   server_binding_ids: Vec<i64>, tracked: Option<Value> }`. `Binding = { event: "INSERT", schema:"public",
   table:"messages", filter:"server=eq.<hex>" }`.
10. **On WS open**: start the 25 s heartbeat timer; for each desired channel send exactly one `phx_join`
    (all channels at once is fine; Hive joins each as soon as it is requested — `mcp/realtime.mjs:56-63`).
11. **Join payload**: `{"config":{"broadcast":{"ack":false,"self":false},"presence":{"key":"","enabled":false},
    "postgres_changes":[{"event":"INSERT","schema":"public","table":"messages","filter":"server=eq.<id>"}, …],
    "private":false},"access_token":"<key>"}`. For app-parity presence channels set `presence.enabled=true`
    and a key, and leave `postgres_changes` empty.
12. **Handle the join reply**: match `topic` + `ref` (do **not** require `join_ref` on vsn 1.0.0). On
    `status:"ok"` capture `response.postgres_changes` ids in order; if bindings were requested and the array
    is missing or length differs → join failed: drop/reconnect (log "server didn't take the database
    subscription"). On `status:"error"` classify `response.reason` (§9.2) and drop/reconnect with backoff.
13. **Readiness**: wait for the `system` event with `extension:"postgres_changes"`, `status:"ok"`
    (`"Subscribed to PostgreSQL"`) or a 5 s fallback timer after the join reply; then mark the channel
    **live** and emit a `live` transition (consumers run catch-up on it). Reset the socket backoff counters
    on the first live channel (Hive resets on `setReady`, `mcp/realtime.mjs:172-178`).
14. **Rejoin**: on socket (re)open, re-send `phx_join` for every channel that should be live; on
    `phx_error`/`phx_close`/`system error`/join failure, mark the channel down. Hive MCP's conservative
    policy is to drop the whole socket and reconnect on `phx_error`/`phx_close`; a finer client may rejoin
    just that channel (browser library does).

### D. Heartbeat

15. Tick every 25 000 ms while the socket is open (measure from open; Hive sends on a fixed interval).
16. Each tick: if the previous heartbeat ref is still outstanding → declare the socket dead, close it and
    reconnect (do not wait for the WS layer). Otherwise send
    `{"topic":"phoenix","event":"heartbeat","payload":{},"ref":"<fresh>"}` and remember the ref.
17. Clear the pending ref when a `phoenix`/`phx_reply` with that ref arrives (check `payload.status == "ok"`,
    log otherwise). Restart the interval after each reply (realtime-js does; Hive uses a fixed interval —
    either is acceptable; keep the 25 s send cadence).

### E. Row delivery

18. **Filter incoming events**: only `event == "postgres_changes"`; only topics of joined channels; only
    `payload.data.type == "INSERT"` (fall back to `payload.data.eventType` for older shapes) and
    `payload.data.table == "messages"`. Ignore everything else.
19. **Correlate binding ids**: intersect `payload.ids` with the joined channel's server-assigned ids; if the
    intersection is empty, drop the event. (Hive MCP omits this check; the browser library implements it —
    do it in Rust.)
20. **Extract the row** from `payload.data.record` (fallback `payload.data.new` for compatibility). If
    `payload.data.errors` is non-null/non-empty or no record exists: count a hole and schedule one catch-up
    read (§10.4); do not deliver.
21. **Validate/normalize** the row: `id` positive integer (parse as `i64`/`u64`, never `f64`); `server`
    64-hex and equal to the subscribed server/protected id; `room` 64-hex; `iv`/`ct` non-empty strings;
    `created_at` parseable (accept `"YYYY-MM-DD HH:MM:SS[.ffffff]±HH:MM"` and RFC 3339; normalize to a
    comparable UTC key with microseconds, e.g. `…Z`). Keep any extra columns (`expires_at`).
22. **Dedupe** by row id per scope (map/set), and do not advance the catch-up cursor from live rows. Deliver
    rows to consumers in a channel/mpsc that never blocks the socket reader.

### F. Catch-up (the only way not to miss rows)

23. Keep a per-scope durable cursor: Hive MCP uses the normalized `created_at` text (plus id tiebreak); the
    app uses the row id. Pick the app's `id` cursor if you only need one server's rows (simplest and exact:
    bigint identity is insertion-ordered); pick MCP's `created_at`+id model if you follow its feed design.
24. On a `live` transition, run exactly one catch-up read via PostgREST:
    `GET {url}/rest/v1/messages?select=id,server,room,iv,ct,created_at&server=in.(<id>,<pid>)&created_at=gt.<cursor>&order=created_at.asc,id.asc&limit=500`
    (or `room=eq.<hex>&id=gt.<lastId>&order=id.asc&limit=1000` for one channel) with header
    `apikey: <key>`; loop while a full page comes back; merge + dedupe into the buffer; then mark the scope
    complete. Only a read made while the subscription is live may mark completeness.
25. Honor the REST brake/backoff: on 402/429 pause reads and don't reconnect the socket before the brake
    ends (Hive `holdUntil`, `mcp/realtime.mjs:86`). Do not fall back to polling: an idle client, a healthy
    wait and a reconnected client make exactly **zero** requests while nothing happens except the single
    catch-up.

### G. Presence / broadcast (only for app parity)

26. Presence: after join ok, send `{"topic":..., "event":"presence","ref":..., "join_ref":..., "payload":
    {"type":"presence","event":"track","payload":<map>}}`; re-send after every reconnect; untrack before
    leave; optional decode of `presence_state`/`presence_diff` JSON events.
27. Broadcast: if you keep vsn 1.0.0, send/receive plain JSON `broadcast` events; if you switch to vsn 2.0.0,
    skip binary frames or decode kinds 3/4. Not needed for message rows.

### H. Errors, reconnect, shutdown

28. Classify every down path: heartbeat timeout, WS close/error, join refused, `phx_error`, `phx_close`,
    `system error`, catch-up failure. Record `{why, at, limited}` for observability/backoff.
29. **Backoff**: 2, 4, 8, 16, 32, 64, 128, 300 s; ±10 % jitter; ≥15 min for limited/quota errors; not before
    the REST brake ends; reset only when a channel goes live. Never a tight join loop (server delays join
    error replies).
30. On the new socket, re-join every desired channel with a new `join_ref`, re-arm the heartbeat, and emit
    `down`→`live` transitions so consumers catch up exactly once.
31. **Shutdown**: untrack presence if tracked, send `phx_leave` per joined channel (`payload: {}`), wait
    briefly (~50 ms) so the frame leaves, then `Close(1000)`; cancel all timers and join tasks; ensure no
    reconnect fires afterwards. `release()` closes the socket when the last channel is gone
    (`mcp/realtime.mjs:116-138`).

### I. Tests and acceptance

32. Mock-server tests mirroring Hive's (a `fake-realtime` equivalent): assert the exact URL string
    (`.test.mjs` pattern: `/realtime/v1/websocket?apikey=…&vsn=1.0.0`), join body fields/filters/access_token,
    join reply ids retained, `system ok` → live, heartbeat request/reply and silent-heartbeat reconnect,
    dropped-socket reconnect, refused-join no-op-then-retry, INSERT dispatched once with the row, binding-id
    mismatch dropped, duplicate INSERT deduped, untrack + leave + close order.
33. Integration (against a real Supabase project, not possible in this repo snapshot): verify the join reply
    ids, the record's exact `created_at` format, whether `access_token = sb_publishable_*` is accepted or
    ignored in favour of `apikey`, and how a restricted project refuses the upgrade (HTTP status vs close
    reason). `docs/reports/2026-11-18-botpush.md:207-211` explicitly lists these as untested.
34. Failure-mode tests: 402/429 during handshake and during REST catch-up; no polling while waiting; cursor
    never advanced by live rows; catch-up after a simulated "event without record".
35. Keep logs secret-free: log label + reason + backoff, never the endpoint URL or key
    (`mcp/realtime.mjs:16`).

---

## 13. Capture-point index (where each literal came from)

| # | Frame | Source | Kind |
|---|---|---|---|
| A | `phx_join` (rows channel) | `mcp/realtime.mjs:155-166`; assertions `mcp/test.mjs:2883-2887` | constructed by Hive code (literal `JSON.stringify` output) |
| B | `phx_join` (presence-only, bot) | `tools/bot-presence.mjs:83-88`; `tools/claude-bot.test.mjs:917-919` | constructed; test asserts field-by-field |
| C | join reply with `postgres_changes` ids | `mcp/fake-realtime.mjs:54-60` | fake server literal |
| D | `system` "Subscribed to PostgreSQL" | `mcp/fake-realtime.mjs:60` | fake server literal |
| E | heartbeat request | `mcp/realtime.mjs:102-107` | constructed literal |
| F | heartbeat reply | `mcp/fake-realtime.mjs:61` | fake server literal |
| G | `postgres_changes` INSERT | `mcp/fake-realtime.mjs:70-80` | fake server literal |
| H | presence `track` | `mcp/realtime.mjs:220-225`; `tools/claude-bot.test.mjs:920-925` | constructed; test asserts exact `{iv, ct}` |
| I | presence `untrack` | `mcp/realtime.mjs:225-227`; `tools/claude-bot.test.mjs:944-948` | constructed |
| — | `phx_leave` + reply | `mcp/realtime.mjs:230-236`; `mcp/fake-realtime.mjs:62`; test `tools/claude-bot.test.mjs:949-954` | constructed / fake literal |
| — | join refused | `mcp/fake-realtime.mjs:56`; test `tools/claude-bot.test.mjs:939-943` | fake literal |
| — | app join / app INSERT (vsn 2.0.0 arrays) | `@supabase/realtime-js@2.118.0` (`RealtimeChannel.ts`, `RealtimeClient.ts`), app inputs `app.js:775-796` | **reconstructed** (library-built, not in Hive source) |
| — | `phx_error` / `phx_close` / `system error` / `access_token` refresh | protocol docs 2026-12-03 | documented shapes; Hive code only reacts to events (`mcp/realtime.mjs:199-208`) |

External references used for the HTTP/WebSocket layer:
`@supabase/supabase-js@2.118.0` (`src/SupabaseClient.ts`, pinned by `upstream-hive/index.html:17`),
`@supabase/realtime-js@2.118.0` (`src/RealtimeClient.ts`, `src/RealtimeChannel.ts`,
`src/lib/constants.ts`, `src/lib/serializer.ts`), `@supabase/phoenix@0.4.5`
(`assets/js/phoenix/{socket,channel,serializer,timer}.js`), and the Supabase Realtime protocol docs
(<https://supabase.com/docs/guides/realtime/protocol>, updated 2026-12-03).

## 14. Deliberate omissions / open questions

- Hive's `mcp/realtime.mjs` ignores UPDATE/DELETE, presence diffs and broadcasts on the `hive-rows:` topics;
  they are deliberately out of scope for row waits (`mcp/realtime.mjs:218`).
- RLS/publication requirements are SQL-side (`setup.sql`); a Rust client only reads Realtime + PostgREST.
- The server's exact heartbeat timeout, exact close codes for quota/restriction, and the real record
  `created_at` format are not observable in this repo (no real-project capture); see §12.33.
