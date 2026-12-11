# Presence, typing and read receipts — the live (non-row) half of Hive

Mapping date: 2026-12-11. Source studied read-only: `upstream-hive/app.js` (31,537 lines), with
`upstream-hive/mcp/realtime.mjs` (251 lines), `upstream-hive/mcp/hive-mcp.mjs` (4,861 lines),
`upstream-hive/tools/bot-presence.mjs` (154 lines), `upstream-hive/mcp/test.mjs` and
`upstream-hive/tools/claude-bot.test.mjs`. No state was changed; nothing under `upstream-hive/` was written.

This is the deep-dive companion to `docs/map/protocol.md` §5.8/§7 (where the payloads are introduced),
`docs/map/crypto.md` §3.4-3.5 (sealing/AADs) and `docs/map/state-sync.md` (the per-server JS state). Read
those first for transport, crypto and the settings log; this file pins the parts those docs leave out or
state imprecisely: the presence signature algorithm, the status/idle machine, "who is shown online", the
typing and ack timers/batches, and the full receipt + seen-head model.

**Three different things travel on the same Realtime channel** (`hive:<server id[0:24]>`):

| Thing | Wire mechanism | Sealed with | Signed? | Stored? |
|---|---|---|---|---|
| presence | Realtime **presence** state (`track`/`untrack` metas `{iv, ct}`) | server key, AAD `"presence:"+server_id` | **yes** (ECDSA P-256, room literal `"presence"`) | no (socket lifetime) |
| typing | Realtime **broadcast** event `"typing"`, payload `{iv, ct}` | server key, AAD `"typing:"+server_id` | no | no |
| acks (delivered/read/want) | Realtime **broadcast** event `"ack"`, payload `{iv, ct}` | server key, AAD `"ack:"+server_id` | no | no, except the local seen store `hive-seen-<server>` |

Consequence, stated clearly in the source comments: presence is anti-impersonation, typing and acks are
not. Anyone holding the current server key (i.e. any member of the protected server, or anybody with the
secret link) can forge typing indicators and delivery/read acks, and can replay a captured presence payload
for up to 40 minutes (`upstream-hive/app.js:672-677`, `9586-9606`; summarized in `docs/map/crypto.md:1061-1062`).

---

## 0. Headline findings (read this if nothing else)

1. **Presence is a Realtime presence state, not a row.** The channel is `"hive:" + serverId.slice(0,24)`
   (`app.js:778`), one per joined server, joined with `config.presence = {key, enabled:true}` and
   `config.broadcast = {ack:false, self:false}`. `track {iv,ct}` carries a sealed, *signed* payload; the
   server's presence state is the roster of who is online.
2. **The presence payload is signed as an event with the room literal `"presence"`**:
   `{n, s, idle, st, cs?, v:2, nc, ts, pk, sig}`, `sig = ECDSA-P256-SHA256(canon(payload without sig) + "|" +
   serverId + "|presence")`. Verification is `presenceSigOk` (`app.js:681-698`). Accept window
   **PRES_FRESH = 40 min** (`app.js:678`), re-sign interval **PRES_RESIGN = 10 min** (`app.js:675`, `678`,
   re-sign loop `app.js:14751`). Unsigned (pre-signing apps) still counts for *people*; a bot's (AI
   member's) presence counts **only** signed; once a uid's presence arrived signed, later unsigned claims
   for it are ignored (`app.js:9586-9606`).
3. **The presence key passed to Realtime is *not* the uid.** `addServer` passes the legacy random
   per-server sender id (`store["hive-me-<server id>"]`, `rand(9)` = 12 b64u chars) into
   `supabaseConn` (`app.js:2529-2530`, `2555`, `govInit` `2844-2847` keeps the old id as `s.lme`), and
   `presence: {key: me}` uses that value (`app.js:778`). Identity comes from the signed payload's `s`
   (the 22-char uid). This corrects `docs/map/protocol.md:976` ("presence keys are the uid"). Bots use a
   random `bot-…` key per run (`tools/bot-presence.mjs:105`). The app dedupes people by payload uid, so
   any opaque per-connection key works for a native client.
4. **Status states on the wire are `online` / `idle` / `dnd` only** (`STATUSES`, `app.js:14588`; `invisible`
   = untrack, never sent). `idle` is the bool equal to `st == "idle"` (kept for older clients);
   `cs` is `{t, e, until}` custom status. `online` becomes `idle` after 10 min without input
   (`IDLE_MS`, `app.js:14733-14735`), re-checked every 30 s (`app.js:15718`).
5. **Typing is a 3 s-throttled broadcast, 5 s visible on the other end** (`app.js:9625-9632`,
   `9616-9624`), sealed only. Payload `{n, s, c}`; `c` is the channel id, so the client filters the
   indicator by open channel. There is a per-user setting `prefs.chat.typing`, default on.
6. **Receipts have two modes, server-wide**: `delivered` (default) and `read`; view-once mode forces
   `read` (`receiptsMode`, `app.js:13908`; setting event `{k:"server-setting",key:"receipts",value}`,
   `app.js:13890-13906`). Acks are batched broadcasts: delivered every 1.5 s, read every 0.5 s
   (`ACK_DLV_MS`/`ACK_READ_MS`, `app.js:14148`), at most 200 ids per broadcast, 1,000 per flush.
   Read acks are only sent in `read` servers, only for messages on screen in a focused (or 2 s-dwelt,
   visible) window (`READ_DWELL = 2000`, `app.js:14246`), once per message per session.
7. **Acks are live-only.** "Who has read how far" survives a reload only because each app keeps its own
   positions in localStorage **`hive-seen-<server id>`** (`{channelOrThreadKey: {uid: [message id,
   seen at ms, name]}}`, `app.js:14314-14343`) and re-sends them as read acks when someone comes online
   (`seenReack`, `app.js:14528-14538`; triggered from `onPresence` `9611`, `connStatus` `14142`, and
   `{k:"want"}` answers `14224`). There is no database table for receipts.
8. **The seen store also feeds the "seen heads"** (little avatars under the last message each person read),
   together with signed rows: a reaction implies they saw that message, a reply implies they read up to it,
   and view-once mode adds signed DB rows `{k:"seen", ids, exp}` (`app.js:19684-19706`,
   `19781-19820`). Positions are merged in `seenKnown` (`14381`) and placed by `seenPlaces` (`14403`).

---

## 1. Transport: topic, join config, frames

### 1.1 The channel

`upstream-hive/app.js:775-796`:

```js
const ch = sb.channel("hive:" + serverId.slice(0, 24), { config: { presence: { key: me }, broadcast: { self: false } } });
ch.on("postgres_changes", { event: "INSERT", schema: "public", table: "messages", filter: "server=eq." + serverId }, (p) => h.row(p.new))
  .on("presence", { event: "sync" }, () => {                      // app.js:782-789
      const list = [];
      for (const [key, metas] of Object.entries(ch.presenceState())) {
        const m = metas[metas.length - 1];                        // last meta per connection key
        if (m && m.iv && m.ct) list.push({ key, iv: m.iv, ct: m.ct });
      }
      h.presence(list);                                           // -> onPresence(s, list)
    })
  .on("broadcast", { event: "typing" }, ({ payload }) => h.typing(payload))   // app.js:790
  .on("broadcast", { event: "ack" }, ({ payload }) => h.ack && h.ack(payload)) // app.js:791
  .subscribe((status) => { live = status === "SUBSCRIBED"; h.status(status); if (live && tracked) ch.track(tracked).catch(() => {}); });
```

* Topic (wire): `"realtime:hive:" + serverId[0:24]` — the `realtime:` prefix is the Phoenix convention
  (`mcp/realtime.mjs:42`, `79`, `157`; `mcp/realtime.mjs:34` builds the socket URL
  `<url>/realtime/v1/websocket?apikey=<anon key>&vsn=1.0.0`).
* It is **one channel per joined server**, created in `addServer` for every saved server, not just the
  open one (`app.js:2526-2568`, `2555`); presence therefore runs in all of a user's servers at once.
* The channel also carries the message-row `postgres_changes` INSERT subscription (filter
  `server=eq.<server id>`, plus `server=eq.<pid>` for a protected server, `app.js:779-781`). Presence,
  typing and acks ride next to it; a native client must not join a separate topic for them.
* **Envelope version note.** The frames below are the **vsn 1.0.0 object envelope** (5 fields), which is what
  `mcp/realtime.mjs` speaks and what a Rust client should request
  (`…/realtime/v1/websocket?apikey=…&vsn=1.0.0`). The browser app's `@supabase/realtime-js@2.118.0` defaults
  to **vsn 2.0.0**: its text frames are 5-element JSON arrays (`[join_ref, ref, topic, event, payload]`) and
  its typing/ack **broadcasts are binary USER_BROADCAST frames**, not JSON text. The sealed payloads are
  identical in both; only the envelope/transport encoding differs. The transport-level detail (captured and
  reconstructed frames, version negotiation, binary kinds 3/4) lives in `docs/map/realtime-wire.md`
  §2.2-2.3, §4.3 and §8.2 — follow that doc for the socket layer and use this one for the payload semantics.
  A Rust client on vsn 1.0.0 sends/receives these payloads as JSON objects; whether the server bridges a v1
  subscriber to a v2 app's binary broadcasts is worth one live check before promising app-parity typing
  (message rows are unaffected).

### 1.2 Join frame (exact, from the Phoenix client upstream emulates)

`mcp/realtime.mjs:155-166`; the app gets the same shape from `supabase-js` (vsn 1.0.0 object form; the app's
actual vsn 2.0.0 join is a JSON array, see the envelope note in §1.1 and `realtime-wire.md` §4.3):

```json
{
  "topic": "realtime:hive:9a1f2b3c4d5e6f708192a3b4",
  "event": "phx_join",
  "ref": "1",
  "join_ref": "1",
  "payload": {
    "config": {
      "broadcast": { "ack": false, "self": false },
      "presence": { "key": "<presence key>", "enabled": true },
      "postgres_changes": [
        { "event": "INSERT", "schema": "public", "table": "messages", "filter": "server=eq.<64-hex server id>" }
      ],
      "private": false
    },
    "access_token": "<supabase publishable/anon key>"
  }
}
```

(`serverId.slice(0,24)` = e.g. `9a1f2b3c4d5e6f708192a3b4`; the full id is 64 hex.) The join is accepted
with `phx_reply {status:"ok"}`; with `postgres_changes` filters the database subscription is additionally
confirmed by `system {extension:"postgres_changes", status:"ok", message:"Subscribed to PostgreSQL"}`
(`mcp/realtime.mjs:200-208`, `mcp/fake-realtime.mjs:54-60`). Heartbeat: Phoenix topic `"phoenix"`, event
`"heartbeat"`, payload `{}`, every **25 s** (`mcp/realtime.mjs:102-107`, `26`); an unanswered heartbeat
means a dead socket. Reconnect backoff 2 s→5 min (+jitter), ≥15 min on project quota errors
(`mcp/realtime.mjs:19-22`); `app.js` uses `netReconnectMs` (`app.js:767-770`).

### 1.3 Frames the client sends (vsn 1.0.0 object envelope — what a Rust client should use)

Below: presence track (sent after the join reply; `mcp/realtime.mjs:220-229`, asserted byte-for-byte in
`tools/claude-bot.test.mjs:920-921`):

```json
{ "topic": "realtime:hive:9a1f2b3c4d5e6f708192a3b4", "event": "presence",
  "ref": "2", "join_ref": "1",
  "payload": { "type": "presence", "event": "track", "payload": { "iv": "<b64u>", "ct": "<b64u>" } } }
```

Presence untrack (`invisible`, lost key, leave):

```json
{ "topic": "realtime:hive:9a1f2b3c4d5e6f708192a3b4", "event": "presence",
  "ref": "3", "join_ref": "1",
  "payload": { "type": "presence", "event": "untrack" } }
```

Typing broadcast (`app.js:825`; `ch.send({type:"broadcast", event:"typing", payload:{iv,ct}})`, realtime-js
wraps it — the server-side shape is `event:"broadcast"` with a typed payload):

```json
{ "topic": "realtime:hive:9a1f2b3c4d5e6f708192a3b4", "event": "broadcast",
  "ref": "4", "join_ref": "1",
  "payload": { "type": "broadcast", "event": "typing", "payload": { "iv": "<b64u>", "ct": "<b64u>" } } }
```

Ack broadcast: identical with `"event": "ack"` (`app.js:828`). Both are fire-and-forget (`self:false`, the
sender does not receive its own); `supabaseConn.ack` returns `false` when the channel is not joined, and
the caller re-sends later (`app.js:826-828`, `14159-14172`).

Presence re-track after every reconnect: the subscribe callback re-`track`s the last tracked `{iv,ct}`
(`app.js:792-796`; the same for bots, `mcp/realtime.mjs:229`, `tools/bot-presence.mjs:65-81`). Leave:
`untrack` then `phx_leave` then close (`mcp/realtime.mjs:230-238`).

### 1.4 Frames the client receives

| Wire event | Payload (aggregated by the client library) | App handler ||---|---|---|
| `presence_state` (on join) / `presence_diff` (join/leave/update) | per presence key: metas (each `{iv, ct, phx_ref}`); realtime-js merges them and fires `"presence" {event:"sync"}` | `app.js:782-789` → `onPresence` |
| `broadcast` event `"typing"` | the sealed envelope `{iv, ct}` | `app.js:790` → `onTyping` |
| `broadcast` event `"ack"` | the sealed envelope `{iv, ct}` | `app.js:791` → `onAck` |
| `postgres_changes` INSERT | row record | `app.js:779` → `handleRow` |
| `phx_reply` / `system` / `phx_error` / `phx_close` | join ack / subscription ack / channel down | `app.js:792-796`; docs `protocol.md` §4.7 |

The app **rebuilds the whole member list on each sync** (the library hands it the merged state; the code
takes `metas[last]` per connection key). A native client should keep `presence_state` as the base, apply
`presence_diff` joins/leaves, and recompute the projection on every change — not try to incrementally patch
`members[]`.

Demo-mode note (only `?demo`, no real backend): the same interface is emulated over a BroadcastChannel with
`{type:"here", key, iv, ct}` announced every 8 s, peers expiring after 20 s, plus `{type:"typing",payload}`,
`{type:"ack",payload}`, `{type:"bye",key}` (`app.js:894-952`). It is useful as a state-machine fixture for
tests, not as a wire reference.

### 1.5 Connection status strings

`subscribe` statuses reach `connStatus` (`app.js:14139-14144`) and are stored in `s.status`; the UI maps
`SUBSCRIBED`→connected, `CHANNEL_ERROR|TIMED_OUT|CLOSED`→reconnecting, else connecting
(`renderStatus`, `app.js:11429-11439`). On `SUBSCRIBED`: catch-up reads, then `askAcks(s)` and
`seenReack(s, 1000, 300)` (`app.js:14142`) — see §7.4/§8.7.

### 1.6 Which servers are tracked, and when

| Event | What happens | Code |
|---|---|---|
| server loaded (`addServer`, after the settings log) | `trackMe(s)` — presence sealed with the current key | `app.js:2565` |
| protected server's key version changed | `trackMe(s)` again (presence under the new key) | `app.js:4689-4692` |
| status or custom status changed | `retrackAll()` (every server) | `app.js:14743`, `14750`, `14818` |
| 30 s tick | auto-idle re-check; per-server re-sign if `now - trackedAt >= PRES_RESIGN` and `s.ready` | `app.js:14745-14752`, `15718` |
| socket re-subscribed | re-`track` the last `{iv,ct}` | `app.js:792-796` |
| tab visible again after ≥20 s hidden | `trackMe` every server (a phone's socket may have dropped the presence) | `app.js:30965-30968` |
| invisible | `untrack()` and never track | `app.js:9575` |
| sealing impossible (no current key) | `untrack()` (do not keep a stale presence) | `app.js:9578` |
| server left | channel closed with the server | `app.js:2608-2612` |

The initial track happens after the settings log is loaded (`addServer` sets `s.ready` then calls
`trackMe`, `app.js:2564-2565`); a status change before that can still publish early through
`retrackAll`, which has no `s.ready` gate (`app.js:14743`). Presence is not re-sent on ordinary hide/show
(the comment at `app.js:30965-30966` says hiding used to spam every server); only a ≥20 s absence does.

---

## 2. Sealing live payloads (`sealLive` / `unsealLive`)

`app.js:3970-3984`:

```js
async function sealLive(s, aad, obj) {
  const e = gated(s) ? curEpoch(s) : 0, key = await epochKey(s, e);
  if (!key) return null;
  const r = await seal(key, aad, obj);
  return { iv: (e ? "e" + e + ":" : "") + r.iv, ct: r.ct };
}
async function unsealLive(s, aad, iv, ct) {
  const l = layerOf(iv);
  if (l.L === "x" || (s.g && s.g.prot && l.L < s.g.epoch)) throw new Error("old key");
  const key = await epochKey(s, l.L);
  if (!key) throw new Error("no key");
  return unseal(key, aad, l.iv, ct);
}
```

* `seal` is AES-256-GCM, 12-byte random IV, `ct` = ciphertext+tag, both base64url no padding; plaintext is
  `JSON.stringify(obj)` (no compression for live payloads) — `app.js:426-439`.
* `iv` is the layer string: bare 16-char b64u for an unprotected server (epoch 0), `e<version>:` + b64u for
  a protected server; `layerOf` (`app.js:3947-3954`) parses `x:`, `e<n>:`, `c<n>[:<kid>]:`, else 0.
* `gated(s)` = the server has a `protect` event (`app.js:3937`); `curEpoch` (`app.js:3939`) is the version
  currently in force. A protected server therefore refuses presence/typing/acks sealed with an **older**
  key version ("a removed member still has the old one", `app.js:3970-3971`) — critical: a kicked member
  must stop appearing online even if their socket is still up.
* No key → the payload is not sent at all (`trackMe` untracks, typing/ack silently skipped;
  `flushAcks` logs "ack not sent: no current key", `app.js:14169`).

### AAD registry for this subsystem (exact strings)

| Payload | AAD (`sealLive` `aad`) | Signed? | Code |
|---|---|---|---|
| presence | `"presence:" + serverId` | yes, room literal `"presence"` | `app.js:9577`, `689`, `mcp/hive-mcp.mjs:4736-4737` |
| typing | `"typing:" + serverId` | no | `app.js:9630` |
| ack | `"ack:" + serverId` | no | `app.js:14168`, `14207` |

---

## 3. The presence payload and its signature

### 3.1 Plaintext (what comes out of `unsealLive`)

`trackMe` (`app.js:9573-9580`):

```js
const sl = await sealLive(s, "presence:" + s.id, await signEvent(s, "presence", { n: S.name || "someone", ...presenceExtra() }));
s.conn.track(sl.iv, sl.ct);
```

After unsealing, the object is the signed event:

```json
{
  "n": "Ivan",
  "s": "Q1w2E3r4T5y6U7i8O9p0Aa",
  "idle": false,
  "st": "online",
  "cs": { "t": "Shipping the Rust client", "e": "💻", "until": 0 },
  "v": 2,
  "nc": "S9f3kQ2mZx7Lp0Rv",
  "ts": 1797000000000,
  "pk": "<b64u of the 65-byte uncompressed P-256 point, 0x04||X||Y; 87 chars>",
  "sig": "<b64u of the 64-byte raw r||s signature; 86 chars>"
}
```

| Field | Type | Meaning / exact rule |
|---|---|---|
| `n` | string | display name, sent as `S.name || "someone"`, **not** cleaned on send; every receiver runs `clean(m.n, 30) || "someone"` (`app.js:9605`, `clean` at `133`) |
| `s` | string | the signer's uid: `base64url(sha256(public point))[0:22]`, regex `^[A-Za-z0-9_-]{22}$` (`UID_RE`, `app.js:486`) |
| `idle` | bool | `st === "idle"` (kept so older clients that only know `idle` still show Idle) |
| `st` | string | `"online" \| "idle" \| "dnd"` on the wire; `"invisible"` is never sent (invisible = untrack). Sender side: `presenceExtra` `app.js:14737-14742` |
| `cs` | object, optional | custom status `{t: string, e: one emoji or "", until: epoch ms or 0}`; omitted entirely when none (`presenceExtra` adds it only when `prefs.custom`) |
| `v` | number | `2` (signature format version) |
| `nc` | string | 12 random bytes b64u = 16 chars (`rand(12)`, `app.js:78`, `560`) |
| `ts` | number | signature time, integer epoch ms, `Math.round(Date.now() + CLOCK.off)` |
| `pk` | string | raw uncompressed P-256 public key, b64u; `importPk` requires exactly **65** bytes and `uidOf(raw) === s` (`app.js:628-643`, `487`) |
| `sig` | string | b64u raw r‖s (64 bytes), see §3.2 |

`CLOCK.off` (`app.js:485`, set by `noteClock` `622-627`) is the database clock minus the device clock,
learned from own inserted rows (`created_at`); the app sends and accepts times on the database's clock.
`presenceExtra` only adds `{idle, st}` plus optional `cs`.

### 3.2 Signing (`signEvent`, `app.js:556-567`)

Presence is signed with the *same* routine as rows; only the room argument differs (literal `"presence"`)
and only the resulting signed object is sealed:

```js
o = JSON.parse(JSON.stringify({ ...body, s: who.uid, v: 2, nc: rand(12), ts: Math.round(Date.now()+CLOCK.off), pk: who.pk }));
delete o.sig;                                     // (always absent here)
sig = ECDSA-P256-SHA256( bytes( canon(o) + "|" + s.id + "|" + room ) );
o.sig = b64u(sig);
```

* `canon` (`app.js:549-554`) = canonical JSON: object keys sorted at every level, `undefined` keys dropped,
  arrays keep order, scalars via `JSON.stringify`. The Rust port already has this as
  `clients/rust/hive-core/src/canon.rs` (`canon`, `signing_payload`).
* `ECDSA_SIG = {name:"ECDSA", hash:"SHA-256"}` on curve P-256 (`app.js:482-483`). The signature bytes on
  the wire are **raw `r‖s`, 64 bytes, base64url** (WebCrypto's output; Rust `p256` `Signature::to_bytes()`),
  not DER. The Rust core pins exactly this in `identity::sign`/`identity::verify`
  (`clients/rust/hive-core/src/identity.rs:140-180`).
* `pk` is exported raw/uncompressed (`app.js:503-504`): 65 bytes `0x04 || X || Y`; `uid = take(b64u(sha256(raw)),22)`.
* The signing string for presence is therefore
  `canon({n, s, idle, st, cs?, v:2, nc, ts, pk}) + "|" + <64-hex server id> + "|presence"` — **the server id
  binds the presence to one server** (tests: `mcp/test.mjs:412`), and the room string `"presence"`
  distinguishes it from an event signature (test: `mcp/test.mjs:423`).

### 3.3 Verification: `presenceSigOk(serverId, p, now, cache?)` — normative algorithm

`app.js:672-699` (the function is `681-698`). Return value is `{ok:true, uid}` or
`{ok:false, why:"unsigned"|"bad"|"stale"}`.

1. `p` not an object, or `p.sig == null` → `unsigned` (an older app; **not** an error — it may still be
   shown, see §5).
2. Type gate → `bad` when any of: `p.v !== 2`; `!string(sig)`; `!string(pk)`; `!string(s)`;
   `!UID_RE.test(p.s)` (`^[A-Za-z0-9_-]{22}$`); `typeof p.ts !== "number"`; `!string(p.nc)`.
   (Unlike row `verifyEvent`, there is **no** `nc` length check and **no** nonce replay check for presence.)
3. Freshness → `stale` when `! (|now − p.ts| <= PRES_FRESH)`, i.e. 40 minutes either way
   (`PRES_FRESH = 40 * 60e3`, `app.js:678`). `now` is the *receiver's* `Date.now() + CLOCK.off`
   (`app.js:9588`), so both sides' clock offset is corrected the same way.
4. Key: `importPk(p.pk)` (cached by pk string, `pkCache` max 5000, `app.js:628-643`) must give a key whose
   `uid` (hash of raw pk) equals `p.s`; else `bad`.
5. Signature: verify ECDSA P-256/SHA-256 over `canon(rest) + "|" + serverId + "|presence"` where
   `rest = payload without sig`, `sig = unb64u(p.sig)`; failure → `bad`.
6. `cache` (the app passes `PRES_CACHE`, a `Map`, `app.js:679`): key `serverId + "|" + p.sig` → cached
   `Promise<bool>`, so one ECDSA check per payload; cleared when it grows past 2,000 entries
   (`app.js:692-696`). Results (positive **and** negative) are cached for the lifetime of the cache.
7. Success → `{ok:true, uid:p.s}`.

`mcp/test.mjs:393-429` is the executable oracle for this (it slices these very functions out of app.js, see
`mcp/test.mjs:50-87`): valid payload accepted; changed `st` → `bad`; other server id → `bad`;
`now ± 41 min` → `stale`, `now + 30 min` → ok; payload without sig → `unsigned`; row signature repurposed
→ `bad`; `v !== 2` / malformed fields → `bad`.

### 3.4 Freshness window and re-sign interval

| Constant | Value | Why | Code |
|---|---|---|---|
| `PRES_FRESH` | `40 * 60e3` = 2,400,000 ms | a payload is accepted at most 40 min from its `ts` | `app.js:678`, `684` |
| `PRES_RESIGN` | `10 * 60e3` = 600,000 ms | each app re-signs and re-tracks every 10 min, so a *captured* payload counts for ≤40 min | `app.js:675`, `678` |

Sender: `s.trackedAt = Date.now()` in `trackMe` (`app.js:9574`); `refreshStatus` (every 30 s) re-signs a
server when `s.ready && s.trackedAt && Date.now() - s.trackedAt >= PRES_RESIGN` (`app.js:14751`). Bots
re-seal on the same cadence (`resealMs = 10 * 60e3` in `createBotPresence`, `tools/bot-presence.mjs:103`,
`118`; the test `mcp/test.mjs:2958` asserts ≥3 tracks in 1.5 s with no REST requests).
Receiver: it only checks `ts`; a stale meta stays in the Realtime presence state until the sender's socket
removes it, so the app's own copy of the member list does **not** age entries out by freshness — the 40 min
window protects against replay of an old *payload*, not against a silent connection.

### 3.5 Who may appear: signed vs unsigned vs bots

App-side policy in `onPresence` (`app.js:9581-9615`):

* `s.presSigned` is a per-server in-memory `Set` of uids seen with a valid signature (`app.js:9589`, `9596`).
* Unsigned entries (`why === "unsigned"`) are still accepted, **except** for (a) a uid already seen signed
  (`s.presSigned.has(uid)`), and (b) an AI member (`isBotIn(g, uid)`, `app.js:7653` — `botSelf`/`botMark`
  from the settings log). Both must be signed (`app.js:9602`).
* Anything `bad`/`stale` is dropped silently (`app.js:9595`).
* A batch is sorted signed-first before processing so a signed entry wins the uid dedupe
  (`app.js:9600`, then `9601-9606`).
* Bot presence is produced by `sealPresence`/`presenceFor` (`mcp/hive-mcp.mjs:4731-4754`) and carried by
  `tools/bot-presence.mjs`; bot statuses are limited to `online|idle|dnd` (`PRES_STATES`,
  `hive-mcp.mjs:4730`), names capped to 30 (`4733`), custom status becomes `{t, e:"", until:0}` (only the
  text survives, `4734-4735`), and it skips (no presence) when banned/left/no current key
  (`4747-4752`).

Security consequences (keep them in the Rust docs): a member with the server key can forge typing/acks;
presence cannot be forged for another uid without their private key, but a captured signed presence can be
replayed for up to 40 min, and nothing ties presence to a row/nonce.

---

## 4. Status: online / idle / DND / invisible, and custom status

### 4.1 Model

`app.js:14729-14741`, `14588`:

```js
const STATUSES = { online: "Online", idle: "Idle", dnd: "Do not disturb", invisible: "Invisible" };
const IDLE_MS = 10 * 60 * 1000;                 // online -> idle after 10 min without input
const activity = { last: Date.now(), auto: false };
function myStatus() { return prefs.status !== "online" ? prefs.status : activity.auto ? "idle" : "online"; }
const inDnd = () => myStatus() === "dnd";
function presenceExtra() {
  const st = myStatus();
  const out = { idle: st === "idle", st };
  if (prefs.custom) out.cs = prefs.custom;
  return out;
}
```

* `prefs.status` is the user's pick, persisted in localStorage `hive-prefs` (and synced to the account's
  settings, `app.js:14568-14582`, `15675-15687`): `"online" | "idle" | "dnd" | "invisible"`; default
  `online` (normalised in `normPrefs`).
* **`online` auto-idles** after 10 quiet minutes; picking `idle`/`dnd`/`invisible` manually is sticky.
  `invisible` **untracks** presence entirely (`app.js:9575`): others see you offline; you can still read,
  send, receive acks and typing.
* `dnd` is an ordinary presence state (`st:"dnd"`, `idle:false`); its effect is notification suppression
  (`inDnd` at `14736`; `/important` still gets through), not presence suppression.
* `idle` on the wire is both `st:"idle"` and `idle:true` so older clients (which only read `idle`) agree.

### 4.2 Idle detection / tick

* Activity sources (`wireComfort`, `app.js:15713-15717`): capture-phase `pointerdown`, `keydown`, `wheel`,
  `touchstart`; `pointermove` at most every 5 s; `window focus`; `visibilitychange` when becoming visible.
  `bumpActivity()` sets `activity.last = now` and, if we were auto-idle, immediately re-`refreshStatus()`
  (`14753-14756`).
* `refreshStatus(force)` (`14745-14752`) runs every **30 s** (`setInterval(() => refreshStatus(), 30000)`,
  `15718`), and additionally after settings sync (`15686`) and on every status/custom-status change
  (`setStatus` `14757-14763`, `setCustom` `14815-14819`). It:
  1. computes `auto = now - activity.last >= IDLE_MS`; `changed = auto !== activity.auto`; stores it;
  2. clears an expired custom status (`prefs.custom.until <= now` → `null`, save, `changed = true`);
  3. if `changed || force` → `retrackAll()` + `renderMe()`;
  4. else → for each server re-sign if due (PRES_RESIGN, §3.4).
* `retrackAll` (`14743`) = `trackMe(s)` for every server; `trackMe` seals and tracks, or untracks for
  invisible / no key.
* Visibility: coming back after ≥20 s hidden re-tracks every server (`app.js:30965-30968`; `BACK.away`
  is maintained at `9557-9561`).
* Tab hidden does **not** drop presence; the app stays online/idle while open.

### 4.3 Custom status (`cs`)

`app.js:14812-14865`, validation `normCustom` (`14591-14597`):

```js
const CS_EXPIRY = [["30m","30 minutes",30*6e4],["1h","1 hour",36e5],["4h","4 hours",4*36e5],["today","Today",0],["never","Don't clear",0]];
function normCustom(c) {
  if (!c || typeof c !== "object") return null;
  const t = clean(c.t, 80), e = oneEmoji(c.e) || "";
  const until = Number(c.until) > 0 ? Number(c.until) : 0;
  if ((!t && !e) || (until && until <= Date.now())) return null;
  return { t, e, until };
}
```

* Shape `{t, e, until}`; `t` collapsed whitespace, max 80; `e` exactly one emoji or `""`; `until` 0 or a
  future epoch ms; expired/normalised-to-empty becomes `null`.
* The presence payload includes `cs` only when the user has one; the receiver normalises it again with
  `normCustom` (`presenceOf`, `app.js:14807-14809`) — a bot-sent custom status loses emoji/expiry by design
  (`hive-mcp.mjs:4734-4735`).
* Expiry is enforced by `refreshStatus` (clears it and re-tracks, `app.js:14749`).
* UI: under the name in the member list (`memberText`/`customLine`, `14801-14805`, `14788-14794`), in the
  user area (`renderMyStatus` `14777-14787`), on the profile card (`7259-7263`), in the friends list
  (`24561`, `24569`).

### 4.4 Where status is displayed

`memberStatusClass` (`app.js:14796-14800`): `st = m.st || (m.idle ? "idle" : "online")`; the list row gets
class `idle`/`dnd` (or `offline` for `invisible`), title = `STATUSES[st]` ("Invisible (only you see
yourself)" for self). DM/friend dots use `peerStatus` (`23131-23139`): no entry or `invisible` → offline;
`dnd` → dnd; `idle || st==="idle"` → idle; else online; labels `ST_LABEL` (`23136`).
`renderMyStatus` paints the user-area avatar dot/title from `myStatus()` (`14777-14787`).

---

## 5. Who is shown online

### 5.1 `onPresence` — normative projection

`app.js:9581-9615`; input `list:[{key, iv, ct}]`, output `s.members:[{s, n, st, idle, cs}]`.

```
onPresence(server, list):
  server.lastPresence = list
  seq = ++server.presSeq                       // newest sync (by start order) wins; a slow, older one is discarded
  now = Date.now() + CLOCK.off
  signed = []; unsigned = []
  for {key, iv, ct} of list:
      m = unsealLive(server, "presence:"+server.id, iv, ct)   // drop on error
      if !m or typeof m.s !== "string": continue
      v = presenceSigOk(server.id, m, now, PRES_CACHE)
      if !v.ok and v.why !== "unsigned": continue             // bad / stale -> drop
      if v.ok: server.presSigned.add(m.s)
      got.push({m, signed: v.ok})
  got.sort(signed first)
  for {m, signed} of got:
      if !signed and (server.presSigned.has(m.s) or isBotIn(server.g, m.s)): continue
      if uid already taken: continue
      if myself and myStatus()=="invisible": continue
      out.push({ s:m.s, n:clean(m.n,30)||"someone", ...presenceOf(m) })
  if seq != server.presSeq: return             // a newer sync already replaced us
  out.sort((a,b) => (a.idle - b.idle) || a.n.localeCompare(b.n))   // online/dnd before idle, then name
  if invisible: out.push({s:me, n:S.name||"someone", st:"invisible", idle:false, cs:prefs.custom})  // only I see me
  if any out entry (not me) was not in the previous members list: seenReack(server)
  server.members = out
  if current server: renderMembers(); if DM server: homeSoon()
```

Rules worth pinning:

* **Dedup is by signed uid**, not by presence key — several devices/tabs of one person collapse to one
  member (first in list wins; the last meta of each key is what the library exposes).
* **Online group is the presence list**, not the roster. The roster only supplies the *Offline* group.
* Self is included (the app tracks itself); when invisible, self is injected with `st:"invisible"`.
* The list is rebuilt from the full aggregated state on every sync, with a monotonic sequence guard for
  the asynchronous decrypt/verify (a slow older sync must not overwrite a newer one).
* Non-members who know the secret of an unprotected server and track the channel can still show in the
  Online group: the projection does not consult the roster for online entries. Bans do remove them from
  Online (`memberGroups` filters `g.bans`), and a ban/kick sets the roster entry `left:true` so it also
  leaves the Offline group. (Protected servers require the current key, so non-members cannot track.)
  Invalid/corrupt/undecryptable entries disappear silently.

### 5.2 Member list UI

`renderMembers` (`app.js:11257-11283`) + `memberGroups` (`7207-7226`) + `memberRow` (`7227-7244`):

* Groups: hoisted role groups first, then **Online** (the presence list, minus banned uids), then
  **Offline** (roster entries with `!r.left`, not banned — ban/kick mark the roster entry `left:true` —
  not currently present, name-sorted). Group headers show counts. Server-only: DMs/groups have no member
  list (`memTabChan`).
* Member list tabs (server only): "In #channel"/"Others"/"All" filtering with `canSee`; "Online" and
  "Offline" are recomputed per tab (`memberGroups(s, keep)`), and a member online in another tab is not
  shown Offline (`app.js:7222`).
* Online count shown in the header = `members.filter(m => m.st !== "invisible").length`
  (`app.js:11263-11265`). Since only invisible *self* can be in the list with `st:"invisible"`, this equals
  the number of other online people + (you unless invisible).
* Row details: status dot/title from `memberStatusClass`; custom status under the name (`memberText`);
  "(you)" marker; owner crown, timeout icon; AI "BOT" tag (`aiMemberTag`, `app.js:7240`).

### 5.3 DMs, groups and friends

A DM/group is itself a server (`dmServerOf`), so its presence list is `s.members` and the dot logic is
`peerStatus` (`app.js:23131-23139`): DM header, peers list and friends page use it; friend rows also show
the peer's `cs` (`24561-24569`). `homeSoon()` redraws those regions when a DM server's presence changes
(`app.js:9614`, `24263-24272`). Friends "Online" tab is `peerStatus === "online"`.

### 5.4 Bots / AI members

* `isBotIn(g, uid)` = uid in `g.botSelf` (self-marked) or `g.botMark` (marked by a moderator)
  (`app.js:7653`); such uids only count with signed presence (§3.5).
* The AI tag next to the name uses `isBotUid`/`aiMemberTag` (`app.js:7240`); profile card gets
  `bot: aiBotTip(...)` (`7265`).
* The MCP bot's presence is a normal sealed+signed presence (`mcp/hive-mcp.mjs:4731-4754`); it shows in
  the Online group with a status dot and custom status text (`tools/claude-bot.mjs:36-38`; statuses
  documented at `tools/bot-presence.mjs:14-28`). It sends **no typing and no acks** — a bot never marks
  your message "delivered"/"read" by itself.

### 5.5 Side effects of the online list

* **Missed acks repair**: a new uid appearing online triggers `seenReack` (`app.js:9611`) — that is how
  read positions reach someone who was offline when you read.
* **Protected-server key grants**: the online members of a server are the candidates for key wrapping /
  first helper (`firstHelper`, `app.js:4636-4640` uses `s.members` filtered to roster + key access); the
  whole protected-server flow slows down if presence is missing.
* **Plugin API**: plugins with `presence:read` get names of online members (non-invisible, ≤500) via
  `presence.online` / the `presence` event (`app.js:26428`, `26434`, `26525`; permission text `25663`,
  `25687`, `28510`).
* Message/profile fallbacks: `dispName` falls back to the presence name (`app.js:8785-8789`); profile card
  takes `st`/`cs` from `s.members` (`7259-7263`).

---

## 6. Typing indicators

### 6.1 Send path

`app.js:9625-9632`:

```js
let lastTyping = 0;
async function sendTyping() {
  const s = cur();
  if (!prefs.chat.typing || !s || !s.current || Date.now() - lastTyping < 3000) return;  // 3 s throttle (global)
  lastTyping = Date.now();
  const sl = await sealLive(s, "typing:" + s.id, { n: S.name, s: s.me, c: s.current });
  if (sl) s.conn.typing(sl.iv, sl.ct);
}
```

* Trigger: the **main composer only**, on every `input` event, only when the box has non-whitespace text
  and is not in edit mode (`app.js:30892`). The thread composer does **not** send typing
  (`app.js:13794-13801` sets no typing call).
* `lastTyping` is a single global timestamp (not per server/channel), throttling to one typing payload per
  3,000 ms across all servers; it is reset to 0 after a successful message send so the next keystroke can
  send immediately (`app.js:30945`).
* Setting: `prefs.chat.typing`, default `true` (`CHAT_DEF`, `app.js:14664`); toggle "Send a typing
  indicator — Others see '… is typing' while you write. Off: you type unseen." (`app.js:18795`); persisted
  with the rest of `prefs.chat` in `hive-prefs` (synced to the account).
* Payload plaintext: `{ "n": "<display name, raw>", "s": "<22-char uid>", "c": "<current channel id>" }`
  (no trimming; `s` is `s.me`). Sealed with AAD `"typing:" + serverId`, current epoch layer; **not signed**.
* No key / server not ready / no current channel → nothing sent (no error).
* The broadcast is sent on the server's channel; every member of the server receives it, and the client
  filters by `c`.

### 6.2 Receive path

`app.js:9616-9624`:

```js
async function onTyping(s, p) {
  let m;
  try { m = await unsealLive(s, "typing:" + s.id, p.iv, p.ct); } catch { return; }
  if (m.s === s.me) return;                                     // own uid ignored
  clearTimeout((s.typing.get(m.s) || {}).timer);
  const timer = setTimeout(() => { s.typing.delete(m.s); renderTyping(); }, 5000);  // 5 s expiry from the last one
  s.typing.set(m.s, { n: clean(m.n, 30) || "someone", c: m.c, timer });
  renderTyping();
}
```

* Stored as `s.typing: Map<uid, {n, c, timer}>` — one entry per person; a new payload refreshes the timer.
* Expiry 5,000 ms after the last received typing payload; no "stop typing" message exists.
* The sender's own incoming message clears their typing entry immediately (`app.js:9345-9346`, on live
  delivery of a channel row; history rows don't).
* `renderTyping` (`app.js:11419-11427`) filters `c === s.current` and renders
  `"<name> is typing…"`, `"<name> and <name> are typing…"`, else `"Several people are typing…"`;
  empty text otherwise. It also feeds the plugin activity `typing {n}` (`27471-27472`, `27563`).
* Anything else (deleted message, channel switch) relies on the timer; entries with a stale `c` are simply
  not displayed.
* Spoofing: no signature, so any member with the key can claim any uid is typing (crypto.md notes this).

---

## 7. The receipt model: delivered vs read

### 7.1 Server-wide setting

`app.js:13890-13908`, `13926-13945`:

* Meta (settings-log) event: `{ "k": "server-setting", "key": "receipts", "value": "delivered" | "read" }`
  (signed, sealed in the settings room like every governance event). Latest wins; replay in `rebuildMeta`
  (`s.receipts` is deleted and re-applied, `app.js:2957`, `2694-2696`, `13896-13906`).
* Authorization: `server-setting` needs **Manage server** (`P.MANAGE_SERVER`, `app.js:2805`). Unknown
  values ignored (`Object.prototype.hasOwnProperty.call(RECEIPTS, value)`, `13899`).
* Labels: `RECEIPTS = { delivered: "Received only", read: "Received + read" }` (`13893`).
* Effective mode: `const receiptsMode = (s) => (s.vo || s.receipts === "read" ? "read" : "delivered")`
  (`13908`) — **default is delivered**; **view-once mode forces read** and the setting is locked while on
  (`13903-13904`, `13912`, `13930`, `13941`).
* UI: server context menu (`12612`, `24468`), Server settings → Privacy → "Read receipts" radio page
  (`srvReceipts`, `13926-13945`), per-server overview (`16300`).
* Meaning: in `delivered` mode clients never emit read acks (`queueAck` drops them, `app.js:14151`); a
  sender sees only "✓✓ Delivered". In `read` mode the sender also gets read information: live acks, and the
  seen-heads model of §8.

### 7.2 The `ack` broadcast: payloads (exact)

Sealed with AAD `"ack:" + serverId`, current server key (protected server: current epoch, old versions
rejected by `unsealLive`); **not signed**. Event `"ack"`, payload envelope `{iv, ct}`.

| `k` | Plaintext JSON | Notes |
|---|---|---|
| `delivered` | `{"k":"delivered","s":"<uid>","n":"<name>","ids":["<message id>", …]}` | `ids` are decimal strings, newest last; up to 200 per broadcast |
| `read` | `{"k":"read","s":"<uid>","n":"<name>","ids":[…],"ts":[<ms>, …]}` | `ts[i]` = when `ids[i]` was read, same order; 0/absent allowed (receiver substitutes `now`, §8.5) |
| `want` | `{"k":"want","s":"<uid>"}` | "I may have missed acks; resend your positions" (no `ids`) |

Sender code: `flushAcks` builds
`{k, s: s.me, n: S.name || "someone", ids, ...(k==="read" ? {ts: ids.map(id => q.at.get(id) || 0)} : {})}`
(`app.js:14168`) and `askAcks` builds `{k:"want", s: s.me}` (`14207`).
Receiver `onAck` (`app.js:14219-14238`): unseal with `"ack:" + serverId`; ignore non-object, `a.s` not a
string, `a.s === s.me`; `want` → `seenReack(s, 3000)` and return; then require `Array.isArray(a.ids)`,
take `ids.slice(0, 200)`, and for each accepted id (`string|number`, cast to string):

```js
let got = receipts.get(id); if (!got) receipts.set(id, got = new Map());
const prev = got.get(a.s);
got.set(a.s, { n: clean(a.n, 30) || "someone", read: a.k === "read" || !!(prev && prev.read) });  // sticky "read"
if (a.k === "read") seenAck(s, a.s, id, seenTime(a.ts, i), clean(a.n, 30));   // seen heads (§8)
```

then prune `receipts` above 5,000 ids and `refreshDelivery()`. Outer `receipts` is a global
`Map<message id, Map<uid, {n, read}>>` (`app.js:13886`), i.e. message ids are database-global so one map is
enough.

### 7.3 When delivered acks are sent

Delivered acks say "this app has the message". Sent by **every** client for messages from **others**:

* a live channel row from another user in a channel I can see and that isn't a folded-off bot message:
  `queueAck(s, msg.id, "delivered")` (`app.js:9343-9344`); a live thread row from another user is acked
  unconditionally, even if the thread's channel isn't visible in this tab (`app.js:13285-13288`), as are
  send-later deliveries (`app.js:19445-19462`);
* after loading history / opening a channel or thread: `ackLoaded(s, box, chId)` (`app.js:9428-9429`,
  `13395-13398`), which acks **the newest message of each other person** in that box:
  `dlvLatest` walks rows from the bottom, skips local/deleted/own/non-numeric ids, up to 100 one-per-author
  (`app.js:14185-14193`). This is what lets an app that just opened a channel mark everything as received;
* when someone comes online / asks for a re-send (§7.4): `seenReack` calls `ackLoaded` for every loaded
  channel and thread box (`app.js:14533-14534`).

No delivered ack is stored anywhere; if the sender is offline, the receipt is lost until a `seenReack` or
`want` exchange (or inferred from rows, §7.6).

### 7.4 When read acks are sent (read servers only)

`queueAck` refuses read acks unless `receiptsMode(s) === "read"` (`app.js:14151`). `scanReads`
(`app.js:14248-14288`) runs every 2 s, plus 150 ms after a message is drawn (`readSoon`, `14290`) and
400 ms after scroll/blur/focus/visibility (`wireReceipts`, `14291-14301`), and for each visible channel/thread
log:

1. `document.hidden` → clear dwell state, nothing (a hidden/minimised window never counts).
2. `focused = document.hasFocus()`.
3. For each rendered `.msg` **intersecting the log viewport** (fully or partly on screen; below the fold or
   scrolled past never counts), not local, not mine:
   * focused → immediately: `readSent.add(id)`, `queueAck(s, id, "read")`, and record my own position
     `seenNote(s, chId-or-"t:"+threadId, s.me, id, Date.now(), "")`;
   * visible but not focused → start a dwell at first sighting; when it has been on screen
     `READ_DWELL = 2000` ms without a break (checked on the next scan via a timer), it counts as read the
     same way (`app.js:14246-14270`).
4. `readSent` (a `Set`, per session, `app.js:13887`) means **one read ack per message per session** — a
   later re-scan never re-sends it on its own (that's what `seenReack`/`want` are for). It is cleared only
   above 10,000 ids (`14287`).
5. View-once messages: stricter — a read ack for one requires a focused window (the signed seen row starts
   its countdown; `app.js:14243-14245`, `14266`, `14272-14274`), and their seen rows are handled by §9.

Batching/queue (`queueAck` `14149-14158`, `flushAcks` `14159-14174`):

* per server `ackQ: Map<sid, {delivered:Set, read:Set, at:Map, timer, due}>`;
* each id added once; the flush timer fires at the earliest `due` = now + **1500 ms** for delivered /
  **500 ms** for read (`ACK_DLV_MS`, `ACK_READ_MS`, `14148`);
* `flushAcks` sends one sealed broadcast per kind per flush, ids newest last, `[...ids].slice(-1000)` then
  chunks of **200**; if the socket isn't joined the send is dropped and will be re-sent by the reconnect
  re-ack path (`s.conn.ack` returns `false`, `app.js:828`, `14170-14171`);
* if the server left meanwhile, the queue is discarded (`14162`).

### 7.5 Asking for missed acks

* On every `SUBSCRIBED`: `askAcks(s)` + `seenReack(s, 1000, 300)` (`app.js:14142`).
* `askAcks` (`14204-14210`): at most once per **15 s per server** (`ACKASK`, `14203`); sends
  `{k:"want", s:me}` sealed. Anyone receiving `want` calls `seenReack(s, 3000)` (`14224`), i.e. their
  positions are re-sent after at most a 3 s rate gap.
* `askAcksIfWaiting` (`14212-14218`): when the tab becomes visible again (phones) and my last message in
  the open channel/thread still has no receipt (or, in delivered mode, only "Sent"), ask again
  (visibility hook `14299`, delayed 1 s).
* `seenReack` (`14528-14538`): at most every `gap` ms per server (default 10 s, 3 s when asked), after a
  short random wait (500-3,000 ms; 300 ms right after reconnect); then: delivered acks for the newest
  message per author in every loaded box, and in read mode a read ack for **my** stored furthest position
  per channel/thread (`Object.values(seenStore(s))` → `b[s.me]`).

### 7.6 What the sender displays

`deliveryOf(s, box, m)` (`app.js:14088-14102`) decides the status of **my last message**:

* "✓ Sent" — the row is on the server; nobody else's app has been seen to have it.
* "✓✓ Delivered" — any of: an ack for `m` or for **any later message** in the box (acks are per-message but
  a later ack implies earlier ones were received); a later message from that person; a reaction on `m` or a
  later row; any signed row (edit/delete/vote/…) by them after `m`; or their app acked the newest message
  (see above). Title: "Received by <names>".
* Read is **not** a text state: in read servers the seen heads replace it (`seenCovers` → `markDelivery`
  returns early, `app.js:14108-14109`, `14303-14309`).

Only the last own message in a box carries a status line (`lastMine`, `app.js:14079-14082`;
`markDelivery` `14104-14116`); local optimistic copies show "sending" and "failed" states
(`sendOptimistic`/`deliverLocal`, `13947-13998`, `localDecorate` `14053-14068`). The delivered inference
from rows is important for a native client: **receipts can be reconstructed after a reload from the rows
themselves**, never from a receipts table (there is none).

Debug hook: `localStorage["hive-debug-receipts"] = "1"` logs socket state, acks in/out and why something
was read (`rxDebug`/`rxLog`, `app.js:14126-14134`).

---

## 8. Seen heads: the `hive-seen-<server>` store and the read positions

### 8.1 What it is

`app.js:14303-14320` (comments `14303-14317`):

> Acks aren't stored in the database, so the positions are kept per server in localStorage
> (`"hive-seen-<server id>": {key: {uid: [message id, seen at (ms, my clock), name]}}`, my own too) and
> survive a reload. When someone comes online my app sends my latest read message per channel/thread again
> (seenReack), so people who were offline catch up. Nobody online when I read and I'm gone before they come
> back: they don't learn it.

Exact shape (JSON written to localStorage under `hive-seen-<64-hex server id>`):

```json
{
  "<channel id>": {
    "Q1w2E3r4T5y6U7i8O9p0Aa": ["183764", 1797000000000, "Ivan"],
    "Ab3dEf6hIj9kLmNoPqRsTu": ["183770", 1797000123456, ""]
  },
  "t:<thread id>": {
    "Q1w2E3r4T5y6U7i8O9p0Aa": ["183780", 1797000999000, "Ivan"]
  }
}
```

* Outer key: the **channel id**, or `"t:" + thread id` for a thread (`seenBoxKey`, `14374-14379`;
  `seenNote` callers pass both forms, e.g. `14274`, `14362`).
* Inner: `uid → [message id (decimal string), seen-at epoch ms (my clock), name]`.
* The store is *mine to write*: it holds how far **I** read (my uid) plus what I learned about **others**
  from their read acks / signed rows. It is device-local; it is not synced to the account (unlike
  `hive-prefs`).
* `SEEN = { mem: Map<sid, store>, loose: Map<sid, Map<msgId, Map<uid,{at,n}>>>, saveT, reack, timer }`
  (`app.js:14318`); `SEEN_MAX = 5` heads shown per message (`14319`).

### 8.2 Writing: `seenNote`, monotonic, validated

`app.js:14346-14353`:

```js
function seenNote(s, key, uid, id, at, n) {
  if (!key || !UID_RE.test(uid || "") || !/^\d{1,18}$/.test(id)) return false;   // uid + decimal row id only
  const st = seenStore(s), b = ... st[key] || {}, e = b[uid];
  if (Array.isArray(e) && Number(e[0]) >= Number(id)) return false;              // furthest only, no going back
  b[uid] = [id, at, n || (Array.isArray(e) ? e[2] : "")];                        // keep an older name if none given
  seenSave(s);
  return true;
}
```

Callers: read acks (`seenAck`), my own reads in `scanReads` (`14274`, `at = Date.now()` — read-mode/view-once
servers only, because delivered-mode servers never scan), thread reads (`14274` with `"t:"+t.id`). Message
ids are database-global bigints given in insert order, so "further"
= numerically larger id — never compare timestamps for positions.

### 8.3 Persistence, pruning, invalidation

* `seenStore` lazily loads `hive-seen-<sid>`, replacing anything that isn't a plain object with `{}`
  (`14321-14329`).
* `seenSave` debounces writes by **1500 ms** per server (`14330-14343`); at write time it prunes:
  at most **80** channel/thread keys (oldest by the newest `at` in the box dropped first), at most **60**
  uids per box (oldest `at` dropped) — `14336-14341`.
* Deleted on leaving the server (`store.del(seenKey(s))` + memory, `app.js:2608-2611`).
* Wiped on a detected database reset: `RESET_WIPE.servers.prefixes` includes `"hive-seen-"` (`app.js:30500`,
  `30508-30515`).

### 8.4 Loose acks (`SEEN.loose`)

An ack can arrive for a message this tab hasn't loaded yet (e.g. a read ack from a channel not open).
`seenAck` (`14365-14373`) looks up the message in the loaded boxes (`seenWhere`, `14360-14364`); if found →
`seenNote`; else it stores it in `SEEN.loose[sid][msgId][uid] = {at,n}` (cap 3,000 ids). When the channel is
later loaded, `seenKnown` drains the matching loose entries into the store (`14387-14392`).

### 8.5 Timestamps from acks

`seenTime(ts, i)` (`app.js:14355-14358`): take `ts[i]`; accept it only when
`now - 90 days < t < now + 60 s`, else substitute `now`. So a bogus/future/very old sender timestamp never
poisons a head.

### 8.6 Merging all read evidence and placing the heads

`seenKnown(s, box, key)` (`14381-14397`) → `Map<uid, {num, at, n}>` (furthest message per person), merging:

1. my store (`hive-seen-<sid>`, `num` = `Number(e[0])`);
2. pending loose acks that are now loadable (drained into the store, then included);
3. `box.seenBy` — view-once signed seen rows (§9), with `at - CLOCK.off` (the row's time is the sender's
   clock; subtract the clock offset to get "my clock").

`seenPlaces(s, box)` (`14403-14437`) — `{rows: Map<msgId, [{uid,n,at}]>, deep: index-of-lowest-read-row}`:

* returns empty unless `receiptsMode(s) === "read"` (heads exist only in read/view-once servers);
* `readers` = uids from `seenKnown`, **plus** anyone who signed a reply in this box (`r.v && r.re`) or
  reacted (`r.rxBy`) — a reply/reaction proves they read up to that row, even after reload or when the acks
  went out while I was offline;
* drop readers who left or are banned, and myself (`gone(uid)`);
* walk `box.rows` from the bottom: skip deleted, expired, local, non-numeric ids, `lat` (send-later rows are
  placed by time, not id — no heads on them); for each row place: the author's own read (they read up to
  their own message — no head when it's the last message or a 1-on-1 DM), then everyone whose furthest read
  id >= this row's id, then reactors on this row; the first row with anyone is `deep`;
* `rows` only contains messages with heads, each list sorted by read time ascending.

`seenCovers(s, box, m)` (`14439-14443`): true when `deep >= index of m` — i.e. someone has read at least up
to m; this suppresses "Delivered" in favour of heads.

UI: `seenHeads` (`14449-14467`) shows at most `SEEN_MAX = 5` latest readers and a `+N`, title
"Seen by <name> · <time>", click opens `seenMenu` (`14469-14475`) with every reader of that message (head on
it or further down), latest first. `seenDraw` (`14478-14517`) diff-updates heads in the log, sliding
avatars from their old position unless reduced motion. `seenSoon` (`14519-14523`) triggers `refreshDelivery`
50 ms after a row is added. `seenFmt`/`seenSig` helpers at `14444-14448`.

Sources recap for "who has read": live read acks (only while online), view-once signed seen rows, reactions,
replies, and each person's own later message (only for people already known as readers — so a reload alone
does not scatter heads).

### 8.7 Repair loop (`seenReack`) — the practical receipt protocol

Because acks are fire-and-forget broadcasts with no storage, the system converges like this:

1. B sees A's message live or on load → queues delivered ack(s) (§7.3); if the server is read-mode, and the
   message is visible in a focused/dwelt window, also queues a read ack and records B's position in B's
   `hive-seen-<server>` store.
2. A receives the acks → updates `receipts` + heads; if A missed them (socket down), A asks with
   `{k:"want"}` on the next `SUBSCRIBED`, on tab-visible-while-waiting, or simply when someone comes online.
3. `want` or "someone came online" → B runs `seenReack`: re-acks delivered newest-per-author in loaded
   boxes and, in read mode, re-acks B's stored furthest read position per channel/thread with its stored
   `at`.
4. A's app also re-sends its own stored positions on its own reconnect (`seenReack` right after
   `SUBSCRIBED`), so both sides repair independently.
5. Nothing online when a read happens and never again = that read is never known (documented at
   `14316-14317`).

---

## 9. View-once signed "seen" rows (adjacent, feeds the heads)

Not part of the receipt store, but the only *persisted* read evidence in Hive and a source of seen heads:

* Written as a **signed row** into the channel's (or thread's) room, sealed with the channel/epoch key like
  a message: `{ "k": "seen", "ids": [<message row ids, ≤200, each < this row's id>], "exp": <ms> }`
  (`app.js:19684-19845`; body at `19817`); a view-once attachment "opened" uses
  `{k:"seen", ids:[id], exp, o:1}` (`app.js:20106-20111`, `20235`).
* Only **signed** seen rows count; `voSeenRow` (`19782-19800`) validates uid/id/exp, stores
  `box.seenBy: msgId → Map<uid, at>` (or `box.openBy` for `o:1`), "first time counts".
* Batched at most every `VO_SEEN_WAIT = 2500` ms per channel/thread (`19706`, `19801-19820`); the database
  sweeps them together with the messages they finish (`setup-viewonce.sql`, `19822-19845`).
* These positions feed `seenKnown` (`14395`) and thus the heads; read acks on view-once messages are also
  delayed until the window is focused (§7.4) so the head and the "seen by" line agree.
* Reading such a message through the MCP server posts a seen row too (`hive-mcp.mjs` docs at `3691`).

A Rust client that does not implement view-once can ignore rows with `k:"seen"` for its own receipt model,
but must still accept/merge `box.seenBy` equivalent if it displays heads.

---

## 10. State, settings and storage keys to mirror

### 10.1 Per-server JS state (the fields a port needs)

| Field | Type | Meaning | Created at |
|---|---|---|---|
| `s.members` | `[{s,n,st,idle,cs}]` | presence projection (§5.1), sorted | `app.js:2536`, set `9612` |
| `s.typing` | `Map<uid,{n,c,timer}>` | live typing entries, 5 s TTL | `2536`, `9616-9624` |
| `s.presSeq` | number | sync sequence guard | `9583` |
| `s.presSigned` | `Set<uid>` | uids whose presence came signed (in-memory) | `9589` |
| `s.lastPresence` | raw list | last raw presence entries (redraw) | `9582` |
| `s.trackedAt` | ms | when my presence was last sealed (re-sign due) | `9574` |
| `s.trackedE` | epoch | key version my presence was sealed under | `4691` |
| `s.status` | string | **socket** status (`SUBSCRIBED`…), not user status | `2536`, `14140` |
| `s.receipts` | `"delivered"\|"read"\|undefined` | server setting (undefined = delivered) | `13899` |
| `s.vo` | object/null | view-once mode (forces read + heads) | `13903`, `2958` |
| `s.me` | uid | my 22-char signing uid | `2847` |
| `s.lme` | string | my legacy random per-server id (presence key!) | `2846`, `2529-2530` |

Global runtime state: `ackQ` (`13888`), `receipts` (`13886`), `readSent` (`13887`), `SEEN` (`14318`),
`RX` (`14247`), `PRES_CACHE` (`679`), `lastTyping` (`9625`), `activity` (`14734`), `BACK` (`9557`),
`STATUSES`/`IDLE_MS` (`14588`, `14733`).

### 10.2 localStorage / prefs keys

| Key | Content | Notes |
|---|---|---|
| `hive-seen-<64-hex server id>` | seen store §8.1 | device-local; deleted on leave; wiped on reset |
| `hive-prefs` | `{status:"online"\|"idle"\|"dnd"\|"invisible", custom:{t,e,until}\|null, chat:{…typing…}, …}` | synced to the account; status/custom status live here |
| `hive-me-<server id>` | legacy per-server random sender id (presence key) | `rand(9)` when first created |
| `hive-identity` | signing + ECDH JWKs (and `hive-identity-prev`) | identity for presence signatures |
| `hive-debug-receipts` | `"1"` enables receipt logs | debug only |

All are per-user and, in demo mode, namespaced per `?demo=<name>` and guest (`app.js:79-113`).

### 10.3 Constants table

| Constant | Value | Where |
|---|---|---|
| `PRES_FRESH` | 2,400,000 ms (40 min) | `app.js:678` |
| `PRES_RESIGN` | 600,000 ms (10 min) | `app.js:678` |
| idle timeout `IDLE_MS` | 600,000 ms (10 min) | `app.js:14733` |
| status refresh tick | 30,000 ms | `app.js:15718` |
| visibility re-track threshold | 20,000 ms away | `app.js:30967` |
| typing throttle | 3,000 ms (global) | `app.js:9628` |
| typing expiry | 5,000 ms per uid | `app.js:9621` |
| delivered ack batch | 1,500 ms | `ACK_DLV_MS`, `app.js:14148` |
| read ack batch | 500 ms | `ACK_READ_MS`, `app.js:14148` |
| ack ids per broadcast | 200 | `app.js:14165`, `14227` |
| ack ids per flush (cap) | 1,000 | `app.js:14165` |
| read dwell (visible, unfocused) | 2,000 ms | `READ_DWELL`, `app.js:14246` |
| read scan interval | 2,000 ms | `app.js:14300` |
| askAcks min gap | 15,000 ms | `app.js:14205` |
| seenReack gap | 10,000 ms; 3,000 when asked; 1,000 right after a reconnect | `app.js:14528`, `14224`, `14142` |
| seenReack random wait | 500–3,000 ms (300 after reconnect) | `app.js:14528`, `14142` |
| seen store save debounce | 1,500 ms | `app.js:14343` |
| seen store caps | 80 boxes / 60 uids per box | `app.js:14336-14341` |
| heads shown per message `SEEN_MAX` | 5 | `app.js:14319` |
| ack timestamp plausibility | (now−90 d, now+60 s) | `app.js:14357` |
| Realtime heartbeat | 25,000 ms | `mcp/realtime.mjs:26` |
| bot presence tick / reseal | 15,000 / 600,000 ms | `tools/bot-presence.mjs:103` |
| presence sig cache cap / pk cache cap | 2,000 / 5,000 | `app.js:694`, `639` |

---

## 11. Evidence index (function → lines)

Presence/signing: block `672-699`; `presenceSigOk` `681-698`; constants `678-679`; identity comment
`473-487`; `ECDSA_SIG` `483`; `TS_SKEW` `484`; `CLOCK` `485`; `UID_RE` `486`; `uidOf` `487`; `canon`
`549-554`; `signEvent` `556-567`; `noteClock` `622-627`; `importPk` `628-643`; `verifyEvent` `653-671`
(row path, contrast); `signEvent`/`verify` helpers `b64u`/`unb64u`/`rand` `67-78`; `clean` `133`.

Sealing: `seal`/`unseal` `426-439`; `sealLive`/`unsealLive` `3970-3984`; `layerOf` `3947-3954`;
`gated`/`curEpoch` `3937-3939`.

Transport: `701-842` (`supabaseConn` `775`, channel `778`, presence sync `782-789`, typing `790`, ack
`791`, subscribe `792-796`, history `798-812`, send `813-822`, track `823`, untrack `824`, typing `825`,
ack `828`, close `840`); demo `844-952`; connection/reconnect/brake `705-770`; `addServer` `2523-2568`;
`govInit` `2844-2854`; `protChanged` `4688-4694`; `firstHelper` `4636-4640`; visibility re-track
`30965-30968`.

Presence handling: `trackMe` `9573-9580`; `onPresence` `9581-9615`; `presenceOf` `14807-14809`;
`isBotIn` `7653`; `memberGroups` `7209-7226`; `memberRow` `7227-7244`; `renderMembers` `11257-11283`;
`memberStatusClass`/`memberText` `14796-14805`; `peerStatus` `23131-23139`; friend row `24558-24573`;
`homeSoon` `24263-24272`; `onlineCount` `11264-11265`; plugins `presence:read`/`presence.online`
`25663-25687`, `26428`, `26434`, `26525`, `28510`.

Status/idle/custom: block `14567-14597` (`STATUSES` `14588`, `normCustom` `14591`); block `14729-14865`
(`IDLE_MS` `14733`, `myStatus` `14735`, `presenceExtra` `14737`, `retrackAll` `14743`, `refreshStatus`
`14745`, `bumpActivity` `14753`, `setStatus` `14757`, `statusMenu` `14764`, `renderMyStatus` `14777`,
`CS_EXPIRY`/`setCustom` `14813-14819`); activity wiring `15713-15718`; settings sync apply `applySynced`
`15631-15690` (refresh at `15686`).

Typing: `onTyping` `9616-9624`; `sendTyping` `9625-9632`; setting `CHAT_DEF` `14662-14675`, switch `18795`;
trigger `30892`; throttle reset `30945`; clear on incoming row `9345-9346`; render `11419-11427`; plugin
activity `27471-27481`, `27563`.

Receipts: block `13874-13945`; `RECEIPTS` `13893`; `applyServerSetting` `13896-13906`; `receiptsMode`
`13908`; `receiptsMenu` `13909-13922`; `srvReceipts` `13926-13945`; `lastMine` `14079`; `deliveryOf`
`14088-14102`; `markDelivery` `14104-14116`; `refreshDelivery` `14117-14123`; `rxDebug`/`rxLog`
`14126-14134`; `connStatus` `14139-14144`; constants `14145-14148`; `queueAck` `14149-14158`;
`flushAcks` `14159-14174`; `fxNote` `14175-14182`; `dlvLatest` `14185-14193`; `ackLoaded` `14196-14199`;
`ACKASK`/`askAcks` `14200-14210`; `askAcksIfWaiting` `14212-14218`; `onAck` `14219-14238`; `scanReads`
`14239-14288`; `readSoon` `14289-14290`; `wireReceipts` `14291-14301`; delivery ack calls `9343-9344`,
`9428-9429`, `13285-13288`, `13395-13398`, `19445-19462`; meta apply `2694-2696`; authorize
`2805`; audit text `3501-3504`.

Seen store: block `14303-14538`; comments `14303-14317`; `SEEN`/`SEEN_MAX` `14318-14319`; `seenKey`
`14320`; `seenStore` `14321-14329`; `seenSave` `14330-14343`; `seenNote` `14346-14353`; `seenTime`
`14355-14358`; `seenWhere` `14360-14364`; `seenAck` `14365-14373`; `seenBoxKey` `14374-14379`;
`seenKnown` `14381-14397`; `seenPlaces` `14403-14437`; `seenCovers` `14439-14443`; `seenHeads`
`14449-14467`; `seenMenu` `14469-14475`; `seenDraw` `14478-14517`; `seenSoon` `14519-14523`; `seenReack`
`14528-14538`; cleanup `2608-2611`, `30500-30515`.

View-once seen rows: comments `19675-19706`; `voSeenBy` `19741`; `voSeenRow` `19782-19800`; `voSeenQueue`
`19801-19809`; `voSeenFlush` `19810-19820`; opened row `20106-20111`, `20235`.

Bot/MCP side: `sealPresence`/`presenceFor` `mcp/hive-mcp.mjs:4723-4754`; `PRES_STATES` `4730`;
`tools/bot-presence.mjs:1-28` (semantics), `32-64` (status → online/idle/dnd), `72-97` (channel),
`103-154` (`createBotPresence`: tick 15 s, reseal 10 min); `mcp/realtime.mjs:141-239` (join/config/track/
broadcast-not-used), `19-22`, `102-107`; `mcp/fake-realtime.mjs:23-80`; tests `mcp/test.mjs:50-87`
(app.js slice incl. `presenceSigOk` at `82`), `393-429` (presence oracle), `2947-2964` (bot presence);
`tools/claude-bot.test.mjs:906-958` (join/track/reconnect frames), `959-1010` (reseal/untrack);
`tools/claude-bot.mjs:36-38` (bot sends no typing).

---

## 12. Implement in Rust — numbered checklist

Target modules (names are suggestions; existing `hive-core` files in `clients/rust/hive-core/src/` are
referenced where an API already exists): `hive-core/src/realtime.rs` (new, Phoenix transport),
`live.rs` (seal/unseal of broadcast payloads), `presence.rs`, `typing.rs`, `receipts.rs`, `seen.rs`;
GUI work in `hive-gui/src/main.rs` (+ `theme.rs`). `canon.rs`, `identity.rs`, `crypto.rs`, `layer.rs`,
`event.rs`, `model.rs`, `session.rs` already exist.

Order matters: 1-8 give the signature oracle, 9-16 presence online, 17-19 status/idle, 20-23 typing,
24-31 receipts, 32-40 seen heads, 41-44 tests/interop.

1. **Pin the constants** in `presence.rs`/`receipts.rs`: `PRES_FRESH_MS = 2_400_000`,
   `PRES_RESIGN_MS = 600_000`, `IDLE_MS = 600_000`, `STATUS_TICK_MS = 30_000`, `TYPING_THROTTLE_MS = 3_000`,
   `TYPING_TTL_MS = 5_000`, `ACK_DLV_MS = 1_500`, `ACK_READ_MS = 500`, `ACK_IDS_PER_MSG = 200`,
   `ACK_IDS_PER_FLUSH = 1_000`, `READ_DWELL_MS = 2_000`, `READ_SCAN_MS = 2_000`, `ASK_GAP_MS = 15_000`,
   `REACK_GAP_MS = 10_000`, `REACK_GAP_ASKED_MS = 3_000`, `SEEN_SAVE_DEBOUNCE_MS = 1_500`,
   `SEEN_MAX = 5`, `SEEN_BOXES = 80`, `SEEN_UIDS = 60`, and unit-test them against the table in §10.3.
2. **Split signing from sealing for live payloads.** `event::new_event_at` currently uses one `room` for both
   the signed string and the seal AAD, and always adds `k`-agnostic fields to a map that it then seals.
   Expose (without changing row behaviour) a `sign_event(identity, server_id, room, body: &mut Map,
   ts_ms) -> Value` that adds `s/v/nc/ts/pk`, signs `canon(unsigned)+"|"+server_id+"|"+room`, adds `sig`;
   and a `seal_payload(key, epoch, aad, value)` that json-encodes/seals with the AAD and applies the
   `e<n>:` iv prefix when `epoch > 0`. Presence needs room `"presence"` + AAD `"presence:<server id>"`;
   typing/ack need AADs only. Add a test that `signing_payload`/`canon` produce the same bytes as
   `upstream-hive/app.js` `canon`+`signEvent` for the presence body.
3. **Presence body type** (`presence.rs`): `PresenceBody { n: String, idle: bool, st: Status, cs: Option<CustomStatus> }`
   with `Status` serde `"online"|"idle"|"dnd"` (exclude `invisible` from the wire enum; model the user
   preference separately as `UserStatus` including `invisible`), and `CustomStatus { t, e, until }`
   (`t` collapsed ≤80, `e` a single emoji or empty, `until` 0/future; `norm_custom` mirroring
   `app.js:14591-14597`). Only include `cs` when present.
4. **Build and seal presence** (`presence::seal_presence`): given `ServerState`, `Identity`, `ts_ms`,
   body: `n` = display name or `"someone"` (raw on send; 30-char clean is a receive-side rule),
   `sign_event(room = "presence")`, then `seal_payload(aad = "presence:" + server_id, epoch =
   state.epoch() if protected else 0)`; return `{iv, ct}`; `None`/error when the current key is missing
   (caller must untrack).
5. **Verify presence** (`presence::sig_ok(server_id, payload: &Value, now_ms, cache) ->
   PresenceCheck::{Unsigned, Bad, Stale, Ok{uid}}`) exactly per §3.3: type gate (`v==2`, strings, uid regex
   `^[A-Za-z0-9_-]{22}$`, numeric ts, string nc; no nc-length/replay check), freshness ±40 min,
   `pk` = 65 raw bytes and `uid_of(pk)==s`, ECDSA verify over `canon(payload−sig)+"|"+sid+"|presence"`,
   cache key `format!("{sid}|{sig}")` with a size cap (2,000, clear-all on overflow) — do not over-cache
   across servers (the server id is in the key).
6. **Decrypt live payloads** (`live::unseal_live(state, aad, iv, ct) -> Value`): parse `iv` with
   `layer::parse`; reject `Layer::KeyExchange` and, for protected servers, any epoch below
   `state.epoch()` ("old key"); look the key up in `state.ring` (error → ignore the entry, do not show it);
   `crypto::unseal(key, aad, iv_body, ct)`; serde parse. Never fall back to the legacy key.
7. **Unit-test presence against the JS oracle**: port the cases in `mcp/test.mjs:393-429` using
   `upstream-hive/mcp/test.mjs`'s app.js slice (`presenceSigOk` is exported there) as the reference: valid
   accept; altered `st` reject; other server id reject; ±41 min stale, +30 min accept; unsigned accepted as
   unsigned; wrong-key/uid mismatch reject; row-signature-as-presence reject; `e3:` iv prefix and unknown
   `st` normalisation; name clamp happens on receive.
8. **Publish the presence envelope** into the transport: after the channel join reply, send the
   `presence` frame with `{type:"presence", event:"track", payload:{iv, ct}}` (exact JSON, ref/join_ref
   set, see §1.3 and `tools/claude-bot.test.mjs:921`); re-send the same `{iv,ct}` after every reconnect;
   `untrack` for invisible/key-loss/leave; ignore or coalesce repeated identical payloads
   (`mcp/realtime.mjs:223-227` sends only when changed).
9. **Realtime transport module** (`realtime.rs`, if not already planned elsewhere): connect to
   `<url>/realtime/v1/websocket?apikey=<key>&vsn=1.0.0` (object envelopes, as Hive's MCP does; the browser
   app's vsn 2.0.0/binary broadcast frames are covered in `docs/map/realtime-wire.md`), `phx_join` with the
   exact config from §1.2 (presence `{key,enabled:true}`, `broadcast:{ack:false,self:false}`,
   `postgres_changes` INSERT filter), heartbeat 25 s on topic `phoenix` (dead when a heartbeat is
   unanswered), `phx_reply`/`system` gating, backoff 2 s→5 min (≥15 min on quota), clean leave (`untrack`,
   `phx_leave`, close). Expose typed events, not raw strings.
10. **Presence state aggregation**: keep per-connection-key metas from `presence_state`, apply
    `presence_diff` joins/leaves/updates, take the last meta per key, and hand the full
    `[(key, iv, ct)]` snapshot to the presence pipeline on every change (mirror `presenceState()` at
    `app.js:782-789`). Never assume events arrive in order; deduplicate by `(key, iv, ct)`.
11. **Presence projection** (`presence::update_members`): port `onPresence` §5.1 with a monotonic sync
    sequence guard: decrypt+verify all entries first; drop `bad`/`stale`; signed-first; unsigned rejected
    for uids in a per-server `signed_uids` set or for AI members (bots — get the `botSelf`/`botMark`
    sets from the settings-log replay); dedupe by uid; skip self when invisible; project
    `{uid, name = clean(n,30)||"someone", st, idle, cs}` with `presence_of` mapping
    (`STATUSES[st] && st!="invisible"` else `idle ? idle : online`); append self when invisible; sort
    `idle` ascending then name (`localeCompare` semantics); store; emit "newly online" for the repair loop.
12. **Expression of "who is online"**: expose `online_members()` (the projection, including self unless
    invisible), `member_count_excluding_invisible()`, and `is_online(uid)`. Keep the raw `{key, iv, ct}`
    list too so a GUI can redraw after status changes (`lastPresence`).
13. **Online/offline member list** (GUI): hoisted role groups → Online → Offline (roster members not left,
    not banned, not present, sorted by name; banned filtered from both), per-tab "In channel / Others / All"
    filter, count header; status dot/class per `memberStatusClass`, custom status line under the name,
    "(you)", owner crown, timeout icon, AI tag. Do not invent an offline list from presence.
14. **DM/group/friend presence** (GUI): for a DM server use the same projection; `peer_status`:
    missing/invisible → offline, dnd → dnd, idle/idle-flag → idle, else online; friend rows show the peer's
    custom status. Redraw on presence changes (the app's `homeSoon` debounce).
15. **Bot presence compatibility**: a Rust client must *accept* bot presence (signed payload with
    `st in {online,idle,dnd}`, `cs:{t,e:"",until:0}`, name ≤30) and must require signatures for AI members;
    optionally *send* bot presence itself if it later runs an automation identity (reuse step 4).
16. **Presence side effects**: fire the repair loop on a new online uid (step 39), include `self.members`
    in any protected-server helper selection (lowest-uid online roster member with the current key), and
    expose the plugin-style `presence.online` list (non-invisible names, ≤500) only to trusted local
    consumers/plugins.
17. **User status model**: `UserStatus {Online, Idle, Dnd, Invisible}` persisted with the user's settings
    (local file for a native client); `effective_status()` = idle when preference is Online and the idle
    tracker says so, else the preference; `IdleTracker { last_activity: Instant, auto: bool }` with a
    30 s tick recomputing `auto = now - last >= 10 min`. Record activity from pointer/keyboard/wheel/
    touch/focus events (throttle pointermove to 5 s, as the app does).
18. **Publish status on change**: on any status/custom-status change, on auto-idle transition, on
    custom-status expiry and on the 10 min re-sign due, rebuild the presence payload for every server and
    track it (a "retrack_all" work item); in invisible state, untrack instead; on visibility return after
    ≥20 s, retrack all (a phone's socket may have dropped presence).
19. **Custom status**: normalise exactly (§4.3), store expiry, clear on the 30 s tick when expired and
    re-track; render under the user's name.
20. **Typing send** (`typing.rs`): on composer input, if the text is non-empty, not editing, the per-user
    setting is on and ≥3 s since the last send (one global timestamp, reset to 0 after a successful
    message send): seal `{n, s: uid, c: current_channel_id}` with AAD `"typing:"+server_id` (epoch layer,
    unsigned) and send the `broadcast`/`typing` frame. Main composer only — match upstream (no typing from
    the thread composer).
21. **Typing receive**: decrypt with the typing AAD; ignore own uid; store `{name: clean(n,30)||"someone",
    channel, deadline = now + 5 s}` per uid, refreshing on each payload; drop on the sender's incoming
    message; expiry sweep/TTL in the render loop; render only entries for the open channel with the exact
    three messages ("X is typing…", "X and Y are typing…", "Several people are typing…").
22. **Typing setting + persistence**: a user setting "Send a typing indicator" (default on), serialised
    with the chat preferences; off means never send (you type unseen).
23. **Typing security note**: typing is sealed but unsigned — do not present it as authenticated; a member
    can spoof names (document it next to the UI docs).
24. **Receipts setting decoding**: from the settings-log replay, apply
    `{k:"server-setting", key:"receipts", value:"delivered"|"read"}` last-wins (resetting on rebuild);
    store `Option<ReceiptsMode>`; `receipts_mode(server)` = read when the view-once mode is on, else the
    setting, else delivered. Refuse to author the event without Manage server; lock the setting while
    view-once is on (match the app's UI rules).
25. **Ack encoders** (`receipts.rs`): `DeliveredAck {k:"delivered", s, n, ids: Vec<String>}`,
    `ReadAck {k:"read", s, n, ids, ts: Vec<i64>}` (ts aligned with ids, 0 when unknown),
    `WantAck {k:"want", s}`; ids are decimal strings. Seal with AAD `"ack:"+server_id`; send as
    `broadcast`/`ack`; skip if not joined (queue for the re-ack path) or no current key.
26. **Ack receive**: unseal; reject non-object, non-string `s`, own uid; on `want` schedule a re-ack after
    ≥3 s; require `ids` array; for the first 200 entries upsert `receipts[message_id][uid] = {name,
    read: kind=="read" || previous.read}` (sticky read); on read also feed the seen store with
    `seen_time(ts[i])`; prune the receipts map above 5,000 ids; invalidate the delivery UI.
27. **Delivered ack producers**: on each live message from another user in a visible channel/thread (channel
    rows only when the channel is visible and the message isn't a folded-off bot message; thread rows
    unconditionally) enqueue delivered; after history/thread load enqueue delivered for the **newest
    message per other author** (≤100, numeric ids); on send-later delivery; on the repair path (step 30).
    Queue idempotently per batch.
28. **Read ack producers**: only when `receipts_mode == Read`; only for messages rendered at least partly
    inside the visible log viewport, from others, not already acked this session (`read_sent: HashSet`);
    focused window → immediately; visible but unfocused → after 2,000 ms of continuous dwell; hidden
    window → never. On ack: record my own position in the seen store with `now`, and (view-once) only when
    focused. Provide the GUI with a "mark visible" API so the policy is testable without egui.
29. **Ack batching**: per-server queue `{delivered: BTreeSet<String>, read: BTreeSet<String>,
    read_at: HashMap<String,i64>}` flushed on a timer at now+1.5 s (delivered) / now+0.5 s (read),
    one broadcast per kind per flush, at most 1,000 ids taken from the end and chunked by 200, newest
    last; discard when the server is no longer loaded.
30. **Ack repair (`want`/reack)**: `ask_acks(server)` at most every 15 s when the socket resubscribes or
    the GUI asks (tab visible while last own message is unconfirmed) — send `{k:"want"}`; on `want`
    received and for the "someone came online" trigger, schedule `seen_reack(server, gap)` with a random
    0.5-3 s delay (300 ms after reconnect), which (a) enqueues delivered acks for the newest message per
    author in every loaded box, (b) in read mode enqueues read acks for my stored furthest position per
    channel/thread with its stored timestamp. Rate-limit: 10 s normally, 3 s when asked.
31. **Seen store persistence** (`seen.rs`): model `SeenStore = HashMap<BoxKey, HashMap<Uid, SeenRow {
    message_id: String, at_ms: i64, name: String }>>` with `BoxKey = Channel(id) | Thread(id)`; JSON
    shape exactly as §8.1 (array tuple `[id, at, name]`, outer keys raw channel ids / `"t:"+thread_id`);
    file per server or one file for all (native client's choice), validated on load (plain object,
    per-entry uid/id checks); debounce writes 1.5 s; prune to 80 boxes / 60 uids by recency; delete on
    leave; wipe on database reset detection.
32. **Seen store writes**: monotonic by numeric message id; validate uid `^[A-Za-z0-9_-]{22}$` and id
    `^\d{1,18}$`; keep an older name when the new one is empty; loose-pending map for acks about messages
    not loaded yet (cap 3,000 ids), drained when the box loads.
33. **Seen timestamp plausibility**: accept an ack's `ts[i]` only in `(now−90 d, now+60 s)`, else now.
34. **Seen merge** (`seen_known`): merge store (my positions + others'), drained loose acks, view-once
    `seen_by` rows (row `created_at` − clock offset); keep the furthest id per uid.
35. **Seen placement** (`seen_places`): implement the bottom-up walk exactly (§8.6): only in read mode;
    readers = known + signed reply authors + reactors in the box; drop left/banned/self; skip deleted/
    expired/local/non-numeric/`lat` rows; author's own message counts (no head when it's the last message
    or a 1:1 DM); heads for everyone whose furthest id ≥ row id; reactions on the row; first row with any
    gives `deep`; sort each head list by read time. Build `seen_covers` on `deep`.
36. **Heads UI** (GUI): at most 5 latest reader avatars plus "+N" with tooltip "Seen by <name> ·
    <time>"; click opens the full list (latest first) for that message and later; diff-update to avoid
    flicker; suppress "✓✓ Delivered" when `seen_covers` is true; heads never in delivered-mode servers.
37. **Sender status text**: compute "✓ Sent" / "✓✓ Delivered" only for my last non-local, non-deleted
    message in a box; delivered = an ack for it or any later message, or a later message/reaction/signed
    row from another author after it, or their ack of the newest message; in read mode show heads/seen
    instead when covered; optimistically show "sending" for local messages and "failed" with retry.
38. **View-once adjacency**: if/when implementing view-once, parse signed `{k:"seen", ids, exp}` rows in
    channel/thread rooms (only signed, ids < row id, future exp; `o:1` for opened attachments) into
    `box.seen_by` and merge them in step 34-35; otherwise ignore those rows for the receipt model.
39. **Wire the repair loop end-to-end**: presence projection (step 11) "new online uid" → reack; socket
    SUBSCRIBED → ask_acks + reack(300 ms); `want` received → reack(3 s); GUI visibility regained while
    last message unconfirmed → ask_acks; keep all timers per server and cancel on leave.
40. **Native status/idle persistence**: persist the user's `UserStatus` and custom status with the other
    user settings; on startup, publish presence after the server's settings log/key ring is loaded (never
    before).
41. **Golden JSON tests**: freeze the three unsealed payloads and their sealed envelopes generated with a
    fixed identity/IV (or compare `canon` strings and AADs): presence (with and without `cs`), typing,
    delivered/read/want acks; assert base64url, iv layer prefix (`e<n>:` protected vs bare), and the exact
    `canon(...)+"|"+server_id+"|presence"` signing string.
42. **Interop tests against app.js**: (a) run the app.js slice from `upstream-hive/mcp/test.mjs:50-87`
    under Node and feed it a presence payload produced by the Rust code (sealed with the same secret's key,
    AAD `presence:<server id>`), expect `presenceSigOk` ok and `{ok:true,uid}` (the reverse direction is the
    existing 1e test); (b) node fixture for `tools/claude-bot.test.mjs:906-958`-style socket checks: join
    frame, first track after the join reply, re-track after reconnect, untrack on `invisible`/lost key, no
    frames before the join reply; (c) verify a Rust-encrypted typing/ack payload is decrypted by
    `app.unseal(key, "typing:"+id, …)` / `"ack:"+id`; (d) one live round-trip with a real app tab to confirm
    server-side serializer bridging for broadcasts (see §14 item 7).
43. **Fixture servers**: use a demo/`?demo` tab or the MCP fake backend (`mcp/fake-realtime.mjs`) to test
    multi-person presence (two identities on one server), idempotent presence diffs, idle transitions and
    the read/seen flow; keep the app open against the same real server when testing the JS side.
44. **Documented degradation**: mark typing and receipts as cosmetic/optional features in the client docs:
    a client without them still reads/sends fine; presence is required for the member list, protected-server
    key-grant helper selection and the repair loop; receipts are not server-stored, so a client that never
    re-acks loses cross-session read state for others (only `hive-seen-` local positions survive).

Effort: transport+presence **M** (½-1 day on top of the existing realtime transport), status/idle **S**,
typing **S**, receipts+seen store **M-L** (the seen-heads placement rules and the repair loop are the fiddly
part), UI **M**. Everything except presence can be deferred without breaking messaging.

---

## 13. Test assets already in the tree

| Asset | What it proves |
|---|---|
| `upstream-hive/mcp/test.mjs:50-87` | slices `canon`, `signEvent`, `seal`/`unseal`, `presenceSigOk` etc. out of `app.js` and runs them under Node — reusable as the JS oracle for the Rust port |
| `upstream-hive/mcp/test.mjs:393-429` ("1e. bot presence vs app.js") | presence signature/freshness/AAD/prefix/state-normalisation oracle |
| `upstream-hive/mcp/test.mjs:2947-2964` | bot presence reseals on a timer with zero REST requests; one shared socket for presence + rows |
| `upstream-hive/tools/claude-bot.test.mjs:906-958` | exact join/track/untrack frames, reconnect re-track, leave sequence, dead-heartbeat detection |
| `upstream-hive/tools/claude-bot.test.mjs:959-1010` | `createBotPresence`: reseal only on status change or every 10 min, untrack on skip, survives failing seal |
| `upstream-hive/mcp/fake-realtime.mjs` | in-process Phoenix/Realtime server (join replies, "Subscribed to PostgreSQL", presence reply, `rt.insert`) for offline end-to-end tests |
| app.js demo mode (`?demo`, `?demo=<name>`) | two tabs = two people, full presence/typing/ack state machine over BroadcastChannel (fixture for GUI tests) |

---

## 14. Corrections / risks for the map set

1. **`protocol.md` §7.1** says the presence key is "myUid (the 22-char uid)". That is wrong: the app passes
   the legacy per-server random id (`hive-me-<server id>`, `app.js:2529-2530`, `2555`) and the uid comes from
   the signed payload (`app.js:9605`). A native client may use any opaque key; dedupe must be by payload uid.
2. **`protocol.md` §7.4** calls read receipts "optional for an MVP" — true, but the "seen heads" are the
   user-visible read receipt; a client without the seen store will show other people's read positions only
   while *it* is online and they are online (no cross-session repair).
3. **Presence freshness does not expire a listed member**: the 40 min window gates the *signature*, not the
   presence state; a member whose app died stays in the Realtime state until the server removes the
   connection. Do not add a "stale presence" GC on the receive side without checking the app (it does not).
4. **The presence signature has no replay protection** (no nonce registry for presence; `presenceSigOk`
   never touches `s.nonces`). Only the 40 min window limits replay. Do not tighten the Rust verifier beyond
   the app's rule or legitimately cached/re-signed payloads may be rejected.
5. **No receipt storage exists**. Any feature that needs receipts across sessions must implement the
   `seenReack` re-send loop and/or the `hive-seen-` local store; there is no server table to query.
6. Numbers in this doc come from a read-only study of the working tree at the mapping date; if `app.js`
   drifts, re-run the greps in §11 before quoting a line number.
7. **Envelope version mismatch is a real interop risk for typing/acks only.** The browser app negotiates
   vsn 2.0.0 (array text frames) and sends typing/ack broadcasts as **binary** Phoenix frames
   (`docs/map/realtime-wire.md` §2.2-2.3, §8.2). Hive's own non-browser client uses vsn 1.0.0 object
   frames, which this doc specifies. Presence (`presence` push / `presence_state`) is JSON in both, so a
   vsn 1.0.0 Rust client gets presence interop directly; typing/ack interop with real app tabs should be
   validated live (the server normally bridges serializers per subscriber, but that is not proven in-tree).
   Recommended: request vsn 1.0.0 (matches `mcp/realtime.mjs` and its tests), then test one round-trip
   each direction against a real app tab before advertising app-parity typing/receipts.
