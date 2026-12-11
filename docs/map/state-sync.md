# Hive client architecture: state, realtime sync, rendering

**Target:** `upstream-hive/app.js` (read-only reference clone; not modified).
**Measured:** 2,089,941 bytes, **31,537 lines**, one IIFE. Parsed with acorn:
**1,747 function declarations** (the "1,747 functions" in the brief is exact), 151 function expressions,
4,044 arrow functions (5,942 callable nodes total). All line references below are `upstream-hive/app.js`
unless stated otherwise. The brief's 31,103 lines is stale; the clone on disk has 31,537.

Other files in the client: `index.html` (loads `config.js`, `theme.js`, `qr.js`, the Supabase UMD bundle,
then `app.js` deferred), `theme.js` (140 KB theme/effect engine, `window.HiveTheme`), `qr.js`, `sw.js`
(notification click handler only — no asset caching), `style.css` (333 KB).

DOM API counts (measured on the whole file): 162 `document.createElement` calls, **2,229 `mkEl()` calls**
(the real element factory, line 5429), 241 `addEventListener`, 489 `textContent`, 5 `innerHTML`,
11 `replaceChildren`. The low `createElement` count is misleading: nearly all DOM is built through
`mkEl` and its 2k call sites, plus per-row builders invoked in loops.

---

## 1. State shape

There is no store, no `useState`, no observable model. State is a set of **closure-scoped mutable
singletons** (one IIFE) that every function reads and writes directly. The root is `const S` (line 955),
plus ~30 other module-level objects/`let`s and a large per-server object graph.

### 1.1 The `S` root (line 955)

```js
const S = {
  name: "",             // my display name ("hive-name")
  servers: new Map(),   // id -> server object (every joined server, DM and group DM)
  order: [],            // server ids in rail order ("hive-servers" persisted separately)
  current: null,        // open server id
  swReg: null,          // service worker registration
  compose: null,        // composer reply/edit state {mode,id,n,t}
  installPrompt: null,  // PWA install prompt
  attach: [],           // files waiting in the composer
  marker: null,         // {chId, at}: where the "new messages" line goes
  sound, theme, emoji, emojiMine, // local appearance prefs mirrored from localStorage
};
// added later from various places: S.home, S.jumpNew, S.gifThread, S.lastSearch,
// S.appInstalled, S.serversLoaded
```

`cur()` = `S.servers.get(S.current)` (10297); `curChannel()` = `s.channels.get(s.current)` (10298).
Both are called everywhere, including inside pure-looking render code.

### 1.2 Server object

Created by `addServer()` (2526), then decorated by `govInit()` (2844), `protInit()` (3882),
`dmInit()` (23012) and a dozen feature modules. 86 distinct fields are assigned to server objects over
the file. The structurally important ones:

| Group | Fields |
|---|---|
| crypto/identity (`deriveServer` 395 spread at 2532) | `secret` (32-byte invite secret), `key` (server AES-GCM key), `id` (public hash), `metaRoom` (settings-log room hash), `roomFor(channelId)` (per-channel room hash; memoized by `govInit` 2852), `proof`, `pid` (sha256 of proof: registered id of a protected server), `kx` (key-event layer key), `wt0` (write token at epoch 0), `knockRoom`, `knockToken` |
| identity in this server | `me` (signed uid), `lme` (legacy random sender id), `joinedAt`, `joining` |
| rail / presence | `name`, `status` ("SUBSCRIBED" etc.), `members[]` (presence list), `typing` Map, `unread` Map, `lastPresence`, `presSeq`, `presSigned` Set, `trackedAt` |
| channels/categories (settings projection) | `channels` Map<id, channel>, `chOrder[]`, `created[]`, `orderPref[]`, `rooms` Map<roomHash, channelId>, `cats` Map, `catOrder[]`, `catCreated[]`, `catPref[]`, `chCat` Map<channelId, catId> |
| messages | `msgs` Map<channelId, box>, `pending` Map<roomHash, row[]> (rows for channels not created yet), `metaSeen` Set, `metaLastId`, `ready`, `metaCapped` |
| settings replay | `g` (governance, §1.6), `metaLog[]` (verified entries), `metaApplied` (id of last applied entry), `authHist[]` (permission snapshots), `verCache` Map, `nonces` Map, `metaHeld[]`, `metaDefer`, `metaDirty`, `locked[]` (rows waiting for a key), `evalAt`/`evalTs` (row being applied) |
| connection | `conn` (transport adapter), `rawSend` (un-gated send), `catching`, `caughtAt`, `thrCaughtAt` |
| threads | `thr` = `{byId, byRef, rooms, early, init, catching}` (13155) |
| keys (protected servers, 3880–3892) | `ks`, `ek`, `wtc`, `kc`, `ekc`, `prevs`, `prevsC`, `absorbed`, `keyGot`, `locked` |
| lobbies/joins | `lobbies`, `lobbyRooms`, `lobbySeen`, `lobbyLast`, `joinReqs`, `knocks`, `granting`, `grantTry`, `lobCtx`, `lobbyBusy` |
| timers/flags | `queue`, `protTimer`, `rotating`, `rekeyBusy`, `gone`, `rosterTry`, `welcomeShown`, `ckTimer`, `ckBusy`, `seeWas`, `rpShown` |
| feature attachments | `dm` (DM descriptor), `receipts`, `vo`/`voLog` (view-once), `eh`/`ehLog` (edit history), `vofAny`, `leaveRot`, `mentions`, `dbInfo` |

### 1.3 Channel object — and the split-brain around it

A channel is created in `applyMeta` on `{k:"channel"}` (2639–2652):

```js
s.channels.set(m.id, {
  id: m.id,
  name: channelSlug(m.name),
  room,                  // hash of this channel's realtime room
  plain: m.plain === true, // "not encrypted": rows are plaintext JSON
});
// later, mutated in place:
//   c.mode   — "normal" | "silent" | "important" (setChannelMode 13059)
//   c.topic  — string (topic event 2657)
```

Everything else about a channel is **not on the channel object**: slowmode, announcements, TTL,
permission overrides, channel type (forum/media), age restriction, minimum role, AI mode, archiving
live in `s.g.chans` (Map<channelId, entry>) via `setChan` (3189), whose default entry is
`{slow:0, ann:false, ttl:0, ow:{r:Map, m:Map}}`. See §8.5 for why this split is painful.

### 1.4 Message-log box (per channel / per thread)

`boxFor()` (9195) creates it lazily:

```js
{
  rows: [],            // display order: by created_at string (insertSorted 9203)
  byId: Map,           // id -> message
  seen: Set,           // row ids already applied (dedupe)
  pendingFx: Map,      // messageId -> [edit/del/react fx] that arrived before the message
  pins: Map,           // pinned message id -> pin record
  last: null,          // newest created_at (read-marker input)
  firstId: null,       // lowest row id loaded ("load older" cursor)
  lastId: null,        // highest row id loaded (catch-up cursor)
  loaded, more, batch, // history loaded?; another page exists?; batch = suppress per-row renders
}
// dynamic extras: local (optimistic "sending" copies), fxBy (receipt row-by-row), pins...
```

Thread boxes (13166) are nearly identical but use `first` (created_at) and later `tFirstId`/`tLastId`
as explicit paging cursors (13419).

### 1.5 Message object

Built in `handleRowInner` for `{k:"msg"}` (9314–9325):

```js
{
  id: String(row.id), at: row.created_at,
  s: sender uid, n: display name, t: text (≤ MAX_LEN/LONG_MAX),
  files: [...], vf: [...] (view-once), re: reply-to id,
  edited: false, deleted: false, reacts: null,
  es: sender's emoji pack, sl: silent, im: important, gt: greentext,
  exp: disappears-at ms, rex: reply's expiry, exp0: original exp,
  vo: view-once mode at row, vch: channel id,
  iss0: "is a top-level issue at this row" (issue mode),
  pt: stored as plaintext (open/pre-encryption channel),
}
// added by hooks/other kinds: v, ev, sec, ls (verification flags from govMsg 3679),
// th (thread id), local/send/cn (optimistic), botOff, poll, cl (checklist), fw (forward),
// dice, rp (role picker), rxBy, fxRows, reacts...
```

### 1.6 Governance state `s.g` — the replay product

`govDefaults()` (2821) defines the full shape:

```js
{
  seen, v2, secured, securedAt, owner, deleted, creatorBy, createdAt,
  roles: Map<rid,{id,name,color,perms,hoist,mentionable,...}>, roleOrder: [],
  memberRoles: Map<uid,[rid]>, bans: Map, roster: Map<uid,{uid,name,joined,left,...profile}>,
  profile: {desc,icon,banner}, welcome: {...}, pick: [], pickSince, nicks: Map,
  timeouts: Map, warns: Map, chans: Map<chId,{slow,ann,ttl,ow,…}>, audit: [], ignored,
  ignoredList: [], moved: Map<oldUid,newUid>,
  // protected servers: prot {pid,at}, epoch, epochs[], access, maccess, oFrom,
  // invites, admits, reqDone, approval, ckeys
  ttlLog: [], clears: Map, clearLog: [], encLog: [],
  botSelf: Set, botMark: Map<uid,by>, plugins: Map<id,{on,perms,…}>,
  botCfg: Map<uid,cfg>, props: Map<id,proposal>,
  // transient during replay: now (row time), dm
}
```

`s.g` is the **only** representation of roles/permissions/bans/roster/settings; it is rebuilt from the
log (`rebuildMeta`), never persisted as a document.

### 1.7 Threads

`s.thr` (13155) is `{byId: Map, byRef: Map<parentMsgId, thread>, rooms: Map<roomHash, threadId>,
early: Map, init, catching}`. A thread object (13159):

```js
{ id, room, chId, ref (parent message), name, nameAt, closed, stateAt,
  starter, starterN, at, tags[], tagsAt, stub, lost, mine, unread,
  box: {rows, byId, seen, pendingFx, pins, last, first, loaded, more, batch} }
```

### 1.8 Session, account, identity, prefs, DMs, plugins

- `ID` (481): `{uid, pk, priv, ready}` — ECDSA P-256 identity; `uid = b64u(sha256(pubkey))[0..22]`;
  ECDH key included in `hive-identity` (`epriv`/`epub`), previous ECDH keys in `hive-ecdh-prev`.
- `account` (1309): `{token, user, booted, set(), clear()}`; session in `hive-session`,
  `hive-session-user`; `idVault` (1684) holds the account vault key; `accountRpc()` (1333) is the only
  account backend path (Supabase RPC or `demoAccountRpc`).
- `settingsSync` (15560): snapshot `{v:1, at, theme, emoji, emojiMine, sound, prefs}` sealed with the
  vault key under account key `"settings"`; pushed 1.5 s after a change, merged in `applySynced` (15631).
- `prefs` (14709) = `normPrefs(store.json("hive-prefs", {}))`; global user preferences (notifications,
  keywords, folders, clock, themes, background, chat-box settings, quick reactions, DM policy...).
- `DM` (22745): `{social, byUid, loading, inbox, inboxSeen, tab, view, dirSql, blockSql, ...}`;
  `DM.social = {v:1, p:{uid:peer}, g:{groupId:group}}` merged from account key `"social"`.
- `PL` (25717): plugin runtime state — `reg` (registry, stored `hive-plugins` v2), `run` Map of running
  instances, `built`, `stopped`, sandbox docs/frames, `notes`, etc. Server plugin state is
  `s.g.plugins`; per-plugin data lives in `hive-plugin-data-<id>` / `hive-plugin-sdata-<sid>`.
- `T` (13136): `{s, id, compose, attach}` — the thread open in the side panel.
- `NAV` (11514): `{ready, busy, idx, max}` + `hive-nav-max` in sessionStorage.
- Receipts/acks: `receipts` Map (13886), `readSent` Set, `ackQ` Map (13888), `ACKASK` (14203),
  `RX` (14247), `SEEN` (14318) — all module-level, per-process, never reset wholesale.
- Dialog state objects: `SD` (server settings), `CS` (channel settings), `US` (user settings),
  `BD` (bot drafts), `SETUP`, `ISS`, `BOARD`, `DGB`… each a mutable global holding "what dialog is open
  and what was typed".
- Caches: `PRES_CACHE` (679), `imgJobs`/`imgReady` (8904), `fileCache` (9746), `fpDone`/`fpJobs`
  (29307), `MCACHE` (9470), `drawable` emoji probe (1003), `kwCache` (14920).
- Top-level `let` singletons (~35): `sbClient`, `renderTimer`, `threadRenderTimer`, `sideDrag`,
  `railDrag`, `menuEl`/`menuSub`/`menuOpener`, `emojiGroups`, `shortcodes`, `audio`, `vrec`, `vNow`,
  `remTimer`, `inboxTimer`, `bootDone`, `myNicks`, `fpIO`, etc.

### 1.9 Implicit invariants (nowhere declared, everywhere assumed)

- `box.rows` is sorted by `created_at` while all paging/replay cursors are **row ids** (§6).
- `s.metaApplied` must equal the id of the last entry in `s.metaLog`; out-of-order arrival forces a
  full rebuild (2955).
- `s.ready === false` until the whole settings log has been replayed; until then live rows are held.
- `s.g` is only valid after a complete replay; `authHist` must contain a snapshot for **every** row that
  changes permissions (`AUTH_KINDS`), otherwise `can()` answers for the wrong moment.
- A channel's permission-relevant fields live in `s.g.chans`, its identity in `s.channels`, its room in
  `s.rooms`, its data in `s.msgs` — four maps that must agree.
- `log._last`, `log._lastRow`, `log._markerDone`, `log._blk`, `log._blkRuns` are render state stored on
  the DOM node and reset by `log.textContent = ""`.
- Encrypted row layers (`iv` prefixes) must match the server epoch/channel key version for the row
  (`rowAllowed` 4000); violations are silently dropped.

---

## 2. The event model

All history — chat **and** server configuration — is an append-only list of rows in one Postgres table
`messages(id bigint, server, room, iv, ct, created_at)`. The client sees `{id, server, room, iv, ct,
created_at}` only (`ROW_COLS` 774). `ct` is AES-GCM ciphertext of a JSON payload (or plaintext JSON when
`iv === "plaintext"`; or `0x00` + deflate-raw JSON for long rows). The `iv` prefix selects the key layer
(`layerOf` 3947): `x` = key-event layer (`s.kx`), `e<n>` = server key epoch, `c<cv>:` = private
channel key version. Chat rooms vs the settings room are distinguished by `row.room`:
`row.room === s.metaRoom` → settings; `threadRoom = s.roomFor("thread/"+id)` → thread; otherwise a
channel room via `s.rooms`.

### 2.1 Ingest pipeline (every row)

```
transport handler        conn.row(row)  →  enqueue(s, () => handleRow(s, row, live))   (2549)
  s.queue                per-server promise chain: rows applied strictly one at a time       (2571)
handleRow                sets s.evalAt = row.id, s.evalTs = row.created_at                 (2868)
handleRowInner           branch by room:                                                      (9228)
  metaRoom  → decrypt openRow → metaArrived → applyEntry  (settings; §2.5)
  knock/lobby room → lobbyRow (protected servers)
  thread room → threadRow → handleThreadRow (13224)
  channel room → s.rooms.get(room) → box → decrypt → rowAllowed → gateEvent → kind dispatch
```

`openRow` (3986) picks the key by layer and returns `{p, L, cv}` / `{locked}` / null (junk).
`gateEvent` (3648) verifies the signature and evaluates permissions **at the row's id** via
`authAt(s, Number(row.id))`, returning `{ok, sec, ev, mm, lm, bot}` or null (drop). Signature checks are
cached per row id in `s.verCache`; the same signed event replayed in another row is detected via
`s.nonces` and rejected (`verifyRow`/`verifyEvent` 645–671).

### 2.2 Chat row kinds and how each is applied

Inside `handleRowInner` (9309–9400) for channel rows; `handleThreadRow` (13224–13322) mirrors the chat
part for thread rooms.

| `payload.k` | Payload fields | Effect |
|---|---|---|
| `msg` (default) | `t, f, vf, re, es, sl, im, gt, exp, rex, poll, cl, fw, dice, rp, cn, ...` | Builds message object, `govMsg` stamps verification, filters (clear marker, media channels, slowmode), `insertSorted(box.rows)`, `byId.set`, flush `pendingFx`, `adoptLocal` swaps in my optimistic copy, `renderMessage` if viewing else nothing; unread/mention/notification/ack bookkeeping (9341–9357) |
| `edit` | `ref, t, gt` | `applyFx` (9209): only if `mayEdit(msg,f)` (3689: signed message only by its signer); appends edit history if enabled; newest edit by `at` wins; renders via `scheduleRender` |
| `del` | `ref` | `applyFx`: `msg.deleted = true` if `mayDelete` (same sender, or a signed moderator with Manage messages) |
| `react` | `ref, e, on` | `applyFx`: `msg.reacts` Map emoji→Map<uid,name>; custom emoji tokens (`<:name:id>`) allowed |
| `pin` | `ref, on, pn, pt, pat` | `box.pins` Map entries; re-render header+log |
| `vote` | poll vote | `onVote` (polls) |
| `check` | checklist tick/item | `onCheck` (checklists) |
| `issue`, `issue-archive` | issue status / archive | `issueRow` (issue mode) |
| `seen` | view-once ack (signed only) | `voSeenRow` |
| `thread` | `id, ref, name, tags, exp` | creates a thread object; one thread per message (earliest start wins); replays early renames/closes; flushes rows buffered in `s.pending` (13325–13357) |
| `thread-name` / `thread-state` / `thread-tags` | `id, name/closed/tags` | `applyThreadFx` guarded by `at` timestamps and permission "as of" row |

Unknown rows whose channel hasn't been created yet are buffered in `s.pending` (≤300 per room) and
replayed when the `channel` meta event arrives (2652–2653); rows sealed with a key we don't have go to
`s.locked` and are re-applied by `unlockRows` (4220). Edits/reactions for a message not yet loaded are
buffered in `box.pendingFx` (≤100).

### 2.3 Settings/governance row kinds

Settings rows are themselves signed events with a `k`. Two dispatch tables split them:

- **`GOV_KINDS` → `applyGov`** (2815, 3292–3389): `genesis`, `claim`, `owner`, `delete-server`,
  `role`, `role-delete`, `role-order`, `member-roles`, `member`, `profile`, `leave`, `kick`, `ban`,
  `unban`, `timeout`, `warn`, `unwarn`, `welcome`, `self-roles`, `role-pick`, `role-self`, `nick`,
  `server-profile`, `channel-perms`, `channel-settings`, `channel-clear`, `channel-encrypt`,
  `emoji`, `emoji-delete`, `server-plugin`, `bot-mark`, `bot-config`, `bot-proposal`,
  `bot-proposal-done`, `rekey`, `protect`, `keys`, `invite`, `invite-revoke`, `join-deny`, `chan-keys`.
- **everything else → `applyMeta`** (2635–2697, synchronous channel/category/name cache):
  `server`/`rename-server`, `channel`, `rename-channel`, `topic`, `delete-channel`, `order`,
  `category`, `rename-category`, `delete-category`, `category-order`, `channel-category`,
  `channel-mode`, `server-setting` (→ `applyServerSetting` 13896: `receipts`, `viewonce`, `edithist`,
  `approval`). Key events (`protect`, `keys`, `chan-keys`) are then fed to `absorbKeys`/`absorbChanKeys`.

Every kind also needs registration in some subset of: `META_NEED` (required permission, 2804),
`SELF_KINDS` (2810), `MOD_KINDS`, `CHAN_KINDS`, `LOCKED_KINDS` (2813), `GOV_KINDS` (2815),
`AUTH_KINDS` (2816), `KEY_KINDS`/`PROT_KINDS`, an `authorize` branch (2993), an `applyGov`/`applyMeta`
case, and a `describeMeta` (3484) audit string. See §8.6.

### 2.4 The settings-log replay — the heart of the app

> **`applyEntry(s, e)` — line 2965 — is the apply function.**
> It is the single place where one settings event becomes current state. `applyMeta` (2635) and
> `applyGov` (3292) are its projections; `metaArrived` (2944) feeds it; `rebuildMeta` (2955) replays
> the whole log through it.

The server's configuration is not stored as a document. It is a deterministic fold over the append-only
settings log, **in row-id order**, where each event is authorized against the state as it existed just
before that row.

Read path (`readMeta`, 9504):

1. On `addServer` (2561) the **whole** settings log is read, oldest id first — not a window of the
   newest rows, because junk rows must not push real ones out (`MAX_PAGES=30` × `PAGE=1000` = 30,000
   row cap, warning at 9523–9527). It first asks IndexedDB `"hive-meta"` (9470–9499) for rows kept from
   an earlier load, then requests only rows above the highest kept id.
2. `keyPrepass(s, all)` (before replay) finds my key in key events, so the replay doesn't stall on a key
   that arrives later in the log (9502–9519).
3. All rows are pushed through the normal `handleRow` pipeline in `enqueue` (9520), so replay and live
   traffic share one code path.

Per meta row (`handleRowInner` 9230–9258 → `metaArrived` 2944 → `applyEntry` 2965):

1. **Dedupe & hold.** `s.metaSeen` Set by row id; live rows arriving before `s.ready` are pushed to
   `s.metaHeld` (9233) and replayed after the initial read (`govAfterLoad` 2859).
2. **Decrypt.** `openRow(s, s.metaRoom, row)`; if the key is not known yet, `holdRow` (`s.locked`).
3. **Verify.** `verifyRow` (645): ECDSA P-256 over `canon(payload without sig) + "|" + serverId + "|" +
   room`, `pk` hash must equal `s`, `ts` within 10 min of `created_at`, nonce not recycled (replay).
   Result is an entry `{id, at, m, ver, ep, srv}`. (`rekey` targets are pre-resolved async so the replay
   itself stays synchronous — 2947.)
4. **Order.** If `e.id > s.metaApplied` and not deferred, append to `s.metaLog` and apply one entry
   (fast path). Otherwise insert sorted into `s.metaLog` and call **`rebuildMeta`** — reset channels,
   categories, `g = govDefaults()`, `authHist = []`, `metaApplied = 0`, then re-apply every entry
   (2955–2964). Ordering is a hard requirement; one early row costs a full replay.
5. **Apply** (`applyEntry` 2965–2987), step by step:
   - `s.metaApplied = e.id`; `g.seen++`; record `createdAt`/`creatorBy` on first events.
   - `g.now = Date.parse(e.at)` — timeout decisions use the row's time, so a replay reproduces the same
     state.
   - `actor = e.ver.ok ? e.ver.uid : null`; `authorize(s, e, actor)` (2993) checks: signature validity,
     protected-server key layer, genesis/claim/ownership rules, bans/moved keys, bot rules,
     self vs management kinds, role hierarchy, channel permissions... on refusal the event is counted
     in `g.ignored` / `g.ignoredList` (last 200) and skipped.
   - `GOV_KINDS.has(k)` → `applyGov` (roles, roster, bans, timeouts, channel-perm patches,
     channel-settings patches, keys, plugins, proposals...) else `applyMeta` (channels, categories,
     order, names, topics, server settings...).
   - `KEY_KINDS` → `absorbKeys(s, m, {actor, g, id})`: unwraps the key events and may make held rows
     decryptable; `absorbChanKeys` for private channels.
   - Append an audit record `{id, at, actor, n, k, desc, target}` to `g.audit` (`describeMeta` 3484
     produces the human line).
   - If the kind changes who-may-do-what (`AUTH_KINDS`) or changed the bot set, push
     `authSnap(g, e.id)` (2988) onto `s.authHist`. Permission checks during replay and later use
     `authAt(s, rowId)` (2907): binary search in `authHist` to get the state as of any row id;
     `can()` (2916) reads `authAt(s, s.evalAt)` while a row is being handled.
6. **UI side effects.** After the replay/apply, `handleRowInner` calls `renderRail()`, and if this server
   is open `pickChannel/renderSide/renderHead/(openChannel|renderLog)` plus `govChanged(s)` (3583) —
   which fans out to members, header, dialogs, roster sync, protected-server maintenance, private
   channels, view-once, clear/encrypt purges, DM list. (`renderGovHead` etc. are direct DOM calls from
   the settings ingester.)

Consequences: joining a 20k-row settings log means 20k decrypt + verify + authorize + apply operations
before the server is usable; state is recomputable on any device; no settings schema/migrations are
needed for server config; but any out-of-order arrival rebuilds everything.

---

## 3. Realtime

### 3.1 One client, one channel per server

`getSb()` (708) lazily creates a single Supabase client shared by chat and accounts, with
`auth.persistSession=false`, a `netFetch` wrapper (the "database brake": 402/429/503/refused-key answers
pause all requests, 719–764) and `realtime.reconnectAfterMs = netReconnectMs` (767: backoff
1 s, 2 s, 5 s, 10 s, 30 s, then 60 s, stretched to the brake's end).

`supabaseConn(serverId, me, handlers, pid)` (775–842) creates **one Supabase Realtime channel per
server**:

```js
sb.channel("hive:" + serverId.slice(0, 24), {
  config: { presence: { key: me }, broadcast: { self: false } },
})
  .on("postgres_changes", { event:"INSERT", schema:"public", table:"messages",
       filter: "server=eq."+serverId }, p => h.row(p.new))
  .on("postgres_changes", … filter: "server=eq."+pid …)   // protected servers: gated rows under the registered id
  .on("presence", {event:"sync"}, …)                      // h.presence(list of {key, iv, ct})
  .on("broadcast", {event:"typing"}, …)                   // h.typing(payload)
  .on("broadcast", {event:"ack"}, …)                      // h.ack(payload)
  .subscribe(status => { live = status === "SUBSCRIBED"; h.status(status); … });
```

The adapter exposes `history({afterId|beforeId})`, `send`, `track/untrack`, `typing`, `ack`, `upload`,
`fileUrl`, `download`, `close → sb.removeChannel(ch)` (798–841). Created in `addServer` (2548–2558)
right after the server object; `s.rawSend` is the unmodified send, and `s.conn.send` is wrapped to go
through `postRow` (the protected-server write gate).

### 3.2 Which "rooms" are joined when

There is **no per-room subscription** and no join/leave on channel switch. A server's single channel
carries every room of that server: all channels, all threads, the settings room, knock/lobby rooms,
DM room(s). Routing is entirely client-side in `handleRowInner` by `row.room`:

- `s.metaRoom` → settings log;
- `s.knockRoom` / `s.lobbyRooms` → protected-server join traffic;
- `s.thr.rooms.get(room)` → thread row;
- `s.rooms.get(room)` → channel row;
- unknown → `s.pending` until the channel/thread exists.

"Opening a room" only changes what is **fetched and drawn**: `openChannel` (11475) → `loadChannel`
(9419, newest `HISTORY=200` rows) + `loadChannel`-driven acks; `openThread` → `loadThread` (13388).
Presence is tracked per server (`trackMe` 9573: sealed, signed presence payload) and refreshed on
visibility/online; typing and read/delivery acks are broadcast events on the same socket.

### 3.3 Dispatch

`handlers.row = (row) => enqueue(s, () => handleRow(s, row, true))` (2549). `handleRow` sets
`evalAt/evalTs` and calls `handleRowInner`; all application is serialized per server through
`s.queue` (`enqueue` 2571: `s.queue = s.queue.then(fn).catch(console.error)`), which is essential
because replay/rebuild is async and mutates the same objects.

### 3.4 Reconnect and catch-up

- Supabase reconnects the socket itself; `connStatus(s, st)` (14139) records the state, and on
  `SUBSCRIBED` runs: `catchUp(s)`, `catchUpThreads(s)`, and (once ready) `askAcks(s)`/`seenReack(...)` so
  receipts missed while the socket was down are recovered; `renderStatus()`.
- `catchUp(s)` (9534): `readSync.fresh()` (read markers from other devices), `readMeta(s, live=true)`
  (only rows above `s.metaLastId`), then `readForward` per **loaded** channel from `box.lastId`, and per
  loaded thread from `t.box.tLastId` (`catchUpThreads` 13428). `readForward` pages by id
  (`afterId`), max 30 pages, and stops at a short page.
- `catchUpDue(s, ev, key)` (9563) throttles catch-ups: skip if < 3 s since the last; always on the
  browser `online` event; if the socket isn't SUBSCRIBED; if the tab was hidden ≥ 20 s; otherwise only
  after 2 minutes. Wired to `focus`, `visibilitychange`, `online` (30953–30970), plus a 15-minute
  reset check (30964).
- Live settings rows that arrive before the initial replay finishes are held (`s.metaHeld`, 9233) and
  replayed in order after load (`govAfterLoad`, 2859). Rows whose key is missing are held in `s.locked`
  and replayed by `unlockRows` (4220), which defers meta application (`s.metaDefer`) and rebuilds once
  at the end if something changed out of order.
- Rate discipline: catch-up reads are one request per server + one per loaded channel/thread; the
  throttle exists so switching windows does not re-read everything (comments 9550–9556).

### 3.5 Teardown

`leaveServer(s)` (2608) closes `s.conn` (`sb.removeChannel(ch)`), deletes the server from `S.servers`,
persists the server list, drops per-server localStorage and plugin data, and re-renders. There is no
subscription refcount: one owner (the server object) per realtime channel. `serverGone`/`resetRecheck`
stop a deleted/reset Hive: tabs stop writing (`store.frozen` for guests), show a notice and reload
(30594–30612). Demo mode replaces the transport with a BroadcastChannel + localStorage shim
(`demoConn`, 894–951; rows in `hive-demo-rows-<id>` with one shared id counter).

---

## 4. Rendering

### 4.1 Strategy: imperative DOM + full region re-render, plus one append fast-path

No framework, no virtual DOM, no keys, no diffing. Render functions clear their container
(`el.textContent = ""` / `replaceChildren`) and rebuild by calling `mkEl()` / `createElement` in loops.
489 `textContent` writes vs 5 `innerHTML` (everything is text-node safe).

- `renderAll()` (10300) — one line: `renderRail(); renderSide(); renderHead(); renderLog();
  renderMembers(); renderTyping(); renderStatus(); renderMe(); updateTitle();`
- Regions and their rebuild triggers:

| Region | Function | Lines | Triggered by |
|---|---|---|---|
| server rail | `renderRail` 10304 | 28 (+ `folderEl`) | any server add/leave, unread, meta row, presence |
| channel sidebar | `renderSide` 10333 | 22 (+ `catRow` 10356, `channelRow` 10374, drag) | channel/category events, unread, mute, open channel |
| channel header | `renderHead` 10662 | 28 | open channel, meta row, presence, pins |
| message log | `renderLog` 10697 + `appendMessage` 11069 | 53 + 147 | open channel, any edit/react/pin/vote/check/issue/meta change, "load older", resize |
| members | `renderMembers` 11257 | 27 (+ `memberRow`) | presence sync, open channel, settings changes |
| typing line | `renderTyping` 11419 | ~10 | typing broadcasts, every message |
| status/title | `renderStatus` 11429, `updateTitle` 9641 | ~10 each | transport status, unread |
| dialogs | `renderServerSettings` 5499, `renderUserSettings` 15831 (delegating to `us*Block` renderers), per-feature renderers | 25–100+ each | any meta/news event while open, focus changes |

- Any inbound meta row (channel/role/name change) re-renders rail, sidebar and header (9248–9256) and
  calls `govChanged`, which calls `renderMembers`, `renderGovHead`, `scheduleRender`, `renderMe`,
  `baBadge`, refreshes open server/channel settings dialogs, and runs roster/key/clear/encrypt purges.

### 4.2 How message rows are "diffed"

There is no diff. Two paths:

1. **Fast append** — `renderMessage(s, chId, m)` (11236): if the new message is the last element of
   `box.rows` and not a reply, call `appendMessage` once and append one DOM row; auto-scroll only if
   near the bottom or I sent it. Everything else defers to the full path.
2. **Full rebuild** — `scheduleRender()` (10692) debounces 16 ms then calls
   `renderLog({keep:true})` (10697): clears `#log`, re-creates the "Load older" button or intro, day
   separators, the "new messages" line, TTL log lines, **every loaded message row** via `appendMessage`,
   seen heads, then restores scroll (keep top, or stick to bottom). Threads mirror this via
   `renderThread`/`renderThreadTimer` (13646/13641).

Grouping ("cont" rows) is decided at draw time by comparing against `log._last` (sender, name,
`GROUP_MS` = 5 min); the previous row gets `mb-nx`. There is no row identity beyond `data-id` on the
DOM node.

### 4.3 `appendMessage` — cost of one row

147 lines, 23 `createElement`, 8 `mkEl`, 34 appends. It creates gutter/avatar/side-time, meta
(name/role color/BOT/unverified tag/time/pin), reply line (with snippet + emojified), text
(`fillText` markdown inline formatter, greentext, formatting preview, long-message collapse), edit
history tag, silent/important tags, GIF embeds, file cards, view-once cards, forwarded header, poll or
checklist cards, video embeds, plugin notes, reactions, view-once "seen by" line, thread bar, action
buttons (react/reply/edit/thread/issue/more), local (optimistic) decoration, and a receipt marker.
It then runs `emojify(body)` (TreeWalker over the row's text nodes) and `cemoMsg` (custom emoji scan)
on the finished node. Realistic cost: **≈25–40 elements + a text walk + 2–3 regex passes per row**.

### 4.4 Event wiring

Most handlers are attached at build time to the node they belong to (`mkEl(..., {onclick})`,
`b.onclick = …`), i.e. thousands of closures re-created on every re-render. True delegation exists only
in a few places: the message log (`"log"`/`"threadLog"` click handler at 7298), document-level menu/
popover close handlers (12724–12743), and a handful of `document` listeners for drags and keyboard.
This is why the file has 241 `addEventListener` but ~2,200 `mkEl` calls: event wiring is per-node, not
per-region.

### 4.5 Cost per inbound message (open channel)

1. Queue slot: row application is serialized per server.
2. AES-GCM decrypt (or JSON parse for plaintext) + ECDSA verify (first sight of the row; cached in
   `s.verCache`) + `canon`/JSON handling; for protected servers, layer/epoch checks.
3. Object build + `insertSorted` (linear scan from the end + `splice`), map insert, `pendingFx` flush.
4. DOM: either one `appendMessage` (~25–40 nodes, markdown regex, emoji walker) on the fast path, or
   `scheduleRender` → **full rebuild of every loaded row** (200 initially; more after "load older" or
   jumps) with the same per-row cost, plus layout of the whole log. Any reaction/edit/delete/pin from
   anyone hits the full path.
5. Bookkeeping: `queueAck` timer, unread counters, `renderRail`/`renderSide`/`updateTitle` when the
   channel isn't visible or is away; mention/keyword regexes; notifications.
6. Presence syncs are their own cost: every sync decrypts **every** presence entry and verifies
   signatures (`onPresence` 9581), then re-renders the member list.

For a busy channel this means: fast path is O(log) append, but edits/reactions (very common) are
O(loaded rows) DOM rebuilds; typing and presence trigger separate re-renders of their regions.

---

## 5. Local persistence

### 5.1 The `store` wrapper (lines 84–119)

```js
store.get/set/del/json(k, default)/keys(prefix)
```

- Backed by `localStorage`, except in **guest mode** where per-user keys go to `sessionStorage` under
  `GUEST_PRE` (`hive-guest[-as-<demo>]:`) with a `…:on` flag; `?demo=<name>` tabs get per-person
  namespacing via `userKey(k) = "hive-as-<name>:" + k`; demo "database" keys `hive-demo-*` are shared.
- All operations are `try/catch` and **silently swallow failures** (quota, disabled storage); `store.frozen`
  makes writes no-ops while a guest is being wiped/moved.
- `store.keys(pre)` enumerates this person's keys and is used by reset wipes and read-marker scans.
- ~30 call sites bypass `store` and touch `localStorage`/`sessionStorage` directly (gates like
  `hive-allow-plain`/`hive-allow-unprotected`, debug flags, demo database, nav per-tab state) — these
  ignore the guest/demo namespacing (see §8.7).

### 5.2 Key naming scheme and families

`hive-<area>[-<scope id>]`; 136 distinct `hive-*` string literals plus dynamic ids.

| Scope | Keys (examples) |
|---|---|
| global person | `hive-name`, `hive-identity`, `hive-identity-prev`, `hive-ecdh-prev`, `hive-prefs`, `hive-theme`, `hive-emoji`, `hive-emoji-mode`, `hive-emoji-recent`, `hive-sound`, `hive-skin`, `hive-nicks`, `hive-saved`, `hive-social`, `hive-inbox-read`, `hive-inbox-cur`, `hive-dir-pub`, `hive-nav-max` (session), `hive-memtab`, `hive-side-collapsed`, `hive-members`, `hive-us-tab`, `hive-plugins`, `hive-plugin-source`, `hive-plugin-registry`, `hive-plugin-use`, `hive-setup-done`, `hive-setup-step`, `hive-reset-seen`, `hive-reset-notice` |
| account/session | `hive-session`, `hive-session-user`, `hive-vault-key`, `hive-switched` (session), `hive-fresh` (session) |
| server list | `hive-servers` = `[{secret, name, at}]` (2515), `hive-servers-gone`, `hive-last`, `hive-joins` |
| per server (`<sid>`) | `hive-me-<sid>` (my legacy id), `hive-chan-<sid>` (last channel), `hive-keys-<sid>` (server + channel keys), `hive-knock-<sid>`, `hive-seen-<sid>`, `hive-threads-<sid>`, `hive-cats-closed-<sid>`, `hive-sav-<sid>`, `hive-roster-name-<sid>`, `hive-roster-prof-<sid>`, `hive-claim-later-<sid>`, `hive-rules-ok-<sid>`, `hive-board-<sid>`, `hive-ai-ok-<sid>`, `hive-warn-seen-<sid>`, `hive-dmreg-<sid>`, `hive-rolepick-seen-<sid>` |
| per channel / thread | `hive-read-<chId>` (read marker, string timestamp), `hive-draft-<srv|ch>`/`hive-draft-t-<thread>`, `hive-mute-c-<chId>`, `hive-nsfw-ok-<chId>`, `hive-guide-closed-<chId>`, `hive-box-h-<…>`, `hive-mute-s-<sid>` |
| plugins | `hive-plugin-data-<pluginId>`, `hive-plugin-sdata-<serverId>` (per server plugin), `hive-plugin-code-<id>`, `hive-plugin-srv` (my server-plugin choices) |
| demo only | `hive-demo-rows-<sid>`, `hive-demo-seq-<sid>`/`-all`, `hive-demo-file-<path>`, `hive-demo-accounts`, `hive-demo-srv`, `hive-demo-reset`, `hive-demo-*` test switches |
| misc/feature | `hive-react-counts`, `hive-gif-off`, `hive-gif-width/height`, `hive-side-w`, `hive-mem-w`, `hive-ted-layout`, `hive-notes-flash`, `hive-walls` (IndexedDB name), `hive-rem-<…>`, `hive-vo-note`, `hive-expiry`, `hive-anon-vote`, `hive-allow-plain`, `hive-allow-unprotected`, `hive-debug-receipts`, `hive-sweep-at` |

Values are almost always JSON strings for objects and raw strings for scalars. No encryption at rest
for local data (encrypted values are sealed in the account vault / server rows, not in localStorage).

### 5.3 IndexedDB

- `"hive-meta"` v1, object store `logs` keyPath `room` (9470–9499): one record per settings room
  containing the **raw sealed rows** `{room, epoch, url, rows:[{id,server,room,iv,ct,created_at}]}`.
  A record is used only if `epoch === resetSeen()` and `url === cfg.supabaseUrl`; a reset deletes the
  database (30577). Demo mode skips it. It only avoids re-reading old settings rows — they are replayed
  in full anyway.
- `"hive-walls"` (in `theme.js`, 1628–1729): user theme background images (downscaled JPEG, ≤1920 px),
  per-demo-user database name.
- Chat attachments/files are **not** in IndexedDB: they are downloaded from Supabase Storage and kept in
  in-memory Maps (`imgJobs`/`imgReady` 8904, `fileCache` 9746, `fpDone`/`fpJobs` 29307), so they
  re-download on every reload. Notes/files have their own server-backed storage.

### 5.4 Eviction and caps

There is no general LRU. Each feature bounds itself:

- read markers: `readLocal()` sorts newest-first and keeps `READ_MAX = 2000` (9942, 9957);
- remembered threads: trim to 300 (`rememberThread` 13197);
- saved messages: `SAVED_MAX = 300` (22302);
- private nicknames: `MYNICK_CAP = 3000` (8800);
- quick-reaction counts: `QR_KEEP = 24` with decay (11991);
- seen/receipt maps: `SEEN_MAX = 5` per server (14319), `receipts` capped at 5000 (14236);
- buffered rows: `s.pending` 300/room (9269), `s.locked` 3000 (4219), `pendingFx` 100/message;
- ignored settings events: last 200 (`g.ignoredList` 2977);
- `g.audit` and `s.metaLog`/`authHist` grow with the log and are **not** capped (per-session memory);
- `verCache`/`nonces` are per-session, unbounded.

Stale keys are only removed by: per-feature deletes (`leaveServer` 2608–2619 deletes some), storing
newer data over older, or a **reset** (`RESET_WIPE`, 30500 – wipes by explicit key list plus prefixes
such as `hive-me-`, `hive-chan-`, `hive-keys-`, `hive-read-`, `hive-draft-`, `hive-seen-`,
`hive-plugin-data-`…). Expired disappearing messages are removed server-side by `hive_sweep` (10 min,
18980), not from local storage.

### 5.5 Account sync (the "session" layer that supersedes localStorage)

When signed in, several local blobs are mirrored to the account vault, sealed with the vault key (the
server never sees plaintext): `"settings"` (`settingsSync` 15560, snapshot every change +1.5 s),
`"servers"` (`serverSync`), `"social"` (`socialSync` 22812, `mergeSocial` 22775), `"read"` (read markers,
max-merge, 9997), `"nicks"` (`myNickSync` 8873), `"saved"` (`savedMsgs` 22303), `"hidden"` (notes vault).
Merge rules are per-field/per-record, not last-writer-wins on the whole blob; `applySynced` (15631)
deliberately keeps this device's newer pref fields and custom themes when an older app saved the blob.
Also identity sync: signing in may switch this device's identity and reload (accountAfterServers), with
`hive-identity-prev`/`hive-ecdh-prev` kept for wraps (comments 512–513).

### 5.6 What happens on a version bump

There is **no localStorage schema-version key**. Four distinct mechanisms handle change:

1. **Tolerant load-time normalization (bidirectional).** Every persisted structure is re-built by a
   normalizer on load: `normPrefs` (14624), `normChat` (14677 — explicitly keeps "keys a newer Hive
   added" and clamps known ones), `normQr`, `normFolders`, `normCustom`, `normMyNicks`, `normRole`,
   `normSocial`, `normRead`, `normThemes`/`normWall` (theme.js). The inverse is also intentional: older
   versions must be able to read data written by newer ones (comments at 14680, 4093 on row
   compatibility), so new fields are added as optional and old clients preserve short scalar unknowns.
2. **One-off format migrations, done in place.** Plugin registry `v:1 → v:2` in `plReg()`
   (25739–25749, drops never-enabled built-ins); account KDF `v1 → v2` via `hive_upgrade_kdf`
   (1305, 1525, 1917) with a new recovery code shown once; onboarding progress via
   `hive-setup-step`/`hive-setup-done`.
3. **Server-side epochs (the real "version bump").** Protected servers have server key epochs
   (`g.epoch`, `g.epochs`, key-layer `e<n>`, channel key versions `c<cv>`), advanced by
   `{k:"keys", rot:true}` rotation (protect/keys/invites in the settings log). Rows sealed with an old
   version stop counting via `rowAllowed` (4000) / `protLayerWhy` (4011). Separately, a **Hive reset**
   is an epoch: `hive_reset_info` → `hive-reset-seen`; when the epoch moves, any tab notices
   (`resetRecheck`, every 15 min while open), wipes the `RESET_WIPE` groups (account, identity, servers,
   setup, plugins), deletes IndexedDB `hive-meta`, shows a notice, and reloads; `mcache` records are
   invalidated by the same epoch (9489).
4. **Code-cache bumps.** `app.js` is loaded with `defer` and GitHub Pages can serve files independently;
   the first lines of the file guard against a cached `index.html` without `theme.js`: if `window.HiveTheme`
   is missing, reload once with `?fresh=<timestamp>` via a `sessionStorage` marker, then strip the query
   (lines 5–18). `sw.js` does not cache app assets, only handles notification clicks.

There is no rollback: a newer version's prefs are left intact where possible, but a reset is destructive
and irreversible locally (by design, it mirrors a wiped database).

---

## 6. Ordering and pagination

- **Row id is the only trusted order** for sync/paging/replay. `created_at` is display data; the
  database can hand a row a `created_at` up to a minute ahead, which would hide rows if used as a
  cursor (explicit comment 799–800, 9531). The client estimates `CLOCK.off` from its own inserts so
  signed `ts` lands within the ±10 min window (485).
- **Paging cursors are ids.** `conn.history(room, {afterId})` returns up to `PAGE = 1000` rows ascending
  (catch-up forward); `{beforeId}` or none returns the newest `HISTORY = 200` rows (initial load and
  "load older"); both `order("id")`. `MAX_PAGES = 30` per full read (flood protection). `box.firstId` is
  the lowest loaded id, `box.lastId` the highest; `box.more` means another page exists.
- **Display order is `created_at`**, via `insertSorted(box.rows, msg)` (9203): scan back from the end
  while `rows[i-1].at > msg.at` and `splice`. Tie/clock skew can therefore put a higher id before a
  lower one in the DOM while pagination still follows ids.
- **Initial load / jumps:** `openChannel` → `loadChannel` (9419): fetch newest 200, apply in `box.batch`
  mode (no per-row renders), then render once. Scrolls to the `.new-line` marker (`S.marker` set from
  `readAt(chId)` in `openChannel` 11486).
- **Load older:** `renderLog` prepends a "Load older messages" button when `box.more`; click →
  `loadOlder` (9433) fetches `beforeId = box.firstId`, applies in batch, then **re-renders the whole log**
  and restores scroll via `log.scrollTop = log.scrollHeight - fromBottom` (9438–9447). No virtualization,
  no incremental prepend.
- **Jump to a specific message:** `jumpTo` (11250) scrolls to `.msg[data-id]` if rendered, else toast
  "not loaded". Cross-channel/server/search jump `jumpToMessage` (20854) opens server+channel, loads the
  channel, then loops up to 25 × `loadOlder` until the id is present (for threads: 10 × `loadOlder` to
  find the thread start + 25 × `loadOlderThread`), then `flashTo` (20890). Message links
  (`#msg=…`) and forwarded-message headers use this.
- **"New messages" and "Jump to present":** `appendMessage` inserts a `.new-line` div at the first
  message newer than `S.marker` and not mine (11098–11103). `jumpState` (10038) toggles a floating
  "Jump to present ↓" button when >400 px from the bottom and counts new messages (`bumpJump` 10049) while
  scrolled away.
- **Back/forward:** each opened server/channel/Home is a `history pushState` with
  `{hiveNav:{srv,ch}, hiveIdx}`; `NAV`/`navNote`/`navGo` (11514–11570) restore places (URL stays clean,
  `clearHash`), per-tab max stored in `hive-nav-max`. A reload restores `history.state` place over
  `hive-last` (`navBootPlace` 11543).
- **Read markers** (`hive-read-<chId>`, account key `"read"`): newest created_at I've seen; drives
  unread counts, the new-line marker and notification suppression; merged max-ward across devices
  (readSet/readApply 9948/9973). Seen heads (`hive-seen-<sid>`) drive the "who has read how far" lines.
- Receipt/ack rows (`edit/del/react/vote/check/pin` carry `v` when signed) are also used as
  "this person's app had the channel up to row X" (`fxNote` 14177) — ordering by id again.

---

## 7. Biggest functions (measured with acorn)

Excluding the outer IIFE (31,537 lines) and the `motion` IIFE closure (498 lines, 31037–31534):

| Lines | Function | Span | Chars | What it does |
|---:|---|---|---:|---|
| 256 | `main` | 30763–31018 | 16,976 | Boot + **all** app wiring: setup wizard/reset flow, identity, service worker, every UI button/hotkey (21 `addEventListener`), composer submit, drag/drop/paste, focus/visibility/online catch-up, service-worker messages, loading saved servers, social boot, restoring the last place. A god-bootstrapper. |
| 225 | `openGifs` | 2250–2474 | 12,646 | The whole GIF panel built imperatively: provider toggles, search debounce, grid, favorites, sizing, focus. |
| 221 | `usFxBlock` | 17010–17230 | 18,387 | Theme-effects editor block (largest settings surface): pattern tiles, colours, blur/tilt/glass/chips controls, live preview redraws; contains a nested 211-line `render`. |
| 205 | `demoAccountRpc` | 1427–1631 | 12,698 | Fake account backend for demo mode over localStorage: accounts, sessions, vault, recovery, KDF upgrade — a second implementation of the account protocol. |
| 202 | `openEmojiPicker` | 12250–12451 | 10,607 | Emoji picker: tone selector, groups/tabs, search, recents, custom server emoji, keyboard nav. |
| 185 | `accountDialog` | 1928–2112 | 14,156 | Sign-in / sign-up / recovery / password-change dialog state machine (nested 180-line `show`). |
| 183 | `botCard` | 8293–8475 | 14,935 | Per-bot settings card in Server settings → Bots: abilities, commands, channels, rate limit, keyword, drafts. |
| 180 | `setupWizard` | 24780–24959 | 12,649 | 4-step first-run wizard (`how`/`name`/`look`/`start`), guest mode, reload survival. |
| 174 | `handleRowInner` | 9228–9401 | 9,986 | The inbound event dispatcher for channel rooms: 17 kinds, decrypt/verify/gate/apply/notify/render. Heart of the message pipeline. |
| 150 | `demoServerRpc` | 4936–5085 | 10,838 | Fake server RPC backend (protected servers, key epochs, invites, knocks) for demo mode. |
| 147 | `appendMessage` | 11069–11215 | 10,463 | Builds one message row's DOM (grouping, replies, markdown, emoji, files, polls, reactions, actions, receipts). |
| 130 | `usMsBlock` | 17272–17401 | 11,506 | Message-style editor block (bubbles, text, cards) for themes. |
| 129 | `usThemeEditor` | 17519–17647 | 10,126 | Theme editor UI. |
| 126 | `usGradEd` | 16881–17006 | 8,998 | Gradient background editor block. |
| 113 | `openInviteDialog` | 4444–4556 | 8,850 | Invite dialog. |

Note where the bulk is **not**: the settings replay and the event pipeline are split into many medium
functions (`applyEntry` 23 lines, `metaArrived` 11, `applyMeta` 63, `applyGov` 98, `canon`/`verifyRow`
small, `handleRowInner` 174, `appendMessage` 147). The giant functions are the *surfaces*: first-run,
demo backends, theme editors, dialogs, GIF/emoji panels. That is the signature of a codebase grown by
accreting UI in place rather than by module.

---

## 8. Where the architecture hurts

1. **One 31k-line closure, ~35 mutable globals, no boundaries.** `S`, `prefs`, `DM`, `T`, `NAV`,
   `PL`, `SD`/`CS`/`US`, receipt/ack maps and caches are all reachable and mutable from every function;
   state transitions are ad-hoc. Cross-cutting invariants are implicit (§1.9). A change to "who can see
   a channel" must keep `s.channels`, `s.g.chans`, `s.rooms`, `s.msgs`, `s.unread`, `s.pending`,
   `s.thr` and `authHist` consistent.
2. **Replay is all-or-nothing and ordering is a hard constraint.** `metaArrived` rebuilds the entire
   server (`rebuildMeta`: channels/categories/`g`/`authHist` reset + replay) for a single out-of-order
   row (2949–2963); a 30,000-row log is decrypted, signature-verified and reapplied on every load
   (only the sealed rows are cached in IndexedDB, not the resulting state). `MAX_PAGES` silently caps the
   replay (`s.metaCapped`, 9523–9527), i.e. a flooded log leaves the client in a state that is simply
   wrong until a later read. Performance and correctness are both coupled to log length.
3. **`handleRowInner` is a 174-line kind-switch mixing seven concerns.** Crypto/key recovery, protocol
   versions (legacy unsigned, v2 signed, protected-server epochs, plaintext channels), authorization,
   threading, unread/notification/receipt logic, plugin hooks, and direct DOM rendering all sit in one
   function with ~10 `await`s. `handleThreadRow` (13224) is a near-duplicate of the channel path that has
   already drifted (e.g. issue-mode handling exists only in the channel path; the message-object fields
   are duplicated field-by-field). This is the top source of future regressions.
4. **Rendering is called directly from network/state handlers, and full rebuilds are the default.**
   `handleRowInner` calls `renderRail/renderSide/renderHead/renderMessage/renderLog` inline
   (9248–9256, 9342); `govChanged` fans out to a dozen subsystems (3583–3601); any edit/reaction/pin/meta row
   triggers `scheduleRender` → full `renderLog` of every loaded row. Render state lives on DOM nodes
   (`log._last`, `_lastRow`, `_markerDone`, `_blkRuns`) which the next full rebuild destroys; handlers
   are re-created per render. There is no derived state/selector layer, so "is it safe to render now?"
   is answered ad hoc (`s.ready`, `box.batch`, `metaDefer`, `sideDrag`, `boardHold`).
5. **Channels are split across two models.** Identity/name/room/plain live on `s.channels` (mutable
   in place, applyMeta), while slowmode/announcements/TTL/permissions/type/AI/age-restriction live in
   `s.g.chans` (replayed, replaced atomically via `setChan`, 3188–3190) — and the order lives in
   `s.chOrder`/`s.created`/`s.orderPref`. A channel's "truth" is spread over ≥5 structures updated by
   two different dispatch paths plus four maps. Adding a channel property means touching `applyMeta`,
   `setChan` defaults, `describeMeta`, validation in `authorize`, the settings UI, and possibly
   `AUTH_KINDS`/`authHist`.
6. **Adding one settings event kind costs 6–8 registration points**, and missing one fails silently:
   `GOV_KINDS`/`LOCKED_KINDS`/`SELF_KINDS`/`MOD_KINDS`/`CHAN_KINDS`/`AUTH_KINDS`/`KEY_KINDS`, a case in
   `applyGov`/`applyMeta`, an `authorize()` branch, `META_NEED` if generic, and a `describeMeta` string.
   Errors are counted in `g.ignored` rather than surfaced; the same duplication is visible in
   `propWhy`/`propDoneWhy`/`describeMeta`/UI helpers ("why may I not" logic duplicated 3–4 times).
7. **Persistence is lossy by construction.** `store.set` swallows quota/security errors (95), direct
   `localStorage` calls bypass the guest/demo namespacing (e.g. 25179, 12876, 14129), there is no global
   schema version or migration runner, no checksum/validation of `hive-servers`/`hive-keys-*`, and a
   corrupt identity silently generates a new one (496–502) orphaning every server on that device. The
   only recovery path is the destructive server-side reset.
8. **Protocol accretion without a row-level version.** Legacy (no genesis), v2 signed, protected-server
   epochs, private-channel keys, plaintext channels, compressed rows and plugin sandbox messages all
   branch inside the same handlers (`rowPlain`, `openRow`, `rowAllowed`, `layerOf`, `gateEvent`), while
   old clients must keep reading new rows byte-for-byte (comments 145, 4093). There is no protocol
   version field beyond the signature's `v:2`; the compatibility matrix lives in comments.
9. **Network ↔ render coupling defeats testing.** With no build, no modules and no tests (DEMO mode and
   `?demo=` test hooks are the harness), a change requires clicking through the app. Diagnostics are
   `console.warn`, `toast`, and `rxLog` (14130, gated by a localStorage debug flag); there are no
   invariants checked in dev builds. Even the brief's line count (31,103) is stale relative to the
   clone's 31,537.

---

## Appendix A — anchor index

| What | Where |
|---|---|
| Root state `S` | 955 |
| Server creation | 2526 (`addServer`), 2531 (object), 2844 (`govInit`), 395 (`deriveServer`) |
| Server field decorations | 3880–3892 (keys), 2849 (`metaLog`…), 13155 (`thr`), 23012 (`dm`) |
| Governance defaults | 2821 (`govDefaults`) |
| Channel creation / extras | 2639 (`applyMeta`), 3189 (`setChan`), 13059 (`setChannelMode`) |
| Message box | 9195 (`boxFor`), 9203 (`insertSorted`), 9209 (`applyFx`) |
| Message object | 9314–9325 |
| Thread model | 13136 (`T`), 13155–13171, 13201 (`initThreads`), 13224 (`handleThreadRow`) |
| Settings replay: read / feed / verify / apply / rebuild | 9504 / 9230 / 2944 / **2965** / 2955 |
| Authorization | 2993 (`authorize`), 2907 (`authAt`), 2916 (`can`/`iCan`), 2988 (`authSnap`) |
| Settings projections | 2635 (`applyMeta`), 3292 (`applyGov`), 13896 (`applyServerSetting`) |
| Event kinds / permissions | 2768 (`P`), 2804 (`META_NEED`), 2810–2816 (kind sets), 3484 (`describeMeta`) |
| Signature / gate | 645 (`verifyRow`), 3648 (`gateEvent`), 3679 (`govMsg`) |
| Decryption layers | 3986 (`openRow`), 4000 (`rowAllowed`), 3947 (`layerOf`), 4219 (`holdRow`/`unlockRows`) |
| Transport | 708 (`getSb`), 775 (`supabaseConn`), 847 (`demoRows`), 894 (`demoConn`) |
| Reconnect / catch-up | 767 (`netReconnectMs`), 14139 (`connStatus`), 9534 (`catchUp`), 9563 (`catchUpDue`) |
| Presence / typing / acks | 9581, 9616, 14149 (`queueAck`), 14219 (`onAck`) |
| Render entry points | 10300 (`renderAll`), 10697 (`renderLog`), 11069 (`appendMessage`), 11236 (`renderMessage`), 11257 (`renderMembers`), 10333 (`renderSide`), 10662 (`renderHead`), 5429 (`mkEl`) |
| Pagination / jumps | 9419 / 9433 / 9452 / 11250 / 20854 / 10038 |
| Persistence | 92 (`store`), 2515 (`saveServers`), 9470 (`hive-meta` IDB), 30500 (`RESET_WIPE`), 30596 (`resetBoot`) |
| Settings/account sync | 15560 (`settingsSync`), 15631 (`applySynced`), 9997 (`readSync`), 22812 (`socialSync`) |
| Plugins | 25717 (`PL`), 25736 (`plReg`) |
| Demo backends | 1427 (`demoAccountRpc`), 4936 (`demoServerRpc`), 847 (`demoRows`) |

## Appendix B — how the numbers were produced

- Function count/spans: acorn parse (`ecmaVersion:"latest"`, locations on), recursive walk; 1,747
  `FunctionDeclaration`s, 151 `FunctionExpression`s, 4,044 `ArrowFunctionExpression`s.
- Size: 2,089,941 bytes, 31,537 lines of `upstream-hive/app.js`.
- API counts: regex counts over the file: `createElement(` 162, `mkEl(` 2,229, `addEventListener(` 241,
  `textContent` 489, `innerHTML` 5, `replaceChildren` 11, `store.set(` 127, `localStorage`/`sessionStorage`
  references 58.
- Key inventory: extraction of all `hive-*` string literals (136 distinct) plus dynamic families from
  `RESET_WIPE` (30500) and key builders (`userKey` 84, `GUEST_PRE` 89).
- The read-only reference clone was not modified; no state-changing git commands were run.
