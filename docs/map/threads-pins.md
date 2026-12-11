# Hive — threads, pins and saved messages

> Map of three related features of the Hive chat app, written against the read-only reference clone.
>
> **Source of truth:** `upstream-hive/` (read-only), commit `8c6cf8d`, branch `main`, 2026-12-10.
> **Files read:** `app.js` (31,537 lines) in full for the ranges cited below, `index.html` (thread pane and
> header buttons), `style.css` (thread/pin selectors only).
> Nothing under `upstream-hive/` was modified; no state-changing git commands were run. This file is a
> written map only.
>
> Line numbers are `app.js:<n>` unless they say `index.html:` / `style.css:`.

**Contents**

0. TL;DR and invariants
1. State model (thread object, server store, panel state, box)
2. Creating a thread (event kind, room derivation, thread id)
3. Thread metadata: rename, close/reopen, tags, auto-archive
4. Thread messages: storage, receive pipeline, ordering, paging
5. Permissions (`canStartThread`, `canRenameThread`, `canCloseThread`, `canPostInThread`)
6. Sending inside a thread (composer, replies, edits, drafts, slowmode)
7. Panel and thread-bar rendering
8. Pins (event shapes, storage, list, jump, lifecycle)
9. Saved messages (local, sealed with `hive/saved/<id>`)
10. Compatibility traps
11. **Implement in Rust — numbered checklist**
12. Evidence index (function → lines)

---

## 0. TL;DR and invariants

- **A thread is not a database object.** It is (a) a start row `{k:"thread", id, ref, name}` in the parent
  **channel's room**, (b) optional lifecycle rows `thread-name` / `thread-state` / `thread-tags` in the same
  channel room, and (c) a **separate room** for its messages derived from the server secret exactly like a
  channel's: `HKDF-256("hive/channel/v1/thread/" + threadId)` (`app.js:410`, `13139`).
- **One thread per parent message.** The start event with the earliest `created_at` wins; a tie is broken by
  the lexicographically smaller thread id (`app.js:13346-13349`). Losers are fully ingested but hidden
  (`t.lost = true`).
- **Thread id:** `rand(12)` → 16 base64url characters (`app.js:78`, `13530`); validity regex
  `^[A-Za-z0-9_-]{8,40}$` (`THREAD_ID`, `app.js:13137`, also `ID_RE` at `20918`). **Thread name:** at most
  100 chars (`THREAD_NAME_MAX`, `13138`), cleaned whitespace, default `"thread"`.
- **Thread messages are ordinary channel message events** (`msg`, `edit`, `del`, `react`, `vote`, `check`,
  `seen`) with the same payloads, sealed the same way, but posted in the thread's room
  (`handleThreadRow`, `13224`; `sendThreadEvent`, `13442`). The local message object gets `th: <threadId>`
  only in the client — `th` is never sent on the wire; routing actions uses it (`sendFor`, `13454`).
- **Ordering** is by server `created_at` ascending (`insertSorted`, `9203`); paging uses numeric row ids
  (`tFirstId` / `tLastId`, `13419-13426`), not timestamps or client sequence numbers.
- **Permissions:** starting a thread and posting needs `SEND` in the parent channel; rename / close / reopen
  / change tags needs the thread's starter, or `MANAGE_THREADS` when the server has an owner; posting in a
  closed thread additionally allows `MANAGE_THREADS` (`13148-13153`). That is *policy* — receive is
  deliberately more permissive (see §5).
- **Auto-archive is computed, never stored.** A channel setting `arch` (seconds) plus the thread's last
  activity (or last reopen) decides at render time whether the thread is "archived", which behaves like
  closed (`threadArchived`, `6559`).
- **Pins are channel-room rows**, `{k:"pin", ref, on, pn, pt, pat}`, gated by `MANAGE_MESSAGES`
  (`gateEvent`, `3665`). The client keeps a per-channel `box.pins` map of snapshots rebuilt purely from
  replayed rows (`9373-9380`, `9198`). There is no pin list panel: a menu (`pinsMenu`, `9917`), a 📌 marker
  on the message (`11149`, `11163`) and a header count (`10670-10672`). Pins are not available for thread
  messages. Unpin = the same event with `on:false`.
- **Saved messages are a client feature:** no event, nothing is posted, no other member sees it. The entry's
  ids are in the clear; author/text/channel/thread names are sealed with the server's **base key**
  (`deriveServer(secret).key`) and AAD `"hive/saved/" + <64-hex server id>` (`22351`, `22375`). The list
  lives in localStorage `hive-saved` while signed out, or in the account record `saved` via
  `hive_get`/`hive_set` (`22302`, `22319`, `22336`). Max 300 entries.
- **Known limitations worth preserving or fixing knowingly:** pinned list can't page back (jump only works
  for loaded messages, `9923`, `11250`); pin snapshots go stale after edits; deleting a message leaves its
  pin until expiry/clear (`expPurge` only removes pins of disappearing messages, `19083-19085`); thread
  unread counts are live-only and not persisted (`9941`); auto-archive depends on the local clock offset
  `CLOCK.off`.

---

## 1. State model

### 1.1 Thread object (`makeThread`, `app.js:13159-13171`)

```js
t = {
  id, room, chId, ref, name: "thread", nameAt: "", closed: false, stateAt: "",
  starter: null, starterN: "", at: "", tags: [], tagsAt: "",
  stub: true,   // known only from this browser's memory (remembers threads I'm in) until the start row is seen
  lost: false,  // another thread was started on the same parent message first (hidden)
  mine: false,  // I started it or posted in it: its messages notify me
  unread: 0,
  box: { rows: [], byId: new Map(), seen: new Set(), pendingFx: new Map(), pins: new Map(),
         last: null, first: null, loaded: false, more: false, batch: false },
}
```

| Field | Set/updated by | Meaning |
|---|---|---|
| `id` | `makeThread` (`13159`) | thread id; validated `THREAD_ID` |
| `room` | `makeThread` via `threadRoom(s,id)` (`13139`) | derived message room (64-hex HKDF output) |
| `chId` | `makeThread`, start event (`13341`) | parent channel id; **immutable** for the thread's life |
| `ref` | start event (`13341`) | parent message row id (string, length <= 64) |
| `name`, `nameAt` | start event, `applyThreadFx("thread-name")` (`13373-13376`) | title + latest accepted rename timestamp |
| `closed`, `stateAt` | start (`false`), `applyThreadFx("thread-state")` (`13377-13380`) | closed flag + latest accepted state timestamp |
| `reopenAt` | reopen only (`13380`) | `f.at` of the last reopen; used by auto-archive |
| `starter`, `starterN` | start event (`13341`) | signing uid / display name of the thread starter |
| `at` | start event | start row `created_at` (thread creation time) |
| `tags`, `tagsAt` | start event (`tags`), `applyThreadFx("thread-tags")` | forum/media post tags (tag-id strings, max 5) |
| `exp` | start event (`13339-13342`) | ms epoch at which the whole thread disappears (min of start `exp` and parent message's `exp`); 0 = never |
| `startRow` | start event (`13343`) | start row id (view-once / clear paging) |
| `stub` | `makeThread`; cleared by start event (`13341`) | remembered local entry, not yet reconciled with history |
| `lost` | start-event race (`13348-13349`) | loses "one thread per message"; invisible |
| `gone` | `expPurge` (`19089-19090`) / `clearPurge` (`25033`) | disappeared/cleared; invisible, panel closed |
| `mine` | `joinThread` on start by me or posting (`13191-13200`, `13277`, `13286`, `13350`) | notification participant heuristic |
| `unread` | live thread messages not mine (`13289-13292`) | badge count on the thread bar and 🧵 button dot |
| `box` | `makeThread`; mutated by `handleThreadRow` | in-memory message log for the thread (same shape as a channel box) |

### 1.2 Server-level thread store (`thr(s)`, `app.js:13155-13158`)

```js
s.thr = { byId: Map<threadId, thread>, byRef: Map<parentMsgId, thread>,
          rooms: Map<roomHash, threadId>, early: Map<threadId, fx[]>,
          init: Promise|null, catching: bool }
```

- `s.thr.byId` — every known thread (including stubs, lost and gone ones).
- `s.thr.byRef` — the winning thread for a parent message (`threadOf`, `13172`).
- `s.thr.rooms` — reverse routing for incoming rows (`threadRow`, `13216-13222`).
- `s.thr.early` — lifecycle events that arrived before the start row, replayed by the start event
  (`13351-13352`, cap 50 per thread id, `13360-13365`).
- Thread history is memory-only; on reload it is fetched from the server like channels. The only thread
  state in localStorage is a remembered-thread list (`rememberThread`, `13191-13199`):
  key `"hive-threads-" + serverId`, value `{ <threadId>: {c: channelId, n: name} }`, trimmed to 300 entries.
  `initThreads` (`13201-13213`) turns them into `stub` threads at first use so messages of mine can notify me
  before the parent channel's history is opened.

### 1.3 Panel state (`T`, `app.js:13136`)

```js
const T = { s: null, id: null, compose: null, attach: [] }; // the thread open in the side panel
```

- `T.s` — server object (`s`) the open thread belongs to; `T.id` — thread id.
- `curThread()` = `T.s && T.s.thr.byId.get(T.id)` (`13173`); `threadMsg(id)` looks a message up in the open
  thread's box (`13174`).
- `T.compose` = `null | {mode:"reply", id, n, x} | {mode:"edit", id, n, prev}` (`setThreadCompose`, `13733`).
- `T.attach` — the thread composer's attachment tray (`clearThreadAttach`, `13764`); not persisted.
- Exactly one thread panel can be open; `openThread` replaces it (`13555-13572`).

### 1.4 Box shape (shared by channels and threads)

`boxFor(s, chId)` (`app.js:9195-9202`) and `makeThread`'s box (`13166`) have the same shape:

```js
{ rows: [], byId: Map, seen: Set, pendingFx: Map, pins: Map,
  last: null, first: null,        // created_at strings (channel box: firstId/lastId are row ids)
  /* thread box additionally: tFirstId, tLastId */ loaded: false, more: false, batch: false,
  /* dynamic: local: Map<cn, optimistic msg> */ }
```

- `rows` — sorted message objects (`at` ascending), **including** deleted ones (rendered as "message deleted"
  markers); deletes are flags, not removals.
- `byId` — row-id → message (also local optimistic copies keyed `"local:<cn>"`).
- `seen` — row ids already handled (dedupe).
- `pendingFx` — edit/del/react effects that arrived before their target message (cap 100, `13317-13319`).
- `pins` — channel boxes only; unused (empty) in thread boxes (§8).
- `batch` — true while a history page is applied, suppresses per-row renders.
- Thread box `tFirstId`/`tLastId` — numeric row ids of the oldest/newest loaded rows (`trackThreadIds`,
  `13419-13426`), used for "load older" and catch-up.

---

## 2. Creating a thread

### 2.1 Entry points (all client-side)

| Where | Code | Notes |
|---|---|---|
| Message hover actions "🧵" | `appendMessage` at `11200` | only `!m.th && !threadOf(...) && canStartThread(...)` |
| Message context menu "Start thread" | `messageMenu` at `11958` | same guard |
| "Open thread: …" when one exists | `11957` | `openThread` |
| Forum/media "New post" | `newPostDialog` at `6466-6527` | posts the OP message, then a thread start carrying `tags` (`6504`) |
| Threads menu, thread bar, message links, quick switcher | `13601`, `13630`, `20870`, `15239` | open, not create |

### 2.2 `startThreadFlow(s, m)` — `app.js:13521-13536`

1. If the parent message already has a visible thread (`threadOf(s, m.id)`), just `openThread` it (`13522`).
2. Refuse if no current channel or `!canStartThread(s, chId, s.me)` (`13523-13524`).
3. Ask for a name (`ask`, `ensureName` first): default `defaultThreadName(m)` (`13513-13520`) — the message's
   first words up to 40 chars, URL-stripped; else `snippet(m,40)`; else `"Thread"`. Input `max`
   `THREAD_NAME_MAX` (100).
4. Post the start event with `sendEvent` (`12747`):
   `sendEvent(s, chId, { k:"thread", id: rand(12), ref: m.id, name: clean(n,100) || def })`
5. Verify after the echo: if `threadOf(s, m.id)` is still absent, throw
   `quietError("you can't start threads here")` (`13531`). Then `openThread(s, t.id)`.

`sendEvent` (`app.js:12747-12762`) wraps the payload: adds `n: S.name`, `s: s.me`; then `outExp`
(`19002-19029`) — for a `thread` start with `ref`, `exp` is set to the parent message's expiry (if any);
then signs (`signEvent`, `557-567`) and seals/posts (`sendSealed`, `4109-4120`), and applies its own row
locally (`enqueue(handleRow(..., false))`).

### 2.3 Exact start payload (wire)

```json
{
  "k": "thread",
  "id": "Ab3xK9pQr2StUv4W",          // rand(12) -> 16 base64url chars
  "ref": "10431",                     // parent message row id, string, 1..64 chars
  "name": "Beehive inspection",      // 1..100 chars after clean()
  "tags": ["inspection", "queen"],   // OPTIONAL, forum/media post start only; <=5, each /^[A-Za-z0-9_-]{1,16}$/
  "exp": 1765500000000,               // OPTIONAL ms epoch: only when the parent (or channel timer) disappears
  "n": "Alice",                       // starter's display name (from the sender's own app)
  "s": "q9m...uid",                   // signing uid, /^[A-Za-z0-9_-]{22}$/
  "v": 2, "nc": "<12-byte nonce>", "ts": 1765450000000, "pk": "<raw P-256 pubkey b64u>", "sig": "<b64u>"
}
```

- `exp` field is `expField`'d (positive integer ms) (`19002-19028`); receiving side recomputes
  `min(p.exp, parent.exp)` (`13339`), so a missing `exp` in the event is safe if the parent already carries
  one.
- Envelope rules: signature over `canon(event without sig) + "|" + serverId + "|" + room`; uid = first 22
  chars of `b64u(sha256(raw pubkey))`; replay protection by `nc` (lowest row id keeps it); `|ts - row.created_at| <= 10 min`
  (`app.js:473-486`, `645-669`).
- **No `ch`, no `th`, no `room` field in the payload** — the room is implicit in the database row, and the
  parent channel is implied by it. In an **unencrypted (plain) channel** the event is stored as plaintext
  JSON with `iv: "plaintext"` (`PLAIN_IV`, `51`; `plainRow`, `4104-4107`); in an encrypted channel the
  payload is sealed.

### 2.4 Room derivation and sealing

- Server id/keys: `deriveServer(secret)` (`app.js:395-417`). Room derivation is
  `HKDF-SHA256(salt = 32 zero bytes, ikm = 32 secret bytes, info = "hive/channel/v1/" + id, L = 32)` rendered
  as **lowercase hex** (`bits`, `400`, `hex`; channel rooms built at `2641`, `2651`).
  A thread room uses `threadRoom(s,id) = s.roomFor("thread/" + id)` (`13139`), i.e.
  `HKDF-256("hive/channel/v1/thread/<threadId>")`.
- `roomFor` is memoised per server after `govInit` (`2852-2853`), so it is also safe after rekey/rebuild.
- Message room rows carry `{room, iv, ct, created_at, server, id}`; the thread room has no separate
  database entity and no unencrypted-channel marker. Its layer is decided by the parent channel:
  - plain text channel → `sendSealed(..., c.plain ? "plain" : { c: chId })` (`sendThreadEvent` `13450`), so
    `iv = "plaintext"` and the JSON is readable;
  - encrypted channel → sealed with the current server key *layer* (`e<n>:` prefix) or, for a private
    channel in a protected server, with the channel's own key (`c<version>:` prefix, `sealRow` `3956-3968`);
  - long thread rows are zipped when `ct` would exceed `CT_MAX = 12000` (`4100`, `seal` `429-435`).
- Receive side: `openRow(s, room, row, chId)` (`3986-3994`) uses the layer prefix (`layerOf`, `3943-3954`);
  for thread rows it is passed **`chId = t.chId`**, so private-channel keys are found by the parent channel.
  `rowAllowed` (`4000-4008`) then enforces the protected-server key-version rule for that channel.

### 2.5 One thread per parent message — resolution rule (`threadEvent`, `app.js:13325-13357`)

For a valid start (`id` matches `THREAD_ID`, `ref` non-empty and <= 64 chars, `canStartThread(s, chId, sender)`
true):
- If `st.byId.get(id)` already exists and is not a stub → ignore (duplicate start).
- Else create / fill the thread object; set `chId`, `ref`, `starter`, `starterN`, `at`, `stub:false`,
  `name`, `nameAt`, `exp`, `tags`, `tagsAt`, `startRow`.
- Race for the same `ref`: `other = st.byRef.get(ref)`. If the new start is older (`at`), or same `at` and
  smaller id, the new thread is `lost`; otherwise the previous one becomes `lost` and the new one becomes
  `byRef` winner (`13346-13349`).
- Replay `st.early` lifecycle events, then flush buffered rows for `t.room` from `s.pending`
  (`13351-13354`), then re-render.

### 2.6 Thread id / name rules

- Id: generated `rand(12)` = 12 crypto-random bytes base64url = 16 chars (`78`, `13530`); accepted range 8–40
  base64url chars. Thread ids appear in message links (`MSG_HASH`, `20820`) and in the panel URL-less state.
- Name: `clean` = collapse whitespace, trim, slice (`133`); empty → `"thread"` on receive (`13342`), UI
  defaults to `"Thread"`.
- No uniqueness beyond `ref` (one thread per parent); two different parents may get the same random id only
  by an astronomical coincidence, but handlers key by id (later start for an existing id is ignored, so a
  collision would merge threads — acceptable in the original).

---

## 3. Thread metadata: rename, close/reopen, tags, auto-archive

### 3.1 Lifecycle events (channel room, exact payloads)

Rename (latest wins, no permission at the gate; checked in the reducer):

```json
{ "k":"thread-name", "id":"Ab3xK9pQr2StUv4W", "name":"Renamed thread",
  "exp": 1765500000000,                     // OPTIONAL: min(thread.exp), only if the thread disappears
  "n":"Alice", "s":"<uid>", "v":2,"nc":"…","ts":…,"pk":"…","sig":"…" }
```

Close / reopen:

```json
{ "k":"thread-state", "id":"Ab3xK9pQr2StUv4W", "closed": true,   // true = close, false = reopen
  "exp": 1765500000000,                     // OPTIONAL: min(thread.exp)
  "n":"Alice", "s":"<uid>", …envelope… }
```

Forum/media tags (only channels with a configured tag list; max 5 tag ids):

```json
{ "k":"thread-tags", "id":"Ab3xK9pQr2StUv4W", "tags":["inspection","queen"],
  "n":"Alice", "s":"<uid>", …envelope… }
```

`exp` on rename/close is added by `outExp` (`19015-19017`): `min(thread.exp)`; the row also gets
`expires_at` from `sendSealed` (`4110`) and the server expires it. `thread-tags` gets no `exp` (no branch in
`outExp`).

### 3.2 Senders / UI flows

- Rename: `renameThreadFlow` (`13537-13545`) — ask (max 100), clean, no-op if unchanged, post
  `{k:"thread-name", id, name}`; verify after echo.
- Close/reopen: `setThreadClosed(s, t, closed)` (`13546-13552`) — guard
  `canCloseThread`; post `{k:"thread-state", id, closed}`; verify `t.closed === closed` after the echo.
  Reopening an archived-but-open thread is allowed (guard at `13547`).
- Tags: `postThreadHead` button `#threadTags` (`6537-6550`) — only `isPostChan` and `canRenameThread`;
  menu toggles up to 5 ids, posts `{k:"thread-tags", id, tags:[...now]}`; verify.
- Forum OP tags at creation come from the start event (`newPostDialog`, `6504`).

### 3.3 Reducer `applyThreadFx(s, t, f)` — `app.js:13371-13385`

`f = {k, s, at, chId, name, closed, tags}` built in `threadEvent` (`13359`). Rules (all "latest wins", ISO
string timestamps compared lexicographically; equal timestamps accept the event):

| kind | accepted only if | effect |
|---|---|---|
| `thread-name` | `f.chId === t.chId`, `f.name` non-empty, `f.at >= t.nameAt`, `canRenameThread(s,t,f.s)` | `t.name`, `t.nameAt`; update remembered list if `t.mine` |
| `thread-state` | same chId, `f.at >= t.stateAt`, `canCloseThread(s,t,f.s)` | `t.closed`, `t.stateAt`; if reopened set `t.reopenAt = f.at` |
| `thread-tags` | same chId, `f.at >= t.tagsAt`, `canRenameThread(...)` | `t.tags`, `t.tagsAt` |
| other | — | ignored |

Events that arrive before the start row go to `st.early` (cap 50) and are replayed on start; no `threadEvent`
lifecycle handling exists for unknown/stub threads beyond that.

### 3.4 Auto-archive (`threadArchived`, `app.js:6559-6564`)

```js
const ARCH_STEPS = [0, 3600, 86400, 259200, 604800]; // 0 = never, 1h, 24h, 3d, 1w
const archLabel = (sec) => ({3600:"1 hour",86400:"24 hours",259200:"3 days",604800:"1 week"})[sec] || "never";
function threadArchived(s, t) {
  const c = s && s.g ? chanOf(s.g, t.chId) : null;
  if (!c || !c.arch || t.closed) return false;
  const last = [threadLastAt(t), t.reopenAt || ""].sort().pop();   // latest of last activity / last reopen
  return !!last && Date.now() + CLOCK.off - Date.parse(last) > c.arch * 1000;
}
```

- `c.arch` is the parent channel's `channel-settings` field `arch` (seconds; validated against `ARCH_STEPS`,
  `5900`, patched at `5920`; UI select at `6351-6352`; user-facing description `5940`; channel info line
  `6638`).
- This is a **pure function of current time**; no event is emitted when a thread archives, and no explicit
  storage changes. UIs call it on render/menu open; thread bars are refreshed every 60 s (`13867-13871`) so
  a bar flips to archived within a minute while the channel is open.
- `threadLastAt(t)` (`13178`) = `created_at` of the last **non-deleted** message in the thread, else the
  thread start time `t.at`.
- Reopen sets `t.reopenAt` (`13380`), and reopening an archived thread is allowed because archived is
  `!t.closed`; reopening "un-archives" it until the timer runs again.
- Clock: use the database clock (`Date.now() + CLOCK.off`, `noteClock` `622-627`; `nowSrv` `18900`) for the
  comparison, as the client does.

**Archived semantics** (it behaves as *closed plus a label*):
- `canPostInThread` denies posting (unless `MANAGE_THREADS`) because `threadArchived` is checked (`13153`).
- `threadsMenu` groups archived with closed ones under "Closed and archived" (`13624`).
- Forum/media post list sorts archived/closed posts last (`postRank`, `6443`) and labels them
  "locked/closed" vs "archived" (`6448-6449`).
- Panel header: `postThreadHead` (`6530-6536`) — the closed banner text becomes
  `"🗄 Archived: no messages for <1 hour|24 hours|3 days|1 week>"`, `#threadClosedTag` shows `archived`,
  Close button hidden, Reopen shown when `canCloseThread`; otherwise the tag says `closed` and
  `#tClosed` text is `"🔒 This thread is closed"`.
- `setThreadClosed` can reopen it (`13547` allows `closed=false` when archived).

---

## 4. Thread messages

### 4.1 Storage

- Wire/storage: one row per event in the thread's **own room**, sealed exactly like channel rows. Same
  database table and realtime subscription; the room is the only difference.
- Client: `t.box` (shape in §1.4), in memory only. Nothing of the thread history is persisted locally; a
  reload re-fetches it. The only persisted things are the remembered thread list (§1.2) and drafts (§6.5).
- Each accepted message gets `th: t.id` (`13265`), `vch: t.chId` (view-once), `exp`, etc. (same message
  object as channels, `13161-13269`).

### 4.2 Message object built by `handleThreadRow` (`13224-13322`)

```js
{ id, at, s, n, t, files, re, edited:false, deleted:false, reacts:null, es, sl, im, gt,
  th: t.id, exp, rex, exp0, vo, vch: t.chId, pt }
```

Same fields and normalisation as the channel branch (`9314-9325`): text sliced to `textLimit(gate)`
(2,000 / 10,000), `files`/`vf` cleaned (`cleanFiles`, `9713`), `re` → string id or null, `es` in
`PACK_KEYS`, `sl`/`im`/`gt` booleans, `exp` from `rowExp` (`19037-19048`), `rex` for replies to disappearing
messages, `pt` plain-text marker, view-once (`vofMsg`), etc.

### 4.3 Receive pipeline

`handleRow(s, row, live)` (`2868-2872`) sets the **as-of-row evaluation context**
(`s.evalAt = row.id`, `s.evalTs = row.created_at`) so every permission check while applying the row is
evaluated against the server state at that row (`authAt`, `can`, `securedAt`), then calls
`handleRowInner` (`9228`):

1. settings room (`9230-9258`) → meta events.
2. knock/lobby rooms (`9262`) → lobby.
3. **thread rooms:** `if (await threadRow(s, row, live)) return;` (`9264`).
   - `threadRow` (`13216-13222`): `initThreads`; `id = s.thr.rooms.get(row.room)`; if none → false; else
     `handleThreadRow`.
   - Unknown rooms (thread not yet known / not created) go to `s.pending` (cap 300 per room,
     `9266-9272`) and are replayed when the thread start arrives (`13353-13354`).
4. channel rooms by `s.rooms` mapping (`9266`).

`handleThreadRow` (`13224-13322`):

- Parent channel must be known: `c = s.channels.get(t.chId)`; else the row is dropped **and not marked
  seen** so a later load can still pick it up (`13225-13226`).
- Dedupe by row id in `box.seen`; clear check `clearedId(s, t.chId, id) || threadCleared(s, t)` (`13230`,
  `24987-24988`); update `box.last/first` (created_at strings).
- Layer rules identical to channels (`13233-13246`): plain channel accepts plain rows only; encrypted
  accepts sealed only; open-channel-was-encrypted handled by `rowPlain`; key-hold (`ckHold`) when the key
  is missing.
- `rowAllowed` (`13248`), `gateEvent` (`13249`; **note it is passed `chId = t.chId`**, so channel
  permissions apply and bot gating learns `thread: true`), `kind = p.k || "msg"` (`13251`).
- `expGoneOnArrival` (`13255`).
- `msg`: build the message; if `gate.ok && gate.sec` apply thread slowmode (`slowDrop(..., true)`,
  `13274`); extras (poll/forwarded); send-later hold; `joinThread` if it is mine; optimistic adoption
  (`adoptLocal`, keyed by `p.cn`); else `insertSorted(box.rows, msg)` + `byId.set`; flush `pendingFx`;
  ack delivered (`queueAck`); unread/notification bookkeeping; refresh the thread bar.
- `vote` / `check`: poll/checklist effects (`onVote`, `onCheck`), no permission beyond `gate.ok` for fx.
- `seen`: view-once "seen by" rows, signed only (`voSeenRow`).
- `edit` / `del` / `react`: build `f = {k,s,n,at,rid,t,e,on,...}` (`13303-13307`), `govFx`, treat as a
  receipt note if it carries `v`, apply to the target message or buffer in `pendingFx` (cap 100)
  (`13310-13320`).
- Other kinds (e.g. `pin`, `thread*`, meta): **ignored** in thread rooms — notably `pin` has no branch in
  `handleThreadRow`, matching the UI which never offers Pin for thread messages.

### 4.4 Ordering and paging

- Ordered by `created_at` ascending; `insertSorted` scans back while `arr[i-1].at > msg.at` and inserts —
  stable for equal timestamps (new row after older ones) (`9203-9208`).
- Optimistic local copies are appended at the bottom and re-sorted when the real row arrives; `adoptLocal`
  swaps the fields into the same DOM element when possible (`14027-14052`).
- Row ids are the server's numeric identity column, monotonic per database, not per room. Paging uses them:
  - `loadThread` (`13388-13404`): once per thread; `s.conn.history(t.room, {})` = newest `HISTORY = 200`
    rows, oldest id first (`703-704`, `801`); `box.more = rows.length >= HISTORY`; apply with
    `box.batch = true`; then ack/receipt bookkeeping and re-render.
  - `loadOlderThread` (`13405-13417`): `history(t.room, {beforeId: box.tFirstId})`; keeps scroll position.
  - `trackThreadIds` (`13419-13426`): min/max row ids of every loaded page.
  - `catchUpThreads` (`13428-13439`): for threads whose history is loaded, one forward read per thread
    (`readForward(s, t.room, t.box.tLastId, true)`, `9452+`) after reconnect/focus/catch-up
    (`catchUpDue(..., "thrCaughtAt")`, `13861`).
- Rendering reuses the channel message renderer (`appendMessage`), so grouping/day separators are the same
  rules (`11069`).
- Deleted rows stay in `rows` but `threadCount` counts only `!m.deleted` (`13177`); deleted messages
  refresh the bar (`13315`).

### 4.5 Thread unread, notifications, receipts

- Unread increments only for **live** rows from others when the thread is not the open one (or the app is
  away), the channel is visible, and the message isn't bot-suppressed (`13289-13292`). The channel's own
  unread badge does not count thread messages; the sidebar shows a **dot** if any thread in the channel is
  unread (`threadUnreadIn`, `13176`; `channelRowExtras`, `13104-13107`), and the 🧵 header button gets
  `.has-new` (`renderThreadsBtn`, `13612-13615`).
- `shouldNotify(s, chId, msg, {participant})` (`13070-13080`): for threads pass
  `participant: t.mine || mentionsMe(...)` (`13291`); a thread message notifies when I am a participant or
  a keyword/mention is hit and the channel's notification level allows it.
- `alertFor` / `notify` (`9660-9680`): one popup+sound per channel/thread per 15 s (tag
  `"hive-t-" + threadId`); the notification title is `"<sender> · 🧵 <thread> in #<channel> (<server>)"`;
  click opens the server, the channel and finally `openThread` (`9678`).
- Read markers/read acks: thread rendering calls `seenDraw`/`readSoon` on the thread log (`13693-13694`),
  so the panel participates in the same seen-head/receipt machinery as channels (receipt mode "read" only).
- Unread is cleared when the panel opens (`13564`), and on visibility/focus/online if the panel is open and
  I'm not away (`13857-13864`). It is not persisted (comment at `9941`).

### 4.6 Expiry, clearing, deletion

- Thread disappearing: start event `exp` = min(start's exp, parent message's exp) (`13339`); thread messages
  carry `exp`, and rename/close rows inherit the thread's `exp` (`outExp` `19015-19017`). `expPurge`
  (`19063-19101`) sweeps each thread box (removes rows, ids, pins, local copies), and marks the thread `gone`
  when its own `exp` is due **or its parent message id is in the just-gone set** (`19088-19095`). If it is
  the open thread, `expAfter` closes the panel with toast "That thread disappeared" (`19103-19108`).
- Channel clear: `threadCleared(s,t) = clearedId(ch, t.startRow) || clearedId(ch, t.ref)` (`24988`);
  `clearPurge` (`25010-25061`) marks such threads `gone` and sweeps their boxes, closes the panel with
  "That thread was cleared" (`25050-25052`).
- A deleted thread **message** is a flag (same as channel messages); thread count/bar ignores it
  (`threadCount`, `13177`).
- `threadLastAt` uses non-deleted rows only, so a deleted last message rolls the "last activity" back.

---

## 5. Permissions

One function per action, all taking `(s, t, senderId)`; `can()`/`securedAt()` evaluate against the row being
handled (`s.evalAt`/`evalTs`) via `authAt` (`2868-2871`, `2907-2918`).

```js
const THREADS_OPEN_TO_ALL = false;                                   // 13147
canStartThread(s, chId, senderId) => can(s, senderId, P.SEND, chId) // 13148
canRenameThread(s, t, senderId) =>
  THREADS_OPEN_TO_ALL || (!!t && !!senderId &&
    (t.starter === senderId || (securedAt(s) && can(s, senderId, P.MANAGE_THREADS)))) // 13149
canCloseThread(s, t, senderId) => canRenameThread(s, t, senderId)   // 13150
canPostInThread(s, t, senderId) =>
  !!t &&
  ((!t.closed && !threadArchived(s, t)) ||
   (securedAt(s) && can(s, senderId, P.MANAGE_THREADS))) &&
  can(s, senderId, P.SEND, t.chId)                                  // 13153
```

| Permission bit | Value | Used for |
|---|---|---|
| `P.SEND` | `1<<12` = 4096 (`2768-2777`) | start thread, post in thread |
| `P.MANAGE_THREADS` | `1<<11` = 2048 | rename/close/reopen/tags others' threads, post in closed/archived threads |
| `P.MANAGE_MESSAGES` | `1<<6` = 64 | pin/unpin (not threads) |

- `THREADS_OPEN_TO_ALL` is a hard-coded `false`; flipping it makes rename/close open to everyone.
- **As-of-row:** while a row is being handled, `can()`/`securedAt()` use the server state at that row, so a
  thread starter who lost Manage threads later can't retroactively be denied a rename they made earlier.
- **Gate:** `gateEvent` (`3648-3671`) is the only place that drops thread rows by permission. For kind
  `thread` the required perms are `P.SEND`; for `thread-name`/`thread-state`/`thread-tags` the required set
  is empty (`need = 0`), so the gate only checks signature/ban/view/per-row server state; the actual
  authorization for lifecycle is inside `applyThreadFx` (starter or `MANAGE_THREADS`). Bots (`botWhy`) can
  never post thread rows (non-msg kinds are dropped, `3669`). DMs require a valid signature (`3656`).
- **Unowned/legacy server** (`!a.secured`): `gateEvent` returns `{ok: ver.ok, sec:false}` without
  permission checks (`3657`), and `permsIn` returns `P_ALL` (`2878`) — permissions are effectively
  unenforced (any member can start/rename/close/pin). The UI still hides "Pin" only for owned servers
  without Manage messages (`11966`).
- **Timeouts:** `permsIn` strips everything but `P.VIEW_CHANNEL` while a timeout is active as of the row
  (`2888-2889`), so timed-out users can't start threads/post/rename at those rows.
- **Receive is permissive by design:** `handleThreadRow` does **not** call `canPostInThread`; a message
  written into a closed thread by an old/newer client is still accepted. The comment at `13151-13153`
  explains the reason: a later close would otherwise hide messages written while it was open. The composer
  is the enforcement point (`renderThreadHead` hides it, `submitThread` throws `"closed"`).
- **Channel visibility:** `gateEvent` requires `P.VIEW_CHANNEL` in the parent channel (`3663`); thread rows
  in a private channel also need the channel key version via `rowAllowed` (`4000-4008`).
- `canSee(s, chId)` is the UI counterpart used to gate unread/notifications (`5871`).

Matrix (owned = server has an owner; as of the relevant row):

| action | owned server | unowned server |
|---|---|---|
| start thread (`thread`) | channel `SEND` | any member (no checks) |
| post (`msg` etc.) in open thread | `SEND` | any member |
| post in closed/archived thread | `MANAGE_THREADS` + `SEND` | blocked in UI only |
| rename/close/reopen/tags | starter, or `MANAGE_THREADS` (+ channel view) | any member |
| pin/unpin | `MANAGE_MESSAGES` | any member |
| receive thread rows | signature + view + key layer | signature not enforced |

---

## 6. Sending inside a thread

### 6.1 `sendThreadEvent(s, t, payload)` — `app.js:13442-13452`

```js
async function sendThreadEvent(s, t, payload) {
  const c = s.channels.get(t.chId);
  if (!c) throw new Error("no channel");
  await ckBeforeSend(s, t.chId);                       // private channel: rotate channel key first if due
  const body = { ...payload, n: S.name, s: s.me };
  if ((body.k || "msg") === "msg") body.es = PACK_KEYS.has(S.emoji) ? S.emoji : "native";
  outExp(s, t.chId, t, body);                          // min of per-message/channel/thread timers
  const signed = await signEvent(s, t.room, body);
  const row = await sendSealed(s, t.room, signed, c.plain ? "plain" : { c: t.chId });
  await enqueue(s, () => handleRow(s, row, false));    // local echo through the normal receive path
}
```

Differences from channel `sendEvent` (`12747`): room = `t.room`; layer/keys chosen by `t.chId`; the `c.plain`
branch and `{c: t.chId}` private-channel key are the same; no `ch` field for plain channels on thread
messages (that optimization is only for plain `msg` events in `sendEvent`).

### 6.2 `submitThread(text)` — `app.js:13459-13497` (the panel composer's submit)

- Requires an open thread and `canPostInThread`; throws `"closed"` otherwise (`13461-13462`).
- **Edit mode** (`T.compose.mode === "edit"`): if text changed, send `{k:"edit", ref, t}` through
  `sendCheck` (preview) then `sendThreadEvent`; then clear compose (`13464-13473`).
- Normal send:
  - `/later` → `at` (ms epoch) (`laterCmd`, `13474-13480`);
  - `/disappear` → `exp` = base + seconds*1000 (`13476-13480`);
  - `/silent` → `sl:true`, `/important` → `im:true`, with the command stripped from the text
    (`13481-13482`);
  - payload starts `{k:"msg", t:text}`; empty text without attachments is a no-op (`13483`);
  - thread slowmode: `threadSlowLeft(s,t)` (`5976-5984`) = last own message/`lastSentThread` against the
    channel's `tslow` (`c.tslow` from `channel-settings`, exempt roles via `slowExemptAt`); throws quiet
    error with remaining time (`13484-13485`);
  - reply mode adds `re: id` and `replyExp` (`13486`);
  - `gtMark`, send-later bookkeeping, view-once attachments (`vofOut`), preview `sendCheck`
    (`13487-13490`);
  - `sendOptimistic(s, {t}, payload, files)` (`13496`) — the optimistic path (§6.3).

### 6.3 Optimistic send + echo (`sendOptimistic`, `app.js:13949-13975`; `deliverLocal`, `13976-13998`)

- Adds a random client nonce `cn = rand(9)` inside the payload; creates
  `m = {id:"local:"+cn, local:true, cn, state:"sending", s:s.me, n:S.name, t, files:[], re, th:t.id, exp, …}`,
  pushes it to `box.rows` and `box.byId`, draws it, then `deliverLocal` uploads attachments (if any) and calls
  `sendThreadEvent(s, where.t, payload)`.
- When the real row comes back (insert response or realtime echo), `adoptLocal` (`14027-14052`) finds the
  local copy by `cn`, replaces it in place (removing/reinserting sorted), applies buffered fx, and avoids a
  redraw when it is still the last message. If the send fails, the row is decorated "Couldn't send
  · Retry · Delete" (`localDecorate`, `14054+`; retry re-sends the same payload/cn).
- Only **messages** are optimistic; thread lifecycle actions (rename/close/tags) have no placeholder and
  verify via a follow-up check of local state (`13543`, `13550`).

### 6.4 Other thread actions

- GIF: `sendThreadGif(url)` (`13498-13510`), payload `{k:"msg", t:url}`.
- Reply/edit from any message renderer: `startReply`/`startEdit` route to the thread variant when
  `m.th` (`12819-12834` → `threadStartReply` `13743-13747`, `threadStartEdit` `13748-13756`).
- React/delete/edit of thread messages: `sendFor(s, m, payload)` (`13454-13458`) picks
  `sendThreadEvent(s, t, payload)` when `m.th`; e.g. `react` (`12764-12772`), `deleteMessage`
  (`12775-12787`). The thread's `th` is the only routing key.
- Polls/checklists/view-once/send-later/disappearing/silent/important all work in threads by reusing the
  channel payloads; permissions are checked against `t.chId`.
- **Not available in threads:** pins, "mark unread from here", thread-in-thread.

### 6.5 Drafts and panel hygiene

- Drafts keyed per thread: `"hive-draft-t-" + serverId + "-" + threadId` (`draftKey`/`draftHere`,
  `20736-20768`) storing `{t, re, at}`; restored on `openThread` (`13563`) and stashed on close
  (`13575`), switch, pagehide (`22693`). `prefs.chat.drafts` off deletes them (`20748`).
- Reply target is also kept; a reply to a since-disappeared message is dropped on restore (`20763-20764`).
- Attachments in the tray are not persisted (`clearThreadAttach`, `13764-13768`).

---

## 7. Panel and thread-bar rendering

### 7.1 Static DOM (`index.html`)

Header buttons: `#threadsBtn` (`index.html:66`), `#pinsBtn` (`:68`), `#savedBtn` (`:69`).

Thread pane (`index.html:123-159`):

```html
<aside class="thread-pane" id="threadPane" aria-label="Thread" hidden>
  <header> #threadBack (only-sm) · <h2 id="threadName">thread</h2> · <span id="threadChan">…
    <span class="thread-closed-tag" id="threadClosedTag" hidden>closed</span>
    #threadRename · #threadCloseBtn · #threadX </header>
  <div id="threadPlain" class="banner warn" hidden>Not encrypted, like its channel…</div>
  <div id="threadLog" class="log"></div>
  <div id="tComposeBar" class="compose-bar" hidden><span id="tComposeBarText"></span>#tComposeBarCancel</div>
  <div id="tClosed" class="thread-closed" hidden>…This thread is closed…<button id="tReopen" hidden>Reopen</button></div>
  <form id="tComposer" class="composer"> #tAttachBtn · <textarea id="tText"> · #tGifBtn · #tEmojiBtn · send</form>
  <input id="tFileInput"> (+ tray #tTray, gif panel inside #threadPane)
</aside>
```

CSS: `.thread-pane` is a flex column (`style.css:994`); desktop grid adds a 4th column when
`#app.thread-open` (`:1016-1018`); ≤ some width the pane is a fixed overlay
(`right:0; width:min(440px, …)`, `:1021-1024`). Thread bar styles at `:981-991`, sidebar dot
`.thread-dot` at `:973`.

### 7.2 Open / close (`openThread`, `app.js:13555-13572`; `closeThread`, `13574-13582`)

`openThread(s, id)`:

1. `t = s.thr.byId.get(id)`; reject if missing/stub/lost, channel unknown, or `t.gone`
   (`13556-13558`).
2. Switch server/channel first if needed: `openServer(s.id, t.chId)` then / or `openChannel(s, t.chId)`
   (`13559-13560`). `openChannel` itself closes the panel if it belongs to another channel (`11479`).
3. If switching to a different thread: `closeThread()` and clear the box (`13561`).
4. Set `T.s`, `T.id`; `restoreDraft("thread")`; `t.unread = 0` (`13562-13564`).
5. `#app` gets class `thread-open`, `show-members` removed, `#threadPane hidden=false`, `renderThread()`,
   `renderSide()`, `renderThreadsBtn()`, `refreshThreadBar(s,t)`, `loadThread(s,t)` (fetch history), then
   focus `#tText` on non-touch if the composer is usable (`13565-13571`).

`closeThread()`: stash the thread draft and clear `draftCtx.thread`, close a GIF panel inside the pane, null
`T.s`/`T.id`, clear compose/attach, hide `#threadPane`, remove `thread-open` (`13574-13582`). Other
auto-closers: channel switch (`11479`), server switch/leave (`2609`, `23055`), header render when the open
thread's channel is no longer valid (`13122-13124`), thread expiry/clear (§4.6), mobile back/jump behavior
(`13717`, `20885`).

### 7.3 Header (`renderThreadHead`, `app.js:13646-13674`)

Sets: `#threadName` (name, emojified), `#threadChan` (lock/hash + channel name), `#threadClosedTag`
(hidden unless closed), `#threadCloseBtn` (hidden if `!canCloseThread`; label `"🔒 Close"` or
`"↺ Reopen"` according to `t.closed`), `#threadRename` (hidden unless `canRenameThread`), then
`postThreadHead` for archive/tags (§3.4), the composer availability (`#tComposer` hidden,
`#tTray`, `#tClosed`, `#tReopen`, `#threadPlain`), the composer placeholder with the channel's thread
slowmode (`c.tslow`, "slowmode Xs (you're exempt)"), `aiThreadHead` hook and `lenCount`.

### 7.4 Log (`renderThread`, `app.js:13675-13696`; `threadIntro`, `13697-13722`)

- Full render: keep scroll (bottom or previous offset), clear `#threadLog`, set `log._last=null`,
  `log._markerDone=true`, then:
  - if `t.box.more` → a "Load older messages" button (`loadOlderThread`), else
    `threadIntro(s,t,c)`;
  - `appendMessage(s, t.box, m, log)` for every row (same renderer as channels: grouping, replies, files,
    reactions, actions, thread bar/actions suppressed because `m.th` is set);
  - `seenDraw` + `readSoon` (receipts/read);
  - scroll to bottom (or keep).
- `threadIntro`: `<h2>` 🧵 + name; line `"<starterN> started this thread in #<channel>."` (+ "Loading…" if
  history not loaded); if the parent message exists and isn't deleted: a `reply-line thread-parent` with
  the parent's author and 200-char snippet — click closes the panel on phone layout and `jumpTo(parent.id)`
  in the channel (`13703-13718`); for forum/media channels it instead shows the OP card plus tag chips
  (`13704-13709`).
- Incremental: `renderThreadMessage(s,t,m)` (`13723-13730`) appends only if the message is the last row and
  not a reply, else `scheduleThreadRender()` (16 ms debounce, `13642-13645`); keeps bottom-pinned if near
  bottom or mine.

### 7.5 Composer wiring (`wireThreads`, `app.js:13770-13872`)

- Buttons: `#threadsBtn` → `threadsMenu`; `#threadX`/`#threadBack` → `closeThread`;
  `#threadCloseBtn` → `setThreadClosed(..., !t.closed)`; `#tReopen` → `setThreadClosed(..., false)`;
  `#threadRename` → `renameThreadFlow`; `#tComposeBarCancel`; `#tAttachBtn`→`#tFileInput`;
  `#tGifBtn` sets `S.gifThread = true` and opens the GIF panel; `#tEmojiBtn` opens the emoji picker at the
  caret.
- `#threadLog` click on `.who` inserts a mention into the thread composer (`13786-13792`).
- Textarea: grow; `/silent` / `/important` class toggles (`13796-13801`); `keydown`:
  - Enter (`sendKey`) → `#tComposer.requestSubmit()`;
  - Escape → cancel compose (restores prior text in edit mode), else clear attachments, else close the
    panel and focus the channel box;
  - ArrowUp on an empty box → `threadStartEdit` the last own non-deleted editable message
    (`13802-13814`).
- `#tComposer.onsubmit` (`13816-13845`): emoji shortcode load if enabled; `cbOut` conversion; edit-empty
  → `deleteMessage` (asks); empty without attachments no-op; length limit `myMaxLen`; `submitThread`;
  error toasts (`"This thread is closed"` for `err.message === "closed"`); resets disabled/busy state.
- Drag & drop over `#threadPane`: files go to the thread composer if usable (`13848-13855`); paste is
  handled globally by target inside `#threadPane`.
- Focus/visibility/online: clears the open thread's unread and triggers thread catch-up when due
  (`13857-13864`). A 60 s interval redraws visible thread bars for fresh "5m ago" (`13867-13871`).

### 7.6 Thread bar under the parent message (`threadBar`, `app.js:13585-13604`)

- Rendered in the channel log by `appendMessage` only when `!m.th` and `threadOf(s,m.id)` exists
  (`11193`); a new bar is built on each channel render.
- Content: icon (lock if closed, else 🧵), bold name, `"N[+] message(s) · <last activity> [· closed]"`,
  unread badge (`99+` cap), title "Open thread: <name>", click `openThread`.
- If the thread history isn't loaded, the bar starts `loadThread` to get the count (so opening a channel
  lazily loads history for every visible thread bar) (`13603`).
- `refreshThreadBar` replaces the bar in `#log` in place (on new/edited/deleted thread messages, pin
  toggles, etc.); for forum/media channels it schedules a full post-list render instead
  (`13606-13611`).

### 7.7 Threads menu (`threadsMenu`, `app.js:13617-13639`)

- Header 🧵 button (`#threadsBtn`) opens a menu anchored under it.
- List from `threadsIn(s, c.id)` (visible: not stub/lost/gone, matching channel); `threadCount` and
  `threadLastAt`; loads history for entries not yet loaded.
- Sort: open threads first, closed/archived below under the heading "Closed and archived"; within each
  group by last activity descending.
- Item label `"<name> · N msg · <ago> · <ny> new"`; icon 🔒 / 🗄 / 🧵; click `openThread`.
- Empty state: "No threads yet. Hover a message → 🧵 to start one".

### 7.8 Sidebar dot, header button state, quick switcher

- `channelRowExtras` (`13096-13107`): if the channel itself has no unread but any thread does, append
  `.thread-dot` with title "New messages in a thread".
- `renderThreadsBtn` toggles `.has-new` on `#threadsBtn` (`13612-13615`); `renderSide` reflects the
  channel-wide unread.
- Quick switcher lists open threads as `kind:"thread"` entries with unread counts (`15239`).

### 7.9 Message links to thread messages

`msgLinkUrl(svId, ch, id, th)` → `<pageBase>#msg=<first 16 hex of server id>.<channelId>.<messageId>[.<threadId>]`
(`20817-20828`). `jumpToMessage` (`20854-20888`) has a thread branch: opens the server/channel, loops up to
10 `loadOlder` to find the thread start in the parent channel history, `openThread`, then up to 25
`loadOlderThread` until the message id is loaded, then `flashTo(id, $("threadLog"))`.

---

## 8. Pins

### 8.1 Event shapes (channel room only)

Pin:

```json
{ "k": "pin", "ref": "10431", "on": true,
  "pn": "Alice", "pt": "the text…", "pat": "2026-12-11T13:00:00.000Z",
  "exp": 1765500000000,                 // OPTIONAL: the pinned message's expiry (outExp, ref branch)
  "n": "Bob", "s": "<uid>", "v": 2, "nc": "…", "ts": …, "pk": "…", "sig": "…" }
```

Unpin — **the same event** with `"on": false` (all snapshot fields are still sent by `togglePin`; receivers
only look at `ref` + `on`):

```json
{ "k":"pin", "ref":"10431", "on":false, "pn":"Alice", "pt":"…", "pat":"…", …envelope… }
```

| field | type | required | meaning |
|---|---|---|---|
| `k` | `"pin"` | yes | event kind |
| `ref` | string row id | yes (else ignored) | pinned message id |
| `on` | bool | no | `false` unpins; absent/`true` pins |
| `pn` | string <=30 | no | pinner's snapshot of the message author's name (fallback "someone") |
| `pt` | string <=300 | no | pinner's snapshot of the message snippet (`snippet(m,300)`) |
| `pat` | ISO string | no | pinner's snapshot of the message `created_at`; receiver falls back to the pin row's time |
| `n` | string <=30 | yes | the pinner's own display name (stored as `by`) |
| `s` | uid | yes | pinner's signing uid |
| `exp` | ms epoch | no | only if the pinned message disappears; row gets `expires_at` too |
| `v`/`nc`/`ts`/`pk`/`sig` | — | yes | standard envelope (§2.3) |

Sender: `togglePin(s, m)` (`app.js:9909-9916`):

```js
const on = !boxFor(s, s.current).pins.has(m.id);
await sendEvent(s, chId, { k:"pin", ref:m.id, on, pn:m.n, pt:snippet(m,300), pat:m.at });
if (boxFor(s, chId).pins.has(m.id) !== on) throw quietError("you need Manage messages here");
```

### 8.2 Storage (client)

`box.pins: Map<messageId, snapshot>` — created with every channel box (`9198`); empty in thread boxes
(`13166`). Snapshot value (`9373-9377`):

```js
{ id: ref, n: clean(p.pn,30) || "someone", t: (p.pt || "").slice(0,300),
  at: typeof p.pat === "string" ? p.pat : row.created_at,
  by: clean(p.n,30), exp, rid: id /* the pin row's own id */ }
```

- Rebuilt purely by replay; **never persisted** outside memory (a reload re-fetches the channel history and
  replays pin rows; pins older than what was loaded are not shown).
- One snapshot per message; latest pin row applies; unpin deletes the key.
- Not in thread boxes: `handleThreadRow` has no `pin` branch (`13224-13322`), and the UI only offers pin for
  `!m.th` (`11966`). A pin row in a thread room is silently ignored.

### 8.3 Receive/apply (`handleRowInner` pin branch, `app.js:9373-9380`)

```js
const ref = String(p.ref || "");
if (!ref) return;
if (p.on === false) box.pins.delete(ref);
else box.pins.set(ref, { id: ref, n: clean(p.pn,30) || "someone",
  t: typeof p.pt === "string" ? p.pt.slice(0,300) : "", 
  at: typeof p.pat === "string" ? p.pat : row.created_at,
  by: clean(p.n,30), exp, rid: id });
if (viewing && !box.batch) { scheduleRender(); renderHead(); }
```

`exp` comes from `rowExp(s,row,p,chId,null)` (`19037-19048`) = `expField(p.exp)` (pins are not messages, so
no channel timer is added). No check that `ref` exists locally (snapshot is enough); no dedupe of repeated
pin rows beyond "latest wins".

### 8.4 Permission and UI rules

- Gate: `gateEvent` requires `MANAGE_MESSAGES` for kind `pin` (`3665`); signature/ban/view checks as usual
  (`3648-3671`). In unowned servers permission checks don't apply (`3657`).
- Message menu item (`messageMenu`, `11966`): shown only for `!m.th && (mod || !s.g.secured)`, where
  `mod = s.g.secured && iCan(s, P.MANAGE_MESSAGES, <parent channel of m>)` (`11933`); label toggles
  "Pin message"/"Unpin message"; calls `togglePin`.
- Header button `#pinsBtn` is hidden without a channel, its `title` is `"<n> pinned"` or "Pinned messages"
  (`renderHead`, `10670-10672`); wired to `pinsMenu` (`30835`).
- Channel info panel shows `Pinned <n>` and `Threads <n>` (`drawChanInfo`, `6640-6641`).
- Pin messages are ordinary channel rows; nothing is editable/removable by any other event.

### 8.5 Pinned list and jump (`pinsMenu`, `app.js:9917-9924`)

```js
const pins = [...boxFor(s, s.current).pins.values()].sort((a,b) => (a.at < b.at ? 1 : -1)); // newest first
openMenu(r.left, r.bottom+4, [{ title: "Pinned messages" },
  ...pins.map(p => ({ label: `${p.n}: ${p.t}`, icon: "📌", run: () => jumpTo(p.id) }))]);
```

- Empty state: "Nothing pinned yet. Right-click a message → Pin".
- No badge on the button (only the tooltip count); no separate panel; no paging.
- `jumpTo(id, $("log"))` (`11250-11255`) only scrolls to an element already in `#log`; if the message isn't
  loaded it toasts "That message isn't loaded". There is no `loadOlder` loop here (contrast with saved
  messages using `jumpToMessage`, which does page).
- The pinned message shows a 📌 marker appended after the `(edited)` tag whenever text is rendered; the
  renderer forces a text block if a message is pinned even with no text (`11149-11165`).

### 8.6 Lifecycle interactions

- **Disappearing messages:** `outExp` gives the pin row the referenced message's `exp` (§8.1);
  `expPurge` removes a pin when its referenced message is in the gone set or the pin's own `exp` is due
  (`19083-19085`), and `savedExpire`-style expiry tracking is shared (`expTrack`).
- **Channel clear:** `clearPurge` deletes pins whose ref is at/before the clear cut (`25025`).
- **Deleting a message does not remove its pin** — `applyFx("del")` doesn't touch `box.pins`; the menu can
  keep a stale entry and the marker render forces a text node. Only expiry/clear/an explicit unpin removes
  it.
- **Edits** do not update `pn`/`pt`; the list is a point-in-time snapshot.
- **Rekey/rebuild:** pins are in memory with the box; rooms/keys re-derive, nothing to migrate.
- **Export/clear:** the channel export writes only `box.rows` (message objects) and explicitly leaves out
  threads (`12483-12484`); pin rows are not message rows, so they never appear in an export. Storage reset
  wipes nothing pin-specific (pins were never persisted).

---

## 9. Saved messages

### 9.1 What it is

A private, local bookmark list. Right-click → "Save message" stores a snapshot; it can be opened from the
🔖 `#savedBtn` in the chat header (`index.html:69`, `22666`), which opens a side panel over the top-right
of the chat (`openPanel("saved", "Saved messages", …)`, `22264-22280`, `22361-22366`). Nothing is posted to
the server, so no other member or app can see it; the server database only ever sees opaque ids/timestamps
plus a per-entry sealed blob (and only if the user is signed in).

### 9.2 Entry shape and sealing (`toggleSaved`, `app.js:22345-22360`)

```js
entry = {
  sv: "<64-hex server id>",        // i.e. deriveServer(secret).id, NOT the protected server's pid
  ch: "<channel id>",              // parent channel of the message (thread messages use their channel)
  id: "10431",                     // message row id (string, 1..18 digits)
  th: "<thread id>",               // OPTIONAL: only for a message in a thread
  at: "2026-12-11T13:00:00.000Z",  // the message's created_at
  ts: 1765450000123,               // when it was saved (ms) — used for ordering
  x: 1765500000000,                // OPTIONAL: the message's expiry (ms) if it disappears
  iv: "<b64u>", ct: "<b64u>",      // AES-GCM seal
  rem: 1765600000000,              // OPTIONAL reminder time (see §9.8)
  remFired: true,                  // OPTIONAL reminder fired marker
}
```

Sealed plaintext (AAD `"hive/saved/" + sv`):

```js
seal(s.key, "hive/saved/" + s.id, {
  n:  m.n,                 // author display name
  t:  snippet(m, 200),     // text/attachment placeholder, whitespace-collapsed
  cn: c ? c.name : "",     // channel name at save time
  tn: w.tn || "",          // thread name when saved from a thread
})
```

- `s.key` is the **base server key**: `deriveServer(secret).key` = HKDF-256("hive/aes-gcm/v1") as an AES-GCM
  key (`407`, `2527`, `2531-2532`). It is *not* the current epoch key, so saved entries stay readable after
  server-key rotation (as long as the user has the server secret).
- `w = whereOf(s, m)` (`20832-20835`) resolves the message's location: a thread message yields
  `{ch: t.chId, th: m.th, tn: t.name}`, so the saved entry points at the parent channel plus the thread id.
- `clean` validation (`22305-22310`) on load: `sv` 64 lowercase hex, `ch` matches
  `/^[A-Za-z0-9_-]{8,40}$/` (`ID_RE`, `20918`), `id` 1–18 digits, `th` optional same regex, `iv`/`ct` strings,
  `ct.length < 4000`, duplicates by `sv + id` dropped, list truncated to `SAVED_MAX = 300`.

### 9.3 Where the list lives (`savedMsgs`, `app.js:22298-22343`)

- `SAVED_KEY = "saved"`, `SAVED_LOCAL = "hive-saved"`, `SAVED_MAX = 300`.
- `src = "local"`: signed out — the whole array is JSON in **localStorage key `hive-saved`**
  (`22334`, `22316`).
- `src = "account"`: signed in — the array is stored in the account under key `"saved"` via
  `hive_get`/`hive_set` (`accountRpc`, `1333`; demo/Supabase RPC `1621-1622`). Note: unlike the identity /
  servers / social blobs, the outer array is **not** vault-sealed; only each `{iv,ct}` hides the text.
  Visible to the account DB: `sv`, `ch`, `id`, `th`, `at`, `ts`, `x`, `rem`.
- Loading (`load`, `22312-22328`): read local; if no account token → use local (`src:"local"`); else fetch
  the account array, `items = clean([...local, ...remote].sort((a,b)=>b.ts-a.ts))`, `src:"account"`, and if
  local was non-empty delete `hive-saved` and save the merged list to the account (one-time migration).
  `.finally` runs `savedExpire([])` + `savedChanged()`.
- Saving (`save`, `22330-22342`): 300 ms debounce; writes the first 300 to localStorage when not signed in,
  else `hive_set` chained (`this.saving` serialises writes); on error toasts "Couldn't save to your account,
  kept in this browser" and falls back to localStorage.
- `reload()` on sign-in/out (`22688-22691`), `account.set`/`account.clear` hooks.

### 9.4 Add / remove (`toggleSaved`, `msgMenuExtras`)

- Menu entry: `msgMenuExtras(s, m)` (`22248-22259`) adds "Save message"/"Remove from saved" (🔖) unless the
  message is view-once and not already saved:
  `(!m.vo || isSaved) && { label: isSaved ? "Remove from saved" : "Save message", run: () => toggleSaved(s,m) }`.
- `toggleSaved`: ensure list loaded; if an entry with `sv+id` exists → splice out and toast "Removed from
  saved"; else seal the snapshot, `items.unshift(entry)` (newest first), add `x` if the message disappears,
  truncate to 300, toast (signed-in vs browser-only wording), then `save()` + `savedChanged()`.
- `savedMsgs.has(sv,id)` = `items.some(x => x.sv===sv && x.id===id)` (`22311`).
- Removing from the panel uses the per-item × (`drawSaved`, `22376`) with the same save/notify path.

### 9.5 Panel rendering (`drawSaved`, `app.js:22367-22391`)

- Order: pending reminders first, soonest first; everything else in stored order (newest saved first)
  (`22369-22370`).
- For each entry: find the server by `x.sv`; if missing or the entry can't be unsealed, show a row
  "A server you're not in (any more)" with a remove ×; else unseal with `unseal(s.key, "hive/saved/"+x.sv,
  x.iv, x.ct)` (a per-entry failure just shows an empty row).
- Row content (via `panelItem`, `22283-22296`): where = `"<server> › #<channel>[ › <thread name>]"` using
  live channel name or sealed `cn`, author = sealed `n`, text = sealed `t` (200 chars), when =
  `fmtWhen(x.at)`; reminder chip when a reminder is set ("⏰ <when>" / "⏰ done"); click → `jumpToMessage(x.sv,
  x.ch, x.id, x.th)`; × removes.
- Note under the title while loading / when not signed in; empty state "Nothing saved yet. Right-click a
  message → Save message."

### 9.6 Jump

`jumpToMessage(svId, ch, id, th)` (`20854-20888`) opens the server and channel (paging `loadOlder` up to 25
times to find the message), handles a thread target (up to 10 parent pages to find the thread start, then
up to 25 thread pages), and flashes the message. Safeguards: not in server, unknown channel, no access,
deleted message, "Couldn't find that message/thread".

### 9.7 Expiry and clearing

- If the saved message had an expiry, the entry carries `x`; `expTrack(x)` is called when saving
  (`22354`) and when loading/restoring (`19097`, `20765`-style).
- `savedExpire(gone)` (`19120-19126`): removes entries whose `x` is due and entries whose message id is in
  the just-gone set (`sv + "|" + id`), then saves/redraws.
- Channel clear: `clearPurge` filters out entries for that server where `clearedId(s, ch, id)` (`25043-25046`).
- Device reset ("Removes everything Hive keeps in this browser… drafts, saved messages…") deletes
  `hive-saved` (`16343`, wipe list at `30501-30504`); the account copy is removed on sign-out only via the
  account, not by the local wipe.

### 9.8 Reminders (piggyback feature)

`remindDialog` saves the message first if needed and sets `x.rem = <ms>`; `rem`/`remFired` live on the saved
entry (`22393-22480`). A timer checks due entries and pops a notification + toast; `remFired` is synced with
the saved list. Reminders are local-only (no server wakeup). The panel sorts pending reminders first
(`22370`). Not required for a pins/threads port, but part of the saved-entry schema.

---

## 10. Compatibility traps

1. **Room derivation must be byte-exact** (HKDF info string, zero salt, 32-byte output, lowercase hex) or
   thread rows land in a different "room" and are invisible. Channel ids never contain `/` (`rand(12)`),
   but the info-string prefix means a channel literally named `thread/<id>` would collide — keep the exact
   scheme for compatibility; do not "improve" it.
2. **Thread rows are sealed with the parent channel's layer**, not the room's own key: private channels use
   `c<version>:` and the channel key version at the row id (`rowAllowed`), plain channels use
   `iv:"plaintext"`. Threads inherit the channel's encryption state.
3. **Per-row time travel:** permissions for thread lifecycle rows are judged as of the row id
   (`authAt`/`s.evalAt`), not "now". This decides e.g. whether a rename by the starter (who later lost the
   role) counts, and whether protected-key rows are readable.
4. **One thread per message race**: sort by `(created_at, id)`; later starts lose and are invisible.
   Clients may disagree momentarily; the rule must be deterministic on replay.
5. **Buffers**: lifecycle events before the start (max 50/thread), thread messages before the start (max 300
   per room, replayed). Dropping a start means its buffered messages vanish with it.
6. **Auto-archive only affects presentation + posting**, never stored state and never message reception.
   Recompute on render; the original refreshes thread bars every 60 s.
7. **Closed threads still accept inbound messages** at the data layer (§5). Enforce compose-side only.
8. **Pins are snapshots**, not queries: `pn/pt/pat` can be stale; deleting the message doesn't unpin it;
   edits don't update the list; the pin's own `exp` follows the message's expiry.
9. **Pins never exist for thread messages** and pin rows in thread rooms are ignored.
10. **Pinned-menu jump doesn't page**; saved-message jump does. Keep or knowingly fix.
11. **Thread unread is live-only** (not persisted, not synced); it resets on open/focus.
12. **Optimistic messages are identified by `cn`** and adopted on echo; a re-send must reuse the same `cn`
    (retry path), or the message appears twice server-side.
13. **`th` is client-only**; it is never in the payload. Routing must come from the room/box or a local
    map like `m.th`.
14. **Saved entries are sealed with the base server key**, not epoch keys, and use AAD
    `"hive/saved/<server-id>"`. `sv` must be the 64-hex derived server id (matching `deriveServer(...).id`),
    not the protected server's `pid`.
15. **Drafts and remembered threads use localStorage keys** (`hive-threads-<sid>`, `hive-draft-t-<sid>-<tid>`)
    if migrating/cloning the client; they are per-device, not per-account.
16. **Thread start/lifecycle rows and pin rows arrive in channel history as ordinary rows.** They are not
    inserted into `box.rows` as messages, but they mutate derived state (threads, `box.pins`) during replay;
    a paging implementation must process every historical row in row order, not just message events.

---

## 11. Implement in Rust — numbered checklist

### A. Data model and stores

1. Define `Thread { id: String, room: [u8;32]/hex, ch_id: Id, ref_msg: RowId, name: String, name_at: Option<Ts>,
   closed: bool, state_at: Option<Ts>, reopen_at: Option<Ts>, starter: Uid, starter_name: String, at: Ts,
   tags: Vec<TagId>, tags_at: Option<Ts>, exp: Option<Ts>, start_row: Option<RowId>, stub: bool, lost: bool,
   mine: bool, gone: bool, unread: u32, box: ThreadBox }` mirroring §1.1. Keep `closed` and archived
   (computed, §3.4) separate.
2. Define `ThreadStore { by_id, by_ref, rooms: HashMap<Room, ThreadId>, early: HashMap<ThreadId, Vec<Fx>>,
   catching: bool }` mirroring §1.2. Map room hash → thread id on creation; keep a stub/init load path for
   the remembered list `{threadId: {c, n}}` (localStorage `hive-threads-<sid>`, max 300).
3. Define `ThreadBox` with `rows: Vec<Message>` sorted by `(created_at, insertion)`, `by_id`, `seen`,
   `pending_fx`, `t_first_id`, `t_last_id`, `loaded`, `more`, `batch`, `local` — the exact channel-box shape;
   do not add a separate thread-message type (messages are shared with channels, §4.2/§1.4).
4. Model the panel as a singleton `OpenThread { server_id, thread_id, compose: Option<ComposeState>,
   attach: Vec<LocalFile> }`, mirroring `T` (§1.3); one open thread at a time.
5. Define `MessageBox.pins: HashMap<RowId, PinSnapshot { id, n, t, at, by, exp, rid }>` (channels only).
6. Define `SavedEntry { sv: [u8;32]/hex, ch, id, th: Option<TagId>, at, ts, x: Option<Ts>,
   iv: Vec<u8>, ct: Vec<u8>, rem, rem_fired }` and `SavedList { items: Vec<SavedEntry>, src: Local|Account,
   gen/timer/saving state }` (§9.2/§9.3).
7. Implement load-time validation for saved entries exactly as `clean` does (sv hex64, ID_RE-shaped ch/th,
   id 1–18 digits, iv/ct strings, ct < 4000, dedupe by sv+id, cap 300).
8. Store thread history only in memory; do not persist messages. Persist only the remembered-thread list and
   drafts, with the same keys if migrating users.
9. Implement the channel-settings `arch` field (`ARCH_STEPS` = 0, 3600, 86400, 259200, 604800) and read it
   from the parent channel's state; `threadArchived` is a pure function (§3.4).
10. Provide `thread_last_at` (last non-deleted row's `created_at`, else start `at`), `thread_count`
    (non-deleted rows) and `fmt_ago`-equivalent for UI labels.

### B. Rooms, envelopes, sealing

11. Implement HKDF-SHA256 room derivation: salt = 32 zero bytes, ikm = 32 server-secret bytes,
    info = `"hive/channel/v1/" + id`, 32-byte output, lowercase hex; id for a channel is its channel id,
    for a thread `"thread/" + thread_id`; memoise per server and reuse after rebuild (§2.4).
12. Implement envelope verification as in `verifyEvent` (`app.js:645-669`): `v==2`, `pk`→uid equals `s`,
    canonical JSON (sorted keys, undefined omitted) + `"|" + server_id + "|" + room`, ECDSA P-256/SHA-256,
    `|ts - created_at| <= 10 min`, nonce replay rule (lowest row id keeps the nonce).
13. Implement the row layer model: `iv` prefixes `""` (epoch 0), `e<n>:`, `c<version>:`, and `"plaintext"`;
    thread rows use the parent channel id for private-channel key lookup; enforce `rowAllowed` for protected
    servers (§2.4, `app.js:3956-4008`).
14. Implement `outExp`/`rowExp` equivalents: thread start inherits parent message expiry (min of start `exp`
    and parent `exp`); lifecycle rename/close inherit the thread's expiry; thread messages take the min of
    per-message exp, channel ttl, thread exp and referenced-message expiry (§2.3, §4.6).
15. Implement the clear/expiry bookkeeping: `clearedId`/`threadCleared` on the channel's clear cut;
    `expPurge` sweeping thread rows and marking the thread gone when its start row/reference or its own
    expiry passes; same for `savedExpire` (§4.6, §9.7).
16. Enforce the same plain-vs-encrypted acceptance rules for thread rooms as channel rooms (plain channel ⇔
    plaintext rows; encrypted ⇔ sealed; open-channel-was-encrypted handled by row-id cut).

### C. Receive / reducer

17. Implement row routing: settings room → meta; knock/lobby; thread room via `threads.rooms`; channel room
    via `server.rooms`; unknown room → pending buffer (cap 300) replayed when the owner appears
    (`handleRowInner`, `app.js:9228-9272`).
18. Implement `thread_event` for `thread`/`thread-name`/`thread-state`/`thread-tags`: validate id/ref/name
    lengths and sender `SEND` for start; create/fill thread; resolve one-thread-per-parent by
    `(at, id)`; replay `early` and `pending`; mark stubs; set `lost`; re-render (§2.5, §3.3).
19. Implement `apply_thread_fx` with latest-wins ISO comparison (equal accepts), starter-or-MANAGE_THREADS
    checks for rename/close/tags, `reopen_at` on reopen, and thread-tags capped/deduped like `postTags`
    (max 5, `/^[A-Za-z0-9_-]{1,16}$/`).
20. Implement `handle_thread_row`: parent-channel-known guard (don't mark seen if missing), dedupe by row id,
    clear/expiry/gate/layer checks, `msg` build (same fields as channel, plus `th`), thread slowmode,
    optimistic adoption by `cn`, sorted insertion, pendingFx flush, ack, unread/notification, bar refresh,
    and the `vote`/`check`/`seen`/`edit`/`del`/`react` sub-branches (§4.3).
21. Implement the one-thread-per-message invariant and hide rules: `stub`/`lost`/`gone` never surface in
    `thread_of`, `threads_in`, menus, bars, `open_thread`; but their rooms still ingest rows (or explicitly
    drop them — document the choice).
22. Implement `early` lifecycle buffer (50/thread) and `pending` room buffer (300/room) with deterministic
    replay order (row order as received; the client uses insertion order).
23. Implement thread unread: increment only for live rows from others when not viewing (or away), channel
    visible, not bot-suppressed; reset on open/focus; expose a channel-level "any thread unread" query for
    the sidebar dot and 🧵 button.
24. Implement thread notifications with participant semantics (`t.mine || mentions_me`) plus channel
    notification level/silent/DND rules; one alert per channel-or-thread per 15 s (tag by thread id).
25. Implement `mine`/participant bookkeeping: set when the start event is mine or when I post; persist the
    remembered-thread list `{c, n}` to localStorage for stubs/notifications before history loads.
26. Implement thread history load/paging: first load = newest 200 rows (oldest first), `more` when the page
    is full; older by `before_id`; min/max loaded row ids tracked; forward catch-up after reconnect with one
    request per loaded thread (`readForward`); apply pages in batch without per-row renders.
27. Implement deleted-message semantics inside threads (flag, keep in rows, exclude from count/last-activity,
    refresh bar on delete fx) and edit/react/del application with the same signing/manager rules as channels.
28. Implement "open thread disappears/clears" reactions: close panel + toast on expiry/clear, and cancel a
    pending thread reply/edit when its target expires (`expAfter`, `cancelThreadCompose`).

### D. Permissions

29. Implement `can_start_thread(s, ch_id, uid)` = channel `SEND` as of row.
30. Implement `can_rename_thread` / `can_close_thread` = `THREADS_OPEN_TO_ALL` (default false) OR
    (starter == uid) OR (server has owner AND `MANAGE_THREADS` as of row).
31. Implement `can_post_in_thread` = thread exists AND ((not closed AND not archived) OR (owner AND
    `MANAGE_THREADS`)) AND channel `SEND`; and use it only in the composer/UI paths, not on receive.
32. Implement the channel/thread row gate (`gate_event`): required bits per kind (`msg`: SEND + ATTACH if
    files, `react`/`vote`: REACT, `pin`: MANAGE_MESSAGES, `thread`/`check`: SEND, lifecycle: 0), view-channel
    check, ban/timeout, bot-settings filter (non-msg bot rows dropped), and `(ok, sec, ev, mm, lm)` flags.
33. Implement as-of-row permission evaluation (`auth_at(row_id)` binary search + `eval_at/eval_ts` context)
    for all thread/pin/lifecycle decisions; on unowned servers return full permissions; on timed-out members
    only VIEW_CHANNEL.
34. Hide/disable UI by the same predicates: Start thread (message actions/menu), Rename/Close/Reopen/Tags
    buttons, composer vs closed banner, pin menu item. Never rely on the UI alone; keep the receive-side
    policy documented.

### E. Sending

35. Implement `send_thread_event(server, thread, payload)`: require known channel; rotate private-channel
    key if due; add `n`, `s: me`; add emoji style `es` for `msg`; apply outExp; sign; seal with the
    channel's plain/private/server layer; post; then echo the row through the receive path.
36. Implement the thread composer state (`reply` / `edit`) and `submit_thread`: closed check; edit sends
    `{k:"edit",ref,t}`; normal sends handle `/later`, `/disappear`, `/silent`, `/important`, reply `re`,
    thread slowmode, view-once/attachments, preview hook, then optimistic send.
37. Implement the optimistic path with client nonce `cn = rand(9)` (9 random bytes → 12 base64url chars),
    local id `local:<cn>`, "sending" row, upload-then-send, adoption-by-cn on echo (in-place, sorted),
    failure state with Retry (same payload/cn) and Delete; never create a second optimistic row for a retry.
38. Implement thread actions routing: `send_for(message, payload)` picks the thread room when `m.th` is set
    (react/edit/delete/poll vote/checklist); reject/ignore pins and thread-in-thread actions.
39. Implement reply/edit entry points from the shared message renderer: if `m.th`, route to the thread
    composer instead of the channel composer; keep the "reply to disappearing message" `rex` rule.
40. Implement thread drafts: key `hive-draft-t-<sid>-<tid>`, JSON `{t, re, at}`, restore on open, stash on
    close/switch/pagehide, drop reply targets whose message is gone, honour the "keep drafts" preference.
41. Implement thread slowmode using the parent channel's `tslow` and exempt roles, based on
    `last_sent_thread` (this device) and the last own message's `created_at`, with the same clock-offset
    correction.

### F. UI

42. Recreate the panel DOM/state: header name/channel/closed tag/rename/close/x; unencrypted banner; log;
    compose bar; closed banner with Reopen; composer with attach/GIF/emoji; tray; hidden by default.
    Desktop = extra grid column when open; narrow = fixed overlay; class `thread-open`.
43. Implement `open_thread`: resolve thread, switch server/channel, close previous panel and clear the
    composer, restore draft, zero unread, show pane, render head/log, load history, focus text.
    Implement `close_thread` with draft stash, GIF/attach cleanup, hide pane.
44. Implement `render_thread`: empty log, older button or intro, append every row with the shared message
    renderer, seen/read hooks, preserve/scroll-to-bottom; incremental append only for a trailing non-reply
    message, else debounced full render.
45. Implement `thread_intro`: 🧵 + name, "starterN started this thread in #channel.", parent reply line
    (click = jump to parent in the channel, closing the panel on phone layout) or forum OP card + tag chips
    when the channel is forum/media.
46. Implement the thread bar under a parent message: icon/name/count/last-activity/closed/unread badge, click
    opens, lazy history load for counts, in-place refresh by thread id; don't render for thread messages.
47. Implement the 🧵 menu: open threads first, closed/archived grouped after, recent-first, icons and
    "N msg · ago · N new" labels, empty state; load missing histories for the counts.
48. Implement header/sidebar signals: `has-new` on the 🧵 button, sidebar channel thread dot, per-60 s bar
    redecorate, quick-switcher thread entries; auto-close panel on channel/server switch and invalid channel.
49. Implement message links (`#msg=<16hex>.<ch>.<id>[.<th>]`) and the thread-aware jump (page the parent
    channel up to 10 times to find the thread start, then the thread up to 25 times), with the same error
    messages.
50. Implement auto-archive presentation: archived label in the header/closed tag, reopen affordance for
    starter/MANAGE_THREADS, group with closed threads, last in forum lists, "no messages for X" wording.
51. Implement cache/refresh triggers: new/edit/delete/react/vote/check rows schedule a thread log refresh;
    thread bar refresh on every accepted thread message and on delete; renderHead on pin changes.

### G. Pins

52. Implement the pin event sender (`toggle_pin`): `{k:"pin", ref, on, pn, pt: snippet(300), pat}` via the
    channel send path, verify local state after the echo; toast "Pinned/Unpinned"/fail wording optional.
53. Implement pin reception into `box.pins` exactly (§8.3): ignore empty `ref`; `on:false` deletes; else
    store `{id, n: pn|"someone", t: pt|"", at: pat|row.created_at, by: n, exp, rid}`; refresh header/log
    when viewing; do not validate against local messages.
54. Implement pin snapshots in memory only, rebuilt by replay; no persistence, no cross-thread pins; pin rows
    in thread rooms are ignored; pins are channel-only in all UI.
55. Implement pin expiry/clear: pin rows inherit the referenced message's expiry; remove pins when the
    referenced message disappears (`expire sweep`) or when a channel clear cuts their ref
    (`clear purge`); deleting a message does not remove a pin in v1 unless you intentionally fix it (then
    document the deviation).
56. Implement pin UI: message menu item only for non-thread messages and (manager in owned servers, anyone in
    unowned), "Pin/Unpin message"; header button with count tooltip; pinned snapshot list newest-first in a
    menu with `"<author>: <snippet>"` and click-to-jump (loaded-only) plus an empty state; 📌 marker on the
    message; channel-info "Pinned" count.
57. If fixing the pinned-jump limitation, page the channel history to the target before flashing (reuse the
    saved-message jump); otherwise keep the exact "That message isn't loaded" behaviour and note it.

### H. Saved messages

58. Implement the saved-entry model and `toggle_saved`: menu item "Save message"/"Remove from saved";
    toggle by `(sv,id)`; seal `{n, t: snippet(200), cn, tn}` with the base server key and AAD
    `"hive/saved/" + sv`; store `{sv, ch, id, th?, at, ts, iv, ct, x?}`; enforce 300 + clean rules.
59. Implement the two stores: localStorage `hive-saved` when signed out; account record key `"saved"` via
    the account RPC (raw array of entries; only the per-entry iv/ct sealed) when signed in. Implement load
    (local first, merge with remote sorted by `ts` desc, migrate local into account and delete local),
    300 ms debounced save, serialised account writes, fallback to local on failure, reload on sign-in/out.
60. Implement the saved panel: open from the header 🔖 button; rows with where (#channel / › thread name),
    author, sealed snippet, when (`at`), reminder chip; click = thread-aware jump (`jumpToMessage`);
    × = remove; note "Saved in this browser only…" when signed out; empty state; per-entry unseal failure
    tolerated (row without content; server-not-in row with remove).
61. Implement saved expiry/clear: drop entries whose `x` has passed or whose message is in the gone set;
    drop entries cleared by a channel clear for that server; keep entries through server-key rotation
    (base key) and show them even when the message no longer loads.
62. Implement view-once interaction: no "Save" for view-once messages unless already saved; "Remove from
    saved" always available. Implement reminders (`rem`, `remFired`) if the port keeps the reminders feature:
    saving then setting the reminder, due-time popup once, panel reminder ordering, no server wakeup.
63. Implement sign-in/out and account reset wiring: `savedMsgs.reload()` on account set/clear; the local
    wipe list for "reset everything in this browser" includes `hive-saved`.

### I. Tests, migration, verification

64. Write golden tests for room derivation, envelope canonicalisation/signature, and the one-thread-per-parent
   resolution order (arrival permutations of two starts).
65. Write reducer tests for lifecycle ordering (rename before start → early buffer; equal timestamps;
   unauthorized sender ignored; tag cap/dedupe), closed/archived posting predicates and auto-archive time
   edges (`arch` = 0/3600/86400/259200/604800, last activity vs reopen).
66. Write ordering/paging tests: equal `created_at` stability, optimistic adoption by `cn`, deleted last
   message rolling back last activity, page boundaries at 200, older pages by `before_id`, forward catch-up.
67. Write pin tests: pin/unpin/round-trip snapshot, stale snapshot after edit, delete-doesn't-unpin, expiry
   removal, clear removal, thread-room pin ignored, unpaged jump behaviour.
68. Write saved tests: seal/unseal AAD per server, clean validation/dedupe/cap, local↔account merge and
   migration, debounce/serialisation, expiry/clear removal, panel ordering with reminders, jump to thread
   message.
69. Write a compatibility suite against captured payloads (start/rename/close/tags/pin/thread messages) and
   assert the exact JSON bytes/canonical signatures; verify interop with the JS client in demo mode (its
   test hooks are exported at `app.js:6254` and `14543`).
70. Document deviations (e.g. if pin-jump pages, if pins are persisted, if closed-thread receive is
    restricted) and bump the map; keep `upstream-hive/` untouched.

---

## 12. Evidence index

| Area | Symbols (line numbers in `app.js` unless noted) |
|---|---|
| Thread core | `13127-13874` (section); `T` `13136`; `THREAD_ID` `13137`; `THREAD_NAME_MAX` `13138`; `threadRoom` `13139`; `rememberKey` `13140`; `THREADS_OPEN_TO_ALL` `13147`; `can*` `13148-13153`; `thr` `13155`; `makeThread` `13159`; `threadOf` `13172`; `curThread` `13173`; `threadMsg` `13174`; `threadsIn` `13175`; `threadUnreadIn` `13176`; `threadCount` `13177`; `threadLastAt` `13178`; `fmtAgo` `13179`; `rememberThread` `13191`; `joinThread` `13200`; `initThreads` `13201`; `threadRow` `13216`; `handleThreadRow` `13224`; `threadEvent` `13325`; `applyThreadFx` `13371`; `loadThread` `13388`; `loadOlderThread` `13405`; `trackThreadIds` `13419`; `catchUpThreads` `13428`; `sendThreadEvent` `13442`; `sendFor` `13454`; `submitThread` `13459`; `sendThreadGif` `13498`; `defaultThreadName` `13513`; `startThreadFlow` `13521`; `renameThreadFlow` `13537`; `setThreadClosed` `13546`; `openThread` `13555`; `openThreadIn` `13573`; `closeThread` `13574`; `threadBar` `13585`; `refreshThreadBar` `13606`; `renderThreadsBtn` `13612`; `threadsMenu` `13617`; `scheduleThreadRender` `13642`; `renderThreadHead` `13646`; `renderThread` `13675`; `threadIntro` `13697`; `renderThreadMessage` `13723`; `setThreadCompose` `13733`; `threadStartReply` `13743`; `threadStartEdit` `13748`; `cancelThreadCompose` `13757`; `clearThreadAttach` `13764`; `wireThreads` `13770` |
| Auto-archive / forum | `ARCH_STEPS` `6555`; `archLabel` `6556`; `threadArchived` `6559`; `postRank` `6443`; `postCard` `6444`; `mediaTile` `6457`; `newPostDialog` `6466`; `postThreadHead` `6530`; channel `arch` validation `5900`, patch `5920`, audit `5940`, UI `6351-6352`, info `6638`; `renderPosts` `6410`; `postTags` `6401`; `normTags` `6389`; `postTagChips` `6403` |
| Rooms / crypto | `deriveServer` `395-417` (`roomFor` `410`, `key` `407`); `seal` `429`; `unseal` `436`; `signEvent` `557`; `sealRow` `3956`; `sealLive` `3972`; `openRow` `3986`; `rowAllowed` `4000`; `sendSealed` `4109`; `plainRow` `4104`; roomFor memo `2852`; channel room creation `2639-2653`; envelope/verify `473-486`, `645-669`; `uidOf` `487`; `TS_SKEW` `484`; `CLOCK` `485`; `nowSrv` `18900`; `expField` `18901` |
| Receive | `handleRow` `2868`; `handleRowInner` `9228`; thread dispatch `9264`, `9361-9364`; pending `9266-9272`; `boxFor` `9195`; `insertSorted` `9203`; `applyFx` `9209`; `gateEvent` `3648-3671` (need map `3665`); `shouldNotify` `13070`; `alertFor`/`notify` `9660-9680`; sidebar dot `13096-13107`; `renderHeadExtras` `13109-13125`; `openChannel` close `11479`; server switch close `2609`; quick switcher `15239` |
| Expiry / clear | `outExp` `19002`; `rowExp` `19037`; `expGoneOnArrival` `19050`; `expTrack` `19057`; `expPurge` `19063`; thread gone `19088-19095`; `expAfter` `19103`; `savedExpire` `19121`; `clearedId` `24987`; `threadCleared` `24988`; `clearCut`/`clearWhy` `24986-25008`; `clearPurge` `25010-25061` |
| Sending / drafts | `sendEvent` `12747`; `sendOptimistic` `13949`; `deliverLocal` `13976`; `localBox` `13999`; `drawLocal` `14003`; `retryLocal` `14011`; `adoptLocal` `14027`; `snippet` `9704`; `threadSlowLeft` `5976`; `slowDrop` `5962`; `startReply`/`startEdit` `12819-12834`; drafts `20736-20768`; wireMsgExtras `22660-22694` |
| Panel DOM / CSS | `index.html:66-69` (buttons), `123-159` (thread pane); `style.css:973` (dot), `981-991` (bar), `994-1024` (pane, grid, overlay) |
| Pins | `box.pins` `9198` / `13166`; receive `9373-9380`; `togglePin` `9908-9916`; `pinsMenu` `9917-9924`; header count `10670-10672`; tag `11149`, `11163`; menu item `11966` (`mod` `11933`); gate `3665`; info count `6640`; exp purge `19083-19085`; clear `25025`; wiring `30835`; `jumpTo` `11250` |
| Saved | section `22298-22400`; `savedMsgs` `22303`; `clean` `22305`; `has` `22311`; `load` `22312`; `reload` `22329`; `save` `22330`; `savedChanged` `22344`; `toggleSaved` `22345`; `openSaved` `22361`; `drawSaved` `22367`; reminders `22393-22480`; menu extras `22248-22260`; panel helpers `22262-22296`; wiring `22660-22694`; expiry `19120-19126`; clear `25043-25046`; account RPC `1333`, demo RPC `1621-1622`; storage reset list `30501-30504`; `whereOf` `20832`; `jumpToMessage` `20854`; message links `20817-20828` |
| Test hooks | `window.hiveChan` `6254`; `window.hiveTest` `14543` (`T`, `thr`, `canRenameThread`, `canCloseThread`); `window.hiveDis` `19250` (expiry helpers) |
