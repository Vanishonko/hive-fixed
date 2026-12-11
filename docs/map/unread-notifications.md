# Hive client: unread state, the "new" line, mentions, notification levels, inbox, sound

**Target:** `upstream-hive/app.js` (read-only reference clone, 31,537 lines, one IIFE).
All line numbers below are `upstream-hive/app.js` unless stated otherwise. CSS references are
`upstream-hive/style.css`; the service worker is `upstream-hive/sw.js` (18 lines).
Cross-references: `docs/map/state-sync.md` (state root, render loop), `docs/map/protocol.md`
(message payload kinds and the `sl`/`im` flags), `docs/map/presence-typing.md` (read receipts /
"seen heads" — a *different* system from unread; see §12), `docs/map/accounts.md` (vault blobs and
`hive_get`/`hive_set`), `docs/map/roles-permissions.md` (`MENTION_EVERYONE`).

Measured: 103 occurrences of `unread`, one `shouldNotify` decision point (114 references to it),
two independent "read" notions (per-user read markers vs. sender-side receipts). There is **no
server-side unread counter, no notification table, no mention table, no push.** Everything is
derived client-side from message rows plus a small set of local/personal records.

---

## 0. TL;DR

* **Unread** is an in-memory `Map<channelId, count>` per server (`s.unread`). It is *not* persisted.
  It is incremented only by **live** inbound rows (`live == true`) that are not mine and not already
  read by my marker; history loads never add unread. It survives a reload only indirectly: read
  markers are persisted, and DMs are recounted from loaded history at load time.
* **Read state** is `localStorage["hive-read-<channelId>"] = <created_at ISO string>`, monotonic
  (never moves backwards), mirrored to the signed-in account as a vault-sealed blob under account
  key `read` (shape `{v:1, r:{channelId: iso}}`, newest 2,000). This account blob is the only
  cross-device part of unread.
* **The "new" line** is pure session UI (`S.marker = {chId, at}`), created when a channel is opened
  from its current read marker and destroyed on send / Esc / explicit mark-read.
* **Mention detection** is regex-based, local: `@Name`/`@nickname` whole-word,
  `@everyone`/`@here` only if the sender had `MENTION_EVERYONE` (`ev` flag set by the row gate),
  `@Role` if the role is `mentionable` or the sender may ping everyone. Keyword alerts are the
  user's own list. No server-side mention rows.
* **Notification levels** are personal prefs: server level, optional channel override, default level
  for new servers, all `all | mentions | none`; "none" is the same as a mute flag. They sync to the
  account in the `settings` blob. Server-side things that affect notifications are the signed meta
  events `{k:"channel-mode", mode:"silent"|"important"}` and the channel default level
  `{k:"channel-settings", notif}`, plus the `MENTION_EVERYONE` permission.
* **Desktop notifications** are Web Notifications gated on permission, preferred via the service
  worker (Android), one popup per channel/thread tag with a per-tag 15 s loud-alert cooldown,
  `silent:true` (Hive plays its own sound), click opens server+channel (+thread).
* **The inbox** (mentions & replies) is derived from the messages already loaded in this session,
  dismissed with one global cursor `localStorage["hive-inbox-read"]`; opening it loads the newest
  ~200 messages of every channel. Local-only, not synced, not server-side.
* **Sound** is an opt-in WebAudio chime (5 built-ins + one uploaded custom clip), on/off synced with
  the account, chosen sound and volume local-only, never the OS notification sound.

---

## 1. Where the state lives

### 1.1 In-memory state (lost on reload)

| Holder | Type | Meaning | Init / use |
|---|---|---|---|
| `S.unread` (`s.unread`) | `Map<channelId, number>` | unread count per visible channel/DM channel | created with the server object at `2536`; never written to disk |
| `S.mentions` (`s.mentions`, lazy) | `Map<channelId, number>` | how many of those unread are mentions or keyword hits (quick switcher only) | `countMention` `14911-14914`; read via `mentionsOf` `14915` |
| `S.marker` | `{chId, at} \| null` | where the "new messages" line goes in the open channel | `964`; set `11486`; cleared `13038`, `15362`, `26487` |
| `S.sound` | bool | sound on/off (mirror of `hive-sound`) | `965` |
| `s.typing`, `s.members` | — | not unread; presence only | — |
| thread `t.unread` | number | unread count for one thread (never part of the channel badge) | `13165`, `13290` |
| `box.last` | ISO string | newest `created_at` *seen/loaded* in a channel box — the value a read marker advances to | set on every handled row `9278`, `19438` |
| `readSync` | object | account read-marker sync engine (timers/pull state) | `9997-10036` |
| `lastAlert` | `Map<tag, ms>` | last loud alert per channel/thread tag (15 s cooldown) | `9651` |
| `DM.inbox`, `INBOX_CUR` | — | the *social* inbox (friends/DMs), not the mentions inbox; see §9.4 | `23206-23230`, key `hive-inbox-cur` `22740` |

`cur()` / `curChannel()` (`10297-10298`) are the accessors used everywhere; `unreadOf(s)` sums one
server's map (`10302`), `totalUnread()` sums all servers but skips DMs that are not shown (`9636-9640`),
`dmUnreadTotal()` is the same restricted to DM servers (`24273`).

### 1.2 localStorage keys (per user, per device)

All access goes through the `store` wrapper (`92-113`), so keys are namespaced:

* demo identity per tab: `hive-as-<demoUser>:<key>` (`userKey`, `84`);
* guest tab: everything per-user goes to `sessionStorage` under `hive-guest[-as-x]:` (`GUEST_PRE`
  `89`, `guestKey` `91`), only `hive-demo-*` stays on `localStorage`;
* signed-out/signed-in normal use: the bare key.

| Key | Value | Written by | Read by |
|---|---|---|---|
| `hive-read-<channelId>` | `created_at` of newest message seen (ISO string; `readMs` also accepts ms numbers) | `readSet` `9948` (from `markSeen` `9926`) | `readAt` `9945`, `readSeen` `9946`, `readSet`, `readLocal` `9957` |
| `hive-inbox-read` | ISO timestamp of the last "Mark all read" in the mentions inbox; created at first run as "now" | `22480` (first run), `22514` (button) | `22501`, `22532` |
| `hive-mute-s-<serverId>` / `hive-mute-c-<channelId>` | `"1"` when muted, absent otherwise | `setLevel` `14878-14885`, `muted.toggle` `2508-2512` | `muted.server/channel` `2505-2507`; `collectMutes` `15623` |
| `hive-prefs` | JSON `{status, dndImportant, custom, notif:{s:{id:level},c:{id:level},d:level}, keywords[], look, folders, clock, themes, bg, dmFrom, frFrom, chat, icons, menus, fx, qr}` | `savePrefs` `14710`, `setLevel`, `setDefaultLevel`, `setKeywords`, `setStatus`, … | `prefs = normPrefs(store.json(PREFS_KEY,{}))` `14709`; `PREFS_KEY` `14587`; normalizer `14624-14654` |
| `hive-sound` | `"1"` / `"0"` (default on: anything except `"0"`) | `setSoundOn` `10118` | `S.sound` `965` |
| `hive-sound-name` | `chime`\|`pop`\|`drop`\|`bell`\|`buzz`\|`custom` | `setSoundName` `10124` | `soundPref.name` `10072` |
| `hive-sound-vol` | `"0"`..`"1"` string, default `0.6` | `setSoundVol` `10130` | `soundPref.vol` `10073` |
| `hive-sound-custom` | data URL of the uploaded clip (≤ 400 KB) | `uploadSound` `10148-10173` | `customBuffer` `10076` |
| `hive-seen-<serverId>` | seen-heads projection (read receipts, **not** unread) | `seenStore` `14314-14333` | `seenPlaces`, drawn under messages |
| `hive-threads-<serverId>` | thread ids I joined (`{v:1, t:[…]}`) | `rememberThread` `13191` | `initThreads` `13201` |
| `hive-last`, `hive-chan-<serverId>` | last opened place / channel per server (boot position, not read state) | `11466`, `11484`, `24258` | boot `31004` |
| `hive-inbox-cur` | social-inbox row cursor (friends/DM invites) — name collision, see §9.4 | `23226-23230` | `inboxCatchUp` |

Reset (`RESET_WIPE` `30500-30520`) wipes `hive-inbox-read`, prefixes `hive-read-`, `hive-mute-`,
`hive-seen-`, `hive-threads-`, etc.; sounds/theme/appearance/keywords are deliberately kept.

### 1.3 Account-side (cross-device) storage

Account rows are opaque vault-sealed blobs fetched through the database RPCs `hive_get` /
`hive_set` (`p_key`, `p_token`, `p_value`), sealed with the **vault key** (`idVault`, key
`hive-vault-key`), exactly like `servers`, `social`, `nicks` (see `docs/map/accounts.md`).

| Account key | Content | Code |
|---|---|---|
| `read` | `{v:1, r:{channelId: created_at}}`, newest `READ_MAX = 2000`; merge = later marker per channel; only used after the device uses the account identity (`id.acct === account.user`) | `READ_ACC` `9942`; `readSync` `9997-10036`; boot pull `24644-24646`; sign-in `1788`; flush on sign-out `1896` |
| `settings` | `{v:1, at, theme, emoji, emojiMine, sound, prefs}` — includes **notification levels incl. mutes, dndImportant, keywords, default level** and the sound on/off flag | `SETTINGS_KEY` `15559`; `settingsSync` `15560-15608`; snapshot `15569-15573`; load/apply `15591-15690`; sync trigger `15609-15619` |

`settingsSync.touch()` debounces 1.5 s (`15562-15567`); `applySynced` (`15631-15690`) overwrites prefs,
deletes every local mute flag and re-derives it from `prefs.notif` (`15678-15679`), and applies
`S.sound` (`15674`). Signed out, localStorage is all there is (`15558`).

### 1.4 Strictly local-only vs. synced vs. server-side

| Thing | Storage | Cross-device? |
|---|---|---|
| read markers | `hive-read-*` + account `read` blob | **yes** (account), pushed 3 s after a change, pulled on boot/sign-in/catch-up/every 5 min |
| notification levels, mute flags, DND setting, keywords, default level | `hive-prefs` / `hive-mute-*` + account `settings` blob; mute flags are a local mirror | **yes** (account) |
| sound on/off | `hive-sound` + the same account `settings` blob (`sound` field); chosen sound/volume/custom clip are local only | on/off **yes**, clip no |
| unread counts, mention counters per channel, thread unread | memory only | no |
| "new" line marker, inbox cursor `hive-inbox-read` | local (inbox cursor not in any account blob) | no |
| unread-DM bubbles / rail badges / title count | derived, memory | no |
| chosen sound name/volume/custom clip | local only (`usSounds` note `17976`) | no |
| notification permission, `lastAlert` cooldown | browser / memory | no |
| channel notification *type* `silent`/`important`, channel *default* level, `MENTION_EVERYONE` permission, `sl`/`im` message flags | server-side (signed meta log / event payload) | shared by everyone |

There is **no server-side unread, notification or mention state**. The server only stores message
rows and signed settings events; presence and receipts are realtime broadcasts (`protocol.md`).

---

## 2. How unread is computed

### 2.1 The one live-increment rule (channels and DMs)

`handleRowInner` (`9228`) → live `{k:"msg"}` branch, `9341-9357`:

```js
const mine = msg.s === s.me;
if (viewing && !box.batch) renderMessage(s, chId, msg);
if (live && !mine && canSee(s, chId) && !msg.botOff) {
  queueAck(s, msg.id, "delivered");
  s.typing.delete(msg.s); renderTyping();
  if (!viewing && readSeen(chId, msg.at)) { /* read on another device already */ }
  else if (!viewing || away()) {
    s.unread.set(chId, (s.unread.get(chId) || 0) + 1);
    renderRail(); if (S.current === s.id) renderSide();
    updateTitle();
    if (mentionsMe(msg.t, msg.ev, s) || keywordHit(msg.t)) countMention(s, chId);
    if (shouldNotify(s, chId, msg)) alertFor(s, chId, msg);
  } else if (viewing) markSeen(s, chId);
}
```

Conditions, in order:

1. `live` must be true. History loads (`loadChannel` `9419-9431`, `loadOlder` `9433-9448`,
   `readForward` with `live=false`) never create unread. Catch-up (`catchUp` `9534-9548`, `readForward(..., true)`)
   *does* — so after sleep/reconnect the missed rows count as unread.
2. not my own message (`msg.s !== s.me`; own copies come through `adoptLocal`);
3. I can see the channel (`canSee`, so a private channel I cannot see yields nothing);
4. not a folded bot message (`msg.botOff`, bot settings);
5. not already read by a *marker*: `readSeen(chId, msg.at)` (`9946`) compares the live row's
   `created_at` with `hive-read-<channelId>` — this is the cross-device guard;
6. the channel is either not open, **or** the tab is not focused/visible (`away()` = `document.hidden
   || !document.hasFocus()`, `9635`). A channel that is open in a background tab still accrues unread;
7. otherwise (open + focused) `markSeen(s, chId)` advances the marker and no unread is added.

`countMention` (`14911-14914`) adds to `s.mentions` for the quick switcher (`mentionsOf` gates on
`unread > 0`); note the quirk: if unread is ≤ 1 it resets the counter to 1, else increments.

The **notification level / mute does not gate unread**: muted channels and "Nothing" levels still
count unread; they only stop popups and sounds (`shouldNotify`). The same rule is duplicated for
messages that land from "send later" (`laterLand` `19434-19470`).

### 2.2 Thread messages are separate

Thread rows go to `handleThreadRow` (`13224`) → `threadEvent` live branch `13289-13293`:

```js
if (live && !mine && (!open || away()) && canSee(s, t.chId) && !msg.botOff) {
  t.unread++;                                  // bar badge; NOT in the channel/server badge
  if (shouldNotify(s, t.chId, msg, { participant: t.mine || mentionsMe(msg.t, msg.ev, s) })) alertFor(s, t.chId, msg, t);
}
```

* `t.unread` starts at 0 (`makeThread` `13165`) and only ever grows from live rows; thread history
  loads never count.
* Open and focused thread → no unread; the tab-back handler clears it if the thread is open
  (`13860`).
* Cleared by `openThread` (`13564`), on archive ("gone") `19090`, on channel clear (`25033`).
* Not synced at all (comment `9941`); a channel's own badge excludes it; instead a dot appears on the
  channel row (`channelRowExtras` `13104-13107`, `.thread-dot`), a `has-new` class on the 🧵 button
  (`renderThreadsBtn` `13612-13615`), a badge on the thread bar (`13599`) and "N new" in the threads
  menu (`13629`) and the quick switcher (`15239`).

### 2.3 DMs: recounted from history at load

`dmLoad` (`23043-23052`) runs after a DM/channel's newest page is loaded:

```js
const box = boxFor(s, ch), mark = readMs(readAt(ch));
const n = box.rows.filter((m) => m.s !== s.me && !m.deleted && !m.local && readMs(m.at) > mark).length;
if (n && !(S.current === s.id && !away())) { s.unread.set(ch, Math.max(n, s.unread.get(ch) || 0)); renderRail(); }
```

So unlike channels, DMs get a badge after a reload, because their history is small enough to load and
the read marker is local/account-synced. Channel unread on a fresh load only appears for messages
that arrive live (or by catch-up on the current channel).

### 2.4 Writers / reducers of `s.unread`

| Site | Lines | Effect |
|---|---|---|
| live inbound row | `9349` | `+1` |
| send-later landing | `19450` | `+1` |
| "Mark unread from here" | `12793` | sets count = rows from the clicked message onward from other people; toast; **no** marker/sync change |
| DM recount | `23050` | sets `max(n, current)` |
| catch-up of a channel | via live path | increments per missed row |
| account read marker moved elsewhere | `9973-9990` (`readApply`) | **only reduces** to the recount of loaded rows; deletes at 0 and closes the popup (`readUnnotify` `9992`) |
| channel cleared (`/clear`) | `25038-25042` | clamps count to remaining rows |
| channel deleted | `2667` | `s.unread.delete(chId)` |
| lost permission to see it | `6163-6164` | `s.unread.delete(chId)`; `s.mentions.delete(chId)` |
| open a channel | `11485` | `s.unread.delete(chId)` immediately |
| explicit mark-as-read | `11502-11506` | `markRead(s[,chId])`: `markSeen` then delete one/clear all |
| tab back, current channel open and focused | `30953-30959` | delete current + `markSeen` |

### 2.5 Display and aggregation

| UI | Code | Detail |
|---|---|---|
| server rail badge | `renderRail` `10304-10331` (`10318-10320`) | `unreadOf(s)`; `99+` cap; a `.pip` shows for current/unread; muted servers get `.muted-srv` (`10312`) |
| server folder badge | `folderEl` `15069-15089` | sums its servers' unread (`15071`); badge only when the folder is collapsed (`15084`) |
| channel row badge | `channelRow` `10374-10394` | `s.unread.get(chId)`; `99+` cap (`10387`); `.unread` and `.muted-ch` classes (`10379`); hidden categories keep unread channels visible (`10349-10350`) |
| DM list row | `dmRow` `24419-24424` | unread badge + muted class |
| Home button | `homeRailBtn` `24275-24285` | `dmUnreadTotal() + pendingIn().length` (friend requests), `99+` |
| unread DM bubbles | `dmBubbleList` / `dmBubbles` `24286-24354` | at most `DMB_MAX = 5` + "+N"; muted DMs only if they have a mention (`mentionsOf > 0`, `24290-24296`) |
| tab title | `updateTitle` `9641-9646` | `"(N) base"` with `totalUnread()` (DMs not shown are skipped); called after every count change |
| quick switcher | `quickItems` `15229`, `quickResults` `15260-15274`, panel `15275+` | `@` badge from `mentionsOf`, dot from unread, unread ranks first, unread adds +5 to fuzzy score (`15269-15272`) |
| "new messages" jump | `jumpState`/`bumpJump` `10038-10052` | "N new messages ↓" counter while far from the bottom |
| next unread channel | `stepUnread` `15339-15350` (Alt+Shift+↑/↓, shortcuts `15364-15369`) | walks all channels of all servers in rail order, wraps, toast if none |

Not counted: threads (see §2.2), own messages, saw-nothing bot messages, channels I cannot see, DMs
that are blocked/closed/left (`dmShown` `23169-23173`, and `totalUnread` skips them `9638`), messages
already behind the read marker, and anything older than the current session's history for channels
(§2.3).

### 2.6 Message mention/keyword styling

The renderer adds `.msg.mention` when `mentionsMe` matches (`11107`; CSS `.msg.mention` style.css:235)
and `.msg.keyword` when a keyword highlight was inserted (`11157`; `highlightKeywords` `14936-14962`,
`<mark class="kw">`; CSS style.css:1100). There is no separate "unread message" styling — only the
new-line divider and the sidebar badges.

---

## 3. Read markers — `hive-read-<channelId>`

### 3.1 Local mechanics

`9931-9964`:

```js
const READ_PRE = "hive-read-", READ_ACC = "read", READ_MAX = 2000, READ_FIRST_MS = 3000;
const READ_CH = /^[A-Za-z0-9_-]{1,100}$/;
const readMs = (v) => (typeof v === "number" ? v : /^\d+$/.test(v || "") ? Number(v) : Date.parse(v || "")) || 0;
const readAt = (chId) => store.get(READ_PRE + chId);
const readSeen = (chId, at) => { const m = readAt(chId); return !!m && readMs(m) >= readMs(at); };
function readSet(chId, at, sync = true) {          // monotonic: never backwards
  if (!at || !READ_CH.test(chId||"")) return false;
  const was = readAt(chId);
  if (was && readMs(was) >= readMs(at)) return false;
  store.set(READ_PRE + chId, String(at));
  if (sync) readSync.touch();
  return true;
}
```

* The value is the **newest message timestamp in the channel**, not a row id. Note: a marker only
  ever moves forward; there is no "mark unread" that rolls it back (`markUnreadFrom` does not touch it).
* Keyed by channel id only (channel ids are random, so server scoping is unnecessary); DMs use their
  channel id too.
* `readLocal()` (`9957-9964`) enumerates `store.keys("hive-read-")`, newest first, caps at
  `READ_MAX = 2000` — this is what is uploaded.

### 3.2 What advances it

| Trigger | Code | Value |
|---|---|---|
| `markSeen(s, chId)` | `9926-9929` | `box.last` — the newest `created_at` loaded in the box (updated at `9278` for every handled row, and `19438` for send-later) |
| live message while the channel is open **and** focused | `9355` | every live message calls `markSeen` |
| opening a channel | `11475-11500` | `S.marker = {chId, at: readAt(chId)}`; after load, if `!away()`, `markSeen` (`11495`) |
| explicit "Mark as read" / mark all | `markRead` `11502-11506` | `markSeen` each channel (only boxes already loaded) then clears unread |
| DM bubble "Mark as read" | `dmMarkRead` `24373-24378` | `markSeen` + `markRead` + Home refresh |
| tab back with the channel open and focused | `30956-30958` | clear unread + `markSeen` |
| Esc (empty composer, no popups) | `escMarkRead` `15352-15363` | `markRead` + `markSeen` + forget the marker line |
| plugin `channel.markRead` | `26478-26491` | same path, only right after a click |
| receipts (`read` acks) | — | **not** this system; those are realtime `{k:"read", ids, ts}` broadcasts used for "seen heads" (`13874-13884`, `presence-typing.md`) |

Because it uses `box.last`/the loaded page, "read" means "the newest message in the loaded page of
the open, focused channel", not "what was actually in the viewport". Opening a channel marks the
newest row read even if the user is scrolled to the top; the "new line" divider is what preserves
the visual boundary.

### 3.3 Account sync (`readSync`, `9997-10036`)

Shape: account key `read`, vault-sealed, `{v:1, r:{channelId: created_at}}`, newest `READ_MAX = 2000`.

* `ok()` (`9999-10003`): only with an account token, a loaded vault key, and an identity whose
  `acct` matches the account — otherwise the device stays local-only.
* `touch()` (`10004-10008`): 3 s debounce after a marker moves → `sync()`.
* `run()` (`10022-10035`): `hive_get(read)` → `normRead` (`9965-9971`, validates channel-id regex,
  string/number timestamps ≤ 40 chars) → for every account marker, `readSet(..., false)`; collect
  moved channels and `readApply(moved)`; then upload `readLocal()` with `hive_set(read)` unless the
  account already has every entry.
* `readApply(chIds)` (`9973-9990`): for each currently-unread channel in `moved`, recount from loaded
  rows after the marker; **only lowers** (`if (n >= was) continue`); if it reaches 0, deletes and
  calls `readUnnotify(chId)` (`9992-9996`) which closes the OS notification by tag via
  `S.swReg.getNotifications({tag: alertTag(chId)})`.
* `fresh()` (`10016-10021`): pull at most every 15 s and wait at most 4 s — called before every
  catch-up (`9539`), so a message read on the phone while this tab slept produces no unread/no popup.
* Pull cadence: on sign-in (`1788`), before the DMs load in `socialBoot` racing `READ_FIRST_MS = 3000`
  (`24644-24646`), every 5 minutes while visible (`24646`), before catch-up, and pushed on sign-out
  flush (`1896`). Everything is best-effort with `console.error` on failure.

---

## 4. The "new messages" line

* State: `S.marker = { chId, at }` (`964`, comment "where the 'new messages' line goes").
* Created on `openChannel` **before** rendering: `S.marker = { chId, at: readAt(chId) }` (`11486`).
  If the channel has no marker (never read on this device/account), `at` is `undefined` → no line.
* Rendered by the message renderer (`11097-11103`): first non-mine, non-thread message with
  `m.at > S.marker.at` gets a `<div class="new-line"><span>new</span></div>` prepended; a per-render
  flag `log._markerDone` prevents duplicates (`10705` resets it on each `renderLog`). CSS
  `style.css:401-403`.
* On open, the line is scrolled into view (`11493-11494`).
* Destroyed when: I send a message (`S.marker = null;` `13038`), Esc mark-read (`15362`), plugin
  `channel.markRead` (`26487`). It is *not* cleared when the marker advances by `markSeen` (the line
  stays until re-render/switch), but a re-render recomputes relative to the old `at`.
* Thread panel: `log._markerDone = true` (`13685`, `13706`), so no new line inside threads.
* The plugin API reuses it as its notion of unread (`messages.list unread:true`, `26460-26462`): rows
  after `S.marker.at`, excluding thread rows and own messages. **This is not `hive-read-`**: a plugin
  asking for "unread" in an open channel gets messages after the line, i.e. may include messages the
  read marker already covers. Note the discrepancy for the Rust port.

---

## 5. Mention detection

### 5.1 Names and nicknames

`9403-9413`:

```js
const EVERYONE_RE = /(^|[^\w@])@(everyone|here)(?![\w])/i;
function mentionsMe(text, ev = true, s = null) {
  const t = String(text || "");
  if (ev !== false && EVERYONE_RE.test(t)) return true;
  if (mentionsMyRole(s, t, ev !== false)) return true;
  const nick = nickOf(s, s && s.me);
  return [S.name, nick].some((n) => n && new RegExp("(^|[^\\w@])@" + n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "(?![\\w])", "iu").test(t));
}
```

* Case-insensitive, whole-word (no `@v` ping for a user named `v`; boundaries are "start or a
  non-word non-`@` char" and "not a word char").
* Matches **my display name** (`S.name`, up to 30 chars) or **my nickname in that server**
  (`nickOf` `8901`, from `s.g.nicks`, set via Change nickname).
* Not matched: `@everyone` inside a word (`@everyoneish`), pattern with escaped regex.
* The message text is clamped (≤ 2000 / 10000) before this runs.

### 5.2 `@everyone` / `@here` and the `ev` gate

* `EVERYONE_RE` (`9405`) matches `@everyone`/`@here` with the same whole-word boundaries.
* `ev` is set server-side per row by `gateEvent` (`3645-3671`): `ev = !!(perms & P.MENTION_EVERYONE) &&
  !botWhy(a, uid, "everyone")` (`3670`). Unsigned legacy rows in a not-owned server get `ev: true`
  (`3657`); a DM/group unsigned row never counts (`3656`); an anonymous poll vote gets `ev:false`
  (`3654`). It travels on the message as `msg.ev` (`3679-3682`), survives only in memory from row
  verification, and is recomputed on replay.
* Permission `MENTION_EVERYONE = 1 << 7` (`2770`, display text `2789`); bots can be denied pinging
  everyone by their permissions (`"everyone"` bot permission, `8117`).
* So a plain `@everyone` typed by someone without the permission mentions nobody.

### 5.3 Role mentions

`mentionsMyRole` (`3697-3706`):

```js
if (!s || !s.g || !s.g.secured) return false;             // only owned/secure servers
for (const rid of rolesOf(s.g, s.me)) {
  const r = s.g.roles.get(rid);
  if (!r || !(r.mentionable || ev)) continue;
  if (new RegExp("(^|[^\\w@])@" + escaped(r.name) + "(?![\\w])", "iu").test(t)) return true;
}
```

* Matches each role I hold by name, whole-word, case-insensitive; `@everyone` is the implicit role
  but is covered by EVERYONE_RE.
* A role pings if it is `mentionable` **or** the sender may ping everyone (`ev`).
* `ev` is passed as `ev !== false`, so callers that omit `ev` behave as "may ping everyone".
* Roles live in the server object (`s.g.roles`, `rolesOf`); this is server-side data replayed from
  the settings log (`roles-permissions.md`).

### 5.4 Keyword alerts (personal, not mentions)

`prefs.keywords` (`hive-prefs`, max 50, each collapsed to ≤ 60 chars, unique, any case). Matching:
`keywordRe` builds one `RegExp` per keyword change with Unicode letter/number boundaries
(`(?<![\p{L}\p{N}_])…(?![\p{L}\p{N}_])`, `giu`, `14917-14934`); any case, phrases and spaces allowed.
`keywordHit` is used exactly like a mention in `shouldNotify` (`13076`), so keyword hits notify at
"Only @mentions" level, and in `countMention` (`9352`, `19453`) for the quick switcher. Highlighting
is `highlightKeywords` (`14936-14962`), skipped inside `code/pre/a/mark`. Keywords do **not** create
inbox items (§9) and do not affect unread counts beyond the normal per-message count.

### 5.5 Composer autocomplete (UI only)

`mentionCandidates` (`10236-10254`) builds up to 8 names from online members, the roster, and the
last ≤ 80 message authors; matches display name or my private nickname prefix; excludes myself.
`updateMention` (`10256-10276`) opens the popup for `@` at a word start; `acceptMention`
(`10277-10288`) inserts `@DisplayName `. Only people — no role, `@everyone` or `@here` completion.
`insertMention` (`12798-12807`) is the same for the "Mention" message-menu item and the thread box.
Setting `prefs.chat.mention` off disables the popup (`10258`).

### 5.6 Inbox classification reuses the same matcher

The inbox tags an item `mention`, `@everyone`/`@here` (when the **only** reason is the everyone
token: it re-tests the text with the token removed, `22487`), or `reply` (`22488`).

---

## 6. Notification levels and mute

### 6.1 Model

`LEVELS = {all: "All messages", mentions: "Only @mentions", none: "Nothing"}` (`14589`).
`prefs.notif` (`hive-prefs`, synced in the `settings` blob, `14572`, `14636`):

* `notif.s[serverId]`: server level; `"all"` is stored as **absence** (default), `"mentions"` explicit.
* `notif.c[channelId]`: channel override: `"mentions"` or `"none"`; absence = follow the server.
  (The code also accepts `"all"`, but `setLevel` only stores `mentions`/`none` for channels; a
  channel override of "all" is functionally the same as "all" from the server.)
* `notif.d`: default level applied when I join a **new** server (`setDefaultLevel` `14887`; applied in
  `joinSecret` `12911`).
* Mute flags `hive-mute-{s,c}-<id> = "1"` are a **mirror of level "none"** (`14881-14882`, comment
  `14585-14586`, `15620-15630`). Choosing "none" sets the flag; choosing anything else clears it.
  Anything else writing a flag is folded back into the level with `collectMutes` (`15623-15630`).

Resolution (`14867-14915`):

```js
function serverLevel(sid) { return muted.server(sid) ? "none" : prefs.notif.s[sid] === "mentions" ? "mentions" : "all"; }
function channelOverride(chId) { if (muted.channel(chId)) return "none"; const l = prefs.notif.c[chId]; return l === "all" || l === "mentions" ? l : null; }
function chanDefaultLevel(s, chId) { const n = s && s.g ? (chanOf(s.g, chId) || {}).notif : null; return n && !muted.server(s.id) ? n : null; }
function notifLevel(s, chId) { return channelOverride(chId) || chanDefaultLevel(s, chId) || serverLevel(s.id); }
```

Precedence: **my channel override (incl. mute) → the channel's server-side default level → my server
level (incl. mute)**. A muted server suppresses the channel's server-side default (`6578-6582`).

`levelMenu` (`14895-14909`) is the picker (server: right-click the server → "Notify me: …";
channel: right-click the channel → "Notify me: …"), with "Use server default" for channels.
`LEVEL_ICON = {all:"🔔", mentions:"@", none:"🔕"}` (`14889`). Changing a level re-renders the rail
and sidebar (muted classes).

### 6.2 Server-side notification-related settings (signed meta log)

* **Channel notification type**: `{k:"channel-mode", id, mode: "normal"|"silent"|"important"}`
  (latest wins; the `{k:"channel"}` create event may carry `mode`). Defined `13044-13060`;
  `CH_MODES`, `MODE_INFO` (`13051-13056`); `canManageChannel` = `MANAGE_CHANNELS` (`13058`);
  `setChannelModeFlow` sends the meta event (`13090-13094`); menu `channelModeMenu`
  (`13081-13089`); icons/classes in `channelRowExtras` (`13096-13101`) and `renderHeadExtras`
  (`13113-13117`).
  * `silent`: nothing in the channel notifies or plays a sound, **but unread still counts**.
  * `important`: every message notifies even if muted; `/silent` still wins.
* **Channel default level**: channel settings field "Default notifications" (`6353-6354`), stored in
  the signed `{k:"channel-settings", …}` meta event (`patch.notif`, validation `5901`, description
  `5941`); read via `chanOf(s.g, chId).notif` (`6579-6581`).
* **`MENTION_EVERYONE` permission** and bot restrictions determine `ev` (`§5.2`).
* `/silent` and `/important` are per-message payload flags `sl: true` / `im: true`
  (`SILENT_RE` `9415`, `IMPORTANT_RE` `9417`, send path `13021-13022`, receive `9318-9319`, thread
  `13264`); the marker is stripped from the displayed text before sending. These are **signed data in
  the message row**, not a server setting.

### 6.3 UI surfaces

| Where | Code |
|---|---|
| server context menu → "Notify me: …" + "Mark all as read" | `serverMenuAt` `12595-12617` (`12598`, `12607`) |
| channel context menu → "Mark as read", "Notify me: …", "Notification type: …" | `channelMenu` `12453-12474` (`12460`, `12462`, `12463`) |
| folder menu → "Mark all as read" | `folderMenu` `15090-15102` (`15097`) |
| Settings → Notifications (default level, DND important, keywords, per-server levels, alerts note) | `usNotifications` `17920-17959` |
| Settings → Sounds | `usSounds` `17961-17977` |
| Notification settings dialog (keywords + DND important + hint) | `notifDialog` `14970-14994` (`comfortMenuItems` entry `15698`) |
| ⚙ menu / sound menu / bell | `settingsMenu` `10203-10240`, `soundMenu` `10131-10145`, `renderBell` `9681-9687` |

### 6.4 Mute semantics

* Mute == level "none". It does **not** stop unread counts, inbox mentions or the DM list; it only
  suppresses popups/sounds (and greyed `.muted-srv` / `.muted-ch` styling), except `/important`
  messages and `important` channels (`shouldNotify`), which are muted in a different way: they pass
  unless the channel is `silent` or the message is `/silent`.
* Muted DMs: the Home badge still counts them (`dmUnreadTotal` ignores muting), but the unread-DM
  bubbles hide them unless they contain an @mention (`24290-24296`).
* Setting a level "none" is reversible and syncs with the account; signing in on another device
  rewrites the mute flags from the synced levels (`15678-15679`).

---

## 7. The single "should this notify?" decision

`shouldNotify(s, chId, msg, {participant = true} = {})` (`13070-13080`) is the one place:

```js
const mode = channelMode(s, chId);                              // normal | silent | important
if (msg.sl || mode === "silent") return false;                  // /silent or silent channel: never
const loud = msg.im || mode === "important";                    // /important or important channel
if (inDnd() && !(loud && prefs.dndImportant)) return false;     // DND unless them and allowed
if (loud) return true;                                          // bypass mute/level
const ping = mentionsMe(msg.t, msg.ev, s) || keywordHit(msg.t);
if (!participant && !ping) return false;                        // thread I'm not in and no ping
const level = notifLevel(s, chId);
return level === "all" || (level === "mentions" && ping);        // "none" drops here
```

Order: silent → DND → important → participation → level (+ping). `inDnd()` = `prefs.status === "dnd"`
(`14736`); `prefs.dndImportant` defaults false (Discord-like); "online" auto-idles after 10 min but
idle does not silence anything. `participant` is only passed for threads: `t.mine` (I started or
posted) or @mentioned (`13291`, `19465`); channel messages default `true`.

`shouldNotify` is called from exactly: live channel branch `9354`, live thread branch `13291`,
send-later channel/thread `19454`, `19465` (plus `window.hiveTest` export `15729`).

Callers then use `alertFor(s, chId, msg, t)` (`9660-9664`): `loud = alertDue(tag)`; `notify(...)`;
`if (loud) ding()`. Tags: `alertTag(chId, t) = t ? "hive-t-" + t.id : "hive-" + chId` (`9652`).

### 7.1 DND and away

* `away()` (`9635`): hidden tab or unfocused window. Used to decide unread while the channel is open,
  whether to show OS popups, and whether to clear thread unread on focus.
* DND silences all message popups/sounds except `/important`/important channels when
  `prefs.dndImportant` is on. It does not affect unread counts or inbox items.
* Threads: if the panel is open and focused, no unread/no notify (unless away).

---

## 8. Desktop notifications

`9634-9695`.

### 8.1 Popup

```js
async function notify(s, chId, msg, t = null, loud = true) {                    // 9665
  if (!("Notification" in window) || Notification.permission !== "granted") return;
  const c = s.channels.get(chId);
  const title = s.dm ? dmNotifyTitle(s, msg, t)
    : t ? `${msg.n} · 🧵 ${t.name} in #${c ? c.name : "?"} (${s.name})`
        : `${msg.n} · #${c ? c.name : "?"} (${s.name})`;
  const opts = {
    body: snippet(msg, 180),
    tag: alertTag(chId, t), renotify: loud, silent: true, icon: "icon-192.png",
    data: t ? {server: s.id, channel: chId, thread: t.id} : {server: s.id, channel: chId},
  };
  try { if (S.swReg) { await S.swReg.showNotification(title, opts); return; } } catch {}
  const n = new Notification(title, opts);
  n.onclick = () => { window.focus(); openServer(s.id, chId).then(() => { if (t) openThread(s, t.id); }); n.close(); };
}
```

* Title: DM = `dmNotifyTitle` (`23157`): `"<sender>"` or `"<sender> · <DM name>"`, thread suffix
  `" · 🧵 <thread>"`; server channel = `"<sender> · #<channel> (<server>)"`, thread =
  `"<sender> · 🧵 <thread> in #<channel> (<server>)"`.
* Body: `snippet(msg, 180)` (`9704-9711`) — collapsed text, custom emoji token → `:name:`; fallbacks
  "🎤 Voice message", "📷 Photo · view once", "📷 Image"/"📎 file", "📎 N files".
* `tag` dedupes per channel/thread: a burst **replaces** the same popup instead of stacking.
* `renotify: loud` → only re-alert when the 15 s cooldown expired; quiet repeats just update the popup.
* `silent: true` → the OS never plays its own sound; Hive plays `ding()` (`§10`).
* Preferred path is the service worker (`S.swReg.showNotification`), required on Android where
  `new Notification()` is not allowed; `S.swReg` set in `main` (`30794-30800`, secure context only).
  Fallback `new Notification` sets `onclick` inline; the SW path routes clicks through `sw.js`
  (`sw.js:1-18`): `notificationclick` closes it, finds a window client, `postMessage({open:data})`
  and focuses; otherwise `clients.openWindow(scope)`. The page listens at `30796-30799` and calls
  `openServer(server, channel)` then `openThreadIn(server, thread)`.
* Closing when read elsewhere: `readUnnotify` (`9992-9996`) uses
  `S.swReg.getNotifications({tag: alertTag(chId)})` and closes; only triggered by `readApply`
  (marker moved by another device), not by local mark-read.
* Permission: `renderBell` (`9681-9687`) sets the bell icon/tooltip from `Notification.permission`;
  `askNotify` (`9688-9695`) requests it and explains granted/denied; Settings shows
  On/Blocked/Turn on (`usNotifications` `17921-17929`). Without `Notification` in `window` the bell is
  hidden. No notification is attempted while permission is not granted.

### 8.2 Cooldown

`ALERT_COOLDOWN = 15000` ms per tag, `lastAlert` Map (`9647-9658`). One popup+sound per
channel/thread per 15 s; the settings UI states this (`17958`).

### 8.3 Other desktop-notification sources (not the message pipeline)

| Source | Code | Notes |
|---|---|---|
| saved-message reminders | `remTick` `22454-22473` | direct `new Notification` with tag `hive-rem-<id>`, `silent:true`, click jumps; toast too; `ding()` regardless of DND |
| friend/social events | `socialNotify` `23357-23366` | toast always; if DND → no sound/popup; `ding()`; popup only if permission+away; tag `"hive-social"` |
| warnings | `warnNotice` `7566-7580` | direct `new Notification` if permission+away; tag `hive-warn-<serverId>` |
| plugins `notify` API | `26585-26594` | rate-limited 3 s; foreground → toast; background → SW/Notification, tag `hive-plugin-<key>` |

These are deliberately outside `shouldNotify` and do not affect unread.

---

## 9. The inbox (mentions and replies)

### 9.1 Cursor and lifetime

* `INBOX_READ = "hive-inbox-read"` (`22479`), ISO timestamp; first run writes "now" (`22480`).
* Everything `newer than` that timestamp is new: the single cursor is shared by all items (no
  per-item read state, no unread count in the rail — the badge lives on the own `inboxBtn`).
* Mark all read: the "Mark all read" button in the panel head (`22513-22514`) writes the current
  time; there is no per-item dismiss.
* Reset (`RESET_WIPE`) clears `hive-inbox-read` (`30504`). It is not in any account blob → not synced.

### 9.2 What becomes an item

`inboxItems()` (`22481-22497`):

```js
for (const s of S.servers.values()) {
  for (const [chId, box] of s.msgs) if (s.channels.has(chId) && canSee(s, chId)) scan(s, chId, box, null);
  if (s.thr) for (const t of s.thr.byId.values())
    if (!t.stub && !t.lost && !t.gone && s.channels.has(t.chId) && canSee(s, t.chId)) scan(s, t.chId, t.box, t);
}
// scan: skip deleted/local/mine; kind = mention (or "@everyone"/"@here" if only the everyone token matched)
//       else reply when m.re resolves to a message of mine in the same box
// sort newest first, slice(0, 150)
```

* Scope: **only messages already loaded in this session's boxes** plus loaded threads. Opening the
  inbox calls `scanAllChannels` (`22519-22530`) which loads the newest page (~`HISTORY = 200`) of
  every channel it can see; until then the badge can undercount.
* Kinds: `mention` (name, nickname, role, `@everyone`/`@here`, per §5); the special label
  `@everyone`/`@here` when the message matched **only** via that token (re-tests with the token
  removed, `22487`); `reply` when `m.re` points at one of my messages in the same box.
* Thread replies are included as items (same mention/reply rules) and jump into the thread.
* Not included: keyword-only hits, deleted messages, local/optimistic messages, my own messages,
  channels I cannot see, unloaded history.
* Sort newest first, cap 150 items (`22496`).

### 9.3 Badge, panel, drawing

* `inboxSoon()` (`22498-22499`) debounces 600 ms → `renderInboxBadge`, called from
  `msgExtras` on every message row (`20916` — includes history loads), `laterLand` (`19440`), DM/social
  changes (`22802`, `22860`, `23008`), message deletes/disappears (`19115`, `22697`, `25058`), inbox
  scan (`22529`), mark-all (`22514`).
* `renderInboxBadge` (`22500-22509`): counts `inboxItems().filter((x) => x.m.at > read)` (string
  compare of ISO timestamps), hides the badge at 0, `99+` cap, tooltip "Inbox: N new mention(s) or
  repl(y|ies)"; redraws an open inbox panel.
* `openInbox` (`22510-22518`) opens the side panel (`openPanel("inbox", …)`) with the Mark-all-read
  button, draws, then scans all channels.
* `drawInbox` (`22531-22544`): one row per item via `panelItem` (`22283-22285`), with
  `unread: x.m.at > read` (`.mf-item.unread`, style.css:1305), location `Server › #channel › thread`,
  author, snippet(160), relative time, tag, click → `jumpToMessage(server, channel, message, thread)`.
* `panelItem` is shared with search/saved; unread styling is the same.
* The inbox has no notification of its own and no sound; it is a pull UI.

### 9.4 Name collision: the *social* inbox

The friends/DMs feature has its own inbox: account key `"social"` plus the realtime room from
`inboxIds` (`23180-23216`), row cursor `hive-inbox-cur` (`22740`, `23226-23230`), `inboxStart`
(`23206`), `inboxRow`/`inboxCatchUp` (`23217-23240`, `23246+`). It carries friend requests/accepts/etc.
(`pendingIn` `22808`) and feeds the Home badge's friend-request part. Do not confuse it with the
mentions/replies inbox of §9.1-9.3; the Rust design should use distinct names/paths.

---

## 10. Sound

### 10.1 Preference and bank

* `S.sound = store.get("hive-sound") !== "0"` (`965`) — default **on**; `setSoundOn`
  (`10118-10122`) writes `"1"`/`"0"`, unlocks audio, plays a preview when turned on, toasts.
* `SOUNDS` (`10063-10070`): five built-ins drawn with WebAudio oscillators —
  `chime` (Hive chime, sine), `pop` (triangle), `drop` (Honey drop), `bell` (Soft bell), `buzz`
  (Bee buzz, sawtooth) — plus `custom` ("My own sound…").
* `soundPref` (`10071-10074`): `name` from `hive-sound-name` (default `chime`; invalid → chime),
  `vol` from `hive-sound-vol` (default `0.6`, clamped 0..1).
* Custom clip: `uploadSound` (`10148-10173`) accepts `audio/*` ≤ 400 KB, verifies it decodes, stores
  the data URL in `hive-sound-custom`, sets `hive-sound-name = "custom"`, plays a preview. Kept in
  this browser only; reset deliberately keeps sounds (`30497`).
* `customBuffer` (`10076-10084`) decodes once and caches; the clip is cut at 3 s.

### 10.2 Playback

`ding(force, which)` (`10086-10115`):

* no-op unless `(S.sound || force)` and `audio` exists and `audio.state === "running"` (browsers
  block audio before a user gesture; `unlockAudio` `10175-10177` resumes a suspended
  `AudioContext`, called on the first click and by `previewSound`/`setSoundOn`).
* Gain node = `vol`; built-ins scheduled as oscillator+envelope notes (`10103-10113`); custom via
  `AudioBufferSourceNode`, stopped after `min(duration, 3) s`.
* Callers: `alertFor` only when `loud` (cooldown passed, `9663`); reminders (`22469`);
  `socialNotify` (`23360`) unless DND; previews (`previewSound` `10117`, `setSoundOn`,
  uploaded-sound confirmation).
* Message popups never rely on the OS sound (`silent: true` in `notify`), so "sound off" really means
  silent. DND prevents `alertFor` entirely, hence no message sound.
* `/silent` messages and `silent` channels never `alertFor` → no sound; `/important` and `important`
  channels bypass mute → sound even when muted (unless DND, unless `dndImportant`).

### 10.3 Sync / export

* Only `S.sound` (boolean) is in the synced `settings` blob (`settingsSync.snapshot` `15572`,
  `applySynced` `15674`); the chosen sound name and volume are **local only** ("On/off syncs with
  your Hive account; the chosen sound and the volume stay in this browser", `17976`).
* Settings export/import includes `sound`, `soundName`, `soundVol` (`usSettingsFile` `16346-16348`,
  `usImport` `16357-16367`); the custom clip itself is not exported (only its name).

---

## 11. Edge cases and porting gotchas

1. **Unread is not persisted** (memory Map). On a cold load, channel badges are empty until messages
   arrive live or catch-up of the opened channel runs; DMs are recounted (§2.3). A Rust client that
   persists unread counts would diverge from upstream.
2. **Read markers are timestamps, not ids**, and only move forward. `readMs` accepts numbers too
   (legacy values); upstream compares parsed ms when validating but the inbox compares ISO strings
   lexicographically (`22502`) — a Rust port should compare parsed `DateTime`s everywhere.
3. **`box.last` is "newest loaded row"**, so opening a channel marks the whole newest page read, not
   the viewport. The "new line" is the only visual boundary.
4. **`readSet` requires a valid channel-id shape** `^[A-Za-z0-9_-]{1,100}$`; markers for malformed ids
   are rejected and never synced.
5. **Two cap layers**: `READ_MAX = 2000` per device/account (keys sorted newest first before
   truncation); the account blob also truncates on merge. Dropping old markers can make ancient
   messages "unread" again after a very long gap — acceptable upstream, must be documented.
6. **Thread unread has no marker and is lost on reload**; it can never be recovered from history
   because history loads are not `live`.
7. **`s.mentions` is never cleared independently**; `mentionsOf` returns 0 while `unread` is 0
   (`14915`), and lost visibility deletes it (`6164`). The counter logic (`≤ 1 → 1 else +1`) is a
   quirk to mirror or ignore consciously.
8. **`ev` is not stored on the wire**; it is computed per row by verification and depends on the
   governance state (`authAt`) at that row. A client that replays without the settings log cannot
   decide `@everyone` correctly.
9. **`readSeen` only suppresses the live counter and popup**; it never moves the local marker and
   never creates a marker. If two devices race, the later marker wins in the account blob but local
   unread reduction is best-effort (`if (n >= was) continue`).
10. **Notification tags are channel ids**, not `server/channel` pairs. Two servers would collide only
    on a random id collision; but two *threads* with the same id across servers would collide on
    `hive-t-<id>` in the OS notification center.
11. **`alertFor` may be called with `shouldNotify` true while DND/away changes** between the two
    async paths (catch-up); the checks are made before the await.
12. **Mute flags are a cache**, not the source of truth: on sign-in `applySynced` deletes all of them
    and re-creates from `prefs.notif`; any code writing flags must run through `collectMutes` or they
    get lost.
13. **`hive-inbox-read` is a single global cursor**, so "Mark all read" in the mentions inbox also
    dismisses items that arrive later in the same tick (same timestamp precision); per-item read state
    does not exist upstream.
14. **Opening the inbox performs network work** (newest 200 rows of every visible channel); it is the
    only unread-ish path that reads beyond the current channel.
15. **Guest/demo namespacing**: in a guest tab the read markers/inbox cursor/prefs live in
    `sessionStorage`; in `?demo=<name>` tabs they are prefixed `hive-as-<name>:`. A Rust implementation
    can drop demo mode but must decide the guest-equivalent policy explicitly.
16. **Receipts are not unread**: `queueAck`/`markDelivery`/"seen heads" (`13874-14543`,
    `presence-typing.md`) report how far *I* read to *others*; they use `hive-seen-<serverId>` and
    realtime `{k:"read"}` acks. Upstream never uses those acks to compute my unread.
17. **Notification permission is a browser fact**, not app state; with permission denied, message
    unread still accrues and the inbox still works.
18. **OS click routing requires SW** on Android; the fallback `new Notification` `onclick` covers
    desktop. A Rust GUI uses OS APIs instead; keep the same `data` payload semantics
    (`{server, channel, thread?}`).

---

## 12. Inventory: functions and where they live

| Concept | Functions (line) |
|---|---|
| unread increment | `handleRowInner` `9228` (live branch `9341-9357`), `laterLand` `19434-19470`, `threadEvent` `13289-13293` |
| unread stores/queries | server init `2536`; `unreadOf` `10302`; `totalUnread` `9636`; `dmUnreadTotal` `24273`; `mentionsOf` `14915`; `countMention` `14911`; `threadUnreadIn` `13176` |
| read markers | `9926-10036`: `markSeen` `9926`, `readSet` `9948`, `readLocal` `9957`, `normRead` `9965`, `readApply` `9973`, `readUnnotify` `9992`, `readSync` `9997` |
| "new" line | `S.marker` `964`, set `11486`, clear `13038`/`15362`/`26487`, render `11097-11103`, render reset `10705` |
| mark as read | `markRead` `11502`, `openChannel` `11475`, tab-back `30953-30963`, `dmMarkRead` `24373`, `escMarkRead` `15352`, `markUnreadFrom` `12789`, plugin `26478` |
| mention detection | `EVERYONE_RE` `9405`, `mentionsMe` `9407`, `mentionsMyRole` `3698`, `keywordHit` `14929`, `keywordRe` `14921`, `highlightKeywords` `14936`, autocomplete `10236-10288` |
| notification decision | `shouldNotify` `13070`; `inDnd` `14736`; `away` `9635`; `channelMode` `13060`; `MODE_INFO` `13052`; `setChannelModeFlow` `13090` |
| levels / mute | `LEVELS` `14589`; `serverLevel` `14870`; `channelOverride` `14871`; `chanDefaultLevel` `6579`; `notifLevel` `14876`; `setLevel` `14878`; `setDefaultLevel` `14887`; `levelMenu` `14895`; `muted` `2505`; `muteKeys` `15621`; `collectMutes` `15623` |
| settings sync | `prefs` `14709`; `normPrefs` `14624`; `savePrefs` `14710`; `settingsSync` `15560`; `applySynced` `15631`; `SYNCED_KEYS` `15611` |
| desktop popups | `alertFor` `9660`; `notify` `9665`; `alertTag` `9652`; `alertDue` `9653`; `snippet` `9704`; `renderBell` `9681`; `askNotify` `9688`; SW register `30794-30799`; `sw.js:1-18` |
| inbox | `INBOX_READ` `22479`; `inboxItems` `22481`; `inboxSoon` `22498`; `renderInboxBadge` `22500`; `openInbox` `22510`; `scanAllChannels` `22519`; `drawInbox` `22531`; `panelItem` `22283` |
| sound | `SOUNDS` `10063`; `soundPref` `10071`; `customBuffer` `10076`; `ding` `10086`; `previewSound` `10117`; `setSoundOn` `10118`; `setSoundName` `10124`; `setSoundVol` `10130`; `soundMenu` `10131`; `uploadSound` `10148`; `unlockAudio` `10175` |
| UI rendering | rail `10304`; folder `15069`; side `10333`; channel row `10374`; DM row `24419`; home button `24275`; bubbles `24286-24354`; title `9641`; quick switcher `15229-15373`; thread bar `13585`; threads menu `13617`; Esc `15352` |
| reset / keys | `store` `92-113`; `RESET_WIPE` `30500-30520`; guest/demo prefixes `79-91` |
| test handles (DEMO) | `window.hiveTest` `15729` and `22698` (`notifLevel`, `setLevel`, `keywordHit`, `mentionsOf`, `inboxItems`, `prefs`); `window.hiveDm` `24652` |

---

## 13. Implement in Rust — numbered checklist

Target: `clients/rust/hive-core` (new modules `unread.rs`, `notify.rs`, `inbox.rs`; no persistence
crate yet) and `clients/rust/hive-gui/src/main.rs` (badges, line, popups, sound). Existing APIs to
build on: `Rest` (`rest.rs`: `recent/before/server_since/rpc`), `Row` (`model.rs`), `Session`
(`session.rs`: `open`/`seal_message`), account vault blobs (`account.rs::seal_blob`/`unseal_blob`,
currently `Unimplemented`), demo/demo-free settings. Cross-doc: `docs/map/state-sync.md`,
`docs/map/presence-typing.md` (receipts), `docs/map/roles-permissions.md` (`MENTION_EVERYONE`).

Order matters: **1-4 pure logic (offline-testable against fixtures), 5-8 local state and marker
traits, 9-13 prefs and account sync (10-12 depend on the vault work in item 11), 14-19 inbox,
delivery, GUI and settings, 20-22 CLI, oracle tests, hardening.**

1. **Pin constants and types** in `unread.rs`/`notify.rs`: `READ_PREFIX = "hive-read-"`,
   `INBOX_READ_KEY = "hive-inbox-read"`, `READ_MAX = 2000`, `READ_CHANNEL_RE = ^[A-Za-z0-9_-]{1,100}$`,
   `READ_FIRST_MS = 3000`, `READ_PUSH_DEBOUNCE_MS = 3000`, `READ_PULL_MIN_MS = 15000`,
   `READ_PULL_WAIT_MS = 4000`, `ALERT_COOLDOWN_MS = 15000`, `INBOX_MAX = 150`,
   `INBOX_DEBOUNCE_MS = 600`, `HISTORY = 200`. Define
   `ReadMarker { channel_id: String, at: DateTime<Utc> }`, `ChannelKey`, `AlertTag{Channel(..),Thread(..)}`.
2. **Mention matcher** (`notify.rs::mention`): port `EVERYONE_RE` (whole-word, case-insensitive),
   `mentions_me(text, ev, server_ctx, my_names)` (display name + server nickname, regex-escaped,
   `(?i)` Unicode word boundaries — use `regex` crate with `\b` carefully: upstream's boundary is
   `(^|[^\w@])` / `(?![\w])`, which differs from `\b` at `@`; replicate with explicit groups),
   `mentions_my_role` (roles I hold, `mentionable || ev`), keyword regex
   (`(?<![\p{L}\p{N}_])…(?![\p{L}\p{N}_])`, `giu`). Unit-test the exact cases: `@v` vs user `v`,
   `@everyoneish`, `@here`, role non-mentionable + `ev=false`, keyword in `code`-like context (the
   matcher itself does not care; the highlighter does).
3. **Notification-level model** (`notify.rs::levels`): `Level { All, Mentions, None }`,
   `ServerId`/`ChannelId` maps, `PrefsNotif { s, c, d }`, mute-flag mirroring semantics
   (`server_level`, `channel_override`, `channel_default_level(server_meta)`,
   `effective_level = override || default || server`), plus `set_level`/`set_default_level` update
   function with "all for servers = delete entry" rule. Include `norm_*` validation caps
   (id < 100 chars, levels enumerated, proto-key rejection akin to `__proto__`).
4. **`should_notify`** (`notify.rs`): a pure function
   `(channel_mode, msg{sl,im,text,ev}, dnd, dnd_important, participant, level, ping) -> bool`
   implementing the exact order of §7. Add `AlertGate` with a `HashMap<AlertTag, Instant>` 15 s
   cooldown; `alert_due(tag)`; and `Alert { tag, title, body, renotify, silent, jump }` generation
   (`title`/`body` per §8.1, `snippet` 180 chars with the attachment fallbacks).
5. **Unread projection** (`unread.rs::UnreadState`): per-server `HashMap<ChannelId, u32>` plus
   mention counters and thread counters; methods `on_live_message(viewing, away, visible, read_seen)`,
   `on_history_rows` (no-op for unread), `clear_channel`, `clear_all`, `mark_unread_from(rows, at)`,
   `clamp_after_clear`, `recount_from_rows(marker)`, `total_unread(skip_unshown_dms)`,
   `unread_of(server)`, `mentions_of`. Encode the `99+` cap as display, not data.
6. **Marker line** (`unread.rs::NewLine`): `Option<{channel_id, at}>`; `open_channel(marker)`; insert
   position = first non-mine, non-thread message with `at > marker.at`; `clear_on_send`, `clear_esc`,
   `clear_plugin_mark_read`; render-flag reset semantics. Also expose `plugin_unread_rows` mirroring
   the upstream quirk (§4 last bullet) or document the deliberate divergence in one place.
7. **Read marker store trait** (`unread.rs`): `trait MarkerStore { get, set, delete, keys_with_prefix }`
   + `read_set` (monotonic, channel-id validation), `read_at`, `read_seen`, `read_local` (newest first,
   truncate 2000). Provide `MemoryMarkerStore` for tests and a GUI implementation on the chosen
   persistence (JSON file or `eframe` storage).
8. **DM recount + shown predicates** (`unread.rs`/`model`): `dm_load_recount(rows, marker)` =
   count of rows from others, non-deleted, after marker, capped by `max`, unless open+focused;
   `dm_shown`/`total_unread` behavior for closed/blocked DMs.
9. **Prefs persistence** (`notify.rs::Prefs` + `LocalStore`): serialize only the notification-relevant
   subset of `hive-prefs` file layout (use a versioned struct, `#[serde(default)]`, unknown keys
   preserved or explicitly dropped — decide and document), plus keys `hive-mute-s-*`/`hive-mute-c-*`,
   `hive-sound-name`, `hive-sound-vol`, `hive-sound-custom`. Mirror the store/collect/reconcile logic
   (`collect_mutes`) so write paths are single-source.
10. **Account read-marker sync** (`unread.rs::ReadSync`, blocked on item 11): blob
    `{v:1, r:{channel: DateTime}}`, seal/unseal with vault key + AAD `"read"` (check `accounts.md`
    for the exact AAD/key derivation the upstream uses — it is `idVault.unseal("read", blob)`), pull
    via `Rest::rpc("hive_get", {p_token, p_key:"read"})`, merge later-per-channel, `read_apply`
    (lower-only recount + close popup by tag), push `hive_set`; 3 s debounce on marker change; pull
    on start-up (race with DM load, 3 s cap), sign-in, before catch-up (15 s / 4 s caps), every 5 min;
    flush on shutdown/sign-out; best-effort errors.
11. **Vault plumbing prerequisite**: `account.rs::seal_blob`/`unseal_blob` (`hive_get`/`hive_set`
    handling belongs with the accounts work; `Rest::rpc` already exists). Do not fake a plaintext
    upload: unread markers are personal data and upstream seals them.
12. **Settings sync for levels** (`notify.rs`/`settings`-adjacent): account key `"settings"`, blob
    `{v:1, at, theme, emoji, emojiMine, sound, prefs}`; on load, replace prefs notification subset,
    delete and rebuild local mute cache from levels; `sound` bool applied; 1.5 s debounce; export/
    import file optionally mirrors `soundName`/`soundVol`.
13. **Thread unread** (`unread.rs`/`threads`): per-thread counter, increment rule (live, not mine,
    not open or away, visible, not bot-folded), clear on open and on focus if open, reset on
    archive/clear; expose for bar badge, sidebar dot, 🧵 button `has-new`, thread-list "N new",
    quick-switcher entry.
14. **Inbox** (`inbox.rs`): `InboxItem { server, channel, thread, message, kind: Mention{role/name/everyone/here} | Reply, at }`;
    derivation from loaded boxes/threads with the `canSee` filter; `@everyone`-only classification
    rule; sort+cap; `InboxCursor` on `hive-inbox-read`; `mark_all_read`; debounced badge count and
    "open inbox loads newest page of every visible channel" policy (or make the scan explicit in the
    GUI with a progress state). Distinct from the social inbox.
15. **OS notification adapter trait** (`notify.rs::Sink`): `permission() -> Granted/Denied/Unsupported`,
    `show(Alert)` (tag, renotify, silent, icon, payload), `close_by_tag(tag)`.
    GUI implementation: `notify-rust` on Linux/macOS and Windows toast (or `winrt-notification`);
    encode the same title/body/tag/`data` semantics, including click → open channel/thread. When
    permission is denied, drop popups but keep unread/inbox.
16. **Sound adapter** (`notify.rs::play_sound` decision + GUI backend): `S.sound` on/off, selected
    built-in id/volume, custom clip path (≤ 400 KB) or an embedded WAV; generate the five built-in
    chimes (sine/triangle/sawtooth envelopes per the note tables in `10063-10070`) or ship small
    generated WAVs; never use the OS notification sound; unlock the audio device on first input.
17. **GUI: rail/sidebar/unread** (`hive-gui/src/main.rs`): server rail button with pip+`99+` badge,
    folder sums (collapsed only), channel rows with unread/muted classes, DM Home button count
    (`dm unread + pending friend requests`), unread DM bubbles (max 5 + "+N", muted needs mention),
    window title `(N) …`, tab-back focus event that clears the open channel's unread and advances its
    marker, Esc mark-read and "Mark as read"/"Mark all as read"/"Notify me: …" menus. The current GUI
    has `channels`/`current`/`messages` state around lines 100-160 of `main.rs`; add the unread model
    beside them.
18. **GUI: new line and notifications**: render the "new" divider before the first message past the
    marker and scroll it into view on open; show a toast on popup permission changes; wire the
    per-channel/thread alert gate so a burst yields one sound+popup and quiet replacements.
19. **Settings UI**: notification levels per server/channel, default level for new servers, DND
    important toggle, keyword list, alert-cooldown note, sound on/off + choice + volume; these write
    `Prefs` and trigger the 1.5 s account sync exactly like `settingsSync.touch`.
20. **CLI** (`hive-cli`): cheap commands on the same core — `hive unread`, `hive inbox`, `hive read
    <channel>` (advance marker + push), `hive notify-level <server|channel> <level>`; useful for
    headless verification of the account blobs.
21. **Oracle tests against upstream**: lift the pure functions into a Node script as other docs do
    (`mcp/test.mjs` precedent): `EVERYONE_RE`, `mentionsMe`, `mentionsMyRole`, `keywordRe`,
    `shouldNotify`, `inboxItems` are reachable in the demo build via `window.hiveTest`/`window.hiveDm`
    (`app.js:15729`, `22698`, `24652`), or extract the function bodies from `app.js` directly. Build a
    table of cases (name/nick/role/everyone/here/keyword × ev/e level/mode/dnd/participant) and assert
    Rust equals JS. Also golden vectors for marker merge/truncation and `read_ms` (ISO + numeric).
22. **Hardening + anti-features**: assert no unread/notification counter is ever sent to the server;
    no mention/inbox state is derived from anything but decrypted message rows; read markers only go
    into the vault-sealed `read` blob; local mute flags always re-derived from `prefs.notif` on
    settings load; timestamps compared as parsed `DateTime`s (never strings) in Rust; channel/lost
    visibility and channel deletion clear unread, mention counters and thread counts; reset semantics
    documented (read markers/inbox cursor wiped, sound/theme/keywords kept).
