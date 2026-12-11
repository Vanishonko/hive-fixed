# Hive — expiry and view-once: implementation spec

> Mapping date: 2026-12-11. Read-only map of the Hive chat app in `upstream-hive/` at commit
> `8c6cf8d` (branch `main`, 2026-12-10): `upstream-hive/app.js` (31,537 lines),
> `upstream-hive/setup-disappearing.sql` (137 lines), `upstream-hive/setup-viewonce.sql` (109 lines),
> with cross-checks in `upstream-hive/setup-servers.sql`, `setup-hardening.sql`, `README.md`
> (§"Disappearing messages" 571-585, §"View-once mode" 670-693, §"View-once attachments" 695-704),
> `mcp/hive-mcp.mjs` (seen-row and view-once mirrors) and `HANDOFF.md`.
> **Nothing under `upstream-hive/` was modified; all observations are read/grep only.**
>
> This is the behavioural spec for **disappearing messages** (the signed `exp` field, channel timers, the
> client-side expiry engine) and **view-once mode** ("disappear after seen"), plus the two database files
> that make deletion physical. Wire/schema background lives in companions:
> [protocol.md](protocol.md) (row envelope, signing), [actions.md](actions.md) §1.3 (action-row `exp`),
> [data-model.md](data-model.md) (§4.3, §4.4 SQL), [presence-typing.md](presence-typing.md) (§7 receipts,
> §8 seen heads), [files-attachments.md](files-attachments.md) §8 (`vf` view-once attachments),
> [state-sync.md](state-sync.md) (message model), [features.md](features.md) §4.4 (P1–P3 inventory).

---

## 0. TL;DR

* **There are two layers, and only the first is authoritative.**
  1. **`exp`** — a signed, encrypted payload field: expiry time in **epoch milliseconds on the database's
     clock**. Every client enforces it (`rowExp`, `expPurge`, `appendMessage` guard). It works with **no
     SQL installed**.
  2. **`expires_at`** — a plain nullable `timestamptz` column added by `setup-disappearing.sql`, filled by
     the sender's client and deleted by `public.hive_sweep()`. It is **write-only from the app's point of
     view**: `ROW_COLS` never selects it (`app.js:774`), so no client ever learns an expiry from the
     database. It is best-effort physical deletion, not the rule clients obey.
* **Disappearing** has two triggers: a **channel timer** (`{k:"channel-settings", id, ttl}`; steps
  `0/5 min/1 h/8 h/1 day/7 days`, `TTL_STEPS`, `app.js:18892`) inherited by new messages and threads, and
  a **per-message timer** (composer ⏱ or `/disappear 1h …`, 1 min–7 days, `app.js:19201-19216`).
* On send, `outExp` (`app.js:19002-19029`) puts the **earliest** of all applicable clocks into `exp`; on
  receive, `rowExp` (`app.js:19037-19048`) re-derives it (also for **older apps' messages**: row
  `created_at` + channel timer, + view-once fallback) and drops already-expired rows before any render,
  notification or state change. A single `setTimeout` (`expTrack`/`expPurge`,
  `app.js:19056-19101`) removes due messages from every box, thread, pin and saved entry, live.
* **View-once mode** is a server setting (`{k:"server-setting", key:"viewonce", value:"on"|"off",
  grace, max}`; replay keeps the setting **as of each message's row**, `voAt`, `app.js:19721-19725`). Every
  message sent while it is on is a disappearing message whose fallback `exp` is `send time + max` (`max`
  = 1 day or 7 days). Members send signed **seen rows** (`{k:"seen", ids:[…≤200], exp}`) for messages that
  were on a focused screen; once every member who *has to* see a message has seen it, it disappears
  `grace` (10/30/60/300 s) later, and the sender's or last viewer's app asks the database to move
  `expires_at` earlier (`hive_expire_early` / `_p`) so the sweep deletes the rows right away.
* **`hive_sweep()`** deletes ≤1000 expired rows per call, oldest first, `for update skip locked`; every
  open app calls it on start (+4 s) and about every 10 minutes, once per browser (localStorage dedupe),
  up to 10 calls per pass, and again ~2.5 s after an early expiry.
* **`hive_expire_early` can only shorten**: existing `expires_at` only, never later, never below
  `now()+1 s`, ≤200 ids; unprotected servers need no token (accepted risk), protected servers need the
  write token.
* **Accepted limitations are documented and deliberate**: screenshots/copies, storage files not deleted,
  `expires_at` metadata visible, sweep lag/backups, old clients, unprotected early-expiry, and the fact
  that "seen" truth is an honest-client rule.
* **Rust client essentials:** model `exp` as `i64` ms; compute it with the exact min-rules; enforce it
  client-side; treat `expires_at`/`hive_sweep`/`hive_expire_early` as optional DB acceleration with
  graceful "SQL not installed" fallbacks. §11 is the numbered checklist.

---

## 1. Terms, units, invariants

| Term | Meaning | Where |
|---|---|---|
| `exp` | Signed payload field, **epoch ms on the database clock**; 0/absent = never disappears. Rounded by `expField`. | `app.js:18901`, `19002-19029` |
| `exp0` | The expiry a message arrived with, copied in memory (`msg.exp0`) so client-side "seen" shortening can only ever lower `exp`, never raise it. | `app.js:9322`, `19756` |
| `rex` | Signed "when the message I reply to disappears", copied onto a reply so its reply-line can say "message disappeared" after a reload. | `app.js:19031-19033`, `11129` |
| `ttl` | Channel-timer seconds (`TTL_STEPS`; `0` = off). | `app.js:18892`, `18902` |
| `expires_at` | DB column (`timestamptz`, nullable): when the row may be swept. NULL = keep forever. Never read by the app. | `setup-disappearing.sql:26`, `app.js:774` |
| `grace` | View-once setting: seconds after the last required member saw it before it goes. `VO_GRACE = [10,30,60,300]`, default 30. | `app.js:19703`, `19707` |
| `max` | View-once setting: fallback seconds after send. `VO_MAX = [86400, 604800]`, default 1 day. | `app.js:19704`, `19707` |
| seen row | Signed content row `{k:"seen", ids:[…], exp}` in a channel/thread room; one per batch from one member. | `app.js:19684-19688`, `19781-19820` |
| opened row | A seen row with `o:1`, posted when someone opens a **view-once attachment**. | `app.js:20106`, `20228-20237` |
| sweep | `public.hive_sweep()`: physical delete of rows whose `expires_at` passed. | `setup-disappearing.sql:68-87` |
| DB clock | `nowSrv() = Date.now() + CLOCK.off`; `CLOCK.off` is estimated from inserted rows' `created_at` (ignored when the absolute offset is < 2 s or > 7 d). All `exp` comparisons use it. | `app.js:18900`, `622-627` |
| history window | Initial history load is the newest 200 rows (`HISTORY`); seen rows count toward that window. | `app.js:47` |

Invariants a reimplementation must preserve:

1. **`exp` cannot be altered by anyone but the signing sender.** It is inside the sealed payload and
   covered by the ECDSA signature over `canon(payload_without_sig)+"|"+server id+"|"+room`
   (`signEvent` `app.js:557-567`, `verifyEvent` `app.js:653-671`). It is not re-derived from the database.
2. **Nothing about a message may outlive it.** An edit, delete, reaction, pin, poll vote, checklist tick,
   thread event or reply carrying `exp` goes at the same time or earlier (action-row rule: any event with
   `ref` inherits the referenced message's expiry; `outExp` `app.js:19002-19029`).
3. **`exp` is a maximum, not a promise of persistence.** Two clients can hide a message at different
   times (view-once "gone for me after I saw it"), and the DB row may be swept earlier or later.
4. **The database never learns content**: `expires_at` tells it *which rows disappear and when*, nothing
   else (`README.md:583`). Seen rows are opaque rows in `messages`, so the DB sees their existence,
   timing and size, not ids, authors or recipients (`README.md:692`).
5. **The app never trusts `expires_at`**: a row restored from backup or still in the table is dropped
   client-side once the signed `exp` passed (`rowExp`/`expGoneOnArrival`).

---

## 2. The `exp` field: exact rules

### 2.1 Shape and where it lives

`exp` is a plain number inside payloads that are already signed and sealed. A full message payload (plain
JSON before sealing, abbreviated; `sendEvent` `app.js:12747-12762`):

```json
{
  "k": "msg",
  "t": "hello",
  "s": "<22-char uid>",
  "v": 2,
  "nc": "<12-char nonce>",
  "ts": 1765283000000,
  "pk": "<65-byte ECDSA pub, b64u>",
  "exp": 1765286600000,
  "cn": "<9 chars, sender's optimistic copy id>",
  "sig": "<b64u ECDSA over canon(rest)+\"|\"+server id+\"|\"+room>"
}
```

* `exp` is edited by `outExp` **before** `signEvent`, so it is inside the signature; receivers
  recompute nothing about it beyond validating the signature.
* `sendSealed` (`app.js:4109-4120`) is the only bridge to the database: it takes
  `Number.isFinite(payload.exp) ? payload.exp : null` and, for non-key layers (`layer !== "x"`), has it
  written as the row's `expires_at`. Settings/meta rows are sealed via the `x:`/meta layer and never get
  an expiry — `exp` is a chat-content feature only.
* Unprotected servers insert the row directly (`s.conn.send` → `withExpiry` in `supabaseConn.send`
  `app.js:813-822`); protected servers go through `hive_post2`
  (`postRow` `app.js:4084-4090`) — see §5.
* `expField(v) = Number.isFinite(v) && v > 0 ? Math.round(v) : 0` (`app.js:18901`). Everything else
  (missing, 0, negative, NaN, Infinity) means "never". Receivers do **not** apply any upper bound on a
  signed `exp` (only the database trigger bounds the column; see §5.4); a modified sender can therefore
  sign an expiry beyond 30 days, clients will honour it, and the row simply won't get an `expires_at`.

### 2.2 Sender: `outExp` (`app.js:19002-19029`)

Pseudo-code, exactly:

```
outExp(server, chId, thread?, body):
  kind = body.k || "msg"
  x = 0;  min(v) = if v > 0 and (!x or v < x) x = v
  if kind == "msg":
      min(expField(body.exp))                          # /disappear or ⏱ already put it there
      base = laterBase(body)                           # body.at if in the future, else nowSrv()
      ttl = chanTtl(server, chId)                      # channel timer (also for thread messages)
      if ttl  min(base + ttl*1000)
      if server.vo  min(base + server.vo.max*1000)     # view-once fallback
      if body.vo1  min(base + vofMax()*1000)           # view-once attachment: 7 days
  else if kind in {"seen", "issue-archive"}:
      min(expField(body.exp))                          # latest expiry of the messages it names
  else if kind in {"thread-name", "thread-state"}:
      t = server.threads[body.id]; if t min(t.exp)
  else if body.ref != null:
      ref = box.byId(body.ref); if ref min(ref.exp)    # edits, del, react, pin, thread start, votes…
  if thread  min(thread.exp)
  delete body.exp
  if x:
      if x <= nowSrv() + 1000: throw quietError("That message has disappeared")
      body.exp = x
```

Consequences worth copying literally:

* The **earliest clock wins** ("never later than what it is about"). An edit can never extend a message;
  a channel timer lowered after the message was sent only affects new messages; a per-message timer wins
  over the channel timer when shorter.
* A **thread message** gets `min(channel timer, per-message, view-once fallback, thread.exp)`; a thread's
  own `t.exp` is `min(start event exp, parent message exp)` (`threadEvent` `app.js:13336-13345`), and the
  thread start event itself `{k:"thread", id, ref, name}` inherits the parent's `exp` through
  `body.ref` (`startThreadFlow`/creation `app.js:6504`, `13330-13335`).
* **A message already due cannot be sent about**: `exp <= now+1 s` raises `quietError` and the event is
  not posted (UI: "That message has disappeared").
* `issue-archive {ids:[…]}` only gets an `exp` when *every* named message expires, and then it is the
  **latest** of them (`issueArchive` `app.js:29866-29871`); an archive event may die before later
  messages it names, which is accepted because archive state is recomputed from loaded messages.
* `send later`: timers count from the scheduled time, not from posting: `laterBase` (`app.js:19286`),
  `laterCheck` forbids `at + timer` beyond 30 days from now (`app.js:19375-19385`), and a scheduled
  message whose `exp` already passed while waiting is dropped at landing (`laterLand`
  `app.js:19434-19436`). Reposting with Edit time recomputes its own timer relative to the new `at`
  (`laterRepost` `app.js:19516-19532`).
* Forwarding copies `payload.exp = m.exp` when present (`forwardFlow` `app.js:21053`) so the copy dies
  with the original ("forwarding keeps the timer", `README.md:581`).

### 2.3 Receiver: `rowExp` and admission (`app.js:19037-19053`)

```
rowExp(server, row, payload, chId, thread?):
  x = expField(payload.exp)
  min(v) = same helper
  if (payload.k || "msg") == "msg":
      ttl = chanOf(authAt(server, row.id), chId).ttl      # timer in force AS OF the message's row
      at  = max(Date.parse(row.created_at), laterOf(row, payload))   # scheduled messages: from their time
      if ttl and at min(at + ttl*1000)
      vo = voAt(server, row.id)                          # view-once mode AS OF the row
      if vo and at min(at + vo.max*1000)
  if thread min(thread.exp)
  return x

expGoneOnArrival(server, id, kind, payload, exp):
  if exp and exp <= nowSrv():
      if kind == "msg": server.goneIds.add(id)           # remember for reply lines/purges
      return true                                        # drop it, as if it never arrived
  if kind != "msg" and payload.ref != null and goneIds.has(payload.ref): return true
  return false
```

* `authAt(server, row.id)` replays the channel's settings **as of that row id**, so a channel timer set
  later does not retroactively apply to earlier messages from old clients; a timer already in force
  applies to an older app's message (which carries no `exp`) using the row's `created_at`. Same for
  view-once mode (`voAt`).
* Expired rows are dropped **before** signature/permission processing effects: no unread count, no
  notification, no ack, no reaction applied, no thread created — the message "never existed".
* `replyExp(box, payload)` (`app.js:19031`) writes `payload.rex = target.exp` when composing a reply.
  `replyGone` (`app.js:19033`) is true when `rex <= now` or the id is in `goneIds`; the reply line then
  renders "⏱ message disappeared" (`app.js:11129`).
* A `rex` that passes only triggers a one-time re-render of the box (`m.rexDone`/`expPurge`
  `app.js:19073`), not a removal.

### 2.4 Which events carry `exp` (summary)

| Event | `exp` source | Note |
|---|---|---|
| `{k:"msg"}` | min(per-message, channel ttl, view-once max, `vo1` 7 d) | plus thread's `t.exp` |
| `{k:"edit"/"del"/"react"}` (`ref` = message id) | that message's current `exp` | never extends it; if the target is no longer loaded, the event gets no `exp` (the UI normally refuses to act on a disappeared message) |
| `{k:"pin"}` (ref message) | message's `exp` | pin row deleted with it |
| `{k:"thread"}` (start, `ref` parent) | parent's `exp` | thread inherits via `t.exp` as well |
| `{k:"thread-name"/"thread-state"}` | `t.exp` | rename/close of a disappearing thread |
| `{k:"seen"}` | max `exp0` of named messages | `voSeenFlush`; must be > now+5 s |
| `{k:"issue-archive", ids}` | latest `exp0` when all expire | `app.js:29870` |
| `{k:"vote"/"check"}` | target message's `exp` | poll votes / checklist ticks |
| settings/meta rows | never | no `expires_at`; not swept |

---

## 3. Channel timers (`ttl`)

### 3.1 Wire shape and values

```json
{ "k": "channel-settings", "id": "<channel id>", "ttl": 3600, "s": "<uid>", "n": "Name",
  "v": 2, "nc": "…", "ts": 1765283000000, "pk": "…", "sig": "…" }
```

`ttl` is **seconds**; `0` disables. Allowed set `TTL_STEPS = [0, 300, 3600, 28800, 86400, 604800]`
(off, 5 min, 1 h, 8 h, 1 day, 7 days; `app.js:18892`). Demo mode adds `TTL_DEMO = 10`
(`app.js:18893`). Validation: `ttlOk` (`app.js:18894`). The event is a **settings-log (meta) event**,
signed and sealed with the server key like every governance event; it is not in `messages` expiry terms.

### 3.2 Authorization (`authorize`/`checkChan`, `app.js:2993-3042`, `3163-3173`)

| Server state | Rule |
|---|---|
| Owner exists (**secured**) | Needs `Manage channels` at the event's row (`checkChan`). If the event also carries other `channel-settings` fields, the same permission covers them. |
| **Nobody owns it** (legacy/unprotected) | Anyone signed may set the timer **alone**: `authorize` special-cases `k === "channel-settings" && ttlOnly(m)` — the event must contain `ttl` and no `slow`/`ann`, the channel must exist, `ttlOk(m.ttl)` (`app.js:3008-3012`). Any other `channel-settings` field still needs ownership (`LOCKED_KINDS`), the only other exception being an AI-helper-only event (`helperOnly`, `app.js:3012`). |
| DMs / group DMs | The DM server is usually protected: owner/`Manage channels` only. The DM ⋯ menu shows "Disappearing messages: …" (`dmMenu` `app.js:24447-24463`, `dmTtlMenu` `app.js:24474-24479`). |
| Bots | A bot with `Manage channels` may propose a `channel-settings` event (the field allowlist includes `ttl`, `app.js:7970`); a bot with `Manage server settings` may propose view-once (`PROP_SETTINGS` `app.js:7975`; edit history always needs a person, `app.js:7984-7985`; MCP `hive-mcp.mjs:4438-4452`). |

### 3.3 Application and replay

* `applyGov` case `"channel-settings"` (`app.js:3335-3347`) writes `patch.ttl`, and when it actually
  changes it appends `g.ttlLog.push({ch, id: event row id, at, by, n, ttl, was})`.
* `setChan` replaces the whole channel-settings object (`app.js:3189`); snapshots used by `authAt` are
  immutable, so "the timer in force as of row N" is well defined.
* The latest event wins. Replaying from scratch reproduces exactly the same `ttlLog` (it is derived from
  replayed events).

### 3.4 What the timer means

* Every **new** message in the channel, and every message in its **threads**, disappears `ttl` after it
  was sent (or after its scheduled `at`). Messages sent before the timer changed keep their own expiry
  (usually none).
* Receivers also apply the channel's timer **as of their row** to messages from older app versions that
  carry no `exp` (`rowExp` §2.3). Those rows are hidden on every new client but are **not** deleted from
  the database (no `expires_at` was ever written; `README.md:585`).
* Thread messages inherit `min(channel timer, thread.exp)`; a thread started on a disappearing message is
  itself disappearing (`t.exp`).

### 3.5 UI surfaces

| Surface | Code |
|---|---|
| Channel settings → `⏱ Disappearing messages` select (Off + steps; disabled without `Manage channels`) | `chOverview` `app.js:5725-5776` (select `5733`, save patch `5751-5754`) |
| Channel header ⏱ chip, tooltip, composer placeholder `⏱ 1h` | `renderTtlHead` `app.js:19170-19197` |
| System line in the channel log: “Alice turned on/off/changed disappearing messages…” | `ttlNotes`/`appendTtlNote` `app.js:19146-19168` (uses `g.ttlLog`) |
| DM ⋯ menu entry + menu | `app.js:24461`, `24474-24479` |
| Channel-settings audit line “set #x: disappearing messages 1 hour” | `describeMeta` `app.js:3525-3532` |
| Demo-only extra steps in menus | `ttlMenuSteps` `app.js:18897` |

### 3.6 Per-message timer (the other way to disappear)

* Composer `⏱` button keeps `DIS.next.main/thread` (seconds) for **one message**, then resets to 0 after
  sending (`sendOptimistic` `app.js:13949-13956`; `disDraw`/`disMenu`/`wireDisappear`
  `app.js:19217-19248`).
* `/disappear <time> <text>`: `DISAPPEAR_RE`/`parseDur`/`disappearCmd` (`app.js:19201-19216`); 1 minute to
  7 days (`PER_MSG_MAX`, `app.js:18899`; demo 10 s); sets `payload.exp = laterBase(payload) + sec*1000`
  (`app.js:13016-13020` channel composer, `app.js:13474-13480` thread composer).
* The persistent channel timer and the one-shot timer combine by **min** (`outExp`).
* Preview-before-send renders the message with the same computed expiry (`sendCheckView`
  `app.js:18170-18182`).

---

## 4. Client-side expiry engine: hiding rows before the sweep

### 4.1 In-memory message fields

Messages built on arrival (`handleRowInner` `app.js:9309-9339`; `handleThreadRow` `app.js:13257-13271`):

| Field | Meaning |
|---|---|
| `exp` | Current expiry (ms). May be lowered later by view-once `voCheck`; never raised. |
| `exp0` | The expiry the message arrived with. Upper bound for view-once shortening; survives reloads because it is re-derived from the payload on each arrival. |
| `rex` | When the replied-to message disappears (0 = none). |
| `vo`, `vch` | View-once config as of the message's row (`voAt`), channel id. `vo = null` for normal messages. |
| `th`, `local`, `deleted`, … | unchanged from the normal message model |
| thread object `t.exp`, `t.gone`, `t.startRow`, `t.box` | thread expiry, purged flag, row id, message box |
| `box.seenBy`, `box.openBy`, `box.seenRows` | message id → uid → first-seen ms; opened avatar for view-once attachments; seen row id → named message ids |
| saved entry `x` | expiry copied into the saved-messages entry so it expires even when the channel isn't loaded |

### 4.2 The single timer: `expTrack` + `expPurge` (`app.js:19056-19101`)

* `EXPQ = {timer, at}`. `expTrack(at)` installs one `setTimeout(expPurge, max(0, at-nowSrv()) + 30)`
  for the globally earliest known `exp` (clamped to 2³¹−1 ms); it only ever moves earlier.
* `expPurge` scans **every server**:
  * for each channel box (and every thread box): walk rows from the end; before the expiry check, handle
    `rex` (re-render when it passes, once, `m.rexDone`); if `exp > now` remember the next earliest and
    continue; else splice the row out, delete from `byId`, delete its pending effects, delete the
    optimistic-copy entry, add id to `goneIds`, record `{server, chId, thread, id}`, mark the box changed;
  * for every pin: drop when its message id is gone **or** the pin row's own `exp <= now`; otherwise track;
  * for every thread: if `t.exp <= now` or the parent message id is gone → `t.gone = true`,
    `t.unread = 0`, record the thread as gone, mark the parent's bar box changed; scope its box too;
  * saved messages: schedule `savedExpire` (`app.js:19121-19126`), which drops entries with `x <= now` or
    whose message disappeared;
  * schedule the next timer (`next`) and then `expAfter(gone, changed)`.
* `expAfter` (`app.js:19103-19119`): closes the open thread if it disappeared (toast "That thread
  disappeared"); cancels composer reply/edit if it targeted a disappeared message; re-renders the current
  channel/thread and header; re-renders the sidebar/threads button; re-renders the inbox badge; re-runs an
  open search panel.
* Additional render-time guard even between ticks: `appendMessage` returns without drawing
  `if (m.exp && m.exp <= nowSrv() && !m.local)` (`app.js:11072`).

### 4.3 What "disappeared" cleans up

| Thing | Handling |
|---|---|
| message row in every loaded box | removed by `expPurge`; `goneIds` added |
| open reply/edit compose pointing at it | cancelled (`cancelCompose`/`cancelThreadCompose`) |
| pins | removed when target id is in `goneIds` (or pin row due) |
| threads under it | `t.gone`; thread pane closed; thread bar updated |
| reactions/edits/votes/checks | they live in the message object → gone with it; their own rows carry `exp` and are swept separately |
| reply lines | render "message disappeared" via `replyGone` (also after reload, from `rex`) |
| saved messages | dropped by `savedExpire`; the entry stored `x` so it works while the channel is unloaded |
| inbox / search / pins panels | redrawn after a purge (`renderInboxBadge`, search `_run`) |
| notifications | an already-shown OS notification cannot be taken back |
| status line "⏱ left" | `expTag` ticker updates every second (`app.js:19129-19144`) |
| DB row / storage object | **not** touched by the client (see §5–§8) |

### 4.4 Late or re-loaded messages

Expired rows are never inserted: on every reload, `rowExp`+`expGoneOnArrival` drop them at admission.
Therefore the client does not need to persist expiries; the signed payload is the durable source. The only
persisted expiry copies are the saved-messages `x` and the view-once local "opened" ledger
(`hive-vof-opened`, §7).

---

## 5. Database A — `expires_at`, `hive_sweep`, `hive_post2` (`setup-disappearing.sql`)

The file header (`setup-disappearing.sql:1-22`) and README (`571-585`) state the contract: without it the
app still hides messages on every screen (the expiry travels in the signed payload), but the ciphertext
stays in the table. With it: physical deletion.

Run order: **after** `setup.sql` and `setup-hardening.sql` (and `setup-servers.sql` if protected servers
are used). Safe to re-run; it only adds the column/index/trigger and replaces its own functions.
`setup-hardening.sql` must not be re-run after it (it revokes the `expires_at` column grant and the app
then treats disappearing as "not set up" — `data-model.md` §10).

### 5.1 Schema delta

```sql
-- (a) the column
alter table public.messages add column if not exists expires_at timestamptz;

-- add expires_at to the column-level INSERT grant (setup-hardening.sql is column-level:
-- (server, room, iv, ct)); id and created_at stay the database's own
grant insert (expires_at) on public.messages to anon;
```

### 5.2 Bounds: trigger `public.hive_expiry_check()`

```sql
create or replace function public.hive_expiry_check()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.expires_at is not null
     and (new.expires_at <= pg_catalog.now()
          or new.expires_at > pg_catalog.now() + interval '30 days 5 minutes') then
    raise exception 'A disappearing message must expire in the future and at most 30 days from now.'
      using errcode = 'P0001', hint = 'hive-expiry';
  end if;
  return new;
end;
$$;
revoke all on function public.hive_expiry_check() from public, anon, authenticated;

drop trigger if exists hive_expiry_check on public.messages;
create trigger hive_expiry_check
  before insert or update of expires_at on public.messages
  for each row execute function public.hive_expiry_check();
```

* A **trigger, not a CHECK**, deliberately: a restored backup containing already-expired-but-unswept rows
  must still load.
* The `+5 minutes` headroom lets the client's 30-day `send later` limit plus skew pass.
* NULL expiries pass untouched (every older row, every older client, settings rows).

### 5.3 Sweep `public.hive_sweep()`

```sql
create or replace function public.hive_sweep()
returns json
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  n int;
begin
  delete from public.messages
   where id in (select x.id from public.messages x
                 where x.expires_at < pg_catalog.now()
                 order by x.expires_at
                 limit 1000
                 for update skip locked);
  get diagnostics n = row_count;
  return json_build_object('deleted', n, 'more', n >= 1000);
end;
$$;
```

* Deletes **at most 1000** expired rows, oldest expiry first; rows locked by another sweeper are skipped
  rather than waited for, so many clients calling concurrently is harmless.
* Returns `{"deleted": <int>, "more": <bool>}`; `more = n >= 1000` (conservative — call again).
* `grant execute … to anon` after `revoke all` (`setup-disappearing.sql:120-123`). Anyone may call it: it
  only removes rows whose own `expires_at` passed, so it leaks nothing.
* Partial index for it:

```sql
create index if not exists messages_expires_at_idx
  on public.messages (expires_at) where expires_at is not null;
```

### 5.4 Protected servers: `public.hive_post2(...)`

```sql
create or replace function public.hive_post2(p_server text, p_room text, p_iv text, p_ct text, p_token text,
                                             p_expires_at timestamptz default null)
returns json
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  r json;
begin
  if p_expires_at is not null
     and (p_expires_at <= pg_catalog.now()
          or p_expires_at > pg_catalog.now() + interval '30 days 5 minutes') then
    raise exception 'A disappearing message must expire in the future and at most 30 days from now.'
      using errcode = 'P0001', hint = 'hive-expiry';
  end if;
  r := public.hive_post(p_server, p_room, p_iv, p_ct, p_token);
  if p_expires_at is not null then
    update public.messages set expires_at = p_expires_at where id = (r ->> 'id')::bigint;
  end if;
  return r;
end;
$$;
```

* `hive_post` (`setup-servers.sql:138-187`) stays byte-identical so older apps keep working and re-running
  `setup-servers.sql` later cannot create a clashing second version.
* Same tokens, same checks, same flood brake as `hive_post`; returns `{id, created_at}`.
* The sender's **client** decides the expiry; the DB validates the window (and repeats it in the trigger).
* The `UPDATE` needs no privilege for the caller: `hive_post2` is `security definer` (runs as the table
  owner), and `anon` is only granted `EXECUTE` on the function (`setup-disappearing.sql:120-123`).

### 5.5 Client path that writes `expires_at`

1. `sendEvent`/`sendThreadEvent` sign the body (which contains `exp`), then `sendSealed` extracts
   `exp` (`app.js:4109-4110`).
2. Sends go through the wrapper installed in `addServer` (`app.js:2555-2558`):
   `s.conn.send = (room, iv, ct, exp) => postRow(s, room, iv, ct, null, exp)`.
3. `postRow` (`app.js:4084-4090`):
   * unprotected server and no token → `s.rawSend(...)` → `withExpiry(exp, insert)` around the direct
     PostgREST insert (`supabaseConn.send` `app.js:813-822`; row object gets
     `expires_at: new Date(x).toISOString()` when `x != null`);
   * otherwise it needs the write token and calls `withExpiry(exp, x => x == null
     ? serverRpc("hive_post", args) : disRpc("hive_post2", {...args, p_expires_at: ISO(x)}))`.
4. `withExpiry(exp, insert)` (`app.js:18947-18955`):
   * `exp == null` or `DIS.sql === false` → `insert(null)` (no column);
   * success → `DIS.sql = true`;
   * error classified by `disMissing` (`app.js:18927-18928`: codes `PGRST202/PGRST204/42883/42703` or a
     message matching `/expires_at|hive_post2|hive_sweep|could not find the function|permission denied for
     (table|column)/i`) → `disNoSql()` + retry **without** expiry;
   * error with `hint === "hive-expiry"` (DB refused the time) → warn to console + retry without expiry
     (the payload still enforces it on every client);
   * any other error → rethrow (send fails and shows "Couldn't send").
5. `disNoSql` (`app.js:18930-18934`) sets `DIS.sql = false`, logs once, and `disNote`
   (`app.js:18936-18944`) shows a **once-per-browser** toast to someone who can act (server admin /
   `Manage channels` in a secured server): "Run setup-disappearing.sql so expired messages are also
   deleted from the database. Until then they are only hidden."
6. Demo mode: `demoInsert` (`app.js:871-893`) validates the same window and throws
   `{code:"P0001", hint:"hive-expiry"}`; `demoDisMissing` (`hive-demo-nodis` in localStorage) simulates
   the missing column; `demoServerRpc` (`app.js:4967-4986`) implements `hive_sweep`/`hive_post2` and
   `demoSweep` (`app.js:18966-18976`) deletes expired demo rows. **A Rust production client does not need
   demo mode**, but the demo flags are useful acceptance scenarios for "SQL not installed".

### 5.6 Client sweep driver (`hiveSweep`, `app.js:18979-18997`)

```
SWEEP_EVERY = DEMO ? 30s : 10*60s ; SWEEP_KEY = "hive-sweep-at"
hiveSweep(force=false):
  if !force && DIS.sql === false: return 0           # don't ask again this session
  if !force && Date.now() - lastLocalStorageRun < SWEEP_EVERY - 2000: return 0   # once per browser, all tabs
  localStorage[SWEEP_KEY] = now
  total = 0
  for i in 0..9:                                     # up to 10 pages per pass
     r = await disRpc("hive_sweep", {});  DIS.sql = true
     total += r.deleted;  if !r.more: break
  return total

setTimeout(() => { hiveSweep(); setInterval(hiveSweep, SWEEP_EVERY); }, 4000)
```

`voFlush` schedules an extra `hiveSweep(true)` ~2.5 s after each early-expiry `until` (§6.7). `disRpc`
(`app.js:18958-18963`) is a thin `supabase.rpc(fn,args)` wrapper that maps PostgREST errors to
`Error{code,hint}`.

### 5.7 Optional pg_cron (`setup-disappearing.sql:129-137`)

```sql
-- select cron.schedule('hive-sweep', '*/5 * * * *', $$
--   do $do$ begin
--     for i in 1..20 loop exit when not (public.hive_sweep() ->> 'more')::boolean; end loop;
--   end $do$;
-- $$);
-- select cron.unschedule('hive-sweep');
```

Without it, rows are deleted the next time anyone opens Hive.

### 5.8 What the database (and anyone with the public key) learns

Which rows disappear and when (`expires_at` is plaintext), so which messages were disappearing and with
what timer; plus row counts, timing and ciphertext sizes. It cannot read content. Rows can sit past their
time until the next sweep, and database backups keep whatever was in them (`README.md:579-585`).

---

## 6. Database B — `hive_expire_early` / `hive_expire_early_p` (`setup-viewonce.sql`)

Purpose (`setup-viewonce.sql:1-28`): once everybody who must see a view-once message has seen it, bring
the `expires_at` of the message **and everything tied to it** forward, so the next sweep deletes them
instead of waiting for the 1/7-day fallback. It only ever **shortens** an existing expiry.

Run order: after `setup-servers.sql` and `setup-disappearing.sql`. Safe to re-run.

### 6.1 Signatures

```sql
-- unprotected servers: no token
create or replace function public.hive_expire_early(p_ids bigint[], p_until timestamptz)
returns json
language plpgsql volatile security definer set search_path = ''
as $$
declare n int; v_until timestamptz;
begin
  if p_ids is null or p_until is null then
    raise exception 'Bad call: message ids and a time are needed.';
  end if;
  if pg_catalog.cardinality(p_ids) > 200 then
    raise exception 'At most 200 message ids per call.';
  end if;
  v_until := greatest(p_until, pg_catalog.now() + interval '1 second');
  update public.messages m
     set expires_at = v_until
   where m.id = any (p_ids)
     and m.expires_at is not null
     and m.expires_at > v_until
     and public.hive__open(m.server);          -- NOT a protected server (setup-servers.sql:115-118)
  get diagnostics n = row_count;
  return json_build_object('updated', n);
end;
$$;
```

```sql
-- one protected server: its write token (the same token hive_post checks)
create or replace function public.hive_expire_early_p(p_server text, p_token text,
                                                     p_ids bigint[], p_until timestamptz)
returns json
language plpgsql volatile security definer set search_path = ''
as $$
declare v public.hive_servers; n int; v_until timestamptz;
begin
  perform public.hive__hex64(p_server, 'server id');
  if p_ids is null or p_until is null then
    raise exception 'Bad call: message ids and a time are needed.';
  end if;
  if pg_catalog.cardinality(p_ids) > 200 then
    raise exception 'At most 200 message ids per call.';
  end if;
  select * into v from public.hive_servers where id = p_server;
  if not found then raise exception 'This server isn''t protected (or doesn''t exist).'; end if;
  if v.deleted_at is not null then raise exception 'This server was deleted by its owner.'; end if;
  if public.hive__h(p_token) <> v.write_hash then
    raise exception 'The server key changed, or you are no longer in this server.'
      using errcode = 'P0001', hint = 'hive-stale';
  end if;
  v_until := greatest(p_until, pg_catalog.now() + interval '1 second');
  update public.messages m
     set expires_at = v_until
   where m.id = any (p_ids)
     and m.server = p_server
     and m.expires_at is not null
     and m.expires_at > v_until;
  get diagnostics n = row_count;
  return json_build_object('updated', n);
end;
$$;
```

Grants: both `revoke all … from public, anon, authenticated; grant execute … to anon`
(`setup-viewonce.sql:101-106`), then `notify pgrst, 'reload schema'`.

### 6.2 Guard table

| Guard | `hive_expire_early` | `hive_expire_early_p` |
|---|---|---|
| null ids / null time | error "Bad call: message ids and a time are needed." | same (after server-id format check) |
| >200 ids (`cardinality`) | error "At most 200 message ids per call." | same |
| never touches a row without `expires_at` | yes (`m.expires_at is not null`) | yes |
| never extends | `m.expires_at > v_until` only | same |
| never in the past | `v_until = greatest(p_until, now()+1s)` | same |
| server scope | only servers not in `hive_servers` (`hive__open`) | only `m.server = p_server` |
| deleted server | n/a (a deleted protected server still has a `hive_servers` row, so its rows are **not** expirable through the unprotected function) | error "This server was deleted by its owner." |
| auth | none (accepted risk, §6.8) | current **write token** hash (`hive-stale` on mismatch) |
| return | `{"updated": n}` | same |

### 6.3 Which row ids the client asks for (`voAsk`, `app.js:19823-19845`)

For message `m` in box `box`, when the conditions in §6.6 hold:

1. `[m.id, ...m.fxRows]` — the message and every edit/reaction row that targets it
   (`fxRows` is capped at 400 per message, `applyFx` `app.js:9210`).
2. `box.pins.get(m.id).rid` — the pin row for it, if any.
3. For a **top-level** message with a thread: the thread start row (`t.startRow`), all of that thread's
   non-local message rows and their `fxRows`, and every seen row id that named messages in the thread
   (`t.box.seenRows.keys()`).
4. Seen rows in the channel/thread box that **only named finished messages**: a seen row is added when
   every id it named is either already due (`VO.due`) or in `goneIds`; its time is the latest due among
   them (fallback `until`).
5. Ids are validated client-side (`/^\d{1,18}$/`, numeric) before queueing; `VO.asked` dedupes per
   `"<server id>|<message id>"` and `"<server id>|r<seen row id>"`, while `VO.due` remembers the time for
   the seen-row sweep above.

### 6.4 Batching and calls (`voQueue`/`voFlush`/`voRpc`, `app.js:19846-19878`)

* `voQueue(server, ids, until)`: groups per server, **time bucket**
  `k = ceil(max(until, nowSrv()+2000)/1000)*1000` (close times share a call), adds numeric ids to a
  `Set`, and schedules one `voFlush` in **800 ms** (debounce).
* `voFlush`: per server, per bucket, sends ids in chunks of **200** with
  `p_until = ISO(max(until, nowSrv()+1500))`; on success marks `VO.sql = true` and remembers the bucket
  time; on other errors logs `hive_expire_early: …` and continues; on a missing-function error calls
  `voNoSql()` and drops the rest.
* After the calls, one `hiveSweep(true)` is scheduled per bucket at `bucket_time - nowSrv() + 2500 ms`.
* `voRpc` (`app.js:19873-19877`): `args = {p_ids, p_until: new Date(until).toISOString()}`;
  protected server (`gated(s)`) → `withWrite(s, token => disRpc("hive_expire_early_p",
  {p_server: s.pid, p_token: token, ...args}))` (stale-token retry ≤2, `withWrite`
  `app.js:4122-4127`); otherwise `disRpc("hive_expire_early", args)`.
* `voMissing` (`app.js:19878`): `PGRST202`/`42883` or message matching
  `/could not find the function|hive_expire_early/i` — i.e. `setup-viewonce.sql` not installed.
  `voNoSql` (`app.js:19880-19884`) sets `VO.sql = false`, warns once, and `voNote` shows a once-per-browser
  toast to a manager: "Run setup-viewonce.sql so seen view-once messages are deleted from the database
  right away. Until then they are hidden, and deleted at their fallback time."
* If `VO.sql === false`, `voAsk` still records `asked`/`due` but does not queue RPCs (they would fail);
  the app keeps hiding messages correctly, and the payload fallback governs actual deletion.

### 6.5 Exact REST payloads

Unprotected (PostgREST RPC; no token):

```json
POST /rest/v1/rpc/hive_expire_early
{ "p_ids": [12345, 12346, 12401], "p_until": "2026-12-11T13:02:31.000Z" }
→ { "updated": 3 }
```

Protected:

```json
POST /rest/v1/rpc/hive_expire_early_p
{ "p_server": "<64 hex pid>", "p_token": "<64 hex write token>",
  "p_ids": [12345, 12346], "p_until": "2026-12-11T13:02:31.000Z" }
→ { "updated": 2 }
```

### 6.6 When the client asks (conditions in `voCheck`, `app.js:19751-19764`)

```
st = voState(server, box, m)          # who saw / who must see (see §7.4)
gr = m.vo.grace * 1000
due = st.all ? st.all + gr : 0
if st.mine and !m.vf and (!due or st.mine + gr < due): due = st.mine + gr
m.exp = (due and (!m.exp0 or due < m.exp0)) ? due : (m.exp0 or 0)
if m.exp changed: expTrack(m.exp)
if st.all and (m.s == me or st.all == st.by.get(me)) and not VO.asked.has(server|m.id):
    voAsk(server, box, m, st.all + gr)
```

So the DB shortening is asked by **the sender's app** or by **the app of the member whose seen row completed
the set** (the last viewer). Both may ask; the function is idempotent (`updated` may be 0 for the second).
If neither app observes the completing seen row while online, the row is deleted at the payload fallback
time by the normal sweep. `seen` rows are the durable medium: after a reload, `voCheck` recomputes the
shorter `exp` from the loaded seen rows (they are loaded in the same room, normally within the 200-row
history window); `exp0` stays the payload fallback as the upper bound.

### 6.7 Edge cases

* `p_until` in the past → DB clamps to `now()+1 s`; the client already sends `>= now+1.5 s` and buckets up.
* `updated: 0` is fine: a concurrent client already moved it further earlier.
* If the target row's `expires_at` is NULL (e.g. SQL was missing when the message was posted), the row is
  never early-deleted; clients still hide it, and there is no DB deletion at all.
* The function only updates `messages`; storage files are never deleted (limitation L2, §9).
* `seen` rows whose own `expires_at` was moved earlier are swept with the message; a seen row that names a
  mix of finished and unfinished messages is left alone until the last named message finishes.
* Asked ids are capped 200 per call; `voAsk` may build far more (thread contents), which the flush chunks —
  but `VO.asked` is set before queueing, so a chunk-level failure after the first chunks is not retried
  automatically (warn only). Accepted.
* Demo mode mirrors both functions (`app.js:4990-5012`; flag `hive-demo-novo`), including the
  "unprotected server" filter and the "only earlier" condition.

### 6.8 Accepted risk (documented)

Unprotected servers need no token (like everything else there), so **anyone with the public key could
make a disappearing row of an unprotected server vanish early** — not read or change it. This is accepted
because those rows were going to disappear anyway; protect the server if it matters
(`README.md:684`, `setup-viewonce.sql:21-24`). On protected servers the write token is required; a kicked
member's stale token fails with `hive-stale`.

---

## 7. View-once mode ("disappear after seen")

Comment block: `app.js:19675-19702`. User-facing rules: `README.md:670-693`.

### 7.1 Setting shape, values, replay

```json
{ "k": "server-setting", "key": "viewonce", "value": "on",
  "grace": 30, "max": 86400, "s": "<uid>", "n": "Name",
  "v": 2, "nc": "…", "ts": 1765283000000, "pk": "…", "sig": "…" }
```

* `value`: `"on"` | `"off"`. When `"on"`, `grace` and `max` are seconds.
* Allowed: `VO_GRACE = [10, 30, 60, 300]`; `VO_MAX = [86400, 604800]` (1 day, 7 days; demo adds
  `VO_MAX_DEMO = 60`). Defaults `VO_DEF = {grace: 30, max: 86400}` (`app.js:19703-19709`).
* Normalization `voNorm(m)` (`app.js:19709`): invalid/missing values fall back to defaults; no error.
  A malformed event is therefore still applied with defaults — a Rust client must match this
  leniency (or ignore unknown values entirely; but the upstream replay repairs, so match).
* Authorized as a normal settings event through `authorize` → `META_NEED["server-setting"] =
  P.MANAGE_SERVER` (`app.js:2805`, `3041`); in a **server nobody owns**, `server-setting` is not in
  `LOCKED_KINDS`, so anyone may set it under the legacy rules (an unsigned event passes too;
  `app.js:3008-3014`, README:672). Audit line:
  "turned on view-once mode (gone 30 seconds after everyone saw it, at the latest after 1 day)"
  (`describeMeta` `app.js:3501-3504`).
* Applied by `applyMeta` → `applyServerSetting` (`app.js:2694-2696`, `13896-13906`) → `voSet`:
  `s.vo = value === "on" ? voNorm(m) : null; s.voLog.push({id: s.metaApplied || 0, cfg: s.vo})`
  (`app.js:19716-19720`). Latest wins for the live setting; the **log keeps the history**.
* `voAt(s, rowId)` (`app.js:19721-19725`) returns the config whose settings row id is **strictly lower**
  than the message row id. So a message is view-once if the mode was on **as of its own row**, whatever
  the sender's app knew; turning the mode off only changes new messages; nothing that disappeared comes
  back. `voEver(s)` = the mode was ever on (`app.js:19726`).
* On replay, `rebuildMeta` resets `s.vo = null; s.voLog = []` (`app.js:2955-2958`) and the whole log is
  applied in row order (`applyEntry` sets `metaApplied` to the event's own id before applying, so the
  `voLog` id is exactly that row).
* UI: Server settings → Privacy → View-once mode (`srvViewOnce` `app.js:19926-19956`; nav entry
  `app.js:5423`), DM ⋯ menu `Turn on/off view-once mode` (`dmViewOnce` `app.js:24481-24484`), a 👁 chip
  beside the channel name and in the composer placeholder (`renderTtlHead` `app.js:19182-19196`), receipts
  menu locked (§7.7). Server settings copy explains "who counts" and the fallback.
* Bots: "Manage server settings" bot proposals may ask for it (`PROP_SETTINGS` `app.js:7975`; MCP tool
  description `hive-mcp.mjs:4438-4452`); every app applies the signed event.
* Sender-side computation: every message sent while `s.vo` is on gets
  `exp = min(…, base + vo.max*1000)` in `outExp` (`app.js:19011`). Receiver-side fallback for older apps:
  `rowExp` applies `voAt(row id).max` to `created_at + max` (`app.js:19043-19044`).
* Message model: `msg.vo = voAt(row id)`, `msg.vch = channel id`, `msg.exp0 = exp` (`app.js:9321-9322`;
  thread `13266-13271`). Any message arriving with a known `exp` is a view-once candidate iff `vo`
  non-null.

### 7.2 Who has to see it (`voNeed`, `app.js:19729-19740`)

```
for every roster member r (server.g.roster):
  skip if r.left                                  # left/kicked → not needed
  skip if r.uid == m.s                            # the sender never counts
  skip if m.ls and r.uid == m.ls                  # legacy sender id (unsigned pre-signing messages)
  skip if g.bans.has(r.uid)
  skip if g.moved.has(r.uid)                      # replaced by a rekey
  skip if r.joinedId and r.joinedId > Number(m.id)  # joined after the message was sent
  skip if !canSee(server, chId, r.uid)            # needs View channel now (private channels: access)
  skip if m.vf and isBotUid(server, r.uid)        # view-once attachments: bots cannot open them
  include r.uid
```

* `canSee(s, chId, uid)` = `permsIn(g, uid, chId, Date.now()) & VIEW_CHANNEL`, or true in a server
  nobody owns (`app.js:5871-5874`). **Judged now**, not as of the message row, and the whole box is
  re-checked after any settings change (`voRecheck`, `govChanged` `app.js:3592`).
* Needs **at least one** member; with zero needed members only the fallback applies ("a server with only
  you in it has nobody to see your messages: they go at the fallback time", README:690).
* Bots are excluded only for view-once **attachments** (they have no way to open them); for ordinary
  view-once messages a bot member counts if it is in the roster.
* MCP mirror: `voDue` in `mcp/hive-mcp.mjs:2383-2392` implements the same filter (it does check bans,
  kicks, `moved`, `joinedId` and `VIEW_CHANNEL`; the README statement "The MCP server doesn't know bans,
  kicks or channel access" (README:693) is **stale** for this code — treat it as a docs drift note, not a
  rule to copy).

### 7.3 When it disappears (formula)

`voState` (`app.js:19743-19749`) computes, from the per-message seen map
(`box.seenBy`, or `box.openBy` for `vf`):

```js
need = voNeed(s, m, m.vch)                    // array of uids
by   = Map<uid, first-seen ms>                 // first time counts
all  = need.length ? (all need uids have by ? max(by over need) : null) : null
mine = m.s !== s.me ? (by.get(s.me) || 0) : 0 // when I saw someone else's message
```

`voCheck` (`app.js:19751-19764`) then:

| Branch | `due` | Display (`voLine` §7.6) |
|---|---|---|
| everyone needed has seen | `all + grace*1000` | "Seen by everyone · disappears in …" |
| I saw it earlier (not `vf`) and others haven't | `min(due, mine + grace*1000)` — local only, all my devices because my seen row is shared | "You saw it · disappears for you in …" |
| need empty | none → fallback `exp0` | "View-once · nobody else can see it yet · disappears in …" |
| me = sender, not all seen | fallback `exp0` | "Not seen yet · gone at the latest in …" |
| me = another viewer, not seen | fallback `exp0` | "View-once · disappears after it's seen · at the latest in …" |
| partial | none → fallback (plus "waiting for …" text) | "Seen by X · waiting for Y · gone at the latest in …" |

Final rule: `m.exp = min(computed due, m.exp0)` — **never later than the payload fallback**; `expTrack`
is called on change. A message might be hidden on one viewer's screens before it is hidden for others,
by design; the DB row is only shortened once **all** needed members saw it (§6.6).

### 7.4 Seen rows: shape, validation, storage

Sent by `voSeenFlush` (`app.js:19810-19820`) / `vofMarkOpened` (§8); received by `voSeenRow`
(`app.js:19782-19800`):

```json
{ "k": "seen", "ids": [12401, 12402, 12403], "exp": 1765369400000,
  "o": 1,                                  // only for a view-once attachment "opened" row
  "s": "<uid>", "n": "Name", "v": 2, "nc": "…", "ts": 1765283000000, "pk": "…", "sig": "…" }
```

* **Room**: the channel's room, or the thread's room (`sendThreadEvent` for thread messages).
* **`ids`**: at most **200** message row ids, as decimal strings/numbers; each must be 1-18 digits,
  numeric, and **strictly lower than the seen row's own id** (`Number(id) < rid`) — you cannot claim to
  have seen a future row. Duplicates removed.
* **`exp`**: the latest expiry among the named messages (`Math.max(m.exp0 || 0)`); must be `> now+5 s` or
  the client doesn't send it (`voSeenFlush`).
* **`o: 1`** means "opened a view-once attachment"; otherwise it's a normal seen row. A receiver that
  doesn't know `vf` treats an opened row as a normal seen row (harmless, per the comment
  `app.js:20106`).
* **Gate**: only signed rows count (`verifyRow`), and the generic content gate applies: in a secured
  server the sender must be unbanned and have `VIEW_CHANNEL` at that row; the event needs no permission
  bit (`gateEvent` `app.js:3648-3670`, `need = 0` for `seen`). Unsigned/forged rows are dropped.
* **Storage** (`voSeenRow`):
  * `box.seenRows.set(seenRowId, ids)` — used later to expire seen rows when their messages finish.
  * `box.seenBy` (normal) or `box.openBy` (`o:1`): `msgId -> Map<uid, firstSeenMs>`; the **first** time
    counts (`if (!(by.get(uid) <= at)) by.set(uid, at)`).
  * If the message is loaded, `voCheck`; redraw if its line/countdown changed (`voArrived`-style).
  * Seen rows that arrive before the message (live row while an older page is loaded later) still count;
    when the message arrives, `voArrived` recomputes (`app.js:9339`, `13279-13284`).
* Seen rows are ordinary encrypted rows in `messages`; they take room in history (a page of history holds
  a few fewer messages, `README.md:691`). The database sees that seen rows exist, when and how big, not
  who saw what.
* They are also what feeds the **seen heads** model: `box.seenBy` is read by `seenKnown`
  (`app.js:14395`); but for view-once messages the head line is replaced by `voLine` (`markDelivery`
  returns early for `m.vo`, `app.js:14108`).

### 7.5 Sending seen rows (`scanReads` → `voSeenQueue` → `voSeenFlush`)

* The read-receipt scanner (`scanReads` `app.js:14248-14288`) runs every 2 s and on focus/scroll/visibility
  changes (`wireReceipts` `app.js:14291-14301`).
* `vo` mode is sampled per scan: `focused = document.hasFocus()`; a view-once message from someone else
  that is **on screen** (`.msg` element intersecting the log viewport, `log` visible, not `document.hidden`)
  and not already seen by me is queued. **Only a focused window counts** for view-once; read-acks
  additionally allow a visible-but-unfocused window after a 2 s dwell, but a view-once message gets no
  read ack before its seen row (`app.js:14242-14266`).
* `voSeenQueue(server, box, m, chId, thread)` (`app.js:19801-19809`): dedupe `VO.seenSent` key
  `"<server id>|<message id>"`, accumulate per box, one flush timer **2.5 s** after the first message
  (`VO_SEEN_WAIT = 2500`). One row per channel/thread per wait window.
* `voSeenFlush(box)`:
  * drops messages no longer loaded (`box.byId.get(id) !== m`), drops ones already seen by me, keeps the
    **last 200** (`q.ms.filter(...).slice(-200)`);
  * `exp = max(m.exp0)`; returns if `!ms.length || !(exp > nowSrv()+5000)`;
  * body `{k:"seen", ids:[Number], exp}` + normal sender fields from `sendEvent`/`sendThreadEvent`
    (`signEvent` adds `s/n/v/nc/ts/pk`, `outExp` keeps `min(exp, thread.exp)`);
  * on failure, warns and removes the messages from `VO.seenSent` so they can be queued again.
* The MCP server also posts seen rows — one per channel — for what `hive_read` / `hive_search` /
  `hive_wait_for_messages` return (`mcp/hive-mcp.mjs:2394-2408`, same 200/5 s rules). It does **not**
  call `hive_expire_early`; physical early deletion comes from an app client that observes the completing
  seen row.

### 7.6 Display (`voLine`, `app.js:19897-19923`)

Under each view-once message (only if `m.vo && !m.local && m.vch`):

* icon 👁 + one of the texts listed in §7.3 + remaining time (`fmtIn`);
* `title` tooltip: "View-once: gone 30 seconds after everyone who can see this channel has seen it, at the
  latest 1 day after it was sent." plus "Seen by Bob 12:01, …" / "Not seen yet by Carol, …";
* a 1 s ticker (`voLeftText`) updates every `.vo-left[data-exp]`; the message gets class `vo-fading` in
  its last 3 s when it is due (CSS fade);
* sender sees it even while others are missing; other viewers see "You saw it…";
* the normal delivery line ("✓✓ Delivered") is not drawn for view-once messages (`markDelivery`
  `app.js:14108`), and ordinary seen heads do not sit on them (the 👁 line does the job);
* thread messages have the same line inside the thread pane (`renderThreadMessage` path).
* View-once attachments use the parallel `vofLine` (`app.js:20207-20225`, §8).

### 7.7 Forced read receipts

`receiptsMode(s) = (s.vo || s.receipts === "read") ? "read" : "delivered"` (`app.js:13908`). While
view-once mode is on:

* every member's Hive sends read acks as usual (the mode depends on knowing who saw what);
* the receipts setting is **locked**: menu shows "Locked while view-once mode is on: everyone's reads are
  shown" (`receiptsMenu` `app.js:13909-13922`); the Privacy page radios are disabled with a link to
  View-once mode (`srvReceipts` `app.js:13926-13945`);
* seen heads are drawn for everyone (they are how the app knows who read what);
* toggling view-once calls `refreshDelivery()` (`voSet` `app.js:19719`).

### 7.8 What is disabled or limited for view-once messages

| Surface | Behaviour | Code |
|---|---|---|
| Forward | hidden for `m.vo` | `msgMenuExtras` `app.js:22249-22260` |
| Save message | hidden unless already saved (then only "Remove from saved") | same |
| Remind me | hidden for `m.vo` | same |
| Send later | refused in a view-once server: "Send later is off in this server: view-once mode is on" | `laterCheck` `app.js:19375-19376` |
| Channel export | excludes disappearing **and** view-once messages | `app.js:12503` |
| Plugins / AI context | hidden: `plVisible` rejects `m.exp`, `m.vo`, `m.local`, blocked; AI bridge never gets them | `app.js:26385-26394` |
| Ordinary seen-heads / delivery line | replaced by the 👁 line | `14108`, `14395` |
| Editing | allowed; the edit row inherits the message's `exp` and cannot extend it | `outExp` |
| Reacting / pinning / threads / replies | allowed; their rows/thread go with the message | `outExp` |
| Text search | works while the message is loaded (it is still a message); it vanishes with the message | `expPurge` |
| Screenshots / copies | not preventable (documented) | `README.md:688` |
| Older app versions | ignore the setting; they don't send seen rows (so the fallback applies) and show the message until their `exp` | `README.md:689` |
| MCP/Claude reading | counts as seen (posts a seen row); shows `view_once: true`, `seen_by`, `disappears_at` | `hive-mcp.mjs:2355-2408`, `3691` |

### 7.9 DM and group DMs

The setting exists on every server object, including DMs and groups; the owner (DM creator) or someone
with `Manage server` toggles it from the DM ⋯ menu (`app.js:24467-24470`, `dmViewOnce` `app.js:24481`).
In a 1:1 DM the sender and the other person's "everyone" coincide, so both see "Seen by everyone" /
"You saw it" at the same moment. In a group the sender keeps it until the last member sees it, while each
viewer loses it `grace` after they saw it (README:677).

---

## 8. View-once attachments (`vf`) — expiry integration only

Full file pipeline: [files-attachments.md](files-attachments.md) §8. Here only the expiry/view-once
machinery, because it reuses exactly the same rows and DB functions.

* Payload: `{k:"msg", t, vf:[file refs], exp}` — files travel under `vf` instead of `f`; older clients see
  only the text. Composer toggle sets `payload.vo1 = true`; after upload `vofMove` renames `f` → `vf`
  (`vofOut`/`vofMove` `app.js:20165-20173`). Refused in open/plain channels and with send later; only
  img/video/text-previewable files (no voice/audio/PDF).
* Expiry: `outExp` adds `base + vofMax()*1000` for `body.vo1` (`app.js:19012`); `VOF_MAX = 7 days`,
  demo-shorter `vofMax` (`app.js:20123-20128`). On arrival, `vofMsg` (`app.js:20154-20162`) sets
  `m.vo = {grace: VOF_GRACE (30 s), max: min(7 d, view-once mode's max), vof: true}` and caps
  `m.exp = m.exp0 = min(m.exp, at + max*1000)` — so the channel timer / ⏱ / view-once mode fallback all
  win when earlier.
* Who must open it: `voNeed` minus bots (`isBotUid`, `app.js:19736`). Seen map: `box.openBy`, fed by
  `{k:"seen", ids:[id], exp, o:1}` rows (`vofMarkOpened` `app.js:20228-20237`); the local
  `hive-vof-opened` ledger prevents re-opening after reload (`vofOpened`/`vofKeep` `app.js:20144-20151`);
  the UI card says "Opened" afterwards (`vofCard`).
* It disappears 30 s after the last required opener (`VOF_GRACE`) or at its 7-day fallback, whichever is
  earlier; the same `voAsk`/`hive_expire_early` path brings the DB rows forward.
* Disabled: save/forward/export/search-by-file-name/plugins/MCP attachment fetch; no save/copy/drag/
  context-menu in the viewer; screenshots impossible to stop.
* A view-once attachment whose message is also in a view-once-mode server gets the shorter fallback
  (1 day typically).

---

## 9. Accepted limitations (consolidated)

Documented (README:579-585, 686-693, 704) plus code-visible ones. None of these is a bug to "fix" in a
faithful port; each should become an explicit note/tooltip/test in a Rust client.

| # | Limitation | Scope | Why accepted |
|---|---|---|---|
| L1 | Screenshots, photos of the screen, copied text, already-shown notifications cannot be prevented | both | Client-side privacy only |
| L2 | Attachments stay in the storage bucket forever; SQL cannot delete Storage objects. The row's deletion loses the only path/IV, so nobody can find them again without a copy of the message | both | Bucket is insert-only with public read; no delete credential |
| L3 | `expires_at` is plaintext metadata: which rows disappear and when (and seen-row existence) is visible to the DB / public key | both | Needed for the sweep to work at all |
| L4 | Rows can outlive their time until the next sweep (10 min without pg_cron), and DB backups keep them | both | Bounded-work sweep, no server always online |
| L5 | Old app versions show disappearing messages until updated; their own messages in a timed channel are hidden by new apps but not deleted from the DB | disappearing | Compatibility; no key to rewrite their payloads |
| L6 | Anyone with the public key can make a disappearing row of an **unprotected** server vanish early (not read/change) | both | Accepted risk; protect the server if it matters |
| L7 | A modified member client can claim "seen" for itself for messages it didn't read (its signed seen row), making them vanish earlier for everyone; it cannot claim another uid | view-once | "Seen" is an honest-client truth; a signed claim cannot be disproven |
| L8 | "Gone for me after I saw it" is a local shortening of `exp`; the payload and DB keep the fallback until everyone sees it | view-once | By design (each viewer's view) |
| L9 | Seen rows consume history slots; a page holds fewer messages | view-once | Simple durable protocol |
| L10 | If a member never sees it (away, older client, never opens the server), it goes at the fallback (`max`); a server with only the sender has nobody to see it | view-once | Fallback exists precisely for this |
| L11 | The MCP server's view of "who must see" mirrors the app rule (`hive-mcp.mjs:2383-2392`), but README:693 still says it doesn't know bans/kicks/access — docs drift, verified code checks them | view-once | Documentation issue only |
| L12 | `hive_expire_early`'s "all seen" decision and `hive_sweep` run in clients; if no client observes the completing seen row online, rows are deleted at the fallback | both | No server-side scheduler by default |
| L13 | The signed `exp` is trusted without an upper bound on receive: a modified sender can ask clients to hide after >30 days; the DB refuses the `expires_at` column (insert still succeeds without it) | disappearing | Cannot verify without breaking compatibility; recipients only hide |
| L14 | `exp` and `expires_at` can disagree (modified client, missing SQL, early-expiry); clients obey `exp`; deletion obeys `expires_at` | both | Deliberate separation (§0) |
| L15 | Restoring a backup can resurrect already-hidden rows for a client that reloads before the next sweep; they are hidden client-side but are in the table | both | Trigger deliberately allows past `expires_at` on restore |

---

## 10. Gaps, decisions and testable edge cases for a Rust client

These are places where the JavaScript is the only authority and where a reimplementation could silently
diverge. Each maps to a checklist item below.

1. **`exp` is `i64` ms**, always on the database clock. Estimate a clock offset the same way
   (`created_at` of an inserted row vs local time; ignore small/large offsets) or store times as
   `DateTime<Utc>` and compare. Do not use `SystemTime::now()` directly for comparisons.
2. **Do not select `expires_at`** when reading rows; the upstream contract is that the column is
   write-only (`ROW_COLS`). If you ever want it for debugging, keep it out of the message model.
3. **No server-side bound on received `exp`** — accept any finite signed positive value; don't reject
   "too far in the future" or "in the past" (past means immediately gone and is valid).
4. **`exp` must be present in the signed canonical JSON** — serialize it as a JSON number (`i64`; 2026-era
   ms values are ~1.8e12, far inside JS's 2^53 safe-integer range, so no precision loss) and include it in
   `canon` before signing. Rounding: JS `Math.round` to integer.
5. **Timer implementation**: one timer to the earliest `exp` + 30 ms is sufficient; do not scan every
   second. Re-arm on any change. Clamp to platform max sleep.
6. **Purge order matters for UI**: remove from indexes before/with the row, mark the id gone (reply
   lines, seen-row bookkeeping), cancel compose replies, close a disappeared thread.
7. **Reload** must drop expired rows at admission, before unread/notify/ack (the "never existed" rule).
8. **`rex`** must be carried on replies and checked when the referenced message disappears; it survives
   reloads because it is signed in the payload.
9. **Send-later interplay**: base times from `at`; enforce `at+timer <= now+30 d` before posting;
   drop scheduled messages whose `exp` passed before landing.
10. **Channel timer as-of-row** requires a settings replay keyed by row id (or at least the history of
    `channel-settings` events). Same machinery as view-once `voAt`.
11. **Ordering traps**: `send later` row ids are older than their display time (seen heads don't sit on
    them); `seen` rows must name only lower ids; first seen time wins.
12. **DB optionality**: implement `withExpiry`-equivalent fallback exactly (missing column/function and
    `hive-expiry` hint → retry without expiry; other errors propagate). Surface a one-time admin note.
13. **Sweep on start + interval + cross-process dedupe** (upstream uses localStorage; a desktop client can
    use a once-per-10-minutes timer + call on startup; don't parallelize sweeps unnecessarily — the SQL is
    safe but chatty).
14. **Early-expiry id set** must include fx rows/pin/thread/seen rows (§6.3); asking only for the message
    leaves orphan rows until their own fallback (and seen rows can outlive the message).
15. **`hive_expire_early` is idempotent and safe to skip**; never fail a send because of it.
16. **Protected vs unprotected**: choose `_p` + write token exactly when the server is protected
    (`gated`), with the stale-token retry; never send a token for an unprotected server.
17. **View-once setting replay**: keep `(settings_row_id, Option<cfg>)` history and resolve per message
    row id with `<`; default-on-invalid normalization; latest wins for the live setting; reset on replay.
18. **Who-counts rule**: replicate the exclusions exactly (sender, legacy `m.ls`, left/kicked, banned,
    rekey-moved, joined-after, no channel access, bots for `vf`), judged now; recompute on member/settings
    changes. "Needs at least one" → fallback-only.
19. **Seen rows**: validate ids (≤200, numeric, < own row id, dedupe), first-time-wins, store per box; only
    signed rows accepted; update `exp` and redraw.
20. **Seen batching**: 2.5 s window per channel/thread, ≤200 ids, `exp` = max named `exp0`, 5 s guard,
    dedupe/inflight set, retry on send failure; one row per window.
21. **Only focused-screen messages count as seen** (view-once); don't count background tabs.
22. **`exp` shortening is local-only**; DB shortening only on all-seen and only via §6.6 conditions.
23. **Fallback for reload**: `exp0` is recomputed from the payload; seen rows loaded from the room are the
    only way to recover the shorter `exp`. If seen rows aren't in the loaded window, show the fallback.
24. **Force receipts read** while on; lock the setting; surface the lock.
25. **Disable** save/forward/send-later for view-once; exclude expired/view-once from exports, plugin
    visibility and AI context.
26. **Do not delete storage files** and don't promise otherwise; tell the user (limitations L2).
27. **Demo mode flags** (`hive-demo-nodis`, `hive-demo-novo`, shortened timers) are test scaffolding, not
    product behaviour; reproduce them only in tests if useful.
28. Acceptance scenarios to unit-test: signed exp overrides local channel change; older message in timed
    channel gets `created_at+ttl`; message due at send rejected; edit cannot extend; view-once per-viewer
    vs all-seen; last viewer asks early; sender asks early; seen row with future id ignored; seen row with
    200+ ids; channel timer 7 days + `/disappear 1 min` → 1 min; scheduled message exp base `at`;
    sweep fallback when SQL missing; protected early-expiry with stale token.

---

## 11. Implement in Rust — numbered checklist

Dependency order. "Wire" = exact upstream JSON/SQL compatibility required; "behaviour" = visible rule.
Suggested homes in the existing `clients/rust/hive-core` layout are named in parentheses, not mandatory.
Sizes: **S** ≤ ~100 lines, **M** ~100-400, **L** > 400.

### A. Time and model (foundation)

1. **(S)** Add a database-clock abstraction: `now_srv() -> i64` and `clock_offset: AtomicI64` (±7 day
filter, ignore <2 s), with helpers `fmt_left_short`, `fmt_in`, `fmt_ttl` matching `fmtLeftShort`/`fmtIn`/
`fmtTtl` (`app.js:18904-18923`) (`expiry.rs` or `time.rs`). Wire: none.
2. **(S)** Extend the message model (`model.rs`/`state.rs`): `exp: i64`, `exp0: i64`, `rex: i64`,
`vo: Option<ViewOnceCfg>`, `vch: ChannelId`, `th: Option<ThreadId>`, `gone flag`; thread `exp`,
`gone`, `start_row`; saved-entry `x`; box `seen_by: HashMap<MsgId, HashMap<Uid, i64>>`,
`open_by`, `seen_rows: HashMap<RowId, Vec<MsgId>>`. Never include `expires_at` in the read `Row`.
3. **(S)** Add an insert row type: `{server, room, iv, ct, expires_at: Option<DateTime<Utc>>}` and make
`ROW_COLS` stay `id,server,room,iv,ct,created_at` (`rest.rs`).
4. **(S)** JSON number discipline: `exp`/`rex`/`at` as `i64` ms, signed canonical JSON (`canon.rs`), and
serde skips absent fields so an absent `exp` stays absent (never `0`) — older clients and the DB treat the
two differently.

### B. Outgoing `exp`

5. **(M)** Implement `exp_field(v) = v > 0 && finite ? round(v) : 0`; `later_base(body) = at if at > now
else now`.
6. **(M)** Implement channel settings replay `chan_ttl(server, ch_id)` and `chan_ttl_at(row_id)` (channel
timer as of a row) from the settings log, with row ids; apply `ttlOk` allowed set (including the demo value
only if demo is implemented).
7. **(M)** Implement `out_exp(server, ch, thread, body)` exactly per §2.2: per-kind min rules, event-with-
`ref` inherits target, `seen`/`issue-archive` special cases, thread min, remove/readd field, throw when
`x <= now+1000`. Unit-test each kind.
8. **(S)** Add per-message timer state for composers: `next_expiry{main, thread}` seconds, one-shot reset
after send; `/disappear` parser (regex + units + 60 s..7 d), and set `payload.exp = later_base + sec*1000`.
9. **(S)** Threads: thread start event inherits parent `exp`; `t.exp = min(start_exp, parent_exp)`; all
thread messages get `min(…, t.exp)`.
10. **(S)** Send-later: exp base `at`, `later_check(at+timer <= now+30 d)`, drop on landing if due,
recompute on repost. Carry `rex` on replies (`payload.rex = target.exp`).
11. **(S)** Forwarding: copy `exp` into the forwarded payload; exporting must skip any message with `exp`
or `vo`.

### C. Incoming admission and hiding

12. **(M)** Implement `row_exp(row, payload, ch, thread)` per §2.3: signed `exp`, channel timer as of the
row (`auth_at(row_id)`) from `created_at` (or `at` if later), view-once fallback as of the row, thread min.
13. **(S)** Implement `exp_gone_on_arrival`: due message → mark id gone and drop before any state/notify/
ack; event whose `ref` is gone → drop.
14. **(M)** Implement the single-timer purge engine per §4.2: earliest exp +30 ms; scan all boxes/threads/
pins/saved; remove rows and indexes, mark gone, drop pins; mark threads gone when own exp due or parent
gone; record effect list; re-render/close thread/cancel compose/inbox/search. Include the render guard for
a row whose exp just passed.
15. **(S)** `exp_tag` countdown (1 s tick) and reply-line "disappeared" handling; one-time re-render when
`rex` passes.
16. **(S)** Saved-message `x` expiry and local purge even when the channel is unloaded.
17. **(S)** Plugin/AI visibility: never expose `m.exp`/`m.vo`/`m.local`/blocked to plugins or AI context;
keep exports free of disappearing/view-once messages.

### D. Database side A: expires_at / sweep

18. **(S)** Ship `setup-disappearing.sql` unchanged (or an equivalent migration) with all five objects:
column + `grant insert (expires_at)`, trigger/function with `hive-expiry` hint, partial index,
`hive_sweep()`, `hive_post2(...)`; keep the `notify pgrst` and the commented pg_cron block. Verify with
`data-model.md` §4.3.
19. **(S)** Implement `with_expiry(exp, insert)` exactly: null/known-missing → insert without; success →
mark SQL present; missing errors (codes + regex) → mark missing + retry without + one-time admin note;
`hive-expiry` hint → retry without + warn; other errors propagate.
20. **(S)** Implement `post_row` routing: unprotected → direct insert with `expires_at` when present;
protected → `hive_post2` when `exp` present else `hive_post`; map errors and retry stale tokens as the
existing protected-server path. Never send `expires_at` to a protected server's direct insert.
21. **(M)** Implement the sweep driver: on start (+~4 s) and every ~10 min, skip when known missing, loop
up to 10 calls while `more`, refresh the schedule after an early expiry. (Desktop apps don't need the
localStorage cross-tab dedupe; a per-process timer is acceptable; keep the "once per ~10 min" property.)
22. **(S)** Treat the DB as disposable for correctness: every hidden-message behaviour still works with no
SQL; a sweep failure is logged, never fatal.

### E. Database side B: early expiry

23. **(M)** Implement `vo_ask(server, box, msg, until)` per §6.3: message + fx rows + pin row + thread
(start row, message rows, fx rows, seen rows) + finished-only seen rows; dedupe `asked`/`due`.
24. **(M)** Implement `vo_queue`/`vo_flush`/`vo_rpc`: group by server and ceil-second bucket (≥ now+2 s),
800 ms debounce, chunk 200, `p_until = ISO(max(until, now+1.5 s))`, protected token when `gated`,
`hive_expire_early_p` vs `hive_expire_early`; schedule a forced sweep ~2.5 s after each bucket; missing-
function → mark `VO.sql=false` + one-time note; other errors warn.
25. **(S)** Never fail a send/read because early expiry failed; `updated: 0` is normal.

### F. View-once setting and state

26. **(S)** Model `ViewOnceCfg {grace: u32, max: u32}` with allowed values and defaults per `voNorm`;
parse the `server-setting` event; ignore unknown keys; leniency on invalid values.
27. **(M)** Replay `vo_log` as `Vec<(settings_row_id, Option<ViewOnceCfg>)>`: append on every apply; reset
on rebuild; `vo_at(row_id)` = last entry with id < row id; live `vo` = latest. Latest wins for the UI;
messages keep per-row config.
28. **(S)** Compute the fallback `exp` for view-once messages on send (`min(base+max)`) and on receive for
older payloads (`created_at+max`), and store `vo`+`exp0` per message.
29. **(M)** Implement `vo_need(server, msg, ch)` per §7.2 (sender, legacy `ls`, left/kicked, banned, moved,
joined-after, channel access judged now, bots for `vf`); "needs at least one" rule.
30. **(S)** Implement `vo_state`: per-message seen map, `by` first-time wins, `all` = max seen over needed
or none, `mine` (only for others' messages), and `needed empty` handling.
31. **(M)** Implement `vo_check`: due = `all+grace`, else fallback; if I saw it and earlier → `mine+grace`
(local); `exp = min(due, exp0)`; re-arm timer; redraw when the line changes; ask DB when `all` and I am
the sender or the completing viewer, once per message.
32. **(S)** Loading order: seen rows before the message apply when the message later arrives; recompute on
roster/access/settings changes (`vo_recheck`) and on adding messages.

### G. Seen rows

33. **(S)** Define/serialize the seen row `{k:"seen", ids:[i64], exp:i64, o?:1}`; include `o:1` only for
opened attachments; sign/seal/insert exactly like a message.
34. **(M)** Receive/validate seen rows: signed only, member may view channel, ids numeric 1-18 digits
(≤200, dedupe, < own row id), first-seen-wins, store `seen_by`/`open_by`/`seen_rows`, update `exp`.
35. **(M)** Send seen rows: focused-window on-screen detection, 2.5 s batching per channel/thread, ≤200 ids,
`exp = max(exp0)`, 5 s guard, inflight dedupe, retry on failure; MCP parity is optional.
36. **(S)** When the last needed member's seen row is observed, trigger early expiry; if no client is
online, nothing happens until fallback (accepted).
37. **(S)** Force `receipts = read` while on; lock the setting and the UI; redraw delivery lines.

### H. UX/behaviour parity

38. **(S)** Show the 👁 "Seen by…/disappears in…" line with 1 s countdown and last-3 s fade; suppress the
normal delivery/seen-head line for view-once messages; produce the same six text branches (§7.3).
39. **(S)** Disable for view-once: forward, save (except remove already-saved), remind, send later; hide
them rather than failing after the click.
40. **(S)** View-once attachments: `vf` payload, `vo1` cap 7 days, `VOF_GRACE` 30 s, `openBy`, `o:1`
opened rows, local opened ledger, no plain channels, no send later, bots excluded, viewer without
save/copy/context-menu; reuse §6.3/§6.4 early expiry.
41. **(S)** Server settings surface: toggle + grace/max selects, manager-only, one-time "setup SQL missing"
   warning, audit line text; DM menu entry; channel 👁 chip/composer hint.
42. **(S)** Toasts/notes for missing SQL (disappearing and view-once) once per install/profile, to users
   who can act; console warnings otherwise.
43. **(S)** Do not delete storage objects and do not imply they are deleted; surface limitations L1–L2 in
   the UI (the upstream tooltips do).

### I. Verification

44. **(M)** Golden tests for payload/SQL compatibility: one message with `exp` inserted through
`hive_post2`/direct insert; `hive_sweep` returns `{deleted,more}`; `hive_expire_early` shortens only and
clamps to `now+1s`; protected `_p` rejects a wrong token with `hive-stale`; 30-day/30-day+5-min boundary
cases; null/unknown column fallback.
45. **(S)** Scenario tests from §10 item 28 (signed exp wins, older-app timer, edit cannot extend, per-viewer
vs all-seen, seen-row validation, missing SQL, send-later base, stale token).
46. **(S)** Cross-client interop: a web-Hive message with `exp` must be hidden by the Rust client at the
same instant (same DB clock), and a Rust view-once session's seen row must be accepted by the web app and
vice versa; check `seen` row ordering (`ids < own row id`) and 200-id cap.

---

## Appendix A — exact wire examples

Channel timer event (settings log, sealed with the server key; `n`/`s`/`v`/`nc`/`ts`/`pk`/`sig` from
`sendGov`/`signEvent`):

```json
{"k":"channel-settings","id":"aB3dE6gH","ttl":3600,"s":"<uid>","n":"Alice","v":2,
 "nc":"abcdEFGH1234","ts":1765283000000,"pk":"<pub>","sig":"<sig>"}
```

View-once on / off:

```json
{"k":"server-setting","key":"viewonce","value":"on","grace":30,"max":86400,
 "s":"<uid>","n":"Alice","v":2,"nc":"…","ts":1765283000000,"pk":"…","sig":"…"}
{"k":"server-setting","key":"viewonce","value":"off","s":"<uid>","n":"Alice","v":2,
 "nc":"…","ts":1765283000000,"pk":"…","sig":"…"}
```

Seen / opened row:

```json
{"k":"seen","ids":[12401,12402],"exp":1765369400000,"s":"<uid>","n":"Bob","v":2,
 "nc":"…","ts":1765283000000,"pk":"…","sig":"…"}
{"k":"seen","ids":[12500],"exp":1765376000000,"o":1,"s":"<uid>","n":"Bob","v":2,
 "nc":"…","ts":1765283000000,"pk":"…","sig":"…"}
```

Message, disappearing and view-once, with a reply:

```json
{"k":"msg","t":"secret","s":"<uid>","n":"Alice","v":2,"nc":"…","ts":1765283000000,"pk":"…",
 "sig":"…","exp":1765286600000}
{"k":"msg","t":"reply","re":"12401","rex":1765286600000,"exp":1765286600000,"s":"…", "...": "…"}
```

Sweep / early expiry RPCs: §5.3 and §6.5.

## Appendix B — function/constant line index (`upstream-hive/app.js`)

| Symbol | Lines | Symbol | Lines |
|---|---|---|---|
| `HISTORY`/`PAGE`/`MAX_PAGES` | 47-49 | `ROW_COLS` | 774 |
| `signEvent` / `verifyEvent` | 557-567 / 653-671 | `noteClock` / `CLOCK.off` | 622-627 |
| `supabaseConn.send` / `demoInsert` | 813-822 / 871-893 | `gateEvent` / `canSee` | 3648-3671 / 5871-5874 |
| `addServer` conn wrapper | 2548-2568 | `applyMeta` server-setting | 2635-2697 |
| `applyGov` channel-settings | 3292, 3335-3347 | `setChan` / `govDefaults.ttlLog` | 3189 / 2834 |
| `describeMeta` (ttl, viewonce) | 3501-3504, 3525-3532 | `govChanged` → `voRecheck` | 3583-3597 |
| `ttlLog` push | 3343 | `expTag`/ticker | 19129-19144 |
| `renderTtlHead` | 19170-19197 | `ttlNotes`/`appendTtlNote` | 19146-19168 |
| `channel settings` ttl UI | 5725-5776 | `dmTtlMenu` / `dmViewOnce` | 24474-24484 |
| `TTL_STEPS`…`fmtLeftShort` | 18892-18923 | `DIS`…`disNote` | 18926-18944 |
| `withExpiry` / `disRpc` | 18947-18955 / 18958-18963 | `demoSweep` | 18966-18976 |
| `SWEEP_EVERY` / `hiveSweep` / boot | 18979-18997 | `sendOptimistic` | 13949-13975 |
| `outExp` / `replyExp` / `replyGone` | 19002-19033 | `rowExp` / `expGoneOnArrival` | 19037-19053 |
| `EXPQ`/`expTrack`/`expPurge` | 19056-19101 | `expAfter` / `savedExpire` | 19103-19126 |
| `/disappear` parser + button | 19201-19248 | `startThreadFlow` | 13521-13532 |
| `threadEvent` exp | 13325-13357 | `sendThreadEvent` / `sendEvent` | 13442-13452 / 12747-12762 |
| `laterBase`/`laterOf`/`laterCheck` | 19280-19385 | `laterLand` / `laterRepost` | 19434-19436 / 19516-19532 |
| `applyServerSetting` / `receiptsMode` | 13896-13908 | `receiptsMenu` / `srvReceipts` | 13909-13945 |
| `scanReads` / `wireReceipts` | 14248-14301 | `markDelivery` / `refreshDelivery` | 14104-14123 |
| `voSet`…`voEver` | 19716-19726 | `voNeed`/`voState` | 19729-19749 |
| `voCheck`/`voArrived`/`voRecheck` | 19751-19779 | `voSeenRow`/`voSeenQueue`/`voSeenFlush` | 19782-19820 |
| `voAsk`/`voQueue`/`voFlush`/`voRpc` | 19823-19877 | `voMissing`/`voNoSql`/`voNote` | 19878-19894 |
| `voLine`/`voLeftText` | 19897-19923 | `srvViewOnce` | 19926-19956 |
| `VOF_*` constants / `vofMax` | 20123-20128 | `vofMsg` / `vofOut` | 20154-20173 |
| `vofTray`/`vofCard`/`vofLine` | 20176-20225 | `vofMarkOpened`/`vofOpen` | 20228-20293 |
| `msgMenuExtras` (no forward/save) | 22249-22260 | `savedMsgs` `x` | 22352-22354 |
| `forwardFlow` exp | 21053 | export filter | 12503 |
| `plVisible` (plug-ins/AI) | 26385-26394 | `m.vo` render hook | 11192 |
| appendMessage exp guard/tag | 11069-11169 | reply line | 11129 |
| `hive_post2` client call | 4084-4090 | demoServerRpc (sweep/post2/early) | 4967-5012 |

SQL file index: `setup-disappearing.sql` 26 (column), 30 (grant), 37-56 (trigger), 60 (index),
68-87 (sweep), 95-117 (`hive_post2`), 120-123 (grants), 126 (notify), 129-137 (pg_cron);
`setup-viewonce.sql` 31-58 (`hive_expire_early`), 62-98 (`_p`), 101-106 (grants), 109 (notify);
`setup-servers.sql` 115-118 (`hive__open`), 125-131 (insert policy), 138-187 (`hive_post`).

## Appendix C — compressed SQL contract (copy-paste check list)

```
messages.expires_at timestamptz NULL
  + trigger hive_expiry_check BEFORE INSERT OR UPDATE OF expires_at:
      NULL ok; else now() < expires_at <= now() + interval '30 days 5 minutes',
      else raise 'A disappearing message must expire in the future and at most 30 days from now.'
      errcode 'P0001', hint 'hive-expiry'
  + partial index messages_expires_at_idx (expires_at) WHERE expires_at IS NOT NULL
  + hive_sweep() -> {deleted:int, more:bool}        # ≤1000, oldest first, FOR UPDATE SKIP LOCKED
  + hive_post2(p_server,p_room,p_iv,p_ct,p_token,p_expires_at default null) -> {id,created_at}
  + EXECUTE to anon; INSERT grant includes expires_at; notify pgrst

hive_expire_early(p_ids bigint[], p_until timestamptz) -> {updated:int}
  null → raise; cardinality > 200 → raise; v_until := greatest(p_until, now()+1s);
  UPDATE messages SET expires_at = v_until
    WHERE id = ANY(p_ids) AND expires_at IS NOT NULL AND expires_at > v_until
      AND hive__open(server)                       # server not in hive_servers

hive_expire_early_p(p_server text, p_token text, p_ids bigint[], p_until timestamptz) -> {updated:int}
  hex64(p_server); null → raise; cardinality > 200 → raise;
  hive_servers row must exist (else raise) and not be deleted; sha256(p_token) == write_hash
    (else raise 'The server key changed…', 'P0001', hint 'hive-stale');
  same UPDATE, restricted to server = p_server
```
