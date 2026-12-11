# Hive — message actions: reply, edit, delete, react, pin/unpin

> **Source of truth:** `upstream-hive/` read-only reference clone, `upstream-hive/app.js`, 31,537 lines,
> HEAD working tree (2026-12-10, commit `8c6cf8d`, branch `main`). Every `app.js:NNN` reference below is a
> line in that file unless another path is given. **Nothing under `upstream-hive/` was modified.**
> All facts below were read/grepped from the clone on 2026-12-11.
>
> **Purpose:** everything needed to reimplement Hive's message actions in Rust (`clients/rust/hive-core`),
> byte-compatible on the wire and equivalent in state.
>
> **Companion maps:** [`protocol.md`](protocol.md) §3.4/§5.5/§5.6 (transport, signing envelope, `msg` fields),
> [`crypto.md`](crypto.md) (seal/unseal, HKDF, `iv` layers), [`state-sync.md`](state-sync.md) §1 (state shape),
> [`data-model.md`](data-model.md) (the `messages` table), [`features.md`](features.md) (scope/priority).
>
> **Code quotes:** code blocks are reformatted quotes of upstream logic; comments beyond upstream's own are
> clarifications, and `…` marks elisions. The line numbers beside functions are the authority.
>
> **Scope:** `reply`, `edit`, `del` (delete), `react`, `pin`/`unpin`, plus sender-identity binding, ordering /
> idempotency, and optimistic UI. Threads are summarized in one section and not specified (they are a system).

---

## 0. TL;DR

**Five payload shapes** (four event kinds; reply is a field on a message):

```jsonc
// 1. reply — not a kind: a field on a normal msg row
{"k":"msg","t":"yes","re":"10431","rex":1700000600000}          // re = target row id, rex = target expiry (optional)

// 2. edit — same room as the target message
{"k":"edit","ref":"10431","t":"corrected text","gt":true}        // gt optional

// 3. del — same room as the target message
{"k":"del","ref":"10431"}

// 4. react — same room as the target message
{"k":"react","ref":"10431","e":"👍","on":true}                    // on:false removes; missing on = true

// 5. pin — channel room only; unpin is pin with on:false
{"k":"pin","ref":"10431","on":false,"pn":"Bob","pt":"the text…","pat":"2026-12-11T13:00:00Z"}
```

Every one is wrapped in the standard signed envelope (`s`,`v:2`,`nc`,`ts`,`pk`,`sig`), sealed into the
**target's room** with the **same layer/key** as the target, and (for `edit`/`del`/`react` only) may carry
`lme`, the legacy per-server random sender id. **Complete signed examples are collected in §10** (and each
action's section repeats its own).

**Author-binding rule** (`mayEdit`, `app.js:3689`): a **signed** message may only be edited/deleted by a
**signed** row whose signer uid equals the message's signer uid. An **unsigned** (legacy) message may only be
edited/deleted while the server has **no owner**, by a row whose sender id equals `msg.s`, or whose sender id /
signed `lme` equals the message's original legacy id (`msg.ls`). A **signed moderator** with `MANAGE_MESSAGES`
as of the fx row may delete anyone's message (`mayDelete`, `app.js:3696`). Reactions use the same uid key but
have no timestamp guard.

**Ordering rule:** replay rows per room in **row-id order**; `edit` applies iff its row `created_at >= msg.editAt`
(so the newest edit text wins, older edits still go into edit history); `del` is terminal; `react`/`pin` are
last-arrival transitions with **no** timestamp guard (upstream assumes ordered delivery — see §8.4); a row that
arrives before its target message is buffered in `pendingFx` (max 100 per target) and applied when the message
arrives. Same reaction twice = same state (map keyed by uid). Same row id delivered twice = ignored (`box.seen`).

**Optimistic UI:** only **messages** have a client-side placeholder. Edits/deletes/reactions/pins have **no**
optimistic state: the sender posts the row and applies it locally once the insert returns.

---

## 1. Where these actions live on the wire

### 1.1 Actions are rows, not endpoints

A server's chat is one append-only table of sealed rows. There is no "edit endpoint": every action is another
row in `public.messages`, in the **same room** as the message it is about, sealed with the same key, signed
like a message. The target id is inside the ciphertext (`ref`), so the database never learns what a row edits.
The four kinds are the original event set — `app.js:34-35`:

> "Rows in a channel are events: msg, edit, del, react. Edits/deletes only count when they come from the same
> sender id as the original message." (the second sentence is the pre-signing legacy rule; the current rule is §7)

### 1.2 Room selection — "which room is it sealed into"

The action goes where the **target message** lives (`sendFor`, `app.js:13454`; senders `app.js:12747`, `13442`):

| Target message lives in | Action row's room | How the app knows |
|---|---|---|
| Channel `chId` | `roomFor(chId)` = `HKDF(secret, "hive/channel/v1/"+chId)` → 64 hex (`deriveServer`, `app.js:395-417`, roomFor at `410`) | `s.channels.get(chId).room` |
| Thread `t` | `roomFor("thread/"+t.id)` (`threadRoom`, `app.js:13139`) | `m.th` set on thread messages (`app.js:13265`); `sendFor` picks `sendThreadEvent` |
| DM / group DM | same as a channel: `roomFor(dm channel id)` | a DM is a server with one channel (`dmChannel`) |
| Reply | — | reply is a field on the `msg` row; it lives in the room of the replying message |
| Pin | **channel room only** — `handleThreadRow` has no `pin` branch (`app.js:13224-13322`), so a pin row in a thread room is silently ignored; UI only offers Pin for `!m.th` (`app.js:11966`) | — |

`roomFor` is memoized in `govInit` (`app.js:2852-2853`). The room string is the AES-GCM **AAD** and the last
component of the signature (`|" + room`), so a row cannot be moved to another room.

### 1.3 Sealing layer — "which key is it sealed into"

`sendEvent`/`sendThreadEvent` build the payload, sign it, then `sendSealed(s, room, signed, layer)`
(`app.js:4109-4120`); `rowFor` (`app.js:4094-4103`) chooses the layer:

| Server / channel | Layer argument | `iv` on the row | Key |
|---|---|---|---|
| Channel marked **plain / not encrypted** (`c.plain`) | `"plain"` | `"plaintext"` | **none** — `ct` is the JSON itself (`plainRow`, `app.js:4104-4107`) |
| **Protected** server, **private channel** with its own key | `{c: chId}` → `chanLayer` (`app.js:6047-6050`) | `c<v>:<nonce>` | that channel key version `v`; key delivered in `chan-keys` wraps |
| **Protected** server, ordinary channel | `null` → current epoch | `e<n>:<nonce>` | server key `K_e`, the version in force (`curEpoch`, `app.js:3939`) |
| **Unprotected** server (nobody owns it) | `null` → epoch 0 | `<nonce>` (no prefix) | the server key derived from the invite secret (`hive/aes-gcm/v1`, `app.js:407`) |
| **Protected** server, key-event layer (`x:`) | `"x"` | `x:<nonce>` | `kx` — **never** allowed for chat rows (`rowAllowed` rejects `L === "x"`, `app.js:4002`) |

Details that matter for compatibility:

* `ct` is capped at `CT_MAX = 12000` chars (`app.js:46`). **Only `msg` and `edit` payloads are deflated**
  (`[0x00] + raw deflate(JSON)`) when too long (`app.js:4100`, `seal`, `app.js:429-435`). A `del`/`react`/`pin`
  row over the limit is an error, not compressed.
* Disappearing messages: `outExp` (`app.js:19002-19029`) puts `exp` (epoch ms) on the **action row** too —
  any row with `ref` inherits the referenced message's expiry — and `sendSealed` passes it as the row's
  `expires_at`.
* Writing: unprotected servers insert directly; protected servers go through `hive_post`/`hive_post2` with the
  current write token (`postRow`, `app.js:4084-4090`). See `protocol.md` §3.2/§3.3.
* Reading: `openRow` (`app.js:3986-3994`) picks the key from the `iv` prefix; `rowAllowed` (`app.js:4000-4008`)
  rejects rows sealed under a key version older than the one in force at their row id, rows not posted through
  the protected server's `pid`, and `x:` rows; plain channels accept only `plaintext` rows, encrypted channels
  only sealed rows.

### 1.4 Signing — "is it signed, and by whom"

All four kinds are **signed by the acting user's account identity** — the same `Identity` that signs messages
and settings events. A moderator deleting someone else's message signs with the **moderator's** key; an author's
edit is signed with the **author's** key. There is no server-side signature and no second signature by the
original author.

`signEvent` (`app.js:557-567`) is the single signing path:

```js
async function signEvent(s, room, body, who = null) {
  await loadIdentity();
  who ||= ID;
  const o = JSON.parse(JSON.stringify({ ...body, s: who.uid, v: 2, nc: rand(12), ts: Math.round(Date.now() + CLOCK.off), pk: who.pk }));
  delete o.sig;
  // lme: my old random sender id, so my edits/deletes/reactions still reach messages I sent before signing
  if (FX_KINDS.has(o.k) && s.lme && s.lme !== who.uid) o.lme = s.lme;
  const sig = await crypto.subtle.sign(ECDSA_SIG, who.priv, enc.encode(canon(o) + "|" + s.id + "|" + room));
  o.sig = b64u(new Uint8Array(sig));
  return o;
}
```

Envelope fields (all **required** for a signed row; receiver `verifyRow`/`verifyEvent`, `app.js:645-671`):

| Field | Type | Rule |
|---|---|---|
| `s` | string | 22-char uid (`UID_RE`, `app.js:486`) = `base64url(sha256(raw P-256 pk))[0..22]`; must equal the uid derived from `pk` |
| `v` | number | exactly `2` |
| `nc` | string | base64url of 12 random bytes (16 chars; receiver accepts 8–40) |
| `ts` | number | epoch **ms**, clock-corrected; `abs(ts - created_at) <= TS_SKEW = 10 min` (`app.js:484`) |
| `pk` | string | base64url raw P-256 public key (87 chars) |
| `sig` | string | base64url raw **r‖s** ECDSA P-256 / SHA-256 over `canon(event without sig) + "|" + server.id + "|" + row.room` |
| `lme` | string, optional | **(edit/del/react only)** legacy per-server random sender id; included iff `s.lme` exists and `!== signer uid`; part of the signed payload (§7.1) |

`canon` (`app.js:550-554`) = recursively key-sorted JSON, arrays keep order, `undefined` dropped. Rust already
has this: `hive-core/src/canon.rs`, `event::new_event` / `event::new_event_at`, `event::verify_event`.

Replay/duplicate protection (`verifyEvent`, `app.js:663-669`): the same signed event copied into a **different
row id** is rejected; the **lowest row id** that ever used a `nc` wins. Rows arriving **out of order** do not
retroactively invalidate a higher-id row that was already accepted (the higher one's cache entry is marked
replay). Per-row-id results are cached in `s.verCache`.

### 1.5 The receive pipeline and its gate

`handleRow` (`app.js:2868-2872`) wraps `handleRowInner` (`app.js:9228`) with `s.evalAt = row.id` so permission
queries are evaluated **as of that row**. For a channel row (`app.js:9266-9401`):

1. room unknown → buffer the row (max 300 per room) in `s.pending` and return (`app.js:9267-9272`);
2. row id already handled → drop (`box.seen`, `app.js:9276`);
3. plain/encrypted row must match the channel; decrypt with `openRow`; hold if the key is missing;
4. `rowAllowed` (protected servers / private channels);
5. **`gateEvent(s, row, p, chId)`** (`app.js:3648-3671`) — signature + permissions **as of the row**; `null` = drop;
6. DM gate (`dmRowOk`, `app.js:23072`: blocked senders, only the two participants);
7. cleared channel / already-expired row (`clearedId`, `expGoneOnArrival`, `app.js:9307`, `19050`);
8. dispatch on `kind = p.k || "msg"`: `msg` starts a message; `edit`/`del`/`react` become an `f` record and are
   applied or buffered; `pin` updates `box.pins`; thread kinds go to `threadEvent`; everything else has its own
   handler (`vote`, `check`, `seen`, `issue`, …).

`gateEvent` returns `{ok, sec, ev, mm, lm}` (`app.js:3670`) or `null`:

| Gate field | Meaning |
|---|---|
| `ok` | the row is signed and the signature is valid (`ver.ok`) |
| `sec` | the server had an owner at that row (`authAt(s,row.id).secured`) |
| `ev` | sender may ping `@everyone`/`@here` (message only) |
| `mm` | sender has `MANAGE_MESSAGES` in that channel/thread at that row |
| `lm` | sender may send long text; controls `textLimit(gate)` = `MAX_LEN 2000` or `LONG_MAX 10000` (`app.js:3674`) |

Drop conditions, in order:

| Condition | Result |
|---|---|
| signature bad / stale / replay | drop |
| DM and row unsigned | drop (`app.js:3656`) |
| server **unowned**: no roles to check | accept if signature valid **or unsigned**; `sec:false`, `mm:false`, `ev:true` (`app.js:3657`) |
| server **owned**: row unsigned | drop — unsigned rows cannot be attributed (`app.js:3660`) |
| sender banned at that row | drop |
| sender cannot `VIEW_CHANNEL` | drop |
| missing required permission: `msg`→`SEND`(+`ATTACH` if files); `react`→`REACT`; `pin`→`MANAGE_MESSAGES`; **`edit`/`del` need no bit (0)** — only signature + view + not banned | drop |
| bot settings disallow that kind for a bot (non-`msg` kinds) | drop (`botWhy`, `app.js:3668-3669`) |

Consequences worth copying: **edits and deletes of your own messages are allowed while you are timed out**
(timeout reduces perms to `VIEW_CHANNEL` only, `permsIn` `app.js:2888-2889`, and the gate needs 0 bits), while
reactions/threads/pins/messages are not. In **unowned** servers the app does no permission checks at all; the
author rule in §7 is the only constraint. The MCP server has the same gate (`hive-mcp.mjs:2187-2207`).

---

## 2. Reply — a field on `msg`, not an event kind

### 2.1 Payload

`reply` is **not** a row kind: the composer adds `re` to the outgoing `msg` payload. Sender: `startReply`
(`app.js:12819-12824`), `threadStartReply` (`app.js:13743`), senders `submitComposer` (`app.js:13000-13042`,
`payload.re` at `13027`), `submitThread` (`app.js:13486`), thread GIF at `13504`. `replyExp`
(`app.js:19031`) adds `rex`.

Full event (signed, inside the sealed `msg` row; `re`/`rex` are signed too):

```json
{
  "k": "msg",
  "t": "yes, that one",
  "re": "10431",
  "rex": 1700000600000,
  "n": "Alice",
  "s": "Z8b9P-CbbZJSRr1tC9RwXz",
  "v": 2,
  "nc": "q1W2e3R4t5Y6",
  "ts": 1700000000000,
  "pk": "<87-char base64url P-256 public key>",
  "sig": "<86-char base64url r||s>"
}
```

| Field | Type | Req. | Meaning |
|---|---|---|---|
| `k` | string | no | `"msg"` (absent = `msg`) |
| `t` | string | yes | text (≤2000 chars, or ≤10000 with `LONG_MESSAGES`/DM; compressed if needed) |
| `re` | string | **no** | **the reply target**: decimal row id of another message, as a string. Nothing else is stored or required |
| `rex` | number, ms | no | when the target disappears (0/absent = never); copied by `replyExp` if the target has `exp` at send time |
| `n` | string ≤30 | yes | sender's display name at send time, sanitized on receive |
| `s`,`v`,`nc`,`ts`,`pk`,`sig` | — | yes | signature envelope (§1.4) |
| `es` | string | no | sender's emoji style; set only on `msg` (`app.js:12753`) |
| `f` / `vf` | array | no | attachments / view-once attachments |
| `gt` | bool | no | greentext style |
| `sl`, `im` | bool | no | silent / important |
| `exp` | number ms | no | this message disappears at … |
| `at` | number ms | no | send-later show time |
| `cn` | string | no | client nonce, only on own optimistic sends (§9.1) |
| `ch` | string | no | channel name, plain channels only (for AI tools) |

**Reference semantics:** `re` is *just a row id*, resolved against the receiver's **same message box** (the
channel's box, or the thread's box for thread messages). There is **no validation** on receipt — not numeric,
not earlier, not in this room — so a hand-crafted ref to another channel simply never resolves. `m.re` is
stored as `p.re ? String(p.re) : null` (`app.js:9316`, thread `13263`); `m.rex = expField(p.rex)`
(`app.js:9321`, `18901`). There is **no stored back-reference or reply count on the parent**; every consumer
resolves `re` against the box it has loaded (reply line `11125`, inbox "replies to your messages" `22488`,
issue board counts `replies.set(m.re, …)` at `30091`). The only persistent link is this forward pointer.

### 2.2 How a receiver applies / shows it

* Stored on the message; it affects **grouping** immediately (`cont` in `appendMessage` is false when `m.re`,
  `app.js:11105`, so a reply always starts a new header line).
* Reply line is rendered at render time from the current target state (`appendMessage`, `app.js:11124-11133`);
  the name is shown only when the target is loaded and not deleted (`b.textContent = ""` otherwise):
  - target loaded and not deleted → `<b>author name</b> + snippet(target, 120)` (`snippet` `app.js:9704`;
    custom emoji tokens become `:name:` in snippets), emoji in the viewer's style;
  - target not loaded → `"⏱ message disappeared"` if `rex` has passed or its id is in `goneSet`, else
    `"cleared message"` if a channel-clear removed it, else `"an older message"`;
  - target loaded but deleted → `"deleted message"`;
  - click the line to jump to the target (`jumpTo`, `app.js:11250`; toast "That message isn't loaded" if absent).
* **Disappearing/delete interaction:** `rex` is display state only — the reply is **not** deleted when the
  target disappears (README.md:575: "replies to it say 'message disappeared'"). Incoming action rows on a
  disappeared message are dropped (`expGoneOnArrival` compares `p.ref` to `goneSet`, `app.js:19052`), and
  action rows carry the target's `exp` so they disappear together with it.
* Replying to a missing/older message is allowed; the reply is a normal message.

**Senders / apply functions:** `startReply` 12819 · `threadStartReply` 13743 · compose state `S.compose`
961 / `setCompose` 12809 · payload `re` 13027 (channel), 13486 (thread), 13504 (thread GIF) · `replyExp` 19031 ·
`replyGone` 19033 · receive `handleRowInner` 9314-9325 (`re`, `rex`), thread 13261-13268 · render 11124-11133.
(Not implemented in the Rust client yet.)

---

## 3. Edit

### 3.1 Payload

Senders: `startEdit` (`app.js:12825-12834`), `threadStartEdit` (`app.js:13748`), `submitComposer`
(`app.js:13004-13012` builds `gtMark({ k: "edit", ref: c.id, t: text })`), `submitThread`
(`app.js:13464-13473`). Signing path `signEvent`; sealed by `sendSealed`; sent with `sendEvent`
(`app.js:12747-12762`) or `sendThreadEvent` (`app.js:13442-13452`).

```json
{
  "k": "edit",
  "ref": "10431",
  "t": "corrected text",
  "gt": true,
  "n": "Alice",
  "s": "Z8b9P-CbbZJSRr1tC9RwXz",
  "v": 2,
  "nc": "aB3dE5fG7hJ9",
  "ts": 1700000300000,
  "pk": "<87 chars>",
  "sig": "<86 chars>",
  "lme": "xK3vQ9pLm2"
}
```

| Field | Type | Req. | Meaning |
|---|---|---|---|
| `k` | string | yes | `"edit"` |
| `ref` | string | **yes** | target message's row id (decimal string); empty/absent ⇒ row ignored |
| `t` | string | **yes** | new full text. Ignored if `null`/absent or empty after `trim()`; receiver truncates to `textLimit(gate)` of **the editor's** permissions at that row |
| `gt` | bool | no | the editor's greentext flag; `true` ⇒ message becomes greentext, absent ⇒ **clears** it (`msg.gt = f.gt === true`) |
| `n` | string ≤30 | yes | editor's display name (not used to rename the message's author) |
| `exp` | number ms | no | inherited from the target message (row disappears with it) |
| `s`,`v`,`nc`,`ts`,`pk`,`sig` | — | yes | signature envelope |
| `lme` | string | no | legacy sender id, **only when it differs from the signer uid**; lets a signed edit reach a message sent unsigned before signing |

The payload has **no** `re`, `es`, `f`, `files`, `poll`… — an edit replaces text (+greentext) only. Attachments,
emoji style, reply target and sender name/avatar stay. A message with no text cannot be edited from the UI
(menu item is `mine && m.t && !dice && !role-picker`, `app.js:11959`; the hover action is `mine && m.t && !dice`,
`app.js:11199`); the edit
itself is refused if `text === m.t` (`app.js:13006`).

### 3.2 How a receiver applies it

`applyFx` (`app.js:9209-9226`), edit branch `9211-9214`; normalization of the row into `f` at
`handleRowInner:9382-9388` (channel) and `handleThreadRow:13302-13307`:

```js
// normalize (receiver side)
const f = {
  k: "edit",
  s: String(p.s || ""),                                  // signer uid (or claimed id for legacy rows)
  n: clean(p.n, 30) || "someone",
  at: row.created_at,                                    // ISO timestamp string of THIS row
  rid: id,                                               // this row's id
  t: typeof p.t === "string" && p.t.trim() ? p.t.slice(0, textLimit(gate)) : null,
  gt: p.gt === true,
  e: null, on: true,                                     // unused for edit
};
govFx(f, gate, p);                                       // f.v = gate.ok; f.sec = gate.sec; f.mm = gate.mm;
                                                         // f.lme = gate.ok && typeof p.lme === "string" ? p.lme : null
// apply
if (f.k === "edit") {
  if (f.t == null || !mayEdit(msg, f)) return;           // empty edit / not the author: ignore
  ehKeep(msg, f);                                        // (edit history) keep the text this edit replaces
  if (!msg.editAt || f.at >= msg.editAt) {               // newest row timestamp wins
    msg.t = f.t;
    msg.gt = f.gt === true;
    msg.edited = true;
    msg.editAt = f.at;
  }
}
```

`clean` = collapse whitespace, trim, slice (`app.js:133`). `textLimit` = 2000 or 10000 (`app.js:3674`). After
applying, the channel/thread is fully re-rendered (`scheduleRender`, `app.js:9394`; `scheduleThreadRender`,
`app.js:13314`) so reply lines that quote this message update too.

### 3.3 Edit history — how old text is retained

The app **always** keeps every edit's prior text in memory, because every edit is already an encrypted row any
member can decrypt. Whether the history is **shown** is a server setting (`edithist`, off by default). Code:
section comment `app.js:19959-19970`, functions `ehKeep` 19986, `ehAt` 19980, `ehVersions` 19993, `ehTag`
20005, `ehOpen` 20015, `ehSet` 19972, `ehHead` 20036; setting handling `applyServerSetting` 13905,
`applyMeta` 2694; reset on replay `rebuildMeta` 2959; UI page `srvEditHist` 20053.

**Retention on every valid edit (`ehKeep`):**

```js
function ehKeep(msg, f) {
  if (!msg.eds) { msg.eds = []; msg.t0 = msg.t; msg.gt0 = msg.gt; }  // text before the FIRST edit
  const rid = Number(f.rid) || 0;
  if (!rid || msg.eds.length >= EH_MAX || msg.eds.some((e) => e.rid === rid)) return;
  msg.eds.push({ rid, at: f.at, t: f.t, gt: f.gt === true });         // t here is the NEW text of that edit;
}                                                                     // the text it replaced is derived from the list
```

* `EH_MAX = 200` entries per message (`app.js:19971`); further edits still apply to the text, just not kept.
* Entries are deduped by row id (`rid`); they are stored regardless of the current server setting and
  regardless of whether the edit row won the timestamp race.
* The history is rebuilt from the message + its edit rows on every replay, not persisted separately.

**What is shown (`ehVersions`)** — only while `s.eh` is true **now**, only for non-deleted, non-local messages:

1. sort `msg.eds` by `at` then `rid` (oldest first — matches "latest edit wins by timestamp");
2. walk `prev = {t: msg.t0, gt: msg.gt0}`; for each edit entry `e`:
   if the server's edit-history setting was **on as of `e.rid`** (`ehAt(s, e.rid)`) and `prev.t` is a string and
   `prev.t !== e.t`, output `{t: prev.t, gt: prev.gt, until: e.at}`; then `prev = e`;
3. the current `msg.t` is displayed separately as "Now" (not in `vers`).

So exactly the texts that were **replaced by edits made while edit history was on** are shown; edits made before
it was turned on (or while it was off, or in between) never reveal their prior text. Turning the setting off
hides everything again at once, but the app keeps `eds` (turning it back on re-shows the versions that qualify by
row id). Only the server's `server-setting` event's **row id** matters, so every client computes the same answer
without trusting clocks.

**The setting itself:**

```json
{"k":"server-setting","key":"edithist","value":"on","n":"Alice","s":"<uid>","v":2,"nc":"…","ts":1700000900000,"pk":"…","sig":"…"}
```

* lives in the **settings log** (meta room), not a channel; `{k:"server-setting", key:"edithist", value:"on"|"off"}`.
* needs `MANAGE_SERVER` (`GOV_NEED`, `app.js:2805`) and is allowed only in an **owned** server (not DMs/groups);
  `ehSet` refuses otherwise (`app.js:19973`), so an unowned server can never turn it on — matches the
  "only people with Manage server change it" rule.
* latest wins; replay keeps `s.ehLog = [{id: settings-row-id, on: bool}, …]` (`applyMeta` → `applyServerSetting`
  → `ehSet`, `app.js:2694`, `13896-13906`). `ehAt(rowId)` returns the last entry with `entry.id < rowId`
  (default false) — i.e. the setting **as of just before** that row (`app.js:19980-19983`).
* UI: while on, the channel header shows an "Edit history visible" chip (`ehHead`), the composers' edit bars say
  "the old text stays visible (edit history is on)", and the server settings page warns first (`ehConfirm`).
  The toggle is in the audit log (`app.js:3503`, `8585`).

**A client with no edit-history setting (off / unknown / older app):** `s.eh` is `false`, so `ehVersions`
returns `[]` and `(edited)` stays a plain marker (`ehTag` returns before adding the link behaviour,
`app.js:20005-20008`); no "Edit history" menu item, no header chip; only the current text is ever shown. (When
the setting is currently on but a particular edit predates it, the marker gets a tooltip saying what it said
before isn't shown.) The MCP server never shows earlier versions at all (it does not keep `eds`;
`hive-mcp.mjs:2427-2432`). The raw old texts are still in the replayed edit rows — the setting changes what is
**shown**, not what is stored.

### 3.4 Sender side

* Compose state `{mode:"edit", id, n, prev}` where `prev` is the draft text in the box (`S.compose` line 961;
  `setCompose` 12809; `startEdit` 12825; `cancelCompose` 12835 restores `prev`). Esc cancels, text appended after
  the original is dropped; the edit is sent only if `text !== m.t`.
* Optional "preview before sending" dialog (`sendCheck`/`sendCheckDialog`, `app.js:18144-18236`) shows the
  edited message and, when edit history is on, "everyone can still see what it said before" (`app.js:18210`).
* `gtMark` (`app.js:18073`) adds `gt:true` when the new text has a `>` line and the user's greentext setting is
  on.
* `outExp(s, chId, null, body)` gives the edit row the target's `exp`, so it disappears with the message.

---

## 4. Delete (`del`)

### 4.1 Payload

Senders: `deleteMessage` (`app.js:12775-12787`) → `sendFor({k:"del", ref: m.id})`; thread variant auto-selected
by `sendFor`; menu item `app.js:11975`; scheduled-message cancel reuses `laterPost(..., {k:"del", ref})`
(`app.js:19510`).

```json
{
  "k": "del",
  "ref": "10431",
  "n": "Alice",
  "s": "Z8b9P-CbbZJSRr1tC9RwXz",
  "v": 2,
  "nc": "mN4kP8qR2sT6",
  "ts": 1700000400000,
  "pk": "<87 chars>",
  "sig": "<86 chars>",
  "lme": "xK3vQ9pLm2"
}
```

| Field | Type | Req. | Meaning |
|---|---|---|---|
| `k` | string | yes | `"del"` |
| `ref` | string | **yes** | target message row id; empty/absent ⇒ ignored |
| `n` | string ≤30 | yes | deleter's display name |
| `exp` | number ms | no | inherited from the target message (row disappears with it) |
| `s`,`v`,`nc`,`ts`,`pk`,`sig` | — | yes | envelope |
| `lme` | string | no | legacy sender id (so a signed delete reaches pre-signing messages) |

No other fields. `unpin`-style "undelete" does not exist; a delete cannot be reverted by another row.

### 4.2 Who may delete — `mayEdit(msg, f) || (f.sec && f.v && f.mm)`

`mayDelete` (`app.js:3696`) = author rule (§7) **or** a **signed** row (`f.v`) by someone whose
`MANAGE_MESSAGES` permission **as of that row** (`f.mm`, computed by `gateEvent` from `authAt(s, row.id)`) is set,
**in an owned server** (`f.sec`). So:

* the author, always (subject to §7);
* signed moderators/owner in an owned server — anyone whose role gave `MANAGE_MESSAGES` in that channel at that
  row (channel overrides apply), not banned then, able to see the channel;
* in an **unowned** server nobody has roles: only the author's rows delete anything;
* bots: a bot's `del` row is dropped if the server's bot settings turn "edit/delete its own messages" off
  (`BOT_NEED.del = "edit"`, `app.js:7882`; non-msg kinds `return null` in `gateEvent:3669`);
* timed-out users can still delete their own messages (gate needs 0 bits, §1.5);
* UI shows Delete for `mine || (server secured && iCan(MANAGE_MESSAGES))` (`app.js:11975`, `11932-11933`), and
  Shift+click skips the confirm dialog (`deleteMessage(..., now)`).

### 4.3 How a receiver applies it

Normalization as in §3.2 (same `f`, with `t:null`, `e:null`); apply branch `app.js:9215-9216`:

```js
} else if (f.k === "del") {
  if (mayDelete(msg, f)) { msg.deleted = true; msg.eds = null; }   // (edit history: none for deleted messages)
}
```

State consequences:

* `appendMessage` returns immediately for deleted messages (`app.js:11070`) → the message vanishes from every
  list; a full re-render follows (`scheduleRender` / `scheduleThreadRender`).
* The message is **not** spliced out of `box.rows` / `box.byId`; it stays as a tombstone in state so late
  edits/reactions still resolve against it and search/unread/thread-count filters can skip it.
* **Edit history is dropped** (`msg.eds = null`) — "deleted messages show nothing". The edit rows themselves
  remain in the log/database.
* `msg.reacts` is **not** cleared by `applyFx`; it becomes invisible only because the whole message is skipped.
  Any code that counts reactions directly on state must filter `!deleted`.
* The pin entry in `box.pins` is **not** removed by the `del` branch either; `expPurge` removes pins whose
  message is in `goneSet` (disappearing), and the pins menu can keep a stale entry for an ordinary deleted
  message. Rendering the message (and its pinned marker) stops.
* Thread bar / count: `threadCount` counts `!m.deleted` (`app.js:13177`); thread message deletes refresh the bar
  (`app.js:13315`).
* Search, unread counts, "mark unread from here", forward/save lists all filter `m.deleted` (`app.js:12503`,
  `23049`, `22485`, `29805`, …).
* Deletion also cancels an open reply/edit on that message (`app.js:12784-12785`).

**"Delete for real" (protected servers only):** a moderator's client follows the `del` row with a database delete
(`realDelete`, `app.js:4884-4891`, called at `12783`): RPC `hive_messages_delete`
`{p_server: pid, p_auth: manage-or-owner token, p_ids: [...]}`, where the ids are the message row plus **all
action-row ids applied to it** (`msg.fxRows`, filled in `applyFx:9210`, capped 400; RPC slices to 500), so the
message, its edits, deletes and reactions leave the database. Unprotected servers (and failed RPCs) keep the
rows; clients still hide the message because they have the `del` row. Docs: `protocol.md` §3.4,
`data-model.md`; `README.md:568`.

### 4.4 What older clients show

`del` is one of the **original** four row kinds (`app.js:34`), so any client that understands Hive rows at all
understands `del` and hides the message. The differences are in **what counts**:

| Situation | Current client | Client implementing only the original rule (no signature checks / no `mm`) |
|---|---|---|
| author deletes own message | hides (author rule) | hides (`p.s === msg.s`) |
| moderator deletes someone else's message | hides (`f.mm`) | **keeps showing it** — the old rule only accepts the same sender id |
| forged `del` claiming the author's id (no valid signature), owned server | **ignored** (unsigned rows dropped; signed must verify) | **hides the message** (trusts the claimed `s`; README.md:898 says a sender id is not proof) |
| author's signed `del` of a message sent before signing | hides via `lme` | **misses it** — it compares `p.s` (the new uid) with the message's old random id and knows no `lme`/`ls`, so it keeps showing the message |
| after a real delete (DB rows gone) | message already hidden; on reload it is absent | same once the `del` row was applied; a client that never got it shows the message until reload |

Upstream's own security note: "Edits and deletes only count when they come from the sender id of the original
message" (`README.md:892`) — that is the *display rule every app enforces itself*, not encryption. A modified
client can show a deleted message again.

---

## 5. React

### 5.1 Payload

Senders: `react(s, m, e)` (`app.js:12764-12772`) computes `on` and calls `sendFor({k:"react", ref, e, on})`;
quick-reaction row `app.js:11954`, emoji picker `11979-11981`, message reaction chips `11187`. Removal is the
**same kind** with `on:false` — there is no separate "unreact" kind.

Add:

```json
{
  "k": "react",
  "ref": "10431",
  "e": "👍",
  "on": true,
  "n": "Alice",
  "s": "Z8b9P-CbbZJSRr1tC9RwXz",
  "v": 2,
  "nc": "uV7wX9yZ1aB3",
  "ts": 1700000500000,
  "pk": "<87 chars>",
  "sig": "<86 chars>",
  "lme": "xK3vQ9pLm2"
}
```

Remove: identical with `"on": false`.

| Field | Type | Req. | Meaning |
|---|---|---|---|
| `k` | string | yes | `"react"` |
| `ref` | string | **yes** | target message row id |
| `e` | string | **yes** | exactly one emoji, **or** one custom server emoji token. Receiver: `oneEmoji(p.e) \|\| cemoTok(p.e)`; invalid ⇒ row ignored |
| `on` | bool | no | `true`/absent adds/updates; `false` removes **this sender's** reaction with that emoji |
| `n` | string ≤30 | yes | reactor's display name (stored and shown in the chip tooltip) |
| `exp` | number ms | no | inherited from target |
| `s`,`v`,`nc`,`ts`,`pk`,`sig` | — | yes | envelope |
| `lme` | string | no | legacy sender id; used only when removing a pre-signing reaction in an unowned server (§5.4) |

### 5.2 Emoji representation

* **Unicode emoji**: the reactive key is the string after normalization by `oneEmoji` (`app.js:991-995`):
  non-empty string, JS `length <= 32`, full-match of `ONE_EMOJI` (`^(?:\p{Extended_Pictographic}|\p{Emoji_Component})+$`,
  `app.js:980`), must contain a pictographic/regional/keycap (`EMOJI_TEST`, `app.js:978`), and **exactly one
  grapheme cluster** (Intl.Segmenter, `app.js:981`). Then `normEmoji` (`app.js:986-989`) drops a trailing
  U+FE0F only when the base character is `Emoji_Presentation` (`👍️` → `👍`), so senders using the same emoji
  with/without VS16 converge on one key.
* **Custom server emoji**: a token `<:name:id>` with `name = [a-z0-9_]{2,32}` and
  `id = [A-Za-z0-9_-]{8,24}`, total ≤64 chars (`CEMO_ONE`, `app.js:25377`; `cemoTok`, `app.js:25383`). It is
  used as the map key and drawn as the server's image if that server has that id, else as text. Custom emoji
  are a later feature: an older client that does not know tokens will show the raw `<:name:id>` text.
* What is **rejected** (row ignored): empty, multi-codepoint non-grapheme sequences, text, a lone skin-tone
  modifier, more than 32 UTF-16 units, unknown token shapes. Sender-side the picker only offers valid values, so
  rejection only matters for foreign/forged clients.
* Emoji rendering style (native vs Twemoji) is a viewer preference; it never changes the key.

### 5.3 How a receiver applies it — counts are derived, not stored

`applyFx` react branch `app.js:9217-9225`:

```js
} else if (f.k === "react") {
  if (!f.e) return;
  // a signed reaction: they've seen this message (kept after they take it back; receipts and seen heads)
  if (f.v && f.on && f.s) {
    const at = Date.parse(f.at) || 0, o = (msg.rxBy ||= new Map()).get(f.s);
    if (!o || o.at < at) msg.rxBy.set(f.s, { at, n: f.n });
  }
  if (!msg.reacts) msg.reacts = new Map();
  const who = msg.reacts.get(f.e) || new Map();
  if (f.on) who.set(f.s, f.n);                       // value = display name; key = uid
  else { who.delete(f.s); if (f.lme && !f.sec) who.delete(f.lme); }
  if (who.size) msg.reacts.set(f.e, who); else msg.reacts.delete(f.e);
}
```

Internal shape: `msg.reacts: Map<emoji-or-token, Map<uid, display-name>>` (null until the first reaction).
**Counts = `innerMap.size`** (distinct reactors, one per uid — reacting twice with the same emoji cannot inflate
it). Same user may hold several different emoji at once. Adding a reaction replaces the stored name.

Rendering (`appendMessage`, `app.js:11177-11191`): one chip per emoji, in map insertion order (first time that
emoji appeared), chip = emoji + count, class `on` when `who.has(s.me)`, tooltip = names joined `", "`, click
calls `react()` again (so clicking a chip you're in sends `on:false`). No sorting by count on messages (the issue
board sorts top reactions separately, `app.js:30154`). After applying, the view re-renders
(`app.js:9394` / `13314`).

**Receipts side effect:** a signed, added reaction also records that sender as having seen the message
(`msg.rxBy`, consumed by `deliveryOf`, `app.js:14088`); a removed reaction does not remove the receipt.

### 5.4 Toggle and removal details (sender side)

```js
async function react(s, m, e) {
  if (myTimeout(s)) return toast(`You're timed out until ${fmtUntilShort(myTimeout(s).until)}`);
  const rch = m.th ? ((s.thr && s.thr.byId.get(m.th)) || {}).chId : s.current;
  if (s.g && s.g.secured && !iCan(s, P.REACT, rch)) return toast("You can't add reactions in this channel");
  const who = m.reacts && m.reacts.get(e);
  const on = !(who && (who.has(s.me) || who.has(s.lme)));   // am I (new uid or old legacy id) already in it?
  try { await sendFor(s, m, { k: "react", ref: m.id, e, on }); if (on) qrCount(e); } // (quick reactions: My most used)
  catch (err) { if (!err.quiet) console.error(err); toast(fbText(err, "Couldn't react")); }
}
```

* The client decides add vs remove from its **current replayed state**; the row itself is authoritative.
* `lme` removal nuance: on `on:false`, upstream deletes `f.s` (uid) and — only when the server was **unowned**
  at that row (`!f.sec`) — also `f.lme`. So a pre-signing reaction stored under the old random id can be removed
  while the server is unowned; after the server gets an owner, the removal row cannot address the old key
  (edge case; upstream leaves the stale entry — do not "improve" this if bit-compatibility with upstream state
  matters, but a Rust client that never sent unsigned reactions never hits it).
* Reaction rows require `P.REACT` in owned servers (`gateEvent:3665`); `myTimeout` blocks them in the UI.
  There is no permission to remove someone else's reaction — only your own key is deleted.

---

## 6. Pin / unpin

### 6.1 Payload

One kind; unpin is `on:false`. Sender: `togglePin` (`app.js:9909-9916`), menu item `app.js:11966` (only for
`!m.th` and `mod || !secured`).

```json
{
  "k": "pin",
  "ref": "10431",
  "on": true,
  "pn": "Bob",
  "pt": "the original text of the message…",
  "pat": "2026-12-11T13:00:00.123456+00:00",
  "n": "Alice",
  "s": "Z8b9P-CbbZJSRr1tC9RwXz",
  "v": 2,
  "nc": "pQ2rS4tU6vW8",
  "ts": 1700000700000,
  "pk": "<87 chars>",
  "sig": "<86 chars>"
}
```

| Field | Type | Req. | Meaning |
|---|---|---|---|
| `k` | string | yes | `"pin"` |
| `ref` | string | **yes** | pinned message row id; empty/absent ⇒ ignored |
| `on` | bool | no | `false` unpins; absent or `true` pins |
| `pn` | string ≤30 | no | **snapshot** of the pinned message's author name, for the pins menu |
| `pt` | string ≤300 | no | **snapshot** of the message's text/snippet at pin time (`snippet(m, 300)`: whitespace collapsed, custom emoji → `:name:`, attachment placeholders) |
| `pat` | string ISO | no | snapshot of the pinned message's `created_at` (`m.at`); receiver falls back to the pin row's `created_at` |
| `n` | string ≤30 | yes | pinner's name (`by` in state) |
| `exp` | number ms | no | inherited from the target message |
| `s`,`v`,`nc`,`ts`,`pk`,`sig` | — | yes | envelope (no `lme` — pin is not an FX kind) |

Only signed rows count in owned servers; `gateEvent` requires `MANAGE_MESSAGES` for kind `pin` (`app.js:3665`),
so in an unowned server (no roles) anyone may pin, while an owned one requires a moderator. The pinned message
itself is **not modified** and no row is written into the message.

### 6.2 How a receiver applies it

`handleRowInner` pin branch `app.js:9373-9380`:

```js
if (kind === "pin") {
  const ref = String(p.ref || "");
  if (!ref) return;
  if (p.on === false) box.pins.delete(ref);
  else {
    box.pins.set(ref, {
      id: ref,
      n: clean(p.pn, 30) || "someone",
      t: typeof p.pt === "string" ? p.pt.slice(0, 300) : "",
      at: typeof p.pat === "string" ? p.pat : row.created_at,
      by: clean(p.n, 30),
      exp, rid: id,                       // exp: the pin row's own expiry; rid: pin row id
    });
    expTrack(exp);
  }
  if (viewing) { scheduleRender(); renderHead(); }
  return;
}
```

* `box.pins: Map<messageId, pinSnapshot>` is per channel box and is **rebuilt by replay**, never persisted.
* Rendering: the pinned message gets a 📌 marker after `(edited)` (`app.js:11149`, `11163`); the header's pins
  button opens a menu of `{n, t}` sorted by `at` descending (`pinsMenu`, `app.js:9917-9924`); the pin row's `pn`
  / `pt` are what it displays, so pin snippets can go stale if the message is edited later.
* Sender check: after posting, `togglePin` verifies `box.pins.has(m.id) === on` and otherwise throws
  "you need Manage messages here" (`app.js:9914`) — i.e. the sender trusts its own replayed state, not the RPC.
* Pin rows are **ignored in thread rooms** (no branch in `handleThreadRow`; UI hides Pin for thread messages).
* Pins of deleted messages stay in the map (upstream does not clear them on `del`); expired/disappeared messages
  have their pin removed by `expPurge` (`app.js:19083-19085`).

### 6.3 Threads — complex, not specified here

Threads are a **system**, not a simple action kind: a `{k:"thread", id, ref, name, tags?}` start event in the
channel room (one thread per message, earliest start wins), `{k:"thread-name", id, name}` and
`{k:"thread-state", id, closed}` lifecycle events in the channel room applied by `applyThreadFx`
(`app.js:13371-13385`, ordering guards by timestamp, starter-or-`MANAGE_THREADS` permissions), an **early
buffer** for lifecycle events that arrive before the start, an unknown-room `pending` buffer for thread messages,
a separate room per thread `roomFor("thread/"+id)` (`app.js:13127-13135`), and its own messages
(`handleThreadRow`, `app.js:13224`). Thread messages carry the same `msg/edit/del/react` payloads — only the
room differs (`m.th`). **Take it as a separate spec**; for the actions in this document it is enough to know:
look up the target's box (channel vs thread), and post the action in that box's room.

---

## 7. Sender identity binding — the exact author rule

### 7.1 Definitions

| Term | Meaning |
|---|---|
| `msg.v` | `gate.ok` for the message row: the message was **signed and its signature verified** |
| `msg.sec` | `gate.sec`: the server had an owner at the message's row |
| `msg.s` | the signer uid for signed messages; the claimed sender id for unsigned ones |
| `msg.ls` | for my own **unsigned** messages in an **unowned** server: the original claimed sender id, saved when `govMsg` swaps `msg.s` to my current uid (`app.js:3679-3682`) |
| `f.v` | `gate.ok` for the action row |
| `f.s` | the action row's signer uid (signed) or claimed sender id (unsigned) |
| `f.sec` | `gate.sec` for the action row |
| `f.mm` | the signer had `MANAGE_MESSAGES` in that channel/thread at that row |
| `f.lme` | the action row's `p.lme`, accepted **only if the row verified** (`f.v`): `f.lme = gate.ok && typeof p.lme === "string" ? p.lme : null` |
| `s.lme` | this device's **per-server legacy sender id**: the random 9-byte id stored as `hive-me-<server id>` before the account identity existed (`addServer`, `app.js:2529-2530`; `govInit`, `app.js:2844-2854`: `s.lme = s.me; s.me = ID.uid`) |

`lme` lifecycle: a fresh install that has always signed still has a random `lme` (it is created for every
server), so every `edit`/`del`/`react` it sends carries `lme` as long as `s.lme !== ID.uid`. It exists so that a
user whose old (pre-signing) messages are attributed to the random id can still edit/delete/react to them from a
signed client (`FX_KINDS`, `app.js:555`; `signEvent:562-563`).

### 7.2 The rule (verbatim logic)

`mayEdit` (`app.js:3689-3695`) — used by `edit`; `del` uses it first (`mayDelete`, `3696`):

```js
function mayEdit(msg, f) {                       // (comments added; code verbatim)
  // signed message: only a signed action by the SAME signer uid
  if (msg.v) return !!f.v && f.s === msg.s;

  // unsigned message in a server that had an owner at the action row: never editable/deletable
  if (f.sec) return false;

  // unsigned message, server still unowned:
  //   - same claimed sender id (unsigned legacy action), or
  //   - the original id before govMsg swapped my own message's id (msg.ls), or
  //   - a SIGNED action carrying lme = that original/current claimed id
  return f.s === msg.s || (!!msg.ls && f.s === msg.ls) || (!!f.lme && f.lme === (msg.ls || msg.s));
}
const mayDelete = (msg, f) => mayEdit(msg, f) || (!!f.sec && !!f.v && !!f.mm);
```

`govMsg` (`app.js:3679-3682`), which sets up case 3:

```js
function govMsg(s, msg, gate) {
  msg.v = gate.ok; msg.ev = gate.ev; msg.sec = gate.sec;
  if (!gate.ok) {                    // unsigned legacy message
    msg.ls = msg.s;                  // keep the original claimed id
    if (msg.s === s.lme && !gate.sec) msg.s = s.me;   // my own pre-signing message: show it as me
  }
}
```

`govFx` (`app.js:3683-3686`), which computes the action-row facts once:

```js
function govFx(f, gate, p) {
  f.v = gate.ok; f.sec = gate.sec; f.mm = gate.mm;
  f.lme = gate.ok && typeof p.lme === "string" ? p.lme : null;   // only a verified row's lme counts
}
```

### 7.3 Case table

| Message | Action row | Result |
|---|---|---|
| signed (`msg.v`, signer U) | signed by U | allowed (edit/delete) |
| signed | signed by someone else | ignored (unless `del` + `f.mm`, next row) |
| signed | unsigned legacy row | ignored (`!f.v`) |
| signed | signed by V with `MANAGE_MESSAGES` at that row (owned server) | **delete allowed** (not edit) |
| unsigned legacy, server **unowned** | unsigned row with `s` = message's claimed id | allowed |
| unsigned legacy, server **unowned** | unsigned row with `s` = `msg.ls` (original id after swap) | allowed |
| unsigned legacy, server **unowned** | signed row by U carrying `lme` = `msg.ls` or `msg.s` | allowed |
| unsigned legacy, server **owned** at the action row | any | edit/delete by author rule **denied** (`f.sec`); delete by signed moderator with `f.mm` allowed |
| any | action row forged/stale/replayed, banned sender, cannot see channel | dropped before `mayEdit` (gate, §1.5) |

Notes for Rust:

* The rule must be evaluated on **two different rows' facts**: the message's gate (`v`, `ls`, `s`) and the
  action row's gate (`v`, `sec`, `mm`, `lme`, `s`). Snapshot them on the message and normalize each action row
  with `govFx` before applying.
* `msg.sec` on receipt is the server's ownership **at the message row**, not now; a message sent before a claim
  stays unsigned/showable-but-not-editable after the claim. Conversely, unsigned rows that arrive **after** a
  claim are dropped, so `f.sec === true` always accompanies `f.v === true` in practice (owned server ⇒ unsigned
  rows never reach state) — but keep the explicit check to mirror upstream.
* The UI decides *whether to show* Edit/Delete by comparing `m.s === s.me` (`app.js:11932`) or
  `mine || mod` (`11975`); the **receiver's `mayEdit`/`mayDelete` is the authority** — do the same in Rust,
  and additionally allow owner/`MANAGE_MESSAGES` for delete.
* `lme` is only added by `signEvent` for `FX_KINDS` (`edit`, `del`, `react`), is inside the signature, and is
  only trusted when the row verified. A Rust client that will never post unsigned legacy rows can omit `lme`
  entirely (nothing breaks), but must still **honor** an incoming `lme` for legacy messages in unowned servers.

---

## 8. Ordering and idempotency

### 8.1 Canonical order

Rows in `public.messages` have a global `bigint identity` `id`; **the replay order is row-id order**, per room.
History pages are fetched `order=id.asc` / `beforeId` and live rows are inserted in commit order, so a healthy
client applies oldest-first. Upstream also sorts messages by `created_at` for display
(`insertSorted`, `app.js:9203-9208`; ties keep arrival order) but applies effects in arrival/id order.

Rust recommendation: **bucket rows by room and apply strictly by ascending row id**; a live row with an id lower
than the last applied one should be inserted in order and the affected state recomputed (or, simpler, re-run the
affected message's actions). Upstream itself just appends live rows; the tolerances below are what keep that
correct most of the time.

### 8.2 Idempotency mechanisms present

| Mechanism | Where | Effect |
|---|---|---|
| row-id seen set | `box.seen` / `box.seen.add(id)` (`app.js:9276`, `13228`) | the same row delivered twice is applied once |
| replay nonce | `verifyEvent` (`app.js:663-669`) | one signed payload cannot be copied into a second row; lowest row id keeps it; the copy is dropped |
| edit history dedupe | `ehKeep` skips an `rid` already in `msg.eds` (`app.js:19989`) | re-applied edit row does not duplicate history |
| edit newest-wins | `f.at >= msg.editAt` (`app.js:9214`) | older edits do not overwrite newer text; history still records them |
| delete monotone | `msg.deleted = true` (`app.js:9216`) | deleting again is a no-op; nothing resurrects a message |
| reaction map | `Map<emoji, Map<uid,name>>` (`app.js:9221-9224`) | the same reaction twice = same entry; counts cannot double; `on:false` on a missing entry is a no-op; empty emoji entry removed |
| pin map | `box.pins.set/delete` (`app.js:9376-9377`) | pinning twice = same entry; unpin twice = no-op |
| per-row-id verify cache | `s.verCache` (`app.js:645-652`) | same row's gate result reused |

### 8.3 What happens when two edits arrive out of order

Suppose edit E1 (row 10, `created_at` T1) and edit E2 (row 20, `created_at` T2 > T1).

* Arrival order E1 → E2 (normal): text = E2. `eds = [E1, E2]`; history shows pre-E1 text until E1.at, E1 text
  until E2.at (only for entries made while history was on).
* Arrival E2 → E1 (out of order): E2 applies (`editAt = T2`), then E1 arrives: `ehKeep` still appends E1 to the
  history, but `T1 >= T2` is false so **the text stays E2**. Converges to the same text and same history content.
* Same timestamp (`T1 == T2`): `>=` means the **later arrival wins**. In normal id-order replay that is E2 (the
  higher row id); under live delivery with equal timestamps an older row arriving last would overwrite — an
  accepted edge case (DB `created_at` normally distinguishes).
* An edit of an edit's own text: `ehKeep` records the text that the message had *before applying this edit*
  (`msg.t` at that moment), so history remains "what the other users would have seen before each qualifying
  edit", not a stored replacement chain. In a full replay the walk in `ehVersions` reconstructs it correctly
  even if entries arrive out of order, because it sorts by `at`/`rid`.

### 8.4 Reactions and pins: **not** order-tolerant (copy this honestly)

There is **no timestamp comparison** for `react` or `pin`. The final state is whatever the last *applied* row
says. If `on:true` (row 10) and `on:false` (row 20) for the same (emoji, sender) are delivered in reverse order,
the app ends with the reaction **present** — wrong vs. a reload, which would replay id order and end absent.
The same applies to pin/unpin and to a pin's `on` between different senders. Upstream tolerates this because
rows arrive in id order in practice (same realtime stream, history fetched by id). A Rust client should apply
actions in row-id order (or buffer out-of-order live rows) to converge; if it wants exact upstream behaviour on
partial state, note the divergence in tests rather than adding a timestamp guard upstream does not have.

### 8.5 Actions that arrive before their target message

`pendingFx` (`boxFor`, `app.js:9198`; channel `9337-9338`/`9396-9398`, thread `13282-13283`/`13317-13319`):

* target not in `box.byId` → append the normalized `f` to `box.pendingFx[ref]`, **max 100 per ref** (further
  ones dropped; `app.js:9397`, `13318`); `pin` rows do **not** use this buffer — they are applied to `box.pins`
  immediately even if the message isn't loaded;
* when a `msg` row is inserted, its buffered actions are applied in the order they were buffered (arrival
  order, not id order), then the buffer entry is deleted;
* the buffer is never expired and is capped per ref only; the map of distinct refs itself is uncapped, so a
  flood of forged refs grows memory until the client releases the room.

For Rust: buffer `(row_id, action)` and sort by row id before applying when flushing.

### 8.6 Clearing, disappearing, and other drops before apply

* fx about a message older than the channel's clear marker is dropped (`clearedId(s, chId, p.ref)`,
  `app.js:9307`);
* fx whose own row `exp` has passed is dropped, and fx about an already-disappeared message is dropped
  (`expGoneOnArrival`, `app.js:19050-19053`, using `goneSet`);
* `rowExp` (`app.js:19037-19048`) computes the fx row's expiry as its own `exp`, further limited by the parent
  thread's expiry; message expiry also folds in the channel's disappearing timer and view-once fallback as of
  the row (`outExp` mirrors this on send).

### 8.7 Full replay is the source of truth

Nothing about reactions, edit text, deleted flags, history or pins is stored on the message row; a client that
loads a channel rebuilds all of it by replaying `msg` + `edit`/`del`/`react`/`pin` in id order. The MCP server
does exactly this in `buildChannel` (`hive-mcp.mjs:2489-2549`) and is the simplest reference model to port:
`msgs[]`, `byId`, `pendingFx`, `pins`, `gone`, `seenBy`; `applyFx` at messages only (`hive-mcp.mjs:2410-2438`).

---

## 9. Optimistic UI

### 9.1 Messages only

The comment block is `app.js:13874-13888`; implementation `sendOptimistic` (`app.js:13949-13975`),
`deliverLocal` (13976), `dropLocal` (14017), `adoptLocal` (14027-14052), `localDecorate` (14054-14068),
`drawLocal` (14003), `retryLocal` (14011). Used by both the channel and thread composers.

What is shown before the row comes back:

* a local placeholder message with `id = "local:"+cn`, `local:true`, `state:"sending"`, `at` = device time,
  `s = s.me`, `n = S.name`, the text/reply/`exp`/`sl`/`im`/`gt` already set — appended **at the bottom**
  (`box.rows.push`) regardless of clocks, rendered with class `pending`; actions hidden; while files upload, a
  line "⏫ Uploading… name, name"; the reply line, ⏱ tag etc. render as usual from the payload.
* `cn` (a 9-byte random base64url string) is put **inside the encrypted payload** (`payload.cn = cn`,
  `app.js:13958-13959`) before sending; that is the reconciliation key.
* On failure (`deliverLocal` catch): `state:"failed"`, class `failed`, a "Couldn't send" line with **Retry**
  (re-delivers the *same payload object*, same `cn`) and **Delete** (drops it locally); errors about uploads /
  size show a toast too. A failed local message never becomes a real message.
* There is no timeout: it stays "sending" until the insert promise resolves/rejects.

Reconciliation (`adoptLocal`, called from `handleRowInner` msg path `app.js:9334` and thread path `13279`):

1. `cn` from the incoming message payload looks up `box.local`; require `msg.s === s.me`; else the row is a
   normal message.
2. The real row (from the insert response or the realtime echo, whichever first) is assigned onto the **same
   object** (`Object.assign(m, msg, {local:false, state:"", error:"", upNames:null, send:null})`); the local
   entry is removed; the object is removed/re-inserted by `at` and re-keyed by the real id in `byId`; buffered
   `pendingFx` for the real id are applied.
3. DOM: if the placeholder element is still the last message, text-only and nothing forces a redraw, the existing
   element is reused (id swapped, `pending/failed` classes stripped, actions unhidden, status line re-rendered);
   otherwise a full re-render happens.
4. `sendEvent` itself also replays its own row locally right after the insert (`enqueue(() => handleRow(s,row,false))`,
   `app.js:12760`; thread `13451`), so adoption often happens through that path, and the realtime echo later
   hits `box.seen` and is ignored.

### 9.2 Edits, deletes, reactions, pins: **no optimistic state**

* There is no local "edited" text, no greyed-out message, no locally toggled reaction, no locally pinned marker.
  The app sends the row and updates when it replays the returned row (which is immediate — the sender handles
  its own row right after the insert returns, not only on the realtime echo).
* The only pre-row feedback is button/dialog state through `withFeedback` (`app.js:217-238`):
  - delete: confirm dialog (unless Shift) then "Deleting…" → "Deleted" / "Not deleted" error toast
    (`deleteMessage`, `app.js:12775-12787`); if the insert fails the message stays;
  - pin: "Pinned"/"Unpinned" feedback, then a state check that throws "you need Manage messages here" if the
    row was not applied (`togglePin`, `app.js:9914`);
  - react: no feedback at all beyond the chip appearing when the row is applied (a quick-reaction count is
    updated locally for "my most used", unrelated to server state);
  - edit: the composer bar is cleared and the message changes when the row is applied; the "preview before
    sending" dialog may appear first; the composer keeps the old draft text in `S.compose.prev` for cancel.
* Consequence for a Rust GUI: the same design is simplest — send, then apply your own row locally on the insert
  response; do **not** mutate message state optimistically for actions.

---

## 10. Consolidated payload examples (signed + legacy)

```jsonc
// edit, minimum
{"k":"edit","ref":"10431","t":"corrected text","n":"Alice","s":"<uid>","v":2,"nc":"<16>","ts":1700000300000,"pk":"<87>","sig":"<86>"}

// edit, with greentext + legacy id + expiry inherited from target
{"k":"edit","ref":"10431","t":"> quoted line","gt":true,"n":"Alice","s":"<uid>","v":2,"nc":"<16>","ts":1700000300000,"pk":"<87>","sig":"<86>","lme":"xK3vQ9pLm2","exp":1700000600000}

// del
{"k":"del","ref":"10431","n":"Alice","s":"<uid>","v":2,"nc":"<16>","ts":1700000400000,"pk":"<87>","sig":"<86>"}

// react add (custom server emoji token)
{"k":"react","ref":"10431","e":"<:bee:AbCdEf12>","on":true,"n":"Alice","s":"<uid>","v":2,"nc":"<16>","ts":1700000500000,"pk":"<87>","sig":"<86>"}

// react remove
{"k":"react","ref":"10431","e":"👍","on":false,"n":"Alice","s":"<uid>","v":2,"nc":"<16>","ts":1700000550000,"pk":"<87>","sig":"<86>"}

// pin
{"k":"pin","ref":"10431","on":true,"pn":"Bob","pt":"the pinned text","pat":"2026-12-11T13:00:00.123456+00:00","n":"Alice","s":"<uid>","v":2,"nc":"<16>","ts":1700000700000,"pk":"<87>","sig":"<86>"}

// unpin (same shape, on:false)
{"k":"pin","ref":"10431","on":false,"n":"Alice","s":"<uid>","v":2,"nc":"<16>","ts":1700000800000,"pk":"<87>","sig":"<86>"}

// reply: a msg field, not a kind
{"k":"msg","t":"yes","re":"10431","rex":1700000600000,"n":"Alice","s":"<uid>","v":2,"nc":"<16>","ts":1700000000000,"pk":"<87>","sig":"<86>"}

// legacy unsigned variants (unowned servers only; no v/nc/ts/pk/sig)
{"k":"edit","ref":"10431","t":"corrected","n":"Old Client","s":"xK3vQ9pLm2"}
{"k":"del","ref":"10431","n":"Old Client","s":"xK3vQ9pLm2"}
{"k":"react","ref":"10431","e":"👍","on":true,"n":"Old Client","s":"xK3vQ9pLm2"}
```

`<uid>` = 22-char base64url, `<87>` = raw P-256 public key, `<86>` = raw r‖s signature, `<16>` = 12 random
bytes in base64url.

---

## 11. Numbers, limits, constants

| Constant | Value | Where |
|---|---|---|
| `MAX_LEN` | 2000 chars | `app.js:44` |
| `LONG_MAX` | 10000 chars (needs `LONG_MESSAGES`, or any signed sender in a DM) | `app.js:45`, `3674` |
| `CT_MAX` | 12000 chars of `ct`; only `msg`/`edit` are deflated | `app.js:46`, `4100` |
| `TS_SKEW` | 10 min | `app.js:484` |
| `UID_RE` | `^[A-Za-z0-9_-]{22}$` | `app.js:486` |
| `HISTORY` / `PAGE` | 200 / 1000 rows per fetch | `app.js:47-48` |
| `EH_MAX` | 200 edits kept per message | `app.js:19971` |
| pin `pt` | ≤300 chars (sender `snippet`, receiver re-slices 300) | `app.js:9913`, `9377` |
| pin `pn` / `n` | ≤30 chars (`clean(...,30)`, fallback `"someone"`) | `app.js:133`, `9377`, `9384` |
| reply line snippet | 120 chars | `app.js:11129` |
| `pendingFx` | ≤100 actions per target | `app.js:9397`, `13318` |
| `fxRows` for real delete | ≤400 collected, RPC slices ≤500 ids | `app.js:9210`, `4887` |
| thread id | `^[A-Za-z0-9_-]{8,40}$`; name ≤100 | `app.js:13137-13138` |
| message id | decimal string (DB `bigint`), used as-is in `ref`/`re` | `app.js:9316`, `9384` |
| room string | 64 hex chars; channel `HKDF("hive/channel/v1/"+chId)`, thread `HKDF("hive/channel/v1/thread/"+threadId)` | `app.js:395-417`, `13139` |
| `P.REACT` | `1<<13` | `app.js:2771` |
| `P.MANAGE_MESSAGES` | `1<<6` | `app.js:2770` |
| `P.SEND` / `P.ATTACH` / `P.VIEW_CHANNEL` / `P.LONG_MESSAGES` | `1<<12` / `1<<14` / `1<<16` / `1<<17` | `app.js:2771-2773` |

---

## 12. Implement in Rust — numbered checklist

Target: `clients/rust/hive-core` (uses `event::{new_event, new_event_at, verify_event, SealedEvent}`,
`session::ServerState::{open, post, seal_message}`, `model::Row`, `canon`, `settings`, `rest`).

1. **Action model.** Add `Action` (or `Fx`) with exactly the normalized fields upstream builds:
   `kind: Edit|Del|React`, `sender: String` (`p.s`), `name: String` (`clean(p.n,30) || "someone"`),
   `at: DateTime<Utc>` (row `created_at`), `row_id: i64`, `text: Option<String>` (only if `p.t` is a
   non-blank string, truncated to the text limit), `gt: bool` (`p.gt == true`),
   `emoji: Option<String>` (`one_emoji(p.e) || custom_token(p.e)`), `on: bool` (`p.on != false`),
   plus gate facts `verified: bool`, `owned_at_row: bool`, `manage_messages: bool`, `lme: Option<String>`
   (only when verified). Reject rows with no/empty `ref`.
2. **Emoji normalizer.** Port `oneEmoji`: accept a single extended grapheme cluster that contains an
   `Extended_Pictographic`/`Regional_Indicator`/keycap, ≤32 UTF-16 units, and strip a trailing U+FE0F after an
   `Emoji_Presentation` base. Port `cemoTok`: `^<:([a-z0-9_]{2,32}):([A-Za-z0-9_-]{8,24})>$`, ≤64 chars. Use
   `unicode-segmentation`; unit-test `👍`, `👍️`, `❤️` (must stay `❤️`), flags, ZWJ families, keycaps, and
   rejection of text / two emoji / lone skin tone.
3. **Builders (senders).** Using `event::new_event` with an object `Map` (it already signs/seals/compresses):
   - `edit_event(target_id, text, gt, exp?, lme?)` → `{k:"edit", ref, t, gt?, exp?}`;
   - `del_event(target_id, exp?, lme?)` → `{k:"del", ref, exp?}`;
   - `react_event(target_id, emoji, on, exp?, lme?)` → `{k:"react", ref, e, on, exp?}`;
   - `pin_event(target_id, on, author_name, snippet, author_at, exp?)` → `{k:"pin", ref, on, pn, pt, pat, exp?}`;
   - reply is a field: add `re` (and `rex` when the target has an `exp`) to the `msg` builder.
   Set `allow_zip = true` for `msg`/`edit` and **false** for `del`/`react`/`pin` — upstream only
   compresses `msg`/`edit`. Add `n` (display name) before signing; add `lme` for edit/del/react when the stored
   per-server legacy id differs from the signing uid (mirror `signEvent:562-563`).
4. **Room selection.** Actions go to the room of the target: the channel's `room_for(channel_id)` or
   `room_for("thread/"+thread_id)`; reply stays in the replying message's room; `pin` only to channel rooms.
   Never split an action into a different room or re-seal it under a different layer than the target's channel
   (§1.2/§1.3); the IV prefix must match the epoch / private-channel key in force.
5. **State: per-room box.** Add a `RoomState` with `rows`/`by_id`, `seen_row_ids`, `pending_fx: HashMap<id,
   Vec<Action>>` (cap 100/target), and `pins: HashMap<id, Pin>`; messages get `edited`, `edit_at`, `eds`,
   `t0`, `gt0`, `deleted`, `reacts: BTreeMap<emoji, BTreeMap<uid, name>>`, `re`, `rex`, `v`, `sec`, `ls`, and
   `fx_rows` (for real delete). Apply actions **only** through `apply_action(&mut msg, &action)` (pure,
   testable) plus the pin map.
6. **Author binding.** Implement `may_edit(msg, f)` and `may_delete(msg, f)` exactly as §7.2, including
   `msg.ls` / `f.lme` and the `managed delete` clause; compute `v`/`sec`/`mm` when ingesting messages and
   actions (gate). Add unit tests for every row of the §7.3 table (signed author, other signer, unsigned row,
   legacy + `lme`, legacy in an owned server, moderator delete).
7. **Apply semantics.** Port `apply_fx` verbatim (§3.2, §4.3, §5.3): edit newest-`at`-wins (`>=`) with history
   retention first; del terminal + `eds = None`; react map set/delete with the `lme`-only-when-unowned removal
   rule; bump `edited`/`edit_at`; drop invalid edits (`t` none). Port the pin branch (snapshot fields, `on:false`
   deletes, ignore in thread rooms).
8. **Edit history.** Keep `eds`/`t0`/`gt0` on every applied edit (before applying), `EH_MAX = 200`, dedupe by
   row id. Implement `eh_at(row_id)` from the settings replay: record `(settings_row_id, on)` for every
   `{k:"server-setting", key:"edithist", value}` event (owned servers only; `MANAGE_SERVER`; meta room). Implement
   `versions(msg)` as in §3.3 (sort by `at` then row id; emit replaced text only when on as of that edit's row;
   skip deleted/local). Expose `edit_history_available()` = current setting; with it off, show only "(edited)".
9. **Delete.** Mark, drop history, hide from every derived view (thread count, unread, search, reply lines show
   "deleted message"). Upstream does **not** remove the box's pin entry on an ordinary `del`, so decide explicitly
   whether the pins menu keeps a stale row (mirror upstream) or filters deleted targets (documented difference).
   If implementing "delete for real": collect action row ids on the message (cap 400), and for protected servers +
   `MANAGE_MESSAGES` call `hive_messages_delete` with `[msg_id, ...]` (cap 500) using the manage/owner token
   (`session.rs` currently lacks this RPC — add it next to `post`).
10. **Reply.** Store `re: Option<String>` and `rex: i64`; resolution/render states: loaded (author + 120-char
    snippet), deleted, not-loaded, cleared, disappeared (`rex <= now` or id in the gone set); jump-to by id.
    There is no parent-side back-reference or stored count — any reply count (inbox, issue board) is derived
    by scanning loaded messages; do not persist one.
11. **Pin.** Keep per-channel `pins` map keyed by message id; store the snapshot `pn/pt/pat/by/exp`; render a
    marker on the message and a pins list; unpin = `on:false`; thread rooms ignore pin rows.
12. **Ordering and idempotency.** Process each room's rows by ascending `id`; keep a seen-id set; keep a nonce
    table (lowest row id wins) for replay protection (already in `verify_event` — wire it into the store);
    buffer actions that precede their message and flush sorted by row id; do not add timestamp guards to
    react/pin (upstream has none); document the §8.4 divergence in a test if a live out-of-order stream is
    simulated.
13. **Gate (permission facts as of the row).** For unprotected servers: `verified = signature ok`;
    `owned = false`; `mm = false`. For owned servers: need the settings replay's `authAt(row_id)` permission
    snapshot: signed-only rows, banned check, `VIEW_CHANNEL`, and the per-kind required bits (`REACT`,
    `MANAGE_MESSAGES` for pin, none for edit/del). This depends on the governance replay (`settings.rs` currently
    handles the server name and channel create/rename) — until roles exist, implement the unprotected-server
    path + the **author rule**, and mark owned-server actions as blocked on the role replay.
14. **Legacy/compat.** Accept unsigned rows only in unowned servers (never in DMs); keep `msg.ls` and
    `msg.v`/`msg.sec`; sign all new rows (the reference does). Never trust a claimed `s` for a signed era row,
    never trust `lme` from an unverified row.
15. **Tests.** Reproduce each JSON example in §10 through `new_event` → seal → `open_row` → `verify_event` and
    assert byte-level canon parity with fixtures generated by the browser (`tools/gen-vectors.mjs` pattern);
    add replay tests: edit-out-of-order (text + history), duplicate edit row, del-before-edit (late edit must
    not resurrect/hide history), react add/remove/add, custom-emoji key, duplicate reaction, reaction before
    its message (pendingFx), pin/unpin before message, reply to deleted/disappeared/not-loaded, moderator delete
    vs legacy delete, and the unsigned/`lme` cases.
16. **Optimistic UI (GUI, later).** If `hive-gui` gets a composer: implement the local placeholder with a `cn`
    field, `pending/failed` states, retry-with-same-payload, and `adopt_local` reconciliation (§9.1). For
    actions: no optimistic state — POST, then apply the returned row locally (insert response) exactly as
    upstream does.
17. **Docs/exports.** Export the action shapes from `hive-core` (e.g. `actions.rs` public constructors) so both
    `hive-cli` and `hive-gui` share one implementation, and keep `event.rs` as the only signing path.

---

## 13. Traps and open questions (do not "fix" silently)

1. **`ref` is unvalidated**: reply/edit/del/react/pin accept any string id; an action to a nonexistent or
   cross-room id is buffered forever (`pendingFx`) or ignored. Don't add an existence check that would diverge.
2. **`del` does not clear reactions or pins** on the in-memory message (`msg.reacts` stays; `box.pins` entry
   stays). Any Rust view that iterates state directly must filter `deleted`.
3. **Late edits mutate deleted messages' hidden state**: `applyFx` edit does not check `msg.deleted`, so a late
   edit can change `t`/`eds` of a tombstoned message. It is never visible; do the same if you want exactly
   upstream's hidden state, or skip it (documented difference).
4. **Same-timestamp edits**: `>=` means last applied wins; id order (higher row id last) is the normal case.
5. **React/pin out-of-order divergence** (§8.4) is inherent; ordered application is the fix, not a timestamp.
6. **`lme` removal only when unowned**: the stale legacy-reaction edge case is upstream behaviour (§5.4).
7. **Moderator delete requires `f.sec && f.v && f.mm`**: a moderator cannot delete an unsigned legacy message in
   an unowned server (no roles) and unsigned rows can't arrive in owned servers.
8. **Edit history "on as of the edit row"** uses the settings-log row ids; do not compare wall-clock times.
9. **Pins never appear in thread rooms**, even if a row exists there; the pin branch is channel-only.
10. **Real delete needs a token**: in unprotected servers there is no token and rows remain; a moderator's
    client hides via the `del` row regardless (`realDelete` returns 0 when not protected or no permission).
11. **`n` is not the message's author name** on an edit — it is only stored on the action row (used for
    receipts), never renames the message; pin `pn` is a snapshot, so pins show stale text after edits.
12. **`exp` on actions**: rows about a disappearing message should carry its `exp` (`outExp`); a receiver drops
    a row whose own `exp` has passed (`expGoneOnArrival`), so an action row without it outlives the message in
    the log and is only skipped when its target is already in `goneSet`. Keep sending `exp` for wire parity.

---

## 14. Source index (all `upstream-hive/app.js` unless stated)

| Concern | Function(s) / lines |
|---|---|
| event-kind set, legacy comment | `FX_KINDS` 555; header comment 34-35 |
| signing / envelope / lme | `signEvent` 557-567; `canon` 550-554; `verifyRow` 645-652; `verifyEvent` 653-671; `TS_SKEW` 484; `UID_RE` 486 |
| sealing / rooms / layers | `seal` 429-439; `sealRow` 3956-3969; `rowFor` 4094-4103; `plainRow` 4104-4107; `sendSealed` 4109-4120; `layerOf` 3947-3954; `openRow` 3986-3994; `rowAllowed` 4000-4008; `chanLayer` 6047-6050; `deriveServer` 395-417 |
| permissions / gate | `P` 2768-2779; `permsIn` 2877-2891; `can` 2916; `iCan` 2917; `authAt` 2907-2914; `gateEvent` 3648-3671; `textLimit` 3674; `govMsg` 3679; `govFx` 3683; `mayEdit` 3689; `mayDelete` 3696; `dmRowOk` 23072 |
| receive (channel) | `handleRow` 2868; `handleRowInner` 9228; msg branch 9309-9359; `pin` branch 9373-9380; fx branch 9382-9400; `boxFor` 9195-9202; `insertSorted` 9203-9208; `applyFx` 9209-9226 |
| receive (thread) | `handleThreadRow` 13224; msg 13257-13296; fx 13302-13321; `threadEvent` 13325-13370; `applyThreadFx` 13371-13385; `threadRoom` 13139 |
| senders | `sendEvent` 12747-12762; `sendThreadEvent` 13442-13452; `sendFor` 13454-13458; `react` 12764-12772; `deleteMessage` 12775-12787; `togglePin` 9909-9916; `realDelete` 4884-4891; `postRow` 4084-4090 |
| compose / reply / edit | `S.compose` 961; `setCompose` 12809-12818; `startReply` 12819-12824; `startEdit` 12825-12834; `cancelCompose` 12835-12841; `replyExp` 19031; `submitComposer` 13000-13042; `setThreadCompose`/`threadStartReply`/`threadStartEdit`/`cancelThreadCompose` 13733-13763; `submitThread` 13459-13497; `gtMark` 18073; `sendCheck`/`sendCheckDialog` 18144-18236 |
| edit history | section 19959-20049: `ehSet` 19972, `ehAt` 19980, `ehKeep` 19986, `ehVersions` 19993, `ehTag` 20005, `ehOpen` 20015, `ehHead` 20036; setting wiring `applyServerSetting` 13896-13906; `applyMeta` 2694; `rebuildMeta` 2955-2964; `applyEntry` 2965-2984 |
| emoji | `EMOJI_TEST` 978; `ONE_EMOJI` 980; `normEmoji` 986; `oneEmoji` 991-995; `CEMO_ONE` 25377; `cemoTok` 25383 |
| pin display | `pinsMenu` 9917-9924; render 11149/11163; `expPurge` pin cleanup 19083-19085 |
| reply render | 11124-11133; `jumpTo` 11250; `replyGone` 19033; `expGoneOnArrival` 19050; `outExp` 19002-19029 |
| expiry | `expField` 18901; `rowExp` 19037-19048; `expTrack`/`expPurge` 19055-19101 |
| optimistic UI | comment 13874-13888; `sendOptimistic` 13949-13975; `deliverLocal` 13976-13998; `dropLocal` 14017; `adoptLocal` 14027-14052; `localDecorate` 14054-14068; `withFeedback` 217-238 |
| second client (reference replay) | `upstream-hive/mcp/hive-mcp.mjs`: `toMsg` 2346, `govMsg`/`govFx`/`mayEdit`/`mayDelete`/`applyFx` 2410-2438, `buildChannel` 2489-2549, `sameExp` 3015, tool senders 3796-3840 |
