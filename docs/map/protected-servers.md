# Hive protected servers — read + write path spec

Reimplementation spec for a **client that holds the server secret** (and therefore the protected-server
key material it has been given), for a Rust client that is **not** doing the `i.` invite-join flow yet.

Source of truth: `upstream-hive/app.js` (31,537 lines in this reference clone) and
`upstream-hive/setup-servers.sql` (+ `setup-disappearing.sql`, `setup-hardening.sql`). Line numbers are
from this clone; like the other map docs, prefer function names as anchors. Cross-references:
[crypto.md](crypto.md) §0–§4 for primitive conventions, §6 for the short overview;
[protocol.md](protocol.md) §3.3, §5.7 for the REST/realtime wire details. This document is
self-contained for the protected-server read/write path and adds what those docs do not spell out:
the exact read-side replay/key-ring algorithm, the token/caching rules, the `register`/`rotate`/`info`
contracts, the capability matrix for a bare secret holder, and the failure taxonomy.

Vocabulary: **epoch** == **server key version** (the app says "key version", the DB column is
`hive_servers.epoch`). `e = 0` is special: the key is derived from the secret. `pid` is the
protected-server id in `hive_servers`; `s.id` is the legacy secret-derived server id (pre-protection
rows still use it). The signature domain separator is `s.id`, not `pid` — easy to get wrong.

---

## 0. Bootstrap: what the secret gives you

All derivation helpers: `app.js:67` (`b64u`), `app.js:72` (`unb64u`), `app.js:77` (`hex`),
`app.js:419` (`sha256hex`), `app.js:421-426` (`hkdfRaw`/`hkdfHex`/`aesKey`), `app.js:395-417`
(`deriveServer`).

Conventions (identical to [crypto.md](crypto.md) §0):

* `b64u` = base64url, `-`/`_`, **no `=` padding**; `unb64u` also accepts `+`/`/`.
* `sha256hex(x)` = lowercase hex of SHA-256 over the **UTF-8/ASCII bytes of the string `x`**.
* `HKDF-256(ikm, info)` = HKDF-SHA256, **salt = 32 zero bytes**, output 32 bytes, `info` = ASCII bytes.
* `HKDF-AES(ikm, info)` = the same 32 bytes imported as an **AES-256-GCM** key.
* `AESGCM(key, aad, pt)` = AES-256-GCM, random 12-byte IV, AAD = ASCII bytes; seal returns
  `{iv: b64u(iv), ct: b64u(ciphertext‖tag)}` (`app.js:429-439`).
* `rand(n)` = `b64u(n random bytes)` (`app.js:78`).

Given `secret` (43-char b64u = 32 raw bytes; `deriveServer` rejects any other length):

| value | derivation | meaning |
|---|---|---|
| `key` / K₀ | `HKDF-AES(raw, "hive/aes-gcm/v1")` | AES key of epoch 0 (content + settings rows) |
| `id` | `HKDF-256(raw, "hive/server/v1")` → 64 hex | legacy `messages.server` id; the signature input uses it as the server separator |
| `metaRoom` | `HKDF-256(raw, "hive/meta/v1")` → 64 hex | settings-log room **and AAD for layer-`x` rows** |
| `roomFor(chId)` | `HKDF-256(raw, "hive/channel/v1/" + chId)` → 64 hex | channel room |
| `proof` | `HKDF-256(raw, "hive/server-proof/v2")` → 64 hex | registration proof (text!) |
| `pid` | `sha256hex(proof)` → 64 hex | protected server id (`sha256` of the **64-char proof text**) |
| `kx` | `HKDF-AES(raw, "hive/keys/v1")` | seals **key events** (layer `x:`) |
| `wt0` | `HKDF-256(raw, "hive/write/v2/e0")` → 64 hex | epoch-0 write token |
| `knockRoom` | `HKDF-256(raw, "hive/knock/room/v1")` → 64 hex | knock room |
| `knockToken` | `HKDF-256(raw, "hive/knock/write/v1")` → 64 hex | knock token (DB accepts it only in `knockRoom`) |

A **Rust client "holding the server secret" needs more than the secret to read epoch ≥ 1**:
(a) the secret; (b) a signing identity (ECDSA P-256, for posting); (c) **an ECDH P-256 private key**
(the wrap recipient key, published as `ek` in the member's signed roster event); (d) optionally a
persisted key file (`{k, m, o}`), exactly like the web app's `hive-keys-<s.id>` (`app.js:3882-3895`).
With only (a) you can: read all layer-`x` key events, read all epoch-0 content, call
`hive_server_info`, post to the knock room, and register an unregistered server. Nothing else.
(This is derived in §6.)

---

## 1. The key event (write side) — exact shape

Design comment: `app.js:3797-3837`. Constants: `KEY_KINDS = {"protect","keys"}` (`app.js:3841`),
`WRAPS_PER_ROW = 25` (`app.js:3843`), `EK_RE = /^[A-Za-z0-9_-]{87}$/` (65-byte P-256 point,
`app.js:3844`), `HEX64`/`B64K` (`app.js:3845-3846`).

Key events are ordinary **settings-log rows**: they live in `public.messages`, `room = metaRoom`,
and are the *only* rows allowed in layer `x:` (`protLayerWhy`, `app.js:4011-4019`). They are sealed
with **`kx`** (`app.js:3957` `sealRow` layer `"x"`), AAD = `metaRoom`, `iv = "x:" + b64u(nonce)`; the
row's `ct` decrypts to the signed event below. Any row whose `iv` does not start with `x:` is **not** a
key event and is rejected as one.

Sealing/posting pipeline (JS): `sendMeta` (`app.js:2627-2633`) → `signEvent` → `sendSealed(...,
"x")` → `sealRow` (`app.js:3956-3969`) → `postRow` (`app.js:4084-4090`) → `hive_post`.
The seal is done with `kx`; the *post* needs a valid **write token** for the epoch in force (§4).

### 1.1 Common signed envelope (every settings row, including key events)

`signEvent` (`app.js:557-567`); canonical JSON `canon` (`app.js:550-554`); verification
`verifyRow`/`verifyEvent` (`app.js:645-671`).

```jsonc
{
  // --- event fields (per kind, below) ---
  "by": "<legacy per-server sender id>",   // sendMeta adds this; random short id, NOT the uid (app.js:2628)
  "n": "<display name>",
  // --- signature envelope added by signEvent ---
  "s": "<uid>",            // 22-char b64u = b64u(sha256(raw ECDSA pub))[0:22]
  "v": 2,
  "nc": "<16-char b64u>",  // 12 random bytes, anti-replay
  "ts": 1765456789012,     // ms, must be within ±10 min of row.created_at (TS_SKEW, app.js:484)
  "pk": "<87-char b64u>",  // raw ECDSA P-256 public key, SEC1 uncompressed (0x04‖X‖Y)
  "sig": "<86-char b64u>"  // ECDSA-P256/SHA-256 over canon(payload without "sig") + "|" + s.id + "|" + room
}
```

Verification rules required for a faithful client (`verifyEvent`, `app.js:653-671`):
`v === 2`, `pk` is 87 chars and hashes to `s` (`uidOf`, `app.js:487`), `nc` 8..40 chars, `ts` within
`TS_SKEW` of `row.created_at`, ECDSA verifies over `canon(payload without sig) + "|" + s.id + "|" +
row.room`, and **`nc` must be unique per server**: the lowest row id that used a nonce keeps the row,
later rows are `replay` and ignored.

Important: the signature domain separator is **`s.id`** (the secret-derived legacy server id), *not*
`pid` — even for rows whose `messages.server` column is `pid`. AAD for the `x:` seal is `metaRoom`.

### 1.2 The three key-event kinds

#### `protect` — once per server, owner only

Written by `protectServer` (`app.js:4301-4338`, event at `4329-4330`) or `createServer`
(`app.js:2578-2606`, event at `2596`); accepted by `protWhy`/`applyProt` (`app.js:4021-4081`).

```jsonc
{
  "k": "protect",
  "pid": "<64 hex>",           // must equal deriveServer(secret).pid
  "e": 0,                      // 0 = brand-new protected server; 1 = existing server newly protected
  "kid": "<64 hex>",           // optional; the current app sends it for e=1, not for e=0
  "epk": "<87-char b64u>",     // ephemeral ECDH P-256 public key for this row's wraps
  "w": [ /* wraps, see 1.3 */ ],
  "by": "...", "n": "...", "s": "...", "v": 2, "nc": "...", "ts": 0, "pk": "...", "sig": "..."
}
```

* Authorization (`protWhy`, `app.js:4023-4027`): signer must be the server owner, `g.prot` must be
  unset, `m.pid === s.pid`, the **row's `messages.server` must be `pid`**, `e ∈ {0,1}`, `w` is an
  array, `kid` absent or 64-hex.
* `e=0` (new protected server, `createServer` at `app.js:2581-2596`): the key is `K₀` from the
  secret; wrap content is `{e:0, m, o}` (usually a single wrap to the owner — `k` is omitted because
  it can be derived).
* `e=1` (existing server, `protectServer` at `app.js:4318-4331`): a **fresh random** `K₁`, `M`, `O`
  are generated and persisted *before* the `hive_server_register` call (`app.js:4315-4317`); wraps
  carry `{e:1, k: b64u(K₁), m?, o?}`; `kid = sha256hex("hive/srvkey|" + b64u(K₁))`.
  Rationale: the old secret link must stop unlocking the (now protected) history.
* Apply (`applyProt`, `app.js:4066`): `g.prot = {pid, at: <row id>}`, `g.epoch = e`,
  `g.epochs = [{e, at: <row id>, kid}]`, then `noteWraps()` (§2.4).

#### `keys` with `rot:true` — a key rotation (kick / ban / reset / group-leave)

Written by `rotateKey` (`app.js:4277-4297`; event built at `4285-4293` through `postKeyRows`,
`app.js:4267-4272`); accepted by `protWhy` (`app.js:4030-4039`) and applied by `applyProt`
(`app.js:4067-4076`).

```jsonc
{
  "k": "keys",
  "rot": true,
  "e": 3,                          // must be exactly g.epoch + 1 at replay time
  "kid": "<64 hex>",               // sha256hex("hive/srvkey|" + b64u(K_e)); optional for old clients
  "epk": "<87-char b64u>",         // ephemeral ECDH pub for THIS row's wraps
  "w": [ { "u": "<uid>", "iv": "<b64u>", "ct": "<b64u>", "m": 1, "o": 1 }, ... ], // ≤ 25 per row
  "prev": { "iv": "<b64u>", "ct": "<b64u>" },   // only when e >= 2, see 1.3
  "by": "...", "n": "...", "s": "...", "v": 2, "nc": "...", "ts": 0, "pk": "...", "sig": "..."
}
```

* Authorization: `e === g.epoch + 1`; `kid` absent or 64-hex; actor is the owner **or** has any of
  `Kick`/`Ban`/`Manage server` (permission bits `1<<4 | 1<<5 | 1<<1`, `MOD_PERMS = 0x32`,
  `app.js:2768-2779`, `app.js:3839`). Note the row must still be sealed with a key the reader has
  (layer `x:` makes that always true for secret holders) and must come through `pid` after
  `g.prot.at`.
* Apply: `g.epoch = m.e`; `g.epochs.push({e, at: <row id>, kid})`; `noteWraps()`.
* A rotation **must** wrap the new key to at least the owner (realistically: every member per
  `keyMembers`, §2.4), otherwise those members are locked out. The removed member(s) are simply absent.

#### `keys` without `rot` — a grant (extra wraps at the current epoch)

Written by `grantMember` (`app.js:4629-4633`), `grantJoin` (`app.js:4614-4627`, adds `admit`) and as
the **continuation rows of a large rotation** (`postKeyRows`, `app.js:4267-4272`). Accepted by
`protWhy` (`app.js:4037-4039`), applied by `applyProt` (`app.js:4067-4076`).

```jsonc
{
  "k": "keys",
  "e": 3,                          // must equal g.epoch at replay time
  "epk": "<87-char b64u>",
  "w": [ ... ],
  "admit": { "u": "<uid>", "inv": "<invite id>", "req": "<join row id>" },  // invite flow only, optional
  "by": "...", "n": "...", "s": "...", "v": 2, "nc": "...", "ts": 0, "pk": "...", "sig": "..."
}
```

* Authorization: `e === g.epoch`; actor is owner **or** (`g.access[actor] >= g.epoch` **and** the
  actor is in the roster and has not left) — `app.js:4038-4039`.
* **Wrap chunking, critical detail:** `postKeyRows` emits the *first* row as `{...first, e, epk, w}`
  where `first` carries `rot:true`, `kid`, `prev` for a rotation (or the `protect` fields); every
  later chunk is a **plain grant** `{k:"keys", e, epk, w}` — *without* `rot`. Readers must treat the
  later chunks as grants at the (new) current epoch; writers must emit them the same way. A rotation
  of ≤ 25 recipients (the normal case, because the rotator's own wrap is first in the list) is one
  single row.
* Every row has its own `epk` (one ephemeral ECDH key per row, reused for that row's ≤ 25 wraps;
  `makeWraps`, `app.js:4136-4148`).

### 1.3 Wraps and the `prev` chain

`makeWraps` (`app.js:4136-4148`), `wrapKeyFor` (`app.js:4130-4134`), `unwrapFrom` (`app.js:4149-4156`).

For a recipient with uid `u` and published ECDH public key `ek` (b64u, 87 chars, from the signed
roster/profile event):

```
ctx      = pid                                   // server keys; channel keys use pid+"|ch|"+chId
shared   = ECDH(ephemeral_priv, ek)              // P-256, 32 bytes
wrapKey  = HKDF-AES(shared, "hive/wrap/v1|" + ctx + "|" + u)
{iv,ct}  = seal(wrapKey, "hive/wrap|" + ctx + "|" + u, content)

content  = {
  "e": <epoch the wrap is for>,
  "k": "<43-char b64u K_e>",     // omitted for e=0 (derivable) and for secret-only lobby grants
  "m": "<43-char b64u manage token>",  // optional
  "o": "<43-char b64u owner token>",   // optional
  "s": "<43-char b64u server secret>"  // only in a lobby "grant" wrap (invite flow; out of scope)
}

w entry  = { "u": u, "iv": iv, "ct": ct, "m": 1?, "o": 1? }   // m/o flags are hints, content decides
```

* `m`/`o` flags on the entry are what `noteWraps` (`app.js:4054-4063`) uses to record
  `g.maccess[u]` / `g.oFrom[u]` without decrypting; the actual tokens are inside `content`.
* The owner token is only wrapped by the owner (`absorbKeys`, `app.js:4176`) and only appears in the
  owner's own wrap at `protect`, in `protTransfer` (`app.js:4902`), and in `ownerKeyToMe`
  (`app.js:4908-4913`).
* `prev` (rotations with `e >= 2`, `app.js:4292`):
  `seal(K_e, "hive/prev|" + s.id + "|" + e, {"k": b64u(K_{e-1})})` — note the AAD uses **`s.id`**
  (not `pid`) and the epoch. This is how history back to the start is readable after a rotation
  (`walkPrev`, `app.js:4190-4207`). A forged `prev` cannot open under the real `K_e`, so readers try
  every collected `prev` candidate (and, during the prepass, every candidate key).
* `kid` commitment (`skidOf`, `app.js:3907`): `sha256hex("hive/srvkey|" + b64u(K_e))`. A wrap that
  carries a key hashing to something other than the event's epoch `kid` is refused
  (`learnKey`, `app.js:3910-3918`). Old clients' rotations have no `kid`; then the first authorized
  key for that epoch wins (documented compromise, `HANDOFF.md:135-144`).

---

## 2. The key ring (read side): key events → `epoch -> AES key`

State (`protInit`, `app.js:3880-3894`; `govDefaults`, `app.js:2821-2842`):

```
s.ks = { k: {e: b64u(K_e)}, m: {e: tokenText}, o: tokenText|null, c: {…channel keys, out of scope} }
s.ek = map e -> imported AES key          // in-memory
s.wtc = map e -> write-token hex          // in-memory
s.kc/s.ekc = candidate keys by epoch      // in-memory, prepass only
g = { prot: {pid, at} | null, epoch, epochs: [{e, at, kid}], access, maccess, oFrom, roster, roles,
      memberRoles, bans, owner, secured, moved, … }
```

`s.ks` is persisted per server under `hive-keys-<s.id>` (`app.js:3882-3895`); the other maps are
rebuilt each session. `hasKey(s,e) = (e === 0 || !!s.ks.k[e])` (`app.js:3896`).

### 2.1 Current epoch

* During replay, `g.epoch` is set by the last **accepted** `protect` (its `e`) and then advanced by
  every accepted `keys` with `rot:true` (its `e`, which must equal old `g.epoch+1`).
* Per row, `epochAt(g, id)` (`app.js:3996`) walks the ascending `g.epochs = [{e, at, kid}]` list and
  returns the `e` of the last entry with `at < id` (0 before the first). `protect` seeds the list;
  each rotation appends.
* A client that just *created* a rotation must use its new epoch for sealing/posting **before** the
  event round-trips: `s.wEpoch = e` (`app.js:4290`, `app.js:4327`), and
  `curEpoch(s) = max(g.prot ? g.epoch : 0, s.wEpoch || 0)` (`app.js:3939`).
* A locked client still learns `g.epoch` from the `x:`-sealed events even though it cannot decrypt
  current content rows. Caveat: authorization of a rotation signed by a *moderator* needs the
  moderator's role state, which may sit in unreadable rows; rotations signed by the owner (or by a
  moderator whose roles were granted before the client went locked) always authorize. A key event
  that cannot be authorized while locked is ignored (audit), and a full replay after unlock
  (`rebuildMeta`) then picks it up.

### 2.2 First-load prepass: candidate keys (untrusted)

`readMeta(s, false)` (`app.js:9504-9528`) loads the **whole** settings log by row id (pages of 1000,
≤ 30 pages per pass, `app.js:47-49`; optional IndexedDB cache `hive-meta`) and then calls
`keyPrepass` (`app.js:4209-4217`) **before** replay:

1. For every raw row whose `iv` starts with `x:`: `unseal(kx, metaRoom, iv[2:], ct)`; skip failures.
2. If `payload.k ∈ {"protect","keys"}`: `absorbKeys(s, payload, null)` — for every wrap with
   `w.u === myUid`, unwrap (2.3). Because nobody has authorized this event yet, the key is only added
   as a **candidate**: `candAdd(s, e, k)` (`app.js:3922-3928`), max 8 distinct candidates per epoch.
3. `walkPrev(s, cand=true)` (`app.js:4190-4207`): use candidate keys to decrypt `prev` blobs and add
   `K_{e-1}`, `K_{e-2}`, … as candidates.

Candidates exist because the reader cannot know who was allowed to write a key event until the
replay runs; a first load must nevertheless be able to open rows that come before / around the key
event in the log. **Candidates only open rows. They never seal, never post, never mark the server as
unlocked, and never count as "I have the key"** (security-audit fix, `HANDOFF.md:135-144`).

### 2.3 Finding and unwrapping my copy

`absorbKeys` (`app.js:4164-4187`) + `unwrapFrom` (`app.js:4149-4156`):

1. Scan the event's `w[]` for entries with `u === myUid`. (The uid is the signing identity uid; the
   wrap is addressed to that identity's **ECDH** key, so you need the ECDH private key, not the
   signing key, to unwrap.)
2. For each of `[current ECDH private key, previous ECDH private keys (≤ 5)]`:
   `shared = ECDH(priv, m.epk)` → `HKDF-AES(shared, "hive/wrap/v1|" + pid + "|" + u)` →
   `unseal(wrapKey, "hive/wrap|" + pid + "|" + u, w.iv, w.ct)`.
3. `content` must be an object. With authorization (`auth != null`):
   * `content.k`: `learnKey(s, g, m.e, content.k)` — accepts only `e >= 1`, 43-char b64u, **and**
     `skidOf(k)` equals the `kid` recorded in `g.epochs` for that epoch (when a `kid` exists). It
     replaces a previously learned key for that epoch and clears the cached AES key and write token.
   * `content.m`: store `s.ks.m[m.e] = m` only if the event's actor is the owner or a moderator
     (`isModIn` = owner or `KICK|BAN|MANAGE_SERVER|MANAGE_MESSAGES`, `app.js:4264`, `MSG_MOD` bits
     `0x72`) and no manage token for that epoch exists yet.
   * `content.o`: store `s.ks.o = o` only if the event's actor is the owner.
   During the prepass (no authorization) the same unwrap yields only a candidate key.
4. `prev` blobs are collected per epoch (max 5) and `walkPrev(s)` walks backwards once the newer key
   is learned: `unseal(K_e, "hive/prev|" + s.id + "|" + e, prev.iv, prev.ct)` → `{k: b64u(K_{e-1})}`
   → `learnKey(e-1, …)`; repeat until no progress (`app.js:4190-4207`).

### 2.4 Replay: authorizing key events (`handleRowInner` → `metaArrived` → `applyEntry`)

Settings row dispatch: `handleRowInner` (`app.js:9228-9259`, meta branch at `9230-9258`),
`metaArrived` (`app.js:2944-2954`), `rebuildMeta` (`app.js:2955-2964`), `applyEntry`
(`app.js:2965-2987`), `authorize` (`app.js:2993-3042`), `applyProt` (`app.js:4054-4081`).

Per settings row (in ascending row id order):

1. Deduplicate by row id (`metaSeen`); live rows arriving before the initial load is done are queued
   (`metaHeld`). Keep the replayed log sorted by id; insert out-of-order rows and rebuild
   (`metaArrived` inserts and calls `rebuildMeta`, which resets governance state and replays all).
2. `openRow(s, metaRoom, row)` (`app.js:3986-3994`): layer from `iv` (`layerOf`, `app.js:3947-3954`)
   — `x` → `kx`; `e<n>:` → `epochKey(n)`; no prefix → epoch 0; else fall back to candidates. If no
   key exists → `{locked: n}` and the row is **held** (`holdRow`, cap 3000, `app.js:4219`) and
   retried after a key is learned (`unlockRows`, `app.js:4220-4240`).
3. Verify the signature (`verifyRow`, `app.js:645-652`; `verifyEvent` rules in §1.1) →
   `e.ver = {ok, uid}` / `{ok:false, why}`.
4. `authorize(s, e, actor)` → null or a reason. For protected servers this includes:
   * `protLayerWhy` (`app.js:4011-4019`): `KEY_KINDS` must be layer `x`; non-key events must **not**
     be layer `x`; after `g.prot.at`, the row's `messages.server` must be `pid`; non-`x` rows must
     have `layer >= g.epoch` ("sealed with an old server key").
   * signature valid (not forged / stale `ts` / replayed `nc`), actor not banned (`app.js:3016-3017`),
     not a rekeyed old identity (`g.moved`), the server has an owner, and
   * `protWhy` (§1.2) for `protect`/`keys`.
   Ignored events are recorded in `g.ignoredList` (audit) but have no effect.
5. Accepted: `applyGov`/`applyMeta` (governance state), then — because it is a `KEY_KIND` —
   `absorbKeys(s, m, {actor, g, id})`: the authorized absorb of keys/manage/owner tokens (§2.3),
   deduplicated by row id (`s.absorbed`). If a key was learned, held rows are replayed.
6. `noteWraps` (`app.js:4056-4063`) runs for both `protect` and every `keys` event (rot or grant):
   `g.access[u] = max(g.access[u], e)`, `g.maccess[u] = max(…, e)` where the wrap has `m:1`, and
   `g.oFrom[u] = actor` when the wrap has `o:1` **and** the actor is the owner. This is per-event
   metadata (independent of whether *I* could unwrap), used to decide who still needs a grant
   (`protTick`, `app.js:4645-4665`).

### 2.5 Row acceptance for content rows

`rowAllowed` (`app.js:4000-4008`) — for message/channel rows (channel-private-key rows are out of
scope here):

```
layer = parse iv prefix: "x" (never content) | integer epoch | "plain" (plaintext channel)
if layer == "x": drop
if !g.prot || row.id <= g.prot.at: accept layer != "c"       // pre-protection rows, any server id
if row.server != g.prot.pid: drop                             // direct inserts under the old id are junk
needed = epochAt(g, row.id)
accept layer == "plain" || layer >= needed                    // "sealed with the epoch in force or newer"
```

Then the signature/permission gate applies: `gateEvent` (`app.js:3648-3671`) requires a valid
signature once the server has an owner, checks bans, `VIEW_CHANNEL`, and the permission for the kind
(`SEND` for messages, `REACT`, `MANAGE_MESSAGES` for pins, …), judged **as of the row id**
(`authAt`, `app.js:2907-2913`). A non-member with the current write token is not rejected by
membership alone — permission bits of `@everyone` apply (see §6); the removed-member protection is
the key + write token.

### 2.6 Missing key → "locked"

* Definition: `locked(s) = !!(s.g && s.g.prot && !hasKey(s, s.g.epoch))` (`app.js:3941`).
* Rows sealed with an epoch the client has no key for are **held, not dropped** (`openRow` returns
  `{locked: n}` → `holdRow` / `ckHold`); when a key is later learned (`s.keyGot`) they are replayed
  (`unlockRows`). Held settings rows force a full replay rebuild (`metaDirty`).
* Visible UX: banner "🔒 You don't have this protected server's key: you were removed, or you came in
  with an old link…" or, if still in the roster, "…key changed while your Hive couldn't get it.
  Someone in the server lets you back in automatically…" (`app.js:3724-3731`); composer placeholder
  "You don't have this server's current key" (`app.js:3745`); protected-settings/invites cards show a
  lock and skip their RPCs (`app.js:6718`, `6757`); `rosterSync` returns early (`app.js:3613`);
  invites throw (`app.js:4361`); the client's own `sealRow` throws before any network call
  (`app.js:3966`).
* A locked client that is still in the roster asks for the key in the knock room
  (`knockMaybe`, `app.js:4667-4677`, out of scope here, but the knock *token* it uses is derived from
  the secret — §6).

### 2.7 Other read-path data the replay needs

To authorize `keys`/`protect` events faithfully you need the governance subset of the settings log:
`genesis`/`claim` (owner, `secured`), `owner` (transfer), `role`/`role-delete`/`role-order`/
`member-roles` (permission bits), `member`/`profile` (roster, `left`, published `ek`), `leave`,
`kick`/`ban`/`unban` (roster flags, bans), `rekey` + `g.moved` (old identities), plus `protect`/
`keys`. Permission bits used by the protected-server rules (`app.js:2768-2779`):
`ADMIN=1<<0`, `MANAGE_SERVER=1<<1`, `MANAGE_ROLES=1<<2`, `MANAGE_CHANNELS=1<<3`, `KICK=1<<4`,
`BAN=1<<5`, `MANAGE_MESSAGES=1<<6`, `CREATE_INVITE=1<<8`, `SEND=1<<12`, `REACT=1<<13`,
`ATTACH=1<<14`, `TIMEOUT=1<<15`, `VIEW_CHANNEL=1<<16`. `permsIn` (`app.js:2877-2891`):
owner → all; banned/rekeyed → 0; else `@everyone` perms OR union of member-role perms; `ADMIN` → all;
channel overrides and timeouts only matter for channel rows. For a first Rust version, implement the
owner + roster + roles subset; you can over-accept old events but must not over-accept key events
(the whole point of the `kid` + authorization design).

---

## 3. `epochKey(s, e)` and the candidate-key fallback (`candKeys`)

`epochKey` (`app.js:3897-3904`), `candAdd`/`candKeys` (`app.js:3922-3936`), `openRow`
(`app.js:3986-3994`).

```
epochKey(e):
  if s.ek has e: return it
  if e == 0: key = K₀     (already in s.ek)
  else: raw = s.ks.k[e]; if absent → null
        key = AES-GCM(raw 32 bytes)         // K_e IS the AES key; no HKDF on top
  cache and return
```

* `candKeys(e)` returns the imported AES keys for the prepass candidates of epoch `e` (≤ 8), cached
  in `s.ekc`. They come from `candAdd`, i.e. from `absorbKeys` with `auth == null` during
  `keyPrepass`, and from `walkPrev(..., cand=true)` (previous-version blobs decrypted with candidate
  keys).
* **When several keys are tried:** `openRow` first tries the exact `epochKey`; only when no key for
  that epoch exists does it iterate `candKeys(e)` and take the first that authenticates (wrong keys
  simply fail the GCM tag). That is the first-load situation: the key events are `x:`-sealed (always
  readable), but the replay that proves which key is legitimate has not run yet, and history rows
  may be ordered around the key event. Candidates are also what the prepass uses to try the `prev`
  blobs it finds before the replay has authorized anything (a forged `prev` simply fails to open).
* **Why the separation:** layer `x:` is sealed with `kx`, and any secret holder can post code-shaped
  junk there if they have a write token; a member with the current key could also wrap a wrong key
  under a plausible event. Only an event the replay **authorized** may change `s.ks`; the `kid`
  commitment prevents an authorized actor from wrapping a different key than the event announces.
  Candidate keys live in memory only and never unlock the server (`hasKey`/`locked` ignore them).

---

## 4. The write token, `hive_post`, `hive_post2`, and the stale-key retry

### 4.1 Write-token derivation (confirmed)

`writeToken` (`app.js:3942-3946`), `deriveServer` (`app.js:413`):

| epoch | token = | stored hash `hive_servers.write_hash` |
|---|---|---|
| `e = 0` | `wt0 = HKDF-256(secret_raw, "hive/write/v2/e0")`, 64 lowercase hex | `sha256hex(wt0)` |
| `e ≥ 1` | `HKDF-256(K_e_raw, "hive/write/v2")`, 64 lowercase hex | `sha256hex(token)` |

So the brief's `HKDF(K_e, "hive/write/v2")` is **yes for e ≥ 1**, with HKDF-SHA256, salt = 32 zero
bytes, 32-byte output, lowercase hex. Epoch 0 is the special case: the IKM is the raw secret and the
info carries `/e0`. The DB compares `sha256hex(token_text)` (`hive__h`, `setup-servers.sql:82-85`) —
hash the token's **text**, not the decoded bytes.

Caching (JS): `s.wtc` map `epoch -> token hex`, filled lazily; invalidated by `learnKey` (which can
replace a key), by `rotateKey`/`protectServer` when they install fresh keys; K₀'s token is the
derived `wt0` field, never cached separately. In Rust: same lazy cache keyed by epoch, clear on any
key change. Never persist the cache (cheap to recompute); do persist `ks.k`/`ks.m`/`ks.o`.

### 4.2 Sealing and posting a row

`sealRow` (`app.js:3956-3969`), `rowFor` (`app.js:4094-4103`), `postRow` (`app.js:4084-4090`),
`sendSealed` (`app.js:4109-4120`).

```
e = explicit layer (e.g. for old-epoch backfill) ?? curEpoch()
key = epochKey(e)                       // none → error: "You don't have this server's current key…"
{iv,ct} = seal(key, room, payload)      // AAD = the room string
ivField = (e ? "e" + e + ":" : "") + iv // epoch 0 has NO prefix
postRow(room, ivField, ct)
```

`postRow(s, room, iv, ct, token = null, exp = null)`:

* Not protected (`!gated(s)`) and no token → direct `INSERT` into `messages` (legacy servers only;
  **never** for a protected server: the INSERT policy accepts a row only when its `server` id is *not*
  in `hive_servers`, so a `pid` is refused with `42501`; the unregistered legacy `s.id` still accepts
  direct inserts but every current client drops those rows after the protect event).
* Protected: `p_token = token ?? writeToken(curEpoch(s))`; call
  `RPC hive_post {p_server: s.pid, p_room: room, p_iv: iv, p_ct: ct, p_token}`; if `exp` is set use
  `hive_post2` with `p_expires_at` (§4.4).
* Returns a row-shaped object `{id: Number(r.id), server: s.pid, room, iv, ct, created_at:
  r.created_at}` (`app.js:4089`).

`sendSealed` wraps `rowFor` + `conn.send` and is the only place chat/meta rows are posted:
`sendMeta` and message/thread sends go through it (`app.js:2627`, `12759`, `13450`, `21188`, …).
`rowFor` compresses long messages (`ct > 12000`) as `[0x00] + deflate-raw(JSON)`; it explicitly
never compresses `layer === "x"` and never the meta room (`app.js:4100`) — so key events and settings
rows are plain JSON ciphertext. A Rust reader must implement the `0x00`-prefixed deflate fallback for
channel messages.

### 4.3 `hive_post` — exact DB contract

`setup-servers.sql:133-165`:

```
public.hive_post(p_server text, p_room text, p_iv text, p_ct text, p_token text) returns json
  v_h := hex(sha256(text(p_token)))
  validate p_server, p_room are 64 lowercase hex          // else 'Bad server id/room id. This needs the
                                                          //       newest version of Hive, please reload…'
  server row must exist, not deleted                      // 'This server isn't protected (or doesn't exist).'
                                                          // 'This server was deleted by its owner.'
  accept iff:
     v_h == write_hash                                    // any room
  or (p_room == knock_room and v_h == knock_hash)         // only the knock room
  or exists invite with server, lobby_room = p_room, lobby_hash = v_h,
     not revoked, not expired                             // only that invite's lobby room
  else raise 'The server key changed, or you are no longer in this server.'
       using errcode='P0001', hint='hive-stale'
  insert into messages (server, room, iv, ct)             // server = p_server = pid
  return {id, created_at}                                 // json_build_object
```

Notes for Rust:

* `p_iv`/`p_ct` are not validated by the function; the `messages` table constraints apply
  (`setup.sql:10-17`): `server`/`room` `^[0-9a-f]{64}$`, `iv` length 8..32, `ct` length 1..12000.
  `created_at` is the DB clock (setup-hardening revokes client control of it; a BEFORE INSERT flood
  brake also applies — `setup-hardening.sql:58-98`, 60 rows/10 s per server and per room, raises
  `P0001` with hint `Hive flood brake (setup-hardening.sql)`).
* PostgREST success returns the JSON object as the response body, e.g.
  `{"id":123456,"created_at":"2026-12-11T12:34:56.789+00:00"}`. Parse `id` as i64 (or as JSON number;
  JS does `Number(...)`).
* Error responses are HTTP 400 with `{"code":"P0001","details":null,"hint":"hive-stale","message":…}`.
  The JS helper copies `code` and `hint` onto the JS Error (`serverRpc`, `app.js:3850-3869`). A Rust
  client should classify on `hint` first, then the message regex, exactly like `isStale`
  (`app.js:3870`).

### 4.4 `hive_post2` (disappearing rows) and `withExpiry`

`setup-disappearing.sql:90-117`:

```
public.hive_post2(p_server, p_room, p_iv, p_ct, p_token, p_expires_at timestamptz default null)
  returns json
  if p_expires_at not null and (<= now() or > now() + 30 days 5 minutes)
     raise 'A disappearing message must expire in the future and at most 30 days from now.'
           errcode P0001, hint 'hive-expiry'
  r := hive_post(...)                     // same checks/tokens/errors/return
  if p_expires_at not null: update messages set expires_at = p_expires_at where id = r->>'id'
  return r
```

`withExpiry` (`app.js:18947-18955`), `disRpc` (`app.js:18958-18964`), `disMissing`
(`app.js:18927-18928`): the expiry value is **inside the signed payload** (`payload.exp`, epoch ms),
never sent in the clear except as `expires_at`; it is only usable when `setup-disappearing.sql` ran.
Client behavior:

1. `exp == null` → `hive_post`.
2. `exp != null` → try `hive_post2` with `p_expires_at = ISO-8601(exp)`.
3. If the function/column is missing (`PGRST202`, `PGRST204`, `42883`, `42703`, or a message matching
   `/expires_at|hive_post2|hive_sweep|could not find the function|permission denied for (table|column)/i`)
   → remember "no disappearing SQL" and post with plain `hive_post` (the expiry still lives in the
   payload, so clients hide it on time).
4. If `hint == "hive-expiry"` → post with plain `hive_post` (expiry not stored).
5. Other errors propagate.

`disRpc` deliberately does **not** run through `serverRpc`, so a missing `hive_post2` cannot flip the
"protected servers not installed" flag.

### 4.5 Stale-key retry loop (`isStale`)

`isStale` (`app.js:3870`): `e.hint === "hive-stale" || /key changed/i.test(e.message)`.

Two retry wrappers:

* `sendSealed(s, room, payload, layer)` (`app.js:4109-4120`) — chat and settings rows:
  reseal+post in a loop; on stale and while `gated(s)` and `i < 3`: `sleep(700 * (i+1)) ms`, then
  `readMeta(s, true)` (catch-up read of the settings log — this learns the new key through the key
  event when it is wrapped to me), reseal with the new `curEpoch` and retry. After 3 retries the
  error propagates to the UI.
* `withWrite(s, fn)` (`app.js:4122-4127`) — RPCs that need the write token (`hive_invite_list`,
  `hive_expire_early_p`, …): same pattern, max 2 retries.

Retry is deliberately *outside* `postRow`: direct `postRow` callers (knock, lobby grant) do not
retry. There is no grace window for an old token — the DB flips `write_hash` the moment
`hive_server_rotate` commits; the retry exists so an honest member who raced a rotation recovers
(`app.js:3815-3819` comments the design). If the client is **locked** (no new key wrapped to it),
`readMeta` will not unlock it: the retries end with the stale error and the UI's lock banner.

---

## 5. Server registration: `hive_server_info` / `register` / `rotate` (+ token hashes)

All three are SECURITY DEFINER Postgres functions on the anon RPC surface; nothing about them is
encrypted. Call via `POST /rest/v1/rpc/<name>` with the anon key and JSON object args.

### 5.1 `hive_server_info(p_server text) returns json` — `setup-servers.sql:170-178`

```jsonc
// response
{ "registered": true, "epoch": 3, "deleted": false }
{ "registered": false }                            // no row (or a malformed/unknown id — no hex check)
```

* No auth, no validation; safe to call for any id.
* Used as the "is `setup-servers.sql` installed?" probe with `p_server = "0"*64`
  (`protAvailable`, `app.js:3872-3878`): a missing function answers `PGRST202`/`42883`, which the app
  turns into `Server setup needed: setup-servers.sql hasn't been run on this Hive's database yet.`
* Also used to detect a deleted server at load (`protAfterLoad`, `app.js:4679-4687`:
  `registered && deleted` → the client leaves and toasts "…was deleted by its owner") and by the
  block-a-DM code to read the current epoch (`app.js:22998`).

### 5.2 `hive_server_register(...)` — `setup-servers.sql:180-212`

```
args: p_proof text, p_epoch int, p_write_hash text, p_manage_hash text,
      p_owner_hash text, p_knock_room text, p_knock_hash text
returns: {"id": "<pid>", "epoch": <stored epoch>}
```

Validation and semantics:

* `p_proof`, the three hashes, `p_knock_room`, `p_knock_hash` must each be exactly 64 lowercase hex
  (`hive__hex64`): otherwise `Bad <what>. This needs the newest version of Hive, please reload the
  page.`
* `p_epoch` must be `0` or `1` (`Bad key version.`).
* `pid = sha256hex(p_proof)` (hash of the **proof text**). First registration wins.
* If the row exists: it is a successful retry **only if** `deleted_at is null` **and**
  `owner_hash = p_owner_hash` **and** `write_hash = p_write_hash`; then it returns the stored
  `{id, epoch}`. Any other difference raises `This server is already protected.`
* Rate limit: ≥ 500 new protected servers created in the last hour → `Too many new protected servers
  right now. Please try again later.`
* Inserts `(id, epoch=p_epoch, write_hash, manage_hash, owner_hash, knock_room, knock_hash)`;
  `rotated_at`, `created_at` default to now; `deleted_at` null.

What the hashes are (see §5.4): `p_write_hash` = `sha256hex(writeToken_for_p_epoch)`,
`p_manage_hash` = `sha256hex(manage_token_text)`, `p_owner_hash` = `sha256hex(owner_token_text)`,
`p_knock_room` = the derived knock room (not hashed), `p_knock_hash` =
`sha256hex(knock_token_text)`.

The app's two call sites:

* **New protected server** (`createServer`, `app.js:2578-2606`): `secret = rand(32)`,
  `d = deriveServer(secret)`, fresh `M = rand(32)`, `O = rand(32)`, `keys = {k:{}, m:{0:M}, o:O}`
  persisted under `hive-keys-<d.id>` **before** the RPC; register
  `(proof=d.proof, epoch=0, write=sha256hex(d.wt0), manage=sha256hex(M), owner=sha256hex(O),
  knock_room=d.knockRoom, knock_hash=sha256hex(d.knockToken))`; then `addServer` (from here on
  `preProt` makes every post go through `hive_post` with `pid`), post `genesis`, then the
  `protect` event at `e=0` with a self-wrap `{e:0, m:M, o:O}`.
* **Existing server newly protected** (`protectServer`, `app.js:4301-4338`): owner only; fresh random
  `K₁`, `M`, `O` persisted first; register `(epoch=1, write=sha256hex(writeToken(K₁)),
  manage=sha256hex(M), owner=sha256hex(O), knock_room/knock_hash as derived)`; then the `protect`
  event at `e=1` with `kid` and wraps to `keyMembers`. A failed register restores the old values and
  only then tolerates `already protected`.

### 5.3 `hive_server_rotate(...)` — `setup-servers.sql:214-234`

```
args: p_server text, p_auth text, p_epoch int, p_write_hash text, p_manage_hash text
returns: {"epoch": <new epoch>}
```

* Server must exist and not be deleted (`hive__server`, `setup-servers.sql:96-105`).
* New write/manage hashes must be 64 hex.
* `p_auth`: `sha256hex(p_auth)` must equal `manage_hash` **or** `owner_hash`
  (`hive__may_manage`), else `You don't have the moderator key of this server.`
* `p_epoch` must be non-null and exactly `epoch + 1`, else
  `Someone else changed the server key just now. Please try again.` with hint `hive-epoch`.
  (Second-writer-wins protection: two concurrent rotations cannot both commit.)
* Updates `epoch = p_epoch`, `write_hash = p_write_hash`, `manage_hash = p_manage_hash`,
  `rotated_at = now()`.
* The owner token is *not* changed by rotate (owner_token survives rotations); the manage token is
  rotated every epoch (`M_e`), so a demoted moderator loses theirs.

Orchestration (`rotateKey`, `app.js:4277-4297`), in this exact order:

```
cur0 = g.epoch; e = cur0 + 1
auth = s.ks.m[cur0] ?? s.ks.o                 // current epoch's manage token, else the owner token
if !auth: error "This device doesn't have the server's moderator key (yet)…"
if e >= 2 && !hasKey(cur0): error "You don't have the current server key."
K = b64u(rand 32); M = rand(32); kid = sha256hex("hive/srvkey|" + K)
persist s.ks.k[e] = K; s.ks.m[e] = M            // FIRST: a crash can't lose what the DB will accept
rpc hive_server_rotate(pid, auth, e, sha256hex(writeToken(e)), sha256hex(M))
  on RPC error: delete the new k/m/wtc/ek and rethrow
s.wEpoch = e
list = keyMembers(s) → each x = {e, k: K, m: M if isModIn(g,u)}
prev = (e >= 2) ? seal(K, "hive/prev|" + s.id + "|" + e, {k: s.ks.k[cur0]}) : null
postKeyRows(e, list, {k:"keys", rot:true, kid, prev})   // DB already accepts only K from now on
return number of wraps
```

Two failure windows a Rust implementation must handle explicitly (the JS app only partly does):

* **RPC failed** → nothing changed; safe to retry from the start (but generate fresh material or keep
  the persisted one).
* **RPC succeeded, key event not posted** (crash/network) → the DB already only accepts `K_e`, while
  members still hold `K_{e-1}` and *nobody* can tell them the new key until the rotation event is
  posted. The rotator holds `K_e` and its manage token is now the stored one, so recovery is to
  **repost the `keys` event with the already-persisted `K_e`/`M_e`/`kid`/`prev`** (do not call
  `hive_server_rotate` again — `p_epoch` would no longer be `epoch+1`). Persist the intent (epoch,
  key, kid, prev, wrap list) before/with the RPC so this is possible.
* Members who raced the rotation get `hive-stale`, catch up via `readMeta(s,true)`, learn `K_e` from
  the event, and retry (§4.5). Removed members have no wrap, stay locked, and their old write token is
  already dead.

### 5.4 The four token hashes

`tokenHash = sha256hex` (`app.js:4273`); DB comparison `hive__h` (`setup-servers.sql:82-85`) =
`hex(sha256(coalesce(text,'')))`. Everything is hashed over the token's **text**.

| DB column | token | shape | generated by | accepted as |
|---|---|---|---|---|
| `write_hash` | `writeToken(e)` | 64 lowercase hex (`HKDF` output hex) | deterministic from `secret` (e=0) / `K_e` (e≥1) | `p_token` in `hive_post`/`hive_post2` (any room), `hive_invite_create`/`hive_invite_list`, `hive_expire_early_p` |
| `manage_hash` | `M_e` | 43-char b64u (32 random bytes) | `rand(32)` in `rotateKey`/`protectServer`/`createServer`(epoch 0) | `p_auth` in `hive_server_rotate`/`set_manage`/`hive_messages_delete`/`hive_invite_revoke`/`hive_channel_clear`/`hive_expire_early_p`; also `hive__may_manage` (together with owner) |
| `owner_hash` | `O` | 43-char b64u (32 random bytes) | `rand(32)` at protect/creation; `rand(32)` again on transfer (`protTransfer`, `app.js:4899-4901`) | `p_auth` (counts as manage) and `p_owner` in `set_owner`/`server_delete`/`set_tokens`; **only the owner's devices hold it** |
| `knock_hash` | `knockToken` | 64 lowercase hex | derived from secret (`hive/knock/write/v1`) | `p_token` in `hive_post`, **only** when `p_room = knock_room` |
| `knock_room` | `knockRoom` | 64 lowercase hex | derived from secret | compared literally (not hashed) with `p_room` |

Random tokens use `rand(32)` → **43-char b64u**; because 32 bytes → 43 b64u chars there are 256 bits
of entropy. `K_e` is also `rand(32)` → 43-char b64u. The write and knock tokens are 64-hex *text*
(hash them as text). The DB accepts/compares only hashes; a matching hash proves knowledge of the
token (no constant-time compare in SQL, accepted as tokens are 256-bit).

Which of these can a **client that knows only the secret** produce? All five derived values
(`proof`, `pid`, `writeToken(0)=wt0`, `knockRoom`, `knockToken`) — plus `writeToken(e)` only if it
holds `K_e`; **not** a manage or owner token (random, only in wraps). Consequence in §6.

### 5.5 The other RPCs (context; a secret holder may not need them yet)

`hive_server_set_manage(p_server, p_auth, p_manage_hash)` → `{ok:true}` (manage/owner);
`hive_server_set_owner(p_server, p_owner, p_owner_hash)` → `{ok:true}` (current owner token only);
`hive_server_delete(p_server, p_owner)` → `{deleted:n}` (owner; deletes rows under `pid` + invites,
marks `deleted_at`, leaves pre-protection rows under `s.id`);
`hive_messages_delete(p_server, p_auth, p_ids)` → `{deleted:n}` (manage/owner, ≤ 500 ids, only rows
with `server = pid`); `hive_invite_*` (invite lifecycle; the `i.` flow is out of scope);
`hive_server_set_tokens` lives in `setup-block.sql`, not `setup-servers.sql` (used for DM blocking;
it replaces all four hashes + bumps epoch and revokes invites; a normal protected server must not call
it by hand).

---

## 6. What a secret holder can do with **no** lobby/invite machinery

Assumption: the client has the 32-byte secret and nothing else (no member ECDH key, no persisted key
file, no invite). "Member" below = a uid whose ECDH public key appears in the roster (`ek`) and whose
private key the client has.

| capability | bare secret holder | member with wraps | owner / manage holder |
|---|---|---|---|
| compute `pid/proof/metaRoom/knockRoom/knockToken/wt0` | **yes** | yes | yes |
| read **every key event** (layer `x:`, sealed with `kx`) — epoch numbers, rotations, `kid`, wrap recipient uids, `m`/`o` flags, `prev` ciphertext, display name | **yes** (always, even when locked) | yes | yes |
| read epoch-0 content (settings + messages sealed with `K₀`) | **yes** (K₀ is the secret-derived key) | yes | yes |
| read content sealed with `K_e`, `e ≥ 1` | **no** (the key is a random 256-bit value, only in ECDH-wrapped copies) | yes, for epochs wrapped to them (and older via `prev`) | same as member |
| learn the current epoch even when locked | **yes** (from the `x:` key events) | yes | yes |
| post any room with the **current** write token | only if DB `epoch == 0` (then `wt0` is valid) | yes (derive from `K_e`) | yes |
| post to the **knock room** (`knockToken`) | **yes, always** — the knock token is derived from the secret, `hive_post` accepts it only when `p_room == knock_room`, and rotations never change it. Only `hive_server_set_tokens` (`setup-block.sql`) or deleting the server stops it. But members only answer a knock for a roster member who is not banned/left (`protTick`, `app.js:4650-4663`). | yes | yes |
| create an invite **row** in the DB (`hive_invite_create`) | only with a valid write token (so epoch 0 only) | yes | yes |
| publish `{k:"invite"}` so clients know that invite | at epoch 0: **yes** if `@everyone` has Create invite (it does by default — `permsIn` does not require roster membership) and the event is accepted; after the first rotation: needs the current key | if permission | if permission |
| **rotate** the key (`hive_server_rotate`) | **no** — needs a manage- or owner-token preimage, which are random 256-bit values only ever unwrapped from wraps. Exception: if this client itself performed the `register` step and chose those random tokens, it owns them (§5.2 first-writer-wins). | no unless it holds a manage token | **yes** (manage token is enough; owner also counts) |
| **kick/ban that other clients accept** | **no.** The event must be sealed with the current epoch key (so postable only at epoch 0 by a bare holder, where `authorize` still rejects it: the actor has no Kick/Ban/Manage-server bits — a non-member's perms are just `@everyone`, which by default has none of those; only a misconfigured server that gave `@everyone` Administrator would change that; and the rotate step still needs a manage token). Even a member's kick event does not lock anyone out until a **rotation** is committed with a manage token. | if it has the permission bits | owner always; mods with KICK/BAN/MANAGE_SERVER |
| real delete (`hive_messages_delete`), `set_manage`, `set_owner`, `delete server` | **no** (manage/owner token) | manage only for messages_delete | per token |
| `hive_server_info` | **yes** (public) | yes | yes |
| `hive_server_register` | **yes iff `pid` has no row yet.** First registration wins: the registrant chooses the write/manage/owner/knock preimages, so a secret holder can pre-register (and thereby become the DB-authoritative owner). If a row exists, only the exact retry (same owner+write hash) succeeds; otherwise `This server is already protected.` | same | same |

Corollaries that matter for the Rust implementation:

* **Epoch 0 is "secret == key".** A brand-new protected server starts at `e=0` (`createServer`);
  until the first rotation, anyone with the secret can read every epoch-0 row, post with `wt0`
  (through `hive_post`), and self-declare membership with a signed `{k:"member"}` row (membership rows
  are `SELF_KINDS`; the DB gate checks only the write token, and the client-side gate checks
  signature + permission bits, not a membership list). Protection becomes real at the first
  rotation. This is accepted: the same property is what lets old secret-link holders read pre-
  protection history, and the README states it (`README.md:862-879`).
* A client that "holds the secret" but not the member ECDH private key can still see the *metadata*
  of every epoch (who got a wrap, who was a moderator flag) and can always knock, but cannot read
  epoch ≥ 1 content and cannot post content after the first rotation.
* A **removed member** (`K_e` never wrapped to them after the kick) sees exactly the locked state:
  all key events, old keys they legitimately have (history already downloaded stays readable, and the
  ciphertext in the DB can still be opened with old keys they possess), current key missing, old
  write token dead, knock token still valid (nothing grants them the current key because
  `protTick` requires roster membership without `left`/ban and `access < epoch`).
* Nothing about "kicking" is DB-enforced beyond the write token: the honest-client rule is
  sealed-event replay (`authorize`) + rotation. A modified client that ignores rotation and keeps an
  old key keeps its ability to decrypt *old* rows and can keep posting under the old server id
  (direct insert), but every current client drops those rows (`row.server != pid`).

---

## 7. Failure modes

### 7.1 "Locked" (no current key) — client-side condition

Detection: `locked(s)` = protected and `!hasKey(s, g.epoch)`; `epochKey(curEpoch)` returns nil.
Symptoms: current-epoch rows fail `openRow` and are held; writes fail locally in `sealRow` before any
network call ("You don't have this server's current key…"); `rosterSync`, invites, profile sync,
channel-key rotation, owner actions return early; banner/composer texts in §2.6. Recovery: a key event
with a wrap to your uid arrives (live or on the next settings-log read) → `learnKey` → held rows
replayed. Nothing else recovers it; a bare secret holder stays locked forever after the first
rotation.

### 7.2 Stale write token — DB error, exactly

`hive_post` / `hive_post2` / `hive_invite_create` / `hive_invite_list` / `hive_expire_early_p` raise:

```
code:  "P0001"
hint:  "hive-stale"
message: "The server key changed, or you are no longer in this server."
```

HTTP 400 from PostgREST (error body `{code, details, hint, message}`). The app detects it with
`isStale` (hint, or the message regex `/key changed/i`, `app.js:3870`) and runs the retry loops of
§4.5. If retries are exhausted (or the client is not `gated`), the error surfaces. A removed member's
*very first* post after a rotation gets this; a lagging honest member gets it and recovers after
`readMeta(s, true)`.

Related DB errors from the rotation RPC:

```
hint "hive-epoch", message "Someone else changed the server key just now. Please try again."
   → p_epoch != current+1 (two moderators raced). The JS app has no special handler (generic UI error);
     a Rust client should re-read hive_server_info / the settings log, re-derive the current epoch,
     and not retry the same p_epoch.
message "You don't have the moderator key of this server."   (P0001, no hint)
   → p_auth hash mismatch: the manage token is from an older epoch, or the caller isn't owner/mod.
message "Only the owner can do that." / "Only the owner can delete the server."
message "This server isn't protected (or doesn't exist)."    → pid never registered (or reset DB)
message "This server was deleted by its owner."              → deleted_at set
message "This server is already protected."                  → register with different tokens (someone
                                                               else registered first, or token drift)
message "Bad proof|write hash|manage hash|owner hash|knock room|knock hash. This needs the newest
         version of Hive, please reload the page."           → arg not 64 lowercase hex
message "Bad key version."                                   → register p_epoch not 0/1
message "Too many new protected servers right now. Please try again later."  → 500/hour rate limit
```

### 7.3 Setup / install detection

* Missing function or column: PostgREST `PGRST202`, `PGRST204`, `42883`, `42703`, or the message
  `could not find the function` → the app sets `PROT.sql = false` and displays
  `Server setup needed: setup-servers.sql hasn't been run on this Hive's database yet.`
  (`serverRpc`, `app.js:3857-3866`). The `hive_server_info("0"*64)` probe (`app.js:3872-3878`)
  distinguishes "SQL missing" from other errors; a null answer means "couldn't tell, retry".
* Missing `setup-disappearing.sql`: see §4.4 (fallback, note to admins).
* A server id that is not in `hive_servers` behaves like a legacy server for reads (all rows under
  `s.id`), and direct `INSERT` is still allowed by policy (`hive__open`, `setup-servers.sql:113-131`).
* `This server isn't protected (or doesn't exist).` from an RPC also triggers a 30 s
  "maybe the Hive was reset" re-check (`resetRecheck`, `app.js:3860`).

### 7.4 Direct-insert refusal

Writing a protected server's rows directly (`POST /rest/v1/messages`) is refused by the INSERT
policy: PostgREST error code `42501`, message
`new row violates row-level security policy for table "messages"` (the demo stand-in raises exactly
this, `app.js:871-876`). Always use `hive_post`/`hive_post2` for a protected server; direct inserts
are only for legacy ids. (A direct insert under the *old* `s.id` still succeeds and is ignored by
current clients — that is the design.)

### 7.5 Database constraints and brakes

* `messages` checks: `server`/`room` 64 hex, `iv` 8..32 chars, `ct` 1..12000 chars — violations are a
  check-constraint error (`23514`), not stale. Keep `iv` with its prefix inside those bounds
  (`x:`+16 = 18, `e<n>:`+16 ≤ 24, epoch 0 = 16).
* Flood brake: more than 60 rows/10 s for one server id or one room id → `P0001` with hint
  `Hive flood brake (setup-hardening.sql)`; message "Too many messages: this server got more than 60
  in the last 10 seconds…". Not a stale error; back off, do not retry blindly.
* Row-count floors: `ct` of a key event grows with the wrap count; a chunked key event row stays far
  below 12000 (25 wraps × ~200 chars).

### 7.6 Read-side "failures" are silence, not errors

* A row that does not decrypt is junk: skip it (`openRow` returns null/skip; `handleRowInner` returns).
* A settings row with a bad signature / stale `ts` / replayed `nc` / unauthorized event is **ignored**
  and recorded in the audit (`g.ignoredList`) — it never throws. A client that shows an audit log must
  reproduce this.
* A settings row sealed with an epoch key you don't have is **held** (not ignored); the replay state
  can be incomplete while locked. After a key is learned, held rows are replayed and the settings
  state is rebuilt from scratch (`metaDirty` → `rebuildMeta`). A Rust client must therefore separate
  "ignored" (authorization refused) from "not yet readable" (held) — conflating them silently drops
  legitimate state changes that arrive before the key.
* Out-of-order settings rows (row id lower than the last applied) insert at the right position and
  rebuild. `metaSeen` prevents double-apply; `absorbed` prevents double key absorption; both must be
  reset appropriately on a rebuild (the app resets `absorbed` only on ECDH-key changes,
  `protRescan`, `app.js:4242-4252`).

---

## 8. Numbered "implement in Rust" checklist

Primitives and bootstrap:

1. Implement b64u (no padding, decode accepts `+/`), lowercase hex, SHA-256, HKDF-SHA256 (32-byte
   zero salt), AES-256-GCM (12-byte random IV, AAD, ct‖tag), ECDH P-256, ECDSA P-256/SHA-256
   (IEEE-P1363 r‖s output, 64 bytes), and JS-compatible canonical JSON (`canon`: recursive sorted
   keys, arrays in order, `undefined` omitted; `JSON.stringify` number/string/unicode conventions).
2. Implement `deriveServer(secret)`: assert 32 raw bytes; produce `key`, `id`, `metaRoom`,
   `roomFor`, `proof`, `pid`, `kx`, `wt0`, `knockRoom`, `knockToken` (§0 table).
3. Define the identity: ECDSA P-256 signing key + uid `b64u(sha256(raw_pk))[0:22]`, and ECDH P-256
   key pair with `ek = b64u(raw_pub)`; persist previous ECDH keys (≤5) and try them when unwrapping.
4. Define the persisted key file per server (compatible with the web app's `hive-keys-<s.id>`):
   `{k: {e:b64u(K_e)}, m: {e:token}, o: token|null}` (+ channel keys ignored). Persist after every
   learned key/token, before network calls that depend on them.
5. Implement the row envelope: parse `iv` prefixes (`x:`, `e<n>:`, no prefix), `unseal`/`seal`;
   implement the `[0x00]+deflate-raw` long-row fallback for channel messages (`ct > 12000`).

Read path:

6. Settings-log load: page `messages` by `room = metaRoom`, `id > last`, `order=id.asc`, limit 1000,
   ≤ 30 pages per pass; optional local cache; record highest id; support incremental catch-up by id.
7. Implement `layerOf(iv)` and `open_meta_row`: `x` → `kx` + AAD `metaRoom`; numeric layer →
   `epochKey(n)`; epoch 0 → K₀; candidate fallback; return `Locked(n)` when no key opens it.
8. Implement the first-load prepass exactly: for every `x:` row, unseal with `kx`; if `k ∈
   {protect,keys}`, unwrap wraps addressed to your uid into **candidate** keys (max 8/epoch), then
   walk `prev` blobs backwards with candidates. Candidates must never be used for sealing, posting,
   `hasKey`, or `locked`.
9. Implement signature verification: `v==2`, `pk`→uid, `nc` length, `ts` within ±10 min of
   `created_at`, ECDSA over `canon(rest) + "|" + s.id + "|" + room`, nonce replay rule (lowest row id
   keeps a nonce). Cache per row id.
10. Implement the governance replay: sorted log by row id; `protect` sets `g.prot/epoch/epochs`;
    `keys` with `rot` must be `g.epoch+1` and owner/mod; grants must be `g.epoch` with owner/current-
    key-access actor; then apply wraps (`access/maccess/oFrom`), and — only for authorized key
    events — absorb keys with the `kid` check, manage tokens (owner/mod only), owner token (owner
    only); walk `prev`. Rebuild-from-scratch on out-of-order insert.
11. Implement `epochKey(e)` (e=0 → K₀; else raw 32-byte `K_e` imported as AES-GCM; cache) and
    `candKeys(e)` (imported candidate keys, max 8).
12. Implement `curEpoch = max(g.prot ? g.epoch : 0, wEpoch)` and `epochAt(rowId)` from `g.epochs`.
13. Implement content-row acceptance: `iv` layer parse; reject `x`; pre-protection rows accepted;
    after `g.prot.at` require `row.server == pid` and `layer >= epochAt(row id)` (or plaintext
    channel); then signature + permission gate (owner/bans/roles/channel overrides, judged as of the
    row id). Drop what fails; do not throw.
14. Implement the locked-row queue: hold rows (settings and content) whose key is unknown (cap ~3000),
    retry when a key is learned; when held settings rows existed, rebuild the replay from the full log.
15. Implement realtime (optional but needed for liveness): subscribe to `messages` INSERTs filtered on
    `server = s.id` **and** `server = pid`, dedupe by row id, re-read by id after reconnects
    (catch-up must not rely on `created_at`, which the DB may set up to a minute ahead in older
    installs and always itself in hardened ones).

Write path:

16. Implement `writeToken(e)`: e=0 → persisted-derived `wt0`; e≥1 → `hex(HKDF-256(K_e,
    "hive/write/v2"))`; cache by epoch; clear the cache whenever a key is learned/replaced or a
    rotation installs new material.
17. Implement `sealRow(room, payload, layer)`: AAD = room; iv prefix `e<n>:` only for n ≥ 1; error
    locally when the key is missing; implement `x` sealing with `kx` for key events only.
18. Implement `postRow`: for protected servers require the write token, call
    `POST /rest/v1/rpc/hive_post` with `{p_server: pid, p_room, p_iv, p_ct, p_token}`; map the
    response to `{id:i64, created_at}`; if a payload carries `exp`, call `hive_post2` first and fall
    back to `hive_post` on missing-SQL/`hive-expiry` (§4.4).
19. Implement the stale-retry wrappers: for settings/message sends, retry ≤3 times with 700·(i+1) ms
    backoff and a live settings-log read between attempts; for token-bearing RPCs retry ≤2 times.
    Classify stale exactly (`hint == "hive-stale"` or `/key changed/i`). Never retry a flood brake.
20. Implement `sendMeta`/`signEvent`: add `by`/`n`, sign with `s.id` + `room`, seal with `kx` for
    `protect`/`keys` and with `curEpoch` for everything else, post through `hive_post`.
21. Implement `rotateKey`: read `auth = ks.m[cur0] ?? ks.o`; generate `K_e` (32 rand bytes b64u), `M_e`
    (`rand(32)`), `kid`; persist local keys **first**; call `hive_server_rotate`; on success set
    `wEpoch`; build `keyMembers` (self first: roster members not left/banned/rekeyed with a valid
    `ek`, plus self); post the first row with `rot:true,kid,(prev if e≥2)` and further chunks as plain
    grants; persist the recovery intent so a crash between RPC and event can repost the event without
    re-rotating; clear key/token caches.
22. Implement `protectServer` / `createServer(protected)` for servers you own: persist fresh material,
    `hive_server_register` (epoch 1 for an existing server, epoch 0 for a new one), then the
    `protect` event with `pid`, `e`, `kid` (e=1), one wrap per `keyMembers` (manage tokens to mods,
    owner token to the owner) — and for createServer post `genesis` through `hive_post` under `pid`
    with `preProt` gating enabled from the first row.
23. Implement `hive_server_info` and the deleted-server check at load; treat a missing function as
    "setup-servers.sql not installed" with a distinct error code, not as a generic failure.
24. Implement registration first-writer-wins semantics: if the pid is already registered with
    different hashes, surface a fatal, distinct error (never silently continue); treat the exact retry
    as success.
25. Implement the capability gates for a secret-only client: decide up front whether it has (a) an
    ECDH key/identity, (b) a persisted key file, (c) owner/manage tokens. Hide/refuse read/post/rotate
    features accordingly instead of failing at the network boundary.

Tests / acceptance checks (run against the real reference app in demo mode if possible):

26. Derivation vectors: fixed 32-byte secret → all §0 values; cross-check `pid` length/regex and
    `sha256hex(proof)` relation.
27. Seal/unseal round-trip with a `protect` event: construct `e=1`, one wrap; verify a JS-generated
    event unwraps in Rust and vice versa (same ECDH/HKDF/AAD strings; same canon signature bytes).
28. Replay: load a settings log containing `genesis`, `protect`, `keys{rot}` chunks; assert
    `g.prot`, `g.epoch`, `g.epochs`, learned keys, manage/owner tokens, `access` map.
29. Locked: remove a key from the key file, replay; assert rows are held, not dropped, and that a
    later grant unlocks them and forces a correct rebuild.
30. Post: a message at epoch e; assert `iv` prefix, AAD, write token hash, `hive_post` body, and that
    a stale token retried after a rotation succeeds once the new key is learned.
31. Rotate round-trip: rotate against a real PostgREST instance (or the demo SQL stand-in): assert
    `hive_server_rotate` args, new `write_hash` accepted, old token refused with hint `hive-stale`,
    and a second rotate with the old `p_epoch` refused with hint `hive-epoch`.

---

## 9. Function / line index (this clone)

```
deriveServer 395-417   b64u 67   unb64u 72   hex 77   rand 78   sha256hex 419   hkdfRaw 421
hkdfHex 425   aesKey 426   seal 429   unseal 436
canon 550   signEvent 557-567   verifyRow 645   verifyEvent 653-671   uidOf 487   loadEcdh 515-536
PROT/consts 3838-3847   serverRpc 3850-3869   isStale 3870   protAvailable 3872-3878
protInit/saveKeys/hasKey 3882-3896   epochKey 3897-3904   skidOf 3907   learnKey 3910-3918
candAdd 3922-3928   candKeys 3929-3936   gated 3937   curEpoch 3939   locked 3941
writeToken 3942-3946   layerOf 3947-3954   sealRow 3956-3969   sealLive 3972   unsealLive 3978
openRow 3986-3994   epochAt 3996   rowAllowed 4000-4008   protLayerWhy 4011-4019
protWhy 4021-4052   applyProt 4054-4081   postRow 4084-4090   rowFor 4094-4103
sendSealed 4109-4120   withWrite 4122-4127   wrapKeyFor 4130-4134   makeWraps 4136-4148
unwrapFrom 4149-4156   absorbKeys 4164-4187   walkPrev 4190-4207   keyPrepass 4209-4217
holdRow 4219   unlockRows 4220-4240   protRescan 4242-4252   keyMembers 4256-4261
keyless 4263   isModIn 4264   inRoster 4265   postKeyRows 4267-4272   tokenHash 4273
rotateKey 4277-4297   protectServer 4301-4338   createServer 2578-2606   sendMeta 2627-2633
addServer 2526-2568   govDefaults 2821-2842   govInit 2844-2854   applyEntry 2965-2987
authorize 2993-3042   metaArrived 2944-2954   rebuildMeta 2955-2964   applyGov 3292-3389
gateEvent 3648-3671   permsIn 2877-2891   authAt 2907-2913   selfRemoved 3629-3642
handleRowInner 9228-9259   readMeta 9504-9528   catchUp 9534-9548   readForward 9452-9463
supabaseConn 775-842   withExpiry 18947-18955   disRpc 18958-18964   disMissing 18927-18928
protCard/protection UI 6709-6743   invites UI 6745+   kick/ban rotation triggers 7358-7361, 8642
protTransfer 4895-4904   ownerKeyToMe 4908-4913   ownerTokenRenew 4916-4921   ownerTakeover 4925-4931
demoServerRpc (exact shapes/checks) 4936-5060
DM variant (derived manage/owner tokens, set_tokens) 22702-23016, dmRegister 22890-22906, dmTokens 22918-22920
HANDOFF audit notes on key events 128-145   README security model 860-903
setup-servers.sql: tables 42-76   hive__h 82-85   hive__hex64 88-94   hive__server 97-105
hive__may_manage 108-111   hive__open 115-118   insert policy 125-131   hive_post 138-165
hive_server_info 172-178   register 184-212   rotate 218-234   set_manage 237-247   set_owner 251-261
delete 267-281   messages_delete 285-299   invites 309-399   grants 403-426
setup-disappearing.sql: 90-123 (hive_post2)   setup-hardening.sql: 16-30, 41-98 (created_at, flood)
setup-block.sql: hive_server_set_tokens (DM blocking only)
```

---

## 10. Assumptions / open questions

* The brief's "client holds the server secret" is read as: it holds the 32-byte secret and may hold a
  key file/identity for the same person. If it holds *only* the secret, §6 says what is possible; the
  spec marks those gates in checklist item 25.
* Line numbers refer to this clone (`app.js` 31,537 lines); use function names if a different clone
  drifts.
* Invite/lobby (`i.`) and knock *answering* are intentionally out of scope; the knock **token** is
  documented only because it defines the secret holder's permanent DB capability.
* Private-channel keys (`chan-keys`, `c.*` iv layers) and plaintext/Claude channels are out of scope;
  a protected server can contain them, and a full client must gate them separately
  (crypto.md §7, protocol.md §5.2).
* Groups/DMs (`dm.mode`) reuse the same `hive_servers` table with *deterministic* manage/owner tokens
  (`hive/dm/manage/v1`, `hive/dm/owner/v1`) and never rotate in 1-on-1 DMs; do not apply that variant
  to ordinary protected servers.
