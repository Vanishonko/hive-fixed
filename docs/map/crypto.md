# Hive: cryptography & key management — reimplementation spec

Source of truth: `upstream-hive/app.js` (31,537 lines in this reference clone) plus the SQL setup
files. Every claim below cites the JS function and line, e.g. `app.js:395 deriveServer`. Line numbers
are from this clone; the task brief said 31,103 lines, so line numbers may drift by a few hundred
between versions — use the function names as anchors.

Hive is a static page. Supabase `public.messages` is a blind, append-only row store:
`(id bigint identity, server text, room text, iv text, ct text, created_at timestamptz)`.
The server/room values are hex hashes derived from a server secret that never leaves the URL fragment
(`#<secret>`); `iv`/`ct` are the encryption envelope. All human content is inside `ct`.

This document covers the **cryptography and key management** only: derivation, encryption, signing,
keys at rest, key versions/rotation, per-channel keys, and accepted tradeoffs. Behaviour outside the
crypto boundary (permissions, rendering) is mentioned only where it decides whether a ciphertext is
accepted.

---

## 0. Conventions and primitive inventory

Notation used below:

| Notation | Meaning |
|---|---|
| `b64u(b)` | base64url, alphabet `A-Z a-z 0-9 - _`, **no `=` padding** (`app.js:67`). Decoder `unb64u` also accepts `+/` and restores padding (`app.js:72`). |
| `hex(b)` | lowercase hex, no separators (`app.js:77`) |
| `SHA256(x)` | SHA-256 over UTF-8 bytes of the string `x`, returns 32 bytes |
| `sha256hex(x)` | `hex(SHA256(x))` — 64 lowercase hex chars (`app.js:419`) |
| `rand(n)` | `b64u(crypto.getRandomValues(n bytes))` (`app.js:78`). `rand(32)` → 43 chars = 32 bytes. |
| `HKDF-256(ikm, info)` | HKDF-SHA256, **salt = 32 zero bytes (`new Uint8Array(32)`)**, `info` = UTF-8 of the ASCII string, output 32 bytes (`app.js:395-425`). |
| `HKDF-AES(ikm, info)` | same HKDF parameters, output used as a non-extractable AES-256-GCM key (`deriveKey`, `app.js:401`, `app.js:426`). |
| `AESGCM(key, aad, pt)` | AES-256-GCM, 12-byte random IV, AAD = UTF-8 of the string, tag = 16 bytes appended to ciphertext (WebCrypto `.encrypt` output). |
| `ECDH(priv, pub)` | P-256 ECDH, `deriveBits(... , 256)` → 32-byte shared x-coordinate. |
| `ECDSA-P256(priv, data)` | ECDSA P-256 with SHA-256 (`app.js:482-483`); signature is the **raw 64-byte r‖s (IEEE P1363)** form WebCrypto returns, not DER. |

Algorithms used, exhaustively:

| Purpose | Algorithm |
|---|---|
| Symmetric encryption | AES-256-GCM, 96-bit random IV, 128-bit tag, AAD always present |
| ID/room/token derivation | HKDF-SHA256, zero salt, 32-byte output |
| Account password KDF | PBKDF2-HMAC-SHA256, 600,000 iterations, 256-bit output → HKDF split |
| Signatures | ECDSA P-256 / SHA-256; public key = SEC1 uncompressed point (65 bytes, `0x04‖X‖Y`) |
| Key wrapping | ECDH P-256 → HKDF-SHA256 → AES-256-GCM |
| Hashing | SHA-256 only (no SHA-1/MD5 anywhere) |
| Compression (not crypto) | `deflate-raw` (zlib raw) for long messages, capped inflate |

There is **no RSA, no Ed25519, no X25519, no ChaCha20, no HMAC used directly, no random number
generator other than `crypto.getRandomValues`.** (WebCrypto's HKDF/PBKDF2 are HMAC-SHA256 internally.)

### Constants (all `app.js`)

| Const | Value | Line | Use |
|---|---|---|---|
| `MAX_LEN` | 2000 | 44 | normal message text limit (characters) |
| `LONG_MAX` | 10000 | 45 | long-message limit |
| `CT_MAX` | 12000 | 46 | DB cap on one row's `ct`; bigger rows are compressed |
| `PLAIN_IV` | `"plaintext"` | 51 | sentinel IV of unencrypted rows |
| `KDF_ROUNDS` | 600000 | 1650 | account PBKDF2 |
| `HID_ROUNDS` | 600000 | 23747 | hidden-notes PBKDF2 |
| `TS_SKEW` | 600000 ms | 484 | max absolute difference `ts` vs `row.created_at` for signed rows |
| `PRES_FRESH` / `PRES_RESIGN` | 40 min / 10 min | 678 | signed presence lifetime / re-sign cadence |
| `WRAPS_PER_ROW` | 25 | 3843 | key-event wrap chunking |
| `ZIP_OUT_MAX` | 262144 bytes | 443 | inflation cap |
| `CT`/`IV` limits | iv 8–32 chars, ct 1–12000 chars | `setup.sql:14-15` | DB check constraints |

---

## 1. Key provenance at a glance

```
invite link #<secret>  (secret = 43-char b64u of 32 random bytes;  app.js:2579 rand(32))
        │
        ▼  deriveServer(secret)                                  app.js:395
 ┌────────────────────────────────────────────────────────────────────────────┐
 │ K0        = HKDF-AES("hive/aes-gcm/v1")        AES-256 key (epoch 0)        │
 │ id        = HKDF-256("hive/server/v1")         64 hex, public server id     │
 │ metaRoom  = HKDF-256("hive/meta/v1")           64 hex, settings-log room    │
 │ room(ch)  = HKDF-256("hive/channel/v1/"+ch)    64 hex, channel/thread room  │
 │ proof     = HKDF-256("hive/server-proof/v2")   64 hex                       │
 │ pid       = sha256hex(proof)                   64 hex, protected-server id  │
 │ kx        = HKDF-AES("hive/keys/v1")           AES key: key events (layer x)│
 │ wt0       = HKDF-256("hive/write/v2/e0")       64 hex, write token v0       │
 │ knockRoom = HKDF-256("hive/knock/room/v1")     64 hex                       │
 │ knockToken= HKDF-256("hive/knock/write/v1")    64 hex                       │
 └────────────────────────────────────────────────────────────────────────────┘
        │
        ├─ per-epoch K_e  (random 32 bytes, e = key version; e≥1)  → writeToken(e)
        ├─ per-channel key K_cv (private channels, random 32 bytes, versioned)
        ├─ per-invite I (32 random bytes) → open/id/key/revoke         app.js:4346
        │  per-invite lobby G (32 random bytes) → room/key/token       app.js:4350
        ├─ identity signing key pair (ECDSA P-256)  ← per person       app.js:488 loadIdentity
        ├─ identity ECDH key pair (P-256)           ← per person       app.js:515 loadEcdh
        └─ account vault key VK (32 random bytes)  ← per account       app.js:1684 idVault
```

Two independent "server ids" exist for a protected server: `id` (the derivation above, used for
signature domain separation and storage folders) and `pid = sha256(proof)` (the `messages.server`
value once protected, and `hive_servers.id`). Rows of a protected server are inserted under `pid`;
signatures still bind `id` (`signEvent` uses `s.id`). See §6.

Server object fields (`addServer`, `app.js:2526`): `s.secret`, `s.key` (=K0), `s.id`, `s.metaRoom`,
`s.roomFor`, `s.proof`, `s.pid`, `s.kx`, `s.wt0`, `s.knockRoom`, `s.knockToken` (spread from
`deriveServer` at `app.js:2532`).

---

## 2. Key derivation — exact byte-level rules

### 2.1 `deriveServer(secret)` — `app.js:395-417`

```js
raw = unb64u(secret); if (raw.length !== 32) throw "bad secret"
ikm = importKey("raw", raw, "HKDF")
hk(info)  = { name:"HKDF", hash:"SHA-256", salt:Uint8Array(32), info:UTF8(info) }
bits(info)= hex(deriveBits(hk(info), ikm, 256))          // 32 bytes → 64 hex
aes(info) = deriveKey(hk(info), ikm, {name:"AES-GCM", length:256}, ...)
```

| Output | `info` string (ASCII, exactly) | Result form |
|---|---|---|
| `key` (K0) | `hive/aes-gcm/v1` | AES-256-GCM key (not exported) |
| `id` | `hive/server/v1` | 64 hex |
| `metaRoom` | `hive/meta/v1` | 64 hex |
| `roomFor(channelId)` | `hive/channel/v1/` + channelId | 64 hex |
| `proof` | `hive/server-proof/v2` | 64 hex |
| `pid` | `sha256hex(proof)` (SHA-256 of the 64 ASCII hex chars) | 64 hex |
| `kx` | `hive/keys/v1` | AES-256-GCM key |
| `wt0` | `hive/write/v2/e0` | 64 hex token |
| `knockRoom` | `hive/knock/room/v1` | 64 hex |
| `knockToken` | `hive/knock/write/v1` | 64 hex |

Notes:

- HKDF salt is **32 NUL bytes**, not the RFC 5869 default "none": for SHA-256 the default is also 32
  zeros, so `Hkdf::new(None, ikm)` and `new(Some(&[0u8;32]), ikm)` are identical here.
- `roomFor` is memoised per server (`app.js:2852`) and also used for threads:
  `threadRoom(s,id) = s.roomFor("thread/" + id)` (`app.js:13139`), so a thread room is
  `HKDF-256("hive/channel/v1/thread/<threadId>")`. This is a **prefix collision risk in the info
  string** — a channel literally named `thread/x` would collide with thread `x`; Hive channel ids are
  random 16-char b64u values so it cannot occur in practice.
- Channel ids are `rand(12)` → 16 chars (`app.js:2599`, `app.js:6491`); thread ids are `rand(12)`
  (`app.js:13530`); ids must validate `/^[A-Za-z0-9_-]{8,40}$/` (`THREAD_ID`, `app.js:13137`).
- `pid` is *not* a hash of the secret: it is `sha256(proof)` where `proof` = HKDF(secret,
  "hive/server-proof/v2"). Knowledge of `proof` proves knowledge of the secret; the DB verifies this
  relation itself (`hive_server_register`, `setup-servers.sql:184-212`, computes `id = hive__h(p_proof)`).

### 2.2 Derived tokens and commitments (protected servers)

| Value | Computation | Where |
|---|---|---|
| write token v0 | `wt0` from `deriveServer` | `app.js:413` |
| write token v≥1 | `hex(HKDF-256(unb64u(K_e), "hive/write/v2"))` | `app.js:3942-3945` |
| server key commitment `kid` | `sha256hex("hive/srvkey\|" + b64u(K_e))` — 64 hex | `app.js:3907 skidOf` |
| channel key commitment `kid` | `sha256hex("hive/chankey\|" + b64u(K_cv)).slice(0,16)` — 16 hex | `app.js:6033 kidOf` |
| token hash sent to DB | `sha256hex(tokenText)` — hash of the token **as a string**, not of raw bytes | `app.js:4273 tokenHash` |
| wrap key (server key) | `HKDF-AES(ECDH(ID.epriv, epk), "hive/wrap/v1\|" + pid + "\|" + uid)` | `app.js:4130-4134`, ctx `s.pid` |
| wrap key (channel key) | same, ctx = `pid + "\|ch\|" + channelId` (`ckCtx`, `app.js:6032`) | `app.js:4130`, `app.js:6109` |
| wrap key (inbox) | same, ctx = `"inbox/" + inboxServerId` | `app.js:23203` |

`*_hash` values stored in Postgres are always `sha256` of the ASCII token: `hive_servers.write_hash`,
`manage_hash`, `owner_hash`, `knock_hash`; `hive_invites.id = sha256(open)`, `lobby_hash`,
`revoke_hash` (`app.js:4346-4348`, `setup-servers.sql`).

### 2.3 Invites and their lobbies — `app.js:4346-4352`

An invite is 32 random bytes `I`; the link is `<origin><path>#i.<b64u(I)>` (`app.js:4353`).
A lobby is 32 random bytes `G` per invite.

```js
inviteKeys(raw /*32B*/):
  open   = hex(HKDF-256(raw, "hive/invite/open/v1"))     // sent to DB as p_token; id = sha256(open)
  id     = sha256hex(open)
  key    = HKDF-AES(raw, "hive/invite/key/v1")           // encrypts the invite blob
  revoke = hex(HKDF-256(raw, "hive/invite/revoke/v1"))   // revoke capability

lobbyKeys(raw /*32B*/):
  room   = hex(HKDF-256(raw, "hive/lobby/room/v1"))
  key    = HKDF-AES(raw, "hive/lobby/key/v1")
  token  = hex(HKDF-256(raw, "hive/lobby/write/v1"))     // lobby write token
```

Invite blob: `seal(ik.key, "hive/invite/" + ik.id, {v:1, pid, g: b64u(G), n: serverName, o: ownerUid, ch?: channelId})`
(`app.js:4365`). DB row stores `{blob_iv, blob_ct, lobby_room, lobby_hash = sha256(lob.token),
revoke_hash = sha256(ik.revoke), expires_at, max_uses}` (`hive_invite_create`, `setup-servers.sql:309`).
The invite itself contains **no server key** — the secret is sent later through the lobby (§6.4).

### 2.4 DMs, groups, inbox

| Value | Computation | Where |
|---|---|---|
| DM shared secret | `secret = b64u(HKDF-256(ECDH(myEk, peerEk), "hive/dm/v1\|" + loUid + "\|" + hiUid))` where lo/hi are the two uids sorted ascending | `app.js:22879-22885` |
| DM "server" | `deriveServer(secret)` (same derivation as any server) | `app.js:22879`, `app.js:23026` |
| DM channel id | `b64u(HKDF-256(unb64u(secret), "hive/dm/channel/v1")).slice(0,16)` | `app.js:22886` |
| DM database gate tokens | owner = `hex(HKDF-256(secretBytes,"hive/dm/owner/v1"))`, manage = `hex(HKDF-256(secretBytes,"hive/dm/manage/v1"))`, write = `wt0`, knock = `knockToken` | `app.js:22918-22921` |
| inbox server id | `hex(HKDF-256(ECDH pub key bytes, "hive/inbox/server/v1"))` | `app.js:23181-23184` |
| inbox room | `hex(HKDF-256(ECDH pub key bytes, "hive/inbox/room/v1"))` | same |
| friends-of-friends hash | `b64u(SHA256("hive/mf\|" + toUid + "\|" + friendUid)).slice(0,16)` | `app.js:23268` |

Note the inbox is keyed by the **public** ECDH key (`ID.ek`, 65 raw bytes): anyone can compute where
your inbox is, but only the private key can open rows. Group DMs are ordinary protected servers
created like `createServer` (`app.js:22716-22720`); removing a member is kick + `rotateKey`
(`app.js:23651`), leaving triggers a rotation by the owner's app (`app.js:23682`).

DM blocking (`dmDbBlock`, `app.js:22945-22960`; `dmSetTokens`, `app.js:22934-22943`; `setup-block.sql`)
replaces the DM's `hive_servers` tokens with random 32-byte values (`rand(32)` → b64u, kept only in the
blocker's account data under `peer.bt = {o,w,m,k}`, hashed with `sha256hex` before storage). The
blocked side still knows the derived owner/manage/write/knock tokens, but the DB no longer matches
them, so they cannot post or undo it until the blocker restores the derived tokens
(`dmTokens`, `app.js:22918-22921`).

### 2.5 Anonymous poll key — `app.js:601-620`

Each anonymous poll gets a one-off P-256 signing key deterministically derived from the identity's
private scalar:

```js
seed = HKDF-256(unb64u(JWK(identity).d), "hive-anon-vote|" + serverId + "|" + pollId)
d    = (BigInt(seed) mod (n-1)) + 1                  // n = P-256 group order
(x,y)= d·G                                           // affine, implemented at app.js:574-598
pk   = 0x04‖X‖Y ; uid = uidOf(pk) ; vote signed by this key
```

Everyone with the identity's private key derives the same poll key (so "change my vote" replaces the
previous vote), and without it the key cannot be linked to the person or to their other polls.

### 2.6 Account KDF — `app.js:1634-1667`

```js
accountKeys(secret, salt):
  master = PBKDF2-HMAC-SHA256(UTF8(secret), UTF8(salt), 600_000) → 32 bytes
  auth   = hex(HKDF-256(master, "hive/auth"))         // 64 hex; sent to DB as the "password"
  vault  = HKDF-AES(master, "hive/vault")             // AES-256-GCM key, never leaves the browser

pwKeys(user, pw)      → accountKeys(utf8(pw.normalize("NFC")), "hive/v2/" + user)
rcKeys(user, code)    → accountKeys(normCode(code),        "hive/v2-rc/" + user)
normCode(c)           → strip [\s-], uppercase
```

`user` is the lowercased username (`app.js:2006`, SQL also lowercases/btrims). The DB stores
`bcrypt(auth, cost 10)` and `bcrypt(rc_auth)`, never the password or the code
(`setup-accounts-v2.sql:98-109`; the readme says 600 000 rounds, `README.md:950`). Change/recovery
re-derives and re-wraps the vault key (§5).

The 80-bit recovery code is made in the browser: 16 chars from a 32-letter alphabet (no `0O1I`) in
groups of four, `XXXX-XXXX-XXXX-XXXX` (`app.js:1651-1653`). `% 32` on random bytes is unbiased.

---

## 3. Encryption and the wire envelope

### 3.1 `seal` / `unseal` — `app.js:429-439`

```js
seal(key, aad, obj, zip=false):
  iv = crypto.getRandomValues(12 bytes)                     // 96-bit, fresh every call
  pt = UTF8(JSON.stringify(obj))
  if (zip) pt = 0x00 ‖ deflate-raw(pt)                      // marker byte; JSON never starts with 0x00
  ct = AES-256-GCM(key, iv, AAD=UTF8(aad), pt)              // WebCrypto: ct ‖ 16-byte tag
  return { iv: b64u(iv), ct: b64u(ct) }

unseal(key, aad, iv, ct):
  pt = AES-256-GCM-decrypt(key, unb64u(iv), AAD=UTF8(aad), unb64u(ct))
  if pt[0] == 0x00: pt = inflate-raw(pt[1..])               // cap 256 KiB (ZIP_OUT_MAX)
  return JSON.parse(UTF8(pt))
```

- `aad` is a **string**, usually a 64-hex room id — never empty.
- `iv` and `ct` are unpadded base64url strings. 12-byte IV → 16 chars. `ct` length grows 16 bytes
  for the tag and 4/3 for base64.
- Nothing is authenticated outside the AAD: `server`, `room`, `id`, `created_at` are DB values.
  Channel/room binding is by using the room id as AAD.

### 3.2 Row envelope

HTTP insert / realtime payload: `{id, server, room, iv, ct, created_at}` (`ROW_COLS`, `app.js:774`),
with optional `expires_at` (disappearing messages). Only `server, room, iv, ct` are client-supplied;
`id`/`created_at` come from the DB (`setup-hardening.sql:27-28` revokes insert on `created_at`).

DB constraints (`setup.sql:10-17`): `server` and `room` match `^[0-9a-f]{64}$`; `iv` length 8–32;
`ct` length 1–12000.

`iv` is a **layered IV string**, not a bare base64 nonce. Parsed by `layerOf`, `app.js:3947-3954`:

| `iv` form | Meaning | Used by |
|---|---|---|
| `<16-char b64u>` | server key version **0** (K0), or a legacy server | legacy rows, servers created protected |
| `x:<16-char b64u>` | key-event layer: sealed with `kx` | `{k:"protect"}`, `{k:"keys"}`, knock rows |
| `e<digits>:<16-char b64u>` | server key version `digits` (1…999999) | everything a protected server sealed |
| `c<digits>:<16-char b64u>` | **private channel's own key**, version `digits` | channel + thread rows of that channel |
| `c<digits>.<channelId>:<16-char b64u>` | only in file references (`f.iv` in a message payload), never a row IV | files in private channels |
| `plaintext` (exact string) | row is **not encrypted**: `ct` is a JSON string | plain/"Claude" channels |

Regexes: `x:` checked first; then
`/^c(\d{1,6})(?:\.([A-Za-z0-9_-]{4,40}))?:(.+)$/`; then `/^e(\d{1,6}):(.+)$/`; else layer 0
(`app.js:3947-3954`). IV string limits (8–32 chars) are satisfied: `plaintext` = 9, `c1:` + 16 = 19,
`e1:` + 16 = 19, no prefix = 16.

`sealRow` (`app.js:3956-3969`) produces the layer prefix; `plainRow` (`app.js:4104-4107`) produces
the plaintext case. `rowFor` (`app.js:4094-4102`) picks one, and retries compressed when
`r.ct.length > CT_MAX` and the payload is `msg`/`edit`, the layer isn't `x`, and the room isn't the
meta room. Compression is not applied to settings-log rows or key events.

Reading a row (`openRow`, `app.js:3986-3994`):

```js
l = layerOf(row.iv)
key = l.L=="c" ? channelKey(s, chId, l.cv)
    : l.L=="x" ? s.kx
    : epochKey(s, l.L)                    // 0: the secret's key
if (!key) → {locked: layer}               // row kept back until the key arrives
return unseal(key, room, l.iv, row.ct)    // AAD is the room string the row was read from
```

### 3.3 Plaintext ("Claude"/open) channels — `app.js:25151-25350`

- A channel row with `plain:true` (channel creation `{k:"channel", id, name, plain:true}`,
  `app.js:2639-2642`) or any row **before** a channel-encrypt switch (`c.encAt`) is plaintext:
  `{iv: "plaintext", ct: JSON.stringify(payload)}` where payload is the **signed event object**
  (`signEvent` output, signature included). `rowPlain`, `app.js:25180`.
- Plain channels accept only plain rows; encrypted channels reject `iv === "plaintext"`
  (`app.js:9282-9296`). This stops the anon key from injecting readable text into encrypted channels.
- Long plaintext messages compress only the text: `{...payload, t: {z: b64u(deflate-raw(t))}}`
  (`plainRow`, `app.js:4104-4107`); receivers inflate before signature verification
  (`plainUnzip`, `app.js:466-471`).
- Anyone holding the app's public anon key (`config.js`, shipped to every visitor) can read such rows,
  and anyone with the write path can post there. This is the deliberate, deprecated "Claude channel"
  mode; new ones are hidden behind `localStorage["hive-allow-plain"]="1"` (`app.js:25179`), and an
  existing plain channel can be converted with `{k:"channel-encrypt"}` (`app.js:25157-25178`).

### 3.4 AAD registry (exact strings)

| Sealed object | AAD string | Code |
|---|---|---|
| channel / thread / settings-log row | the **room** hex string (metaRoom for settings) | `sendSealed`→`sealRow` `app.js:4109-4119`, `app.js:2627-2632` |
| key-event row (`x:`) | `metaRoom` | `sealRow(..., "x")` `app.js:3957` |
| presence broadcast | `"presence:" + s.id` | `app.js:9577` |
| typing broadcast | `"typing:" + s.id` | `app.js:9630` |
| delivery/read ack broadcast | `"ack:" + s.id` | `app.js:14168`, `app.js:14207` |
| key wrap inside a key event | `"hive/wrap\|" + ctx + "\|" + uid` | `makeWraps` `app.js:4143` |
| previous server key (`rot.prev`) | `"hive/prev\|" + s.id + "\|" + e` | `app.js:4292` |
| previous channel key (`rot.prev`) | `"hive/chprev\|" + s.id + "\|" + ch + "\|" + v` | `app.js:6106` |
| invite blob | `"hive/invite/" + inviteId` | `app.js:4365`, `app.js:4707` |
| join request / grant in a lobby | the lobby room hex | `app.js:4729`, `app.js:4624` |
| knock | `knockRoom` (sealed with `kx`) | `app.js:4674` |
| file bytes (channels) | `"file:" + storagePath` | `app.js:9738`, `app.js:9744` |
| file bytes (profile pic, own key) | `"file:" + storagePath` | `app.js:8918`, `app.js:8950` |
| file bytes (note attachment) | `"note-file:" + storagePath` | `app.js:23807`, `app.js:23815` |
| note body (normal) | `"hive/note/v1"` | `app.js:23746`, `app.js:23869` |
| note body (hidden) | `"hive/note-hidden/v1"` | `app.js:23746`, `app.js:23869` |
| hidden-notes password check | `"hive/hidden-check/v1"` | `app.js:23746`, `app.js:23924` |
| vault key wrap | `"hive/vault/pw"` / `"hive/vault/rc"` | `app.js:1674`, `app.js:1680` |
| account data blob | `"hive/" + name + "/v1"` (e.g. `hive/identity/v1`, `hive/servers/v1`, `hive/social/v1`, `hive/hidden/v1`, `hive/read/v1`, `hive/nicks/v1`) | `idVault.seal/unseal` `app.js:1697-1702` |
| per-message key material (none besides wraps) | — | — |

### 3.5 Broadcasts (not rows)

Presence, typing and acks are Supabase Realtime **broadcast/presence** payloads
`{iv, ct}`, sealed with the current server key under the AADs above (`app.js:3972-3984`,
`sealLive`/`unsealLive`):

- presence: `{n, s: uid, idle, st, cs?}` **signed** (room literal `"presence"`), tracked at
  `app.js:9573`; in a protected server the layer is the current epoch and older layers are rejected
  (`app.js:3978-3984`).
- typing: `{n, s, c: channelId}` sealed only, no signature (`app.js:9626-9632`).
- ack: `{k: "delivered"|"read"|"want", s, n, ids:[row ids], ts?}` sealed only, no signature
  (`app.js:14149-14174`).

### 3.6 File encryption

- Server/profile files: `encryptFile` `app.js:9733-9740`; path is `<s.id>/<rand(18)>` for server
  images, or `<64-hex random folder>/<rand(18)>` for own-key profile pictures. The message payload
  carries `f: [{p, iv, name, type, size, b?}]`; `iv` is the row-IV style layer string for channel
  files, or a bare IV for own-key files (then the 32-byte key `k: b64u` rides in the payload)
  (`cleanFiles`, `app.js:9713-9729`; `uploadImage`, `app.js:8941-8962`).
- Attachments of encrypted channels are encrypted **before** upload with the channel's current key
  (`sendOptimistic`→`uploadAttachments`; `deliverLocal` calls `ckBeforeSend` first so files go under the
  newest key, `app.js:13981`). A file stays readable by whoever has that key version.
- Storage bucket `hive` is public read, insert-only, 10 MB/file, folder must be 64 hex
  (`setup-storage.sql`); `hive-big` for trusted accounts (50 MB, one-time ticket path). Not token
  gated: anyone with the anon key can upload anywhere; deletion is impossible from the app.

### 3.7 Notes to self — `app.js:23730-23989`

- Normal note: `{v:1, t, f?}` sealed with the account **vault key** (AAD `hive/note/v1`).
- Hidden note: same shape sealed with a key from a **second password** (PBKDF2-SHA256, 16-byte random
  salt, 600,000 rounds → AES-256-GCM key directly, `hidKey` `app.js:23912-23915`; AAD
  `hive/note-hidden/v1`). The key exists in memory only, never persisted; locks after 5 min idle,
  60 s away, leaving the view, `/lock`, sign-out or tab close (`hidLock`, `app.js:23975`).
- The hidden-notes record `{v:1, salt: b64u(16), it: 600000, chk: {iv, ct}}` is stored under account
  data key `"hidden"`, sealed with the vault key (`hidSaveRec` `app.js:23926`); `chk` is
  `seal(hiddenKey, "hive/hidden-check/v1", {ok:1})` so a wrong password is detected. Unlock clamps the
  stored iteration count to 100,000–5,000,000 (`app.js:23954`).
- DB table `hive_notes` stores only `{iv, ct}` with `iv ≤ 32` base64url chars and `ct` base64url, so
  hidden and normal notes look identical (`setup-notes.sql:31-42`). Writes are `{body}` only through
  SECURITY DEFINER functions keyed by session token; the table is unreachable with the anon key.
- Note attachments: own random 32-byte key + 12-byte IV, AAD `note-file:<path>`, path
  `<64-hex>/<rand(18)>`; the key/name/type live inside the sealed note (`noteFileUp`,
  `app.js:23801-23810`).

---

## 4. Signing and sender identity

### 4.1 Identity keys — `app.js:473-548`

One ECDSA P-256 key pair per person per browser profile ("identity"), and a second ECDH P-256 key
pair on the same record:

```
localStorage["hive-identity"] = {
  v: 1, at: <ms>,
  priv: <JWK EC P-256, d>,  pub: <JWK EC P-256, x/y>,     // ECDSA signing key, extractable
  epriv: <JWK>,             epub: <JWK>,                  // ECDH wrapping key, extractable
  acct?: <username>                                       // set once the account owns this identity
}
```

- `loadIdentity` (`app.js:488-509`): read; if missing/unreadable, `generateKey({name:"ECDSA",
  namedCurve:"P-256"}, extractable=true, ["sign","verify"])` and store as JWK. It then computes
  `raw = exportKey("raw", pub)` (65 bytes, `0x04‖X‖Y`), `pk = b64u(raw)` (87 chars), and
  `uid = b64u(SHA-256(raw)).slice(0,22)` (`uidOf`, `app.js:487`). `UID_RE = /^[A-Za-z0-9_-]{22}$/`
  (`app.js:486`) — 22 base64url chars = 132 bits of identifier.
- `loadEcdh` (`app.js:515-536`): same, with `{name:"ECDH", namedCurve:"P-256"}` and `["deriveBits"]`;
  `ID.ek = b64u(raw epub)` (87 chars; `EK_RE` at `app.js:3844`). The current pair lives in
  `hive-identity`; up to 5 previous pairs are kept in `localStorage["hive-ecdh-prev"]` so old wraps can
  still be opened (`ID.eprev`). `adoptEcdh` (`app.js:538-548`) replaces the pair when the account
  brings another, archiving the old one.
- Up to 5 previous signing identities are kept in `localStorage["hive-identity-prev"]` for the rekey
  migration (`prevIdentities`, `app.js:1707-1722`).
- Sender id = `uid`; there is no registry, no binding to a person or name. Names are self-asserted
  strings inside the signed payload.

### 4.2 Canonical JSON — `app.js:550-554`

Signatures are over canonical JSON, not raw JSON:

```js
canon(v):
  array      → "[" + v.map(x => canon(x ?? null)).join(",") + "]"
  object     → "{" + Object.keys(v).filter(k => v[k] !== undefined).sort()
                     .map(k => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}"
  otherwise  → JSON.stringify(v)
```

- Keys sorted at every level; `undefined` object values dropped; `undefined` array elements become
  `null`; strings/numbers/booleans via JS `JSON.stringify`.
- Field names in Hive payloads are short ASCII (`k,s,v,nc,ts,pk,...`), so Rust byte-order sorting
  equals JS UTF-16 sorting; for reimplementation use a `BTreeMap`/canonical writer and
  `serde_json`-compatible string escaping.
- Gotchas vs Rust: JS `JSON.stringify` of numbers follows ECMAScript (integers up to 2^53 as digits);
  all signed numbers here are integer millisecond timestamps or small counts. Lone UTF-16 surrogates
  cannot be represented in Rust `String`; Hive would serialise them as `\udXXX` — such text cannot be
  faithfully round-tripped in Rust (out of scope for normal input). Non-ASCII is emitted raw by both
  `JSON.stringify` and `serde_json`.

### 4.3 Event envelope and signature — `signEvent`, `app.js:557-567`

```js
o = JSON.parse(JSON.stringify({ ...body, s: who.uid, v: 2,
                                nc: rand(12),                 // 12 random bytes → 16 b64u chars
                                ts: Math.round(Date.now() + CLOCK.off),
                                pk: who.pk }))
delete o.sig
if ((o.k === "edit" || o.k === "del" || o.k === "react") && s.lme && s.lme !== who.uid) o.lme = s.lme
sig = ECDSA-P256-SHA256(who.priv, UTF8(canon(o) + "|" + s.id + "|" + room))
o.sig = b64u(sig)                                          // 64 bytes → 86 chars
return o                                                    // this whole object is the plaintext
```

Envelope fields: `v` (always `2`), `s` (signer uid), `nc` (replay nonce), `ts` (ms), `pk` (raw public
key b64u), `sig` (b64u r‖s), plus the event body (`k` kind, `n` display name, `t` text, `f` files,
`re` reply, etc.). `lme` is the sender's legacy random id (`s.lme`), included only for
edit/del/react so pre-signing messages can still be modified.

Domain separation string: `canon(event-without-sig) + "|" + s.id + "|" + room`.
`room` is passed per call site: the room hex for channel/meta/thread rows; the literal string
`"presence"` for presence; lobby room or knock room for join/knock; inbox room for inbox events.
`s.id` is the derived server id (also for DMs and inboxes, where it is the DM/inbox id). For protected
servers the DB-facing `messages.server` value becomes `pid`, but **the signature still binds `id`**.

### 4.4 Verification — `verifyRow` / `verifyEvent`, `app.js:645-671`

Accepted iff all of:

1. `v === 2`, `sig` is a string; `pk` is a string; `s` matches `UID_RE`; `nc` is a string of length
   8–40; `ts` is a number — else `{ok:false, why:"bad"}`; missing `sig`/`v` → `"unsigned"`.
2. `abs(ts − Date.parse(row.created_at)) ≤ 600000 ms` — else `"stale"`. `created_at` is the DB clock
   (setup-hardening). `ts` includes `CLOCK.off`, the offset estimated from the client's own inserts:
   `off = created_at − (t0 + now)/2`, accepted only when `2 s ≤ |off| ≤ 7 days`, else 0
   (`noteClock`, `app.js:622-627`).
3. `importPk(pk)`: `unb64u(pk)` must be exactly 65 bytes and import as an ECDSA P-256 verify key;
   `uid = uidOf(raw)` must equal `p.s` — else `"bad"`.
4. `ECDSA-P256-SHA256.verify(pk, unb64u(sig), UTF8(canon(event without sig) + "|" + s.id + "|" + row.room))`
   must be true — else `"bad"`.
5. Replay: `s.nonces` maps `nc → lowest row id` seen for this signed payload; a second row with the
   same `nc` is rejected as `"replay"` unless it has the lowest id (the older row is then retroactively
   marked replay). This is a per-server in-memory map rebuilt from the rows read.
6. Results are cached by row id (`s.verCache`, `verifyRow`), keys by `pk` (LRU 5000, `importPk`).

`gateEvent` (`app.js:3648-3671`) then applies unsigned-message policy:

- DM / group rows must be signed (`verifyEvent` ok), else dropped.
- Legacy server with no owner (`!g.secured`): unsigned rows are **shown** with `ok:false` (marked
  "unverified"); anyone with the link can post under any name/id. This is the documented legacy
  tradeoff (`README.md:898`).
- Owned server (`g.secured`): unsigned rows are dropped. Signed rows are then checked against the
  permissions/bans as of the row id (`authAt`), and for channel rows `VIEW_CHANNEL` is required.
- Edits/deletes only apply when the signer of the edit equals the signer of the original message
  (`mayEdit`/`mayDelete`, `app.js:3689-3696`); moderation deletes need Manage messages.

### 4.5 Presence signatures — `app.js:672-698`, `app.js:9573-9614`

Presence payload `{n, s, idle, st, cs?}` is signed with the room literal `"presence"`:
`sig = ECDSA(canon(payload without sig) + "|" + s.id + "|presence")`. Freshness: `|now − ts| ≤
40 min` (`PRES_FRESH`); the app re-signs every 10 min (`PRES_RESIGN`). Results cached by
`serverId|sig` (2000 entries). Unsigned presence from old apps is still shown for people (never for
known bots or for uids that ever presented signed presence).

### 4.6 Rekey signature — `app.js:3390-3414`, `app.js:3467`

When an account identity replaces a device's old identity, the old key signs the settings event
`{k:"rekey", newPk}` and the **new** key's agreement is a second signature:

```
nsig = ECDSA-P256-SHA256(newKey, UTF8("hive-rekey|" + s.id + "|" + oldUid + "|" + newPk))
```

where `newPk` is the new raw public key b64u (87 chars). `rekeyWhy` requires `nsig` to verify,
`newUid !== oldUid`, and the new uid not to already exist in the server (`uidKnown`). `rekeyState`
moves roster entry, roles, ownership, bans, nickname, timeout, warnings, per-channel overrides and
channel-key access from old uid to new uid, and clears the roster entry's ECDH key
(`ek: null`); the new identity re-publishes its own ECDH key with its next profile row.

### 4.7 Other signed payloads

- `{k:"join", inv, ek, name}` in a lobby; `{k:"grant", req, u, epk, w, n}` in a lobby.
- `{k:"knock", ek, n}` in the knock room.
- `{k:"vote", ref, answers, an:1}` in anonymous polls is signed by the poll key; `gateEvent` accepts
  it on signature alone (`app.js:3654`) because it cannot be tied to a role/banned identity.
- Settings events are signed like any row (`sendMeta`, `app.js:2627-2633`) and replayed in row order
  (`applyEntry`, `app.js:2965-2987`; `authorize`, `app.js:2993-3042`).
- `{k:"seen", ids, exp}` view-once rows are signed with the normal event shape.

### 4.8 Username directory card (find friends by username)

`{v:1, u: username, uid, pk, ek, ts}` plus `sig`, signed with the **identity key** and a different
domain separator (no server id/room): `sig = ECDSA(canon(body without sig) + "|hive/dir/v1")`
(`dirPublish`, `app.js:23499-23510`; `dirCheck`, `app.js:23512-23521`). The lookup verifies the
signature, checks `importPk(pk).uid === card.uid`, and only then trusts `ek`/`uid`. The DB stores the
card (`hive_directory`, `setup-friends.sql`) and serves it only while the account accepts requests
(`p_open`).

---

## 5. Keys at rest on the client, and the account vault

### 5.1 Storage inventory (`localStorage`; `sessionStorage` for guest tabs)

No keys in IndexedDB: `IndexedDB "hive-meta"` only caches the **ciphertext** of settings logs per room
(`mcacheGet/Put`, `app.js:9465-9499`).

| Key | Content | Sensitivity |
|---|---|---|
| `hive-identity` | `{v,at,priv,pub,epriv,epub,acct?}` — signing + ECDH JWKs | **private keys** |
| `hive-identity-prev` | `[{at,priv,pub}]`, ≤5 | old private signing keys (rekey migration) |
| `hive-ecdh-prev` | `[{at,priv,pub}]`, ≤5 | old private ECDH keys (unwrapping old wraps) |
| `hive-vault-key` | `b64u(VK)` 32 bytes | **vault key**, enables all sealed account data |
| `hive-session`, `hive-session-user` | session token text (64 hex = 32 random bytes), username | session bearer token |
| `hive-servers` | `[{secret, name, at}]` (`saveServers`, `app.js:2515-2519`; the account's sealed copy adds `id`) | **server secrets = read keys** |
| `hive-keys-<server id>` | `{k:{e:b64(K_e)}, m:{e:manageToken}, o:ownerToken?, c:{chId:{kid:b64(channelKey)}}}` | **server/channel keys + mod/owner tokens** |
| `hive-me-<server id>` | random 9-byte legacy sender id (`rand(9)`, 12 chars) | pseudo-anonymous sender id |
| `hive-social` | friends, DM peers, **group DM secrets**, block token overrides | group secrets + privacy |
| `hive-joins` | pending join requests `{pid,g,inv,n,at,ch?}` | lobby secret for pending joins |
| `hive-inbox-cur` | inbox row-id cursor | metadata |
| `hive-dir-pub` | the published directory card | public |
| `hive-prefs`, `hive-theme`, … | settings (synced to account **unsealed**, no secrets — `README.md:958`) | low |
| `hive-demo-*` | demo-mode database and server stand-in | **not secure by design** |
| guest tab | every per-user key under `sessionStorage` prefix `hive-guest[-as-<name>]:` (`GUEST_PRE`, `app.js:89-91`) | tab-lifetime only |

`store` wraps localStorage/sessionStorage and applies demo-user (`?demo=<name>`) and guest
namespacing (`app.js:92-113`). A Hive reset wipes the sensitive groups (`RESET_WIPE`,
`app.js:30500-30519`). Sign-out deletes the vault key (`idVault.close`, `app.js:1696`) but keeps
identity, servers and per-server keys (`account.clear`, `app.js:1320-1331`).

### 5.2 Vault key (VK) and what is sealed with it

VK = 32 random bytes generated on the first device that creates the account
(`app.js:2037`; recovery without a readable vault makes a new one, `app.js:2052`).
`idVault` (`app.js:1684-1703`):

```js
open(raw):  this.key = importKey(raw, AES-GCM); this.raw = raw
            this.id = b64u(SHA256("hive/vault-id|" ‖ raw)).slice(0,16);   // 16 chars
            store.set("hive-vault-key", b64u(raw))
seal(name, obj)   → {v:1, vid: this.id, ...seal(this.key, "hive/" + name + "/v1", obj)}
unseal(name,blob) → blob.vid must equal this.id; unseal(this.key, "hive/" + name + "/v1", ...)
```

The vault record (account data key `"vault"`) is:

```json
{ "v": 1,
  "id": "<b64u(SHA256(\"hive/vault-id|\"‖VK))[0:16]>",
  "pw": <seal(pwVaultKey, "hive/vault/pw", {"k": b64u(VK)})>,
  "rc": <seal(rcVaultKey, "hive/vault/rc", {"k": b64u(VK)})> }
```

(`wrapVault`, `app.js:1673-1675`; `unwrapVault`, `app.js:1677-1683`; the unwrapped content's `k`
must be 32 bytes). `pwVaultKey` = HKDF(master(password), "hive/vault"); `rcVaultKey` = the same for
the recovery code.

Account data keys sealed with VK (`idVault.seal`): `identity` `{v:1, priv, pub, epriv, epub}`,
`servers` `{v:1, list:[{id, secret, name, at}], gone}`, `social` (friends/DMs/groups/blocks),
`nicks`, `read` (read markers), `hidden` (hidden-notes record), plus every note body in `hive_notes`.
Plain (unsealed) account keys: `settings`, `gif_favs`, `saved` — no secrets by design
(`README.md:958`). Note `saved` entries carry a **sealed snippet** `{iv, ct}` made with the server's
K0 and AAD `"hive/saved/" + s.id` (`app.js:22351`), so even the account copy does not reveal saved
message text/names; ids and timestamps stay plain. Each account can hold at most 20 keys, 256 KB each
(`setup-accounts-v2.sql:57-65`).

Identity sync (`identitySync`, `app.js:1728-1779`): on every start while signed in, the account's
sealed identity is compared with this device's; a different account identity replaces the local one
(the local one is pushed to `hive-identity-prev` so it can be rekeyed over), then the page reloads.
The account's server list is merged into the device (last-writer-wins per server, `serverSync`,
`app.js:1810-1863`).

### 5.3 Password flow pseudocode (`accountDialog`, `app.js:1928-2112`)

```
sign-in v2:  u = lower(username)
             pk = pwKeys(u, password)                  // PBKDF2 + HKDF
             r  = hive_login(u, pk.auth)               // DB bcrypt check (10 tries / 15 min lockout)
             v  = hive_get(r.token, "vault")
             VK = unwrapVault(v, pk.vault, "pw")       // AES-GCM, AAD hive/vault/pw
             idVault.open(VK) ; sync identity+servers

sign-up v2:  rc = newRecoveryCode()
             pk = pwKeys(u, password); rk = rcKeys(u, rc)
             VK = random 32 bytes
             hive_signup_v2(u, pk.auth, rk.auth, wrapVault(VK, pk.vault, rk.vault))
             idVault.open(VK); show rc once

change pw:   old = pwKeys(u, oldPw); new = pwKeys(u, newPw)
             VK = unwrapVault(stored, old.vault, "pw")
             hive_change_auth(token, old.auth, new.auth, wrapVault(VK, new.vault, /*keep rc*/ stored.rc))
             // keep the existing rc wrap; other sessions are deleted

recover:     old = rcKeys(u, code)
             vault = hive_recover_vault(u, old.auth)   // returns the stored vault record
             VK = unwrapVault(vault, old.vault, "rc") or new random 32 bytes
             rc' = newRecoveryCode(); pk' = pwKeys(u, newPw); rk' = rcKeys(u, rc')
             hive_recover_v2(u, old.auth, pk'.auth, rk'.auth, wrapVault(VK, pk'.vault, rk'.vault))
```

Older v1 accounts (password sent to DB bcrypt) are upgraded once at sign-in via `hive_upgrade_kdf`
(`upgradeAccount`, `app.js:1917-1925`). The DB never sees the password in v2. `hive_set` refuses to
write the `vault` key, so a stolen session token cannot replace the vault
(`setup-accounts-v2.sql:264-287`).

### 5.4 Hidden notes (second password)

```
salt = random 16 bytes                       (per account, stored once)
key  = PBKDF2-HMAC-SHA256(NFC(password), salt, 600000) → AES-256-GCM key directly
rec  = {v:1, salt: b64u(salt), it:600000, chk: seal(key, "hive/hidden-check/v1", {ok:1})}
account data ["hidden"] = idVault.seal("hidden", rec)
```
Unlock: derive with clamped `it` (100k–5M), decrypt `chk`; wrong password fails the GCM tag. No
recovery path exists (a forgotten password loses hidden notes). Normal/hidden notes are
indistinguishable in `hive_notes`.

---

## 6. Protected servers: versioned keys, write gate, rotation

This is the heart of Hive's key management. Design comments: `app.js:3797-3837`; DB side:
`setup-servers.sql`; user-facing limits: `README.md:860-903`.

### 6.1 Server-side (`setup-servers.sql`)

Tables (RLS on, no grants to anon; only SECURITY DEFINER functions):

```
hive_servers(id text pk, epoch int, write_hash, manage_hash, owner_hash,
             knock_room, knock_hash, rotated_at, deleted_at, created_at)   -- id = sha256(proof)
hive_invites(id text pk, server fk, blob_iv, blob_ct, lobby_room, lobby_hash,
             revoke_hash, expires_at, max_uses, uses, revoked, created_at)   -- id = sha256(open)
```

Only `hive__h(text) = hex(digest(text,'sha256'))` is used for all hash comparisons
(`setup-servers.sql:82-85`). Functions:

| Function | Auth | Effect |
|---|---|---|
| `hive_server_info(p_server)` | none | `{registered, epoch, deleted}`; also probes whether the SQL exists (`protAvailable`, `app.js:3872-3878`) |
| `hive_server_register(p_proof, p_epoch, p_write_hash, p_manage_hash, p_owner_hash, p_knock_room, p_knock_hash)` | proof of secret | creates `hive_servers` with `id = sha256(proof)`; `epoch ∈ {0,1}`; 500/hour rate limit; idempotent retry with same hashes; first registration wins |
| `hive_post(p_server, p_room, p_iv, p_ct, p_token)` | write token, or knock token (knock room only), or a valid invite's lobby token (that lobby room only) | inserts one row; else raises `The server key changed…` with `hint=hive-stale`; `hive_post2` adds `expires_at` |
| `hive_server_rotate(p_server, p_auth, p_epoch, p_write_hash, p_manage_hash)` | manage/owner token | `p_epoch` must be `epoch+1`; replaces write+manage hashes; old write token dies immediately |
| `hive_server_set_manage` | manage/owner | new manage token, same epoch |
| `hive_server_set_owner` | owner token | new owner token |
| `hive_server_set_tokens` (`setup-block.sql`) | owner token | replaces write/manage/owner/knock hashes and bumps epoch in one step (used for DM blocking) |
| `hive_server_delete` | owner token | deletes all rows under `pid` + invites, marks `deleted_at` (rows under the old derived id stay) |
| `hive_messages_delete` | manage/owner | real deletes, ≤500 ids, only this server's rows |
| `hive_invite_create/open/revoke/list` | write token / open token / revoke or manage | invite lifecycle; `open` counts a use, returns `{server, iv, ct}` while valid |
| row INSERT policy | anon, direct insert allowed **only if the server id is not in `hive_servers`** (`hive__open`, `setup-servers.sql:113-131`) | protected ids can only be written through `hive_post` |

`messages.server` for a protected server is `pid`; the legacy `id` is never registered, so old clients
that still insert directly under `id` can write junk there (every new client ignores rows whose
`row.server !== g.prot.pid` after the protect event, `rowAllowed`, `app.js:4000-4008`). `hive_post`
does not validate `p_iv`/`p_ct` beyond the `messages` table's length constraints — any write-token
holder can insert malformed rows; clients drop what does not decrypt/verify.

### 6.2 Making a server protected — `protectServer`, `app.js:4301-4338`

Order (important — keys are written locally before anything leaves the device, so a retry reuses them):

1. Owner only; requires `setup-servers.sql`.
2. Fresh version-1 material: `K1 = b64u(rand 32)`, manage token `M = rand(32)` (b64u 43 chars),
   owner token `O = rand(32)`. Persisted under `hive-keys-<id>` **before** the RPC
   (`put(...)`, `app.js:4315-4317`).
3. `hive_server_register({p_proof: s.proof, p_epoch: 1, p_write_hash: sha256(writeToken(K1)),
   p_manage_hash: sha256(M), p_owner_hash: sha256(O), p_knock_room: s.knockRoom,
   p_knock_hash: sha256(s.knockToken)})`.
4. Meta event `{k:"protect", pid: s.pid, kid: sha256("hive/srvkey|"+K1), e:1, epk, w}` in the settings
   log, sealed with `kx` (layer `x:`) — the first wrap chunk in the same row, rest as
   `{k:"keys", e:1, epk, w}`.
5. Wraps: one per member in `keyMembers(s)` (roster, not left/banned/rekeyed, has a valid 87-char
   ECDH key) plus the owner first. Content `{e:1, k:K1, m?: M if moderator, o?: O only in the owner's
   own wrap}` (`app.js:4329`). Members without an ECDH key (old app) are listed in `keyless()` and get
   the key later through the knock flow.

A **server created as protected** (`createServer(..., prot=true)`, `app.js:2578-2606`) instead
registers at epoch **0**: K0 is the secret-derived AES key, write token is `wt0`, manage/owner tokens
are fresh random; the protect event is `{k:"protect", pid, e:0, epk, w}` with a single wrap to the
owner (`app.js:2596`). Until that protect event has been applied, `s.preProt` makes `gated(s)` true,
so even the first rows are posted through `hive_post` (`app.js:3893`, `app.js:3937`). So "key version
0" = the KDF-derived key for both legacy and new protected servers; version 1+ is always random.

### 6.3 Key events — format and wrapping

```jsonc
// rotation / protect (owner/moderator, settings log, layer x:, sealed with kx)
{ "k": "keys", "e": 2, "rot": true, "kid": "<sha256("hive/srvkey|"+K2) hex>",
  "epk": "<b64u 65-byte ephemeral ECDH public key>",
  "w": [ { "u": "<uid>", "iv": "<b64u>", "ct": "<b64u>", "m": 1?, "o": 1? }, ... ],   // ≤25 per row
  "prev": { "iv": "<b64u>", "ct": "<b64u>" }?,          // K_{e-1} sealed with K_e
  "admit": { "u": uid, "inv": inviteId, "req": rowId }?  // invite admission, not a rotation
}
// the protect event itself: {"k":"protect", "pid": ..., "e":0|1, "kid": ...?, "epk", "w"}
// a grant (no new version): {"k":"keys","e":<current>,"epk","w","admit"?}
```

Each wrap:

```
wctx   = pid                 for server keys        (ckCtx = pid + "|ch|" + ch for channel keys)
wrapKey= HKDF-AES(ECDH(ephemeral.priv, member.ek), "hive/wrap/v1|" + ctx + "|" + uid)
iv,ct  = seal(wrapKey, "hive/wrap|" + ctx + "|" + uid, { e, k?: b64(K_e), m?: manageToken,
                                                        o?: ownerToken, s?: b64u(secret) })
```

`makeWraps` (`app.js:4136-4148`) generates **one ephemeral ECDH key per row** and reuses it for that
row's ≤25 wraps; `unwrapFrom` (`app.js:4149-4156`) tries `ID.epriv` then the ≤5 `ID.eprev` keys.
For a 5,000-member server, wraps are split across `ceil(n/25)` rows (`postKeyRows`,
`app.js:4267-4272`).

Absorption (`absorbKeys`, `app.js:4164-4187`; `applyProt`, `app.js:4054-4081`):
- Every update sets `g.access[uid] = max(seen e)`; `g.maccess[uid]` for manage; `g.oFrom` for owner.
- The key is only learned from an **authorized** event (after `authorize`/`applyEntry`):
  `learnKey` (`app.js:3910-3918`) verifies `kid === sha256("hive/srvkey|"+key)` from the event's epoch
  entry and refuses a mismatch. Rotations from older apps carry no `kid`: then the first key seen for
  that epoch stays. Before authorization, the first-load prepass may collect *candidate* keys
  (`keyPrepass` `app.js:4209`, `candAdd`/`candKeys` `app.js:3922-3936`) which can only open rows,
  never seal or post (`HANDOFF.md:137-141` documents the audit fix).
- Manage token accepted only from the owner or a moderator (`isModIn`), and never over one already
  held; owner token only from the owner.
- `prev` blobs are accumulated (`s.prevs`) and `walkPrev` (`app.js:4190-4207`) walks backwards
  `e → e-1 → …` by decrypting each `prev` under the newer key. A fake `prev` cannot open under the
  real `K_e`, so every candidate is tried.

### 6.4 Distributing a new key (grants, knocks, join requests)

- **Roster sync** (`rosterSync`, `app.js:3610-3625`) publishes `{k:"member"|"profile", name, ek}`
  signed; `ek` is the member's current ECDH public key, so others can wrap to them.
- **Missed version** (`protTick`, `app.js:4645-4665`): any online key holder wraps the current key to
  roster members whose `access[uid] < epoch` (and a manage token to moderators whose
  `maccess[uid] < epoch`). `firstHelper` (`app.js:4636-4640`) makes the online member with the lowest
  uid answer first, others wait 5–9 s, so answers are spread but not lost.
- **Knock** (`knockMaybe`, `app.js:4667-4677`): a member who is in the roster but locked (no current
  key, e.g. an old app at rotation time) posts a signed
  `{k:"knock", ek, n}` sealed with `kx` in `knockRoom`, using the secret-derived `knockToken` as the
  `hive_post` token (allowed only in that room). Key holders answer with a grant
  (`grantMember`, `app.js:4629-4633`). Throttled to one knock per epoch per 10 minutes
  (`hive-knock-<id>-<epoch>`).
- **Join requests** (`joinInvite`/`startJoin`/`joinRow`, `app.js:4700-4765`): the newcomer opens the
  invite (`hive_invite_open(p_token = open token)`), decrypts the blob with the invite key, posts a
  signed `{k:"join", inv, ek, name}` sealed with the lobby key to the lobby room using the lobby
  token; key holders validate (`joinWhy`, `app.js:4601-4610`: invite known/not revoked/not expired
  at row time/uses left/not banned/not a moved identity; manual approval if configured) and reply
  with a `keys` event carrying `admit` **and** a signed `{k:"grant", req, u, epk, w}` in the lobby
  whose wrap content is `{s: s.secret}` under the same ECDH/HKDF/AES wrap scheme (`grantJoin`,
  `app.js:4614-4627`). The newcomer verifies `deriveServer(secret).pid === pending.pid` before joining
  (`app.js:4762`).
- **Where members get the lobby keys:** creating an invite publishes `{k:"invite", id, i: b64u(I),
  g: b64u(G), exp, max}` into the encrypted settings log (`app.js:4370`), so any member can re-derive
  the invite link and the lobby (`deriveLobbies`, `app.js:4558-4564`). Lobby and knock rooms are read
  by `lobbyCatchUp`/`lobbyRow` (`app.js:4566-4599`), which accept rows only under `pid` (after
  protection), require a correct signature (`verifyEvent` with `s.lobCtx`) and require the payload to
  decrypt under the respective room key (`kx` for the knock room, the lobby key for a lobby).

### 6.5 Rotation: kick, ban, "Reset server key" — `rotateKey`, `app.js:4277-4297`

Triggers: kick/ban confirm (`modFlow`, `app.js:7333-7364`, rotation at 7358-7361), bot-approved
kick/ban (`app.js:8642`), "Reset server key" in Server settings → Overview (`app.js:6719-6723`),
transfer takeover when the old owner keeps a manage token (`ownerTakeover`, `app.js:4925-4931`),
and group-DM member removal / leave (`app.js:23651`, `app.js:23682`).

```
cur0 = g.epoch
e    = cur0 + 1
auth = s.ks.m[cur0] || s.ks.o              // current version's manage token, else owner token
require auth; if e >= 2 require current server key
K  = b64u(rand 32); M = rand(32); kid = sha256hex("hive/srvkey|" + K)
save {k[e]: K, m[e]: M} locally FIRST (so a crash can't lose what the DB will accept)
rpc hive_server_rotate(pid, auth, e, sha256(writeToken(K)), sha256(M))    // DB now only takes K
s.wEpoch = e
list = keyMembers(s)  → x = {e, k: K, m: M if moderator}
prev = seal(K, "hive/prev|" + s.id + "|" + e, {k: K_{e-1}})  if e >= 2
postKeyRows(e, list, {k:"keys", rot:true, kid, prev})
```

The removed member: (a) is not in any wrap, so cannot decrypt rows sealed with `K_e`; (b) their old
write token stops matching `hive_servers.write_hash` the moment the DB rotation commits — every
`hive_post` is refused with `hint=hive-stale` (the app catches that in `sendSealed`/`withWrite`,
waits `700·(i+1)` ms, re-reads the settings log to learn the new key, and retries, max 3 tries,
`app.js:4109-4127`). No grace window is given, deliberately: a grace window would let the removed
person post during it (`app.js:3818-3819`).

`protInit`/`saveKeys` persist `{k,m,o,c}` per server under `hive-keys-<s.id>` (`app.js:3882-3895`);
`epochKey` imports and caches AES keys (`app.js:3897-3904`); `writeToken` caches per-epoch tokens
(`app.js:3942-3945`, also clears `s.wtc` on rotation); `curEpoch` is
`max(server epoch, my just-made epoch)` (`app.js:3939`).

### 6.6 What an old client does after a key change

- Old app that never knew about protected servers: keeps posting directly under the **old derived
  server id** (still allowed by the DB policy because that id is not in `hive_servers`) and keeps
  reading only rows under that id. Every current client drops those rows after the protect event
  (`row.server !== g.prot.pid`) and no current client seals under the old key. It effectively stops
  participating.
- Old app that knows the format but missed a rotation: `locked(s)` is true (`g.prot && !hasKey(g.epoch)`),
  so `rosterSync`/sending are skipped; `knockMaybe` asks for the key in the knock room; otherwise the UI
  says "Someone in it has to let you in again" (`app.js:3966`). Rows that arrive sealed with the new
  version are held (`holdRow`/`unlockRows`, `app.js:4219-4240`) until the key is learned and then
  replayed.
- A member removed before version e can never get e from a wrap; the only way back in is a new invite
  / re-admission (protected servers make join requests, `admits`).

### 6.7 Manage / owner tokens and ownership transfer

- Manage token: per key version `M_e = rand(32)` (b64u, 43 chars). DB stores `sha256(M_e)` in
  `manage_hash` and accepts it as `p_auth` for `hive_server_rotate`, `hive_server_set_manage`,
  `hive_messages_delete`, `hive_channel_clear`, `hive_expire_early_p`, `hive_invite_create/list`,
  `hive_invite_revoke` (`hive__may_manage`, `setup-servers.sql:107-111`; owner token also counts).
- Owner token: `O = rand(32)`; only the owner's devices hold it (wrapped only to the owner in the
  protect event and to the new owner during transfer, or re-derived via `ownerKeyToMe` after an
  account switch, `app.js:4908-4913`). The DB accepts it as `p_owner` for `set_owner`,
  `server_delete`, `set_tokens`; it also counts as manage.
- `hive_server_set_tokens(p_server, p_owner, p_write_hash, p_manage_hash, p_owner_hash, p_knock_hash)`
  (`setup-block.sql:27-45`) atomically replaces all four hashes (each `sha256hex(tokenText)`) and bumps
  `epoch` (without a new encryption key), so other clients can notice the change; it also revokes the
  server's invites. It exists for DB-level DM blocking; calling it on a group/server by hand would
  desynchronise key versions (`setup-block.sql:24-25`).
- Transfer (`protTransfer`, `app.js:4895-4904`): create `O' = rand(32)`, call
  `hive_server_set_owner(pid, O, sha256(O'))`, store `O'` locally, then wrap `{e, k: K_e, o: O', m?}`
  to the new owner's ECDH key as a `keys` grant. `ownerTokenRenew` (`app.js:4916-4921`) replaces a
  token that arrived from someone else; `ownerTakeover` (`app.js:4925-4931`) rotates the server key
  when the previous owner still holds a manage token without being a moderator.

### 6.8 Acceptance gate for protected rows

`rowAllowed` (`app.js:4000-4008`): for a channel/thread row after the protect event —
`row.server === g.prot.pid`; `cx` = channel-key version in force at the row id (`ckAt`); if the
channel has a key, the row must be `L === "c"` with `cv >= cx` and `cx > 0`; otherwise the row must be
`plain` (open channel) or `L >= epochAt(row id)`. Rows in layer `x` are never content. The settings log
has its own rule `protLayerWhy` (`app.js:4011-4019`): key events only in layer `x`, nothing else in
`x`; after protect, every row must come through `pid` and (for non-key events) not be sealed with an
older epoch than the one in force. `authorize` (`app.js:2993-3042`) also requires the actor to be
signed, not banned, and (for key events) to have Kick/Ban/Manage server for a rotation or to hold the
current key for a grant (`protWhy`, `app.js:4021-4052`).

---

## 7. Per-channel private channels (their own key)

Design comments: `app.js:5838-5868`; key code: `app.js:5986-6149`; settings log entry:
`{k:"chan-keys", id, cv, kid, epk, w, rot?, prev?}`.

### 7.1 Permission model

- `VIEW_CHANNEL` (`P.VIEW_CHANNEL = 1<<16`) is an ordinary permission, default-on for `@everyone`
  (`P_DEFAULT`), overridable per role/member with channel permission overrides
  (`{k:"channel-perms"}` in Discord's order: everyone → role deny/allow → member), plus
  `{k:"channel-settings", id, minRole}` (only members whose **top role** is at/above `minRole` see it;
  owner and Administrators always). `canSee` (`app.js:5871-5874`), `chanPrivate` (`app.js:5876-5883`).
  An older app's role event that lacks the new `VIEW_CHANNEL`/`CHANGE_NICKNAME` bits cannot turn them
  off: `normRole` keeps the current value for absent bits (`app.js:3269-3274`), so privacy is not
  downgraded by an old client.
- In an **unprotected** server this is hiding only (everyone with the link has the key);
  in a **protected** server, a channel someone cannot see gets its own random key wrapped only to the
  people who can see it.

### 7.2 Channel key material and events

State in the replayed government state:
`g.ckeys: channelId → { vers: [{v, at: rowId, kid, prev, by, ai}], access: uid → maxVersion }`
(`govDefaults`, `app.js:2833`; `applyChanKeys`, `app.js:6025-6031`). The key itself is stored at rest
outside the log: `hive-keys-<s.id>.c[channelId][kid] = b64u(32-byte key)` (`s.ks.c`,
`app.js:3884`, `ckKey` `app.js:6034-6040`, `absorbChanKeys` `app.js:6058-6066`).

```
kid    = sha256hex("hive/chankey|" + b64u(K_cv))[0:16]              // 16 hex commitment
ctx    = pid + "|ch|" + channelId
wrap   = HKDF-AES(ECDH(eph, member.ek), "hive/wrap/v1|"+ctx+"|"+uid)
content= { v: cv, k: b64u(K_cv) }
aad    = "hive/wrap|"+ctx+"|"+uid
event  = {k:"chan-keys", id:channelId, cv, kid, epk, w, rot?:true, prev?:{iv,ct}}
```

`prev` is the previous version's key sealed with the new one:
`seal(K_new, "hive/chprev|" + s.id + "|" + channelId + "|" + cv, {k: old})`
(`app.js:6106`); late members walk the chain backwards (`walkChanPrev`, `app.js:6068-6082`).

### 7.3 When a version is made

`ckDue(g, ch)` (`app.js:6002-6008`): version 1 is due when some member in the roster cannot see the
channel (or it is a "user only" AI-mode channel); a new version is due when someone who held the
current version can no longer see the channel (role change, override, minRole, kick, ban, leave), or
an AI-mode change requires a different audience. Rotation is performed by any online member who can
see the channel (`ckTick`, `app.js:6129-6146`, called from `chanSeeChanged`, `app.js:6149-6176`), and
an app about to post first makes any due version (`ckBeforeSend`, `app.js:6085-6090`, called from
`sendEvent`/`sendThreadEvent`/`deliverLocal`). `ckRotate1` (`app.js:6098-6115`): create
`K = b64u(rand 32)`, store locally, build `prev` (unless an AI-visibility transition forbids it),
wrap to `keyMembers` filtered by `ckAllowed`, post in ≤25-wrap chunks; if another version won
meanwhile the local attempt aborts (first event wins). Grants for members who may see it but lack the
current version: `ckGrant` (`app.js:6116-6122`).

### 7.4 Sealing and acceptance of private-channel rows

- `chanLayer` (`app.js:6047-6050`) decides: channel has a current key → `{c: channelId, v, kid}`;
  otherwise `null` (server key). `sealRow` → `iv = "c" + v + ":" + iv`, key = `K_cv`; AAD remains the
  room (channel/thread room), signature still uses room + `s.id`.
- `rowAllowed` requires `cv >= ckAt(row.id)` and a channel key to have existed for that row; rows with
  the server key after the first channel key are dropped; rows sealed with the channel key before its
  first version are dropped.
- Rows arriving sealed with a channel key this device doesn't have are held (`ckHold`,
  `app.js:6053-6056`) if the viewer may see the channel, else dropped (`box.ckDropped`); when access is
  granted later the channel is reloaded (`chanSeeChanged`).
- Files: `c<v>.<channelId>:` prefix in `f.iv`; `decryptFile` resolves the key via `ckVerKey`
  (`app.js:9741-9744`).
- Authorisation of channel-key events (`chanKeyWhy`, `app.js:6009-6024`): actor must see the channel;
  rotation needs Manage channels **or** a genuinely due rotation; a grant must name the current
  `cv`/`kid` and come from the owner or someone with that version; wraps to AI members in a "user only"
  channel are refused (`aiShut`).

The DB still cannot distinguish channels: anyone holding the server write token can add rows to a
private channel's room (every app drops them: no permission, no key), and everyone in the server sees
its row count, timing and sizes. Messages from before the channel's first key stay under the server
key (`app.js:5865-5868`, `README.md:885`).

---

## 8. End-to-end walkthroughs (for implementers)

### 8.1 Post a message to an encrypted channel of a protected server

```
s = server loaded; c = channel
payload = {k:"msg", t, n, s: s.me, es?, re?, ...}
body    = signEvent(s, c.room, payload)                    // §4.3, room = c.room, domain s.id
layer   = c.plain ? "plain" : {c: c.id}                    // private channel key if present
iv,ct   = rowFor(s, c.room, body, layer)                   // §3.1-3.2, compress if ct>12000
         // sealRow: e = curEpoch(s); key = channelKey if layer.c else epochKey(e)
         // iv = ("c"+v+":" | "e"+e+":" | "") + b64u(12-byte nonce)
row     = postRow(s, c.room, iv, ct)                       // §6.1
         // unprotected: direct insert {server: s.id, room, iv, ct}
         // protected: hive_post(pid, room, iv, ct, writeToken(curEpoch))
```

### 8.2 Receive and validate

```
row.server/row.room/row.iv/row.ct from DB or realtime
if row.room == metaRoom → settings log path (decrypt layer x / epochs; verify signature; authorize;
    replay in id order; absorb key events only after authorization)
else if row.room in {knockRoom, lobby rooms} → lobby path (seal with lobby/kx, verify, act)
else if row.room is a thread room → thread path
else channel: c = s.rooms[row.room]
  plaintext channel row?  iv must be "plaintext"; else parse JSON (+inflate t if `{z}`)
  encrypted row?          iv != "plaintext"; openRow (layer + key); if locked → holdRow
  rowAllowed?             (protected: pid + epoch/channel-version rules) else drop
  gateEvent               (signature §4.4, timestamp, uid==sha256(pk), replay; permissions/bans)
  apply message / edit / del / react / etc.
```

### 8.3 Rotate after a kick (removed member's perspective)

DB commit happens before the key event is posted. Between them the removed member's writes fail
(`hive-stale`); after the event, clients have `K_e` and the removed uid has no wrap. Rows under the
legacy id or sealed with old epochs are rejected by `rowAllowed`/`protLayerWhy`. The removed member
can still read everything sealed with keys it already had (history), but nothing new.

---

## 9. Accepted tradeoffs, shortcuts, and weaknesses

Each item is a deliberate or known limitation, with the one-line impact. "Accepted" wording comes
from the repo where it exists.

**Message/metadata confidentiality**

1. **Metadata is not hidden.** Server/room ids are public hashes, and everything about shape is
   visible: row counts, timing, ciphertext sizes, `expires_at`, key-version numbers, key-change times,
   invite use counts, number of wraps. *Impact:* traffic analysis and social-graph inference
   (`README.md:873`, `README.md:901`, `HANDOFF.md:1801-1802`).
2. **No forward secrecy or post-compromise security.** One static key per server epoch; a compromised
   `K_e` decrypts everything in that epoch, and the `prev` chain lets it walk backwards to older
   epochs. *Impact:* key compromise is retrospective for the whole history (design, `app.js:3800-3810`).
3. **History is intentionally readable by new members** through the `prev` chain, and by anyone who
   later gets an old key. *Impact:* joining reveals history sealed under reachable versions
   (`README.md:867`).
4. **"What someone already read, they keep."** Kick/ban cannot revoke messages or files already seen,
   downloaded, or wrapped to the removed person's device before the rotation. *Impact:* revocation is
   future-only (`README.md:872`).
5. **Legacy (unprotected) servers are not confidential against link holders.** The link *is* the key,
   forever; kicks/bans are honest-client-only; anyone with the link can post as anyone (names/ids are
   self-asserted). *Impact:* no real access control until the server is protected
   (`README.md:897-898`, `app.js:6733`).
6. **"Claude"/plaintext channels are public.** `iv="plaintext"` rows are readable and writable by
   anyone with the anon key shipped in `config.js`; they are deprecated and can be encrypted, but old
   content stays public until deleted. *Impact:* full plaintext disclosure for those rows and their
   files (`README.md:900`, `app.js:25152-25156`).
7. **The storage bucket is not access-controlled.** Anyone with the anon key can upload into any
   folder; only inserts are allowed (no delete/overwrite/listing), so deleted messages and servers
   leave their ciphertext behind, and plain-channel files stay readable forever. *Impact:* storage
   abuse + orphaned ciphertext; no confidentiality loss for encrypted files
   (`setup-storage.sql`, `README.md:877`, `setup-servers.sql:429-434`).
8. **Private channels are private against readers, not against writers or observers.** Anyone with the
   server write token can add rows to the private channel's room (all clients drop them), and everyone
   sees count/timing/size. *Impact:* nuisance/DoS and traffic analysis, not disclosure
   (`README.md:885`, `app.js:5865-5868`).
9. **Rows posted before a channel got its key stay under the server key**, so a member who later
   loses access to that channel (or an AI member) can still read the pre-key history. *Impact:*
   partial backward privacy only (`README.md:107-111`, `app.js:5867-5868`).
10. **AI-mode enforcement is client-side.** An older app can hand a "user only" channel key to an AI
    member (current clients and the MCP server reject such events, but the AI keeps what it got), and
    an old app can post with the server key (dropped but readable). *Impact:* honest-client guarantee
    only; keep everyone updated (`README.md:107-111`).
11. **Presence/typing/acks are sealed but only presence is signed.** Any holder of the current server
    key can spoof typing indicators and delivery/read acks; presence can be spoofed only by replaying
    a captured signed payload within its 40-minute freshness window, and unsigned presence from old
    apps is still shown. *Impact:* social-engineering/UI spoofing, no content disclosure
    (`HANDOFF.md:1805-1806`, `app.js:9616-9624`, `app.js:14159-14238`).
12. **Anonymous polls rest on honest clients.** An anonymous vote's one-off key can be derived by
    anyone with the identity private key, and the server accepts `an:1` votes on signature alone
    (no roster/role check); one-vote-per-person is not cryptographically enforced. *Impact:* ballot
    stuffing by a modified client; unlinkability holds against the DB (`app.js:21061-21068`).
13. **Replay protection and time checks are client-side only.** Nonce map, lowest-row-id rule and the
    ±10-minute ts window are implemented in JS; the DB accepts any row with a valid write token.
    *Impact:* a non-standard client can attempt replays; other clients filter them, but a client that
    skips the full log read could be misled (`app.js:644-671`, `app.js:9504-9527`).
14. **The server secret is visible to the DB once, as `proof`, during registration.**
    `hive_server_register` receives `proof = HKDF(secret, "hive/server-proof/v2")` and computes
    `id = sha256(proof)`. The preimage (the secret) is not derivable, but the DB/operator learns that
    the registrant knew the secret. *Impact:* no key disclosure; ties registration to the secret holder.

**Key management**

15. **A rotation that dies between the DB commit and the key-event post can freeze the server.**
    `rotateKey` commits `hive_server_rotate` first, then posts the `keys` event; a crash in between
    leaves the DB expecting `K_e`/`M_e` while no other device has them, and the next rotation is
    refused (`p_epoch` must be `epoch+1`). Keys and tokens are saved locally first, so the rotating
    device can retry and finish the job, but there is no automatic retry — if that device is lost
    before it does, nobody can post or rotate (history stays readable). *Impact:* availability risk
    (`app.js:4281-4294`).
16. **No grace window on write-token rotation.** Every in-flight post from honest members during a
    rotation is refused and retried with backoff; a removed member gets no window either. *Impact:*
    bounded transient send failures, in exchange for immediate revocation (`app.js:3818-3819`,
    `app.js:4109-4127`).
17. **Leaving or losing a moderator role does not rotate the key.** Only kick/ban/reset/transfer
    takeover does; a member who leaves keeps the current key (`README.md:876`). *Impact:* ex-members
    can read until the next rotation; "Reset server key" is the manual remedy.
18. **Keyless (older) members are left out of wraps.** Until they update and publish an ECDH key, they
    are not wrapped; they get the key through the knock flow afterwards. *Impact:* old clients stop
    reading new messages (`app.js:4263`, `app.js:6714-6717`).
19. **Owner-token handover is trust-based.** A transferred owner token is generated by the old owner,
    so a dishonest old owner could keep a copy; current clients renew their own token after a transfer
    and rotate the key if the old owner still holds a manage token. *Impact:* a malicious ex-owner
    could delete/rotate until noticed (`app.js:4914-4931`, `app.js:4892-4924`).
20. **The invite lobby token can post only in the lobby, but opening an invite counts a use before the
    join request is posted.** A leaked invite can be consumed (max_uses) without producing a member;
    revocation is manual. *Impact:* invite exhaustion, no confidentiality loss (`setup-servers.sql:349-364`).
21. **DM/group removal relies on the same rotation machinery but groups are normal protected servers
    with a creator-owner; blocking a 1:1 DM replaces all tokens with random ones only the blocker's
    devices know (setup-block.sql), while the other side cannot undo it.** *Impact:* DM blocking is a
    DB-level denial of the DM until unblock; group leave/removal rotates (`app.js:22716-22720`,
    `setup-block.sql:1-25`).

**Identity, accounts, local storage**

22. **Anyone with the link can act as anyone on legacy servers; names are text.** Sender id is a
    keypair-derived uid on signed rows, but there is no binding between a uid and a human/name, and
    keys are self-generated. *Impact:* impersonation by name is possible anywhere; on protected
    servers forging a *signed* row as another uid requires their private key
    (`README.md:898`).
23. **The vault key (while signed in) and all private keys/server secrets live in localStorage.**
    Anyone who can read the browser profile storage gets the identity (even signed out), server
    secrets, per-server keys/tokens and — while signed in — the vault key; signing out removes only
    the vault key. *Impact:* local compromise = full compromise (`README.md:903`, `app.js:1684-1696`).
24. **Demo mode is not secure.** It keeps accounts, secrets and "server" tokens in localStorage with
    SHA-256 instead of bcrypt and a localStorage stand-in for SQL (`app.js:1425-1426`, `app.js:4933-4935`).
    *Impact:* none in real use; never put a real password in demo mode (`README.md:966`).
25. **Weak passwords can be brute-forced offline from a DB copy**: the DB has `bcrypt(auth)` where
    `auth = HKDF(PBKDF2(password, 600k))`, so an attacker pays bcrypt (cost 10) **plus** 600k PBKDF2
    per guess. *Impact:* weak passwords fall; recovery codes are 80 random bits and safe
    (`README.md:960`).
26. **Account recovery is unrecoverable without the code.** No email/reset path; losing both password
    and recovery code loses the synced identity and server list. *Impact:* by design
    (`README.md:962`).
27. **Hidden notes have no recovery and no KDF hardening beyond 600k PBKDF2**; a forgotten password
    loses them, and the hidden-vs-normal indistinguishability holds only against someone who does not
    have the vault key (a vault-key holder can see which stored notes fail to open with it)
    (`app.js:23738-23747`, `app.js:23954`).
28. **The `nc` nonce replay map is per server and unbounded-ish in memory** and rebuilt only from rows
    read; a heavily flooded room can push old rows out of the read window (`MAX_PAGES = 30`,
    `HISTORY = 200`), weakening replay detection for very old events. *Impact:* a replayed old event
    could pass in a flooded room (`app.js:49`, `app.js:663-670`).
29. **The anon-key row store is spam-prone.** Anyone with the anon key can add rows to any known
    id; the flood brake (60 rows/10 s per server and per room, `setup-hardening.sql:58-99`,
    `setup-flood-fix.sql`) limits but does not prevent junk, and rows can't be deleted without the
    manage/owner token. *Impact:* DoS/storage abuse, no content forgery in encrypted channels
    (`README.md:899`).
30. **`hive_expire_early` on unprotected servers needs no token**, so anyone with the anon key can
    make a disappearing row of an unprotected server vanish early (not read or change it) — accepted
    because those rows were going to disappear anyway (`README.md:684`).
31. **Invite links are readable from the settings log by every member.** The invite event carries
    `i = b64u(I)` and `g = b64u(G)` inside the *encrypted* log, sealed with the server key; any member
    who can read the log can reconstruct the full link (`#i.<I>`) for every live invite, so
    `CREATE_INVITE` is a UI restriction, not a cryptographic one (and those members are trusted with
    the key anyway). *Impact:* any member can pass out an existing invite link
    (`app.js:4360-4373`, `deriveLobbies` `app.js:4558`).

---

## 10. Rust implementation notes

### 10.1 Suggested crates

| Need | Crate |
|---|---|
| SHA-256, HMAC | `sha2` |
| HKDF | `hkdf` |
| PBKDF2 | `pbkdf2` |
| AES-256-GCM | `aes-gcm` (`Aes256Gcm`, `Nonce`, 12-byte) |
| ECDSA/ECDH P-256 | `p256` (`ecdsa`, `ecdh`, `elliptic_curve`) |
| base64url no-pad | `base64` (`URL_SAFE_NO_PAD`) |
| JSON canonicalisation | `serde_json` + `BTreeMap`/`IndexMap` + custom writer |
| deflate-raw | `flate2` (`DeflateDecoder`/`Encoder` with no zlib header, `Compression::fast`) |
| random | `rand_core::OsRng` / `getrandom` |

### 10.2 Gotchas that will silently break interop

1. **ECDSA signatures are raw 64-byte r‖s, not DER.** WebCrypto `subtle.sign` output is P1363.
   `p256::ecdsa::Signature::from_slice(&sig64)` (fixed-size) is correct; `from_der` is not.
   Verification should accept high-S (browsers may emit either); if the library's verifier enforces
   low-S, normalise `s = min(s, n-s)` before verifying.
2. **Public keys are SEC1 uncompressed points** (65 bytes, `0x04‖X‖Y`), not PKCS#8/SPKI; import with
   `EncodedPoint::from_bytes` + `VerifyingKey::from_encoded_point`.
3. **HKDF salt is 32 zero bytes** in every use; HKDF `info` is the ASCII derivation string.
4. **`sha256hex` of a *string*** (the hex proof, or a token) hashes UTF-8 of the hex characters, not
   the bytes they encode. Keep tokens/ids as `String`/`&str` at the hash boundary.
5. **`b64u` is unpadded base64url**; when decoding, tolerate both alphabets (JS accepts `+/` too).
6. **`canon`**: keys sorted (ASCII here), `undefined` omitted, JS `JSON.stringify` for values.
   Numbers are integer milliseconds/counters — serialise as integers. Non-ASCII is emitted raw by both
   JS and `serde_json`; both escape control chars, `"` and `\` and neither escapes `/`. JS does not
   escape U+2028/U+2029. Avoid re-serialising parsed data with a different key order.
7. **AES-GCM ciphertext includes the 16-byte tag appended** (WebCrypto), so Rust `ct = ciphertext ‖
   tag`; `aes-gcm`'s `encrypt` returns exactly that.
8. **`iv` is a layered string**; parse prefixes before decoding the 16-char base64 nonce. `"plaintext"`
   is a sentinel. The base64 part is exactly one 12-byte nonce.
9. **`aad` is a string, not bytes of a struct**; use the room id string / documented AAD verbatim.
10. **Empty vs absent fields in signed payloads**: if a field is `undefined` it is omitted from
    `canon`; JSON `null` is kept. Model payloads as explicit optional fields (serde `skip_serializing_if`)
    and never insert extra fields — the whole object is signed.
11. **`ts` is `Math.round(Date.now()+offset)`**, an integer; when verifying enforce
    `abs(ts − row.created_at) ≤ 600000 ms`, and estimate the offset from your own INSERT … RETURNING
    round-trips (see `noteClock`, `app.js:622-627`).
12. **The DB sets `created_at`/`id`.** In Rust (direct PostgREST or SQL) never supply them.
13. **Signatures bind `s.id` (derived id), not the protected `pid`**, but rows are stored under `pid`.
    Compute both from the secret.
14. **Compression marker `0x00`**; encrypted long messages are `0x00‖deflate-raw(JSON)`; plain long
    messages replace `t` with `{z: b64u(deflate-raw(t))}`. Inflate must cap output at 262,144 bytes.
15. **PBKDF2 input is UTF-8 of a normalised string**: password `.normalize("NFC")`, recovery code
    strip spaces/dashes + uppercase. Salt strings are `hive/v2/<user>` and `hive/v2-rc/<user>`.
16. **Vault key is stored b64u in localStorage under `hive-vault-key`** and is *not* in the account;
    the account record is `{v, id, pw:{iv,ct}, rc:{iv,ct}}` with `id` = first 16 chars of
    `b64u(SHA256("hive/vault-id|"‖VK))`.
17. **`hive-identity` JWK fields** (`priv.d`, `pub.x/y`, `epriv/epub`) — when interoperating with the
    JS app, export/import JWK; when building a fresh Rust client, store raw scalars/points instead,
    but keep the `uid = b64u(SHA256(0x04‖X‖Y))[..22]` rule.
18. **Anonymous poll scalar**: `d = HKDF(priv.d_bytes, info) mod (n-1) + 1`; you need the raw private
    scalar bytes (JWK `d` decoded, fixed 32 bytes), not a DER key.
19. **Session/auth**: `auth` is a 64-hex string sent as the RPC "password"; the DB compares bcrypt.
    `sha256(tokenText)` is what the session table stores.
21. **ECDH details**: `deriveBits(..., 256)` on P-256 returns the 32-byte x-coordinate of the shared
    point (left-padded), which is exactly `p256::ecdh::SharedSecret::raw_secret_bytes()`; import peers'
    public keys with `SecretKey`/`PublicKey::from_sec1_bytes` (65-byte uncompressed form) and never
    with a compressed point (the app rejects anything that is not 65 bytes).
22. **Timing/DoS**: the reference app is written for a browser; a Rust reimplementation should still
    enforce the same client-side checks (signature first, then permission, then replay) because
    acceptance rules are social contract, not DB-enforced, for most events.

### 10.3 Minimal type sketch

```rust
struct ServerKeys { secret: [u8;32], k0: Aes256GcmKey, id: String, meta_room: String, pid: String,
                    kx: Aes256GcmKey, wt0: String, knock_room: String, knock_token: String,
                    proof: String }
struct ServerKeyStore {              // hive-keys-<id>
    k: BTreeMap<u32, String>,        // epoch -> b64u 32-byte key
    m: BTreeMap<u32, String>,        // epoch -> manage token
    o: Option<String>,               // owner token
    c: BTreeMap<String, BTreeMap<String, String>>, // channel id -> kid -> b64u key
}
struct Identity { signing: p256::ecdsa::SigningKey, verifying: VerifyingKey,
                  ecdh: p256::ecdh::SecretKey, ecdh_pub: [u8;65], uid: String,
                  prev_ecdh: Vec<SecretKey> }
struct Row { id: i64, server: String, room: String, iv: String, ct: String, created_at: String,
             expires_at: Option<String> }
struct Sealed { iv: String, ct: String }                     // b64u strings
struct VaultRecord { v: u8, id: String, pw: Sealed, rc: Sealed }
```

---

## 11. Adjacent crypto that is *not* part of the chat E2EE surface

Listed so a reimplementation does not mistake it for message crypto:

- **Plugin integrity** is trust-on-first-use SHA-256 pinning, not signatures:
  - a plugin's fingerprint is `sha256hex(JSON.stringify([id,name,version,api,permissions,entry,description,author] (+ optional perms/reasons)) + "\n" + code)` (`plHash`, `app.js:25820-25825`);
  - cached plugin code is re-checked with `sha256hex(plNorm(code))` against the per-file hashes (`plCodeCached`, `app.js:26064-26071`);
  - gallery pictures (and registry files) are checked with `sha256(bytes)` against the hash pinned in the list (`app.js:26019`).
  Plugins run in a sandboxed iframe (`plugins/sandbox.html`); this is integrity against a swapped file,
  not authentication of an author.
- **Session tokens**: 32 random bytes generated in Postgres (`gen_random_bytes(32)` → 64 hex), only
  `sha256(tokenText)` stored (`setup-accounts.sql:85-95`); expiry in `hive_sessions.expires_at`.
  The browser stores the token itself under `hive-session`.
- **QR codes** (`qr.js`) encode the invite link locally; the link is never sent to a QR service.
- **Demo mode** deliberately substitutes SHA-256 for bcrypt and localStorage for Postgres
  (`demoAccountRpc`, `app.js:1427-1456`; `demoServerRpc`, `app.js:4936`); it is not secure by design.
- **AI helper/plugins** may call third-party APIs with user-supplied keys; outside the E2EE design.
- Nothing in Hive uses IndexedDB for keys — only the ciphertext settings-log cache (`§5.1`).

## 12. Function / line index

All `app.js` unless noted.

**Primitives** — `b64u` 67, `unb64u` 72, `hex` 77, `rand` 78, `deriveServer` 395,
`sha256hex` 419, `hkdfRaw` 421, `hkdfHex` 425, `aesKey` 426, `seal` 429, `unseal` 436, `deflateRaw`
445, `inflateRaw` 448, `plainUnzip` 466, `canon` 550.

**Identity / signing** — `ID` 481, `ECDSA` 482, `ECDSA_SIG` 483, `TS_SKEW` 484, `CLOCK` 485, `UID_RE`
486, `uidOf` 487, `loadIdentity` 488, `loadEcdh` 515, `adoptEcdh` 538, `signEvent` 557, `anonVoteKey`
601, `P256` 574, `noteClock` 622, `pkCache` 628, `importPk` 629, `verifyRow` 645, `verifyEvent` 653,
`presenceSigOk` 681, `prevIdentities` 1707, `sameJwk` 1723, `rekeyTarget` 3392, `rekeyText` 3400,
`rekeyWhy` 3407, `rekeyState` 3417, `rekeySync` 3444.

**Transport** — `ROW_COLS` 774, `supabaseConn` 775, `demoInsert` 871, `demoConn` 894, `readMeta`
9504, `readForward` 9452, `mcacheGet/Put` 9483/9494, room history paging `app.js:801-812`.

**Settings log / governance** — `metaArrived` 2944, `rebuildMeta` 2955, `applyEntry` 2965,
`authorize` 2993, `authSnap` 2988, `sendMeta` 2627, `applyMeta` 2635, `govDefaults` 2821,
`P` 2768, `P_DEFAULT` 2779, `PROT*`/`EK_RE`/`HEX64`/`B64K` 3838-3846, `gateEvent` 3648, `govMsg`
3679, `mayEdit` 3689, `mayDelete` 3696.

**Protected servers** — `serverRpc` 3850, `protAvailable` 3872, `protInit` 3882, `saveKeys` 3895,
`hasKey` 3896, `epochKey` 3897, `skidOf` 3907, `learnKey` 3910, `candAdd` 3922, `candKeys` 3929,
`curEpoch` 3939, `locked` 3941, `writeToken` 3942, `layerOf` 3947, `sealRow` 3956, `sealLive` 3972,
`unsealLive` 3978, `openRow` 3986, `epochAt` 3996, `rowAllowed` 4000, `protLayerWhy` 4011,
`protWhy` 4021, `applyProt` 4054, `postRow` 4084, `rowFor` 4094, `plainRow` 4104, `sendSealed` 4109,
`withWrite` 4122, `wrapKeyFor` 4130, `makeWraps` 4136, `unwrapFrom` 4149, `absorbKeys` 4164,
`walkPrev` 4190, `keyPrepass` 4209, `holdRow` 4219, `unlockRows` 4220, `protRescan` 4242,
`keyMembers` 4256, `keyless` 4263, `postKeyRows` 4267, `tokenHash` 4273, `rotateKey` 4277,
`protectServer` 4301, `inviteKeys` 4346, `lobbyKeys` 4350, `createInvite` 4360, `revokeInvite` 4374,
`grantJoin` 4614, `grantMember` 4629, `firstHelper` 4636, `protTick` 4645, `knockMaybe` 4667,
`joinInvite` 4700, `startJoin` 4715, `joinRow` 4751, `finishJoin` 4766, `realDelete` 4884,
`protTransfer` 4895, `ownerKeyToMe` 4908, `ownerTokenRenew` 4916, `ownerTakeover` 4925,
`demoServerRpc` 4936; kick/ban UI `modFlow` 7333 (rotation 7358-7361); reset key `protCard`
6709-6725; bot-approved kick/ban `8642`; ownership transfer call site 7138.

**Private channels** — constants/design 5838-5868, `canSee` 5871, `chanPrivate` 5876, `ckOf` 5987,
`ckCur` 5988, `ckAt` 5990, `ckAllowed` 5992, `ckMembers` 5999, `ckDue` 6002, `chanKeyWhy` 6009,
`applyChanKeys` 6025, `ckCtx` 6032, `kidOf` 6033, `ckKey` 6034, `ckVerKey` 6041, `chanLayer` 6047,
`ckHold` 6053, `absorbChanKeys` 6058, `walkChanPrev` 6068, `ckBeforeSend` 6085, `ckRotate` 6093,
`ckRotate1` 6098, `ckGrant` 6116, `ckTick` 6129, `chanSeeChanged` 6149.

**Encrypting open channels** — `allowPlain` 25179, `rowPlain` 25180, `encWhy` 25184, `encApply`
25194, `encHold` 25202, `encPurge` 25208, `encryptChannel` 25296.

**Files/images** — `cleanFiles` 9713, `encryptFile` 9733, `decryptFile` 9741, `imgUrl` 8908,
`uploadImage` 8941.

**Accounts/vault** — `account` 1309, `accountRpc` 1333, `upgradeAccount` 1917, `accountDialog` 1928,
`KDF_ROUNDS` 1650, `newRecoveryCode` 1652, `normCode` 1655, `accountKeys` 1656, `pwKeys` 1666,
`rcKeys` 1667, `vaultIdOf` 1668, `wrapVault` 1673, `unwrapVault` 1677, `idVault` 1684,
`identitySync` 1728, `serverSync` 1810, `accountBoot` 1865, `signOut` 1891.

**Notes** — section 23730, constants 23746, `noteOpen` 23765, `noteFilesOk` 23779,
`noteFileUp` 23801, `noteSeal` 23869, `noteSave` 23873, `notesLoad` 23838, `hidKey` 23912,
`hidRecord` 23917, `hidMake` 23922, `hidUnlock` 23934, `hidOpened` 23962, `hidLock` 23975.

**DMs/inbox** — design 22702-22739, `SOCIAL_KEY` 22740, `socialSync` 22812, `dmSecretFor` 22879,
`dmChanId` 22886, `dmRegister` 22890, `dmTokens` 22918, `dmSetTokens` 22934, `dmDbBlock` 22945,
`dmInit` 23012, `dmChannel` 23018, `inboxIds` 23181, `inboxSend` 23197, `inboxOpen` 23236,
`mfHash` 23268, `dirPublish` 23499, `dirCheck` 23512.

**Invites/lobbies** — `inviteKeys` 4346, `lobbyKeys` 4350, `createInvite` 4360, `revokeInvite`
4374, `deriveLobbies` 4558, `lobbyCatchUp` 4566, `lobbyRow` 4577, `grantJoin` 4614,
`grantMember` 4629, `joinInvite` 4700, `startJoin` 4715, `joinRow` 4751.

**Broadcasts** — `trackMe` 9573, `onPresence` 9581, `onTyping` 9616, `sendTyping` 9626,
`queueAck` 14149, `flushAcks` 14159, `onAck` 14219.

**Sending path** — `submitComposer` 13000, `sendEvent` 12747, `sendThreadEvent` 13442, `sendFor`
13454, `threadRoom` 13139, `sendOptimistic` 13949, `deliverLocal` 13976; `incoming` `handleRowInner`
9228, `loadChannel` 9419.

**Storage** — `store` 92, `GUEST_PRE` 89, `RESET_WIPE` 30500, `mcacheDb` 9471.

**SQL** — `setup.sql` (table/policy), `setup-hardening.sql` (DB clock, flood brake), `setup-servers.sql`
(protected servers, write gate, invites), `setup-accounts.sql` + `setup-accounts-v2.sql` (accounts,
PBKDF2-derived auth, vault guard), `setup-block.sql` (DM token replacement), `setup-notes.sql`
(hidden notes), `setup-storage.sql` (bucket).
