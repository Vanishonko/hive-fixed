# Protected-server invites and lobby flow — implementation spec

Mapping date: 2026-12-11. Sources: `upstream-hive/app.js` (31,537 lines), `upstream-hive/setup-servers.sql`
(434 lines), with cross-checks in `upstream-hive/setup.sql`, `setup-block.sql`, `mcp/hive-mcp.mjs`,
`HANDOFF.md`, `README.md`. Read-only task: no file under `upstream-hive/` was modified.

Companion documents: [crypto.md](crypto.md) (§5 invites, §6 keys/wraps), [data-model.md](data-model.md)
(§4.1 `setup-servers.sql`, §7 tokens), [protocol.md](protocol.md) (§8 invite open, step 13). This file is
the end-to-end behavioural spec for the two-sided invite/lobby protocol, with exact payloads.

---

## 0. TL;DR

An **invite is not a key**. It is a random 32-byte invite secret `I` in a URL fragment plus a row in the
database; opening it yields an **encrypted blob** containing the server's protected id `pid` and a second
random 32-byte **lobby secret `G`**. From `G` the opener derives a private lobby room, an AES key and a
lobby write token, and posts a signed join request there. Any online member's client validates the
invite against its (signed, replicated) settings log, then writes **two** things back: a `keys` settings
event with an `admit` and a wrapped server key `K_e`, and a `grant` row in the lobby whose ECDH wrap
carries the **32-byte server secret**. The newcomer derives every room id and key from that secret,
replays the settings log to learn `K_e`, and is a member.

| Step | Who | Action | Source |
|---|---|---|---|
| 1 | creator (needs `CREATE_INVITE`) | `hive_invite_create` (write token), then `{k:"invite",…}` settings event | `createInvite` `app.js:4360-4373` |
| 2 | anyone with the link | `hive_invite_open` (counts a use) → blob → derive lobby keys | `joinInvite` `app.js:4700-4714` |
| 3 | opener | post `{k:"join", inv, ek, name}` in lobby (lobby token) | `startJoin` `app.js:4715-4734` |
| 4 | any online key holder (or a moderator when manual) | `keys` event with `admit` + `grant` row with `{s: secret}` | `grantJoin` `app.js:4614-4627` |
| 5 | opener | unwrap secret, verify `sha256(proof)==pid`, `joinSecret` | `joinRow`/`finishJoin` `app.js:4751-4779` |
| 6 | creator or a manager | `hive_invite_revoke` + `{k:"invite-revoke",id}` | `revokeInvite` `app.js:4374-4378` |

**Where the manage/owner tokens fit:** invite *creation and listing* are gated by the **write token**
(anyone holding the current server key), not by the manage/owner token. The manage/owner tokens can
**revoke** an invite (`hive_invite_revoke` accepts the invite's own revoke token *or* a manage/owner
token, `setup-servers.sql:368-382`). Creation permission (`CREATE_INVITE`) is enforced only by the
settings-log replay (all members' apps), not by SQL — see §16.

---

## 1. Vocabulary and invariants

| Symbol / name | Size / form | Meaning |
|---|---|---|
| `secret` | 32 raw bytes → 43-char b64u | server secret; legacy invite link is `#<secret>`. Underlies `deriveServer` (`app.js:395-417`) |
| `I` | 32 random bytes → 43-char b64u | per-invite secret. Link: `…#i.<b64u(I)>` (`inviteLink` `app.js:4353`) |
| `G` | 32 random bytes → 43-char b64u | per-invite **lobby secret**; never sent to the DB |
| `pid` | 64 hex | database id of a protected server: `sha256(proof)`, `proof = HKDF(secret,"hive/server-proof/v2")` (`app.js:405-411`) |
| `id` | 64 hex | database invite id = `sha256(open token string)` (`app.js:4347`) |
| `open` | 64 hex | invite open token = `HKDF(I,"hive/invite/open/v1")`; sent as `p_token` to `hive_invite_open` |
| invite blob | b64u iv + ciphertext | AES-GCM(`HKDF(I,"hive/invite/key/v1")`, AAD `"hive/invite/<id>"`) of `{v:1,pid,g: b64u(G),n,o,ch?}` |
| `lobby room`/`key`/`token` | 64 hex / AES key / 64 hex | `HKDF(G, "hive/lobby/room/v1")`, `HKDF(G,"hive/lobby/key/v1")` (AES), `HKDF(G,"hive/lobby/write/v1")` (`app.js:4350-4352`) |
| revoke token | 64 hex | `HKDF(I,"hive/invite/revoke/v1")` |
| knock room/token | 64 hex each | `HKDF(secret,"hive/knock/room/v1")` / `HKDF(secret,"hive/knock/write/v1")` (`app.js:414-415`) |
| write token | 64 hex | per key epoch: `HKDF(secret,"hive/write/v2/e0")` at e0, else `HKDF(K_e,"hive/write/v2")` (`app.js:3942-3946`) |

Invariants a Rust client must preserve:

1. The DB stores only **hashes of tokens** (`id` = hash(open), `lobby_hash` = hash(lobby token),
   `revoke_hash` = hash(revoke token)), `pid`, ciphertexts, times and counters. It never learns `secret`,
   `I`, `G`, `K_e` or any token in the clear (`setup-servers.sql:29-31`).
2. An invite **contains no server key** (README:866). The key arrives through the lobby wrap.
3. The lobby token can post **only** in that invite's lobby room, only while the invite is not revoked
   and not expired (`hive_post`, `setup-servers.sql:150-161`). It cannot post in `pid` generally.
4. The write token (a member) can post the `grant` row; a non-member cannot.
5. Two independent "uses" gates exist: database `uses/max_uses` counts **opens** (`hive_invite_open`),
   the members' replay counts **admissions** (`admit` in settings log) against the same `max` (§9.5).
6. Manual join approval is a **client policy**: SQL and the settings-log `keys` grant rule allow any
   current key holder to admit (`protWhy` "keys" branch, `app.js:4030-4039`). Do not claim otherwise.

---

## 2. Exact derivations

### 2.1 `deriveServer(secret)` (`app.js:395-417`)

HKDF-SHA256, salt = 32 zero bytes, ikm = raw 32-byte secret:

| Output | info string | Used for |
|---|---|---|
| `key` | `hive/aes-gcm/v1` (AES-256-GCM) | K_0, all unprotected-server rows |
| `id` | `hive/server/v1` (hex) | public legacy server id (room family/root) |
| `metaRoom` | `hive/meta/v1` (hex) | settings-log room |
| `roomFor(chId)` | `hive/channel/v1/<chId>` (hex) | channel rooms |
| `proof` | `hive/server-proof/v2` (hex) | `pid = sha256hex(proof)` |
| `kx` | `hive/keys/v1` (AES key) | seals key events (iv prefix `x:`) and knock rows |
| `wt0` | `hive/write/v2/e0` (hex) | write token at key version 0 |
| `knockRoom` | `hive/knock/room/v1` (hex) | knock room |
| `knockToken` | `hive/knock/write/v1` (hex) | knock token |

`sha256hex` hashes the **UTF-8 text** (64 hex chars stay text — this matters for `id = sha256(open)`).

### 2.2 `inviteKeys(raw)` / `lobbyKeys(raw)` (`app.js:4346-4352`)

```
inviteKeys(I=32B raw):
  open   = hex(HKDF-256(I, "hive/invite/open/v1"))    // 64 hex
  id     = sha256hex(open)                            // sha256 of the 64-char hex STRING
  key    = AES-256-GCM key from HKDF(I, "hive/invite/key/v1")
  revoke = hex(HKDF-256(I, "hive/invite/revoke/v1"))

lobbyKeys(G=32B raw):
  room  = hex(HKDF-256(G, "hive/lobby/room/v1"))
  key   = AES-256-GCM key from HKDF(G, "hive/lobby/key/v1")
  token = hex(HKDF-256(G, "hive/lobby/write/v1"))
```

### 2.3 Link format and parsing (`app.js:4353-4358`, `4811-4833`)

```
inviteLink(I_b64) = location.origin + location.pathname + "#i." + b64u(I)
```

- `inviteFrom(text)` accepts a whole URL (`lastIndexOf("#i.")`) or a bare `i.<I>`; decodes b64u and
  requires **exactly 32 bytes**, else `null`. Invalid base64 → `null`.
- `inviteNorm(text)` returns `"#i.<I>"` for an invite or `"#<secret>"` for a legacy secret, else `""`.
- `inviteTake()` (`app.js:4825-4833`) runs at boot before anything else (`app.js:30775`): if the address
  bar holds an invite it calls `clearHash()`, stores the link in memory + `sessionStorage`
  (`key "hive-invite-ask"`, plus `-as-<demo user>` in demo, max 1 h) and returns it. A held link survives
  one reload; `inviteDrop` removes it.
- `hashchange` (`app.js:30971-30981`) does the same for links clicked later; a message link `#msg=` is
  not an invite.
- `inviteAsk` (below) is the only path to joining; nothing joins on its own.

`clearHash` = `history.replaceState(state, "", pathname+search)` (`app.js:148`) — the secret leaves the
address bar before it can be screen-shared or synced.

---

## 3. Database contract (`setup-servers.sql`)

### 3.1 Tables (`setup-servers.sql:42-70`)

```sql
create table public.hive_servers (
  id          text primary key check (id ~ '^[0-9a-f]{64}$'),   -- sha256(proof) = pid
  epoch       int  not null default 0 check (epoch >= 0),
  write_hash  text not null check (...64 hex...),
  manage_hash text not null check (...),
  owner_hash  text not null check (...),
  knock_room  text not null check (...),
  knock_hash  text not null check (...),
  rotated_at  timestamptz not null default now(),
  deleted_at  timestamptz,
  created_at  timestamptz not null default now()
);
create table public.hive_invites (
  id          text primary key check (id ~ '^[0-9a-f]{64}$'),   -- sha256(open)
  server      text not null references public.hive_servers(id) on delete cascade,
  blob_iv     text not null check (char_length(blob_iv) between 8 and 32),
  blob_ct     text not null check (char_length(blob_ct) between 1 and 4000),
  lobby_room  text not null check (...64 hex...),
  lobby_hash  text not null check (...),                        -- sha256(lobby token)
  revoke_hash text not null check (...),                        -- sha256(revoke token)
  expires_at  timestamptz,                                      -- null: never
  max_uses    int check (max_uses is null or max_uses between 1 and 1000),
  uses        int not null default 0,
  revoked     boolean not null default false,
  created_at  timestamptz not null default now()
);
-- indexes: hive_invites_server_idx(server), hive_invites_lobby_idx(lobby_room)   (:69-70)
-- RLS on, no policies, no table grants: only security-definer functions touch them (:72-76)
```

`messages.server` uses `pid` for protected servers (the app's `postRow`, `app.js:4084-4090`);
`messages` constraints are `iv` 8–32 chars, `ct` 1–12000 chars (`setup.sql:14-15`), which applies to
lobby/knock rows too.

### 3.2 The write gate `hive_post` (`setup-servers.sql:138-165`)

```
hive_post(p_server text, p_room text, p_iv text, p_ct text, p_token text) returns json
```

Accepts `p_token` iff, in this order:

1. `sha256(p_token) = write_hash` → **any room** of the server;
2. `p_room = knock_room` **and** `sha256(p_token) = knock_hash` → knock room only;
3. there exists an invite row with `server = p_server`, `lobby_room = p_room`,
   `lobby_hash = sha256(p_token)`, `not revoked`, `(expires_at is null or expires_at > now())`
   → that lobby room only.

Otherwise raises `The server key changed, or you are no longer in this server.` with
`hint='hive-stale'`. Refuses unknown/deleted servers. Returns `{id, created_at}` (id is bigint; app does
`Number(r.id)`, `app.js:4089`). Inserts as table owner, so the `add messages` RLS policy (which since
`setup-servers.sql:125-131` only permits rows for **non-protected** server ids) doesn't block it.

**Consequence for Rust:** a joining client can write to the lobby only while its invite is valid; a
member can always write there with the write token. There is no read gate — `messages` is world-readable
(`setup.sql:30-31`), so lobby/knock rows are fetchable as ciphertext by anyone.

### 3.3 Server registration (knock room binding) (`setup-servers.sql:184-212`)

```
hive_server_register(p_proof text, p_epoch int, p_write_hash text, p_manage_hash text,
                     p_owner_hash text, p_knock_room text, p_knock_hash text) returns json {id, epoch}
```

- `p_epoch ∈ {0,1}` (0 = server created protected, 1 = existing server being protected).
- `id = sha256(p_proof)`; first registration wins; an identical retry by same owner+write hash returns
  the existing row; else `This server is already protected.`
- Rate limit: 500 new protected servers/hour. Missing function → PostgREST `PGRST202/42883`.
- App calls it in `createServer` (`app.js:2585-2588`, `p_epoch: 0`) and `protectServer`
  (`app.js:4319-4322`, `p_epoch: 1`), always with `p_knock_room: s.knockRoom`,
  `p_knock_hash: sha256(s.knockToken)`.
- Server delete (`setup-servers.sql:267-281`) requires the owner token, deletes all `messages` rows with
  `server = pid` and **all invites** (`delete from hive_invites where server = v.id`), and sets
  `deleted_at`; open then fails with `This server was deleted by its owner.`

### 3.4 Invite RPCs (the four the app uses)

All are `security definer`, executable by `anon` (`setup-servers.sql:403-426`).

#### `hive_invite_create` (`setup-servers.sql:309-345`, call site `app.js:4366-4369`)

```
hive_invite_create(p_server text, p_token text, p_id text, p_iv text, p_ct text,
                   p_lobby_room text, p_lobby_hash text, p_revoke_hash text,
                   p_expires_in int, p_max_uses int) returns json
```

| arg | browser value (`createInvite`) |
|---|---|
| `p_server` | `s.pid` |
| `p_token` | write token for `curEpoch(s)` (via `withWrite`, retried on `hive-stale`) |
| `p_id` | `ik.id` = sha256(open token string) |
| `p_iv` / `p_ct` | invite blob sealed with `ik.key`, AAD `"hive/invite/"+ik.id` |
| `p_lobby_room` | `lob.room` |
| `p_lobby_hash` | `sha256hex(lob.token)` |
| `p_revoke_hash` | `sha256hex(ik.revoke)` |
| `p_expires_in` | seconds, `exp` (0 in JS becomes null) → **null = never** |
| `p_max_uses` | uses, `max` (0 in JS becomes null) → **null = no limit** |

Checks / errors:

- `p_token` mismatch → `The server key changed, or you are no longer in this server.` (`hive-stale`).
- `p_id`, `p_lobby_room`, `p_lobby_hash`, `p_revoke_hash` must be 64 lowercase hex, else
  `Bad <what>. This needs the newest version of Hive, please reload the page.`
- `p_iv` 8–32 chars, `p_ct` 1–4000 chars, else `Bad invite.`
- `p_expires_in` must be 60…2,592,000 s or null, else
  `Invites expire after 1 minute to 30 days, or never.`
- `p_max_uses` 1…1000 or null, else `Invites can be used 1 to 1000 times, or without a limit.`
- If the server already has **500 open** (not revoked, not expired) invites:
  `This server has too many open invites. Revoke some first.`
- Duplicate `p_id` → `That invite exists already.`
- Unknown/unprotected server → `This server isn't protected (or doesn't exist).`

Returns `{id, expires_at}` where `expires_at` is a timestamptz (or null). The app ignores the return
(the DB's expiry only matters to the DB's own open gate).

#### `hive_invite_open` (`setup-servers.sql:349-364`, call site `app.js:4705`)

```
hive_invite_open(p_token text) returns json {server, iv, ct}
```

`p_token` = open token (64 hex text). Looks the row up by `sha256(p_token)`, `FOR UPDATE`, then in order:

| condition | exception |
|---|---|
| no row | `This invite link doesn't work. It may be mistyped, or it was deleted with its server.` |
| server row `deleted_at` set | `This server was deleted by its owner.` |
| `revoked` | `This invite was revoked.` |
| `expires_at <= now()` | `This invite has expired.` |
| `max_uses is not null and uses >= max_uses` | `This invite has been used up.` |

Then `uses = uses + 1` and returns `{server: pid, iv: blob_iv, ct: blob_ct}`. **Every successful call
consumes a use, even if the client cannot decrypt the blob or never posts a join request.** Anyone with
the link can call it; there is no auth and no rate limit beyond the use counter.

#### `hive_invite_revoke` (`setup-servers.sql:368-382`, call site `app.js:4376`)

```
hive_invite_revoke(p_id text, p_auth text) returns json {ok:true}
```

`p_id` is the raw invite id (64 hex, **not** hashed again). `p_auth` may be the invite's revoke token
(`sha256(p_auth)=revoke_hash`) **or** the server's manage/owner token (`hive__may_manage`,
`setup-servers.sql:107-111`). Else:

- unknown id → `Unknown invite.`
- wrong auth → `You can't revoke this invite.`

Sets `revoked = true` (row kept; a later open fails; grants are no longer possible because a lobby token
cannot pass `hive_post`, but a member's write token still can — see §16). Returns `{ok:true}`.

#### `hive_invite_list` (`setup-servers.sql:387-399`, call site `app.js:6798`)

```
hive_invite_list(p_server text, p_token text) returns json
-- [{id, uses, max_uses, expires_at, revoked, created_at}], newest first, at most 500
```

- `p_token` = write token, else `hive-stale`.
- Unknown/deleted server → `This server isn't protected (or doesn't exist).`
- Sorted `created_at desc limit 500`. Metadata only: **no link, no maker, no `G`** — those live in the
  encrypted settings log (§4.4). The UI shows `uses` as "opened N×" (`app.js:6811`).

### 3.5 Adjacent functions that touch invites

- `hive_server_set_tokens` (`setup-block.sql:27-48`): owner token; replaces write/manage/owner/knock
  hashes, bumps epoch, and **revokes every open invite** (`setup-block.sql:43`). Used for DM blocking.
- `hive_server_delete` (`setup-servers.sql:267-281`): owner token; deletes invite rows (cascade).
- `hive_server_set_manage` / `set_owner` / `rotate` (`setup-servers.sql:218-261`): not invite-specific;
  rotation invalidates the old write token, so all member-side lobby *grant* posts must use the new one.

---

## 4. Creating an invite (member side)

### 4.1 Preconditions

- Server must be protected (`gated(s)`; `app.js:3937`) and this device **unlocked**
  (`locked(s)` false means it has `K_e`, `app.js:3941`) — `createInvite` throws
  `You don't have this server's current key` otherwise (`app.js:4361`).
- The UI gates on `iCan(s, P.CREATE_INVITE)` (`CREATE_INVITE = 1<<8`, `app.js:2770`) in
  `openInviteDialog` (`app.js:4490`) and in Server settings → Invites (`app.js:6760`).
- `setup-servers.sql` must be installed; otherwise `serverRpc` maps the missing-function error to
  `Server setup needed: setup-servers.sql hasn't been run on this Hive's database yet.`
  (`app.js:3857-3865`).

Entry points: header Invite button / server menu / channel "Invite to this channel…" / Server settings →
Invites all call `openInviteDialog(s, {ch?})` (`app.js:4444-4556`). Presets (`app.js:4343-4345`):

```
INV_EXP = [(1800,"30 min"),(3600,"1 hour"),(21600,"6 hours"),(43200,"12 hours"),
           (86400,"1 day"),(604800,"7 days"),(2592000,"30 days"),(0,"Never")]
INV_MAX = [(1,"1"),(5,"5"),(10,"10"),(25,"25"),(50,"50"),(100,"100"),(0,"No limit")]
INV_DEF = { exp: 604800, max: 0 }        // quick "copy link": 7 days, no limit
```

Custom values: 1–30 days (`st.days`), 1–1000 people (`st.uses`); chosen channel `st.ch` is optional.
`copyInvite` / `showInviteQr` (`app.js:4380-4390`) create with `INV_DEF` (no channel).

### 4.2 `createInvite(s, exp, max, chId=null, out=null)` (`app.js:4360-4373`) — exact steps

```
1. I = random 32 bytes; G = random 32 bytes
2. ik = inviteKeys(I); lob = lobbyKeys(G)
3. blob = seal(ik.key, "hive/invite/" + ik.id,
               {v:1, pid: s.pid, g: b64u(G), n: s.name, o: s.g.owner, ...(chId ? {ch: chId} : {})})
4. await withWrite(s, wt => serverRpc("hive_invite_create", {
       p_server: s.pid, p_token: wt, p_id: ik.id, p_iv: blob.iv, p_ct: blob.ct,
       p_lobby_room: lob.room, p_lobby_hash: await tokenHash(lob.token),
       p_revoke_hash: await tokenHash(ik.revoke),
       p_expires_in: exp || null, p_max_uses: max || null }))
5. row = await sendGov(s, { k:"invite", id: ik.id, i: b64u(I), g: b64u(G),
                            exp: exp ? Math.round(Date.now()+CLOCK.off+exp*1000) : null,
                            max: max || null })
6. return inviteLink(b64u(I))        // also copied by the dialog
```

Notes:

- `exp`/`max` are **seconds/uses** toward SQL and the dialog; the settings event carries **absolute
  epoch-ms expiry** (`Date.now()+CLOCK.off+exp*1000`) and `max` uses or null. `0` means never/no limit
  in JS and becomes null in both.
- `withWrite` (`app.js:4122-4127`) retries up to 3× after catching up when the server key changed
  (`hive-stale`), so a rotation mid-create succeeds with the new token.
- `sendGov` (`app.js:373-379`) posts the settings event and waits up to 8 s for the local replay to
  accept it (else throws with `e.refusal`). Order matters: **SQL row first, settings event second**. If
  the event is refused/fails, the DB row exists and its link works but members never watch its lobby →
  orphan invite (§15).
- `out.row` is for the bot-approvals path (`app.js:8606-8607`, `8637`): an approved bot invite calls
  `createInvite` and returns the link to the bot.

### 4.3 Wire form of step 4 (PostgREST)

```
POST /rest/v1/rpc/hive_invite_create
{
  "p_server":"<pid64>", "p_token":"<write token 64hex>", "p_id":"<id64>",
  "p_iv":"<b64u iv>", "p_ct":"<b64u ct>",
  "p_lobby_room":"<64hex>", "p_lobby_hash":"<64hex>", "p_revoke_hash":"<64hex>",
  "p_expires_in":604800, "p_max_uses":null
}
→ {"id":"<id64>","expires_at":"2026-12-18T13:00:00+00:00"}   (or null)
```

### 4.4 The settings event that makes the invite real

`sendGov` → `sendMeta` (`app.js:2627-2633`): `signEvent(s, s.metaRoom, {...obj, by: s.lme, n: S.name})`,
sealed and posted to the settings room. Because `"invite"` is not in `KEY_KINDS`, the row is sealed with
the **current server key** (not `kx`); `iv` gets the `e<n>:` layer prefix (`sealRow`, `app.js:3956-3969`).

Full decrypted envelope (after AES-GCM unseal with the server key, AAD = `s.metaRoom`):

```json
{
  "k": "invite", "id": "<64hex invite id>", "i": "<43-char b64u I>",
  "g": "<43-char b64u G>", "exp": 1797694800000, "max": null,
  "by": "<legacy sender id>", "n": "<sender display name>",
  "s": "<uid>", "v": 2, "nc": "<12-byte b64u nonce>", "ts": 1797090000000,
  "pk": "<65-byte P-256 pub b64u>", "sig": "<b64u ECDSA sig>"
}
```

`exp` = absolute epoch-ms or null; `max` = integer > 0 or null; `g`/`i` exactly 43 b64u chars.

Acceptance (every member's replay, `authorize`→`protWhy`, `app.js:4041-4044`):

- actor has `CREATE_INVITE` in the state **as of that row** (`permsIn`),
- unknown kinds default `MANAGE_SERVER`, but `invite` has its own branch;
- `id` matches `^[0-9a-f]{64}$` (`HEX64`), `i` and `g` match `^[A-Za-z0-9_-]{43}$` (`B64K`),
- `exp` null or finite number, `max` null or positive integer,
- `id` not already known → else the event is **ignored** and listed in the ignored log
  (`applyEntry`, `app.js:2973-2980`); refusals are visible in the audit/ignored UI.

Apply (`applyProt`, `app.js:4077`):

```js
g.invites.set(m.id, { id, i, g, exp, max, by: actor, at: e.at, row: e.id, revoked: false })
```

So a member's client learns `(id, I, G, exp, max, creator)` from the encrypted log — that is how members
derive lobby keys and rebuild invite links. **Every member can read `I` and thus reconstruct the link and
the revoke token** (known trade-off; see crypto.md and §16).

`invite-revoke` apply (`app.js:4078`): `g.invites.get(m.id).revoked = true` (idempotent; event
authorization: `inv.by === actor` or `MANAGE_SERVER`, `app.js:4046-4048`).

---

## 5. Link handling and the "Join a server?" question

- `inviteMine(I, sec)` (`app.js:4835-4839`): if I already have a server whose settings log contains an
  invite with `i === I` and it is not locked, `inviteAsk` just opens that server — **no use is spent**
  (`HANDOFF.md:751-752`).
- `inviteAsk(text)` (`app.js:4840-4857`):
  1. normalize; dedupe the same link while asking;
  2. already mine → open server;
  3. if a **pending join** with this invite id exists (`pendingJoins().find(x => x.inv === id)`) → reopen
     the waiting dialog (`startJoin(j, true)`), no second open;
  4. else `inviteConfirm(true)` — modal "Join a server?", warning that joining shares name, profile and
     public keys; **Not now is focused**; `sessionStorage` held link is dropped on answer;
  5. only on Join: `joinInvite(I)` (protected invite) or `joinSecret(sec)` (legacy).
- The link leaves the address bar before the question (`inviteTake`/`hashchange`), so Not now truly
  forgets it; opening a protected invite — and thus spending a use — happens only after Join
  (`inviteConfirm` → `joinInvite`). A link pasted into the explicit "Join a server" dialog
  (`joinFlow`, `app.js:12886-12894`) joins straight away.
- Boot: `inviteTake` at `app.js:30775`; the setup wizard asks at its end; otherwise `askBoot` runs
  `inviteAsk` once the usual server is open (`app.js:31002-31011`). Pending joins are re-armed before
  that (`app.js:30999`).

---

## 6. Opening the invite (newcomer side) — `joinInvite(I)` (`app.js:4700-4714`)

Exact sequence:

```js
clearHash();
if (!(await ensureName())) return;                 // need a display name/identity
const ik = await inviteKeys(unb64u(I));            // open,id,key,revoke
let res = await serverRpc("hive_invite_open", { p_token: ik.open });   // 1 use spent here
let b = await unseal(ik.key, "hive/invite/" + ik.id, res.iv, res.ct);
if (!b || b.pid !== res.server || !B64K.test(b.g || "")) -> "This invite is damaged"
const known = [...S.servers.values()].find(x => x.pid === b.pid);
if (known && !locked(known)) { toast("You're already in …"); return openServer(known.id); }
const j = { pid: b.pid, g: b.g, inv: ik.id, n: clean(b.n,60)||"Server", at: Date.now(),
            ...(b.ch valid ? {ch: b.ch} : {}) };
savePendingJoins([...pendingJoins().filter(x => x.pid !== j.pid), j]);  // localStorage "hive-joins", last 20
await startJoin(j, true);
```

- `serverRpc` maps setup-missing to `e.code === "setup"`; the UI shows a dedicated message
  (`app.js:4706`).
- Decrypt failure → `toast("This invite is damaged")`; **the use is already spent**.
- Validations: blob `pid` must equal the DB's `server` (protects against a DB row whose server column was
  swapped), and `b.g` must decode to 32 bytes. `b.v` is not checked; `b.o` (owner uid) and `b.n` are
  display/owner hints (`o` unused in the join path).
- If already a member with the key: open, no join request. If a member but **locked** (lost the current
  key) and holding a live invite, the code posts a join request too; the normal key-recovery path for a
  locked member without an invite is the knock room (§12).
- Channel invite (`b.ch`): only kept if it matches `^[A-Za-z0-9_-]{8,40}$`; after joining, that channel
  opens and the toast says "You're in X, in #channel!" (`finishJoin`, `app.js:4774-4778`).

---

## 7. The pending join and the lobby (newcomer side)

### 7.1 `startJoin(j, show=false)` (`app.js:4715-4734`)

```
if (JOINS.has(j.pid)) { if (show) joinDialog(j); return; }     // one state per pid, in memory
const lob = await lobbyKeys(unb64u(j.g));
const st = { j, lob, sent:false, done:false };
JOINS.set(j.pid, st);
st.conn = supabaseConn(j.pid, rand(9), { row: row => joinRow(st,row), ..., status: s => { if (s==="SUBSCRIBED") joinPoll(st); } });
st.timer = setInterval(() => joinPoll(st, true), 15000);
if (show) joinDialog(j);
await joinPoll(st);
if (!st.sent && !st.done) post join request:
   body = signEvent({ id: j.pid, lme: null }, lob.room, { k:"join", inv: j.inv, ek: ID.ek, name: S.name })
   {iv,ct} = seal(lob.key, lob.room, body)
   await serverRpc("hive_post", { p_server: j.pid, p_room: lob.room, p_iv: iv, p_ct: ct, p_token: lob.token })
   st.sent = true
```

- Realtime: `supabaseConn(serverId=j.pid, me=rand(9)-throwaway, handlers)` (`app.js:775-842`) subscribes
  to `postgres_changes INSERT` on `messages` with `filter: "server=eq."+j.pid`, so the newcomer receives
  every protected-server row (all ciphertext) and its handler filters by room in `joinRow`. (MCP instead
  filters by `room=eq.<lobby room>` — both are valid, `mcp/hive-mcp.mjs:2964-2965`.)
- `rand(9)` is a 12-char b64u throwaway presence key, not a member identity (`app.js:78`).
- Persisted join: `localStorage["hive-joins"] = [{pid,g,inv,n,at,ch?}]`, last 20
  (`pendingJoins`/`savePendingJoins`, `app.js:4697-4699`); replayed at boot (`app.js:30999`). This is how
  a request survives closing the tab.
- If the join post is refused `hive-stale` (invite expired/revoked between open and post), the app logs
  it; the MCP turns it into "Ask for a new one" (`mcp/hive-mcp.mjs:2945-2949`). The app toast is
  `Couldn't ask to join: …` (`app.js:4732`).

### 7.2 Join request payload (exact, before sealing)

```json
{
  "k": "join", "inv": "<64hex invite id>", "ek": "<87-char b64u ECDH P-256 pub>", "name": "<display name>",
  "s": "<uid 22 b64u>", "v": 2, "nc": "<b64u 12B>", "ts": 1797090000000,
  "pk": "<b64u 65B P-256 signing pub>", "sig": "<b64u ECDSA sig>"
}
```

- `ek` is `ID.ek` (raw 65-byte uncompressed P-256 point, b64u, `^[A-Za-z0-9_-]{87}$` → `EK_RE`,
  `app.js:3844`).
- Signature: ECDSA P-256/SHA-256 over `UTF-8(canon(payload_without_sig) + "|" + pid + "|" + lobbyRoom)`
  (`signEvent`, `app.js:557-567`); context object passed is `{id: j.pid, lme: null}`.
- Sealed: AES-256-GCM with `lob.key`, AAD = lobby room hex (no `e<n>:`/`x:` prefix — raw b64u iv).
- Posted as `messages` row with `server = pid`, `room = lobby room`, `iv`, `ct` via `hive_post` with the
  **lobby token**.

### 7.3 Polling/fallback and row handling

`joinPoll(st, tick)` (`app.js:4738-4749`):

- initial call reads the newest `HISTORY=200` rows of the lobby room (`history(room)`); later calls read
  `afterId = st.lastId` in pages of 1000 (`PAGE`), oldest-first.
- 15 s timer; skips while `document.hidden`; backs off when quiet: 15 s → 30 s → 1 min → 2 min
  (capped `120e3`) — `Date.now() - polledAt < min(120e3, 15e3*2^quiet) - 1000`.
- a realtime event triggers `joinPoll` on subscribe (`status === "SUBSCRIBED"`).

`joinRow(st, row)` (`app.js:4751-4765`):

1. ignore unless `row.room === st.lob.room`; unseal with lobby key/AAD room (failure → ignore).
2. `{k:"join", s: my uid}` → `st.sent = true` (confirmation our request landed; `p.inv` not required by
   the app here).
3. `{k:"grant", u: my uid, w: array}` → for each wrap `w` with `u === my uid`:
   `x = unwrapFrom(st.j.pid, p.epk, w)`; require `x.s` is a string secret, `deriveServer(secret).pid ===
   st.j.pid` ("only the real server's secret" — `app.js:4762`); then `finishJoin(st, secret)`.
   The app does **not** verify the grant row's signature; authenticity comes from the lobby key
   (only inviters/openers of this invite can write there) plus the pid check on the secret.

`finishJoin` (`app.js:4766-4779`): mark done, `stopJoin(pid)`, close waiting dialog,
`await joinSecret(secret, true)`, then optionally `openServer(id, ch)` for channel invites; toast
`You're in <name>!`.

`stopJoin(pid)` (`app.js:4780-4784`): clear timer, close conn, delete memory state and drop the pending
entry from `hive-joins`. **Cancel is client-side only**: the already-posted join row remains in the
lobby, and a member may still grant it; the app simply never looks again.

`joinDialog(j)` (`app.js:4785-4796`): "Joining <name>", "⏳ Waiting for someone in the server to let you
in.", Cancel request / OK.

### 7.4 What the newcomer does after receiving the secret

`joinSecret(secret, granted=true)` (`app.js:12896-12916`):

- `ensureName`; `addServer(secret)` (`app.js:2526-2568`) derives all ids/keys, creates the realtime
  connection (`supabaseConn(s.id, me, handlers, s.pid)`, `app.js:2555`), reads the **whole settings log**
  (`readMeta(s,false)`, `app.js:2560-2562`), then `govAfterLoad`.
- For a protected server the settings replay absorbs the `keys` event(s): the joiner unwraps its wrap to
  install `K_e` (`absorbKeys` `app.js:4164-4187`), and the lobby room exists once the `invite` event is
  replayed (`deriveLobbies`).
- `granted=false` (legacy secret link): if the server is protected, the server is not in my roster and
  I'm locked, the app leaves and shows "This link doesn't work anymore… ask for an invite"
  (`app.js:12904-12909`).
- The MCP equivalent additionally sends its `member`/`profile` roster entry immediately (`ensureMember`,
  `mcp/hive-mcp.mjs:2985-2997`); the browser app does this through its usual roster sync.

---

## 8. Member side: discovering lobby rooms

The lobby is **not** a separate table or room type — it is an ordinary `messages.room` whose id only
members of the invite know:

- `deriveLobbies(s)` (`app.js:4558-4564`): for every `g.invites` entry with valid `B64K` `g`, derive
  `lobbyKeys(g)` and register `s.lobbies.set(inv.id, lob)` and `s.lobbyRooms.set(lob.room, inv.id)`.
- `lobbyCatchUp(s)` (`app.js:4566-4575`), guarded by `s.g.prot`, `!s.lobbyBusy`, server still loaded:
  1. `deriveLobbies`;
  2. rooms = `[s.knockRoom]` **plus** every invite room where `!revoked` and (`!exp` or
     `exp > Date.now()-7d`), i.e. lobbies up to a week past expiry are still read to catch late grants;
  3. `readForward(s, room, s.lobbyLast.get(room)||0, false)` for each — reads every row above the cursor
     through `handleRow` and stores the new highest id.
- Called from: `protAfterLoad` (`app.js:4686`), `protChanged` when new invites are seen
  (`app.js:4692`), `catchUp` after a reconnect/sleep (`app.js:9547`). Realtime rows arrive on the same
  server connection: `handleRowInner` routes `row.room === s.knockRoom || s.lobbyRooms.has(row.room)` to
  `lobbyRow` (`app.js:9261-9262`).
- `lobbyRow(s,row)` (`app.js:4577-4599`) dedupes by row id (`s.lobbySeen`), requires
  `s.g.prot && row.server === s.pid` (`:4581`):
  - **knock room**: `iv` must be layer `x`; unseal with `s.kx`, AAD knock room; `verifyEvent(s.lobCtx,
    row, p)`; require kind `"knock"` and `EK_RE(p.ek)`; store `s.knocks.set(uid, {uid,ek,row,at})`.
  - **lobby room**: look up invite id from `s.lobbyRooms`, unseal with that lobby's key; verify signature
    with `s.lobCtx` (`{id: s.pid, nonces, lme:null}`, `app.js:3892`); require kind `"join"`,
    `p.inv === invId`, `EK_RE(p.ek)`; store `s.joinReqs.set(rowId, {req:rowId, uid, ek, n, inv, at})`.
  - then `protSoon(s)`.

`verifyEvent` (`app.js:653-671`) requires: `p.v === 2`, `sig`/`pk`/`s`(22 b64u)/`nc`(8–40)/`ts`(number),
`|ts - row.created_at| <= 10 min` (`TS_SKEW`, `app.js:484`), `pk` imports to a P-256 key whose uid ==
`p.s`, signature valid over canonical JSON + `|` + pid + `|` + room, and nonce replay protection (lowest
row id wins).

Missing a room: rows whose room isn't a known lobby are dropped (`!lob → return`), so a DB invite row
whose `invite` settings event was refused is never watched.

---

## 9. Granting access (member side)

### 9.1 Policy: auto vs manual

`g.approval` comes from the settings log: `{k:"server-setting", key:"approval", value:"auto"|"manual"}`,
last one wins, needs `MANAGE_SERVER` (`META_NEED`, `app.js:2805`; apply: `applyServerSetting`,
`app.js:13896-13899`; default `"auto"` in `govDefaults`, `app.js:2832`). UI toggles it in Server settings →
Invites (`app.js:6768-6774`). It is not stored anywhere except the encrypted log.

### 9.2 `joinWhy(s, r)` — allow/deny check (`app.js:4601-4610`)

In order, returns `null` (may let in) or a reason:

| check | reason |
|---|---|
| invite id known in `g.invites` | `unknown invite` |
| `!inv.revoked` | `the invite was revoked` |
| no `inv.exp`, or `Date.parse(r.at) <= inv.exp` | `the invite had expired` (row timestamp vs local absolute exp) |
| no `inv.max`, or `admitted.size < inv.max`, or uid already admitted | `the invite was used up` |
| `!g.bans.has(r.uid)` | `banned` |
| `!g.moved.has(r.uid)` | `an old key of someone` |

`g.admits` is `Map<inviteId, Set<uid>>` filled from `keys` events' `admit` (`applyProt`,
`app.js:4070-4074`). `g.reqDone` (answered request ids) comes from `admit.req` and `join-deny.req`.

`openJoins(s)` (`app.js:4612`) = stored `joinReqs` not in `reqDone` and not already admitted/current
(`inRoster && access >= epoch`).

### 9.3 Who acts: `firstHelper`/`protSoon`/`protTick`

- Triggers: `protChanged` (`app.js:4689-4694`, from any settings change), `lobbyRow` (every accepted
  join/knock), `protAfterLoad`, `catchUp`. All schedule `protSoon(s)`.
- `firstHelper(s)` (`app.js:4636-4639`): the online member with the lowest uid (among presence entries
  that are in the roster with `access >= epoch`). `protSoon` fires in **400 ms** for that member, and in
  **5–9 s** for everyone else (jittered), so two apps rarely answer the same request; if the chosen one
  is offline, another answers.
- `protTick(s)` (`app.js:4645-4665`): bail if not ready/gone/not protected; if **locked** → `knockMaybe`;
  else `deriveLobbies`; `ownerTakeover`; for each `openJoins` request: skip if `joinWhy` fails, if
  `g.approval === "manual"`, or if tried within 60 s (`tried("j"+req)`, `s.grantTry`); else `grantJoin`.
  Then collect knock candidates and `grantMember` for members/epoch/mod gaps (see §13).
- A successful grant marks `reqDone` indirectly when the `keys` event is applied; the loop then skips it.

### 9.4 `grantJoin(s, r)` — the two write-backs (`app.js:4614-4627`)

```
const e = s.g.epoch;
1) {epk, w} = makeWraps(s.pid, [{ u: r.uid, ek: r.ek, x: { e, ...(e ? { k: s.ks.k[e] } : {}) } }]);
   await sendMeta(s, { k:"keys", e, epk, w, admit: { u: r.uid, inv: r.inv, req: r.req } });
2) lob = s.lobbies.get(r.inv);
   gw = makeWraps(s.pid, [{ u: r.uid, ek: r.ek, x: { s: s.secret } }]);
   body = signEvent(s.lobCtx, lob.room,
                    { k:"grant", req: r.req, u: r.uid, epk: gw.epk, w: gw.w, n: S.name });
   sealed = seal(lob.key, lob.room, body);
   await postRow(s, lob.room, sealed.iv, sealed.ct);      // write token (member), not lobby token
```

What the two writes contain:

**(a) `keys` settings event** — sealed with `kx` (layer `x:`), posted in `metaRoom` with the write token;
needs the current `K_e`, so only a key holder can send it. Decrypted:

```json
{
  "k":"keys", "e": <current key version>, "epk":"<b64u 65B ephemeral P-256 pub>",
  "w":[{"u":"<joiner uid>","iv":"<b64u>","ct":"<b64u>"}],
  "admit":{"u":"<joiner uid>","inv":"<invite id 64hex>","req":"<lobby row id, string>"},
  "by":"<legacy id>","n":"<granter name>","s":"<granter uid>","v":2,"nc":"…","ts":…,"pk":"…","sig":"…"
}
```

- Wrap content after ECDH+HKDF (`ctx = pid`, `info "hive/wrap/v1|"+pid+"|"+uid`, AAD
  `"hive/wrap|"+pid+"|"+uid`): `{e, k?: b64u K_e}`. With `e === 0` (server protected from creation) there
  is no `k` field — the joiner already derives K_0 from the secret.)
- Authorization (`protWhy` "keys", `app.js:4030-4039`): non-rotation grant requires `e === g.epoch`
  (current version), signed actor is owner **or** has `access>=epoch` and is a non-left roster member.
  So any key holder can admit. Validation of each wrap (`absorbKeys`) checks `k` against the key
  commitment `kid` of the epoch (`learnKey`/`skidOf`, `app.js:3905-3918`).
- Apply on every member: `noteWraps` raises `g.access`; `admit` adds uid to `g.admits[inv]` and
  `reqDone.add(String(req))` (`app.js:4067-4075`). `e` must equal the current epoch, otherwise the event
  is ignored. Resent grants of the same admit are idempotent (Set).

**(b) `grant` lobby row** — sealed with lobby key/AAD lobby room, posted with the **write token**:

```json
{
  "k":"grant", "req":"<lobby row id of the join request>", "u":"<joiner uid>",
  "epk":"<b64u 65B ephemeral P-256 pub>",
  "w":[{"u":"<joiner uid>","iv":"<b64u>","ct":"<b64u>"}],
  "n":"<granter display name>",
  "s":"<granter uid>","v":2,"nc":"…","ts":…,"pk":"…","sig":"…"
}
```

- The wrap's content is `{s: <43-char b64u server secret>}`; `ctx = pid`. This is the **secret**, not a
  key version — from it the joiner re-derives every room id, `K_0`, `metaRoom` and reads the log where
  its `keys` wrap installs current `K_e`.
- `grantJoin` does not include the manage/owner token in the join grant (the joiner is presumed not a
  moderator; a later role assignment triggers `grantMember` with `m`).
- Grant rows are read by the newcomer's lobby poll; members also see their own grant rows but ignore
  them (not a `join` kind). Grants don't need to be stored by members.

Ordering gotcha: `keys` event first, lobby `grant` second. If (1) succeeds and (2) fails (offline/throw),
`reqDone` is already set, so `openJoins` no longer retries and the newcomer may wait forever. A Rust
client should either reverse the order or retry/reconcile the pair (§15).

### 9.5 Retry / idempotency / races

- `s.granting` Set prevents two concurrent `grantJoin` for the same req in one app (`:4615-4616`).
- `s.grantTry` prevents retrying the same key ("j"+req) or member grant within 60 s.
- Two different online members may both grant; that produces two valid `keys` events with the same
  `admit` (Set dedupes) and two lobby grants (the newcomer takes the first decryptable one and stops).
- `max_uses` race: both granters may see `admitted.size < max` and both admit, overshooting max by the
  number of concurrent granters. The DB does not enforce `max_uses` on admissions (only on opens), so
  overshoot is possible in the browser app too.

### 9.6 The browser "let in" is also manual: `srvInvites` (`app.js:6745-6829`)

Server settings → Invites tab (`{id:"invites"}`, `app.js:5419`):

- creates invites (`openInviteDialog`, `app.js:6760-6763`);
- approval radios (`app.js:6768-6774`, `MANAGE_SERVER` only) posting
  `{k:"server-setting", key:"approval", value:"auto"|"manual"}`;
- join-request list (`openJoins`) with avatar/name/uid/time, `· invite by <creator>`, and either
  `· waiting for a moderator` / `· being let in…` / `· can't get in: <why>` (`app.js:6776-6781`);
- buttons for `mod` = owner or Kick/Ban/Manage server: **Let in** → `grantJoin(s, r)` directly
  (`app.js:6783-6786`), **Turn down** → `sendGov(s,{k:"join-deny", req:r.req, u:r.uid})`
  (`app.js:6787-6790`).
- `join-deny` authorization (`protWhy`, `app.js:4050`): actor needs one of `KICK|BAN|MANAGE_SERVER`
  (`MOD_PERMS`). Apply (`app.js:4079`): `g.reqDone.add(String(m.req))` — it only marks the request
  answered locally; **no lobby row or other message tells the joiner**, so the joiner gets no explicit
  rejection and keeps polling until the invite dies.
- Because `grantJoin` is called directly by the UI, manual mode is bypassed for that one request (and a
  custom client could always grant — see §16).

---

## 10. Revocation

`revokeInvite(s, inv)` (`app.js:4374-4378`):

```js
const ik = await inviteKeys(unb64u(inv.i));
await serverRpc("hive_invite_revoke", { p_id: inv.id, p_auth: ik.revoke });
await sendGov(s, { k: "invite-revoke", id: inv.id });
```

- UI gate (`app.js:6812`): `mayRevoke = !state && (inv.by === s.me || iCan(s, P.MANAGE_SERVER))`; confirm
  dialog "Revoke this invite? The link stops working right away. People it already let in stay."
  (`app.js:6820-6825`).
- DB side: sets `revoked=true` immediately; open fails; lobby token can no longer post. **Already-admitted
  people stay**; members' apps keep watching the lobby for late grants for up to 7 days past expiry
  (`app.js:4572`).
- Settings event `{k:"invite-revoke", id}` sealed with the current key; `protWhy` requires the creator or
  `MANAGE_SERVER`; apply flips `g.invites.revoked`; the UI marks the row "Revoked". Refused events leave
  the DB revoked but members still thinking it is live (divergence); the honest UI pre-checks the same
  rule so this is rare.
- **Any member can revoke at the DB level** because every member can recompute the revoke token from `I`
  in the settings log. The creator/Manage-server check is a client/consensus rule, not a cryptographic
  capability boundary.
- Automatic revocation: `hive_server_set_tokens` (setup-block) revokes all invites of the server;
  deleting the server deletes all invite rows and sets `deleted_at`; nothing revokes invites on a normal
  key rotation (`hive_server_rotate` does not touch `hive_invites`) — old invite links still open and
  force a join request, which members can admit with the new key.
- Revoking does not delete rows (audit/`uses` stay; `hive_invite_list` still lists it as revoked).

---

## 11. Listing invites: `hive_invite_list` and the UI

- Called from `srvInvites` only when the user has the current key (`locked` guard `app.js:6757`) and the
  invite tab is open; cached in `SD.invStats` for 15 s:
  `withWrite(s, wt => serverRpc("hive_invite_list", { p_server: s.pid, p_token: wt }))` (`app.js:6796-6801`).
- Local truth (`g.invites`, creator `inv.by`, `g.admits` counts) + DB truth (`stats` map by id) are merged
  per row (`app.js:6804-6828`):
  - `joined = (g.admits.get(inv.id) || new Set()).size`;
  - `expired = (inv.exp && inv.exp <= Date.now()) || (db.expires_at <= now)`; `usedUp = inv.max &&
    joined >= inv.max`; `state = revoked (local or DB) > expired > used up`;
  - terms string `invTerms`: `Expires|Never expires <date> · up to N people|no limit`, with joined
    counts `3 of 10 joined · 7 left` (`app.js:4430-4436`);
  - `· opened N×` from `db.uses`;
  - Copy / QR only while live; Revoke only while live and `mayRevoke`.
- Rust client: this is the only place `uses` (opens) is surfaced; use it for admin UI but authorize
  revocation with the same rule (creator or Manage server) to stay consistent.

---

## 12. Knock flow (the non-invite rejoin path)

Needed for parity; the invite spec references it in §8/§13.

- **Who knocks:** a device that is in a protected server's roster, not banned/left, but is **locked**
  (`g.prot && !hasKey(g.epoch)`) — e.g. an older client during a key change, or a device that missed the
  wrap. `protTick` sends locked apps to `knockMaybe(s)` (`app.js:4647`).
- `knockMaybe` (`app.js:4667-4677`): require `locked`, `inRoster`, not banned, `ID.ek`; throttle one per
  `epoch` per 10 min (`localStorage["hive-knock-<id>-<epoch>"]`, 600000 ms); build
  `{k:"knock", ek: ID.ek, n: S.name}` signed with `s.lobCtx` (context id = pid, room = knock room); seal
  with `s.kx`, AAD = knock room; **prepend `"x:"` to the iv**; post with `s.knockToken`:
  `postRow(s, s.knockRoom, "x:"+iv, ct, s.knockToken)` → `hive_post` gate accepts it only in the knock
  room with the knock token (`setup-servers.sql:150-157`).
- **Member side:** `lobbyCatchUp` always includes `s.knockRoom`; `lobbyRow` verifies as in §8, stores
  `s.knocks` (last row per uid wins). `protTick` (`app.js:4655-4663`) considers knocks where `inRoster &&
  !bans && !moved && access < epoch`, adds them to the wrap list with their `ek`, then for each member
  lacking the key (or a moderator lacking `m`) calls `grantMember` (`app.js:4629-4633`):
  `makeWraps(pid, [{u, ek, x:{e, k?:K_e, m?:manage token}}])` → `sendMeta({k:"keys", e, epk, w})` — a
  grant keys event with no `admit`, no lobby row. The knocker absorbs the wrap from the settings log like
  any key event.
- Throttles: knocker 10 min per epoch; helper 60 s per `"m"+uid+"."+epoch+"."+needM` (`grantTry`).
- Difference from invites: knock requires prior membership (roster, not left), has no expiry/max/revoke,
  and can happen without any human action.

---

## 13. End-to-end message matrix (who writes what, where)

| Write | Room | Sealed with | Auth token | Signed by | Read by |
|---|---|---|---|---|---|
| invite settings event `{k:"invite"}` | `metaRoom` (settings log) | current `K_e` (`e<n>:` iv) | write token | creator | all members (replay) |
| invite-revoke event | `metaRoom` | current `K_e` | write token | creator/manager | all members |
| join request `{k:"join"}` | invite lobby room | lobby key | **lobby token** | joiner | members watching the lobby (and other openers of the invite) |
| grant `{k:"grant"}` | invite lobby room | lobby key | **write token** | a member | joiner (poll/realtime) |
| keys grant `{k:"keys",…,admit}` | `metaRoom` | `kx` (`x:` iv) | write token | a member | all members + joiner |
| knock `{k:"knock"}` | knock room | `kx` (`x:` iv) | **knock token** | locked member | all members |
| join-deny event | `metaRoom` | current `K_e` | write token | moderator | all members (only members' UI; joiner unaffected) |
| invite create/list/revoke/open | — (RPC) | — | token per RPC | — | — |

Sealing specifics (`seal`/`unseal`, `app.js:429-439`): AES-256-GCM, 12-byte random iv b64u, AAD = room
hex string (or dedicated context strings for wraps/blobs). Metadata: server pid, room, iv prefix,
created_at only.

---

## 14. Wire examples (copy-paste level)

### 14.1 Create (creator)

```
POST /rest/v1/rpc/hive_invite_create
{"p_server":"…","p_token":"…","p_id":"…","p_iv":"…","p_ct":"…",
 "p_lobby_room":"…","p_lobby_hash":"…","p_revoke_hash":"…",
 "p_expires_in":2592000,"p_max_uses":10}
```

Then the signed settings event row (plaintext before sealing, encrypted with K_e, then inserted into
`messages` room = `metaRoom` via `hive_post`):

```json
{"k":"invite","id":"<id>","i":"<b64u I>","g":"<b64u G>","exp":1797694800000,"max":10,
 "by":"<lme>","n":"Alice","s":"<alice uid>","v":2,"nc":"…","ts":…,"pk":"…","sig":"…"}
```

### 14.2 Open (joiner)

```
POST /rest/v1/rpc/hive_invite_open   {"p_token":"<open 64hex>"}
→ {"server":"<pid64>","iv":"<iv>","ct":"<ct>"}
```

### 14.3 Join request

```
POST /rest/v1/rpc/hive_post
{"p_server":"<pid64>","p_room":"<lobby room 64hex>","p_iv":"<iv>","p_ct":"<ct>","p_token":"<lobby token>"}
→ {"id":123,"created_at":"…"}
```

Decrypted `p` (the sealed JSON): see §7.2.

### 14.4 Keys grant event (member)

```json
{"k":"keys","e":3,"epk":"<b64u 65B>",
 "w":[{"u":"<joiner uid>","iv":"<b64u>","ct":"<b64u>"}],
 "admit":{"u":"<joiner uid>","inv":"<invite id>","req":"123"},
 "by":"<lme>","n":"Bob","s":"<bob uid>","v":2,"nc":"…","ts":…,"pk":"…","sig":"…"}
```

Wrap plaintext after ECDH/HKDF: `{"e":3,"k":"<43-char b64u K_3>"}`.

### 14.5 Lobby grant row (member)

```json
{"k":"grant","req":"123","u":"<joiner uid>","epk":"<b64u 65B>",
 "w":[{"u":"<joiner uid>","iv":"<b64u>","ct":"<b64u>"}],"n":"Bob",
 "s":"<bob uid>","v":2,"nc":"…","ts":…,"pk":"…","sig":"…"}
```

Wrap plaintext: `{"s":"<43-char b64u server secret>"}`.

### 14.6 Revoke

```
POST /rest/v1/rpc/hive_invite_revoke {"p_id":"<id64>","p_auth":"<revoke 64hex or manage/owner>"}
→ {"ok":true}
```

followed by the settings event `{"k":"invite-revoke","id":"<id64>",…}`.

### 14.7 Deny

```json
{"k":"join-deny","req":"123","u":"<joiner uid>","by":"<lme>","n":"Mod","s":"<mod uid>",
 "v":2,"nc":"…","ts":…,"pk":"…","sig":"…"}
```

---

## 15. Edge cases, failure modes and gotchas

1. **Use spent on open, not on join.** `hive_invite_open` increments before returning; a damaged blob,
   a cancel, or a second open on another device consumes uses (`HANDOFF.md:755-757`). `Not now` on a
   1-use invite leaves it unused only because `open` is called after Join (`inviteConfirm`).
2. **Two different caps.** DB `max_uses` counts opens (session-gated); members `inv.max` counts
   `admit`s. A link opened 10× but never admitted is "used up" for 10 but joinable for 1..N until DB
   refuses the next open. Teach the Rust UI to show both (list shows opens; terms show joined).
3. **Orphan invite.** If `hive_invite_create` succeeds but `sendGov` fails/refuses, the DB row + link
   exist, opens count, but no member knows the lobby or the invite, so no grant; joining client waits
   forever. Ordering is fixed in `createInvite`; a Rust client should surface this and offer revoke (the
   link can still be revoked by manage token if the creator saved it).
4. **Grant race/overshoot.** Concurrent grants can exceed `max_uses`; admitted sets dedupe.
5. **Half grant.** `keys` event written, lobby grant fails → request marked done (`reqDone`) but the
   joiner never gets the secret; no automatic retry. Rust: write the lobby grant first, or track and
   resend both until both are seen.
6. **Expiry clocks.** DB uses server `now()`; members compare the join row's `created_at` with the
   absolute `exp` from the settings event (client clock + `CLOCK.off`); a request posted before expiry can
   be granted after it. Defensive clients should treat `joinWhy` as the gate.
7. **Revoked while waiting.** No denial is delivered to the joiner; it polls until the invite stops
   being usable. `join-deny` only affects members' UI.
8. **Invite maker left/kicked/banned.** The invite remains valid in the log and DB; creator attribution
   is display only. Revoke still possible via Manage server.
9. **Key rotation mid-flow.** `hive_invite_open`/create use the write token; a stale token →
   `hint='hive-stale'`; retry after catching up (`withWrite`, `sendSealed`). Lobby **join posts use the
   lobby token**, which is independent of key version (until expiry/revoke). Grants require the new write
   token.
10. **Lobby retained 7 days past expiry** (`app.js:4572`) to catch delayed grants; revoked invites are
    dropped from catch-up immediately, so late grants for revoked invites are not read (joiner still
    could receive a grant if a member posted one).
11. **Member without key** (`locked`) cannot create/see invites; UI says the device lacks the key
    (`app.js:6757`).
12. **Old secret link after protection**: opening it still derives the server, but a non-roster device is
    locked and not admitted → app leaves it and says ask for an invite (`joinSecret`,
    `app.js:12904-12909`). It can read only rows sealed with K_0 up to the protect event.
13. **500 open invites / 500 new protected servers/hour / 500 messages-at-once limits** are the only
    rate limits; invite open has none.
14. **Demo parity reference**: `demoServerRpc` reimplements all four RPCs over localStorage with the same
    messages and field checks (`app.js:4936-5085`; invites at `5048-5082`) — usable as a test oracle.
15. **MCP second implementation** for the joiner path: `mcp/hive-mcp.mjs:2897-3110` (open/unseal/join
    post/poll/grant-unwrap), invite creation for bots at `:3286-3294`, revoke at `:3341-3344`; it filters
    realtime by lobby room, while the browser filters by `server=pid` — both are acceptable.

---

## 16. Trust boundaries (what Rust must not pretend is enforced)

- **`CREATE_INVITE` is not enforced by SQL.** Any holder of the current write token can insert a DB
  invite row. The `invite` settings event is the only place the permission is checked (by replay on
  members' devices); a member without the bit who crafts a DB row can still try to hand out a link, but
  honest members never derive/watch that lobby. Likewise, a rogue current member can always send a valid
  `keys` grant (`protWhy` allows any key holder) and thereby admit people even with `approval:"manual"`.
- **Anyone who opens a valid invite gets the lobby key** from the blob, so they can read all lobby rows
  (other people's join requests, grants) and can post a join request only while the invite is valid.
  Grants are protected because they wrap the secret to a specific `ek`; forging a grant requires the
  secret, which only members have.
- **All members can reconstruct invite links and revoke tokens** from the settings event (`i` is plain
  in the decrypted log), so every member *could* revoke any invite with a custom client; the
  creator/Manage-server rule is consensus software.
- **The DB sees** invite ids, `pid`, lobby/knock room ids, hashes, ciphertext lengths and times. It
  cannot read names or links, but it can count opens/joins (traffic analysis, documented in crypto.md).
- **Revoking is DB-first, log-second.** A failed log event leaves clients with a live view of a dead
  invite; a Rust client should tolerate either order in other clients.

---

## Appendix A — function/line index (app.js)

| Topic | Symbol | Lines |
|---|---|---|
| token hash | `tokenHash` | 4273 |
| server crypto | `deriveServer` | 395-417 |
| link | `inviteLink` / `inviteFrom` | 4353 / 4354-4358 |
| keys | `inviteKeys` / `lobbyKeys` | 4346-4349 / 4350-4352 |
| create/revoke | `createInvite` / `revokeInvite` | 4360-4373 / 4374-4378 |
| quick paths | `copyInvite` / `showInviteQr` / `qrDialog` | 4380-4384 / 4386-4390 / 4392-4407 |
| terms | `invQrNote` / `invWhen` / `invTerms` | 4420-4422 / 4425-4429 / 4430-4436 |
| dialog | `openInviteDialog` | 4444-4556 |
| presets | `INV_EXP` / `INV_MAX` / `INV_DEF` | 4343 / 4344 / 4345 |
| lobbies | `deriveLobbies` / `lobbyCatchUp` / `lobbyRow` | 4558-4564 / 4566-4575 / 4577-4599 |
| request checks | `joinWhy` / `openJoins` | 4601-4610 / 4612 |
| grants | `grantJoin` / `grantMember` | 4614-4627 / 4629-4633 |
| scheduling | `firstHelper` / `protSoon` / `protTick` / `knockMaybe` | 4636-4639 / 4641-4644 / 4645-4665 / 4667-4677 |
| hooks | `protAfterLoad` / `protChanged` | 4679-4687 / 4689-4694 |
| pending joins store | `JOINS`/`pendingJoins`/`savePendingJoins` | 4697-4699 |
| newcomer | `joinInvite` / `startJoin` / `joinPoll` / `joinRow` / `finishJoin` / `stopJoin` / `joinDialog` | 4700-4714 / 4715-4734 / 4738-4749 / 4751-4765 / 4766-4779 / 4780-4784 / 4785-4796 |
| ask first | `inviteNorm` / `inviteTake` / `inviteMine` / `inviteAsk` / `inviteConfirm` | 4811-4816 / 4825-4833 / 4835-4839 / 4840-4857 / 4859-4881 |
| send plumbing | `signEvent` / `verifyEvent` / `seal` / `unseal` / `makeWraps` / `unwrapFrom` | 557-567 / 653-671 / 429-439 / 436-439 / 4136-4148 / 4149-4156 |
| DB plumbing | `serverRpc` / `protAvailable` / `withWrite` / `postRow` / `sendMeta` / `sendGov` | 3850-3869 / 3872-3878 / 4122-4127 / 4084-4090 / 2627-2633 / 373-379 |
| replay rules | `protWhy` / `applyProt` / `authorize` dispatch / `applyGov` dispatch | 4021-4051 / 4054-4081 / 3030 / 3382 |
| approval setting | `applyServerSetting` (+ `govDefaults.approval`) | 13896-13899 (13898) / 2832 |
| server settings UI | `srvInvites` | 6745-6829 (list RPC 6796-6801, revoke 6820-6825) |
| row routing | `handleRowInner` lobby branch | 9228-9262 (branch 9261-9262) |
| reads | `readForward` / `readMeta` / `catchUp` | 9452-9463 / 9504-9528 / 9534-9548 |
| realtime | `supabaseConn` (pid filter) | 775-842 (781) |
| server lifecycle | `addServer` / `createServer` (protected) / `protectServer` / `rotateKey` | 2526-2568 (2555) / 2578-2606 (2585-2588) / 4301-4338 / 4277-4297 |
| join legacy | `joinSecret` | 12896-12916 |
| boot | `inviteTake` / hashchange / pending replay / askBoot | 30775 / 30971-30981 / 30999 / 31002-31011 |
| demo RPC | `demoServerRpc` invite cases | 4936-5085 (5048-5082) |

SQL (`setup-servers.sql`): tables 42-70; helpers 79-118; write gate + RLS policy 121-165;
`hive_server_info` 172-178; `register` 184-212; `rotate` 218-234; `set_manage` 237-247; `set_owner`
251-261; `delete` 267-281; `messages_delete` 285-299; `hive_invite_create` 309-345; `hive_invite_open`
349-364; `hive_invite_revoke` 368-382; `hive_invite_list` 387-399; public execute grants 403-426.
`setup.sql` messages schema: 10-15 (iv 8-32, ct 1-12000), read policy 30-31. `setup-block.sql`
`hive_server_set_tokens`: 27-48 (invite revoke at 43).

---

## Implement in Rust — checklist

1. **Crypto primitives.** AES-256-GCM with caller-supplied AAD; HKDF-SHA256 with 32 zero-byte salt;
   SHA-256 over UTF-8 text; ECDSA P-256/SHA-256 verify+sign; ECDH P-256 derive-bits; base64url no-pad
   encode/decode (`rand(32)` → 43 chars, `rand(12)` nonce → 16 chars).
2. **Canonical JSON.** Implement `canon` exactly: sorted keys, `undefined` omitted, arrays/null as JSON
   (`app.js:550-554`). Needed for signatures and nonce logic.
3. **`derive_server(secret)`.** Port every HKDF output (`app.js:395-417`) and store `pid`, `kx`,
   `wt0`, `knock_room`, `knock_token`; verify against a known demo fixture before building UI.
4. **Event envelope.** Struct with `k` + payload, signature, `s`(22 b64u uid), `v:2`, `nc`, `ts`(ms),
   `pk`(65-byte P-256 b64u); sign/verify over `canon(rest)+"|"+server_id+"|"+room`; enforce 10-minute
   `ts` skew vs `row.created_at`; track nonces per server with "lowest row id wins" replay rule.
5. **Row unseal.** Parse iv prefixes: none = K_0, `e<n>:` = server key version n, `x:` = `kx`, `c…` =
   channel key (out of scope for invites). AES-GCM AAD is the room hex (or dedicated context strings).
6. **DB client.** `POST /rest/v1/rpc/<fn>` with `apikey` only; JSON bodies; map PostgREST missing-function
   (`PGRST202`/`42883`) to "setup-servers.sql not run"; map `hint == "hive-stale"` to a key-changed
   retry path that re-reads the settings log.
7. **Invite derivation module.** `invite_keys(I)` → open/id/key/revoke; `lobby_keys(G)` → room/key/token;
   blob seal/open with AAD `"hive/invite/"+id`; link parse/build `#i.<b64u(I)>`; reject non-32-byte.
8. **Invite create.** Random I/G; seal blob `{v:1,pid,g,n,o,ch?}`; call `hive_invite_create` with write
   token; on `hive-stale` catch up and retry; then post signed `{k:"invite",id,i,g,exp,max}` to the
   settings room sealed with the current key; wait for local replay acceptance before reporting success.
9. **Invite dialog model.** Presets 30 min…30 days/Never and 1…1000/No limit, default 7 days/no limit;
   custom ranges; optional channel id; copy/share/QR of the link; surface DB and log errors.
10. **Settings replay for invites.** Add `invites` map, `admits` map, `reqDone` set, `approval` field to
    the governance state; implement `protWhy` "invite"/"invite-revoke"/"join-deny"/"keys grant" rules and
    their apply effects; keep accepted rows in the audit and refused ones in an ignored list.
11. **Link intake.** Strip `#i.…`/`#<secret>` from the address bar immediately; hold it ≤1 h in memory +
    sessionStorage; never join before an explicit confirm; reuse a held pending join for the same invite.
12. **Open flow (`joinInvite`).** Call `hive_invite_open` (document that it consumes a use), decrypt blob,
    require `blob.pid == RPC.server` and 32-byte `g`; if already a member with current key, just open;
    else persist a pending join `{pid,g,inv,n,at,ch?}` and start the waiter.
13. **Lobby waiter.** Subscribe realtime to `messages` INSERTs for `server=pid` (or `room=lobby_room`);
    post `{k:"join",inv,ek,name}` sealed with lobby key/AAD room using the lobby token; also poll history
    by id (15 s, backoff to 2 min, skip when hidden); keep the pending join across restarts (cap 20).
14. **Grant unwrap (`joinRow`).** Unseal lobby rows; mark own join; on `{k:"grant",u:me}` try each wrap
    with `unwrap_from(pid, epk, w)`; accept only `{s: secret}` whose `derive_server(secret).pid == pid`;
    then stop waiting, close the connection, add the server, replay its log (learning `K_e` from the
    `keys` wrap), open it; honor `blob.ch`.
15. **Cancel semantics.** Cancelling stops polling/removes the pending record only; the post may still be
    granted later — do not claim server-side cancellation.
16. **Lobby discovery (member).** From replayed invites derive `lobbyKeys(g)`; register room→invite; read
    missing rows by id from knock room and every non-revoked invite (keep lobbies up to 7 days past
    expiry); route by room; dedupe by row id; verify signatures with context id = `pid`.
17. **Join request store.** Map rowId→{uid,ek,n,inv,at}; expose open requests (not done, not already
    admitted) with `joinWhy` reasons for UI; implement ban/moved/left checks.
18. **Grant.** Build ECDH wraps with context `pid`: `{e, k?: K_e}` for the `keys` event +
    `{s: secret}` for the lobby row. Post the `keys` event with `admit{u,inv,req}` sealed with `kx`,
    then the signed `{k:"grant",req,u,epk,w,n}` sealed with lobby key using the **write token**. Make the
    pair retryable/idempotent (recommended: lobby row first or verify both landed).
19. **Grant scheduling.** Determine the online helper (lowest uid with access≥epoch), act after ~400 ms
    (or 5–9 s for others), throttle retries per request/member 60 s, allow concurrent grants from several
    members (idempotent applies), respect `approval:"manual"` for automatic grants.
20. **Manual approval UI.** Show request list with name/uid/time/invite creator/policy/reason; "Let in"
    calls grant; "Turn down" posts `{k:"join-deny",req,u}` (needs Kick/Ban/Manage server) and marks it
    done locally; approval setting event `{k:"server-setting",key:"approval",value}` needs Manage server.
21. **Revocation.** UI rule: creator or Manage server; call `hive_invite_revoke{p_id,p_auth:revoke_token}`
    (manage/owner token also accepted), then post `{k:"invite-revoke",id}`; keep admitted members; show
    already-spent opens.
22. **Invite list/admin UI.** Call `hive_invite_list{p_server,p_token:write_token}` on demand (15 s
    cache), merge with local log/admit state: live/expired/used-up/revoked, joined vs max, "opened N×",
    copy/QR only while live.
23. **Knock path (parity).** When locked but in roster: post signed `{k:"knock",ek}` sealed with `kx`
    (iv prefixed `x:`) in the knock room using the knock token, ≤1 per epoch per 10 min; as a member, read
    knocks and send a `keys` grant made with `make_wraps(pid, [{u, ek, x:{e, k, m?}}])` (the wrap carries
    `K_e`, plus the manage token `m` for a moderator), posted as `{k:"keys", e, epk, w}`, throttled 60 s.
24. **Key handling.** Store `K_e`/manage/owner per epoch only from authorized key events whose `k` matches
    the epoch key commitment; support `prev` chains; never trust a candidate key for sealing/posting.
25. **Error/UX strings.** Reuse the exact DB messages (open: unknown/deleted/revoked/expired/used-up;
    create: limits/cap/duplicate; stale hint; setup missing) so users see consistent explanations.
26. **Security boundaries.** Document in code: manual approval and CREATE_INVITE are consensus rules;
    members can reconstruct links/revoke tokens; the DB counts opens; lobby key is shared with every
    opener of a valid invite.
27. **Tests.** Use `demoServerRpc` (`app.js:4936-5085`) and/or `mcp/test.mjs` fakes as oracles: create →
    open counts uses → join request → grant → secret unwraps to same `pid`; revoked/expired/used-up
    errors; manual approval; join-deny; knock re-grant; second device replay of settings log.
