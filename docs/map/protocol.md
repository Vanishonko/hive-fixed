# Hive wire protocol — what a native (Rust) client must speak

Mapping date: 2026-12-11. Source: `upstream-hive/` read-only clone, HEAD working tree.
Everything below is grounded in source, with file:line references. No state was changed.

**Reference implementations studied**

| File | Why it matters |
|---|---|
| `upstream-hive/app.js` (31,537 lines) | The browser client. Authoritative for REST, realtime, crypto and row shapes. |
| `upstream-hive/config.js` | Supabase URL + publishable key. |
| `upstream-hive/mcp/hive-mcp.mjs` (4,861 lines) | **A complete, dependency-free Node client of the same backend.** Proves the protocol is implementable outside the browser, and shows the minimal REST/RPC/realtime calls without the UI. |
| `upstream-hive/mcp/realtime.mjs` | Minimal Phoenix-protocol client: join frames, heartbeat, `postgres_changes`, presence track. Literal wire frames. |
| `setup.sql`, `setup-servers.sql`, `setup-accounts*.sql`, `setup-notes.sql`, `setup-disappearing.sql` | Table schema, RLS grants, RPC signatures. |
| `mcp/README.md` | Behavioural spec of every tool; useful cross-check. |

### Headline findings (read this if nothing else)

1. **There is no Supabase Auth, no JWT, and no token refresh.** Hive accounts are custom Postgres
   RPC functions. The "session token" is an opaque **64-character lowercase hex** string, stored
   server-side only as SHA-256, valid 90 days. No `/auth/v1/*` endpoint is ever called.
   (Confirmed: zero matches for `auth/v1`, `createClient` auth persistence is disabled at
   `app.js:710-715`; account RPCs at `app.js:1309-1349`.)
2. **The anon/publishable key is the only credential for data access.** Both the app and the MCP
   server talk to PostgREST with `apikey: <publishable key>`; the MCP server sends **no
   `Authorization` header at all** (`hive-mcp.mjs:567-590`) and works. Row-level security in
   `setup.sql` grants `select` + `insert` on `public.messages` to `anon` with a `using (true)` select
   policy, so ciphertext (and its IVs/room ids) is world-readable to anyone holding the key.
   Account/RPC tables are `security definer` functions only.
3. **All data — messages, settings, channel list, rosters — lives in ONE table**, `public.messages`,
   with 6 usable columns. Each "server" and each "channel" is a 64-hex room hash; a server's
   settings log is just another room. There is no second table for channels, members or profiles.
4. **Encryption is AES-256-GCM with HKDF-SHA256-derived keys** from a 32-byte server secret in the
   invite link. It is *not* XChaCha, not libsodium, no custom cipher. Standard Rust crates cover it.
5. **The hard part is not HTTP.** It is (a) the crypto layering, (b) the event-sourced settings-log
   replay that decides who may do what, and (c) protected-server key rotation. The transport itself
   is tiny: ~6 REST shapes + 1 WebSocket topic family.

**Consequence:** a read+send native client for unprotected ("secret link") servers is a realistic
weekend-to-week project. Full parity with protected servers, signatures, and permission replay is
not a weekend. Details in §8–§9.

---

## 1. Supabase config and transport

### 1.1 Where the URL and key live

`upstream-hive/config.js:4-6` — loaded as a plain `<script>` before `app.js` (`index.html:14-20`):

```js
window.CHAT_CONFIG = {
  supabaseUrl: "https://kkdoytehcvnjefuibvdj.supabase.co",
  supabaseAnonKey: "sb_publishable_zKwERBdWl9svJE8craZRmQ_NaR1JXI_",
  ...
};
```

The MCP server reads the same values: `HIVE_SUPABASE_URL` / `HIVE_SUPABASE_KEY` env vars, or
`supabaseUrl` / `supabaseKey` from `~/.hive-mcp.json`, else it scrapes `config.js` with a regex
(`hive-mcp.mjs:501-513`). The key is a **new-style `sb_publishable_…` publishable (anon) key, not a
JWT** — it is public by design and the SQL file says so (`config.js:1-2`).

### 1.2 Which key

`supabaseAnonKey` / `sb_publishable_…` only. No service-role key anywhere in the client. The
database never trusts the client; RLS + `security definer` functions enforce everything.

### 1.3 Required headers

| Header | Value | When |
|---|---|---|
| `apikey` | `<supabaseAnonKey>` | **Every** REST/RPC/Storage request. Required. |
| `Content-Type` | `application/json` | Any request with a body (POST/RPC). |
| `Prefer` | `return=representation` | Inserts where you want the created row back (`hive-mcp.mjs:572-580`, `app.js:818`). |
| `Accept` | `application/vnd.pgrst.object+json` | Optional: make PostgREST return one object instead of a one-element array (what supabase-js `.single()` does). |
| `Authorization` | `Bearer <supabaseAnonKey>` | Sent by supabase-js automatically, **not required** — the MCP client sends only `apikey` and works. A Rust client can omit it. |

There is no `X-Client-Info`, no `Accept-Profile`, no schema header. Schema is `public`.

### 1.4 Base URLs

```
REST:      https://kkdoytehcvnjefuibvdj.supabase.co/rest/v1
RPC:       https://kkdoytehcvnjefuibvdj.supabase.co/rest/v1/rpc/<fn>
Storage:   https://kkdoytehcvnjefuibvdj.supabase.co/storage/v1
Realtime:  wss://kkdoytehcvnjefuibvdj.supabase.co/realtime/v1/websocket?apikey=<key>&vsn=1.0.0
```

### 1.5 Response/error conventions

* PostgREST list responses are JSON arrays of rows. An INSERT with
  `Prefer: return=representation` also returns an array.
* RPC responses are the bare JSON value returned by the Postgres function (object, array, scalar
  or `null`).
* Function errors (`raise exception` in plpgsql) come back as a non-2xx response with
  `{"code":"P0001","message":"…","hint":"…"}`. A missing function is `404` with
  `{"code":"PGRST202", …}` (`hive-mcp.mjs:2709-2730`).
* App-specific sentinel: `hint: "hive-stale"` + message *"The server key changed, or you are no
  longer in this server."* means a protected-server write token is out of date; re-read the settings
  log and retry with the new key (`setup-servers.sql:159-160`, `hive-mcp.mjs:2731`).
* Account functions return `{"error": "..."}` **inside HTTP 200** for wrong credentials (to keep the
  failed-attempt counter) — check the body, not just the status (`setup-accounts.sql:173-192`).

### 1.6 Database brakes (should be mirrored)

The client pauses all requests after project-level failures (`app.js:719-764`,
`hive-mcp.mjs:530-565`):

| Status | Meaning | Pause |
|---|---|---|
| 402 | project over plan quota (e.g. egress) | 15 min |
| 429 | too many requests | `Retry-After` or 60 s |
| 503 | paused/overloaded | 30 s |
| 401/403 whose body mentions the API key | key refused | 15 min |

RLS refusals (`42501`, etc.) and expired-session errors are single-request failures, not brakes.

---

## 2. Auth — Hive accounts are custom RPC, not Supabase Auth

### 2.1 What exists

Source of truth: `app.js:1299-1349` (client), `setup-accounts.sql`, `setup-accounts-v2.sql`.
There are **no** `/auth/v1/signup`, `/auth/v1/token`, no JWT, no refresh token, no cookie session.
The app disables supabase-js session persistence entirely:

```js
// app.js:710-715
sbClient = window.supabase.createClient(cfg.supabaseUrl, cfg.supabaseAnonKey, {
  auth: { persistSession: false, autoRefreshToken: false },
  global: { fetch: netFetch },
  realtime: { reconnectAfterMs: netReconnectMs },
});
```

An account is **optional** for chatting (a device can use a local identity and secret links), and is
used only to sync identity/server list/settings across devices (`app.js:1633-1703`, `hive_get` /
`hive_set`). A native MVP can skip accounts entirely.

### 2.2 Token format, storage, expiry

* Token = 32 random bytes rendered as **64 lowercase hex characters** (`^[0-9a-f]{64}$`).
  The database stores `sha256(token)` in `hive_sessions.token_hash` and never the token
  (`setup-accounts.sql:27-34`, `85-110`).
* TTL: **90 days** (`expires_at` default `now() + interval '90 days'`).
* No refresh endpoint. On boot the app calls `hive_whoami`; a `null` answer clears the session
  (`app.js:1865-1881`). An invalid/expired token makes any account RPC raise code `28000`
  (messages "You are signed out. Please sign in again."), which clears it (`app.js:1341`).
* Persistence in the browser: `localStorage["hive-session"]` = token,
  `localStorage["hive-session-user"]` = username (`app.js:1310-1319`). A native client just stores
  the token itself.

### 2.3 Password derivation (v2 accounts — required to log in)

The database never sees the password. The client derives (`app.js:1633-1667`):

```
master = PBKDF2-SHA256(password.normalize(NFC), salt = "hive/v2/" + lowercase_username,
                       iterations = 600000, dkLen = 32)
auth   = hex( HKDF-SHA256(ikm = master, salt = 32 zero bytes, info = "hive/auth",  dkLen = 32) )  // 64 hex
vault  =         HKDF-SHA256(ikm = master, salt = 32 zero bytes, info = "hive/vault", dkLen = 32)  // AES-GCM key
```

Recovery code path uses salt `"hive/v2-rc/" + username` and normalizes the code (strip spaces/dashes,
uppercase). `auth` is sent to the database as `p_password` (v2) — bcrypt-hashed server-side; `vault`
never leaves the client.

Legacy accounts (`kdf = 1`) have bcrypt(password) and must first send the raw password. A new client
should call `hive_kdf` and refuse/handle 1 explicitly.

### 2.4 Endpoints (all `POST /rest/v1/rpc/<fn>`)

Every one is a plain PostgREST RPC call with `Content-Type: application/json` and `apikey`.

| RPC | Body | Returns |
|---|---|---|
| `hive_kdf` | `{"p_username":"alice"}` | `2` (or `1` legacy; unknown usernames report 2) |
| `hive_signup_v2` | `{"p_username","p_auth","p_rc_auth","p_vault"?}` | `{"token","username"}` |
| `hive_login` | `{"p_username","p_password":"<64hex auth>"}` | `{"token","username"}` **or** `{"error":"Wrong username or password."}` |
| `hive_whoami` | `{"p_token":"<64hex>"}` | `{"username":"alice"}` or `null` |
| `hive_logout` | `{"p_token":"<64hex>"}` | `null` (void) |
| `hive_recover_v2` | `{"p_username","p_rc_auth","p_new_auth","p_new_rc_auth","p_vault"?}` | `{"token","username"}` |
| `hive_change_auth` | `{"p_token","p_old_auth","p_new_auth","p_vault"?}` | `{"ok":true}` |
| `hive_get` | `{"p_token","p_key"}` | jsonb (e.g. `"vault"`, `"identity"`, `"servers"`) |
| `hive_set` | `{"p_token","p_key","p_value"}` | void |

`hive_signup_v2` validates username `^[a-z0-9_.-]{3,24}$` and creates a rate-limited account
(200/hour). `hive_login` rate-limits to 10 wrong tries then a 15-minute lock
(`setup-accounts.sql:173-192`, `setup-accounts-v2.sql:82-109`).

### 2.5 Copy-paste examples

Sign in (v2):

```http
POST /rest/v1/rpc/hive_kdf HTTP/1.1
Host: kkdoytehcvnjefuibvdj.supabase.co
apikey: sb_publishable_zKwERBdWl9svJE8craZRmQ_NaR1JXI_
Content-Type: application/json

{"p_username":"alice"}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

2
```

```http
POST /rest/v1/rpc/hive_login HTTP/1.1
apikey: sb_publishable_zKwERBdWl9svJE8craZRmQ_NaR1JXI_
Content-Type: application/json

{"p_username":"alice","p_password":"<pbkdf2/hkdf-derived 64 hex>"}
```

```json
{"token":"9f3c0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f","username":"alice"}
```

Validate an existing token:

```http
POST /rest/v1/rpc/hive_whoami
{"p_token":"9f3c…"}
→ {"username":"alice"}
```

Sign out:

```http
POST /rest/v1/rpc/hive_logout
{"p_token":"9f3c…"}
→ null
```

### 2.6 The *other* identity (important distinction)

Chat identity is **not** the account. Each device/user has an **ECDSA P-256 key pair** for signing
events (and an ECDH P-256 pair for key exchange), stored as JWK (`hive-identity` in localStorage,
`app.js:473-548`; MCP keeps both under `"identity"` in its config). The visible user id is:

```
uid = base64url_nopad( sha256(raw_public_key_33/65 bytes) ).slice(0, 22)   // 22 chars
```

Messages and settings events are signed with it (§5.5). A Rust client needs this to post in owned
servers; a purely read-only client for legacy servers can ignore signatures (app still displays
unsigned rows in unowned servers).

---

## 3. REST surface

All paths below are relative to `/rest/v1`. Identifiers:

* `server` — 64 lowercase hex. Unprotected servers use `id = HKDF(secret,"hive/server/v1")`; protected
  servers use `pid = sha256(hex(HKDF(secret,"hive/server-proof/v2")))`.
* `room` — 64 lowercase hex. `metaRoom = HKDF(secret,"hive/meta/v1")`; per-channel
  `roomFor(channelId) = HKDF(secret,"hive/channel/v1/"+channelId)`.
* Row ids are **bigints from a single identity sequence**, cast to string freely.

The `select=` column list used everywhere by the app (`app.js:774`) and MCP
(`hive-mcp.mjs:591`):

```
select=id,server,room,iv,ct,created_at
```

`expires_at` exists on the table (`setup-disappearing.sql`) but is not part of the read list;
the client can ignore it (expiry is also inside the signed payload as `exp`).

### 3.1 Read channel history

**Newest page** (app `history(room)`, `app.js:801-812`):

```http
GET /rest/v1/messages?room=eq.<room64>&select=id,server,room,iv,ct,created_at&order=id.desc&limit=200
apikey: <key>
```

Response:

```json
[
  {"id":10432,"server":"9a1f…","room":"4c2e…","iv":"e2:SGVsbG8…","ct":"8Kd3…","created_at":"2026-12-11T10:12:03.117+00:00"},
  {"id":10431,"server":"9a1f…","room":"4c2e…","iv":"t2F0…","ct":"Zk9…","created_at":"2026-12-11T10:11:58.004+00:00"}
]
```

The app then **reverses** the array so callers get oldest-first (`app.js:811`).

**Load older** (`beforeId`):

```http
GET /rest/v1/messages?room=eq.<room64>&select=id,server,room,iv,ct,created_at&id=lt.<oldestId>&order=id.desc&limit=200
```

**Read forward / catch-up** (`afterId`, `PAGE = 1000`):

```http
GET /rest/v1/messages?room=eq.<room64>&select=id,server,room,iv,ct,created_at&id=gt.<lastId>&order=id.asc&limit=1000
```

**Catch up a whole protected server across both ids** (MCP, `hive-mcp.mjs:2075`):

```http
GET /rest/v1/messages?server=in.(<id>,<pid>)&select=id,server,room,iv,ct,created_at&created_at=gt.<iso>&order=created_at.asc,id.asc&limit=<n>
```

(For a *native* client prefer `id` ordering throughout — see §6.)

**Single row** (fetch a reply parent):

```http
GET /rest/v1/messages?id=eq.<id>&room=eq.<room64>&select=id,server,room,iv,ct,created_at
```

### 3.2 Insert a message row — **legacy (unprotected) servers only**

Direct insert into `public.messages`, permitted by RLS for `anon` when
`hive__open(server)` is true, i.e. the server id is not in `hive_servers` (`setup-servers.sql:125-131`).
The insert policy also requires `created_at` within ±1 minute of `now()` — client clocks that are off
get rejected, so the app tracks a clock offset from its own inserts and the HTTP `Date` header
(`app.js:485`, `hive-mcp.mjs` `noteClock`).

```http
POST /rest/v1/messages
apikey: <key>
Content-Type: application/json
Prefer: return=representation

{"server":"<server64>","room":"<room64>","iv":"<iv>","ct":"<ct>"}
```

Response (`Prefer: return=representation` → array; add
`Accept: application/vnd.pgrst.object+json` to get the bare object):

```json
[{"id":10433,"server":"9a1f…","room":"4c2e…","iv":"…","ct":"…","created_at":"2026-12-11T10:13:44.901+00:00"}]
```

Optional 7th column for disappearing messages (only if `setup-disappearing.sql` is installed):

```json
{"server":"…","room":"…","iv":"…","ct":"…","expires_at":"2026-12-11T10:18:44.901+00:00"}
```

Direct **UPDATE/DELETE are impossible** (`revoke all` then `grant select, insert` in `setup.sql:24-26`).
Edits and deletes are new rows — see §3.4.

### 3.3 Insert into a **protected** server — `hive_post` / `hive_post2`

```http
POST /rest/v1/rpc/hive_post
apikey: <key>
Content-Type: application/json

{"p_server":"<pid64>","p_room":"<room64>","p_iv":"<iv>","p_ct":"<ct>","p_token":"<write token 64 hex>"}
```

Response:

```json
{"id":10434,"created_at":"2026-12-11T10:14:02.221+00:00"}
```

With a disappearing message, use `hive_post2` (same args + `p_expires_at` ISO string). If
`hive_post2` returns `PGRST202`/`42883` ("could not find the function"), fall back to `hive_post`
(`hive-mcp.mjs:2734-2767`).

`p_token` is one of (`setup-servers.sql:133-165`):

| Token | Derived as | Valid for |
|---|---|---|
| write token v0 | `hex(HKDF(secret, "hive/write/v2/e0"))` | any room of the server |
| write token v≥1 | `hex(HKDF(Ke, "hive/write/v2"))` where `Ke` is the 32-byte server key for version e | any room |
| knock token | `hex(HKDF(secret,"hive/knock/write/v1"))` | only the server's knock room |
| lobby token | `hex(HKDF(G,"hive/lobby/write/v1"))` where G is the invite's 32-byte lobby secret | only that invite's lobby room |

On `hive-stale`, re-read the settings log, learn the current key version, retry.

### 3.4 Edits, deletes, reactions — they are **rows**, not endpoints

All three are ordinary sealed message rows in the **same room** as the target message, sealed and
signed exactly like a `msg` (`app.js:555`, `12764-12786`):

```json
{"k":"edit","ref":"10431","t":"corrected text","s":"<uid>","v":2,"nc":"…","ts":1700000000000,"pk":"…","sig":"…"}
{"k":"del","ref":"10431","s":"<uid>", …}
{"k":"react","ref":"10431","e":"👍","on":true,"s":"<uid>", …}
```

They are applied by index of row id only from the same signer as the message (or a moderator for
`del` when the server has an owner). Posting them is the same insert as §3.2/§3.3.

A moderator's "delete for real" is a database delete via RPC (`setup-servers.sql:283-299`):

```http
POST /rest/v1/rpc/hive_messages_delete
{"p_server":"<pid>","p_auth":"<manage or owner token>","p_ids":[10431,10432]}
→ {"deleted":2}
```

### 3.5 Read the settings log (server name, channels, roles, roster, keys)

Same table, filtered by the server's meta room. First load, forward by id (`app.js:9504-9528`):

```http
GET /rest/v1/messages?room=eq.<metaRoom64>&select=id,server,room,iv,ct,created_at&id=gt.0&order=id.asc&limit=1000
```

Then again with `id=gt.<lastId>` until a page returns fewer than 1000 rows (max 30 pages). Each row
decrypts to a signed settings event (§5.7). The replay of this log in row-id order is the server's
entire state.

### 3.6 Profiles / roster

There is **no profiles table and no profile endpoint**. A member's profile is the signed
`{k:"member"}` / `{k:"profile"}` event they post in the settings log, with fields (`app.js:8761-8774`):

```json
{"k":"member","name":"Alice","about":"…","pr":"she/her","av":{…},"bn":{…},"ac":"#4f9dff",
 "sav":{…},"bot":false,"ek":"<87-char base64url ECDH pub>","by":"…","n":"…","s":"<uid>", …}
```

Fields left out stay as they were. `ek` is the identity's ECDH public key used to wrap protected-server
keys. Account usernames are separate and only discoverable via the optional friends directory
(`setup-friends.sql`: `hive_dir_publish`, `hive_dir_unpublish`, `hive_dir_lookup(p_token, p_username)`).

### 3.7 Notes RPCs (`setup-notes.sql`) — optional feature

All take the account token. Bodies are client-side-encrypted, opaque to the database.

| RPC | Body | Returns |
|---|---|---|
| `hive_notes_list` | `{"p_token","p_before"?,"p_limit"?}` | `[{"id":"<uuid>","b":{"iv","ct"},"at","up"}]`, newest first, ≤500 |
| `hive_note_put` | `{"p_token","p_id":"<uuid>","p_body":{…}}` | `{"at","up"}` (60/minute rate limit) |
| `hive_note_del` | `{"p_token","p_ids":["<uuid>",…]}` | number deleted |
| `hive_notes_count` | `{"p_token"}` | int |

Call example:

```http
POST /rest/v1/rpc/hive_notes_list
{"p_token":"9f3c…","p_limit":200}
```

### 3.8 Invites

An invite link is `<page>#i.<I>` where `I = base64url_nopad(32 random bytes)` (43 chars). From I
(`app.js:4346-4358`):

```
open   = hex(HKDF(I, "hive/invite/open/v1"))      // 64 hex, sent as p_token
id     = sha256hex(open)                          // 64 hex, the database's invite id
key    = HKDF(I, "hive/invite/key/v1")            // 32 bytes, AES-GCM for the invite blob
revoke = hex(HKDF(I, "hive/invite/revoke/v1"))
```

Open it (**counts a use**):

```http
POST /rest/v1/rpc/hive_invite_open
{"p_token":"<open>"}
→ {"server":"<pid64>","iv":"…","ct":"…"}
```

Decrypt `ct` with `key`, AAD = `"hive/invite/" + id`; plaintext:

```json
{"v":1,"pid":"<pid64>","g":"<base64url 32-byte lobby secret>","n":"Server name","o":"<owner uid|null>","ch":"<channel id?>"}
```

Other invite RPCs: `hive_invite_create`, `hive_invite_revoke`, `hive_invite_list`.

### 3.9 Storage (attachments) — optional

Files are encrypted client-side with a per-file random AES-GCM key, AAD `"file:" + path`
(`app.js:8945-8955`); the message carries a reference `f: [{p: path, k: key, name, type, size, w?, h?, b?}]`.
Buckets: `hive` (public, ≤10 MB) and `hive-big` (trusted accounts, ≤50 MB).

Upload (supabase-js `storage.from(bucket).upload(path, blob, {contentType, upsert:false})`):

```http
POST /storage/v1/object/hive/<path>
apikey: <key>
Authorization: Bearer <key>
Content-Type: <mime>
x-upsert: false

<raw bytes>
```

Download is a plain GET of the public URL (no headers needed):

```http
GET /storage/v1/object/public/hive/<path>
```

### 3.10 Other RPCs a client may want

| RPC | Purpose | Body → returns |
|---|---|---|
| `hive_server_info` | is this server protected? which key version? | `{"p_server":"<id>"}` → `{"registered":true,"epoch":2,"deleted":false}` or `{"registered":false}` |
| `hive_reset_info` | has the whole Hive been reset? | `{}` → `{"epoch","at","note","scope"}` |
| `hive_my_flags` | trusted/manager flags for the account | `{"p_token"}` → `{"trusted":false,"manager":false}` |
| `hive_dir_lookup` | friends directory username lookup | `{"p_token","p_username"}` → card or null |

`hive_server_info` is also the documented probe for "is `setup-servers.sql` installed?":
call it with `p_server = "0"*64`; a 404/PGRST202 means no protected-server support
(`app.js:3872-3878`).

### 3.11 Breakpoints / rate limits in SQL

`setup-hardening.sql` installs insert brakes (flood trigger) and size limits; `setup-servers.sql`
limits protected-server creation to 500/hour and 500 open invites per server. A native client should
treat `429`/`402`/`503` per §1.6 and never retry in a tight loop.

---

## 4. Realtime

### 4.1 Endpoint

```
wss://<project>.supabase.co/realtime/v1/websocket?apikey=<publishable key>&vsn=1.0.0
```

Literal for the shipped config:

```
wss://kkdoytehcvnjefuibvdj.supabase.co/realtime/v1/websocket?apikey=sb_publishable_zKwERBdWl9svJE8craZRmQ_NaR1JXI_&vsn=1.0.0
```

Protocol: Phoenix channels over JSON, `vsn=1.0.0` (`mcp/realtime.mjs:1-17`). One socket per process
per project is enough; every topic is a channel on it.

### 4.2 Join frame

The app uses supabase-js (`app.js:778-796`); `mcp/realtime.mjs:155-166` reproduces exactly what
realtime-js sends on the wire. Literal join:

```json
{
  "topic": "hive:9a1f2b3c4d5e6f708192a3b4",
  "event": "phx_join",
  "ref": "1",
  "join_ref": "1",
  "payload": {
    "config": {
      "broadcast": { "ack": false, "self": false },
      "presence": { "key": "<my uid, 22 chars>", "enabled": true },
      "postgres_changes": [
        { "event": "INSERT", "schema": "public", "table": "messages", "filter": "server=eq.<server64>" }
      ],
      "private": false
    },
    "access_token": "<same publishable key>"
  }
}
```

Notes:

* The **access token message is not a thing here**: the anon key is passed in the URL `apikey=` query
  and echoed in `payload.access_token` at join. There is no `realtime.setAuth()`, no JWT, no separate
  `access_token` push frame (the app never calls it; accounts are custom RPC).
* `presence.key` is required only if you want presence; omitting it means no presence tracking for
  that channel.
* `postgres_changes` is an array of bindings. **The server checks the binding count**: if the reply's
  `payload.response.postgres_changes` array length differs, drop and rejoin
  (`mcp/realtime.mjs:180-197`).

Reply:

```json
{"event":"phx_reply","topic":"hive:9a1f…","ref":"1","payload":{"status":"ok","response":{"postgres_changes":[{"id":…,"event":"INSERT","schema":"public","table":"messages"}]}}}
```

### 4.3 Topics (literal strings)

| Topic | Used by | Payload |
|---|---|---|
| `hive:<first 24 chars of the 64-hex server id>` | **The app**, for a server's rows, presence and typing (`app.js:778`). E.g. server id `9a1f2b3c…` → `hive:9a1f2b3c4d5e6f708192a3b4`. | `postgres_changes` INSERT on `server=eq.<id>`, plus `presence`, plus broadcasts `typing`/`ack`. |
| `hive-rows:<full 64-hex server id>` | **The MCP server**, rows only (no presence/typing) (`hive-mcp.mjs:1986`). | `postgres_changes` INSERT filters. |
| `hive-lobby:<64-hex lobby room>` | MCP join flow, invite lobbies (`hive-mcp.mjs:2965`). | `postgres_changes` INSERT on `room=eq.<lobby room>`. |

A native client should use **`hive:<id[0:24]>`** if it wants the app's presence/typing semantics, or
`hive-rows:<id>` for rows only. Both are accepted: the topic string is just a Phoenix channel name,
and the actual row filtering is done by the `postgres_changes` bindings inside it.

### 4.4 `postgres_changes` filters

```json
{ "event": "INSERT", "schema": "public", "table": "messages", "filter": "server=eq.<server64>" }
```

For a protected server the app adds a **second** binding for the protected-server id, because rows of
the same server may arrive under either id (`app.js:779-781`):

```json
{ "event": "INSERT", "schema": "public", "table": "messages", "filter": "server=eq.<pid64>" }
```

The MCP does the same (`hive-mcp.mjs:1986`) and the lobby topic filters by room instead:
`"room=eq.<room64>"`.

The anon role can `select` every row (`using (true)`), so **the INSERT event carries the full row**
(`id, server, room, iv, ct, created_at`) with no follow-up read. That is the key efficiency win:
decrypt straight from the event.

Literal INSERT event as received (`mcp/realtime.mjs:210-217` handles this shape):

```json
{
  "event": "postgres_changes",
  "topic": "hive:9a1f2b3c4d5e6f708192a3b4",
  "payload": {
    "data": {
      "type": "INSERT",
      "table": "messages",
      "record": {
        "id": 10435,
        "server": "9a1f2b3c…",
        "room": "4c2e…",
        "iv": "e2:…",
        "ct": "…",
        "created_at": "2026-12-11T10:15:10.221+00:00"
      }
    }
  }
}
```

(Some Realtime versions deliver `payload.data.new` / `eventType`; `realtime.mjs` defensively accepts
`d.record || d.new` and `d.type || d.eventType`.)

There is also a `system` message confirming the database subscription:

```json
{"event":"system","topic":"hive:…","payload":{"extension":"postgres_changes","status":"ok"}}
```

Treat that (or a 5 s timeout after a successful join) as "live".

### 4.5 Heartbeat (Phoenix requirement)

Every **25 s**, send:

```json
{"topic":"phoenix","event":"heartbeat","payload":{},"ref":"<next-ref>"}
```

Expect `{"topic":"phoenix","event":"phx_reply","payload":{"status":"ok"},"ref":"<same-ref>"}`. If no
reply arrives before the next heartbeat is due, the socket is dead: drop and reconnect
(`mcp/realtime.mjs:102-107`).

### 4.6 Reconnect

Exponential backoff 2 s → 5 min (plus jitter), ≥15 min when the project says limit/quota, and never
before a REST brake of the same process expires. On reconnect every channel re-joins and the client
must do **one catch-up read per room** since its cursor (`hive-mcp.mjs:1977-2080`;
`app.js:9530-9548`). Do not poll otherwise.

### 4.7 How events dispatch to handlers

App (`app.js:702-796`) and MCP (`realtime.mjs:210-218`) both fan a socket message to the channel whose
`topic` matches, then:

* `phx_reply` with `ref == join_ref` → join accepted/refused (check `postgres_changes` length).
* `system` + `extension:"postgres_changes"` + `status:"ok"` → mark live.
* `postgres_changes` → one row event → decrypt/parse → apply to the room's event list.
* `presence_state` / `presence_diff` → rebuild the member list.
* `broadcast` → `typing` / `ack` handlers.
* `phx_error` / `phx_close` → channel down → drop socket, backoff, rejoin, catch-up.

Leave cleanly with:

```json
{"topic":"hive:…","event":"phx_leave","payload":{},"ref":"<ref>","join_ref":"<join_ref>"}
```

---

## 5. The row envelope

### 5.1 The one table (`setup.sql:10-20`)

```sql
create table public.messages (
  id         bigint generated always as identity primary key,
  server     text   not null check (server ~ '^[0-9a-f]{64}$'),
  room       text   not null check (room  ~ '^[0-9a-f]{64}$'),
  iv         text   not null check (char_length(iv) between 8 and 32),
  ct         text   not null check (char_length(ct) between 1 and 12000),
  created_at timestamptz not null default now()
);
-- + expires_at timestamptz (setup-disappearing.sql, optional)
```

| Column | JS/SQL type | Meaning |
|---|---|---|
| `id` | bigint (JSON number **or** string; app coerces `String`/`Number`) | identity, insert order. The only correct ordering/pagination key. |
| `server` | text, 64 lowercase hex | derived server id, or protected-server pid |
| `room` | text, 64 lowercase hex | channel room, or the server's meta room |
| `iv` | text, 8–32 chars | see §5.2 |
| `ct` | text, base64url | AES-GCM ciphertext, or plain JSON for `plaintext` iv |
| `created_at` | timestamptz (`2026-12-11T10:12:03.117+00:00`) | database clock at insert; ±1 min RLS window on direct inserts |

### 5.2 `iv` — layer prefix + nonce

`iv` is a **string** that encodes both a key-layer selector and the 12-byte AES-GCM nonce
(`app.js:3947-3954`). Base64url *without* padding is used for binary (`b64u`/`unb64u`,
`app.js:67-76`).

| `iv` value | Layer | Key used | Notes |
|---|---|---|---|
| `plaintext` | plain | none | `ct` is raw JSON (`app.js:51`, `4104-4106`). Only for channels created "not encrypted". |
| `<16 chars b64u>` | server key v0 | `K0 = HKDF(secret,"hive/aes-gcm/v1")` | legacy / unprotected servers |
| `e<version>:<16 chars>` | server key v*n* | `K_version` | protected servers; version 1+ |
| `x:<16 chars>` | key-event key | `kx = HKDF(secret,"hive/keys/v1")` | settings-log `protect`/`keys` events, knock room |
| `c<cv>:<16 chars>` | private channel key | channel key version `cv` | protected server's private channel |
| `c<cv>.<kid>:<16 chars>` | private channel key (committed) | channel key | `kid` is a commitment hash |

So for AES-GCM you get the 12-byte nonce by base64url-decoding the part **after the last `:`**, and
the AAD is the **room string as ASCII bytes** (the 64-hex room), e.g. `aad = room.as_bytes()`.
`seal`/`unseal` (`app.js:429-439`):

```js
async function seal(key, aad, obj, zip = false) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  let pt = enc.encode(JSON.stringify(obj));
  if (zip) { /* [0x00] || deflate_raw(pt) */ }
  const ct = await crypto.subtle.encrypt({ name:"AES-GCM", iv, additionalData: enc.encode(aad) }, key, pt);
  return { iv: b64u(iv), ct: b64u(new Uint8Array(ct)) };
}
```

Decoded plaintext is JSON. If the first byte is `0x00`, the rest is **raw DEFLATE** (RFC 1951, no
zlib header) that inflates to the JSON (`app.js:427-439`). Long messages use this; Rust `flate2`
with `DeflateDecoder` handles it. Cap inflated size (256 KB in app) to avoid zip bombs.

`ct` is capped at 12000 chars; longer message/edit payloads are compressed before sealing
(`app.js:4094-4103`).

### 5.3 Key derivation — all HKDF-SHA256, zero salt, 32-byte output

`deriveServer(secret)` (`app.js:394-417`, mirrored in `hive-mcp.mjs:70-105`). `secret` is
base64url-decoded to exactly **32 raw bytes**; `HKDF(ikm=secret, salt=[0u8;32], hash=SHA256, info=…)`.

| info string | Output | Use |
|---|---|---|
| `hive/aes-gcm/v1` | 32 B AES key | `K0`, room encryption for unprotected servers |
| `hive/server/v1` | 32 B → hex | public server `id` (legacy rows) |
| `hive/meta/v1` | 32 B → hex | settings-log `metaRoom` |
| `hive/channel/v1/<channelId>` | 32 B → hex | room for one channel |
| `hive/server-proof/v2` | 32 B → hex `proof` | `pid = sha256hex(proof)` |
| `hive/keys/v1` | 32 B AES key | `kx`, seals key events |
| `hive/write/v2/e0` | 32 B → hex | write token for key version 0 |
| `hive/knock/room/v1` / `hive/knock/write/v1` | 32 B → hex | knock room + token |

Key version ≥1: `K_e` is a random 32-byte key delivered wrapped in key events; write token is
`hex(HKDF(K_e, "hive/write/v2"))`. Private channel keys are separate random keys delivered in
`chan-keys` events (`app.js:3942-3946`, `6090-6130`).

### 5.4 Wrap format (ECDH P-256 → HKDF → AES-GCM)

To deliver a key/token/secret to a person (`app.js:4129-4156`):

```
ephemeral ECDH P-256 key pair → epk = base64url(raw public, 65 bytes, 87 chars)
shared = ECDH(ephemeral_priv, recipient.ek)                       // 32 bytes
key    = HKDF-SHA256(shared, salt=[0;32], info="hive/wrap/v1|<ctx>|<uid>", 32 bytes)
wrap   = AES-GCM(key, iv=12B, aad="hive/wrap|<ctx>|<uid>", plaintext=json)
```

`ctx` = the protected server's `pid` (server keys/manage/owner tokens/secret) or a private-channel
context. `recipient.ek` is their 87-char ECDH public key from the signed roster event. Wrapped entry:
`{u: uid, iv, ct, m?:1, o?:1}`; plaintext `{e, k?: base64url K_e, m?: manage token, o?: owner token, s?: server secret}`.
Up to 25 wraps per event row (`WRAPS_PER_ROW = 25`, `app.js:3843`).

### 5.5 Signed event envelope

Every event inside `ct` (messages and settings) carries (`app.js:473-480`, `550-567`):

```json
{
  "k": "msg",
  "t": "hello",
  "n": "Alice",
  "s": "<uid 22 chars>",
  "v": 2,
  "nc": "<base64url 12 random bytes, 16 chars>",
  "ts": 1700000000000,
  "pk": "<base64url raw P-256 public key, 87 chars>",
  "sig": "<base64url r||s signature, 86 chars>"
}
```

* `s` = `base64url(sha256(raw_pk)).slice(0,22)` — the visible user id (`app.js:475-487`).
* `sig` = **ECDSA P-256 / SHA-256** over the bytes of
  `canon(event_without_sig) + "|" + server_id + "|" + room`
  where `server_id` is the derived `id` (64 hex) for normal events, and the protected `pid` for
  lobby join requests (`app.js:557-566`, `hive-mcp.mjs:2942-2945`).
  WebCrypto emits raw `r||s` (64 bytes), not DER — Rust `p256::ecdsa::Signature` uses the same
  fixed 64-byte encoding, so `from_slice` works.
* `canon(v)` = recursively key-sorted JSON, arrays keep order, `undefined` members dropped, scalars
  `JSON.stringify` (`app.js:550-554`). `serde_json` with `BTreeMap`/sorted keys reproduces it; beware
  number formatting (integers only in practice) and Unicode (emit UTF-8, not `\u` escapes — JS
  `JSON.stringify` escapes only control chars/quotes/backslash, non-ASCII stays literal).
* `ts` is epoch **milliseconds**, corrected by the client's clock offset to land within ±10 min of
  the row's `created_at` (`TS_SKEW`, `app.js:484`).
* Verification: signature valid, `uid == sha256(pk)[:22]`, no earlier row used the same `nc`
  (replay protection), and `ts` within 10 min of `created_at` (`verifyRow`, `app.js:620-670`).
* Legacy/unsigned rows exist (old clients): `ok:false, why:"unsigned"`. In unowned servers they still
  display; once an owned/v2 server has a `genesis`/`claim`, unsigned rows are ignored
  (`hive-mcp.mjs:2187-2207`).

### 5.6 Message event (`k:"msg"`) — full field set

Built in `sendEvent` (`app.js:12747-12762`), decoded by `toMsg` (`hive-mcp.mjs:2346-2369`).

| Field | Type | Meaning |
|---|---|---|
| `k` | string | `"msg"` (absent defaults to `msg`) |
| `t` | string | text, ≤2000 chars (≤10000 with `LONG_MESSAGES`); may be compressed |
| `n` | string ≤30 | sender display name at send time |
| `s` | uid | sender (added by signing) |
| `es` | string | emoji style (`"native"` or a pack key) |
| `ch` | string | channel name — **only in plain channels**, for AI tooling |
| `f` | array | attachments `[{p, k, name, type, size, w?, h?, b?}]` (each `k` is its own AES key) |
| `vf` | array | view-once attachments (same shape; never downloaded in app) |
| `exp` | number (ms) | disappears at this epoch ms |
| `rex` | ? | reaction expiry companion |
| `at` | number (ms) | *send later*: don't show before this time |
| `re` | string id | reply-to message id |
| `gt` | bool | greentext style |
| `dice` | object | `/roll` result `{spec, sides, rolls, mod, total}` |
| `poll` | object | `{q, a:[answers], multi, end, anon?}` |
| `cl` | object | checklist `{t, i:[items], open}` |
| `rp` | object | role-picker reference `{g}` |
| `enc` | object | AI-mode notice on plain channels `{ai, at}` |
| `fw` | ? | forwarded marker |
| `s,v,nc,ts,pk,sig` | — | signature envelope (§5.5) |

Event kinds that live in the same channel rooms: `msg`, `edit`, `del`, `react`, `pin`, `thread`,
`vote`, `check` (checklist), `issue`, `issue-archive`, `seen`, `knock` (knock room only).

### 5.7 Settings-log events (the "settings rows")

Each row in `metaRoom` decrypts to a signed event with `k` selecting the kind and `by`/`n` describing
the actor at send time (`app.js:2627-2632`). The server's state is the deterministic replay of the
whole log in **row-id order** (`applyMeta` `app.js:2635-2697`, `applyGov` `app.js:3292-3389`).

A **channel row** is `{k:"channel"}` (`app.js:2639-2653`, created at `6662`, `12977`):

```json
{
  "k": "channel",
  "id": "<12-char base64url random, e.g. Qm9vE8x2Lk1a>",
  "name": "general",
  "plain": false,
  "mode": "normal",
  "cat": "<category id|null>",
  "ann": false,
  "ai": "members",
  "type": "text",
  "by": "<legacy sender id or uid>",
  "n": "Alice",
  "s": "<uid>", "v": 2, "nc": "…", "ts": 1700000000000, "pk": "…", "sig": "…"
}
```

Only `id` and `name` are needed to display; `plain:true` means the channel's rows are raw JSON;
`room` is derived locally as `roomFor(id)`. Later edits come as separate events:
`{k:"rename-channel", id, name}`, `{k:"topic", id, topic}`, `{k:"channel-category", id, cat}`,
`{k:"channel-mode", id, mode}`, `{k:"channel-settings", id, slow?, ann?, ttl?, issues?, ai?, ...}`,
`{k:"channel-perms", id, t:"r"|"m", tid, a, d}`, `{k:"delete-channel", id}`, `{k:"order", ids:[…]}`,
`{k:"category", id, name}`, `{k:"channel-clear", id, …}`, `{k:"channel-encrypt", id, ai}`.

Full kind list (groups `GOV_KINDS` / `META_NEED` / `LOCKED_KINDS`, `app.js:2723-2766`, `2804-2816`):

| Group | Kinds |
|---|---|
| Ownership | `genesis`, `claim`, `owner`, `delete-server` |
| Server | `server` / `rename-server` `{name}`, `server-profile` `{desc, icon?, banner?}`, `server-setting` `{key, value}` |
| Channels | `channel`, `rename-channel`, `topic`, `delete-channel`, `order`, `category`, `rename-category`, `delete-category`, `category-order`, `channel-category`, `channel-mode`, `channel-settings`, `channel-perms` |
| Roles | `role` `{rid,name,color,perms,hoist,mentionable}`, `role-delete`, `role-order`, `member-roles` `{uid, roles}` |
| Roster/profile | `member`, `profile` `{name, about, pr, av, bn, ac, sav, bot?, ek}`, `leave` |
| Moderation | `kick`, `ban`, `unban`, `timeout`, `warn`, `unwarn` |
| Misc | `nick`, `rekey`, `welcome`, `self-roles`, `emoji`, `emoji-delete`, `server-plugin`, `channel-clear`, `channel-encrypt` |
| Protected servers | `protect`, `keys`, `invite`, `invite-revoke`, `join-deny`, `chan-keys` |
| Bots / AI | `bot-mark`, `bot-config`, `bot-proposal`, `bot-proposal-done`, `role-pick`, `role-self` |

Replay is **event-sourced and permission-checked as of each row id**: `authAt(s, id)` is the
governance state just before that row, and `authorize()` decides whether the event is allowed at all.
Rows that fail are counted and skipped, never repaired. This is what makes the settings log the
single most complex part of a faithful native client (§8, step 12).

### 5.8 Presence / typing payloads

Both are **sealed with the current server key**, AAD distinct from rooms, then carried in realtime
frames rather than table rows (`app.js:3970-3984`, `9572-9632`):

```
presence: seal(K_e, aad = "presence:" + server_id, signedEvent({n, idle, st, cs?}))
typing:   seal(K_e, aad = "typing:"   + server_id, {n, s, c})
```

For unprotected/unprotected-but-version-0 servers, `iv` has no `e<version>:` prefix; protected
servers use the same prefix rule as rows. The signed presence payload is
`{n, s, idle, st, cs?, v:2, nc, ts, pk, sig}` with the signature room string `"presence"`
(`app.js:673-698`).

---

## 6. Pagination, ordering and history

### 6.1 Constants (`app.js:47-49`)

```js
const HISTORY = 200;   // newest page size when opening a channel
const PAGE    = 1000;  // forward page size (Supabase/PostgREST max rows per request)
const MAX_PAGES = 30;  // hard cap per full room read (flood guard)
```

### 6.2 Ordering key: **row id**, not `created_at`

The app is explicit (`app.js:799-800`):

> Paging goes by row id (bigint, given out by the database in insert order), never by created_at: a
> row can carry a created_at up to a minute ahead, which would hide rows after it.

`created_at` is allowed to be up to +1 minute in the future by the insert RLS policy, so a
`created_at`-ordered cursor can silently skip rows. **Use `id` for pagination and display ordering.**

(The MCP server differs: it orders by `created_at` in `loadHistory` (`hive-mcp.mjs:2655`) and
backfills with `created_at` filters. That is a deliberate simplification for its use case; a native
client should follow app.js instead.)

### 6.3 "Load older" flow

1. On open: `?room=eq.<room>&select=…&order=id.desc&limit=200` → reverse → display.
2. User scrolls up: `?…&id=lt.<lowestDisplayedId>&order=id.desc&limit=200` → reverse → prepend.
3. Repeat until fewer than 200 rows come back.
4. On realtime INSERT: append/merge by id; never re-sort by timestamp.
5. After a reconnect: `?…&id=gt.<highestSeenId>&order=id.asc&limit=1000`, repeat while the page is
   full (max 30 pages), then render.

### 6.4 Settings log flow

First load: `?room=eq.<metaRoom>&…&id=gt.0&order=id.asc&limit=1000`, repeat with
`id=gt.<lastId>` until short page (max 30 pages), then replay. After that only forward reads from the
last id, plus realtime INSERTs (a settings row arrives as an event just like a message).

### 6.5 Full-room memory model

The app keeps all rows of a room in memory (capped by `MAX_PAGES*PAGE` for meta, similar for
channels) and derives messages by replaying `msg/edit/del/react` in id order. "History" is the
replayed state, not raw rows — important if you plan to show edits/deletes/reactions.

---

## 7. Presence and typing

Both ride on the **same channel** as the rows (`hive:<id[0:24]>`), configured at join
(`app.js:778-796`).

### 7.1 Presence

* Join with `config.presence = { key: myUid }` (the 22-char uid); `enabled: true`.
* Track: send the sealed presence envelope as presence metadata `{iv, ct}`:

```json
{
  "topic": "hive:9a1f2b3c4d5e6f708192a3b4",
  "event": "presence",
  "ref": "<ref>",
  "join_ref": "<join_ref>",
  "payload": { "type": "presence", "event": "track", "payload": { "iv": "<b64u>", "ct": "<b64u>" } }
}
```

(Literal from `mcp/realtime.mjs:224`.)

* Server sends `presence_state` (on join) and `presence_diff` (on changes). The state shape is
  `topic → key → [meta…]`; take the **last** meta per key (`app.js:784-787`).
* For each entry, unseal with AAD `"presence:" + server_id` and parse
  `{n, idle, st, cs?}`; then verify the signature (§5.8). Presence keys are the uid.
* Refresh: re-seal + re-track every **10 minutes** (`PRES_RESIGN`), accept payloads up to 40 min old
  (`PRES_FRESH`) (`app.js:678`). "Invisible" = untrack.
* `st` is the status string; `cs` is a custom status. `idle` is a bool.

### 7.2 Typing

* Broadcast on the same channel (`app.js:9630-9631`):

```json
{
  "topic": "hive:9a1f2b3c4d5e6f708192a3b4",
  "event": "broadcast",
  "payload": {
    "type": "broadcast",
    "event": "typing",
    "payload": { "iv": "<b64u>", "ct": "<b64u>" }
  }
}
```

* Throttle: at most one every 3 s (`app.js:9628`).
* Plaintext `{n, s, c}` (name, uid, channel id), sealed with AAD `"typing:" + server_id`.
* Receiving: ignore own uid, show for 5 s (`app.js:9616-9624`).
* `broadcast.self` is `false`, so the sender does not receive its own broadcast.

### 7.3 Read receipts ("ack")

Same channel, event `"ack"`, payload `{iv, ct}`, sealed with the server key and **AAD
`"ack:" + server_id`** (`app.js:13879`, `14168`, `14207`). Plaintext is either a read receipt
`{k:"read", s: uid, n: name, ids:[message ids], ts:[times]}` or a `{k:"want", s: uid}` request.
App handles `.on("broadcast", { event: "ack" }, …)` (`app.js:791`). Optional for an MVP.

### 7.4 Invite lobbies (for joining a protected server)

Lobby is a **separate realtime topic** `hive-lobby:<lobby room>` with
`postgres_changes` filter `room=eq.<lobby room>`. Join request and grant are sealed rows in that room
(§8 step 10).

---

## 8. Minimum viable client — numbered checklist, dependency order

Assumptions: Rust + `reqwest`, `tokio-tungstenite`, `serde_json`, `sha2`, `hkdf`, `aes-gcm`, `base64`,
`flate2`, `p256` (+ `ecdsa`), `pbkdf2`, `rand`. Effort: **S** ≤ ~4 h, **M** ≤ ~1 day, **L** ≥ 2 days.

| # | Step | What exactly | Effort |
|---|---|---|---|
| 1 | Transport + config | Hard-code/read `supabaseUrl`, `api_key`; a `GET /rest/v1/messages?room=eq.<x>&select=id&limit=1` smoke test with `apikey` header. Add the brake table (§1.6). | **S** |
| 2 | Encodings | base64url nopad (incl. hex), 32-zero-byte HKDF-SHA256, AES-256-GCM open/seal, raw-DEFLATE inflate (0x00 prefix), `canon()` JSON serializer for signatures. Unit-test `canon` against JS output. | **S** |
| 3 | Secret → server | `deriveServer(secret)`: id, metaRoom, `roomFor`, K0, kx, wt0. Verify against a known invite secret (the MCP test fixtures are usable as vectors). | **S** |
| 4 | Decrypt a row | Implement `layerOf(iv)` + `openRow`: pick key by layer, AES-GCM with AAD = room, JSON parse (or plaintext iv). Handle "locked" (no key). | **S** |
| 5 | Read + display a channel | `GET` history, limit 200 by `id.desc`, reverse; decrypt `k:"msg"` rows; ignore edits/deletes at first. **This is the first visible milestone.** | **M** |
| 6 | Settings log → channel list | Read metaRoom forward by id, decrypt events, collect `k:"channel"` rows, derive `roomFor(id)`; render names. Handle `rename-channel`/`topic`/`delete-channel`/`order` (ignore the rest). | **M** |
| 7 | Identity + signing (own messages) | Generate ECDSA P-256 + ECDH P-256 key pairs; `uid`; sign events with `canon(ev)+"|"+serverId+"|"+room`; clock offset from the HTTP `Date` header. | **M** |
| 8 | Send a message (unprotected) | Build `{k:"msg",t,n,es}`, sign, seal with K0 (iv = 16-char b64u), `POST /rest/v1/messages` with `Prefer: return=representation`; retry once with corrected clock on the ±1 min RLS refusal. | **M** |
| 9 | Realtime rows | `tokio-tungstenite` to `/realtime/v1/websocket?apikey=…&vsn=1.0.0`; `phx_join` with `hive:<id[0:24]>` + `postgres_changes` filter; 25 s heartbeat; decrypt INSERT payloads; reconnect + catch-up by `id.gt`. | **M** |
| 10 | Edits/deletes/reactions | Replay `edit`/`del`/`react` in id order; render edited/deleted/reactions. Send `react` with the same insert path as step 8. | **M** |
| 11 | Account login (optional) | `hive_kdf` → `hive_login` with PBKDF2-600k+HKDF `auth`; store 64-hex token; `hive_whoami` on boot; `28000` clears it. Only needed for cross-device sync. | **S–M** |
| 12 | Presence + typing (optional) | Track sealed `{iv,ct}` on the same channel; handle `presence_state`/`presence_diff`; broadcast `typing`. | **S–M** |
| 13 | **Join a protected server via invite link** | Parse `#i.<I>`, derive `open/key/lobby`; `hive_invite_open` (consumes a use!); unseal blob; post signed `{k:"join", inv, ek, name}` sealed with the lobby key; watch `hive-lobby:<room>`; receive `{k:"grant", u, epk, w}`, unwrap ECDH→HKDF→AES-GCM with ctx `pid`, extract the 32-byte secret; verify `sha256(proof) == pid`; then derive and save. Also replay the `protect`/`keys` events to learn `K_e`, versions and `prev` chains. | **L** |
| 14 | Send in a protected server | Build the write token for `curEpoch` (`wt0` or `HKDF(K_e,"hive/write/v2")`), seal with `iv="e<e>:"+nonce`, `POST /rpc/hive_post`; on `hive-stale`, re-read settings log, learn new key, retry once. | **M–L** |
| 15 | Verify + authorize (full parity) | Verify every signature/nonce/timestamp; replay governance (owner, roles, permission bits, channel overrides, bans/kicks/timeouts, private-channel keys, invites) as of each row id; drop what app.js drops. This is the bulk of `app.js` and is **not** needed for a functional client — only for a *safe/faithful* one in owned servers. | **L** (many days) |

**Critical path:** 1 → 2 → 3 → 4 → 5 → 6 → 8 → 9. Steps 1–5 get you **decrypting and displaying
messages from a secret link**; +6 gets the channel list; +8 sends; +9 goes live. That is the
realistic "weekend" scope. Step 13 (invite join) is the single hardest item and can be deferred by
starting on servers you can reach with a secret link.

---

## 9. Honest verdict

**Is a native Rust client a weekend job or a fantasy?** Neither extreme. It is a **weekend for a
useful read/send client, a week for invite-link + protected-server support, and weeks for full
fidelity**. Concretely:

* **The transport lies to you in a good way.** There is no auth server, no JWT, no OAuth, no GraphQL,
  no pagination tokens, no SDK to reverse-engineer. Data access is one table with six columns behind
  PostgREST, and realtime is one Phoenix channel family. The MCP server proves a ~5k-line dependency-
  free implementation covers everything including protected servers and joins. A read-only client is
  genuinely ~300–600 lines of Rust.
* **Crypto is standard and Rust-friendly.** HKDF-SHA256, AES-256-GCM, ECDSA/ECDH P-256, DEFLATE.
  Nothing exotic, no custom constructions. The only subtlety is the WebCrypto signature encoding
  (raw `r||s`, which `p256` uses too) and `canon()` JSON canonicalisation.
* **The real cost is product logic, not wire protocol.** `app.js` is 31k lines because it is an
  event-sourced chat system: every edit, reaction, kick, key rotation, role change and permission
  override is an event that must be replayed *with the rules in force at that row id*. A client that
  ignores that still works in simple servers, but in owned/protected servers it will display things
  the official app hides and will accept forged or stale events. Budget most of the effort there if
  you want parity.
* **Best MVP cut:** secret-link (unprotected) servers, history + decryption + sending + realtime,
  *without* account login, *without* protected servers, *without* signature verification. That is
  achievable in days and validates the whole architecture. Then layer signing (step 7), then invite
  join (step 13), then governance replay (step 15).
* **One gotcha that will bite early:** direct inserts are rejected if `created_at` is more than a
  minute off the server clock, so the clock-offset discipline (§6.2/§3.2) is part of the first send,
  not a polish item.

---

## Appendix A — literal constants cheat sheet

```
Project URL     https://kkdoytehcvnjefuibvdj.supabase.co
Publishable key sb_publishable_zKwERBdWl9svJE8craZRmQ_NaR1JXI_
REST base       {url}/rest/v1
Realtime        wss://{host}/realtime/v1/websocket?apikey={key}&vsn=1.0.0
Realtime topics hive:<serverId[0:24]>     (app: rows + presence + typing)
                hive-rows:<serverId>      (MCP: rows only)
                hive-lobby:<lobbyRoom>    (invite join)
pg filter       server=eq.<64hex>   (+ server=eq.<pid> for protected)
                room=eq.<64hex>     (lobby)
select list     id,server,room,iv,ct,created_at
history         order=id.desc&limit=200          (then reverse)
older           id=lt.<id>&order=id.desc&limit=200
forward         id=gt.<id>&order=id.asc&limit=1000
meta first      id=gt.0&order=id.asc&limit=1000
HKDF infos      hive/aes-gcm/v1  hive/server/v1  hive/meta/v1  hive/channel/v1/<chId>
                hive/server-proof/v2  hive/keys/v1  hive/write/v2/e0  hive/write/v2
                hive/knock/room/v1  hive/knock/write/v1
invite infos    hive/invite/open/v1  hive/invite/key/v1  hive/invite/revoke/v1
lobby infos     hive/lobby/room/v1  hive/lobby/key/v1  hive/lobby/write/v1
wrap            HKDF(ECDH(eph, ek), "hive/wrap/v1|<ctx>|<uid>") + AAD "hive/wrap|<ctx>|<uid>"
seal AAD        room64 | "presence:<serverId>" | "typing:<serverId>" | "ack:<serverId>" | "hive/invite/<id>" |
                "hive/wrap|<ctx>|<uid>" | "file:<path>" | "hive/vault/pw" | "hive/vault/rc"
iv prefixes     plaintext | <b64u> | e<n>:<b64u> | x:<b64u> | c<n>:<b64u> | c<n>.<kid>:<b64u>
constants       HISTORY=200  PAGE=1000  MAX_PAGES=30  CT_MAX=12000  TS_SKEW=10min
                MAX_LEN=2000  LONG_MAX=10000  WRAPS_PER_ROW=25  heartbeat=25s
account token   64 lowercase hex, sha256-stored, 90-day TTL, localStorage "hive-session"
```

## Appendix B — what a client can safely skip at first

* Account login (§2) — chat works with a local identity and secret links.
* Notes, friends directory, trusted accounts, storage/attachments, custom emoji, plugins.
* Bots/bot-config, role picker, polls, checklists, issues, threads, DMs, view-once, send-later,
  disappearing timers (the `exp` field can be ignored: rows still render).
* Presence/typing/acks — purely cosmetic.
* Signature verification and governance replay — but understand the trade-off in §9.

## Appendix C — known gaps / things to verify against a live project

1. Exact Realtime server framing can vary with Supabase version; `mcp/realtime.mjs` is written
   defensively (`record||new`, `type||eventType`) and `mcp/fake-realtime.mjs` shows the expected
   shapes. Test step 9 against the live project early.
2. Whether `Authorization: Bearer <publishable>` is strictly optional on a given PostgREST version:
   the MCP client omits it and works today, so start there.
3. The `hive-rows:`/`hive:` topic split is only a naming choice; both are plain Phoenix topics. If a
   server's rows seem missing, confirm the filter uses the right id (`id` vs `pid`).
4. Error `hint` values beyond `hive-stale` (e.g. `hive-expiry`) are only used for feature detection;
   see `hive-mcp.mjs:2737-2767`.
