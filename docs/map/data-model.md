# Hive — data model & database-side security

> Map of the Supabase backend of the Hive chat app.
>
> **Source of truth:** `upstream-hive/` read-only reference clone, commit `8c6cf8d`, branch `main`, 2026-12-10
> (`Add source-available licence (all rights reserved) and security policy (#20)`).
> **Files read:** all 16 SQL files — `setup.sql`, `setup-servers.sql`, `setup-accounts.sql`,
> `setup-accounts-v2.sql`, `setup-trusted.sql`, `setup-disappearing.sql`, `setup-viewonce.sql`,
> `setup-notes.sql`, `setup-friends.sql`, `setup-block.sql`, `setup-clear.sql`, `setup-flood-fix.sql`,
> `setup-hardening.sql`, `setup-reset.sql`, `setup-storage.sql`, `reset-everything.sql` — plus every
> point where `app.js` (31,537 lines) calls them.
>
> Nothing under `upstream-hive/` was modified; this file is a written map only.

---

## 0. TL;DR

- **One blind table does almost everything**: `public.messages` holds every chat event of every
  feature (messages, edits, reactions, settings, roles, invites, key events, read markers, friend
  requests, DMs, …) as ciphertext with opaque server/room ids. The public **anon key can only
  `SELECT` and `INSERT`** it: no update, no delete.
- **Every other table is deliberately unreachable with the public key**: RLS is on and there are
  *no policies and no grants*; only `SECURITY DEFINER` functions (granted `EXECUTE` to `anon`) can
  read/write them. This is most explicit for **`hive_notes`** (Notes to self), but holds for the
  account, server-registry, directory, trust, ticket and meta tables too.
- **Required files:** strictly only `setup.sql`. Everything else is a feature file. In practice the
  full app wants: `setup.sql` → … → `setup-trusted.sql` (see §9). `reset-everything.sql` is a
  destructive operator action, not a setup step.
- The "protected server" idea is a **database write gate**: rows for a server can only be added
  through `hive_post()`/`hive_post2()` with the server's current **write token** (a hash of a value
  derived from the current server key), so a kicked/banned member's old token stops working the
  moment the key version (`epoch`) changes.
- Ordering traps matter: **`setup-trusted.sql` must run last** (it replaces `hive_set`, `hive__put`,
  `hive_note_put`, `hive_dir_lookup`), `setup-flood-fix.sql` must run after `setup-hardening.sql`,
  and re-running `setup.sql`/`setup-hardening.sql`/`setup-accounts.sql` after later files silently
  undoes what the later files added (§10).

---

## 1. Shape of the backend

```
Browser (app.js, anon/publishable key)
  │
  ├─ PostgREST  ── SELECT / INSERT messages            (only public table)
  │             └─ RPC hive_*  ──────────────────────┐
  ├─ Realtime   ── postgres_changes on messages      │  SECURITY DEFINER
  └─ Storage    ── INSERT objects in "hive" /        │  functions (owner role)
                   "hive-big" buckets                │
                                                     ▼
                            ┌────────────────────────────────────────────┐
                            │ public.messages       (blind ciphertext)   │
                            │ hive_users/sessions/user_data              │
                            │ hive_notes                                 │
                            │ hive_directory / hive_dir_lookups          │
                            │ hive_servers / hive_invites                │
                            │ hive_meta (reset record)                   │
                            │ hive_trust_log / hive_upload_tickets       │
                            └────────────────────────────────────────────┘
                                   ▲
                                   │ storage.objects (only INSERT policies
                                   │ for anon; buckets are public-read)
```

Everything server-side is plain PostgreSQL: 15 setup files create tables + functions + policies +
grants; they are run by hand in the Supabase SQL editor. No Supabase Auth, no Edge Functions.

**Conventions used by every SQL file** (worth knowing when reading it):

- `SECURITY DEFINER` + `set search_path = ''` (every name schema-qualified), so callers cannot shadow
  objects and callers never touch tables directly.
- `revoke all … from public, anon, authenticated;` then `grant execute … to anon` — because Postgres
  and Supabase grant `EXECUTE` on new functions to `PUBLIC`/`anon`/`authenticated` by default.
- Input validation with readable exceptions, e.g. "This server isn't protected (or doesn't exist)."
- `pgcrypto` in the `extensions` schema for `digest`, `crypt`, `gen_salt`, `gen_random_bytes`.
- `create index if not exists`, `create table if not exists`, `create or replace function`,
  `drop policy if exists …; create policy …` — files are written to be re-runnable.
- PostgREST schema-cache reload: `notify pgrst, 'reload schema'` at the end of files that add
  functions (`setup-disappearing.sql`, `setup-viewonce.sql`, `setup-clear.sql`).

---

## 2. ER diagram

```mermaid
erDiagram
    hive_users ||--o{ hive_sessions : "user_id (cascade)"
    hive_users ||--o{ hive_user_data : "user_id (cascade)"
    hive_users ||--o{ hive_notes : "user_id (cascade)"
    hive_users ||--o| hive_directory : "user_id (cascade, shared PK)"
    hive_users ||--o{ hive_dir_lookups : "user_id (cascade)"
    hive_users ||--o{ hive_upload_tickets : "user_id (cascade)"
    hive_users ||--o{ hive_trust_log : "by_user (SET NULL)"
    hive_servers ||--o{ hive_invites : "server (cascade)"

    messages }o..|| hive_servers : "messages.server = hive_servers.id (hash, NO FK)"
    hive_upload_tickets ||..o{ storage_objects : "name starts with ticket (NO FK)"

    hive_users {
        uuid id PK
        text username UK
        text pass_hash
        text recovery_hash
        int failed_count
        timestamptz locked_until
        timestamptz created_at
        smallint kdf "(ALTER, v2)"
        boolean manager "(ALTER, trusted)"
        boolean trusted "(ALTER, trusted)"
        text trusted_by "(ALTER, trusted)"
        timestamptz trusted_at "(ALTER, trusted)"
    }
    hive_sessions {
        text token_hash PK
        uuid user_id FK
        timestamptz created_at
        timestamptz expires_at
    }
    hive_user_data {
        uuid user_id PK "also FK"
        text key PK
        jsonb value
        timestamptz updated_at
    }
    hive_notes {
        uuid user_id PK "also FK"
        uuid id PK
        jsonb body
        timestamptz created_at
        timestamptz updated_at
    }
    hive_directory {
        uuid user_id PK "also FK"
        jsonb card
        boolean open
        timestamptz updated_at
    }
    hive_dir_lookups {
        uuid user_id FK
        timestamptz at
    }
    hive_servers {
        text id PK "sha256(proof)"
        int epoch
        text write_hash
        text manage_hash
        text owner_hash
        text knock_room
        text knock_hash
        timestamptz rotated_at
        timestamptz deleted_at
        timestamptz created_at
    }
    hive_invites {
        text id PK "sha256(open token)"
        text server FK
        text blob_iv
        text blob_ct
        text lobby_room
        text lobby_hash
        text revoke_hash
        timestamptz expires_at
        int max_uses
        int uses
        boolean revoked
        timestamptz created_at
    }
    hive_meta {
        text key PK
        jsonb value
        timestamptz updated_at
    }
    hive_trust_log {
        bigint id PK
        timestamptz at
        uuid by_user FK
        text by_name
        text target
        boolean trusted
    }
    hive_upload_tickets {
        text ticket PK
        uuid user_id FK
        timestamptz created_at
        timestamptz expires_at
        timestamptz used_at
    }
    messages {
        bigint id PK
        text server
        text room
        text iv
        text ct
        timestamptz created_at
        timestamptz expires_at "(ALTER, disappearing)"
    }
    storage_objects {
        text bucket_id
        text name
        jsonb metadata
    }
```

Text fallback (same relationships):

```
hive_users 1─n hive_sessions            (FK user_id, on delete cascade)
hive_users 1─n hive_user_data           (FK user_id, on delete cascade, PK(user_id,key))
hive_users 1─n hive_notes               (FK user_id, on delete cascade, PK(user_id,id))
hive_users 1─1 hive_directory           (PK user_id, on delete cascade)
hive_users 1─n hive_dir_lookups         (FK user_id, on delete cascade)
hive_users 1─n hive_upload_tickets      (FK user_id, on delete cascade)
hive_users 1─n hive_trust_log           (FK by_user, on delete set null)
hive_servers 1─n hive_invites           (FK server, on delete cascade)
messages ─ ─ hive_servers.id           (hash only: messages.server = hive_servers.id for protected rows,
                                         or the legacy server id for older rows; no FK, no uniqueness)
storage.objects ─ ─ hive_upload_tickets (naming convention only: <64hex>/<ticket>-<name>)
hive_meta: standalone key/value (holds only 'reset')
```

---

## 3. Table catalog

Order below follows introduction order: base schema, then later ALTERs are marked where they land.

**Base schema vs later ALTERs at a glance** — tables are created whole by one file; only two tables
are altered afterwards:

| Table | Created by | Later ALTERs |
|---|---|---|
| `messages` | `setup.sql` | `+ expires_at timestamptz` (`setup-disappearing.sql`) |
| `hive_users` | `setup-accounts.sql` | `+ kdf smallint not null default 1` (`setup-accounts-v2.sql`); `+ manager boolean not null default false`, `+ trusted boolean not null default false`, `+ trusted_by text`, `+ trusted_at timestamptz` (`setup-trusted.sql`) |
| all others | one file each | none |

### 3.1 `public.messages` — the blind message store (`setup.sql`; ALTERed by `setup-disappearing.sql`)

The only table the public key can touch. Exactly one row per event/appended record, for every
server and every feature. Rows are append-only from the client's point of view (anon has no
UPDATE/DELETE); ordering is by `id` (database identity, used for paging and "what changed" replay),
not by `created_at`.

| Column | Type | Null | Default / constraint |
|---|---|---|---|
| `id` | `bigint` | not null | `generated always as identity`, **primary key** |
| `server` | `text` | not null | `check (server ~ '^[0-9a-f]{64}$')` |
| `room` | `text` | not null | `check (room ~ '^[0-9a-f]{64}$')` |
| `iv` | `text` | not null | `check (char_length(iv) between 8 and 32)` |
| `ct` | `text` | not null | `check (char_length(ct) between 1 and 12000)` — ~12 KB ciphertext cap (`app.js:46 CT_MAX`) |
| `created_at` | `timestamptz` | not null | `default now()`; after hardening clients cannot set it at all |
| `expires_at` | `timestamptz` | **null** | added by `setup-disappearing.sql` (`add column if not exists`) |

What a row represents:

- `server` is an opaque id derived from the server secret. Legacy (unprotected) servers use
  `HKDF(secret, "hive/server/v1")`; a **protected** server uses `pid = sha256(HKDF(secret,
  "hive/server-proof/v2"))`, so "protecting" a server changes the id of rows written after that
  event (old rows stay under the old id; the app subscribes to both ids — `app.js:779-781`).
- `room` is one room of that server: the settings/audit log (`HKDF "hive/meta/v1"`), a channel
  (`HKDF "hive/channel/v1/<channelId>"`), a thread (`…/thread/<threadId>`), the knock room
  (`HKDF "hive/knock/room/v1"`), an invite lobby (`HKDF "hive/lobby/room/v1"` over a random invite
  secret), or a DM inbox row (`HKDF(recipient ECDH pub, "hive/inbox/room/v1")`, `app.js:22722,
  23183`).
- `iv` is the AES-GCM IV, prefixed to say which key/layer sealed the row: no prefix = server key
  version 0; `e<n>:` = server key version `n`; `x:` = the key-events key; `c<n>:[channel]:` = a
  private channel's own key version; the literal `plaintext` = an unencrypted "Claude channel" row
  (`ct` is JSON then) — `app.js:51 PLAIN_IV`, `3947-3953 layerOf`.
- `ct` is the ciphertext (base64url) / JSON of one event. Message text, names, channel names and
  roles are all inside it; the database sees only sizes and ids.
- `expires_at` is the plain end-of-life time of a disappearing row (message and everything about
  it). `NULL` = kept forever. Deleted by `hive_sweep()`, or moved earlier by `hive_expire_early*`.
  Inbox rows (friend requests/DM notices) are inserted directly with an expiry of ~30 days
  (`app.js:23185-23196`), so those rows are created pre-expiring even though they are not chat
  messages.

Indexes:

| Index | Columns | Added by | Purpose |
|---|---|---|---|
| `messages_room_created_idx` | `(room, created_at desc)` | `setup.sql` | older reads + flood brake |
| `messages_server_created_idx` | `(server, created_at desc)` | `setup.sql` | older reads + flood brake |
| `messages_room_id_idx` | `(room, id)` | `setup-hardening.sql` | app pages by id / settings replay |
| `messages_server_id_idx` | `(server, id)` | `setup-hardening.sql` | tools reading a whole server |
| `messages_expires_at_idx` | `(expires_at) where expires_at is not null` | `setup-disappearing.sql` | the sweep |

Triggers:

| Trigger | Function | Timing | Added by |
|---|---|---|---|
| `hive_flood_brake` | `hive_flood_brake()` | `before insert for each row` | `setup-hardening.sql`, replaced by `setup-flood-fix.sql` |
| `hive_expiry_check` | `hive_expiry_check()` | `before insert or update of expires_at` | `setup-disappearing.sql` |

Realtime: `setup.sql` adds the table to `supabase_realtime` (guarded by
`exception when duplicate_object`), so apps get live INSERTs for a room and for a server id.

RLS/grants (details in §5): RLS on; `select` policy `"read messages"` (`using (true)`), insert policy
`"add messages"` (original: `created_at` within ±1 minute of `now()`; after `setup-servers.sql`:
same window **and** `hive__open(server)`, i.e. *not* a protected server). `anon` keeps
`SELECT`; `INSERT` is table-level in `setup.sql` but column-level
`(server, room, iv, ct)` after `setup-hardening.sql`, plus `(expires_at)` after
`setup-disappearing.sql`.

### 3.2 Accounts (`setup-accounts.sql`, extended by `setup-accounts-v2.sql` and `setup-trusted.sql`)

#### `public.hive_users` — one Hive account

| Column | Type | Null | Default / constraint |
|---|---|---|---|
| `id` | `uuid` | not null | **PK**, `default gen_random_uuid()` |
| `username` | `text` | not null | **unique**, `check (username ~ '^[a-z0-9_.-]{3,24}$')` |
| `pass_hash` | `text` | not null | bcrypt: v1 = password; v2 = browser-derived `auth` |
| `recovery_hash` | `text` | not null | bcrypt: v1 = server-made code; v2 = browser-derived `rc auth` |
| `failed_count` | `int` | not null | `default 0` |
| `locked_until` | `timestamptz` | **null** | lockout end |
| `created_at` | `timestamptz` | not null | `default now()` |
| `kdf` | `smallint` | not null | `default 1`; **ALTER by `setup-accounts-v2.sql`**; 1 = old (password sent), 2 = browser KDF |
| `manager` | `boolean` | not null | `default false`; **ALTER by `setup-trusted.sql`**; only the SQL editor sets it |
| `trusted` | `boolean` | not null | `default false`; ALTER by trusted |
| `trusted_by` | `text` | **null** | ALTER by trusted (manager username at the time) |
| `trusted_at` | `timestamptz` | **null** | ALTER by trusted |

Row = one account (username + password + one recovery code; no email, no Supabase Auth). Indexes:
PK + unique `username` only. RLS on, no policies, no grants.

#### `public.hive_sessions` — one signed-in session

| Column | Type | Null | Default / constraint |
|---|---|---|---|
| `token_hash` | `text` | not null | **PK** = sha256 hex of the session token (token never stored) |
| `user_id` | `uuid` | not null | FK `hive_users(id) on delete cascade` |
| `created_at` | `timestamptz` | not null | `default now()` |
| `expires_at` | `timestamptz` | not null | `default now() + interval '90 days'` |

Indexes: `hive_sessions_user_idx (user_id)`, `hive_sessions_expires_idx (expires_at)`.
Row = one device/browser session. Newest 20 per user are kept by `hive__new_token`.

#### `public.hive_user_data` — per-account synced blobs

| Column | Type | Null | Default / constraint |
|---|---|---|---|
| `user_id` | `uuid` | not null | FK `hive_users(id) on delete cascade` |
| `key` | `text` | not null | `check (key ~ '^[a-z0-9_-]{1,40}$')`; **PK** with `user_id` |
| `value` | `jsonb` | not null | sealed blob / small JSON |
| `updated_at` | `timestamptz` | not null | `default now()` |

PK `(user_id, key)`. Row = one account-level key: `vault` (wrapped vault key), `identity`,
`servers`, `settings`, `gif_favs`, `nicks`, `saved`, `social`, `read`, `hidden`, … (all sealed in the
browser where they are secret). Caps per account: 20 keys × 256 KB (normal), 60 × 1 MB (trusted).
`vault` can only be written by the password-checking functions (guard in v2).

### 3.3 Notes to self (`setup-notes.sql`)

#### `public.hive_notes` — one encrypted note

| Column | Type | Null | Default / constraint |
|---|---|---|---|
| `user_id` | `uuid` | not null | FK `hive_users(id) on delete cascade` |
| `id` | `uuid` | not null | browser-generated; **PK** with `user_id` |
| `body` | `jsonb` | not null | `{iv, ct}` — AES-GCM sealed in the browser; DB never sees text |
| `created_at` | `timestamptz` | not null | `default now()` |
| `updated_at` | `timestamptz` | not null | `default now()` |

PK `(user_id, id)`; index `hive_notes_user_time_idx (user_id, created_at desc)`.
Row = one note (normal notes keyed by the vault key, hidden notes by a separate password key; in
the DB both look identical: `{iv, ct}` only). **This is the deliberately unreachable table**: RLS on,
no policies, `revoke all … from public, anon, authenticated`; the only public way in is the four
`hive_note*` RPCs (plus internal `hive__check_note`). Read path in app: `app.js:23733-23736`, calls at
`23849, 23879, 23908, 24019`.

### 3.4 Username directory / friends (`setup-friends.sql`)

#### `public.hive_directory` — one published card per account

| Column | Type | Null | Default / constraint |
|---|---|---|---|
| `user_id` | `uuid` | not null | **PK**, FK `hive_users(id) on delete cascade` |
| `card` | `jsonb` | not null | `check (jsonb_typeof(card) = 'object' and octet_length(card::text) <= 2048)` — `{v,u,uid,pk,ek,ts,sig}` |
| `open` | `boolean` | not null | `default true` — takes friend requests from people who only know the username |
| `updated_at` | `timestamptz` | not null | `default now()` |

Row = an account's public keys + signature so someone can add them by username. The DB cannot verify
the P-256 signature (the app does, `app.js:23512-23520`); the operator could substitute a card.

#### `public.hive_dir_lookups` — lookup rate-limit ledger

| Column | Type | Null | Default / constraint |
|---|---|---|---|
| `user_id` | `uuid` | not null | FK `hive_users(id) on delete cascade` |
| `at` | `timestamptz` | not null | `default now()` |

No PK; index `hive_dir_lookups_user_idx (user_id, at)`. Row = "account X looked a name up at time
T" (the name asked is not stored). Rows older than 1 day are pruned on each lookup.

### 3.5 Protected servers (`setup-servers.sql`)

Two tables, both unreachable by the public key; all access through functions.

#### `public.hive_servers` — one protected server

| Column | Type | Null | Default / constraint |
|---|---|---|---|
| `id` | `text` | not null | **PK**, `check (id ~ '^[0-9a-f]{64}$')` = `sha256(proof)` |
| `epoch` | `int` | not null | `default 0`, `check (epoch >= 0)` — current server-key version |
| `write_hash` | `text` | not null | `check ^[0-9a-f]{64}$` — sha256 of the current write token |
| `manage_hash` | `text` | not null | sha256 of the moderator token |
| `owner_hash` | `text` | not null | sha256 of the owner token |
| `knock_room` | `text` | not null | sha256-shaped room id for "I lost the key" requests |
| `knock_hash` | `text` | not null | sha256 of the knock token |
| `rotated_at` | `timestamptz` | not null | `default now()` |
| `deleted_at` | `timestamptz` | **null** | tombstone; the row stays so the id can never be re-registered |
| `created_at` | `timestamptz` | not null | `default now()` |

Row = registration + the hashes that gate writes and moderation for one server. No index beyond PK
(lookups are by PK). The DB never sees the secret, a key or a token in the clear — only hashes.

#### `public.hive_invites` — one invite

| Column | Type | Null | Default / constraint |
|---|---|---|---|
| `id` | `text` | not null | **PK**, `check ^[0-9a-f]{64}$` = `sha256(open token)` |
| `server` | `text` | not null | FK `hive_servers(id) on delete cascade` |
| `blob_iv` | `text` | not null | `check (char_length(blob_iv) between 8 and 32)` |
| `blob_ct` | `text` | not null | `check (char_length(blob_ct) between 1 and 4000)` — encrypted invite blob `{pid,g,n,o,[ch]}` |
| `lobby_room` | `text` | not null | `check ^[0-9a-f]{64}$` |
| `lobby_hash` | `text` | not null | sha256 of the lobby token |
| `revoke_hash` | `text` | not null | sha256 of the revoke token |
| `expires_at` | `timestamptz` | **null** | NULL = never |
| `max_uses` | `int` | **null** | `check (max_uses is null or max_uses between 1 and 1000)`; NULL = no limit |
| `uses` | `int` | not null | `default 0` |
| `revoked` | `boolean` | not null | `default false` |
| `created_at` | `timestamptz` | not null | `default now()` |

Indexes: `hive_invites_server_idx (server)`, `hive_invites_lobby_idx (lobby_room)`.
Row = one invite link's database-side state; the link itself (label, who made it) lives in the
encrypted settings log. `hive_invite_open` counts a use; `hive_invite_list` exposes usage state.

### 3.6 Reset counter (`setup-reset.sql`)

#### `public.hive_meta` — global key/value facts

| Column | Type | Null | Default / constraint |
|---|---|---|---|
| `key` | `text` | not null | **PK**, `check (key ~ '^[a-z0-9_-]{1,40}$')` |
| `value` | `jsonb` | not null | |
| `updated_at` | `timestamptz` | not null | `default now()` |

One row `reset = {"epoch":N,"at":…,"note":…,"scope":"all"}` inserted with `on conflict do nothing`
(never overwritten by re-running `setup-reset.sql`). The app asks `hive_reset_info()` on every start
(`app.js:30542`) and wipes local account/server state when the epoch it remembers is lower.

### 3.7 Trust & upload tickets (`setup-trusted.sql`)

#### `public.hive_trust_log` — audit of trust changes

| Column | Type | Null | Default / constraint |
|---|---|---|---|
| `id` | `bigint` | not null | `generated always as identity`, **PK** |
| `at` | `timestamptz` | not null | `default now()` |
| `by_user` | `uuid` | **null** | FK `hive_users(id) on delete set null` |
| `by_name` | `text` | not null | manager's username at the time |
| `target` | `text` | not null | target username at the time |
| `trusted` | `boolean` | not null | on/off |

Index `hive_trust_log_by_idx (by_user, at)`. Row = one trust toggle. Rows older than 1 year are
pruned inside `hive_mgr_set_trusted`. Note `on delete set null` + `reset-everything.sql` not
deleting this table means usernames survive a reset (§10.6).

#### `public.hive_upload_tickets` — one-time ticket for the big-file bucket

| Column | Type | Null | Default / constraint |
|---|---|---|---|
| `ticket` | `text` | not null | **PK**, `check (ticket ~ '^[0-9a-f]{32}$')` (128-bit) |
| `user_id` | `uuid` | not null | FK `hive_users(id) on delete cascade` |
| `created_at` | `timestamptz` | not null | `default now()` |
| `expires_at` | `timestamptz` | not null | `default now() + interval '30 minutes'` |
| `used_at` | `timestamptz` | **null** | set by the storage policy check on successful upload |

Index `hive_upload_tickets_user_idx (user_id, created_at)`. Row = one ticket; tickets older than
2 days are pruned when a new one is issued.

---

## 4. Functions / RPC catalog

PostgREST exposes `public.*` functions as `POST /rest/v1/rpc/<name>`; the app calls them via
`sb.rpc(name, args)` wrapped in small helpers (`accountRpc`, `serverRpc`, `disRpc`, `voRpc`,
`blockRpc`, `friendRpc`; `app.js:1333, 3850, 18958, 22924, 23488`). All app-called functions are
`grant execute … to anon`. Internal `hive__*` helpers are **not** callable by the public key.

### 4.1 Protected servers, write gate, invites — `setup-servers.sql`

| Function (args) | Returns | Enforces / does | App call site |
|---|---|---|---|
| `hive_post(p_server, p_room, p_iv, p_ct, p_token text)` | `json {id, created_at}` | **The write gate.** Accepts `p_token` if its sha256 equals `write_hash` (any room), or `knock_hash` **and** `p_room = knock_room`, or an invite's `lobby_hash` **and** that invite's lobby_room while not revoked/not expired. Refuses unknown/deleted servers. Inserts as owner (RLS bypassed) but flood trigger still fires; realtime sees it. `hint='hive-stale'` on token mismatch. | `app.js:4088` (`postRow`) |
| `hive_server_info(p_server)` | `json {registered, epoch, deleted}` or `{registered:false}` | Public probing of a server id; also the app's setup probe. | `app.js:3874, 4682, 22941` |
| `hive_server_register(p_proof, p_epoch int, p_write_hash, p_manage_hash, p_owner_hash, p_knock_room, p_knock_hash)` | `json {id, epoch}` | Turns a server into a protected server. Checks all inputs are 64-hex, `p_epoch ∈ {0,1}`, id = sha256(proof), first registration wins, identical retry by same owner+write hash is idempotent, max **500 new protected servers/hour**. | `app.js:2585, 4319, 22895, 23586` |
| `hive_server_rotate(p_server, p_auth, p_epoch int, p_write_hash, p_manage_hash)` | `json {epoch}` | New server key: manage **or** owner token; `p_epoch` must be exactly `epoch+1` (optimistic concurrency, `hint='hive-epoch'`); replaces write+manage hashes and `rotated_at`. Old write token dies immediately. | `app.js:4288` |
| `hive_server_set_manage(p_server, p_auth, p_manage_hash)` | `json {ok:true}` | New manage token without a key change; manage or owner. **Not called by app.js** (only demo, `app.js:5020`) — dead API surface. | — |
| `hive_server_set_owner(p_server, p_owner, p_owner_hash)` | `json {ok:true}` | Ownership transfer: current owner token required. | `app.js:4900, 4918, 22940` |
| `hive_server_delete(p_server, p_owner)` | `json {deleted:int}` | Owner token: deletes all `messages` rows with `server = id` and all invites, sets `deleted_at`. Files and old-id rows stay. | `app.js:7153` |
| `hive_messages_delete(p_server, p_auth, p_ids bigint[])` | `json {deleted:int}` | Manage/owner token; ≤500 ids; only rows of that server; real deletes. | `app.js:4889` |
| `hive_invite_create(p_server, p_token, p_id, p_iv, p_ct, p_lobby_room, p_lobby_hash, p_revoke_hash, p_expires_in int, p_max_uses int)` | `json {id, expires_at}` | Write token required. iv 8–32, ct 1–4000, expiry 60 s–30 days or NULL, uses 1–1000 or NULL, max **500 open invites per server**, duplicate id refused. | `app.js:4366` |
| `hive_invite_open(p_token)` | `json {server, iv, ct}` | Anyone (the invite link's open token). Refuses unknown/revoked/expired/used-up; increments `uses`; returns the encrypted blob. | `app.js:4705` |
| `hive_invite_revoke(p_id, p_auth)` | `json {ok:true}` | Invite's revoke token, or server manage/owner token. | `app.js:4376` |
| `hive_invite_list(p_server, p_token)` | `json[{id, uses, max_uses, expires_at, revoked, created_at}]` | Write token; newest first, ≤500. | `app.js:6798` |

Internal helpers (not granted): `hive__h(text)→text` (sha256 hex), `hive__hex64(text,text)→void`,
`hive__server(text)→hive_servers` (row lock `for update`, refuses deleted),
`hive__may_manage(hive_servers,text)→boolean` (manage hash or owner hash).
`hive__open(text)→boolean` is security-definer and **is** granted to anon/authenticated because the
`messages` insert policy calls it as the inserting role.

### 4.2 Blocking helper — `setup-block.sql`

| Function | Returns | Enforces / does | App call |
|---|---|---|---|
| `hive_server_set_tokens(p_server, p_owner, p_write_hash, p_manage_hash, p_owner_hash, p_knock_hash)` | `json {epoch}` | Owner token only. Replaces **all four** token hashes in one step, increments `epoch`, `rotated_at`, revokes all open invites. Used to lock a 1-on-1 DM while blocking (tokens become random values only the blocker's devices know). Without this file the app falls back to `hive_server_set_owner` + `hive_server_rotate` (leaves knock room and invites open). | `app.js:22937` |

### 4.3 Disappearing messages — `setup-disappearing.sql`

| Function | Returns | Enforces / does | App call |
|---|---|---|---|
| `hive_sweep()` | `json {deleted, more}` | Deletes ≤1000 expired rows, oldest expiry first, `for update skip locked`; anyone may call (only removes rows already past `expires_at`). | `app.js:18989`; app calls on start (+4 s) and every 10 min (`app.js:18979-18997`), forces an extra sweep after view-once early expiry |
| `hive_post2(p_server, p_room, p_iv, p_ct, p_token, p_expires_at timestamptz default null)` | `json {id, created_at}` | `hive_post()` (same token checks, same flood brake) + optional expiry; expiry must be in the future and ≤30 days +5 min ahead (`hint='hive-expiry'`). Needs `setup-servers.sql`. | `app.js:4088` |
| `hive_expiry_check()` (trigger) | `trigger` | Rejects an insert/update to `expires_at` that is not in the future or >30 days 5 min ahead; NUL expiries pass. Trigger rather than CHECK so a restored backup with old expired rows still loads. | via inserts |

### 4.4 View-once early expiry — `setup-viewonce.sql`

Both only ever **move an existing expiry earlier**, never later, never onto a row without
`expires_at`, never into the past (min `now()+1 s`), max 200 ids/call.

| Function | Returns | Enforces / does | App call |
|---|---|---|---|
| `hive_expire_early(p_ids bigint[], p_until timestamptz)` | `json {updated}` | Rows of **unprotected** servers only (`hive__open(server)`); no token (accepted risk: anyone with the public key can retire a disappearing row early). | `app.js:19876` |
| `hive_expire_early_p(p_server, p_token, p_ids bigint[], p_until timestamptz)` | `json {updated}` | Rows of one protected server, with that server's **write token**; token mismatch `hint='hive-stale'`. | `app.js:19875` |

### 4.5 Clearing a channel — `setup-clear.sql`

| Function | Returns | Enforces / does | App call |
|---|---|---|---|
| `hive_channel_clear(p_server, p_auth, p_rooms text[], p_upto bigint)` | `json {deleted, more}` | Protected servers only; manage **or** owner token; ≤200 rooms, all 64-hex; deletes that server's rows in those rooms with `id ≤ p_upto`, ≤5000/call (`more=true` → call again). Only deletes real rows; never deletes files, the clear event itself, or rows under the server's old id. | `app.js:25121` (loop up to 40 calls per 200-room batch) |

### 4.6 Accounts v1 — `setup-accounts.sql` (still needed)

| Function | Returns | Enforces / does | App call |
|---|---|---|---|
| `hive_signup(p_username, p_password)` | `json {token, recovery_code, username}` | Username regex; password 8–72 bytes; max **200 signups/hour**; server generates recovery code (16 × 4 chars); bcrypt(10) both; returns session token. **Not called by this `app.js`** (only the demo, `app.js:1473`); kept for older app versions / already-created v1 accounts. | — |
| `hive_login(p_username, p_password)` | `json {token, username}` or `{error}` | Lockout aware; `for update`; constant-ish time for unknown users; 10th consecutive failure → 15 min lock (`failed_count`, `locked_until`). Used by both v1 and v2 (v2 sends derived `auth` as password). | `app.js:2021, 2027` |
| `hive_recover(p_username, p_code, p_new_password)` | `json {token, recovery_code, username}` or `{error}` | v1 recovery: checks code, sets new password, issues new recovery code, deletes every session, returns a fresh one. | `app.js:2044` (kdf = 1 accounts) |
| `hive_change_password(p_token, p_old, p_new)` | `json {ok:true}` or `{error}` | Keeps this session, deletes the others. **Not called by this `app.js`** (demo only, `app.js:1503`); v2 password change goes through `hive_change_auth` / `hive_upgrade_kdf`. | — |
| `hive_logout(p_token)` | `void` | Deletes the session row (wrong shape silently ignored). | `app.js:1900, 24685` |
| `hive_whoami(p_token)` | `json {username}` / `null` | Session token → account name, null when unknown/expired. | `app.js:1869` |
| `hive_get(p_token, p_key)` | `jsonb` | One stored key of this account; key regex. | many: `1733, 1828, 1877, 2184, 8891, 10026, 22319, 22829` |
| `hive_set(p_token, p_key, p_value jsonb)` | `void` | One stored key; key regex, non-null, ≤256 KB, new key only if <20 keys. **Superseded twice** (see below). | many: `1738, 1861, 2222, 8898, 10034, 15580, 22336, 22835, 23926` |

Internal helpers: `hive__new_code()`, `hive__norm_code(text)`, `hive__check_password(text)`,
`hive__new_token(uuid)` (creates 90-day session, prunes expired, keeps newest 20),
`hive__session_user(text)→uuid|null`, `hive__need_user(text)→uuid` (raises SQLSTATE 28000 →
app signs out), `hive__locked_msg(timestamptz)`, `hive__fail(uuid,text)` (increments, locks at 10).

### 4.7 Accounts v2 (browser-side KDF) — `setup-accounts-v2.sql`

| Function | Returns | Enforces / does | App call |
|---|---|---|---|
| `hive_kdf(p_username)` | `int` 1 or 2 | Which sign-in scheme an account uses; unknown usernames return 2 (same as a new account). Called before login/recover. | `app.js:2019, 2042, 2061` |
| `hive_signup_v2(p_username, p_auth, p_rc_auth, p_vault jsonb default null)` | `json {token, username}` | Like v1 but stores bcrypt(auth)/bcrypt(rc auth), `kdf=2`, and the wrapped vault in the same transaction; 200/hour cap. | `app.js:2038` |
| `hive_upgrade_kdf(p_token, p_old_password, p_auth, p_rc_auth, p_vault jsonb default null)` | `json {ok:true}` | Moves a v1 account to v2 after a normal v1 login: re-checks old password, replaces both hashes, `kdf=2`, stores vault. | `app.js:1922, 2066` |
| `hive_recover_vault(p_username, p_rc_auth)` | `json {vault}` or `{error}` | Recovery step 1: checks rc auth like a password (failed tries count, lockout), returns the wrapped vault; changes no hashes (only resets the failed-try counter on success). | `app.js:2050` |
| `hive_recover_v2(p_username, p_rc_auth, p_new_auth, p_new_rc_auth, p_vault jsonb default null)` | `json {token, username}` or `{error}` | Step 2: verifies rc auth, replaces hashes, stores re-wrapped vault, signs out all sessions, returns a new token. | `app.js:2055` |
| `hive_change_auth(p_token, p_old_auth, p_new_auth, p_vault jsonb default null)` | `json {ok:true}` or `{error}` | v2 password change (keeps this session), stores re-wrapped vault. | `app.js:2075` |
| `hive_set(...)` **replacement** | `void` | Same as v1 `hive_set` + **vault guard**: key `vault` refused here (only the four password-checking functions may write it), so a stolen session token cannot overwrite/wipe the vault. | same call sites |

Internal helpers: `hive__check_auth(text)` (must be 64 lowercase hex → else "reload the page"),
`hive__check_vault(jsonb)` (object, ≤8192 bytes, or null = leave alone),
`hive__put(uuid,text,jsonb)` (writes one user-data key, 20 keys × 256 KB; trusted-aware later).
The v2 design means **the database never sees the password or the recovery code**: the browser
derives `auth` and the `vault` key with PBKDF2-SHA256 (600 000 rounds) + HKDF.

### 4.8 Notes to self — `setup-notes.sql`

All take a session token; `user_id` always comes from the token, never the caller.

| Function | Returns | Enforces / does | App call |
|---|---|---|---|
| `hive_notes_list(p_token, p_before timestamptz default null, p_limit int default 200)` | `jsonb [{id, b:{iv,ct}, at, up}]` | Newest first, `limit` clamped 1–500, pages by `created_at`. | `app.js:23849` |
| `hive_note_put(p_token, p_id uuid, p_body jsonb)` | `jsonb {at, up}` | `hive__check_note`: exactly `{iv, ct}`, base64url, iv ≤32, total ≤64 KB; total notes cap 10 000, 60 new notes/minute (edited notes don't count against the caps). Upsert by `(user_id,id)`, browser-made id makes retries idempotent. | `app.js:23879, 24008` |
| `hive_note_del(p_token, p_ids uuid[])` | `int` | Deletes only this account's ids, ≤1000/call. | `app.js:23908, 24019` |
| `hive_notes_count(p_token)` | `int` | Count for this account. **Not called by app.js** (only the demo, `app.js:1620`); the app pages instead. | — |

### 4.9 Username directory — `setup-friends.sql`

| Function | Returns | Enforces / does | App call |
|---|---|---|---|
| `hive_dir_publish(p_token, p_card jsonb, p_open boolean)` | `json {ok:true}` | Card ≤2048 bytes, must be an object whose `u` equals the caller's username, `uid`/`pk`/`ek`/`sig` shapes checked; **2-second publish debounce**; upsert. | `app.js:23508` |
| `hive_dir_unpublish(p_token)` | `json {ok:true}` | Deletes the caller's card. **Not called by app.js** (only demo, `app.js:23561`) — dead API surface. | — |
| `hive_dir_lookup(p_token, p_username)` | `jsonb` card or `null` | Signed-in only; **30 lookups/10 min and 200/day per account** (advisory lock, ledger pruned >1 day); only `open` accounts; unknown and closed return the same `null`; miss still counts (insert before select, returns null rather than raising). | `app.js:23528` |

### 4.10 Trusted accounts, managers, big-file tickets — `setup-trusted.sql`

This file **replaces** four functions from earlier files: `hive_set`, `hive__put`,
`hive_note_put`, `hive_dir_lookup` (trusted-aware limits). See §10 for the re-run trap.

| Function | Returns | Enforces / does | App call |
|---|---|---|---|
| `hive_my_flags(p_token)` | `json {manager, trusted}` or `null` | Effective flags; `trusted` is `trusted or manager` (managers are always trusted); `null` when session unknown/expired. App treats a missing function as "normal limits" (`app.js:1368`). | `app.js:1365` |
| `hive_mgr_users(p_token, p_query)` | `json[{username,trusted,manager,by,at}]` | **Manager only** (`hive__need_manager`, SQLSTATE 42501). Empty query lists every trusted account + manager; otherwise usernames beginning with `p_query`; ≤200. | `app.js:1396` |
| `hive_mgr_set_trusted(p_token, p_username, p_on boolean)` | `json {username, trusted}` | Manager only; `for update` on target; cannot trust a manager (they already are); max **200 changes per manager per hour**; updates `trusted/trusted_by/trusted_at`, writes `hive_trust_log`, prunes log >1 year. | `app.js:1412` |
| `hive_big_ticket(p_token)` | `json {ticket, max}` | Signed-in and trusted/manager only (`42501`). Random 128-bit ticket, 30 min; caps: **60/hour**, **400/day**, **2 GB/day** of actually uploaded big files (sums `storage.objects.metadata->>'size'` joined to used tickets of the last day, assumes 50 MB if metadata missing); prunes tickets >2 days. Returns bucket's `file_size_limit` as `max` (app ignores it). | `app.js:1373` (`bigPath`) |
| `hive__big_ok(p_name)` | `boolean` | The **storage insert policy** for `hive-big`. Name must match `^[0-9a-f]{64}/[0-9a-f]{32}-[A-Za-z0-9_-]{4,31}$`; ticket exists, unused, unexpired, account still trusted, and no object already starts with `ticket-` (one file per ticket). Marks `used_at` (rolls back with a failed upload). Granted to anon **and** authenticated (policy runs as the uploader). | storage policy |
| `hive__put` / `hive_set` / `hive_note_put` / `hive_dir_lookup` replacements | as above | Normal vs trusted limits: settings 20 × 256 KB ↔ 60 × 1 MB; notes 10 000/60 per min ↔ 100 000/300 per min; lookups 30/10 min + 200/day ↔ 150/10 min + 1000/day. `hive_set` keeps the vault guard and delegates to `hive__put`. | same call sites |

Internal helpers: `hive__trusted(uuid)`, `hive__lim(uuid, normal bigint, trusted bigint)`,
`hive__need_manager(text)`.

### 4.11 Reset status — `setup-reset.sql`

| Function | Returns | Enforces / does | App call |
|---|---|---|---|
| `hive_reset_info()` | `json {epoch, at, note, scope}` | Reads `hive_meta['reset']`; returns `{epoch:0, at:null, note:null, scope:"all"}` when no row. Granted to anon. | `app.js:30542` (5 s timeout, failure = carry on) |

### 4.12 Trigger functions

| Function | File | Notes |
|---|---|---|
| `hive_flood_brake()` | `setup-hardening.sql`, **replaced** by `setup-flood-fix.sql` | Flood brake, details in §7. |
| `hive_expiry_check()` | `setup-disappearing.sql` | Expiry window validation (see 4.3). |

---

## 5. Row Level Security, policies, grants

### 5.1 Table matrix

| Table | RLS | Policies | `anon` grants | Reachable with public key? | Introduced by |
|---|---|---|---|---|---|
| `messages` | **on** | `"read messages"` SELECT `using (true)`; `"add messages"` INSERT with check (±1 min, then AND `hive__open(server)`) | `SELECT`; column-level `INSERT (server, room, iv, ct[, expires_at])` | **YES** — read all rows, insert only | `setup.sql` (+hardening/servers/disappearing) |
| `hive_users` | on | none | none (revoked) | no | `setup-accounts.sql` |
| `hive_sessions` | on | none | none | no | `setup-accounts.sql` |
| `hive_user_data` | on | none | none | no | `setup-accounts.sql` |
| `hive_notes` | on | none | none | **no — deliberately unreachable** | `setup-notes.sql` |
| `hive_directory` | on | none | none | no | `setup-friends.sql` |
| `hive_dir_lookups` | on | none | none | no | `setup-friends.sql` |
| `hive_servers` | on | none | none | no | `setup-servers.sql` |
| `hive_invites` | on | none | none | no | `setup-servers.sql` |
| `hive_meta` | on | none | none | no (only through `hive_reset_info()`, which reads one key) | `setup-reset.sql` |
| `hive_trust_log` | on | none | none | no | `setup-trusted.sql` |
| `hive_upload_tickets` | on | none | none | no | `setup-trusted.sql` |
| `storage.objects` | (Supabase-managed) | `"hive upload"` INSERT check bucket+64-hex first folder; `"hive big upload"` INSERT check bucket+`hive__big_ok(name)` | insert only | upload only; read via public bucket URL; **no list/update/delete** | `setup-storage.sql`, `setup-trusted.sql` |

Every non-public table is wrapped with exactly:
`alter table … enable row level security; revoke all on table … from public, anon, authenticated;`
with no `create policy` at all — "RLS on, zero policies, zero grants". A request with the anon key
gets `permission denied` (not an empty result), and the `authenticated` role is equally excluded.

### 5.2 `messages` policies in detail

- `"read messages"` — `for select to anon using (true)`: deliberately, the public key can dump the
  whole table. Ciphertext without the per-server secret is useless, but the metadata (ids, sizes,
  timing) is visible.
- `"add messages"` — `for insert to anon with check (...)`:
  - `setup.sql`: `created_at between now() - interval '1 minute' and now() + interval '1 minute'`.
    This lets a client choose a timestamp (bounded).
  - `setup-hardening.sql` then removes the ability to choose it (`revoke insert` +
    column-level grant), making the check always true; the policy text is left in place.
  - `setup-servers.sql` **replaces** the policy with the same window **and** `public.hive__open(server)`:
    rows for a registered protected server can only be inserted by `hive_post` (a security definer
    function, running as the table owner, so RLS/insert policy does not apply to it — the flood
    brake trigger still does).
- No UPDATE/DELETE policy exists and no UPDATE/DELETE grant is given: rows are append-only for the
  public key; real deletion only through definer functions (`hive_sweep`, `hive_messages_delete`,
  `hive_channel_clear`, `hive_expire_early*`, `hive_server_delete`).

### 5.3 Why RLS alone is not the whole story

- Grants are explicit on purpose because Supabase/Postgres default privileges include broad
  `EXECUTE` on functions and table grants are commonly permissive; every file revokes first.
- `hive__open(text)` and `hive__big_ok(text)` are the two helper functions granted to
  `anon`/`authenticated`, because policies execute as the caller.
- Security-definer functions run as the (database-owner) role, so they bypass RLS — that is the
  intended access path for all privileged tables.
- The app only ever reads `messages` directly (`sb.from("messages")`, `app.js:802, 818`; realtime
  subscription `777-781`), plus Storage objects. It never selects from `hive_*` tables.

---

## 6. Storage buckets & the big-file ticket

Two Supabase Storage buckets, both created from SQL against `storage.buckets` (the SQL editor role
can do that; anon cannot).

| Bucket | `public` | `file_size_limit` | Created by | Upload policy |
|---|---|---|---|---|
| `hive` | `true` | `10485760` (10 MB) | `setup-storage.sql` | `"hive upload"`: `for insert to anon with check (bucket_id='hive' and (storage.foldername(name))[1] ~ '^[0-9a-f]{64}$')` |
| `hive-big` | `true` | `52428800` (50 MB; the Free plan's max — comments say raise on Pro) | `setup-trusted.sql` | `"hive big upload"`: `for insert to anon with check (bucket_id='hive-big' and public.hive__big_ok(name))` |

- **Public bucket** (`public=true`) = anyone with the object URL can `GET` it. Encrypted-channel
  files are ciphertext (encrypted in the browser under the server/channel key); files in an open
  "Claude channel" are stored as-is. The DB/SQL cannot delete Storage objects (Supabase restriction
  called out in the setup files and `reset-everything.sql`); operator must empty buckets by hand.
- **Only INSERT** is granted; no list, no overwrite (`upsert:false` in the app), no update, no
  delete. App paths: message attachments `"<server id>/<random>"` (`app.js:9892`), notes
  `"<random 64-hex>/<random>"` (`23805`), big files `"<folder>/<ticket>-<random>"` (`bigPath`,
  `app.js:1371-1376, 9892, 23805`).

**Big-file ticket mechanism (end to end):**

1. Trusted account asks `hive_big_ticket(p_token)`. Function checks session + trusted flag, then
   per-account caps (60 tickets/hour, 400/day, 2 GB/day of used uploads), inserts
   `hive_upload_tickets` row `{ticket: 32 hex, user_id, created_at, expires_at = now()+30 min}`,
   returns `{ticket, max}`.
2. App builds `path = "<64-hex folder>/<ticket>-<random>"` (`bigPath`, `app.js:1371-1376`) and uploads
   bytes (already encrypted, unless a plain channel) to `hive-big` with the anon key.
3. Supabase evaluates the insert policy as the uploading role → calls `hive__big_ok(name)`
   (security definer). It re-validates the name shape, looks the ticket up `for update`, requires
   unused + unexpired + account still trusted, refuses a second object for the same ticket, marks
   `used_at`, returns true.
4. A failed upload rolls the `used_at` back (same transaction as the policy check).
5. The app records `{p: path, b: 1}` in the encrypted message/note payload so the owner can find and
   decrypt it later. Files of deleted messages/servers remain in the bucket by design.

**Quota accounting caveat:** 2 GB/day is computed from `storage.objects.metadata->>'size'` of
objects whose name starts with a used ticket of that user. If Supabase doesn't populate size, the
function counts 50 MB per file (conservative).

---

## 7. Rate limits & quotas enforced in SQL

| Limit | Value | Scope | Enforced by | Notes / error |
|---|---|---|---|---|
| Message flood (per server) | 60 rows / 10 s | one `server` id | `hive_flood_brake()` trigger (BEFORE INSERT), per-server advisory xact lock | `P0001`, hint `Hive flood brake (setup-hardening.sql)`; counts rows in the same statement |
| Message flood (per room) | 60 rows / 10 s **per (server, room)** after `setup-flood-fix.sql` (before: per room id alone — vulnerable) | one room | same trigger | fix prevents junk under foreign server ids from freezing a channel/inbox (audit finding H4) |
| Row timestamp | ±1 min window (setup.sql) → no client control at all (hardening) | `messages.created_at` | insert policy + column grants | direct requests naming `created_at`/`id` fail `permission denied` |
| Ciphertext size | `ct` 1–12 000 chars; `iv` 8–32 chars | each message row | CHECK constraints | app compresses long message JSON (deflate) before hitting this (`app.js:46, 4094-4102`) |
| Message id bounds | ≤500 ids per `hive_messages_delete`; ≤200 ids per `hive_expire_early*`; ≤200 rooms and ≤5000 rows/call per `hive_channel_clear`; ≤1000 rows per `hive_sweep` | per call | function checks / LIMIT | defensive bulk caps |
| New accounts | 200 per hour (project-wide) | all accounts | `hive_signup`, `hive_signup_v2` | "Too many new accounts right now." |
| Password | 8 characters min, 72 bytes max | account | `hive__check_password` | bcrypt limit |
| Wrong secrets | 10 consecutive → 15 min lock | account | `hive__fail` / `hive__locked_msg`; reset on success | returned as `{error}` not exception, so the counter isn't rolled back |
| Sessions | 90 days; newest 20 kept per account | account | `hive__new_token`, `hive_sessions.expires_at` | expired pruned on new session |
| Saved settings | 20 keys × 256 KB (normal); 60 × 1 MB (trusted) | account | `hive_set`/`hive__put` (trusted-aware) | `vault` only via password-checking funcs (v2 guard) |
| Notes | 10 000 total, 60 new/minute, ≤64 KB each (normal); 100 000, 300/min (trusted) | account | `hive_note_put` | edits free; delete ≤1000/call; list ≤500/page |
| Username lookups | 30/10 min + 200/day (normal); 150/10 min + 1000/day (trusted) | account | `hive_dir_lookup` | ledger kept 1 day; misses count |
| Directory publish | 1 change / 2 s | account | `hive_dir_publish` | "Too many changes at once." |
| Protected servers | 500 registrations/hour (project-wide); `epoch` must advance by exactly 1 | server | `hive_server_register`, `hive_server_rotate` | optimistic concurrency |
| Invites | 500 open per server; expiry 60 s–30 days or never; uses 1–1000 or unlimited | server/invite | `hive_invite_create` | revoked/expired/used-up refused on open |
| Trust changes | 200 changes per manager per hour; trust log pruned after 1 year | manager | `hive_mgr_set_trusted` | managers cannot be "untrusted" (always trusted) |
| Big files | 60 tickets/hour, 400/day, 2 GB/day uploaded | trusted account | `hive_big_ticket` + `hive__big_ok` | 50 MB/file; one file per ticket; 30 min ticket lifetime |
| Storage | 10 MB/file `hive`; 50 MB/file `hive-big` | every object | bucket `file_size_limit` | no count limit in SQL (Supabase project quota) |
| Reset | none (operator action) | whole DB | `reset-everything.sql` requires `hive_meta` to exist | refuses otherwise |

Message flood limits are per server/room id, not per account: messages are anonymous to the server
(no account id in `messages`), so trusted tiers cannot raise them (README says so explicitly).

---

## 8. The "protected server" write token

### 8.1 Vocabulary and the database side

`hive_servers` stores only **hashes** (64 lowercase hex = sha256 of a token) and the numeric key
version `epoch`. The browser derives tokens; the DB compares `sha256(p_token)` to the stored hashes.

| Token | Derived in browser from | Stored as | What it unlocks |
|---|---|---|---|
| **write token** | version 0: `HKDF(server secret, "hive/write/v2/e0")`; version `e≥1`: `HKDF(random server key K_e, "hive/write/v2")` (`app.js:3942-3946, 413`) | `write_hash` | `hive_post`/`hive_post2` **any room**; `hive_invite_create`; `hive_invite_list`; `hive_expire_early_p` |
| **knock token** | `HKDF(server secret, "hive/knock/write/v1")` (`app.js:415`) | `knock_hash` | `hive_post` **only** into `knock_room` — lets a member who missed a key change ask for the new key |
| **lobby token** (per invite) | `HKDF(invite secret G, "hive/lobby/write/v1")` (`app.js:4351`) | invite row `lobby_hash` | `hive_post` **only** into that invite's `lobby_room` while the invite is not revoked and not expired |
| **manage token** | generated random per key version, wrapped to moderators inside the server (`app.js:4285, 4291`) | `manage_hash` | rotate key, set manage token, delete messages, clear channel, revoke invites, block a DM |
| **owner token** | random, wrapped only to the owner | `owner_hash` | everything manage can + ownership transfer, set-tokens (blocking), delete server |
| **invite open token** | `HKDF(invite I, "hive/invite/open/v1")`, id = sha256(open) | invite `id` | `hive_invite_open` (anyone with the link); not a write token |
| **invite revoke token** | `HKDF(invite I, "hive/invite/revoke/v1")` | `revoke_hash` | `hive_invite_revoke` |

The server secret never reaches the database; the server id it registers is
`sha256(HKDF(secret, "hive/server-proof/v2"))`, so only someone with the secret can register a
server id — no squatting someone else's id.

### 8.2 What the gate protects

1. **Writes** to a protected server. The `messages` insert policy (`hive__open(server)`) forbids
   direct inserts for registered servers; only `hive_post`/`hive_post2` (which check the write,
   knock or lobby token) get rows in. A removed member's old write token stops working the instant
   `hive_server_rotate` commits the next epoch.
2. **Moderation actions** (key rotation, server delete, bulk message delete, channel clear, invite
   revocation) — manage/owner token hashes, per key version.
3. **Invites** — creation and listing need the write token; opening is limited by the invite's own
   expiry/use count/revocation; the invite's encrypted blob is only returned while it is valid.
4. **Blocking a 1-on-1 DM** (`hive_server_set_tokens`) — replaces all four token hashes with random
   values so neither side can post until the blocker puts the derived ones back.
5. **Nothing else**: Storage uploads are *not* gated (see §6) — a removed member can still upload
   blobs; they're encrypted with the server key of the moment, so they can't read new files, and
   files are only reachable through message rows that name their random path.

### 8.3 Failure behaviour the app relies on

- Mismatch raises `P0001` with `hint = 'hive-stale'` and message "The server key changed, or you are
  no longer in this server." The app catches that hint, re-reads the settings log to learn the new
  key, and retries the send (up to 3 times, `sendSealed`/`withWrite`, `app.js:4109-4127`). A kick is
  therefore a key change + an attempt that keeps failing.
- Epoch conflict on rotate raises with `hint = 'hive-epoch'`; two moderators can't both rotate.
- Unknown/deleted server: "This server isn't protected (or doesn't exist)." / "This server was
  deleted by its owner." App uses `hive_server_info` to detect a deleted server and drop it
  locally (`app.js:4682`, `protAfterLoad`).
- The app probes whether the file is installed at all with
  `hive_server_info({p_server: "0"*64})`; `PGRST202`/`42883` ⇒ `PROT.sql = false`
  (`app.js:3871-3877`) and the UI says "Server setup needed: setup-servers.sql hasn't been run…".
- If `setup-servers.sql` is installed but an old app version posts directly, the insert policy
  refuses it (`new row violates row-level security policy`) — reason the file's header says to run
  it **before** deploying an app version that knows about protected servers.

### 8.4 What breaks without `setup-servers.sql`

- No `hive_servers`/`hive_invites`; the `messages` insert policy stays the `setup.sql` one, so
  **anyone with the anon key can append rows to any server/room id they can read**. Only encryption
  hides content; junk/spam is possible up to the flood brake.
- New servers are created as **legacy (unprotected) servers**: the invite link *is* the key, forever.
  Kicks/bans only hide; a removed member keeps the key and can keep reading and posting.
- No expiring/limited/revocable invites; no real message deletes or channel clear (those files also
  need this one); no database-enforced DM write gate, so blocking only hides.
  `hive_server_rotate`/`hive_server_set_owner`/`hive_server_delete`/`hive_messages_delete` don't exist,
  so the app cannot make kicks/bans/removals real.
- `setup-disappearing.sql` still works for unprotected rows (`expires_at`), but `hive_post2` is
  unusable (it calls `hive_post`), so protected-server posting isn't available.
- The app remains fully usable in legacy mode; it degrades with "Server setup needed" notices where
  protected-server features would be (`app.js:3862, 4304, 4706, 6728-6733, 12878`).

---

## 9. Install order: bringing the backend up from nothing

Run each file once in the Supabase SQL editor, in this order. "Required" below means **for that
feature**; strictly only `setup.sql` is required for the app to do anything at all (demo mode
otherwise). Order constraints are stated in the file headers and reinforced by the README/HANDOFF.

> **Discrepancy to be aware of:** `README.md`'s "Setup" list has **14 steps and omits
> `setup-notes.sql`** (the Notes feature file was added later than that list). `HANDOFF.md`'s
> database table lists it as #14 and `setup-trusted.sql` as #15, which is the dependency-correct
> order. This map follows the file-header dependencies and HANDOFF: notes before trusted.

| # | File | Required? | Needs before it | What breaks without it |
|---|---|---|---|---|
| 1 | `setup.sql` | **YES** | — | Nothing works; no table/policies/realtime (demo mode only). |
| 2 | `setup-storage.sql` | optional (files) | 1 | Uploads fail ("run setup-storage.sql"); attachments, notes files, voice, custom emoji fail. |
| 3 | `setup-accounts.sql` | optional (accounts) | 1 | No accounts; guest-only chat. Account-dependent features (synced identity/servers/settings) unusable. |
| 4 | `setup-accounts-v2.sql` | required with #3 | 3 | This app can't sign in, sign up, recover or change a password at all: every account form asks `hive_kdf` first, so the missing function fails all paths. (v1 login/recover RPCs alone would only serve older app versions.) |
| 5 | `setup-hardening.sql` | recommended | 1; after #2-#3 if those are used | No DB-set `created_at` (clients choose within ±1 min), no id-page indexes, **no flood brake**. |
| 6 | `setup-servers.sql` | optional (protected servers) | 1, 5, before deploying the aware app version | Legacy servers only; no write gate, no expiring/revocable invites, no real deletes, blocking only hides (§8.4). |
| 7 | `setup-reset.sql` | recommended | 1 | Resets aren't noticed by devices; `reset-everything.sql` refuses to run. |
| 8 | `setup-disappearing.sql` | optional (disappearing) | 1, 5, 6 if used | Expired messages hidden on screen but ciphertext rows stay; `hive_post2` missing for protected servers. |
| 9 | `setup-viewonce.sql` | optional (view-once) | 6 and 8 | Seen view-once rows hidden but deleted only at fallback time; no early `expires_at` move. |
| 10 | `setup-friends.sql` | optional (friends by username) | 3, 4 | Adding by username says "Server setup needed"; adding from a shared server and DMs still work. |
| 11 | `setup-block.sql` | optional (better blocking) | 6 | Blocking falls back to set_owner+rotate, leaving the DM's knock room/invites open; without 6 only hides. |
| 12 | `setup-clear.sql` | optional (real channel clear) | 6 | Cleared channels are hidden in every app but rows stay in the DB (protected servers). |
| 13 | `setup-flood-fix.sql` | optional (security fix) | 5 | Per-room flood limit can be used to freeze any channel/inbox (audit H4); re-run **after** #5. |
| 14 | `setup-notes.sql` | optional (Notes to self) | 3, 4 | Notes UI says "run setup-notes.sql"; other features unaffected. |
| 15 | `setup-trusted.sql` | optional (trusted tiers + big files) | **3, 4, 14 and (if used) 10, and after every other file** | Everyone stays on normal limits; Trusted-accounts menu + `hive-big` bucket absent. It **replaces** functions from #4, #10, #14 — must be last and re-run after re-running those. |
| — | `reset-everything.sql` | not setup | 7 (`hive_meta` must exist) | Destructive operator tool; not part of bring-up. Refuses to delete anything without #7. |

Sequence constraints worth internalising:

```
setup.sql
  ├─ setup-storage.sql
  ├─ setup-accounts.sql → setup-accounts-v2.sql
  ├─ setup-hardening.sql ─→ setup-flood-fix.sql   (flood-fix must come after hardening;
  │                                                re-running hardening reverts the fix)
  ├─ setup-servers.sql → setup-block.sql / setup-clear.sql
  │                    → setup-disappearing.sql → setup-viewonce.sql
  ├─ setup-reset.sql
  ├─ setup-friends.sql   (needs accounts)
  ├─ setup-notes.sql     (needs accounts)
  └─ setup-trusted.sql   (LAST; also needs notes/friends if used, and rerun after re-running them)
```

Operational note from `HANDOFF.md`: when creating the Supabase project, "Grant API access to new
tables automatically" should be **off** and "RLS on new tables" **on**; the SQL files additionally
revoke/grant explicitly so defaults do not matter much for these tables (but do for the storage
policies' role).

### 9.1 Versioned/upgrade behaviour

- Accounts: v1 accounts keep working through `hive_login`, and the app moves them to v2 on the next
  sign-in (`hive_upgrade_kdf`); no data migration is needed (same columns, `kdf=1→2`).
- Protecting an existing server: register with `p_epoch = 1` (its old key is in old invite links) vs
  `p_epoch = 0` for a brand-new server. Old rows under the legacy id remain and are still read by
  the app; only new rows use the protected id.
- `hive_post2` was added as a separate function (rather than changing `hive_post`) specifically so
  re-running `setup-servers.sql` can't create two clashing versions and older apps keep working
  (comment in `setup-disappearing.sql`).
- `hive_server_register` is idempotent for an identical retry (same owner + write hash) — e.g. an
  interrupted "Protect server" flow can finish.

---

## 10. Dead, duplicated and superseded SQL; re-run traps

### 10.1 Supersessions (last file wins — and re-running an older file reverts a newer one)

| Function/object | Defined in | Replaced in | Consequence |
|---|---|---|---|
| `hive_set(text,text,jsonb)` | `setup-accounts.sql` (v1) | `setup-accounts-v2.sql` (vault guard) → `setup-trusted.sql` (limits + guard) | Re-running `setup-accounts.sql` after v2/trusted **removes the vault guard and trusted limits**. |
| `hive__put(uuid,text,jsonb)` | `setup-accounts-v2.sql` | `setup-trusted.sql` | Re-run trusted after v2. |
| `hive_note_put(text,uuid,jsonb)` | `setup-notes.sql` | `setup-trusted.sql` | Re-run trusted after notes. |
| `hive_dir_lookup(text,text)` | `setup-friends.sql` | `setup-trusted.sql` | Re-run trusted after friends. |
| `hive_flood_brake()` + trigger | `setup-hardening.sql` | `setup-flood-fix.sql` | Re-running hardening **reverts the per-(server,room) fix**; re-run flood-fix afterwards. |
| `"add messages"` policy | `setup.sql` (±1 min) | `setup-servers.sql` (… AND `hive__open(server)`) | Re-running `setup.sql` **reopens direct inserts to protected servers** and restores client-chosen `created_at`; re-run hardening + servers after it. |
| `messages` INSERT privilege | `setup.sql` table-level | `setup-hardening.sql` column-level `(server,room,iv,ct)`; `setup-disappearing.sql` adds `(expires_at)` | Re-running `setup.sql` restores table-level insert and lets clients name `created_at`; re-running `setup-hardening.sql` after `setup-disappearing.sql` revokes the `expires_at` column grant (app then treats disappearing as "not set up" and only hides); re-run disappearing afterwards. |
| storage policy `"hive big upload"` | `setup-trusted.sql` | — | `drop policy if exists` before create, so re-running is safe. |

**Rule of thumb:** the only files that are always safe to re-run *in place* are the highest ones in
the dependency chain for the object they own. To be safe, re-run in the §9 order after any change
(then `setup-trusted.sql` last, then `setup-flood-fix.sql` after hardening if hardening was re-run).

### 10.2 Accounts v1 vs v2

`setup-accounts.sql` is **not dead**: v2 reuses its tables (`hive_users/sessions/user_data`), its
login/lockout/session helpers and several public functions (v1 accounts must still sign in and then
upgrade). Only the v1-specific *creation* semantics are superseded for new accounts.
Do not drop `hive_login`, `hive_recover`, `hive_get`/`hive_set`, `hive_whoami`, `hive_logout` or the
v2 file's functions: the app calls `hive_login` for both schemes and `hive_recover` for `kdf = 1`
accounts (`app.js:2019-2078`). `hive_signup` and `hive_change_password` (v1) are compatibility
surface for older app versions, not called by this build.

### 10.3 Functions present but never called by the shipped app

| Function | Status |
|---|---|
| `hive_server_set_manage` | Defined + granted in `setup-servers.sql`; only referenced by the demo backend (`app.js:5020`). The app rotates whole keys instead. Harmless to keep. |
| `hive_dir_unpublish` | Defined + granted in `setup-friends.sql`; only the demo calls it (`app.js:23561`). The app doesn't offer "unpublish" in production. |
| `hive_notes_count` | Defined + granted in `setup-notes.sql`; only the demo calls it (`app.js:1620`). App pages list instead. |
| `hive_signup`, `hive_change_password` (v1) | Defined + granted in `setup-accounts.sql`; only older app versions / the demo use them (`app.js:1473, 1503`). Kept for compatibility with installed old clients. |

These are candidates for cleanup, but removing them changes the demo/possible future-version
contract; they're cheap to keep.

### 10.4 Stale references

- `setup-notes.sql` and `setup-trusted.sql` headers say "If `setup-hardening-2.sql` is installed, run
  that again afterwards (it must stay last)". **There is no `setup-hardening-2.sql` in the repo**
  (the files present are the 15 `setup*.sql` + `reset-everything.sql`). Treat those comments as stale:
  no such file needs running unless it exists on the operator's machine from an older version.
- `setup-trusted.sql`'s "Undo" block drops its functions/tables and says re-run accounts-v2, notes,
  friends; it does not mention that dropping `hive__big_ok` must happen **with** the storage policy
  (it does list `drop policy "hive big upload"` first) and that the `hive-big` bucket should be
  deleted by hand if desired.
- `setup-servers.sql` has no "Undo" section; if its functions/policy are dropped manually the
  `messages` insert policy will reference the missing `public.hive__open()` and **all** direct
  inserts break (`permission denied for function`), and protected rows can never be written again.
  Uninstall it by restoring the `setup.sql` insert policy first.
- `setup.sql` and `setup-disappearing.sql` contain optional `pg_cron` blocks (`chat-cleanup`,
  `hive-sweep`) that are commented out and need the pg_cron extension. The `setup.sql` 90-day
  cleanup is explicitly warned against (it deletes server/channel setup rows, so an older server
  would lose its channel list).

### 10.5 `reset-everything.sql` is not exhaustive

It deletes: all `messages`; all `hive_user_data`/`hive_sessions`/`hive_users`; all
`hive_invites`/`hive_servers`; increments `hive_meta['reset']` epoch and stores note/scope. It does
**not**:
- delete Storage objects (Supabase forbids in SQL; dashboard → Storage → empty buckets by hand),
- reset the `messages.id` identity sequence (deliberate: open tabs never confuse new rows for old),
- delete `hive_trust_log` rows (FK is `on delete set null`, so the audit rows survive with
  `by_user = NULL` while `by_name`/`target` usernames remain — a leftover after a "delete
  everything" reset),
- delete `hive_meta` itself (needed to record the reset) or change schemas/functions/policies/buckets.
It refuses to run without `hive_meta` (i.e. without `setup-reset.sql`) and only supports
`scope = 'all'`. It locks `messages`, `hive_meta`, then account and server tables in exclusive mode
so concurrent writers wait and land after the reset.

### 10.6 Other duplication

- `hive_invites` has both `blob_iv`/`blob_ct` (the invite's own encrypted info) and the tables'
  plain ids — deliberate split (DB-visible state vs. useful-but-secret invite payload).
- Helper functions are namespaced `hive__*`; apart from the deliberate supersessions in §10.1 there
  are no duplicate function definitions across the files (all are `create or replace`). There are no
  duplicate table definitions either — each table appears in exactly one setup file, with later
  `ALTER TABLE … ADD COLUMN IF NOT EXISTS` additions.
- `messages` has three generations of indexes (created_at, id, expires_at) — all still used:
  created_at by the flood brake, id by app paging, partial expires_at by the sweep.

---

## 11. Evidence index (file:line anchors)

| Claim | Anchor |
|---|---|
| `messages` table, checks, indexes, RLS, policies, realtime | `upstream-hive/setup.sql:10-44` |
| Column-level insert grants + id indexes + flood brake | `upstream-hive/setup-hardening.sql:27-98` |
| Per-(server,room) flood fix | `upstream-hive/setup-flood-fix.sql:18-59` |
| `hive` bucket + upload policy | `upstream-hive/setup-storage.sql:8-20` |
| `hive-big` bucket, ticket function, `hive__big_ok`, policy | `upstream-hive/setup-trusted.sql:230-286` |
| Trusted limit table | `upstream-hive/setup-trusted.sql:14-27`; `README.md:647-657` |
| `hive_servers` / `hive_invites` schema, write gate, all server RPCs | `upstream-hive/setup-servers.sql:42-426` |
| `hive_post` token logic | `upstream-hive/setup-servers.sql:138-165` |
| `hive__open` + replaced insert policy | `upstream-hive/setup-servers.sql:113-131` |
| Accounts tables + v1 functions | `upstream-hive/setup-accounts.sql:17-308` |
| v2 KDF, vault guard, registration/recovery | `upstream-hive/setup-accounts-v2.sql:27-287` |
| `expires_at`, expiry trigger, sweep, `hive_post2` | `upstream-hive/setup-disappearing.sql:26-126` |
| Early expiry functions | `upstream-hive/setup-viewonce.sql:31-109` |
| Notes table + RPCs + "no policies, no grants" | `upstream-hive/setup-notes.sql:17-111` |
| Directory tables + publish/lookup | `upstream-hive/setup-friends.sql:40-133` |
| `hive_server_set_tokens` | `upstream-hive/setup-block.sql:27-48` |
| `hive_channel_clear` | `upstream-hive/setup-clear.sql:39-85` |
| `hive_meta` + `hive_reset_info` | `upstream-hive/setup-reset.sql:21-63` |
| Destructive reset semantics | `upstream-hive/reset-everything.sql:11-108` |
| App reads/writes `messages` only | `upstream-hive/app.js:774, 802, 818, 23192`; realtime `777-781` |
| App write-token derivation + retry | `upstream-hive/app.js:3942-3946, 4109-4127` |
| App `hive_post`/`hive_post2` through `postRow` | `upstream-hive/app.js:4084-4089` |
| App setup-servers probe | `upstream-hive/app.js:3850-3877` |
| App disappearing fallback | `upstream-hive/app.js:18925-18997` |
| App view-once expiry ask | `upstream-hive/app.js:19822-19878` |
| App channel clear | `upstream-hive/app.js:25095-25135` |
| App blocking/token replacement | `upstream-hive/app.js:22922-22962` |
| App notes calls | `upstream-hive/app.js:23730-24020` |
| App directory calls | `upstream-hive/app.js:23486-23536` |
| App trusted flags/ticket/manager UI | `upstream-hive/app.js:1350-1424` |
| App big-file path | `upstream-hive/app.js:1370-1376, 9887-9906, 23785-23809` |
| App reset check | `upstream-hive/app.js:30476-30552` |
| Install order + what breaks without each file | `upstream-hive/README.md:905-927` |
| Live DB file-by-file state (Nov/Dec 2026) | `upstream-hive/HANDOFF.md:33-52` |
