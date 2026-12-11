# Hive: files, attachments, storage & voice — reimplementation spec

Mapping date: 2026-12-11. Source: `upstream-hive/` read-only clone, current HEAD working tree
(`app.js` 31,537 lines, `setup-storage.sql` 20 lines, `setup-trusted.sql` 301 lines, plus cross-checks
in `mcp/hive-mcp.mjs`). Every claim cites `app.js:<line>` or `<file>.sql:<line>`; line numbers can
drift by a few hundred between clones — **use the function names as anchors**.

Scope: everything about user files: the two Supabase Storage buckets, how attachment bytes are
encrypted, the upload path/name scheme, the `hive-big` one-time ticket, size limits, the `f: [...]`
and `vf: [...]` message payloads, download + decrypt, the previews (text/Markdown/JSON/CSV/code,
audio, video, PDF), voice messages, view-once attachments, and the other things in the same bucket
(profile pictures, notes files, server icons/banners, custom emoji). Rendering/UI that is not part of
"what bytes are where" is summarized only where a reimplementation must match behaviour.

> **Two corrections to existing `docs/map` notes** (verified against code):
> 1. `docs/map/protocol.md:483-485` and `:836` say message attachments are encrypted "with a
>    per-file random AES-GCM key" and carried as `[{p, k, …}]` with "each `k` is its own AES key".
>    **That is wrong for message attachments.** Channel files use the **server key (or the private
>    channel's own key)**, with the row-style layer prefix in `iv`; there is no `k` (crypto.md §3.6 and
>    §3.4 are correct; only `docs/map/protocol.md` is off). A per-file key (`k`) is used **only** for
>    profile pictures and note attachments.
> 2. `mcp/hive-mcp.mjs` (the Node reference client) only supports the `hive` bucket: its `cleanFiles`
>    drops `b`/`voice` and its `hive_get_attachment` always GETs `hive` (`hive-mcp.mjs:437-451,
>    3983-3995`). A full client must handle `hive-big` too. Do not copy that limitation.

---

## 0. The answer in one paragraph

A message attachment is **AES-256-GCM sealed in the browser with the same key as the message rows**
— the server/epoch key of the moment (`e<e>:` prefix, `app.js:9733-9740`), or a protected server's
private-channel key (`c<v>.<channel>:` prefix) — with a fresh 12-byte IV and **AAD `"file:" + path`**.
The ciphertext is uploaded to the public bucket `hive` (≤10 MB) under
`<server id 64-hex>/<24-char base64url random>`; files whose **plaintext** is over `MAX_FILE - 64`
(10 MiB minus 64) go to the public bucket `hive-big` (≤50 MB) by a **trusted account** only, under
`<server id>/<32-hex one-time ticket>-<16-char random>`, where the ticket comes from the SQL function
`hive_big_ticket` and is checked/consumed by the storage INSERT policy function `hive__big_ok`. The
message payload carries `f: [{p, iv, name, type, size, w?, h?, b?, voice?}]`; `iv` is `null`/absent
for files posted in an open ("plaintext") channel, which are stored **unencrypted**. Download is a
plain `GET` of the public storage URL; decrypt resolves the key version from the `iv` layer prefix.
Profile pictures and note attachments are the exceptions that **do** use a one-off random file key
(`k` in the ref; AAD `"file:" <path>` and `"note-file:" <path>` respectively). Voice messages and
view-once attachments are ordinary encrypted attachments plus extra metadata.

### Constants (all `app.js` unless noted)

| Const | Value | Line | Use |
|---|---|---|---|
| `MAX_FILE` | `10 * 1024 * 1024` | 62 | normal per-file plaintext cap (nominal; see §10) |
| `MAX_FILES` | `10` | 63 | attachments per message |
| `BUCKET` | `"hive"` | 64 | normal storage bucket |
| `BIG_FILE` | `50 * 1024 * 1024` | 1355 | trusted per-file plaintext cap |
| `BIG_BUCKET` | `"hive-big"` | 1355 | trusted/big storage bucket |
| `maxFile()` | trusted && signed in ? `BIG_FILE` : `MAX_FILE` | 1357 | composer check |
| `fileCap(f)` | `f.b ? BIG_FILE : MAX_FILE` | 1358 | sanity cap for previews and view-once loads (actual bytes must be ≤ cap + 1024) |
| `needsBig(n)` | `n > MAX_FILE - 64` | 1360 | bucket choice (64 B = GCM tag + slack) |
| `PLAIN_IV` | `"plaintext"` | 51 | row `iv` sentinel for open channels |
| `VOICE_MAX` / `VOICE_PEAKS` / `VOICE_SPEEDS` / `VOICE_TX_MAX` | 300 s / 64 / [1, 1.5, 2] / 4000 | 21609 | voice |
| `VOF_GRACE` / `VOF_MAX` | 30 s / 7 days | 20123-20124 | view-once expiry |
| `FP_AUTO` / `FP_TEXT` / `FP_MD` / `FP_ROWS` / `FP_COLS` / `FP_FOLD` | 256 KiB / 200 KiB / 40 KiB / 100 / 30 / 12 | 29200 | previews |
| bucket `file_size_limit` | `10485760` (`hive`), `52428800` (`hive-big`) | `setup-storage.sql:8-10`; `setup-trusted.sql:279-281` | server-side hard cap |

Encodings: `rand(n) = base64url(crypto.getRandomValues(n bytes))`, no padding (`app.js:78`) — 18
bytes → 24 chars, 12 bytes → 16 chars, 5 bytes → 7 chars. `hex()` is lowercase hex (`app.js:77`).

---

## 1. Buckets and the storage object model

### 1.1 The two buckets (SQL is authoritative)

`setup-storage.sql:1-20`:

```sql
insert into storage.buckets (id, name, public, file_size_limit)
values ('hive', 'hive', true, 10485760)              -- 10 MB/file, public read
on conflict (id) do update set public = true, file_size_limit = 10485760;

drop policy if exists "hive upload" on storage.objects;
create policy "hive upload" on storage.objects
  for insert to anon
  with check (
    bucket_id = 'hive'
    and (storage.foldername(name))[1] ~ '^[0-9a-f]{64}$'
  );
```

`setup-trusted.sql:278-286`:

```sql
insert into storage.buckets (id, name, public, file_size_limit)
values ('hive-big', 'hive-big', true, 52428800)      -- 50 MB/file (Free plan max)
on conflict (id) do update set public = true, file_size_limit = 52428800;

drop policy if exists "hive big upload" on storage.objects;
create policy "hive big upload" on storage.objects
  for insert to anon
  with check (bucket_id = 'hive-big' and public.hive__big_ok(name));
```

| Bucket | `public` | per-object byte limit | INSERT policy | SELECT/UPDATE/DELETE policies |
|---|---|---|---|---|
| `hive` | `true` | 10,485,760 | anon, first path folder must be 64 lowercase hex | **none** (no list, no overwrite, no delete) |
| `hive-big` | `true` | 52,428,800 | anon, `hive__big_ok(name)` (one-time ticket) | **none** |

Consequences a client must reproduce:

- **Read is public**: `GET {supabaseUrl}/storage/v1/object/public/{bucket}/{path}` needs no headers
  (bucket `public=true`); the app builds it with supabase-js `getPublicUrl`
  (`app.js:834, 9747-9760`; MCP uses the literal URL, `hive-mcp.mjs:3985`).
- **Write is insert-only**: the app always uploads with `upsert: false` (`app.js:831`); an existing
  path is a 4xx. Object names are random, so collisions are not a practical concern.
- **Delete is impossible from the app**: no delete policy, and `storage.objects` cannot be written
  from SQL, so `reset-everything.sql:47-52` and `setup-hardening.sql:101-106` both say the operator
  must empty buckets in the Supabase dashboard. Deleted messages/notes leave orphan ciphertext
  behind (harmless: the key was in the deleted payload).
- **The 64-hex first folder is the only path check in SQL** for `hive`; file names inside are
  random. So any holder of the anon key can upload arbitrary bytes to `hive` under any 64-hex folder
  — no count limit applies (only the per-object limit and the Supabase project quota) — which is an
  acknowledged quota/abuse vector, not a prevented one (`setup-hardening.sql:101-106` explains why it
  is not bounded here). `hive-big` additionally requires a valid ticket.
- Object metadata (`size`) is used by the `hive-big` quota query (`setup-trusted.sql:248-251`).

### 1.2 Path / name grammar (exact)

| Producer | Path template | Path code | Encrypted with |
|---|---|---|---|
| message/thread attachment (`hive`) | `<serverId(64 hex)>/<rand(18)=24 b64u>` | `uploadAttachments`, `app.js:9892` | server/epoch key or private-channel key (`iv` prefix) |
| message/thread attachment (`hive-big`) | `<serverId>/<ticket(32 hex)>-<rand(12)=16 b64u>` | `bigPath`, `app.js:1371-1376` + `uploadAttachments` `:9892-9902` | same as above |
| profile picture / banner / "server picture" (own per-file key) | `<hex(32 random bytes)=64 hex>/<rand(18)>` | `uploadImage` own branch, `app.js:8941-8951` | per-file random 32-byte AES key, `k` in ref |
| server icon / server banner / custom emoji (server key) | `<serverId>/<rand(18)>` | `uploadImage` non-own branch, `app.js:8952-8956` | server/epoch key (`iv` prefix) |
| note attachment (`hive`) | `<hex(32 random)=64 hex>/<rand(18)>` | `noteFileUp`, `app.js:23801-23810` | per-file random key, AAD `note-file:<path>` |
| note attachment (`hive-big`) | `<64 hex random folder>/<ticket>-<rand(5)=7 b64u>` | `noteFileUp` → `bigPath(folder, 5)`, `app.js:23804-23805` | same |

Server ids are 64 lowercase hex (`deriveServer`); DM/group-DM "servers" also have a 64-hex id, so the
`<serverId>/…` rule holds for DMs too. The app's receiver-side validation re-checks the prefix:
`f.p.startsWith(serverId + "/")` plus `/^[0-9a-f]{64}\/[A-Za-z0-9_-]{8,64}$/`
(`cleanFiles`, `app.js:9717`). Big files are additionally recognised by
`/^[0-9a-f]{64}\/[0-9a-f]{32}-/` (`app.js:9721`).

Name generators:

- `hex(crypto.getRandomValues(new Uint8Array(32)))` — 64 chars (folder).
- `rand(18)` — 24 chars of `A-Z a-z 0-9 - _`.
- `rand(12)` — 16 chars (big-file suffix).
- Ticket = `encode(gen_random_bytes(16),'hex')` = 32 lowercase hex (`setup-trusted.sql:236`).

### 1.3 The big-file one-time ticket, end to end

1. **Client knows whether it may.** On sign-in and at boot the app calls `hive_my_flags {p_token}`
   and caches `ACCF = {manager, trusted, tok}` (`accFlagsLoad`, `app.js:1361-1369`, called from
   `app.js:1316, 1873`; RPC `setup-trusted.sql:179-186`). Missing `setup-trusted.sql` ⇒ RPC error ⇒
   flags stay false ⇒ normal limits. `maxFile()`/`needsBig()`/`fileCap()` read `ACCF`
   (`app.js:1357-1360`).
2. **Client asks for a ticket** only when a file's plaintext is over `MAX_FILE - 64` and the account
   is trusted: `accountRpc("hive_big_ticket", {p_token})` → `{ticket, max}` (`bigPath`,
   `app.js:1371-1376`). `bigPath` validates `/^[0-9a-f]{32}$/`, ignores `max`, and returns
   `` `${folder}/${ticket}-${rand(12)}` ``. If not trusted it throws
   `Files can be 10 MB at most`; if the RPC returned junk:
   `Big file uploads aren't set up yet: run setup-trusted.sql in Supabase`.
3. **Server issues the ticket** (`hive_big_ticket`, `setup-trusted.sql:232-257`): requires a valid
   session (`hive__need_user`) and `hive__trusted` (trusted **or** manager; else SQLSTATE `42501`
   "Files over 10 MB are only for trusted accounts."), serialises per user (advisory xact lock on
   `'hive-big:' || user_id`), prunes tickets older than 2 days, enforces **60 tickets/hour,
   400/day, 2 GB/day of actually uploaded big files**, inserts
   `public.hive_upload_tickets (ticket, user_id, created_at, expires_at = now()+30 min, used_at)` and
   returns `{ticket, max: <bucket file_size_limit>}`.
   - The 2 GB/day sum is `sum(coalesce((storage.objects.metadata->>'size')::bigint, 52428800))` over
     this user's **used** tickets of the last day joined to objects whose second path segment starts
     with the ticket (`:248-251`); if Supabase did not record a size it assumes 50 MB (conservative).
4. **Upload**: object name must match `^[0-9a-f]{64}/[0-9a-f]{32}-[A-Za-z0-9_-]{4,31}$`
   (`hive__big_ok`, `setup-trusted.sql:261-276`). The INSERT policy calls `hive__big_ok(name)` as the
   uploading (anon) role; it re-validates the name, locks the ticket row `for update`, and requires:
   ticket exists, `used_at is null`, not expired, account **still trusted**, and no object already
   starts with `<ticket>-` (one file per ticket). It then sets `used_at = now()` and returns true.
   A failed upload rolls the whole statement back, so `used_at` is not sticky on failure. An INSERT
   the policy refuses, or a repeated use of the same ticket, is a 403/`row-level security` error.
5. **Client records** `{p, …, b: 1}` in the sealed message payload (or note body); the `b` flag is
   what later selects `hive-big` on download (`app.js:9894, 9721`).

Ticket properties: 128-bit random, one successful object, 30 min, bound to the issuing account still
being trusted at upload time; tickets are pruned after 2 days. Quota errors are plain exceptions with
messages "Too many big files for now…" / "You have uploaded 2 GB of big files today…".

### 1.4 HTTP shapes (as produced by supabase-js; the MCP client proves them)

Upload (`supabaseConn.upload`, `app.js:829-833`; `noteUpload`, `:23785-23789`):

```http
POST {supabaseUrl}/storage/v1/object/{bucket}/{path}
apikey: <publishable/anon key>
Authorization: Bearer <publishable/anon key>
Content-Type: <mime>            # application/octet-stream for encrypted files; claimed type for plaintext files
x-upsert: false

<raw bytes>
```

Download (`supabaseConn.download`, `app.js:835-839`; MCP `hive-mcp.mjs:3985`):

```http
GET {supabaseUrl}/storage/v1/object/public/{bucket}/{path}
```

Both buckets are public: no auth on the GET. There is no listing API use anywhere; the app never
calls `list()` on storage.

---

## 2. How attachment bytes are encrypted — exact rules

### 2.1 Message/thread attachments in encrypted channels: the server/channel key, not a per-file key

`encryptFile` (`app.js:9733-9740`) and `decryptFile` (`app.js:9741-9745`):

```js
async function encryptFile(s, path, bytes, chId = null) {
  const cl = chId ? chanLayer(s, chId) : null;          // private channel's own key, if any
  const e = gated(s) ? curEpoch(s) : 0, key = cl ? await ckKey(s, cl.c, cl.kid) : await epochKey(s, e);
  if (!key) throw new Error(cl
    ? "You don't have this private channel's key yet. Someone who has it shares it with you automatically when they're online."
    : "You don't have this server's current key. Someone in it has to let you in again.");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode("file:" + path) }, key, bytes);
  return { iv: (cl ? "c" + cl.v + "." + cl.c + ":" : e ? "e" + e + ":" : "") + b64u(iv), data: new Uint8Array(ct) };
}
async function decryptFile(s, path, ivStr, bytes) {
  const l = layerOf(ivStr), key = l.L === "x" ? null : l.L === "c" ? await ckVerKey(s, l.ch, l.cv) : await epochKey(s, l.L);
  if (!key) throw new Error("no key for this file");
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64u(l.iv), additionalData: enc.encode("file:" + path) }, key, bytes));
}
```

So, for a normal message attachment:

- **Algorithm** AES-256-GCM (same as everything else), random 96-bit IV, 128-bit tag appended,
  ciphertext = plaintext + 16 bytes.
- **Key** the server's current epoch key `K_e` (`gated(s)` true and `e = curEpoch(s)` in a protected
  server, `e = 0` ⇒ the secret-derived `K0` in an unprotected one), **or** the private-channel key
  when the target channel has one (`chanLayer` → `{c, v, kid}`, `app.js:6047-6050`).
  The very same key is used for the message row that carries the `f` entry — files are not re-keyed,
  so an epoch rotation does not re-encrypt existing files, and whoever holds a key version can open
  the files sealed with it.
- **AAD** the UTF-8 string `"file:" + path` (exact, no separator variants). This binds the
  ciphertext to its storage path: renaming/copying an object to another path makes decryption fail.
- **IV on the wire** is a **layered string**, identical grammar to a row's `iv` (`layerOf`,
  `app.js:3947-3954`):
  - `""`/bare: `b64u(12-byte nonce)` — 16 chars; layer 0 (secret-derived key).
  - `e<e>:` prefix — protected server, server key version `e` (`e ≥ 1` after a rotation; version 0 is
    written bare).
  - `c<v>.<channelId>:` prefix — protected server, private channel's own key version `v` of that
    channel (channel ids are `rand(12)` ⇒ 16 chars; the whole `iv` stays ≤ 40 chars, which is why
    `cleanFiles` caps it at 40, `app.js:9718`).
  - `x:` never occurs for files (that is the settings-log key layer).
- **Rotation timing**: before uploading, `deliverLocal` calls `ckBeforeSend(s, chId)`
  (`app.js:13981`) so a private channel whose key rotation is due rotates first and the file goes
  out under the newest key; the key is read again inside `encryptFile`.
- **What leaks**: the storage path (server id + random), the object length (plaintext + 16), and
  timing. Nothing else. The filename, the claimed MIME type and the claimed plaintext size travel
  only inside the sealed payload.

### 2.2 Open/plaintext channels (and rows from before a channel was encrypted)

A channel can be created unencrypted ("Claude channel") — creating new ones is hidden by default;
`localStorage["hive-allow-plain"] = "1"` brings the menu items back (`app.js:25155-25156`) — or
converted *to* encrypted (`app.js:25151-25178`). `rowPlain(c, id) = c.plain || (c.encAt > 0 && id <
c.encAt)` (`app.js:25180`). For those rows the payload is plain JSON and `cleanFiles` is called with
`plain = true`, so:

- the file is uploaded **as-is**, with its claimed MIME type as `Content-Type`, to `hive`
  (`uploadAttachments` plain branch, `app.js:9897`), or to `hive-big` when big (still plaintext);
- the `f` entry has **no `iv`**; on receipt `cleanFiles` normalises it to `iv: null`
  (`app.js:9720`); `fileBytes`/`fileUrl` then use the downloaded bytes undecrypted
  (`app.js:20954-20957, 9746-9760`);
- anyone with the anon key can read the row (plain JSON `ct`), hence see the paths and grab the
  files. This is stated in `setup-storage.sql:4-6` and `app.js:25170-25171`. When such a channel is
  encrypted, the old plain files stay in the bucket and cannot be deleted; the app lists them in a
  dialog with a Supabase dashboard recipe (`encPlainFiles`/`encFilesDialog`, `app.js:25247-25330`).

### 2.3 The per-file-key exceptions (the only place `k` exists)

**Profile pictures / banners / "server picture" (`uploadImage` own branch, `app.js:8941-8951`):**

```js
raw  = crypto.getRandomValues(new Uint8Array(32));                 // the file's AES-256 key
key  = importKey("raw", raw, "AES-GCM", false, ["encrypt"]);
p    = hex(crypto.getRandomValues(new Uint8Array(32))) + "/" + rand(18);
iv   = crypto.getRandomValues(new Uint8Array(12));
data = encrypt(AES-GCM, key, iv, aad = "file:" + p, bytes);
ref  = { p, iv: b64u(iv), k: b64u(raw) };                          // k travels inside the profile event
```

- Key 32 random bytes, base64url `k` is exactly 43 chars; validated by `normImg` (`app.js:8743-8748`).
- Same AAD construction `"file:" + path` as channel files, but the key is **not** the server key, so
  the upload can be shared by every server you are in; only people who receive the profile event
  (sealed with the server key) get `k`. Stored once per change (`app.js:8728-8740`).
- Decrypt (`imgUrl`, `app.js:8917-8919`): if `ref.k` present, import `k` and open with AAD
  `"file:" + ref.p`; else `decryptFile(s, ref.p, ref.iv, bytes)` (server icon/banner path, see next).
- Images are cropped/resized **before** upload: profile picture and "server picture" 256×256,
  banner 600×240, server icon 256×256, server banner 600×240, WebP quality 0.86 — `cropImage`,
  `app.js:8964-9015`; crop call sites `:5600-5602, 9113-9117, 9159`.

**Note attachments (`noteFileUp`, `app.js:23801-23810`):**

```js
raw  = random 32 bytes; iv = random 12 bytes;
folder = hex(random 32 bytes); big = needsBig(file.size);
path = big ? await bigPath(folder, 5) : folder + "/" + rand(18);
data = encrypt(AES-GCM, raw, iv, aad = "note-file:" + path, file bytes);
return { p, k: b64u(raw), iv: b64u(iv), name, type, size, ...(big ? {b:1} : {}) };
```

The `{p, k, iv, name, type, size, b?}` entry lives **inside the sealed note body**
(`{v:1, t, f?:[…]}` sealed with the account vault key, AAD `hive/note/v1`, or the hidden-notes key),
so the key is only available to the note's owner. Download/decrypt: `noteFileUrl`,
`app.js:23811-23819` (literal WebCrypto calls with AAD `"note-file:" + f.p`). Note files can also
use the big bucket (a trusted account needed), and are validated by `noteFilesOk`
(`/^[0-9a-f]{64}\/[\w-]{1,40}$/`, `app.js:23779-23783`).

**Server-key, no per-file key:** server icons/banners and custom emoji go through `uploadImage(...,
false)` → path `<serverId>/<rand(18)>` → `encryptFile` with the server key → ref `{p, iv}` stored in
the sealed settings log (`{k:"server-profile", icon, banner}` / `{k:"emoji", id, name, img}`,
call sites `app.js:5572-5577, 25563-25565`). Custom emoji are 128×128 WebP, or an original GIF if
≤190 KiB (`app.js:25371-25373, 25543-25562`).

### 2.4 Exact crypto parameters (must match byte-for-byte)

| Parameter | Value |
|---|---|
| Cipher | AES-256-GCM (WebCrypto `AES-GCM`), 12-byte random IV, 128-bit tag appended to ciphertext |
| Key bytes | channel files: the epoch/channel key material (32 bytes); own-key files: 32 random bytes from `getRandomValues` |
| AAD | UTF-8 of `"file:" + storagePath` (channel, profile pics, server icons/emoji) or `"note-file:" + storagePath` (notes) |
| IV encoding | `b64u(iv)` for own-key/profile/note; channel files: `["e"+e+":"]` or `["c"+v+"."+chId+":"]` prefix then `b64u(iv)` |
| Ciphertext | raw bytes of WebCrypto output (`ct ‖ tag`), uploaded as `application/octet-stream` |
| Size overhead | +16 bytes (tag) compared to plaintext; the 64-byte `needsBig` slack leaves room for the tag (and small overheads) so a normal-bucket ciphertext of a file that passed `addFiles` stays under the 10 MiB object limit |

Verification vectors are easy to mint with the MCP reference: `hive-mcp.mjs:150-170` has the identical
`seal`/`unseal`/`decryptFile` in dependency-free Node (WebCrypto) and `mcp/test.mjs` exercises
attachments end to end. A Rust implementation should reproduce its own round-trip **and** decrypt a
ciphertext produced by the Node code (or vice versa) for a fixed path/key/iv.

---

## 3. Upload pipeline: composer → bucket → message

### 3.1 Entering the composer

Three entry points, all ending in `addFiles(list, toThread = false)` (`app.js:9847-9866`):

- file picker: `$("fileInput")` for the channel composer (`app.js:30840-30841`), `$("tFileInput")`
  for a thread (`:13778-13779`);
- paste: one global `window` `paste` listener: target inside `#threadPane` goes to the thread
  composer, other inputs/dialogs are ignored, otherwise the channel composer
  (`app.js:30855-30864`);
- drag&drop on `#main` (`app.js:30865-30876`), and on the thread panel (`:13847-13855`).

`addFiles` per file:

1. if `into.length >= MAX_FILES` → toast `Max 10 files per message` and stop;
2. `shrinkImage(file)` (`app.js:9831-9844`): only `image/png|jpeg|webp`; if size > 4 MiB or the long
   side > 4096 px, redraw to long side ≤ 2560 px as WebP quality 0.9 (only if smaller than the
   original), renaming to `.webp`;
3. if `f.size > maxFile()` → toast `"<name> is over 10 MB"` / `50 MB` for trusted, skip;
4. skip zero-byte files; build the tray item
   `{file, name: clean(name,120) || default, type: f.type || "application/octet-stream", size, url, w, h}`;
   images get an object URL and `w`/`h` from `createImageBitmap`;
5. `renderTray` draws previews + the "1 View once" toggle (`vofTray`).

The tray array is `S.attach` for channels (`app.js:963`), `T.attach` for threads; it is not persisted.

### 3.2 Send path

`submitComposer` (`app.js:13000-13042`) builds `payload = {k:"msg", t}` (plus reply/expiry/later/
silent flags), checks `P.ATTACH` permission when the server is "secured" (`:13024`), calls
`vofOut` to decide `vo1` (view-once, §8), then `sendCheck` (preview-before-send setting, no file
I/O), moves the tray files into a local `files` array, and calls
`sendOptimistic(s, {chId}, payload, files)`.

`sendOptimistic` (`app.js:13949-13975`) creates a **local optimistic message** shown immediately
(`uploading…` names), and `deliverLocal` (`app.js:13976-13998`) does the real work:

```js
if (attach.length && !payload.f && !payload.vf) {
  const chId = where.t ? where.t.chId : where.chId;
  await ckBeforeSend(s, chId);                            // rotate a due private-channel key first
  try { payload.f = await uploadAttachments(s, s.channels.get(chId) || {}, attach); vofMove(payload); }
  catch (e) { /* "Upload failed: …" or "Image uploads aren't set up yet: run setup-storage.sql in Supabase" */ }
}
if (where.t) await sendThreadEvent(s, where.t, payload);
else await sendEvent(s, where.chId, payload);   // sign + seal + insert
```

`uploadAttachments(s, c, list)` (`app.js:9887-9906`) — the exact upload loop:

```js
for (const a of list) {
  const bytes = new Uint8Array(await a.file.arrayBuffer());
  const big = needsBig(bytes.length);                       // plaintext > 10 MiB - 64
  const path = big ? await bigPath(s.id) : `${s.id}/${rand(18)}`;
  const meta = { p: path, name: a.name, type: a.type, size: a.size };
  if (big) meta.b = 1;
  if (a.w) { meta.w = a.w; meta.h = a.h; }
  if (a.voice) meta.voice = a.voice;                        // voice messages
  if (c.plain) await s.conn.upload(path, bytes, a.type, big);        // open channel: plaintext bytes
  else {
    const { iv, data } = await encryptFile(s, path, bytes, c.id);     // ciphertext, channel key
    meta.iv = iv;
    await s.conn.upload(path, data, "application/octet-stream", big);
  }
  out.push(meta);
}
```

Notes:

- The **plaintext size** (`a.size`) is what goes into `size` for display; the object is
  `size + 16` bytes when encrypted.
- The file is uploaded **before** the message row exists, so a failed send leaves an orphan object in
  the bucket forever (no delete). A retry after an upload failure re-uploads (new IV/path, and a new
  ticket for big files); a retry after only the row insert failed reuses the already-built `payload.f`
  (the `!payload.f` guard in `deliverLocal`), so those objects are reused.
- `payload.f` is set **before** `sendEvent` signs, so the attachment refs are covered by the
  signature and sealed in the row.
- Threads use the thread's channel (`where.t.chId`) for both path and key; the file's folder is still
  the server id.
- A "sending" attachment's names are shown from `m.upNames` until the real row arrives
  (`app.js:13966, 14031-14067`).

### 3.3 Plain-channel branch

The channel object's `c.plain` selects the branch. There is no encryption and no `iv` in the ref;
`Content-Type` is the claimed MIME. Everything else (path, `b`, ticket, `f`/`vf` shape) is identical.
View-once is refused in open channels (`vofOut`/`vofTray`, `app.js:20168, 20181`).

### 3.4 Threads, DMs, forum posts

All go through the same `uploadAttachments`/`cleanFiles` pair. Forum/thread creation with files
(`app.js:6466-6500`) uses the same checks (`maxFile()`, `P.ATTACH`) and files array.

### 3.5 Forwarding files (`reuploadFiles`, `app.js:20958-20977`)

Forwarding downloads+decrypts each source file (≤ `MAX_FILES`), then re-encrypts for the destination:
`big = needsBig(bytes.length)` (needs a trusted sender too), new path/ticket, same meta
(`name/type/w/h/voice`), `size: bytes.length`; failures are counted and reported as
`fw.lost` (`cleanFw`, `app.js:20919-20928`; header `renderFwHead`, `:20944-20952`). A forwarded
big file therefore consumes a fresh big-file ticket of the *forwarding* account.

### 3.6 Demo mode (`?demo`)

`demoConn.upload` keeps files in a `Map` in open tabs and mirrors files < 200,000 bytes into
`localStorage["hive-demo-file-<path>"]` as base64 (`app.js:913-951, 937-949`); `download` reads the
map, then localStorage, else throws `"not in this tab"`. Notes have a parallel
`noteDemoFiles`/`hive-demo-file-` path (`app.js:23784-23799`). Not needed for a Rust client, listed so
the semantics of the JS are not confused with real storage.

---

## 4. Message payload: the `f: [...]` array (and `vf` for view-once)

### 4.1 Where it lives

Attachments travel **inside the message event payload**, which is:

- encrypted channel: JSON `{k:"msg", t, f:[…], …}`, signed (`signEvent`, `app.js:557-567`), sealed
  with the row key (server key version / private-channel key) and inserted as
  `messages(server, room, iv, ct)` — `sendEvent` `app.js:12747-12762`, `rowFor`/`sealRow`
  `app.js:4094-4102, 3956-3969`;
- open channel: plain JSON with row `iv = "plaintext"` (`plainRow`, `app.js:4104-4107`).

On receipt `handleRowInner` constructs the message and calls
`cleanFiles(p.f, pt, s.id)` / `cleanFiles(p.vf, pt, s.id)` (`app.js:9309-9312`; thread equivalent
`:13258-13262`); only the cleaned array is exposed as `m.files` / `m.vf`.

### 4.2 Sender-side entry (exact keys and insertion order)

`uploadAttachments` builds `meta` as `{p, name, type, size}` then conditionally appends `b`, `w`/`h`,
`voice`, and (inside the encrypted branch only) **`iv` last**. JSON key order is irrelevant on read.
Literal examples:

**Encrypted-channel image (`hive` bucket, protected server epoch 3):**

```json
{"k":"msg","t":"the new banner","n":"Alice","s":"<22-char uid>","es":"native",
 "f":[{"p":"5d0c…64hex…9f/3Kq8…24chars","name":"banner.png","type":"image/png","size":184320,
       "w":1280,"h":720,"iv":"e3:9VtQ2r…16chars"}]}
```

**Encrypted-channel big file (`hive-big`, trusted sender):**

```json
{"k":"msg","t":"",
 "f":[{"p":"5d0c…64hex…9f/1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d-Ab3dEf6hJk9mNp2Q",
       "name":"talk.mp4","type":"video/mp4","size":26214400,"w":1920,"h":1080,"b":1,
       "iv":"e3:9VtQ2r…16chars"}]}
```

**Open (plaintext) channel text file — no `iv`:**

```json
{"k":"msg","t":"notes","n":"Alice","s":"<uid>","es":"native",
 "f":[{"p":"5d0c…64hex…9f/3Kq8…24chars","name":"notes.txt","type":"text/plain","size":1234}]}
```

**Voice message (encrypted channel):**

```json
{"k":"msg","t":"",
 "f":[{"p":"5d0c…64hex…9f/3Kq8…24chars","name":"voice-message.webm","type":"audio/webm",
       "size":51234,"voice":{"d":12.4,"w":[0,3,17,…64 numbers 0..255…],"tx":"optional transcript"},
       "iv":"e3:9VtQ2r…16chars"}]}
```

**View-once (encrypted channel only):** the same file entries, but under **`vf`** instead of `f`,
and the message carries an `exp` at most 7 days out:

```json
{"k":"msg","t":"","vf":[{"p":"…","name":"photo.jpg","type":"image/jpeg","size":90000,"w":1280,
                         "h":720,"iv":"e3:…"}],"exp":1765...}
```

### 4.3 Field table (`f` / `vf` entries)

| Field | Type | Set by | Read by | Meaning / validation |
|---|---|---|---|---|
| `p` | string | sender | `cleanFiles` | storage path, **must** start `<serverId>/` and match `/^[0-9a-f]{64}\/[A-Za-z0-9_-]{8,64}$/`; max 64 chars after folder |
| `iv` | string \| absent | sender (encrypted branch only) | `cleanFiles`, `decryptFile` | layered IV string (§2.1); on receive must be a string ≤ 40 chars when `plain` is false; forced to `null` for plaintext rows. Absent/null ⇒ bytes stored plaintext |
| `name` | string | sender | UI, download | `clean(name,120)`, default `"file"`; untrusted display string, never used as a path on the server |
| `type` | string | sender | previews, display | lowercased, sliced to 100; default `"application/octet-stream"`; **never trusted for rendering** (see §6) |
| `size` | number | sender | UI, preview auto-load decision | claimed plaintext byte count (`Number.isFinite`, else `0`); preview and view-once loads cap the actual downloaded bytes by `fileCap(f)+1024` |
| `w`, `h` | number | sender (images) | layout | claimed pixel size; clamped to 1..20000, `0` = unknown; only set for images when `createImageBitmap` worked |
| `b` | `1` | sender | bucket choice | only kept when the path matches `/^[0-9a-f]{64}\/[0-9a-f]{32}-/`; means "in `hive-big`" |
| `voice` | object | sender (voice) | player | `{d, w, tx?}`; `d` duration s (0.1 steps, 0.1..VOICE_MAX+5), `w` 1..128 ints 0..255, `tx` optional transcript ≤ 4000 sanitized chars; kept only on `audio/*` types (§7) |

`cleanFiles` itself (`app.js:9713-9729`): slices to `MAX_FILES`, drops entries whose `p`/`iv` fail
validation, clamps `name/type/size/w/h`, adds `b`/`voice` via the path check and `voiceKeep`. A
payload cannot reference another server's file (folder must equal the current server id) and cannot
smuggle a multi-MB name/type string (length clamps).

### 4.4 Attachment-related rendering entry points

`renderFiles(s, m, body)` (`app.js:9770-9797`) iterates `m.files`:

- `f.voice` → `voiceFile` player (§7);
- image (`isImage(f)` = type in `IMG_TYPES` = png/jpeg/gif/webp/avif/bmp, `app.js:9700-9701`) →
  inline thumbnail button sized from `w/h` (scale ≤ 1, ≤400×300, min 40 px), loaded via `fileUrl`,
  click opens the full-screen `openViewer` (`app.js:9814-9827`); SVG is deliberately not in the set;
- video (`isVideo(f)`, types mp4/webm/ogg/quicktime, `app.js:21522-21523`) and `prefs.chat.embeds` on →
  `videoFile` click-to-load player (§6.7); embeds off → falls through to previews/cards;
- otherwise `filePreview(s, f) || fileCard(s, f)` — a download card (`fileCard`,
  `app.js:9799-9811`: name, `fmtSize`, download icon, click = `downloadFile`).

`m.vf` renders a placeholder card, never a file (§8). Notification/reply snippets use
`snippet()` (`app.js:9704-9711`): `🎤 Voice message`, `📷 Image`, `📎 <name>`, `📎 N files`,
`📷 Photo · view once` etc.

---

## 5. Download and decrypt

### 5.1 Reference path

`fileBytes` (`app.js:20954-20957`) is the canonical helper:

```js
async function fileBytes(s, f) {
  const bytes = await s.conn.download(f.p, !!f.b);       // public GET, bucket = f.b ? "hive-big" : "hive"
  return f.iv ? decryptFile(s, f.p, f.iv, bytes) : bytes;
}
```

`fileUrl` (`app.js:9746-9760`) wraps it into a cached `blob:` URL:

```js
const fileCache = new Map();  // path -> Promise<blob url>
function fileUrl(s, f) {
  if (!fileCache.has(f.p)) {
    const job = (async () => {
      const bytes = await s.conn.download(f.p, !!f.b);
      const plain = f.iv ? await decryptFile(s, f.p, f.iv, bytes) : bytes;
      return URL.createObjectURL(new Blob([plain], { type: isImage(f) || isVideo(f) ? f.type : "application/octet-stream" }));
    })();
    job.catch(() => fileCache.delete(f.p));   // a failure is retried on the next draw
    fileCache.set(f.p, job);
  }
  return fileCache.get(f.p);
}
```

`downloadFile` (`app.js:9761-9768`) makes an `<a download=name>` from that blob URL; the same helper
backs the image viewer's "Save", the context menu's "Save …", and preview download buttons.

### 5.2 Exact decrypt algorithm (Rust)

```
1. bucket = f.b == 1 ? "hive-big" : "hive"
2. GET {supabaseUrl}/storage/v1/object/public/{bucket}/{f.p}          // raw ciphertext or plaintext
3. if f.iv == null: plaintext = bytes; done
4. l = layerOf(f.iv):
     "x:"…         -> reject (never valid for files)
     "c<v>[.<chId>]:" -> L="c", cv=v, ch=channelId|null, rest=b64u nonce
     "e<e>:"        -> L=e, rest=b64u nonce
     else           -> L=0, rest=f.iv
5. key = L=="c" ? channel_key(server, ch, cv) : epoch_key(server, L)
     (L=0 -> the original secret-derived key version 0; if this client joined by invite and never
     got version 0, the file fails with "no key for this file")
6. plaintext = AES-256-GCM_open(key, nonce=b64uDecode(rest), aad=utf8("file:"+f.p), ct=bytes)
7. UI always wraps plaintext in a blob URL with a *safe* MIME (own allowlist or sniffed image type),
   never the sender's string, except images/videos where the type was already checked against the
   app's own list.
```

Failure modes: `"no key for this file"` (missing key version, e.g. a newly joined member and old
epoch keys), `"The message couldn't be decrypted (damaged or not from this server)"` (MCP wording),
generic `"Couldn't download that file"` toast. There is no chunking/range/resumable download: the
whole object is fetched with `arrayBuffer()` in one go (`app.js:835-839`).

### 5.3 Size caps on download

- `fileCap(f)` (`app.js:1358`) is used by previews (`fpBytes`, `app.js:29235-29239`) and view-once
  loads (`vofLoad`, `app.js:20240`): they throw if actual bytes > `fileCap(f) + 1024`. Plain downloads
  (`fileUrl`/`downloadFile`) have no such client cap beyond what the user asks for.
- The MCP refuses a download when `Content-Length > MAX_FILE + 64` (`hive-mcp.mjs:3989`) — it never
  supports `hive-big`.
- A Rust client should cap at 50 MiB (`BIG_FILE`) + 64 and ideally enforce the per-bucket limit.

### 5.4 Cross-check reference: the MCP server

`mcp/hive-mcp.mjs` is a complete dependency-free Node client of the same backend and implements
attachment download/decrypt in ~30 lines: `layerOf` (`:130-137`), `decryptFile` (`:168-170`),
`cleanFiles` (`:437-451`), `hive_get_attachment` (`:3962-4013`, always bucket `hive`, image ≤ 5 MiB
inline, text ≤ 256 KiB, else `save_to`). Use it as an executable oracle (it is tested by
`mcp/test.mjs`). Known gaps to **not** copy: no `hive-big`/`b`, no `voice` field, no previews/voice.

---

## 6. Previews (text, Markdown, JSON, CSV, code, audio, video, PDF)

Header comment with the full rules: `app.js:29189-29199`; defaults: `prefs.chat.files = true` and
`prefs.chat.embeds = true` (`CHAT_DEF`, `app.js:14662-14666`); settings switches say "File previews"
and "Video embeds" (`app.js:16777-16778`).

### 6.1 Gate and classification

`filePreview(s, f)` (`app.js:29226-29234`) returns `null` when `!prefs.chat.files` or `f.voice`, else
classifies with `fpKind(f)` (`app.js:29211-29223`) and dispatches. `fpKind` order matters:

1. audio: `FP_AUDIO_T[f.type]` (own MIME map) or `FP_AUDIO[ext]` (mp3, mpga, ogg, oga, opus, wav,
   m4a, aac, flac, weba) → `{k:"audio", mime:<our mime>}`;
2. video: `VIDEO_TYPES.has(f.type)` or `FP_VIDEO[ext]` (mp4, m4v, webm, mov, ogv) →
   `{k:"video", mime}`;
3. `pdf` extension or `application/pdf` → `{k:"pdf"}`;
4. `md`/`markdown`/`text/markdown` → `{k:"md"}`;
5. `json`/`application/json` → `{k:"json"}`;
6. `csv`/`tsv`/`text/csv`/`text/tab-separated-values` → `{k:"csv", tab}`;
7. code extension set `FP_CODE` (`app.js:29201-29203`, ~60 extensions incl. `svg`, `html`, `sql`,
   `diff`, `dockerfile`, `makefile`) → `{k:"code", ext}`;
8. `txt`/`log`/`text` or any `text/*` type → `{k:"text"}`;
9. otherwise `null` → download card.

Extension comes from the *name* (`fpExt` lowercases, `app.js:29209`); the type string is only a
hint. The checks run against the app's own MIME tables, never passing the sender's `f.type` to the
browser for media.

### 6.2 Shared plumbing

- `fpBytes(s, f)` — `fileBytes` + cap `fileCap(f) + 1024` (throws `That file is bigger than Hive
  allows`).
- `fpUrls: Map<"path|mime", Promise<blob URL>>` (`app.js:29240-29249`) — one blob URL per file+MIME,
  type always from the app's allowlist; failures evicted for retry.
- `fpHead` — name, `fmtSize`, label ("audio"/"PDF"/"text"/"Markdown"/…), download button.
- "only one thing plays at a time": `fpOnly` pauses other `.fp audio`/`.vid video` and the current
  voice player (`app.js:29257-29260`).
- `videoEls`/`keepVideo` reuse a media element across redraws so playback survives rerenders
  (`app.js:21532-21536`).

### 6.3 Text-like files (`fpText`, `app.js:29351-29391`)

- Lazy by size, using the **claimed** `f.size`: `≤ FP_AUTO` (256 KiB) starts decrypting when the
  element scrolls near the viewport (IntersectionObserver, `fpWatch`, `:29313-29326`); bigger files
  show a "Show a preview (decrypts X)" button and load only on click.
- `fpLoad`/`fpDecode` (`app.js:29327-29350`): caps decoding at `FP_TEXT` = 200 KiB, strips a UTF-8
  BOM, normalises CRLF→LF, and treats the file as binary if >5 % of the first 8 KiB are control
  chars (NUL makes it binary immediately; tab/LF/CR/FF/ESC allowed). Binary-looking → "no preview,
  download it".
- Render (`fpRender`, `:29393-29406`):
  - `md` (and ≤ FP_MD = 40 KiB) through Hive's own message formatter `fillText(t, text, {md})` —
    elements and `textContent` only, links like messages, no HTML/images; longer Markdown falls back
    to a code block;
  - `json` (not cut) pretty-prints via `JSON.parse` + `JSON.stringify(_, null, 2)`;
  - `csv/tsv` → a small table (`fpTable`, `:29408-29431`): simple quoted-field parser, delimiter
    auto-detected (tab, or `;` if it beats `,`), max `FP_ROWS`=100 rows and `FP_COLS`=30 columns,
    cells 300 chars, "first 100 rows" note;
  - `code` (and md/json fallbacks) → `<pre><code>` with syntax highlighting if available
    (`highlightInto`), else `textContent`;
  - `text` → `<pre><code>` plain.
- Folding: if the rendered line count > `FP_FOLD` = 12, the view is folded and a "Show more/Show
  less" button toggles it; opened paths are remembered (`fpOpen`).
- "Only the first 200 KB is shown" note when truncated.
- Content is **hostile**: never `innerHTML`, never executed; `textContent` everywhere except
  `fillText`'s safe element builder.

### 6.4 Audio (`fpAudio`, `app.js:29263-29285`)

Card with "Play (decrypts it first)" button. On click: `canPlayType(<our mime>)` check happened in
`filePreview`; decrypt to a blob URL via `fpUrl` (own MIME), then append an `<audio controls
preload="metadata">` and play. Never autoplays; one player at a time (`fpOnly`); on failure a toast
"Couldn't load that audio file".

### 6.5 PDF (`fpPdf`, `app.js:29288-29304`)

"Open PDF ↗" button. On click: decrypt via `fpUrl(.., "application/pdf", check)` where check
requires the magic `%PDF-` (bytes `25 50 44 46 2d`, `fpIsPdf`), then open a blob URL in a new tab
(`target=_blank rel="noopener noreferrer"`; `a.click()`), i.e. the browser's PDF viewer, never the
app's origin. Wrong magic → "That file isn't really a PDF. Download it instead."

### 6.6 Video (`fpKind` → `videoFile`/`fpUrl`), `app.js:21568-21594, 29230`

Click-to-load ▶ box; decrypt with own MIME from `FP_VIDEO`/`VIDEO_TYPES`, `<video controls autoplay
playsinline>`; **muted** for uploads (`muted: true`), so playback needs an explicit unmute; the
`filePreview` path also checks `fpCanPlay("video", mime)` before offering the player; the
`prefs.chat.embeds` switch turns players off entirely (plain file card instead). YouTube/link embeds
are separate from attachments (`renderEmbeds`, `app.js:21521-21567`).

### 6.7 Images

Inline in messages via `fileUrl` + `sniffType` for profile pictures/icons (`imgUrl` sniffs
PNG/JPEG/GIF/WebP magic, `app.js:8906-8928`); message images use the validated `f.type` for the blob
and are decoded by `<img>`. Full-screen viewer `openViewer` (`app.js:9814-9827`): Save + Close,
`fileUrl` again (cached), failure text "Couldn't load image". SVG is never rendered (not in
`IMG_TYPES`; as a `.svg` file it is shown as *code text* via `FP_CODE`).

### 6.8 Preview-related caches

`fpDone` (path → decoded text/bin, ≤60 entries), `fpJobs` (path → promise, ≤100), `fpOpen` (paths
expanded), `fpUrls` (path|mime → blob URL), `fileCache`, `imgReady`/`imgJobs` (`app.js:8904`),
`videoEls`/`keepVideo`. None are persisted; a reload re-downloads and re-decrypts. (IndexedDB keeps
only message/settings caches; attachment bytes are never stored locally by Hive — see
`docs/map/state-sync.md:569`.)

---

## 7. Voice messages

Comment block: `app.js:21596-21608`; constants `:21609-21613`. A voice message is **an ordinary
encrypted attachment** (one file, `audio/*`) whose `f` entry also carries `voice: {d, w, tx?}`, sent
from the normal composer message path with empty text.

### 7.1 Recording (`voiceStart`, `app.js:21674-21709`)

- Only where `voiceTarget(k)` says I may post and may attach (`P.ATTACH` when the server is secured),
  `app.js:21641-21652`; the 🎤 button is inserted next to each message box (`voiceSync`, `:21654-21666`).
- `navigator.mediaDevices.getUserMedia({audio:{echoCancellation, noiseSuppression, autoGainControl}})`;
  `MediaRecorder` with `audioBitsPerSecond: 32000`, prefers
  `audio/webm;codecs=opus`, `audio/mp4`, `audio/webm`, `audio/ogg;codecs=opus` (`VOICE_TYPES`,
  `:21610`); the stored type is the base MIME (`audio/webm` etc.), falling back to `audio/webm`.
- Live timer + level meter (AnalyserNode, 32 bars); stop by button, Esc, or the 300 s cap
  (`VOICE_MAX`, `voiceTick`/`cap`, `:21710-21713`).
- `voiceStopped` (`:21749-21763`): `blob = new Blob(chunks, {type})`; refuses empty (`Nothing was
  recorded`), > `MAX_FILE` (`That recording is over 10 MB`), duration < 0.5 s (`That was too short
  to send`); computes `voice` and shows a preview with Send / Discard.

### 7.2 Waveform/duration (`voiceAnalyze`, `app.js:21766-21777`)

Decode with `OfflineAudioContext(1,1,44100)`: `d = buffer.duration` (else the recorder timer), then
`voicePeaks` = `VOICE_PEAKS`=64 RMS slices across all channels; normalise by the loudest value
(floor 0.02) to integers 0..255. If decoding fails, resample the live meter levels
(`voiceResample`, `:21789-21797`). Rounded to 0.1 s, min 0.1, max `VOICE_MAX+1`. Payload:
`{d: <seconds>, w: [64 ints 0..255]}`, sent through `uploadAttachments` exactly like a file.

### 7.3 Sending (`voiceSend`, `app.js:21851-21874`)

- Re-checks the target, slowmode, `ensureName()`;
- payload `{k:"msg", t:""}` (+ reply if the composer was replying), **no text**;
- attachment: `{file: blob, name: "voice-message.<ext>", type, size, url:null, w:0, h:0, voice}` with
  `ext` from `audio/mp4→m4a, audio/aac→aac, audio/mpeg→mp3, audio/ogg→ogg, else webm`
  (`:21866-21867`);
- `sendOptimistic(...)` → normal upload/encrypt/seal; the file is stored in `hive` (or `hive-big` if
  > 10 MiB−64, unlikely given the 10 MB recording cap) with the channel key as in §2;
- the local composer/panel is discarded after the optimistic send.

### 7.4 Receive validation (`cleanVoice`, `app.js:21616-21628`; kept by `voiceKeep`, `:21630`)

| Field | Rule |
|---|---|
| `d` | finite number, `0 < d ≤ VOICE_MAX + 5` (305); stored as `max(0.1, round(d*10)/10)` |
| `w` | array, length 1..128, every element an integer 0..255 (the app sends 64) |
| `tx` | optional string ≤ `VOICE_TX_MAX`=4000 chars after CRLF→LF and stripping C0 controls (except tab/LF), DEL and bidi controls; stored trimmed |
| type gate | `voice` is kept only when the file's cleaned `type` matches `^audio\/[a-z0-9.+-]+$`; older clients see a plain audio file |

Any failure makes `voice` disappear → the file still exists and previews as audio (§6.4). Voice files
are never view-once (`vofKind` returns null for `f.voice`, `app.js:20131-20137`).

### 7.5 Playback (`voicePlayer`/`voiceToggle`/`voiceAudio`, `app.js:21877-21977`)

- Small custom player in the message: ▶/❚❚, waveform bars from `voice.w` (height
  `max(10, h/255*100)%`), current/total time (`fmtVoice`), speed button cycling
  `VOICE_SPEEDS` = 1×, 1.5×, 2× (`playbackRate`).
- Click or ←/→/Home/End on the waveform seeks (`voiceSeek`); Space/Enter toggles.
- **Nothing downloads until play**: `voiceAudio(st)` → `getUrl()` = `fileBytes(s, f)` + blob URL with
  `f.type` → `new Audio()` (never in the document, no controls), awaits metadata, fixes missing
  duration on MediaRecorder WebM via `durationchange` (≤3 s wait), then plays.
- One player at a time (`vNow`), pausing file-preview audio/video; failures → toast "Couldn't load
  that voice message".

### 7.6 Transcript (`tx`, `app.js:21604-21605, 22242-22245`)

An optional, plugin-provided (`voice:attach` permission) transcript; stored as `voice.tx`, shown
under the player (`vtxDraw`); ≤4000 chars, sanitized by `cleanVoice`; older clients drop the field
while the audio keeps working. A Rust client can ignore it on display but must preserve/validate it
when re-forwarding (forwarding copies `f.voice` verbatim, `app.js:20970`).

---

## 8. View-once attachments (`vf`)

Comment block: `app.js:20096-20222`; layout `VOF_GRACE`=30 s, `VOF_MAX`=7 days (`:20123-20125`).

- The composer attach tray has a per-message "1 View once" toggle (`vofTray`, `app.js:20176-20192`);
  only pictures, videos and text-previewable files (img/video/text/md/json/csv/code), never audio
  voice files; **not available in open channels** (anyone with the public key could read them).
- At send: `vofOut` sets `payload.vo1 = true`; after upload `vofMove` renames `payload.f` →
  `payload.vf` (`:20165-20173`). The row gets an `exp` at most `VOF_MAX` after sending
  (`expField`/`exp` machinery of disappearing messages).
- The `vf` entries are **the same file metadata as `f`** and are encrypted/uploaded exactly the same
  way. Older clients ignore `vf` and show only the text (a file-only view-once message is invisible
  there).
- Display: a placeholder card only (`vofCard`, `:20195-20206`); a click calls `vofOpen` (`:20246`),
  which downloads+decrypts **in memory without the file cache** (`fileBytes`), shows it full-screen
  with no Save/copy/drag/context menu, and revokes the blob URL on close. Opening posts a signed
  `{k:"seen", ids:[id], exp, o:1}` row so the sender and other devices know; the opener remembers
  `"<server id>|<message id>"` locally to prevent a re-open after reload.
- It disappears from the app view after everyone who can see the channel (bots excluded) has opened
  it + `VOF_GRACE`, at the latest `VOF_MAX`; the encrypted object stays in the bucket forever. No
  forward/save menu; the MCP refuses view-once attachments (`hive-mcp.mjs:3978`).
- View-once mode (the separate ephemeral-message feature) reuses/open the same rows — see
  `docs/map/features.md` and `setup-viewonce.sql`; not attachment-specific.

---

## 9. Other files in the same storage

These share the bucket, key rules and encryption, but have their own payloads elsewhere:

| Thing | Payload / where | Encryption | Path | Code |
|---|---|---|---|---|
| Message/thread attachment | `messages.ct` `f`/`vf` | channel/server key, AAD `file:` | `<serverId>/<rand>` or ticket | §3, §4 |
| Profile picture / banner / per-server picture | profile event `{k:"member"/"profile", av, bn, sav}` inside the server settings log (sealed with server key) | own per-file key + `k` in ref, AAD `file:` | `<64 hex>/<rand>` | `app.js:8728-8748, 8941-8951, 9163-9185` |
| Server icon / banner | `{k:"server-profile", icon, banner}` in settings log | server key, `iv` layer | `<serverId>/<rand>` | `app.js:5561-5580, 8952-8956` |
| Custom emoji image | `{k:"emoji", id, name, img}` in settings log | server key | `<serverId>/<rand>` | `app.js:25371-25373, 25540-25568` |
| Note attachment | inside sealed note body `{v:1, t, f?}` in `hive_notes` | own per-file key + `k`, AAD `note-file:` | `<64 hex>/<rand>` (+ big ticket) | `app.js:23773-23834` |
| Notification sound (custom) | **not** storage: `localStorage["hive-sound-custom"]` (≤400 KB, this browser only) | none | — | `app.js:10146-10169` |

Notes-file limits: `NOTE_FILES` = 10 per note (`app.js:23778`), each ≤ `maxFile()`;
`noteFilesOk` validates the ref list on read; deleting a note leaves its ciphertext (the key went
with it). Note files may live in `hive-big`, which needs a trusted account just like messages.

---

## 10. Limits and quotas (master table)

| Limit | Value | Scope | Enforced by | Anchor |
|---|---|---|---|---|
| Attachments per message | 10 | one message | client composer + receiver `cleanFiles` slices | `app.js:63, 9716, 9851` |
| Normal per-file plaintext | 10 MiB nominal; practically **10 MiB − 64 B** for untrusted, because `needsBig(n)` is `n > MAX_FILE − 64` and would send it to `hive-big`, where `bigPath` refuses untrusted accounts | per file | `addFiles` check `size > maxFile()`; `needsBig` | `app.js:62, 1357-1360, 9854` |
| Trusted per-file plaintext | 50 MiB | per file | `maxFile()`/`fileCap()` | `app.js:1355, 1357-1358` |
| Bucket object size (`hive`/`hive-big`) | 10,485,760 / 52,428,800 bytes | every PUT | Supabase `file_size_limit` | `setup-storage.sql:8-10`; `setup-trusted.sql:279-281` |
| Big-file tickets | 60/hour, 400/day, 2 GB/day uploaded | per trusted account | `hive_big_ticket` | `setup-trusted.sql:244-254` |
| Ticket lifetime / scope | 30 min, one object, account must still be trusted | per ticket | `hive__big_ok` + policy | `setup-trusted.sql:60, 261-276` |
| Voice recording | ≤300 s, ≤10 MiB blob | per message | recorder cap + `MAX_FILE` check | `app.js:21609, 21706, 21755` |
| Voice peaks | 1..128 ints 0..255 (app sends 64) | per voice file | `cleanVoice` | `app.js:21616-21628` |
| Note attachments | 10 per note | per note | `noteFilesOk` slices | `app.js:23778-23783` |
| Text preview auto-decrypt | claimed size ≤256 KiB; decode ≤200 KiB; Markdown inline ≤40 KiB; CSV 100×30 | per preview | `fpText`/`fpDecode`/`fpTable` | `app.js:29200, 29327-29350, 29351-29374` |
| Image downscale before send | >4 MiB or >4096 px → ≤2560 px WebP q0.9 | per image attachment | `shrinkImage` | `app.js:9831-9844` |
| Profile/server pictures | avatar & server picture 256×256, banner 600×240, server icon 256×256, WebP q0.86; emoji 128×128, GIF ≤190 KiB | per upload | `cropImage` call sites | `app.js:5600-5602, 9113-9117, 9159, 25373` |
| Storage request flood | none in SQL (Supabase project quota only) | project | documented skip | `setup-hardening.sql:101-106` |
| Delete | impossible from the app; dashboard only | any object | no policy / Supabase restriction | `setup-storage.sql`, `reset-everything.sql:47-52` |

Sizes in the payload (`f.size`) are the sender's **plaintext** claim; the ciphertext object is 16
bytes larger (+ IV string inside the payload only). The 64-byte `needsBig` slack is what keeps a
just-under-10 MiB plaintext file's ciphertext under the bucket's 10 MiB object limit.

---

## 11. Failure modes and operator setup (what a client will see)

| Missing / broken | Effect | App message |
|---|---|---|
| `setup-storage.sql` not run | no `hive` bucket/policy; every attachment upload fails; notes files, avatars, server icons, custom emoji too | `Image uploads aren't set up yet: run setup-storage.sql in Supabase` (upload path converts "bucket" errors, `app.js:8958, 13985`); plain-channel mentions `run setup-storage.sql` |
| `setup-trusted.sql` not run | `hive_my_flags` absent → `ACCF` stays false → over-limit files refused; no big bucket | over-10-MB file: `Files can be 10 MB at most`; `bigPath` junk-ticket path says `Big file uploads aren't set up yet: run setup-trusted.sql in Supabase` (`app.js:1374`) |
| `hive-big` bucket/policy absent but flags trusted | big uploads fail at storage (RLS 42501 / bucket not found) | "Upload failed: …" |
| Ticket already used / expired / account untrusted meanwhile | policy refuses the INSERT (403 RLS) | "Upload failed: …" toast, message marked failed with Retry |
| Key version missing (new member, old epoch file; removed member) | download works, decrypt fails | `no key for this file` → "Couldn't download that file" / preview retry |
| Wrong/corrupt path, renamed object | AES-GCM auth fails (AAD path mismatch) | decrypt error, "damaged or not from this server" |
| Duplicate object name (`upsert:false`) | 4xx from storage | "Upload failed: …" |
| Bucket over quota / 402/429/503 | Supabase-wide brake stops requests for a while (`netFetch`/`NET_BRAKE_MS`, `app.js:720-759`) | status line + one toast |

Setup order in the reference docs: `setup.sql` → (accounts/servers/notes/friends/…) → storage
(`setup-storage.sql`) → `setup-trusted.sql` **last** (it replaces four functions from
accounts-v2/notes/friends and adds the trusted tier; re-run after any of those). See
`docs/map/data-model.md` §9/§10 and `upstream-hive/README.md`.

---

## 12. Accepted tradeoffs / security notes a reimplementation must preserve (or consciously change)

1. **Files are not per-message (or per-file) keys.** Channel files inherit the server/channel key
   version: a file is exactly as secret as every other row sealed with that key version, and rotating
   to remove someone does not retroactively hide already-uploaded files from them (the same property
   as old messages). AAD `file:<path>` only binds ciphertext to its path — it is not a key
   commitment.
2. **Storage is public-read, insert-only.** Anyone with the anon key can PUT into `hive` under a
   64-hex folder (unlimited count; only the 10 MB object limit and Supabase project quota apply) and
   anyone with the exact public URL can GET. Confidentiality of encrypted-channel files rests on the
   path never leaving the sealed payload; the path is in plaintext in `storage.objects`, which is
   reachable only with storage credentials, not through the app's APIs.
3. **Open channels' files are plaintext** with the sender's MIME type — deliberately readable with
   the public key (MCP/Claude use case), including the possibility of a `text/html` object served
   from the Supabase origin (not the app origin).
4. **No delete/overwrite**: deleting a message or a whole Hive leaves ciphertext objects behind;
   the operator must empty buckets by hand. No legal/retention controls exist.
5. **No server-side scanning, thumbnailing, transcoding, AV, or encryption-at-rest beyond
   ciphertext.** All previews are client-side, downloads are full-object.
6. **Client-side trust boundaries**: sender-claimed `name/type/size/w/h` are display hints only; the
   app caps lengths/counts and never renders HTML/SVG or passes unvalidated MIME types to media
   elements. A Rust client should keep that discipline (`fpKind`-style allowlists, `textContent`
   only, PDF magic check, image magic/sniff).
7. **Trusted tier is a server-side gate only**: `ACCF` is a cached hint; the database and the storage
   policy enforce big files. A modified client cannot get a ticket without a trusted account.
8. **Ticket ≠ capability for the file**: `b:1` decides parsing, but the object name still contains the
   32-hex ticket, and the policy only checks it at upload time. After upload the object is public.
9. **Quota accounting is best-effort**: the 2 GB/day sum reads `storage.objects.metadata->>'size'`
   and assumes 50 MB when absent — a client must not rely on it to know exact remaining quota.
10. **Demo mode's file storage is in-memory/localStorage per tab** — tests there do not exercise the
    real storage API.

---

## 13. Rust implementation notes

### 13.1 Crates / building blocks

| Need | Crate |
|---|---|
| HTTP (REST + multipart? none needed) | `reqwest` (rustls) |
| base64url no-pad | `base64` (`URL_SAFE_NO_PAD`) |
| AES-256-GCM (ct‖tag, 12-byte nonce, AAD) | `aes-gcm` (`Aes256Gcm`, `Nonce`, `Aead::encrypt/decrypt`) |
| random | `getrandom` / `rand_core::OsRng` |
| JSON payloads | `serde_json` + `serde` derive with `skip_serializing_if = "Option::is_none"` |
| image sniffing/dimensions (optional) | `image` crate or hand-rolled magic checks |
| audio (optional) | platform APIs; waveform can be computed from decoded PCM if you have a decoder |
| hashing/signing for the envelope | reuse the client's crypto layer (`sha2`, `p256`, `hkdf`) — files only need the AES-GCM keys |

### 13.2 Gotchas that will silently break interop

1. **AAD is the ASCII string `"file:" + path`, not bytes of a struct.** `path` is exactly `f.p` as
   stored (including the 64-hex folder and the ticket segment). Note that the reference uses a plain
   concatenation with no separator: `"file:" + "/…64hex…/random"`, so the AAD literally starts
   `file:/`.
2. **The IV is a layered string**; strip `e<n>:` / `c<v>.<channelId>:` first, then base64url-decode
   exactly 12 bytes. Never assume 16-char base64 on the wire — protected servers prefix it and
   private channels prefix it with two components.
3. **Key choice follows the layer, not the current epoch.** `e3:` decrypts with `K3` even if the
   current epoch is 7; `c2.<ch>:` with channel key version 2 of that channel. A file the client
   cannot key is a hard failure, not "download raw".
4. **Plaintext files have no `iv`** (`null`/absent) and must not be AES-decrypted; sending them
   happens only through an open channel's branch (and old rows before `encAt`).
5. **WebCrypto GCM output is `ciphertext ‖ tag`**; Rust `aes-gcm` produces exactly that, but
   remember the tag is 16 bytes when comparing sizes and enforcing the 10 MiB−64 rule.
6. **`needsBig` uses plaintext length `> MAX_FILE - 64`; the SQL bucket limit counts ciphertext.**
   Do not use `>= MAX_FILE` for the bucket choice or a 10 MiB−1 file will be refused by storage.
7. **`b` is `1` (number), not `true`**, and only meaningful with a path matching
   `^[0-9a-f]{64}/[0-9a-f]{32}-`; the receiver recomputes it from the path.
8. **Path validation is per-server**: `p` must start with the current server id + `/`, so a
   reimplementation must key its store by server id and reject cross-server refs.
9. **Upload before row; no retry cleanup.** Files are orphaned on failure and on delete; tickets are
   consumed on success and a retry needs a fresh ticket.
10. **`upsert:false`**: repeated path = error. Generate a new random path on retry.
11. **`k` is only for profile pictures/notes**, 32 raw bytes → 43 base64url chars; message `f`
    entries never have `k` (see the correction at the top).
12. **Voice `d`/`w` are validated on receive**: clamp/round like `cleanVoice`; a rejected `voice`
    object must degrade to a plain audio file, not an error.
13. **View-once files must not be cached, saved, forwarded, or shown to bots**; treat `vf` as a
    separate ephemeral path in the download cache (the reference uses `fileBytes`, bypassing
    `fileCache`).
14. **The `f`/`vf` refs are inside the signed, sealed payload** — do not reorder/renormalise JSON
    before signing; sign the exact emitted object (`canon()` semantics, see `docs/map/crypto.md`
    §10.2).

### 13.3 Numbered "implement in Rust" checklist (dependency order)

Effort: **S** ≤ ~4 h, **M** ≤ ~1 day, **L** ≥ 2 days.

| # | Step | What exactly | Effort |
|---|---|---|---|
| 1 | Storage client | `GET /storage/v1/object/public/{bucket}/{path}` via `reqwest`; `POST /storage/v1/object/{bucket}/{path}` with `apikey` + `Authorization: Bearer`, `x-upsert:false`, `content-type`. Config from `config.js` (or env). Verify against the live project with a known object. | **S** |
| 2 | Encodings + random | base64url no-pad; `rand(n)` = b64u of n random bytes; `hex`; 12-byte nonce; 64-hex folder. Unit tests against Node WebCrypto vectors. | **S** |
| 3 | AES-GCM file seal/open | `encrypt_file(key, path, plaintext) -> (iv_string, ciphertext)` and `decrypt_file(key, path, iv_string, ciphertext)` with AAD `"file:"+path`; implement the layer string (`layerOf`: bare / `e<n>:` / `c<v>.<ch>:`). Round-trip + cross-check vs `mcp/hive-mcp.mjs` (`decryptFile`, `seal`) on a fixed key/path. **This is the core milestone.** | **S–M** |
| 4 | Key access | Reuse the client's epoch-key and channel-key stores: `epoch_key(server, e)`, `channel_key(server, channel, cv)`; fail closed when missing. (Depends on the protected-server work; for secret-link servers only K0 is needed.) | **M** |
| 5 | Payload model | `FileRef {p, iv: Option<String>, name, type, size, w, h, b: Option<u8>, voice: Option<Voice>}`, `Voice {d, w: Vec<u8>, tx: Option<String>}`; `msg.f`/`msg.vf` optional; `skip_serializing_if` so absent fields stay absent. | **S** |
| 6 | Receiver validation (`cleanFiles` parity) | path regex + server prefix, iv required unless plain, slice 10, clamp name/type/size/w/h, recompute `b`, run `cleanVoice`; drop invalid entries silently (never error the message). | **S** |
| 7 | Download + decrypt + display | `f.b ? hive-big : hive`; fetch; `iv == null` ⇒ plaintext; else layer/decode/decrypt; cache plaintext or blob (image/video/audio with own MIME allowlist, otherwise `application/octet-stream`); a download-to-file action. Refuse `> fileCap(f)+1024` bytes. | **M** |
| 8 | Sender pipeline | composer attach list (≤10, `maxFile()` check, image downscale optional) → pre-upload `ckBeforeSend`-equivalent → `path = serverId/rand(18)` → seal with current key and optional channel key → POST `application/octet-stream` → build `f` refs → sign+seal message as usual. Include the plain-channel branch. | **M** |
| 9 | Images inline + viewer | `IMG_TYPES` allowlist, thumbnails from `w/h`, click-to-fullscreen with Save; sniff magic for uploads/profile pics if implemented. | **S–M** |
| 10 | Text/Markdown/JSON/CSV/code previews | `fpKind` equivalent, lazy decrypt by claimed size (≤256 KiB auto), 200 KiB decode cap, binary heuristic, plain-text/mono rendering (no HTML), fold at 12 lines, 100×30 CSV table. | **M** |
| 11 | Audio/PDF/video previews | Click-to-decrypt; own MIME map for audio/video; PDF magic + default-viewer open; muted video player; one player at a time. | **M** |
| 12 | Voice messages | Recorder (platform), ≤300 s/≤10 MB, `{d, w}` (64 peaks normalized to 0..255), send as normal attachment with name/type/`voice`; receive validation; waveform player with seek and 1×/1.5×/2×, lazy decrypt on play. | **L** |
| 13 | Big files + trusted tier | `hive_my_flags` cache; `needsBig` rule; `hive_big_ticket` RPC; ticket path; `b:1`; ticket errors mapped to friendly text; storage policy failures surfaced. | **M** |
| 14 | Plain/open channels | `c.plain` branch: upload raw with claimed MIME, no `iv`; receive path with `plain=true`; refuse view-once there. | **S** |
| 15 | Forwarding | download+decrypt source files, re-encrypt for destination (fresh path/ticket), preserve name/type/w/h/voice, report lost count; same 10-file cap. | **M** |
| 16 | View-once (optional, v2) | `vf` move, placeholder card, no cache/save/forward, signed `seen {o:1}` row, 30 s grace/7 day cap, local "opened" ledger. | **M** |
| 17 | Notes files / profile pictures (optional) | own per-file key + `k`, AAD `"file:"`/`"note-file:"`; note refs inside the sealed note body; `normImg`-style validation. | **M** |
| 18 | Hostile-content hardening + tests | No HTML/SVG execution, allowlisted MIME only, PDF magic, size caps, no path traversal to local disk on save (basename only), fuzz `cleanFiles`/`cleanVoice` with junk payloads; golden ciphertext tests vs upstream Node/MCP. | **M** |

**Critical path for a usable attachment feature:** 1 → 2 → 3 → 5 → 6 → 7 (download/decrypt/display),
then 8 (send), then 10–11 (previews), 12 (voice). Steps 13–14 are needed for protected servers and
for anything over 10 MiB; 16–17 are product extras.

---

## 14. Function / line index (anchors for the reimplementation)

| Claim | Anchor |
|---|---|
| File constants, buckets, limits | `app.js:62-64, 51`; `app.js:1355-1360` |
| Trusted flags + big path + ticket RPC call | `app.js:1361-1376`; SQL `setup-trusted.sql:179-186, 232-257` |
| Buckets + policies | `upstream-hive/setup-storage.sql:1-20`; `upstream-hive/setup-trusted.sql:278-286` |
| Big ticket table, `hive__big_ok` | `upstream-hive/setup-trusted.sql:55-68, 259-276` |
| Big-file quota accounting | `upstream-hive/setup-trusted.sql:244-256` |
| Trusted limit table | `upstream-hive/setup-trusted.sql:14-27` |
| Channel file encryption / decryption | `app.js:9733-9740` (`encryptFile`), `app.js:9741-9745` (`decryptFile`) |
| IV layering | `app.js:3947-3954` (`layerOf`); MCP copy `hive-mcp.mjs:130-137` |
| Private-channel key layer | `app.js:6047-6050` (`chanLayer`), `app.js:6085-6090` (`ckBeforeSend`) |
| Per-file key (profile pictures) | `app.js:8728-8748` (`normImg`, comment), `app.js:8941-8962` (`uploadImage`) |
| Note-file encryption | `app.js:23773-23834` (`noteFileUp`, `noteFileUrl`, `noteFilesOk`) |
| Storage conn (upload/public URL/download) | `app.js:775-842` (esp. `829-839`) |
| Composer files (shrink, add, tray) | `app.js:9830-9886` |
| Upload attachments loop | `app.js:9887-9906` (`uploadAttachments`) |
| Send path (composer → optimistic → deliver) | `app.js:13000-13042`, `app.js:13949-13998` |
| Sign/seal/send row | `app.js:12747-12762`, `app.js:3956-3969` (`sealRow`), `app.js:4094-4107` (`rowFor`/`plainRow`), `app.js:4109-4120` (`sendSealed`) |
| Receive/clean/attach to message | `app.js:9309-9326` (channel), `app.js:13258-13270` (thread) |
| `f`/`vf` validation | `app.js:9713-9729` (`cleanFiles`); MCP copy `hive-mcp.mjs:437-451` |
| Download/decrypt helpers | `app.js:9746-9768` (`fileUrl`, `downloadFile`), `app.js:20954-20957` (`fileBytes`) |
| Forwarding re-upload | `app.js:20941-20977` |
| Image viewer | `app.js:9813-9828`; image refs/decrypt `app.js:8903-8962` |
| Preview classification + caps | `app.js:29189-29234` (`fpKind`, `filePreview`) |
| Text preview | `app.js:29306-29431` (`fpText`, `fpDecode`, `fpRender`, `fpTable`) |
| Audio preview | `app.js:29262-29285` |
| PDF preview | `app.js:29287-29304` |
| Video preview / players | `app.js:21521-21594` (`videoBox`, `videoFile`), `app.js:29230` |
| Preview settings | `app.js:14662-14666`, `app.js:16777-16778` |
| Voice: constants/validation | `app.js:21596-21638` |
| Voice: record/stop/analyze | `app.js:21640-21798` |
| Voice: send | `app.js:21851-21874` |
| Voice: player | `app.js:21876-21977` |
| Voice transcripts | `app.js:21604-21605, 22241-22245` |
| View-once attachments | `app.js:20096-20296` |
| View-once receive/expiry | `app.js:20154-20162`; `setup-viewonce.sql` / `setup-disappearing.sql` (separate docs) |
| Open-channel plain files | `app.js:25180` (`rowPlain`), `app.js:25247-25330` (`encPlainFiles`, `encFilesDialog`) |
| Storage delete impossibility | `reset-everything.sql:47-52`; `setup-hardening.sql:101-106` |
| MCP reference implementation | `mcp/hive-mcp.mjs:130-170, 437-451, 3962-4013`; tests `mcp/test.mjs` |
| Live DB / setup order | `docs/map/data-model.md` §6, §9, §10 |
| Correction to protocol doc | `docs/map/protocol.md:483-485, 836` vs this document §0, §2.1 |
