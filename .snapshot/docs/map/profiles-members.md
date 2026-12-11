# Hive — identity display, profiles, nicknames & member list

> Reimplementation spec: how a person's **display name, avatar, about-me, pronouns, accent colour,
> server nickname, private nickname and online status** are set, stored, sealed, resolved and rendered —
> plus the **member list** (tabs, ordering, role colour) and the **profile card**.
>
> **Source of truth:** read-only reference clone `upstream-hive/`, file `app.js` (31,537 lines).
> All `app.js:NNN` line numbers refer to that file; it was not modified. The clone commit is the one
> recorded in [`data-model.md`](data-model.md) (`8c6cf8d`, `main`, 2026-12-10). Because the file is huge,
> verify any line you rely on with `grep`/`read` — this map is descriptive, not normative.
>
> **Cross-references** (avoid duplicating detail):
> - [`protocol.md`](protocol.md) §roster/profile rows, envelope, realtime room, presence wire frames.
> - [`data-model.md`](data-model.md) — blind `messages` table; settings log is just rows in it.
> - [`crypto.md`](crypto.md) — `canon`, sign/verify, HKDF/AES, AAD registry, presence signature rules.
> - [`accounts.md`](accounts.md) — vault, sealed account blobs, the `nicks` account key and its merge rules.
> - [`files-attachments.md`](files-attachments.md) — storage buckets, per-file-key crypto, image rules.
> - [`state-sync.md`](state-sync.md) — `S`/server/channel/message shapes, settings replay, rendering costs.
> - [`invites-lobby.md`](invites-lobby.md) — join/lobby flow that first writes a `{k:"join",name,ek}` row.
>
> Nothing under `upstream-hive/` was modified; this file is a written map only.

---

## 0. TL;DR

- **There is no profile table, no profile endpoint and no `{k:"settings"}` profile event.** A person's
  profile is their own signed **roster row in the server's settings log**:
  `{k:"member", name, …}` on (re)join and `{k:"profile", name, …}` on change, one per server they are in
  (`app.js:8728-8774`, `3367-3376`; emitted by `sendMeta`, `app.js:2627-2633`). It is sealed with the
  server key and can only describe **the event's signer** — there is no `uid` field to target.
- **The uid is the identity**: `uid = b64u(SHA-256(raw ECDSA P-256 public key))[:22]`, a 22-char
  base64url string (`app.js:475-508`, `486-487`). Names are not unique and are not identity; `safetyNumber(uid)`
  (`app.js:5449-5455`) is how two people compare identities.
- **Name resolution chain (what I see)**: my **private nickname** (device/account-local, only I see it)
  > the server **nickname** (`{k:"nick"}`, everyone sees) > the **roster display name** > the name carried
  in the presence/message payload > `#<first 6 chars of uid>`
  (`app.js:8783-8790`, `3476-3482`, `23115-23123`).
- **Pictures are encrypted refs inside the sealed profile event**: the bytes live in the storage bucket
  once, AES-GCM encrypted with a random per-file key `k` that travels inside the ref `{p, iv, k}`;
  only people who share a server with the person can open it (`app.js:8734-8748`, `8903-8962`).
  A per-server picture `sav` wins over the person-wide `av` (`app.js:8782`).
- **Members are two data sets merged for display**: the live presence list `s.members`
  (`onPresence`, `app.js:9581-9615`) and the persistent settings-log roster `s.g.roster`
  (`app.js:3367-3376`). The right rail groups **hoisted roles → Online → Offline**, has tabs
  **`#channel` / `Others` / `All`**, paints the **first coloured role (top-first)** on the name, and
  click opens the **profile card** (`renderMembers` `11257-11283`, `memberGroups` `7209-7225`,
  `memberRow` `7227-7244`, `openProfile` `7248-7296`).
- **Statuses**: `online | idle | dnd | invisible`; the *picked* `online` auto-degrades to `idle`
  after **10 minutes** without input, invisible means **no presence tracked at all** (plus a local-only
  self entry), DND only silences alerts. `away()` = tab hidden/unfocused is a **notification gate**,
  not a status (`app.js:14729-14763`, `9573-9615`, `9635`).
- **Unknown sender** (signed message from a uid absent from the roster / no presence): the app never
  blocks; name falls back to the message's `n`, then `#uid6`; avatar = initials on a deterministic
  colour; the profile card still opens with name, `#uid6` and safety number only
  (`app.js:11117-11147`, `3476-3482`, `7248-7266`, `9026-9049`).

---

## 1. Vocabulary and invariants

| Term | Meaning | Where |
|---|---|---|
| **uid** | 22-char b64u of SHA-256 over the raw 65-byte P-256 signing public key. The only stable identity. | `uidOf` `487`, `UID_RE` `486`, `verifyEvent` `653-671` |
| **display name** | `S.name`, per **device**, max 30 chars. The same string is published into every server the device is in. Not account-synced. | `S.name` `956`, `setName` `12852-12857` |
| **roster name** | The display name **as replayed from the server's settings log** (`g.roster.get(uid).name`). The same uid can have different roster names in different servers (last device to post wins per server). | `applyGov` `3367-3376` |
| **server nickname** | Per-server overlay name (`g.nicks`, `{k:"nick"}` event). Everyone in the server sees it; case/whitespace cleaned, max 32. | `nickOf` `8901`, `applyGov` `3309` |
| **private nickname** | Per-person local alias I give someone; only I see it, everywhere (servers, DMs, friends, profile cards). Never sent to anyone. Synced only, encrypted, to **my account**. | `myNick` `8811`, §6 |
| **presence name** | The `n` inside the encrypted presence payload; what older clients (no roster profile) can show. | `trackMe` `9577`, `onPresence` `9605` |
| **profile card** | The popup dialog with banner/picture/name/uid/about/roles/status. | `openProfile` `7248`, `profileCardEl` `9026` |
| **member list** | Right-hand rail: hoisted roles, Online, Offline, tabs. | `renderMembers` `11257` |
| **settings log / meta room** | The server's governance row stream (`s.metaRoom`); every roster/profile/nick row lives here. | `deriveServer` `405-409`, `sendMeta` `2627` |

Invariants a Rust port must keep:

1. **The signer is the subject.** `applyGov` reads the roster key from `actor` (the verified signer),
   never from the payload (`app.js:3367-3376`). A forged `uid` field is not possible in a profile row.
2. **A profile row is self-asserted.** Signing proves "same uid/key", not a real-world identity.
   Names are not unique; only the safety number lets humans verify.
3. **Omitted ≠ null** in profile fields: a field left out keeps its old value; an explicit `null`
   clears it (`normProf`, `app.js:8761-8774`). Older clients send only `name` and must not wipe avatars.
4. **Server nickname > display name, private nickname > both.** What *leaves the device* (mentions inserted,
   plugin data, a group default name) must use `srvName` — never the private nickname
   (`app.js:8783-8790`, `10239-10248`, `12625`, plugins' presence `26428`).
5. **Presence is ephemeral.** It is signed and sealed but never stored; a client only knows who is
   currently tracked (`s.members`). Offline members come from the roster.
6. **No name is ever trusted for identity.** UIDs drive lookups, permissions and profile cards; names
   are display-only (`nameOf` fallback `#uid6`, `app.js:3476-3482`).

---

## 2. Identity: uid, display name, where each lives

### 2.1 uid derivation (`app.js:475-508`)

```
raw  = 65-byte uncompressed P-256 public key (WebCrypto "raw")
uid  = base64url_nopad( SHA-256(raw) ).slice(0, 22)      // 22 chars, [A-Za-z0-9_-]
UID_RE = /^[A-Za-z0-9_-]{22}$/                            // app.js:486
```

- The device identity is an ECDSA P-256 key pair in `localStorage["hive-identity"]` (JWK priv+pub);
  a second ECDH P-256 key pair (`epriv`/`epub`) lives there too for protected servers (`app.js:481-548`).
- Every signed event envelope (added by `signEvent`, `app.js:557-567`) is
  `{…payload, s: uid, v: 2, nc: 12-byte b64u nonce, ts: ms, pk: 65-byte b64u, sig}` with
  `sig = ECDSA-SHA256(canon(event without sig) + "|" + server_id + "|" + room)`.
- `verifyEvent` (`app.js:653-671`) accepts only if `importPk(pk).uid === p.s` (line 658), the signature
  checks, `ts` is within `TS_SKEW` (10 min) of `row.created_at`, and the nonce was never reused
  (lowest row id wins). So **a name is always attached to a verified uid**, never to a bare string.
- `uidTag(uid) = "#" + uid.slice(0,6)` (`app.js:5446`) is the short human-readable suffix used in
  cards, member lists, settings, warnings, etc.

### 2.2 The display name (`S.name`)

- Stored per device: `S.name: store.get("hive-name") || ""` (`app.js:956`); written by
  `setName(n)` → `S.name=n; store.set("hive-name", n); renderMe(); trackMe(all); rosterSync(all)`
  (`app.js:12852-12857`).
- Input paths: `ensureName()` first-run prompt max 30 (`12844-12851`), `editName()` (`12866-12869`),
  Edit profile name field max 30 (`9083`), account username seeds it only when no name exists yet
  (`nameFromAccount` `12858-12865`). The account **username is sign-in only** — "People in your servers
  see your display name, not this" (`app.js:16259`).
- "Encrypted" in the UI copy means the roster/profile event is sealed with the server key; the local
  copy (`hive-name`) is plaintext in this browser's storage.
- A device can differ from the account: profile/name are **not** in the account-synced settings blob
  (`SYNCED_KEYS` `app.js:15611` excludes `hive-name`, `hive-profile`, `hive-sav-*`); instead each device
  posts its own roster rows and **the last one posted wins per server** (comment `app.js:3605-3609`).

### 2.3 Three names, one display (comparison)

| Name | Scope | Who sees it | Event / storage | Max |
|---|---|---|---|---|
| display name (`S.name` → roster `name`) | global per device, published per server | everyone in that server | `{k:"member"}`/`{k:"profile"}` in settings log | 30 |
| server nickname | one server | everyone in that server | `{k:"nick", uid, nick}` in settings log → `g.nicks` | 32 |
| private nickname | my device + my account | only me, everywhere | `localStorage["hive-nicks"]` + sealed account blob `nicks` | 32 |

---

## 3. The profile event (roster row) — exact

### 3.1 Payloads

Join / rejoin (first roster entry, or after `leave`/kick):

```jsonc
{ "k": "member",
  "name": "<display name>",            // optional on the wire, but the app always sends S.name
  "about": "…",                        // About me, ≤190 chars after normalization
  "pr": "they/them",                   // pronouns, ≤40
  "av": {"p":"<64 hex>/<rand>","iv":"…","k":"…"} | null,   // person-wide picture ref
  "bn": {…} | null,                    // banner ref
  "ac": "#rrggbb" | null,              // accent colour (banner color when no banner image)
  "sav": {…} | null,                   // picture for THIS server only
  "ek": "<87-char b64u ECDH pub>" | null,   // identity's ECDH key for protected servers
  "bot": true                          // optional, self-declared AI member (label, not proof)
}
```

Update (same shape, `k:"profile"`):

```jsonc
{ "k": "profile", "name": "…", "about": "…", "pr": "…", "av": …, "bn": …, "ac": …, "sav": …, "ek": …, "bot": … }
```

Then `sendMeta` adds the envelope plus two compatibility fields and signs
(`app.js:2627-2633` + `signEvent` `557-567`):

```jsonc
{ …profile fields…, "k":"profile",
  "by": "<s.lme>", "n": "<S.name>",          // added by sendMeta: old sender id + name
  "s": "<uid>", "v": 2, "nc": "<12-byte b64u nonce>", "ts": 1765…, "pk": "<65-byte b64u>", "sig": "…" }
```

- `by` is the legacy random sender id (`s.lme`) and `n` the display name at send time; both are part of
  the signed/serialized object but **not** profile semantics (`applyGov` ignores them).
- The row around it: `{id, server, room: s.metaRoom, iv, ct, created_at}`; `room` is the settings-log
  room (see §3.2).
- `myProfile(s)` always produces **all** keys (from `normProf({})` defaults plus
  `sav`/`ek`), so a normal client's update is a full replace; the omitted-field rule (§3.3) exists for
  older clients.
- The DM/group equivalent: when a DM hidden-server is opened and I'm not in its roster yet, the app posts
  `sendMeta(s, {k:"member", name: S.name, ...myProfile(s)})` (`app.js:23097`).

### 3.2 Room, sealing, signing, authority

- **Room**: `s.metaRoom = hex(HKDF-SHA256(ikm = 32-byte server secret, salt = 32 zero bytes,
  info = "hive/meta/v1"))` (`deriveServer`, `app.js:395-417`, field at `409`). Any member with the
  server key can derive it, read the whole settings log and replay it (that is how the state is learnt).
- **Sealed**: `sendMeta` → `sendSealed` → `sealRow` with the **current server-key epoch**:
  AES-256-GCM, AAD = the room string (`metaRoom` hex), random 12-byte IV, iv prefixed `e<n>:` when the
  protected server is at epoch `n > 0` (`sealRow` `app.js:3955-3969`, `seal` `429-435`).
  Roster/profile are **not** key events — `KEY_KINDS = {protect, keys}` (`app.js:3841`) — so they are
  never sealed with `kx`; `protLayerWhy` rejects "sealed with the wrong key" (`app.js:4009-4019`).
- **Authority (replay)**: `authorize` (`app.js:2993-3042`):
  - must be signed: `if (!actor) return "unsigned"`, and for `SELF_KINDS` (`member`/`profile`/`leave`)
    this holds even in a server nobody owns (`3008-3014`) — an unsigned roster row from an old client
    **never creates a roster entry**, which is why such people only appear while their presence is tracked;
  - `SELF_KINDS = {"member","profile","leave"}` (`app.js:2810`) → in an owned server a member may always
    post their own roster row (`if (SELF_KINDS.has(k)) return null`, `3023`);
  - in a protected server, a kicked member's `member`/`profile` row is **refused** until let in again
    (their access epoch must exceed the kick's epoch) (`3019-3022`);
  - a rekeyed (retired) uid is refused ("this key was replaced by a newer one", `3000`).
- **Apply**: `applyGov` case `member`/`profile` (`app.js:3367-3376`):

  ```js
  const old = g.roster.get(actor), back = !old || old.left;
  g.roster.set(actor, {
    uid: actor,
    name: clean(m.name, 30) || clean(m.n, 30) || "someone",
    joined: old && old.joined ? old.joined : e.at,     // first-join time (not re-join)
    joinedId: back ? e.id : old.joinedId,
    left: false, kicked: null,
    ...normProf(m, old || {}),                          // per-field merge, see §3.3
  });
  if (m.bot === true) g.botSelf.add(actor);             // self-declared AI sticks (never un-set later)
  ```

  `joined` stays the **original** join time across re-joins; `joinedId` is the row of the latest (re)join
  (used by the welcome screen and kick logic, `app.js:3370-3373`).
- `{k:"leave"}` sets `left:true` on the signer's existing entry (`app.js:3380`); `kick`/`ban` add
  `left:true`, `kicked:{id,at,by,reason,e}` and a ban record (`3310-3316`).
- Replay-only detail: audit lines count the event even if ignored; `govChanged` then redraws member list,
  header, composer block, DM names etc. (`app.js:3582-3597`).

### 3.3 `normProf` — field-by-field merge (`app.js:8761-8774`)

```js
function normProf(m, old) {            // m: incoming payload, old: previous roster entry (or {})
  const has = (k) => Object.prototype.hasOwnProperty.call(m, k);
  return {
    about: has("about") ? normAbout(m.about) : old.about || "",
    pr:    has("pr")    ? clean(m.pr, 40)  : old.pr || "",
    av:    has("av")    ? normImg(m.av)    : old.av || null,
    bn:    has("bn")    ? normImg(m.bn)    : old.bn || null,
    ac:    has("ac")    ? normColor(m.ac)  : old.ac || null,
    sav:   has("sav")   ? normImg(m.sav)   : old.sav || null,
    bot:   has("bot")   ? m.bot === true   : !!old.bot,     // label, not proof
    ek:    has("ek")    ? (EK_RE.test(m.ek||"") ? m.ek : null) : old.ek || null,
  };
}
```

| Field | Normalization | Constants / regex | Anchors |
|---|---|---|---|
| `name` | `clean(m.name,30) \|\| clean(m.n,30) \|\| "someone"` (whitespace collapsed+trimmed, JS UTF-16 slice) | 30 | `clean` `133`, apply `3372` |
| `about` | line-normalized: CR removed, trailing spaces trimmed, runs of "empty-looking" lines (only `space . · • - _ ~ *`) collapsed, max 6 lines, remainder joined by spaces, ≤190 | `ABOUT_LINES=6`, `ABOUT_MAX=190` | `normAbout` `8749-8759` |
| `pr` | `clean(…,40)` | `PRONOUNS_MAX=40` | `8765` |
| `av`, `bn`, `sav` | `normImg`: `{p, iv}` with `p` matching `^[0-9a-f]{64}\/[A-Za-z0-9_-]{8,64}$`, `iv` matching `^(e\d{1,6}:)?[A-Za-z0-9_-]{8,32}$`, optional `k` 43 b64u chars; anything else → `null` | `IMG_PATH` | `8741-8748` |
| `ac` | `^#[0-9a-f]{6}$` lowercase, else `null` | | `normColor` `8760` |
| `ek` | 87-char b64u (65-byte ECDH P-256 public key), else `null` | `EK_RE` `3844` | `8772` |
| `bot` | strictly `true` sets it; once true it sticks in `g.botSelf` | | `3374`, `7653` |
| whole entry compare | `PROF_KEYS = ["about","pr","av","bn","ac","sav","ek"]`, canonical-JSON equality | | `8775-8776` |

### 3.4 Profile picture / banner crypto (`app.js:8728-8762`, `8903-8962`)

- Pictures are cropped/resized **in the browser** before upload: profile picture and per-server picture
  **256×256**, banner **600×240**, WebP q0.86 (`cropImage` `8965-9015`; call sites `9115-9116`, `9159`).
- Upload is **once** with a **random per-file AES-256-GCM key** (32 raw bytes) and a random path:
  `p = hex(32 random bytes) + "/" + rand(18)`, `iv` 12 random bytes, AAD = UTF-8 `"file:" + p`;
  the returned ref is `{p, iv: b64u(iv), k: b64u(key)}` (`uploadImage(own=true)` `8941-8961`).
- The `k` field is the exception that lets the same upload serve **every server**: the ref (key included)
  only travels inside profile events, which are sealed with each server's key, so only people who share a
  server with the person can open the picture (`comment 8734-8740`; `files-attachments.md` §2.3, §2.4).
- Read path: `imgKey(uid-or-ref) = ref.p + "|" + (ref.k || serverId)`;
  `imgUrl` (`8908-8928`) downloads `ref.p` via any connection, decrypts with `ref.k` (or the server key
  for server icons/banners), sniffs the MIME from magic bytes (`sniffType` `8906`), caches a blob URL in
  `imgReady`/`imgJobs`, and retries after 20 s on failure. `paintImg(el, s, ref|blobUrl)`
  (`8931-8939`) replaces initials text with an `<img>` once ready, keeping initials on failure.
- Server icon/banner (`{k:"server-profile", icon, banner}`, `app.js:3304-3308`, `5561-5580`) use the
  **server key** (ref without `k`) — not part of personal identity; see `files-attachments.md`.
- No server joined yet → upload throws "Join or create a server first: pictures are stored with your
  servers." (`app.js:9167`).

### 3.5 Publishing: `rosterSync` (`app.js:3610-3625`; comment `3605-3609`)

```js
async function rosterSync(s) {
  // guards: s.ready, not gone/deleted, replay seen, not busy/rekeying, S.name set, not self-removed, not locked
  const r = s.g.roster.get(s.me), want = myProfile(s), mine = canon(want);
  const k = !r || r.left ? "member"
    : (r.name !== S.name && store.get(nameKey) !== S.name) || (!sameProf(r, want) && store.get(profKey) !== mine)
      || (ID.ek && r.ek !== ID.ek) ? "profile" : null;
  if (!k) return;
  const sig = k + canon(want);
  if (s.rosterTry && s.rosterTry.sig === sig && Date.now() - s.rosterTry.at < 60000) return; // 60 s same-signature throttle
  s.rosterTry = { sig, at: Date.now() };
  await sendMeta(s, { k, name: S.name, ...want });
  store.set(nameKey, S.name); store.set(profKey, mine);   // per-device markers
}
```

- `want = myProfile(s)` = the global profile from `hive-profile` + this server's `sav` from
  `hive-sav-<s.id>` + this identity's `ek` (`app.js:8777-8780`).
- `nameKey = "hive-roster-name-<serverId>-<me>"`, `profKey = "hive-roster-prof-<serverId>-<me>"`
  are **per-device** memories of what this device last posted — they prevent a two-device ping-pong
  (each device only re-posts if *its own* copy changed since it last posted).
- One more rule: if `ID.ek` (this identity's ECDH key) differs from the roster entry's `ek`, a
  `profile` row is forced (protected servers wrap keys to it).
- Called after: name change (`setName` `12856`), profile save (`saveProfile` `9175` resets `rosterTry`
  then syncs), rekey (`3474`), settings changes (`govChanged` → `rosterSync` `3589`), DM open
  (`23097` direct `sendMeta`), server load/boot paths.
- **Two-device semantics**: each device keeps its own local `hive-profile`/`hive-name`; the server's
  copy is what everyone sees. The editor starts from the **server copy** (so another device's change is
  visible), except within 5 minutes of a local save where it uses the just-saved local copy
  (`app.js:9066-9072`, `9161-9172`).

### 3.6 Saving from the UI (`app.js:9051-9185`)

- `profileEditor({srv, pickServer, onSaved, onCancel, cancelText})` builds the shared form:
  Display name (`maxLength 30`), Pronouns (40), Profile picture (crop 256²), Banner (crop 600×240),
  Banner colour (colour input + "Default" checkbox), About me (textarea 190 + counter), then the
  "Only in <server>" block (nickname + server picture), optional server picker for Settings → Profile,
  and a save bar that computes dirtiness over `PK = ["name","pr","about","av","bn","ac","nick","sav"]`
  (`9066-9133`).
- Live preview on the right reuses `profileCardEl` with the draft values (`9081`).
- `saveProfile(d)` (`9163-9177`):
  1. upload new `av` then `bn` (a `blob:` url in the draft means "new upload"; an existing ref passes
     through; `null` clears) — anything else throws before storing;
  2. `store.set("hive-profile", JSON.stringify({about, pr, av, bn, ac}))` — note **no `sav`/`ek`/`bot`**;
  3. `justSavedProfile = {at}` (the editor prefers the local copy for 5 min);
  4. `saveProfileExtras(d)` — uploads/stores/removes `hive-sav-<s.id>` and, if the nickname draft differs
     and `mayNick`, sends `{k:"nick", uid:s.me, nick: d.nick || ""}` (`9178-9185`);
  5. `setName(d.name)` if the display name changed (this re-syncs every server), else clears
     `rosterTry` on every server and calls `rosterSync`; finally `renderMe()`.
- Settings → Profile is the same editor inline (`usProfile` `16278-16283`), with a server drop-down
  (`pickServer` `9105-9111`); "Reset" as the cancel label discards the draft.
- Edit profile from the profile card of yourself (`openProfile`'s "Edit profile" `7274`).

---

## 4. Name resolution everywhere (the lookup chain)

| Function | Result | Anchors |
|---|---|---|
| `rosterOf(s, uid)` | `s.g.roster.get(uid) \|\| null` | `8781` |
| `avatarRef(s, uid)` | roster ref `r.sav \|\| r.av \|\| null` (per-server picture wins) | `8782` |
| `nickOf(s, uid)` | server nickname or `""` | `8901` |
| `srvName(s, uid, fb)` | `nickOf \|\| roster.name \|\| fb \|\| presence.n \|\| "#"+uid.slice(0,6)` — **what everyone in the server sees** | `8787-8790` |
| `dispName(s, uid, fb)` | `myNick(uid) \|\| srvName(...)` — **what I see** | `8784` |
| `nameOf(s, uid)` | `roster.name \|\| presence.n \|\| "#"+uid.slice(0,6)` (`"someone"` if no uid) | `3476-3482` |
| `peerName(uid, raw=false)` | private nick (unless `raw`) → DM roster name → DM social card name → any server's roster name → `"#"+uid6`; `raw` is used for "what others see" (e.g. group default names) | `23115-23123` |
| `memberByName(s, name)` | reverse lookup: matches `dispName`, `srvName` or the raw name, case-insensitive; roster first then presence | `7610-7617` |
| `uidTag(uid)` | `"#"+uid.slice(0,6)` | `5446` |
| `initials(name)` | first letters of first two words, uppercased, `"?"` for empty | `140-144` |
| `colorFor(id)` | deterministic fallback avatar colour: `hsl(hash%360 45% 45%)` | `135-139` |
| `roleColor(g, uid)` | first role **top-first** that has a colour, only in owned servers (`g.secured`) | `2931-2936` |
| `hoistOf(g, uid)` | first hoisted role top-first (or null) | `2937` |
| `safetyNumber(uid)` | 8 groups of 5 digits from the uid bytes, `((b[i]<<8)\|b[i+1]) % 100000` padStart(5) | `5448-5455` |

Display sites that use the chain:

- Message author: `appendMessage` computes `shown` through `dispName(s, m.s, m.n)` for **signed/local**
  messages; unsigned legacy rows use only the row's `m.n` (`app.js:11117-11121`, `11135-11141`).
  When my private nickname is active the tooltip shows `srvName + " (your nickname for them: only you see it)"`
  (`11138`).
- Member rail / settings members: `dispName`/`srvName` + `roleColor` (`7230-7235`, `7025-7026`).
- Profile card: `openProfile` computes `n = roster.name || name || nameOf`, `nick = myNick(uid) || nickOf(s,uid)`,
  `shown = nick || n`, and `said = nickOf || n` (**the name others see**, used when inserting a mention)
  (`app.js:7257-7258`).
- `@mention` **display**: `atShown(tok)` rewrites `@RealName` on screen to `@myNick` when a private
  nickname exists (`8845-8856`); the stored message text still contains the real name.
- `@mention` **insertion/autocomplete**: candidates are keyed by `srvName` (server-visible name), display
  the private alias in the popup, but `acceptMention`/`insertMention` inserts the **srvName**
  (`10236-10254`, `12625`, `insertMention` `12798-12807`). Typing the private nickname finds the person
  too, but what gets posted is the server name (`comment 10239-10241`).
- DM/group names: `dmTitle(s) = peerName(uid)` for 1-on-1, group name otherwise (`23147`);
  `peerAvatarEl` shows `memberAvatar(peerName(uid), uid, …)` plus a status dot (`23137-23140`).
- Plugins: `presence.online` / `plOnline` return `srvName` only, never the private nickname
  (`app.js:26428`).

---

## 5. Server nicknames — `{k:"nick", uid, nick}`

### 5.1 Event and replay

- Wire payload (settings log, sealed with the server key, signed by the actor):

  ```jsonc
  { "k": "nick", "uid": "<target uid>", "nick": "Name" }   // nick "" or null = reset
  ```

  plus envelope `{by, n, s, v, nc, ts, pk, sig}` from `sendMeta` (`app.js:2627-2633`).
- Declared rules (comment `app.js:2741-2744`): your own with **Change nickname**; someone else's with
  **Manage nicknames** while they are below your top role, at your top role only with a role's
  `nickSame`, above you only with `nickHigher`; the owner's nickname only by the owner.
- `checkNick(g, actor, m)` (`app.js:3192-3196`) validates the target uid (`UID_RE`) and the nick type, then
  delegates to `nickWhy`.
- `nickWhy(g, actor, uid, at)` (`app.js:3202-3213`) is the single rule, used both by the replay (at the
  event's row) and by the UI (`nickWhyMe`, at now):
  - unowned server: only your own nickname (`"nobody owns the server yet"` for others);
  - own uid: `P.CHANGE_NICKNAME` (bit 20, on for @everyone by default) — owner/admins have it; a timeout
    or ban removes it via the permission snapshot;
  - owner changing anyone: allowed; changing the owner: only the owner;
  - others: `P.MANAGE_NICKNAMES` plus hierarchy: below my top role → allowed; at it → `nickSame`; above
    it → `nickHigher`. `nickScope(g,actor)` returns `{same, higher}` by looking at **my roles'** flags
    (owner: both) (`3214-3223`); `nickScopeWhy` prevents granting scopes you don't have (`3225`).
- Role fields carrying the scopes: `{k:"role", …, pn:1, nickSame:bool, nickHigher:bool}`; `normRole`
  only keeps the scopes when the role has `MANAGE_NICKNAMES|ADMIN`, and older apps without `pn:1` keep
  the previous values (`app.js:3265-3285`).
- Apply (`applyGov` case `"nick"`, `app.js:3309`):
  `{ const n = clean(m.nick, 32); if (n) g.nicks.set(m.uid, n); else g.nicks.delete(m.uid); }`
- Audit description (`describeMeta` `app.js:3545`): "set their nickname to X" / "set <name>'s nickname
  to X" / "reset …".
- Rekey moves the nickname with the person (`app.js:3429`); rekey targets must not already be known
  (`uidKnown` `3402-3406` includes `g.nicks`).

### 5.2 UI

| Piece | Function | Lines |
|---|---|---|
| why can't I nick this uid now | `nickWhyMe(s, uid)` = `nickWhy(g, s.me, uid, Date.now())` | `7583` |
| boolean | `mayNick(s, uid)` | `7584` |
| change dialog (asks, then `sendGov`, empty = reset) | `nickFlow` | `7585-7590` |
| reset | `nickReset` | `7591-7594` |
| menu items "Change nickname…"/"Reset nickname", disabled with the reason; own always shown, others only if I have Manage nicknames | `nickItems` | `7598-7608` |
| per-server edit in Edit profile ("Only in <server>"): nickname input grayed with the refusal reason if not allowed | `editProfileExtras` | `9149-9160` |
| save path from the profile editor | `saveProfileExtras` | `9178-9185` |
| role editor nickname-reach drop-downs | `nickScopeEditor` | `6930-6947` |
| role save payload (`pn:1`, `nickSame`, `nickHigher`) | `saveRole` | `6961-6968` |

### 5.3 Display precedence

`nickOf` is the **first** term of `srvName` (`8787-8790`), so a server nickname replaces the display
name in every server-visible place: message author, avatar label, member rail, settings members list,
profile card "shown" name, mention autocomplete and inserted mention text. It does **not** beat my
private nickname for me (that comes first in `dispName`/`peerName`). Resetting uses `""`/`null` and the
UI only offers "Reset" while `nickOf` is non-empty (`7603-7606`).

---

## 6. Private nicknames (only I see them)

### 6.1 Model

- Local store: `localStorage["hive-nicks"]` = `{ "v":1, "n": { "<uid>": {"n":"Alias","at":1234567890} } }`
  (`MYNICK_KEY` `app.js:8800`). `n:""` means "removed" (a tombstone so the removal syncs).
- Account sync (only when signed in and the vault is unlocked): sealed account blob `nicks`
  (`hive_get`/`hive_set` key `"nicks"`, sealed with the vault key — see `accounts.md` §4.5/§4.6).
- Limits/merge: at most `MYNICK_CAP = 3000` people; each alias `clean(…,32)`; per-person **later `at`
  wins** (`myNickSet` returns false if an entry with `at >= new at` exists); the merge of remote and
  local is per-uid by `at`, so removals and renames travel (`comment 8797-8799`).
- It is **never sent to anyone else**: not in events, not to the server, not to plugins, not into
  messages. What leaves the device uses `srvName` (`8787-8790`, `10239-10248`, `26428`).

### 6.2 Functions

| Function | Role | Lines |
|---|---|---|
| `normMyNicks(o)` | validate/normalize `{v,n}`: uid regex, finite `at>0`, clean 32; scan cap `2*CAP` | `8802-8809` |
| `myNicksAll()` | lazy load from store | `8810` |
| `myNick(uid)` | alias or `""` | `8811` |
| `myNicksSave()` | sort newest, cap 3000, write `{v:1,n}` | `8816-8820` |
| `myNickSet(uid,n,at,sync)` | set/remove, later-at wins, touches sync, redraws | `8822-8832` |
| `myNicksRedraw()` | 30 ms debounce: DM names, member rail, header, message log, threads, rail/home | `8835-8844` |
| `atShown(tok)` | rewrite displayed `@RealName` → `@MyAlias` in rendered text | `8846-8856` |
| `myNickFlow(uid,name)` | ask dialog; hint "Only you see it… They and others don't." | `8857-8863` |
| `myNickItems(uid,name)` | menu items "Add/Change private nickname…", "Remove private nickname" (not for myself) | `8865-8872` |
| `myNickSync` | sealed account sync: `ok()` requires account token + vault key; 2 s debounce; pull → merge → push; `flush` on pagehide/sign-out/before switching identity | `8873-8900` |
| `myNickSync` triggers | boot after account bootstrap (`30984`), every 5 min while visible (`30985`), after sign-in (`1789`), `flush` before sign-out (`1897`), timer reset when the account clears (`1328`) | — |

### 6.3 Where it applies

- Message author names and their tooltip (`11137-11138`); `atShown` for @mentions in text (`8846-8856`).
- Member rail (`memberRow` `7230`), mentions popup + insertion (`10236-10254`), member menus
  (`memberMenu` `12621-12635`, profile ⋯ `7306-7315`).
- DM/group titles and avatars (`peerName` `23115-23123`, `dmTitle` `23147`, DM bubble avatar `24299-24302`).
- Friends/home presence lists and profile cards (`openProfile` nick logic `7257-7258`).
- Profile card "Sub" line shows the real name next to my alias (`9039`).

---

## 7. Presence, statuses and "away"

### 7.1 Presence payload and tracking (`app.js:9572-9615`)

Signed presence payload, sealed for the current server-key epoch, broadcast on the realtime presence
topic with AAD `"presence:" + server_id` (`trackMe` `9573-9580`, `presenceExtra` `14737-14742`,
`sealLive` `3970-3977`; wire details in `protocol.md`/`crypto.md`):

```jsonc
{ "n": "<S.name or 'someone'>", "s": "<uid>",
  "idle": false, "st": "online"|"idle"|"dnd",     // "invisible" is never sent: not tracked at all
  "cs": {"t":"text","e":"🙂","until":0} }          // optional custom status
// signature envelope: {…, v:2, nc, ts, pk, sig}; sig room literal "presence"
```

- `presenceExtra()` (`14737-14742`): `idle` = (`myStatus()==="idle"`), `st` = the picked/auto status,
  `cs` = `prefs.custom` if set.
- `invisible` → `s.conn.untrack()` and no payload at all (`9575`); on every presence sync the app adds a
  **local-only** self entry `{s: me, n: S.name, st:"invisible"}` so I still see myself as offline
  (`9609`).
- Presence is re-signed on a cadence (`PRES_RESIGN`) so a captured payload cannot be replayed forever;
  `presenceSigOk` enforces freshness `PRES_FRESH` and the signature over
  `canon(payload without sig) + "|" + serverId + "|presence"` (`672-699`; values in `crypto.md` §limits).
  A uid that has ever presented a **signed** presence cannot be spoofed by an unsigned one; known bots
  are never shown from an unsigned payload (`9589-9602`).
- Typing (`onTyping` `9616-9624`, `sendTyping` `9626-9632`) is separate, sealed in the current key,
  broadcast as `{n, s, c}`; `n` max 30, 5 s expiry, 3 s throttle; not part of the member list.

### 7.2 Ingest (`onPresence`, `app.js:9581-9615`)

1. Decrypt every entry with `unsealLive`; skip junk; verify signature; prefer signed entries and remember
   `s.presSigned` uids; sort signed first.
2. Drop unsigned entries for signed uids and for known AI members; drop duplicates; drop myself when
   invisible.
3. `out.push({ s: uid, n: clean(m.n,30) || "someone", ...presenceOf(m) })` → `{st, idle, cs}`.
4. Guard against out-of-order syncs (`presSeq`).
5. Sort: `out.sort((a,b) => (a.idle - b.idle) || a.n.localeCompare(b.n))` → **non-idle first, then by
   name** (`9608`). Append the invisible self entry last.
6. `s.members = out`; if an unknown uid came online, re-ack read state (`seenReack` `9611`); re-render the
   member rail; refresh friends' dots if it is a DM (`9612-9615`).

`presenceOf(m)` (`14807-14810`): valid `st` and not `invisible` → that status; else `idle===true` → idle;
else online. Older clients only send `idle`, hence the fallback.

### 7.3 Status model (`app.js:14729-14810`)

| Piece | Value / behaviour | Lines |
|---|---|---|
| statuses | `online`, `idle`, `dnd`, `invisible` (`STATUSES` labels; prefs comment) | `14588`, `14567-14586` |
| picked status | `prefs.status` (localStorage `hive-prefs`, account-synced "settings" blob) | `14587`, `14709` |
| effective status | `myStatus() = prefs.status !== "online" ? prefs.status : activity.auto ? "idle" : "online"` | `14735` |
| auto idle | `IDLE_MS = 10*60*1000` without input → `activity.auto = true` | `14733-14734`, `14745-14752` |
| input tracking | `bumpActivity` on pointerdown/keydown/wheel/touchstart, throttled pointermove, focus, visibility; `refreshStatus` every 30 s | `14753-14756`, `15713-15718` |
| set status | `setStatus(st)` → prefs + `refreshStatus(true)` + toast (DND/invisible explain themselves) | `14757-14763` |
| status menu | `statusMenu`: Edit profile…, Online ("idle when away 10 min"), Idle, DND ("no popups or sounds"), Invisible, custom status entries | `14764-14775` |
| user-area dot | `renderMyStatus`: `#meAvatar` `dataset.st`, title "Status: … (click to change)", custom line under the name | `14777-14787` |
| member row class | `memberStatusClass`: `online` normal, else class `idle`/`dnd`/`offline` (invisible → offline), title "Invisible (only you see yourself)" / status label | `14796-14800` |
| friend/DM dot | `peerStatus(uid)` → `online\|idle\|dnd\|offline`; `ST_LABEL`; `peerAvatarEl` puts `.st-dot` on the avatar | `23131-23140` |
| custom status | `prefs.custom = {t ≤80, e one emoji, until ms\|0}`; `normCustom`; expiry checked in `refreshStatus`; shown under the name in the member rail and user area | `14591-14597`, `14749`, `14801-14805`, `14788-14794` |
| custom status dialog | 30 min / 1 h / 4 h / Today / Don't clear; quick emoji list | `14812-14865` |

### 7.4 DND and invisible

- `inDnd() = myStatus()==="dnd"` (`14736`). DND suppresses notification decisions
  (`shouldNotify` `13070-13080`: unless the message is loud/important **and** `prefs.dndImportant`), and
  social/mail notifications ("ding" + Web Notification) (`socialNotify` `23357-23366`). It does **not**
  hide presence.
- Invisible: no presence tracked (see above); the user settings page offers the same switch
  ("Appear offline (Invisible)", `app.js:16293-16295`). I still read/send; others see me offline
  (absent from presence; I'm not in their `s.members`).

### 7.5 `away()` — not a status

- `away() = document.hidden || !document.hasFocus()` (`app.js:9635`). It gates notifications, read
  receipts/seen marks and alert suppression — e.g. `shouldNotify` callers, `markSeen` `11495`,
  notification decisions `13289`, `19449`, `19463`, `23361`. It never changes presence: presence is
  driven only by `prefs.status` + auto-idle.
- `BACK = {hiddenAt, backAt, away}` (`9557-9561`) records how long the tab was hidden for **catch-up
  policy** (missed rows after ≥20 s hidden), independent of presence (`catchUpDue` `9563-9570`).

---

## 8. Member list (right rail)

### 8.1 DOM and data sources

- Markup: `#memberList` (`<ul>`), `#memTabs` (tab bar, hidden when not applicable), `#onlineCount`
  (header button), `#onlineCount2` ("Members · N online") — `index.html:168-170`, `72`.
- Data merged for display:
  - `s.members` — live presence list, each `{s: uid, n: name, st, idle, cs}` (from `onPresence`, §7.2);
  - `s.g.roster` — persistent roster (`uid → {uid,name,joined,joinedId,left,kicked,about,pr,av,bn,ac,sav,ek,bot}`);
  - `s.g.bans` — banned uids are always hidden from the list (`memberGroups` `7211`, `7223`).
- "Online" = present in `s.members`; everyone else in a valid roster entry = Offline. People on **older
  Hive** versions have no roster row, so they only appear while online (server settings text `app.js:7039`,
  `rosterAll` `5468-5473`).
- `renderMembers()` (`11257-11283`) recomputes everything on every presence sync and every settings change
  (`govChanged` `3586`) — it is a full region re-render, not a diff.

### 8.2 Tabs (`app.js:11285-11322`)

- Only for servers when a text channel is open and it is not a DM (`memTabChan`: `s && !s.dm && s.current
  && s.channels.get(s.current)` `11292`); otherwise the tab bar is hidden and the plain grouped list is
  shown.
- Tabs, in order:
  1. **`#<channel name>`** (`in`) — members who can see the open channel (`canSee`, i.e. View channel with
     channel overrides, minimum role; owner/Administrators always see);
  2. **`Others`** (`out`) — everyone else;
  3. **`All`** (`all`) — every member.
- Each tab shows its count (`mt-n`); label tips explain; empty states:
  `"Everyone here can see #x"` for Others and `"Nobody can see #x"` for the channel tab (`11275`).
- The selected tab is a **device UI pref**: `localStorage["hive-memtab"]` ∈ `"in"|"out"|"all"`, default
  `"in"`, same in every server (`memTab`, `MEM_TABS` `11289-11292`; `memTabSet` writes `11293-11300`).
- Keyboard: ←/→ cycle (wrapping), Home/End jump; focus is kept across re-renders (`11314-11321`).
- Groups are computed per tab with `memberGroups(s, keep)` so "Online/Offline" respects the tab
  (`11269-11274`).

### 8.3 Ordering and groups (`memberGroups`, `app.js:7207-7225`)

Given the filtered presence members and the roster:

1. **Hoisted roles**, in `g.roleOrder` order (top role first — `role-order` ids are top-first, comment
   `app.js:2732`). For each hoisted role, the members whose **first hoisted role top-first** is that
   role (`hoistOf`) and who weren't already placed. Only non-empty groups are emitted.
   Only in owned servers (`g.secured`), because roles only exist there.
2. **Online** — the rest of the present members, in `s.members` order (i.e. non-idle first then name,
   §7.2). The invisible self entry (only possible for me) lands at the end of Online.
3. **Offline** — `g.roster` entries with `!left`, not banned, not already listed in this list, mapped to
   `{s: uid, n: name, offline:true}` and sorted by `a.n.localeCompare(b.n)` **alphabetically**.
   In a tab, an online member who belongs to the other tab does not appear here (`7222`).

Group header rendering: `memberGroups` titles are `"{title} — {count}"` and the **Online header is
omitted when it is the only group** (`renderMembers` `11280`).

### 8.4 A row (`memberRow`, `app.js:7227-7244`)

```
[avatar] [name (+ custom status under it)] [crown if owner] [timer if timed out] [BOT tag] [(you)] [Add/Remove #channel button]
```

- `shown = UID_RE.test(m.s) ? dispName(s, m.s, m.n) : m.n`; `data-name` set for search.
- Offline rows: `class="offline"`, `title="Offline"`, still get the avatar (initials/colour, then the
  picture if available) but show the plain name only — no custom-status line under it (`memberText` is
  used for online rows). Online rows get the status class and the custom status line.
- Name colour: `roleColor(s.g, m.s)` (first coloured role top-first; only owned servers).
- Avatar: `memberAvatar(shown, uid, "avatar sm", s)` → initials on `colorFor(uid)` then, if the uid is
  valid and a ref exists, `paintImg` with `avatarRef` (per-server `sav` wins over `av`)
  (`5456-5462`).
- Decorations: owner crown (icon), active timeout timer with "Timed out until …", `BOT` tag
  (`isBotUid`/`aiMemberTag` `7761-7762`), `(you)`.
- Click anywhere on the row → `openProfile(s, m.s, m.n, li)` (only when `UID_RE`; otherwise nothing).
- Hover/focus button "Add to / Remove from #channel" is appended by `renderMembers` when offered
  (`chanAccBtn` `11380-11388`).

### 8.5 Online counts and hiding

- `online = s.members.filter(m => m.st !== "invisible").length` → `#onlineCount` and `#onlineCount2`
  (`11263-11265`). Invisible members are not counted, including me.
- Hide/show: `#toggleMembers` toggles `app.classList.no-members` and persists
  `localStorage["hive-members"]` (`"0"` hidden) on desktop; on ≤1000 px it toggles `show-members`
  (drawer) (`app.js:30878`, `30883-30886`).
- 1-on-1 DMs never show the member list (`homeHead` `24492-24494`; the profile is available from the
  ⋯ menu); threads follow the open channel for the tab calculation (`memTabChan` uses `s.current`).

---

## 9. Members tab in Server settings

Separate from the right rail: `srvMembers(s, el)` (`app.js:7015-7040`), rendered in Server settings →
Members.

- Data: `rosterAll(s)` (`5468-5473`) = every roster entry (`!left`) **plus** present members with a valid
  uid but no roster entry (older clients), sorted by name.
- Search box `SD.memberQ`: matches name substring or **uid prefix** (a typed `#` is stripped)
  (`7022-7023`).
- Row: avatar (`memberAvatar(m.name, m.uid)`), name coloured by role, owner crown, `(you)`, `#uid6`,
  `joined <date>` when known, `· online` when present, role chips, `⋯` member options
  (`7024-7034`).
- Empty states: "Nobody matches." (with a query) / "Nobody has joined with a new version of Hive yet."
  (`7036`); explanatory text: everyone who joined with this version, online or not; older versions only
  while online (`7039`).
- `memberActions` (`7042-7054`): View profile, Change/Reset nickname, Roles ▸ / Edit roles…, Copy user id,
  timeout/kick/ban/warn, transfer ownership (owner only).
- `openMemberRoles` (`7108-7120+`) opens this tab filtered to one uid and focuses the row.

---

## 10. Profile card

### 10.1 `openProfile(s, uid, name, anchor)` (`app.js:7248-7296`)

- Guard: needs a server with governance and a valid `UID_RE` uid (`7249`). Dialog `#dlgProfile`
  (`<dialog class="pcard-dlg">`, created once, click-outside closes; Esc closes natively).
- Data assembly (`7257-7266`):

  ```js
  const r = g.roster.get(uid) || null;
  const n = (r && r.name) || name || nameOf(s, uid);
  const nick = myNick(uid) || nickOf(s, uid), shown = nick || n, said = nickOf(s, uid) || n;
  const pres = s.members.find(x => x.s === uid);
  info = {
    uid, name: n, nick: nick && nick !== n ? nick : "",
    pr: r ? r.pr : "", about: r ? r.about : "",
    av: avatarRef(s, uid), bn: r ? r.bn : null, ac: r ? r.ac : null,
    cs: pres ? pres.cs : uid === s.me ? prefs.custom : null,
    st: pres ? pres.st : "offline",
    roles: g.secured ? rolesOf(g, uid).map(rid => g.roles.get(rid)) : [],
    joined: r && r.joined, owner: g.secured && uid === g.owner, you: uid === s.me,
    bot: isBotUid(s, uid) ? aiBotTip(s, uid) : null,
  };
  ```

  `said` is the name **others see** and is what the "Mention" action inserts.
- Appended below the card body (`7269-7279`):
  - **Safety number** section (`safetyNumber(uid)`, 8 groups of 5 digits); text explains comparing it in
    person/on a call (`7270-7272`).
  - Actions: **Edit profile** (myself), **Mention** (inserts `@said ` via `insertMention`), **Message**
    (opens/creates the 1-on-1 DM), **friend button** (`friendCardBtn`), and a `⋯` menu with the member
    options (`profileModItems` `7306-7316`: nickname items, private nickname items, roles, copy uid,
    bot mark, add/remove channel, moderation).
  - A ✕ close button on the banner.
- Positioning: anchored next to the clicked element on wide screens (right, else left, clamped to the
  viewport, vertically clamped), unanchored bottom sheet on phone layouts; first non-disabled action gets
  focus (`7285-7295`).
- Trigger points: member rail row (`7242`), message avatar (`11121`), message author name (`11139`),
  `@mention` text click (`wireProfiles` `7297-7304` — resolves `memberByName`, so both the real name and
  my private nickname work), seen-head avatars (`14457`, `14474`), DM menu (`24452`), member menus
  (`12624`), members settings (`7046`), audit/nickname surfaces.
- Opening a profile does **not** fetch anything: it renders from already-replayed roster + current
  presence. A missing roster entry simply degrades the card (§11).

### 10.2 `profileCardEl(s, info)` (`app.js:9024-9049`)

```
banner   : background = info.ac || colorFor(uid||name); image info.bn if present; close ✕
head     : avatar (initials, colorFor(uid||name), paintImg info.av; data-st = status)
names    : h3 = nick || name || "someone"; BOT tag if bot
sub      : real name (if nick), #uid6, pronouns, crown "owner", "you"
status   : custom status line (customLine)
about    : "About me" section
joined   : "Member since" (fmtDate)
roles    : "Roles" chips (roleChip: coloured dot + name)
```

- `paintImg` keeps the initials until the decrypted picture is available; `emojify` runs over the card.
- The same element is reused for the live preview in Edit profile (`9081`) and the current user's own
  card (via `openProfile`).

---

## 11. Unknown / missing profile — exact behaviour

These are the cases a reimplementation must not crash on; the app is deliberately permissive.

| Case | Render | Evidence |
|---|---|---|
| **Signed message from a uid with no roster entry** | name = `srvName(s, uid, m.n)` → `m.n` (the name carried in the message, chosen by the sender); avatar = initials + `colorFor(uid)`; profile click enabled (valid uid); card shows name + `#uid6` + safety number, no about/joined/roles, status from presence if any | `appendMessage` `11117-11141`, `srvName` `8787-8790`, `openProfile` `7257-7266`, `profileCardEl` `9026-9049` |
| **Unsigned legacy row** (no signature) | only `m.n` from the row; avatar = `initials(m.n)` + `colorFor(m.s)`; **no profile click** (`m.v` false); in an owned server the author gets an **"unverified"** tag ("Sent before this server had an owner, without a signature. It can't be checked who sent it.") | `11118-11121`, `11137-11141`, `decorateAuthor` `9187-9192` |
| **Presence-only member** (older client; no profile rows) | appears Online while tracked, with the presence `n` (≤30, else "someone"); no Offline entry (no roster); server settings list shows them with `joined:null`, `#uid6` | `onPresence` `9605`, `rosterAll` `5468-5473`, `srvMembers` `7030`, `7039` |
| **Presence payload with empty name** | `"someone"` | `9605`; roster apply `3372` |
| **uid not matching `UID_RE`** (e.g. legacy random sender id) | row shows raw `m.n`; no profile card (`openProfile` refuses); `nameOf`/`srvName`/`peerName` fall back to `"#"+uid.slice(0,6)` (or `"someone"` if no uid) | `7249`, `3476-3482`, `8789`, `23122` |
| **DM with someone never met in a server** | `peerName`: private nick → DM roster → DM social card name → any shared server roster → `#uid6`; DM intro says "@peerName" | `23115-23123`, `23148-23155` |
| **Roster entry exists but name empty** | "someone" (applied at replay) | `3372` |
| **Picture cannot be decrypted / not loaded** | initials + deterministic colour stay; image is inserted only when ready | `paintImg` `8931-8939` |
| **Profile card for a banned/left member** | still renders from the roster entry (name, about, picture, joined); no "online" status; actions gated elsewhere | `openProfile` `7257-7266` |

Also note: the profile card of **myself** uses `presence`/`prefs.custom` for status and the roster entry
for the rest; "Edit profile" opens the editor (`7274`). The safety number lets a peer verify that the
messages really come from that uid (uid = hash of the signing key) — this is the only anti-impersonation
signal for names.

---

## 12. Storage and sealing summary

| What | Where stored | Protection | Anchors |
|---|---|---|---|
| display name | `localStorage["hive-name"]` (per device) | none locally (browser storage) | `956`, `12852-12854` |
| my profile draft | `localStorage["hive-profile"]` = `{about, pr, av, bn, ac}` | none locally; published refs are sealed server-side | `8778-8779`, `9171` |
| per-server picture | `localStorage["hive-sav-<server id>"]` = img ref | ref includes per-file key; event sealed | `8780`, `9183` |
| private nicknames | `localStorage["hive-nicks"]`; sealed account blob `nicks` | local plaintext; account copy sealed with vault key | `8792-8900`; `accounts.md` |
| member-list tab / visibility | `localStorage["hive-memtab"]`, `["hive-members"]` | none | `11291`, `30878`/`30885` |
| roster/profile rows | server settings log (`messages` table, `room = metaRoom`) | signed (ECDSA) + sealed AES-256-GCM with the server key epoch (AAD = room hex, iv `e<n>:` on protected servers) | `2627-2633`, `3955-3969` |
| server nicknames | same settings log (`{k:"nick"}`) → `g.nicks` | same | `3309` |
| profile pictures | storage bucket (random folder/file); bytes encrypted once with a per-file AES key; ref+key inside the sealed profile event | only people sharing a server can open (they can read the event) | `8734-8748`, `8941-8962`, `files-attachments.md` |
| presence / typing | realtime broadcast only (not stored) | sealed with current server key; presence additionally signed; AAD `"presence:"+id` / `"typing:"+id` | `9573-9632`, `crypto.md` |

Reading side: the settings log is fetched/paged by row id, decrypted, replayed in order into `s.g`
(`metaArrived` `2942-2956`; details in `state-sync.md`/`protocol.md`), and cached (encrypted rows) in
IndexedDB `hive-meta` (`mcacheGet`/`mcachePut` `9510-9518`). The roster is **derived state**, never a
separate cached JSON.

---

## 13. Security / interop notes a Rust port must preserve (or consciously change)

1. **Names are not unique or verified.** Any member can call themselves anything; lookup must key on uid
   (`nameOf` fallback, `memberByName` is a convenience only). Do not use names for authorization.
2. **The profile event is self-asserted and self-targeted.** The signer is the subject. Never accept a
   profile payload that names a different uid.
3. **Private nicknames must never leak** into any outgoing bytes (events, mentions, plugin APIs, group
   default names). The app enforces this via `srvName` at every "leaves the device" site
   (`10239-10248`, `12625`, `26428`).
4. **Unknown/unsigned senders still render** (legacy), but in owned servers unsigned rows are marked
   "unverified"; newer code paths refuse unsigned DMs (`gateEvent` `3656`) and refuse unsigned writes
   after ownership generally (`3657-3660`).
5. **BOT tag is a label, not proof.** `isBot` shows it for signed senders whose roster says `bot:true` or
   who were marked by an admin; in plaintext channels an unsigned post whose sender id is `claude`/
   `claude-*` also gets it, and the comment explicitly says anyone can post as anyone there
   (`app.js:11055-11066`, `7755-7762`, `7692`).
6. **Presence spoofing** is bounded by signature + freshness; unsigned presence is shown for people
   (compatibility) but never for known bots or uids that have ever signed (`9586-9602`).
7. **Pictures link identities across servers**: the same avatar ref (and its `k`) may be shared by every
   server a person is in. That is deliberate (one upload, one identity), not a leak of extra data
   (`comment 8737-8740`).
8. **DND/invisible/away are courtesy signals**, not security controls: a modified client can always
   claim any status; invisible only stops this client from tracking presence.

---

## 14. Function / line index (anchors)

| Symbol | What | Lines |
|---|---|---|
| `colorFor` / `initials` / `clean` / `uidTag` | avatar fallback colour, initials, text cleaning, `#uid6` | `135-139` / `140-144` / `133` / `5446` |
| `uidOf` / `UID_RE` / `ID` | identity hash and regex | `487` / `486` / `481` |
| `loadIdentity` / `signEvent` / `verifyEvent` / `importPk` | identity, envelope signing/verifying | `488-509` / `557-567` / `653-671` / `629-643` |
| `canon` | canonical JSON for signatures | `550-554` |
| `deriveServer` | server key + `metaRoom` | `395-417` |
| `seal` / `unseal` / `sealRow` / `sealLive` / `openRow` | AES-GCM row/live sealing | `429-439` / `3955-3969` / `3970-3984` / `3986-3994` |
| `sendMeta` / `sendGov` / `sendSealed` | settings-event publish + acceptance wait | `2627-2633` / `373-379` / `4109-4120` |
| `authorize` (SELF_KINDS branch, nick, protected rejoin) | replay authority | `2993-3042` (`3004`, `3019-3023`) |
| `SELF_KINDS` / `GOV_KINDS` / `KEY_KINDS` | event kind sets | `2810` / `2815` / `3841` |
| `applyGov` cases `nick`, `member`/`profile`, `leave` | state application | `3309`, `3367-3376`, `3380` |
| `describeMeta` case `nick` | audit text | `3545` |
| `govChanged` | redraw after a settings event | `3582-3597` |
| `rosterSync` | publish my roster/profile when needed | `3610-3625` |
| `nameOf` | name fallback | `3476-3482` |
| `rosterOf` / `avatarRef` / `nickOf` | roster lookups | `8781` / `8782` / `8901` |
| `dispName` / `srvName` | display-name resolution (mine vs everyone) | `8784` / `8787-8790` |
| `normImg` / `normAbout` / `normColor` / `normProf` / `sameProf` | profile normalization/merge | `8743-8748` / `8749-8759` / `8760` / `8761-8774` / `8776` |
| `PROFILE_KEY` / `profileLocal` / `myProfile` / `IMG_PATH` / constants | local profile and refs | `8778` / `8779` / `8780` / `8741-8742` |
| `memberAvatar` / `safetyNumber` / `rosterAll` | avatar box, safety number, everyone-known list | `5457-5462` / `5449-5455` / `5468-5473` |
| `imgUrl` / `paintImg` / `uploadImage` / `cropImage` | picture decrypt, paint, encrypt+upload, crop | `8908-8928` / `8931-8939` / `8941-8962` / `8965-9015` |
| `profileCardEl` | the card element | `9026-9049` |
| `editProfileDialog` / `profileEditor` / `imgPicker` / `editProfileExtras` | profile UI | `9054-9062` / `9066-9133` / `9135-9147` / `9149-9160` |
| `saveProfile` / `saveProfileExtras` / `justSavedProfile` | save + upload + publish | `9163-9177` / `9178-9185` / `9161-9172` |
| `decorateAuthor` | role colour + unverified tag on message authors | `9187-9192` |
| `isBot` / `isBotUid` / `aiMemberTag` / `aiBotTip` | BOT label | `11055-11066` / `7761` / `7762` / `7692` |
| `appendMessage` author block | message author avatar/name, unknown handling | `11068-11148` |
| `mentionCandidates` / `updateMention` / `insertMention` | private-nick display vs server-name insertion | `10236-10254` / `10256-10275` / `12798-12807` |
| `memberMenu` | member context menu | `12621-12636` |
| `memberGroups` / `memberRow` / `renderMembers` | member rail | `7209-7225` / `7227-7244` / `11257-11283` |
| `memTab` / `memTabSet` / `memTabsDraw` / `MEM_TABS` | member rail tabs | `11289-11322` |
| `srvMembers` / `memberActions` / `openMemberRoles` | Server settings → Members | `7015-7040` / `7042-7054` / `7108+` |
| `openProfile` / `wireProfiles` / `profileModItems` | profile card | `7248-7296` / `7297-7304` / `7306-7316` |
| `onPresence` / `presenceOf` / `trackMe` | presence ingest/track | `9581-9615` / `14807-14810` / `9573-9580` |
| `myStatus` / `presenceExtra` / `refreshStatus` / `setStatus` / `statusMenu` / `renderMyStatus` | status model + UI | `14735` / `14737-14742` / `14745-14752` / `14757-14763` / `14764-14775` / `14777-14787` |
| `IDLE_MS` / `activity` / `bumpActivity` / `away` | auto-idle and "away" gate | `14733-14734` / `14753-14756` / `9635` |
| `memberStatusClass` / `memberText` / `customLine` / `normCustom` | member status/custom line | `14796-14800` / `14801-14805` / `14788-14794` / `14591-14597` |
| `peerName` / `peerStatus` / `peerAvatarEl` / `dmTitle` | DM/friends names and dots | `23115-23123` / `23131-23135` / `23137-23140` / `23147` |
| `usProfile` / identity rows in user settings | Settings → Profile / username vs display name | `16278-16283` / `16255-16271` |
| `renderMe` | my avatar/name in the user area | `11441-11451` |

---

## 15. Implement in Rust — checklist (dependency order)

Effort: **S** ≤ ~4 h, **M** ≤ ~1 day, **L** ≥ 2 days (same scale as the other map files).

| # | Step | What exactly | Effort |
|---|---|---|---|
| 1 | **Identity + uid** | Generate/store ECDSA P-256 (+ECDH) key pairs; `uid = b64u_nopad(SHA-256(raw_pub))[..22]`; `UID_RE`; verify an event only when `uid_of(pk) == s`; expose `uid` and `uid_tag = #uid[..6]`. Unit-test against a known WebCrypto fixture. | **S** |
| 2 | **Canonical JSON + envelope** | Exact `canon` (sorted keys, `undefined` omitted, arrays/null per JSON); sign/verify `canon(rest) + "\|" + server_id + "\|" + room`; `ts` skew 10 min; nonce replay rule (lowest row id wins). Shared with every other feature spec. | **S** |
| 3 | **Roster/profile model** | `RosterEntry { uid, name, about, pr, av, bn, ac, sav, ek, bot, joined, joined_id, left, kicked }`; port `norm_prof` merge (`present` vs `null` vs absent — use `Option<Option<T>>` or a "present set"); `norm_about` (6 lines, 190 chars), `clean(30/40/32)`, `norm_img` regexes, `norm_color`, `EK_RE`, `name = clean(30) or n or "someone"`; `PROF_KEYS` equality. Golden tests for "update only about must keep av". | **S–M** |
| 4 | **Settings-log wiring for roster rows** | Route `member`/`profile`/`leave` rows from the replayed settings log; authorize self-signed rows (SELF_KINDS; unowned-server rule; protected kicked-rejoin rule; retired-rekey rule); apply by **signer uid**; maintain `roster` map + join semantics (`joined` first time, `joined_id` on rejoin, kick/leave flags); fire redraw/derived-state hooks. | **M** |
| 5 | **Name resolution layer** | `nickOf`, `roster_of`, `srv_name` (nick > roster > fallback > presence > `#uid6`), `disp_name` (private nick > srv_name), `name_of`, `peer_name` (DM chain), `member_by_name` (reverse, case-insensitive), `uid_tag`, `initials`, `color_for` (hash → HSL), `role_color` (first coloured role top-first, owned servers only), `hoist_of`, `safety_number`. Keep one place for the precedence so private nicks cannot leak. | **S–M** |
| 6 | **Server nicknames** | `{k:"nick", uid, nick}` event: emit via settings-event publish; replay with the full authority matrix (`Change nickname` own; `Manage nicknames` + below/at/above top role via role `nickSame`/`nickHigher`; owner special case; unowned = own only; timeout/ban removes permission); apply `clean(32)` or delete; audit text; move on rekey. UI: change/reset dialog, disabled items with refusal reason, per-server field in profile editor, role-editor scope controls and role save flags `pn:1/nickSame/nickHigher`. | **M** |
| 7 | **Private nicknames** | Local `hive-nicks` `{v:1,n:{uid:{n,at}}}`; later-`at`-wins merge; tombstones (`n:""`); cap 3000; redraw all surfaces; `at_shown` rewrite for rendered `@name`; mention autocomplete shows alias but inserts `srv_name`; sealed account blob `nicks` (debounced 2 s push, pull on boot/sign-in/5 min) reusing the account vault; never serialize aliases into events/plugins. | **M** |
| 8 | **Profile editor + publish** | Form state: name(30), pronouns(40), about(190/6 lines), profile picture(256²), banner(600×240), accent colour, per-server nickname+picture; dirty tracking; live preview using the card component. Save: upload new images (per-file AES key + random 32-hex folder + `iv`, AAD `file:<path>`), persist `hive-profile`/`hive-sav-<server>`, then `roster_sync`: choose `member` vs `profile` per rules (name change / profile diff / `ek` mismatch; "need vs old" comparison using per-device `hive-roster-*` markers; 60 s same-signature throttle), send signed+sealed settings row, wait for replay acceptance (8 s timeout). Handle "no server yet" and bucket-not-set-up errors. | **M–L** |
| 9 | **Picture rendering** | Validate refs (`p`, `iv` layer prefix, `k` 43 chars); download → decrypt (per-file `k` with AAD `file:`; else server key) → sniff MIME → blob/URL cache keyed by `p\|k`; async paint with initials+colour fallback and retry-on-failure; per-server `sav` overrides `av`. | **M** |
| 10 | **Presence ingest** | Presence topic (protocol spec): unseal each entry (AAD `presence:<server>`), verify signed payload freshness+signature, prefer signed, drop unsigned for signed uids/AI members, dedupe, `name = clean(30) or "someone"`, status interpretation (`presence_of`), invisible self entry, sort non-idle-first then name, set `members`, trigger member-list/friends redraw and read-ack, sequence guard. | **M** |
| 11 | **Status model** | Picked status (`online/idle/dnd/invisible`, persisted + account-synced), auto-idle after 10 min without input (pointer/key/wheel/touch/focus/visibility, 30 s recheck), effective status, republish presence on change and on re-sign cadence, invisible = untrack + local self entry, DND gates notification decisions (important/loud override), custom status `{t≤80, e single emoji, until}` with expiry, status dots and labels. | **S–M** |
| 12 | **Member list model + rendering** | Merge presence + roster − bans; tabs `in`/`out`/`all` (can-see-channel predicate; counts; persisted device pref; keyboard) required only for servers with a channel open, not DMs; groups = hoisted roles top-first → Online (presence order) → Offline (roster only, alphabetical); row: avatar (sav>av>initials+colour), display name with role colour, custom status line (online only), owner crown, timeout badge, BOT tag, "(you)", Add/Remove #channel button; click → profile card; group headers with counts (suppress single Online); online count excludes invisible; hide toggle persisted; suppress 1-on-1 DM member list. | **M** |
| 13 | **Profile card** | Assemble info exactly as §10.1 (roster fallback to passed name/`name_of`; private nick vs server nick vs real name; presence status/custom status; roles only when owned; owner/you/bot; per-server avatar). Render banner/accent, avatar, names+uid+pronouns, BOT tag, about, member since, roles, custom status, **safety number**, actions gated by permissions (Edit profile / Mention with **server name** / Message / friend / moderation ⋯), anchoring/bottom-sheet and Esc/outside close. Reuse for editor preview. | **M** |
| 14 | **Members settings tab** | `roster_all` (roster + presence-only), search by name substring or uid prefix (strip leading `#`), row with avatar/name/role colour/crown/you/uid/joined/online/role chips, member options menu (profile, nick, roles, copy id, mod), empty states, explanatory "older versions only show online" text. | **S–M** |
| 15 | **Unknown/missing profile fallbacks** | Signed sender absent from roster → message `n` then `#uid6`; unsigned legacy row → row `n` only, no profile click, "unverified" tag in owned servers; presence-only member; empty names → "someone"; invalid uid → no card and `#uid6`; DM name chain; never block/fail a render on missing data. | **S** |
| 16 | **Realtime + persistence integration** | Include roster/nick rows in the settings-log fetch/replay/catch-up; persist decrypted state only in memory, encrypted rows may be cached (IndexedDB analogue); re-render member list/card on settings changes and presence syncs; per-device profile/name/private-nick storage. | **M** |
| 17 | **Tests / golden vectors** | Name-resolution precedence table; profile merge (absent vs null vs value, older-client minimal row); nickname authority matrix (self/others × role position × `nickSame`/`nickHigher` × owner × unowned × timeout); presence sort and signed/unsigned preference; avatar-ref validation; safety-number vector; unknown-sender rendering; `canon`/signature cross-check vs upstream fixtures. | **M** |

**Critical path:** 1 → 2 → 3 → 4 → 5 (names display and member list can use presence alone), then 15
(unknown fallbacks), then 10 → 11 (live member list), 6 → 8 → 9 (nicknames + profile editing/pictures),
13 (card), 7 and 12/14/16 as the UI matures. Steps 6 and 7 are independent of each other; both depend on 3/5.
