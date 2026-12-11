# Handoff — Hive Lite

Everything needed to continue this work on another machine. Written at the end of a
long session, so it is deliberately blunt about what is done, what is verified, and
what is not.

## What this is

A native Rust desktop rebuild of **Hive** (Ivo's end-to-end encrypted chat app),
called **Hive Lite**. Not a feature-for-feature clone: the light build that carries the
product. Upstream is *source available, all rights reserved* and is **not** included in
this repository — `docs/map/` contains our own specifications written by reading it.

Binaries: `hivelite.exe` (GUI) and `hive.exe` (CLI), both native egui/Rust, no webview.

## Build

```bash
cd clients/rust
cargo test            # 171 tests
cargo build --release # target/release/hivelite and .../hive
```

Windows: this checkout used `x86_64-pc-windows-gnu` with a portable mingw-w64 on
`PATH` (no Visual Studio). macOS/Linux: a normal rustup toolchain is enough — there is
no Windows-only code outside one `#[cfg(target_os = "windows")]` function that paints
the title bar.

Runtime configuration (copy `clients/web/config.example.js` to `config.js` for the web
client; the Rust binaries read the environment):

```
HIVE_SUPABASE_URL=https://<project>.supabase.co
HIVE_SUPABASE_KEY=<publishable key>
HIVE_IDENTITY=<optional path to an identity file>
HIVE_SECRET=<optional server secret to open on launch>
```

Run `hivelite --open <server secret>` or set `HIVE_SECRET`. The app also remembers the
last server and channel (`ui.json` beside the identity).

## Where the work stands

| # | Item | State |
|---|---|---|
| 1 | Key reliability (journal, `dbE`/`de`, orphan repair, stuck-key message) | done |
| 2 | Channel-key auto-grant + "waiting for its key" | done (grant path governed now) |
| 3 | Unread badges + mentions | done |
| 4 | Presence + typing | done, with one interop caveat below |
| 5 | Files/attachments | done: core, CLI, GUI attach + save |
| 6 | Moderation: roles, kick/ban | done: roles model, moderation core, CLI, member panel, moderator delete |
| 7 | Account management (sessions, password, recovery code) | not started |
| 8 | Virtualization, avatars, polish | not started |
| 9 | macOS support | code is portable; not yet built or documented on a Mac |

### Verified against a live backend (before the freeze)

- Full protected lifecycle: create → protect (epoch 1) → post → rotate (epoch 2) →
  post → read rows sealed at epochs 0, 1 and 2.
- Message actions: reaction and edit posted from the client were visible in the
  reference web app.
- Realtime: a message posted by a second process arrived over the websocket, and a
  live row appeared in the GUI in place (header count incremented, no refetch).
- Accounts: signup, then sign-in on a fresh device restored the same uid.
- Attachments: 67-byte file uploaded sealed, downloaded, decrypted; SHA-256 matched.

### Moderation (added after the freeze)

`moderation.rs` implements kick/ban/unban: target rules (not yourself, not the owner,
rank below the actor), the required bit, the governance row, and then a key rotation
that excludes the member — journaled like any other rotation. CLI: `hive kick|ban|unban
<secret> <uid> [reason]` with `--yes`. GUI: `👥` opens the member panel; the ⋯ menu
appears only on members you may moderate. Five unit tests cover the rules. **Not
verified with two live members** — that is the first thing to test when a backend is
available.

### Not verified

- Channel-key **receipt**: the reference app grants on a visibility tick; our side can
  grant, rotate and unwrap, but we have never seen a grant arrive from the browser app.
- Two-member flows (kick/ban end to end).
- Typing toward a real browser tab (see caveat).

## Architecture map

```
clients/rust/hive-core/src/
  crypto.rs      HKDF, AES-256-GCM, zips; ServerSecret (secret -> keys)
  canon.rs       the canonical JSON signing string
  identity.rs    ECDSA P-256 signing + ECDH P-256 key exchange
  layer.rs       iv layers: bare, e<n>:, x:, c<v>:
  event.rs       sign/seal rows, key events, live payloads (presence/typing)
  keys.rs        KeyRing: epochs, manage/owner tokens, db_epoch, channel keys
  session.rs     ServerState: load, open/seal, post, write tokens
  protect.rs     protect, rotate (journal-aware), orphan repair, stuck-key hint
  journal.rs     pending-rotation journal (crash safety)
  chankeys.rs    channel-key issue/grant/rotate, roster, visibility recipients
  roles.rs       permission bits, roles, overrides, can_see, perms_in
  invite.rs      invite blobs, lobby join
  account.rs     PBKDF2 derivation, vault, legacy kdf-1 upgrade, sessions
  account_store.rs  vault blobs: identity (JWK shape), server list
  actions.rs     message fold: replies, edits, reactions, deletes
  files.rs       attachments: seal/open with AAD "file:<path>", sizes, MIME
  format.rs      message text -> styled blocks (**bold**, `code`, spoilers, links)
  realtime.rs    Phoenix websocket: rows, presence, typing, reconnect
  live.rs        presence payload (signed) and typing payload (unsigned)
  rest.rs        PostgREST + storage upload/download
  settings.rs    channels/roster from the settings log
```

CLI commands: `probe create join protect rotate say send-file get-file react edit del
log channels chankeys grant tail meta watch peek recent bench signup login`.

## Known issues and carry-overs

1. **Message grouping is disabled.** The continuation indent was measured from a
   wrapped layout and landed hundreds of pixels off; a repeated header is better than a
   mis-aligned row. Fix by measuring the text column from the laid-out row.
2. **Typing toward the reference app may not appear.** The reference negotiates vsn
   2.0.0 and sends typing/acks as *binary* Phoenix frames; we speak vsn 1.0.0 JSON.
   Presence works in both (JSON), so online lists are fine.
3. **Big files (over ~10 MiB) are refused**, not truncated: the `hive-big` bucket needs
   the trusted tier and a one-time ticket, which is not implemented.
4. **`Gov.owner` is unknown** (it arrives in an owner-token wrap we cannot read), so the
   owner does not get the owner short-circuit in permission checks; they fall back to
   `@everyone` + roles. Fine while every server has an owner role; fix by reading the
   owner from a settings row if upstream exposes one.
5. **Rendering is not virtualized**: every message in the last 60 rows is laid out.
   Fine at this size, wasteful for long histories.
6. Secrets were scrubbed from this repository snapshot; the web client needs its own
   `config.js` (see above). Nothing in the repo can talk to a backend without it.

## Immediate next steps

1. **Moderation UI**: kick/ban = rotate excluding the uid (core supports it) plus the
   governance rows; delete-for-everyone for members with `MANAGE_MESSAGES`.
2. **Account management**: session list, change password (`wrap_vault_keeping_rc`
   exists), recovery-code display/regenerate, sign-out everywhere.
3. **Virtualize the message list**, add avatars from member initials, re-enable grouping
   correctly, hover highlight on rows.
4. **macOS pass**: `cargo build` on the Mac, check the identity path fallback
   (`APPDATA` → `LOCALAPPDATA` → next to the executable → temp), replace that with a
   proper `~/.config` chain on Unix, verify the file dialog and title bar behaviour.
5. Polish items already known: reaction chips could be tighter; the landing page could
   use one more pass; unread counts only cover the open server.

## Rules of engagement

- **Never push to upstream** (`1vogada/hive`). The reference clone is excluded from
  this repository on purpose: source-available, all rights reserved.
- The live project belongs to Ivo. Do not write test data to it. Create your own
  servers to test key flows.
- `docs/map/` are specifications we wrote; treat them as the source of truth for wire
  formats. Upstream PR #21 ("Reset server key repairs an unfinished key change") is
  already reflected in `protect.rs` and `keys.rs`.
- Commit each unit of work; keep `cargo test` green (171 tests, some need no network).
