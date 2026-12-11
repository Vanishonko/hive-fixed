# Hive Lite

A condensed rebuild of [Hive](https://github.com/1vogada/hive): end-to-end encrypted
chat with servers and channels, where a server's key lives in the `#fragment` of its
invite link and the backend only ever stores opaque ids and ciphertext.

**This is the light desktop build**: native Rust, one window, no webview. It is not
a feature-for-feature clone of the web app — it is the parts that carry the product.

Upstream is **source available, all rights reserved**. This rebuild exists with the
author's permission and is not a redistribution of his code. `upstream-hive/` is a
read-only reference clone and is gitignored.

## What works

- **Servers**: open by secret or invite link, create a new one, switch between the
  ones you know, rename, add channels.
- **Protected servers**: register, epoch key ring, write tokens, posting through
  `hive_post`, key rotation that wraps the new key to every reachable member and can
  leave one out (a kick), channel keys (issue and receive).
- **Invites**: full lobby flow — open the encrypted invite blob, post a signed join
  request with the lobby token, unwrap the granted server secret.
- **Messaging**: send, reply, edit, delete, react; replies, "(edited)", reaction
  chips; `**bold**`, `*italic*`, `~~strike~~`, `||spoiler||`, `` `code` ``, fenced
  code, quotes, lists, greentext, links, mentions.
- **Realtime**: live rows over the Supabase websocket, with reconnect and a REST
  catch-up.
- **Accounts**: sign up, sign in, recovery code, vault, a portable identity
  (the same uid on another machine), and the account's server list.
- **Themes**: five colour-only presets, remembered.

Not implemented: files/attachments, presence, typing, unread badges, threads, pins,
roles and permissions, DMs, disappearing messages, plugins.

## Numbers

| | |
|---|---|
| `hivelite.exe` | ~7.3 MB, native egui, no webview |
| tests | 141 (Rust) + 173 (JS parity) |
| client code | ~2.4k lines Rust for the web client's 37k |

## Build and run

Requires a Rust toolchain; on Windows this checkout uses the `x86_64-pc-windows-gnu`
host with a portable mingw on `PATH`, so no Visual Studio is needed.

```bash
export HIVE_SUPABASE_URL=https://<project>.supabase.co
export HIVE_SUPABASE_KEY=sb_publishable_...      # public by design

cd clients/rust
cargo build -p hive-gui --release
./target/release/hivelite.exe
```

`run-gui.cmd` in the repository root does the same thing for a double-click.

## Layout

```
docs/map/            nineteen maps of upstream (crypto, data model, protocol,
                     protected servers, invites, actions, accounts, realtime,
                     roles, files, presence, unread, threads, expiry, profiles,
                     formatting, state, subsystems, features)
docs/ARCHITECTURE.md  the structural faults, the invariants, the target design
clients/web/          the browser client: modules, no build step
clients/rust/
  hive-core/          crypto, canon, identity, keys, chankeys, protect, invite,
                      event, actions, format, account, account_store, session,
                      realtime, rest, settings, layer, model
  hive-cli/           probe, create, join, protect, rotate, say, react, edit,
                      del, log, channels, chankeys, grant, tail, meta, watch
  hive-gui/           the desktop client (egui)
tools/               fixture generator, parity checks, interop check, dev server
```

## Tests

```bash
node tools/check-crypto.mjs                 # 153 checks, crypto + canon parity
node tools/check-web-state.mjs              # 20 checks, settings replay + verify
cd clients/rust && cargo test               # 141 tests
node tools/verify-interop.mjs <secret>      # replay a live server with the web modules
```
