# Hive — rebuild

A condensed rebuild of [Hive](https://github.com/1vogada/hive): end-to-end
encrypted chat with servers and channels, where a server's key lives in the
`#fragment` of its invite link and the backend only ever stores opaque ids and
ciphertext.

Upstream is **source available, all rights reserved**. This rebuild exists with
the author's written permission and is not a redistribution of his code; it is
new code written against the documented protocol. `upstream-hive/` is a
read-only reference clone and is gitignored.

## Status: working, not finished

Two clients, one protocol, one backend:

- **`hive-gui`** — 6.1 MB native egui app, no webview, no Chromium
- **web client** — 1,648 lines of native ES modules, no build step

Both derive keys, sign, encrypt, post, fetch, decrypt and verify against the real
Supabase the upstream app uses. A server created by the Rust CLI opens in the web
client by its invite secret:

![The web client showing a server created by the Rust CLI](docs/web-client.png)

The settings log replayed into a name and channel list, and the message decrypted
and signature-verified in the browser, with nothing marked untrusted.

```
$ hive create "does the settings log work?" general
server id  679395de1e35b05d85c27ce2e9edfd48e50471db18745deee4ecb31aca2a7840
channel    #general  (id UvKb2VU0WR_dd5jE)
posted     row 2128 (439 B)
secret     hr9jd5lEMshc8yyCMPBwfqW-9WIiaLtlmYdfKr_D7pE

$ hive tail <secret>
1 row(s) in #general — oldest first, verified:
  2026-12-11 13:06:39  Z8b9P-Cb  does the settings log work?
```

### Size

| | lines |
|---|---|
| upstream client (`app.js` + `style.css` + `theme.js`) | 37,354 for 131 features |
| this web client | 1,648 for the core |
| this Rust core + clients | 2,811 (including tests) |

That is not parity — it is the core only. `docs/map/features.md` says what a
fuller build would add back and what it would cost.

### Benchmarks

Same machine, same work, 1,000 messages — seal (sign + AES-GCM encrypt) then
open (decrypt + ECDSA verify + freshness check):

| workload | Rust (`hive bench`) | browser modules (`tools/bench-web.mjs`) |
|---|---|---|
| seal | 0.105 ms/msg — 9,519/s | 0.128 ms/msg — 7,811/s |
| open + verify | 0.172 ms/msg — 5,827/s | 0.247 ms/msg — 4,042/s |

Rust is about 1.2× faster sealing and 1.4× faster verifying. Both numbers are two
orders of magnitude beyond what a chat client needs, so **crypto is not where the
performance argument lives** — startup, memory, and upstream's full-log re-render
are. A client that verified 4,000 messages a second would still feel slow if it
rebuilt the channel on every reaction.

### What works

- Key derivation byte-identical to upstream (HKDF-SHA256, zero salt, versioned labels)
- Canonical JSON byte-identical to upstream, including escapes, unicode and integers
- P-256 identity, raw `r‖s` signatures, `uid = sha256(pub)[0..22]`
- The reference verifier's exact rules: version, uid binding, 10-minute clock skew
- AES-GCM envelopes with the room as AAD, `0x00`-prefixed deflate for long rows
- Layered `iv` prefixes (`e<n>:`, `x:`, `c<v>:`)
- **The settings log**: `{k:"server"}` and `{k:"channel"}` events, replayed the way
  `applyMeta` does, so a server created here has a name and channels
- Read, decrypt and verify a channel; post a signed message; poll for new ones

### What is not built yet

- Protected servers (rotated keys, write tokens) — only the direct-insert path
- Realtime websockets; the client polls with the same `since` query a reconnect
  would use. Presence, typing, files, replies and reactions are also absent
- Most of the 131 upstream features: see the cut list in `docs/ARCHITECTURE.md`

## Build and run

Requires a Rust toolchain. This machine uses the `x86_64-pc-windows-gnu` host
with a portable mingw on `PATH` (no Visual Studio needed).

```bash
export HIVE_SUPABASE_URL=https://<project>.supabase.co
export HIVE_SUPABASE_KEY=sb_publishable_...        # public by design

cd clients/rust
cargo run -p hive-cli -- probe
cargo run -p hive-gui
```

`hive-gui` opens with a secret box on the left: paste a server's `#fragment`,
and it shows that channel's messages, verifying every one.

It can also prove its own data path without a window:

```bash
HIVE_SELFTEST_SECRET=<fragment> cargo run -p hive-gui --release -- --selftest
# server   Rust test server
# channels 1
# #general  (1 rows)
#   12:06:39  Z8b9P-CbbZJSRr1tC9RwXz  ok   does the settings log work?
# 1 message(s), 0 untrusted
```

That runs the same `channels_from_log`, `read_server_name` and `show` functions
the window calls, which is how it is verified on a machine with no desktop.

The web client needs no build step:

```bash
node tools/serve-web.mjs 8791
# then open http://127.0.0.1:8791/#<secret>
```

## Layout

```
docs/map/              six maps of upstream: crypto, data model, state/render,
                       protocol, subsystems, features
docs/ARCHITECTURE.md   the five structural faults, the invariants, the target
clients/web/
  index.html           shell + CSP (no CDN, no inline script)
  styles.css           layout and colour only
  src/core/            b64, canon, crypto, layer, identity   (no DOM, no network)
  src/net/             rest, protocol                        (transport only)
  src/state/           store, replay                         (the only mutable state)
  src/ui/              app                                   (the only DOM code)
clients/rust/
  hive-core/           crypto, canon, identity, layer, event, settings, rest, model
  hive-cli/            probe, create, channels, tail, recent
  hive-gui/            native egui client
tools/                 fixture generator, parity checks, interop check, dev server
```

The dependency rule is one-directional: `ui -> state -> core`, with `net` feeding
`state`. Nothing in `core` or `state` imports `ui`, which is what makes the core
testable in Node without a browser.

## Tests

```bash
node tools/check-crypto.mjs                 # 153 checks, crypto + canon parity
node tools/check-web-state.mjs              # 20 checks, settings replay + verify
cd clients/rust && cargo test               # 40 tests, Rust side
node tools/gen-vectors.mjs                  # regenerate fixtures from WebCrypto
node tools/verify-interop.mjs <secret>      # replay a live server with the web modules
```

The fixtures are the contract: they are produced by the same WebCrypto calls
upstream uses, so an implementation that disagrees fails a test instead of
silently showing an empty channel.
