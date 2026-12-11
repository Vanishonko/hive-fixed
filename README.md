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

A standalone Rust client talks to the real backend and does the whole loop —
derive keys, sign, encrypt, post, fetch, decrypt, verify:

```
$ hive create "first message from the rust client"
server id  b36685b4…39841e3
you        HCenVwNZLyyZcqIyNJhhGD
posted     row 2073 (448 B)

$ hive tail <secret>
1 row(s) in #general — oldest first, verified:
  2026-12-11 11:37:32  HCenVwNZ  first message from the rust client
```

That message was read back by the **web client's own crypto module**
(`node tools/verify-interop.mjs <secret>`) rather than by the Rust code that
wrote it, so correctness is cross-implementation and not self-referential.

| | |
|---|---|
| `hive-gui.exe` | 6.1 MB, native egui, no webview |
| `hive.exe` | 2.1 MB, CLI |
| tests | 36 Rust + 153 JS parity checks, all pinned to fixtures from upstream's WebCrypto |

### What works

- Key derivation byte-identical to upstream (HKDF-SHA256, zero salt, versioned labels)
- Canonical JSON byte-identical to upstream, including escapes, unicode and integers
- P-256 identity, raw `r‖s` signatures, `uid = sha256(pub)[0..22]`
- The reference verifier's exact rules: version, uid binding, 10-minute clock skew
- AES-GCM envelopes with the room as AAD, `0x00`-prefixed deflate for long rows
- Layered `iv` prefixes (`e<n>:`, `x:`, `c<v>:`)
- **The settings log**: `{k:"server"}` and `{k:"channel"}` events, replayed the way
  `applyMeta` does, so a server created here has a name and channels
- Read, decrypt and verify a channel; post a signed message

A created server is readable by the web client's own modules end to end:

```
$ node tools/verify-interop.mjs <secret>
settings log: 2 row(s) in the meta room
server name: Rust test server
channels:    #general

#general (id UvKb2VU0WR_dd5jE) — 1 message(s)
  #2128 VERIFIED  Z8b9P-CbbZJSRr1tC9RwXz  does the settings log work?

1 verified, 0 failed — checked by the web client's own modules
```

### What is not built yet

- Protected servers (rotated keys, write tokens) — only the direct-insert path
- Realtime, presence, typing, files, replies/reactions
- The web client's `net`/`state`/`ui` layers: today only its crypto core exists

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

## Layout

```
docs/map/          six maps of upstream: crypto, data model, state/render,
                   protocol, subsystems, features
docs/ARCHITECTURE.md  the five structural faults, the invariants, the target
clients/web/src/core/ the browser implementation of the crypto core
clients/rust/
  hive-core/       crypto, canon, identity, layer, event, rest, model
  hive-cli/        probe, create, tail, recent
  hive-gui/        native egui client
tools/             fixture generator, parity checker, interop checker
```

## Tests

```bash
node tools/check-crypto.mjs                 # 153 checks, JS side
cd clients/rust && cargo test               # 36 tests, Rust side
node tools/gen-vectors.mjs                  # regenerate fixtures from WebCrypto
```

The fixtures are the contract: they are produced by the same WebCrypto calls
upstream uses, so an implementation that disagrees fails a test instead of
silently showing an empty channel.
