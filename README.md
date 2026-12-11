# Hive — rebuild

A condensed rebuild of [Hive](https://github.com/1vogada/hive): an end-to-end
encrypted chat app with servers and channels, where every server's key lives in
the `#fragment` of its invite link and the database only ever stores opaque ids
and ciphertext.

## Why this repo exists

Upstream's `app.js` is a single 31,103-line IIFE holding crypto, transport,
state, rendering and every feature in one scope. This repo is a ground-up
restructure of the same product into modules with explicit boundaries, keeping
the security model exactly as designed and dropping the feature surface that
does not carry it.

Upstream is **source available, not open source** (all rights reserved, see its
`LICENSE`). This rebuild exists with the author's permission and is developed
privately. It is not a redistribution of upstream code.

- `upstream-hive/` — read-only reference clone, gitignored, never committed.
- `docs/map/` — the architecture and protocol maps the rebuild is based on.
- `docs/ARCHITECTURE.md` — the target design and what it costs.

## Layout

```
docs/            maps, architecture, decisions
clients/web/     the browser app: native ES modules, no build step
clients/rust/    a standalone Rust client (core crate + binary)
```

## Status

Mapping upstream. Nothing here is runnable yet.
