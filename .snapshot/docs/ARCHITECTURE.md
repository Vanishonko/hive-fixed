# Architecture

How the rebuild is put together, why it is put together that way, and what the
old one cost. The measurements below are from a read-only clone of upstream at
`8c6cf8d` (2026-12-10).

## 1. The product in three sentences

A server has a random 32-byte secret. That secret lives in the `#fragment` of an
invite link, which browsers never transmit, and from it the client derives an
AES-GCM key and a set of opaque ids. The backend stores those ids and ciphertext
and nothing else, so it cannot read a single message even with full database
access.

That is the whole product. Everything else — roles, themes, plugins, bots — is
product surface around it. The rewrite protects the three sentences and is
ruthless about the surface.

## 2. What upstream actually is, measured

| | |
|---|---|
| `app.js` | 2,089,941 bytes, **31,537 lines**, **1,747 functions**, one IIFE |
| whole repo | 54,434 lines across 119 files (≈42k excluding markdown) |
| `style.css` | 3,853 lines |
| `theme.js` | 1,964 lines |
| docs | 72 dated reports (~10k lines), `README` 1,086 lines, `HANDOFF` 1,839 lines |
| backend | 12 tables, ~45 RPCs, 16 SQL files (2,366 lines) |
| peripherals | 39 MCP tools, 45 plugin API methods, 18 plugin permissions |

The monolith is dense and handwritten-dense, not generated filler: 242
`addEventListener` calls, 2,229 `mkEl` calls, real invariants in real comments.
It is the classic shape of a codebase that grew by appending to one scope — which
is exactly why a rewrite is tractable rather than heroic. The design is already
there; only the boundaries are missing.

Largest functions: `main` 256 lines, `openGifs` 225, `usFxBlock` 221,
`demoAccountRpc` 205, `openEmojiPicker` 202, `accountDialog` 185, `botCard` 183,
`setupWizard` 180, `handleRowInner` 174, `appendMessage` 147.

## 3. The five structural faults

These are the things the rebuild exists to fix. Each is a boundary problem, not a
style complaint.

**3.1 One scope, ~35 mutable globals.** State lives in a closure rooted at `S`
with servers, order, current channel, compose buffer, markers and so on. A server
object has 86 assigned fields; a channel's truth is split across `s.channels`,
`s.g.chans`, `s.rooms` and `s.msgs`, each updated in different places. Nothing can
be tested without constructing the world.

**3.2 Replay is all-or-nothing.** Settings (roles, channels, permissions) are an
append-only log, folded in row-id order by `applyEntry` (app.js:2965). Rows
arriving out of order trigger `rebuildMeta` — a full reset and replay of the whole
log, up to a 30,000-row cap. Correctness is preserved; latency and memory are not.

**3.3 `handleRowInner` does everything.** 174 lines mixing decryption, protocol
validation, authority checks, threading, notifications and rendering. Every new
event kind threads through it plus 6–8 registration points, and forgetting one
fails silently.

**3.4 Rendering rebuilds the world.** `renderLog` (app.js:10697) clears `#log` and
rebuilds every loaded row; the only fast path is "the new message is last"
(`renderMessage`, app.js:11236). One reaction re-renders the channel. Render state
lives on DOM nodes.

**3.5 Nothing is addressable.** Because everything is a closure, a feature is a
diff across 31k lines, and a test is a browser session.

## 4. Invariants the rewrite must not break

These are not negotiable and every one of them has a test.

1. **The secret never leaves the fragment.** Not to the backend, not into a log,
   not into analytics. It is the key *and* the access token.
2. **Ids are derived, never stored.** The database learns `hive/server/v1` output
   and per-channel rooms; it never learns the secret or a name.
3. **AAD is the room id.** A row sealed for one room must fail to open in another.
   This is what stops ciphertext being replayed across channels.
4. **Events are signed.** Signature covers
   `canon(event) + "|" + serverId + "|" + room`, ECDSA P-256 + SHA-256, raw
   `r‖s` (64 bytes), base64url. `canon` is byte-exact (see `canon.js`) — keys
   sorted at every level, `undefined` dropped.
5. **Identity is the key.** `uid = b64u(sha256(raw public point))[0:22]`. A
   signature only counts if the claimed `s` matches the key that signed.
6. **Freshness is checked.** `ts` within 10 minutes of the row's `created_at`, and
   a per-server nonce replay window with lowest-row-id-wins.
7. **Rotation holds.** Kick/ban issues a new server key, distributes it to
   everyone who stays, and the database refuses posts without the current write
   token.
8. **Replay is deterministic.** The same events in the same order produce the same
   state on every client and in every implementation. This is what makes a Rust
   client possible at all.

## 5. Target layout — web client

No bundler. Native ES modules, so the GitHub Pages deploy story is unchanged and
the CSP stays strict. The dependency rule is one-directional:

```
ui ──> state ──> core
 │       │
 └──> net ┘        (nothing in core or state imports ui)
```

```
clients/web/
  index.html            shell + CSP
  styles/
    base.css            layout only
    theme.css           33 CSS variables, no rules that encode a feature
  src/
    main.js             boot: config -> session -> render
    core/               pure, no DOM, no network  (unit-testable in Node)
      b64.js            base64url + hex
      canon.js          canonical JSON + signing payload
      crypto.js         HKDF, AES-GCM, seal/unseal, zip envelope
      layer.js          iv prefix -> which key
      identity.js       key generation, uid derivation, sign, verify
      events.js         event kinds: parse, validate, sign, apply
    net/                transport only, no knowledge of the UI
      rest.js           PostgREST: read a room, insert a row, RPCs
      realtime.js       websocket join, heartbeat, reconnect, row dispatch
      protocol.js       wire envelope <-> {kind, payload}
    state/
      store.js          normalized state + selectors (single source per fact)
      journal.js        append-only log of applied events
      replay.js         snapshot + tail, id-ordered, resumable
      actions.js        the only mutators
    ui/
      dom.js            tiny helpers (el, on, frag)
      log.js            keyed incremental message list
      chrome.js         rail, sidebar, header
      composer.js       input, slash commands, attachments
      dialogs.js        modal helpers
      views/            one file per screen
```

**Why this split:** `core` is where the security lives, so it must be testable
without a browser — `node tools/check-crypto.mjs` already runs the real module.
`net` knows the wire and nothing else, so a protocol change is one file. `state`
owns the only mutable state, so "who changed this" has a single answer. `ui` is
the only thing that touches the DOM, so rendering is replaceable.

## 6. Data flow

One direction, always:

```
websocket row
   -> protocol.decode      layer + key -> {kind, payload, meta}
   -> events.verify        signature, uid, ts, nonce            (reject early)
   -> events.apply         pure function (state, event) -> state
   -> journal.append       durable, ordered
   -> store.emit           selectors notify the views
   -> ui.log.patch         keyed update of only what changed
```

The fix for fault 3.3 is an **event registry**: one table, one row per kind,
holding `{parse, verify, apply, effects}`. Adding an event kind is adding a row;
there are no other registration points to forget. That is the whole difference
between 6–8 silent failure modes and one table.

The fix for fault 3.1 is a **normalized store**: `servers`, `channels`, `members`,
`messages`, `settings` keyed by id, with a channel's metadata in exactly one
place. Selectors derive everything else, so a channel cannot be half-updated.

## 7. Replay design

Replay stays event-sourced — it is what makes multi-client agreement possible —
but it stops being all-or-nothing:

- the journal is appended in row-id order and is resumable;
- `snapshot(state) + tail(since_id)` replaces "replay 30,000 rows to open a server";
- an out-of-order row buffers into a small reorder window and flushes, rather than
  triggering a full rebuild;
- the snapshot is invalidated by a version integer, so an upgrade is explicit.

Determinism is the contract: `apply` must be pure, and may not read the clock, the
network, or random numbers. Anything nondeterministic becomes an event.

## 8. Rendering design

Keyed rows, incremental patches, no full rebuild:

- the message list is keyed by row id; append and update are O(changed);
- a reaction touches one row, not the channel;
- render state lives in data, not on DOM nodes (fault 3.4);
- virtualization is available if a channel is scrolled far enough.

Budget: an inbound message must cost one row of DOM, not a channel rebuild. We
will measure it rather than assert it (§12).

## 9. Rust client

```
clients/rust/
  hive-core/            the same boundaries as web/src, in Rust
    crypto.rs           HKDF, AES-GCM, seal/unseal        (done, tested)
    layer.rs            iv prefixes                       (done, tested)
    model.rs            row envelope                      (done)
    rest.rs             PostgREST                         (done)
    event.rs            registry + apply                  (next)
    identity.rs         P-256 keys, signing               (next)
    realtime.rs         websocket                         (next)
    store.rs            normalized state                  (next)
  hive-cli/             `hive probe|recent|oldest`         (done)
  hive-gui/             decision deferred until the core is real
```

**Already proven, not planned:** the Rust core derives byte-identical server ids,
rooms, proofs and write tokens to the browser, and decrypts rows the browser
sealed — including the deflated long-message path. 16 tests, fixtures generated
from upstream's own WebCrypto. A wrong port here would have produced a client that
shows an empty channel forever, so this was done before any UI.

GUI choice is deliberately open: Tauri (webview, fast to build, reuses the web UI)
versus a native toolkit (smaller, faster, much more work for rich text). The
comparison is §12's numbers, not taste — and the core is GUI-agnostic so the
decision can wait.

## 10. Scope

The full inventory is in `docs/map/features.md`: **131 features — 33 core, 25 for
v2, 52 cut, 21 cut-and-sell**. A core-only v1 is ≈13,000 lines, about a third of
today's app; core plus v2 is ≈25,000, about two thirds.

**Keep (33).** Encrypted realtime channel messaging (history, replies, edit,
delete, reactions, formatting, mentions); presence and typing; servers, channels,
categories; invite links with expiry, use limits and revocation; protected
servers (versioned keys, write-token gate, kick/ban/rekey, real deletes,
ownership transfer); roles, permissions and overrides; private channels with
per-channel keys; member list and profiles; encrypted files and the image viewer;
pins and jump-to-present; unread markers and notifications; disappearing
messages; identity and a trimmed setup wizard; light/dark/system; responsive
layout.

**Cut (52).** The largest single win is the appearance cluster — effect themes and
their editor, message bubbles and text styling, message cards, channel and
member-list effects, custom themes and backgrounds, scrollbars, the UI icon set,
grouped menus, the composer drawer, settings search — roughly **6,000 lines** that
do not carry a single conversation. Also cut: role pickers, warnings, nicknames,
member tabs, slowmode, forum and media channels, welcome screens, folders, quick
switcher, keyboard shortcut layer, custom status, keyword alerts, edit history,
checklists, drafts, slash commands, syntax highlighting, reminders, guests, the
legacy claim path and demo mode as a product story.

**Cut and sell (21).** Genuinely good, cleanly separable: the plugin platform, the
AI bridge and modes, bot settings and approvals, the MCP server, the Claude and
Jira bots, notes-to-self, polls, dice, the issue board, send-later, GIFs, custom
emoji, voice transcripts and the theme studio. These are the parts worth
extracting later rather than carrying in v1.

**The line that matters:** the three identity features — *the invite link is the
key*, *protected servers*, *per-channel keys* — are non-negotiable, because they
are the only reasons to use this over Discord. Anything that weakens them is not
a cut, it is a rewrite of the product.

"Condense" here means deleting features, not minifying code. Terser would save
bytes, destroy reviewability, and leave every one of the five faults in place.

## 11. Test strategy

| layer | how |
|---|---|
| crypto parity | shared fixtures, `cargo test` + `node tools/check-crypto.mjs` |
| canonical JSON | byte-exact cases in both languages |
| event apply | golden: events in, state out, compared across implementations |
| protocol | recorded rows replayed offline |
| security | each invariant in §4 has a test that fails if it regresses |
| UI | one browser smoke test on demo mode |

The shared-fixture idea is the important one: it is what keeps two independent
implementations honest without a spec document going stale.

## 12. Settling "the Rust one will be slower"

Measured, same machine, same backend, before and after:

| metric | upstream | web rebuild | rust |
|---|---|---|---|
| cold start to first message | | | |
| RSS, 30k-message channel | | | |
| inbound message -> painted | | | |
| channel switch, warm | | | |

Expect Rust to win startup and memory, and the webview to win nothing it did not
already win. Expect the honest loss to be rich text and fancy CSS effects in a
native toolkit. Publishing the table is more convincing than arguing about it.
