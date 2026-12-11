# Hive peripheral subsystems — map and keep / port / delete verdicts

Reference: `upstream-hive/` read-only clone at commit **`8c6cf8d`** (2026-12-10, "Add source-available licence …",
clean tree). All paths below are relative to the repo root; `upstream-hive/…` is the read-only reference.
Sizes are measured with `Get-Content`.Count (raw lines, blank lines included); the brief's figures for
`theme.js` (1,948) and `style.css` (3,747) are non-blank counts — raw totals are 1,964 and 3,853.

Legal constraint (matters for every "port" below): upstream is **source-available, all rights reserved**
(`upstream-hive/LICENSE`): reading and security review only; copying code into this rebuild needs the author's
permission. The rebuild's README states permission exists and that this is not a redistribution. The cost
estimates below assume **clean-room reimplementation from observed behaviour**, not code reuse. If webview
reuse of `theme.js`/`style.css`/`sandbox.html` is desired, confirm that permission covers those files before
shipping them.

Verdict scale, judged for the Rust rebuild (`clients/rust`, MVP = the encrypted core + desktop client):

- **essential** — the rebuild cannot work or cannot stay compatible without it.
- **nice-to-have** — can be dropped for MVP; costs little to add back later.
- **deletable** — web-hosting/dev-only or cosmetic surface; drop it.

## 0. Summary

| # | Subsystem | Size | One-line purpose | Verdict | Rust cost if ported |
|---|-----------|------|------------------|---------|---------------------|
| 1 | `plugins/` + app.js plugin host | sandbox 190 lines; host ≈3.6k lines of `app.js`; tests 1,370 lines + 11 probes; ~187 KB | Sandboxed JS add-ons (user + server plugins), permissioned MessagePort API, plugin store | **deletable** (keep a 2–3 day "ignore server-plugin events" shim) | full host 10–15 dev-weeks; shim 2–3 dev-days |
| 2 | `mcp/` | 4,861 + 247 lines Node (+2,937-line test), 360 KB + README 44,894 B; 39 tools | MCP server so Claude reads/posts/moderation-proposes in Hive | **nice-to-have** — keep upstream Node sidecar, do not port | full Rust binary 8–12 dev-weeks (~6–9k LOC) |
| 3 | `theme.js` + theme CSS | 1,964 lines / 142,357 B + 3,853 lines / 333,588 B; share codes 972-line test | Preset/custom themes, effect themes, `hive-theme:` share codes | **nice-to-have** — delete effects & share codes for MVP | tokens+presets 3–5 dev-days; codec +4–6 days; effects 6–10 dev-weeks |
| 4 | `qr.js` | 265 lines / 12,145 B | Invite-link QR encoder (ISO/IEC 18004) | **nice-to-have** | ≤1 dev-day via `qrcode` crate |
| 5 | `sw.js` | 18 lines / 757 B | Service worker for Android notifications + click routing | **deletable** | 0 (native notifications) |
| 6 | `index.html` | 204 lines / 16,947 B | Web shell, CSP, script/load order | **essential for `clients/web`; deletable for native** | 1–2 dev-days (replicate shell + CSP + hash check) |
| 7 | `tools/` | 16 files, 6,994 lines, 525,955 B | Deploy script, local dev server, Claude/Jira bots, demo users, theme-code test | **deletable** (bots are standalone Node sidecars; keep them external) | deploy ≈1–2 days; bots 2–3 wks each — don't port |
| 8 | `.github/` | 2 workflows, 89 lines | GitHub Pages deploy (Hive + plugins repo), Supabase keep-alive cron | **deletable** (replace with Rust CI/release) | 2–3 dev-days for equivalent CI |
| 9 | `config.js` | 14 lines / 870 B | Supabase URL + anon key, GIF provider keys | **essential** | 2–4 h (already partly in `hive-core/src/config.rs`) |

---

## 1. Plugins — `upstream-hive/plugins/` and the plugin host in `upstream-hive/app.js`

### 1.1 What exists and where

| Piece | Path | Size |
|---|---|---|
| Sandbox page + runtime (`window.hive`) | `upstream-hive/plugins/sandbox.html` | 190 lines / 11,681 B |
| Host: sandbox lifecycle, RPC dispatch, permissions, storage, gallery, install | `upstream-hive/app.js` "`---------- plugins ----------`" (`:25601`–≈`:29200`) | ≈3,600 lines |
| Plugin CSS (windows, review, manager, gallery, bars, permissions) | `upstream-hive/style.css` blocks at `:2241–2308`, `:2729–2832`, `:2916–2991` | ≈250 lines |
| Docs (authoritative) | `upstream-hive/PLUGINS.md` | 994 lines / 89,572 B |
| Tests | `upstream-hive/plugins/tests/` | 12 files, 1,370-line `run.js` + 11 helper/probe files |

### 1.2 Sandbox runtime (`plugins/sandbox.html`)

- Every plugin runs in `<iframe sandbox="allow-scripts">` with **no** `allow-same-origin`, `srcdoc` =
  `plugins/sandbox.html` → opaque origin: no DOM/storage/cookies/keys access (`sandbox.html:5-9`,
  `app.js:25604-25626`).
- Its own CSP is `default-src 'none'`; scripts = the inline runtime **by two SHA-256 hashes** (LF and CRLF
  clones) plus `blob:` for the plugin's own code; no network, media, fonts, frames, workers
  (`sandbox.html:10`; mirrored in `app.js:25652-25655`, `PLUGIN_SCRIPTS`/`PLUGIN_CSP`/`PLUGIN_ALLOW`).
- Runtime waits for **one** `init` message from `window.parent` carrying a single `MessagePort`; `e.source`
  cannot be spoofed, so another plugin cannot hijack another's port (`sandbox.html:31-42`).
- WebRTC constructors removed before plugin code runs (`sandbox.html:24-29`) — acknowledged as only a
  speed bump (nested same-origin frame can get a fresh copy; `PLUGINS.md:885-893`).
- Plugin code is loaded as a `blob:` script with `//# sourceURL=hive-plugin/<id>.js` (`sandbox.html:177-184`).
- Theme is passed to the frame as `--hive-*` variables (key regex `^[a-z][a-z-]{0,20}$`, value string <120 B;
  `sandbox.html:80-90`) — the same mechanism described in §3.3.
- Errors → `log` RPC (stack ≤2,000 chars); renderer/host-side enforcement of plain text (`textContent`).
- The runtime hash is pinned in **three places** (sandbox.html's CSP, `app.js`, `index.html`) and maintained by
  `plugins/tests/check-sandbox.mjs` (`--fix` rewrites all three).

### 1.3 Message API (API version 1)

- Version: `PLUGIN_API = 1`, `PLUGIN_APIS = [1]` (`app.js:25628-25629`); a manifest's `api` must be in that
  list. Additive-only within API 1; a breaking change would be API 2 (`PLUGINS.md:827-832`).
- Wire messages, all plain JSON (depth ≤8, ≤5,000 values, ≤64 KB; `PLUGIN_MAX_MSG`, `app.js:25656`,
  `26344-26346`):
  - host→frame **init**: `{hive:"init", api, surface, plugin:{id,name,version,scope}, granted:[...],
    theme:{...}, code:"<plugin source>"}` plus the `MessagePort` (`sandbox.html:34-44`).
  - frame→host **request**: `{id: positive int <2^31, m: "<method>", a: {...}}` — exactly these keys, known
    method (own property of `PLUGIN_RPC`), exact argument shape (`str|int|bool|json`, optional flags, byte
    caps) (`app.js:26333-26365`).
  - host→frame **reply**: `{r: id, ok: true, v: value}` or `{r: id, ok: false, err: "<code>", msg?,
    perm?, state?}` (`sandbox.html:53-59`).
  - host→frame **event**: `{ev: "<name>", d: data}` (`sandbox.html:60-65`), including the `permissions`
    event after grants change.
- **45 RPC methods** (`PLUGIN_RPC`, `app.js:26449-27400`): `channel.current|markRead`; `messages.list|jump|send`;
  `presence.online`; `composer.insert`; `storage.get|set|remove|keys`; `ui.addAction|removeAction|post|toast|close`,
  `ui.note.show|hide`, `ui.banner.show|hide`, `ui.pip.open|close`, `ui.panel.open|close`,
  `ui.overlay.open|close|sheet|draw|menu|set`; `notify`; `commands.register|unregister|reply`;
  `voice.status|setup|install`; `activity.watch`; `ai.status|generate|stop|settings`;
  `permissions.query|request`; `log`.
- **18 events** (`PLUGINS.md:659-679`): `channel`, `messages`, `message`, `presence`, `action`, `command`,
  `surface`, `post`, `banner`, `note`, `ai.chunk`, `ai`, `overlay`, `overlay.tick`, `overlay.input`,
  `overlay.menu`, `activity`, `permissions`.
- Error codes: `denied`, `unknown_method`, `bad_args`, `bad_message`, `too_big`, `rate_limited`,
  `wrong_surface`, `needs_click`, `no_channel`, `cant_send`, `slowmode`, `too_long`, `empty`, `busy`,
  `cancelled`, `no_name`, `too_many`, `quota`, `failed`, `taken`, `expired`, plus `not_found`, `no_key`,
  `ai_off`, `moved`, `ai_failed`, `permission` (+`e.permission`, `e.state` `prompt|denied`) (`PLUGINS.md:610-617`).

### 1.4 Permissions (18)

`PLUGIN_PERMS` (`app.js:25659-25779`): `messages:read:current`, `messages:read:all`, `messages:send`,
`presence:read`, `ui:message`, `ui:note`, `ui:command`, `ui:composer`, `ui:panel`, `ui:pip`, `notifications`,
`storage`, `ui:banner`, `ui:overlay`, `activity:read`, `voice:transcribe`, `voice:attach`, `ai:generate`.
Risk tiers 0 harmless / 1 "sees some" / 2 "careful".

- **Required** (`permissions` in the manifest): accepted at install or Cancel; can only be turned off by
  turning the plugin off.
- **Optional** (`optionalPermissions`, since 16 Nov 2026): runtime-askable, four states — **Allowed**,
  **Only while its window is open**, **Ask every time**, **Denied** (`PL_STATES`, `app.js:25707`).
  `permissions.query` → `granted|prompt|denied`; `permissions.request` draws Hive's own question
  (Deny / Only this time / Allow; buttons disabled 0.7 s; one question at a time; one per 5 s; 10/hour;
  Deny counts and the 2nd Deny makes it Denied; needs a recent click → `needs_click`) `PLUGINS.md:395-453`,
  `app.js:27863-27900`.
- Reasons (`reasons` in the manifest) are shown as text.
- Defaults: reading/acting-as-you and careful permissions start at Ask every time; harmless ones at Allowed;
  plugins from outside Hive: everything not harmless starts at Ask every time.
- Server-plugin grant is a **ceiling**; careful permissions additionally need each member's own OK; admins can
  make an optional permission `req` (required for that server) (`PLUGINS.md:478-491`).
- Runtime enforcement is server-side-equivalent: every call is checked for method, arg shape, permission,
  surface and rate before `run`; a granted optional permission that is not held fails with `permission`
  and `state` (`app.js:26348-26365`).
- Permission manager, recent-use log (`hive-plugin-use`, 50 entries/plugin), privacy dot with Stop
  (`PLUGINS.md:455-476`).

### 1.5 Rate limits and budgets

- Global: **40 calls/s, burst 80** token bucket; >400 refused calls inside a 10 s window stops the plugin for
  the session (`plRate`, `app.js:26321-26330`).
- Per method: `ui.overlay.draw` only as the answer to a tick (≤30 ticks/s; unsolicited draw → `rate_limited`),
  `toast` 1/1.5 s, `notify` 1/3 s, `messages.send` 10/min when the "ask before sending" is off (and always a
  0.7 s-confirm otherwise), `commands.register` ≤5 commands and 20 registrations/min, `commands.reply` once
  per token within 15 s, `jump` ≥250 ms apart, `composer.insert` only within 30 s of a qualifying click,
  `permissions.request` 1/5 s and 10/h, `ai.generate` one at a time, 6/min, 60/h
  (`app.js:26471,26509,26579,26588,26646,26749-26760,27863`).
- Storage: 256 KB per plugin (`PLUGIN_MAX_DATA`); every value a plugin sends to Hive's UI is rendered as plain
  text (`textContent`) and plugin windows carry Hive's own title bar ("🧩 Plugin · <name>"), outside the frame.
- Sandbox message size 64 KB each; plugin code ≤512 KB, manifest ≤16 KB, registry ≤256 KB, icon ≤64 KB,
  screenshot ≤512 KB (`app.js:25656,25998`).

### 1.6 Install and SHA-256 pinning

- **Hosted-with-Hive plugins** (built-ins): live in `1vogada/hive-plugins`, served on Hive's **own origin** at
  `/hive-plugins/` (`PLUGIN_SOURCE_DEFAULT`, `app.js:25857`; `plSourceCheck` at `:25866-25874` refuses another
  origin/port/user/pass/query/hash; `config.js` may set `pluginSource`, still same-origin). The site is
  assembled by the Pages workflow (§5.2).
- `registry.json` carries a **SHA-256 per file** (`files` map, `manifest.json` mandatory). Hive downloads a
  file only when needed, normalizes code text **CRLF→LF** (`plNorm`, `app.js:25861`), hashes it, and runs it
  only if the hash and the manifest's id/version/permissions match the list; otherwise refused and the last
  matching version keeps running (`PLUGINS.md:139-161`; `app.js:25841-25860`).
- Community fingerprint shown at install: `plHash` = SHA-256 over the checked manifest fields + `"\n"` + exact
  code (`app.js:25820-25826`), displayed as 32 hex grouped in fours; optional permissions/reasons are included
  only when present so old fingerprints stay stable.
- **Pinned per approval**: a user plugin stores `rec.code`, `rec.ver`, `rec.files`; a newer version with no new
  permissions auto-installs (when "Install updates automatically" is on, default on), one that asks for more
  opens the review again; a lower version is never installed automatically (`PLUGINS.md:162-168`).
- Update check at most every **6 h** (`PLUGIN_CHECK_MS = 6*3600e3`, `app.js:25859`), on start-up/settings.
  Offline fallback: last list `hive-plugin-registry` + last verified code `hive-plugin-code-<id>`.
- **From a link / file**: developer mode only; https only, and the page CSP only allows Hive's own origin and
  `cdn.jsdelivr.net` to be fetched, so the practical path is a jsDelivr URL (`PLUGINS.md:586-594`); a file is
  one JSON bundle `{manifest, code}` with code ≤512 KB.
- **Server plugins**: only hosted ids; the signed settings event `{k:"server-plugin", id, on, perms, req}` is
  posted by Manage plugins (permission bit 19) and carries **no code** — every member runs the code its own Hive
  shipped; an event with a `code` field is refused (`PLUGINS.md:80-101`).
- Isolation for server plugins: one instance per server keyed `s:<server id>:<plugin id>`, only while that
  server is open, only its server's data, own storage `hive-plugin-sdata-<sid>:<id>`, salted channel/author ids
  per plugin+server (`PLUGINS.md:102-129`).

### 1.7 Gallery list format (`registry.json`)

Top level: `{v: 1, plugins: [ … ]}` (`app.js:25846-25849`, `:25881-25911`). Per plugin:

| Field | Type / limit | Notes |
|---|---|---|
| `id` | `[a-z0-9][a-z0-9-]{1,39}` | folder name; built-in command names refused |
| `name`, `description`, `changes`, `updated` | text (40 / 300 / 600 / 40) | `changes` is the pre-gallery one-liner |
| `version` | `1.2.3` (each ≤4/4/6 digits) | `plVerCmp` |
| `api` | must be `1` | |
| `scopes` | non-empty subset of `user`, `server` | |
| `permissions` | known permission names | **required** ones only (what an older Hive reads) |
| `optionalPermissions` (or `optional`) | ≤30, known, not already required | ignored by older Hives |
| `reasons` | `{perm: ≤200 chars}`, ≤40 entries | plugin's own words |
| `files` | `{path: 64-hex-sha256}`, ≤10, no `..`/leading `/` | must include `manifest.json` |
| `commands` | ≤5 `{name, usage, description}`; name 2–16, reserved names excluded | so `/roll` is explained while Dice is off |
| `since` | `{perm: version}` | permissions a later version added |
| `icon` | `.svg`/`.png` listed in `files` | ≤64 KB, real SVG/PNG bytes, hash checked |
| `screenshots` | ≤4 `.png/.jpg/.jpeg/.webp/.svg` in `files` | ≤512 KB each, hash checked |
| `author` (≤60), `homepage` (https, no user/pass, ≤200), `changelog` (`{version: ≤300}`, ≤20, newest first), `tags` (≤8 × 24, lower-cased) | optional | bad values dropped, never the entry |

Validation: ≤100 plugins; odd entries dropped whole; assets are downloaded by Hive itself, size/kind/hash
checked, turned into a `Blob` with the checked MIME type and shown as `<img src="blob:…">`; all text via
`textContent` (`app.js:25924-25942`; `PLUGINS.md:189-240`).

### 1.8 Tests — `plugins/tests/run.js` and friends

- `run.js` (1,370 lines) is the browser-driven attack/behaviour suite, demo mode only, uses `window.hivePlugins`.
  Exports: `run()` (base attack suite + `runServer` at the end), `runAi()`, `runNote()`, `runServer()`,
  `runPerms()`, plus internal `runSource`, `runGallery`, `runCommands`; imports `runOverlay` from `overlay.js`.
- What it covers (`PLUGINS.md:905-994`): DOM/storage/cookie escapes; navigation/popups; network to every host
  Hive's CSP allows (fake blocked: fetch, XHR, WebSocket, beacons, images, styles, scripts, frames, forms,
  workers, eval); every method without permission; unknown methods (`__proto__`, `constructor`); bad/oversized
  args; prototype pollution; fake `init`/RPC from sibling frames; HTML injection in labels; composer writes
  without a click; storage quota; flood → stopped; frame reload → stopped. Then `runServer` (two servers with
  Manage plugins: same id as user+server plugin, isolation, forged/tampered/`code` events, careful permissions,
  leave wipes data), `runCommands`, `runAi` (fake provider replaces fetch for AI hosts; key never in any port
  message or srcdoc), `runNote`, `runPerms` (states, runtime question, only-while-open, server ceiling,
  migration, recent use, privacy dot), `runOverlay` (layer geometry, budgets, input, pattern words),
  `runGallery` (needs the hive-plugins site via `tools/serve-dev.mjs`), `runSource` (hash/pin/update).
- Latest recorded totals in docs: whole suite **462 passed / 0 failed** on 16 Nov 2026 (`PLUGINS.md:993-994`);
  391 and 330 for earlier rounds.
- **How to run**:
  - hash/CSP consistency: `node plugins/tests/check-sandbox.mjs` (`--fix` writes new hashes).
  - behaviour suite: `node tools/serve-dev.mjs 8788`, open `http://localhost:8788/?demo=alice` (or `?demo=bob`)
    with a server/channel open, then in the console:
    `const t = await import("./plugins/tests/run.js"); await t.run();`
    (`plugins/tests/run.js:1-11`; server pieces need two servers where you have Manage plugins;
    `runPerms()` can run alone).

### 1.9 What a client that drops plugins must still do

- The settings-log replay (owned servers) must **ignore unknown `k` values without failing** — including
  `server-plugin`, `bot-config`, `bot-proposal` and every plugin-related event. Upstream's replay does this;
  unknown events are simply not applied. This is a small but mandatory compatibility shim (2–3 dev-days in
  Rust: tolerant tagged-enum fallback `Unknown`).
- No need to run plugin code, maintain the gallery, or store `hive-plugins` state.
- If a future client wants *server plugin awareness* (e.g. show "this server uses a plugin"): parse
  `{k:"server-plugin", id, on, perms, req}` — signature/authority already covered by the generic settings
  replay — 2–3 days more.

### 1.10 Verdict and Rust cost

- **Verdict: deletable.** This is the single largest peripheral subsystem and it only exists because the client
  is a browser page: the sandbox is an iframe, the plugin language is JavaScript, and the store is a same-origin
  static folder. A native Rust client cannot run these plugins without embedding a JS engine + DOM (≈ WebView2),
  which is a product decision, not a port.
- Cost if fully ported with a webview-hosted sandbox: 10–15 dev-weeks (host ≈3.6k JS lines → ≈4–5k Rust lines;
  45 RPC methods; 18 permissions; 39 rate/shape checks; gallery/pinning; 972-line conformance test rewrite).
  In a native renderer: not viable (needs a DOM for plugin UI).
- Recommended: delete from MVP; keep only the tolerant-replay shim. Revisit only if plugin parity becomes a
  product requirement, and then reuse `sandbox.html`/`theme.js`/CSS in a webview after confirming the licence.

---

## 2. MCP server — `upstream-hive/mcp/`

### 2.1 What exists and where

| File | Size | Purpose |
|---|---|---|
| `mcp/hive-mcp.mjs` | 4,861 lines / 360,067 B | the whole server: MCP stdio, crypto, replay/governance, 39 tools, REST, config |
| `mcp/realtime.mjs` | 247 lines / 15,270 B | one shared Supabase Realtime (Phoenix) WebSocket client per process |
| `mcp/fake-realtime.mjs` | 86 lines / 6,814 B | test-only in-process Realtime endpoint (WebSocket + postgres_changes) |
| `mcp/test.mjs` | 2,937 lines / 298,761 B | conformance/attack suite against a fake Supabase + app.js's own crypto |
| `mcp/README.md` | 330 lines / 44,894 B | authoritative behaviour doc (tools, protected servers, AI modes, bots, layouts, tests) |

Exact bytes: `hive-mcp.mjs` 360,067; `README.md` 44,894; `realtime.mjs` 15,270;
`fake-realtime.mjs` 6,814; `test.mjs` 298,761. No `package.json`, **no npm dependencies**.

### 2.2 How it runs

- `#!/usr/bin/env node`; speaks **MCP over stdio** as newline-delimited JSON-RPC 2.0
  (`hive-mcp.mjs:1-7,4784-4856`). stdout carries only protocol frames; diagnostics go to stderr.
- Protocol versions advertised: `2025-06-18`, `2025-03-26`, `2024-11-05` (`PROTOCOLS`, `:33`); implements
  `initialize`, `notifications/initialized`, `notifications/cancelled`, `ping`, `tools/list`, `tools/call`
  (with `notifications/progress` when a `progressToken` is given), `resources/list` (empty),
  `prompts/list` (empty) (`:4784-4824`).
- **Node version**: source header requires **Node 22+** (WebCrypto, `fetch`, built-in global `WebSocket` for
  live updates) — `hive-mcp.mjs:4-5`; `HANDOFF.md:1582` agrees. Note the doc drift: `mcp/README.md:3` still
  says "Node 20 or newer". A Rust replacement avoids the runtime question entirely.
**Env vars** (verified by grep of every `process.env` in `mcp/` and `tools/`):

| Var | Default | Meaning |
|---|---|---|
| `HIVE_MCP_CONFIG` | `~/.hive-mcp.json` (Windows `C:\Users\<you>\.hive-mcp.json`) | config file path (`:486`) |
| `HIVE_SUPABASE_URL` | config `supabaseUrl`, else regex from `../config.js` (`:502,506-507`) | backend URL |
| `HIVE_SUPABASE_KEY` | config `supabaseKey` or `supabaseAnonKey`, else `../config.js` (`:503,508`) | public anon/publishable key |
| `HIVE_MCP_META_FRESH_MS` | `15000`, clamped ≥1000 (`:55`) | how old a settings-log copy may be for a server without a live subscription |
| `HIVE_MCP_META_CACHE` | on; `=0` disables (`:1874`) | `.hive-mcp-cache/` next to the config: sealed settings rows only, no keys |
| `HIVE_MCP_POLL_MS`, `HIVE_MCP_POLL_MAX_MS` | **removed** | polling is gone; Realtime events only (`mcp/README.md:163`) |

(Tool-side vars, not the MCP server: `HIVE_BOT_CONFIG`, `HIVE_JIRA_BOT_CONFIG`, `HIVE_CHANNEL_CONFIG`,
`HIVE_DEMO_DIR`, `HIVE_DEMO_INVITE`, `FAKE_CLAUDE_MODE`, `FAKE_CLAUDE_LOG`, `GH_PATH`.)
- **Config file**: `{name, servers:[invite link or bare secret], identity:{priv,pub,epriv,epub},
  pendingJoins:[…]}` (`:9-14`). `name` defaults to `"Claude"`; `servers` may be empty and joined later with
  `hive_add_server`. The identity is created on first use and written back; on macOS/Linux written 0600, on
  Windows as private as the user folder (`mcp/README.md:80-82`). Supabase URL/key can also be in the config.
- Registration: `claude mcp add hive -- node /absolute/path/to/hive/mcp/hive-mcp.mjs`, or a
  `mcpServers.hive {command:"node", args:[…]}` entry in Claude Desktop (`mcp/README.md:22-45`).
- Live updates: one WebSocket per process per Supabase project, shared by waits and bot presence
  (`realtime.mjs`): Phoenix `vsn 1.0.0` JSON, heartbeat every 25 s, `postgres_changes` INSERT subscriptions on
  `public.messages` filtered `server=eq.<id>`, topic `hive-rows:<server id>`, exponential backoff 2 s → 5 min
  (15 min when over quota), one catch-up read per (re)connect, never polling (`mcp/README.md:165-194`).
- REST brakes: 402/key refusal → 15 min, 429 → `Retry-After` or 1 min, 503 → 30 s; tools fail fast with the
  reason (`mcp/README.md:163`).

### 2.3 Auth / trust model

- **There is no MCP-level authentication**: the transport is local stdio and the process runs as the user. Access
  control comes from three things:
  1. the Supabase **anon key** (public by design) + RLS: anon may `select`/`insert` only; with
     `setup-servers.sql` protected servers write only through `hive_post`/`hive_post2` with the current write
     token;
  2. the **identity** (local ECDSA P-256 key pair + ECDH P-256 pair) — every write is signed like the app's,
     so the server's roles/AI-mode/bot rules apply to it (`mcp/README.md:76-87`);
  3. the **settings-log replay**: keys are learned only from authorized signed events; forged, replayed, stale
     or unsigned rows are dropped; once a server has an owner, unsigned rows don't count
     (`mcp/README.md:87,95`).
- Protected servers: join via invite (`#i.…`), lobby join request sealed/signed with the bot's ECDH key, wait
  for an online member's Hive to wrap the server key; the secret goes into the config, not the invite. Keys are
  re-learned on every start from the log (never stored), write tokens are taken from the replay, kicked/banned
  → all writes refused, missed key changes → knock room (≤1 per 10 min per version) (`mcp/README.md:89-106`).
- Management tools never change a server directly: they post one signed `{k:"bot-proposal", acts, why}` and a
  person approves it in the app; "Apply without approval" per bot/ability is off by default; no tool may raise
  the bot's own rights (`mcp/README.md:211-274`). Bot settings (`{k:"bot-config", …}`) gate read/post/react/
  edit/rate/channels, replayed with app.js's rules.
- The MCP server **cannot** moderate, let in members, answer knocks, share keys or rotate private-channel keys
  (needs a live app); it explicitly does not store manage/owner tokens (`mcp/README.md:95,100`).

### 2.4 How it decrypts (and encrypts)

All app.js-compatible; the module exports these primitives for the bots (`mcp/README.md:308-317`):

1. A server **secret** is 32 raw bytes (base64url) from the invite fragment (`secretFrom`, `:73-77`).
2. `deriveServer(secret)` → HKDF-SHA256 (32 zero-byte salt) with info strings (`:83-102`):
   `hive/server-proof/v2` → `proof`, and `pid = sha256(proof)` (the protected server's public id);
   `hive/aes-gcm/v1` → the server **AES-256-GCM key**; `hive/server/v1` → server id;
   `hive/meta/v1` → settings-log room; `hive/channel/v1/<channelId>` → channel room;
   `hive/keys/v1` → key-event AES key (`kx`); `hive/write/v2/e0` → v0 write token;
   `hive/knock/room/v1`, `hive/knock/write/v1`.
3. Invites: `#i.<I>` → `hive/invite/open/v1|id`, `hive/invite/key/v1` (AES key), `hive/invite/revoke/v1`;
   lobby: room/key/write tokens (`:112-124`).
4. A row has `iv`, `ct`; the `iv` **prefix** selects the key layer (`layerOf`, `:130-137`):
   `x:<iv>` = an `hive/keys`-sealed key event (`kx`), `c<v>[.<channel>]:<iv>` = private channel key version `v`,
   `e<n>:<iv>` = server key version `n`, anything else = version 0 (the secret's key). `iv === "plaintext"`
   = plain JSON (`PLAIN_IV`, `:40,2173-2176`).
5. `seal`/`unseal` (`:150-160`): AES-GCM-256, random 12-byte IV. Normal rows use their 64-hex **`room` id as
   the AAD** (message rows: the channel room; settings-log rows: `metaRoom`; lobby rows: `row.room`; `:1815,1841,2921`).
   Other sealed objects use dedicated context strings: `hive/invite/<id>` (invite), `hive/prev|<server id>|<n>` /
   `hive/chprev|<server id>|<channel>|<v>` (previous key versions), `hive/wrap|<ctx>|<scope>` (ECDH grants),
   `presence:<server id>` (presence, `:4737`), `file:<path>` (attachments). Plaintext JSON is compressed with
   zlib raw-deflate when long (`[0x00] + deflate(JSON)`), inflated with a 256 KB cap (`ZIP_OUT_MAX`, `:45,157-159`).
6. Key events are sealed with `kx`; grants for protected servers are wrapped to an identity's ECDH public key:
   ECDH P-256 → HKDF `hive/wrap/v1|<ctx>|<scope>` → AES-GCM (`wrapKeyFor`/`unwrapFrom`, `:138-148`).
7. Signatures: ECDSA P-256 over canonicalized event bodies (`signEvent`/`verifyRow`, mirroring app.js canon);
   the process also corrects clock skew from `created_at` of its own inserts / HTTP `Date` so signatures stay in
   the app's 10-minute window (`mcp/README.md:84`).
8. Reading is a full local replay: decrypt rows → verify signatures/permissions as of each row id → apply
   edits/deletes/reactions/pins/threads/issues/checklists/disappearing/view-once/send-later, then return
   `verified: true/false` on every message (`mcp/README.md:87,133-156`).
9. Posting: `hive_post` (or `hive_post2` for disappearing) with the current version's write token; on "key
   changed" re-read the log and retry, like the app's `sendSealed`.

### 2.5 Tools exposed (39)

All names and one-liners are in `mcp/README.md:47-69`; input schemas/annotations in `hive-mcp.mjs:3652-4661`.
Annotations: six are `readOnlyHint: true` (`hive_list_channels`, `hive_issues`, `hive_manage_info`,
`hive_proposals`, `hive_layout_export`, `hive_get_attachment`); `hive_list_servers`, `hive_read`,
`hive_search`, `hive_wait_for_messages` are marked not-read-only because in view-once servers reading posts a
signed "seen" row (`mcp/README.md:70`).

| Group | Tools |
|---|---|
| Read / discover (10) | `hive_list_servers`, `hive_list_channels`, `hive_read`, `hive_search`, `hive_wait_for_messages`, `hive_get_attachment`, `hive_issues`, `hive_manage_info`, `hive_proposals`, `hive_layout_export` |
| Messages (9) | `hive_send`, `hive_react`, `hive_edit`, `hive_delete`, `hive_pin`, `hive_poll`, `hive_checklist`, `hive_issue_set`, `hive_issue_archive` |
| Membership / join (1) | `hive_add_server` |
| Server management via proposals (17) | `hive_channel_create`, `hive_channel_edit`, `hive_channel_delete`, `hive_channel_settings`, `hive_channel_permissions`, `hive_category`, `hive_order`, `hive_role_create`, `hive_role_edit`, `hive_role_delete`, `hive_role_picker`, `hive_member_roles`, `hive_moderate`, `hive_nickname`, `hive_server_settings`, `hive_invite_create`, `hive_invite_revoke` |
| Proposals (1) | `hive_proposal_withdraw` |
| Layouts (1) | `hive_layout_apply` (with `hive_layout_export` above) |

### 2.6 Could it be replaced by a Rust binary?

**Yes, technically cleanly; no, not for the MVP.** The interface is stdio JSON-RPC, so a Rust binary is a drop-in
replacement for clients (same tool names/schemas). Every primitive maps to mature crates:
`aes-gcm`, `hkdf`, `sha2`, `p256` (ECDSA+ECDH), `flate2`, `serde_json`, `reqwest` (REST, 20 s timeout),
`tokio-tungstenite` (Phoenix Realtime with heartbeats/backoff), `std::io` + newline JSON-RPC (~150 lines).
All 39 tools' schemas are plain JSON Schema subset. The cost is not infrastructure — it is **behavioural
parity**: the settings-log replay and governance rules (~2,000+ lines), protected-server key/rotation/invite
machinery, the AI-mode / bot-setting / issue / checklist / role-picker rule sets that must match app.js exactly,
proposal building (30 steps/6,000 chars), disappearing/view-once/send-later semantics, and the settle-on-clock
signature rules. The 2,937-line `mcp/test.mjs` is itself a porting project: it cross-checks this module against
app.js's own functions on the same event logs, a technique unavailable from Rust (would need golden vectors
generated from the JS reference).

Rust size/effort: **≈6–9k LOC Rust, 8–12 dev-weeks** for full parity, plus 2–3 weeks to build an equivalent
conformance fixture set. A read/send-only Rust MCP (list servers/channels, read, send, wait, react) is ~3–4
dev-weeks and covers the common Claude use case; management/layouts could stay on the Node sidecar.

**Verdict: nice-to-have, keep as-is.** Ship the existing Node 22 sidecar next to the Rust client (it is a
separate process with its own config, no UI coupling). Port only if "no Node on the machine" becomes a hard
requirement; then start with the read/send subset.

---

## 3. Themes — `upstream-hive/theme.js` and the theme system in `upstream-hive/style.css`

### 3.1 What exists and where

| Piece | Path | Size |
|---|---|---|
| Theme engine (`window.HiveTheme`) | `upstream-hive/theme.js` | 1,964 lines / 142,357 B |
| CSS: 88-property token block + components consuming it | `upstream-hive/style.css:1–258`, plus sections | 3,853 lines / 333,588 B |
| Effects CSS | `upstream-hive/style.css:3010–3624` (531 `.fx` occurrences, 33 `@keyframes`) | ≈615 lines |
| Message-style / message-card CSS | `upstream-hive/style.css:3625–3853` | ≈228 lines |
| Share-code + compatibility test | `upstream-hive/tools/theme-codes.test.mjs` | 972 lines / 78,620 B |
| Feature docs | `upstream-hive/README.md:33–38`, `PLUGINS.md:606` (plugin theme vars) | — |

`theme.js` is loaded in `<head>` **without `defer`** (`index.html:15`) so the theme is applied before first
paint; it is a self-contained IIFE with no effect on the app's security model (it only ever derives and writes
colours it validates itself).

### 3.2 Theme object shape

- **Built-in preset** (`PRESETS`, `theme.js:127-243`):
  `{name, desc?, css?, b:{bg, panel, text, accent, on?}, over?, scroll?, fx?, ms?}`.
  `css: true` on `light`/`dark` means style.css itself defines their tokens; the JS copy is for contrast checks
  and previews.
- 23 presets in `PRESETS` (`theme.js:127-243`); `PRESET_ORDER` (`theme.js:244-246`) has 24 entries: light,
  dark, midnight, paper, contrast, ocean, forest, grape, blossom + 6 card themes (daylight, linen, graphite,
  onyx, harbor, moss) + 8 effect themes (§3.6), with `system` (virtual, follows the OS) first.
- **Custom theme** (stored in `prefs.themes`, max **20**, ids `c:<random>`): `normThemes` (`theme.js:269-298`
  + the fx helpers):
  `{id, name, c:{bg, panel, text, accent, on, box, boxLine, sb}, scroll:{size, shape, show}, fx, fx2, fx3,
  fx4, fx5, ms}` — `fx` is the 17-Nov-compatible effects subset, `fx2/fx3/fx4/fx5` carry newer effects /
  channel-list options / channel-list fine-tuning / member-list effects and values kept while a switch is off;
  `ms` is the message style (bubbles / message text / message cards). Older Hive versions drop what they don't
  know; sync writes this device's extra fields back (`app.js` `applySynced`, `theme.js:249-257`).
- **Resolved theme** (`resolve`, `theme.js:302-320`): `{id, name, css, t, fx, ms}` where `t` is the full token
  set; `system` resolves light/dark by `prefers-color-scheme`.
- **Token derivation** (`derive`, `theme.js:66-111`): from `bg/panel/text/accent` it computes the other
  colours and enforces WCAG contrast (`muted` ≥4.5:1 on bg/panel/side; `link`, `ok`, `warn`, `bad`, `greentext`
  pushed toward text color until ≥4.5:1; scrollbar thumb ≥2:1 / hover ≥3:1; message-box text vs box colour).
  `VARS` maps **33 token keys → CSS custom properties** (`theme.js:42-54`): `--bg --rail --side --panel --hover
  --active --text --muted --line --accent --on-accent --accent-soft --link --ok --on-ok --warn --bad --on-bad
  --badge --code --menu-shadow --box --box-line --box-focus --box-text --box-muted --greentext --scroll-thumb
  --scroll-hover --scroll-track --scroll-size --scroll-radius --scroll-fx`.
- **Backgrounds / "walls"** (`prefs.bg`): `{k:"none"|"solid"|"grad"|"img", c, g (8 built-in gradients),
  img (IndexedDB id), dim 0–95, blur 0–24, op 60–100, all}`; images live in IndexedDB `hive-walls`
  (max 8, ≤1920 px side, ≤1.5 MB JPEG), downscaled and sampled for a readability floor (`theme.js:1626-1769`).

### 3.3 How themes reach CSS (variables, not injected stylesheets)

`apply()` (`theme.js:1870-1883`) is the only entry point; it writes **inline custom properties and classes on
`<html>`** — there is no injected `<style>` and no `insertRule`/`cssText` anywhere in theme.js:

1. `data-theme`: for the css-defined presets, set the attribute (`light`/`dark`) or remove it (`system`) and let
   style.css decide; for every other preset/custom theme set `data-theme="light|dark"` (to pick the base CSS
   then) **and** write all 33 vars inline, which override the base.
2. `data-theme-id` = resolved id; `sb-auto` class for "scrollbars only while scrolling"; updates
   `<meta name="theme-color">` to `t.bg`.
3. `setVars(el, t)` also writes `color-scheme: dark|light` (`theme.js:1774-1781`); `clearVars` removes them.
4. Effects: `setFx` removes 47 `fx*` classes and 85 `--fx*`/`--fxm*` properties, then adds the classes and sets
   the properties computed by `fxStyle` (`theme.js:789-810,1014-1023`). Motion gating: `fx-move` class only
   when Effects = Full and motion allowed; `--fx-play` pauses animations when hidden/idle
   (`theme.js:1813-1869`). "Lighter effects" adds `html.fx-lite` (`theme.js:1929-1940`).
5. Message style: `setMs` adds message-style classes (`mb*`, `mc*`, `ms-*`) and custom properties to `<html>`
   or a preview element (`theme.js:1190-1305`).
6. Backgrounds: classes `wall`, `wall-app`, `wall-blur`, `wall-glass` + `--wall*` properties
   (`theme.js:1884-1913`).

`style.css` therefore consumes the theme entirely through `var(--…)` + these classes: the `:root` block
defines 88 custom properties (first 258 lines), 205 property definitions exist in total, and `[data-theme]` is
used in only 4 rules. Every value written is one theme.js built itself from validated `#rrggbb` input
(`isHex`, `mix`, `toHex`, `rgba`) — a share code or stored prefs cannot inject arbitrary CSS
(`theme.js:1-7`).

### 3.4 `hive-theme:` share-code encoding

Not JSON. **`"hive-theme:" + base64url(bytes)`** — URL-safe base64 (`-`/`_`, no padding, `b64u`,
`theme.js:1325-1348,1562-1610`), decoded with a strict regex and full re-validation.

Byte layout (version 1):

```
[0] version = 1
[1] flags (bitfield)
[2..14]  bg, panel, text, accent       — 3 bytes each (R,G,B)
        then, in OPT order, each flagged colour: on(1), box(2), boxLine(4), sb(8)
        [optional] 1 scrollbar-options byte (bit1 normal width, bit2 square, bit4 only-while-scrolling)
        [optional, flag 32] effects bytes (fxBytes v1; longer layout fxBytes2 when flag 64)
        [optional, flag 128] message-style bytes (msBytes: bubbles/text/cards)
        name: UTF-8, at most 60 bytes (whole characters only)
```

Flag bits (`theme.js:1325-1345`; the README calls out flag 128 for message styles, flag 32/64 for effects):

| Bit | Meaning | Compatibility |
|---|---|---|
| 1 | text-on-accent colour present | since v1 |
| 2 | message-box background present | added later, older codes still import |
| 4 | message-box border colour | " |
| 8 | scrollbar thumb colour | " |
| 16 | scrollbar options byte present (only non-defaults) | older Hives refuse flag 8/16 codes |
| 32 | effects present (fxBytes) | older Hives refuse |
| 64 | effects in the longer v2 layout (requires 32): up to 10 stops, positions, patterns, message text, text animation, pop | older Hives refuse |
| 128 | message style (bubbles/text/cards) present | older Hives refuse |

- Code limits: regex `^hive-theme:([A-Za-z0-9_-]{16,535})$` — base64url text of 16–535 characters after the
  prefix (≈401 decoded bytes at most), so the payload is capped by the encoded length; the import box accepts
  560; per-feature length limits are documented at `theme.js:1339-1344`.
- Compatibility is a hard requirement and is tested: a theme not using newer fields emits **byte-identical**
  old codes; `tools/theme-codes.test.mjs` loads old `theme.js` revisions from git (`e27e864` 17 Nov,
  `b903013`, `78c5cb7`, `9d9bc8a`, `d130d8f`, `149f9fb`) and checks round-trips, byte-identity, old codes
  importing, old Hives refusing new flags, and that old-hive prefs round-trip without data loss. Decoding rejects
  anything that doesn't re-normalise exactly (`normFx`/`normMs` JSON equality) and validates every enum/range.
- The share code carries only colours, the three scrollbar choices, effects and a name — never code, URLs or
  CSS text.
- Storage/sync: `hive-theme` (current id) and `hive-prefs` (themes array, wall, fx mode, motion, chat overrides)
  are in `SYNCED_KEYS` (`app.js:15611`), so themes travel with an account; backgrounds stay device-local.

### 3.5 Effect themes

- 8 effect presets: **Neon Hive** (`fxneon`), **Star Apiary** (`fxspace`), **Honey Glow** (`fxhoney`),
  **Clover Haze** (`fxpastel`), **Electric Drone** (`fxvolt`), plus **Night Drive** (`fxdrive`), **Bee Meadow**
  (`fxmeadow`), **Glasswing** (`fxwing`) (`theme.js:167-243`). The README's feature list (`README.md:34`) only
  names the first five — doc drift, code has eight.
- `fx` object (`theme.js:324-429`): `glow {c, s 0–100, names|text|chans|heads}`, `bg`/`ac`/`mt` gradients
  `{stops 2–10, deg 0–358, type linear|radial|conic, anim none|drift|rotate, speed 1–10, vis 5–100, pos?}`,
  `use {app, panels, rail, accent, text, box}`, `glass 0–24`, `sky` (18 values: `none` + 17 backdrop patterns —
  stars, comb, pollen, grid, horizon, dots, stripes, waves, bubbles, fireflies, rain, snow, circuit, topo,
  confetti, petals, bees), `pat {c, size, dens, op, mot}`, `shimmer`, `pulse`, `hover`, `speed 1–10`,
  `ta` (none/shine/spot/glint), `tai 4–20`, `pop`, `popMsg`, plus `cards/sideClear/sideCard/cardsL` and
  per-list fine-tuning (`cl`/`ml` key/value tables at `theme.js:409-439`).
- Effects modes: `full | calm | off` (`FX_MODES`), stored in `prefs.fx`, plus `prefs.look.motion
  system|reduce|full`; only an explicit "Off" removes effect themes' look; reduced motion pauses animation.
- CSS cost: 47 effect classes, 85 custom properties, ≈615 lines of effect CSS + 33 keyframes; readability is
  enforced numerically (`fxChecks`/`msChecks` `theme.js:1024-1043,1306-1323`).

### 3.6 Verdict and Rust cost

- **Verdict: nice-to-have.** Cosmetics: not part of encryption/protocol/security, the rebuilt client can ship
  with its own minimal dark/light palette. Keep `theme.js` as behavioural reference only.
- If/when themes are wanted in Rust:
  - token model + 23 presets + contrast derivation: **3–5 dev-days**, ≈500–700 LOC Rust (the `derive`
    algorithm is ~45 lines of JS; presets are data).
  - `hive-theme:` codec: **+4–6 dev-days**, ≈400–500 LOC Rust (bit packing, strict validation, TextEncoder
    equivalent) plus **3–5 days** extracting golden vectors from `tools/theme-codes.test.mjs` (run the Node test
    as an oracle; don't hand-copy).
  - backgrounds/walls: **+2–3 days** (gradients easy; device image store/downscale/sample is UI work).
  - effects/message style: **6–10 dev-weeks** native (≈1,700 lines of CSS behaviour + 47 classes + 85 props and
    the animation scheduling). Not worth it. A webview client could reuse `theme.js` + the CSS almost verbatim
    (≈3–5 dev-days integration) — subject to the licence note at the top.
- Note if account settings sync is ported: `hive-theme`/`hive-prefs` keys are synced by upstream; a Rust client
  should tolerate and preserve unknown fields there rather than overwrite them.

---

## 4. QR, service worker, shell — `qr.js`, `sw.js`, `index.html`

### 4.1 `qr.js` — 265 lines / 12,145 B

- A self-contained **QR encoder (ISO/IEC 18004), byte mode only**, written in-house so an invite link (the
  server secret) never leaves the page (`qr.js:1-6`): Reed-Solomon over GF(256), versions 1–40, EC levels
  L/M (M preferred, L only when M cannot hold the text), the standard 8-mask penalty choice, capacity helper.
- API (`window.HiveQR`): `matrix(text)` → boolean rows with `.version/.ecl/.mask`; `toSvg(m,{border})` (single
  path, crisp edges, white background, optional aria-label); `toCanvas(m,{scale,border})` (whole pixels for
  PNG download).
- Used by the invite dialog (`app.js:4394-4410`): SVG shown, canvas turned into a downloadable PNG. Invite QR
  codes are a listed feature (`README.md:40`).
- **Verdict: nice-to-have.** Reimplement with a crate (`qrcode` or `qrcodegen`) in ≤1 dev-day (byte mode, M
  fallback L, border 4, SVG + raster render); no protocol value — an invite URL works without it. Deletable
  until invites are built.

### 4.2 `sw.js` — 18 lines / 757 B

- A service worker registered only in secure contexts (`app.js:30794-30796`) with three behaviours: skip
  waiting on install, claim clients on activate, and on `notificationclick` close the notification and
  postMessage `{open:data}` to the first open Hive window (or `openWindow(scope)`).
- Purpose per its header and `README.md:1070`: **only** so notifications work on Android (where
  `new Notification()` is disallowed) and so clicking one jumps to the right channel. It caches nothing
  (explicitly noted in `PLUGINS.md:96`).
- **Verdict: deletable.** Web-PWA plumbing with zero relevance to a native client; native notifications and
  deep links replace it at **0** reimplementation cost.

### 4.3 `index.html` — 204 lines / 16,947 B

Purpose: the web shell — `<head>` with viewport/referrer/CSP/theme-color/manifest/icons, stylesheet, and the
exact script load order: `config.js` → `theme.js` (blocking, pre-paint) → `qr.js` (defer) →
`supabase-js@2.118.0` from jsDelivr with Subresource Integrity (`integrity="sha384-…"`, `crossorigin`) →
`app.js` (defer). Then the static DOM for the app (rail, sidebar, chat, thread pane, members, dialogs, toast),
which `app.js` binds by id. PWA: `manifest.json` (`display: standalone`, icons 192/512/svg/maskable,
theme/background `#17150f`).

**Full CSP from `index.html:7`, verbatim (content attribute, 699 characters):**

```
default-src 'none'; script-src 'self' https://cdn.jsdelivr.net 'sha256-OgJH68/cjOCYXFV/IhAHTrvh+THSWzNCO5dz7oTYL8M=' 'sha256-+3vDS8H1T0XAeN5a/rjouw0UbImUUYkOJFKjmnREBCE=' blob:; style-src 'self' 'unsafe-inline'; connect-src 'self' https://*.supabase.co wss://*.supabase.co https://cdn.jsdelivr.net https://api.klipy.com https://api.giphy.com https://api.anthropic.com https://api.openai.com https://openrouter.ai; img-src 'self' data: blob: https://cdn.jsdelivr.net https://i.ytimg.com https://static.klipy.com https://media.tenor.com https://*.giphy.com; media-src blob: https:; frame-src https://www.youtube-nocookie.com; worker-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'
```

The whole tag is
`<meta http-equiv="Content-Security-Policy" content="…">`; `index.html:6` also sets
`<meta name="referrer" content="no-referrer">`.

External origins it allows, by directive:

| Directive | Allowed external origins | Why |
|---|---|---|
| `script-src` | `https://cdn.jsdelivr.net` (+ two inline-runtime SHA-256 hashes, `blob:`) | pinned `@supabase/supabase-js@2.118.0`; `blob:` for plugin code and the plugin runtime's frame policy; the two hashes are the plugin runtime (LF/CRLF) |
| `connect-src` | `https://*.supabase.co`, `wss://*.supabase.co`, `https://cdn.jsdelivr.net`, `https://api.klipy.com`, `https://api.giphy.com`, `https://api.anthropic.com`, `https://api.openai.com`, `https://openrouter.ai` | REST/Realtime backend; plugin downloads (links use jsDelivr); GIF search; AI providers for the AI-help plugin (`ai:generate`) |
| `img-src` | `https://cdn.jsdelivr.net`, `https://i.ytimg.com`, `https://static.klipy.com`, `https://media.tenor.com`, `https://*.giphy.com` (+`'self'`, `data:`, `blob:`) | avatars/emoji/previews, GIF and YouTube thumbnails |
| `media-src` | `https:` (any) + `blob:` | video/audio embeds by URL; attachments decrypted to blob |
| `frame-src` | `https://www.youtube-nocookie.com` | privacy-mode YouTube embeds |
| others | `worker-src 'self'`, `manifest-src 'self'`, `base-uri 'none'`, `form-action 'none'`, `default-src 'none'` | no workers from elsewhere, no base/form exfiltration |

Notable absences: no `'unsafe-eval'`, no `'unsafe-inline'` for scripts, no `object-src` (covered by
`default-src 'none'`), no third-party analytics/font hosts. The plugin sandbox repeats its own stricter policy as
the iframe `csp=` attribute (`plugins/sandbox.html:10`, §1.2); a `srcdoc` frame gets the **intersection** of both
policies, which is why the two runtime hashes appear here too.

- **Verdict: essential for `clients/web`, deletable for the native client.** The shell itself is trivial to
  re-author, but the CSP is a security contract: any web client must mirror `default-src 'none'`, the hashed
  inline sandbox runtime, the same-origin plugin source and the explicit backend/AI/GIF allowlists, and keep
  the hashes in sync with a `check-sandbox`-style tool. Cost: 1–2 dev-days for shell + CSP + hash check.
  A native Rust client needs none of it (0), but the origin allowlist is the canonical list of what a native
  client would talk to.

---

## 5. `tools/` and `.github/`

### 5.1 `tools/` (16 files, 6,994 lines, 525,955 B)

| File | Lines / B | Purpose | Verdict for Rust rebuild |
|---|---|---|---|
| `deploy.mjs` | 309 / 11,801 | Push `main`, follow the "Deploy Hive" Pages workflow via `gh`, poll `https://hive.kiripad.dev/app.js` until the new file is served; refuses dirty trees; no commit; 5-min timeout; `--no-push`; `GH_PATH` fallback | **deletable** — replace with CI/release (1–2 dev-days) |
| `serve-dev.mjs` | 34 / 2,363 | Static server: checkout at `/` and a `../hive-plugins` checkout at `/hive-plugins/` (one origin, like prod); `?demo=alice` testing | **deletable** — 1 h to replace if locally demoing the web client |
| `claude-bot.mjs` (+ `.cmd`, `claude-bot.test.mjs`) | 1,458 + 7 + 1,021 lines | Claude Code CLI as a Hive chat bot on the MCP module (`callHiveTool` in-process): @mentions/replies, mode A/B, abuse guard, Jev gate, session mode | **keep external (Node)**; don't port (2–3 dev-weeks if ever) |
| `claude-channel.mjs` | 291 / 20,817 | CLI to read/post/react in **unencrypted** "Claude" channels, or through the MCP config for encrypted/protected servers | keep external; 3–4 days if ported |
| `jira-bot.mjs` (+ `.cmd`, `jira-bot.test.mjs`) | 818 + 7 + 515 lines | Polls an Atlassian Cloud site and posts changes into Hive channels as a bot member | **keep external (Node)**; 1.5–2 dev-weeks if ported |
| `bot-presence.mjs` | 154 / 10,180 | Sends the app-shaped signed+sealed presence payload over the shared Realtime socket so bots show online | used by the Node bots; no port |
| `demo-users.mjs` (+ `.json`, test) | 751 + 139 + 381 lines | Creates scripted demo people (join via invite, post a conversation); not bots, user-only channels | **deletable** (demo-only) |
| `theme-codes.test.mjs` | 972 / 78,620 | Conformance oracle for `hive-theme:` codes/effects vs six older `theme.js` git revisions | **keep** — golden-vector source if themes are ported (§3.6) |
| `HIVE-BOT-SESSION.md`, `BOT-ROADMAP.md` | 117 + 20 lines | Bot session rules / roadmap docs | reference only |

### 5.2 `.github/` (2 workflows, 89 lines)

- `workflows/pages.yml` — "Deploy Hive" (62 lines): on push to `main` or manual; permissions `contents:read`,
  `pages:write`, `id-token:write`; concurrency `pages`; `ubuntu-latest`, 10-min timeout; checks out this repo at
  `hive/` **and** `1vogada/hive-plugins` at `plugins-src/` using the `HIVE_PLUGINS_TOKEN` secret (fine-grained,
  read-only Contents); assembles `_site/` with `rsync -a --exclude='.*'` for both, so the plugins repo is served
  at `/hive-plugins/` on Hive's **own origin** (required by `plSourceCheck`); asserts `_site/index.html` and
  `_site/hive-plugins/registry.json`; uploads the Pages artifact and deploys with `actions/deploy-pages@v4`.
- `workflows/keep-alive.yml` — "Keep Supabase awake" (27 lines): cron `17 6 */3 * *` (every 3 days) +
  `workflow_dispatch`; greps `supabaseUrl`/`supabaseAnonKey` out of `config.js`, then curls
  `$url/rest/v1/messages?select=id&limit=1` with `apikey` and fails unless HTTP 200 — keeps a free Supabase
  project from pausing after ~a week.
- **GitHub Pages specifics**: no `CNAME` file (Actions deploys ignore it); custom domain `hive.kiripad.dev` is
  set in repo Settings → Pages, with the domain verified on the GitHub account and a CNAME DNS record pointing
  at `1vogada.github.io` (DNS-only); Pages source must be "GitHub Actions". The old `1vogada.github.io/hive/`
  URL redirects; the separate hive-plugins Pages site is no longer used (`upstream-hive/docs/DOMAIN-MOVE.md`).
  Reason for the custom domain: shared `1vogada.github.io` origin would expose Hive's browser storage
  (identity keys, server secrets) to other sites.
- **Verdict: deletable.** All of this is GitHub-Pages/hosting glue for the web deployment. For the Rust rebuild,
  replace with a CI workflow (fmt/clippy/test) + release build (2–3 dev-days). The keep-alive job is only about
  the Supabase free tier and can stay as-is if that project is still used; it is not client code.

---

## 6. `config.js` — every knob

`upstream-hive/config.js` (14 lines / 870 B) defines `window.CHAT_CONFIG` with exactly four documented keys.
In this clone all four are populated with deployment values (the anon/publishable key and the two GIF app keys
are *intended* to be public page config). Empty values are the defaults and change behaviour as below.

| Knob | Default | Read by | Effect / verdict |
|---|---|---|---|
| `supabaseUrl` | `""` | `app.js:43,710`; `theme.js:13`; `mcp/hive-mcp.mjs:502,506-507`; `tools/claude-channel.mjs:49` | Backend project URL. **Empty (with the key) → demo mode**: the app only works between tabs of one browser and the demo banner shows. **essential** |
| `supabaseAnonKey` | `""` | same places (MCP falls back to `config.supabaseKey`/`supabaseAnonKey`) | Public anon/publishable key; RLS protects the table, protected servers gate writes. Empty → demo mode. **essential** |
| `klipyKey` | `""` | `app.js:2117,2128` | KLIPY GIF search app key. Empty → KLIPY tab/search off; pasting a GIF link still renders. **nice-to-have** |
| `giphyKey` | `""` | `app.js:2117,2143` | Giphy API key. Empty → Giphy tab off; pasted links still render. **nice-to-have** |
| `pluginSource` | not in the file; `"/hive-plugins/"` in `app.js:25857` | `app.js:25877` (`plSourceCheck`) | Optional, undocumented-in-file: same-origin path of the plugin source; must be Hive's own origin, https/dev-server, no credentials/query/hash. **deletable** (plugins dropped) |

Port note: `clients/rust/hive-core/src/config.rs` already models the two essential knobs as
`SupabaseConfig {url, anon_key}` with https/empty validation and `HIVE_SUPABASE_URL`/`HIVE_SUPABASE_KEY` env
support — that is the complete Rust port of `config.js` for the MVP (≈2–4 h including tests). GIF keys only
matter if GIF search is rebuilt; `pluginSource` dies with the plugin subsystem.

---

## 7. Cross-cutting findings for the rebuild

1. **Deleting a subsystem is not always free at the protocol layer.** The Rust client must:
   - tolerate unknown signed settings events (`server-plugin`, `bot-config`, `bot-proposal`, …) while replaying
     a server's settings log — treat them as no-ops, exactly like an older Hive (2–3 dev-days);
   - preserve/re-emit synced settings keys it doesn't understand (`hive-theme`, `hive-prefs`, …) instead of
     overwriting them, if it implements account settings sync;
   - keep the exact row envelope and id semantics (`server/room/iv/ct/created_at`, `iv="plaintext"`, row id as
     cursor) — already in `hive-core/src/model.rs`.
2. **Doc/implementation drift found (worth not trusting docs blindly):**
   - `mcp/README.md:3` says Node 20+; `mcp/hive-mcp.mjs:4-5` (and `HANDOFF.md:1582`) require **Node 22+**
     (built-in `WebSocket`). Trust the source.
   - `README.md:34` lists five effect themes; `theme.js:167-243` defines **eight** (+ Night Drive, Bee Meadow,
     Glasswing). Trust the source.
   - `README.md:1071` still points at `1vogada.github.io/hive-plugins/`; after the domain move the plugins are
     served at `hive.kiripad.dev/hive-plugins/` on Hive's own origin (`PLUGINS.md:139-150`,
     `docs/DOMAIN-MOVE.md`). Trust the workflow, not the README's stale URL.
3. **Licence**: upstream is all-rights-reserved. The port cost estimates assume clean-room reimplementation;
   copying `theme.js`/`style.css`/`sandbox.html` into `clients/web` requires the author's written permission
   (the rebuild README says permission exists — keep the scope documented).
4. **Recommended peripheral scope for the rebuild MVP:** `config.js` knobs (done), tolerant settings-replay,
   nothing else from this map. Add in this order if wanted: invite QR (≤1 day) → theme token model + presets
   (3–5 days) → theme share codes (+4–6 days, with the Node test as oracle) → MCP Rust sidecar only if Node
   must go (8–12 weeks) → plugins/effects only with a webview, if ever.

### Evidence index (files read for this map)

`config.js`, `index.html`, `theme.js`, `style.css` (sections), `qr.js`, `sw.js`, `manifest.json`,
`PLUGINS.md`, `README.md`, `mcp/README.md`, `mcp/hive-mcp.mjs` (header, crypto, tool schemas, dispatch),
`mcp/realtime.mjs`, `mcp/fake-realtime.mjs`, `plugins/sandbox.html`, `plugins/tests/run.js`,
`plugins/tests/check-sandbox.mjs`, `app.js` (plugin section, theme apply, QR/notification/sw sites),
`tools/*` (headers/tests/theme-codes), `.github/workflows/*`, `docs/DOMAIN-MOVE.md`, `LICENSE`, `SECURITY.md`,
`clients/rust/hive-core/src/{config,model}.rs`, `clients/rust/hive-cli/src/main.rs`.
