# Hive — feature inventory for a ruthless condensation

> **Status:** working map, 2026-12-11 · **Target:** the Hive chat app in the read-only reference clone
> `upstream-hive/` (`upstream-hive/app.js`, `upstream-hive/style.css`, `upstream-hive/theme.js`, `upstream-hive/mcp/`,
> `upstream-hive/tools/`, 15 setup SQL files (plus `reset-everything.sql`), 73 dated reports in `upstream-hive/docs/reports/`).
> **Nothing under `upstream-hive/` was modified.** All observations come from read/grep only.
> **Purpose:** decide what a v1 keeps, what waits for v2, what gets cut, and what is good enough to extract and sell.
> File was written at `docs/map/features.md` (workspace-relative).

---

## 0. TL;DR

* **131 distinct features inventoried:** **33 CORE**, **25 KEEP-V2**, **52 CUT**, **21 CUT-AND-SELL**.
* **CORE-only v1 ≈ 13,000 lines** (range 12,000–14,500), about **34%** of the current shipped app lines.
* **CORE + KEEP-V2 ≈ 25,000 lines** (range 23,000–27,000), about **66%** of today's code.
* The five features carrying ~80% of the value: **channel messaging, servers+channels, invite/protected-server
  security, roles/permissions/private channels, and encrypted file sharing**. DMs are #6 — the main v2 bet.
* The identity to keep: **(1) the invite link *is* the key (accountless E2E), (2) protected servers (cryptographic
  kick/ban, write-token gate, expiring invites), (3) per-channel keys / readership by cryptography.**
* The biggest single removal win is not one feature but a cluster: **appearance/effects/message-style/theme-editor**
  (~6,000 lines across `theme.js`, `app.js`, `style.css`, including 5 effect themes, 10-colour gradients, 14 backdrop
  patterns, message bubbles, message cards, channel/member cards, scrollbar styling, UI icon set, and a Windows-tray
  style composer drawer). Cut that cluster and the product shrinks by ~16% without losing one conversation.
* **Caveat honesty check:** this is *not* a rewrite estimate. It is the estimated size of code that survives a fork
  after removing the non-CORE sections and their hooks. The security/database core is irreducible; a from-scratch
  rewrite would be smaller only by losing the compatibility and migration paths documented in §2.

---

## 1. Sources and method

| Source | Size | What it gave |
|---|---|---|
| [`upstream-hive/README.md`](../../upstream-hive/README.md) | 1,086 lines | exhaustive user-facing feature list, security model, setup, per-feature sections |
| [`upstream-hive/HANDOFF.md`](../../upstream-hive/HANDOFF.md) | 1,839 lines | implementation state per branch, what is live/unmerged, DB state, known gaps |
| [`upstream-hive/docs/reports/`](../../upstream-hive/docs/reports/) | 73 dated reports, 10,120 lines + [index](../../upstream-hive/docs/reports/README.md) | per-feature implementation reports, all marked done/merged |
| [`upstream-hive/docs/roadmap-picker.html`](../../upstream-hive/docs/roadmap-picker.html) | 27 KB interactive page | the original "everything Discord has" plan with S/M/L/XL sizes (see §5.4) |
| [`upstream-hive/app.js`](../../upstream-hive/app.js) | 31,537 lines, 1,375 named functions + 389 module-level arrow functions | actual implementation; 95 major section headers, 270 subsection headers |
| [`upstream-hive/style.css`](../../upstream-hive/style.css) | 3,853 lines | per-feature styling (counted where a feature is mostly CSS) |
| [`upstream-hive/theme.js`](../../upstream-hive/theme.js) | 1,964 lines | theme tokens/presets, effects format, message style format, backgrounds |
| [`upstream-hive/index.html`](../../upstream-hive/index.html) | 204 lines | shells, CSP; `qr.js` 265 lines; `sw.js` 18; `config.js` 14 |
| [`upstream-hive/mcp/hive-mcp.mjs`](../../upstream-hive/mcp/hive-mcp.mjs) | 4,861 lines | 39 MCP tools (Claude bridge) + replay of the whole app security model |
| [`upstream-hive/tools/`](../../upstream-hive/tools/) | 8,584 lines total | Claude bot 1,458; Jira bot 818; claude-channel 291; demo users 751; bot presence 154; deploy/serve-dev |
| 15 setup SQL files + `reset-everything.sql` | 2,366 lines | database side: core table, storage, accounts, protected servers, disappearing, view-once, friends, block, clear, reset, notes, trusted, hardening |

Inventory totals the current product: **37,855 lines** of app code (app + theme + CSS + html + qr + sw + config) plus
**2,366 lines of SQL** and **8,584 lines of MCP/bot tooling**, excluding **~7,700 lines of tests**. app.js alone is
**31,537 lines**, i.e. over two million characters in a single file — which is exactly why the feature list needs a
removal plan.

Method: read README/HANDOFF/report index in full; map every major app.js section to a line range; grep for the main
functions and event kinds per feature; cross-check each README feature against code and report; use the reports'
"merged into main" status and the app.js section comments as the implemented/not-implemented evidence.

---

## 2. Documented vs actually implemented (what the audit found)

1. **Everything the README advertises has code in this clone**, with one architectural caveat: the app has been
   deliberately hollowed out into a host. The **AI helper (draft/Catch up/Translate)**, **Pip companion**, **Mini chat
   window (PiP)**, **Dice**, and **voice transcript** plugins are *plugins hosted in the separate `hive-plugins`
   repository*, which is **not in this checkout**. app.js contains only the host (sandbox + RPC + permission checks +
   `ui:banner/overlay/note/pip/panel/commands` surfaces) and the AI bridge (`aiGenerate`, ~305 lines). The plugin
   code itself could not be measured here.
2. **`setup-notes.sql` and `setup-trusted.sql` exist, and the app code for Notes and Trusted accounts/managers is
   present (Notes ~926 lines, Trusted ~283 lines), but HANDOFF records both SQL files as "not yet run" on the live
   database as of 1 Dec.** They have no dated implementation report (the report series stops at 20 Nov), and the
   README setup order omits `setup-notes.sql` while referencing it (line 922). Treat these as "built but not
   production-proven".
3. **Claude channels are deprecated but still implemented.** Plaintext channel creation is hidden behind
   `localStorage["hive-allow-plain"]="1"`; the conversion path (~200 lines) plus `tools/claude-channel.mjs`
   (~291 lines) still work. A v1 has no reason to carry this.
4. **A feature README never lists is implemented:** server icons and banners (encrypted with the server key; Server
   settings overview, `app.js:5602` and `:8740–8919`). It is only hinted at in a CSS comment. Small doc gap.
5. **Stale numbers in the task brief and docs:** README is now 1,086 lines (task said 877); the reports directory has
   **73 dated reports + index**, not 81; app.js is 31,537 lines (docs cite 31,103). The docs are long-lived and drift.
6. **Demo mode is real infrastructure, not just a flag:** 214 `DEMO` branches, a fake in-browser DB, 15
   `hive-demo-*` flags, and a separate identity/user namespace. It is development tooling that also powers the
   "try without Supabase" story.
7. **The docs are rigorous about security limits** (what disappearing messages, private channels, blocking and
   view-once cannot do). That is rare and worth preserving in a v1 README; it is also evidence that the security
   claims are meant literally (a removal must not silently reduce them).
8. **One planned-but-unbuilt list exists and matters for the "easy vs wanted" question:** the interactive
   [`docs/roadmap-picker.html`](../../upstream-hive/docs/roadmap-picker.html) catalog is a *Discord-parity* roadmap
   (voice channels, video, screen share, stage channels, push notifications, link previews, events, automod, server
   icons, welcome screens, folders…), sized S/M/L/XL with dependencies. Most of its unbuilt items are server/infra
   constrained. The features that were actually invested in after that roadmap (effect themes, message cards,
   checklists, role pickers, edit history, bot approvals, notes, trusted managers) are **not on it**. See §5.4.

---

## 3. How rows are classified

| Class | Meaning for this map |
|---|---|
| **CORE** | Cannot ship the product's soul without it. In a v1 fork, keep and test. |
| **KEEP-V2** | Good/needed, but deferrable: the product still works as a v1 without it, and it is the natural next release. |
| **CUT** | Orthogonal bloat or a "why is this here" feature. Delete; small or no user-visible loss. |
| **CUT-AND-SELL** | Genuinely good, cleanly separable. Do not carry in v1; extract as a separate product/plugin/edition. |

**Size buckets** are *current implementation size*, not target size: **S** = under 100 lines; **M** = 100–500;
**L** = over 500. "app.js" ranges are section ranges; CSS/theme lines are counted where a feature lives mostly there.
A row labelled e.g. "L 1.5k" is evidence the feature costs about 1,500 current lines across app.js and friends.
Removal risk is "what breaks if deleted", not "how hard is the diff".

---

## 4. Feature inventory

### 4.1 Messaging (channels, threads, DMs, message features)

| # | Feature | What it is | Size (current LOC) & main code | Depends on | Class | If removed, what breaks |
|---|---|---|---|---|---|---|
| M1 | Encrypted channel messaging core | Send/receive/edit/delete history in channels over E2E AES-GCM, signed, realtime, paginated | **L ~1.5k** — `crypto`/`identity` (`app.js:394–701`), `incoming rows` (`:9194–9465`), `sending`/`flows` (`:12746–13044`), `appendMessage`, `sendSealed`, `sendOptimistic`, `handleRowInner` | `setup.sql`, `setup-hardening.sql`, Supabase Realtime, device identity | **CORE** | Everything. This is the product. |
| M2 | Reply / edit / delete / mark unread from here | Per-message actions with signed event rows checked against the original sender id | **M ~300** — `message actions` (`app.js:12746–12843`), `messageMenu` (`:11666–11825` shared), `react` (`:12764`), `sendEvent` (`:12747`), `markUnreadFrom` (`:12789`) | M1 | **CORE** | Replies render without targets; edit/delete rows are ignored; moderation loses its only message tools. |
| M3 | Reactions, emoji picker, shortcodes, quick reactions | Emoji reactions with hover `:name:`, full picker, skin tones, shortcode rendering, quick row | **L ~1.1k** — `quick reactions` 39 + `full emoji picker` 50 + `:shortcode: emoji` 674 + `:name: on hover` 277 (`app.js:11983–12746`); `emoji packs` 136 (`:971–1107`) | M1 | **CORE** | Reaction rows vanish; the composer loses emoji; custom-emoji tokens render raw. |
| M4 | Formatting, spoilers, quotes, links, @mentions | Safe markdown-ish formatter (`**bold**`, code fences, `\|\|spoiler\|\|`, `> quote`, masked links) + mention autocomplete | **M ~250** — `tiny safe formatter` (`app.js:10751–10833`), `@mention autocomplete` (`:10234–10296`), `maskedLink` | M1 | **CORE** | Raw markup shown; links not clickable; mentions lose suggestions. |
| M5 | Syntax highlighting | Per-language tokenizer for 20+ languages in code fences and code-file previews | **M 452** — `syntax highlighting` (`app.js:10833–11285`) | M4 | **CUT** | Code blocks show plain text (safe, small regression). |
| M6 | Threads | Side-panel reply trees per message, unread counts, per-thread paging, thread close/reopen | **L 747** — `threads` (`app.js:13127–13874`), `openThread`, `renderThread`, `sendThreadEvent` | M1, M7, channel perms | **KEEP-V2** | Thread rows (`th`) become unreachable; thread buttons/menus and issue-board thread links dead. |
| M7 | Delivery receipts + seen heads | `sending→sent→delivered`, optional read receipts, Messenger-style seen avatars per channel/thread | **L ~700** — `delivery status` 429 (`app.js:13874–14303`) + `seen heads` 264 (`:14303–14567`), `markDelivery`, `seenAck`, `scanReads` | M1, presence, localStorage, view-once | **KEEP-V2** | No sent/delivered/seen; view-once "seen by everyone" accounting and ack flows break. |
| M8 | Pins, jump to present, "new" line | Pin/unpin menu, jump-to-bottom, unread divider | **S ~60** — `togglePin`/`pinsMenu` (`app.js:9909–9931`), jump state (`:10038`) | M1 | **CORE** | Pins and jump navigation lost; unread line is part of M1's polish. |
| M9 | Saved messages, mentions inbox, channel search | Saved messages panel, inbox of @mentions/replies, channel/server search side panel | **M ~280** — `saved` 95 + `inbox` 69 + `search` 114 (`app.js:22262–22660`), `openSaved`, `openInbox`, `openSearchPanel` | M1, prefs/account | **KEEP-V2** | Nothing breaks; users lose retrieval. |
| M10 | Remind me | Save a message with a time; fires a toast while Hive is open | **S 84** — `reminders` (`app.js:22393–22477`), `remindDialog`, `remSoon` | M9 | **CUT** | `rem` fields ignored; no reminders (no data loss). |
| M11 | Forwarding | Forward text/files to channel, DM, group; "blocked messages fold" line | **M 120** — `forwarding` (`app.js:20941–21061`), `cleanFw`; blocked fold in appendMessage | M1, files, DMs | **KEEP-V2** | Forwarded messages display as if they were normal messages. |
| M12 | Message links (`#msg=`) | Copy a link that jumps to a message across reloads | **S 87** — `message links` (`app.js:20817–20904`), `jumpToLink` | M1 | **CUT** | Old links dead (message still readable in place). |
| M13 | Drafts per channel/thread | Unsent text and reply target kept per conversation | **S 81** — `drafts` (`app.js:20736–20817`), `draftHere` | composer | **CUT** | Drafts lost on channel switch; core sending unaffected. |
| M14 | Slash commands + argument hints | `/` command list, Tab completion, Minecraft-style argument hints and pre-send validation | **M 288** — `slash commands` (`app.js:20448–20736`), `slashParse`, `slashProblem`, `updateSlash`; command entries spread across features | M1, plugin commands | **CUT** | Every slash-driven feature loses its entry point (`/roll`, `/poll`, `/disappear`, `/later`, `/clear`, `/issue`, `/warn`, `/rolepicker`); typed text stays as text. |
| M15 | Polls (incl. anonymous) | Signed poll messages with votes, multi-choice, end time; anonymous one-off-key voting | **M 198** — `polls` (`app.js:21061–21259`), `pollTally`, `cleanPoll` | M1 (signed events) | **CUT-AND-SELL** | Poll rows render as text fallback; no votes. Perfect standalone plugin. |
| M16 | Checklists | Telegram-style tickable checklist messages, signed tick events, add/remove items | **M 262** — `checklists` (`app.js:21259–21521`), `clState`, `clEvent` | M1 (signed events) | **CUT** | Checklists render as fallback text; ticks ignored. |
| M17 | Dice (`/roll`) | Crypto-random signed dice messages with d4–d100 rendering and tumble animation | **S 132** — `dice` (`app.js:30344–30476`) + external Dice plugin | plugins, crypto | **CUT-AND-SELL** | Dice cards show text fallback; the plugin is already a separate artifact. |
| M18 | Long messages | 2,000-char cap, 10,000-char with permission, deflate rows over 12,000 chars | **S ~60** — long-message compression (`app.js:441–473`) + permission checks | M1, roles | **KEEP-V2** | Existing compressed rows (0x00 prefix) become unreadable if the decoder is removed — keep the decoder even if the permission goes. |
| M19 | Silent/important, greentext, formatting preview, emoticons | Composer/display gimmicks: `/silent`, `/important`, sender-chosen greentext, live preview, text emoticons | **M ~200** — `messaging extras` shell (`app.js:20296–20448`), `greentext`/`preview` (`:1178` CSS, `:20414`) | M4, composer | **CUT** | Messages render normally; flags ignored. Pure sugar. |
| M20 | Friends + 1-on-1 DMs | Hidden server per pair, key from ECDH of both identities, write-gated; friend requests, notifications, presence | **L ~900** — `friends and direct messages` (`app.js:22702–23114`, `:22867–22907`), `setup-friends.sql` 136 + `setup-servers.sql`/`setup-block.sql` | Accounts, vault, M1, protected servers | **KEEP-V2** | Direct messages gone; inbox/friends/blocking/presence-per-friendship code orphaned. Biggest v2 retention bet. |
| M21 | Group DMs | Up to 10 people, creator-owned protected server, rekey on remove/leave | **M ~155** — `group DMs` (`app.js:23575–23730`), `groupCreate`, `dmGovChanged` | M20, protected servers | **KEEP-V2** | Groups gone; group rekey/leave code dead. |
| M22 | Friends list, username directory, friend requests | Home friends page, add by username via signed directory (rate-limited), friend request inbox | **M ~250** + `setup-friends.sql` 136 — `friend actions` (`app.js:23368–23486`), `username directory` (`:23486–23575`) | Accounts, `setup-friends.sql` | **KEEP-V2** | Social graph gone. |
| M23 | DM inbox events | Sealed one-time-key inbox room for requests/accepts/removals; 30-day expiry | **M ~150** — `inbox` (`app.js:23180–23257`, `:23289–23368`), `inboxSend` | M20, `setup-disappearing.sql` | **KEEP-V2** | Friend flows silently break. |
| M24 | DM bubbles on the rail | Unread DM/group bubbles under the 💬 button | **S ~60** — `dmBubbles` | M20 | **CUT** | DM unread UX degrades to badge/Home. |
| M25 | Presence + typing indicators | Encrypted presence, signed presence (anti-impersonation), typing broadcast | **M ~150** — `presence + typing` (`app.js:9572–9634`), `sendTyping`, `onTyping`; signed presence since 16 Nov | Realtime, identity | **CORE** | No online dots/typing; member list and receipts lose their live inputs. |
| M26 | Issue mode + issue board | Channel messages become issues with statuses, filters, `/done`, `/issue`, archive, and a drag-and-drop Kanban board | **L 605** — `issue mode` 295 (`app.js:29739–30034`) + `issue board` 310 (`:30034–30344`) | M1 signed events, threads, channel settings | **CUT-AND-SELL** | Issue status/archive events ignored; messages show as plain messages; board gone. Good standalone "issues" plugin. |

### 4.2 Servers and channels

| # | Feature | What it is | Size & main code | Depends on | Class | If removed, what breaks |
|---|---|---|---|---|---|---|
| S1 | Server lifecycle: create / join / leave / rail | Create server or DM-like server, switch, leave; rail button, unread ordering, pending-join icons | **M 195** — `server lifecycle` (`app.js:2523–2718`), `leaveServer` (`:2608`), `saveServers` | identity, M1 | **CORE** | No servers. |
| S2 | Channel list: create/edit/delete, categories, order, drag-and-drop, collapse/resize | Sidebar tree with categories, drag reorder, channel list resize/collapse | **M ~355** — `channel sidebar` (`app.js:10396–10579`), collapse/resize (`:10579–10751`), navigation (`:11453–11508`) | S1 | **CORE** | Navigation and channel management collapse. |
| S3 | Invite links + create-invite dialog | Every invite button opens one dialog: expiry (30 min–never), max uses (1–1000), opens-channel, revoke; server/channel invites | **L ~500** — `invites` (`app.js:4340–4438`), `invite dialog` (`:4438–4696`), `invTerms`; `setup-servers.sql` | protected servers | **CORE** | No growth path; the link becomes a permanent key hole. |
| S4 | Join flow: invite asks first, pending joins/lobby, approval | Link opened in URL/click/wizard asks before joining; nothing sent before Join; pending joins wait for a member to let in; manual approval | **M ~265** — `newcomer's side` (`app.js:4696–4883`), `joinDialog`, `lobbyCatchUp`, `inviteAsk` | S3, M1 | **CORE** | Joining breaks; a protected invite is opened/used too early; address-bar secret left visible. |
| S5 | Invite QR codes | QR encoder + dialog/share for invite links | **M 265** (`upstream-hive/qr.js`) + `qrDialog` (`app.js:4392`) | S3 | **KEEP-V2** | Sharing UX only; links still work. |
| S6 | Server settings shell | Full-screen settings: Overview, Emoji, Welcome, Roles, Members, Invites, Bans, Audit, Privacy, Bots/Plugins tabs; settings search | **M 261** — `server settings dialog` (`app.js:5407–5668`), `openServerSettings` | S1, R2 | **CORE** | No admin UI at all. |
| S7 | Channel settings | Overview (name/topic/type), permissions, access, AI; one Save for channel-feature fields | **M ~350** — `channel settings` (`app.js:5668–5838`), `renderChannelSettings`, options save (`:6281–6372`) | S2, R2 | **CORE** | Channels cannot be configured. |
| S8 | Channel permission overrides | Per-channel allow/deny per role and member (view/send/manage/threads) | **M ~150** — channel perms in `channel settings`/governance (`app.js:2718–3072`, `:5668–5838`), `channel-perms` events | R1 | **CORE** | Access control collapses to server-wide role defaults. |
| S9 | Slowmode | Per-channel seconds between messages, thread support, exempt roles | **S 35** — `slowmode` (`app.js:5951–5986`), `threadSlowLeft` | S7 | **CUT** | Slowmode settings ignored; no rate limiting (flood brake stays). |
| S10 | Forum and media channels | Forum = every post a titled/tagged thread; media = gallery channel | **M 180** — `forum and media channels` (`app.js:6372–6552`) | M6, S7 | **CUT** | Those channel types render/behave as ordinary channels; forum threads orphaned. |
| S11 | Channel options | NSFW/age gate, channel emoji icon, auto-archive threads, default notification level, description, pinned guidelines, clone channel | **M 279** — `channel options` (`app.js:6552–6831`) | S7, M6 | **CUT** | Options ignored; guidelines/descriptions vanish; archived threads reopen. |
| S12 | Private channels + per-channel keys + access/min role | Channel gets its own versioned key wrapped only to members who can see it; add/remove access rotates; minimum role; even users with the server key cannot read | **L ~600** — `channel features`/`channel keys` (`app.js:5838–6281`), `Channel settings → Access` (`:6178`), `canSee`, add/remove channel (`:11324`) | Protected-server key machinery, R1/R2 | **CORE** | Security regression: private becomes "hidden from honest UIs", not encrypted; key grants/rotations and history chains break. |
| S13 | Role picker (self-assignable roles) | Groups of harmless roles; members pick any/one; `/rolepicker` cards; signed `role-self` events; 10×25 limits | **L ~546** — rules (`app.js:3072–3153`), UI (`:5167–5407`), role messages (`:5258`) | R2, signed replay | **CUT** | Picked roles stay but are frozen; picker cards dead; `role-pick`/`role-self` events ignored. |
| S14 | Welcome screen + rules | Pre-chat welcome with rules and role ticks; join step | **S 80** — `welcome screen, rules` (`app.js:5087–5167`), `srvWelcome` | R2 | **CUT** | Welcome page gone; role ticks default. |
| S15 | Server folders | Group servers into folders on the rail | **M 232** — `server folders` (`app.js:14995–15227`) | prefs | **CUT** | Folders flatten; no data loss. |
| S16 | Audit log | Signed settings log rendered as who changed what/when | **S ~60** — `audit log` (`app.js:7174–7207`), `srvAudit` | R1 settings log | **KEEP-V2** | No admin history; no functional break. |
| S17 | Clear a channel | Moderator clears every message of a channel via signed `channel-clear`, with confirm; DB delete with `setup-clear.sql` | **M 190** + `setup-clear.sql` 85 — `clearing a channel` (`app.js:24961–25151`) | S7, `setup-clear.sql`, protected servers | **KEEP-V2** | Cleared messages reappear for everyone (clear events ignored) and rows stay in DB — data-loss-shaped regression. |
| S18 | Encrypting open (plaintext) channels | One-way conversion of a deprecated plaintext channel to encrypted with history deletion option | **M 201** — `encrypting an open channel` (`app.js:25151–25352`), `rowPlain`, `channel-encrypt` events | channel keys, `setup-clear.sql`, AI modes | **CUT** | Existing plaintext channels stay plaintext forever; no migration path (fresh v1 should refuse to create them). |
| S19 | Claim a legacy unprotected server | One-time claim path giving an old server an owner and protected mode | **S 89** — `claiming a legacy server` (`app.js:3708–3797`) | protected servers | **CUT** | Old unprotected servers cannot be adopted. Acceptable in a fresh v1. |
| S20 | Ownership transfer / delete server | Owner token holder transfers ownership or deletes the server and its rows/invites | **M ~100** — part of `protected servers` (`app.js:4883–5087`), `hive_server_set_owner`, deletes | protected server tokens | **CORE** | Owner is stuck; servers cannot be wound down. |
| S21 | Server icon & banner | Encrypted server icon/banner via Server settings, server-key encrypted, rendered on rail/cards | **M ~150** — `app.js:5602`, picture code `:8728–8919` | files, server key | **CUT** | Cosmetic; initials fallback. (Also undocumented in README.) |

### 4.3 Members, roles, permissions

| # | Feature | What it is | Size & main code | Depends on | Class | If removed, what breaks |
|---|---|---|---|---|---|---|
| R1 | Permission engine + signed settings replay | Bitfield permissions (send/react/attach/manage/kick/ban/Admin…), per-channel overrides, owner, role hoisting; every settings/roster row is replayed in row order and authorized | **L ~700** — `server governance` (`app.js:2718–3072`), `permissions` (`:2874`), settings log (`:2942`), `authorize`/`applyGov`, row gate (`:3644–3708`), `authHist` | identity, M1 | **CORE (load-bearing)** | Forged settings accepted; privilege escalation; kicks/bans/rekeys/clears misjudged. The whole trust model. |
| R2 | Roles editor | Named roles, colours, hoisting, permission toggles, ordering, @everyone, Manage nicknames scopes | **M ~350** — `roles` (`app.js:6831–7014`), `roleEditor` (`:6865`), role events in governance | R1 | **CORE** | No roles; server administration impossible. |
| R3 | Giving and taking roles | Member role assignment, role submenus, right-click Roles ▸ ticks | **S ~100** — `members` (`app.js:7014–7055`), `roleSubItems` (`:7085`), member menus (`:7055–7157`) | R2 | **CORE** | Can't grant roles; governance events unused. |
| R4 | Member list | Right-hand roster: role-hoisted, online/offline, crown, profile click, counts | **M ~200** — `member list` (`app.js:7207–7246`), `renderMembers` (`:11257`), presence | M25, R2 | **CORE** | No roster/online list. |
| R5 | Profiles: name, avatar, about | Encrypted profile picture (crop), name, about; profile card; Edit profile | **M ~300** — `profiles` (`app.js:8728–8792`), profile card/edit (`:9024–9194`), encrypted pictures (`:8903–8964`), `editProfileDialog` | files/storage, identity | **CORE** | Identity beyond a name disappears; no avatars. |
| R6 | Profile extras: banner, accent colour, pronouns | Banner image/accent, pronouns, advanced crop UI | **M ~200** — part of `profiles` (`app.js:8728–9194`), `editProfileExtras` (`:9149`) | R5 | **CUT** | Cards show default accent; pronouns lost. |
| R7 | Server nicknames + Change nickname permission | Per-server nickname, reset, permission and same/higher-role scope drop-downs | **M ~200** — `nickperms` work: `nick` event, roles `pn` bit, UI in role editor/menus | R2 | **CUT** | `nick` events from old clients ignored; names revert to account names. |
| R8 | Private nicknames (only you see) | Per-person local display name, synced with your account, wins over server nickname | **M 402** — `private nicknames` (`app.js:8792–9194`), `nicks` account key | accounts/vault | **CUT** | Local aliases lost; no functional break. |
| R9 | Member list tabs + Add/Remove from channel | "In #channel" / "Others" tabs; one-click channel override from a member row | **M 168** — member tabs (`app.js:11285–11324`), add/remove (`:11324–11453`) | S12, S8 | **CUT** | Convenience only; channel Access tab still does the same. |
| R10 | Kick / ban / timeout | Real kick/ban in protected servers (rekeys), honest-client timeouts; ban list | **M ~150** — in governance + protected (`app.js:2718–3072`, `:3797–5087`, `:7157–7174`), `hive_moderate` on MCP side | R1, protected server tokens | **CORE** (timeout honest-only) | No moderation; removed member keeps key until a rotation; bans list gone. |
| R11 | Warnings (`/warn`, `/warnings`, `/unwarn`) | Signed warning events with reasons, panel, notices, audit lines | **M 254** — `warnings` (`app.js:7365–7619`) | R2, signed replay | **CUT** | Warning events ignored; audit/notices gone. |
| R12 | Presence statuses: online/idle/dnd/invisible | Status picking, DND silences, invisible hides | **S 83** — `your status` (`app.js:14729–14812`), presence payloads | M25 | **KEEP-V2** | Everyone online; no DND; presence still works. |
| R13 | Custom status text + emoji | A short line under your name, optional expiry | **S 55** — `custom status` (`app.js:14812–14867`) | R12 | **CUT** | Custom lines ignored. |

### 4.4 Privacy (disappearing / view-once / blocking / local-privacy features)

| # | Feature | What it is | Size & main code | Depends on | Class | If removed, what breaks |
|---|---|---|---|---|---|---|
| P1 | Disappearing messages | Per-channel timer + per-message timer, signed `exp`, live removal, DB `expires_at` + `hive_sweep()` | **M 377** (`app.js:18875–19252`) + `setup-disappearing.sql` 137 | M1, `setup-disappearing.sql` | **CORE** | Timers ignored; rows stay in DB; "disappear" promise broken. |
| P2 | View-once mode | Server setting: message disappears once every eligible member has seen it; seen rows, fallback at 1/7 d | **M 284** (`app.js:19675–19959`) + `setup-viewonce.sql` 109 | P1, M7, `setup-viewonce.sql` | **KEEP-V2** | Seen rows/expiry early-delete ignored; privacy regression but no crash. |
| P3 | View-once attachments | "1 View once" on photo/video/text file; opened once, gone for everyone after last viewer opens | **M 200** — `view-once attachments` (`app.js:20096–20296`), `vf` payloads, `seen o:1` | P2, files, P1 SQL | **KEEP-V2** | View-once files appear as normal encrypted attachments and lose their shortcut expiry. |
| P4 | Edit history | Server setting (off): "(edited)" becomes clickable, earlier versions shown; privacy warning | **M 137** — `edit history` (`app.js:19959–20096`), `s.eh`/`ehLog`, `edithist` setting | M1 edit rows, R1 | **CUT** | Earlier versions hidden again; edits still stored (they always were). |
| P5 | Notes to self | Private chat with yourself, encrypted with the account vault key; normal + hidden tier (second password, PBKDF2 600k) + flashlight; files | **L 926** (`app.js:23730–24656`) + `setup-notes.sql` 111 + storage | accounts/vault, files, `setup-notes.sql` | **CUT-AND-SELL** | Existing notes become inaccessible (user data loss on removal); DB table orphaned. Needs a migration/export if cut. |
| P6 | Blocking | Block stops friend/DM; DB token swap locks the 1:1 DM's write/manage/owner tokens, notifies blocked side, folds their messages | **M ~210** + `setup-block.sql` 48 — `blocking in the database` (`app.js:22907–23114`), `dmDbBlock`, `hive_server_set_tokens` | M20, protected servers, `setup-block.sql` | **KEEP-V2** | Block becomes cosmetic/hidden-only; token security lost. |
| P7 | DM/friend privacy settings | Who can DM you / send friend requests (everyone, friends-of-friends, shared servers, nobody) | **S ~32** — `privacy` (`app.js:23257–23289`), `prefs.dmFrom`/`frFrom` | accounts, M20 | **KEEP-V2** | Defaults apply; unwanted requests possible. |
| P8 | Hive reset | Global reset count; devices notice and wipe local accounts/servers; reset notice | **M 220** (`app.js:30476–30696`) + `setup-reset.sql` 63 + `reset-everything.sql` 111 | `setup-reset.sql` | **CUT** | No coordinated wipe; stale clients keep old data; operational only. |
| P9 | Trusted accounts + Hive managers + 50 MB big files | Manager flag lifts limits; one-time tickets for files over 10 MB; audit of trust; quotas | **M ~283** + `setup-trusted.sql` 301 — trusted accounts (`app.js:1350–1633`), `hive-big` bucket | accounts, storage, `setup-trusted.sql` | **CUT** | Limits stay at normal; managers can't lift them; no 50 MB uploads. Admin-only tooling. |
| P10 | Guest tabs | Tab-only identity that leaves nothing after close (sessionStorage) | **S ~60** of wizard code — `GUEST_PRE`, guest strip | setup wizard | **CUT** | Guest use becomes "device identity" (persistent). Niche. |

### 4.5 Files and media

| # | Feature | What it is | Size & main code | Depends on | Class | If removed, what breaks |
|---|---|---|---|---|---|---|
| F1 | Encrypted attachments | Paste/drag/📎 files up to 10 MB, AES-encrypted per file in the `hive` bucket; decrypt all clients | **M ~210** — `files` (`app.js:9697–9830`), `composer attachments` (`:9830–9908`), `uploadFile`, `fileBytes`, `renderFiles` | `setup-storage.sql` 20, M1 | **CORE** | No file sharing; custom emoji/voice/profile images/notes files depend on the same path. |
| F2 | Image viewer | Full-screen image view with zoom/pan, Esc/click close | **S ~50** — `closeViewer` (`app.js:9828`), viewer CSS | F1 | **CORE** | Images open in a new browser tab instead (usable fallback). |
| F3 | File previews | Inline preview for text/log/md/json/csv/code (safe text only), audio player, muted video, PDF open; lazy/Show more | **M 245** — `file previews` (`app.js:29189–29434`), `filePreview`, `fpKind`, `fpWatch` | F1 | **KEEP-V2** | Files become download cards. Big quality-of-life loss on a chat app. |
| F4 | Voice messages | Recorder (5 min), encrypted attachment, waveform player, 1×–2× speed, no autoplay | **M 381** — `voice messages` (`app.js:21596–21977`), `voiceStart/Stop/Send/Player` | F1, M1 | **KEEP-V2** | Voice files still download as attachments; no recorder/player. |
| F5 | Voice transcripts | Plugin permissions `voice:transcribe`/`voice:attach`: transcript button and live transcript while recording | **M ~270** — transcripts (`app.js:21977–22262`) + external plugin | plugins, F4, on-device speech | **CUT-AND-SELL** | Transcript buttons disappear; nothing else affected. |
| F6 | GIFs | KLIPY/Giphy search panels, paste-a-link rendering, favorites | **M 409** — `GIFs` (`app.js:2114–2523`), `openGifs`, `sendGif`, search via external APIs (`config.js` keys) | external APIs + CSP (`index.html`), M1 | **CUT-AND-SELL** | GIF search gone; pasted GIF links still render as links (and inline image links still show as pictures). |
| F7 | Custom server emoji | Up to 50 pictures per server, Manage emoji permission, `<:name:id>` tokens, picker section | **M 249** — `custom server emoji` (`app.js:25352–25601`), `cemoMsg`, `srvEmoji` | F1/storage, R2, R1 bits | **CUT-AND-SELL** | Tokens render raw/broken; picker section gone; good standalone server add-on. |
| F8 | Export a channel | Decrypted .txt/.json export, leaves out view-once/disappearing/threads | **M 263** — `export a channel` (`app.js:12483–12746`) | M1 | **KEEP-V2** | No data portability; GDPR-ish gap. |

### 4.6 Notifications

| # | Feature | What it is | Size & main code | Depends on | Class | If removed, what breaks |
|---|---|---|---|---|---|---|
| N1 | Desktop/web notifications + service worker | Web Notifications while a tab is open; service worker so Android notifications and click-through work | **M ~130** — `notifications` (`app.js:9634–9697`), `notify`, `askNotify`; `sw.js` 18 | browser Notifications, `sw.js`, presence | **CORE** | No notifications; unread-only UI. |
| N2 | Notification levels + mute + channel types | All/mentions/nothing per server+channel; mute server/channel; silent/important channel types | **M ~133** — `notification levels` (`app.js:14867–14917`), `channel notification types` (`:13044–13127`), mute keys (`:15621`) | prefs/account, R1 | **CORE** | Mutes ignored; everyone gets pinged for everything. |
| N3 | Unread badges + read markers | Badges on rail/channels/DMs, read markers, account-synced markers for new devices | **M ~150** — `read markers` (`app.js:9908–9931`, `:9931–10059`), `markRead`, `markSeen` | prefs/account, M25 | **CORE** | No unread state; every device starts unread. |
| N4 | Keyword alerts | Ping me when a chosen word appears | **S 78** — `keyword alerts` (`app.js:14917–14995`) | prefs | **CUT** | No keyword pings. |
| N5 | Notification sounds + custom sounds | Sound choice, upload custom sound, volume, ping preview | **S ~40** — `sounds` settings (`app.js:17961–17979`), `soundMenu`, `uploadSound` | storage, prefs | **CUT** | One default sound (or none); no custom uploads. |

### 4.7 Appearance and theming

| # | Feature | What it is | Size & main code | Depends on | Class | If removed, what breaks |
|---|---|---|---|---|---|---|
| A1 | Base theme engine | Preset tokens (system/light/dark + stock themes), contrast-pushed colours, applied in `<head>` before first paint; scrollbar tokens | **L ~600** — `upstream-hive/theme.js` tokens/presets/applying (`:22–249`, `:1771–1964`), `applyTheme` (`app.js:10179`), Appearance page (`:16369–16621`) | `theme.js`, prefs | **CORE** | No styling; theme resolution used by every surface. |
| A2 | Custom themes, share codes, backgrounds | Theme editor with colour wells, `hive-theme:` share codes, gradient/picture backgrounds in IndexedDB, custom theme list (max 20) | **L ~900** — `theme.js` custom themes/backgrounds (`:249–324`, `:1626–1771`), theme editor UI (`app.js:16369–16621` + usMini/usPreview) | A1, IndexedDB | **CUT-AND-SELL** | Custom themes/backgrounds fall back to system; share codes stop importing. Highly separable as a "theme studio". |
| A3 | Effect themes/effects (fx) | Glow, animated accent gradients (2–10 colours, linear/radial/conic, drift/rotate), 14 backdrop patterns, shimmer/pulse/hover, theme effect modes Full/Calm/Off; built-in Neon Hive, Star Apiary, Honey Glow, Clover Haze, Electric Drone, Glasswing | **L ~1,200** — `theme.js` effects (`:324–1062`), `app.js` Effects editor (`:16786–17232`), CSS effects (`style.css:2967–3746`), reports `fxthemes`/`fxmore` | A1, CSS, `theme.js` | **CUT** | Effects ignored; old themes must fall back safely (keep the format parser fallback). |
| A4 | Message bubbles + message text style | Chat-app bubbles per side, fill/accent/opacity/glass/corners/tail/width, per-theme message font/size/weight/spacing/colours, personal override | **L ~1,000** — `theme.js` message style (`:1062–1626`), Settings Messages block + preview (`app.js:17232–17692`), CSS (`style.css:3649–3829`) | A1, `theme.js` | **CUT** | Messages render plain; old themes with ms fall back. |
| A5 | Message cards | One card per message group with avatar/name inside, frosted blur, hover lift; replaces bubbles | **M ~150** — part of ms (`theme.js` cards flag, `app.js:17692`) + CSS `:3750–3829` | A4 | **CUT** | Plain rows; theme falls back. |
| A6 | Channel-list effects | Channel cards that slide/knock/shed chips, see-through channel list, floating glass card that tilts to the mouse | **M ~350** — `app.js` channel list cards (`:17692–17764`), CSS (`style.css:3370–3419`), theme `CL` table (`theme.js:422–460`) | A1, A3 | **CUT** | Plain list. |
| A7 | Member-list effects | Member cards, see-through/leaning glass member list | **M ~100** — `theme.js` FX_MEM (`:437`), CSS | A1, A3 | **CUT** | Plain member rows. |
| A8 | Scrollbars | Thin rounded themed scrollbars, no arrows; custom theme thumb colour/width/style/auto-hide | **S ~80** — `theme.js:58–66`, `style.css:2864–2916`, Appearance | A1 | **CUT** | Browser default scrollbars. |
| A9 | UI icons + Emoji look | ~85 hand-drawn SVG UI icons replacing emoji glyphs, with a settings toggle back to Emoji look | **M ~230** — `UI icons` (`app.js:1107–1299`), ICON_SVG, 85 icons, `style.css:2371–2407` | prefs, index.html spans | **CUT** | Every `icon()` call site must be replaced or buttons render empty (highest-risk cut in appearance). |
| A10 | Grouped right-click menus | Collapsible sectioned long menus, remembered open sections per menu type | **M 158** — `grouped menus` (`app.js:11825–11983`), `resetMenuSections` | menus | **CUT** | Menus are flat (safe). |
| A11 | Chat box settings + composer drawer | Windows-tray-style `^` drawer, draggable/reorderable composer buttons, per-server preview, greentext toggle, Enter/Ctrl+Enter, box size | **L 826** — `chat box settings` (`app.js:18049–18875`), applyChat, cbFit/cbDragWire; CSS `style.css:2532–2573` | composer, prefs | **CUT** | Keep a fixed sensible composer; users lose layout choice (and some buttons need placing by hand). |
| A12 | Settings search | One search box in User/Server/Channel settings that finds any setting, opens page, highlights | **M 271** — settings search (`app.js:15952–16223`), `setSearchBox` | all settings pages | **CUT** | Manual navigation; with fewer v1 settings, much less needed. |
| A13 | Accessibility | Text size, reduced motion, high-contrast handling, 4.5:1 enforcement in themes | **S ~40** + CSS — `usAccessibility` (`app.js:16623`), contrast maths (`theme.js:22`), high-contrast CSS | A1 | **KEEP-V2** | Accessibility regressions; keep the contrast maths even if the settings page goes. |
| A14 | Emoji styles | System / iOS / Discord (Twemoji) emoji rendering, pack loading | **M 136** — `emoji packs` (`app.js:971–1107`), `emojiImg`/`emojify` | none (CDN for Twemoji? shipped inline packs) | **CUT** | One emoji style; messages/reactions still render. |
| A15 | Motion/transition layer | JS-driven dialog/panel/toast/viewer enter-exit motion helpers | **L 518** — `motion` (`app.js:31020–31538`) + CSS | everywhere | **CUT** | Needs a small `motion.in/out` stub; removing call sites by hand is error-prone. |
| A16 | Quick appearance dialog + theme preview | Right-click ⚙ quick dialog and live previews in the theme editor | **S ~80** — part of Appearance (`app.js:16369–16621`), `usPreview` | A1/A2 | **CUT** | Settings only; no functional break. |

### 4.8 Plugins

| # | Feature | What it is | Size & main code | Depends on | Class | If removed, what breaks |
|---|---|---|---|---|---|---|
| X1 | Plugin platform: sandbox, RPC/API, install, permissions | Opaque-origin iframe sandbox, checked/rate-limited RPC (API v1, ~40 methods/events), Android-style required/optional permissions, permission manager, privacy dot, pinned code + SHA-256, developer mode, storage | **L ~2,300** — `plugins` section (`app.js:25601–27724`, `:27856–28254`), `plugins/sandbox.html` 190, CSP in `index.html:20`, `PLUGINS.md` 994 | `sandbox.html`, `index.html` CSP, external `hive-plugins` repo | **CUT-AND-SELL** | Every plugin dies (including AI helper/Pip/PiP/Dice/voice transcripts); plugin data in localStorage orphaned. Zero effect on core chat. |
| X2 | Plugin gallery/store + registry + updates | Browse plugins page with icons/screenshots/changelog/tags, search/filters, one-click on/off, source registry, SHA-256 checks, Check updates/Sync/auto-update | **M ~590** — plugin source (`app.js:25841–25994`), pictures (`:25994–26135`), updates (`:28254–28392`), gallery (`:28891–29189`) | X1, external registry repo, build workflow | **CUT-AND-SELL** | No discovery/install/update; installed plugins (if any) keep their pinned code. |
| X3 | Server plugins | Admin turns a hosted plugin on for the whole server via signed `server-plugin` events; members can opt out; isolated per server | **M 406** — server plugins (`app.js:28485–28891`), `splApply`, member cards | X1, R1 bits, `setup` none | **CUT-AND-SELL** | `server-plugin` events ignored; per-server plugin storage/data dead. |
| X4 | Plugin extension points | `ui:banner`, `ui:overlay` (Pip), `ui:note` (translate), `ui:pip`/`ui:panel` windows, composer/message actions, plugin commands (`ui:command`) | **L ~900** — surfaces (`app.js:26955–27046`), extension points (`:27046–27724`), commands (`:26774–26904`) | X1, `sandbox.html`, Document PiP | **CUT-AND-SELL** | Hosted plugins have no surface; nothing else changes. |
| X5 | Hosted built-in plugins (AI helper, Pip companion, Mini chat window, Dice, voice transcripts) | The actual plugin code lives in `1vogada/hive-plugins` (not in this clone); these are the advertised user-facing features | **not countable here** (external repo; app-side support counted in X1/X4/B1) | X1, external repo, deploy workflow copies it to same origin | **CUT-AND-SELL** | Features vanish unless re-hosted; user-facing docs/README sections about them become false. |

### 4.9 AI / MCP / bots

| # | Feature | What it is | Size & main code | Depends on | Class | If removed, what breaks |
|---|---|---|---|---|---|---|
| B1 | AI provider keys + `ai.generate` bridge | Settings → AI keys (Anthropic/OpenAI/OpenRouter, own key in localStorage), streaming request, fallback; exposed to plugins as permission `ai:generate`; key never shown to plugin | **M 305** — `AI provider` (`app.js:29434–29739`), `aiConf`, `aiGenerate`, `plAiGenerate`; CSP connect-src | X1, CSP, provider CORS | **CUT-AND-SELL** | AI helper plugin dead; AI keys page orphaned. No core change. |
| B2 | AI modes + BOT tags / Mark as bot | User-only (shield) / AI+users (bot) / Open (globe) channel modes; user-only enforced by per-channel keys and bot gating; BOT tags, signed bot-mark | **M 227** — `AI modes` (`app.js:7619–7846`), `aiShut`, `aiBadge`, `bot-mark` events; MCP port | S12 channel keys, protected servers, MCP | **CUT-AND-SELL** (keep the user-only-by-default key machinery in S12) | If bots are cut, remove the UI/events; keep the "no AI keys wrapped" invariant in channel-key code. |
| B3 | Bot settings page | Server settings → Bots: per-bot abilities (read/post/react/edit/threads/files/@everyone/issues/archive + management), command switches, channels, rate, pause; signed `bot-config`; enforced by every app | **L 651** — `bot settings` (`app.js:7846–8497`), `botWhy`, `botCmdWhy`, MCP mirror | R1, signed replay, MCP | **CUT-AND-SELL** | Bot rows no longer gated: a hostile bot's posts/reactions/edits show as normal (security regression) **if** bots remain. |
| B4 | Bot approvals | MCP bots ask a person to approve channel/role/moderation/invite/layout changes; signed `bot-proposal`/`bot-proposal-done`, expiry, apply-without-approval, no self-escalation | **M 231** — `bot approvals` (`app.js:8497–8728`), rules shared with MCP; 20+ MCP management tools | B3, B5, signed events | **CUT-AND-SELL** | Without it, a bot with server rights can change things directly (as the MCP server could before). Moot if B5/B6 are cut. Novel, but ~1.5k+ lines for a v1 with no bots. |
| B5 | MCP server | 4,861-line Node server: 39 tools (read/send/react/edit/search/wait/attachments/join/issues/manage/approve/layout/pin/poll/checklist), signed identities, full protected-server replay, no-poll Realtime waits, egress backoff | **L 5,112** — `upstream-hive/mcp/hive-mcp.mjs` + `realtime.mjs` 251, `mcp/README.md` 44,894 chars | `setup-servers.sql`, identity, external Claude client | **CUT-AND-SELL** | All Claude/AI/bot integrations die; the app is unaffected. The single most sellable artifact. |
| B6 | Claude bot | Long-running bot member: Claude Code CLI (locked, no tools) or Anthropic API or DeepSeek; mention/reply/every-message triggers; abuse guard, Jev risk gate, forget/pause/status commands; bot settings enforced | **L 1,458** — `upstream-hive/tools/claude-bot.mjs` (+1,021-line tests), `bot-presence.mjs` | B5, B3, identity, external model keys | **CUT-AND-SELL** | Bot member offline; no functional app change. |
| B7 | Jira/Confluence bot | Polls Atlassian read-only and posts status/comment/page events into channels as its own bot member; catch-up state, burst grouping, /jira lookup | **L 818** — `upstream-hive/tools/jira-bot.mjs` (+515-line tests) | B5, B3, external Atlassian token | **CUT-AND-SELL** | Jira integration dead. One company's integration, not product soul. |
| B8 | Claude (open/plaintext) channels + encrypt migration + claude-channel tool | Public-key-readable channels deprecated; create hidden behind localStorage; one-way encryption conversion; CLI tool reads/posts | **M ~492** — `Claude channels` README section, `encrypting an open channel` (`app.js:25151–25352`), `tools/claude-channel.mjs` 291 | channel keys, MCP, `setup-clear.sql` | **CUT** | Existing open channels stay readable; no conversion. Fresh v1 should not support them at all. |
| B9 | Bot presence / signed presence | Bots appear online/idle/DND with status lines via signed Realtime presence; presence signing for everyone | **M ~250** — `tools/bot-presence.mjs` 154 + signed presence in app (`:9572–9634`), reports `botpresence` | M25, identity, B6 | **CUT-AND-SELL** | Bots always offline; people's presence still works (keep signing as Z3). |
| B10 | Demo users tool | Five scripted "(demo)" people who join a test server and post a fake conversation | **L 751** — `tools/demo-users.mjs` + JSON + tests | MCP code | **CUT** (dev tool) | No demo population; tests needing it break. Keep outside the product. |

### 4.10 Onboarding and auth

| # | Feature | What it is | Size & main code | Depends on | Class | If removed, what breaks |
|---|---|---|---|---|---|---|
| O1 | Device identity without an account | Signing + ECDH key pairs in localStorage; "this device only"; keys referenced by roster/profile; invite secrets never in localStorage-synced form | **M ~450** — `identity and signatures` (`app.js:473–701`), key material, `clearHash` | crypto, localStorage | **CORE** | No identities → messages unsigned, protected servers impossible. |
| O2 | Setup wizard | First-visit flow: account or device-only/guest, display name, theme, join with invite or create server; re-openable | **M 305** — `guest mode and the setup wizard` (`app.js:24656–24961`), `setupWizard` (`:24780`) | O1, S1, S3 | **CORE** (trim guest/account steps) | First run is a broken blank app. |
| O3 | Accounts: signup/login/recovery | Username+password (no email), browser-side PBKDF2-SHA256 600k → HKDF auth/vault split, bcrypt on server, recovery code, 15-min lockout, change password | **M ~430** + `setup-accounts.sql` 308 + `setup-accounts-v2.sql` 287 — `accounts` (`app.js:1299–1633`), account dialog | `setup-accounts*.sql`, crypto | **KEEP-V2** | No accounts; DMs/notes/trusted/multi-device all deferred (they already are). |
| O4 | Account vault + sync + rekey | Identity, server list, settings, GIF favorites encrypted under a vault key; a new device signing in restores everything; identity handover rekey | **L ~1,300** — `Your identity on every device` (`app.js:1633–2114`), server list (`app.js:1797–2114`), `settings synced` (`:15552–15735`), rekey (`:3390–3644`) | O3, `setup-accounts-v2.sql` | **KEEP-V2** | New device loses servers/identity; rekey-sync path dead; notes/private nicks/DMs depend on it. |
| O5 | Install as an app (PWA) | Install button/help text per browser, hidden when installed; manifest + service worker | **S ~70** + `manifest.json` + `sw.js` — `install as an app` (`app.js:30696–30762`) | manifest/sw, N1 | **KEEP-V2** | No install prompt; app still runs as a tab. |
| O6 | Data export/import + Clear local data | Settings → Devices & Data: export/import local data, clear local data (keeps account) | **M ~100** — `Devices & Data` (`app.js:16328–16369`) | prefs/localStorage | **KEEP-V2** | No local backup/reset; support burden. |
| O7 | Demo mode | `?demo=alice` fake database, identities, protected servers, timers — chat between tabs without Supabase | **M ~250** (spread: `demoConn`/`demoRows`/`demoDb`, 214 `DEMO` branches, 15 flags) | none | **CUT** (keep as dev harness) | No offline/demo experience; test tooling must be re-pointed. |
| O8 | Hive version display | "Which Hive this is" in settings footer (Last-Modified) | **S ~10** — settings footer (`app.js:18038`) | — | **CUT** | Support can't tell versions at a glance. |

### 4.11 Misc and cross-cutting

| # | Feature | What it is | Size & main code | Depends on | Class | If removed, what breaks |
|---|---|---|---|---|---|---|
| Z1 | Responsive / mobile layout | 240 px–desktop layout, drawers, container queries, touch targets, phone settings patterns | **L ~800 CSS** — mobile/drawer blocks in `style.css` (`:1760–2139`, etc.) | every UI | **CORE** | Product unusable on phones (Hive is explicitly phone-friendly). |
| Z2 | Flood brake + DB hardening | 60 rows/10 s per server+room, DB-set timestamps, id indexes, RLS | **M ~250** (165 SQL + 85 app) — `setup-hardening.sql` 106, `setup-flood-fix.sql` 59, client brake (`app.js:719–954`) | `setup-hardening.sql`, `setup-flood-fix.sql` | **CORE (load-bearing)** | Anyone with the public anon key can freeze channels/inboxes with junk rows; timestamps forgeable. |
| Z3 | Signed presence (anti-impersonation) | Presence payloads signed by identity keys and freshness-checked; unsigned legacy tolerated until first signed | **S ~60** — presence code (`app.js:9572–9634`), reports `botpresence` | identity | **CORE** | Any member with the server key can make anyone look online. |
| Z4 | In-app back/forward navigation | History stack for channel/server navigation; browser back integration | **S 76** — `back / forward` (`app.js:11508–11584`) | — | **CUT** | Browser back works differently; minor. |
| Z5 | Quick switcher (Ctrl+K) | Jump to any server/channel/DM by typing | **S 97** — `quick switcher` (`app.js:15227–15324`) | — | **CUT** | No Ctrl+K; mouse navigation only. |
| Z6 | Keyboard shortcuts + keybind list | Alt+↑/↓, Esc mark read, Ctrl+K etc., read-only shortcut list | **M 151** — `keyboard shortcuts` (`app.js:15324–15475`), keybinds page (`:18024`) | navigation | **CUT** | Power-user keyboard flow lost; no data loss. |
| Z7 | Language & time formats | Language/time format preferences | **S ~20** — `Language & time` (`app.js:18023`) | prefs | **CUT** | Fixed English/locale formats. |
| Z8 | Save feedback, toasts, sticky save bar | Busy→`✓ Saved` on buttons, error reasons, sticky footer save bar with unsaved marker | **M ~330 + CSS** — feedback (`app.js:160–242`), save bar (`:242–394`) | every settings form | **CUT** (keep toast/`withFeedback` helpers, drop sticky bar) | Saves feel silent; saves still work. Sticky bar is polish. |
| Z9 | Deploy pipeline + dev server | GitHub Pages workflow, deploy.mjs progress, serve-dev same-origin plugin hosting | **M ~400** — `.github/workflows/*`, `tools/deploy.mjs`, `tools/serve-dev.mjs` | GitHub Pages | **CUT** (keep a minimal deploy) | Ship flow needs rebuild; not a product feature. |

---

## 5. Answers

### 5.1 The 5 features carrying 80% of the product's value

1. **Encrypted channel messaging (M1 + M2/M3/M4/M25)** — send, read, reply, edit, react, see who's online, in
   realtime. This is most of every user's day and should surprise no one as the top item.
2. **Servers + channels + categories + the rail (S1/S2)** — the structure that makes it a *place* rather than a chat
   log. The server/channel tree is the product's spine.
3. **Invite links + protected-server security (S3/S4 + S6 + R1 + Z2)** — the way people get in, and the reason they
   can trust it: expiring/revocable invites, a write-token gate, key rotation on kick/ban, signed replay. Growth and
   trust live here.
4. **Roles, permissions and private channels (R1/R2/S8/S12)** — who can post where and who can *read* what. Without
   this it is a group chat, not a community; with it, Hive beats Discord on readership guarantees.
5. **Encrypted file sharing (F1/F2)** — screenshots, specs, PDFs and photos are most of a work chat's content; a
   text-only v1 would be a demo.

Close sixth: **DMs/friends (M20–M23)**. It is the biggest KEEP-V2 item and the obvious v2 retention bet; a v1 that
ships without DMs is a defensible "server-first" product, but it is the trade most likely to be second-guessed.

### 5.2 LOC estimate for a CORE-only v1, and CORE + KEEP-V2

Basis: current shipped code as the proxy (fork-and-remove), counting only product code, not tests/tools. "Surviving
lines" ≈ the lines a v1 fork would keep after removing the CUT/CUT-AND-SELL sections and their hooks. Ranges are
deliberately wide because hooks cross-cut (see Appendix B).

| Component | Today | CORE-only v1 | CORE + KEEP-V2 |
|---|---|---|---|
| `app.js` | 31,537 | **9,000–11,000** | **18,500–20,500** |
| `theme.js` | 1,964 | 500–700 (tokens/presets/apply) | 1,000–1,200 (+ custom themes) |
| `style.css` | 3,853 | 1,600–1,900 | 2,900–3,200 |
| `index.html` + `config.js` + `sw.js` + `manifest.json` | ~236 | ~200 | ~230 (+ QR 265 in V2) |
| SQL (`setup-*.sql`) | 2,366 | 800–900 (core/hardening/servers/storage/expiry) | 1,750–1,950 (+accounts/friends/block/viewonce/clear) |
| **Total** | **~37,900 + 2,366 SQL** | **≈ 12,000–14,500 lines** | **≈ 23,000–27,000 lines** |
| Share of today's product code | 100% | **~34%** | **~66%** |

Rules of thumb for the estimate:
* CORE drops: all appearance/effects/cards/theme-editor/message-style (~6k), plugins platform (~3.6k), AI modes/bots/AI bridge
  (~1.4k in app) plus the MCP/bot tools (8.6k external), DMs/accounts/vault (~3.4k), Notes/trusted (~1.2k), issues/polls/checklists/dice/
  send-later/edit-history (~1.7k), and the other CUT rows (~8k), plus their CSS.
* CORE keeps the irreducible security engine: protected servers (~1.3k), permission/governance replay (~0.7k),
  channel-key machinery (~0.6k), crypto/identity (~0.45k), the DB SQL (~0.9k).
* CORE+V2 adds the things users expect to be "complete": threads (+0.75k), DMs/accounts (+~3.7k), receipts/seen
  (+0.65k), view-once (+0.5k), previews/voice (+0.6k), send-later (+0.4k), polls/forwarding/export (+0.6k), small
  channel-completeness items (+~1k), custom themes (+0.75k), CSS (+~1.2k), SQL (+~1k). The **excluded** remainder
  (~8–10k lines) is the effect/plugin/AI/bot surface.
* Excluded from all numbers: ~7,700 lines of tests, 8,584 lines of MCP/bot tools, and the external plugin repo.

### 5.3 Load-bearing for security — features that must not be dropped

These are not merely "security-adjacent"; deleting them silently makes Hive's promises false. Keep all of them in
any v1 fork, even if the UI around them is rebuilt:

1. **Versioned server keys + rekey on kick/ban/reset** (`rotateKey`, ECDH P-256 wrap, `prev` chain for history,
   `learnKey`/`kid` checks). Without it, "kicked" people keep the key and can read new messages forever.
2. **The write token / `hive_post` gate** (write, manage, owner, knock, lobby tokens derived from the current key).
   Without it, the database accepts posts from anyone who knows the public anon key; protected servers stop existing.
3. **Invite validation in the database and replay**: expiry, max uses, revocation, use counting, "invite contains no
   server key", join approvals. Without it the invite link is an eternal backdoor and growth is unbounded.
4. **Signed events + row-order authorization replay** (`authorize`/`applyGov`/`gateEvent`/`authHist`, sender-id
   checks for edits/deletes, bot limits as-of-the-row). Without it, forged roles/permissions/kicks/bans/channel
   settings are accepted by every client — the entire governance layer is cryptographic theatre otherwise.
5. **Per-channel keys and access-change rotation** (private channels; user-only default in protected servers; no
   wrapping to AI members; `ckRotate`, key history chains). Without it "private" becomes "hidden in honest UIs" and
   "user-only" becomes "the server key, which AI members hold".
6. **The server secret never leaving the browser**: invite secret only after `#`, `clearHash` on load, derived
   server/channel ids. Without it, Supabase sees invite links and server identity.
7. **Manage/owner tokens for real deletes and ownership**: `hive_messages_delete`, `hive_channel_clear`,
   `hive_server_set_owner/set_tokens`. Without them moderation is cosmetic and ownership transfer is a promise.
8. **Flood brake and DB-set timestamps** (`setup-hardening.sql`, `setup-flood-fix.sql`). Without them the public anon
   key can freeze channels and forge times; this is a cheap, load-bearing DoS control.
9. **Signed presence** (Z3). Without it, anyone with the server key can impersonate online status; cheap to keep,
   expensive to explain later.
10. **If DMs are kept: blocking's database token swap** (`hive_server_set_tokens`) — otherwise blocking is a
    client-side hide and blocked people can still write/read.
11. **If view-once/disappearing are kept: their database half** (`expires_at`, `hive_sweep`, `hive_expire_early`,
    seen rows) — otherwise the product promises deletion but only hides ciphertext.
12. **If accounts are kept: the browser-side KDF (PBKDF2 600k → HKDF split), bcrypt auth, recovery code, session
    hashes.** Without it the database operator can derive accounts and vaults.

Corollary for the condensation: **privateness/security features can be dropped as *features* (view-once, blocking,
accounts) but not as *mechanisms* if any of their data or UI remains.** The CORE security spine is items 1–9; the
rest is conditional.

### 5.4 Features that look like they exist because they were easy, not because they were wanted

Opinionated, with the evidence I would put in front of a decision-maker. The strongest evidence is the original
roadmap ([`docs/roadmap-picker.html`](../../upstream-hive/docs/roadmap-picker.html)): it is a *Discord-parity* list
(voice channels, video calls, screen share, stage channels, push notifications, link previews, scheduled events,
AutoMod, server icons, welcome screens, folders, quick switcher, keyboard shortcuts, notification levels…). It never
mentions effect themes, message cards, checklists, role pickers, edit history, notes, trusted managers, issue boards
or bot approvals. Those arrived later in a burst (9–20 Nov) because the single-file architecture made them cheap to
bolt on — and each one added settings, code, a security surface, and no measurable user.

**Agree, and cut without ceremony:**
* **Effect themes** — 5 built-in effect themes plus a full effects editor (10-colour gradients, 14 backdrop patterns,
  drift/rotate, shimmer/pulse, channel cards, member cards, glass tilt) ≈ 1,200 app/theme lines + ~800 CSS. The purest
  "because it was easy" cluster. Two themes (light + dark) and one accent are enough.
* **Message cards** (and the bubble/message-text editor): ~1,000 lines for an in-app design studio. It is a product
  inside the product, and the reports show three redesign rounds in four days. Cut.
* **Checklists** — 262 lines + a new signed event kind, a Telegram feature bolted onto the core. A plugin at best.
* **Role pickers** — 546 lines + four event kinds + safety rules for "harmless" roles. Discord needs a bot for this;
  Hive built a small policy engine for it. A v1 with 3 admins does not need self-service roles.
* **Edit history** — 137 lines plus a privacy warning, an audit trail, a channel-header chip and a footgun (edits were
  always stored; this just surfaces them). It makes the product less private to serve moderation evidence. Cut until
  someone asks with a real moderation policy.
* **Bots approvals** — not "easy" (it is genuinely novel), but premature: ~231 app lines + shared rules + 20 MCP
  management tools + a page + proposal history, for a product whose v1 has no bots. Extract with the AI edition.

**Also in the "easy, but..." bucket:** the Windows-tray composer drawer (826 app lines + drag reorder — the purest
example of solving a self-inflicted problem), settings search (271 lines — a workaround for having too many
settings), the 85-icon SVG UI set with an "Emoji look" toggle (230 lines; solves a problem the app invented), grouped
right-click menus (158 lines: configurability for menus), server folders (232), quick switcher (97), keyboard
shortcuts (151), custom status (55), keyword alerts (78), notification sounds (40), channel-list/member-list effects
(~450), scrollbars (80), voice transcripts (270 + plugin), seen heads (264) on top of basic receipts, private
nicknames (402), notes' flashlight/hidden second tier (~926 total), trusted-account quotas (283 + 301 SQL), the Jira
bot (818), and the demo-users tool (751). Individually small; together they are the reason app.js is 31.5k lines.

**What was actually wanted (and is still unbuilt):** voice channels, video, screen sharing, stage channels, real push
notifications, link previews, scheduled events, AutoMod — all of them are on the original roadmap and almost all are
marked "needs a server" (the static-page + Supabase constraint). That is the honest strategic gap: the condensation
should decide whether to be *excellent at encrypted text* or to spend its next 10k lines on media, not on more theme
knobs.

### 5.5 The 3 features that are unusual and genuinely better than Discord — the identity to keep

1. **The invite link *is* the key — accountless end-to-end-encrypted servers.** Nothing but a URL fragment; the
   secret is never sent to the database (`clearHash` on load), server/channel names are encrypted, ids are hashes,
   and you can chat without an account. Discord requires an account and its servers can read every message. This is
   Hive's most radical and most defensible idea; every v1 decision should protect it.
2. **Protected servers = cryptographic moderation.** Kicking or banning actually rotates the server key; the database
   stops accepting the removed member's posts immediately (write token); invites expire, run out of uses and can be
   revoked; new key versions are wrapped only to remaining members while the `prev` chain keeps history readable.
   Discord's "kick" is a permission check on a server that already has your plaintext; Hive's is a key change.
3. **Readership by cryptography, not by a database flag: per-channel keys and user-only channels.** A private channel
   gets its own versioned key wrapped only to people who may see it; a user-only channel is never wrapped to AI
   members, even if those members are admins. A modified client or a server operator cannot decrypt what it was
   never wrapped. Discord cannot offer this because it holds the plaintext; this is the feature that makes Hive
   "better, not just different".

Honourable mentions (keep in the product's voice, not necessarily v1): **bot approvals** (bots must ask a person and
can never raise their own rights — genuinely ahead of Discord's bot model), **send later without the sender online**
(posted encrypted now, shown at the signed time by every client), and **notes-to-self with a second, deniable tier**
(encryption + hidden password + flashlight). If v1 keeps only three identity claims, they should be the three above.

---

## 6. Appendix A — the CORE-only v1, in one page

**Ship this:** encrypted channel messaging (send/receive/edit/delete/reply/reactions/formatting/mentions), presence
and typing, servers + channels + categories + rail, invite links with expiry/use-limit/revocation + protected-server
join flow, versioned server keys + write-token gate + kick/ban/rekey + real deletes + ownership transfer, roles +
permission overrides + per-channel keys + private channels, member list + basic profiles, encrypted attachments +
image viewer, pins/jump, unread markers + notification levels + desktop notifications, disappearing messages, device
identity + trimmed setup wizard, light/dark/system themes, mobile layout, flood brake/hardened DB, and the signed
replay/permission engine that all of it stands on.

**Explicitly not v1:** accounts/multi-device, DMs/friends/groups, threads, receipts/seen heads, view-once everything,
search/saved/inbox, previews/voice/GIFs/custom emoji, sending indicators beyond basic, all plugins + AI + MCP + bots,
all effects/custom themes/message styles, all config-heavy settings pages, notes, trusted managers, issue boards,
polls/checklists/dice/send-later/edit-history, role pickers/warnings/nicknames, folders/quick switcher/keybinds,
demo mode as a product story, and the Jira/Jira-style integrations.

**Technical guardrails for the fork:** keep `theme.js`'s fallback so old theme ids don't throw; keep small stubs for
`motion.in/out`, `withFeedback`, and the menu helpers even if their UI settings are cut; keep the long-message
inflate path; keep the keys/event kinds of *retired* features in a "ignore unknown kinds" path so old rows don't
break replay; do not remove the DB columns/tables of retired features in a v1 (only stop rendering them).

## 7. Appendix B — recommended removal order and gotchas

1. **Appearance/effects cluster first** (~6k lines + ~1.5k CSS): effect themes → message cards → bubbles/text style →
   channel/member list effects → custom themes/backgrounds → scrollbars → UI icons → composer drawer → settings search
   → grouped menus. Gotchas: `theme.js` resolve/normalise fallbacks, `icon()` call sites (~85 everywhere), `motion.*`
   stubs, and CSS variables other blocks rely on.
2. **Plugins/AI/MCP/bots second** (~3.6k app + ~8.6k external): remove the platform and the tools together; the AI
   helper/Pip/Dice/PiP features are external plugins and vanish cleanly. Gotchas: CSP entries in `index.html`,
   `hive-plugins` deploy step in `.github/workflows/pages.yml`, localStorage cleanup keys in `RESET_WIPE`.
3. **Accounts/DMs/notes/trusted third** (~3.4k app + ~1.2k SQL+notes): these are the v2 edition; removing O3/O4 makes
   M20–M23, P5, P6, P9 and R8 untenable, so cut them as one bundle. Gotcha: stripping accounts leaves the
   "this device only" identity path and `rekey`-free flows — verify joining/creating still works without a vault.
4. **Long-tail feature rows last** (polls, checklists, issues, send-later, edit history, warnings, role pickers,
   nicknames, folders, quick switcher, keybinds, sound/keywords, status modes): delete UI + event handling; keep
   unknown-kind tolerance in replay.
5. **Keep the SQL schema even where features go** — production databases may already contain rows; adding "cleanup"
   SQL is a separate (risky) data-deletion project, not a condensation.

## 8. Appendix C — evidence map (where each area lives in `app.js`)

Section map used for sizes (line ranges; see [source file](../../upstream-hive/app.js)):

`helpers 66–160` · `feedback 160–242` · `save bar 242–394` · `crypto 394–473` · `identity 473–701` ·
`transport 701–719` · `brake 719–954` · `state 954–971` · `emoji packs 971–1107` · `UI icons 1107–1299` ·
`accounts 1299–1633` · `trusted 1350–1633` · `vault/device identity 1633–2114` · `GIFs 2114–2523` ·
`server lifecycle 2523–2718` · `governance 2718–3072` · `role picker rules 3072–3153` · `rekey/claim 3390–3797` ·
`protected servers 3797–5087` · `welcome 5087–5167` · `role picker UI 5167–5407` · `server settings 5407–5668` ·
`channel settings 5668–5838` · `channel features/keys 5838–7365` · `warnings 7365–7619` · `AI modes 7619–7846` ·
`bot settings 7846–8497` · `bot approvals 8497–8728` · `profiles 8728–8792` · `private nicknames 8792–9194` ·
`incoming rows 9194–9465` · `settings logs 9465–9550` · `presence/typing 9572–9634` · `notifications 9634–9697` ·
`files 9697–9908` · `pins/read markers 9908–10059` · `sound/theme 10059–10234` · `mentions 10234–10296` ·
`rendering 10296–10396` · `sidebar 10396–10751` · `formatter 10751–10833` · `syntax highlight 10833–11285` ·
`member tabs/add/remove 11285–11453` · `navigation/dialogs/menus 11453–11983` · `reactions/emoji 11983–12746` ·
`message actions 12746–13044` · `channel notification types 13044–13127` · `threads 13127–13874` ·
`delivery/seen 13874–14567` · `prefs 14567–14729` · `status 14729–14917` · `keyword alerts 14917–14995` ·
`folders 14995–15227` · `quick switcher 15227–15324` · `shortcuts 15324–15475` · `appearance 15475–15735` ·
`user settings 15735–18049` (Appearance 16369–16621, Accessibility 16621–16654, Messages 16654–16786,
effects editor 16786–17232, message style 17232–17692, channel list fx 17692–17920, Notifications/Sounds/Status
17920–18023, Keybinds/lang 18023–18049) · `chat box settings 18049–18875` · `disappearing 18875–19252` ·
`send later 19252–19675` · `view-once mode 19675–19959` · `edit history 19959–20096` · `view-once attachments
20096–20296` · `messaging extras 20296–21596` · `voice messages 21596–21977` · `voice transcripts + side panels
21977–22700` · `friends/DMs 22702–23730` · `notes 23730–24656` · `wizard/guest 24656–24961` · `clear channel
24961–25151` · `encrypt open channel 25151–25352` · `custom emoji 25352–25601` · `plugins 25601–29189` ·
`file previews 29189–29434` · `AI provider 29434–29739` · `issue mode 29739–30034` · `issue board 30034–30344` ·
`dice 30344–30476` · `reset 30476–30696` · `install 30696–30762` · `boot 30762–31020` · `motion 31020–31538`.

Security/event-key greps used: `sendSealed`, `sendOptimistic`, `handleRowInner`, `react`, `rotateKey`, `learnKey`,
`wrapKey`, `hive_post`, `hive_invite`, `hive_channel_clear`, `authorize`, `applyGov`, `gateEvent`, `authHist`,
`ckRotate`, `ckAllowed`, `botWhy`, `botCfgWhy`, `channel-encrypt`, `role-self`, `bot-proposal`, `vm.expires_at`.
Feature greps: `voice`, `filePreview`, `checklist`, `pollTally`, `dice`, `issueOf`, `laterHold`, `viewonce`, `vo`,
`edithist`, `notesSend`, `inboxSend`, `grpInvite`, `dmDbBlock`, `cemoMsg`, `cuRun` (absent — plugin-side),
`plRpc`, `plGallery`, `srvBots`, `baPage`, `aiGenerate`, `setupWizard`, `installApp`, `resetNotice`.

## 9. Appendix D — documentation/code inconsistencies worth fixing in a v1

* README: 1,086 lines and still growing; a v1 README should be ~150 lines (how it works, setup, security model).
* README setup list references `setup-notes.sql` but does not include it as a numbered step; `setup-notes.sql` and
  `setup-trusted.sql` have no dated implementation report.
* Quoted figures of "81 dated feature docs" and "877-line README" are stale: **73 reports + index**, **1,086 lines**.
* app.js is 31,537 lines, not the 31,103 the docs cite (grew after the count was written).
* HANDOFF was written "as of 20 Nov" but its DB table includes 1 Dec additions — the handoff is doing two jobs
  (current state and history) and has drifted; a v1 should have a short `HANDOFF` and an `ARCHITECTURE` doc instead.
* The README's plugin/AI/bot sections are ~50% of the README and describe a separate `hive-plugins` repo that a v1
  fork can delete in one movement — the documentation weight is a warning sign about the product's centre of gravity.
