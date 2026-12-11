# Hive — governance model: permission bits, roles, @everyone, channel overrides, private channels, timeouts, replay

> **Map of** [`upstream-hive/app.js`](../../upstream-hive/app.js) (31,537 lines, 2,089,941 bytes) in the
> read-only reference clone (same clone as the other maps under `docs/map/`; `upstream-hive/` was **not**
> modified — read/grep/glob only, no state-changing git).
>
> **Scope:** the *authority layer*: the permission bitfield, role objects, `@everyone`, owner/Administrator
> semantics, channel permission overrides, private channels (View channel, minimum role, per-channel keys),
> member timeouts, the `authorize()` rule set with the "below your top role" rule, and — most important for
> a second implementation — the **replay ordering rule** (`applyEntry`, `authAt` snapshots, authorization
> as-of-row).
>
> **Companions:** [protocol.md](protocol.md) (row/event envelope, signing, DB), [crypto.md](crypto.md)
> (server keys, per-channel key wraps), [data-model.md](data-model.md), [state-sync.md](state-sync.md).
> Line references are `app.js:<line>` in this clone; functions are the stable anchors.
>
> Hive has **no server-side enforcement**. The database is a blind append-only row store; every client
> replays the signed settings log and decides locally. Two implementations that disagree about one event
> therefore disagree forever. Acceptance/ignore parity with the JS replay is the spec, not UX polish.

---

## 0. TL;DR

* Authority is a **21-bit bitfield** (`P`, `app.js:2768`). `P_ALL = (1<<21)-1` = 2,097,151.
  `@everyone` starts with `P_DEFAULT` = Send, Add reactions, Attach files, Create invite, View channels,
  Change nickname = **1,143,040** (`app.js:2779`, `2824`).
* Governance is an **append-only, signed settings log in row-id order**, replayed by
  `applyEntry` (`app.js:2965`). Each event is authorized **against the state immediately before it**
  (`authorize`, `app.js:2993`) and is never re-checked later; a refused event is counted in `g.ignoredList`
  and skipped. An event that arrives below the applied watermark forces a full `rebuildMeta` (`app.js:2955`).
* **Owner** and anyone whose role union contains **Administrator** get `P_ALL` (`app.js:2882`, `2886`).
  Everyone else gets `@everyone` ∪ held roles, then channel overrides, then a timeout check.
* The **"below your top role"** rule gates every change to roles, overrides, moderation targets and
  nickname scope. The owner has `topPos = Infinity` and bypasses it; a non-owner (Administrators
  included) may only touch roles/members **strictly below** their own highest role.
* **Private channel** = `VIEW_CHANNEL` denied to `@everyone` (a channel override) and/or a **minimum
  role** (`channel-settings.minRole`). On **protected** servers a private channel additionally gets its
  own versioned **channel key** wrapped to exactly the members who can see it (`chan-keys`).
* **Timeouts** are read-only enforcement: while `now < until`, `permsIn` returns only `VIEW_CHANNEL`
  (`app.js:2888`); the instant is judged at the row's `created_at`, so replay is deterministic.
* **`authAt(s, rowId)`** (`app.js:2907`) answers "what did authority look like just before this row?"
  from snapshots (`authSnap`, `app.js:2988`) pushed after every authority-changing event (`AUTH_KINDS`,
  `app.js:2816`). Every message/thread row is gated with that snapshot (`gateEvent`, `app.js:3648`).

---

## 1. Where the model lives

### 1.1 The governing comment block (read it in order)

| Lines | What |
|---|---|
| `2718-2767` | The block comment that *is* the model: ownership, roles, moderation, nicknames, channel overrides, rekey, protected-server key events, "messages are checked as of their row id" |
| `2768-2819` | `P` bits, `P_ALL`, `P_DEFAULT`, `PERM_INFO`, `META_NEED`, event-kind sets, `CLAIM_WAIT`, `RID_RE`, `LEGACY_AUTH` |
| `2821-2842` | `govDefaults()` — the whole governance state |
| `2844-2872` | `govInit`, `govAfterLoad`, `handleRow` (sets `s.evalAt`/`s.evalTs` so nested checks are as-of-row) |
| `2874-2940` | Permission evaluation: `permsIn`, `chanPerms`, `authAt`, `can`, `iCan`, `securedAt`, `isOwner`, `rolePos`, `topPos`, `rolesOf` |
| `2942-2991` | Settings-log plumbing: `metaArrived`, `rebuildMeta`, `applyEntry`, `authSnap` |
| `2993-3041` | **`authorize()`** |
| `3043-3069` | `checkMod` (kick/ban/unban/timeout/warn), `checkWelcome` |
| `3072-3152` | Role picker / self-assignable roles (`role-pick`, `role-self`) |
| `3154-3190` | `checkChan` (channel settings + overrides), `OW_BITS`, `OW_INFO`, `checkOverride`, `setChan`, `chanOf` |
| `3192-3289` | `checkNick`/`nickWhy`/`nickScope`, `checkRoles`, `normRole`, `normOrder`, `normRoleList` |
| `3292-3388` | `applyGov` (the state transition for every governance kind) |
| `3484-3581` | `describeMeta` (audit line, computed *before* the transition) |
| `3644-3700` | `gateEvent` (message/thread row gate) and edit/delete rights |
| `5838-6280` | Private channels: `canSee`, `chanPrivate`, minimum role, per-channel keys, Access tab |
| `6831-7012` | Roles UI — the source of the exact role payloads / `pv`, `pn` flags |
| `7317-7396` | Moderation flows, `TIMEOUTS`, warnings |
| `7653-7690` | AI-member/user-only-channel exceptions (`aiShut`), bot marks |
| `8020-8099` | Bot governance: `botGovWhy`, proposals (`bot-proposal*`) |

The rules in `3072-3152` are deliberately **pure `(g, actor, m)` functions**; the comment at
`app.js:3086` says `upstream-hive/mcp/hive-mcp.mjs` carries the same rules and `upstream-hive/mcp/test.mjs`
runs both. That MCP copy is the cheapest cross-check for a Rust port.

### 1.2 Governance state (`govDefaults`, `app.js:2821-2842`)

```js
seen: 0, v2: false, secured: false, securedAt: 0, owner: null, deleted: false,
roles: new Map([["everyone", { id: "everyone", name: "@everyone", color: null, perms: P_DEFAULT, hoist: false, mentionable: false }]]),
roleOrder: [], memberRoles: new Map(), bans: new Map(), roster: new Map(), profile: { desc: "" },
welcome: { on: false, rules: "", roles: [], since: 0 }, pick: [], pickSince: 0, nicks: new Map(),
timeouts: new Map(), warns: new Map(), chans: new Map(),
audit: [], ignored: 0, ignoredList: [], creatorBy: null, createdAt: null, moved: new Map(),
prot: null, epoch: 0, epochs: [], access: new Map(), maccess: new Map(), oFrom: new Map(),
invites: new Map(), admits: new Map(), reqDone: new Set(), approval: "auto",
ckeys: new Map(), ttlLog: [], clears: new Map(), clearLog: [], encLog: [],
botSelf: new Set(), botMark: new Map(), plugins: new Map(), botCfg: new Map(), props: new Map(),
```

Fields that matter to *authority*: `secured`, `owner`, `deleted`, `roles`, `roleOrder`, `memberRoles`,
`bans`, `timeouts`, `chans`, `moved`, plus `roster`/`welcome`/`pick` (self-assignable roles) and
`botSelf`/`botMark`/`botCfg` (AI-member exceptions; they are in the auth snapshots, see §10.3).
Everything else is feature state replayed by the same engine.

### 1.3 Two layers of server state

`applyEntry` dispatches to `applyGov` for `GOV_KINDS` (`app.js:2815`) and to `applyMeta`
(`app.js:2635`) otherwise. Channel **existence, names, order, categories** are `applyMeta` state
(`s.channels`, `s.chCat`, `s.orderPref`, ...), not `g` state — but `authorize` reads it: `checkChan`
starts with `if (typeof m.id !== "string" || !s.channels.has(m.id)) return "no such channel"`;
`applyMeta` also creates the matching `g.chans` entry (`app.js:2646`). A Rust replay must therefore
maintain both the channel tree and the governance state in the same pass, or channel-targeted
authorization will diverge. Note that `delete-channel` removes the channel from `s.channels` but does
**not** delete its `g.chans` entry (`app.js:2660-2668`); a stale entry is unreachable because
`checkChan` needs `s.channels`.

---

## 2. The permission bitfield

### 2.1 The constants, verbatim (`app.js:2768-2779`)

```js
const P = {
  ADMIN: 1 << 0, MANAGE_SERVER: 1 << 1, MANAGE_ROLES: 1 << 2, MANAGE_CHANNELS: 1 << 3, KICK: 1 << 4, BAN: 1 << 5,
  MANAGE_MESSAGES: 1 << 6, MENTION_EVERYONE: 1 << 7, CREATE_INVITE: 1 << 8, VIEW_AUDIT_LOG: 1 << 9,
  MANAGE_NICKNAMES: 1 << 10, MANAGE_THREADS: 1 << 11, SEND: 1 << 12, REACT: 1 << 13, ATTACH: 1 << 14, TIMEOUT: 1 << 15,
  VIEW_CHANNEL: 1 << 16, // see channels (private channels: see "channel features"); on for @everyone by default
  LONG_MESSAGES: 1 << 17, // messages up to LONG_MAX instead of MAX_LEN (see long messages)
  MANAGE_EMOJI: 1 << 18, // the server's custom emoji (see custom server emoji)
  MANAGE_PLUGINS: 1 << 19, // turn the server's plugins on and off, and what they may do (see plugins, "server plugins")
  CHANGE_NICKNAME: 1 << 20, // set and reset your own nickname; on for @everyone by default (see nicknames, checkNick)
};
const P_ALL = (1 << 21) - 1;
const P_DEFAULT = P.SEND | P.REACT | P.ATTACH | P.CREATE_INVITE | P.VIEW_CHANNEL | P.CHANGE_NICKNAME;
```

### 2.2 The labels, verbatim (`PERM_INFO`, `app.js:2780-2802`)

This array is the **UI/help order**, which is *not* bit order, and is the canonical wording of what each
bit allows. The settings dialog iterates it (`app.js:6888`).

```js
const PERM_INFO = [ // [bit, name, what it allows]; the settings dialog lists them in this order
  ["ADMIN", "Administrator", "Every permission below. Only the owner can transfer or delete the server."],
  ["MANAGE_SERVER", "Manage server", "Rename the server, change its description and settings."],
  ["MANAGE_ROLES", "Manage roles", "Create, edit, order and hand out roles below their own top role."],
  ["MANAGE_CHANNELS", "Manage channels", "Create, rename, move and delete channels and categories."],
  ["MANAGE_EMOJI", "Manage emoji", "Upload, rename and delete the server's custom emoji."],
  ["MANAGE_PLUGINS", "Manage plugins", "Turn plugins on and off for everyone in the server, and choose what they may do. Each member can still turn one off for themselves."],
  ["MANAGE_MESSAGES", "Manage messages", "Delete other people's messages, pin messages."],
  ["MANAGE_THREADS", "Manage threads", "Rename, close and reopen anyone's threads, post in closed ones."],
  ["MENTION_EVERYONE", "Mention @everyone", "@everyone, @here and every role actually ping people."],
  ["VIEW_AUDIT_LOG", "View audit log", "See who changed what."],
  ["CREATE_INVITE", "Create invite", "Copy the invite link."],
  ["VIEW_CHANNEL", "View channels", "See channels and read them, unless a channel's own permissions say otherwise. Off for @everyone: every channel is opt-in."],
  ["SEND", "Send messages", "Post in channels and start threads."],
  ["REACT", "Add reactions", "React to messages."],
  ["ATTACH", "Attach files", "Send images and files."],
  ["LONG_MESSAGES", "Send long messages", "Messages up to 10,000 characters instead of 2,000. Older versions of Hive can't read the longest ones."],
  ["KICK", "Kick members", "Remove members below their own top role (they can come back with the invite link)."],
  ["BAN", "Ban members", "Ban and unban members below their own top role: what they send afterwards is hidden, and they can't rejoin."],
  ["TIMEOUT", "Timeout members", "Stop members below their own top role from chatting, reacting and starting threads for a while."],
  ["CHANGE_NICKNAME", "Change nickname", "Set and reset their own nickname in this server. On for @everyone unless you turn it off."],
  ["MANAGE_NICKNAMES", "Manage nicknames", "Change and reset other members' nicknames below their own top role (the two options below can widen that). Only the owner changes the owner's nickname."],
];
```

> **Stale help text:** the `VIEW_CHANNEL` blurb says "Off for @everyone: every channel is opt-in", but
> the code default is **on** (`P_DEFAULT` includes it, `app.js:2779`; comment at `2772` says "on for
> @everyone by default"). Follow the code. Likewise the pre-owner comment at `app.js:3010` ("like the
> other channel settings of a server nobody owns") is stale: only the `ttl` and `aiHelper` variants of
> `channel-settings` are allowed before a claim; see §9.3.

### 2.3 Bit table (all 21 bits, derived from 2.1 + 2.2)

| Bit | Mask (hex) | Mask (dec) | Constant | Name shown to users | Meaning (verbatim from `PERM_INFO`) |
|---:|---:|---:|---|---|---|
| 0 | `0x1` | 1 | `ADMIN` | Administrator | Every permission below. Only the owner can transfer or delete the server. |
| 1 | `0x2` | 2 | `MANAGE_SERVER` | Manage server | Rename the server, change its description and settings. |
| 2 | `0x4` | 4 | `MANAGE_ROLES` | Manage roles | Create, edit, order and hand out roles below their own top role. |
| 3 | `0x8` | 8 | `MANAGE_CHANNELS` | Manage channels | Create, rename, move and delete channels and categories. |
| 4 | `0x10` | 16 | `KICK` | Kick members | Remove members below their own top role (they can come back with the invite link). |
| 5 | `0x20` | 32 | `BAN` | Ban members | Ban and unban members below their own top role: what they send afterwards is hidden, and they can't rejoin. |
| 6 | `0x40` | 64 | `MANAGE_MESSAGES` | Manage messages | Delete other people's messages, pin messages. |
| 7 | `0x80` | 128 | `MENTION_EVERYONE` | Mention @everyone | @everyone, @here and every role actually ping people. |
| 8 | `0x100` | 256 | `CREATE_INVITE` | Create invite | Copy the invite link. |
| 9 | `0x200` | 512 | `VIEW_AUDIT_LOG` | View audit log | See who changed what. |
| 10 | `0x400` | 1,024 | `MANAGE_NICKNAMES` | Manage nicknames | Change and reset other members' nicknames below their own top role (the two options below can widen that). Only the owner changes the owner's nickname. |
| 11 | `0x800` | 2,048 | `MANAGE_THREADS` | Manage threads | Rename, close and reopen anyone's threads, post in closed ones. |
| 12 | `0x1000` | 4,096 | `SEND` | Send messages | Post in channels and start threads. |
| 13 | `0x2000` | 8,192 | `REACT` | Add reactions | React to messages. |
| 14 | `0x4000` | 16,384 | `ATTACH` | Attach files | Send images and files. |
| 15 | `0x8000` | 32,768 | `TIMEOUT` | Timeout members | Stop members below their own top role from chatting, reacting and starting threads for a while. |
| 16 | `0x10000` | 65,536 | `VIEW_CHANNEL` | View channels | See channels and read them, unless a channel's own permissions say otherwise. |
| 17 | `0x20000` | 131,072 | `LONG_MESSAGES` | Send long messages | Messages up to 10,000 characters instead of 2,000. |
| 18 | `0x40000` | 262,144 | `MANAGE_EMOJI` | Manage emoji | Upload, rename and delete the server's custom emoji. |
| 19 | `0x80000` | 524,288 | `MANAGE_PLUGINS` | Manage plugins | Turn plugins on and off for everyone in the server, and choose what they may do. |
| 20 | `0x100000` | 1,048,576 | `CHANGE_NICKNAME` | Change nickname | Set and reset their own nickname in this server. |

Masks used elsewhere (all subsets of `P_ALL`):

| Name | Definition | Value | Where |
|---|---|---|---|
| `P_ALL` | `(1<<21)-1` | 2,097,151 | mask in `normRole` (`app.js:3274`), `permsIn` returns it for owner/Administrator/legacy |
| `P_DEFAULT` | Send\|React\|Attach\|Create invite\|View channel\|Change nickname | 1,143,040 | `@everyone` default (`app.js:2779`, `2824`) |
| `OW_BITS` | View channel\|Send\|React\|Attach\|Manage messages\|Manage threads | 96,320 | the only bits a **channel override** may carry (`app.js:3174`) |
| `SELF_SAFE` | same bits as `P_DEFAULT` | 1,143,040 | what a **self-assignable role** may carry (`app.js:3060`) |
| `WARN_PERMS` | Kick\|Ban\|Timeout | 32,816 | any of the three may warn (`app.js:3045`) |
| `MOD_PERMS` | Kick\|Ban\|Manage server | 50 | may rotate the protected server key (`app.js:3839`) |
| `MSG_MOD` | `MOD_PERMS`\|Manage messages | 114 | gets the manage token (`app.js:3840`) |
| `META_NEED` | per metadata event kind, see verbatim below | — | default authority for plain settings events |
| `MOD_NEED` | kick→Kick, ban/unban→Ban, timeout→Timeout, warn/unwarn→`WARN_PERMS` | — | `app.js:3046` |

```js
// app.js:2804-2809 — which permission each settings event needs (unknown kinds: MANAGE_SERVER)
const META_NEED = {
  server: P.MANAGE_SERVER, "rename-server": P.MANAGE_SERVER, "server-profile": P.MANAGE_SERVER, "server-setting": P.MANAGE_SERVER,
  channel: P.MANAGE_CHANNELS, "rename-channel": P.MANAGE_CHANNELS, topic: P.MANAGE_CHANNELS, "delete-channel": P.MANAGE_CHANNELS,
  order: P.MANAGE_CHANNELS, category: P.MANAGE_CHANNELS, "rename-category": P.MANAGE_CHANNELS, "delete-category": P.MANAGE_CHANNELS,
  "category-order": P.MANAGE_CHANNELS, "channel-category": P.MANAGE_CHANNELS, "channel-mode": P.MANAGE_CHANNELS,
};
```

### 2.4 Event-kind sets (`app.js:2810-2819`)

```js
const SELF_KINDS = new Set(["member", "profile", "leave"]);
const MOD_KINDS = new Set(["kick", "ban", "unban", "timeout", "warn", "unwarn", "welcome", "self-roles"]); // (warn, unwarn: warnings)
const CHAN_KINDS = new Set(["channel-settings", "channel-perms"]);
const LOCKED_KINDS = new Set(["owner", "delete-server", "role", "role-delete", "role-order", "member-roles", ...MOD_KINDS, ...CHAN_KINDS,
  "protect", "keys", "invite", "invite-revoke", "join-deny", "chan-keys", "bot-mark", "channel-encrypt", "bot-config", "role-pick", "role-self", "bot-proposal", "bot-proposal-done"]); // need an owner first
const GOV_KINDS = new Set(["genesis", "claim", "server-profile", "nick", "rekey", "channel-clear", "emoji", "emoji-delete", "server-plugin", ...SELF_KINDS, ...LOCKED_KINDS]); // applyGov; the rest applyMeta
const AUTH_KINDS = new Set(["genesis", "claim", "owner", "role", "role-delete", "role-order", "member-roles", "rekey", "ban", "unban", "timeout", "self-roles", "role-self", "channel", ...CHAN_KINDS, "protect", "bot-mark", "channel-encrypt", "bot-config"]); // change who may do what
const CLAIM_WAIT = 14 * 86400e3; // others than the creator may claim a legacy server after this long
const RID_RE = /^[A-Za-z0-9_-]{6,24}$/;
const LEGACY_AUTH = { secured: false };
```

Cross-check: `app.js:2810` defines `SELF_KINDS`; `app.js:2816` is the snapshot trigger set; `app.js:2818`
is the role-id grammar (`RID_RE`). `UID_RE = /^[A-Za-z0-9_-]{22}$/` is at `app.js:486`. `NICK_MAX = 32`
at `app.js:8791`. `MAX_LEN = 2000`, `LONG_MAX = 10000` at `app.js:44-45`. (Comments in the block above
are shortened for width; set membership, not comment text, is the contract.)

---

## 3. Roles

### 3.1 Stored role object

`g.roles: Map<rid, Role>`; `@everyone` is the implicit entry whose key is the literal string
`"everyone"` (`app.js:2824`). Stored shape after `normRole` (`app.js:3265-3285`) for a normal role:

```js
{ id, name, color, perms, hoist, mentionable, nickSame, nickHigher }
```

`@everyone` is forced to `{ id:"everyone", name:"@everyone", color:null, hoist:false, mentionable:false,
perms, nickSame, nickHigher }` (`app.js:3279`). It is **not** in `g.roleOrder`. The seed entry in
`govDefaults` omits `nickSame`/`nickHigher`; an absent flag reads as `false` (all uses are truthiness).

* `name`: `clean(m.name, 40)` with leading `@`s stripped, fallback `"new role"` (`app.js:3281`).
  `clean(s,max)` = collapse whitespace, trim, `slice(0,max)` (`app.js:133`).
* `color`: `"#rrggbb"` lowercased, else `null` (`app.js:3282`).
* `perms`: integer, **masked with `P_ALL`** (`app.js:3274`).
* `hoist`, `mentionable`: strict `m.x === true`.
* `nickSame`, `nickHigher`: booleans, but only meaningful (and only preserved) while the role's `perms`
  contains `MANAGE_NICKNAMES` or `ADMIN` (`app.js:3277-3278`).

`Role.nickSame` / `Role.nickHigher` widen "Manage nicknames": a role holder may normally rename only
members *below* their top role; a role with `nickSame` may rename members at the same top role, and a
role with `nickHigher` members above them (`nickWhy`, `app.js:3202`).

### 3.2 Position / rank model

* `g.roleOrder: [rid, …]`, **top first**. New roles are appended to the end, i.e. "start at the bottom,
  just above @everyone" (`applyGov` case `"role"`, `app.js:3354-3358`).
* `rolePos(a, rid)` (`app.js:2920`): `"everyone"` → `0`; otherwise `roleOrder.length - index`;
  an id not in `roleOrder` (deleted/stale) → `-1`.
* `topPos(a, uid)` (`app.js:2925`): `a.owner === uid` → `Infinity`; else max `rolePos` over
  `memberRoles.get(uid)`, default `0` (a member with no roles has top `0`, the same rank as `@everyone`).
* `rolesOf(a, uid)` (`app.js:2931`): the member's roles in `roleOrder` order (top first).
* `normRoleList(g, list)` (`app.js:3291`): unique, strings only, drop `"everyone"`, drop roles that do
  not exist, keep at most **50**.
* `normOrder(g, ids)` (`app.js:3286`): take the requested order, keep only existing role ids, de-dupe,
  then append any existing role missing from the list (so an order event can never drop a role).
* Limits: at most **250** roles (`checkRoles`, `app.js:3235`); member role lists at most 50.
* A member's **top role** decides whether they are "below" someone; equal top roles are **not** below.

### 3.3 Wire payloads

All settings events are sent by `sendMeta` (`app.js:2627`), which adds `by` (legacy per-server id) and
`n` (display name) before signing; `signEvent` (`app.js:557`) adds `s` (uid), `v:2`, `nc`, `ts`, `pk`,
`sig`. `authorize` sees the decrypted object including those envelope fields and keys only on the
fields below. Unknown extra fields are **ignored**, not rejected.

| Event | Exact payload | Notes |
|---|---|---|
| create/update role | `{k:"role", rid, name?, color:"#rrggbb"\|null?, perms:int, hoist?:bool, mentionable?:bool, pv:1, pn:1, nickSame?:bool, nickHigher?:bool}` | from `saveRole` (`app.js:6961-6968`) / `createRoleFlow` (`app.js:6948-6954`, sends `color:null, perms:0, pv:1, pn:1`). For `rid:"everyone"` the app omits `name/color/hoist/mentionable`; `normRole` forces them. `rid` must match `RID_RE` unless `"everyone"` (`checkRoles`, `app.js:3231`). |
| delete role | `{k:"role-delete", rid}` | must exist, not `"everyone"`, rank below actor (`app.js:3240`). |
| reorder roles | `{k:"role-order", ids:[rid, top first]}` | normalized by `normOrder`; non-owner may not move their top role or anything above it (`app.js:3241-3248`). |
| set a member's roles | `{k:"member-roles", uid, roles:[rid]}` | the member's **full** role list; normalized by `normRoleList`. Non-owner: target must be self or strictly below; cannot touch the owner; every added/removed role must be below actor and added roles' perms ⊆ actor's perms; same for nickname scopes (`app.js:3249-3262`). |

**`pv` and `pn` are cross-version compatibility flags** (`normRole`, `app.js:3265-3285`):

* `pv: 1` means "this sender knows `VIEW_CHANNEL` (bit 16)". Without it the old role's bit 16 is kept
  (`@everyone`: on), so an older app saving a role can neither hide nor show channels.
* `pn: 1` means "this sender knows `CHANGE_NICKNAME` (bit 20) and the nickname scopes". Without it the
  old bit 20 (`@everyone`: on) and the old `nickSame`/`nickHigher` are kept.
* Both flags only take effect with an integer `perms`.
* `nickSame`/`nickHigher` are re-derived as `nm && …` where `nm = perms & (MANAGE_NICKNAMES|ADMIN)`;
  a role that loses both permissions loses its scopes.

Verbatim (`app.js:3265-3285`):

```js
function normRole(rid, m, old) {
  // View channels (bit 16) is newer than roles: an event without pv: 1 (older apps) keeps what the role had
  // (@everyone: on), so an older app saving a role can neither hide nor show channels
  const base = old ? old.perms : rid === "everyone" ? P_DEFAULT : 0;
  const keepView = base & P.VIEW_CHANNEL;
  const viewed = m.pv === 1 && Number.isInteger(m.perms);
  // Change nickname (bit 20) and the nickname scopes are newer still: likewise, without pn: 1 the role keeps its
  // bit 20 (@everyone: on) and its nickSame / nickHigher, so older apps saving a role change neither
  const named = m.pn === 1 && Number.isInteger(m.perms);
  const perms = ((Number.isInteger(m.perms) ? m.perms : old ? old.perms : 0) & P_ALL & ~(viewed ? 0 : P.VIEW_CHANNEL) & ~(named ? 0 : P.CHANGE_NICKNAME))
    | (viewed ? 0 : keepView) | (named ? 0 : base & P.CHANGE_NICKNAME);
  // the scopes only mean something on a role with Manage nicknames or Administrator: without either they're off
  const nm = !!(perms & (P.MANAGE_NICKNAMES | P.ADMIN));
  const nickSame = nm && (named ? m.nickSame === true : !!(old && old.nickSame)), nickHigher = nm && (named ? m.nickHigher === true : !!(old && old.nickHigher));
  if (rid === "everyone") return { id: "everyone", name: "@everyone", color: null, perms, hoist: false, mentionable: false, nickSame, nickHigher };
  return {
    id: rid, name: clean(m.name, 40).replace(/^@+/, "") || "new role",
    color: typeof m.color === "string" && /^#[0-9a-f]{6}$/i.test(m.color) ? m.color.toLowerCase() : null,
    perms, hoist: m.hoist === true, mentionable: m.mentionable === true, nickSame, nickHigher,
  };
}
```

### 3.4 Self-assignable roles / role picker (permission-adjacent)

Two mechanisms share the "safe role" predicate:

* **Role picker (current):** `{k:"role-pick", groups:[{id, name, one:bool, roles:[rid]}]}` — replaces the
  whole list (`app.js:3074`, `3105-3125`). Limits: `RP_GROUPS = 10`, `RP_ROLES = 25` per group,
  group id `/^[A-Za-z0-9_-]{4,24}$/`, not `"welcome"`, each role in at most one group. Requires
  **Manage roles**; every role must be pick-safe; unless the sender is the owner, a role that **joins or
  leaves** the list must be below the sender's top role. Members then send their own
  `{k:"role-self", add:[rid], rm:[rid]}` (signed, not DM; `rsWhy`, `app.js:3126-3141`): must be in the
  roster (not left), **not timed out at that row**, ≤25 each, roles pickable **at that row**, at most one
  role per `one:true` group. `rsApply` (`app.js:3143`) removes the other pick-safe roles of a pick-one
  group when one is added.
* **Welcome-screen list (legacy):** `{k:"welcome", on, rules, roles:[rid]}` with `welcome.roles`;
  members send `{k:"self-roles", roles}` (`app.js:3027`, `3321-3326`). While the welcome screen is on,
  its roles that are not in a picker group behave as one extra "pick any" group `id:"welcome"`
  (`rpGroups`, `app.js:3095-3102`).

Pick-safety (`rpSafe`, `app.js:3088-3093`): a role is self-assignable only if it exists, is not
`"everyone"`, `(perms & ~SELF_SAFE) === 0`, and none of its channel overrides allows a bit outside
`SELF_SAFE`. A role that gains such a permission later stops being pickable (`rsWhy` refuses), though a
group may still list it. `SELF_SAFE` = Send|React|Attach|Create invite|View channel|Change nickname
(`app.js:3060`) — the same bits as `@everyone`'s default.

Welcome-screen validation (`checkWelcome`, `app.js:3062`): requires **Manage server**; `on` boolean,
`rules` string or absent, `roles` array ≤25; each role exists, isn't `"everyone"`, is pick-safe, and
(non-owner) is below the sender's top role.

---

## 4. `@everyone`

* It is the implicit role with id `"everyone"`, always present (`govDefaults`, `app.js:2824`), **position
  0** (below every real role; `rolePos` returns 0 for it, `app.js:2921`).
* It is **not** in `roleOrder`, cannot be deleted (`checkRoles` returns "can't delete that role",
  `app.js:3240`), cannot be assigned (`normRoleList` drops it, `app.js:3291`), cannot be self-assigned
  (`rpSafe` rejects it; `role-pick` rejects `rid === "everyone"`, `app.js:3114`), and cannot be renamed or
  recolored: `normRole` forces `name:"@everyone", color:null, hoist:false, mentionable:false`
  (`app.js:3279`). The role editor hides those fields for it (`app.js:6869-6885`).
* Its default permission set is `P_DEFAULT` = Send, React, Attach, Create invite, **View channel**,
  Change nickname. Every member's effective union starts from it (`permsIn`, `app.js:2884`).
* Its permissions are edited with an ordinary `{k:"role", rid:"everyone", perms, pv:1, pn:1,
  nickSame?, nickHigher?}` event from `saveRole` (`app.js:6965`). Because `rolePos("everyone") = 0`,
  editing it requires a top role ≥ 1 for non-owners: `canEditRole` is
  `isOwner || rolePos(rid) < topPos(me)` (`app.js:6832`), so a member with **no** roles cannot edit
  `@everyone`; anyone who holds at least one role and has Manage roles can. The same `below()` test in
  `checkRoles` (`app.js:3229`, `3233`) enforces it in the replay.
* It is a legal target of a channel override: `{k:"channel-perms", t:"r", tid:"everyone", a, d}`.
* Two of its bits were added later and are guarded by `pv`/`pn` on role events (§3.3): without those
  flags an older app cannot clear `VIEW_CHANNEL` or `CHANGE_NICKNAME` from `@everyone`.
* A role (including `@everyone`) never **denies** server-wide: `permsIn` ORs role permission sets
  together, so View channel can be granted but not removed by a role. Only channel overrides deny.

---

## 5. Owner and Administrator semantics

### 5.1 Ownership states

| State | How reached | Meaning |
|---|---|---|
| **Legacy/unsecured** (`g.secured === false`) | no genesis, no claim | old rules: "anyone may change anything" (signed for `claim`/self events); `permsIn` returns `P_ALL` for everyone (`app.js:2878`); unsigned messages still count; roles are refused ("nobody owns the server yet") |
| **v2 server** | first settings row is a signed `{k:"genesis", name}`; `applyGov` sets `v2 = secured = true; owner = signer; securedAt = row id` (`app.js:3295-3298`) | unsigned settings events and unsigned messages are ignored from then on |
| **Legacy server, claimed** | a signed `{k:"claim"}` in an unsecured server (`applyGov`, `app.js:3299`) | the earliest accepted claim wins; later claims are refused "the server already has an owner" (`app.js:3018`). Unsigned events stop counting. |

The owning uid is `g.owner`; `isOwner(s, uid = s.me) = !!s.g && s.g.secured && s.g.owner === uid`
(`app.js:2919`). The claim **UI** additionally allows only the creator or anyone after `CLAIM_WAIT`
= 14 days (`claimable`, `isCreator`, `claimOpensAt`, `mayClaim`, `app.js:3709-3712`), using
`g.creatorBy`/`g.createdAt`; the **replay does not**: any signed claim in an unsecured server is
accepted, earliest wins. Do not "fix" that in a port unless you accept permanent divergence — the
server's log is the truth.

`genesis` is only accepted as the **first applied event**: `authorize` returns
`"genesis that isn't the first event"` unless `g.seen === 1` (`app.js:2999`); `g.seen` is incremented
for every event, including ignored ones, at the top of `applyEntry`. A log whose first row is not the
genesis can therefore never gain an owner.

Ownership transfer: `{k:"owner", uid}` — signed by the current owner, `uid` matching `UID_RE`,
`uid !== g.owner` (`app.js:3024`); `applyGov` sets `g.owner = m.uid` (and computes `g.exOwner` for
protected-server token bookkeeping, `app.js:3302`). Deletion: `{k:"delete-server"}`, owner only
(`app.js:3025`); honest clients then drop the server (`g.deleted`, `app.js:2995`).

### 5.2 What the owner alone may do

* transfer ownership (`owner`) and delete the server (`delete-server`);
* protect the server / change its key (`protect`, `keys` rotations — see crypto.md; `protWhy`
  `app.js:4021`);
* change the **owner's** nickname (`nickWhy`, `app.js:3206`) and the owner's roles
  (`member-roles`, `app.js:3252`);
* never be the target of kick/ban/timeout/warn (`checkMod`, `app.js:3053`) and can't be self-targeted;
* bypass every hierarchy/bit-grant restriction in `checkRoles`, `checkOverride`, `chanExtraWhy`,
  `checkWelcome`, `rpWhy` (`actor === g.owner` early returns).

`permsIn` gives the owner `P_ALL` before bans/timeouts/overrides are even considered
(`app.js:2877-2891`); the exception is the AI/user-only-channel check, which runs first
(`aiShut`, `app.js:2881`). `topPos(owner) = Infinity`.

### 5.3 Administrator

`ADMIN` is just a bit with one special rule: after the member's server-wide union is computed,
`if (p & P.ADMIN) return P_ALL;` (`app.js:2886`). Consequences:

* An Administrator has **all 21 bits** in every channel, bypassing channel overrides and minimum role
  (the early return happens *before* `chanPerms`).
* An Administrator is **not** the owner: cannot transfer/delete the server, cannot change the owner's
  nickname or roles, and — crucially — is still bound by the **hierarchy** when acting as the actor:
  `checkRoles`, `checkOverride`, `checkMod`, `checkWelcome`, `rpWhy`, `memberRoleWhy` compare
  `topPos(actor)` and block at-or-above the actor's own top role regardless of `ADMIN`.
* `ADMIN` alone does not widen nickname scope: `nickScope` only ORs `nickSame`/`nickHigher` flags from
  roles that carry `MANAGE_NICKNAMES` or `ADMIN` (`app.js:3215-3223`), and `nickWhy` says explicitly
  "Administrator alone doesn't widen it" (`app.js:3201`).
* The role-editor UI disables a permission checkbox unless the editor has that bit already
  (`grantable = editable && (owner || (mine & bit) || (d.perms & bit))`, `app.js:6890`) — but an
  Administrator's `mine` is `P_ALL`, so they can tick everything; the hierarchy (which role they edit)
  is still enforced by `canEditRole`.

### 5.4 Known owner/Administrator vs timeout inconsistency

`permsIn` returns `P_ALL` for the owner (before the timeout lookup) and for Administrators (**before**
`chanPerms` and before the timeout lookup), so a timed-out owner/Administrator keeps full permissions in
the security model. The local composer still blocks them (`composerBlock` checks `myTimeout(s)` first,
`app.js:3746-3751`), so an honest client won't send; other clients' `gateEvent` would accept the row.
This is an upstream inconsistency, not a deliberate privilege: mirror it for interop, or document a
deliberate divergence. Note a **ban** and a rekey-moved key are checked *before* the owner/ADMIN
early returns (`moved` at `2880`, `bans` at `2883`); in practice the rules prevent banning the owner.

---

## 6. Channel permission overrides

### 6.1 Storage

`g.chans: Map<channelId, entry>`; every channel created by `applyMeta` gets an entry
(`app.js:2646`). Entry defaults (`setChan`, `app.js:3189`):

```js
{ slow: 0, ann: false, ttl: 0, ow: { r: new Map(), m: new Map() }, ...other channel-feature fields }
```

`ow.r: Map<rid, [allow, deny]>` (role overrides, key may be `"everyone"`);
`ow.m: Map<uid, [allow, deny]>` (member overrides). `setChan` **replaces** the entry, it never mutates
one in place, because `authHist` snapshots share the objects (`app.js:3188` comment). The same rule
applies to `[a,d]` tuples and role objects: records in a snapshot are immutable.

### 6.2 Payload and validation

```js
{ k: "channel-perms", id: channelId, t: "r" | "m", tid: rid | uid, a: allowBits, d: denyBits }
```

* `t:"r"`: `tid` must be `"everyone"` or an existing role; `t:"m"`: `tid` matching `UID_RE`
  (`checkOverride`, `app.js:3177-3187`).
* `a` and `d` must be **integers**, subsets of `OW_BITS`, and disjoint: `((a|d) & ~OW_BITS)` or
  `(a & d)` → `"bad permissions"` (`app.js:3180`).
* `a = d = 0` **removes** the override (`applyGov` case `"channel-perms"`, `app.js:3329-3334`).
* Authority: the channel must exist (`checkChan`, `app.js:3164`) and the actor needs
  **Manage channels in that channel** (channel-aware `permsIn`, which means View channel there too —
  `chanMgrPerms`, `app.js:3159-3165`); then, unless owner:
  * the set bits must be bits the actor has **server-wide**: `(a|d) & ~permsIn(g, actor)` →
    `"can't set permissions they don't have"` (`app.js:3182`);
  * a role target other than `"everyone"` must be **below** the actor's top role;
  * a member target must be the actor themselves or strictly below, and never the owner.
* Only owner/Administrators can be targets implicitly? No: member target `m.tid === g.owner` is refused
  even for non-owner admins (`app.js:3185`).
* Overrides cannot carry any bit outside `OW_BITS` — notably they can never grant/deny
  `ADMIN`, `MANAGE_*`, `KICK`, `BAN`, `TIMEOUT`, `MENTION_EVERYONE`, `LONG_MESSAGES`, etc.

`OW_BITS` and the UI labels, verbatim (`app.js:3174-3176`):

```js
const OW_BITS = P.VIEW_CHANNEL | P.SEND | P.REACT | P.ATTACH | P.MANAGE_MESSAGES | P.MANAGE_THREADS;
const OW_INFO = [[P.VIEW_CHANNEL, "View channel", "See the channel and its threads. Deny it for @everyone to make the channel private."], [P.SEND, "Send messages", "Post in the channel and start threads."], [P.REACT, "Add reactions", ""], [P.ATTACH, "Attach files", ""],
  [P.MANAGE_MESSAGES, "Manage messages", "Delete others' messages, pin."], [P.MANAGE_THREADS, "Manage threads", "Rename, close and reopen threads."]];
```

### 6.3 Application order (`chanPerms`, `app.js:2893-2906`)

Verbatim — this is the exact algorithm to port:

```js
function chanPerms(a, uid, ch, p) {
  const c = a.chans && a.chans.get(ch);
  if (!c) return p;
  if (c.ann && !(p & (P.MANAGE_SERVER | P.MANAGE_CHANNELS))) p &= ~P.SEND; // announcement: only managers post (unless an override allows)
  const ev = c.ow.r.get("everyone");
  if (ev) p = (p & ~ev[1]) | ev[0];
  let A = 0, D = 0;
  for (const rid of a.memberRoles.get(uid) || []) { const o = c.ow.r.get(rid); if (o) { A |= o[0]; D |= o[1]; } }
  p = (p & ~D) | A;
  const mo = c.ow.m.get(uid);
  if (mo) p = (p & ~mo[1]) | mo[0];
  if (c.minRole && topPos(a, uid) < (a.roles.has(c.minRole) ? rolePos(a, c.minRole) : Infinity)) p &= ~P.VIEW_CHANNEL; // minimum role (deleted role: nobody)
  return p & P.VIEW_CHANNEL ? p : 0; // can't see it: nothing else in it either
}
```

Order, restated: **(1)** announcement channels strip Send for anyone without Manage server/channels;
**(2)** `@everyone` override; **(3)** all the member's role overrides combined — deny union first, then
allow union (allows win over denies); **(4)** the member's own override last (fully authoritative);
**(5)** minimum role may clear View; **(6)** if View is off, **all** permissions in the channel become 0.
Because `permsIn` returns `P_ALL` early for owner and Administrators, steps 2-6 do not apply to them.
Unknown channel (`a.chans` has no entry) → server-wide permissions unchanged.

### 6.4 Consent/authority for channel settings

`checkChan` (`app.js:3163-3173`): channel must exist in `s.channels`; then Manage channels **in the
channel** (`chanMgrPerms`; for an AI member in a user-only channel it judges by server-wide perms "as
if the channel weren't user only" so a bot cannot gain the key/messages through channel management —
`app.js:3155-3161`). For `channel-settings`: `slow` must be in `SLOW_STEPS` (`app.js:3154`), `ann` a
boolean, `ttl` valid, then `chanExtraWhy` (`app.js:5888`) validates all optional channel-feature fields
(including `minRole`). For `channel-perms` it delegates to `checkOverride`.

---

## 7. Private channels

### 7.1 Definition

A channel is **private** when a member without roles (and no own override) cannot see it
(`chanPrivate`, `app.js:5876-5883`): either `@everyone`'s effective View is off (default bit cleared by
an `@everyone` channel override), **or** a `minRole` is set. There is no separate "private" flag. See
the block comment at `app.js:5838-5868`.

`canSee(s, chId, uid = s.me)` (`app.js:5871-5874`): legacy server → `true`; else
`!!(permsIn(s.g, uid, chId, Date.now()) & P.VIEW_CHANNEL)`.

Not seeing a channel means **no permissions at all in it** (`chanPerms` last line), and clients drop:
sidebar entries, quick switcher hits, search results, inbox rows, unread counts, notifications, links
("you don't have access"), the channel's rows (`gateEvent` returns `null` when View is missing,
`app.js:3663`), and — on protected servers — the channel key (below).

### 7.2 Hiding by permissions (the only mechanism on unprotected servers)

The standard way is an `@everyone` override denying View plus role/member overrides allowing it:

* The **Access tab** (`chAccessTab`, `app.js:6180`) builds these: tick "Private channel" → deny View
  for `@everyone`; tick roles → allow View for those roles; allow View for the actor themselves if none
  of their roles is ticked, so making a channel private can't lock the actor out.
* `saveAccess` (`app.js:6255-6279`) sends the role `channel-perms` events **first**, then the actor's own
  member override if needed, then `@everyone`'s, and only then the `minRole` `channel-settings`. A
  refusal stops the sequence and reports the reason.
* On an **unprotected** server this is honesty-only: everyone with the invite link has the server key
  and could read every row. The UI says so: "Hidden, not secret … Protect the server to make private
  channels truly private" (`app.js:6213-6215`).

### 7.3 Minimum role

`{k:"channel-settings", id, minRole: rid | null}` (field added by `chanExtraWhy`/`chanExtraPatch`,
`app.js:5888-5928`).

* Validation: `minRole` must be `null` or an existing role id that is **not** `"everyone"`;
  non-owner actors may not set a minimum role **above** their own top role
  (`rolePos(minRole) > topPos(actor)` → "minimum role is above theirs", `app.js:5890-5891`).
* Effect (in `chanPerms`): a member whose `topPos` is below `rolePos(minRole)` loses `VIEW_CHANNEL`
  regardless of overrides. A **deleted** minimum role means `rolePos → Infinity`, so it hides the
  channel from everyone except those with `topPos = Infinity` (the owner) — Administrators are exempt
  through the `P_ALL` early return.
* The Access tab renders it as "Minimum role: X and above", with options the actor may set
  (`app.js:6195-6197`), and the audit line is "only R and above can see it"
  (`chanExtraDesc`, `app.js:5932`).

### 7.4 Per-channel keys (protected servers only) — `chan-keys`

On a **protected** server (`g.prot`, see `protect`), a channel that some member cannot see gets its own
random, versioned AES key wrapped (ECDH, like the server key) to exactly the members who can see it.
Full crypto/wrap details: [crypto.md](crypto.md). Governance-relevant facts:

**Event** (`app.js:5851-5860`), sealed with the **current server key** (never the `kx` "x" layer):

```js
{ k: "chan-keys", id: channelId, cv: version, kid, epk, w: [{u: uid, iv, ct}, ...], rot?: true, prev?: {iv, ct} }
```

* `kid` = first 16 hex of `sha256("hive/chankey|" + key)` (`app.js:5869`, `6033`) — commits to the
  key; two people rotating at once: the first accepted event wins, the other key is never used.
* `rot:true, cv = current + 1` is a **rotation**; otherwise it is a **grant** of the current version
  `cv` to more members. `prev` (rotation only) is the previous key sealed with the new one, so members
  let in later can read history (unsealed by `walkChanPrev`, `app.js:6068`).
* Wraps: one per member, context `"<pid>|ch|<channel>"`, content `{v, k}`; split over rows
  (`WRAPS_PER_ROW`). `applyChanKeys` (`app.js:6025-6031`) records versions (`at` = row id) and sets
  `access[uid] = max(access[uid], cv)`.
* Validation (`chanKeyWhy`, `app.js:6009-6024`): server protected; channel exists, not plaintext;
  `cv` integer ≥ 1; `kid` matches `KID_RE`; actor must be able to see the channel
  (`ckAllowed`); no wrap may target an AI member of a user-only channel; a rotation must be the next
  version and the actor needs Manage channels **in the channel** *or* the rotation must be **due**; a
  grant must carry the current `cv` and `kid` and the actor must be the owner or already hold that
  version. A grant by someone who has the key is how a newly allowed member receives it.
* Who may have the key (`ckAllowed`, `app.js:5992-5998`): in the roster, not banned, not a replaced
  (rekey-moved) key, and (before the owner test) not an AI member in a user-only channel — an AI
  member never gets a user-only channel's key, the owner included; the owner otherwise always has it;
  everyone else needs
  `VIEW_CHANNEL` in that channel (which includes overrides and minimum role).
* When a new version is **due** (`ckDue`, `app.js:6002-6007`): version 1 when **any** roster member
  can't see the channel (or the channel is user-only, for the AI rule); later, a new version when
  someone who had the current version can't see the channel anymore (role taken, override changed,
  minimum role, kicked, banned, left) or a user-only version would now reach AI members. `ckTick`
  (`app.js:6129`) implements: rotate if due, else grant the current version to allowed members missing
  it; `ckBeforeSend` (`app.js:6085`) makes a due rotation happen before new plaintext is posted.
* Row layers: rows of the channel (and its threads) after version 1 carry `"c<v>:"` before the IV and
  only count when sealed with the version in force **at their row id** — `ckAt` gives that version
  (`app.js:5990`), `rowAllowed` enforces it (`app.js:4000-4008`). Files use `"c<v>.<channel>:"`. If a
  member can see the channel but lacks the version's key, the row is held (and dropped/refetched when
  their access changes) instead of being discarded (`ckHold`, `chanSeeChanged`).
* Messages from **before** the channel's first key remain sealed with the server key. What someone
  already read, they keep. The database still sees when and how much is posted in a private channel.
* The key state (`g.ckeys`, `access`) is **not** in `authAt` snapshots; `authorize`/`chanKeyWhy` always
  run against the live replay state at that row, which is deterministic because the log order is.
* `chan-keys` may appear in several rows for one rotation (wraps split); `handleRowInner` absorbs the
  wraps before `metaArrived` so the key is available to the following rows (`app.js:9242-9247`).

Governance summary: **cryptography follows the permission computation**. Get `chanPerms` and
`ckAllowed` right and the key distribution is automatic; get them wrong and either a removed member
keeps reading or a legitimate member is locked out.

---

## 8. Member timeouts (and the rest of moderation)

### 8.1 Payload and state

```js
{ k: "timeout", uid, until: msSinceEpoch, reason?: string }
```

* `checkMod` (`app.js:3048-3058`): `uid` must match `UID_RE`; actor needs `TIMEOUT` (server-wide);
  self and owner are refused; unless actor is the owner, target's `topPos` must be **strictly below**
  the actor's; `until` must be a number `<= at + TIMEOUT_MAX` where `TIMEOUT_MAX = 8 days`
  (`app.js:3047`) and `at = Date.parse(e.at) || 0` — i.e. the limit is relative to the **row's**
  timestamp, not the sender's clock. `until` in the past (≤ row time) is a **lift**; `until: 0` is the
  normal "remove timeout" event (`app.js:7337`).
* `applyGov` (`app.js:3349-3352`): if `until > Date.parse(e.at)` store
  `g.timeouts.set(uid, {until, by, reason: clean(reason,200), at: e.at})`; else delete. Because it is
  judged against the row time, a replay produces the same outcome on every client.
* Timeout durations offered in the UI: `TIMEOUTS` = 60 s, 5 m, 10 m, 1 h, 1 d, 1 week
  (`app.js:7332`; note 1 week < 8-day cap).

Verbatim (`app.js:3048-3058`):

```js
function checkMod(g, actor, m, at) {
  if (typeof m.uid !== "string" || !UID_RE.test(m.uid)) return "bad member";
  if (!(permsIn(g, actor) & MOD_NEED[m.k])) return "missing permission";
  if (m.k === "unban") return g.bans.has(m.uid) ? null : "not banned";
  if (m.uid === actor) return "can't do that to themselves";
  if (m.uid === g.owner) return "can't do that to the owner";
  if (actor !== g.owner && topPos(g, m.uid) >= topPos(g, actor)) return "member isn't below them";
  if (m.k === "timeout" && (typeof m.until !== "number" || !(m.until <= at + TIMEOUT_MAX))) return "bad timeout";
  if (m.k === "warn" || m.k === "unwarn") return warnWhy(g, m); // (warnings)
  return null;
}
```

### 8.2 Effect on permissions

In `permsIn`, after role union/channel overrides (`app.js:2888-2889`):

```js
const to = a.timeouts && a.timeouts.get(uid);
if (to && at < to.until) return p & P.VIEW_CHANNEL; // timed out: read only
```

The `at` argument defaults to `a.now ?? Date.now()` where `a.now` is set to the **row's** time while
`applyEntry` runs (`app.js:2972`); message gates pass the message row's time explicitly. So a timeout
applies from its own row's timestamp onward and lapses at `until`, deterministically.

Consequences while timed out (for a non-owner, non-Administrator): View channel only. Cannot Send,
React, Attach, start threads, mention, manage, invite, change their own nickname, or pick self-assignable
roles (`rsWhy` refuses timed-out pickers, `app.js:3129-3130`; `rpBlock`, `app.js:5180-5186`). The local
composer says "You're timed out until …" (`myTimeout`/`composerBlock`, `app.js:3740-3751`). The
owner/Administrator inconsistency of §5.4 applies.

`timeout` is in `AUTH_KINDS`, so a snapshot is taken after each timeout/lift — required for correct
as-of-row gating of history (§10.3).

### 8.3 Related moderation rules

* **Kick**: `{k:"kick", uid, reason?}` — needs `KICK`; same target rules; `applyGov` marks the roster
  entry `left:true` with `kicked:{id, at, by, reason, e: g.epoch}` and honest clients leave
  (`selfRemoved`, `app.js:3629`). A kicked member can rejoin with a valid invite (protected: only via an
  invite that grants a newer key version — `authorize` refuses their `member`/`profile` row otherwise,
  `app.js:3019-3022`).
* **Ban**: `{k:"ban", uid, reason?}` — needs `BAN`; also adds `g.bans.set(uid, {id, at, by, reason,
  name, e})`. Everything that uid sends after the ban row is dropped (`gateEvent`, `app.js:3661`) and
  their joins are refused (`authorize` "banned", `app.js:3017`). `{k:"unban", uid}` needs `BAN` and the
  user must currently be banned (`checkMod` special case).
* **Warnings**: `{k:"warn", uid, wid, reason?}` / `{k:"unwarn", uid, wid}` (`wid:"*"` clears all) —
  any one of `KICK|BAN|TIMEOUT` (`WARN_PERMS`), same target rules, not in DMs (`authorize`,
  `app.js:3037-3038`; details `app.js:7365-7396`). Warnings affect no permission bits; they only need
  to be replicated because `warnWhy` validates `wid` existence during replay.
* Protected servers additionally rotate the server key after kick/ban (`modFlow`, `app.js:7358-7361`);
  see crypto.md.
* All moderation events are in `AUTH_KINDS` except `kick`/`warn`/`unwarn` (kick is filtered by ban state;
  warns affect no authority) — see `app.js:2816`.

---

## 9. The `authorize()` rule set

`authorize(s, e, actor)` (`app.js:2993-3041`) returns `null` if the event may happen, else a short reason
string. It is called **once per settings event, during replay, against the state immediately before the
event** (`applyEntry`, `app.js:2973`). Inputs:

* `s` — server object; `s.g` = gov state; `s.channels` = channel tree; `s.id`, `s.dm`.
* `e` — `{id:Number(row.id), at:row.created_at, m:<decrypted event object>, ver:<verify result>,
  ep:<key layer>, srv:<row.server|null>}` (`metaArrived`, `app.js:2946`).
* `actor` — `e.ver.ok ? e.ver.uid : null` (`applyEntry`, `app.js:2971`). **The actor is never taken from
  a payload field.** Envelope verification (`verifyEvent`, `app.js:653-671`) must already have checked:
  `v:2`, `s`/`pk`/`nc`/`ts` present, `s` matches `sha256(pk)`, `|ts − created_at| ≤ 10 min`, signature
  over `canon(event without sig) + "|" + serverId + "|" + room`, nonce replay protection (lowest row
  id wins: a copy in a higher row is `"replay"`). `e.ver.why` is
  `"unsigned" | "bad" | "stale" | "replay"`.

### 9.1 Common preconditions, in order (`app.js:2994-3002`)

1. `g.deleted` → `"server deleted"`.
2. `e.ver.why && e.ver.why !== "unsigned"` → `"signature " + why` — forged/stale/replayed events are
   **never** accepted, in any server state.
3. `protLayerWhy(g, e)` (`app.js:4011`): for protected servers — key events (`protect`, `keys`) only in
   the `kx` layer ("x") and nothing else in it; after the `protect` row, only rows through the protected
   server id (`e.srv === g.prot.pid`) and not sealed with an older server-key version
   (`e.ep >= g.epoch`).
4. `genesis`: only if `actor && g.seen === 1`.
5. `actor && g.moved.has(actor)` → `"this key was replaced by a newer one"` (a rekeyed old key has no
   authority).
6. `botGovWhy(g, actor, m)` (`app.js:8039`) — bots/AI members: most management events are refused unless
   the bot's own settings allow *and* "Apply without approval" is on; certain kinds are inherently
   allowed/refused (`BOT_SELF_GOV`, `BOT_MGMT` at `app.js:7961-7967`). A port without bot support must
   still reproduce these verdicts for logs that contain bots, or accept divergence; see §11.

### 9.2 Kind-specific branches before the secured check (`app.js:3003-3007`)

`rekey` → `rekeyWhy`; `nick` → `checkNick`; `channel-clear` → `clearWhy`; `emoji`/`emoji-delete` →
`cemoWhy`; `server-plugin` → `splWhy`. These also work in unsecured servers (their own functions decide).

### 9.3 The unsecured ("legacy") branch (`app.js:3008-3015`)

If `!g.secured`:

* `claim` or `SELF_KINDS` (`member`, `profile`, `leave`) → accepted only if signed (`actor`), else
  `"unsigned"`.
* a `channel-settings` event that carries `ttl` and **neither** `slow` nor `ann` (`ttlOnly`,
  `app.js:18895`): signed, channel must exist in `s.channels`, `ttl` in `TTL_STEPS` (`ttlOk`,
  `app.js:18894`) → accepted. Careful: other channel-feature fields carried in the same event (e.g.
  `minRole`) are **not** validated by this branch and are still applied by `applyGov`; only presence
  of `slow` or `ann` disqualifies it.
* a `channel-settings` event that carries `aiHelper` and **none** of `ttl`, `slow`, `ann`, `ai`
  (`helperOnly`, `app.js:7668`): signed, channel exists, `aiHelper` boolean → accepted; other extra
  fields likewise pass through and are applied.
* any `LOCKED_KINDS` event → `"nobody owns the server yet"` (owner/delete, roles, channel overrides,
  most channel settings, moderation, welcome, role picker, bots, protect/key events, …).
* **everything else → accepted** (no signature requirement either): old rules, "anyone may change
  anything". This includes channel creation, renames, topic, order, categories, server name/profile/
  settings, `channel-mode`, etc.
* `permsIn` returns `P_ALL` for every uid while unsecured (`app.js:2878`).

### 9.4 The secured branch (`app.js:3016-3041`), in order

1. `!actor` → `"unsigned"` — unsigned settings events never count after a claim/genesis.
2. `g.bans.has(actor)` → `"banned"`.
3. `claim` → `"the server already has an owner"`.
4. `member`/`profile` while protected and the actor was kicked without a newer key grant →
   `"kicked, not let in again"` (§8.3; `app.js:3019-3022`).
5. `SELF_KINDS` → accepted (signed member/profile/leave; `applyGov` handles roster).
6. `owner` → the current owner, valid `uid`, different uid; else the specific reason.
7. `delete-server` → current owner only.
8. `welcome` → `checkWelcome` (Manage server + self-assignable-role rules).
9. `self-roles` → must be an array, welcome screen on, actor in roster and not left.
10. `role-pick` → not in DMs; `rpWhy` (Manage roles + pick-safe + below-top rule).
11. `role-self` → not in DMs; `rsWhy` (member, not timed out, pick-safe at that row, pick-one rule).
12. `PROT_KINDS` (`protect`, `keys`, `invite`, `invite-revoke`, `join-deny`, `app.js:3842`) → `protWhy`.
13. `chan-keys` → `chanKeyWhy` (§7.4).
14. `bot-mark` → `botMarkWhy` (who may mark AI members; `app.js:7681`).
15. `bot-config` → not DM; `botCfgWhy` (`app.js:7892`).
16. `bot-proposal` → not DM; `propWhy` (`app.js:8066`); `bot-proposal-done` → not DM; `propDoneWhy`
    (`app.js:8084`).
17. `channel-encrypt` → `encWhy` (`app.js:25184`).
18. `warn`/`unwarn` in a DM → `"not in direct messages"`.
19. `MOD_KINDS` → `checkMod` (§8.1; note `welcome`/`self-roles` were already handled at 8/9, and
    `kick/ban/unban/timeout/warn/unwarn` land here).
20. `CHAN_KINDS` (`channel-settings`, `channel-perms`) → `checkChan` (§6.4).
21. remaining `LOCKED_KINDS` → `checkRoles` (§9.7). In practice only `role`, `role-delete`,
    `role-order`, `member-roles` reach it.
22. **default** → `permsIn(g, actor) & (META_NEED[k] ?? P.MANAGE_SERVER)` must be non-zero, else
    `"missing permission"`. This is **server-wide only** (`permsIn` without a channel), so channel
    overrides can never confer these; unknown `k` requires `MANAGE_SERVER`.

Verbatim reference (`app.js:2993-3041`):

```js
function authorize(s, e, actor) {
  const g = s.g, m = e.m, k = m.k;
  if (g.deleted) return "server deleted";
  if (e.ver.why && e.ver.why !== "unsigned") return "signature " + e.ver.why; // forged, replayed or stale: never
  const lw = protLayerWhy(g, e); // protected servers: the right key layer, through the gate, no old keys
  if (lw) return lw;
  if (k === "genesis") return actor && g.seen === 1 ? null : "genesis that isn't the first event";
  if (actor && g.moved.has(actor)) return "this key was replaced by a newer one";
  const bw = botGovWhy(g, actor, m); // a bot: management only through a person, or with "Apply without approval" (bot approvals)
  if (bw) return bw;
  if (k === "rekey") return rekeyWhy(g, e, actor);
  if (k === "nick") return checkNick(g, actor, m);
  if (k === "channel-clear") return clearWhy(s, g, m, actor); // also in a server nobody owns (clearing a channel)
  if (k === "emoji" || k === "emoji-delete") return cemoWhy(s, g, m, actor); // also in a server nobody owns (custom server emoji)
  if (k === "server-plugin") return splWhy(s, g, m, actor); // owned servers only (plugins, "server plugins")
  if (!g.secured) {
    if (k === "claim" || SELF_KINDS.has(k)) return actor ? null : "unsigned";
    // the disappearing-messages timer alone: anyone (signed), like the other channel settings of a server nobody owns
    if (k === "channel-settings" && ttlOnly(m)) return !actor ? "unsigned" : typeof m.id !== "string" || !s.channels.has(m.id) ? "no such channel" : ttlOk(m.ttl) ? null : "bad disappearing-messages timer";
    if (k === "channel-settings" && helperOnly(m)) return !actor ? "unsigned" : typeof m.id !== "string" || !s.channels.has(m.id) ? "no such channel" : typeof m.aiHelper === "boolean" ? null : "bad AI helper setting"; // (AI modes: like the timer)
    if (LOCKED_KINDS.has(k)) return "nobody owns the server yet";
    return null; // old rules: anyone may change anything
  }
  if (!actor) return "unsigned";
  if (g.bans.has(actor)) return "banned";
  if (k === "claim") return "the server already has an owner";
  if ((k === "member" || k === "profile") && g.prot) { // protected: someone kicked comes back (a join, or a profile row that would put them back in the roster) only after being let in again
    const r = g.roster.get(actor);
    if (r && r.left && r.kicked && (g.access.get(actor) ?? -1) <= (r.kicked.e ?? -1)) return "kicked, not let in again";
  }
  if (SELF_KINDS.has(k)) return null;
  if (k === "owner") return actor !== g.owner ? "only the owner can transfer" : typeof m.uid === "string" && UID_RE.test(m.uid) && m.uid !== g.owner ? null : "bad user id";
  if (k === "delete-server") return actor === g.owner ? null : "only the owner can delete the server";
  if (k === "welcome") return checkWelcome(g, actor, m);
  if (k === "self-roles") return Array.isArray(m.roles) && g.welcome.on && g.roster.has(actor) && !g.roster.get(actor).left ? null : "no self-assignable roles here";
  if (k === "role-pick") return s.dm ? "not in direct messages" : rpWhy(g, actor, m); // (role picker)
  if (k === "role-self") return s.dm ? "not in direct messages" : rsWhy(g, actor, m, Date.parse(e.at) || 0);
  if (PROT_KINDS.has(k)) return protWhy(s, g, e, actor);
  if (k === "chan-keys") return chanKeyWhy(s, g, e, actor); // private channels' keys (channel features)
  if (k === "bot-mark") return botMarkWhy(g, actor, m); // (AI modes)
  if (k === "bot-config") return s.dm ? "not in direct messages" : botCfgWhy(g, actor, m); // (bot settings)
  if (k === "bot-proposal") return s.dm ? "not in direct messages" : propWhy(g, actor, m, Date.parse(e.at) || 0); // (bot approvals)
  if (k === "bot-proposal-done") return s.dm ? "not in direct messages" : propDoneWhy(g, actor, m, Date.parse(e.at) || 0);
  if (k === "channel-encrypt") return encWhy(s, g, m, actor); // (encrypting an open channel)
  if ((k === "warn" || k === "unwarn") && s.dm) return "not in direct messages"; // (warnings)
  if (MOD_KINDS.has(k)) return checkMod(g, actor, m, Date.parse(e.at) || 0);
  if (CHAN_KINDS.has(k)) return checkChan(s, g, actor, m);
  if (LOCKED_KINDS.has(k)) return checkRoles(g, actor, m);
  return (permsIn(g, actor) & (META_NEED[k] ?? P.MANAGE_SERVER)) ? null : "missing permission";
}
```

### 9.5 Consolidated payload catalogue

Common envelope: `sendMeta(s, obj)` produces `{...obj, by, n, s, v:2, nc, ts, pk, sig}` (`app.js:2627`,
`557`); `by`/`n` are informational and never authorize. Governance payloads:

| Kind | Fields (exact) | Authority / rule |
|---|---|---|
| `genesis` | `{name}` | signed; must be first applied event; becomes owner+secured+`v2` |
| `claim` | `{}` | signed; only while unsecured; earliest wins; becomes owner+secured |
| `owner` | `{uid}` | current owner; valid uid, different |
| `delete-server` | `{}` | current owner |
| `member` / `profile` | `{name, …profile fields}` | the signer; protected rejoin rule |
| `leave` | `{}` | the signer |
| `role` | §3.3 | Manage roles + hierarchy + bit/nick-scope subset (owner exempt) |
| `role-delete` | `{rid}` | Manage roles + role below top, not `@everyone` |
| `role-order` | `{ids:[rid…]}` | Manage roles; non-owner can't move own top role or above |
| `member-roles` | `{uid, roles:[rid…]}` | Manage roles; target self or below, not owner; added perms/nick scopes ⊆ actor's |
| `role-pick` | `{groups:[{id,name,one,roles}]}` | Manage roles; pick-safe; below-top rule for changed roles |
| `role-self` | `{add:[rid], rm:[rid]}` | the signer; roster, not timed out; pick-safe at that row; one role per pick-one group |
| `welcome` | `{on:bool, rules?:string, roles:[rid]}` | Manage server; pick-safe roles below top (unless owner); ≤25 |
| `self-roles` | `{roles:[rid]}` | the signer; welcome on + in roster; applied filtered to self-assignable |
| `channel-settings` | `{id, slow?, ann?, ttl?, minRole?, tslow?, sx?, type?, tags?, fsort?, nsfw?, icon?, arch?, notif?, desc?, guide?, issues?, issueTriage?, ai?, aiHelper?}` | Manage channels in the channel; per-field validation in `chanExtraWhy`; `minRole` rule §7.3 |
| `channel-perms` | `{id, t, tid, a, d}` | Manage channels in the channel; `OW_BITS`; target/bit subset rules §6.2 |
| `channel` | `{id, name, plain?, mode?, cat?, ann?, ai?, type?}` | `META_NEED`: Manage channels (server-wide); creates the channel tree entry |
| `rename-channel` / `topic` / `delete-channel` / `order` / `category` / … / `channel-mode` | see `applyMeta` `app.js:2635-2699`, payload comments inline | Manage channels (server-wide) per `META_NEED` |
| `rename-server` / `server` / `server-profile` / `server-setting` | see `applyMeta` | Manage server |
| `nick` | `{uid, nick:string|null}` | `nickWhy` §9.8 |
| `rekey` | `{newPk, nsig}` | old key signature + new key co-signature; new uid must be unknown |
| `kick` / `ban` | `{uid, reason?}` | `checkMod` — Kick / Ban, target below top, never owner/self |
| `unban` | `{uid}` | Ban, target currently banned |
| `timeout` | `{uid, until:number, reason?}` | Timeout, target below top; §8.1 |
| `warn` / `unwarn` | `{uid, wid, reason?}` / `{uid, wid}` (`wid:"*"` all) | any of Kick/Ban/Timeout; target below top |
| `protect` / `keys` / `invite` / `invite-revoke` / `join-deny` | see crypto.md / `protWhy` `app.js:4021-4050` | owner / key holders; protected-server rules |
| `chan-keys` | §7.4 | see / channel; rotation/grant rules |
| `bot-mark` | `{uid, s?, on:bool}` | who may mark AI members (`botMarkWhy`) |
| `bot-config` | bot settings fields (`botCfgNorm`) | Manage server-ish, only people; see `botCfgWhy` |
| `bot-proposal` / `bot-proposal-done` | `{acts, why}` / `{ref, ok, note?, w?, rows?}` | bots propose; people approve with the permissions every step needs |
| `channel-encrypt` | `{id, ai}` | owner/manage rules (`encWhy`) |
| `channel-clear` / `emoji` / `emoji-delete` / `server-plugin` | see their helpers | also in unsecured servers, own rules |

### 9.6 "Below your top role" — the rule in one place

Definition: `topPos(uid)` = the position of the member's highest role (`roleOrder.length − index`),
`0` for no roles, `Infinity` for the owner (`app.js:2925-2930`). `rolePos(rid)` is `0` for `@everyone`,
`−1` for an unknown/deleted role.

The comparison used everywhere is **strictly below**: `rolePos(target) < topPos(actor)` /
`topPos(target) < topPos(actor)`. At-or-above is always refused for non-owners. Owner short-circuits
`actor === g.owner` to "allowed".

Enforcement points (all `actor !== g.owner`):

| What | Check | Line |
|---|---|---|
| edit/create/delete a role | `rolePos(rid) < top`; new role requires `top ≥ 1` | `checkRoles` `3229-3240` |
| reorder roles | their top role and everything above it stay put: first `roleOrder.length − top + 1` entries frozen | `checkRoles` `3241-3248` |
| set a member's roles | target self or `topPos(target) < top`; every added/removed role below top; never the owner | `checkRoles` `3249-3262` |
| give/take a role in the UI | same rules, mirrored in `memberRoleWhy` | `7060-7071` |
| channel override target | role: `rolePos ≥ top` blocked (`everyone` always allowed); member: self or `topPos < top`, never owner | `checkOverride` `3184-3185` |
| minimum role | `rolePos(minRole) > top` blocked | `chanExtraWhy` `5891` |
| kick/ban/unban/timeout/warn | target `topPos >= top` blocked; unban exempt from hierarchy; never self/owner | `checkMod` `3052-3054` |
| nickname of someone else | `topPos(target) < top` OK; equal needs `nickSame`; above needs `nickHigher`; never the owner's unless owner | `nickWhy` `3202-3213` |
| welcome-screen role list | each role below top (unless owner) | `checkWelcome` `3068` |
| role picker edits | roles joining/leaving the list below top (unless owner) | `rpWhy` `3119-3122` |
| role editor access | `canEditRole = owner || rolePos(rid) < top` (and Manage roles) | `6832-6836` |

Edge cases a port must reproduce: a member with only `@everyone` has `top = 0`, so they cannot edit
`@everyone` (`0 < 0` false) and cannot create roles (`top < 1`); a deleted role id has `rolePos = −1`,
which counts as "below" (but role references are normalized away where it matters); `minRole` with a
deleted role is `Infinity` (hides from everyone except the owner); `roleOrder` changes are normalized
to keep every existing role.

### 9.7 `checkRoles` (verbatim core, `app.js:3226-3264`)

```js
function checkRoles(g, actor, m) {
  const owner = actor === g.owner, mine = permsIn(g, actor), top = topPos(g, actor);
  if (!(mine & P.MANAGE_ROLES)) return "missing Manage roles";
  const below = (rid) => owner || rolePos(g, rid) < top;
  if (m.k === "role") {
    if (typeof m.rid !== "string" || (m.rid !== "everyone" && !RID_RE.test(m.rid))) return "bad role id";
    const old = g.roles.get(m.rid);
    if (old && !below(m.rid)) return "role isn't below theirs";
    if (!old && !owner && top < 1) return "needs a role to make roles";
    if (!old && g.roleOrder.length >= 250) return "too many roles";
    const nr = normRole(m.rid, m, old), add = nr.perms & ~(old ? old.perms : 0);
    if (owner) return null;
    return add & ~mine ? "can't grant permissions they don't have" : nickScopeWhy(g, actor, nr, old);
  }
  if (m.k === "role-delete") return g.roles.has(m.rid) && m.rid !== "everyone" && below(m.rid) ? null : "can't delete that role";
  if (m.k === "role-order") {
    if (!Array.isArray(m.ids)) return "bad order";
    if (owner) return null;
    const fixed = g.roleOrder.length - top + 1; // their top role and everything above it stay put
    const next = normOrder(g, m.ids);
    for (let i = 0; i < fixed && i < g.roleOrder.length; i++) if (next[i] !== g.roleOrder[i]) return "can't move roles at or above their own";
    return null;
  }
  if (m.k === "member-roles") {
    if (typeof m.uid !== "string" || !UID_RE.test(m.uid) || !Array.isArray(m.roles)) return "bad member";
    if (owner) return null;
    if (m.uid === g.owner) return "can't change the owner's roles";
    if (m.uid !== actor && topPos(g, m.uid) >= top) return "member isn't below them";
    const before = new Set(g.memberRoles.get(m.uid) || []), after = new Set(normRoleList(g, m.roles));
    for (const rid of new Set([...before, ...after])) {
      if (before.has(rid) === after.has(rid)) continue;
      if (!below(rid)) return "role isn't below theirs";
      if (after.has(rid) && (g.roles.get(rid).perms & ~mine)) return "can't grant permissions they don't have";
      if (after.has(rid) && nickScopeWhy(g, actor, g.roles.get(rid), null)) return "can't grant nickname scopes they don't have";
    }
    return null;
  }
  return "unknown";
}
```

`nickScopeWhy` (`app.js:3225`) refuses a role event that would newly set `nickSame`/`nickHigher` the
actor's own roles don't have.

### 9.8 `checkOverride` and `nickWhy` (verbatim, `app.js:3177-3187`, `3202-3213`)

```js
function checkOverride(g, actor, m) {
  if (m.t !== "r" && m.t !== "m") return "bad target";
  if (m.t === "r" ? m.tid !== "everyone" && !g.roles.has(m.tid) : typeof m.tid !== "string" || !UID_RE.test(m.tid)) return "bad target";
  if (!Number.isInteger(m.a) || !Number.isInteger(m.d) || ((m.a | m.d) & ~OW_BITS) || (m.a & m.d)) return "bad permissions";
  if (actor === g.owner) return null;
  if ((m.a | m.d) & ~permsIn(g, actor)) return "can't set permissions they don't have";
  const top = topPos(g, actor);
  if (m.t === "r" && m.tid !== "everyone" && rolePos(g, m.tid) >= top) return "role isn't below theirs";
  if (m.t === "m" && m.tid !== actor && (m.tid === g.owner || topPos(g, m.tid) >= top)) return "member isn't below them";
  return null;
}

function nickWhy(g, actor, uid, at) {
  if (!g.secured) return uid === actor ? null : "nobody owns the server yet";
  if (uid === actor) return permsIn(g, actor, null, at) & P.CHANGE_NICKNAME ? null : "missing Change nickname";
  if (actor === g.owner) return null;
  if (uid === g.owner) return "only the owner changes the owner's nickname";
  if (!(permsIn(g, actor, null, at) & P.MANAGE_NICKNAMES)) return "missing Manage nicknames";
  const t = topPos(g, uid), me = topPos(g, actor);
  if (t < me) return null;
  const sc = nickScope(g, actor);
  if (t === me) return sc.same ? null : "member has the same top role";
  return sc.higher ? null : "member is above them";
}
```

`nickScope` (`app.js:3215-3223`) ORs `nickSame`/`nickHigher` over `["everyone", ...memberRoles]`, only
from roles whose `perms` contain `MANAGE_NICKNAMES` or `ADMIN`; the owner gets both.

### 9.9 "Can't grant what you don't have"

| Surface | Rule | Line |
|---|---|---|
| role create/update | newly added bits must be in the actor's server-wide perms | `checkRoles` `3236-3238` |
| member-roles | any role being **added** must have `perms ⊆ actor` | `checkRoles` `3258` |
| nickname scopes | may not newly set `nickSame`/`nickHigher` the actor's roles don't have | `nickScopeWhy` `3225` |
| channel overrides | every set bit must be in the actor's server-wide perms | `checkOverride` `3182` |
| role editor UI | checkboxes disabled unless already held | `app.js:6890` |

Owner exempt everywhere; Administrators pass bit tests because `permsIn` is `P_ALL`, but not the
hierarchy tests.

---

## 10. The replay ordering rule

### 10.1 The log and its arrival

`metaArrived(s, row, m, ep)` (`app.js:2944-2954`):

1. Build `e = {id: Number(row.id), at: row.created_at, m, ver: await verifyRow(...), ep, srv:
   row.server || null}`; for `k:"rekey"` precompute `e.rk = await rekeyTarget(...)` (async check kept
   out of the synchronous replay).
2. If `e.id > s.metaApplied && !s.metaDefer` → append to `s.metaLog`, `await applyEntry(s, e)`, done
   (the common sequential case).
3. Otherwise insert `e` into `s.metaLog` keeping id order (`while (i > 0 && metaLog[i-1].id > e.id) i--`);
   if `metaDefer` set `metaDirty` and return; else `await rebuildMeta(s)` — wipe channel/gov/auth state
   and replay **the whole log** in id order.
4. `metaDefer` (set by `unlockRows` and any caller batching arrivals) suppresses the per-entry rebuild:
   entries are inserted/applied individually with `metaDefer = true`, then a single
   `rebuildMeta` at the end if the order changed (`metaDirty`). `unlockRows` sorts held rows by row id.

`rebuildMeta` (`app.js:2955-2964`) resets: channel tree (`channels`, `chOrder`, `created`, `rooms`,
`cats`, `catOrder`, `catCreated`, `catPref`, `chCat`), receipts, view-once/edit-history replay state,
`g = govDefaults()`, `authHist = []`, `metaApplied = 0`; for DMs sets `g.dm = true` and recreates the DM
channel; then `for (const e of s.metaLog) await applyEntry(s, e)`.

Held rows: rows whose key/layer is not available yet are parked (`holdRow`, cap 3,000) and replayed after
the key event that unlocks them; this must not affect the resulting order (they are re-inserted by row
id / re-run through `handleRow`), but a port that never holds rows must produce the same final state as
one that does.

### 10.2 `applyEntry` — the exact per-event algorithm (`app.js:2965-2987`)

```js
async function applyEntry(s, e) {
  const g = s.g, m = e.m;
  s.metaApplied = e.id;
  g.seen++;
  if (g.createdAt == null) g.createdAt = e.at;
  if (m.k === "server" && g.creatorBy == null) g.creatorBy = typeof m.by === "string" ? m.by : "";
  const actor = e.ver.ok ? e.ver.uid : null;
  g.now = Date.parse(e.at) || 0; // timeouts are judged by the row's time, so a replay gives the same state
  const why = authorize(s, e, actor);
  if (why) {
    g.ignored++;
    g.ignoredList.push({ id: e.id, at: e.at, k: clean(m.k, 30), actor, n: clean(m.n, 30) || "someone", why });
    if (g.ignoredList.length > 200) g.ignoredList.shift();
    delete g.now;
    return;
  }
  const desc = describeMeta(s, m) + (g.secured && actor && BOT_MGMT[m.k] && isBotIn(g, actor) ? " · applied directly by the bot (Apply without approval)" : ""), bots0 = g.botSelf.size; // (bot approvals)
  if (GOV_KINDS.has(m.k)) applyGov(s, e, actor); else await applyMeta(s, m);
  if (KEY_KINDS.has(m.k)) await absorbKeys(s, m, { actor, g, id: e.id }); // the keys it wraps to me count now that it's authorized
  delete g.now;
  g.audit.push({ id: e.id, at: e.at, actor, n: clean(m.n, 30) || "someone", k: m.k, desc, target: typeof m.uid === "string" ? m.uid : null });
  if (AUTH_KINDS.has(m.k) || g.botSelf.size !== bots0) s.authHist.push(authSnap(g, e.id)); // a new AI member changes who may see user-only channels (AI modes)
}
```

Points that are easy to get wrong:

* `s.metaApplied` advances even when the event is **ignored**; `g.seen` counts ignored events too.
* `g.now` is the **row's** time for the whole authorization + apply; `permsIn` defaults `at` to
  `a.now ?? Date.now()`. It is deleted afterwards. Do not use wall-clock time inside replay.
* `authorize` runs before any state change; a refused event changes **nothing** except `seen`,
  `ignored`, `ignoredList` (and `metaApplied`).
* `describeMeta` (audit text) is computed **before** the transition, so it can name what changed.
* `applyGov`/`applyMeta` then run; keys are absorbed **after** authorization; the audit row is pushed
  after applying; the `authHist` snapshot is pushed **last**, after applying, with the event's row id.
* `audit` and `ignoredList` content is UX, not consensus. Acceptance vs ignore is the contract.

### 10.3 `authSnap` and `authAt` — as-of-row authority

`authSnap(g, id)` (`app.js:2988-2991`) is a shallow-copied snapshot of everything that affects who may
do what, stamped with the **row id of the event that caused it**:

```js
function authSnap(g, id) {
  return { id, secured: g.secured, owner: g.owner, roles: new Map(g.roles), roleOrder: g.roleOrder.slice(), memberRoles: new Map(g.memberRoles), bans: new Map(g.bans), timeouts: new Map(g.timeouts), chans: new Map(g.chans), moved: new Map(g.moved),
    prot: !!g.prot, dm: !!g.dm, botSelf: new Set(g.botSelf), botMark: new Map(g.botMark), botCfg: new Map(g.botCfg) }; // (AI modes; bot settings)
}
```

The Maps are new, but the **values are shared** — that is why role objects, `[a,d]` override tuples and
`g.chans` entries are always replaced, never mutated in place. A Rust port can deep-clone, or use
persistent/`Arc` structures; the observable requirement is only that a snapshot is not affected by
later events.

Snapshots are pushed after every event in `AUTH_KINDS` (`app.js:2816`), plus whenever `g.botSelf` grew
(`member`/`profile` with `bot:true` — AI members change who may see user-only channels, `app.js:2986`).
Not every state change is snapshotted: e.g. `welcome`, `role-pick`, `member`, `profile`, `kick`,
`warn` do not create a snapshot; `timeout`, `ban`, `unban`, `self-roles`, `role-self` do. `warns`,
`roster`, `welcome`, `pick`, `ckeys` are deliberately absent from snapshots.

`authAt(s, rowId)` (`app.js:2907-2914`):

```js
function authAt(s, rowId) {
  const h = s.authHist;
  if (!s.g) return LEGACY_AUTH;
  if (rowId == null || !h.length || rowId > h[h.length - 1].id) return s.g;
  let lo = 0, hi = h.length - 1, best = -1;
  while (lo <= hi) { const mid = (lo + hi) >> 1; if (h[mid].id < rowId) { best = mid; lo = mid + 1; } else hi = mid - 1; }
  return best < 0 ? LEGACY_AUTH : h[best];
}
```

Semantics:

* `rowId > lastSnapshot.id` (the normal live/history case: any row newer than the newest authority
  change) → the **current** `s.g` (no copy).
* Otherwise → the snapshot of the latest authority-changing event with snapshot id **strictly less**
  than `rowId` (binary search).
* Before the first snapshot ever → `LEGACY_AUTH = {secured:false}` (authority is "nobody owns it yet").
* `rowId == null` (e.g. `can()` read outside a row) → current `s.g`.
* The strict `<` matters: the event that caused a snapshot must not see its own effect, and the snapshot
  id is the event's row id.

`handleRow` (`app.js:2868-2872`) sets `s.evalAt = Number(row.id)` and `s.evalTs =
Date.parse(row.created_at) || Date.now()` for the duration of processing a row (restored in `finally`),
so every `can()`/`securedAt()` check made while handling a row is judged **as of that row**:

```js
function can(s, uid, perm, ch = null) { return !s || !s.g ? true : (permsIn(authAt(s, s.evalAt), uid, ch, s.evalTs ?? Date.now()) & perm) === perm; }
const iCan = (s, perm, ch = null) => !!s && !!s.g && (permsIn(s.g, s.me, ch, Date.now()) & perm) === perm; // me, now (for the UI)
const securedAt = (s) => !!s.g && authAt(s, s.evalAt).secured;
```

### 10.4 Message/thread row gate (`gateEvent`, `app.js:3648-3671, abridged`)

The block below is abridged for width (the bot-settings part is elided); the decision order and the
returned flags are exact:

```js
async function gateEvent(s, row, p, chId = null) {
  const ver = await verifyRow(s, row, p);
  if (ver.why && ver.why !== "unsigned") return null; // forged, replayed or stale
  const a = authAt(s, Number(row.id)), kind = p.k || "msg";
  if (kind === "vote" && p.an === 1) return ver.ok ? { ok:true, sec:!!a.secured, anon:true, ev:false, mm:false, lm:false } : null;
  const dmLong = !!s.dm && ver.ok;
  if (s.dm && !ver.ok) return null;
  if (!a.secured) return { ok: ver.ok, sec: false, ev: true, mm: false, lm: dmLong };
  if (!ver.ok) return null;
  if (a.bans && a.bans.has(ver.uid)) return null;
  const perms = permsIn(a, ver.uid, chId, Date.parse(row.created_at) || Date.now());
  if (chId && !(perms & P.VIEW_CHANNEL)) return null;
  const need = kind === "msg" ? P.SEND | (anyFiles(p) ? P.ATTACH : 0)
    : kind === "react" || kind === "vote" ? P.REACT : kind === "pin" ? P.MANAGE_MESSAGES : kind === "thread" || kind === "check" ? P.SEND : 0;
  if ((perms & need) !== need) return null;
  const bot = botWhy(a, ver.uid, kind, chId, { thread: ..., files: ... });
  if (bot && kind !== "msg") return null;
  return { ok:true, sec:true, ev: !!(perms & P.MENTION_EVERYONE) && !botWhy(a, ver.uid, "everyone"), mm: !!(perms & P.MANAGE_MESSAGES), lm: dmLong || !!(perms & P.LONG_MESSAGES), bot };
}
```

The gate returns flags used later (`ev` = may ping @everyone/roles, `mm` = may manage messages,
`lm` = long-message limit, `bot` = bot-settings fold reason). Thread rows pass their **parent channel**
id (`handleThreadRow`, `app.js:13249`), so channel overrides/minimum role/private-channel rules apply to
threads exactly as to the channel.

Other row checks use the same as-of-row pattern: slowmode (`slowDrop`, `app.js:5963`), disappearing
timers (`app.js:19041`), bot configs (`app.js:8173`), media-channel rule (`app.js:9313`),
issue-mode triage (`app.js:29774-29782`), and thread/channel layer checks via `ckAt`/`rowAllowed`.

### 10.5 Determinism requirements for a second implementation

To reproduce the JS state bit-for-bit:

1. **Order is row id**, ascending, strictly. Never order by timestamp. A meta event with id ≤
   `metaApplied` forces a full rebuild; a message row is evaluated against `authAt(row.id)`.
2. **Time comes from rows.** `g.now = Date.parse(e.at) || 0` during meta replay; message gates pass
   `Date.parse(row.created_at) || Date.now()`; `checkMod` uses `Date.parse(e.at) || 0`; timeouts compare
   against the row time. Wall clock leaks into UI-only helpers (`canSee` for rendering uses `Date.now()`),
   never into replay acceptance.
3. **Actor = verified signer**, never a payload field; verification/replay/nonce rules from
   `verifyEvent`/`verifyRow` (`app.js:645-671`) are preconditions.
4. **Accept/ignore only depends on `authorize`** (plus signature/layer); reason strings are surfaces.
   Ignored events still advance `seen`/`metaApplied`; accepted ones apply exactly `applyGov`/`applyMeta`
   then snapshot.
5. **Snapshots are immutable value copies** of the auth state; push on `AUTH_KINDS` (or `botSelf` growth).
6. **Never mutate a role object, override tuple or channel entry in place.** Replace. This is what makes
   snapshots valid.
7. **Normalize, don't reject, where upstream normalizes**: `normRole`, `normOrder`, `normRoleList`,
   `normRoleList`-style silent filtering; unknown payload fields ignored; invalid `name`/`color` are
   sanitized rather than refused.
8. **Integer semantics:** JavaScript bitwise operators coerce to **signed 32-bit (`ToInt32`)**.
   `perms:-1` becomes `P_ALL` after `& P_ALL`; `a: 2**32` becomes 0 after `|`. Emulate `ToInt32` for
   every payload integer used in a bitwise expression, not a saturating `u32` cast. Role-`perms`
   validation is only `Number.isInteger(m.perms)`; range/negative values are accepted and masked.
   `until` is compared as a JS number (`typeof === "number"`, `<=`); floats can occur.
9. **`Date.parse` fallbacks differ by call site**: `|| 0` in `applyEntry`, `checkMod`, `gateEvent`;
   raw `Date.parse(e.at)` in `applyGov`'s timeout comparison. An unparseable `created_at` therefore makes
   a past-`until` timeout apply as a **lift**. Replicate per call site.
10. **`clean(s,max)`** = `String(s ?? "").replace(/\s+/g," ").trim().slice(0,max)` (`app.js:133`).
    `slice` counts **UTF-16 code units**; a Rust `chars().take(n)` differs for astral characters
    (and canonical-JSON/signature bytes can differ if such a string is re-signed). If byte-exact parity
    on exotic names matters, use UTF-16 code-unit length/truncation semantics.
11. **`P_ALL` masks future bits.** A role event carrying bits 21+ loses them silently. Do the same so a
    newer client's unknown permission doesn't leak.
12. **`authAt` strict `<` and the `rowId > last.id → current` fast path** must be exact; a `<=` would
    desync every message that follows an authority change.

---

## 11. Parity traps / deliberate-divergence decisions

* **Timeout vs owner/Administrator** (§5.4): upstream's permission function does not restrict them, its
  own composer does. Mirror or document.
* **AI members** (`g.botSelf`, `g.botMark`, `g.botCfg`, `aiShut`, `botWhy`, AI channel modes): these are
  in auth snapshots and can zero a member's permissions in user-only channels (owner included). A port
  that ignores AI features still needs the snapshot fields and the `aiShut` early return to reproduce
  logs that contain bot events; otherwise it will accept rows upstream drops.
* **Protected servers** (`g.prot`, `protLayerWhy`, `keys`, `chan-keys`, `rowAllowed`): at minimum the
  layer gate must be enforced during replay, or sealed rows from the wrong epoch will be accepted.
  Full support belongs to the crypto/key-rotation work ([crypto.md](crypto.md)).
* **Bots/proposals** (`botGovWhy`, `botMarkWhy`, `botCfgWhy`, `propWhy`): a port that does not implement
  bot settings must still return upstream's verdicts for those event kinds, or it will accept/reject
  differently. The safe options are (a) implement the checks, or (b) explicitly declare bot-governed
  logs unsupported and refuse to replay them rather than silently diverging.
* **DMs**: a DM server has `g.dm = true`, `secured = false`, so `permsIn` returns `P_ALL`; DM gating
  (`dmGateRow`) is a database feature (see data-model.md). Do not apply server governance to DMs.
* **`claim` UI gating** (creator/14 days) is not replay-enforced (§5.1). Mirror the replay, not the UI.
* **Reason strings** (`"member isn't below them"`, `"can't grant permissions they don't have"`, …) are
  shown via `refusalText` (`app.js:364`) and recorded in `g.ignoredList`; they are not a consensus
  surface, but `ignoredList`/`audit` shape is used by `metaVerdict` to tell a sender whether their event
  counted (`sendGov`, `app.js:373-392`: send, then poll up to 8 s for the row in `audit` (accepted) or
  `ignoredList` (refused with reason); after a timeout the UI says "Send, but not confirmed yet").

---

## 12. Implement in Rust — numbered checklist

Suggested home: `clients/rust/hive-core/src/gov/` (`mod.rs` state+replay, `perm.rs`, `role.rs`,
`chan.rs`, `moderation.rs`) with `settings.rs` supplying the replay driver; keep it DOM/network-free so
`hive-cli`/`hive-gui` both use it. Tick items only when the Rust differential tests in #26 pass.

1. **Constants module.** Port `P` exactly (bit 0…20, names, decimal values), `P_ALL = 0x1F_FFFF`,
   `P_DEFAULT = 1_143_040`, `OW_BITS = 96_320`, `SELF_SAFE = 1_143_040`, `WARN_PERMS = 32_816`,
   `MOD_PERMS = 50`, `MSG_MOD = 114`, `PERM_INFO` (verbatim order/wording), `META_NEED`, `MOD_NEED`,
   and the kind sets `SELF_KINDS`, `MOD_KINDS`, `CHAN_KINDS`, `LOCKED_KINDS`, `GOV_KINDS`, `AUTH_KINDS`.
   Assert the numeric values in tests (`P_ALL` etc.) so a typo can't silently change consensus.
2. **Input-format constants.** `UID_RE` (22 chars `[A-Za-z0-9_-]`), `RID_RE` (6–24), `NICK_MAX = 32`,
   `TIMEOUT_MAX = 691_200_000`, `CLAIM_WAIT = 1_209_600_000`, `LEGACY_AUTH` sentinel; `clean` semantics
   (collapse whitespace, trim, max length, UTF-16 caveat) applied exactly where upstream applies it.
3. **`GovState`** mirroring `govDefaults()`: `secured`, `v2`, `owner`, `deleted`, `roles:
   BTreeMap/HashMap<RoleId, Role>` (insertion order irrelevant; `roleOrder` is the order), `roleOrder:
   Vec<RoleId>`, `memberRoles: Map<Uid, Vec<RoleId>>`, `bans`, `timeouts`, `chans`, `moved`, plus
   roster/welcome/pick/warns. Add `Role` as in §3.1 (include `nick_same`, `nick_higher`), `Timeout
   {until,by,reason,at}`, `Ban {…}`, `ChanEntry {slow, ann, ttl, min_role, ow: {r: Map<RoleId,[u32;2]>,
   m: Map<Uid,[u32;2]>}, …}`.
4. **Second state: channel tree.** Replay `applyMeta`'s authority-relevant subset in the same pass:
   `channel` (create; create `g.chans` entry), `rename-channel`, `topic`, `delete-channel`, `order`,
   `category`, `rename-category`, `delete-category`, `category-order`, `channel-category`,
   `channel-mode`, `server`/`rename-server`. `checkChan` needs `channels.has(id)` and `checkOverride`
   may target any uid; skip only fields no auth rule reads.
5. **Replay driver.** Entry `{id: i64, at: DateTime, m: serde_json::Value, ver: Verdict, ep:
   Layer, srv: Option<String>, rk: Option<RekeyTarget>}`; on arrival: `id > applied && !defer` → apply;
   else insert sorted, rebuild if not deferred, mark dirty if deferred. Implement `rebuild()` resetting
   channel tree + gov + snapshots exactly as `rebuildMeta`.
6. **`apply_entry`** in the exact order of §10.2: set `applied`, `seen += 1`, `created_at`,
   `creator_by` (first `server` event's `by` if string else `""`), actor from verified envelope, set
   `now = parse(at).unwrap_or(0)`, `authorize`, on refusal record `ignored`/`ignored_list` (cap 200,
   oldest shifted) and return; else `describe_meta` **before** transition, `apply_gov`/`apply_meta`,
   `absorb_keys` for `KEY_KINDS`, clear `now`, push audit, push snapshot if `AUTH_KINDS` or `bot_self`
   size grew.
7. **`perms_in(a, uid, ch, at)`** exactly as `app.js:2877-2891`, in order: `!secured → P_ALL`;
   `uid none → 0`; moved → 0; `ai_shut` → 0; owner → `P_ALL`; banned → 0; union `@everyone` + member
   roles; `ADMIN → P_ALL`; if channel `chan_perms`; timeout → `p & VIEW_CHANNEL`. Use `u32` (or i64)
   arithmetic with the documented JS bitwise semantics where payload ints are involved.
8. **`chan_perms`** exactly as §6.3: announcement Send strip for non-managers (before overrides),
   `@everyone` override, combined role overrides (deny union then allow union), member override,
   minimum role, final View gate. Unknown channel = unchanged.
9. **Hierarchy helpers** `role_pos`, `top_pos` (owner Infinity; `0` default; deleted role `-1`),
   `roles_of`, `top role` comparisons with `>=` blocking, and a `below()` closure. Unit tests for:
   no roles top 0; @everyone position 0; new role appended bottom; role order freeze formula
   `len − top + 1`; deleted-role `-1`; owner ∞.
10. **`norm_role`** with `pv`/`pn` compatibility, `P_ALL` mask, `@everyone` forcing, `clean` name with
    leading-`@` strip, color regex, `nick_same/nick_higher` gated on `MANAGE_NICKNAMES|ADMIN`, and
    absent-flag defaults. Golden tests with: old app payload (no `pv`/`pn`), new payload, `perms:-1`,
    `perms: 2**32`, `nickSame:true` without Manage nicknames (must be false).
11. **Normalizers** `norm_order` (preserve missing roles) and `norm_role_list` (unique, existing, no
    `everyone`, cap 50), matching JS definitions.
12. **`auth_snap`** with exactly the fields of §10.3 (including `prot` bool, `dm`, `bot_self`, `bot_mark`,
    `bot_cfg`), value-copied (deep or persistent), pushed with the causing row id; `auth_at` binary
    search with strict `<`, `LEGACY_AUTH` before the first snapshot, current state when `row == None` or
    `row > last.id`.
13. **`authorize`** as a single ordered dispatcher reproducing §9.3/§9.4 order (common preconditions →
    pre-secured kinds → legacy branch → secured branch), returning `Option<String>` reasons. Keep the
    order; it is observable (first failing condition decides the reason, and some branches rely on
    earlier ones having run).
14. **Role authority** `check_roles` + `nick_scope`/`nick_scope_why` (bit-subset and hierarchy rules,
    owner exemption), `check_welcome`, `rp_safe`, `rp_why`, `rs_why`, `rs_apply`.
15. **Channel authority** `check_chan`/`chan_mgr_perms` + `chan_extra_why` (at least `minRole`, the
    fields whose validation decides acceptance of channel-settings; unknown fields ignored) and
    `check_override` with `OW_BITS` validity, disjointness, bit-subset and target hierarchy.
16. **Nickname authority** `check_nick`/`nick_why` (timed-out/legacy rules, same/higher scopes, owner
    target rules).
17. **Moderation authority** `check_mod` (uid regex, `MOD_NEED`, unban special case, self/owner, strict
    below-top, `TIMEOUT_MAX` relative to row time, `warn_why`) and the `apply_gov` branches for
    kick/ban/unban/timeout/warn/unwarn (roster `left`/`kicked{e}`, bans, timeouts with row-time
    judgement, warns cap `WARN_KEEP=100`).
18. **Private channels.** `can_see`, `chan_private`, `min_role` validation/effect; `ck_allowed`,
    `ck_due`, `ck_at`, `ck_cur`, `chan_key_why` (rotation/grant rules, next-version check, `kid`
    commitment, no wraps to AI members of user-only channels), `apply_chan_keys` (versions with `at`
    row id, `access` map max-merge), `row_allowed` (`c<v>` layer vs `ck_at`), `chan_layer`. Crypto
    wraps come from the key-rotation module; this layer decides **who** gets a key.
19. **Message gate.** `auth_at(row.id)` + bans + `perms_in(a, uid, ch, row.created_at)` + View gate +
    per-kind needs (`msg`: Send+Attach if files; `react`/`vote`: React; `pin`: Manage messages;
    `thread`/`check`: Send) + `ev`/`mm`/`lm` flags; thread rows use the parent channel id; sealed rows
    additionally pass `row_allowed`.
20. **Timeouts in replay:** confirm `timeout` is in `AUTH_KINDS` and the snapshot contains the timeout
    map, so a historical message is judged read-only only if the timeout row precedes it and the row
    time is `< until`; add tests for set/timed-row/lift/after-lift.
21. **As-of-row evaluation context.** A `Ctx {row_id: Option<i64>, ts_ms: i64}` passed through
    `can()`/`allowed()`; UI/CLI helpers use "now" (`iCan` equivalent). Never leak `SystemTime::now()`
    into replay; only the UI layer may use it (and should pass it explicitly rather than read a global).
22. **Input validation tolerance.** Unknown event fields ignored; unknown `k` requires `MANAGE_SERVER`
    (except in unsecured servers where it's allowed by old rules); `Number.isInteger` semantics for
    `a/d/perms`; floats rejected there but accepted for `until`; JS `ToInt32` for bitwise operands;
    missing fields are `None`/false, not errors.
23. **Acceptance API.** Return `Verdict::{Accepted, Ignored(reason)}` plus the applied changes'
    description (for audit UI). Expose `ignored_list` and `audit` so a Rust sender can wait for
    confirmation like `sendGov`/`metaVerdict` (or, for a headless CLI, at least report "inserted but not
    accepted yet").
24. **Snapshot strategy/perf.** Full clone per `AUTH_KINDS` is fine for small logs (auth snapshots are
    one per authority event, not per message); for big protected servers use `Arc` + copy-on-write of
    the maps (`roles/roleOrder/memberRoles/bans/timeouts/chans/moved/bot*`). Keep old snapshots for
    backfill; drop none, because history may arrive at any time (upstream keeps them for the session).
25. **Fuzz/robustness.** Hostile settings payloads must never panic: wrong types, huge arrays,
    non-integer bits, invalid uids, unknown kinds, deeply nested JSON, duplicate JSON keys (last wins),
    NaN/Infinity via `1e999`. Every function returns a verdict/reason, mirroring `authorize`'s
    no-throw style (the JS `try/finally` only restores `g.now`).
26. **Differential oracle.** Generate fixtures from the JS side and assert Rust equality on the full
    replay result: `g` (roles, roleOrder, memberRoles, bans, timeouts, chans, moved), `audit`/ignored
    event ids, and per-row `auth_at` projections (permission matrix for representative uids × channels ×
    row ids). Useful bootstrap: `upstream-hive/mcp/hive-mcp.mjs` already duplicates the role-picker rules
    and `upstream-hive/mcp/test.mjs` exercises them (`app.js:3086` comment) — port those cases first;
    for the rest, drive the JS replay in a headless browser/DOM shim with `window.hiveGov` (exposed in
    demo builds, `app.js:14541`) or reimplement the pure functions in a small Node harness.
27. **Compatibility vectors for the wire.** Reproduce exact role/override/timeout event payloads
    (§3.3, §6.2, §8.1) including `pv:1`, `pn:1`, and the `by`/`n` envelope extras, so events a Rust
    client signs are accepted by every JS client (signature covers the canonical JSON; see
    protocol.md/crypto.md).
28. **Documented divergences.** Maintain a short list (`docs/map/roles-permissions.md` §11): AI
    members, bot proposals, protected-server layers, owner/Administrator timeouts, `clean`'s UTF-16
    slice. Every divergence must be either implemented or surfaced as "this log is outside the Rust
    client's supported subset", never silently approximated.
29. **Security tests.** A non-owner cannot escalate via: role create/update bits, member-roles,
    channel overrides, `@everyone` edits, `role-self` (pick-safe/one-per-group/timed-out), nick scopes,
    `minRole`, timeout of a peer at/above them, ban of the owner. A timed-out/left/banned/rekeyed uid
    gets nothing; a self-assigned role can never carry more than `SELF_SAFE`; unknown bits are stripped.
30. **Regression corpus.** Keep a directory of real signed settings logs (encrypted fixtures are fine)
    covering: v2 genesis, legacy claim, role hierarchy edits, override deny/allow order, minRole,
    private channel + `chan-keys` rotation, timed-out sender history, rekey, ban/unban, plus
    deliberately refused events (ignored list). Re-run item #26 on every change.

---

## 13. Source index (function → line)

| Function / symbol | Line | Function / symbol | Line |
|---|---:|---|---:|
| `PERM_INFO`, `P` | 2768 | `checkOverride` | 3177 |
| `META_NEED` | 2804 | `setChan` / `chanOf` | 3189 |
| kind sets / `CLAIM_WAIT` | 2810 | `checkNick` / `nickWhy` | 3192 |
| `govDefaults` | 2821 | `nickScope` / `nickScopeWhy` | 3215 |
| `govInit` / `govAfterLoad` | 2844 | `checkRoles` | 3226 |
| `handleRow` | 2868 | `normRole` | 3265 |
| `permsIn` | 2877 | `normOrder` / `normRoleList` | 3286 |
| `chanPerms` | 2893 | `applyGov` | 3292 |
| `authAt` | 2907 | `describeMeta` | 3484 |
| `can` / `iCan` / `securedAt` | 2916 | `govChanged` | 3583 |
| `isOwner` / `rolePos` / `topPos` | 2919 | `gateEvent` | 3648 |
| `metaArrived` | 2944 | `mayEdit` / `mayDelete` | 3689 |
| `rebuildMeta` | 2955 | `claimable`/`mayClaim` | 3709 |
| `applyEntry` | 2965 | `composerBlock` / `myTimeout` | 3740 |
| `authSnap` | 2988 | `protLayerWhy` | 4011 |
| `authorize` | 2993 | `rowAllowed` | 4000 |
| `checkMod` | 3048 | `unlockRows` | 4220 |
| `checkWelcome` | 3062 | `checkChan` / `chanMgrPerms` | 3159 |
| `OW_BITS` / `OW_INFO` | 3174 | `srvWelcome` | 5139 |
| `canSee` | 5871 | `roleEditor` (nick scopes: 6932) | 6865 |
| `chanPrivate` | 5876 | `canEditRole` / `srvRoles` | 6832 |
| `chanExtraWhy` / `chanExtraPatch` | 5888 | `createRoleFlow` / `saveRole` | 6948 |
| `ckAllowed` / `ckDue` | 5992 | `deleteRoleFlow` / `setMemberRole` | 6969 |
| `chanKeyWhy` / `applyChanKeys` | 6009 | `memberRoleWhy` (roleSubItems: 7085) | 7060 |
| `ckAt` (chanLayer: 6047, ckHold: 6053) | 5990 | `TIMEOUTS` / `modFlow` | 7332 |
| `ckTick` / `chanSeeChanged` | 6129 | `warnWhy` / `warnApply` | 7379 |
| `chAccessTab` / `saveAccess` | 6180 | `aiShut` / `aiModeOf` | 7653 |
| `botMarkWhy` | 7681 | `botCfgWhy` | 7892 |
| `propWhy` | 8066 | `propDoneWhy` | 8084 |
| `botGovWhy` | 8039 | `BOT_MGMT` / `BOT_SELF_GOV` | 7961 |
| `clearWhy` | 24992 | `encWhy` | 25184 |
| `cemoWhy` | 25392 | `splWhy` | 28527 |
| `ttlOnly` / `ttlOk` | 18894 | `helperOnly` / `aiSettingWhy` | 7668 |
| `sendGov` / `metaVerdict` | 373 | `sendMeta` / `applyMeta` | 2627 |
| `verifyRow` / `verifyEvent` | 645 | `signEvent` / `canon` | 557 |

*Nothing under `upstream-hive/` was modified during this mapping.*
