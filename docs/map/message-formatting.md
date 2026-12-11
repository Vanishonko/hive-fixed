# Message formatting, emoji, mentions and the composer — Hive's text pipeline

Mapping date: 2026-12-11. Source studied read-only: `upstream-hive/app.js` (31,537 lines) and
`upstream-hive/style.css` (3,853 lines). No state was changed; nothing under `upstream-hive/` was written
(read/grep/glob only).

Scope: **every rule that turns a stored `t` string into what a reader sees**, and every rule that turns
what the writer typed into a stored `t` string: the inline formatter, code fences + syntax highlighting,
autolinking, `@mentions` and `@role`, Unicode emoji, big-emoji, custom server emoji `/ :shortcode:`,
message-length limits, and the composer's slash commands. This is the deep-dive companion to
`docs/map/data-model.md` (the `{k:"msg", t}` payload), `docs/map/realtime-wire.md` (where rows arrive) and
`docs/map/roles-permissions.md` (`LONG_MESSAGES`, `MENTION_EVERYONE`). It ends with a suggested Rust
token/AST shape, a numbered implementation checklist, and the expensive parts.

**The single most important fact:** none of this is CommonMark, none of it is parsed on the wire, and the
reference is a set of hand-rolled JavaScript regexes. Compatibility means reproducing those regexes'
*leftmost-match, first-alternative* behaviour (and their quirks), not a spec you can look up.

---

## 0. Headline findings (read this if nothing else)

1. **Two directions, two pipelines.** *Render:* `fillText` splits on the literal triple-backtick fence,
   then `fillLines` parses block lines, then `fillInline` runs **one** alternation regex for inline tokens;
   after that `emojify` replaces Unicode emoji and `cemoMsg` resolves custom-emoji tokens
   (`app.js:10751-11033`, `11153-11209`, `25364-25532`). *Compose:* the submit wrapper rewrites slash
   commands first, then `cbOut` converts `:shortcode:`/custom `:name:`/emoticons, then `/later`,
   `/disappear`, `/silent`, `/important` are stripped and `gtMark` sets the greentext flag
   (`app.js:20771-20815`, `30922-30948`, `18102-18107`, `13000-13042`).
2. **The inline regex has 8 alternatives in a fixed order, and that order *is* the precedence**:
   inline code > `**bold**` > `~~strike~~` > `||spoiler||` > `*italic*` > bare `http(s)` URL >
   `@mention` > `[label](url)`. There is **no nesting, no escaping, no backslash escapes**; a matched
   token's content is plain text (`app.js:10753-10779`).
3. **Block grammar is line-prefix based and checked in this order**: greentext `>` (only when the
   message's greentext view is on) → quote `>` → subtext `-# ` → heading `#{1,3} ` → list item
   (`-`/`*`/`N.`/`N)`) → paragraph (`app.js:10801-10832`).
4. **Code fences are a naive split on three backticks, anywhere in the text** (a JS `text.split` with a
   three-backtick string literal). Even indexes are text, odd indexes between fences are code blocks; an
   **unclosed fence is rendered literally** (`app.js:11024-11033`). There is no fence-length concept: a
   run of four backticks is not a fence.
5. **Syntax highlighting is 23 hand-built languages** (`rust js ts py c cpp java kotlin cs go swift php
   rb lua sh ps sql json yaml toml css html diff`) plus aliases, one dynamically-built regex per
   language, a per-language keyword/type/literal word set, and a heuristic `hlGuess` when the fence
   names no language. Anything over **HL_MAX = 60,000 chars** is not highlighted
   (`app.js:10833-11022`).
6. **Autolinking requires a scheme** (`http://`/`https://`, case-sensitive); bare domains and `www.`
   are not linked. URLs never end in `. , ; : ! ? ) ]` (the regex backtracks those away; it never
   balances parentheses). Hive message links (`#msg=…`) and invite links become chips/cards instead of
   anchors when they point at this same app URL (`app.js:10769-10794`, `20817-20852`, `5639-5664`).
7. **Mentions are cosmetic and token-wide**: `@` + 1-30 non-space/non-`@` chars becomes a
   `<span class="at">`, punctuation included (`@bob,` → `"@bob,"`). It does **not** have to start a
   word (`mailto:x@y` renders a mention `@y`). Pinging is a *separate* decision with word boundaries:
   `EVERYONE_RE` for `@everyone`/`@here`, `mentionsMyRole` for mentionable roles, name/nickname regex
   for me (`app.js:10773`, `8846-8856`, `9403-9413`, `3697-3706`).
8. **There is no distinct `@role` rendering.** `@everyone`, `@here` and `@RoleName` are all the same
   `.at` span; role pings work only for a role whose `mentionable` is true (or a sender with
   `MENTION_EVERYONE`), and only in secured servers. There is no role autocomplete.
9. **Big emoji has two rules**: standard emoji — `jumbo` pref on, text length ≤ 60 UTF-16 code units,
   text matches `ONLY_EMOJI` and contains at least one emoji codepoint (`app.js:11160`); custom emoji —
   every `<:name:id>` token resolves in this server, at most 27 tokens, and the text with tokens removed
   is ≤ 60 and blank/only-emoji (`app.js:25479-25494`). `jumbo` CSS is `font-size: 2.4em`
   (`style.css:880-881`).
10. **Message length is a permission**: 2,000 characters normally, 10,000 in DMs/group DMs and for
    signed senders with `LONG_MESSAGES` (bit 17) in an owned server; receivers silently truncate at the
    sender's limit, the composer blocks and keeps the text (`app.js:44-46`, `2768-2779`, `3648-3678`,
    `9311`, `9385`, `30938-30939`). The unit is JavaScript `.length` = **UTF-16 code units**, not bytes
    and not graphemes.
11. **Slash commands are decided before the message is transformed**, only at the start of the composer
    text, and are validated by a small declarative argument parser (`args:[{n, o, strict, rest, req,
    chk}]`) that shows hints while typing and blocks sending with a toast (text stays in the box) when an
    argument is missing/wrong (`app.js:20448-20592`, `20601-20727`, `20770-20815`).
12. **The composer's renderer is input-transforming, not rendering**: `:name:` is converted to a
    `<:name:id>` token (or to a Unicode emoji) *on send*. The renderer never turns `:name:` into a
    picture; it only resolves `<:name:id>` tokens that are already in `t` (`app.js:25521-25532`,
    `12072-12146`, `25450-25477`). All output is `textContent`/DOM nodes; no message content ever goes
    through `innerHTML`.

---

## 1. Pipeline and entry points

### 1.1 Renderer pipeline (one message)

```
m.t (string, ≤ limit)
 ├─ appendMessage: text = <div class="text">
 │   └─ fillText(text, m.t, msgFmt(s, box, m))
 │        ├─ split("```") → text segments / code blocks
 │        ├─ text segment: fillLines(el, segment, {gt, box, me})
 │        │     └─ each block line: fillInline(el, lineText)  [inline tokens]
 │        └─ code block: codeBlock(src)  [language, highlightInto, Copy button]
 ├─ text.dataset.es = msgPack(m)          (sender's emoji style)
 ├─ emojify(text, es, true)               (Unicode emoji → text/img, .emo wrappers)
 ├─ if standard big-emoji rule → text.classList.add("jumbo")
 ├─ (edited / pre-encryption / pin / silent / important tags appended)
 ├─ long fold: > 1500 chars or > 25 lines → .collapsed + Show more
 ├─ body-level: emojify(body) (viewer style, for names/chips)
 └─ cemoMsg(s, body, m)                   (<:name:id> → pictures, custom big-emoji)
```

`msgFmt` (`app.js:18071`) is the options object:

```js
function msgFmt(s, box, m) { return { gt: gtOf(m), md: prefs.chat.md, box, me: s.me }; }
const gtOf = (m) => prefs.chat.gtView === "green" || (prefs.chat.gtView === "sender" && !!m.gt);
```

- `o.md === false` short-circuits the whole thing to `fillPlain` (links + mentions only; no blocks, no
  fences, no greentext) — `app.js:11024-11033`, `18858-18873`.
- `o.gt` turns `>` lines into greentext instead of quotes; `m.gt` is a signed payload flag set when the
  sender has "My > lines are greentext" on (`gtMark`, `app.js:18073`). Viewer choice (`gtView`):
  `"sender"` (default: as sent), `"quote"` (always quotes), `"green"` (always greentext)
  (`app.js:18852-18856`, `18069`).
- `o.box`/`o.me` are used by `>>12345` links and the `(You)` suffix (`app.js:18074-18081`).
- Thread messages use the same `appendMessage` (`app.js:13723-13730`), so rendering is identical.
- A message whose `t` is empty/whitespace and has no files or view-once attachments is dropped on arrival
  (`app.js:9312`); a files-only message gets no `.text` container unless it is edited or pinned
  (`app.js:11153`).
- The composer's formatting preview ("mdPreview") calls the same `fillText` pipeline on
  `cbOut(typing text)` with `{gt: prefs.chat.gt, md: prefs.chat.md}`, so preview and log cannot drift
  (`app.js:20414-20441`). If a Rust client builds a composer preview, reuse `parse_message` on the
  transformed text.

### 1.2 Composer pipeline (one send)

```
keydown/input
 ├─ updateSlash(k)          — "/…" hints and argument validation
 ├─ updateMention()         — main composer only
 ├─ updateEmojiSug()        — main composer only
 └─ shortcodeTyped()        — main composer only, on insert
form.requestSubmit()
 └─ wrapComposer(k)          (app.js:20771)
     ├─ slashCommand(warnBang(ta.value))  → err (toast, stay) | run (clear+execute) | text (replace)
     └─ original onsubmit    (app.js:30922 main / 13816 thread)
         ├─ text = cbOut(ta.value).trim()   — cemoOut, replaceShortcodes, emoticonize
         ├─ length check: text.length > myMaxLen → toast, stay
         └─ submitComposer(text) / submitThread(text)
             ├─ /later → text, at          (laterCmd)
             ├─ /disappear → text, sec     (disappearCmd)
             ├─ /silent | /important       (kept in the text family; flags sl/im)
             ├─ reply payload, gtMark, view-once, sendCheck (preview / long confirm)
             └─ sendOptimistic → payload {k:"msg", t, gt?, sl?, im?, re?, exp?, at?}
```

The **order matters** and is easy to get wrong: slash-command transformation → shortcodes/custom-emoji
tokens/emoticons → `/later` → `/disappear` → `/silent`/`/important` → reply/gt/preview.

### 1.3 Preferences that change rendering (all in `prefs.chat`)

`CHAT_DEF` (`app.js:14662-14675`), normalised by `normChat` (`app.js:14677-14694`):

| key | default | effect |
|---|---|---|
| `md` | `true` | false → `fillPlain`: no formatting at all (links and `@mentions` still work) |
| `jumbo` | `true` | big-emoji rule on/off |
| `gt` | `false` | my `>` lines go out with the signed `gt:true` flag |
| `gtView` | `"sender"` | `"sender"` \| `"quote"` \| `"green"` |
| `emojiType` | `true` | on send: `:name:` custom → token, `:shortcode:` → Unicode; also live as you type (main box) |
| `emoticons` | `false` | on send: `:)` etc. → emoji |
| `mention` | `true` | `@` autocomplete popup (main box only) |
| `emojiSug` | `true` | `:na` suggestion popup (main box only) |
| `slash` | `true` | slash hints popup; commands still run when off |
| `pv` | `{}` | per-server "preview before sending" flag |
| `long` | `0` | confirm dialog over 500/1000/1500 chars |
| `enter` | `"send"` | `"ctrl"` = Ctrl/Cmd+Enter sends |
| `files` | `true` | file previews (outside text scope) |

Emoji style is separate and device-local, not in the synced `prefs.chat`: `S.emoji` (localStorage
`hive-emoji`, `native`/`apple`/`twitter`), `S.emojiMine` (`hive-emoji-mode`), and a per-message `es`
payload field; `msgPack(m)` picks the pack (`app.js:960-995`, `1060-1105`).

Safety invariant: every token in this document becomes either a text node or an attribute/`title`; the
only `innerHTML` used near messages is the static `"<span>new</span>"` marker (`app.js:11099`). A Rust
renderer must therefore keep escaped text as text, never as markup.

---

## 2. Top level: code fences (`fillText`)

`app.js:11024-11033`:

```js
// o: {gt, md: false (as typed: only links and @mentions), box, me} (chat box settings: msgFmt)
function fillText(el, text, o = {}) {
  if (o.md === false) return fillPlain(el, text);
  const parts = text.split(/```/);
  parts.forEach((part, idx) => {
    if (idx % 2 === 1 && idx < parts.length - 1) el.append(codeBlock(part)); // highlighted, with a Copy button
    else {
      fillLines(el, idx % 2 === 1 ? "```" + part : part, o);
    }
  });
}
```

Exact consequences to port:

1. **Any** run of exactly three backticks toggles code, even mid-word and on the same line
   (`a```b```c` → text `a`, code `b`, text `c`). A run of four backticks is **not** a fence — the first
   three open it and the fourth falls into the content, so the string "four backticks + x + three
   backticks" renders `x` as text, never as a four-backtick fence.
2. The **last odd part** (an unclosed fence) is *not* code: the three-backtick marker is prepended back
   and the part is rendered as ordinary text, so an opening fence followed by `foo` on a new line
   displays the fence marker literally. This means a half-typed fence never eats a message.
3. Code blocks do **not** participate in inline or block parsing; the only processing is the optional
   language token and one trailing newline strip (see §3).
4. Fence splitting happens before everything else, so inline tokens outside fences cannot span a fence.

---

## 3. Code block: language token, highlighting, markup

`codeBlock` (`app.js:10996-11022`):

```js
function codeBlock(src) {
  const m = src.match(/^([\w+#.-]{0,20})[ \t]*\r?\n/);
  const lang = m ? m[1] : "", body = (m ? src.slice(m[0].length) : src).replace(/\r?\n$/, "");
  ...
  const k = hlLang(lang) || (lang ? null : hlGuess(body));
  if (k && highlightInto(code, body, k)) code.dataset.lang = k;
  else code.textContent = body;
```

- **Language token rule**: the block's first line may be nothing but `[\w+#.-]{0,20}` (ASCII word chars,
  `+ # . -`) plus tabs/spaces, then a newline. A leading space (for example a space right after the
  opening fence before `rust`) or an unfamiliar shape makes
  `lang = ""`, i.e. no language; then `hlGuess` may still guess. A **recognised name is required for a
  named language**: if the token looks like a language but is not in the tables (`lang` non-empty,
  `hlLang` null), there is **no guess** and the block stays plain.
- `body` has one trailing `\r?\n` removed (rendered as one `<pre><code>`; CSS `white-space: pre`, so
  internal newlines and spaces are literal, `tab-size: 4`).
- Label and Copy button: `div.codeblock` > `div.codeblock-bar` (`span.cb-lang` = `(lang || k).toLowerCase()`,
  `button.cb-copy` writes the body to the clipboard) + `pre > code`. `.codeblock-bar` is hover-only
  (always visible on touch) — `style.css:264-275`.
- `code.dataset.lang = k` only when highlighting actually happened; a theme hook.

### 3.1 Language table (`HL_LANGS`, `app.js:10833-10879`)

Each entry: `kw` keywords, `ty` types, `lit` literals, comment markers (`line`, `block`, `hash`), quote
characters (`q`), plus flags: `rust` (lifetimes/attributes/raw strings), `deco` (`@annotation`),
`triple` (Python triple quotes), `pre` (C preprocessor), `vars` (`$var`/`${…}`), `sym` (Ruby symbols),
`css`, `keys` (YAML/TOML/JSON keys), `ci` (case-insensitive: `ps`, `sql`), `markup` (html), `diff`.

Canonical keys (23):

```
rust  js  ts  py  c  cpp  java  kotlin  cs  go  swift  php  rb  lua  sh  ps  sql  json  yaml  toml  css  html  diff
```

Aliaes (`HL_ALIAS`, `app.js:10880-10883`), verbatim shape:

```
rs→rust; javascript,jsx,mjs,cjs,node→js; typescript,tsx→ts; python,python3,py3,gd,gdscript→py;
h→c; c++,cc,cxx,hpp,hh,ino→cpp; kt,kts→kotlin; csharp→cs; golang→go; ruby→rb;
bash,shell,zsh,console,shellsession,fish,dockerfile,makefile→sh; powershell,ps1,pwsh,psm1→ps;
psql,pgsql,plpgsql,postgres,postgresql,mysql,sqlite→sql; jsonc,json5→json; yml→yaml; ini,cfg,conf→toml;
scss,sass,less→css; xml,svg,htm,vue,svelte,xhtml→html; patch→diff; c#→cs
```

`hlLang` = exact lowercase table hit, else alias, else null (`app.js:10884`). Unknown language and no
guess → plain text; the raw token is still shown as the label.

### 3.2 The highlighter contract (`highlightInto`, `app.js:10928-10979`)

- `HL_MAX = 60000`: longer code is not highlighted (returns false → plain `textContent`).
- One cached `RegExp` per language, built by `hlRegex` (`app.js:10888-10917`) with **named groups**
  `(?<c>…)` comment, `(?<x>…)` extra, `(?<s>…)` string, `(?<n>…)` number, `(?<w>…)` word, flags `gm`.
  The `HL_END = "(?![\\s\\S])"` sentinel makes unterminated block comments/strings match to end of input.
  Order inside the regex is: comments, extras, strings, numbers, words — that is the tie-breaker.
- Every token becomes `span.hl-<class>` with `textContent`; everything else is plain text.
- Word tokens are classified in this order (`app.js:10954-10959`): `kw` → `hl-k`; `lit` → `hl-l`;
  `ty` → `hl-t`; (Rust only) next char `!` → `hl-x`; else next non-space char `(` → `hl-f` (function
  call; sticky `HL_NEXT = /\s*(.)/y` continues at the token's end); else capitalised ASCII word in a
  non-`ci` language → `hl-t`; else plain.
- Class map: `hl-k` keyword, `hl-t` type, `hl-l` literal, `hl-f` function, `hl-x` extra (attribute,
  decorator, `$var`, symbol, CSS selector/`@rule`/`--var`, Rust lifetime/macro), `hl-a` attribute/key
  (CSS property position; JSON/YAML/TOML keys — a quoted string token immediately followed by optional
  spaces and `:` also becomes `hl-a`), `hl-n` number,
  `hl-s` string, `hl-c` comment (italic in CSS), `hl-add`/`hl-del` diff lines. Colours:
  `style.css:258-275`.
- `html`/`xml`: `hlMarkup` (`app.js:10967-10979`) is a small state machine — comments `hl-c`; inside a
  tag `<…>`: tag delimiters `hl-k`, attribute names before `=` `hl-a`, quoted values `hl-s`; text
  between tags stays plain.
- `diff`: line-by-line (`app.js:10934-10941`): `+++`/`---` header lines `hl-k`, `+` `hl-add`, `-`
  `hl-del`, `@@` `hl-x`, rest plain.
- Unknown-language guess `hlGuess` (`app.js:10981-10995`): JSON, HTML, diff, Rust, Python, C/C++, Go,
  Java, SQL, TS/JS, shell — only for `lang === ""`, only for bodies ≥ 12 chars. It is a battery of
  heuristics on `text` (first match wins in the listed order); do not over-engineer it, but copy the order.
- The same `highlightInto` is used for code **file previews** (`app.js:29403`, `kind.ext`/`json`), so a
  Rust implementation should expose it as a standalone function.

Token kinds a Rust highlighter must be able to emit (minimum): `Plain`, `Keyword`, `Type`, `Literal`,
`Function`, `Extra`, `Attr`, `Number`, `String`, `Comment`, `DiffAdd`, `DiffDel`. Precedence inside one
language = comment > extra > string > number > word, with word sub-classification as above.

---

## 4. Block layer (`fillLines`)

`app.js:10796-10832`; the `>` line handling depends on `o.gt`:

```js
const MD_HEAD = /^(#{1,3})\s+(\S.*)$/;
const MD_SUB = /^-#\s+(\S.*)$/;
const MD_UL = /^(\s*)[-*]\s+(\S.*)$/;
const MD_OL = /^(\s*)(\d{1,9})[.)]\s+(\S.*)$/;
function fillLines(el, text, o = {}) {
  const lines = text.split("\n");
  let buf = "", list = null;
  const flush = () => { if (buf) { fillInline(el, buf); buf = ""; } };
  const block = (tag, cls, content) => { flush(); list = null; const d = ...; fillInline(d, content); el.append(d); return d; };
  lines.forEach((line, i) => {
    let m;
    if (o.gt && line[0] === ">") {
      const ql = line.match(GT_LINK);
      if (ql) { const d = block("div", "gt-line", line.slice(ql[0].length)); d.prepend(gtLink(ql[1], o)); }
      else block("div", "greentext", line);
    }
    else if (/^>\s?/.test(line)) block("div", "quote", line.replace(/^>\s?/, ""));
    else if ((m = line.match(MD_SUB))) block("div", "md-sub", m[1]);
    else if ((m = line.match(MD_HEAD))) block("div", "md-h md-h" + m[1].length, m[2]);
    else if ((m = line.match(MD_UL) || line.match(MD_OL))) { …list… }
    else { list = null; buf += line + (i < lines.length - 1 ? "\n" : ""); }
  });
  flush();
}
```

Rules, in evaluation order (this order *is* the block precedence):

1. **Greentext** (`o.gt` only): any line whose first char is `>` (column 0). `GT_LINK = /^>>(\d{1,18})(?!\d)/`
   is checked first: line becomes `div.gt-line` with a prepended `a.gt-link` labelled `>>id` (+` (You)` if
   mine) and the rest of the line as inline content; otherwise the whole line (the `>` kept) becomes
   `div.greentext` with inline content (`app.js:10808-10812`, `18074-18081`).
2. **Quote**: otherwise any line matching `/^>\s?/` → `div.quote` with the `>` and **one** optional
   whitespace char stripped; the rest is inline-parsed. Leading spaces stop it being a quote
   (`^>` is column 0). This is a line block, not CommonMark `>>>`/nested blockquote.
3. **Subtext**: `^-#\s+(\S.*)$` → `div.md-sub` (small muted line, `style.css:1184`).
4. **Heading**: `^(#{1,3})\s+(\S.*)$` → `div.md-h md-h1|2|3` (levels 1-3 only; `####` is a paragraph;
   `#tag` without a space is a paragraph).
5. **List item**: `^(\s*)[-*]\s+(\S.*)$` (unordered) or `^(\s*)(\d{1,9})[.)]\s+(\S.*)$` (ordered).
   - Consecutive items of the same orderedness share one `ul.md-list`/`ol.md-list`; a switch
     (unordered↔ordered) or any other line type closes it and starts a new one.
   - `ol.start` = the first number when ≠ 1, capped at `1e9`.
   - Indent `m[1]` with tabs replaced by two spaces; **≥ 2 chars** → `li.md-in` (one level deeper, circle
     / lower-alpha), no deeper nesting.
   - Item content (group 2 for `-`/`*`, group 3 for ordered) is inline-parsed.
6. **Paragraph**: everything else accumulates into one buffer with `"\n"` separators (an empty line is
   just an empty line) and is flushed as a run of inline nodes inside `div.text`. `.text` is
   `white-space: pre-wrap; overflow-wrap: anywhere` (`style.css:250`), so **newlines are preserved by
   CSS, not by a `<br>` token** — a Rust AST should keep `\n` inside paragraph text runs. There are no
   paragraph wrappers beyond the single `.text` container.
7. Nesting: none. Block content is always a flat inline run; a `- ` item's text cannot contain a heading.
8. Trailing spaces are not trimmed anywhere (except `span.at` lookup in `atShown`, §7).

Inline parsing also runs on quote/greentext/gt-line/heading/subtext/list-item text, so `**x**` works
inside all blocks.

---

## 5. Inline layer (`fillInline`)

`app.js:10751-10779`, verbatim regex:

```js
const INLINE_RE = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(~~[^~\n]+~~)|(\|\|[^|\n]+\|\|)|(\*[^*\s][^*\n]*\*)|(https?:\/\/[^\s<>"']+[^\s<>"'.,;:!?)\]])|(@[^\s@]{1,30})|(\[([^\[\]\n]{1,200})\]\((https?:\/\/[^\s<>"'()]{1,2000})\))/g;
```

`fillInline` iterates `text.matchAll(INLINE_RE)` and appends `text.slice(i, m.index)` as a text node
before each match; the capture-group map is: 1 code, 2 bold, 3 strike, 4 spoiler, 5 italic, 6 URL,
7 mention, 8 outer masked link (unused), 9 label, 10 href. Order in the alternation = precedence at the
same start position; combined with global leftmost search this fully defines the grammar.

### 5.1 Token table (rendering + precedence)

| # | Capture | Syntax | Node | Content rule |
|---|---|---|---|---|
| 1 | m[1] | `` `code` `` | `<code>` | 1+ chars, no backtick, **no newline**; content plain (not parsed) |
| 2 | m[2] | `**text**` | `<b>` | 1+ chars, no `*`, no newline; content plain |
| 3 | m[3] | `~~text~~` | `<s>` | 1+ chars, no `~`, no newline; content plain |
| 4 | m[4] | `\|\|text\|\|` | `<span class="spoiler">` | 1+ chars, no `\|`, no newline; `title="Spoiler, click to show"`; click toggles `.shown` (`style.css:397-399`) |
| 5 | m[5] | `*text*` | `<i>` | first char after `*` is **not** `*` and **not** whitespace; rest has no `*`/newline; ✓ `*a*`, `*a *`; ✗ `* a*`, `**` |
| 6 | m[6] | `https://…` / `http://…` | `<a>` (or chip/card) | scheme case-sensitive; 1+ chars then a final char **not** in `. , ; : ! ? ) ]`; no whitespace `<>"'`; see §6 |
| 7 | m[7] | `@name` | `<span class="at">` | `@` + 1-30 chars, none whitespace, none `@`; see §7 |
| 8 | m[9],m[10] | `[label](https://…)` | `<a class="masked">` | label 1-200 chars, no `[ ]`/newline; href 1-2000 chars http(s), no whitespace `<>"'()`; `title` = real href; anti-phishing host note see §6 |

For a Rust parser this yields this **precedence order** (rank 1 wins a tie at the same position):
`code > bold > strike > spoiler > italic > bare URL > mention > masked link`.

Quirks a Rust port must decide to copy or deliberately improve (copying is safer for UI parity):

- **No escaping**: `\*x\*` still becomes italic; backslash is plain text.
- **No nesting**: `**a *b* c**` is *not* bold(b + italic). Because bold forbids `*` inside, the scan
  finds no bold at 0, then italic matches `*a *` at index 1: the output is
  `Text("*") Italic("a ") Text("b* c**")`. Content of every token is inert text (`textContent`), so a
  bold containing `[x](https://a.b)` does not link.
- Unclosed delimiters are plain text; adjacent tokens work (`**a****b**` is two bolds).
- Trailing punctuation is trimmed only for bare URLs; `@bob,` keeps the comma inside the mention span.
- `:shortcode:` is not an inline token at all (composer-only, §10).
- Emoji are not inline tokens either; they are a post-pass over text nodes (§8).
- The parser is O(n·alternatives) per block; it is fast. A hand-written byte scanner with the same
  alternatives/order is the faithful Rust translation (no regex crate backtracking semantics needed).

`fillPlain` (markdown off) is the same scan with only two alternatives
(`app.js:18859-18873`): bare URL (same pattern) and `@mention` (same pattern). Unordered/ordered block
list/heading/quote/fence syntax stays literal text.

---

## 6. Link detection, autolinking, chips

### 6.1 Bare URLs

- Pattern (both modes): `https?:\/\/[^\s<>"']+[^\s<>"'.,;:!?)\]]` — **scheme required**, case-sensitive,
  no `ftp:`/`mailto:`/bare domain/`www.`. The greedy prefix plus the restricted final char effectively
  trims a trailing `. , ; : ! ? ) ]`; it does not balance parentheses.
- Rendered as `<a href=url target="_blank" rel="noopener noreferrer">url</a>` *unless* the URL is a
  **Hive message link** (→ chip) or an **invite link** (→ card): `msgChip(tok) || inviteCard(tok)`
  (`app.js:10769-10772`).
- Hive message link: same origin+pathname as the app page and hash matching
  `#msg=([0-9a-f]{16})\.([A-Za-z0-9_-]{8,40})\.(\d{1,18})(?:\.([A-Za-z0-9_-]{8,40}))?` — server-id
  prefix (public), channel id, numeric message id, optional thread id (`app.js:20817-20828`). Rendered as
  `a.msg-chip` with a chat icon and a label: "Message in a server you're not in" | "🔒 A channel you don't
  have access to" | `[Server › ](🔓/#)channel[ › 🧵 thread] › message`; title "Jump to this message" /
  "You can only open links to servers you're in" (`app.js:20836-20852`). The document-level click handler
  intercepts and calls `jumpToMessage` instead of navigating (`app.js:22669-22675`).
- Invite link: same origin+pathname and an invite secret in the hash → `span.invite-card` (icon/banner,
  "You've been invited to a Hive server", Join/Open button); protected invites get a "Protected server"
  variant (`app.js:5639-5664`).
- In **code** / code blocks: not parsed at all (code block content is never inline-scanned).

### 6.2 Masked links `[label](https://…)`

`maskedLink` (`app.js:10780-10794`) re-parses the href with the URL API and refuses anything whose
protocol is not `http:`/`https:` (falls back to literal text). Output: `<a class="masked"
href=… target=_blank rel=noopener noreferrer title=href>label</a>`; if the label *looks like* a different
host (`label.match(/(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[\/:?#]|$)/i)` and it differs from
the real hostname after stripping `www.`), an extra `<span class="masked-host"> (real.host)</span>` is
appended — the anti-phishing measure (`style.css:1189-1190`). Label may be empty-looking punctuation;
href cannot contain `(`, `)`, spaces, `<>"'`. A masked link is **never** turned into a message
chip/invite card (only bare URLs are).

### 6.3 Not link-related

YouTube/embeds (`YT_RE`, `renderMsgExtras`) are a separate post-text pass and not part of the text
grammar; likewise file previews and GIF cards. Mention them in a Rust UI plan only after the text AST.

---

## 7. Mentions and `@role`

### 7.1 Rendering

- Inline capture: `@[^\s@]{1,30}` — any `@` anywhere (no word-boundary before it), 1-30 chars, ends at
  whitespace or another `@`. So `email@example.com` contains a mention token `@example.com`, `@@x` is
  `@` text followed by the mention `@x`, and `@bob,` includes the comma.
- Node: `<span class="at">shownText</span>`; `title` is set **only if** `shownText !== tok`
  (`app.js:10773`). `shownText = atShown(tok)` (`app.js:8846-8856`): if the viewer gave a member a
  private nickname, `@RealName` is displayed as `@MyNickname`; the token is stripped of trailing
  `.,!?;:)\]}'"` for the lookup, but the suffix is preserved in the output. The message payload is never
  rewritten — the sender's name travels as text, and other clients show the real name.
- Clicking an `.at` inside `.text` looks the name up among the current server's members and opens that
  profile; the trailing punctuation is stripped for the lookup (`app.js:7297-7304`). Right-click uses
  `personAt` (`app.js:12673-12686`). If the text is not a member name nothing happens (roles,
  `@everyone`, `@here`).
- Row-level: if the message mentions me (`mentionsMe(m.t, m.ev, s)`), the `.msg` row gets the class
  `mention`; keyword alerts add `keyword` (`app.js:11107`, `11157`, `14936`). This is chrome around the
  text, not a different token.

### 7.2 Pinging (separate from rendering)

`mentionsMe` (`app.js:9403-9413`) and `mentionsMyRole` (`app.js:3697-3706`):

- `EVERYONE_RE = /(^|[^\w@])@(everyone|here)(?![\w])/i` — only when the message may ping everyone: on a
  row that went through `gateEvent`, `m.ev` is `P.MENTION_EVERYONE` (bit 7) for a signed row in an owned
  server, and `true` for every row in an unclaimed/legacy server (`app.js:3657`); an unsigned row in an
  owned server is dropped there and never renders at all (`app.js:3660`). Bots can additionally have
  "everyone" switched off (`botWhy(..., "everyone")`).
- My account name or my server nickname: `(^|[^\w@])@name(?![\w])` with `iu`, name escaped; e.g. `@v`
  does not ping "vasko".
- Roles: for every role I hold (not `@everyone`), if `role.mentionable || senderMayPingEveryone` and the
  text matches `(^|[^\w@])@RoleName(?![\w])`, it pings. Only in secured servers.
- Note the asymmetry: rendering accepts `x@name` (no boundary), pinging does not; rendering accepts
  `@Role`, pinging depends on the role's `mentionable` flag.
- There is no autocomplete for roles; `@` autocomplete lists people only (`mentionCandidates`,
  `app.js:10236-10255`): online members → roster → recent authors, up to 80 names, typed input matched
  case-insensitively by server nickname (else name) or the viewer's private nickname; max 8 rows. The
  inserted text is always the **name everyone sees** (`srvName`), never the private nickname
  (`app.js:10236-10288`, `12798-12807`). Main composer only (the thread composer has no mention popup;
  `updateMention` reads `#text`).
- `insertMention(name, intoThread)` is also used by author-name clicks and message-menu "Mention"
  (`app.js:11139`, `11971`, `12625`), adding `@name ` with a leading space when needed.

`@everyone`/`@here`/`@Role` all render identically to `@person` (`.at` span). This is the correct answer
to "how are `@role` mentions rendered": **as plain mention text, with no role chip, no colour, no
distinct class.**

---

## 8. Unicode emoji: replacement and hover names

`emojify(root, pack, wrap)` (`app.js:1066-1105`):

- Uses `Intl.Segmenter` (UAX #29 grapheme clusters), so `👍🏽`, ZWJ sequences, flags, keycaps are one
  cluster. Rust: use a grapheme crate; this is one of the two genuinely expensive Unicode pieces.
- TreeWalker over text nodes; **skips** anything under `code, pre, textarea, input`; skips subtrees
  marked `[data-es]` other than the root (the message text has its own style, names another).
- Emoji tests (`app.js:978-980`):
  - `EMOJI_TEST = /\p{Extended_Pictographic}|\p{Regional_Indicator}|\u20E3/u` (does the cluster contain
    emoji? keycap combining mark counts);
  - `ONLY_EMOJI = /^(?:\p{Extended_Pictographic}|\p{Emoji_Component}|\s)+$/u` (big-emoji; allows spaces);
  - `ONE_EMOJI = /^(?:\p{Extended_Pictographic}|\p{Emoji_Component})+$/u` (a single reaction emoji).
- **Text-style exclusion**: a single-codepoint cluster with `codePoint < 0x2600` (©, ®, ™, arrows) is
  left as text.
- For each emoji cluster: if the pack is an image pack (`apple`, `twitter`) → `<img class="emoji">`
  from that CDN; if `native` → a text node *when the system can draw it*, else a Twemoji fallback image
  (`emojiGlyph`, `app.js:1060-1064`; the drawability probe is `canDraw`, a canvas `measureText`/pixel
  compare cached per emoji, `app.js:1004-1035`). **A Rust/egui renderer should treat everything as
  drawable** (egui has no per-glyph fallback measurement) or take a static table; do not port `canDraw`.
- `wrap = true` for message text: emoji left as text are wrapped in `<span class="emo">` so a pointerover
  handler can add a `title` with the `:name:` (`emojiHoverEl`/`emojiHover`, `app.js:12206-12246`, reverse
  map from the shortcode data, first code wins, VS16/skin tones ignored). Cosmetic; optional in Rust.
- Sender vs viewer style: the message text carries `data-es` = the sender's `es` payload field; `msgPack`
  returns the sender's pack unless the viewer chose "always my style" or the message predates `es`
  (`app.js:982-984`); `emojify(text, es, true)` then a second `emojify(body)` with the viewer's pack for
  names/chips (`app.js:11158-11208`).

Images carry `alt` = the emoji char and class `emoji`; message text images get `title` only through the
hover pass, not inline.

---

## 9. Big-emoji rule

Two independent conditions add `jumbo` to the `<div class="text">`; `.text.jumbo` is `font-size: 2.4em;
line-height: 1.2` and its emoji images `1.25em` (`style.css:880-881`, `3705`).

Standard emoji (`app.js:11160`):

```js
if (prefs.chat.jumbo && m.t && m.t.length <= 60 && ONLY_EMOJI.test(m.t) && EMOJI_TEST.test(m.t)) text.classList.add("jumbo");
```

- `m.t.length` is **UTF-16 code units** (a flag `🇧🇬` is 4, `👍🏽` is 4, `❤️` is 2). A Rust port must
  count `t.encode_utf16().count()`, not `chars()` and not bytes.
- `ONLY_EMOJI` allows whitespace and `Emoji_Component` (skin-tone modifiers, ZWJ, keycap) but every
  non-space char must be emoji-like; `EMOJI_TEST` requires at least one real pictograph/RI/keycap. So
  `"👍"`, `"👍🏽 ❤️"` are jumbo; `"123"` and `"👍 ok"` are not.
- Long-custom-token texts are handled by the second rule below; the standard rule runs on the raw text.

Custom emoji (`cemoMsg`, `app.js:25479-25494`):

```js
const r = cemoFill(s, body), text = body.querySelector(":scope > .text");
if (text && r.n && r.ok === r.n && r.n <= 27 && prefs.chat.jumbo && typeof m.t === "string" && m.t.includes("<:")) {
  const rest = m.t.replace(CEMO_TOK, "");
  if (rest.length <= 60 && (!rest.trim() || (ONLY_EMOJI.test(rest) && EMOJI_TEST.test(rest)))) text.classList.add("jumbo");
}
```

- Every token found in the body must resolve (`r.ok === r.n`), at most 27 tokens, and after removing
  tokens from the **raw `m.t`** at most 60 UTF-16 units remain, and what remains is blank or only
  Unicode emoji. A message mixing custom and standard emoji is jumbo; a message with text is not.
- `jumbo` is applied after `emojify`, so the images are already in the DOM; CSS sizes them 1.25em.

---

## 10. Custom server emoji and `:shortcode:`

Two different mechanisms that look similar in the composer. Do not merge them.

### 10.1 Custom server emoji: `<:name:id>` tokens

`app.js:25364-25532`; UI in Server settings → Emoji. Token grammar:

```js
const CEMO_TOK = /<:([a-z0-9_]{2,32}):([A-Za-z0-9_-]{8,24})>/g;   // in text
const CEMO_ONE = /^<:([a-z0-9_]{2,32}):([A-Za-z0-9_-]{8,24})>$/;  // one reaction key
const CEMO_NAME = /^[a-z0-9_]{2,32}$/;
const CEMO_ID = /^[A-Za-z0-9_-]{8,24}$/;
```

- A server has at most **50** emoji; names unique, 2-32 of `[a-z0-9_]`; pictures PNG/JPEG/GIF/WebP,
  normalised in the uploading browser to a 128 px square WebP (a GIF up to 190 KB is kept as it is so it
  stays animated) and stored encrypted with the server key; uploads need `MANAGE_EMOJI` (bit 18),
  signed, never in DMs.
- **Rendering** (`cemoFill`): a text-node walker over the rendered body that skips
  `code, pre, textarea, input, .meta` (so code, author names and `>>`/reply metadata are untouched) and
  replaces each token with `<img class="emoji cemoji" alt=":name:" title=":name:">` when the id resolves,
  else with the literal text `:name:`. Resolution (`cemoFind`): in a server, only that server's emoji
  map; in a DM/group DM, any server I'm in. The name inside the token is only fallback text — a token
  copied from another server, or one whose emoji was deleted/renamed, renders as `:name:`.
- The picture is decrypted lazily (`cemoImg`, blank GIF placeholder until ready; on failure → text
  `:name:`). This image/decryption pipeline is outside the text AST but the renderer must produce a
  "custom emoji id" node that the image layer can fill.
- **Composer → stored text**: typing `:name:` (closing colon) or `:na…` suggestions, or the picker's
  "This server" section, inserts the token immediately (`cemoTyped`, `cemoSug`, `cemoPickItems`,
  `app.js:25503-25519`); on send, `cemoOut` rewrites every `:name:` that matches an emoji of the **open
  server** into a token, 20 passes to catch back-to-back `:a::b:`, skipping anything inside code
  (`inCode`) (`app.js:25521-25532`). In DMs no server is "open" (`cemoList` empty) so typed `:name:` is
  left alone; a token already in a message still resolves from any of my servers at render time.
- Tokenisation re-checks code spans: `inCode(text, pos)` (`app.js:12110-12114`) walks a regex with two
  alternatives — a triple-backtick fence to its closing fence **or the end of the text**, and a
  single-backtick same-line span to its closing backtick **or the end of the text** — and returns true
  when `pos` falls inside a match. An unclosed fence, or an unclosed span that runs to the end of the
  text, therefore counts. It is used only by the composer transforms, not by `fillInline`.
- Reactions use the same token as their key; a reaction whose id doesn't resolve is not a valid emoji
  reaction at all (`oneEmoji` rejects it — old clients).

### 10.2 Global `:shortcode:` (Unicode emoji by name)

`app.js:12072-12146`, default on (`emojiType`). Composer-only conversion, **never at render time**:

- Data: `emojibase-data@16.0.3` GitHub + iamcal shortcode lists loaded from jsDelivr with SRI, keyed by
  hexcode; names are lowercased; emoji with no official code get a name from their label. A skin-tone
  preference (`hive-skin`, 0-5) is applied from `it.skins`.
- Live: after the closing colon of `:name:` (regex `SC_DONE = /(^|[^\w:/]):([a-z0-9_+-]{1,40}):$/i`),
  with the caret collapsed and only on `insert*` input events; custom-emoji names are tried first
  (`cemoTyped`), then global; skipped inside code; a leading word char, `:` or `/` before the colon
  disqualifies it so times and URLs are safe.
- Typing suggestions: `SC_TYPING = /(^|[^\w:/]):([a-z0-9_+-]{2,40})$/i`, in-code excluded, suggestions
  ranked exact → prefix → substring, then quick-reaction/recent first, shorter names, Unicode order;
  at most **8** rows, the open server's custom emoji first (`app.js:12149-12193`).
- On send: `replaceShortcodes` with `(^|[^\w:/<]):([a-z0-9_+-]{1,40}):/gi` (note the extra `<` exclusion
  so a custom token's tail is not matched), 20 passes for `:fire::fire:`, `inCode` skipped, only if the
  shortcode data has loaded (it is fetched lazily; a failed fetch retries after 30 s).
- Result stored in `t` is the **Unicode emoji character**, so the renderer sees no `:name:` from this
  path. (A `:name:` that arrives in `t` from another app stays literal text; there is no render-time
  shortcode conversion.)
- Hovering an emoji in a message shows `title=":firstcode:"` (cosmetic; needs the reverse map).

### 10.3 Emoticons (default off)

`EMOTICONS` map and `emoticonize` (`app.js:18094-18101`): `:) :-) :( :-( :D :-D ;) ;-) :P :p :-P :O :o
:'( <3 </3 :| XD :*`; only as a whole word (preceded by start/whitespace, followed by end/whitespace or
`.,!?`), never inside code; replaces with the Unicode emoji on send **after** shortcodes.

---

## 11. Message-length limits by permission

Constants (`app.js:44-46`): `MAX_LEN = 2000`, `LONG_MAX = 10000`, `CT_MAX = 12000` (DB row `ct` limit;
longer rows are deflated first, and a row that still does not fit raises "Too long after encryption:
shorten it a bit").

Permission: `P.LONG_MESSAGES = 1 << 17` (bit 17), label "Send long messages" — "Messages up to 10,000
characters instead of 2,000. Older versions of Hive can't read the longest ones"
(`app.js:2768-2779`, `2796`).

### 11.1 Limit selection

| Situation | My limit (`myMaxLen`, `app.js:3676`) | Receiver's truncation (`textLimit(gate)`) |
|---|---|---|
| DM / group DM, signed row | 10,000 | 10,000 (`dmLong = !!s.dm && ver.ok`, `app.js:3655`) |
| Owned ("secured") server, member has bit 17 | 10,000 | 10,000 (`!!(perms & P.LONG_MESSAGES)`) |
| Owned server, no bit 17 | 2,000 | 2,000 |
| Legacy/unclaimed server (no owner, so `a.secured` is false) | 2,000 | 2,000 (`lm: dmLong`, and `dmLong` is false outside DMs — signed or not) |
| Edits | composer limit now (`myMaxLen`) | editor's limit at that edit row (`p.t.slice(0, textLimit(gate))`, `app.js:9385`, `13305`) |

Details:

- **Senders** are blocked before sending: `if (text.length > lim) return toast(tooLongText(cur(), lim))`
  (`app.js:30938-30939`; thread mirror `13831-13832`). The text stays in the box.
- **Receivers truncate silently**, not drop: `p.t.slice(0, textLimit(gate))` for messages
  (`app.js:9311`) and edits (`9385`, `13305`). A 10,000-char message shown to a client that thinks the
  sender lacked the permission simply becomes 2,000 chars; there is no marker.
- **Composer UX**: `lenCount` (`app.js:20398-20412`) sets `textarea.maxLength = limit + 2000` (so a
  too-long paste shows as over-limit instead of being cut), shows `"n / limit"` from 90 %, red + `.over`
  + `too-long` class, `title` = the error text (`tooLongText`: "Messages can be 10,000 characters" or
  "…2,000 characters; you can ask an admin for Send long messages").
- The user setting `prefs.chat.long` (0/500/1000/1500) only adds a confirm dialog before sending
  (`sendCheck`, `app.js:18141-18154`), never changes the limit.
- Drafts keep at most `LONG_MAX` chars locally (`app.js:20753`, `20762`).
- Other text fields with their own limits (polls, checklists, profiles, threads names) are separate and
  out of scope; forwards truncate to the destination's `myMaxLen` (`app.js:21051`), and plugins sending as
  the user are capped at `LONG_MAX` then checked against `myMaxLen` (`app.js:26494-26501`).
- **Counting unit**: JS `String.length` = UTF-16 code units. `"😀"` = 2, `"👨‍👩‍👧"` = 8. A Rust
  port must use `encode_utf16().count()` for the limit, the counter and big-emoji.
- The database cap (`CT_MAX = 12000` characters of base64 ciphertext) is *not* the message limit; it is
  the row fit rule and is enforced by deflating/refusing, not truncating text.

---

## 12. Composer slash commands

### 12.1 Recognition and resolution

`slashCommand(text, k)` (`app.js:20581-20592`), after `warnBang` (`app.js:7404-7406`: a leading
`!warn`/`!warnings`/`!unwarn` is rewritten to `/warn…`):

```js
const t = String(text || "").trim(), m = t.match(/^\/([a-z][a-z0-9]{0,15})(?:\s+([\s\S]*))?$/i);
const cmd = m && slashFind(m[1], k);
```

- Must be the **first thing** in the composer (`trim()` then `^/`), name 1-16 chars `[a-z][a-z0-9]*`
  (case-insensitive; looked up lowercased). Anything else — `/`, `/2d6`, a plugin's name that isn't
  available here, a name with punctuation — is sent as ordinary text (or, for a known plugin/bot command
  whose plugin isn't running, an error/toast explaining why).
- Resolution order (`slashAll`, `app.js:20517-20522`): Hive's built-ins (filtered by `only(k)`) → plugin
  commands → bot commands; built-in names always win; a name from another plugin is skipped.
- The command list has three gates: `only(k)` (not a command elsewhere: text goes out as typed),
  `show(k)` (not listed but still works), `pre(k)` (a notice shown under the usage line, doesn't block).
- `slashAll` includes plugin commands registered with `commands.register` (per plugin: at most **5**;
  name `/^[a-z][a-z0-9]{1,15}$/`, reserved names refused — all built-in `c` plus
  `help nick invite kick ban mute join leave msg dm whisper say everyone here settings`; arg spec max 4
  args, types `text|choice|dice|number`, options ≤24) and bot commands (`botSlash`: `/<bot word>
  <command> …` in a secured server's main channel only, if that bot is on and allowed there).
- Hints are gated by `prefs.chat.slash`; the commands work either way (`app.js:20603`, settings text
  `18815`).

### 12.2 The built-in list (22) — `SLASH`, `app.js:20465-20509`

| Command | Syntax (display) | Behaviour | Args / gates |
|---|---|---|---|
| `/poll` | `[question]` | opens the poll dialog (`run`) | `REST("question", false)` |
| `/checklist` | `[title]` | opens the checklist dialog (`run`) | `REST("title", false)` |
| `/gif` | `<search>` | opens GIF search (`run`) | `REST("search", false)` |
| `/giphy` | `<search>` | same as `/gif` | `REST("search", false)` |
| `/me` | `<action>` | turns text into italics (`tf`), each non-empty line → `* … *`, `*` stripped | `REST("action")` required |
| `/spoiler` | `<text>` | `tf`: each non-empty line → `\|\| … \|\|`, `\|` stripped | `REST("text")` required |
| `/shrug` | `[text]` | appends `¯\_(ツ)_/¯` | rest optional, `empty: true` (works with no text) |
| `/tableflip` | `[text]` | appends `(╯°□°)╯︵ ┻━┻` | rest optional, `empty` |
| `/unflip` | `[text]` | appends `┬─┬ノ( º _ ºノ)` | rest optional, `empty` |
| `/silent` | `<message>` | sends without notifying anyone (`keep: true`; handled in submit by `SILENT_RE`) | `REST("message")` required |
| `/important` | `<message>` | notifies everyone, even if muted (`keep: true`; `IMPORTANT_RE`) | `REST("message")` required |
| `/disappear` | `<5m\|1h\|8h\|1d\|7d> <message>` | per-message timer (`keep: true`; `disappearCmd`) | `time` strict options + `chk: disWhy`; `message` rest required |
| `/later` | `<when> <message>` | scheduled send (`keep: true`; `laterCmd`) | `when` options + `chk: laterWhy`; `message` rest required |
| `/rolepicker` | `[group]` | posts a role-picker card (`run`) | `group` rest optional, `chk: rpGroupWhy`; listed only when usable (`show: () => !rpPre()`: secured server, Manage roles, some self-assignable roles; `pre` shows why not) |
| `/warn` | `<@member> [reason]` | warns a member (`run`) | `@member` required, `chk: warnMemberWhy`, dynamic `o` from `warnOpts()`; `show` = moderator |
| `/warnings` | `[@member]` | lists warnings (`run`) | optional member, `chk`; `show` |
| `/unwarn` | `<@member> <number\|all>` | removes warnings (`run`) | member + `which` rest required; `show` |
| `/clear` | — | clears the whole channel (`run`) | `args: []`; `show` only `main` and if `mayClear` |
| `/done` | — | marks the replied-to issue Done (`run`) | `args: []`, `bare: true`; `only` issue-mode channels |
| `/issue` | `<open\|doing\|done\|wontfix\|none>` | sets issue status (`run`) | strict choices + `issWhy`; `only` |
| `/archive` | `done` | archives all Done/Won't-fix issues (`run`) | strict single choice required; `only` |
| `/archived` | — | opens the issue archive | `args: []`, `bare: true`; `only` |

Plus: plugin commands, bot commands, and `!warn`/`!unwarn`/`!warnings` as aliases for the three warning
commands.

Entry fields (comment at `app.js:20452-20464`): `c` name, `a` display args, `d` description,
`run(k,arg)` **or** `tf(arg)` (transforms the text into the message), `keep` (the normal send path handles
it), `only(k)`, `show(k)`, `pre(k)`, `bare` (with text after it, it is a normal message), `empty` (runs
the `tf` with no text too), `args` (see below).

### 12.3 Argument grammar and validation

`args` spec: `[{n: name, o: values (strings or [value, hint]), strict: must be one of o, rest: the rest
of the text, req: required, chk(v, partial, k): why v is wrong ("" if fine; partial = still being
typed, so only cannot-become-valid errors)}]`, `args: []` takes nothing (`app.js:20458-20461`).

Parser (`slashParse`, `app.js:20538-20562`):

- `head` = the length of the matched `/name`; then up to **64** whitespace-separated tokens.
- A `rest` arg takes `text.slice(from).replace(/\s+$/, "")` (everything, trailing spaces trimmed) and
  ends parsing; every other arg is `/^\S*/` (never empty unless there is no token).
- Errors in token order: a token with no spec → `"Too many arguments: /cmd <usage>"`, or
  `"/cmd takes nothing after it"` when the command has `args: []`; a `chk`/strict failure → its message.
  `slashWhy` (`app.js:20563-20570`): `chk` first; strict values are compared lowercased, and while the
  caret sits at the end of a token a prefix of a valid value is accepted.
- On send (`slashProblem`, `app.js:20572-20578`): first error wins; then the first `req` arg with no
  token → `"Missing <name>: /cmd <usage>"`.
- `slashUsage` (`app.js:20534-20537`): for `args`, join `"<" + n + (rest ? "…" : "") + ">"`
  (required) / `"[" + n + (rest ? "…" : "") + "]"` (optional); otherwise the entry's `a` string.
- `slashCommand` outcomes:
  - `{err}` → `wrapComposer` shows a toast (with the first fix action for a missing plugin/bot command)
    and **leaves the text in the box**; nothing is sent.
  - `{run}` → clears the composer, stashes the draft, runs the handler (dialog etc.).
  - `{text, usage}` → if the transformed text is empty → toast the usage and do not send; else replaces
    the composer text and continues through the normal send path (so `cbOut` applies to the transform's
    output too).
  - `null` → not a command: sent as typed.
  - `bare` + extra text → `null` (normal message); keep commands → `null` (the send path strips them).
- Keep-command validation happens in `submitComposer` and throws `quietError` (text preserved):
  `/disappear` with an unparseable time → `DIS_USAGE`; `/later` with no time or no message →
  `LATER_USAGE`; `/later` with a time < 1 min / > 30 days → error; `/disappear` allows 60 s … 7 days
  (`parseDur` accepts `s|m|h|d|w` with words, min 60 s (demo 10 s), max `PER_MSG_MAX = 7 days`).
  These are `keep` commands because they need the payload (`exp`, `at`) and the reply/attachment state.
- `@silent`/`@important` at the start are accepted too (`SILENT_RE = /^\s*[\/@]silent(\s+|$)/i`,
  `IMPORTANT_RE = /^\s*[\/@]important(\s+|$)/i`, `app.js:9415-9417`), stripped in `submitComposer`.

### 12.4 Hints UI (what the list shows, `app.js:20601-20727`)

- `updateSlash(k)` runs on input/click/arrow keys when the caret is in the first line and not editing:
  a bare `/name` (letters) opens the **command list**; `/name args` with a known command opens the
  **argument view**; a known plugin/bot name that is unavailable opens the "missing" view.
- Command list rows: `/name`, usage/args, description (+ ` · plugin` / ` · bot` / ` · <who> (not
  available here)`); greyed `.slash-off` for missing commands. `slashCmds` (`app.js:20638-20656`).
- Argument view: the usage line with the argument under the caret highlighted (`.slash-u.cur`, `.bad` for
  errors), up to two error lines in red, a note (plugin `pre` or the command's `pre`), and the current
  argument's matching option values (`slashArgs`, `app.js:20680-20706`).
- Keyboard: Tab/Enter/click on the command inserts `/name ` (Tab-complete) keeping the text after the
  caret; Tab/Enter on a value replaces the current token; ↑↓/Shift+Tab cycle with wrap; Esc dismisses
  for that exact text; when a free-text argument has no options, only Esc is captured (Tab moves focus,
  Enter sends, ↑↓ move the caret) — `app.js:20707-20727`, `20801-20811`.
- Main composer only for mention/emoji popups; slash hints and argument checks exist in **both** the main
  and thread composers (`wrapComposer("main")` + `wrapComposer("thread")`, `app.js:22661-22664`), and bot
  commands are offered only in the main box.

---

## 13. Send-pipeline order (exact)

1. `wrapComposer(k)` captures the form's original `onsubmit`; on submit, unless editing:
   `slashCommand(warnBang(ta.value), k)` (`app.js:20771-20784`).
2. errors → toast + stay; `run` → clear box, stash draft, run; `text` → `ta.value = r.text`.
3. Original `onsubmit` (`app.js:30922-30948`; the thread one is the same shape but skips the shortcode
   preload, `app.js:13816-13844`): if `emojiType` and the text still has `:code:` and the
   shortcode data is not loaded, `await loadShortcodes()`; `text = cbOut(ta.value).trim()`.
   `cbOut` order (`app.js:18102-18107`): `cemoOut` (custom `:name:` → token) → `replaceShortcodes`
   (`:name:` → Unicode) → `emoticonize` (if enabled).
4. Empty-text handling: an empty edit deletes the message (asks); an empty new message sends nothing
   unless attachments exist.
5. Length check (`text.length > myMaxLen`).
6. `ensureName()` (legacy name prompt; irrelevant to formatting).
7. `submitComposer` (`app.js:13000-13042`): `/later` → `text`, `at`; `/disappear` → `text`, `exp`;
   `SILENT_RE` → `t` stripped, `sl:true`; else `IMPORTANT_RE` → `t` stripped, `im:true`; empty check;
   permission checks (attach, slowmode); reply `re`; `gtMark(payload)` (sets `gt:true` if
   `prefs.chat.gt && /^>/m.test(t)`); `laterCheck`; view-once; `sendCheck` (preview/long confirm);
   then `sendOptimistic`/`sendEvent` with the payload.
8. Receiver: `gateEvent` decides signature/permissions and thus `textLimit`; the stored `t` is raw text
   (no markup conversion), `gt/sl/im/es` flags ride along; the renderer of each client applies its own
   `md/jumbo/gtView/emoji` prefs.

**Compatibility note:** formatting is purely client-side. Two current Hive clients agree because they run
the same regexes; there is no server validation of markup and no "rich text" on the wire. A Rust client
is free to be more forgiving, but any behaviour difference (e.g. supporting nesting or escapes) makes the
same stored message look different from the reference.

---

## 14. Suggested Rust token/AST shape and precedence

Keep **three layers**, exactly like the reference, so quirks are representable and testable in isolation:

```rust
// ---- layer 1: fences -------------------------------------------------------
pub enum Segment { Text(String), Code { src: String } }

// ---- layer 2: blocks -------------------------------------------------------
pub enum Block {
    Paragraph(Vec<Inline>),                 // Text runs keep '\n' (pre-wrap)
    Quote(Vec<Inline>),                     // ">" stripped, one optional ws
    Greentext(Vec<Inline>),                 // ">" kept; content is inline-parsed
    GtLine { msg_id: u64, rest: Vec<Inline> },  // ">>12345 rest" when greentext on
    Subtext(Vec<Inline>),                   // "-# "
    Heading { level: u8, content: Vec<Inline> }, // 1..=3
    List { ordered: bool, start: u64, items: Vec<ListItem> },
    CodeBlock { lang: Option<String>, lang_key: Option<&'static str>, body: String },
}
pub struct ListItem { pub indented: bool, pub content: Vec<Inline> }

// ---- layer 3: inline -------------------------------------------------------
pub enum Inline {
    Text(String),                 // may include '\n' inside a Paragraph
    Code(String),                 // `…`
    Bold(String),
    Italic(String),
    Strike(String),
    Spoiler(String),              // + shown state is UI state, not AST
    Mention { raw: String, shown: String, target: Option<MemberRef> },
    Link(Link),                   // bare http(s)
    MaskedLink { label: String, href: String, host_note: Option<String> },
    Emoji { cluster: String, text_style: bool },   // post-pass
    CustomEmoji { name: String, id: String, resolved: Option<EmojiRef> }, // post-pass
    LineBreak,                    // only if a target is not pre-wrap
}
pub enum Link {
    External { url: String },
    HiveMessage { server_prefix: String, channel: String, msg_id: u64, thread: Option<String> },
    Invite { secret_or_protected: InviteRef },
}
pub struct Message { pub blocks: Vec<Block>, pub jumbo: bool, pub gt: bool }
```

The **minimum** token set for first parity is: `Text, Code, Bold, Italic, Strike, Spoiler, Mention,
Link, Emoji, CustomEmoji`, and blocks `Paragraph, Quote/Greentext, Heading, List, CodeBlock`. `Subtext`
and `MaskedLink`/`GtLine` can be phase 2, but they are cheap once the scanner exists.

### 14.1 Precedence (implement exactly in this order)

Inline scanner: at each byte position, try in this order; first success wins; if none, advance one
`char`/grapheme and emit it as `Text`:

| Rank | Token | Start condition |
|---|---|---|
| 1 | `Code` | `` ` `` then 1+ non-backtick non-newline then `` ` `` |
| 2 | `Bold` | `**` then 1+ non-`*` non-newline then `**` |
| 3 | `Strike` | `~~` then 1+ non-`~` non-newline then `~~` |
| 4 | `Spoiler` | `\|\|` then 1+ non-`\|` non-newline then `\|\|` |
| 5 | `Italic` | `*`, next char non-`*`/non-space, rest non-`*`/non-newline, closing `*` |
| 6 | `Link::External` | `http://` or `https://`, valid char run + valid final char |
| 7 | `Mention` | `@`, 1-30 chars of `[^\s@]` |
| 8 | `MaskedLink` | `[` label 1-200 (no `[ ] \n`) `](https://` or `http://` href 1-2000 `)` |

Block scanner (per text segment, line by line, in this order): `Greentext`/`GtLine` (only when gt
enabled, column 0 `>`) → `Quote` (`^>\s?`, column 0) → `Subtext` (`^-#\s+\S`) → `Heading`
(`^#{1,3}\s+\S`) → list item (`^(\s*)[-*]\s+\S` or `^(\s*)\d{1,9}[.)]\s+\S`; ≥2 indent chars →
`indented`; consecutive same-orderedness items share a list; `start` from the first item, cap 1e9) →
`Paragraph` continuation. Then inline-parse each block's content. Then the post-passes: Unicode
emoji replacement → custom-emoji token replacement (skip code blocks) → jumbo decision.

### 14.2 Parser shape that avoids regex-porting pain

- Hand-write a byte scanner with `starts_with` checks (no regex crate needed at all for inline). Use
  `char_indices` and byte slices; the token contents are `&str` slices.
- Keep the **regex semantics** in tests: leftmost match, alternative order, greediness with the closing
  delimiter, no escapes, no nesting, no newline inside tokens.
- Do the URL domain checks with the `url` crate (`Url::parse`), then reproduce the label-host anti-phishing
  comparison with the reference regex; do not skip it.
- Do the code-fence split as a split on the three-backtick literal over the whole string (including
  odd/even + unclosed rule), not line-based.
- **Unicode emoji post-pass** needs grapheme segmentation (UAX #29) and the `Extended_Pictographic` /
  `Emoji_Component` / `Regional_Indicator` properties (use `unicode-segmentation` + `unicode-properties`,
  or ICU4X's segmenter/properties if already a dependency). Text-style rule: single codepoint < 0x2600.
- Length/jumbo counting: `s.encode_utf16().count()`, never bytes.
- Everything is `&str` slices; no allocations per token except the rendered spans (can be
  `Cow<str>` / `(span, Kind)` and let the egui painter render runs — the AST is the stable API).

Suggested public API:

```rust
pub struct FormatOptions<'a> {
    pub markdown: bool,        // prefs.chat.md
    pub greentext: bool,       // gtOf(m)
    pub jumbo: bool,           // prefs.chat.jumbo
    pub shortcodes: Option<&'a ShortcodeTable>, // only for the composer/helper UI, not render
    pub nicknames: &'a dyn Fn(&str) -> Option<String>, // atShown
    pub custom_emoji: &'a dyn Fn(&str) -> Option<EmojiRef>, // cemoFind
}
pub fn parse_message(text: &str, opts: &FormatOptions<'_>) -> Message;
pub fn parse_inline(text: &str) -> Vec<Inline>;         // for previews/legacy call sites
pub fn highlight(code: &str, lang: Option<&str>) -> Option<Vec<HlSpan>>;
pub fn is_emoji_only(text: &str) -> bool;               // big-emoji, UTF-16 rule
```

Keep the AST renderer-agnostic: `hive-gui` (egui) maps `Inline`/`Block` to `LayoutJob` sections with
`RichText`/fonts; the web client would map it back to DOM. The code highlighter is useful outside messages
(file previews), so expose it separately.

---

## 15. Implement-in-Rust checklist (numbered, ordered)

Legend: **S** ≈ half a day, **M** ≈ 1-2 days, **L** more. Steps 1-8 are the parity core; 9-14 are the
composer; 15-18 are chrome/assist; 19-20 are the oracle and documentation.

1. **S — Skeleton + options.** `FormatOptions`, `Message`, parse entry point; port `prefs.chat` gates
   (`md`, `jumbo`, `gt`, `gtView`) and `gtOf`/`msgFmt` exactly (defaults: md=true, jumbo=true, gtView=
   "sender", gt=false). Add golden tests for defaults.
2. **S — Fence splitter.** `fillText` equivalent: split on the three-backtick literal; odd parts not
   last = code; last odd part re-prefixed with the fence marker as text. Tests: `a```b```c`, unclosed
   fence, four-backtick runs, CRLF.
3. **S — Code block.** Language-token regex `^([\w+#.-]{0,20})[ \t]*\r?\n`; strip one trailing newline;
   language table + alias table (23 + aliases, copy verbatim); unknown named language = no guess; guess
   only for empty lang via the `hlGuess` ordered heuristics.
4. **M — Block parser.** The six-step line machine, list state, `md-in` indent ≥2 (tabs→2), ordered
   start cap 1e9, paragraph `\n` retention; preamble/fences first. Test vectors in §17.
5. **M — Inline scanner.** All 8 alternatives in order, exact content rules, `MaskedLink` validation +
   host-note anti-phishing, message-chip/invite detection (accept a resolver callback so the AST does not
   depend on app state). Test each token and the crossing/quirks vectors.
6. **S — Mention decoration.** Apply the view-side `atShown` nickname mapping to `Mention.shown`, keep
   `raw` and trailing punctuation; leave pinging/roles out of the AST (compute separately with boundaries,
   `EVERYONE_RE`, mentionable roles, `m.ev`). Do not colour roles.
7. **M — Unicode emoji pass.** Grapheme segmentation; `EMOJI_TEST`/`ONLY_EMOJI`/`ONE_EMOJI` equivalents;
   text-style exclusion (single cp < 0x2600); split `Text` into `Text`/`Emoji`; VS16 normalisation; do not
   port `canDraw` (drawable = true).
8. **S — Big emoji.** Standard rule (`md` irrelevant): compute the flag from `m.t` with UTF-16 length ≤60
   and the ONLY/EMOJI tests; later add the custom-token rule (tokens resolve, ≤27, rest ≤60, rest
   blank/emoji). CSS equivalent: jumbo scale 2.4em on the text block.
9. **M — Composer transforms (pure functions).** `cemoOut`-equivalent tokens-out (server emoji table
   injected), `replaceShortcodes` (shortcode table injected), `emoticonize`; all skip code spans via an
   `in_code(text, byte_pos)` helper matching the reference `inCode`. These are **stored-text** transforms,
   not renderer code; unit-test them with the reference examples (`12:30:45`, `https://x/:a:`,
   `:fire::fire:`, code spans).
10. **M — Length/permission rules.** `MAX_LEN`/`LONG_MAX`/`CT_MAX`; `textLimit(gate)`/`myMaxLen` given
    signed/permission inputs; `tooLongText`; counter at 90 %; `maxLength = limit + 2000`; truncation on
    receive for messages and edits; UTF-16 counting everywhere. Tests: DM vs owned server vs legacy;
    a 10,000-char message in a 2,000-limit view truncates silently.
11. **M — Slash parser.** `SLASH_NAME`, `slashCommand` outcomes (`err`/`run`/`text`/`null`), `slashParse`
    (64 tokens, rest arg, strict values lowercased + prefix while partial, `chk`, `req`, too-many,
    bare/keep/empty), `slashUsage`/`slashProblem` strings; built-in command table (§12.2) with
    `only`/`show`/`pre` predicates injected, plugin/bot additions and the reserved-name rule.
12. **M — Slash UI.** Command list, argument usage line with current/bad highlights, option list with
    prefix filter, error lines, note, keyboard handling (Tab/Enter/↑↓/Shift+Tab/Esc, "free-text arg
    captures only Esc"); gated by `slash` pref for hints only. Both composers; bot commands main only.
13. **S — Send-pipeline order.** Slash → `cbOut` → `/later` → `/disappear` → `/silent|/important` →
    reply → gt flag → preview/length gates; error paths keep the text. Golden test: order interactions
    (`/spoiler` then shortcode inside; `/later 3h /silent hi`; `@silent` alias).
14. **S — Keep-commands.** `/disappear` (`parseDur`: s/m/h/d/w words; 60 s..7 d), `/later` (relative
    s/m/h/d/w, `tonight`, `today`, day names + time, `HH:MM`, `8pm`, `YYYY-MM-DD [HH:MM]`; next
    occurrence; min 1 min, max 30 d), usage/error strings; `@silent`/`@important`.
15. **S — Big-emoji custom rule + custom-emoji AST.** Token regex; resolution callback; fallback
    `:name:`; jumbo variant.
16. **M — Syntax highlighting.** Port the 23 language configs + dynamic regex or hand lexers; token
    classes above; HTML state machine; diff; 60,000-char cap; language guess. (This is the single largest
    pure-porting job; if deferred, fences still render as plain code blocks.)
17. **S — Chrome.** Long-message fold (>1500 chars or >25 lines, Show more), spoiler shown state,
    code-block label + copy action, reply snippet (`snippet` strips whitespace and `cemoPlain`s tokens,
    max 120), link title/host note, mention click target.
18. **S — Hover/assist polish.** `:name:` hover titles for emoji (needs shortcode reverse map), emoji
    suggestion ranking, mention suggestion ranking; all optional for parity of the text itself.
19. **M — Golden-vector harness.** Generate fixtures from the reference (see §18/§19): run the page in
    demo mode with a query string that seeds messages, use `window.hiveTest`/`window.hiveEmoji`, or
    extract the regexes into a Node oracle (the tree does this in `upstream-hive/mcp/test.mjs:50-87` for
    crypto; a small formatter oracle can be sliced the same way). Store `(t, prefs) → expected AST` and
    run it in `cargo test` against the Rust renderer.
20. **S — Document the divergences.** Any intentional deviation (nesting, escapes, emoji font fallback,
    no `canDraw`) must be a documented test with a note; parity of stored messages should stay exact.

---

## 16. What is expensive to implement (and what is not)

| Part | Cost | Why / mitigation |
|---|---|---|
| Inline + block scanner | **S-M** | Pure regex ports; the quirks are the work, not the code. Hand scanner, no regex dependency. |
| Syntax highlighting | **M-L** | 23 hand-built language configs (word lists, comment/quote forms, flags), named-group regex order, word sub-classification, HTML state machine, diff, guess heuristics, 60 k cap. Port the config table verbatim first, then lexer. Use the reference as the oracle; do not "improve" fonts. |
| Unicode emoji pass | **M** | UAX #29 grapheme segmentation + emoji properties (`Extended_Pictographic`, `Emoji_Component`, `Regional_Indicator`, keycap, VS16, ZWJ, skin tone). Rust crates exist; the expensive part is testing against the reference's `Intl.Segmenter` output. |
| Font-draw probe (`canDraw`) | **—** | Canvas `measureText`/pixel compare; not portable and not needed. Treat all emoji as drawable; keep a fallback only if a font is obviously missing. |
| `<:name:id>` resolution | **S** | Map lookup; but the image decryption pipeline lives elsewhere. Keep AST node = id + fallback text. |
| Shortcodes | **M** | ~large emojibase datasets (network, SRI) and ranking for suggestions; the stored-text conversion is only needed for **sending**, and a Rust client can spec it later. Hover titles need the reverse map. |
| Slash argument hints | **M** | A small UI state machine plus exact strings; the parser itself is S. The 22-command table and plugin/bot integration are desk work, and availability predicates need app state. |
| `atShown` nicknames | **S** | Needs the local nickname map and member lookup; keep it out of the AST core via callback. |
| Big-emoji | **S** | The logic is tiny; the trap is **UTF-16 code-unit counting** and the custom-token second rule. |
| Message store integration | **S** | Text is plain in `t`; nothing else to do on the wire. |
| Full-log re-render (upstream perf problem) | **M** | Not a text-formatting cost: cache the parsed `Message` per `(text, flags, prefs)` and only re-layout the viewport; do not re-parse on every paint (this is where upstream's DOM rebuild hurts). |

Not expensive / not worth porting: emoji image CDN packs, `emojiHover` pointer plumbing, `canDraw`,
theme effect classes, the composer button layout, and every chrome tag (edited/pin/silent/important) as
separate AST nodes — those can be plain metadata rendered by the UI.

---

## 17. Test vectors (reference behaviour)

These are derived from the exact regexes and are the minimum set to pin down parity. `Text` nodes are
coalesced here for readability. `utf16len` = `encode_utf16().count()`.

| Input (with default prefs) | Expected inline/block |
|---|---|
| `**a**` | `Bold("a")` |
| `*a*` | `Italic("a")` — `* a*` is `Text` |
| `~~a~~` / `\|\|a\|\|` | `Strike("a")` / `Spoiler("a")` |
| `` `**x**` `` | `Code("**x**")` — content is literal |
| `**a *b* c**` | `Text("*") Italic("a ") Text("b* c**")` — no nesting, leftmost-first |
| `**a [x](https://y.z) b**` | `Bold("a [x](https://y.z) b")` (no link inside bold) |
| `see https://a.b/x). now` | `Text("see ") Link(https://a.b/x) Text("). now")` — trailing `).` excluded |
| `HTTPS://a.b` | `Text("HTTPS://a.b")` — scheme case-sensitive |
| `mailto:x@y` | `Text("mailto:x") Mention("@y")` — no boundary needed for render |
| `@bob,` | `Mention("@bob,")`, `shown` may become a private nickname; title = raw if changed |
| `[bank.com](https://evil.example)` | `MaskedLink{label:"bank.com", href:"https://evil.example", host_note:Some("evil.example")}` |
| `> hi` (gt off) | `Quote("hi")` |
| `> hi` (gt on) | `Greentext` whose content is `"> hi"` |
| `>>12 hi` (gt on) | `GtLine{msg_id:12, rest:" hi"}` with a `>>12` link |
| `# h` / `## h` / `### h` / `#### h` | Heading 1/2/3; `#### h` is a paragraph |
| `-# small` | `Subtext` |
| `- a` / `* b` / `1. c` / `3) d` | `List{ordered:false}` items `a`,`b`; `List{ordered:true,start:1}` `c`; `List{ordered:true,start:3}` `d` |
| `  - a` (2 spaces) | list item with `indented: true` |
| text `a`, then a `js` fence containing `x = 1`, then text `b` | `Text("a")`, `CodeBlock{lang:"js"}` body `x = 1`, `Text("b")` |
| an unclosed fence followed by `fn main(){}` | no code block and no highlight: the fence marker and the code are literal `Text` |
| the string 4-backtick + `x` + 3-backtick | the first three open a fence and the fourth is text, so the visible output is a backtick followed by `x`; no 4-backtick fence exists |
| `👍👍` | two `Emoji` clusters, `jumbo = true` (len 4 ≤ 60 and ONLY/EMOJI) |
| `😀😀 <:party:abcd1234>` where `party` exists in the server | one custom token, rest after removing it is `😀😀 ` ≤ 60 and only emoji → `jumbo = true` |
| `😀 hi` | not jumbo |
| `a <:party:abcd1234>` | token resolves if in the server's emoji map, else literal `:party:`; never jumbo (rest `"a "`) |
| 2,000/10,000-char limit | See §11: sending blocked above my limit, receive truncated to sender limit |

Also test **UTF-16**: `"😀".len() == 4` bytes in Rust but 2 UTF-16 units; `"👨‍👩‍👧"` = 8 units;
jumbo boundary at exactly 60 units, length limit at exactly 2000/10000 units.

---

## 18. Corrections / risks for the map set

1. **"Markdown" is a misnomer.** The renderer is a fixed regex/line formatter: no CommonMark nesting,
   no escapes, no reference links, no code fences with language info strings beyond one token, no
   `>` blockquote nesting. `docs/map` and any future UI copy should say "Hive formatting" and link here.
2. **`@role` is not a visual token.** Roles render as normal `.at` text; only pinging differs
   (mentionable flag). Do not add a role chip in a Rust client without an explicit divergence note.
3. **Mentions in rendering vs pinging use different rules** (no word boundary for render; boundary +
   `EVERYONE_RE`/`mentionable` for pings). This is not a bug to "fix" in the renderer.
4. **Big-emoji and limits count UTF-16 code units**, not bytes/chars/graphemes; upstream `String.length`
   is the contract. A Rust port that uses `str::len()` or `chars().count()` will disagree at the margins.
5. **Long messages are truncated on receive**, not rejected, and are limited by the *sender's*
   permission at their row. The database cap 12,000 is unrelated.
6. **Code highlighting has a hard 60,000-char cap** and unknown/overlong code is plain text; the language
   label still shows the raw token. There is no remote highlighter.
7. **Custom emoji never render across servers in a server view** (only the current server's map; DMs may
   resolve any of my servers). A token from another server is plain `:name:` text.
8. **The composer converts `:name:` on send**, and the result is an emoji character / token in `t`; do
   not add render-time shortcode conversion or two clients will disagree about older messages.
9. **Line numbers** are from the 2026-12-11 working tree (31,537 lines). If `app.js` drifts, re-run:
   `rg -n 'INLINE_RE|HL_LANGS|const SLASH|cemoOut|fillLines|fillText' upstream-hive/app.js`.

---

## 19. Reference index (one-line citations)

| Topic | Lines in `upstream-hive/app.js` |
|---|---|
| emoji props/segmenter/canDraw | 971-1035 |
| emoji image packs/glyph/emojify | 1036-1105 |
| icon system (not message content) | 1107-1200 |
| `graphemes`, `ONE_EMOJI` | 978-995 |
| max lengths | 44-46 |
| permissions incl. LONG_MESSAGES/MENTION_EVERYONE | 2768-2802 |
| role mention ping | 3697-3706 |
| gate + lang limits | 3645-3682 |
| `atShown` / private nicknames | 8846-8862 |
| mentions/ping | 9403-9417 |
| inline regex + fillInline + maskedLink | 10751-10794 |
| block regexes + fillLines | 10796-10832 |
| highlighter (langs, aliases, regex, markup, guess) | 10833-10996 |
| codeBlock | 10996-11022 |
| fillText | 11024-11033 |
| appendMessage text pipeline, jumbo, fold | 11069-11235 |
| mention autocomplete | 10234-10288 |
| composer chat box extras (gt, emoticons) | 18049-18107 |
| gtOf/msgFmt/gtMark/gtLink | 18069-18081 |
| sendCheck preview/long | 18141-18168 |
| fillPlain (markdown off) | 18858-18873 |
| disappear parser | 19188-19216 |
| send later parsing | 19252-19385 |
| length counter | 20396-20412 |
| md preview | 20414-20446 |
| slash builtins | 20448-20509 |
| slash parse/resolve | 20516-20592 |
| slash UI/accept/args | 20594-20727 |
| wrapComposer | 20770-20815 |
| message links | 20817-20852 |
| custom emoji section | 25356-25532 |
| plugin commands | 26640-26830, 26774-26799 |
| main composer wiring/submit | 30890-30949 |
| emoji hover names | 12206-12246 |
| thread render/renderer reuse | 13723-13730 |
| thread submit | 13459-13497 |
| `style.css` text/code/emoji/jumbo/spoiler/quote/lists | 250-275, 276, 397-400, 880-881, 1180-1190 |

Test handles already in the tree: `upstream-hive/app.js` demo mode exposes `window.hiveTest` (including
`slashCommand`, `parseMsgLink`), `window.hiveEmoji` (`cemo*`, `P`, `sendGov`), `window.hiveDis`,
`window.hiveLater`, `window.hiveWarn` (`app.js:25599`, `22698`, `19250`, `19672`, `7581`). The crypto
oracle extraction pattern in `upstream-hive/mcp/test.mjs:50-87` is the template for slicing the formatter
functions out of `app.js` into a Node golden-vector generator (`?demo` in the URL gives a fixture client
for end-to-end checks).
