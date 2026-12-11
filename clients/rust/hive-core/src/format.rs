//! Hive message formatting: turn a stored message text (`t`) into blocks of
//! inline tokens that a UI can paint.
//!
//! Pure and dependency-free — no egui, no network, no I/O, no regex crate. The
//! reference renderer is three hand-rolled JavaScript functions, and this is a
//! byte scanner that reproduces their leftmost-match, first-alternative
//! behaviour, quirks included (see `docs/map/message-formatting.md`):
//!
//! - `fillText` (`upstream-hive/app.js:11024-11033`): split the text on the
//!   literal three-backtick fence; even and last-odd parts go to the block layer,
//!   closed-fence parts become [`Block::Code`]. An unclosed fence is rendered
//!   literally, so a half-typed fence never eats a message.
//! - `fillLines` (`app.js:10801-10832`): the line-prefix block grammar, checked in
//!   this order: greentext (only when enabled) → quote → subtext → heading → list
//!   → paragraph. There is no block nesting.
//! - `fillInline` (`app.js:10751-10779`): one alternation regex whose order *is*
//!   the precedence: code > bold > strike > spoiler > italic > bare URL >
//!   mention > masked link. The last one is not a token here yet (see below).
//!
//! Nothing is escaped, because nothing here is markup: every token stores raw
//! text and the caller must draw it as text (upstream uses `textContent` on every
//! node). Tokens do not nest, delimiters do not escape: `**a *b* c**` parses as
//! `Text("*") Italic("a ") Text("b* c**")` — exactly like upstream — and a
//! backtick inside bold is literal.
//!
//! ## Differences from upstream and from the sketched API
//!
//! - Links: upstream autolinks `http://` and `https://`; this module's task asked
//!   for **https-only**, so only `https://` is linked. Precedence and the
//!   trailing-punctuation trimming are otherwise identical. Widening is the one
//!   scheme check in `url_token`.
//! - Masked links `[label](https://…)` are not a token yet: they need a
//!   label/href node and the anti-phishing host note, which the sketched [`Inline`]
//!   cannot express. The bare URL inside still autolinks.
//! - No syntax highlighting: [`Block::Code`] carries the raw language token; the
//!   highlighter (`app.js:10833-11022`) is a separate, much larger port.
//! - Greentext needs a flag that the sketched `parse(&str)` does not carry, so
//!   [`parse_with`] takes [`Options`]. Plain [`parse`] is quote rendering, which is
//!   upstream's default for a message with no `gt` flag.
//! - [`Block`] has three additive variants the sketch did not list:
//!   [`Block::Greentext`], [`Block::GtLine`] and [`Block::Subtext`].
//! - The sketched shapes are kept unchanged, so heading level (1-3), ordered-list
//!   start number and per-item indent are detected but not exposed: the shapes
//!   have no fields for them.
//!
//! ## Minimum viable test vectors
//!
//! `parse("a```b```c")` → `Paragraph("a") Code("b") Paragraph("c")`;
//! ``parse("**`a`**")`` → `Bold("`a`")`; `parse("")` → no blocks.

/// One inline token of a rendered message.
///
/// The string payload is always the exact content between the delimiters, raw:
/// no escaping has been undone and no markup is implied. Render it as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inline {
    /// Literal text. Inside a [`Block::Paragraph`] this may contain `\n` — the UI
    /// is expected to render with pre-wrap, exactly like upstream's `.text`.
    Text(String),
    /// `**text**` (`<b>` in the reference DOM).
    Bold(String),
    /// `*text*` (`<i>`); the first char after `*` may be neither `*` nor whitespace.
    Italic(String),
    /// `~~text~~` (`<s>`).
    Strike(String),
    /// `` `text` `` (`<code>`); the content is inert.
    Code(String),
    /// `||text||` (`span.spoiler`); the content is inert.
    Spoiler(String),
    /// A bare `https://…` URL. Upstream's trailing `. , ; : ! ? ) ]` are not part
    /// of it; parentheses are never balanced.
    Link(String),
    /// `@name` exactly as written — punctuation is included (`@bob,` keeps the
    /// comma). No word boundary is required before the `@` (`mailto:x@y`).
    Mention(String),
}

/// One block of a rendered message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// Consecutive non-block lines, joined with `\n`; newlines stay inside the
    /// inline tokens (upstream relies on `white-space: pre-wrap`, not `<br>`).
    Paragraph(Vec<Inline>),
    /// A fenced block. `lang` is the raw first-line token (`"rust"`, `"c++"`,
    /// `"c#"`, `"js"`), or `None` when the fence's first line is not a language
    /// line. The token is not validated against a language table, and nothing is
    /// highlighted.
    Code { lang: Option<String>, text: String },
    /// A `>` line with the marker and at most one whitespace char stripped.
    Quote(Vec<Inline>),
    /// A `#`, `##` or `###` line (plus required whitespace), marker stripped.
    Heading(Vec<Inline>),
    /// Consecutive list items of one kind. Ordered lists lose their starting
    /// number and items lose their indent: the sketched shape has no fields for
    /// upstream's `ol.start` / `li.md-in`.
    List {
        ordered: bool,
        items: Vec<Vec<Inline>>,
    },
    /// A `>` line when [`Options::greentext`] is on: the `>` is kept and the whole
    /// line is inline-parsed.
    Greentext(Vec<Inline>),
    /// A greentext line beginning `>>123` (upstream `GT_LINK`): `msg_id` is the
    /// referenced message and `rest` is the text after the digits, whose leading
    /// space — if any — is kept.
    GtLine { msg_id: u64, rest: Vec<Inline> },
    /// A `-# text` line (upstream `div.md-sub`).
    Subtext(Vec<Inline>),
}

/// The rendering options that change the block grammar.
///
/// Upstream's `msgFmt` (`app.js:18071`) carries more, but the parser only needs the
/// one that changes text: `gt` (`gtOf`, `app.js:18069`). The UI decides it from the
/// viewer preference plus the message's signed `gt` flag and passes it here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options {
    /// `>` lines are greentext (the `>` stays; `>>123` becomes a message link)
    /// instead of quotes. Defaults to `false`, i.e. quote rendering.
    pub greentext: bool,
}

/// Parse a message with default options (quote rendering, matching upstream's
/// defaults `gtView: "sender"` / `gt: false`).
pub fn parse(text: &str) -> Vec<Block> {
    parse_with(text, Options::default())
}

/// Parse a message with explicit options.
///
/// This is `fillText` (`app.js:11024-11033`) followed by `fillLines`
/// (`app.js:10801-10832`) per text segment.
pub fn parse_with(text: &str, opts: Options) -> Vec<Block> {
    // fillText: `text.split(/```/)`. A run of four backticks is not special: the
    // first three are the fence, the fourth is content.
    let parts: Vec<&str> = text.split("```").collect();
    let last = parts.len() - 1;
    let mut blocks = Vec::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx % 2 == 1 && idx < last {
            blocks.push(code_block(part));
        } else if idx % 2 == 1 {
            // Unclosed fence: upstream prepends the marker back and runs the block
            // layer over "```" + part, so the fence and the code are literal text.
            let mut segment = String::with_capacity(part.len() + 3);
            segment.push_str("```");
            segment.push_str(part);
            blocks.extend(parse_blocks(&segment, opts));
        } else {
            blocks.extend(parse_blocks(part, opts));
        }
    }
    blocks
}

/// Inline-parse one run of text without the block layer.
///
/// Useful for the composer preview and for tests. Delimiters cannot span a `\n`,
/// but plain text may contain one.
pub fn parse_inline(text: &str) -> Vec<Inline> {
    let mut out = Vec::new();
    let mut plain = String::new();
    let mut i = 0;
    while i < text.len() {
        match inline_at(text, i) {
            Some((token, end)) => {
                if !plain.is_empty() {
                    out.push(Inline::Text(std::mem::take(&mut plain)));
                }
                out.push(token);
                i = end;
            }
            None => {
                let c = text[i..].chars().next().expect("i is a char boundary");
                plain.push(c);
                i += c.len_utf8();
            }
        }
    }
    if !plain.is_empty() {
        out.push(Inline::Text(plain));
    }
    out
}

// ---------------------------------------------------------------------------
// Inline layer: the alternatives of upstream's INLINE_RE, in precedence order.
// ---------------------------------------------------------------------------

/// Try the inline alternatives at byte position `i` (a char boundary).
///
/// Order is the precedence: code, bold, strike, spoiler, italic, URL, mention.
/// Masked links (upstream's 8th alternative) are deliberately absent.
fn inline_at(s: &str, i: usize) -> Option<(Inline, usize)> {
    let rest = &s[i..];
    match rest.as_bytes()[0] {
        b'`' => code_token(rest).map(|(c, end)| (Inline::Code(c.to_string()), i + end)),
        b'*' => {
            if rest.starts_with("**") {
                if let Some((c, end)) = double_token(rest, b'*') {
                    return Some((Inline::Bold(c.to_string()), i + end));
                }
            }
            italic_token(rest).map(|(c, end)| (Inline::Italic(c.to_string()), i + end))
        }
        b'~' => {
            if rest.starts_with("~~") {
                double_token(rest, b'~').map(|(c, end)| (Inline::Strike(c.to_string()), i + end))
            } else {
                None
            }
        }
        b'|' => {
            if rest.starts_with("||") {
                double_token(rest, b'|').map(|(c, end)| (Inline::Spoiler(c.to_string()), i + end))
            } else {
                None
            }
        }
        b'h' => {
            if rest.starts_with("https://") {
                url_token(rest).map(|(url, end)| (Inline::Link(url.to_string()), i + end))
            } else {
                None
            }
        }
        b'@' => mention_token(rest).map(|(m, end)| (Inline::Mention(m.to_string()), i + end)),
        _ => None,
    }
}

/// `` `code` ``: 1+ chars that are not a backtick and not `\n`. Returns
/// `(content, end offset)`. `s` starts with a backtick.
fn code_token(s: &str) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'`' if i > 1 => return Some((&s[1..i], i + 1)),
            b'`' | b'\n' => return None,
            _ => i += 1,
        }
    }
    None
}

/// `**bold**` / `~~strike~~` / `||spoiler||`: two `delim` bytes, 1+ chars that are
/// neither `delim` nor `\n`, then two `delim` bytes. `s` starts with two delims.
///
/// Content excludes the delimiter, so the first delimiter after the content is the
/// boundary; if it is not followed by a second delimiter the whole match fails (it
/// cannot skip past it).
fn double_token(s: &str, delim: u8) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    let mut i = 2;
    while i < bytes.len() {
        let b = bytes[i];
        if b == delim {
            if i == 2 {
                return None; // empty content
            }
            if bytes.get(i + 1) == Some(&delim) {
                return Some((&s[2..i], i + 2));
            }
            return None;
        }
        if b == b'\n' {
            return None;
        }
        i += 1;
    }
    None
}

/// `*italic*`: `*`, a first char that is neither `*` nor whitespace, then chars
/// that are neither `*` nor `\n`, then `*`. `s` starts with `*`.
fn italic_token(s: &str) -> Option<(&str, usize)> {
    let first = s[1..].chars().next()?;
    if first == '*' || is_js_space(first) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 1 + first.len_utf8();
    while i < bytes.len() {
        match bytes[i] {
            b'*' => return Some((&s[1..i], i + 1)),
            b'\n' => return None,
            _ => i += 1,
        }
    }
    None
}

/// A bare URL: `https://` plus a run of URL-body chars, trimmed back to the last
/// char that upstream's final-char class allows.
///
/// Upstream is `https?:\/\/[^\s<>"']+[^\s<>"'.,;:!?)\]]`: the greedy `+` backtracks
/// over the trailing punctuation, so the match ends at the last body char that is
/// not in `.,;:!?)]`. The final-char class needs one body unit of its own, so the
/// body needs at least two UTF-16 code units (JS regexes count those, not chars: a
/// lone astral char is two units and therefore links, a lone `é` is one and does
/// not). `s` starts with `https://`.
fn url_token(s: &str) -> Option<(&str, usize)> {
    const SCHEME: &str = "https://";
    let mut i = SCHEME.len();
    while i < s.len() {
        let c = s[i..].chars().next().expect("i is a char boundary");
        if is_js_space(c) || matches!(c, '<' | '>' | '"' | '\'') {
            break;
        }
        i += c.len_utf8();
    }
    let mut end = i;
    while end > SCHEME.len() {
        let c = s[..end].chars().next_back().expect("end is a char boundary");
        if matches!(c, '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']') {
            end -= c.len_utf8();
        } else {
            break;
        }
    }
    if s[SCHEME.len()..end].encode_utf16().count() >= 2 {
        Some((&s[..end], end))
    } else {
        None
    }
}

/// `@name`: `@` plus 1-30 chars, none whitespace and none `@`. The reference's
/// `{1,30}` counts UTF-16 code units (JS regex quantifiers), so astral chars cost
/// two; a match never splits a scalar here, unlike JS, which can cut a surrogate
/// pair in half at the limit. There is no word boundary before the `@` and no
/// punctuation trimming.
fn mention_token(s: &str) -> Option<(&str, usize)> {
    let mut i = 1;
    let mut units = 0;
    while i < s.len() && units < 30 {
        let c = s[i..].chars().next().expect("i is a char boundary");
        if is_js_space(c) || c == '@' {
            break;
        }
        let width = c.len_utf16();
        if units + width > 30 {
            break;
        }
        i += c.len_utf8();
        units += width;
    }
    if units == 0 {
        None
    } else {
        Some((&s[..i], i))
    }
}

/// JavaScript's `\s` (WhiteSpace and LineTerminator code points), not Rust's
/// `char::is_whitespace`: the reference regexes' behaviour depends on the JS set.
fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'
            | '\u{000A}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000D}'
            | '\u{0020}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

/// The line terminators JavaScript's `.` will not match.
fn is_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

// ---------------------------------------------------------------------------
// Block layer: upstream's fillLines, then one codeBlock per closed fence.
// ---------------------------------------------------------------------------

/// One fenced block — upstream `codeBlock` (`app.js:10996-11022`).
///
/// The first line may be a language token (`[\w+#.-]{0,20}`, then spaces/tabs,
/// then a newline). That line must hold nothing else: `" rust"` is not a language
/// line at all, so the whole line — leading space included — becomes body text.
/// One trailing newline is stripped from the body. Nothing is highlighted.
fn code_block(src: &str) -> Block {
    let (lang_end, consumed) = code_lang_line(src).unwrap_or((0, 0));
    let lang = if lang_end == 0 {
        None
    } else {
        Some(src[..lang_end].to_string())
    };
    let body = strip_one_trailing_newline(&src[consumed..]);
    Block::Code {
        lang,
        text: body.to_string(),
    }
}

/// The language line of a fence: `^([\w+#.-]{0,20})[ \t]*\r?\n`. Returns
/// `(language-token end, matched length)`; `None` when the first line is not one.
fn code_lang_line(src: &str) -> Option<(usize, usize)> {
    let mut token_end = 0;
    let mut chars = 0;
    for (i, c) in src.char_indices() {
        if chars == 20 || !is_lang_token_char(c) {
            break;
        }
        token_end = i + c.len_utf8();
        chars += 1;
    }
    let mut i = token_end;
    while i < src.len() {
        match src.as_bytes()[i] {
            b' ' | b'\t' => i += 1,
            _ => break,
        }
    }
    if src[i..].starts_with("\r\n") {
        Some((token_end, i + 2))
    } else if src[i..].starts_with('\n') {
        Some((token_end, i + 1))
    } else {
        None
    }
}

/// `[\w+#.-]` for the language token: ASCII word chars plus `+ # . -`.
fn is_lang_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || matches!(c, '+' | '#' | '.' | '-')
}

/// Upstream `body.replace(/\r?\n$/, "")`: strip exactly one trailing newline.
fn strip_one_trailing_newline(body: &str) -> &str {
    if let Some(rest) = body.strip_suffix("\r\n") {
        rest
    } else if let Some(rest) = body.strip_suffix('\n') {
        rest
    } else {
        body
    }
}

/// Block-parse one fence-free text segment: upstream `fillLines`.
fn parse_blocks(text: &str, opts: Options) -> Vec<Block> {
    let mut parser = BlockParser::new();
    let lines: Vec<&str> = text.split('\n').collect();
    let count = lines.len();
    for (i, line) in lines.into_iter().enumerate() {
        let more_lines = i + 1 < count;
        if opts.greentext && line.starts_with('>') {
            if let Some((msg_id, rest)) = gt_line(line) {
                parser.push_block(Block::GtLine {
                    msg_id,
                    rest: parse_inline(rest),
                });
            } else {
                parser.push_block(Block::Greentext(parse_inline(line)));
            }
        } else if line.starts_with('>') {
            parser.push_block(Block::Quote(parse_inline(quote_content(line))));
        } else if let Some(content) = subtext_content(line) {
            parser.push_block(Block::Subtext(parse_inline(content)));
        } else if let Some(content) = heading_content(line) {
            parser.push_block(Block::Heading(parse_inline(content)));
        } else if let Some((ordered, content)) = list_item_content(line) {
            parser.push_list_item(ordered, parse_inline(content));
        } else {
            parser.paragraph_line(line, more_lines);
        }
    }
    parser.finish();
    parser.blocks
}

struct BlockParser {
    blocks: Vec<Block>,
    paragraph: String,
    list: Option<OpenList>,
}

struct OpenList {
    ordered: bool,
    items: Vec<Vec<Inline>>,
}

impl BlockParser {
    fn new() -> Self {
        Self {
            blocks: Vec::new(),
            paragraph: String::new(),
            list: None,
        }
    }

    /// A plain paragraph line: upstream's `else` branch (`list = null; buf += …`).
    fn paragraph_line(&mut self, line: &str, more_lines: bool) {
        self.close_list();
        self.paragraph.push_str(line);
        if more_lines {
            // Upstream appends "\n" to every paragraph line except the last line
            // of the segment, so a paragraph before a block keeps its newline.
            self.paragraph.push('\n');
        }
    }

    /// A quote/heading/list-fence-style block: flush the paragraph, close the list,
    /// then append. Mirrors upstream's `block()` helper (`flush(); list = null; …`).
    fn push_block(&mut self, block: Block) {
        self.flush_paragraph();
        self.close_list();
        self.blocks.push(block);
    }

    fn push_list_item(&mut self, ordered: bool, content: Vec<Inline>) {
        // Upstream flushes the paragraph at the top of the list branch.
        self.flush_paragraph();
        match &mut self.list {
            Some(list) if list.ordered == ordered => list.items.push(content),
            _ => {
                self.close_list();
                self.list = Some(OpenList {
                    ordered,
                    items: vec![content],
                });
            }
        }
    }

    fn flush_paragraph(&mut self) {
        if !self.paragraph.is_empty() {
            let text = std::mem::take(&mut self.paragraph);
            self.blocks.push(Block::Paragraph(parse_inline(&text)));
        }
    }

    fn close_list(&mut self) {
        if let Some(list) = self.list.take() {
            self.blocks.push(Block::List {
                ordered: list.ordered,
                items: list.items,
            });
        }
    }

    fn finish(&mut self) {
        self.flush_paragraph();
        self.close_list();
    }
}

/// Upstream `GT_LINK = /^>>(\d{1,18})(?!\d)/`. A run of 19+ digits does not match
/// at all: the greedy `{1,18}` backtracks but the lookahead fails at every
/// position, so the line stays greentext.
fn gt_line(line: &str) -> Option<(u64, &str)> {
    let after = line.strip_prefix(">>")?;
    let digits = after.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || digits > 18 {
        return None;
    }
    let id = after[..digits].parse::<u64>().ok()?;
    Some((id, &after[digits..]))
}

/// Upstream `/^>\s?/`: strip the `>` and at most one whitespace char.
fn quote_content(line: &str) -> &str {
    let rest = &line[1..];
    match rest.chars().next() {
        Some(c) if is_js_space(c) => &rest[c.len_utf8()..],
        _ => rest,
    }
}

/// Upstream `MD_SUB = /^-#\s+(\S.*)$/`.
fn subtext_content(line: &str) -> Option<&str> {
    after_required_space(line.strip_prefix("-#")?)
}

/// Upstream `MD_HEAD = /^(#{1,3})\s+(\S.*)$/`: `####` is a paragraph, and so is
/// `#tag` without a space. `.` cannot cross a line terminator, so a stray `\r`
/// keeps a would-be heading as a paragraph — same as upstream on CRLF input.
fn heading_content(line: &str) -> Option<&str> {
    let hashes = line.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 || hashes > 3 {
        return None;
    }
    after_required_space(&line[hashes..])
}

/// Upstream's `\s+(\S.*)$` tail shared by subtext, headings and list items:
/// consume one or more JS whitespace chars, then require content that starts with
/// a non-whitespace char and contains no line terminator (so `.*` can reach `$`).
fn after_required_space(s: &str) -> Option<&str> {
    let mut end = 0;
    let mut seen = false;
    for (i, c) in s.char_indices() {
        if is_js_space(c) {
            end = i + c.len_utf8();
            seen = true;
        } else {
            break;
        }
    }
    if !seen {
        return None;
    }
    let content = &s[end..];
    let first = content.chars().next()?; // `\S` must match something
    if content[first.len_utf8()..]
        .chars()
        .any(is_line_terminator)
    {
        return None;
    }
    Some(content)
}

/// A list item: upstream checks `MD_UL` first, then `MD_OL`; a switch of kind is
/// detected later by the block parser.
fn list_item_content(line: &str) -> Option<(bool, &str)> {
    if let Some(content) = unordered_content(line) {
        return Some((false, content));
    }
    ordered_content(line).map(|content| (true, content))
}

/// Upstream `MD_UL = /^(\s*)[-*]\s+(\S.*)$/`.
fn unordered_content(line: &str) -> Option<&str> {
    let rest = &line[leading_js_space_bytes(line)..];
    let marker = rest.chars().next()?;
    if marker != '-' && marker != '*' {
        return None;
    }
    after_required_space(&rest[marker.len_utf8()..])
}

/// Upstream `MD_OL = /^(\s*)(\d{1,9})[.)]\s+(\S.*)$/`.
fn ordered_content(line: &str) -> Option<&str> {
    let rest = &line[leading_js_space_bytes(line)..];
    let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || digits > 9 {
        return None;
    }
    let after = &rest[digits..];
    let marker = after.chars().next()?;
    if marker != '.' && marker != ')' {
        return None;
    }
    after_required_space(&after[marker.len_utf8()..])
}

/// Byte length of the run of JS whitespace at the start of `line`.
fn leading_js_space_bytes(line: &str) -> usize {
    let mut end = 0;
    for (i, c) in line.char_indices() {
        if is_js_space(c) {
            end = i + c.len_utf8();
        } else {
            break;
        }
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    fn txt(s: &str) -> Inline {
        Inline::Text(s.to_string())
    }

    fn bold(s: &str) -> Inline {
        Inline::Bold(s.to_string())
    }

    fn ital(s: &str) -> Inline {
        Inline::Italic(s.to_string())
    }

    fn strike(s: &str) -> Inline {
        Inline::Strike(s.to_string())
    }

    fn inline_code(s: &str) -> Inline {
        Inline::Code(s.to_string())
    }

    fn spoiler(s: &str) -> Inline {
        Inline::Spoiler(s.to_string())
    }

    fn link(s: &str) -> Inline {
        Inline::Link(s.to_string())
    }

    fn mention(s: &str) -> Inline {
        Inline::Mention(s.to_string())
    }

    fn para(items: Vec<Inline>) -> Block {
        Block::Paragraph(items)
    }

    fn quote(items: Vec<Inline>) -> Block {
        Block::Quote(items)
    }

    fn heading(items: Vec<Inline>) -> Block {
        Block::Heading(items)
    }

    fn code_block(lang: Option<&str>, text: &str) -> Block {
        Block::Code {
            lang: lang.map(str::to_string),
            text: text.to_string(),
        }
    }

    fn list(ordered: bool, items: Vec<Vec<Inline>>) -> Block {
        Block::List { ordered, items }
    }

    #[test]
    fn empty_input_has_no_blocks() {
        assert_eq!(parse(""), Vec::new());
        assert_eq!(parse_inline(""), Vec::new());
    }

    #[test]
    fn fence_split_around_code() {
        assert_eq!(
            parse("a```b```c"),
            vec![
                para(vec![txt("a")]),
                code_block(None, "b"),
                para(vec![txt("c")]),
            ]
        );
    }

    #[test]
    fn unclosed_fence_is_rendered_literally() {
        // The last odd part is not a code block: upstream prepends the marker back
        // and runs the block layer over it, so a half-typed fence never eats a
        // message.
        assert_eq!(
            parse("before\n```rust\nfn main() {}\n"),
            vec![
                para(vec![txt("before\n")]),
                para(vec![txt("```rust\nfn main() {}\n")]),
            ]
        );
        assert_eq!(parse("```"), vec![para(vec![txt("```")])]);
    }

    #[test]
    fn four_backticks_are_not_a_fence() {
        // split("```") leaves "`x" as the code body: the first three backticks open
        // the fence and the fourth is literal content. There is no four-backtick
        // fence in upstream.
        assert_eq!(parse("````x```"), vec![code_block(None, "`x")]);
    }

    #[test]
    fn code_block_language_and_body() {
        assert_eq!(
            parse("```js\nx = 1\n```"),
            vec![code_block(Some("js"), "x = 1")]
        );
        // The language token needs its own first line; without a newline it is code.
        assert_eq!(parse("```js```"), vec![code_block(None, "js")]);
        // The language line may hold only the token plus spaces/tabs. " rust" is
        // not one, so lang is None and the space stays in the body.
        assert_eq!(
            parse("``` rust\nx\n```"),
            vec![code_block(None, " rust\nx")]
        );
        // A first line of only spaces is an empty language line: it is consumed.
        assert_eq!(
            parse("``` \ncode\n```"),
            vec![code_block(None, "code")]
        );
        // Exactly one trailing newline is stripped.
        assert_eq!(
            parse("```\ncode\n\n```"),
            vec![code_block(None, "code\n")]
        );
        // CRLF works for both the language line and the trailing-newline strip.
        assert_eq!(
            parse("```rust\r\nx\r\n```"),
            vec![code_block(Some("rust"), "x")]
        );
    }

    #[test]
    fn inline_markers_basic() {
        assert_eq!(parse_inline("**b**"), vec![bold("b")]);
        assert_eq!(parse_inline("~~s~~"), vec![strike("s")]);
        assert_eq!(parse_inline("||p||"), vec![spoiler("p")]);
        assert_eq!(parse_inline("*i*"), vec![ital("i")]);
        assert_eq!(parse_inline("*a *"), vec![ital("a ")]); // trailing space is fine
        assert_eq!(parse_inline("`c`"), vec![inline_code("c")]);
        // `* a*` is not italic: the first content char may not be whitespace.
        assert_eq!(parse_inline("* a*"), vec![txt("* a*")]);
    }

    #[test]
    fn mixed_markers_do_not_nest() {
        // Spec vector: no nesting, leftmost-first, content is inert text.
        assert_eq!(
            parse_inline("**a *b* c**"),
            vec![txt("*"), ital("a "), txt("b* c**")]
        );
        // A URL inside bold is not a link.
        assert_eq!(
            parse_inline("**a https://b.c d**"),
            vec![bold("a https://b.c d")]
        );
        // …and a mention inside italic is not a mention node.
        assert_eq!(parse_inline("*@a*"), vec![ital("@a")]);
        // Masked-link syntax inside bold is text too (masked links are not tokens).
        assert_eq!(
            parse_inline("**a [x](https://y.z) b**"),
            vec![bold("a [x](https://y.z) b")]
        );
    }

    #[test]
    fn backtick_inside_bold_is_literal() {
        // Bold content is inert, so the backticks are characters, not delimiters.
        assert_eq!(parse_inline("**`a`**"), vec![bold("`a`")]);
        // Precedence: at the same start position code wins over bold.
        assert_eq!(parse_inline("`**a**`"), vec![inline_code("**a**")]);
    }

    #[test]
    fn spoiler_content_may_contain_spaces() {
        assert_eq!(parse_inline("||a b c||"), vec![spoiler("a b c")]);
        assert_eq!(parse_inline("|| a ||"), vec![spoiler(" a ")]);
    }

    #[test]
    fn url_trailing_punctuation_is_trimmed() {
        assert_eq!(
            parse_inline("see https://a.b/x). now"),
            vec![txt("see "), link("https://a.b/x"), txt("). now")]
        );
        // Only the listed trailing chars are dropped, and brackets never balance.
        assert_eq!(
            parse_inline("https://a.b/x))."),
            vec![link("https://a.b/x"), txt(")).")]
        );
        assert_eq!(
            parse_inline("https://a.b/x?"),
            vec![link("https://a.b/x"), txt("?")]
        );
    }

    #[test]
    fn links_are_https_only_and_need_two_body_chars() {
        // This module's task asked for https-only links; upstream autolinks http://
        // too. Widening is the single scheme check in url_token.
        assert_eq!(parse_inline("http://a.b/c"), vec![txt("http://a.b/c")]);
        // The scheme is case-sensitive, as in the reference.
        assert_eq!(parse_inline("HTTPS://a.b"), vec![txt("HTTPS://a.b")]);
        assert_eq!(parse_inline("https://a.b"), vec![link("https://a.b")]);
        // The two body units are UTF-16 units, not chars and not bytes: a lone
        // astral char is two units and links, a lone BMP char is one and does not.
        assert_eq!(parse_inline("https://😀"), vec![link("https://😀")]);
        assert_eq!(parse_inline("https://é"), vec![txt("https://é")]);
        // `+` then the final-char class needs two body units: a one-char host fails.
        assert_eq!(parse_inline("https://a"), vec![txt("https://a")]);
    }

    #[test]
    fn mentions_are_token_wide() {
        // No word boundary before the @: email-like text renders a mention.
        assert_eq!(
            parse_inline("mailto:x@y"),
            vec![txt("mailto:x"), mention("@y")]
        );
        // Punctuation is part of the token.
        assert_eq!(parse_inline("@bob,"), vec![mention("@bob,")]);
        // No @ inside the token.
        assert_eq!(parse_inline("@@x"), vec![txt("@"), mention("@x")]);
        assert_eq!(parse_inline("a @b"), vec![txt("a "), mention("@b")]);
    }

    #[test]
    fn mentions_stop_at_thirty_chars() {
        let input = format!("@{}", "a".repeat(35));
        assert_eq!(
            parse_inline(&input),
            vec![mention(&format!("@{}", "a".repeat(30))), txt(&"a".repeat(5))]
        );
    }

    #[test]
    fn mentions_count_utf16_units() {
        // The reference's `{1,30}` counts JavaScript string units, so an astral
        // char costs two: 15 emoji fill the token, the sixteenth is text.
        let fifteen = format!("@{}", "😀".repeat(15));
        assert_eq!(parse_inline(&fifteen), vec![mention(&fifteen)]);
        let sixteen = format!("@{}", "😀".repeat(16));
        assert_eq!(
            parse_inline(&sixteen),
            vec![mention(&fifteen), txt("😀")]
        );
    }

    #[test]
    fn backslashes_are_not_escapes() {
        // Upstream has no backslash escapes: the backslash is text and the next
        // `*` still opens italic.
        assert_eq!(parse_inline(r"\*x*"), vec![txt("\\"), ital("x")]);
    }

    #[test]
    fn markup_stays_text() {
        // Nothing is escaped because nothing is markup: every byte is content.
        let s = "<b>hi</b> & \"quotes\"";
        assert_eq!(parse_inline(s), vec![txt(s)]);
    }

    #[test]
    fn quotes_strip_one_marker() {
        assert_eq!(parse("> hi"), vec![quote(vec![txt("hi")])]);
        assert_eq!(parse(">hi"), vec![quote(vec![txt("hi")])]);
        // `\s?` strips at most one whitespace char.
        assert_eq!(parse(">  hi"), vec![quote(vec![txt(" hi")])]);
        // Column 0 only: a leading space makes it a paragraph.
        assert_eq!(parse(" > hi"), vec![para(vec![txt(" > hi")])]);
        assert_eq!(parse(">"), vec![quote(Vec::new())]);
    }

    #[test]
    fn greentext_keeps_marker_and_links_message_ids() {
        let gt = Options { greentext: true };
        assert_eq!(
            parse_with("> hi", gt),
            vec![Block::Greentext(vec![txt("> hi")])]
        );
        assert_eq!(
            parse_with(">>12 hi", gt),
            vec![Block::GtLine {
                msg_id: 12,
                rest: vec![txt(" hi")]
            }]
        );
        // A run of 19+ digits never matches GT_LINK (the lookahead fails at every
        // backtrack), so the whole line stays greentext.
        let long = ">>1234567890123456789";
        assert_eq!(
            parse_with(long, gt),
            vec![Block::Greentext(vec![txt(long)])]
        );
        // Without greentext the same line is an ordinary quote.
        assert_eq!(parse(">>12 hi"), vec![quote(vec![txt(">12 hi")])]);
    }

    #[test]
    fn headings_are_one_to_three_hashes_with_a_space() {
        assert_eq!(parse("# h"), vec![heading(vec![txt("h")])]);
        assert_eq!(parse("## h"), vec![heading(vec![txt("h")])]);
        assert_eq!(parse("### h"), vec![heading(vec![txt("h")])]);
        // `####` is a paragraph; `#tag` without a space is a paragraph.
        assert_eq!(parse("#### h"), vec![para(vec![txt("#### h")])]);
        assert_eq!(parse("#tag"), vec![para(vec![txt("#tag")])]);
    }

    #[test]
    fn subtext_is_a_block() {
        assert_eq!(parse("-# small"), vec![Block::Subtext(vec![txt("small")])]);
        // `-#` needs whitespace before its content.
        assert_eq!(parse("-#small"), vec![para(vec![txt("-#small")])]);
    }

    #[test]
    fn lists_group_consecutive_items() {
        assert_eq!(
            parse("- a\n* b"),
            vec![list(false, vec![vec![txt("a")], vec![txt("b")]])]
        );
        assert_eq!(
            parse("1. a\n3) b"),
            vec![list(true, vec![vec![txt("a")], vec![txt("b")]])]
        );
        // A switch of kind, or any other line, closes the run.
        assert_eq!(
            parse("- a\n1. b\n- c"),
            vec![
                list(false, vec![vec![txt("a")]]),
                list(true, vec![vec![txt("b")]]),
                list(false, vec![vec![txt("c")]]),
            ]
        );
        // `*a*` is not a list item: a list marker must be followed by whitespace.
        assert_eq!(parse("*a*"), vec![para(vec![ital("a")])]);
    }

    #[test]
    fn blocks_and_paragraphs_keep_order() {
        assert_eq!(
            parse("a\n- b"),
            vec![para(vec![txt("a\n")]), list(false, vec![vec![txt("b")]])]
        );
        assert_eq!(
            parse("- a\nb"),
            vec![list(false, vec![vec![txt("a")]]), para(vec![txt("b")])]
        );
    }

    #[test]
    fn paragraphs_keep_newlines() {
        // Upstream relies on `white-space: pre-wrap`, not on line-break tokens.
        assert_eq!(parse("a\nb"), vec![para(vec![txt("a\nb")])]);
        assert_eq!(parse("a\n"), vec![para(vec![txt("a\n")])]);
    }

    #[test]
    fn inline_parsing_inside_blocks() {
        assert_eq!(parse("## **b**"), vec![heading(vec![bold("b")])]);
        assert_eq!(parse("> *i*"), vec![quote(vec![ital("i")])]);
        assert_eq!(
            parse("- `c`"),
            vec![list(false, vec![vec![inline_code("c")]])]
        );
        assert_eq!(
            parse("> @bob, hi"),
            vec![quote(vec![mention("@bob,"), txt(" hi")])]
        );
    }
}
