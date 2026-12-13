use std::collections::HashMap;

use pulldown_cmark::{Alignment, CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use rayon::prelude::*;

pub const MAX_NESTING_DEPTH: usize = 128;

#[derive(Debug, Clone, Default)]
pub struct PluginConfig {
    pub table: bool,
    pub strikethrough: bool,
    pub footnotes: bool,
    pub task_lists: bool,
    pub url: bool,
    pub def_list: bool,
    pub abbr: bool,
    pub mark: bool,
    pub insert: bool,
    pub superscript: bool,
    pub subscript: bool,
    pub math: bool,
    pub spoiler: bool,
}

impl PluginConfig {
    pub fn from_names(names: &[String]) -> Result<Self, String> {
        let mut cfg = Self::default();
        for name in names {
            match name.as_str() {
                "table" => cfg.table = true,
                "strikethrough" => cfg.strikethrough = true,
                "footnotes" => cfg.footnotes = true,
                "task_lists" => cfg.task_lists = true,
                "url" => cfg.url = true,
                "def_list" => cfg.def_list = true,
                "abbr" => cfg.abbr = true,
                "mark" => cfg.mark = true,
                "insert" => cfg.insert = true,
                "superscript" => cfg.superscript = true,
                "subscript" => cfg.subscript = true,
                "math" => cfg.math = true,
                "spoiler" => cfg.spoiler = true,
                "formatting" => {
                    cfg.strikethrough = true;
                    cfg.mark = true;
                    cfg.insert = true;
                    cfg.superscript = true;
                    cfg.subscript = true;
                }
                "speedup" => {
                    // No-op: Rust parser is already linear-time native code.
                }
                other => return Err(format!("Unknown plugin: {other}")),
            }
        }
        Ok(cfg)
    }

    fn to_cmark_options(&self) -> Options {
        let mut opts = Options::empty();
        if self.table {
            opts.insert(Options::ENABLE_TABLES);
        }
        if self.strikethrough {
            opts.insert(Options::ENABLE_STRIKETHROUGH);
        }
        if self.footnotes {
            opts.insert(Options::ENABLE_FOOTNOTES);
        }
        if self.task_lists {
            opts.insert(Options::ENABLE_TASKLISTS);
        }
        if self.def_list {
            opts.insert(Options::ENABLE_DEFINITION_LIST);
        }
        if self.math {
            opts.insert(Options::ENABLE_MATH);
        }
        opts
    }
}

#[derive(Debug, Clone)]
pub struct RenderConfig {
    pub escape: bool,
    pub hard_wrap: bool,
    pub plugins: PluginConfig,
}

impl Default for RenderConfig {
    fn default() -> Self {
        Self {
            escape: true,
            hard_wrap: false,
            plugins: PluginConfig::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AstNode {
    pub kind: String,
    pub raw: Option<String>,
    pub attrs: Vec<(String, AstAttrValue)>,
    pub children: Vec<AstNode>,
}

#[derive(Debug, Clone)]
pub enum AstAttrValue {
    Str(String),
    Int(i64),
    Bool(bool),
}

/// Validate URLs in links and images against unsafe schemes (`javascript:`, `vbscript:`, `data:`),
/// stripping ASCII control chars, whitespace, and `U+FFFD` to defeat CVE-2026-59929 smuggling.
/// Base64 raster `data:image/*` URLs are allowed ONLY when `allow_data_image` is true (i.e. `<img>`).
pub fn is_safe_url(raw: &str, allow_data_image: bool) -> bool {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|&c| {
            let code = c as u32;
            code > 0x20 && code != 0x7F && c != '\u{FFFD}'
        })
        .collect();
    if cleaned.is_empty() {
        return true;
    }
    let lower = cleaned.to_ascii_lowercase();
    if let Some(colon) = lower.find(':') {
        let prefix = &lower[..colon];
        let is_scheme = !prefix.is_empty()
            && !prefix.contains('/')
            && !prefix.contains('?')
            && !prefix.contains('#')
            && prefix.as_bytes()[0].is_ascii_alphabetic()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if is_scheme {
            if matches!(prefix, "http" | "https" | "mailto" | "tel" | "ftp") {
                return true;
            }
            if allow_data_image && prefix == "data" {
                let rest = &lower[colon + 1..];
                return rest.starts_with("image/png;base64,")
                    || rest.starts_with("image/jpeg;base64,")
                    || rest.starts_with("image/jpg;base64,")
                    || rest.starts_with("image/gif;base64,")
                    || rest.starts_with("image/webp;base64,");
            }
            return false;
        }
    }
    true
}

fn escape_html(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
}

fn escape_href(url: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for ch in url.chars() {
        let code = ch as u32;
        if code <= 0x1F || code == 0x7F {
            let b = code as u8;
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            ' ' => out.push_str("%20"),
            '\'' => out.push_str("%27"),
            _ => out.push(ch),
        }
    }
}

/// First-byte indexed, longest-first deterministic abbreviation table.
type AbbrIndex = HashMap<u8, Vec<(String, String)>>;

fn update_fence_state(trimmed: &str, fence: &mut Option<(u8, usize)>) {
    let bytes = trimmed.as_bytes();
    let mut lead = 0usize;
    while lead < bytes.len() && lead < 3 && bytes[lead] == b' ' {
        lead += 1;
    }
    if lead >= bytes.len() {
        return;
    }
    let ch = bytes[lead];
    if ch != b'`' && ch != b'~' {
        return;
    }
    let mut count = 0usize;
    while lead + count < bytes.len() && bytes[lead + count] == ch {
        count += 1;
    }
    if count < 3 {
        return;
    }
    match *fence {
        None => *fence = Some((ch, count)),
        Some((open_ch, open_len)) => {
            if ch == open_ch
                && count >= open_len
                && bytes[lead + count..]
                    .iter()
                    .all(|&b| b == b' ' || b == b'\t')
            {
                *fence = None;
            }
        }
    }
}

/// Extract `*[ABBR]: Title` definitions in O(n) outside fenced code blocks when `abbr` is enabled.
fn extract_abbr_defs(input: &str) -> (String, AbbrIndex) {
    let mut raw_defs: HashMap<String, String> = HashMap::new();
    let mut body = String::with_capacity(input.len());
    let mut fence: Option<(u8, usize)> = None;
    for line in input.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        update_fence_state(trimmed, &mut fence);
        if fence.is_none() {
            if let Some(rest) = trimmed.strip_prefix("*[") {
                if let Some((term, title)) = rest.split_once("]:") {
                    let term = term.trim();
                    let title = title.trim();
                    if !term.is_empty() {
                        raw_defs.insert(term.to_string(), title.to_string());
                        continue;
                    }
                }
            }
        }
        body.push_str(line);
    }
    let mut index: AbbrIndex = HashMap::new();
    for (term, title) in raw_defs {
        if let Some(&first) = term.as_bytes().first() {
            index.entry(first).or_default().push((term, title));
        }
    }
    for bucket in index.values_mut() {
        // Deterministic longest-match first, then lexicographic tie-breaker.
        bucket.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    }
    (body, index)
}

/// Escape line-leading `>!spoiler!<` markers outside fenced code blocks so CommonMark does not
/// parse the leading `>` as a blockquote before the inline spoiler plugin runs.
fn protect_leading_spoilers(input: &str) -> std::borrow::Cow<'_, str> {
    if !input.contains(">!") {
        return std::borrow::Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len() + 16);
    let mut fence: Option<(u8, usize)> = None;
    let mut changed = false;
    for line in input.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        update_fence_state(trimmed, &mut fence);
        if fence.is_none() {
            let bytes = line.as_bytes();
            let mut lead = 0usize;
            while lead < bytes.len() && lead < 3 && bytes[lead] == b' ' {
                lead += 1;
            }
            if line[lead..].starts_with(">!") && line[lead + 2..].contains("!<") {
                out.push_str(&line[..lead]);
                out.push('\\');
                out.push_str(&line[lead..]);
                changed = true;
                continue;
            }
        }
        out.push_str(line);
    }
    if changed {
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(input)
    }
}

/// Linear-time O(n) inline text emitter supporting `mark` (`==x==`), `insert` (`^^x^^`),
/// `spoiler` (`>!x!<`), `url` auto-linking, and `abbr` expansion without backtracking regexes.
fn emit_text_with_plugins(
    text: &str,
    cfg: &PluginConfig,
    abbrs: &AbbrIndex,
    in_link: bool,
    out: &mut String,
) {
    let has_inline_ext = cfg.mark
        || cfg.insert
        || cfg.spoiler
        || cfg.superscript
        || cfg.subscript
        || (cfg.url && !in_link)
        || (cfg.abbr && !abbrs.is_empty());
    if !has_inline_ext {
        escape_html(text, out);
        return;
    }

    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut no_more_mark = false;
    let mut no_more_insert = false;
    let mut no_more_spoiler = false;
    let mut no_more_sup = false;
    let mut no_more_sub = false;

    while i < len {
        // `==mark==`
        if cfg.mark && !no_more_mark && i + 4 <= len && bytes[i] == b'=' && bytes[i + 1] == b'=' {
            match text[i + 2..].find("==") {
                Some(rel_end) if rel_end > 0 => {
                    out.push_str("<mark>");
                    escape_html(&text[i + 2..i + 2 + rel_end], out);
                    out.push_str("</mark>");
                    i += 2 + rel_end + 2;
                    continue;
                }
                None => no_more_mark = true,
                _ => {}
            }
        }
        // `^^insert^^` (must run before single `^sup^`); if unclosed, emit full `^` run literally
        // so `^^foo^bar^` never leaks into single-delimiter `^sup^`.
        if bytes[i] == b'^' && i + 1 < len && bytes[i + 1] == b'^' {
            if cfg.insert && !no_more_insert && i + 4 <= len {
                match text[i + 2..].find("^^") {
                    Some(rel_end) if rel_end > 0 => {
                        out.push_str("<ins>");
                        escape_html(&text[i + 2..i + 2 + rel_end], out);
                        out.push_str("</ins>");
                        i += 2 + rel_end + 2;
                        continue;
                    }
                    None => no_more_insert = true,
                    _ => {}
                }
            }
            while i < len && bytes[i] == b'^' {
                out.push('^');
                i += 1;
            }
            continue;
        }
        // `~~` run: emit full `~` run literally so unclosed `~~foo~bar~` never leaks into `~sub~`.
        if bytes[i] == b'~' && i + 1 < len && bytes[i + 1] == b'~' {
            while i < len && bytes[i] == b'~' {
                out.push('~');
                i += 1;
            }
            continue;
        }
        // `^superscript^` (no whitespace inside, matching mistune v3)
        if cfg.superscript
            && !no_more_sup
            && i + 3 <= len
            && bytes[i] == b'^'
            && bytes[i + 1] != b'^'
        {
            match text[i + 1..].find('^') {
                Some(rel_end) => {
                    let inner = &text[i + 1..i + 1 + rel_end];
                    if rel_end > 0 && !inner.bytes().any(|b| b.is_ascii_whitespace()) {
                        out.push_str("<sup>");
                        escape_html(inner, out);
                        out.push_str("</sup>");
                        i += 1 + rel_end + 1;
                        continue;
                    }
                }
                None => no_more_sup = true,
            }
        }
        // `~subscript~` (no whitespace inside, and not `~~`)
        if cfg.subscript && !no_more_sub && i + 3 <= len && bytes[i] == b'~' && bytes[i + 1] != b'~'
        {
            match text[i + 1..].find('~') {
                Some(rel_end) => {
                    let inner = &text[i + 1..i + 1 + rel_end];
                    if rel_end > 0 && !inner.bytes().any(|b| b.is_ascii_whitespace()) {
                        out.push_str("<sub>");
                        escape_html(inner, out);
                        out.push_str("</sub>");
                        i += 1 + rel_end + 1;
                        continue;
                    }
                }
                None => no_more_sub = true,
            }
        }
        // `>!spoiler!<`
        if cfg.spoiler
            && !no_more_spoiler
            && i + 4 <= len
            && bytes[i] == b'>'
            && bytes[i + 1] == b'!'
        {
            match text[i + 2..].find("!<") {
                Some(rel_end) if rel_end > 0 => {
                    out.push_str("<span class=\"spoiler\">");
                    escape_html(&text[i + 2..i + 2 + rel_end], out);
                    out.push_str("</span>");
                    i += 2 + rel_end + 2;
                    continue;
                }
                None => no_more_spoiler = true,
                _ => {}
            }
        }
        // Bare `http://` or `https://` auto-link (when `url` plugin enabled and not inside a link)
        if cfg.url
            && !in_link
            && (text[i..].starts_with("https://") || text[i..].starts_with("http://"))
        {
            let mut end = i;
            while end < len {
                let b = bytes[end];
                if b <= 0x20 || matches!(b, b'<' | b'>' | b'"' | b'\'') {
                    break;
                }
                end += 1;
            }
            // Trim trailing sentence punctuation, preserving balanced parentheses in URLs
            while end > i {
                let last = bytes[end - 1];
                if matches!(last, b'.' | b',' | b';' | b':' | b'!' | b'?') {
                    end -= 1;
                } else if last == b')' {
                    let slice = &bytes[i..end];
                    let opens = slice.iter().filter(|&&b| b == b'(').count();
                    let closes = slice.iter().filter(|&&b| b == b')').count();
                    if closes > opens {
                        end -= 1;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            let url = &text[i..end];
            if url.len() > 8 && is_safe_url(url, false) {
                out.push_str("<a href=\"");
                escape_href(url, out);
                out.push_str("\">");
                escape_html(url, out);
                out.push_str("</a>");
                i = end;
                continue;
            }
        }
        // Abbreviation replacement at word boundaries (first-byte indexed, longest-first)
        if cfg.abbr && !abbrs.is_empty() {
            if let Some(bucket) = abbrs.get(&bytes[i]) {
                let at_word_start = i == 0
                    || !text[..i]
                        .chars()
                        .next_back()
                        .is_some_and(char::is_alphanumeric);
                if at_word_start {
                    let mut matched_term: Option<(&str, &str)> = None;
                    for (term, title) in bucket {
                        if text[i..].starts_with(term.as_str()) {
                            let after = i + term.len();
                            let at_word_end = after == len
                                || !text[after..]
                                    .chars()
                                    .next()
                                    .is_some_and(char::is_alphanumeric);
                            if at_word_end {
                                matched_term = Some((term.as_str(), title.as_str()));
                                break;
                            }
                        }
                    }
                    if let Some((term, title)) = matched_term {
                        out.push_str("<abbr title=\"");
                        escape_html(title, out);
                        out.push_str("\">");
                        escape_html(term, out);
                        out.push_str("</abbr>");
                        i += term.len();
                        continue;
                    }
                }
            }
        }

        let ch = text[i..].chars().next().unwrap();
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
        i += ch.len_utf8();
    }
}

fn heading_num(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

/// Cap excessive leading block-quote / list nesting markers before parsing so deeply nested
/// pathological Markdown (`>` x 10000, CVE-2026-97698/97699/76098) never blows the stack.
fn clamp_pathological_nesting(input: &str) -> std::borrow::Cow<'_, str> {
    let needs_clamp = input.lines().any(|line| {
        let mut quotes = 0usize;
        for b in line.bytes() {
            match b {
                b'>' => {
                    quotes += 1;
                    if quotes > MAX_NESTING_DEPTH {
                        return true;
                    }
                }
                b' ' | b'\t' => {}
                _ => break,
            }
        }
        false
    });
    if !needs_clamp {
        return std::borrow::Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    for line in input.split_inclusive('\n') {
        let mut quotes = 0usize;
        let mut cut = 0usize;
        for (idx, b) in line.bytes().enumerate() {
            match b {
                b'>' => {
                    quotes += 1;
                    if quotes <= MAX_NESTING_DEPTH {
                        cut = idx + 1;
                    }
                }
                b' ' | b'\t' => {
                    if quotes <= MAX_NESTING_DEPTH {
                        cut = idx + 1;
                    }
                }
                _ => {
                    if quotes > MAX_NESTING_DEPTH {
                        out.push_str(&line[..cut]);
                        out.push_str(&line[idx..]);
                    } else {
                        out.push_str(line);
                    }
                    cut = usize::MAX;
                    break;
                }
            }
        }
        if cut != usize::MAX {
            out.push_str(&line[..cut.min(line.len())]);
            if line.ends_with('\n') && !out.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Render Markdown to HTML in O(n) linear time with strict URL/HTML safety and depth cap.
pub fn render_html(input: &str, cfg: &RenderConfig) -> String {
    if input.is_empty() {
        return String::new();
    }
    let clamped = clamp_pathological_nesting(input);
    let spoiler_safe = if cfg.plugins.spoiler {
        protect_leading_spoilers(&clamped)
    } else {
        std::borrow::Cow::Borrowed(clamped.as_ref())
    };
    let (body_owned, abbrs) = if cfg.plugins.abbr {
        extract_abbr_defs(&spoiler_safe)
    } else {
        (String::new(), HashMap::new())
    };
    let src: &str = if cfg.plugins.abbr {
        &body_owned
    } else {
        &spoiler_safe
    };

    let parser = Parser::new_ext(src, cfg.plugins.to_cmark_options());
    let mut out = String::with_capacity(src.len() + src.len() / 4 + 16);
    let mut depth: usize = 0;
    let mut in_table_head = false;
    let mut table_alignments: Vec<Alignment> = Vec::new();
    let mut cell_index: usize = 0;
    let mut in_link_depth: usize = 0;
    let mut in_image_depth: usize = 0;
    let mut in_code_block = false;
    let mut image_alt = String::new();
    let mut image_dest = String::new();
    let mut image_title = String::new();
    let mut text_buf = String::new();

    for event in parser {
        if let Event::Text(text) = event {
            if in_image_depth > 0 {
                image_alt.push_str(&text);
            } else if in_code_block {
                escape_html(&text, &mut out);
            } else {
                text_buf.push_str(&text);
            }
            continue;
        }
        if !text_buf.is_empty() {
            emit_text_with_plugins(&text_buf, &cfg.plugins, &abbrs, in_link_depth > 0, &mut out);
            text_buf.clear();
        }
        match event {
            Event::Start(tag) => {
                depth += 1;
                if depth > MAX_NESTING_DEPTH {
                    continue;
                }
                if in_image_depth > 0 {
                    if matches!(tag, Tag::Image { .. }) {
                        in_image_depth += 1;
                    }
                    continue;
                }
                match tag {
                    Tag::Paragraph => out.push_str("<p>"),
                    Tag::Heading { level, .. } => {
                        let n = heading_num(level);
                        out.push_str("<h");
                        out.push((b'0' + n) as char);
                        out.push('>');
                    }
                    Tag::BlockQuote(_) => out.push_str("<blockquote>\n"),
                    Tag::CodeBlock(kind) => {
                        in_code_block = true;
                        match kind {
                            CodeBlockKind::Fenced(lang) => {
                                let lang = lang.split_whitespace().next().unwrap_or("");
                                if lang.is_empty() {
                                    out.push_str("<pre><code>");
                                } else {
                                    out.push_str("<pre><code class=\"language-");
                                    escape_html(lang, &mut out);
                                    out.push_str("\">");
                                }
                            }
                            CodeBlockKind::Indented => out.push_str("<pre><code>"),
                        }
                    }
                    Tag::List(Some(start)) => {
                        if start == 1 {
                            out.push_str("<ol>\n");
                        } else {
                            use std::fmt::Write as _;
                            let _ = writeln!(out, "<ol start=\"{start}\">");
                        }
                    }
                    Tag::List(None) => out.push_str("<ul>\n"),
                    Tag::Item => out.push_str("<li>"),
                    Tag::Emphasis => out.push_str("<em>"),
                    Tag::Strong => out.push_str("<strong>"),
                    Tag::Strikethrough => out.push_str("<del>"),
                    Tag::Superscript => out.push_str("<sup>"),
                    Tag::Subscript => out.push_str("<sub>"),
                    Tag::Link {
                        dest_url, title, ..
                    } => {
                        in_link_depth += 1;
                        out.push_str("<a href=\"");
                        if is_safe_url(&dest_url, false) {
                            escape_href(&dest_url, &mut out);
                        }
                        out.push('"');
                        if !title.is_empty() {
                            out.push_str(" title=\"");
                            escape_html(&title, &mut out);
                            out.push('"');
                        }
                        out.push('>');
                    }
                    Tag::Image {
                        dest_url, title, ..
                    } => {
                        in_image_depth += 1;
                        if in_image_depth == 1 {
                            image_alt.clear();
                            image_dest.clear();
                            image_title.clear();
                            if is_safe_url(&dest_url, true) {
                                image_dest.push_str(&dest_url);
                            }
                            image_title.push_str(&title);
                        }
                    }
                    Tag::Table(aligns) => {
                        table_alignments = aligns;
                        out.push_str("<table>\n");
                    }
                    Tag::TableHead => {
                        in_table_head = true;
                        cell_index = 0;
                        out.push_str("<thead>\n<tr>\n");
                    }
                    Tag::TableRow => {
                        cell_index = 0;
                        out.push_str("<tr>\n");
                    }
                    Tag::TableCell => {
                        let cell_tag = if in_table_head { "th" } else { "td" };
                        out.push('<');
                        out.push_str(cell_tag);
                        if let Some(align) = table_alignments.get(cell_index) {
                            match align {
                                Alignment::Left => out.push_str(" style=\"text-align:left\""),
                                Alignment::Center => out.push_str(" style=\"text-align:center\""),
                                Alignment::Right => out.push_str(" style=\"text-align:right\""),
                                Alignment::None => {}
                            }
                        }
                        out.push('>');
                        cell_index += 1;
                    }
                    Tag::FootnoteDefinition(label) => {
                        out.push_str("<div class=\"footnote-definition\" id=\"fn-");
                        escape_html(&label, &mut out);
                        out.push_str("\">");
                    }
                    Tag::DefinitionList => out.push_str("<dl>\n"),
                    Tag::DefinitionListTitle => out.push_str("<dt>"),
                    Tag::DefinitionListDefinition => out.push_str("<dd>"),
                    _ => {}
                }
            }
            Event::End(tag_end) => {
                let was_within = depth <= MAX_NESTING_DEPTH;
                depth = depth.saturating_sub(1);
                if !was_within {
                    continue;
                }
                if in_image_depth > 0 {
                    if matches!(tag_end, TagEnd::Image) {
                        in_image_depth = in_image_depth.saturating_sub(1);
                        if in_image_depth == 0 {
                            out.push_str("<img src=\"");
                            escape_href(&image_dest, &mut out);
                            out.push_str("\" alt=\"");
                            escape_html(&image_alt, &mut out);
                            out.push('"');
                            if !image_title.is_empty() {
                                out.push_str(" title=\"");
                                escape_html(&image_title, &mut out);
                                out.push('"');
                            }
                            out.push_str(" />");
                        }
                    }
                    continue;
                }
                match tag_end {
                    TagEnd::Paragraph => out.push_str("</p>\n"),
                    TagEnd::Heading(level) => {
                        let n = heading_num(level);
                        out.push_str("</h");
                        out.push((b'0' + n) as char);
                        out.push_str(">\n");
                    }
                    TagEnd::BlockQuote(_) => out.push_str("</blockquote>\n"),
                    TagEnd::CodeBlock => {
                        in_code_block = false;
                        out.push_str("</code></pre>\n");
                    }
                    TagEnd::List(ordered) => {
                        out.push_str(if ordered { "</ol>\n" } else { "</ul>\n" });
                    }
                    TagEnd::Item => out.push_str("</li>\n"),
                    TagEnd::Emphasis => out.push_str("</em>"),
                    TagEnd::Strong => out.push_str("</strong>"),
                    TagEnd::Strikethrough => out.push_str("</del>"),
                    TagEnd::Superscript => out.push_str("</sup>"),
                    TagEnd::Subscript => out.push_str("</sub>"),
                    TagEnd::Link => {
                        in_link_depth = in_link_depth.saturating_sub(1);
                        out.push_str("</a>");
                    }
                    TagEnd::Image => {}
                    TagEnd::Table => {
                        out.push_str("</tbody>\n</table>\n");
                        table_alignments.clear();
                    }
                    TagEnd::TableHead => {
                        in_table_head = false;
                        out.push_str("</tr>\n</thead>\n<tbody>\n");
                    }
                    TagEnd::TableRow => out.push_str("</tr>\n"),
                    TagEnd::TableCell => {
                        out.push_str(if in_table_head { "</th>\n" } else { "</td>\n" });
                    }
                    TagEnd::FootnoteDefinition => out.push_str("</div>\n"),
                    TagEnd::DefinitionList => out.push_str("</dl>\n"),
                    TagEnd::DefinitionListTitle => out.push_str("</dt>\n"),
                    TagEnd::DefinitionListDefinition => out.push_str("</dd>\n"),
                    _ => {}
                }
            }
            Event::Text(_) => {}
            Event::Code(code) => {
                if in_image_depth > 0 {
                    image_alt.push_str(&code);
                } else {
                    out.push_str("<code>");
                    escape_html(&code, &mut out);
                    out.push_str("</code>");
                }
            }
            Event::InlineMath(math) => {
                if in_image_depth > 0 {
                    image_alt.push_str(&math);
                } else {
                    out.push_str("<span class=\"math\">\\(");
                    escape_html(&math, &mut out);
                    out.push_str("\\)</span>");
                }
            }
            Event::DisplayMath(math) => {
                if in_image_depth == 0 {
                    out.push_str("<div class=\"math\">$$");
                    escape_html(&math, &mut out);
                    out.push_str("$$</div>\n");
                }
            }
            Event::Html(html) | Event::InlineHtml(html) => {
                if in_image_depth == 0 {
                    if cfg.escape {
                        escape_html(&html, &mut out);
                    } else {
                        out.push_str(&html);
                    }
                }
            }
            Event::FootnoteReference(label) => {
                if in_image_depth > 0 {
                    image_alt.push_str(&label);
                } else {
                    out.push_str("<sup class=\"footnote-ref\"><a href=\"#fn-");
                    escape_html(&label, &mut out);
                    out.push_str("\">");
                    escape_html(&label, &mut out);
                    out.push_str("</a></sup>");
                }
            }
            Event::SoftBreak => {
                if in_image_depth > 0 {
                    image_alt.push(' ');
                } else if cfg.hard_wrap {
                    out.push_str("<br />\n");
                } else {
                    out.push('\n');
                }
            }
            Event::HardBreak => {
                if in_image_depth > 0 {
                    image_alt.push(' ');
                } else {
                    out.push_str("<br />\n");
                }
            }
            Event::Rule => out.push_str("<hr />\n"),
            Event::TaskListMarker(checked) => {
                if checked {
                    out.push_str("<input class=\"task-list-item-checkbox\" type=\"checkbox\" disabled checked /> ");
                } else {
                    out.push_str(
                        "<input class=\"task-list-item-checkbox\" type=\"checkbox\" disabled /> ",
                    );
                }
            }
        }
    }
    if !text_buf.is_empty() {
        emit_text_with_plugins(&text_buf, &cfg.plugins, &abbrs, in_link_depth > 0, &mut out);
    }

    out
}

/// Render Markdown to a mistune-v3-compatible AST tree.
pub fn render_ast(input: &str, cfg: &RenderConfig) -> Vec<AstNode> {
    if input.is_empty() {
        return Vec::new();
    }
    let clamped = clamp_pathological_nesting(input);
    let parser = Parser::new_ext(&clamped, cfg.plugins.to_cmark_options());
    let mut stack: Vec<AstNode> = vec![AstNode {
        kind: "root".into(),
        raw: None,
        attrs: Vec::new(),
        children: Vec::new(),
    }];
    let mut depth: usize = 0;

    for event in parser {
        match event {
            Event::Start(tag) => {
                depth += 1;
                if depth > MAX_NESTING_DEPTH {
                    continue;
                }
                let node = match tag {
                    Tag::Paragraph => AstNode {
                        kind: "paragraph".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::Heading { level, .. } => AstNode {
                        kind: "heading".into(),
                        raw: None,
                        attrs: vec![("level".into(), AstAttrValue::Int(heading_num(level) as i64))],
                        children: Vec::new(),
                    },
                    Tag::BlockQuote(_) => AstNode {
                        kind: "block_quote".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::CodeBlock(kind) => {
                        let info = match kind {
                            CodeBlockKind::Fenced(l) => l.to_string(),
                            CodeBlockKind::Indented => String::new(),
                        };
                        let attrs = if info.is_empty() {
                            Vec::new()
                        } else {
                            vec![("info".into(), AstAttrValue::Str(info))]
                        };
                        AstNode {
                            kind: "block_code".into(),
                            raw: Some(String::new()),
                            attrs,
                            children: Vec::new(),
                        }
                    }
                    Tag::List(start) => {
                        let mut attrs =
                            vec![("ordered".into(), AstAttrValue::Bool(start.is_some()))];
                        if let Some(s) = start {
                            attrs.push(("start".into(), AstAttrValue::Int(s as i64)));
                        }
                        AstNode {
                            kind: "list".into(),
                            raw: None,
                            attrs,
                            children: Vec::new(),
                        }
                    }
                    Tag::Item => AstNode {
                        kind: "list_item".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::Emphasis => AstNode {
                        kind: "emphasis".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::Strong => AstNode {
                        kind: "strong".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::Strikethrough => AstNode {
                        kind: "strikethrough".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::Superscript => AstNode {
                        kind: "sup".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::Subscript => AstNode {
                        kind: "sub".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::Link {
                        dest_url, title, ..
                    } => {
                        let safe_url = if is_safe_url(&dest_url, false) {
                            dest_url.to_string()
                        } else {
                            String::new()
                        };
                        let mut attrs = vec![("url".into(), AstAttrValue::Str(safe_url))];
                        if !title.is_empty() {
                            attrs.push(("title".into(), AstAttrValue::Str(title.to_string())));
                        }
                        AstNode {
                            kind: "link".into(),
                            raw: None,
                            attrs,
                            children: Vec::new(),
                        }
                    }
                    Tag::Image {
                        dest_url, title, ..
                    } => {
                        let safe_url = if is_safe_url(&dest_url, true) {
                            dest_url.to_string()
                        } else {
                            String::new()
                        };
                        let mut attrs = vec![("url".into(), AstAttrValue::Str(safe_url))];
                        if !title.is_empty() {
                            attrs.push(("title".into(), AstAttrValue::Str(title.to_string())));
                        }
                        AstNode {
                            kind: "image".into(),
                            raw: None,
                            attrs,
                            children: Vec::new(),
                        }
                    }
                    Tag::Table(_) => AstNode {
                        kind: "table".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::TableHead => AstNode {
                        kind: "table_head".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::TableRow => AstNode {
                        kind: "table_row".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::TableCell => AstNode {
                        kind: "table_cell".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::DefinitionList => AstNode {
                        kind: "def_list".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::DefinitionListTitle => AstNode {
                        kind: "def_list_head".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::DefinitionListDefinition => AstNode {
                        kind: "def_list_item".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                    Tag::FootnoteDefinition(label) => AstNode {
                        kind: "footnote_item".into(),
                        raw: None,
                        attrs: vec![("key".into(), AstAttrValue::Str(label.to_string()))],
                        children: Vec::new(),
                    },
                    _ => AstNode {
                        kind: "block".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    },
                };
                stack.push(node);
            }
            Event::End(_) => {
                let was_within = depth <= MAX_NESTING_DEPTH;
                depth = depth.saturating_sub(1);
                if was_within && stack.len() > 1 {
                    let completed = stack.pop().unwrap();
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(completed);
                    }
                }
            }
            Event::Text(text) => {
                if let Some(parent) = stack.last_mut() {
                    if parent.kind == "block_code" {
                        if let Some(ref mut r) = parent.raw {
                            r.push_str(&text);
                        }
                    } else if let Some(last) = parent.children.last_mut() {
                        if last.kind == "text" {
                            if let Some(ref mut r) = last.raw {
                                r.push_str(&text);
                                continue;
                            }
                        }
                        parent.children.push(AstNode {
                            kind: "text".into(),
                            raw: Some(text.to_string()),
                            attrs: Vec::new(),
                            children: Vec::new(),
                        });
                    } else {
                        parent.children.push(AstNode {
                            kind: "text".into(),
                            raw: Some(text.to_string()),
                            attrs: Vec::new(),
                            children: Vec::new(),
                        });
                    }
                }
            }
            Event::Code(code) => {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(AstNode {
                        kind: "codespan".into(),
                        raw: Some(code.to_string()),
                        attrs: Vec::new(),
                        children: Vec::new(),
                    });
                }
            }
            Event::InlineMath(math) => {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(AstNode {
                        kind: "inline_math".into(),
                        raw: Some(math.to_string()),
                        attrs: Vec::new(),
                        children: Vec::new(),
                    });
                }
            }
            Event::DisplayMath(math) => {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(AstNode {
                        kind: "block_math".into(),
                        raw: Some(math.to_string()),
                        attrs: Vec::new(),
                        children: Vec::new(),
                    });
                }
            }
            Event::FootnoteReference(label) => {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(AstNode {
                        kind: "footnote_ref".into(),
                        raw: Some(label.to_string()),
                        attrs: Vec::new(),
                        children: Vec::new(),
                    });
                }
            }
            Event::TaskListMarker(checked) => {
                if let Some(parent) = stack.last_mut() {
                    if parent.kind == "list_item" {
                        parent.kind = "task_list_item".into();
                        parent
                            .attrs
                            .push(("checked".into(), AstAttrValue::Bool(checked)));
                    }
                }
            }
            Event::Rule => {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(AstNode {
                        kind: "thematic_break".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    });
                }
            }
            Event::SoftBreak => {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(AstNode {
                        kind: if cfg.hard_wrap {
                            "linebreak".into()
                        } else {
                            "softbreak".into()
                        },
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    });
                }
            }
            Event::HardBreak => {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(AstNode {
                        kind: "linebreak".into(),
                        raw: None,
                        attrs: Vec::new(),
                        children: Vec::new(),
                    });
                }
            }
            Event::Html(html) => {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(AstNode {
                        kind: if cfg.escape {
                            "text".into()
                        } else {
                            "block_html".into()
                        },
                        raw: Some(html.to_string()),
                        attrs: Vec::new(),
                        children: Vec::new(),
                    });
                }
            }
            Event::InlineHtml(html) => {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(AstNode {
                        kind: if cfg.escape {
                            "text".into()
                        } else {
                            "inline_html".into()
                        },
                        raw: Some(html.to_string()),
                        attrs: Vec::new(),
                        children: Vec::new(),
                    });
                }
            }
        }
    }

    while stack.len() > 1 {
        let completed = stack.pop().unwrap();
        if let Some(parent) = stack.last_mut() {
            parent.children.push(completed);
        }
    }
    stack.pop().map(|r| r.children).unwrap_or_default()
}

/// Parallel batch HTML rendering via Rayon (called with Python GIL released!).
pub fn render_batch_html(inputs: &[String], cfg: &RenderConfig) -> Vec<String> {
    inputs.par_iter().map(|s| render_html(s, cfg)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_commonmark_and_escapes_html_by_default() {
        let cfg = RenderConfig::default();
        assert_eq!(
            render_html("# Hi\n\nHello **world**", &cfg),
            "<h1>Hi</h1>\n<p>Hello <strong>world</strong></p>\n"
        );
        let xss = render_html("<script>alert(1)</script>", &cfg);
        assert!(!xss.contains("<script>"), "got: {xss}");
    }

    #[test]
    fn cve_2026_59929_blocks_unsafe_url_schemes() {
        let cfg = RenderConfig::default();
        let out = render_html(
            "[click](javascript:alert(1)) ![img](data:text/html,<script>)",
            &cfg,
        );
        assert!(!out.contains("javascript:"), "got: {out}");
        assert!(!out.contains("data:"), "got: {out}");
    }

    #[test]
    fn cve_2026_59922_linear_strikethrough_and_deep_nesting_safe() {
        let mut cfg = RenderConfig::default();
        cfg.plugins.strikethrough = true;
        let payload = "~~x~~ ".repeat(10_000);
        let out = render_html(&payload, &cfg);
        assert!(out.contains("<del>x</del>"));

        let deep_quotes = "> ".repeat(2_000) + "hi";
        let out2 = render_html(&deep_quotes, &cfg);
        assert!(out2.contains("hi"));
    }

    #[test]
    fn plugins_mark_insert_spoiler_url_abbr_work() {
        let cfg = RenderConfig {
            escape: true,
            hard_wrap: false,
            plugins: PluginConfig::from_names(&[
                "mark".into(),
                "insert".into(),
                "spoiler".into(),
                "url".into(),
                "abbr".into(),
            ])
            .unwrap(),
        };
        let src = "*[HTML]: Hyper Text Markup Language\n\n==hi== ^^ins^^ >!secret!< https://example.com HTML";
        let out = render_html(src, &cfg);
        assert!(out.contains("<mark>hi</mark>"), "got: {out}");
        assert!(out.contains("<ins>ins</ins>"), "got: {out}");
        assert!(
            out.contains("<span class=\"spoiler\">secret</span>"),
            "got: {out}"
        );
        assert!(
            out.contains("<a href=\"https://example.com\">https://example.com</a>"),
            "got: {out}"
        );
        assert!(
            out.contains("<abbr title=\"Hyper Text Markup Language\">HTML</abbr>"),
            "got: {out}"
        );
    }
}
