// SPDX-License-Identifier: Apache-2.0

use tree_sitter::Node;

pub(super) fn strip_trailing_semi(s: &str) -> String {
    s.trim_end().trim_end_matches(';').trim_end().to_string()
}

pub(super) fn has_pub_visibility(node: Node<'_>, src: &[u8]) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "visibility_modifier" {
            let text = node_code(child, src);
            return text.starts_with("pub");
        }
    }
    false
}

pub(super) fn is_comment_kind(kind: &str) -> bool {
    matches!(
        kind,
        "line_comment" | "block_comment" | "comment" | "html_comment"
    )
}

pub(super) enum RangeSpan {
    Comment(usize, usize),
    Verbatim(usize, usize),
}

pub(super) fn collect_special_ranges(
    root: Node<'_>,
    start: usize,
    end: usize,
    ranges: &mut Vec<RangeSpan>,
) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.end_byte() <= start || node.start_byte() >= end {
            continue;
        }
        if is_comment_kind(node.kind()) {
            ranges.push(RangeSpan::Comment(
                node.start_byte().max(start),
                node.end_byte().min(end),
            ));
            continue;
        }
        if node.kind() == "string" {
            ranges.push(RangeSpan::Verbatim(
                node.start_byte().max(start),
                node.end_byte().min(end),
            ));
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<_> = node.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
}

pub(super) fn utf8_slice(src: &[u8], start: usize, end: usize) -> &str {
    std::str::from_utf8(src.get(start..end).unwrap_or_default()).unwrap_or("")
}

pub(super) fn normalized_range(node: Node<'_>, src: &[u8], start: usize, end: usize) -> String {
    let end = end.min(src.len());
    if start >= end {
        return String::new();
    }
    let mut spans = Vec::new();
    collect_special_ranges(node, start, end, &mut spans);
    if spans.is_empty() {
        return normalize_ws(utf8_slice(src, start, end));
    }
    let mut w = WsNormalizer::with_capacity(end - start);
    let mut pos = start;
    for span in spans {
        match span {
            RangeSpan::Comment(cs, ce) => {
                w.push_code(utf8_slice(src, pos, cs));
                w.push_comment();
                pos = ce;
            }
            RangeSpan::Verbatim(vs, ve) => {
                w.push_code(utf8_slice(src, pos, vs));
                w.push_verbatim(utf8_slice(src, vs, ve));
                pos = ve;
            }
        }
    }
    w.push_code(utf8_slice(src, pos, end));
    w.finish()
}

pub(super) fn node_code(node: Node<'_>, src: &[u8]) -> String {
    normalized_range(node, src, node.start_byte(), node.end_byte())
}

pub(super) fn signature_before_node(outer: Node<'_>, src: &[u8], stop_node: Node<'_>) -> String {
    normalized_range(outer, src, outer.start_byte(), stop_node.start_byte())
}

pub(super) fn signature_without_body(node: Node<'_>, src: &[u8], body_kind: &str) -> String {
    let start = node.start_byte();
    let mut end = node.end_byte();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == body_kind {
            end = child.start_byte();
            break;
        }
    }
    normalized_range(node, src, start, end)
}

pub(super) fn normalize_ws(s: &str) -> String {
    let mut w = WsNormalizer::with_capacity(s.len());
    w.push_code(s);
    w.finish()
}

pub(super) struct WsNormalizer {
    out: String,
    pending_space: bool,
    interp_depths: Vec<usize>,
    in_template_text: bool,
    prev_ident: bool,
}

impl WsNormalizer {
    fn with_capacity(cap: usize) -> Self {
        Self {
            out: String::with_capacity(cap),
            pending_space: false,
            interp_depths: Vec::new(),
            in_template_text: false,
            prev_ident: false,
        }
    }

    fn flush_space(&mut self) {
        if self.pending_space {
            if !self.out.is_empty() {
                self.out.push(' ');
            }
            self.pending_space = false;
        }
    }

    fn push_comment(&mut self) {
        if !self.out.is_empty() {
            self.pending_space = true;
        }
        self.prev_ident = false;
    }

    fn push_verbatim(&mut self, text: &str) {
        self.flush_space();
        self.out.push_str(text);
    }

    fn push_char(&mut self, ch: char) {
        if ch.is_whitespace() {
            if !self.out.is_empty() {
                self.pending_space = true;
            }
        } else {
            self.flush_space();
            self.out.push(ch);
        }
    }

    fn push_code(&mut self, mut rest: &str) {
        while !rest.is_empty() {
            if self.in_template_text {
                let Some(pos) = rest.find(['\\', '`', '$']) else {
                    self.push_verbatim(rest);
                    break;
                };
                let (before, at_delim) = rest.split_at(pos);
                self.push_verbatim(before);
                if let Some(after_bs) = at_delim.strip_prefix('\\') {
                    self.push_verbatim("\\");
                    if let Some(ch) = after_bs.chars().next() {
                        let (esc, next) = after_bs.split_at(ch.len_utf8());
                        self.push_verbatim(esc);
                        rest = next;
                    } else {
                        rest = after_bs;
                    }
                } else if let Some(after_bt) = at_delim.strip_prefix('`') {
                    self.push_verbatim("`");
                    self.in_template_text = false;
                    rest = after_bt;
                } else if let Some(after_open) = at_delim.strip_prefix("${") {
                    self.push_verbatim("${");
                    self.in_template_text = false;
                    self.interp_depths.push(0);
                    rest = after_open;
                } else {
                    self.push_verbatim("$");
                    rest = at_delim.strip_prefix('$').unwrap_or(at_delim);
                }
                continue;
            }
            let Some(ch) = rest.chars().next() else {
                break;
            };
            let was_ident = std::mem::replace(&mut self.prev_ident, false);
            if let Some(depth) = self.interp_depths.last_mut() {
                if ch == '{' {
                    *depth += 1;
                } else if ch == '}' {
                    if *depth == 0 {
                        self.interp_depths.pop();
                        self.push_verbatim("}");
                        self.in_template_text = true;
                        rest = rest.get(1..).unwrap_or_default();
                        continue;
                    }
                    *depth -= 1;
                }
            }
            if let Some(after_open) = rest.strip_prefix('"') {
                let (body, next) = split_quoted_literal(after_open);
                self.push_verbatim("\"");
                self.push_verbatim(body);
                rest = next;
            } else if !was_ident
                && let Some((prefix, after_prefix)) = strip_raw_prefix(rest)
                && let Some((body, next)) = split_raw_string_body(after_prefix)
            {
                self.push_verbatim(prefix);
                self.push_verbatim(body);
                rest = next;
            } else if let Some(after_open) = rest.strip_prefix('\'')
                && let Some((body, next)) = split_char_literal(after_open)
            {
                self.push_verbatim("'");
                self.push_verbatim(body);
                rest = next;
            } else if let Some(after_open) = rest.strip_prefix('`') {
                self.push_verbatim("`");
                self.in_template_text = true;
                rest = after_open;
            } else {
                self.push_char(ch);
                self.prev_ident = ch.is_ascii_alphanumeric() || ch == '_';
                rest = rest.get(ch.len_utf8()..).unwrap_or_default();
            }
        }
    }

    fn finish(self) -> String {
        self.out
    }
}

pub(super) fn split_quoted_literal(after_open: &str) -> (&str, &str) {
    let mut chars = after_open.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            chars.next();
        } else if ch == '"' {
            return after_open.split_at(idx + 1);
        }
    }
    (after_open, "")
}

pub(super) fn strip_raw_prefix(rest: &str) -> Option<(&str, &str)> {
    if let Some(s) = rest.strip_prefix("br") {
        Some(("br", s))
    } else if let Some(s) = rest.strip_prefix("cr") {
        Some(("cr", s))
    } else {
        rest.strip_prefix('r').map(|s| ("r", s))
    }
}

pub(super) fn split_raw_string_body(after_prefix: &str) -> Option<(&str, &str)> {
    let hashes = after_prefix.bytes().take_while(|&b| b == b'#').count();
    if !after_prefix
        .get(hashes..)
        .is_some_and(|s| s.starts_with('"'))
    {
        return None;
    }
    let open_len = hashes + 1;
    let close = format!("\"{}", "#".repeat(hashes));
    let total_len = match after_prefix
        .get(open_len..)
        .and_then(|tail| tail.find(&close))
    {
        Some(pos) => open_len + pos + close.len(),
        None => after_prefix.len(),
    };
    Some(after_prefix.split_at(total_len))
}

pub(super) fn split_char_literal(after_open: &str) -> Option<(&str, &str)> {
    let mut ci = after_open.char_indices();
    let (_, first) = ci.next()?;
    if first == '\\' {
        ci.next()?;
        for (idx, ch) in ci {
            if ch == '\'' {
                return Some(after_open.split_at(idx + 1));
            }
            if ch == '\n' {
                return None;
            }
        }
        None
    } else if first != '\'' {
        let (idx, second) = ci.next()?;
        (second == '\'').then(|| after_open.split_at(idx + 1))
    } else {
        None
    }
}
