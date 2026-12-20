// SPDX-License-Identifier: Apache-2.0

pub(super) struct MaskedText {
    pub(super) code: String,
    pub(super) comments: String,
}
pub(super) fn is_rust_path(norm_path: &str) -> bool {
    norm_path.to_ascii_lowercase().ends_with(".rs")
}

pub(super) fn is_ascii_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

pub(super) fn match_rust_raw_string_start(
    chars: &[char],
    i: usize,
    is_rust: bool,
) -> Option<(usize, usize)> {
    if i.checked_sub(1)
        .and_then(|idx| chars.get(idx))
        .is_some_and(|&c| is_ascii_ident_char(c))
    {
        return None;
    }
    let rest = chars.get(i..)?;
    let prefix_len = if rest.starts_with(&['r']) {
        1
    } else if rest.starts_with(&['b', 'r']) || rest.starts_with(&['c', 'r']) {
        2
    } else {
        return None;
    };
    let hashes = rest
        .get(prefix_len..)?
        .iter()
        .take_while(|&&c| c == '#')
        .count();
    if rest.get(prefix_len + hashes) == Some(&'"') && (hashes > 0 || is_rust) {
        Some((prefix_len + hashes + 1, hashes))
    } else {
        None
    }
}

pub(super) fn is_rust_attr_start(chars: &[char], i: usize) -> bool {
    let Some(tail) = chars.get(i + 1..) else {
        return false;
    };
    let mut iter = tail.iter().skip_while(|c| matches!(c, ' ' | '\t'));
    match iter.next() {
        Some('[') => true,
        Some('!') => iter.find(|c| !matches!(c, ' ' | '\t')) == Some(&'['),
        _ => false,
    }
}

pub(super) fn is_orphan_closing_double_quote(
    chars: &[char],
    i: usize,
    at_line_start: bool,
) -> bool {
    at_line_start
        && chars
            .get(i + 1)
            .is_some_and(|c| matches!(*c, ';' | ',' | ')' | ']' | '}' | '#'))
        && chars
            .get(i + 1..)
            .is_some_and(|tail| !tail.iter().take_while(|&&c| c != '\n').any(|&c| c == '"'))
}

pub(super) fn match_rust_char_literal(chars: &[char], i: usize) -> Option<usize> {
    let rest = chars.get(i + 1..)?;
    let &first = rest.first()?;
    if first == '\n' || first == '\'' {
        return None;
    }
    if first != '\\' {
        return (rest.get(1) == Some(&'\'')).then_some(3);
    }
    if rest.get(1).is_none_or(|&c| c == '\n') {
        return None;
    }
    rest.get(2..)?
        .iter()
        .take(9)
        .take_while(|&&c| c != '\n')
        .position(|&c| c == '\'')
        .map(|pos| pos + 4)
}

pub(super) fn push_masked_char(c: char, code: &mut String, comments: &mut String) {
    let out = if c == '\n' { '\n' } else { ' ' };
    code.push(out);
    comments.push(out);
}

pub(super) fn scan_line_comment(rest: &[char], code: &mut String, comments: &mut String) -> usize {
    let mut consumed = 0usize;
    for &c in rest {
        if c == '\n' {
            break;
        }
        code.push(' ');
        comments.push(c);
        consumed += 1;
    }
    consumed
}

pub(super) fn scan_block_comment(rest: &[char], code: &mut String, comments: &mut String) -> usize {
    code.push_str("  ");
    comments.push_str("/*");
    for (k, &c) in rest.iter().enumerate().skip(2) {
        if c == '*' && rest.get(k + 1) == Some(&'/') {
            code.push_str("  ");
            comments.push_str("*/");
            return k + 2;
        }
        if c == '\n' {
            code.push('\n');
            comments.push('\n');
        } else {
            code.push(' ');
            comments.push(c);
        }
    }
    rest.len()
}

pub(super) fn scan_rust_raw_string(
    rest: &[char],
    open_len: usize,
    hashes: usize,
    code: &mut String,
    comments: &mut String,
) -> usize {
    for _ in 0..open_len {
        push_masked_char(' ', code, comments);
    }
    for (k, &c) in rest.iter().enumerate().skip(open_len) {
        if c == '"' && (0..hashes).all(|h| rest.get(k + 1 + h) == Some(&'#')) {
            for _ in 0..=hashes {
                push_masked_char(' ', code, comments);
            }
            return k + hashes + 1;
        }
        push_masked_char(c, code, comments);
    }
    rest.len()
}

pub(super) fn scan_quoted_string(
    rest: &[char],
    quote: char,
    triple: bool,
    stop_on_newline: bool,
    code: &mut String,
    comments: &mut String,
) -> usize {
    let delim_len = if triple { 3 } else { 1 };
    for _ in 0..delim_len {
        push_masked_char(quote, code, comments);
    }
    let mut skip_until = delim_len;
    for (k, &c) in rest.iter().enumerate().skip(delim_len) {
        if k < skip_until {
            continue;
        }
        if stop_on_newline && c == '\n' {
            return k;
        }
        if c == '\\'
            && let Some(&next_ch) = rest.get(k + 1)
        {
            push_masked_char(c, code, comments);
            push_masked_char(next_ch, code, comments);
            skip_until = k + 2;
            continue;
        }
        if triple
            && rest
                .get(k..)
                .is_some_and(|s| s.starts_with(&[quote, quote, quote]))
        {
            for _ in 0..3 {
                push_masked_char(quote, code, comments);
            }
            return k + 3;
        }
        push_masked_char(c, code, comments);
        if !triple && c == quote {
            return k + 1;
        }
    }
    rest.len()
}

pub(super) fn is_hash_comment(
    chars: &[char],
    i: usize,
    at_line_start: bool,
    is_rust: bool,
) -> bool {
    if is_rust_attr_start(chars, i) {
        return false;
    }
    if is_rust {
        return i == 0 && chars.get(1) == Some(&'!');
    }
    let prev_is_hws = i
        .checked_sub(1)
        .and_then(|idx| chars.get(idx))
        .is_some_and(|&c| matches!(c, ' ' | '\t'));
    let next_is_hws_or_eol = chars
        .get(i + 1)
        .is_none_or(|c| matches!(*c, ' ' | '\t' | '\r' | '\n'));
    at_line_start || prev_is_hws || next_is_hws_or_eol
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub(super) enum MaskLang {
    Rust,
    Python,
    Generic,
}

pub(super) fn mask_lang_for_path(path: &str) -> MaskLang {
    let lower = path.to_ascii_lowercase();
    if is_rust_path(&lower) {
        MaskLang::Rust
    } else if lower.ends_with(".py") || lower.ends_with(".pyi") {
        MaskLang::Python
    } else {
        MaskLang::Generic
    }
}

pub(super) fn mask_strings_and_comments(text: &str, lang: MaskLang) -> MaskedText {
    let is_rust = lang == MaskLang::Rust;
    let is_python = lang == MaskLang::Python;
    let chars: Vec<char> = text.chars().collect();
    let mut code = String::with_capacity(text.len());
    let mut comments = String::with_capacity(text.len());
    let mut next_i = 0usize;
    let mut at_line_start = true;

    for (i, &ch) in chars.iter().enumerate() {
        if i < next_i {
            continue;
        }
        if ch == '\n' {
            code.push('\n');
            comments.push('\n');
            at_line_start = true;
            continue;
        }
        let Some(rest) = chars.get(i..) else {
            continue;
        };
        if !is_python && ch == '/' && rest.get(1) == Some(&'/') {
            next_i = i + scan_line_comment(rest, &mut code, &mut comments);
            at_line_start = false;
            continue;
        }
        if !is_python && ch == '/' && rest.get(1) == Some(&'*') {
            next_i = i + scan_block_comment(rest, &mut code, &mut comments);
            at_line_start = false;
            continue;
        }
        if let Some((open_len, hashes)) = match_rust_raw_string_start(&chars, i, is_rust) {
            next_i = i + scan_rust_raw_string(rest, open_len, hashes, &mut code, &mut comments);
            at_line_start = false;
            continue;
        }
        if ch == '#' && is_hash_comment(&chars, i, at_line_start, is_rust) {
            next_i = i + scan_line_comment(rest, &mut code, &mut comments);
            at_line_start = false;
            continue;
        }
        if (ch == '"' || (!is_rust && ch == '\'')) && rest.starts_with(&[ch, ch, ch]) {
            next_i = i + scan_quoted_string(rest, ch, true, false, &mut code, &mut comments);
            at_line_start = false;
            continue;
        }
        if (ch == '"' || (ch == '`' && lang == MaskLang::Generic))
            && !(ch == '"' && is_orphan_closing_double_quote(&chars, i, at_line_start))
        {
            next_i = i + scan_quoted_string(rest, ch, false, false, &mut code, &mut comments);
            at_line_start = false;
            continue;
        }
        if ch == '\'' {
            if is_rust {
                if let Some(char_lit_len) = match_rust_char_literal(&chars, i) {
                    for _ in 0..char_lit_len {
                        push_masked_char(' ', &mut code, &mut comments);
                    }
                    next_i = i + char_lit_len;
                    at_line_start = false;
                    continue;
                }
            } else {
                next_i = i + scan_quoted_string(rest, '\'', false, true, &mut code, &mut comments);
                at_line_start = false;
                continue;
            }
        }
        code.push(ch);
        comments.push(' ');
        if !matches!(ch, ' ' | '\t' | '\r') {
            at_line_start = false;
        }
    }

    MaskedText { code, comments }
}
