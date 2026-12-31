// SPDX-License-Identifier: Apache-2.0
//! Shared zero-dependency unified-diff header parser and Windows drive-prefix check.
#![forbid(unsafe_code)]

use std::ops::ControlFlow;

/// Returns `true` if `raw` begins with an ASCII Windows drive prefix such as `C:`.
pub fn has_windows_drive_prefix(raw: &str) -> bool {
    matches!(raw.as_bytes(), [first, b':', ..] if first.is_ascii_alphabetic())
}

/// Decodes a Git C-quoted path token starting with `"`, returning `(decoded, remainder)`.
/// Rejects out-of-range octal escapes (`> 255`) rather than wrapping around.
pub fn parse_c_quoted_token(input: &str) -> Option<(String, &str)> {
    let rest = input.strip_prefix('"')?;
    let mut out = Vec::new();
    let mut iter = rest.bytes().enumerate().peekable();
    while let Some((idx, b)) = iter.next() {
        match b {
            b'"' => {
                return rest
                    .get(idx + 1..)
                    .map(|tail| (String::from_utf8_lossy(&out).into_owned(), tail));
            }
            b'\\' => {
                let (_, esc) = iter.next()?;
                match esc {
                    b'a' => out.push(0x07),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'v' => out.push(0x0b),
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'0'..=b'7' => {
                        let mut val = u16::from(esc - b'0');
                        for _ in 0..2 {
                            if let Some(&(_, d @ b'0'..=b'7')) = iter.peek() {
                                val = val * 8 + u16::from(d - b'0');
                                iter.next();
                            } else {
                                break;
                            }
                        }
                        if val > u16::from(u8::MAX) {
                            return None;
                        }
                        out.push(val as u8);
                    }
                    other => out.push(other),
                }
            }
            b => out.push(b),
        }
    }
    None
}

/// Parses a single path value from a unified-diff header line (`---`, `+++`, `rename from/to`).
pub fn parse_diff_header_path(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('\r');
    if let Some((decoded, _)) = parse_c_quoted_token(trimmed) {
        decoded
    } else {
        trimmed
            .split('\t')
            .next()
            .unwrap_or(trimmed)
            .trim()
            .to_string()
    }
}

/// Strips a single `-p1` prefix segment (e.g., `a/`, `b/`), returning `None` for `/dev/null` or empty paths.
pub fn strip_p1_prefix(path: &str) -> Option<&str> {
    if path == "/dev/null" {
        return None;
    }
    let stripped = match path.split_once('/') {
        Some((_, rest)) => rest,
        None => path,
    };
    if stripped.is_empty() {
        None
    } else {
        Some(stripped)
    }
}

fn push_unique_p1_pair(out: &mut Vec<String>, left: &str, right: &str) {
    if let Some(lp) = strip_p1_prefix(left) {
        out.push(lp.to_string());
    }
    if let Some(rp) = strip_p1_prefix(right)
        && !out.iter().any(|existing| existing == rp)
    {
        out.push(rp.to_string());
    }
}

/// Extracts `-p1`-stripped source and destination paths from the tail of a `diff --git <rest>` line.
pub fn parse_diff_git_paths(rest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let rest = rest.trim_end_matches('\r');
    if let Some((left, after)) = parse_c_quoted_token(rest) {
        let right = parse_diff_header_path(after.trim_start());
        push_unique_p1_pair(&mut out, &left, &right);
        return out;
    }
    for (idx, _) in rest.match_indices(" \"") {
        let Some(right_raw) = rest.get(idx + 1..) else {
            continue;
        };
        if let Some((right, tail)) = parse_c_quoted_token(right_raw)
            && tail.trim().is_empty()
        {
            let left = parse_diff_header_path(rest.get(..idx).unwrap_or_default());
            push_unique_p1_pair(&mut out, &left, &right);
            return out;
        }
    }
    for (idx, _) in rest.match_indices(' ') {
        let l = rest.get(..idx).unwrap_or_default();
        let Some(r) = rest.get(idx..).and_then(|s| s.strip_prefix(' ')) else {
            continue;
        };
        if let (Some(lp), Some(rp)) = (strip_p1_prefix(l), strip_p1_prefix(r))
            && lp == rp
        {
            out.push(lp.to_string());
            return out;
        }
    }
    if rest.starts_with("a/") {
        for (idx, _) in rest.match_indices(" b/") {
            let l = rest.get(..idx).unwrap_or_default();
            let r = rest
                .get(idx..)
                .and_then(|s| s.strip_prefix(' '))
                .unwrap_or_default();
            push_unique_p1_pair(&mut out, l, r);
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some((l, r)) = rest.split_once(' ')
        && !r.contains(' ')
    {
        push_unique_p1_pair(&mut out, l, r);
    }
    out
}

/// Returns `true` if a diff header line indicates an opaque binary patch
/// (`GIT binary patch` or `Binary files ... and ... differ`).
pub fn is_binary_diff_header(line: &str) -> bool {
    line == "GIT binary patch"
        || (line.starts_with("Binary files ")
            && line.ends_with(" differ")
            && line.contains(" and "))
}

/// Parses a unified-diff hunk header (`@@ -old[,count] +new[,count] @@`), returning `(old_count, new_count)`.
pub fn parse_hunk_header(line: &str) -> Option<(usize, usize)> {
    let header = line.strip_prefix("@@ ")?.split(" @@").next()?;
    let mut parts = header.split_whitespace();
    let old_tok = parts.next()?.strip_prefix('-')?;
    let new_tok = parts.next()?.strip_prefix('+')?;
    if parts.next().is_some() {
        return None;
    }
    let parse_count = |tok: &str| -> Option<usize> {
        match tok.split_once(',') {
            Some((start, count)) => {
                start.parse::<usize>().ok()?;
                count.parse::<usize>().ok()
            }
            None => {
                tok.parse::<usize>().ok()?;
                Some(1)
            }
        }
    };
    Some((parse_count(old_tok)?, parse_count(new_tok)?))
}

/// Visits lines outside `@@ ... @@` hunk bodies, invoking `f(line, is_hunk_header)`.
/// Resets hunk counters on non-hunk header lines so malformed/truncated hunks cannot desync parsing.
pub fn visit_diff_header_lines(diff: &str, mut f: impl FnMut(&str, bool) -> ControlFlow<()>) {
    let mut old_rem = 0usize;
    let mut new_rem = 0usize;

    for raw_line in diff.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if old_rem > 0 || new_rem > 0 {
            if line.starts_with("diff --git ") {
                old_rem = 0;
                new_rem = 0;
            } else if let Some((o, n)) = parse_hunk_header(line) {
                old_rem = o;
                new_rem = n;
                if f(line, true).is_break() {
                    break;
                }
                continue;
            } else if line.starts_with('+') {
                new_rem = new_rem.saturating_sub(1);
                continue;
            } else if line.starts_with('-') {
                old_rem = old_rem.saturating_sub(1);
                continue;
            } else if line.starts_with(' ') || line.is_empty() {
                old_rem = old_rem.saturating_sub(1);
                new_rem = new_rem.saturating_sub(1);
                continue;
            } else if line.starts_with('\\') {
                continue;
            } else {
                old_rem = 0;
                new_rem = 0;
            }
        }

        if let Some((o, n)) = parse_hunk_header(line) {
            old_rem = o;
            new_rem = n;
            if f(line, true).is_break() {
                break;
            }
            continue;
        }

        if f(line, false).is_break() {
            break;
        }
    }
}

/// Compiles a compile-time-known `regex::Regex` pattern without `unwrap`/`expect`.
/// Callers must depend on the `regex` crate.
#[macro_export]
macro_rules! compile_static_regex {
    ($pat:expr $(,)?) => {{
        let pat: &str = $pat;
        match ::regex::Regex::new(pat) {
            ::core::result::Result::Ok(re) => re,
            ::core::result::Result::Err(err) => {
                ::core::panic!("invalid static regex '{pat}': {err}")
            }
        }
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_drive_prefix_checks_ascii_alpha_and_colon() {
        assert!(has_windows_drive_prefix("C:/foo"));
        assert!(has_windows_drive_prefix("z:\\bar"));
        assert!(has_windows_drive_prefix("C:"));
        assert!(!has_windows_drive_prefix(""));
        assert!(!has_windows_drive_prefix("C"));
        assert!(!has_windows_drive_prefix("1:/foo"));
        assert!(!has_windows_drive_prefix("/abs/path"));
        assert!(!has_windows_drive_prefix("src/lib.rs"));
    }

    #[test]
    fn c_quoted_token_decodes_escapes_and_rejects_octal_overflow() {
        assert_eq!(
            parse_c_quoted_token(r#""" tail"#),
            Some(("".to_string(), " tail"))
        );
        assert_eq!(
            parse_c_quoted_token(r#""a\a\b\f\n\r\t\v\\\"\7\303\251\377\q" tail"#),
            Some((
                format!(
                    "a\x07\x08\x0c\n\r\t\x0b\\\"\x07é{}q",
                    String::from_utf8_lossy(&[0xff])
                ),
                " tail"
            ))
        );
        assert_eq!(
            parse_c_quoted_token(r#""\377""#),
            Some(("\u{fffd}".into(), ""))
        );
        assert_eq!(parse_c_quoted_token(r#""\400""#), None);
        assert_eq!(parse_c_quoted_token(r#""\777""#), None);
        assert_eq!(parse_c_quoted_token("plain"), None);
        assert_eq!(parse_c_quoted_token("\"unterminated"), None);
        assert_eq!(parse_c_quoted_token("\"trailing\\"), None);
    }

    #[test]
    fn diff_header_and_p1_prefix_helpers() {
        assert_eq!(
            parse_diff_header_path("a/src/lib.rs\t2026-01-01\r"),
            "a/src/lib.rs"
        );
        assert_eq!(
            parse_diff_header_path(r#""b/dir name/file.rs"	ts"#),
            "b/dir name/file.rs"
        );
        assert_eq!(strip_p1_prefix("/dev/null"), None);
        assert_eq!(strip_p1_prefix("a/"), None);
        assert_eq!(strip_p1_prefix("a/src/lib.rs"), Some("src/lib.rs"));
        assert_eq!(strip_p1_prefix("plain.rs"), Some("plain.rs"));
    }

    #[test]
    fn parse_diff_git_paths_handles_quotes_spaces_and_renames() {
        assert_eq!(
            parse_diff_git_paths(r#""a/left space.rs" b/right.rs"#),
            vec!["left space.rs".to_string(), "right.rs".to_string()]
        );
        assert_eq!(
            parse_diff_git_paths(r#"a/left.rs "b/right space.rs""#),
            vec!["left.rs".to_string(), "right space.rs".to_string()]
        );
        assert_eq!(
            parse_diff_git_paths(r#"a/my "q" f.rs "b/.sumex/pipeline.ts""#),
            vec![
                "my \"q\" f.rs".to_string(),
                ".sumex/pipeline.ts".to_string()
            ]
        );
        assert_eq!(
            parse_diff_git_paths("a/same name.rs b/same name.rs\r"),
            vec!["same name.rs".to_string()]
        );
        assert_eq!(
            parse_diff_git_paths("a/old name.rs b/new name.rs"),
            vec!["old name.rs".to_string(), "new name.rs".to_string()]
        );
        assert_eq!(
            parse_diff_git_paths("a/x b/y b/z"),
            vec![
                "x".to_string(),
                "y b/z".to_string(),
                "x b/y".to_string(),
                "z".to_string()
            ]
        );
        assert_eq!(
            parse_diff_git_paths("a/old.rs c/new.rs"),
            vec!["old.rs".to_string(), "new.rs".to_string()]
        );
        assert!(
            parse_diff_git_paths("a/.sumex/pipeline.ts b/x b/y")
                .contains(&".sumex/pipeline.ts".to_string())
        );
        assert!(
            parse_diff_git_paths("a/x b/y b/.sumex/pipeline.ts")
                .contains(&".sumex/pipeline.ts".to_string())
        );
        assert_eq!(
            parse_diff_git_paths("x/old.rs y/new.rs"),
            vec!["old.rs".to_string(), "new.rs".to_string()]
        );
        assert_eq!(
            parse_diff_git_paths("x/old.rs y/new file.rs"),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_diff_git_paths("a/dup.rs b/dup.rs"),
            vec!["dup.rs".to_string()]
        );
    }

    #[test]
    fn parse_hunk_header_and_visit_diff_header_lines_cover_boundaries() {
        assert_eq!(parse_hunk_header("@@ -1 +1 @@"), Some((1, 1)));
        assert_eq!(parse_hunk_header("@@ -0,0 +0,0 @@"), Some((0, 0)));
        assert_eq!(parse_hunk_header("@@ -3,2 +5,4 @@ fn main()"), Some((2, 4)));
        assert_eq!(parse_hunk_header("@@ -bad +1 @@"), None);
        assert_eq!(parse_hunk_header("@@ -1 +bad @@"), None);
        assert_eq!(parse_hunk_header("@@ -1,bad +1 @@"), None);
        assert_eq!(parse_hunk_header("@@ -1 +1 extra @@"), None);

        let diff = concat!(
            "diff --git a/README.md b/README.md\r\n",
            "@@ -1,2 +1,1 @@\n",
            "+added\n",
            "\\ No newline at end of file\n",
            "index 1111111..2222222 100644\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1,1 +1,1 @@\n",
            "-old\n",
            "+new\n",
            "@@ -2,1 +2,1 @@\n",
            " ctx\n",
            "\n",
            "diff --git a/b.rs b/b.rs\n",
            "@@ -1,3 +1,3 @@\n",
            "@@ -1,1 +1,1 @@\n",
            "-x\n",
            "+y\n",
            "diff --git a/stop.rs b/stop.rs\n",
        );
        let mut seen = Vec::new();
        visit_diff_header_lines(diff, |line, is_hunk| {
            seen.push((line.to_string(), is_hunk));
            if line.contains("stop.rs") {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        assert!(seen.contains(&("--- a/src/lib.rs".to_string(), false)));
        assert!(seen.contains(&("+++ b/src/lib.rs".to_string(), false)));
        assert!(seen.contains(&("@@ -1,1 +1,1 @@".to_string(), true)));
        assert!(seen.contains(&("@@ -2,1 +2,1 @@".to_string(), true)));
        assert!(seen.contains(&("diff --git a/b.rs b/b.rs".to_string(), false)));
        assert_eq!(
            seen.last().cloned(),
            Some(("diff --git a/stop.rs b/stop.rs".to_string(), false))
        );

        let break_on_hunk = "@@ -1,1 +1,1 @@\n-a\n+b\n";
        let mut count = 0usize;
        visit_diff_header_lines(break_on_hunk, |_line, is_hunk| {
            count += 1;
            if is_hunk {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        assert_eq!(count, 1);

        let break_on_nested_hunk = "@@ -1,3 +1,3 @@\n@@ -1,1 +1,1 @@\n+after\n";
        let mut nested_seen = Vec::new();
        visit_diff_header_lines(break_on_nested_hunk, |line, is_hunk| {
            nested_seen.push((line.to_string(), is_hunk));
            if nested_seen.len() == 2 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        assert_eq!(nested_seen.len(), 2);

        // Add-only (`old_rem == 0`) and delete-only (`new_rem == 0`) hunks swallow spoofed headers.
        let one_sided = concat!(
            "@@ -0,0 +1,1 @@\n",
            "--- a/spoof_in_add.rs\n",
            "+real_add\n",
            "--- a/real_after_add.rs\n",
            "@@ -1,1 +0,0 @@\n",
            "+++ b/spoof_in_del.rs\n",
            "-real_del\n",
            "+++ b/real_after_del.rs\n",
            "@@ -1,2 +1,2 @@\n",
            "\n",
            "--- a/spoof_after_blank.rs\n",
            "+real_add2\n",
            "--- a/real_after_blank.rs\n",
        );
        let mut os_seen = Vec::new();
        visit_diff_header_lines(one_sided, |line, is_hunk| {
            os_seen.push((line.to_string(), is_hunk));
            ControlFlow::Continue(())
        });
        assert!(!os_seen.contains(&("--- a/spoof_in_add.rs".to_string(), false)));
        assert!(os_seen.contains(&("--- a/real_after_add.rs".to_string(), false)));
        assert!(!os_seen.contains(&("+++ b/spoof_in_del.rs".to_string(), false)));
        assert!(os_seen.contains(&("+++ b/real_after_del.rs".to_string(), false)));
        assert!(!os_seen.contains(&("--- a/spoof_after_blank.rs".to_string(), false)));
        assert!(os_seen.contains(&("--- a/real_after_blank.rs".to_string(), false)));

        // Truncated hunk followed by non-hunk header resets cleanly.
        let trunc = "@@ -1,4 +1,4 @@\n-only_old\nGIT binary patch\n--- a/real.rs\n";
        let mut trunc_seen = Vec::new();
        visit_diff_header_lines(trunc, |line, is_hunk| {
            trunc_seen.push((line.to_string(), is_hunk));
            ControlFlow::Continue(())
        });
        assert!(trunc_seen.contains(&("GIT binary patch".to_string(), false)));
        assert!(trunc_seen.contains(&("--- a/real.rs".to_string(), false)));
    }

    #[test]
    fn is_binary_diff_header_matches_git_binary_and_summary_lines() {
        assert!(is_binary_diff_header("GIT binary patch"));
        assert!(is_binary_diff_header("Binary files a/x and b/y differ"));
        assert!(is_binary_diff_header(
            "Binary files /dev/null and b/img.png differ"
        ));
        assert!(!is_binary_diff_header("Binary files a/x or b/y differ"));
        assert!(!is_binary_diff_header("Binary files a/x and b/y same"));
        assert!(!is_binary_diff_header("files a/x and b/y differ"));
        assert!(!is_binary_diff_header(""));
    }
}
