// SPDX-License-Identifier: Apache-2.0

use super::DistilledDiagnostic;
use super::snippet::{extract_snippet, normalize_workspace_rel_path};
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

const MAX_STACK_FRAMES: usize = 5;

fn decode_xml_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((before, after_amp)) = rest.split_once('&') {
        out.push_str(before);
        if let Some((entity, after_semi)) = after_amp.split_once(';') {
            match entity {
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "amp" => out.push('&'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                other => {
                    if let Some(hex) = other
                        .strip_prefix("#x")
                        .or_else(|| other.strip_prefix("#X"))
                    {
                        if let Ok(code) = u32::from_str_radix(hex, 16)
                            && let Some(ch) = char::from_u32(code)
                        {
                            out.push(ch);
                        }
                    } else if let Some(dec) = other.strip_prefix('#') {
                        if let Ok(code) = dec.parse::<u32>()
                            && let Some(ch) = char::from_u32(code)
                        {
                            out.push(ch);
                        }
                    } else {
                        out.push('&');
                        out.push_str(other);
                        out.push(';');
                    }
                }
            }
            rest = after_semi;
        } else {
            out.push('&');
            rest = after_amp;
        }
    }
    out.push_str(rest);
    out
}

fn extract_xml_attr(attrs: &str, name: &str) -> Option<String> {
    let mut rest = attrs;
    while let Some((raw_key, after_eq)) = rest.split_once('=') {
        let key = raw_key
            .split_ascii_whitespace()
            .next_back()
            .unwrap_or_default();
        let val_part = after_eq.trim_start();
        let (quote, after_quote) = if let Some(s) = val_part.strip_prefix('"') {
            ('"', s)
        } else {
            let s = val_part.strip_prefix('\'')?;
            ('\'', s)
        };
        let (val, tail) = after_quote.split_once(quote)?;
        if key == name {
            return Some(decode_xml_entities(val));
        }
        rest = tail;
    }
    None
}

fn extract_xml_text_and_cdata(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    loop {
        let next_kind = match (rest.find("<![CDATA["), rest.find("<!--")) {
            (Some(c), Some(m)) => match c.cmp(&m) {
                std::cmp::Ordering::Less => Some((true, c)),
                _ => Some((false, m)),
            },
            (Some(c), None) => Some((true, c)),
            (None, Some(m)) => Some((false, m)),
            (None, None) => None,
        };
        let Some((is_cdata, idx)) = next_kind else {
            out.push_str(&decode_xml_entities(rest));
            return out;
        };
        out.push_str(&decode_xml_entities(rest.get(..idx).unwrap_or_default()));
        let after_marker = rest.get(idx..).unwrap_or_default();
        if is_cdata {
            let after_open = after_marker.strip_prefix("<![CDATA[").unwrap_or_default();
            if let Some((cdata, after_close)) = after_open.split_once("]]>") {
                out.push_str(cdata);
                rest = after_close;
            } else {
                out.push_str(after_open);
                return out;
            }
        } else {
            let after_open = after_marker.strip_prefix("<!--").unwrap_or_default();
            if let Some((_, after_close)) = after_open.split_once("-->") {
                rest = after_close;
            } else {
                return out;
            }
        }
    }
}

fn short_java_type(raw: &str) -> String {
    raw.rsplit('.').next().unwrap_or(raw).trim().to_string()
}

fn is_framework_frame(fq_method: &str) -> bool {
    [
        "java.",
        "javax.",
        "org.junit.",
        "org.testng.",
        "jdk.",
        "sun.",
    ]
    .iter()
    .any(|prefix| fq_method.starts_with(prefix))
}

fn resolve_java_file(
    fq_method: &str,
    file_name: &str,
    workspace_root: Option<&Path>,
) -> Option<String> {
    let pkg_dir = fq_method
        .split('.')
        .take_while(|seg| seg.chars().next().is_some_and(|c| c.is_ascii_lowercase()))
        .collect::<Vec<_>>()
        .join("/");
    let mut candidates = Vec::new();
    if !pkg_dir.is_empty() {
        candidates.push(format!("src/test/java/{pkg_dir}/{file_name}"));
        candidates.push(format!("src/main/java/{pkg_dir}/{file_name}"));
        candidates.push(format!("{pkg_dir}/{file_name}"));
    }
    candidates.push(file_name.to_string());

    if let Some(root) = workspace_root
        && let Ok(canon_root) = std::fs::canonicalize(root)
    {
        for cand in &candidates {
            if let Some(norm) = normalize_workspace_rel_path(cand, Some(root))
                && let Ok(canon_file) = std::fs::canonicalize(root.join(&norm))
                && canon_file.starts_with(&canon_root)
                && canon_file.is_file()
            {
                return Some(norm);
            }
        }
    }
    candidates
        .into_iter()
        .find_map(|c| normalize_workspace_rel_path(&c, workspace_root))
}

fn parse_java_stack_frames(
    body: &str,
    workspace_root: Option<&Path>,
) -> (Option<String>, Option<usize>, Vec<String>) {
    static FRAME_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^\s*at\s+([A-Za-z0-9_.$]+)\(([^():]+\.java):(\d+)\)")
    });
    let mut all_frames: Vec<(bool, Option<String>, Option<usize>, String)> = Vec::new();
    for line in body.lines() {
        let Some(cap) = FRAME_RE.captures(line) else {
            continue;
        };
        let fq_method = cap[1].trim();
        let file_name = cap[2].trim();
        let line_no = cap[3].parse::<usize>().ok();
        let is_fw = is_framework_frame(fq_method);
        let resolved = resolve_java_file(fq_method, file_name, workspace_root);
        let formatted = match (&resolved, line_no) {
            (Some(f), Some(l)) => format!("{f}:{l} ({fq_method})"),
            _ => format!("{fq_method}({file_name}:{})", &cap[3]),
        };
        all_frames.push((is_fw, resolved, line_no, formatted));
    }
    let has_app_frame = all_frames.iter().any(|(is_fw, _, _, _)| !*is_fw);
    let selected: Vec<_> = all_frames
        .iter()
        .filter(|(is_fw, _, _, _)| !has_app_frame || !*is_fw)
        .take(MAX_STACK_FRAMES)
        .collect();
    let (file, line) = selected
        .first()
        .map_or((None, None), |(_, f, l, _)| (f.clone(), *l));
    let clean_stack_trace = selected.into_iter().map(|(_, _, _, s)| s.clone()).collect();
    (file, line, clean_stack_trace)
}

fn push_junit_failure(
    classname: &str,
    test_name: &str,
    failure_type: Option<String>,
    failure_msg: Option<String>,
    body: &str,
    workspace_root: Option<&Path>,
    diags: &mut Vec<DistilledDiagnostic>,
) {
    let body_text = extract_xml_text_and_cdata(body);
    let (file, line, clean_stack_trace) = parse_java_stack_frames(&body_text, workspace_root);
    let fallback_msg = body_text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("at "))
        .unwrap_or("JUnit test failed")
        .to_string();
    let message = failure_msg
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback_msg);
    let code = failure_type
        .as_deref()
        .map(short_java_type)
        .filter(|s| !s.is_empty());
    let short_cls = short_java_type(classname);
    let symbol_signature = match (short_cls.is_empty(), test_name.is_empty()) {
        (false, false) => Some(format!("{short_cls}#{test_name}")),
        (false, true) => Some(short_cls),
        (true, false) => Some(test_name.to_string()),
        (true, true) => None,
    };
    let ast_context = extract_snippet(workspace_root, file.as_deref(), line);

    diags.push(DistilledDiagnostic {
        id: format!("diag_{}", diags.len() + 1),
        severity: "error".to_string(),
        category: "test_failure".to_string(),
        code,
        file,
        line,
        column: None,
        end_line: line,
        symbol_signature,
        ast_context,
        message,
        clean_stack_trace,
        hint: None,
    });
}

fn is_xml_tag_boundary(after_tag: &str) -> bool {
    after_tag
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_whitespace() || c == '/' || c == '>')
}

fn split_xml_open_tag(s: &str) -> Option<(&str, &str)> {
    let mut in_quote: Option<char> = None;
    for (idx, ch) in s.char_indices() {
        match in_quote {
            Some(q) if ch == q => in_quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => in_quote = Some(ch),
            None if ch == '>' => {
                return Some((s.get(..idx)?, s.get(idx + 1..)?));
            }
            None => {}
        }
    }
    None
}

fn skip_xml_bang_decl(rest: &str) -> Option<&str> {
    if let Some(after_dt) = rest.strip_prefix("DOCTYPE")
        && is_xml_tag_boundary(after_dt)
    {
        let (before_gt, after_gt) = after_dt.split_once('>')?;
        if before_gt.contains('[') {
            return after_dt.split_once("]>").map(|(_, a)| a);
        }
        return Some(after_gt);
    }
    rest.split_once('>').map(|(_, a)| a)
}

fn scan_until_close_tag<'a>(s: &'a str, tag_name: &str) -> (&'a str, &'a str) {
    let mut rest = s;
    while let Some(lt_pos) = rest.find('<') {
        let Some(at_lt) = rest.get(lt_pos..) else {
            break;
        };
        if let Some(after_cdata) = at_lt.strip_prefix("<![CDATA[") {
            let Some((_, after)) = after_cdata.split_once("]]>") else {
                return (s, "");
            };
            rest = after;
            continue;
        }
        if let Some(after_comment) = at_lt.strip_prefix("<!--") {
            let Some((_, after)) = after_comment.split_once("-->") else {
                return (s, "");
            };
            rest = after;
            continue;
        }
        if let Some(after_slash) = at_lt.strip_prefix("</")
            && let Some(after_name) = after_slash.strip_prefix(tag_name)
            && let Some(after_gt) = after_name.trim_start().strip_prefix('>')
        {
            let consumed = s.len().saturating_sub(at_lt.len());
            return (s.get(..consumed).unwrap_or_default(), after_gt);
        }
        rest = at_lt.get(1..).unwrap_or_default();
    }
    (s, "")
}

fn parse_junit_xml_tags(
    xml: &str,
    workspace_root: Option<&Path>,
) -> Option<Vec<DistilledDiagnostic>> {
    // XXE-safe linear scanner: skip XML declarations, comments, DOCTYPE/ENTITY, and recognize `<testsuites` / `<testsuite`.
    let mut cursor = xml;
    loop {
        let trimmed = cursor.trim_start();
        if let Some(rest) = trimmed.strip_prefix("<?") {
            let (_, after) = rest.split_once("?>")?;
            cursor = after;
        } else if let Some(rest) = trimmed.strip_prefix("<!--") {
            let (_, after) = rest.split_once("-->")?;
            cursor = after;
        } else if let Some(rest) = trimmed.strip_prefix("<!") {
            cursor = skip_xml_bang_decl(rest)?;
        } else {
            cursor = trimmed;
            break;
        }
    }

    let valid_root = cursor
        .strip_prefix("<testsuites")
        .is_some_and(is_xml_tag_boundary)
        || cursor
            .strip_prefix("<testsuite")
            .is_some_and(is_xml_tag_boundary);
    if !valid_root {
        return None;
    }

    let mut diags = Vec::new();
    let mut current_testcase: Option<(String, String)> = None;
    while let Some(lt_pos) = cursor.find('<') {
        let Some(at_lt) = cursor.get(lt_pos..) else {
            break;
        };
        if let Some(after_cdata) = at_lt.strip_prefix("<![CDATA[") {
            let Some((_, after)) = after_cdata.split_once("]]>") else {
                break;
            };
            cursor = after;
            continue;
        }
        if let Some(after_comment) = at_lt.strip_prefix("<!--") {
            let Some((_, after)) = after_comment.split_once("-->") else {
                break;
            };
            cursor = after;
            continue;
        }
        if let Some(after_pi) = at_lt.strip_prefix("<?") {
            let Some((_, after)) = after_pi.split_once("?>") else {
                break;
            };
            cursor = after;
            continue;
        }
        if let Some(after_bang) = at_lt.strip_prefix("<!") {
            let Some(after) = skip_xml_bang_decl(after_bang) else {
                break;
            };
            cursor = after;
            continue;
        }
        if let Some(after_slash) = at_lt.strip_prefix("</") {
            let Some((raw_close, after)) = after_slash.split_once('>') else {
                break;
            };
            if raw_close.trim() == "testcase" {
                current_testcase = None;
            }
            cursor = after;
            continue;
        }
        let after_lt = at_lt.get(1..).unwrap_or_default();
        let name_len = after_lt
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
            .count();
        let tag_name = after_lt.get(..name_len).unwrap_or_default();
        let after_name = after_lt.get(name_len..).unwrap_or_default();
        if name_len == 0 || !is_xml_tag_boundary(after_name) {
            cursor = after_lt;
            continue;
        }
        let Some((attrs, after_open)) = split_xml_open_tag(after_name) else {
            break;
        };
        let self_closing = attrs.trim_end().ends_with('/');
        match tag_name {
            "system-out" | "system-err" | "skipped" => {
                cursor = if self_closing {
                    after_open
                } else {
                    scan_until_close_tag(after_open, tag_name).1
                };
            }
            "testcase" => {
                if self_closing {
                    current_testcase = None;
                } else {
                    current_testcase = Some((
                        extract_xml_attr(attrs, "classname").unwrap_or_default(),
                        extract_xml_attr(attrs, "name").unwrap_or_default(),
                    ));
                }
                cursor = after_open;
            }
            "failure" | "error" => {
                if let Some((classname, test_name)) = current_testcase.as_ref() {
                    let f_type = extract_xml_attr(attrs, "type");
                    let f_msg = extract_xml_attr(attrs, "message");
                    if self_closing {
                        push_junit_failure(
                            classname,
                            test_name,
                            f_type,
                            f_msg,
                            "",
                            workspace_root,
                            &mut diags,
                        );
                        cursor = after_open;
                    } else {
                        let (f_body, after_close) = scan_until_close_tag(after_open, tag_name);
                        push_junit_failure(
                            classname,
                            test_name,
                            f_type,
                            f_msg,
                            f_body,
                            workspace_root,
                            &mut diags,
                        );
                        cursor = after_close;
                    }
                } else {
                    cursor = after_open;
                }
            }
            _ => {
                cursor = after_open;
            }
        }
    }

    Some(diags)
}

pub(super) fn parse_junit_xml(
    text: &str,
    workspace_root: Option<&Path>,
) -> Option<Vec<DistilledDiagnostic>> {
    if let Some(res) = parse_junit_xml_tags(text, workspace_root) {
        return Some(res);
    }
    let idx = text
        .find("<?xml")
        .or_else(|| text.find("<testsuites"))
        .or_else(|| text.find("<testsuite"))?;
    parse_junit_xml_tags(text.get(idx..)?, workspace_root)
}

pub(super) fn parse_maven_gradle_javac_text(
    text: &str,
    workspace_root: Option<&Path>,
) -> Vec<DistilledDiagnostic> {
    static MVN_COMPILE_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^\[ERROR\]\s+([^\s\[]+\.java):\[(\d+),(\d+)\]\s*(.+)$")
    });
    static JAVAC_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^([^\s:]+\.java):(\d+):(?:\s*(\d+):)?\s*error:\s*(.+)$")
    });
    static SUREFIRE_3_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"^\[ERROR\]\s+([A-Za-z0-9_.$]+)\.(.+?)\s+--\s+Time elapsed:.*<<<\s*(?:FAILURE|ERROR)!"
        )
    });
    static SUREFIRE_2_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"^\[ERROR\]\s+([A-Za-z0-9_$]+)\(([A-Za-z0-9_.$]+)\)\s+Time elapsed:.*<<<\s*(?:FAILURE|ERROR)!"
        )
    });
    static GRADLE_FAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^([^>\s][^>]*?)\s+>\s+(.+?)\s+FAILED$")
    });

    let mut lines = text.lines().peekable();
    let mut diags = Vec::new();

    while let Some(raw) = lines.next() {
        let trimmed = raw.trim();

        if let Some(cap) = MVN_COMPILE_RE.captures(trimmed) {
            let file = normalize_workspace_rel_path(&cap[1], workspace_root);
            let line_no = cap[2].parse::<usize>().ok();
            let col_no = cap[3].parse::<usize>().ok();
            let ast_context = extract_snippet(workspace_root, file.as_deref(), line_no);
            let sym = ast_context
                .as_ref()
                .and_then(|c| c.enclosing_symbol.clone());
            diags.push(DistilledDiagnostic {
                id: format!("diag_{}", diags.len() + 1),
                severity: "error".to_string(),
                category: "compile_error".to_string(),
                code: None,
                file,
                line: line_no,
                column: col_no,
                end_line: line_no,
                symbol_signature: sym,
                ast_context,
                message: cap[4].trim().to_string(),
                clean_stack_trace: vec![],
                hint: None,
            });
            continue;
        }

        if let Some(cap) = JAVAC_RE.captures(trimmed) {
            let file = normalize_workspace_rel_path(&cap[1], workspace_root);
            let line_no = cap[2].parse::<usize>().ok();
            let col_no = cap.get(3).and_then(|m| m.as_str().parse::<usize>().ok());
            let ast_context = extract_snippet(workspace_root, file.as_deref(), line_no);
            let sym = ast_context
                .as_ref()
                .and_then(|c| c.enclosing_symbol.clone());
            diags.push(DistilledDiagnostic {
                id: format!("diag_{}", diags.len() + 1),
                severity: "error".to_string(),
                category: "compile_error".to_string(),
                code: None,
                file,
                line: line_no,
                column: col_no,
                end_line: line_no,
                symbol_signature: sym,
                ast_context,
                message: cap[4].trim().to_string(),
                clean_stack_trace: vec![],
                hint: None,
            });
            continue;
        }

        let failure_header = SUREFIRE_3_RE
            .captures(trimmed)
            .map(|c| (c[1].to_string(), c[2].to_string()))
            .or_else(|| {
                SUREFIRE_2_RE
                    .captures(trimmed)
                    .map(|c| (c[2].to_string(), c[1].to_string()))
            })
            .or_else(|| {
                GRADLE_FAIL_RE.captures(trimmed).map(|c| {
                    let raw_method = c[2].trim();
                    let method = raw_method.strip_suffix("()").unwrap_or(raw_method);
                    (c[1].trim().to_string(), method.to_string())
                })
            });

        if let Some((cls, method)) = failure_header {
            let mut block = Vec::new();
            while let Some(&next_raw) = lines.peek() {
                let nt = next_raw.trim();
                if nt.is_empty()
                    || nt.starts_with("[ERROR]")
                    || nt.starts_with("[INFO]")
                    || nt.starts_with("> Task ")
                    || GRADLE_FAIL_RE.is_match(nt)
                {
                    break;
                }
                block.push(next_raw);
                lines.next();
            }
            let block_text = block.join("\n");
            let (file, line, clean_stack_trace) =
                parse_java_stack_frames(&block_text, workspace_root);
            let msg_line = block
                .iter()
                .map(|l| l.trim())
                .find(|l| !l.starts_with("at "))
                .unwrap_or("test failed")
                .to_string();
            let code = msg_line
                .split_once(':')
                .map(|(h, _)| short_java_type(h))
                .filter(|s| s.ends_with("Error") || s.ends_with("Exception"));
            let ast_context = extract_snippet(workspace_root, file.as_deref(), line);
            diags.push(DistilledDiagnostic {
                id: format!("diag_{}", diags.len() + 1),
                severity: "error".to_string(),
                category: "test_failure".to_string(),
                code,
                file,
                line,
                column: None,
                end_line: line,
                symbol_signature: Some(format!("{}#{method}", short_java_type(&cls))),
                ast_context,
                message: msg_line,
                clean_stack_trace,
                hint: None,
            });
        }
    }

    diags
}
