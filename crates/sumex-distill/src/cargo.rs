// SPDX-License-Identifier: Apache-2.0

use super::DistilledDiagnostic;
use super::snippet::{extract_snippet, normalize_workspace_rel_path};
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

const MAX_STACK_FRAMES: usize = 5;

struct PanicSpec<'a> {
    test_name: Option<&'a str>,
    file_raw: &'a str,
    line_str: &'a str,
    col_str: &'a str,
    message: String,
    backtrace_lines: &'a [&'a str],
}

fn push_panic_diagnostic(
    spec: PanicSpec<'_>,
    workspace_root: Option<&Path>,
    diags: &mut Vec<DistilledDiagnostic>,
) {
    let PanicSpec {
        test_name,
        file_raw,
        line_str,
        col_str,
        message,
        backtrace_lines,
    } = spec;
    let file = normalize_workspace_rel_path(file_raw, workspace_root);
    let line = line_str.parse::<usize>().ok();
    let col = col_str.parse::<usize>().ok();
    let clean_stack_trace = parse_rust_backtrace_frames(backtrace_lines, workspace_root);
    let ast_context = extract_snippet(workspace_root, file.as_deref(), line);
    let symbol_signature = test_name
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            ast_context
                .as_ref()
                .and_then(|c| c.enclosing_symbol.clone())
        });
    diags.push(DistilledDiagnostic {
        id: format!("diag_{}", diags.len() + 1),
        severity: "error".to_string(),
        category: "test_failure".to_string(),
        code: Some("panic".to_string()),
        file,
        line,
        column: col,
        end_line: line,
        symbol_signature,
        ast_context,
        message,
        clean_stack_trace,
        hint: None,
    });
}

fn parse_rust_backtrace_frames(lines: &[&str], workspace_root: Option<&Path>) -> Vec<String> {
    static FRAME_SYM_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"^\s*\d+:\s+(.+)$"));
    static FRAME_AT_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^\s*at\s+([^:\n]+):(\d+)(?::(\d+))?$")
    });
    let mut frames: Vec<(bool, String)> = Vec::new();
    let mut last_sym: Option<String> = None;
    for raw in lines {
        let trimmed = raw.trim();
        if let Some(cap) = FRAME_AT_RE.captures(trimmed) {
            let path_raw = cap[1].trim();
            let is_stdlib = path_raw.starts_with("/rustc/") || path_raw.contains("/.rustup/");
            let display_path = normalize_workspace_rel_path(path_raw, workspace_root)
                .unwrap_or_else(|| path_raw.to_string());
            let loc = match cap.get(3) {
                Some(c) => format!("{display_path}:{}:{}", &cap[2], c.as_str()),
                None => format!("{display_path}:{}", &cap[2]),
            };
            let entry = match last_sym.take() {
                Some(sym) => format!("{loc} ({sym})"),
                None => loc,
            };
            frames.push((is_stdlib, entry));
        } else if let Some(cap) = FRAME_SYM_RE.captures(trimmed) {
            last_sym = Some(cap[1].trim().to_string());
        }
    }
    let has_ws_frame = frames.iter().any(|(is_std, _)| !*is_std);
    frames
        .into_iter()
        .filter(|(is_std, _)| !has_ws_frame || !*is_std)
        .take(MAX_STACK_FRAMES)
        .map(|(_, entry)| entry)
        .collect()
}

fn collect_panic_message<'a>(
    inline: &'a str,
    lines: impl IntoIterator<Item = &'a str>,
    stop_fn: impl Fn(&str) -> bool,
) -> String {
    let mut msg_parts: Vec<&'a str> = Vec::new();
    let trimmed_inline = inline.trim();
    if !trimmed_inline.is_empty() {
        msg_parts.push(trimmed_inline);
    }
    for cont in lines {
        let ct = cont.trim();
        if stop_fn(ct) {
            break;
        }
        if msg_parts.len() < 4 {
            msg_parts.push(ct);
        }
    }
    if msg_parts.is_empty() {
        "test panicked".to_string()
    } else {
        msg_parts.join(" | ")
    }
}

fn normalize_nextest_test_id(raw: &str) -> (String, Option<String>) {
    let mut parts = raw.split_ascii_whitespace();
    let Some(first) = parts.next() else {
        return (String::new(), None);
    };
    if let Some(second) = parts.next() {
        (format!("{first}::{second}"), Some(second.to_string()))
    } else {
        (first.to_string(), None)
    }
}

pub(super) fn parse_cargo_test_text(
    text: &str,
    workspace_root: Option<&Path>,
) -> Vec<DistilledDiagnostic> {
    static BLOCK_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"^---- (\S+) stdout ----$"));
    static NEXTEST_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^---\s+(?:STDOUT|STDERR|COMBINED):\s+(.+?)\s+---$")
    });
    static NEXTEST_FAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"^(?:FAIL|ABORT|TIMEOUT)\s+\[\s*\d+(?:\.\d+)?s\s*\]\s+(?:\(\d+/\d+\)\s+)?(.+)$"
        )
    });
    static NEXTEST_STATUS_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"^(?:PASS|FAIL|SKIP|ABORT|TIMEOUT)\s+\[\s*\d+(?:\.\d+)?s\s*\]"
        )
    });
    static PANIC_MODERN_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"^thread '([^']+)'(?:\s+\(\d+\))?\s+panicked at ([^:\n]+):(\d+):(\d+):\s*(.*)$"
        )
    });
    static PANIC_LEGACY_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"^thread '([^']+)' panicked at '([^']*)',\s*([^:\n]+):(\d+):(\d+)$"
        )
    });
    static SUMMARY_FAIL_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"^test (\S+) \.\.\. FAILED$"));

    let mut lines = text.lines().peekable();
    let mut diags = Vec::new();
    let mut seen_tests: HashSet<String> = HashSet::new();
    let mut summary_failed: Vec<(String, Option<String>)> = Vec::new();

    while let Some(raw) = lines.next() {
        let trimmed = raw.trim();
        let block_header = BLOCK_RE
            .captures(trimmed)
            .map(|c| (c[1].to_string(), None))
            .or_else(|| {
                NEXTEST_BLOCK_RE
                    .captures(trimmed)
                    .map(|c| normalize_nextest_test_id(c[1].trim()))
            });
        if let Some((test_name, short_name)) = block_header {
            let mut block: Vec<&str> = Vec::new();
            while let Some(&next_raw) = lines.peek() {
                let nt = next_raw.trim();
                if BLOCK_RE.is_match(nt)
                    || NEXTEST_BLOCK_RE.is_match(nt)
                    || NEXTEST_STATUS_RE.is_match(nt)
                    || nt == "failures:"
                    || nt.starts_with("test result:")
                    || nt.starts_with("------------")
                    || nt.starts_with("Summary [")
                {
                    break;
                }
                block.push(next_raw);
                lines.next();
            }
            if seen_tests.contains(&test_name)
                || short_name
                    .as_deref()
                    .is_some_and(|s| seen_tests.contains(s))
            {
                continue;
            }
            let mut bt_split =
                block.splitn(2, |l| l.trim().eq_ignore_ascii_case("stack backtrace:"));
            let body_slice = bt_split.next().unwrap_or(&[]);
            let bt_slice = bt_split.next().unwrap_or(&[]);

            let mut matched_panic = false;
            let mut body_iter = body_slice.iter().copied();
            while let Some(bl) = body_iter.next() {
                let btrim = bl.trim();
                if let Some(pcap) = PANIC_MODERN_RE.captures(btrim) {
                    let msg = collect_panic_message(&pcap[5], body_iter, |ct| {
                        ct.is_empty() || ct.starts_with("note: run with")
                    });
                    push_panic_diagnostic(
                        PanicSpec {
                            test_name: Some(&test_name),
                            file_raw: &pcap[2],
                            line_str: &pcap[3],
                            col_str: &pcap[4],
                            message: msg,
                            backtrace_lines: bt_slice,
                        },
                        workspace_root,
                        &mut diags,
                    );
                    seen_tests.insert(test_name.clone());
                    seen_tests.insert(pcap[1].to_string());
                    if let Some(short) = short_name.as_ref() {
                        seen_tests.insert(short.clone());
                    }
                    matched_panic = true;
                    break;
                }
                if let Some(pcap) = PANIC_LEGACY_RE.captures(btrim) {
                    push_panic_diagnostic(
                        PanicSpec {
                            test_name: Some(&test_name),
                            file_raw: &pcap[3],
                            line_str: &pcap[4],
                            col_str: &pcap[5],
                            message: pcap[2].trim().to_string(),
                            backtrace_lines: bt_slice,
                        },
                        workspace_root,
                        &mut diags,
                    );
                    seen_tests.insert(test_name.clone());
                    seen_tests.insert(pcap[1].to_string());
                    if let Some(short) = short_name.as_ref() {
                        seen_tests.insert(short.clone());
                    }
                    matched_panic = true;
                    break;
                }
            }

            if !matched_panic
                && let Some(err_line) = body_slice.iter().map(|l| l.trim()).find(|l| {
                    l.starts_with("Error:") || l.starts_with("note: test did not panic as expected")
                })
            {
                diags.push(DistilledDiagnostic {
                    id: format!("diag_{}", diags.len() + 1),
                    severity: "error".to_string(),
                    category: "test_failure".to_string(),
                    code: Some("test_error".to_string()),
                    file: None,
                    line: None,
                    column: None,
                    end_line: None,
                    symbol_signature: Some(test_name.clone()),
                    ast_context: None,
                    message: err_line.to_string(),
                    clean_stack_trace: parse_rust_backtrace_frames(bt_slice, workspace_root),
                    hint: None,
                });
                seen_tests.insert(test_name);
                if let Some(short) = short_name {
                    seen_tests.insert(short);
                }
            }
            continue;
        }

        if let Some(pcap) = PANIC_MODERN_RE.captures(trimmed) {
            let mut cont_lines: Vec<&str> = Vec::new();
            while let Some(&cont) = lines.peek() {
                let ct = cont.trim();
                if ct.is_empty()
                    || ct.starts_with("note: run with")
                    || ct.starts_with("stack backtrace:")
                    || BLOCK_RE.is_match(ct)
                    || NEXTEST_BLOCK_RE.is_match(ct)
                    || NEXTEST_STATUS_RE.is_match(ct)
                    || SUMMARY_FAIL_RE.is_match(ct)
                {
                    break;
                }
                cont_lines.push(cont);
                lines.next();
            }
            let msg = collect_panic_message(&pcap[5], cont_lines, |_| false);
            push_panic_diagnostic(
                PanicSpec {
                    test_name: Some(&pcap[1]),
                    file_raw: &pcap[2],
                    line_str: &pcap[3],
                    col_str: &pcap[4],
                    message: msg,
                    backtrace_lines: &[],
                },
                workspace_root,
                &mut diags,
            );
            seen_tests.insert(pcap[1].to_string());
            continue;
        }

        if let Some(pcap) = PANIC_LEGACY_RE.captures(trimmed) {
            push_panic_diagnostic(
                PanicSpec {
                    test_name: Some(&pcap[1]),
                    file_raw: &pcap[3],
                    line_str: &pcap[4],
                    col_str: &pcap[5],
                    message: pcap[2].trim().to_string(),
                    backtrace_lines: &[],
                },
                workspace_root,
                &mut diags,
            );
            seen_tests.insert(pcap[1].to_string());
        } else if let Some(scap) = SUMMARY_FAIL_RE.captures(trimmed) {
            let pair = (scap[1].to_string(), None);
            if !summary_failed.iter().any(|(n, _)| n == &pair.0) {
                summary_failed.push(pair);
            }
        } else if let Some(ncap) = NEXTEST_FAIL_RE.captures(trimmed) {
            summary_failed.push(normalize_nextest_test_id(ncap[1].trim()));
        }
    }

    for (name, short_name) in summary_failed {
        let already_seen = seen_tests.contains(&name)
            || short_name
                .as_deref()
                .is_some_and(|s| seen_tests.contains(s));
        if !already_seen {
            seen_tests.insert(name.clone());
            if let Some(short) = short_name {
                seen_tests.insert(short);
            }
            diags.push(DistilledDiagnostic {
                id: format!("diag_{}", diags.len() + 1),
                severity: "error".to_string(),
                category: "test_failure".to_string(),
                code: Some("test_failed".to_string()),
                file: None,
                line: None,
                column: None,
                end_line: None,
                symbol_signature: Some(name.clone()),
                ast_context: None,
                message: format!("test {name} failed"),
                clean_stack_trace: vec![],
                hint: None,
            });
        }
    }

    diags
}

pub(super) fn parse_cargo_json(
    stdout: &str,
    workspace_root: Option<&Path>,
) -> Vec<DistilledDiagnostic> {
    let mut diags = Vec::new();
    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val.get("reason").and_then(|v| v.as_str()) != Some("compiler-message") {
            continue;
        }
        let Some(msg) = val.get("message") else {
            continue;
        };
        let level = msg.get("level").and_then(|v| v.as_str()).unwrap_or("error");
        if level != "error" {
            continue;
        }
        let text = msg
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let trimmed_text = text.trim();
        if trimmed_text.starts_with("could not compile")
            || trimmed_text.starts_with("aborting due to")
        {
            continue;
        }
        let code = msg
            .get("code")
            .and_then(|c| c.get("code"))
            .and_then(|v| v.as_str())
            .map(String::from);

        let primary_span = msg.get("spans").and_then(|s| s.as_array()).and_then(|arr| {
            arr.iter()
                .find(|s| s.get("is_primary").and_then(|b| b.as_bool()) == Some(true))
                .or_else(|| arr.first())
        });

        let file = primary_span
            .and_then(|s| s.get("file_name"))
            .and_then(|v| v.as_str())
            .and_then(|f| normalize_workspace_rel_path(f, workspace_root));
        let line_num = primary_span
            .and_then(|s| s.get("line_start"))
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);
        let col = primary_span
            .and_then(|s| s.get("column_start"))
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);
        let end_line = primary_span
            .and_then(|s| s.get("line_end"))
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);

        let hint = msg
            .get("children")
            .and_then(|c| c.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find(|c| c.get("level").and_then(|l| l.as_str()) == Some("help"))
                    .and_then(|c| c.get("message"))
                    .and_then(|m| m.as_str())
            })
            .map(String::from);

        let ast_context = extract_snippet(workspace_root, file.as_deref(), line_num);
        let symbol_signature = ast_context
            .as_ref()
            .and_then(|c| c.enclosing_symbol.clone());
        let id = format!("diag_{}", diags.len() + 1);
        diags.push(DistilledDiagnostic {
            id,
            severity: level.to_string(),
            category: "compile_error".to_string(),
            code,
            file,
            line: line_num,
            column: col,
            end_line,
            symbol_signature,
            ast_context,
            message: text,
            clean_stack_trace: vec![],
            hint,
        });
    }
    diags
}

pub(super) fn parse_rustc_text(
    text: &str,
    workspace_root: Option<&Path>,
) -> Vec<DistilledDiagnostic> {
    use std::sync::LazyLock;
    static ERR_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"(?m)^error(?:\[(E\d+)\])?: (.+)$"));
    static NEXT_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"(?m)^(?:error|warning)(?:\[[^\]]+\])?:")
    });
    static LOC_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"-->\s+([^:\n]+):(\d+):(\d+)"));
    let mut diags = Vec::new();

    for cap in ERR_RE.captures_iter(text) {
        let code = cap.get(1).map(|m| m.as_str().to_string());
        let message = cap
            .get(2)
            .map(|m| m.as_str().trim().to_string())
            .unwrap_or_default();
        if message.starts_with("could not compile") || message.starts_with("aborting due to") {
            continue;
        }
        let tail = cap
            .get(0)
            .and_then(|m| text.get(m.end()..))
            .unwrap_or_default();
        let block_end = NEXT_BLOCK_RE.find(tail).map_or(tail.len(), |m| m.start());
        let search_end = tail.floor_char_boundary(block_end.min(300));
        let (file, line, col) =
            if let Some(lcap) = LOC_RE.captures(tail.get(..search_end).unwrap_or(tail)) {
                (
                    normalize_workspace_rel_path(&lcap[1], workspace_root),
                    lcap[2].parse().ok(),
                    lcap[3].parse().ok(),
                )
            } else {
                (None, None, None)
            };
        let ast_context = extract_snippet(workspace_root, file.as_deref(), line);
        let symbol_signature = ast_context
            .as_ref()
            .and_then(|c| c.enclosing_symbol.clone());
        let id = format!("diag_{}", diags.len() + 1);
        diags.push(DistilledDiagnostic {
            id,
            severity: "error".to_string(),
            category: "compile_error".to_string(),
            code,
            file,
            line,
            column: col,
            end_line: line,
            symbol_signature,
            ast_context,
            message,
            clean_stack_trace: vec![],
            hint: None,
        });
    }
    diags
}
