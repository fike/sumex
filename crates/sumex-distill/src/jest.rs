// SPDX-License-Identifier: Apache-2.0

use super::DistilledDiagnostic;
use super::snippet::{extract_snippet, normalize_workspace_rel_path};
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

const MAX_STACK_FRAMES: usize = 5;

struct StackFrame {
    is_dep: bool,
    file: Option<String>,
    line: Option<usize>,
    column: Option<usize>,
    formatted: String,
}

fn push_frame_from_raw(
    raw_file: &str,
    line_str: &str,
    col_str: &str,
    label: Option<&str>,
    workspace_root: Option<&Path>,
    frames: &mut Vec<StackFrame>,
) {
    let Some(file) = normalize_workspace_rel_path(raw_file, workspace_root) else {
        return;
    };
    let line_no = line_str.parse::<usize>().ok();
    let col_no = col_str.parse::<usize>().ok();
    let is_dep = file.contains("node_modules/");
    let formatted = match (label.filter(|s| !s.is_empty()), line_no, col_no) {
        (Some(fn_name), Some(l), Some(c)) => format!("{file}:{l}:{c} ({fn_name})"),
        (_, Some(l), Some(c)) => format!("{file}:{l}:{c}"),
        _ => file.clone(),
    };
    frames.push(StackFrame {
        is_dep,
        file: Some(file),
        line: line_no,
        column: col_no,
        formatted,
    });
}

fn finalize_jest_block(
    title: String,
    suite_file: Option<&str>,
    body_lines: &[String],
    frames: Vec<StackFrame>,
    workspace_root: Option<&Path>,
    diags: &mut Vec<DistilledDiagnostic>,
) {
    let mut message_parts: Vec<&str> = Vec::new();
    let mut code: Option<String> = None;
    for raw in body_lines {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('⎯') {
            continue;
        }
        if code.is_none()
            && let Some((head, _)) = t.split_once(':')
            && matches!(
                head.trim(),
                "AssertionError" | "SyntaxError" | "TypeError" | "ReferenceError" | "Error"
            )
        {
            code = Some(head.trim().to_string());
        }
        if message_parts.len() < 4 {
            message_parts.push(t);
        }
    }
    let message = if message_parts.is_empty() {
        title.clone()
    } else {
        message_parts.join(" | ")
    };

    let has_ws_frame = frames.iter().any(|f| !f.is_dep);
    let selected: Vec<_> = frames
        .iter()
        .filter(|f| !has_ws_frame || !f.is_dep)
        .take(MAX_STACK_FRAMES)
        .collect();

    let (file, line, col) = if let Some(first) = selected.first() {
        (first.file.clone(), first.line, first.column)
    } else {
        (
            suite_file.and_then(|s| normalize_workspace_rel_path(s, workspace_root)),
            None,
            None,
        )
    };
    let clean_stack_trace = selected.into_iter().map(|f| f.formatted.clone()).collect();
    let ast_context = extract_snippet(workspace_root, file.as_deref(), line);
    let symbol_signature = if title.is_empty() {
        ast_context
            .as_ref()
            .and_then(|c| c.enclosing_symbol.clone())
    } else {
        Some(title)
    };
    let category = if matches!(code.as_deref(), Some("SyntaxError" | "TypeError"))
        && symbol_signature
            .as_deref()
            .is_some_and(|s| s.contains("Test suite failed to run"))
    {
        "compile_error"
    } else {
        "test_failure"
    };

    diags.push(DistilledDiagnostic {
        id: format!("diag_{}", diags.len() + 1),
        severity: "error".to_string(),
        category: category.to_string(),
        code,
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

pub(super) fn parse_jest_vitest_text(
    text: &str,
    workspace_root: Option<&Path>,
) -> Vec<DistilledDiagnostic> {
    static FAIL_HEADER_RE: LazyLock<Regex> =
        LazyLock::new(|| sumex_diff::compile_static_regex!(r"^FAIL +(?:\[[^\]]+\] +)?(\S.*)$"));
    static AT_PAREN_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^\s*at\s+(.+?)\s+\(([^()]+):(\d+):(\d+)\)\s*$")
    });
    static AT_BARE_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^\s*at\s+(?:async\s+)?([^\s():]+):(\d+):(\d+)\s*$")
    });
    static VITEST_LOC_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^\s*❯\s+(?:(\S+)\s+)?([^\s():]+):(\d+):(\d+)\s*$")
    });

    let mut diags = Vec::new();
    let mut current_suite_file: Option<String> = None;
    let mut current_title: Option<String> = None;
    let mut suite_error_open = false;
    let mut body: Vec<String> = Vec::new();
    let mut frames: Vec<StackFrame> = Vec::new();

    let flush = |title: &mut Option<String>,
                 suite_open: &mut bool,
                 suite: &Option<String>,
                 body: &mut Vec<String>,
                 frames: &mut Vec<StackFrame>,
                 diags: &mut Vec<DistilledDiagnostic>| {
        if let Some(t) = title.take() {
            *suite_open = false;
            finalize_jest_block(
                t,
                suite.as_deref(),
                body,
                std::mem::take(frames),
                workspace_root,
                diags,
            );
            body.clear();
        } else if *suite_open {
            *suite_open = false;
            let has_content = !frames.is_empty() || body.iter().any(|l| !l.trim().is_empty());
            if has_content {
                finalize_jest_block(
                    "Test suite failed to run".to_string(),
                    suite.as_deref(),
                    body,
                    std::mem::take(frames),
                    workspace_root,
                    diags,
                );
            }
            body.clear();
            frames.clear();
        }
    };

    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();

        if let Some(rest) = trimmed.strip_prefix("● ") {
            if current_title.is_some() {
                flush(
                    &mut current_title,
                    &mut suite_error_open,
                    &current_suite_file,
                    &mut body,
                    &mut frames,
                    &mut diags,
                );
            } else if suite_error_open {
                suite_error_open = false;
                body.clear();
                frames.clear();
            }
            current_title = Some(rest.trim().to_string());
            continue;
        }

        if let Some(cap) = FAIL_HEADER_RE.captures(trimmed) {
            flush(
                &mut current_title,
                &mut suite_error_open,
                &current_suite_file,
                &mut body,
                &mut frames,
                &mut diags,
            );
            let spec = cap[1].trim();
            if let Some((path_part, test_part)) = spec.split_once(" > ") {
                current_suite_file = Some(path_part.trim().to_string());
                current_title = Some(test_part.trim().to_string());
                suite_error_open = false;
            } else {
                let suite_name = spec.split_once(" [ ").map_or(spec, |(p, _)| p.trim());
                current_suite_file = Some(suite_name.to_string());
                current_title = None;
                suite_error_open = true;
            }
            continue;
        }

        if trimmed.starts_with("Test Suites:")
            || trimmed.starts_with("Test Files ")
            || trimmed.starts_with("Tests:")
            || trimmed.starts_with("⎯⎯⎯")
        {
            flush(
                &mut current_title,
                &mut suite_error_open,
                &current_suite_file,
                &mut body,
                &mut frames,
                &mut diags,
            );
            continue;
        }

        if current_title.is_none() && !suite_error_open {
            continue;
        }

        if let Some(cap) = AT_PAREN_RE.captures(line) {
            push_frame_from_raw(
                &cap[2],
                &cap[3],
                &cap[4],
                Some(cap[1].trim()),
                workspace_root,
                &mut frames,
            );
            continue;
        }
        if let Some(cap) = AT_BARE_RE.captures(line) {
            push_frame_from_raw(&cap[1], &cap[2], &cap[3], None, workspace_root, &mut frames);
            continue;
        }
        if let Some(cap) = VITEST_LOC_RE.captures(line) {
            push_frame_from_raw(
                &cap[2],
                &cap[3],
                &cap[4],
                cap.get(1).map(|m| m.as_str()),
                workspace_root,
                &mut frames,
            );
            continue;
        }

        body.push(line.to_string());
    }

    flush(
        &mut current_title,
        &mut suite_error_open,
        &current_suite_file,
        &mut body,
        &mut frames,
        &mut diags,
    );
    diags
}
