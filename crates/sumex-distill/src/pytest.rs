// SPDX-License-Identifier: Apache-2.0

use super::DistilledDiagnostic;
use super::snippet::{extract_snippet, normalize_workspace_rel_path};
use regex::Regex;
use std::path::Path;

pub(super) fn is_caret_tilde_line(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.chars().all(|c| c == '^' || c == '~' || c == ' ')
        && (t.contains('^') || t.contains('~'))
}

pub(super) fn extract_traceback_exception(
    lines: &[&str],
    frame_idx: usize,
    traceback_re: &Regex,
    pytest_frame_re: &Regex,
    exc_line_re: &Regex,
) -> String {
    let frame_line = lines.get(frame_idx).copied().unwrap_or_default();
    let mut frame_indent = frame_line.len() - frame_line.trim_start().len();
    let end = (frame_idx + 128).min(lines.len());
    for raw in lines
        .get((frame_idx + 1).min(lines.len())..end)
        .unwrap_or_default()
    {
        let t = raw.trim();
        if t.is_empty() {
            break;
        }
        let indent = raw.len() - raw.trim_start().len();
        if traceback_re.is_match(t) {
            frame_indent = indent;
            continue;
        }
        if is_caret_tilde_line(t) || indent > frame_indent {
            continue;
        }
        if t.starts_with("Traceback (")
            || t.starts_with("During handling")
            || t.starts_with("The above exception")
            || t.starts_with("___")
            || t.starts_with("===")
            || t.starts_with("--- ")
        {
            break;
        }
        if !pytest_frame_re.is_match(t) && exc_line_re.is_match(t) {
            return t.to_string();
        }
        break;
    }
    "Traceback failure".to_string()
}

pub(super) fn parse_pytest_text(
    text: &str,
    workspace_root: Option<&Path>,
) -> Vec<DistilledDiagnostic> {
    use std::collections::HashSet;
    use std::sync::LazyLock;

    let lines: Vec<&str> = text.lines().collect();
    static PYTEST_FRAME_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"^([^\s:]+\.py):(\d+):\s*([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Failure))(?::\s*(.+))?$",
        )
    });
    static PY_LINT_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"^([^\s:]+\.pyi?):(\d+)(?::(\d+))?:\s*([A-Z]+\d+|error):?\s+(.+)$"
        )
    });
    static TRACEBACK_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r#"^File "([^"]+\.py)", line (\d+)(?:, in ([A-Za-z0-9_<>.]+))?"#
        )
    });
    static EXC_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^[A-Za-z_][A-Za-z0-9_.]*(?::(?:\s.*|$))?$")
    });
    let pytest_frame_re = &*PYTEST_FRAME_RE;
    let py_lint_re = &*PY_LINT_RE;
    let traceback_re = &*TRACEBACK_RE;
    let exc_line_re = &*EXC_LINE_RE;

    let mut diags = Vec::new();
    let mut seen: HashSet<(String, Option<usize>, String)> = HashSet::new();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(cap) = pytest_frame_re.captures(trimmed) {
            let raw_file = &cap[1];
            let file = normalize_workspace_rel_path(raw_file, workspace_root);
            let seen_key = file.clone().unwrap_or_else(|| raw_file.to_string());
            let line_no: Option<usize> = cap[2].parse().ok();
            let exc = cap[3].to_string();
            let inline_msg = cap.get(4).map(|m| m.as_str().trim().to_string());

            let e_lines: Vec<String> = lines
                .get(idx.saturating_sub(12)..idx)
                .unwrap_or_default()
                .iter()
                .rev()
                .take_while(|l| {
                    let lt = l.trim();
                    !lt.starts_with("___") && !pytest_frame_re.is_match(lt)
                })
                .filter_map(|l| l.strip_prefix("E   ").map(|rest| rest.trim().to_string()))
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();

            let message = if !e_lines.is_empty() {
                e_lines.join(" | ")
            } else {
                inline_msg.unwrap_or_else(|| exc.clone())
            };

            if seen.insert((seen_key, line_no, message.clone())) {
                let ast_context = extract_snippet(workspace_root, file.as_deref(), line_no);
                diags.push(DistilledDiagnostic {
                    id: format!("diag_{}", diags.len() + 1),
                    severity: "error".to_string(),
                    category: "test_failure".to_string(),
                    code: Some(exc),
                    file,
                    line: line_no,
                    column: None,
                    end_line: line_no,
                    symbol_signature: ast_context
                        .as_ref()
                        .and_then(|c| c.enclosing_symbol.clone()),
                    ast_context,
                    message,
                    clean_stack_trace: vec![],
                    hint: None,
                });
            }
            continue;
        }

        if let Some(cap) = py_lint_re.captures(trimmed) {
            let raw_file = &cap[1];
            let file = normalize_workspace_rel_path(raw_file, workspace_root);
            let seen_key = file.clone().unwrap_or_else(|| raw_file.to_string());
            let line_no: Option<usize> = cap[2].parse().ok();
            let col: Option<usize> = cap.get(3).and_then(|m| m.as_str().parse().ok());
            let code = cap[4].to_string();
            let message = cap[5].trim().to_string();
            if seen.insert((seen_key, line_no, message.clone())) {
                let ast_context = extract_snippet(workspace_root, file.as_deref(), line_no);
                diags.push(DistilledDiagnostic {
                    id: format!("diag_{}", diags.len() + 1),
                    severity: "error".to_string(),
                    category: "lint_error".to_string(),
                    code: Some(code),
                    file,
                    line: line_no,
                    column: col,
                    end_line: line_no,
                    symbol_signature: ast_context
                        .as_ref()
                        .and_then(|c| c.enclosing_symbol.clone()),
                    ast_context,
                    message,
                    clean_stack_trace: vec![],
                    hint: None,
                });
            }
            continue;
        }

        if let Some(cap) = traceback_re.captures(trimmed) {
            let raw_file = &cap[1];
            let file = normalize_workspace_rel_path(raw_file, workspace_root);
            let seen_key = file.clone().unwrap_or_else(|| raw_file.to_string());
            let line_no: Option<usize> = cap[2].parse().ok();
            let func_name = cap.get(3).map(|m| m.as_str().to_string());
            let exc_line = extract_traceback_exception(
                &lines,
                idx,
                traceback_re,
                pytest_frame_re,
                exc_line_re,
            );
            if seen.insert((seen_key, line_no, exc_line.clone())) {
                let ast_context = extract_snippet(workspace_root, file.as_deref(), line_no);
                let sym = func_name.or_else(|| {
                    ast_context
                        .as_ref()
                        .and_then(|c| c.enclosing_symbol.clone())
                });
                diags.push(DistilledDiagnostic {
                    id: format!("diag_{}", diags.len() + 1),
                    severity: "error".to_string(),
                    category: "runtime_error".to_string(),
                    code: None,
                    file,
                    line: line_no,
                    column: None,
                    end_line: line_no,
                    symbol_signature: sym,
                    ast_context,
                    message: exc_line,
                    clean_stack_trace: vec![],
                    hint: None,
                });
            }
        }
    }

    diags
}
