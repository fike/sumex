// SPDX-License-Identifier: Apache-2.0

use super::DistilledDiagnostic;
use super::snippet::{extract_snippet, normalize_workspace_rel_path};
use regex::Regex;
use std::path::Path;

const MAX_TSC_CONTINUATION_LINES: usize = 4;

pub(super) fn parse_tsc_text(
    text: &str,
    workspace_root: Option<&Path>,
) -> Vec<DistilledDiagnostic> {
    use std::sync::LazyLock;
    static CLASSIC_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^([^\s(]+)\((\d+),(\d+)\):\s+error\s+(TS\d+):\s+(.+)$")
    });
    static PRETTY_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(r"^([^\s:]+):(\d+):(\d+)\s+-\s+error\s+(TS\d+):\s+(.+)$")
    });
    let mut diags = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(raw) = lines.next() {
        let line = raw.trim_end_matches('\r');
        let Some(cap) = CLASSIC_RE
            .captures(line)
            .or_else(|| PRETTY_RE.captures(line))
        else {
            continue;
        };
        let mut msg_parts = vec![cap[5].trim().to_string()];
        let mut cont_count = 0usize;
        while let Some(&next_raw) = lines.peek() {
            let next_line = next_raw.trim_end_matches('\r');
            let trimmed = next_line.trim();
            if !next_line.starts_with([' ', '\t']) || trimmed.is_empty() {
                break;
            }
            lines.next();
            if cont_count < MAX_TSC_CONTINUATION_LINES {
                msg_parts.push(trimmed.to_string());
                cont_count += 1;
            }
        }
        let file = normalize_workspace_rel_path(&cap[1], workspace_root);
        let line_no: Option<usize> = cap[2].parse().ok();
        let col: Option<usize> = cap[3].parse().ok();
        let ast_context = extract_snippet(workspace_root, file.as_deref(), line_no);
        let symbol_signature = ast_context
            .as_ref()
            .and_then(|c| c.enclosing_symbol.clone());
        diags.push(DistilledDiagnostic {
            id: format!("diag_{}", diags.len() + 1),
            severity: "error".to_string(),
            category: "type_error".to_string(),
            code: Some(cap[4].to_string()),
            file,
            line: line_no,
            column: col,
            end_line: line_no,
            symbol_signature,
            ast_context,
            message: msg_parts.join(" | "),
            clean_stack_trace: vec![],
            hint: None,
        });
    }
    diags
}
