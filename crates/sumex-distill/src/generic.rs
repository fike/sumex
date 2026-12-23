// SPDX-License-Identifier: Apache-2.0

use super::DistilledDiagnostic;
use super::snippet::{extract_snippet, normalize_workspace_rel_path};
use regex::Regex;
use std::path::Path;

pub(super) fn parse_generic(text: &str, workspace_root: Option<&Path>) -> Vec<DistilledDiagnostic> {
    use std::sync::LazyLock;
    static GENERIC_RE: LazyLock<Regex> = LazyLock::new(|| {
        sumex_diff::compile_static_regex!(
            r"(?m)^([^\s:]+):(\d+)(?::(\d+))?:\s*(?:error|ERROR|FAILED):\s*(.+)$"
        )
    });
    let mut diags = Vec::new();
    for cap in GENERIC_RE.captures_iter(text) {
        let file = normalize_workspace_rel_path(&cap[1], workspace_root);
        let line: Option<usize> = cap[2].parse().ok();
        let col: Option<usize> = cap.get(3).and_then(|m| m.as_str().parse().ok());
        let ast_context = extract_snippet(workspace_root, file.as_deref(), line);
        let symbol_signature = ast_context
            .as_ref()
            .and_then(|c| c.enclosing_symbol.clone());
        diags.push(DistilledDiagnostic {
            id: format!("diag_{}", diags.len() + 1),
            severity: "error".to_string(),
            category: "error".to_string(),
            code: None,
            file,
            line,
            column: col,
            end_line: line,
            symbol_signature,
            ast_context,
            message: cap[4].trim().to_string(),
            clean_stack_trace: vec![],
            hint: None,
        });
    }
    diags
}
