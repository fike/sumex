// SPDX-License-Identifier: Apache-2.0

use super::{
    AstContext, DistilledDiagnostic, MAX_DIAG_HINT_BYTES, MAX_DIAG_MESSAGE_BYTES,
    MAX_DIAG_SNIPPET_BYTES, MAX_DIAG_STACK_FRAME_BYTES, MAX_DIAG_SYMBOL_BYTES,
};
use std::path::Path;

pub(super) fn cap_utf8_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    if max_bytes <= 3 {
        let end = input.floor_char_boundary(max_bytes);
        return input.get(..end).unwrap_or("").to_string();
    }
    let end = input.floor_char_boundary(max_bytes - 3);
    format!("{}...", input.get(..end).unwrap_or(""))
}

pub(super) fn cap_diagnostic_fields(diag: &mut DistilledDiagnostic) {
    diag.message = cap_utf8_bytes(&diag.message, MAX_DIAG_MESSAGE_BYTES);
    if let Some(hint) = diag.hint.as_mut() {
        *hint = cap_utf8_bytes(hint, MAX_DIAG_HINT_BYTES);
    }
    if let Some(sym) = diag.symbol_signature.as_mut() {
        *sym = cap_utf8_bytes(sym, MAX_DIAG_SYMBOL_BYTES);
    }
    if let Some(ctx) = diag.ast_context.as_mut() {
        ctx.snippet = cap_utf8_bytes(&ctx.snippet, MAX_DIAG_SNIPPET_BYTES);
        if let Some(enc) = ctx.enclosing_symbol.as_mut() {
            *enc = cap_utf8_bytes(enc, MAX_DIAG_SYMBOL_BYTES);
        }
    }
    for frame in &mut diag.clean_stack_trace {
        *frame = cap_utf8_bytes(frame, MAX_DIAG_STACK_FRAME_BYTES);
    }
}

/// Request parameters for distilling raw step output into structured diagnostics.
pub(super) const MAX_SNIPPET_FILE_BYTES: u64 = 2 * 1024 * 1024;

pub(super) fn is_valid_snippet_rel_path(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.contains('\0')
        && Path::new(rel).components().all(|c| {
            matches!(
                c,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        })
}

pub(super) fn extract_snippet(
    workspace_root: Option<&Path>,
    file: Option<&str>,
    line: Option<usize>,
) -> Option<AstContext> {
    let (root, rel, line_no) = (workspace_root?, file?, line?);
    if !is_valid_snippet_rel_path(rel) {
        return None;
    }
    let rel_path = Path::new(rel);
    let canon_root = std::fs::canonicalize(root).ok()?;
    let canon_file = std::fs::canonicalize(root.join(rel_path)).ok()?;
    if !canon_file.starts_with(&canon_root) || !canon_file.is_file() {
        return None;
    }
    let meta = std::fs::metadata(&canon_file).ok()?;
    if meta.len() > MAX_SNIPPET_FILE_BYTES {
        return None;
    }
    let content = std::fs::read_to_string(&canon_file).ok()?;
    let lines: Vec<&str> = content.lines().collect();
    if line_no == 0 || line_no > lines.len() {
        return None;
    }
    let start = line_no.saturating_sub(2).max(1);
    let end = (line_no + 1).min(lines.len());
    let snippet = (start..=end)
        .filter_map(|i| lines.get(i - 1).map(|line| format!("{i:>4} | {line}")))
        .collect::<Vec<_>>()
        .join("\n");

    // Simple heuristic for enclosing function/struct signature in Phase 1 (tree-sitter in Phase 2)
    let enclosing = (0..line_no).rev().find_map(|idx| {
        let l = lines.get(idx)?.trim();
        if l.starts_with("pub fn ")
            || l.starts_with("fn ")
            || l.starts_with("pub async fn ")
            || l.starts_with("function ")
            || l.starts_with("export function ")
            || l.starts_with("def ")
            || l.starts_with("async def ")
            || l.starts_with("class ")
            || l.starts_with("func ")
        {
            Some(
                l.trim_end_matches('{')
                    .trim_end_matches(':')
                    .trim()
                    .to_string(),
            )
        } else {
            None
        }
    });

    Some(AstContext {
        enclosing_symbol: enclosing,
        snippet,
    })
}
