// SPDX-License-Identifier: Apache-2.0

use super::{
    AstContext, DistilledDiagnostic, MAX_DIAG_HINT_BYTES, MAX_DIAG_MESSAGE_BYTES,
    MAX_DIAG_SNIPPET_BYTES, MAX_DIAG_STACK_FRAME_BYTES, MAX_DIAG_SYMBOL_BYTES,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use sumex_core::{AstLanguage, find_enclosing_symbol};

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

/// Maximum source file size in bytes read for snippet extraction.
pub(super) const MAX_SNIPPET_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum source file size in bytes parsed via Tree-sitter for enclosing-symbol lookup.
pub(super) const MAX_SNIPPET_AST_BYTES: usize = 256 * 1024;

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

pub(super) fn normalize_workspace_rel_path(
    raw: &str,
    workspace_root: Option<&Path>,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let (after_scheme, had_file_scheme) = super::sarif::strip_file_scheme(trimmed);
    if trimmed.contains("://") && !had_file_scheme {
        return None;
    }
    let mut candidate = after_scheme.replace('\\', "/");
    if let Some(root) = workspace_root {
        let p = Path::new(&candidate);
        if let Ok(rel) = p.strip_prefix(root) {
            candidate = rel.to_string_lossy().replace('\\', "/");
        } else if let Ok(canon_root) = std::fs::canonicalize(root)
            && let Ok(rel) = p.strip_prefix(&canon_root)
        {
            candidate = rel.to_string_lossy().replace('\\', "/");
        }
    }
    if candidate.starts_with('/') || sumex_diff::has_windows_drive_prefix(&candidate) {
        return None;
    }
    let mut segments = Vec::new();
    for seg in candidate.split('/') {
        if seg == ".." {
            return None;
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments.join("/"))
}

pub(super) fn ast_language_for_snippet_path(path: &Path) -> Option<AstLanguage> {
    AstLanguage::from_path(path).or_else(|| match path.extension().and_then(|e| e.to_str()) {
        Some("js" | "mjs" | "cjs") => Some(AstLanguage::TypeScript),
        Some("jsx") => Some(AstLanguage::Tsx),
        _ => None,
    })
}

pub(super) fn extract_enclosing_symbol_with_ast_limit(
    rel_path: &Path,
    content: &str,
    lines: &[&str],
    line_no: usize,
    max_ast_bytes: usize,
) -> Option<String> {
    if let Some(lang) = ast_language_for_snippet_path(rel_path) {
        if content.len() > max_ast_bytes {
            return None;
        }
        let sym = find_enclosing_symbol(lang, content, line_no)?;
        let start = sym.start_line.saturating_sub(1);
        let end = sym.end_line.min(lines.len());
        return lines.get(start..end)?.iter().find_map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('@') {
                None
            } else {
                Some(
                    trimmed
                        .trim_end_matches('{')
                        .trim_end_matches(':')
                        .trim()
                        .to_string(),
                )
            }
        });
    }

    (0..line_no).rev().find_map(|idx| {
        let l = lines.get(idx)?.trim();
        if l.starts_with("def ") || l.starts_with("function ") || l.starts_with("class ") {
            Some(
                l.trim_end_matches('{')
                    .trim_end_matches(':')
                    .trim()
                    .to_string(),
            )
        } else {
            None
        }
    })
}

pub(super) struct SnippetCache {
    root: Option<PathBuf>,
    canon_root: Option<PathBuf>,
    files: HashMap<String, Option<String>>,
}

impl SnippetCache {
    pub(super) fn new(workspace_root: Option<&Path>) -> Self {
        let canon_root = workspace_root.and_then(|r| std::fs::canonicalize(r).ok());
        Self {
            root: workspace_root.map(Path::to_path_buf),
            canon_root,
            files: HashMap::new(),
        }
    }

    pub(super) fn extract_snippet(
        &mut self,
        file: Option<&str>,
        line: Option<usize>,
    ) -> Option<AstContext> {
        let (root, canon_root, rel, line_no) = (
            self.root.as_deref()?,
            self.canon_root.as_deref()?,
            file?,
            line?,
        );
        if line_no == 0 || !is_valid_snippet_rel_path(rel) {
            return None;
        }
        let content_opt = self
            .files
            .entry(rel.to_string())
            .or_insert_with(|| {
                let canon_file = std::fs::canonicalize(root.join(Path::new(rel))).ok()?;
                if !canon_file.starts_with(canon_root) || !canon_file.is_file() {
                    return None;
                }
                let meta = std::fs::metadata(&canon_file).ok()?;
                if meta.len() > MAX_SNIPPET_FILE_BYTES {
                    return None;
                }
                std::fs::read_to_string(&canon_file).ok()
            })
            .as_deref()?;
        let lines: Vec<&str> = content_opt.lines().collect();
        if line_no > lines.len() {
            return None;
        }
        let start = line_no.saturating_sub(2).max(1);
        let end = (line_no + 1).min(lines.len());
        let snippet = (start..=end)
            .filter_map(|i| lines.get(i - 1).map(|line| format!("{i:>4} | {line}")))
            .collect::<Vec<_>>()
            .join("\n");
        let enclosing = extract_enclosing_symbol_with_ast_limit(
            Path::new(rel),
            content_opt,
            &lines,
            line_no,
            MAX_SNIPPET_AST_BYTES,
        );
        Some(AstContext {
            enclosing_symbol: enclosing,
            snippet,
        })
    }
}

#[cfg(test)]
pub(super) fn extract_snippet(
    workspace_root: Option<&Path>,
    file: Option<&str>,
    line: Option<usize>,
) -> Option<AstContext> {
    let mut cache = SnippetCache::new(workspace_root);
    cache.extract_snippet(file, line)
}

pub(super) fn enrich_diagnostics_with_snippets(
    diags: &mut [DistilledDiagnostic],
    workspace_root: Option<&Path>,
    max_diagnostics: usize,
) {
    let Some(root) = workspace_root else {
        return;
    };
    let mut cache: Option<SnippetCache> = None;
    for diag in diags.iter_mut().take(max_diagnostics) {
        if diag.ast_context.is_some() {
            continue;
        }
        let cache_ref = cache.get_or_insert_with(|| SnippetCache::new(Some(root)));
        if let Some(ctx) = cache_ref.extract_snippet(diag.file.as_deref(), diag.line) {
            if diag.symbol_signature.is_none() {
                diag.symbol_signature = ctx.enclosing_symbol.clone();
            }
            diag.ast_context = Some(ctx);
        }
    }
}
