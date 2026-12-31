// SPDX-License-Identifier: Apache-2.0

use super::diff::{DiffHunk, UnifiedDiffOutput, diff_lines, parse_unified_diff};
use super::{PolicyFileDelta, PolicyFileOp};

pub(super) struct PatchSignals {
    pub(super) all_touched_paths: std::collections::BTreeSet<String>,
    pub(super) non_deleted_paths: std::collections::BTreeSet<String>,
    pub(super) added_text: String,
    pub(super) hunks: Vec<DiffHunk>,
    pub(super) deleted_test_file: bool,
    pub(super) has_binary_patch: bool,
    pub(super) has_patch_changes: bool,
}
pub(super) fn collect_patch_signals(
    touched_paths: &[String],
    unified_diff: &str,
    extra_files: &[PolicyFileDelta],
) -> PatchSignals {
    let mut all_touched_paths = std::collections::BTreeSet::new();
    let mut deleted_map = std::collections::BTreeMap::new();
    let mut unique_touched = std::collections::BTreeSet::new();
    for path in touched_paths {
        let norm = normalize_policy_path(path);
        if !norm.is_empty() {
            all_touched_paths.insert(norm.clone());
            deleted_map.entry(norm.clone()).or_insert(false);
            unique_touched.insert(norm);
        }
    }
    let fallback_path = (unique_touched.len() == 1)
        .then(|| unique_touched.into_iter().next())
        .flatten();

    let mut added_lines: Vec<String> = Vec::new();
    let mut hunks: Vec<DiffHunk> = Vec::new();
    let mut deleted_test_file = false;
    let mut has_binary_patch = false;
    parse_unified_diff(
        unified_diff,
        fallback_path.as_deref(),
        &mut UnifiedDiffOutput {
            all_touched_paths: &mut all_touched_paths,
            deleted_map: &mut deleted_map,
            added_lines: &mut added_lines,
            hunks: &mut hunks,
            deleted_test_file: &mut deleted_test_file,
            has_binary_patch: &mut has_binary_patch,
        },
    );

    for delta in extra_files {
        let norm = normalize_policy_path(&delta.path);
        if !norm.is_empty() {
            all_touched_paths.insert(norm.clone());
            deleted_map.insert(norm.clone(), delta.op == PolicyFileOp::Delete);
        }
        let hunk_path = (!norm.is_empty()).then(|| norm.clone());
        match delta.op {
            PolicyFileOp::Upsert => {
                let new_text = String::from_utf8_lossy(&delta.content);
                if let Some(prev_bytes) = &delta.previous_content {
                    let prev_text = String::from_utf8_lossy(prev_bytes);
                    let (added, _) = diff_lines(&prev_text, &new_text);
                    added_lines.extend(added);
                    hunks.push(DiffHunk::from_texts(
                        hunk_path.clone(),
                        hunk_path,
                        &prev_text,
                        &new_text,
                    ));
                } else {
                    added_lines.extend(new_text.lines().map(String::from));
                    hunks.push(DiffHunk::from_texts(None, hunk_path, "", &new_text));
                }
            }
            PolicyFileOp::Delete => {
                if is_test_path(&norm) {
                    deleted_test_file = true;
                }
                let effective_deleted = delta.previous_content.as_deref().unwrap_or(&delta.content);
                if !effective_deleted.is_empty() {
                    let del_text = String::from_utf8_lossy(effective_deleted);
                    hunks.push(DiffHunk::from_texts(hunk_path, None, &del_text, ""));
                }
            }
        }
    }

    let non_deleted_paths = deleted_map
        .into_iter()
        .filter_map(|(path, is_del)| (!is_del).then_some(path))
        .collect();

    PatchSignals {
        all_touched_paths,
        non_deleted_paths,
        added_text: added_lines.join("\n"),
        hunks,
        deleted_test_file,
        has_binary_patch,
        has_patch_changes: !unified_diff.trim().is_empty() || !extra_files.is_empty(),
    }
}

pub(super) fn push_violation(violations: &mut Vec<String>, code: &str) {
    if !violations.iter().any(|v| v == code) {
        violations.push(code.to_string());
    }
}

pub(super) fn normalize_policy_path(raw: &str) -> String {
    let normalized_slashes = raw.trim().replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for comp in normalized_slashes.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            seg => parts.push(seg),
        }
    }
    parts.join("/")
}

pub(super) fn matches_sensitive_prefix(norm_path: &str, raw_prefix: &str) -> bool {
    let clean = normalize_policy_path(raw_prefix);
    if clean.is_empty() {
        return false;
    }
    let path_lower = norm_path.to_ascii_lowercase();
    let clean_lower = clean.to_ascii_lowercase();
    if let Some(stem) = clean_lower.strip_suffix('*') {
        if stem.is_empty() {
            return false;
        }
        return if !stem.contains('/') {
            path_lower
                .rsplit('/')
                .next()
                .is_some_and(|name| name.starts_with(stem))
        } else {
            path_lower.starts_with(stem)
        };
    }
    if path_lower == clean_lower || path_lower.starts_with(&format!("{clean_lower}/")) {
        return true;
    }
    let had_trailing_slash = raw_prefix.trim().replace('\\', "/").ends_with('/');
    if !clean_lower.contains('/') {
        if had_trailing_slash {
            return path_lower.contains(&format!("/{clean_lower}/"));
        }
        return path_lower.ends_with(&format!("/{clean_lower}"))
            || path_lower.contains(&format!("/{clean_lower}/"));
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CodeLangFamily {
    Rust,
    JsTs,
    Python,
    Go,
    Java,
}

pub(super) fn code_lang_family(norm_path: &str) -> Option<CodeLangFamily> {
    let file_name = norm_path.rsplit('/').next().unwrap_or("");
    let (_, ext) = file_name.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "rs" => Some(CodeLangFamily::Rust),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => Some(CodeLangFamily::JsTs),
        "py" | "pyi" => Some(CodeLangFamily::Python),
        "go" => Some(CodeLangFamily::Go),
        "java" => Some(CodeLangFamily::Java),
        _ => None,
    }
}

pub(super) fn is_code_path(norm_path: &str) -> bool {
    code_lang_family(norm_path).is_some()
}

pub(super) fn is_prod_code_path(norm_path: &str) -> bool {
    if is_test_path(norm_path) || is_doc_or_non_code_path(norm_path) {
        return false;
    }
    if norm_path.eq_ignore_ascii_case(".sumex")
        || norm_path
            .get(..7)
            .is_some_and(|pref| pref.eq_ignore_ascii_case(".sumex/"))
    {
        return false;
    }
    is_code_path(norm_path) || norm_path.contains("/src/") || norm_path.starts_with("src/")
}
pub(super) fn is_doc_or_non_code_path(norm_path: &str) -> bool {
    let file_name = norm_path.rsplit('/').next().unwrap_or("");
    if file_name.is_empty() {
        return false;
    }
    let lower = file_name.to_ascii_lowercase();
    if [".md", ".mdx", ".txt", ".rst", ".adoc"]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        return true;
    }
    lower.starts_with("license") && !is_code_path(norm_path)
}
pub(super) fn is_test_path(norm_path: &str) -> bool {
    if !is_code_path(norm_path) {
        return false;
    }
    let mut parts = norm_path.split('/');
    let file_name = parts.next_back().unwrap_or("");
    let stem = file_name
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(file_name);
    let has_test_dir = parts.any(|seg| seg == "tests" || seg == "test" || seg == "__tests__");
    has_test_dir
        || file_name == "tests.rs"
        || file_name.starts_with("test_")
        || stem.ends_with("_test")
        || stem.ends_with(".test")
        || stem.ends_with(".spec")
        || file_name.ends_with("Test.java")
        || file_name.ends_with("Tests.java")
}
