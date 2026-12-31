// SPDX-License-Identifier: Apache-2.0

use super::mask::{MaskLang, mask_lang_for_path, mask_strings_and_comments};
use super::signals::{is_doc_or_non_code_path, is_test_path, normalize_policy_path};
use sumex_diff::{
    parse_diff_git_paths, parse_diff_header_path, parse_hunk_header, strip_p1_prefix,
};

pub(super) struct DiffHunk {
    pub(super) old_path: Option<String>,
    pub(super) new_path: Option<String>,
    pub(super) old_is_rust: bool,
    pub(super) new_is_rust: bool,
    pub(super) old_raw: String,
    pub(super) new_raw: String,
    pub(super) framed_hunk: bool,
    pub(super) hunk_context: Option<String>,
    pub(super) added_code: String,
    pub(super) removed_code: String,
    pub(super) added_comments: String,
    pub(super) removed_comments: String,
}

impl DiffHunk {
    pub(super) fn is_doc_or_non_code(&self) -> bool {
        (self.old_path.is_some() || self.new_path.is_some())
            && self.old_path.as_deref().is_none_or(is_doc_or_non_code_path)
            && self.new_path.as_deref().is_none_or(is_doc_or_non_code_path)
    }

    pub(super) fn from_texts(
        old_path: Option<String>,
        new_path: Option<String>,
        old_text: &str,
        new_text: &str,
        framed_hunk: bool,
    ) -> Self {
        let old_lang = old_path
            .as_deref()
            .or(new_path.as_deref())
            .map_or(MaskLang::Generic, mask_lang_for_path);
        let new_lang = new_path
            .as_deref()
            .or(old_path.as_deref())
            .map_or(MaskLang::Generic, mask_lang_for_path);
        let old_masked = mask_strings_and_comments(old_text, old_lang);
        let new_masked = mask_strings_and_comments(new_text, new_lang);
        Self {
            old_path,
            new_path,
            old_is_rust: old_lang == MaskLang::Rust,
            new_is_rust: new_lang == MaskLang::Rust,
            old_raw: old_text.to_string(),
            new_raw: new_text.to_string(),
            framed_hunk,
            hunk_context: None,
            added_code: new_masked.code,
            removed_code: old_masked.code,
            added_comments: new_masked.comments,
            removed_comments: old_masked.comments,
        }
    }

    pub(super) fn with_hunk_context(mut self, hunk_context: Option<String>) -> Self {
        self.hunk_context = hunk_context;
        self
    }
}

#[derive(Default)]
pub(super) struct PendingHunk {
    old_lines: Vec<String>,
    new_lines: Vec<String>,
    has_changes: bool,
    framed: bool,
    hunk_context: Option<String>,
}

fn extract_hunk_context(line: &str) -> Option<String> {
    let after_first = line.strip_prefix("@@")?;
    let (_, trailing) = after_first.split_once("@@")?;
    let trimmed = trailing.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}
pub(super) struct UnifiedDiffOutput<'a> {
    pub(super) all_touched_paths: &'a mut std::collections::BTreeSet<String>,
    pub(super) deleted_map: &'a mut std::collections::BTreeMap<String, bool>,
    pub(super) added_lines: &'a mut Vec<String>,
    pub(super) hunks: &'a mut Vec<DiffHunk>,
    pub(super) deleted_test_file: &'a mut bool,
    pub(super) has_binary_patch: &'a mut bool,
}

pub(super) fn record_test_rename(
    rename_from: Option<&str>,
    rename_to: Option<&str>,
    deleted_test_file: &mut bool,
    deleted_map: &mut std::collections::BTreeMap<String, bool>,
) {
    if let (Some(old_p), Some(new_p)) = (rename_from, rename_to)
        && is_test_path(old_p)
        && !is_test_path(new_p)
    {
        *deleted_test_file = true;
        deleted_map.insert(old_p.to_string(), true);
    }
}
pub(super) fn flush_pending_hunk(
    hunks: &mut Vec<DiffHunk>,
    pending: &mut PendingHunk,
    seen_file_header: bool,
    fallback_path: Option<&str>,
    current_old_path: &Option<String>,
    current_new_path: &Option<String>,
) {
    if pending.has_changes {
        let (old_path, new_path) = if seen_file_header {
            (current_old_path.clone(), current_new_path.clone())
        } else {
            let fb = fallback_path.map(str::to_string);
            (fb.clone(), fb)
        };
        let old_text = pending.old_lines.join("\n");
        let new_text = pending.new_lines.join("\n");
        hunks.push(
            DiffHunk::from_texts(old_path, new_path, &old_text, &new_text, pending.framed)
                .with_hunk_context(pending.hunk_context.take()),
        );
    }
    *pending = PendingHunk::default();
}

pub(super) fn parse_unified_diff(
    unified_diff: &str,
    fallback_path: Option<&str>,
    out: &mut UnifiedDiffOutput<'_>,
) {
    let all_touched_paths = &mut *out.all_touched_paths;
    let deleted_map = &mut *out.deleted_map;
    let added_lines = &mut *out.added_lines;
    let hunks = &mut *out.hunks;
    let deleted_test_file = &mut *out.deleted_test_file;
    let has_binary_patch = &mut *out.has_binary_patch;
    let lines: Vec<&str> = unified_diff
        .lines()
        .map(|raw| raw.strip_suffix('\r').unwrap_or(raw))
        .collect();
    let has_diff_git_headers = lines.iter().any(|l| l.starts_with("diff --git "));
    let mut in_patch_section = !has_diff_git_headers;
    let mut old_rem = 0usize;
    let mut new_rem = 0usize;
    let mut expect_plus_plus_plus = false;
    let mut seen_any_hunk = false;
    let mut seen_file_header = false;
    let mut in_diff_git = false;
    let mut current_old_path: Option<String> = None;
    let mut current_new_path: Option<String> = None;
    let mut current_rename_from: Option<String> = None;
    let mut current_rename_to: Option<String> = None;
    let mut current_diff_paths: Vec<String> = Vec::new();
    let mut pending = PendingHunk::default();

    for (idx, &line) in lines.iter().enumerate() {
        if !in_patch_section {
            let starts_plain_unified = line.starts_with("--- ")
                && lines.get(idx + 1).is_some_and(|l| l.starts_with("+++ "))
                && lines
                    .get(idx + 2)
                    .and_then(|l| parse_hunk_header(l))
                    .is_some();
            if line.starts_with("diff --git ") || starts_plain_unified {
                in_patch_section = true;
            } else {
                continue;
            }
        }
        if old_rem > 0 || new_rem > 0 {
            if line.starts_with("diff --git ") {
                flush_pending_hunk(
                    hunks,
                    &mut pending,
                    seen_file_header,
                    fallback_path,
                    &current_old_path,
                    &current_new_path,
                );
                old_rem = 0;
                new_rem = 0;
            } else if let Some((o, n)) = parse_hunk_header(line) {
                flush_pending_hunk(
                    hunks,
                    &mut pending,
                    seen_file_header,
                    fallback_path,
                    &current_old_path,
                    &current_new_path,
                );
                old_rem = o;
                new_rem = n;
                pending.framed = true;
                pending.hunk_context = extract_hunk_context(line);
                continue;
            } else if let Some(added) = line.strip_prefix('+') {
                added_lines.push(added.to_string());
                pending.new_lines.push(added.to_string());
                pending.has_changes = true;
                new_rem = new_rem.saturating_sub(1);
                if old_rem == 0 && new_rem == 0 {
                    flush_pending_hunk(
                        hunks,
                        &mut pending,
                        seen_file_header,
                        fallback_path,
                        &current_old_path,
                        &current_new_path,
                    );
                }
                continue;
            } else if let Some(removed) = line.strip_prefix('-') {
                pending.old_lines.push(removed.to_string());
                pending.has_changes = true;
                old_rem = old_rem.saturating_sub(1);
                if old_rem == 0 && new_rem == 0 {
                    flush_pending_hunk(
                        hunks,
                        &mut pending,
                        seen_file_header,
                        fallback_path,
                        &current_old_path,
                        &current_new_path,
                    );
                }
                continue;
            } else if line.starts_with(' ') || line.is_empty() {
                let ctx = line.strip_prefix(' ').unwrap_or("");
                pending.old_lines.push(ctx.to_string());
                pending.new_lines.push(ctx.to_string());
                old_rem = old_rem.saturating_sub(1);
                new_rem = new_rem.saturating_sub(1);
                if old_rem == 0 && new_rem == 0 {
                    flush_pending_hunk(
                        hunks,
                        &mut pending,
                        seen_file_header,
                        fallback_path,
                        &current_old_path,
                        &current_new_path,
                    );
                }
                continue;
            } else if line.starts_with('\\') {
                continue;
            } else {
                flush_pending_hunk(
                    hunks,
                    &mut pending,
                    seen_file_header,
                    fallback_path,
                    &current_old_path,
                    &current_new_path,
                );
                old_rem = 0;
                new_rem = 0;
            }
        }

        if let Some((o, n)) = parse_hunk_header(line) {
            flush_pending_hunk(
                hunks,
                &mut pending,
                seen_file_header,
                fallback_path,
                &current_old_path,
                &current_new_path,
            );
            expect_plus_plus_plus = false;
            seen_any_hunk = true;
            old_rem = o;
            new_rem = n;
            pending.framed = true;
            pending.hunk_context = extract_hunk_context(line);
            continue;
        }

        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_pending_hunk(
                hunks,
                &mut pending,
                seen_file_header,
                fallback_path,
                &current_old_path,
                &current_new_path,
            );
            expect_plus_plus_plus = false;
            seen_file_header = true;
            in_diff_git = true;
            current_old_path = None;
            current_new_path = None;
            current_rename_from = None;
            current_rename_to = None;
            current_diff_paths.clear();
            for raw_p in parse_diff_git_paths(rest) {
                let norm = normalize_policy_path(&raw_p);
                if !norm.is_empty() {
                    all_touched_paths.insert(norm.clone());
                    deleted_map.entry(norm.clone()).or_insert(false);
                    current_diff_paths.push(norm);
                }
            }
            if let Some(first) = current_diff_paths.first() {
                current_old_path = Some(first.clone());
                current_new_path = current_diff_paths.last().cloned();
            }
        } else if line.starts_with("deleted file mode ") {
            expect_plus_plus_plus = false;
            current_new_path = None;
            for norm in &current_diff_paths {
                deleted_map.insert(norm.clone(), true);
                if is_test_path(norm) {
                    *deleted_test_file = true;
                }
            }
        } else if let Some(rest) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("copy from "))
        {
            expect_plus_plus_plus = false;
            seen_file_header = true;
            let is_rename = line.starts_with("rename from ");
            let norm = normalize_policy_path(&parse_diff_header_path(rest));
            if !norm.is_empty() {
                all_touched_paths.insert(norm.clone());
                deleted_map.entry(norm.clone()).or_insert(false);
                current_old_path = Some(norm.clone());
                if is_rename && in_diff_git {
                    current_rename_from = Some(norm);
                    record_test_rename(
                        current_rename_from.as_deref(),
                        current_rename_to.as_deref(),
                        deleted_test_file,
                        deleted_map,
                    );
                }
            }
        } else if let Some(rest) = line
            .strip_prefix("rename to ")
            .or_else(|| line.strip_prefix("copy to "))
        {
            expect_plus_plus_plus = false;
            seen_file_header = true;
            let is_rename = line.starts_with("rename to ");
            let norm = normalize_policy_path(&parse_diff_header_path(rest));
            if !norm.is_empty() {
                all_touched_paths.insert(norm.clone());
                deleted_map.entry(norm.clone()).or_insert(false);
                current_new_path = Some(norm.clone());
                if is_rename && in_diff_git {
                    current_rename_to = Some(norm);
                    record_test_rename(
                        current_rename_from.as_deref(),
                        current_rename_to.as_deref(),
                        deleted_test_file,
                        deleted_map,
                    );
                }
            }
        } else if sumex_diff::is_binary_diff_header(line) {
            expect_plus_plus_plus = false;
            *has_binary_patch = true;
        } else if let Some(rest) = line.strip_prefix("--- ") {
            flush_pending_hunk(
                hunks,
                &mut pending,
                seen_file_header,
                fallback_path,
                &current_old_path,
                &current_new_path,
            );
            expect_plus_plus_plus = true;
            seen_file_header = true;
            current_new_path = None;
            let raw_path = parse_diff_header_path(rest);
            if let Some(stripped) = strip_p1_prefix(&raw_path) {
                let norm = normalize_policy_path(stripped);
                if !norm.is_empty() {
                    all_touched_paths.insert(norm.clone());
                    deleted_map.entry(norm.clone()).or_insert(false);
                    current_old_path = Some(norm);
                } else {
                    current_old_path = None;
                }
            } else {
                current_old_path = None;
            }
        } else if let Some(rest) = line.strip_prefix("+++ ")
            && (expect_plus_plus_plus || !seen_any_hunk)
        {
            expect_plus_plus_plus = false;
            seen_file_header = true;
            let raw_path = parse_diff_header_path(rest);
            if raw_path == "/dev/null" {
                current_new_path = None;
                if let Some(old_norm) = current_old_path.as_ref() {
                    deleted_map.insert(old_norm.clone(), true);
                    if is_test_path(old_norm) {
                        *deleted_test_file = true;
                    }
                }
            } else if let Some(stripped) = strip_p1_prefix(&raw_path) {
                let norm = normalize_policy_path(stripped);
                if !norm.is_empty() {
                    all_touched_paths.insert(norm.clone());
                    deleted_map.insert(norm.clone(), false);
                    current_new_path = Some(norm);
                } else {
                    current_new_path = None;
                }
            }
        } else if let Some(added) = line.strip_prefix('+') {
            added_lines.push(added.to_string());
            pending.new_lines.push(added.to_string());
            pending.has_changes = true;
        } else if let Some(removed) = line.strip_prefix('-') {
            pending.old_lines.push(removed.to_string());
            pending.has_changes = true;
        }
    }
    flush_pending_hunk(
        hunks,
        &mut pending,
        seen_file_header,
        fallback_path,
        &current_old_path,
        &current_new_path,
    );
}
pub(super) fn diff_lines(prev: &str, new: &str) -> (Vec<String>, Vec<String>) {
    let mut counts: std::collections::HashMap<&str, isize> = std::collections::HashMap::new();
    for line in prev.lines() {
        *counts.entry(line).or_insert(0) -= 1;
    }
    for line in new.lines() {
        *counts.entry(line).or_insert(0) += 1;
    }

    let mut rem_counts = counts.clone();
    let mut removed = Vec::new();
    for line in prev.lines() {
        if let Some(c) = rem_counts.get_mut(line)
            && *c < 0
        {
            removed.push(line.to_string());
            *c += 1;
        }
    }

    let mut add_counts = counts;
    let mut added = Vec::new();
    for line in new.lines() {
        if let Some(c) = add_counts.get_mut(line)
            && *c > 0
        {
            added.push(line.to_string());
            *c -= 1;
        }
    }

    (added, removed)
}
