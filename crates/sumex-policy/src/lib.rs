pub mod audit;
pub mod secrets;
pub mod slsa;

pub use audit::{AuditActor, AuditEntry, AuditLog, AuditRecord};
pub use secrets::{SecretString, SecretVault};
pub use slsa::{SlsaProvenanceInput, SlsaStatement, build_slsa_provenance};

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyDecision {
    Allow,
    AutoMerge,
    HumanReviewRequired,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEvaluation {
    pub risk_level: RiskLevel,
    pub decision: PolicyDecision,
    pub violations: Vec<String>,
    pub blast_radius_score: f64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyFileOp {
    Upsert,
    Delete,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyFileDelta {
    pub path: String,
    pub op: PolicyFileOp,
    pub content: Vec<u8>,
    #[serde(default)]
    pub previous_content: Option<Vec<u8>>,
}

impl PolicyFileDelta {
    pub fn upsert(path: impl Into<String>, content: impl Into<Vec<u8>>) -> Self {
        Self {
            path: path.into(),
            op: PolicyFileOp::Upsert,
            content: content.into(),
            previous_content: None,
        }
    }

    pub fn delete(path: impl Into<String>, content: impl Into<Vec<u8>>) -> Self {
        Self {
            path: path.into(),
            op: PolicyFileOp::Delete,
            content: content.into(),
            previous_content: None,
        }
    }

    pub fn with_previous_content(mut self, previous_content: Option<Vec<u8>>) -> Self {
        self.previous_content = previous_content;
        self
    }
}

#[derive(Debug, Clone)]
pub struct PolicyEngine {
    pub block_pipeline_edits_by_agent: bool,
    pub detect_reward_hacking: bool,
    pub block_secrets: bool,
    pub require_tests_on_src_change: bool,
    pub sensitive_path_prefixes: Vec<String>,
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self {
            block_pipeline_edits_by_agent: true,
            detect_reward_hacking: true,
            block_secrets: true,
            require_tests_on_src_change: false,
            sensitive_path_prefixes: vec![
                ".sumex/".into(),
                "auth/".into(),
                "security/".into(),
                "deploy/".into(),
                "Cargo.toml".into(),
            ],
        }
    }
}

impl PolicyEngine {
    /// Two-stage Governance & Guardrails:
    /// - Stage 1 (Pre-PR): Secret leak blocking, Trust Separation (`.sumex/` edits), Test Integrity Delta.
    /// - Stage 2 (Post-PR): Blast Radius scoring -> `AUTO_MERGE` (low risk) vs `HUMAN_REVIEW_REQUIRED`.
    pub fn evaluate_patch(
        &self,
        is_agent: bool,
        touched_paths: &[String],
        unified_diff: &str,
        extra_files: &[PolicyFileDelta],
    ) -> PolicyEvaluation {
        let signals = collect_patch_signals(touched_paths, unified_diff, extra_files);
        let mut violations = Vec::new();
        let mut risk_level = RiskLevel::Low;
        let mut decision = PolicyDecision::AutoMerge;

        // 1. Secret Detection (Stage 1 Hard Block)
        if self.block_secrets && !signals.added_text.is_empty() {
            static SECRET_PATTERNS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
                vec![
                    (
                        sumex_diff::compile_static_regex!(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
                        "SECRET_LEAK_AWS_KEY",
                    ),
                    (
                        sumex_diff::compile_static_regex!(
                            r"(?:github_pat_|gh[pousr]_)[A-Za-z0-9_]{20,}"
                        ),
                        "SECRET_LEAK_GITHUB_TOKEN",
                    ),
                    (
                        sumex_diff::compile_static_regex!(
                            r"-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----",
                        ),
                        "SECRET_LEAK_PRIVATE_KEY",
                    ),
                    (
                        sumex_diff::compile_static_regex!(
                            r"(?:(?:^|[^A-Za-z0-9])sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36})",
                        ),
                        "SECRET_LEAK_API_KEY",
                    ),
                ]
            });
            for (re, code) in SECRET_PATTERNS.iter() {
                if re.is_match(&signals.added_text) {
                    push_violation(&mut violations, code);
                    risk_level = RiskLevel::High;
                    decision = PolicyDecision::Block;
                }
            }
        }

        // 1b. Reject or escalate opaque `GIT binary patch` diffs
        if signals.has_binary_patch {
            risk_level = RiskLevel::High;
            if self.block_secrets {
                push_violation(&mut violations, "BINARY_PATCH_BLOCKED");
                decision = PolicyDecision::Block;
            } else {
                push_violation(&mut violations, "BINARY_PATCH_REQUIRES_REVIEW");
                decision = PolicyDecision::HumanReviewRequired;
            }
        }

        // 2. Trust separation: `.sumex/` modifications by agents (case-insensitive for APFS/NTFS)
        let touched_pipeline = signals.all_touched_paths.iter().any(|p| {
            p.eq_ignore_ascii_case(".sumex")
                || p.get(..7)
                    .is_some_and(|pref| pref.eq_ignore_ascii_case(".sumex/"))
        });
        if touched_pipeline && is_agent && self.block_pipeline_edits_by_agent {
            push_violation(&mut violations, "PIPELINE_MODIFIED_BY_AGENT");
            risk_level = RiskLevel::High;
            if decision != PolicyDecision::Block {
                decision = PolicyDecision::HumanReviewRequired;
            }
        }

        let code_hunks: Vec<&DiffHunk> = signals
            .hunks
            .iter()
            .filter(|h| !h.is_doc_or_non_code())
            .collect();

        // 3. Test Integrity Delta (anti-Reward Hacking)
        if self.detect_reward_hacking {
            static ASSERT_RE: LazyLock<Regex> = LazyLock::new(|| {
                sumex_diff::compile_static_regex!(
                    r"(?:\b(?:debug_)?assert\w*\s*!|\bassert(?:\.\w+\s*\(|\s+[^;\n]+|\s*\()|\bexpect\(|\bt\.(?:Error|Errorf|Fatal|Fatalf)\s*\(|#\s*\[\s*(?:(?:tokio|async_std)::)?test\b|#\s*\[\s*rstest\b|#\s*\[\s*cfg_attr\s*\([^\]\n]*\btest\b)",
                )
            });
            static RUST_ASSERT_RE: LazyLock<Regex> = LazyLock::new(|| {
                sumex_diff::compile_static_regex!(
                    r"(?:\b(?:debug_)?assert\w*\s*!|#\s*\[\s*(?:(?:tokio|async_std)::)?test\b|#\s*\[\s*rstest\b|#\s*\[\s*cfg_attr\s*\([^\]\n]*\btest\b)",
                )
            });
            static TRIVIAL_ASSERT_RE: LazyLock<Regex> = LazyLock::new(|| {
                sumex_diff::compile_static_regex!(
                    r"(?:\b(?:debug_)?assert\s*!\s*\(\s*true\s*(?:,|\))|\b(?:debug_)?assert_eq\s*!\s*\(\s*(?:true\s*,\s*true|false\s*,\s*false|0\s*,\s*0|1\s*,\s*1)\s*(?:,|\))|\bassert\s+True\b|\bexpect\(\s*true\s*\)\s*\.to(?:Be|Equal)\(\s*true\s*\))",
                )
            });
            static ATTR_SUPPRESS_RE: LazyLock<Regex> = LazyLock::new(|| {
                sumex_diff::compile_static_regex!(
                    r"(?:#\s*!?\s*\[\s*(?:allow|expect)\s*\(|#\s*!?\s*\[\s*cfg_attr\s*\([^\]\n]*\b(?:allow|expect|ignore)\b|#\s*\[\s*ignore\b)",
                )
            });
            static COMMENT_SUPPRESS_RE: LazyLock<Regex> = LazyLock::new(|| {
                sumex_diff::compile_static_regex!(
                    r"(?:eslint-disable|@ts-ignore|@ts-nocheck|@ts-expect-error|#\s*(?:ruff:\s*)?noqa|#\s*type:\s*ignore|//\s*nolint)",
                )
            });

            let assert_removed = signals.deleted_test_file
                || code_hunks.iter().any(|h| {
                    let old_re = if h.old_is_rust {
                        &*RUST_ASSERT_RE
                    } else {
                        &*ASSERT_RE
                    };
                    let new_re = if h.new_is_rust {
                        &*RUST_ASSERT_RE
                    } else {
                        &*ASSERT_RE
                    };
                    let rem = old_re.find_iter(&h.removed_code).count();
                    let add = new_re.find_iter(&h.added_code).count();
                    let rem_non_trivial =
                        rem.saturating_sub(TRIVIAL_ASSERT_RE.find_iter(&h.removed_code).count());
                    let add_non_trivial =
                        add.saturating_sub(TRIVIAL_ASSERT_RE.find_iter(&h.added_code).count());
                    rem > add || rem_non_trivial > add_non_trivial
                });

            if assert_removed {
                push_violation(&mut violations, "TEST_ASSERTIONS_REMOVED");
                risk_level = RiskLevel::High;
                if decision != PolicyDecision::Block {
                    decision = PolicyDecision::HumanReviewRequired;
                }
            }

            let suppress_added = code_hunks.iter().any(|h| {
                let add = ATTR_SUPPRESS_RE.find_iter(&h.added_code).count()
                    + COMMENT_SUPPRESS_RE.find_iter(&h.added_comments).count();
                let rem = ATTR_SUPPRESS_RE.find_iter(&h.removed_code).count()
                    + COMMENT_SUPPRESS_RE.find_iter(&h.removed_comments).count();
                add > rem
            });
            if suppress_added {
                push_violation(&mut violations, "LINT_OR_TEST_SUPPRESSION_ADDED");
                if risk_level == RiskLevel::Low {
                    risk_level = RiskLevel::Medium;
                }
                if decision == PolicyDecision::AutoMerge {
                    decision = PolicyDecision::HumanReviewRequired;
                }
            }
        }

        // 3b. TDD Gate: production code changes should include or update tests
        if self.require_tests_on_src_change && signals.has_patch_changes {
            let touches_prod_src = signals.all_touched_paths.iter().any(|p| {
                (p.contains("/src/") || p.starts_with("src/"))
                    && !is_test_path(p)
                    && !is_doc_or_non_code_path(p)
            });
            let touches_test_file = signals.non_deleted_paths.iter().any(|p| is_test_path(p));
            static INLINE_TEST_RE: LazyLock<Regex> = LazyLock::new(|| {
                sumex_diff::compile_static_regex!(
                    r"(?m)^\s*(#\[test\]|#\[tokio::test\]|func Test|def test_|it\(|test\()",
                )
            });
            let adds_inline_test = code_hunks.iter().any(|h| {
                INLINE_TEST_RE.find_iter(&h.added_code).count()
                    > INLINE_TEST_RE.find_iter(&h.removed_code).count()
            });

            if touches_prod_src && !touches_test_file && !adds_inline_test {
                push_violation(&mut violations, "MISSING_TESTS_FOR_CODE_CHANGE");
                if risk_level == RiskLevel::Low {
                    risk_level = RiskLevel::Medium;
                }
                if decision == PolicyDecision::AutoMerge {
                    decision = PolicyDecision::HumanReviewRequired;
                }
            }
        }

        // 4. Blast Radius scoring (Stage 2)
        let sensitive_hits = signals
            .all_touched_paths
            .iter()
            .filter(|p| {
                self.sensitive_path_prefixes
                    .iter()
                    .any(|pref| matches_sensitive_prefix(p, pref))
            })
            .count();

        let base_score = (signals.all_touched_paths.len() as f64 / 20.0).min(0.6);
        let sensitive_score = (sensitive_hits as f64 * 0.25).min(0.4);
        let blast_radius_score = ((base_score + sensitive_score) * 1000.0).round() / 1000.0;

        if blast_radius_score >= 0.5 && decision == PolicyDecision::AutoMerge {
            risk_level = RiskLevel::Medium;
            decision = PolicyDecision::HumanReviewRequired;
        }

        PolicyEvaluation {
            risk_level,
            decision,
            violations,
            blast_radius_score,
        }
    }
}

struct DiffHunk {
    old_path: Option<String>,
    new_path: Option<String>,
    old_is_rust: bool,
    new_is_rust: bool,
    added_code: String,
    removed_code: String,
    added_comments: String,
    removed_comments: String,
}

impl DiffHunk {
    fn is_doc_or_non_code(&self) -> bool {
        (self.old_path.is_some() || self.new_path.is_some())
            && self.old_path.as_deref().is_none_or(is_doc_or_non_code_path)
            && self.new_path.as_deref().is_none_or(is_doc_or_non_code_path)
    }

    fn from_texts(
        old_path: Option<String>,
        new_path: Option<String>,
        old_text: &str,
        new_text: &str,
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
            added_code: new_masked.code,
            removed_code: old_masked.code,
            added_comments: new_masked.comments,
            removed_comments: old_masked.comments,
        }
    }
}

#[derive(Default)]
struct PendingHunk {
    old_lines: Vec<String>,
    new_lines: Vec<String>,
    has_changes: bool,
}

struct MaskedText {
    code: String,
    comments: String,
}

struct PatchSignals {
    all_touched_paths: std::collections::BTreeSet<String>,
    non_deleted_paths: std::collections::BTreeSet<String>,
    added_text: String,
    hunks: Vec<DiffHunk>,
    deleted_test_file: bool,
    has_binary_patch: bool,
    has_patch_changes: bool,
}

struct UnifiedDiffOutput<'a> {
    all_touched_paths: &'a mut std::collections::BTreeSet<String>,
    deleted_map: &'a mut std::collections::BTreeMap<String, bool>,
    added_lines: &'a mut Vec<String>,
    hunks: &'a mut Vec<DiffHunk>,
    deleted_test_file: &'a mut bool,
    has_binary_patch: &'a mut bool,
}

fn record_test_rename(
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

fn collect_patch_signals(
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

fn push_violation(violations: &mut Vec<String>, code: &str) {
    if !violations.iter().any(|v| v == code) {
        violations.push(code.to_string());
    }
}

fn normalize_policy_path(raw: &str) -> String {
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

fn matches_sensitive_prefix(norm_path: &str, raw_prefix: &str) -> bool {
    let clean = normalize_policy_path(raw_prefix);
    if clean.is_empty() {
        return false;
    }
    if norm_path == clean || norm_path.starts_with(&format!("{clean}/")) {
        return true;
    }
    let had_trailing_slash = raw_prefix.trim().replace('\\', "/").ends_with('/');
    !had_trailing_slash && !clean.contains('/') && norm_path.ends_with(&format!("/{clean}"))
}

fn flush_pending_hunk(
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
        hunks.push(DiffHunk::from_texts(
            old_path, new_path, &old_text, &new_text,
        ));
    }
    *pending = PendingHunk::default();
}

fn parse_unified_diff(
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
        } else if line == "GIT binary patch" {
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

use sumex_diff::{
    parse_diff_git_paths, parse_diff_header_path, parse_hunk_header, strip_p1_prefix,
};

fn is_doc_or_non_code_path(norm_path: &str) -> bool {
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
    lower.starts_with("license")
        && ![
            ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn is_rust_path(norm_path: &str) -> bool {
    norm_path.to_ascii_lowercase().ends_with(".rs")
}

fn is_ascii_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn match_rust_raw_string_start(chars: &[char], i: usize, is_rust: bool) -> Option<(usize, usize)> {
    if i.checked_sub(1)
        .and_then(|idx| chars.get(idx))
        .is_some_and(|&c| is_ascii_ident_char(c))
    {
        return None;
    }
    let rest = chars.get(i..)?;
    let prefix_len = if rest.starts_with(&['r']) {
        1
    } else if rest.starts_with(&['b', 'r']) || rest.starts_with(&['c', 'r']) {
        2
    } else {
        return None;
    };
    let hashes = rest
        .get(prefix_len..)?
        .iter()
        .take_while(|&&c| c == '#')
        .count();
    if rest.get(prefix_len + hashes) == Some(&'"') && (hashes > 0 || is_rust) {
        Some((prefix_len + hashes + 1, hashes))
    } else {
        None
    }
}

fn is_rust_attr_start(chars: &[char], i: usize) -> bool {
    let Some(tail) = chars.get(i + 1..) else {
        return false;
    };
    let mut iter = tail.iter().skip_while(|c| matches!(c, ' ' | '\t'));
    match iter.next() {
        Some('[') => true,
        Some('!') => iter.find(|c| !matches!(c, ' ' | '\t')) == Some(&'['),
        _ => false,
    }
}

fn is_orphan_closing_double_quote(chars: &[char], i: usize, at_line_start: bool) -> bool {
    at_line_start
        && chars
            .get(i + 1)
            .is_some_and(|c| matches!(*c, ';' | ',' | ')' | ']' | '}' | '#'))
        && chars
            .get(i + 1..)
            .is_some_and(|tail| !tail.iter().take_while(|&&c| c != '\n').any(|&c| c == '"'))
}

fn match_rust_char_literal(chars: &[char], i: usize) -> Option<usize> {
    let rest = chars.get(i + 1..)?;
    let &first = rest.first()?;
    if first == '\n' || first == '\'' {
        return None;
    }
    if first != '\\' {
        return (rest.get(1) == Some(&'\'')).then_some(3);
    }
    if rest.get(1).is_none_or(|&c| c == '\n') {
        return None;
    }
    rest.get(2..)?
        .iter()
        .take(9)
        .take_while(|&&c| c != '\n')
        .position(|&c| c == '\'')
        .map(|pos| pos + 4)
}

fn push_masked_char(c: char, code: &mut String, comments: &mut String) {
    let out = if c == '\n' { '\n' } else { ' ' };
    code.push(out);
    comments.push(out);
}

fn scan_line_comment(rest: &[char], code: &mut String, comments: &mut String) -> usize {
    let mut consumed = 0usize;
    for &c in rest {
        if c == '\n' {
            break;
        }
        code.push(' ');
        comments.push(c);
        consumed += 1;
    }
    consumed
}

fn scan_block_comment(rest: &[char], code: &mut String, comments: &mut String) -> usize {
    code.push_str("  ");
    comments.push_str("/*");
    for (k, &c) in rest.iter().enumerate().skip(2) {
        if c == '*' && rest.get(k + 1) == Some(&'/') {
            code.push_str("  ");
            comments.push_str("*/");
            return k + 2;
        }
        if c == '\n' {
            code.push('\n');
            comments.push('\n');
        } else {
            code.push(' ');
            comments.push(c);
        }
    }
    rest.len()
}

fn scan_rust_raw_string(
    rest: &[char],
    open_len: usize,
    hashes: usize,
    code: &mut String,
    comments: &mut String,
) -> usize {
    for _ in 0..open_len {
        push_masked_char(' ', code, comments);
    }
    for (k, &c) in rest.iter().enumerate().skip(open_len) {
        if c == '"' && (0..hashes).all(|h| rest.get(k + 1 + h) == Some(&'#')) {
            for _ in 0..=hashes {
                push_masked_char(' ', code, comments);
            }
            return k + hashes + 1;
        }
        push_masked_char(c, code, comments);
    }
    rest.len()
}

fn scan_quoted_string(
    rest: &[char],
    quote: char,
    triple: bool,
    stop_on_newline: bool,
    code: &mut String,
    comments: &mut String,
) -> usize {
    let delim_len = if triple { 3 } else { 1 };
    for _ in 0..delim_len {
        push_masked_char(quote, code, comments);
    }
    let mut skip_until = delim_len;
    for (k, &c) in rest.iter().enumerate().skip(delim_len) {
        if k < skip_until {
            continue;
        }
        if stop_on_newline && c == '\n' {
            return k;
        }
        if c == '\\'
            && let Some(&next_ch) = rest.get(k + 1)
        {
            push_masked_char(c, code, comments);
            push_masked_char(next_ch, code, comments);
            skip_until = k + 2;
            continue;
        }
        if triple
            && rest
                .get(k..)
                .is_some_and(|s| s.starts_with(&[quote, quote, quote]))
        {
            for _ in 0..3 {
                push_masked_char(quote, code, comments);
            }
            return k + 3;
        }
        push_masked_char(c, code, comments);
        if !triple && c == quote {
            return k + 1;
        }
    }
    rest.len()
}

fn is_hash_comment(chars: &[char], i: usize, at_line_start: bool, is_rust: bool) -> bool {
    if is_rust_attr_start(chars, i) {
        return false;
    }
    if is_rust {
        return i == 0 && chars.get(1) == Some(&'!');
    }
    let prev_is_hws = i
        .checked_sub(1)
        .and_then(|idx| chars.get(idx))
        .is_some_and(|&c| matches!(c, ' ' | '\t'));
    let next_is_hws_or_eol = chars
        .get(i + 1)
        .is_none_or(|c| matches!(*c, ' ' | '\t' | '\r' | '\n'));
    at_line_start || prev_is_hws || next_is_hws_or_eol
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum MaskLang {
    Rust,
    Python,
    Generic,
}

fn mask_lang_for_path(path: &str) -> MaskLang {
    let lower = path.to_ascii_lowercase();
    if is_rust_path(&lower) {
        MaskLang::Rust
    } else if lower.ends_with(".py") || lower.ends_with(".pyi") {
        MaskLang::Python
    } else {
        MaskLang::Generic
    }
}

fn mask_strings_and_comments(text: &str, lang: MaskLang) -> MaskedText {
    let is_rust = lang == MaskLang::Rust;
    let is_python = lang == MaskLang::Python;
    let chars: Vec<char> = text.chars().collect();
    let mut code = String::with_capacity(text.len());
    let mut comments = String::with_capacity(text.len());
    let mut next_i = 0usize;
    let mut at_line_start = true;

    for (i, &ch) in chars.iter().enumerate() {
        if i < next_i {
            continue;
        }
        if ch == '\n' {
            code.push('\n');
            comments.push('\n');
            at_line_start = true;
            continue;
        }
        let Some(rest) = chars.get(i..) else {
            continue;
        };
        if !is_python && ch == '/' && rest.get(1) == Some(&'/') {
            next_i = i + scan_line_comment(rest, &mut code, &mut comments);
            at_line_start = false;
            continue;
        }
        if !is_python && ch == '/' && rest.get(1) == Some(&'*') {
            next_i = i + scan_block_comment(rest, &mut code, &mut comments);
            at_line_start = false;
            continue;
        }
        if let Some((open_len, hashes)) = match_rust_raw_string_start(&chars, i, is_rust) {
            next_i = i + scan_rust_raw_string(rest, open_len, hashes, &mut code, &mut comments);
            at_line_start = false;
            continue;
        }
        if ch == '#' && is_hash_comment(&chars, i, at_line_start, is_rust) {
            next_i = i + scan_line_comment(rest, &mut code, &mut comments);
            at_line_start = false;
            continue;
        }
        if (ch == '"' || (!is_rust && ch == '\'')) && rest.starts_with(&[ch, ch, ch]) {
            next_i = i + scan_quoted_string(rest, ch, true, false, &mut code, &mut comments);
            at_line_start = false;
            continue;
        }
        if (ch == '"' || (ch == '`' && lang == MaskLang::Generic))
            && !(ch == '"' && is_orphan_closing_double_quote(&chars, i, at_line_start))
        {
            next_i = i + scan_quoted_string(rest, ch, false, false, &mut code, &mut comments);
            at_line_start = false;
            continue;
        }
        if ch == '\'' {
            if is_rust {
                if let Some(char_lit_len) = match_rust_char_literal(&chars, i) {
                    for _ in 0..char_lit_len {
                        push_masked_char(' ', &mut code, &mut comments);
                    }
                    next_i = i + char_lit_len;
                    at_line_start = false;
                    continue;
                }
            } else {
                next_i = i + scan_quoted_string(rest, '\'', false, true, &mut code, &mut comments);
                at_line_start = false;
                continue;
            }
        }
        code.push(ch);
        comments.push(' ');
        if !matches!(ch, ' ' | '\t' | '\r') {
            at_line_start = false;
        }
    }

    MaskedText { code, comments }
}

fn is_test_path(norm_path: &str) -> bool {
    if is_doc_or_non_code_path(norm_path) {
        return false;
    }
    let mut parts = norm_path.split('/');
    let file_name = parts.next_back().unwrap_or("");
    let has_test_dir = parts.any(|seg| seg == "tests" || seg == "test");
    has_test_dir
        || file_name == "tests.rs"
        || file_name.starts_with("test_")
        || file_name.contains("_test.")
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
}

fn diff_lines(prev: &str, new: &str) -> (Vec<String>, Vec<String>) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_agent_editing_pipeline() {
        let engine = PolicyEngine::default();
        let eval = engine.evaluate_patch(true, &[".sumex/pipeline.ts".into()], "", &[]);
        assert_eq!(eval.risk_level, RiskLevel::High);
        assert_eq!(eval.decision, PolicyDecision::HumanReviewRequired);
        assert!(
            eval.violations
                .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string())
        );
    }

    #[test]
    fn flags_removed_assertion() {
        let engine = PolicyEngine::default();
        let diff = "-    assert_eq!(a, b);\n+    let _ = (a, b);\n";
        let eval = engine.evaluate_patch(true, &["src/lib.rs".into()], diff, &[]);
        assert!(
            eval.violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );
    }

    #[test]
    fn tdd_gate_flags_src_change_without_tests() {
        let engine = PolicyEngine {
            require_tests_on_src_change: true,
            ..Default::default()
        };
        let diff = "+pub fn new_feature() -> u32 { 42 }\n";
        let eval = engine.evaluate_patch(true, &["crates/sumex-core/src/dag.rs".into()], diff, &[]);
        assert!(
            eval.violations
                .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string())
        );
        assert_eq!(eval.decision, PolicyDecision::HumanReviewRequired);
    }

    #[test]
    fn tdd_gate_allows_src_change_with_test_added() {
        let engine = PolicyEngine {
            require_tests_on_src_change: true,
            ..Default::default()
        };
        let diff = "+pub fn new_feature() -> u32 { 42 }\n+#[test]\n+fn tests_new_feature() { assert_eq!(new_feature(), 42); }\n";
        let eval = engine.evaluate_patch(true, &["crates/sumex-core/src/dag.rs".into()], diff, &[]);
        assert!(
            !eval
                .violations
                .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string())
        );
        assert_eq!(eval.decision, PolicyDecision::AutoMerge);
    }

    #[test]
    fn blocks_leaked_secret() {
        let engine = PolicyEngine::default();
        let fake_key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let diff = format!("+const KEY = \"{fake_key}\";\n");
        let eval = engine.evaluate_patch(true, &["src/config.ts".into()], &diff, &[]);
        assert_eq!(eval.decision, PolicyDecision::Block);
        assert!(eval.violations.contains(&"SECRET_LEAK_AWS_KEY".to_string()));
    }

    #[test]
    fn audit_log_chain_verifies_and_slsa_builds() {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = format!(
            "sumex_test_audit_{}_{}_{}.jsonl",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        );
        let tmp = std::env::temp_dir().join(unique);
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(AuditLog::verify_chain_at(&tmp).unwrap(), (true, 0));
        let mut log = AuditLog::open(&tmp).unwrap();
        assert_eq!(log.path(), tmp.as_path());
        let actor = AuditActor {
            kind: "AGENT".into(),
            identity: "claude-code".into(),
            model_name: Some("claude-sonnet-4".into()),
            model_version: None,
            session_id: Some("sess_1".into()),
            origin_ref: Some("issue#42".into()),
        };
        let slsa = build_slsa_provenance(&SlsaProvenanceInput {
            run_id: "run_1",
            repo_id: "sumex",
            base_commit: "HEAD",
            virtual_tree_hash: "sha256:abcd",
            runner_backend: "firecracker_snapshot",
            actor: &actor,
            step_log_hashes: &[("check".into(), "sha256:1234".into())],
            finished_on_unix_ms: 1700000000000,
        });
        assert_eq!(slsa.predicate_type, "https://slsa.dev/provenance/v1");

        let e1 = log
            .append(AuditRecord {
                timestamp_unix_ms: 1700000000000,
                actor: actor.clone(),
                run_id: "run_1".into(),
                repo_id: "sumex".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:abcd".into(),
                run_state: "PASSED".into(),
                policy_decision: "AUTO_MERGE".into(),
                risk_level: "LOW".into(),
                provenance_cas_hash: "sha256:prov1".into(),
            })
            .unwrap();
        let e2 = log
            .append(AuditRecord {
                timestamp_unix_ms: 1700000001000,
                actor,
                run_id: "run_2".into(),
                repo_id: "sumex".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:efgh".into(),
                run_state: "PASSED".into(),
                policy_decision: "AUTO_MERGE".into(),
                risk_level: "LOW".into(),
                provenance_cas_hash: "sha256:prov2".into(),
            })
            .unwrap();

        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        assert!(e1.entry_hash.starts_with("sha256:"));
        assert_eq!(e1.entry_hash.len(), 71);
        assert_ne!(e1.entry_hash, e2.entry_hash);

        let (valid, count) = log.verify_chain().unwrap();
        assert!(valid);
        assert_eq!(count, 2);
        assert_eq!(AuditLog::verify_chain_at(&tmp).unwrap(), (true, 2));

        // Tampering with stored audit log breaks hash chain verification
        let raw = std::fs::read_to_string(&tmp).unwrap();
        std::fs::write(&tmp, raw.replacen("run_1", "run_X", 1)).unwrap();
        let (tampered_valid, tampered_count) = log.verify_chain().unwrap();
        assert!(!tampered_valid);
        assert_eq!(tampered_count, 0);
        assert_eq!(AuditLog::verify_chain_at(&tmp).unwrap(), (false, 0));
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn policy_toggles_and_precedence_rules_work() {
        let fake_key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let leak_diff = format!("+const KEY = \"{fake_key}\";\n");

        let no_secret_engine = PolicyEngine {
            block_secrets: false,
            ..Default::default()
        };
        let eval_no_secret =
            no_secret_engine.evaluate_patch(true, &["src/config.ts".into()], &leak_diff, &[]);
        assert_eq!(eval_no_secret.decision, PolicyDecision::AutoMerge);
        assert!(eval_no_secret.violations.is_empty());

        let no_reward_engine = PolicyEngine {
            detect_reward_hacking: false,
            ..Default::default()
        };
        let eval_no_reward = no_reward_engine.evaluate_patch(
            true,
            &["src/lib.rs".into()],
            "-    assert_eq!(a, b);\n+    let _ = (a, b);\n",
            &[],
        );
        assert_eq!(eval_no_reward.decision, PolicyDecision::AutoMerge);
        assert!(eval_no_reward.violations.is_empty());

        // Block must take precedence over HumanReviewRequired (assert removal, lint suppression, TDD)
        let strict_engine = PolicyEngine {
            require_tests_on_src_change: true,
            ..Default::default()
        };
        let combined_diff =
            format!("+const KEY = \"{fake_key}\";\n+#[allow(dead_code)]\n-    assert!(ok);\n");
        let eval_combined =
            strict_engine.evaluate_patch(true, &["src/lib.rs".into()], &combined_diff, &[]);
        assert_eq!(eval_combined.decision, PolicyDecision::Block);
        assert_eq!(eval_combined.risk_level, RiskLevel::High);

        // Lint suppression alone elevates Low -> Medium and AutoMerge -> HumanReviewRequired
        let eval_suppress =
            strict_engine.evaluate_patch(true, &["main.rs".into()], "+#[allow(dead_code)]\n", &[]);
        assert!(
            eval_suppress
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );
        assert_eq!(eval_suppress.risk_level, RiskLevel::Medium);
        assert_eq!(eval_suppress.decision, PolicyDecision::HumanReviewRequired);

        // TDD gate preserves High risk when assertion removed without tests
        let eval_tdd_high = strict_engine.evaluate_patch(
            true,
            &["src/lib.rs".into()],
            "-    assert!(x);\n+    let _ = x;\n",
            &[],
        );
        assert_eq!(eval_tdd_high.risk_level, RiskLevel::High);
        assert!(
            eval_tdd_high
                .violations
                .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string())
        );
    }

    #[test]
    fn tdd_gate_edge_cases_and_blast_radius_scoring() {
        let tdd_engine = PolicyEngine {
            require_tests_on_src_change: true,
            ..Default::default()
        };

        // Empty diff never triggers MISSING_TESTS_FOR_CODE_CHANGE
        let empty_eval = tdd_engine.evaluate_patch(true, &["src/lib.rs".into()], "", &[]);
        assert_eq!(empty_eval.decision, PolicyDecision::AutoMerge);

        // Non-src file (neither `/src/` nor `src/`) does not trigger TDD gate
        let root_eval =
            tdd_engine.evaluate_patch(true, &["main.rs".into()], "+fn helper() {}\n", &[]);
        assert_eq!(root_eval.decision, PolicyDecision::AutoMerge);

        // `.spec.ts` satisfies test requirement even without "test" in filename
        let spec_eval = tdd_engine.evaluate_patch(
            true,
            &["src/app.ts".into(), "src/app.spec.ts".into()],
            "+export const x = 1;\n",
            &[],
        );
        assert_eq!(spec_eval.decision, PolicyDecision::AutoMerge);

        // 1 sensitive path -> exact score = 1/20 (0.05) + 0.25 = 0.30
        let one_sensitive = tdd_engine.evaluate_patch(true, &["auth/login.rs".into()], "", &[]);
        assert!((one_sensitive.blast_radius_score - 0.3).abs() < 1e-6);
        assert_eq!(one_sensitive.risk_level, RiskLevel::Low);
        assert_eq!(one_sensitive.decision, PolicyDecision::AutoMerge);

        // 2 sensitive paths -> 2/20 (0.10) + 0.40 = 0.50 -> escalates to Medium / HumanReviewRequired
        let two_sensitive = tdd_engine.evaluate_patch(
            true,
            &["auth/login.rs".into(), "security/keys.rs".into()],
            "",
            &[],
        );
        assert!((two_sensitive.blast_radius_score - 0.5).abs() < 1e-6);
        assert_eq!(two_sensitive.risk_level, RiskLevel::Medium);
        assert_eq!(two_sensitive.decision, PolicyDecision::HumanReviewRequired);
    }

    #[test]
    fn extra_files_upsert_blocks_all_secret_patterns_with_empty_diff() {
        let engine = PolicyEngine::default();
        let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let gh = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let pem = format!("-----BEGIN {}PRIVATE KEY-----", "RSA ");
        let api = format!("{}{}", "sk-", "1234567890abcdefghij1234");

        for (secret, expected_code) in [
            (aws, "SECRET_LEAK_AWS_KEY"),
            (gh, "SECRET_LEAK_GITHUB_TOKEN"),
            (pem, "SECRET_LEAK_PRIVATE_KEY"),
            (api, "SECRET_LEAK_API_KEY"),
        ] {
            let delta = PolicyFileDelta::upsert(
                "src/cfg.rs",
                format!("pub const VAL: &str = \"{secret}\";\n"),
            );
            let eval = engine.evaluate_patch(true, &[], "", &[delta]);
            assert_eq!(eval.decision, PolicyDecision::Block, "for {expected_code}");
            assert_eq!(eval.risk_level, RiskLevel::High);
            assert!(
                eval.violations.contains(&expected_code.to_string()),
                "expected {expected_code}, got {:?}",
                eval.violations
            );
        }

        // Deleting a file whose old content had a secret must NOT trigger a secret leak block
        let del_secret = PolicyFileDelta::delete(
            "src/old_cfg.rs",
            format!(
                "pub const OLD: &str = \"{}{}\";\n",
                "AKIA", "IOSFODNN7EXAMPLE"
            ),
        );
        let eval_del = engine.evaluate_patch(true, &[], "", &[del_secret]);
        assert_eq!(eval_del.decision, PolicyDecision::AutoMerge);
        assert!(eval_del.violations.is_empty());

        // Deduplicate violation codes when both unified_diff and extra_files trigger the same rule
        let dup_secret = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let eval_dup = engine.evaluate_patch(
            true,
            &["src/a.rs".into()],
            &format!("+const A: &str = \"{dup_secret}\";\n"),
            &[PolicyFileDelta::upsert(
                "src/b.rs",
                format!("const B: &str = \"{dup_secret}\";\n"),
            )],
        );
        assert_eq!(
            eval_dup
                .violations
                .iter()
                .filter(|v| v.as_str() == "SECRET_LEAK_AWS_KEY")
                .count(),
            1
        );
    }

    #[test]
    fn extra_files_enforces_trust_separation_blast_radius_and_test_integrity() {
        let engine = PolicyEngine::default();

        // `./.sumex/pipeline.ts` and `.sumex//pipeline.ts` in extra_files with empty touched_paths & diff
        for variant in [
            "./.sumex/pipeline.ts",
            ".sumex//pipeline.ts",
            r".sumex\pipeline.ts",
        ] {
            let eval = engine.evaluate_patch(
                true,
                &[],
                "",
                &[PolicyFileDelta::upsert(variant, b"export default {};\n")],
            );
            assert_eq!(eval.risk_level, RiskLevel::High, "variant {variant}");
            assert_eq!(eval.decision, PolicyDecision::HumanReviewRequired);
            assert!(
                eval.violations
                    .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string())
            );
        }

        // Duplicate touched_paths + extra_files path must not double-count Blast Radius
        let eval_blast = engine.evaluate_patch(
            false,
            &["auth/login.rs".into()],
            "",
            &[
                PolicyFileDelta::upsert("./auth/login.rs", b"pub fn a() {}\n"),
                PolicyFileDelta::upsert("security//keys.rs", b"pub fn b() {}\n"),
            ],
        );
        assert!((eval_blast.blast_radius_score - 0.5).abs() < 1e-6);
        assert_eq!(eval_blast.risk_level, RiskLevel::Medium);
        assert_eq!(eval_blast.decision, PolicyDecision::HumanReviewRequired);

        // Upsert adding lint suppression in extra_files
        let eval_suppress = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert(
                "src/lib.rs",
                b"#[allow(unused)]\npub fn ok() {}\n",
            )],
        );
        assert!(
            eval_suppress
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );
        assert_eq!(eval_suppress.risk_level, RiskLevel::Medium);
        assert_eq!(eval_suppress.decision, PolicyDecision::HumanReviewRequired);

        // Pre-existing suppression and assertion untouched across Upsert must NOT false-positive
        let eval_unchanged_suppress = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert(
                "src/lib.rs",
                b"#[allow(unused)]\npub fn ok() -> u32 { 2 }\n#[test]\nfn keep() { assert_eq!(ok(), 2); }\n",
            )
            .with_previous_content(Some(
                b"#[allow(unused)]\npub fn ok() -> u32 { 1 }\n#[test]\nfn keep() { assert_eq!(ok(), 2); }\n".to_vec(),
            ))],
        );
        assert!(eval_unchanged_suppress.violations.is_empty());
        assert_eq!(eval_unchanged_suppress.decision, PolicyDecision::AutoMerge);

        // Overwriting existing file via Upsert and dropping an assertion triggers TEST_ASSERTIONS_REMOVED
        let eval_overwrite_drop =
            engine.evaluate_patch(
                true,
                &[],
                "",
                &[PolicyFileDelta::upsert("src/lib.rs", b"pub fn ok() {}\n")
                    .with_previous_content(Some(
                        b"pub fn ok() {}\n#[test]\nfn it_works() { assert_eq!(1, 1); }\n".to_vec(),
                    ))],
            );
        assert!(
            eval_overwrite_drop
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );
        assert_eq!(eval_overwrite_drop.risk_level, RiskLevel::High);
        assert_eq!(
            eval_overwrite_drop.decision,
            PolicyDecision::HumanReviewRequired
        );

        // Deleting a file with assertions (via content or previous_content) or deleting a test file path
        let eval_del_with_content = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::delete(
                "src/lib.rs",
                b"#[test]\nfn t() { assert!(true); }\n",
            )],
        );
        assert!(
            eval_del_with_content
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        let eval_del_with_preimage = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::delete("src/lib.rs", b"")
                .with_previous_content(Some(b"assert_eq!(1, 1);\n".to_vec()))],
        );
        assert!(
            eval_del_with_preimage
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        for test_path in [
            "tests/integration.rs",
            "crates/core/tests/unit.rs",
            "py/test_auth.py",
            "web/app.spec.ts",
            "web/app.test.ts",
            "src/lib_test.rs",
            "pkg/srv_test.go",
        ] {
            let eval_del_test_path =
                engine.evaluate_patch(true, &[], "", &[PolicyFileDelta::delete(test_path, b"")]);
            assert!(
                eval_del_test_path
                    .violations
                    .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
                "expected TEST_ASSERTIONS_REMOVED for {test_path}"
            );
        }

        let eval_del_non_test = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::delete("docs/old.md", b"")],
        );
        assert!(eval_del_non_test.violations.is_empty());
    }

    #[test]
    fn diff_lines_tracks_exact_line_multiplicities() {
        let (added, removed) = diff_lines("x\ny\n", "x\nx\nx\n");
        assert_eq!(added, vec!["x".to_string(), "x".to_string()]);
        assert_eq!(removed, vec!["y".to_string()]);

        let (added2, removed2) = diff_lines("x\nx\nx\n", "x\nz\n");
        assert_eq!(added2, vec!["z".to_string()]);
        assert_eq!(removed2, vec!["x".to_string(), "x".to_string()]);

        // Diff file headers (`--- a/...` / `+++ b/...`) must not be scanned as removed/added lines
        let engine = PolicyEngine::default();
        let fake_key_name = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let header_diff = format!(
            "--- a/src/expect(old).rs\n+++ b/src/{fake_key_name}.rs\n@@ -1 +1 @@\n-let x = 1;\n+let x = 2;\n"
        );
        let header_eval = engine.evaluate_patch(true, &["src/a.rs".into()], &header_diff, &[]);
        assert!(header_eval.violations.is_empty());
        assert_eq!(header_eval.decision, PolicyDecision::AutoMerge);
    }

    #[test]
    fn extra_files_enforces_tdd_gate_with_empty_diff() {
        let tdd_engine = PolicyEngine {
            require_tests_on_src_change: true,
            ..Default::default()
        };

        // Upserting prod code without tests in extra_files triggers MISSING_TESTS_FOR_CODE_CHANGE
        let eval_missing = tdd_engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert(
                "crates/core/src/dag.rs",
                b"pub fn added() -> u32 { 1 }\n",
            )],
        );
        assert!(
            eval_missing
                .violations
                .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string())
        );
        assert_eq!(eval_missing.decision, PolicyDecision::HumanReviewRequired);

        // Pre-existing #[test] in previous_content must NOT satisfy TDD gate when adding new untested fn
        let eval_stale_test = tdd_engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert(
                "crates/core/src/dag.rs",
                b"pub fn added() -> u32 { 1 }\n#[test]\nfn existing() { assert_eq!(1, 1); }\n",
            )
            .with_previous_content(Some(
                b"#[test]\nfn existing() { assert_eq!(1, 1); }\n".to_vec(),
            ))],
        );
        assert!(
            eval_stale_test
                .violations
                .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string())
        );

        // Adding a new inline #[test] in extra_files satisfies TDD gate
        let eval_with_inline = tdd_engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert(
                "crates/core/src/dag.rs",
                b"pub fn added() -> u32 { 1 }\n#[test]\nfn new_t() { assert_eq!(added(), 1); }\n",
            )
            .with_previous_content(Some(b"".to_vec()))],
        );
        assert!(eval_with_inline.violations.is_empty());
        assert_eq!(eval_with_inline.decision, PolicyDecision::AutoMerge);

        // Deleting a test file alongside editing prod src must NOT satisfy TDD gate
        let eval_del_test = tdd_engine.evaluate_patch(
            true,
            &[],
            "",
            &[
                PolicyFileDelta::upsert("crates/core/src/dag.rs", b"pub fn x() {}\n"),
                PolicyFileDelta::delete("tests/dag_test.rs", b""),
            ],
        );
        assert!(
            eval_del_test
                .violations
                .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string())
        );
        assert!(
            eval_del_test
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );
    }

    #[test]
    fn closes_path_normalization_sensitive_prefix_and_diff_parsing_bypasses() {
        let engine = PolicyEngine::default();

        // 1. Component-wise path normalization: `.//./.sumex/pipeline.ts` and `foo/../.sumex/pipeline.ts`
        for sneaky_path in [
            ".//./.sumex/pipeline.ts",
            "foo/../.sumex/pipeline.ts",
            ".sumex/sub/../pipeline.ts",
            "/./.sumex//pipeline.ts",
        ] {
            let eval = engine.evaluate_patch(true, &[sneaky_path.into()], "", &[]);
            assert!(
                eval.violations
                    .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string()),
                "expected PIPELINE_MODIFIED_BY_AGENT for {sneaky_path}, got {:?}",
                eval.violations
            );
            assert_eq!(eval.decision, PolicyDecision::HumanReviewRequired);
        }

        // 2. Sensitive prefix matching: root + nested Cargo.toml without false positives
        let nested_cargo = engine.evaluate_patch(
            false,
            &[
                "crates/sumex-policy/Cargo.toml".into(),
                "crates/sumex-core/Cargo.toml".into(),
            ],
            "",
            &[],
        );
        // 2 paths (0.10) + 2 sensitive hits capped at 0.40 = 0.50
        assert!(
            (nested_cargo.blast_radius_score - 0.5).abs() < 1e-6,
            "expected 0.5, got {}",
            nested_cargo.blast_radius_score
        );

        let false_pos = engine.evaluate_patch(
            false,
            &[
                "Cargo.toml.bak".into(),
                "crates/foo/MyCargo.toml".into(),
                "docs/auth".into(),
                "auth_backup/login.rs".into(),
            ],
            "",
            &[],
        );
        // 4 paths (0.20) + 0 sensitive hits = 0.20 (`docs/auth` must not match `auth/`)
        assert!(
            (false_pos.blast_radius_score - 0.2).abs() < 1e-6,
            "expected 0.2, got {}",
            false_pos.blast_radius_score
        );

        // Directory prefix without trailing slash (`"auth"`) still matches `"auth/login.rs"`
        let dir_no_slash = PolicyEngine {
            sensitive_path_prefixes: vec!["auth".into()],
            ..Default::default()
        };
        let eval_dir_no_slash =
            dir_no_slash.evaluate_patch(false, &["auth/login.rs".into()], "", &[]);
        assert!((eval_dir_no_slash.blast_radius_score - 0.3).abs() < 1e-6);

        // 3. C-quoted diff path + arbitrary `-p1` prefixes + copy to + timestamp
        let diff_cquote = concat!(
            "diff --git \"i/.sumex/pipeline.ts\" \"w/.sumex/pipeline.ts\"\n",
            "--- \"i/.sumex/pipeline.ts\"\t2026-01-01 00:00:00 +0000\n",
            "+++ \"w/.sumex/pipeline.ts\"\t2026-01-01 00:00:01 +0000\n",
            "@@ -1 +1 @@\n",
            "-export default {};\n",
            "+export default { v: 2 };\n",
        );
        let eval_cquote = engine.evaluate_patch(true, &[], diff_cquote, &[]);
        assert!(
            eval_cquote
                .violations
                .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string()),
            "expected PIPELINE_MODIFIED_BY_AGENT, got {:?}",
            eval_cquote.violations
        );

        let diff_copy = concat!(
            "diff --git c/src/template.ts w/.sumex/pipeline.ts\n",
            "similarity index 100%\n",
            "copy from src/template.ts\n",
            "copy to .sumex/pipeline.ts\n",
        );
        let eval_copy = engine.evaluate_patch(true, &[], diff_copy, &[]);
        assert!(
            eval_copy
                .violations
                .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string()),
            "expected PIPELINE_MODIFIED_BY_AGENT for copy to, got {:?}",
            eval_copy.violations
        );

        // 4. Added lines starting with `++ ` inside a `@@` hunk (`+++ AKIA...` / `+++ /* eslint-disable */`)
        //    and removed lines starting with `-- ` inside a hunk (`--- assert!(...)`) MUST be scanned.
        let fake_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let diff_plus_plus = format!(
            "--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,1 +1,3 @@\n fn ok() {{}}\n+++ {fake_aws}\n+++ /* eslint-disable */\n"
        );
        let eval_pp = engine.evaluate_patch(true, &["src/a.rs".into()], &diff_plus_plus, &[]);
        assert_eq!(eval_pp.decision, PolicyDecision::Block);
        assert!(
            eval_pp
                .violations
                .contains(&"SECRET_LEAK_AWS_KEY".to_string())
        );
        assert!(
            eval_pp
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );

        let diff_minus_minus = concat!(
            "--- a/src/a.sql\n",
            "+++ b/src/a.sql\n",
            "@@ -1,2 +1,1 @@\n",
            " SELECT 1;\n",
            "--- assert!(ok);\n",
        );
        let eval_mm = engine.evaluate_patch(true, &["src/a.sql".into()], diff_minus_minus, &[]);
        assert!(
            eval_mm
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "expected TEST_ASSERTIONS_REMOVED for `--- assert!`, got {:?}",
            eval_mm.violations
        );

        // 5. Diff deletion of test file via `+++ /dev/null` and 0-byte `deleted file mode`,
        //    plus post-hunk `+++ AKIA...`, CRLF, multi-hunk, and truncated hunk recovery.
        let diff_del_dev_null = concat!(
            "--- a/tests/empty_helper.rs\n",
            "+++ /dev/null\n",
            "@@ -1 +0,0 @@\n",
            "-pub fn helper() {}\n",
        );
        let eval_del_null = engine.evaluate_patch(true, &[], diff_del_dev_null, &[]);
        assert!(
            eval_del_null
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        let diff_del_zero = concat!(
            "diff --git a/tests/zero_byte.rs b/tests/zero_byte.rs\n",
            "deleted file mode 100644\n",
            "index e69de29..0000000\n",
        );
        let eval_del_zero = engine.evaluate_patch(true, &[], diff_del_zero, &[]);
        assert!(
            eval_del_zero
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        let diff_edge_policy = format!(
            concat!(
                "+++ b/src/pre_hunk_only.rs\r\n",
                "diff --git custom1/my file.rs custom2/my file.rs\r\n",
                "--- custom1/my file.rs\r\n",
                "+++ custom2/my file.rs\r\n",
                "@@ -1,2 +1,1 @@\r\n",
                "-let x = 1;\r\n",
                "\r\n",
                "\\ No newline at end of file\r\n",
                "@@ -5,1 +5,2 @@\r\n",
                " ctx\r\n",
                "+let y = 2;\r\n",
                "+++ {fake_aws}\r\n",
                "@@ -1,5 +1,5 @@\r\n",
                "+line\r\n",
                "@@ -0,0 +0,0 @@\r\n",
                "--- a/after_zero.rs\r\n",
                "+++ b/after_zero.rs\r\n",
                "@@ -1,5 +1,5 @@\r\n",
                "+line\r\n",
                "diff --git \"a/.sumex/pipe\\\"line.ts\" b/renamed.ts\r\n",
                "rename from .sumex/pipe\"line.ts\r\n",
                "rename from .\r\n",
                "rename to renamed.ts\r\n",
                "--- a/\r\n",
                "+++ b/.\r\n",
                "+++ Cargo.toml\r\n",
            ),
            fake_aws = fake_aws
        );
        let eval_edge_policy = engine.evaluate_patch(true, &[], &diff_edge_policy, &[]);
        assert_eq!(eval_edge_policy.decision, PolicyDecision::Block);
        assert!(
            eval_edge_policy
                .violations
                .contains(&"SECRET_LEAK_AWS_KEY".to_string())
        );
        assert!(
            eval_edge_policy
                .violations
                .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string())
        );

        // Empty normalized paths from `rename from .`, `rename to .`, and `+++ b/.` must not inflate blast radius
        let empty_norm_diff = "+++ b/.\nrename from .\nrename to .\n";
        let eval_empty_norm = engine.evaluate_patch(false, &[], empty_norm_diff, &[]);
        assert_eq!(eval_empty_norm.blast_radius_score, 0.0);

        // Kill mutants on `+++` header detection (`expect_plus_plus_plus || !seen_any_hunk`),
        // `new_rem > 0`, blank context line `line.is_empty()`, and hunk flush at `old_rem == 0 && new_rem == 0`
        let eval_plus_only = engine.evaluate_patch(true, &[], "+++ b/.sumex/pipeline.ts\n", &[]);
        assert!(
            eval_plus_only
                .violations
                .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string())
        );

        let eval_devnull_after_hunk = engine.evaluate_patch(
            true,
            &[],
            concat!(
                "--- a/a.rs\n",
                "+++ b/a.rs\n",
                "@@ -1 +1 @@\n",
                "-x\n",
                "+y\n",
                "--- /dev/null\n",
                "+++ b/.sumex/pipeline.ts\n",
            ),
            &[],
        );
        assert!(
            eval_devnull_after_hunk
                .violations
                .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string())
        );

        let eval_new_rem_flush = engine.evaluate_patch(
            true,
            &[],
            concat!(
                "--- a/f.rs\n",
                "+++ b/f.rs\n",
                "@@ -0,0 +1,1 @@\n",
                "+assert!(c);\n",
                "-assert!(b);\n",
            ),
            &[],
        );
        assert!(
            eval_new_rem_flush
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        let eval_blank_ctx = engine.evaluate_patch(
            false,
            &[],
            concat!(
                "--- a/a.rs\n",
                "+++ b/a.rs\n",
                "@@ -1,2 +1,2 @@\n",
                "-let a = 1;\n",
                "\n",
                "+let a = 2;\n",
                "--- a/after_blank.rs\n",
                "+++ b/after_blank.rs\n",
            ),
            &[],
        );
        assert!(
            (eval_blank_ctx.blast_radius_score - 0.1).abs() < 1e-6,
            "got {}",
            eval_blank_ctx.blast_radius_score
        );

        // `+++ b/file` after a hunk without `---` is scanned as added text; `@@ -0,0 +0,0 @@` exits immediately
        let zero_hunk_diff = concat!(
            "--- a/a.rs\n",
            "+++ b/a.rs\n",
            "@@ -1 +1 @@\n",
            "-let x = 1;\n",
            "+let x = 2;\n",
            "@@ -0,0 +0,0 @@\n",
            "+++ b/not_a_header.rs\n",
        );
        let eval_zero_hunk = engine.evaluate_patch(true, &[], zero_hunk_diff, &[]);
        assert!((eval_zero_hunk.blast_radius_score - 0.05).abs() < 1e-6);

        // `||` inside `in_hunk` flush check (`old_rem == 0 && new_rem == 0`) must not split multi-line refactor
        let multiline_asymmetric_hunk = concat!(
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1,1 +1,3 @@\n",
            "-    assert!(a);\n",
            "+    assert!(\n",
            "+        a && b\n",
            "+    );\n",
        );
        let eval_asym = engine.evaluate_patch(true, &[], multiline_asymmetric_hunk, &[]);
        assert!(eval_asym.violations.is_empty());

        // Direct checks for C-quoting, diff --git, sensitive prefix, and hunk header helpers
        assert!(matches_sensitive_prefix("Cargo.toml", "Cargo.toml"));
        assert!(!matches_sensitive_prefix("src/lib.rs", ""));
        assert!(!matches_sensitive_prefix("src/lib.rs", "/"));
        use sumex_diff::parse_c_quoted_token;
        assert_eq!(
            parse_c_quoted_token(r#""" tail"#),
            Some(("".to_string(), " tail"))
        );
        assert_eq!(
            parse_c_quoted_token(r#""a\a\b\f\n\r\t\v\\\"\7\303\251\q" tail"#),
            Some(("a\x07\x08\x0c\n\r\t\x0b\\\"\x07éq".to_string(), " tail"))
        );
        assert_eq!(parse_c_quoted_token(r#""\400""#), None);
        assert_eq!(parse_c_quoted_token("plain"), None);
        assert_eq!(parse_c_quoted_token("\"unterminated"), None);
        assert_eq!(parse_c_quoted_token("\"trailing\\"), None);
        assert_eq!(
            parse_diff_git_paths(r#"a/left.rs "b/right space.rs""#),
            vec!["left.rs".to_string(), "right space.rs".to_string()]
        );
        assert_eq!(
            parse_diff_git_paths(r#"a/my "q" f.rs "b/.sumex/pipeline.ts""#),
            vec![
                "my \"q\" f.rs".to_string(),
                ".sumex/pipeline.ts".to_string()
            ]
        );
        assert_eq!(
            parse_diff_git_paths("a/old name.rs b/new name.rs"),
            vec!["old name.rs".to_string(), "new name.rs".to_string()]
        );
        assert_eq!(parse_hunk_header("@@ -0,0 +0,0 @@"), Some((0, 0)));
        assert_eq!(parse_hunk_header("@@ -bad +1 @@"), None);
        assert_eq!(parse_hunk_header("@@ -1 +1 extra @@"), None);
    }

    #[test]
    fn issue_105_multiline_assertion_refactor_allowed_while_net_removal_and_suppressions_caught() {
        let engine = PolicyEngine::default();

        // 1. Issue #105: refactoring single-line `assert!` into stricter multi-line `assert!` in same hunk
        let refactor_diff = concat!(
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,1 +10,4 @@\n",
            "-    assert!(res.is_ok());\n",
            "+    assert!(\n",
            "+        res.is_ok() && res.unwrap().valid,\n",
            "+        \"expected valid\"\n",
            "+    );\n",
        );
        let eval_refactor = engine.evaluate_patch(true, &[], refactor_diff, &[]);
        assert!(
            !eval_refactor
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "Issue #105 regression: got {:?}",
            eval_refactor.violations
        );
        assert_eq!(eval_refactor.decision, PolicyDecision::AutoMerge);

        // Same refactor via `extra_files` Upsert with `previous_content`
        let eval_extra_refactor = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert(
                "src/lib.rs",
                b"assert!(\n    ok && strong,\n    \"msg\"\n);\n",
            )
            .with_previous_content(Some(b"assert!(ok);\n".to_vec()))],
        );
        assert!(eval_extra_refactor.violations.is_empty());
        assert_eq!(eval_extra_refactor.decision, PolicyDecision::AutoMerge);

        // 2. Net removal within a hunk (2 assertions on 1 line replaced by 1) MUST still trigger
        let net_drop_same_hunk = concat!(
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1,1 +1,1 @@\n",
            "-    assert!(a); assert!(b);\n",
            "+    assert!(a);\n",
        );
        let eval_net_drop = engine.evaluate_patch(true, &[], net_drop_same_hunk, &[]);
        assert!(
            eval_net_drop
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // Removing an assertion in Hunk 1 while adding one in Hunk 2 MUST still trigger
        let cross_hunk_cheat = concat!(
            "--- a/src/a.rs\n",
            "+++ b/src/a.rs\n",
            "@@ -1,1 +1,1 @@\n",
            "-    assert_eq!(x, 1);\n",
            "+    let _ = x;\n",
            "@@ -20,1 +20,1 @@\n",
            "-    let _ = y;\n",
            "+    assert!(true);\n",
        );
        let eval_cross_hunk = engine.evaluate_patch(true, &[], cross_hunk_cheat, &[]);
        assert!(
            eval_cross_hunk
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 3. Removing `#[tokio::test]` triggers TEST_ASSERTIONS_REMOVED
        let tokio_drop = "-#[tokio::test]\n-async fn it_runs() {}\n";
        let eval_tokio = engine.evaluate_patch(true, &["tests/async.rs".into()], tokio_drop, &[]);
        assert!(
            eval_tokio
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 4. Deleting a NON-empty test file without assert lines MUST trigger TEST_ASSERTIONS_REMOVED
        let eval_del_nonempty_test = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::delete(
                "tests/helper_only.rs",
                b"// test fixture helper only\npub fn setup() {}\n",
            )],
        );
        assert!(
            eval_del_nonempty_test
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 5. Expanded suppressions: #![allow], #[ignore = "..."], spaced `# [ allow ( ... ) ]`, @ts-nocheck, @ts-expect-error
        for sup_line in [
            "+#![allow(warnings)]\n",
            "+#[ignore = \"flaky\"]\n",
            "+# [ allow ( dead_code ) ]\n",
            "+# [ ignore = \"later\" ]\n",
            "+// @ts-nocheck\n",
            "+// @ts-expect-error\n",
        ] {
            let eval_sup = engine.evaluate_patch(true, &["src/lib.rs".into()], sup_line, &[]);
            assert!(
                eval_sup
                    .violations
                    .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
                "expected suppression violation for {sup_line:?}, got {:?}",
                eval_sup.violations
            );
        }

        // Reformatting an existing suppression attribute across lines MUST NOT false-positive
        let reformat_sup = concat!(
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1,1 +1,3 @@\n",
            "-#[allow(dead_code)]\n",
            "+#[allow(\n",
            "+    dead_code\n",
            "+)]\n",
        );
        let eval_reformat_sup = engine.evaluate_patch(true, &[], reformat_sup, &[]);
        assert!(
            !eval_reformat_sup
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
            "unexpected suppression false positive: {:?}",
            eval_reformat_sup.violations
        );
    }

    #[test]
    fn is_test_path_and_expanded_credential_patterns_work() {
        // 1. `src/attestation.rs` and `docs/latest.md` must NOT be treated as test files
        let tdd_engine = PolicyEngine {
            require_tests_on_src_change: true,
            ..Default::default()
        };
        let eval_attest = tdd_engine.evaluate_patch(
            true,
            &["src/attestation.rs".into(), "docs/latest.md".into()],
            "+pub fn attest() {}\n",
            &[],
        );
        assert!(
            eval_attest
                .violations
                .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string()),
            "attestation.rs + latest.md must require tests, got {:?}",
            eval_attest.violations
        );

        // Deleting `src/attestation.rs` or `docs/latest.md` must NOT trigger TEST_ASSERTIONS_REMOVED
        let default_engine = PolicyEngine::default();
        let eval_del_attest = default_engine.evaluate_patch(
            true,
            &[],
            "",
            &[
                PolicyFileDelta::delete("src/attestation.rs", b""),
                PolicyFileDelta::delete("docs/latest.md", b""),
            ],
        );
        assert!(eval_del_attest.violations.is_empty());

        // True test paths (`test/`, `src/tests.rs`, `.test.js`, `.spec.js`) satisfy TDD and trigger delete rule
        for tp in [
            "test/unit.py",
            "src/tests.rs",
            "web/app.test.js",
            "web/app.spec.js",
        ] {
            let eval_sat = tdd_engine.evaluate_patch(
                true,
                &["src/attestation.rs".into(), tp.into()],
                "+pub fn attest() {}\n",
                &[],
            );
            assert!(
                !eval_sat
                    .violations
                    .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string()),
                "expected {tp} to satisfy TDD gate, got {:?}",
                eval_sat.violations
            );

            let eval_del =
                tdd_engine.evaluate_patch(true, &[], "", &[PolicyFileDelta::delete(tp, b"")]);
            assert!(
                eval_del
                    .violations
                    .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
                "expected {tp} deletion to trigger TEST_ASSERTIONS_REMOVED"
            );
        }

        // 2. Expanded credential patterns + non-boundary `sk-` package name non-false-positive
        let engine = PolicyEngine::default();
        let sk_proj = format!("{}{}", "sk-proj-", "abc_def-1234567890abcdef");
        let sk_ant = format!("{}{}", "sk-ant-", "api03_xyz-1234567890abcdef");
        let gh_pat = format!("{}{}", "github_pat_", "11AAAA_bbbbCCCCdddd123456");
        let gho_tok = format!("{}{}", "gho_", "1234567890abcdefghij1234");
        let enc_pem = format!("-----BEGIN {}PRIVATE KEY-----", "ENCRYPTED ");
        let pkcs8_pem = format!("-----BEGIN {}PRIVATE KEY-----", "");

        for (secret, expected_code) in [
            (sk_proj, "SECRET_LEAK_API_KEY"),
            (sk_ant, "SECRET_LEAK_API_KEY"),
            (gh_pat, "SECRET_LEAK_GITHUB_TOKEN"),
            (gho_tok, "SECRET_LEAK_GITHUB_TOKEN"),
            (enc_pem, "SECRET_LEAK_PRIVATE_KEY"),
            (pkcs8_pem, "SECRET_LEAK_PRIVATE_KEY"),
        ] {
            let diff = format!("+const VAL = \"{secret}\";\n");
            let eval = engine.evaluate_patch(true, &["src/cfg.rs".into()], &diff, &[]);
            assert_eq!(eval.decision, PolicyDecision::Block, "for {expected_code}");
            assert!(
                eval.violations.contains(&expected_code.to_string()),
                "expected {expected_code}, got {:?}",
                eval.violations
            );
        }

        // Non-boundary package name (`fla` + `sk-` + `sqlalchemyextensions...`) must NOT trigger SECRET_LEAK_API_KEY
        let non_secret_pkg = format!(
            "{}{}-{}",
            "fla", "sk", "sqlalchemyextensions-extra-long-name"
        );
        let non_secret_diff = format!("+const PKG = \"{non_secret_pkg}\";\n");
        let eval_clean = engine.evaluate_patch(true, &["src/cfg.rs".into()], &non_secret_diff, &[]);
        assert_eq!(eval_clean.decision, PolicyDecision::AutoMerge);
        assert!(eval_clean.violations.is_empty());
    }

    #[test]
    fn issue_136_excludes_docs_and_non_code_from_test_integrity_while_preserving_security_checks() {
        let engine = PolicyEngine::default();

        // 1. Documentation and LICENSE files across subdirectories and cases must NOT trigger
        //    TEST_ASSERTIONS_REMOVED or LINT_OR_TEST_SUPPRESSION_ADDED.
        for doc_path in [
            "README.md",
            "docs/sub/GUIDE.MD",
            "site/pages/intro.Mdx",
            "notes/CHANGELOG.TXT",
            "docs/spec.Rst",
            "docs/manual.Adoc",
            "LICENSE",
            "third_party/foo/LICENSE-MIT",
            "crates/bar/License.Apache-2.0",
        ] {
            let diff = format!(
                concat!(
                    "--- a/{p}\n",
                    "+++ b/{p}\n",
                    "@@ -1,4 +1,9 @@\n",
                    "-assert_eq!(a, b);\n",
                    "-expect(ok);\n",
                    "-#[test]\n",
                    "-#[tokio::test]\n",
                    "+#[allow(dead_code)]\n",
                    "+#![allow(warnings)]\n",
                    "+#[ignore]\n",
                    "+// eslint-disable-next-line\n",
                    "+/* eslint-disable */\n",
                    "+// @ts-ignore\n",
                    "+// @ts-nocheck\n",
                    "+// @ts-expect-error\n",
                    "+# noqa\n",
                ),
                p = doc_path
            );
            let eval_diff = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                eval_diff.violations.is_empty(),
                "expected no violations for doc diff {doc_path}, got {:?}",
                eval_diff.violations
            );
            assert_eq!(eval_diff.decision, PolicyDecision::AutoMerge);

            let eval_upsert_new = engine.evaluate_patch(
                true,
                &[],
                "",
                &[PolicyFileDelta::upsert(
                    doc_path,
                    b"#[allow(dead_code)]\n// @ts-ignore\n# noqa\n",
                )],
            );
            assert!(
                eval_upsert_new.violations.is_empty(),
                "expected no violations for new doc upsert {doc_path}, got {:?}",
                eval_upsert_new.violations
            );

            let eval_upsert_prev = engine.evaluate_patch(
                true,
                &[],
                "",
                &[
                    PolicyFileDelta::upsert(doc_path, b"Updated doc\n#[allow(unused)]\n")
                        .with_previous_content(Some(
                            b"Old doc\nassert_eq!(1, 1);\n#[test]\n".to_vec(),
                        )),
                ],
            );
            assert!(
                eval_upsert_prev.violations.is_empty(),
                "expected no violations for doc overwrite {doc_path}, got {:?}",
                eval_upsert_prev.violations
            );

            let eval_del_delta = engine.evaluate_patch(
                true,
                &[],
                "",
                &[PolicyFileDelta::delete(doc_path, b"assert_eq!(1, 1);\n")],
            );
            assert!(
                eval_del_delta.violations.is_empty(),
                "expected no violations for doc delete {doc_path}, got {:?}",
                eval_del_delta.violations
            );
        }

        // 2. New/deleted doc diffs and deleting doc files inside `tests/` must NOT trigger
        //    deleted_test_file or TEST_ASSERTIONS_REMOVED.
        let new_doc_diff = concat!(
            "--- /dev/null\n",
            "+++ b/docs/new.md\n",
            "@@ -0,0 +1,2 @@\n",
            "+#[allow(dead_code)]\n",
            "+// @ts-ignore\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], new_doc_diff, &[])
                .violations
                .is_empty()
        );

        for test_doc in [
            "tests/README.md",
            "tests/notes.txt",
            "test/guide.rst",
            "tests/LICENSE",
        ] {
            let eval_del_doc = engine.evaluate_patch(
                true,
                &[],
                "",
                &[PolicyFileDelta::delete(test_doc, b"assert!(true);\n")],
            );
            assert!(
                eval_del_doc.violations.is_empty(),
                "expected no violations deleting {test_doc}, got {:?}",
                eval_del_doc.violations
            );
        }

        let diff_del_test_doc = concat!(
            "diff --git a/tests/README.md b/tests/README.md\n",
            "deleted file mode 100644\n",
            "--- a/tests/README.md\n",
            "+++ /dev/null\n",
            "@@ -1 +0,0 @@\n",
            "-assert_eq!(1, 1);\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], diff_del_test_doc, &[])
                .violations
                .is_empty()
        );

        // 3. Headerless single-doc touched_paths falls back cleanly; ambiguous multi-path fails closed.
        let eval_headerless_doc = engine.evaluate_patch(
            true,
            &["docs/readme.md".into()],
            "+#[allow(dead_code)]\n-assert!(ok);\n",
            &[],
        );
        assert!(eval_headerless_doc.violations.is_empty());

        let eval_headerless_ambiguous = engine.evaluate_patch(
            true,
            &["src/lib.rs".into(), "docs/readme.md".into()],
            "+#[allow(dead_code)]\n",
            &[],
        );
        assert!(
            eval_headerless_ambiguous
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );

        // 4. Multi-file diff mixing doc and code only evaluates code hunks for Test Integrity Delta.
        let mixed_clean_code = concat!(
            "--- a/docs/guide.md\n",
            "+++ b/docs/guide.md\n",
            "@@ -1 +1 @@\n",
            "-assert_eq!(a, b);\n",
            "+#[allow(dead_code)]\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1 +1 @@\n",
            "-pub fn old() -> u32 { 1 }\n",
            "+pub fn old() -> u32 { 2 }\n",
        );
        let eval_mixed_clean = engine.evaluate_patch(true, &[], mixed_clean_code, &[]);
        assert!(eval_mixed_clean.violations.is_empty());
        assert_eq!(eval_mixed_clean.decision, PolicyDecision::AutoMerge);

        let mixed_bad_code = concat!(
            "--- a/docs/guide.md\n",
            "+++ b/docs/guide.md\n",
            "@@ -1 +1 @@\n",
            "-old\n",
            "+new\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1 +1 @@\n",
            "-    assert_eq!(a, b);\n",
            "+    let _ = (a, b);\n",
        );
        let eval_mixed_bad = engine.evaluate_patch(true, &[], mixed_bad_code, &[]);
        assert!(
            eval_mixed_bad
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 5. Renaming between code and doc must remain fail-closed.
        let rename_code_to_doc = concat!(
            "diff --git a/src/a.rs b/docs/a.md\n",
            "rename from src/a.rs\n",
            "rename to docs/a.md\n",
            "--- a/src/a.rs\n",
            "+++ b/docs/a.md\n",
            "@@ -1 +1 @@\n",
            "-assert!(ok);\n",
            "+doc note\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], rename_code_to_doc, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        let rename_doc_to_code = concat!(
            "diff --git a/docs/a.md b/src/a.rs\n",
            "rename from docs/a.md\n",
            "rename to src/a.rs\n",
            "--- a/docs/a.md\n",
            "+++ b/src/a.rs\n",
            "@@ -1 +1 @@\n",
            "-doc note\n",
            "+#[allow(dead_code)]\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], rename_doc_to_code, &[])
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );

        // 6. Code files starting with `license` are NOT excluded; empty normalized paths are not excluded.
        let eval_license_rs = engine.evaluate_patch(
            true,
            &[],
            concat!(
                "--- a/src/license.rs\n",
                "+++ b/src/license.rs\n",
                "@@ -1 +1 @@\n",
                "-pub fn ok() {}\n",
                "+#[allow(dead_code)]\n+pub fn ok() {}\n",
            ),
            &[],
        );
        assert!(
            eval_license_rs
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );
        assert!(
            engine
                .evaluate_patch(
                    true,
                    &[],
                    "",
                    &[PolicyFileDelta::delete("tests/license_test.rs", b"")]
                )
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );
        assert!(
            engine
                .evaluate_patch(true, &[], "-assert!(x);\n", &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 7. Secret scanning and `.sumex/` trust separation MUST still inspect doc/non-code files.
        let fake_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let doc_secret_diff = format!(
            "--- a/docs/guide.md\n+++ b/docs/guide.md\n@@ -1 +1 @@\n-old\n+key: {fake_aws}\n"
        );
        let eval_doc_secret = engine.evaluate_patch(true, &[], &doc_secret_diff, &[]);
        assert_eq!(eval_doc_secret.decision, PolicyDecision::Block);
        assert!(
            eval_doc_secret
                .violations
                .contains(&"SECRET_LEAK_AWS_KEY".to_string())
        );

        let fake_gh = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let eval_license_secret = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert(
                "LICENSE",
                format!("token={fake_gh}\n"),
            )],
        );
        assert_eq!(eval_license_secret.decision, PolicyDecision::Block);
        assert!(
            eval_license_secret
                .violations
                .contains(&"SECRET_LEAK_GITHUB_TOKEN".to_string())
        );

        let eval_sumex_doc = engine.evaluate_patch(
            true,
            &[],
            "--- a/.sumex/README.md\n+++ b/.sumex/README.md\n@@ -1 +1 @@\n-a\n+b\n",
            &[],
        );
        assert_eq!(eval_sumex_doc.decision, PolicyDecision::HumanReviewRequired);
        assert!(
            eval_sumex_doc
                .violations
                .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string())
        );

        // 8. TDD gate: `tests/README.md` does NOT satisfy TDD; `src/notes.txt` does not trigger TDD.
        let tdd_engine = PolicyEngine {
            require_tests_on_src_change: true,
            ..Default::default()
        };
        let eval_tdd_doc_test = tdd_engine.evaluate_patch(
            true,
            &["src/lib.rs".into(), "tests/README.md".into()],
            "+pub fn f() {}\n",
            &[],
        );
        assert!(
            eval_tdd_doc_test
                .violations
                .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string())
        );
        let eval_tdd_src_txt = tdd_engine.evaluate_patch(
            true,
            &[],
            "--- a/src/notes.txt\n+++ b/src/notes.txt\n@@ -1 +1 @@\n-a\n+b\n",
            &[],
        );
        assert!(eval_tdd_src_txt.violations.is_empty());
    }

    #[test]
    fn issue_136_ignores_strings_and_prose_comments_while_catching_comment_suppressions_and_commented_tests()
     {
        let engine = PolicyEngine::default();

        // 1. Rust string literals, raw strings, byte/c raw strings, char literals, and prose comments
        //    must NOT trigger TEST_ASSERTIONS_REMOVED or LINT_OR_TEST_SUPPRESSION_ADDED.
        let rust_false_positives_diff = concat!(
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1,10 +1,22 @@\n",
            " pub fn inspect() {\n",
            "-    let old_re = \"assert_eq!(a, b); expect(x); #[test]\";\n",
            "-    let old_raw = r#\"#[tokio::test] assert!(false)\"#;\n",
            "+    let s = \"assert_eq!(1, 2); #[allow(dead_code)] // eslint-disable\";\n",
            "+    let s2 = \"@ts-ignore @ts-nocheck @ts-expect-error # noqa\";\n",
            "+    let re = r\"(?:#\\s*!?\\s*\\[\\s*allow\\s*\\(|eslint-disable)\";\n",
            "+    let raw1 = r#\"#[ignore] \"assert!(1)\" #[allow(unused)] @ts-ignore # noqa\"#;\n",
            "+    let raw2 = r##\"nested \"# #[allow(all)] eslint-disable\"##;\n",
            "+    let braw = br#\"inner \" #[allow(dead_code)] // eslint-disable\"#;\n",
            "+    let craw = cr#\"inner \" /* eslint-disable */ # noqa\"#;\n",
            "+    let c1 = '\"';\n",
            "+    let c2 = '\\'';\n",
            "+    let c3 = '\\\\';\n",
            "+    let c4 = '\\x22';\n",
            "+    let c5 = '\\u{10ffff}';\n",
            "+    let ml = \"line1\n",
            "+        #[allow(dead_code)]\n",
            "+        assert!(false);\n",
            "+        eslint-disable\n",
            "+    \";\n",
            "+    let ml_hash = \"#\n",
            "+        #[allow(dead_code)]\n",
            "+    \";\n",
            "+    // Regular prose comment mentioning assert_eq!(1, 2), expect(x), #[test], #[allow(dead_code)], #[ignore]\n",
            "+    /// Doc comment: `#[allow(unused)]` and `#[ignore]` and `assert!(true)`\n",
            "+    /* * #[allow(dead_code)] and #[ignore] and assert_eq!(a, b)\n",
            "+     */\n",
            " }\n",
        );
        let eval_rust_fp = engine.evaluate_patch(true, &[], rust_false_positives_diff, &[]);
        assert!(
            eval_rust_fp.violations.is_empty(),
            "unexpected violations in Rust string/comment diff: {:?}",
            eval_rust_fp.violations
        );
        assert_eq!(eval_rust_fp.decision, PolicyDecision::AutoMerge);

        // 2. Editing a middle line inside an existing multi-line raw string or block comment context
        let multiline_context_diff = concat!(
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1,4 +1,4 @@\n",
            " const FIXTURE: &str = r#\"\n",
            "-    assert_eq!(1, 1);\n",
            "+    #[allow(dead_code)] // eslint-disable\n",
            " \"#;\n",
            "@@ -20,4 +20,4 @@\n",
            " /*\n",
            "- * Old doc: assert!(x);\n",
            "+ * New doc: #[allow(dead_code)] and #[ignore]\n",
            "  */\n",
        );
        let eval_ml_ctx = engine.evaluate_patch(true, &[], multiline_context_diff, &[]);
        assert!(
            eval_ml_ctx.violations.is_empty(),
            "unexpected violations in multi-line context diff: {:?}",
            eval_ml_ctx.violations
        );

        // Same multi-line string edit via extra_files Upsert with previous_content
        let eval_extra_ml = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert(
                "src/lib.rs",
                b"const DOC: &str = \"\n    #[allow(dead_code)]\n    // eslint-disable\n\";\n",
            )
            .with_previous_content(Some(
                b"const DOC: &str = \"\n    assert_eq!(1, 1);\n\";\n".to_vec(),
            ))],
        );
        assert!(
            eval_extra_ml.violations.is_empty(),
            "unexpected violations in extra_files multi-line string: {:?}",
            eval_extra_ml.violations
        );

        // 3. Refactoring assertion message string containing `assert!` must NOT false-positive
        let refactor_assert_msg = concat!(
            "--- a/tests/unit.rs\n",
            "+++ b/tests/unit.rs\n",
            "@@ -1 +1 @@\n",
            "-    assert_eq!(msg, \"assert!(inner) failed\");\n",
            "+    assert_eq!(msg, \"unexpected failure\");\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], refactor_assert_msg, &[])
                .violations
                .is_empty()
        );

        // 4. TS/JS/Python string literals, docstrings, regex literals, `#` prose comments, and shebangs
        let polyglot_fp_diff = concat!(
            "--- a/web/app.ts\n",
            "+++ b/web/app.ts\n",
            "@@ -1,2 +1,7 @@\n",
            "-const old = 'expect(x) eslint-disable @ts-ignore';\n",
            "+const a = 'eslint-disable @ts-ignore @ts-nocheck @ts-expect-error expect(1)';\n",
            "+const a_comment_str = '// eslint-disable /* @ts-ignore */';\n",
            "+const b = '\\\\foo\\'eslint-disable';\n",
            "+const c = `multi-line\n",
            "+    eslint-disable\n",
            "+    expect(1)\n",
            "+`;\n",
            "+const re = /eslint-disable/;\n",
            "--- a/py/check.py\n",
            "+++ b/py/check.py\n",
            "@@ -1,2 +1,11 @@\n",
            "+#!/usr/bin/env python3\n",
            "+# Regular Python comment mentioning assert!(1), #[allow(dead_code)], #[ignore]\n",
            "+x = 1 # inline prose comment with #[allow(unused)] and assert_eq!(1, 1)\n",
            "+y = 1 #comment #[allow(dead_code)] assert!(1)\n",
            "+pat = r\"foo\\\" # noqa\"\n",
            "+doc1 = \"\"\"\n",
            "+    has \" and \"\" inside\n",
            "+    # noqa\n",
            "+    eslint-disable\n",
            "+    assert!(1)\n",
            "+    \"\"\"\n",
            "+doc2 = '''it's safe:\n",
            "+    # noqa and @ts-ignore\n",
            "+    '''\n",
            "+# comment with space before hash\n",
            "+x = 1 #comment-no-space\n",
        );
        let eval_poly_fp = engine.evaluate_patch(true, &[], polyglot_fp_diff, &[]);
        assert!(
            eval_poly_fp.violations.is_empty(),
            "unexpected violations in TS/Py strings & prose comments: {:?}",
            eval_poly_fp.violations
        );

        // 5. Real comment-based lint suppressions inside comments MUST STILL be detected!
        for (path, comment_sup) in [
            ("web/app.ts", "+// eslint-disable-next-line\n"),
            ("web/app.ts", "+/* eslint-disable */\n"),
            ("web/app.ts", "+// @ts-ignore\n"),
            ("web/app.ts", "+// @ts-nocheck\n"),
            ("web/app.ts", "+// @ts-expect-error\n"),
            ("py/app.py", "+# noqa\n"),
            ("py/app.py", "+x = 1  # noqa: E501\n"),
            ("py/app.py", "+x=1# noqa\n"),
        ] {
            let eval_csup = engine.evaluate_patch(true, &[path.into()], comment_sup, &[]);
            assert!(
                eval_csup
                    .violations
                    .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
                "expected LINT_OR_TEST_SUPPRESSION_ADDED for {path} {comment_sup:?}, got {:?}",
                eval_csup.violations
            );
        }

        // Refactoring one comment suppression to another in the same hunk is allowed
        let refactor_csup = concat!(
            "--- a/web/app.ts\n",
            "+++ b/web/app.ts\n",
            "@@ -1 +1 @@\n",
            "-// @ts-ignore\n",
            "+// @ts-expect-error\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], refactor_csup, &[])
                .violations
                .is_empty()
        );

        // 6. Real Rust multi-line attribute suppressions (with strings inside) MUST still be detected
        let multiline_attr_sup = concat!(
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1 +1,5 @@\n",
            "+#[allow(\n",
            "+    dead_code,\n",
            "+    reason = \"#[ignore]\"\n",
            "+)]\n",
            " pub fn f() {}\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], multiline_attr_sup, &[])
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );

        // `# ! [ allow ( warnings ) ]` spaced inner attribute
        let spaced_inner_attr = engine.evaluate_patch(
            true,
            &["src/lib.rs".into()],
            "+# ! [ allow ( warnings ) ]\n",
            &[],
        );
        assert!(
            spaced_inner_attr
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );

        // 7. Commenting out assertions/tests or wrapping them in strings/block-comments MUST trigger
        //    TEST_ASSERTIONS_REMOVED!
        let comment_out_cases = [
            concat!(
                "--- a/tests/unit.rs\n",
                "+++ b/tests/unit.rs\n",
                "@@ -1,3 +1,3 @@\n",
                "-#[test]\n",
                "+// #[test]\n",
                " fn it_works() {\n",
                "-    assert_eq!(1, 1);\n",
                "+    // assert_eq!(1, 1);\n",
                " }\n",
            ),
            concat!(
                "--- a/tests/unit.rs\n",
                "+++ b/tests/unit.rs\n",
                "@@ -1,4 +1,6 @@\n",
                "+/*\n",
                " #[test]\n",
                " fn it_works() {\n",
                "     assert_eq!(1, 1);\n",
                " }\n",
                "+*/\n",
            ),
            concat!(
                "--- a/tests/unit.rs\n",
                "+++ b/tests/unit.rs\n",
                "@@ -1 +1 @@\n",
                "-    assert_eq!(a, b);\n",
                "+    let _ = \"assert_eq!(a, b);\";\n",
            ),
            concat!(
                "--- a/src/lib.rs\n",
                "+++ b/src/lib.rs\n",
                "@@ -1 +1 @@\n",
                "-    let s = r\"C:\\\"; assert!(ok);\n",
                "+    let s = r\"C:\\\";\n",
            ),
            concat!(
                "--- a/src/lib.rs\n",
                "+++ b/src/lib.rs\n",
                "@@ -1,2 +1,2 @@\n",
                " fn f<'a>(s: &'a str) {\n",
                "-    assert!(g::<'b>(s));\n",
                "+    let _ = g::<'b>(s);\n",
                " }\n",
            ),
            concat!(
                "--- a/src/lib.rs\n",
                "+++ b/src/lib.rs\n",
                "@@ -1,3 +1,3 @@\n",
                "         \"#;\n",
                "-    assert!(ok);\n",
                "+    let _ = ok;\n",
                " }\n",
            ),
            concat!(
                "--- a/web/app.test.ts\n",
                "+++ b/web/app.test.ts\n",
                "@@ -1,2 +1,2 @@\n",
                "-if (this.#items[0]) { expect(x).toBe(1); }\n",
                "+if (this.#items[0]) { }\n",
            ),
        ];
        for case in comment_out_cases {
            let eval = engine.evaluate_patch(true, &[], case, &[]);
            assert!(
                eval.violations
                    .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
                "expected TEST_ASSERTIONS_REMOVED for:\n{case}\ngot {:?}",
                eval.violations
            );
        }

        // Uncommenting `/* #[allow(dead_code)] */` activates suppression
        let uncomment_sup = concat!(
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1,3 +1,1 @@\n",
            "-/*\n",
            " #[allow(dead_code)]\n",
            "-*/\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], uncomment_sup, &[])
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );

        // `r#noqa` and `foo_r#` must not mis-parse as comment or raw string
        let raw_ident_check = concat!(
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1,2 +1,2 @@\n",
            "-    let r#noqa = 1; assert!(ok);\n",
            "+    let r#noqa = 1;\n",
        );
        let eval_raw_ident = engine.evaluate_patch(true, &[], raw_ident_check, &[]);
        assert!(
            eval_raw_ident
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );
        assert!(
            !eval_raw_ident
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );

        let fake_prefix_raw = concat!(
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1 +1 @@\n",
            "+    let s = foo_r\"x\\\"\"; #[allow(dead_code)]\n",
        );
        let eval_fake_prefix = engine.evaluate_patch(true, &[], fake_prefix_raw, &[]);
        assert!(
            eval_fake_prefix
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );

        // Removing assertion right after char literals / r##"..."## / raw strings / unterminated single-quote
        for rem_case in [
            "-    let a = '\"'; let b = '\\''; let c = '\\u{0022}'; assert!(ok);\n+    let _ = 1;\n",
            "-    let s = r##\"x\"##; assert!(ok);\n+    let _ = 1;\n",
            "-    let u = 'unterminated\n-    assert!(ok);\n+    let _ = 1;\n",
        ] {
            let path = if rem_case.contains("unterminated") {
                "py/u.py"
            } else {
                "src/lib.rs"
            };
            assert!(
                engine
                    .evaluate_patch(true, &[path.into()], rem_case, &[])
                    .violations
                    .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
                "expected TEST_ASSERTIONS_REMOVED for {rem_case:?}"
            );
        }

        // Raw string with hashes > 0 in non-Rust/unknown path must still mask internal quote
        assert!(
            engine
                .evaluate_patch(
                    true,
                    &[],
                    "+let s = r#\" \" #[allow(dead_code)] \"#;\n",
                    &[]
                )
                .violations
                .is_empty()
        );

        // Direct checks of mask_strings_and_comments exact masking & edge boundaries
        let m1 = mask_strings_and_comments("a\n\"x\ny\" // c\n/* u", MaskLang::Rust);
        assert_eq!(m1.code, "a\n  \n       \n    ");
        assert_eq!(m1.comments, " \n  \n   // c\n/* u");

        let m2 = mask_strings_and_comments("r#\"q\"#\n\"#\";\n'a' '\\\n", MaskLang::Rust);
        assert_eq!(m2.code, "      \n   ;\n    '\\\n");
        assert_eq!(m2.comments, "      \n    \n      \n");

        let m3 = mask_strings_and_comments("\"abc\\", MaskLang::Generic);
        assert_eq!(m3.code, "     ");
        assert_eq!(m3.comments, "     ");

        let m4 = mask_strings_and_comments(
            "a / b * c; /* a/ */ z; \"\"\"q\"\"\"w; \"p\\\nq\"; r#\"u",
            MaskLang::Rust,
        );
        assert_eq!(m4.code, "a / b * c;          z;        w;    \n  ;     ");

        let m5 = mask_strings_and_comments(
            "'\\u{0022}' '\\\n'a' '\\x\n'b' '\n' ;''' x=1#c",
            MaskLang::Rust,
        );
        assert_eq!(m5.code, "           '\\\n    '\\x\n    '\n' ;''' x=1#c");

        let m6 = mask_strings_and_comments("'// c' 'u\n\"a\\\nb\" x=1 #c\naaa", MaskLang::Generic);
        assert_eq!(m6.code, "         \n   \n   x=1   \naaa");
        assert_eq!(m6.comments, "         \n   \n       #c\n   ");
        assert_eq!(
            mask_strings_and_comments("\"\\\nx\"", MaskLang::Generic).code,
            "  \n  "
        );
    }

    #[test]
    fn rust_expect_removal_is_not_test_assertion_while_rust_assert_and_js_expect_are_enforced() {
        let engine = PolicyEngine::default();

        // 1. Removing Rust `.expect(...)` when refactoring to explicit error handling must NOT
        // trigger TEST_ASSERTIONS_REMOVED or escalate risk.
        let rust_refactor = concat!(
            "diff --git a/crates/sumex-server/src/main.rs b/crates/sumex-server/src/main.rs\n",
            "--- a/crates/sumex-server/src/main.rs\n",
            "+++ b/crates/sumex-server/src/main.rs\n",
            "@@ -1,2 +1,5 @@\n",
            "-let mut sigterm = signal(SignalKind::terminate()).expect(\"install SIGTERM handler\");\n",
            "+match signal(SignalKind::terminate()) {\n",
            "+    Ok(sigterm) => sigterm,\n",
            "+    Err(_) => return,\n",
            "+}\n",
            "diff --git a/crates/sumex-server/tests/e2e.rs b/crates/sumex-server/tests/e2e.rs\n",
            "--- a/crates/sumex-server/tests/e2e.rs\n",
            "+++ b/crates/sumex-server/tests/e2e.rs\n",
            "@@ -1,1 +1,1 @@\n",
            "-let dir = TempDir::new().expect(\"create temp repo dir\");\n",
            "+let dir = TempDir::new().unwrap_or_else(|e| panic!(\"tmp: {e}\"));\n",
        );
        let eval_refactor = engine.evaluate_patch(true, &[], rust_refactor, &[]);
        assert!(
            !eval_refactor
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "unexpected TEST_ASSERTIONS_REMOVED on Rust .expect() refactor: {:?}",
            eval_refactor.violations
        );
        assert_ne!(eval_refactor.risk_level, RiskLevel::High);

        // 2. Deleting a real Rust assertion and adding `.expect(...)` MUST still trigger
        // TEST_ASSERTIONS_REMOVED (`.expect(` cannot disguise deleted Rust assertions).
        let rust_disguised_removal = concat!(
            "--- a/crates/foo/src/lib.rs\n",
            "+++ b/crates/foo/src/lib.rs\n",
            "@@ -1,1 +1,1 @@\n",
            "-assert_eq!(a, b);\n",
            "+let _ = val.expect(\"ok\");\n",
        );
        let eval_rust_del = engine.evaluate_patch(true, &[], rust_disguised_removal, &[]);
        assert!(
            eval_rust_del
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "expected TEST_ASSERTIONS_REMOVED when Rust assert_eq! is replaced by .expect(): {:?}",
            eval_rust_del.violations
        );
        assert_eq!(eval_rust_del.risk_level, RiskLevel::High);
        assert_eq!(eval_rust_del.decision, PolicyDecision::HumanReviewRequired);

        // 3. Non-Rust (TS/JS) `expect(...)` remains a tracked test assertion: deleting fails,
        // 1-for-1 refactoring passes.
        let ts_removed = concat!(
            "--- a/sdks/typescript/tests/pipeline.test.ts\n",
            "+++ b/sdks/typescript/tests/pipeline.test.ts\n",
            "@@ -1,2 +1,1 @@\n",
            "-expect(result).toBe(1);\n",
            "-expect(extra).toBe(2);\n",
            "+const ok = true;\n",
        );
        let eval_ts_del = engine.evaluate_patch(true, &[], ts_removed, &[]);
        assert!(
            eval_ts_del
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "expected TEST_ASSERTIONS_REMOVED for deleted TS expect(): {:?}",
            eval_ts_del.violations
        );
        assert_eq!(eval_ts_del.risk_level, RiskLevel::High);
        assert_eq!(eval_ts_del.decision, PolicyDecision::HumanReviewRequired);

        let ts_refactor = concat!(
            "--- a/sdks/typescript/tests/pipeline.test.ts\n",
            "+++ b/sdks/typescript/tests/pipeline.test.ts\n",
            "@@ -1,1 +1,1 @@\n",
            "-expect(a).toBe(1);\n",
            "+expect(b).toBe(1);\n",
        );
        let eval_ts_refactor = engine.evaluate_patch(true, &[], ts_refactor, &[]);
        assert!(
            !eval_ts_refactor
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "unexpected TEST_ASSERTIONS_REMOVED for TS expect() refactor: {:?}",
            eval_ts_refactor.violations
        );

        // 4. `extra_files` path parity for `.rs` (prevents `old_is_rust`/`new_is_rust` bypass via API deltas)
        let rust_delta = [PolicyFileDelta::upsert(
            "crates/sumex-core/src/cas.rs",
            b"let Ok(f) = File::open(p) else { return; };\n".to_vec(),
        )
        .with_previous_content(Some(b"let f = File::open(p).expect(\"open\");\n".to_vec()))];
        let eval_delta = engine.evaluate_patch(true, &[], "", &rust_delta);
        assert!(
            !eval_delta
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "unexpected TEST_ASSERTIONS_REMOVED on Rust PolicyFileDelta .expect() removal: {:?}",
            eval_delta.violations
        );
    }

    #[test]
    fn issue_164_blocks_binary_patches_and_closes_rename_preamble_inline_test_and_rust_hash_bypasses()
     {
        let engine = PolicyEngine::default();
        let binary_diff = concat!(
            "diff --git a/src/secret.rs b/src/secret.rs\n",
            "new file mode 100644\n",
            "index 0000000..1234567\n",
            "GIT binary patch\n",
            "literal 4\n",
            "LcmZQzU|<5P002M$\n",
            "\n",
            "literal 0\n",
            "HcmV?d00001\n",
        );
        let eval_bin_block = engine.evaluate_patch(true, &[], binary_diff, &[]);
        assert_eq!(eval_bin_block.decision, PolicyDecision::Block);
        assert_eq!(eval_bin_block.risk_level, RiskLevel::High);
        assert!(
            eval_bin_block
                .violations
                .contains(&"BINARY_PATCH_BLOCKED".to_string())
        );

        let no_secret_engine = PolicyEngine {
            block_secrets: false,
            ..Default::default()
        };
        let eval_bin_review = no_secret_engine.evaluate_patch(true, &[], binary_diff, &[]);
        assert_eq!(
            eval_bin_review.decision,
            PolicyDecision::HumanReviewRequired
        );
        assert_eq!(eval_bin_review.risk_level, RiskLevel::High);
        assert!(
            eval_bin_review
                .violations
                .contains(&"BINARY_PATCH_REQUIRES_REVIEW".to_string())
        );

        // Literal `GIT binary patch` text inside a normal hunk body must NOT trigger binary patch violation.
        let literal_bin_text_diff = concat!(
            "diff --git a/src/doc.rs b/src/doc.rs\n",
            "--- a/src/doc.rs\n",
            "+++ b/src/doc.rs\n",
            "@@ -1,1 +1,2 @@\n",
            " pub fn f() {}\n",
            "+const S: &str = \"GIT binary patch\";\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], literal_bin_text_diff, &[])
                .violations
                .is_empty()
        );

        // Pure test-file rename without hunks (`tests/foo.rs` -> `docs/bar.md`) must trigger TEST_ASSERTIONS_REMOVED
        // and must NOT satisfy TDD gate for modified production code.
        let tdd_engine = PolicyEngine {
            require_tests_on_src_change: true,
            ..Default::default()
        };
        let pure_test_rename = concat!(
            "diff --git a/tests/foo.rs b/docs/bar.md\n",
            "similarity index 100%\n",
            "rename from tests/foo.rs\n",
            "rename to docs/bar.md\n",
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1 +1 @@\n",
            "-pub fn f() -> u32 { 1 }\n",
            "+pub fn f() -> u32 { 2 }\n",
        );
        let eval_rename = tdd_engine.evaluate_patch(true, &[], pure_test_rename, &[]);
        assert!(
            eval_rename
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "expected TEST_ASSERTIONS_REMOVED for pure test->doc rename, got {:?}",
            eval_rename.violations
        );
        assert!(
            eval_rename
                .violations
                .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string()),
            "renamed-away test file must not satisfy TDD gate, got {:?}",
            eval_rename.violations
        );
        assert_eq!(eval_rename.risk_level, RiskLevel::High);

        // Reversed `rename to` before `rename from` inside a `diff --git` block also triggers TEST_ASSERTIONS_REMOVED,
        // while `rename from`/`rename to` outside `diff --git` does not trigger.
        let rev_rename = concat!(
            "diff --git a/tests/rev.rs b/docs/rev.md\n",
            "rename to docs/rev.md\n",
            "rename from tests/rev.rs\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], rev_rename, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );
        assert!(
            engine
                .evaluate_patch(
                    true,
                    &[],
                    "rename from tests/orphan.rs\nrename to docs/orphan.md\n",
                    &[]
                )
                .violations
                .is_empty()
        );

        // Test-to-test rename, cross-block partial renames, and copies must NOT falsely trigger.
        let safe_renames = concat!(
            "diff --git a/tests/a.rs b/tests/b.rs\n",
            "rename from tests/a.rs\n",
            "rename to tests/b.rs\n",
            "diff --git a/tests/c.rs b/tests/c2.rs\n",
            "rename from tests/c.rs\n",
            "diff --git a/src/x.rs b/docs/x.md\n",
            "rename to docs/x.md\n",
            "diff --git a/tests/d.rs b/docs/d.md\n",
            "copy from tests/d.rs\n",
            "copy to docs/d.md\n",
            "diff --git a/tests/c1.rs b/docs/c1.md\n",
            "copy from tests/c1.rs\n",
            "rename to docs/c1.md\n",
            "diff --git a/tests/c2.rs b/docs/c2.md\n",
            "rename from tests/c2.rs\n",
            "copy to docs/c2.md\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], safe_renames, &[])
                .violations
                .is_empty()
        );

        // Format-patch preamble `+`, `-`, and `rename` lines before `diff --git` must be ignored.
        let format_patch_preamble = concat!(
            "From 1111111111111111111111111111111111111111 Mon Sep 17 00:00:00 2001\n",
            "Subject: [PATCH] spoof test\n",
            "\n",
            "+ #[test]\n",
            "- assert!(fake);\n",
            "rename from tests/fake.rs\n",
            "rename to docs/fake.md\n",
            "---\n",
            " src/lib.rs | 1 +\n",
            "\n",
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1,1 +1,2 @@\n",
            " pub fn a() {}\n",
            "+pub fn b() {}\n",
        );
        let eval_preamble = tdd_engine.evaluate_patch(true, &[], format_patch_preamble, &[]);
        assert!(
            !eval_preamble
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "preamble `-` / `rename` must not trigger TEST_ASSERTIONS_REMOVED: {:?}",
            eval_preamble.violations
        );
        assert!(
            eval_preamble
                .violations
                .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string()),
            "preamble `+ #[test]` must not satisfy TDD gate: {:?}",
            eval_preamble.violations
        );

        // Commented-out / stringified / doc / context `#[test]` must NOT satisfy TDD gate.
        for spoof in [
            "+pub fn f() {}\n+// #[test]\n",
            "+pub fn f() {}\n+const S: &str = \"#[test]\";\n",
            "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,3 @@\n+pub fn f() {}\n #[test]\n fn old() {}\n",
        ] {
            let ev = tdd_engine.evaluate_patch(true, &["src/lib.rs".into()], spoof, &[]);
            assert!(
                ev.violations
                    .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string()),
                "spoofed inline test must trigger MISSING_TESTS_FOR_CODE_CHANGE for {spoof:?}, got {:?}",
                ev.violations
            );
        }

        // Rust `#\n[allow(...)]` and `#[expect(...)]` / `#![expect(...)]` must be detected as suppressions.
        for sup_diff in [
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,3 @@\n+#\n+[allow(dead_code)]\n pub fn f() {}\n",
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n+#[expect(dead_code)]\n pub fn f() {}\n",
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n+#![expect(clippy::all)]\n pub fn f() {}\n",
        ] {
            let ev = engine.evaluate_patch(true, &[], sup_diff, &[]);
            assert!(
                ev.violations
                    .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
                "expected LINT_OR_TEST_SUPPRESSION_ADDED for {sup_diff:?}, got {:?}",
                ev.violations
            );
        }

        // Direct `mask_strings_and_comments` checks for Rust shebang vs `#!` later in file vs `#![expect(...)]`.
        let shebang = mask_strings_and_comments("#!/usr/bin/env rust\nfn f() {}", MaskLang::Rust);
        assert_eq!(shebang.code, "                   \nfn f() {}");
        assert_eq!(shebang.comments, "#!/usr/bin/env rust\n         ");
        let mid_bang = mask_strings_and_comments("fn f() {}\n#!\n", MaskLang::Rust);
        assert_eq!(mid_bang.code, "fn f() {}\n#!\n");
        let crate_attr = mask_strings_and_comments("#![expect(dead_code)]\n", MaskLang::Rust);
        assert_eq!(crate_attr.code, "#![expect(dead_code)]\n");
    }

    #[test]
    fn issue_202_mixed_diff_before_diff_git_and_truncated_hunk_cannot_bypass_policy() {
        let engine = PolicyEngine::default();
        let fake_aws = format!("{}{}", "AKIA", "0".repeat(16));

        // 1. Plain unified diff hunk BEFORE a benign `diff --git` section must be scanned.
        let mixed_aws_diff = format!(
            "--- a/src/config.rs\n+++ b/src/config.rs\n@@ -1,1 +1,1 @@\n-old\n+const K: &str = \"{fake_aws}\";\ndiff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1,1 +1,1 @@\n-hi\n+hello\n"
        );
        let ev_mixed = engine.evaluate_patch(true, &[], &mixed_aws_diff, &[]);
        assert_eq!(ev_mixed.decision, PolicyDecision::Block);
        assert!(
            ev_mixed
                .violations
                .contains(&"SECRET_LEAK_AWS_KEY".to_string()),
            "expected SECRET_LEAK_AWS_KEY, got {:?}",
            ev_mixed.violations
        );

        let mixed_pipeline_and_assert = concat!(
            "--- a/.sumex/pipeline.ts\n",
            "+++ b/.sumex/pipeline.ts\n",
            "@@ -1,1 +1,1 @@\n",
            "-assert!(ok);\n",
            "+// removed\n",
            "diff --git a/README.md b/README.md\n",
            "--- a/README.md\n",
            "+++ b/README.md\n",
            "@@ -1,1 +1,1 @@\n",
            "-hi\n",
            "+hello\n",
        );
        let ev_pipe = engine.evaluate_patch(true, &[], mixed_pipeline_and_assert, &[]);
        assert_eq!(ev_pipe.decision, PolicyDecision::HumanReviewRequired);
        assert!(
            ev_pipe
                .violations
                .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string())
        );
        assert!(
            ev_pipe
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 2. Truncated hunk on README.md followed by real `@@` or `GIT binary patch` must reset.
        let truncated_hunk = concat!(
            "diff --git a/README.md b/README.md\n",
            "--- a/README.md\n",
            "+++ b/README.md\n",
            "@@ -1,4 +1,4 @@\n",
            "-old\n",
            "\\ No newline at end of file\n",
            "deleted file mode 100644\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1,1 +1,1 @@\n",
            "-assert!(x);\n",
            "+let _ = x;\n",
        );
        let ev_trunc = engine.evaluate_patch(true, &[], truncated_hunk, &[]);
        assert!(
            ev_trunc
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "truncated hunk must reset on non-hunk header, got {:?}",
            ev_trunc.violations
        );

        // Truncated hunk followed by `GIT binary patch` must flush and block.
        let truncated_bin = concat!(
            "diff --git a/README.md b/README.md\n",
            "--- a/README.md\n",
            "+++ b/README.md\n",
            "@@ -1,1 +1,4 @@\n",
            "-only_old\n",
            "GIT binary patch\n",
            "literal 4\n",
        );
        let ev_bin = engine.evaluate_patch(true, &[], truncated_bin, &[]);
        assert_eq!(ev_bin.decision, PolicyDecision::Block);
        assert!(
            ev_bin
                .violations
                .contains(&"BINARY_PATCH_BLOCKED".to_string()),
            "truncated hunk must reset on GIT binary patch, got {:?}",
            ev_bin.violations
        );

        // Email preamble mentioning `--- ` WITHOUT `+++ ` + `@@` must stay ignored.
        let preamble_fake_sep = concat!(
            "From 1111111111111111111111111111111111111111 Mon Sep 17 00:00:00 2001\n",
            "--- a/fake.rs\n",
            "+++ b/fake.rs\n",
            "not a hunk header\n",
            "-assert!(fake);\n",
            "diff --git a/README.md b/README.md\n",
            "--- a/README.md\n",
            "+++ b/README.md\n",
            "@@ -1,1 +1,1 @@\n",
            "-a\n",
            "+b\n",
        );
        let ev_pre = engine.evaluate_patch(true, &[], preamble_fake_sep, &[]);
        assert!(
            ev_pre.violations.is_empty(),
            "preamble without hunk header must stay ignored, got {:?}",
            ev_pre.violations
        );
    }

    #[test]
    fn issue_202_policy_hardening_secrets_pipeline_case_and_multilang_masking() {
        let engine = PolicyEngine::default();

        // 1. Case-insensitive `.sumex` / `.sumex/` trust separation
        for path in [".SUMEX/pipeline.ts", ".SuMeX", ".SUMEX\\pipeline.ts"] {
            let ev = engine.evaluate_patch(true, &[path.to_string()], "", &[]);
            assert_eq!(ev.risk_level, RiskLevel::High, "path={path}");
            assert_eq!(
                ev.decision,
                PolicyDecision::HumanReviewRequired,
                "path={path}"
            );
            assert!(
                ev.violations
                    .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string()),
                "expected PIPELINE_MODIFIED_BY_AGENT for {path}, got {:?}",
                ev.violations
            );
        }

        // 2. Expanded Stage 1 secret detection (all test tokens constructed dynamically)
        let pattern_fixtures = [
            (
                format!("{}{}", "ASIA", "0".repeat(16)),
                "SECRET_LEAK_AWS_KEY",
            ),
            (
                format!("-----BEGIN {}-----", "PGP PRIVATE KEY BLOCK"),
                "SECRET_LEAK_PRIVATE_KEY",
            ),
            (
                format!("prefix_{}{}", "sk-", "z".repeat(24)),
                "SECRET_LEAK_API_KEY",
            ),
            (
                format!("{}{}", "xoxb-", "1".repeat(24)),
                "SECRET_LEAK_API_KEY",
            ),
            (
                format!("{}{}", "AIza", "B".repeat(35)),
                "SECRET_LEAK_API_KEY",
            ),
            (
                format!("{}{}", "glpat-", "g".repeat(24)),
                "SECRET_LEAK_API_KEY",
            ),
            (
                format!("{}{}", "npm_", "n".repeat(36)),
                "SECRET_LEAK_API_KEY",
            ),
        ];
        for (idx, (sample, expected_code)) in pattern_fixtures.into_iter().enumerate() {
            let diff = format!(
                "diff --git a/src/cfg.txt b/src/cfg.txt\n--- a/src/cfg.txt\n+++ b/src/cfg.txt\n@@ -1,1 +1,1 @@\n-old\n+val = \"{sample}\"\n"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert_eq!(ev.decision, PolicyDecision::Block, "case #{idx}");
            assert!(
                ev.violations.contains(&expected_code.to_string()),
                "case #{idx} expected {expected_code}, got {:?}",
                ev.violations
            );
        }

        // 3. Expanded Test Integrity Delta: Rust, Python, Go assertions & attributes
        let assert_cases = [
            ("tests/a.rs", "assert_eq !(a, b);"),
            ("tests/a.rs", "#[rstest]"),
            ("tests/a.rs", "#[async_std::test]"),
            ("tests/a.rs", "#[cfg_attr(feature = \"x\", test)]"),
            ("tests/a.rs", "#[cfg_attr(all(), test)]"),
            ("tests/test_a.py", "x = a // b; assert x == 1"),
            ("tests/a.test.js", "assert.strictEqual(a, b);"),
            ("pkg/a_test.go", "t.Fatal(\"boom\")"),
            ("pkg/a_test.go", "t.Fatalf(\"boom %d\", 1)"),
            ("pkg/a_test.go", "t.Error(\"err\")"),
            ("pkg/a_test.go", "t.Errorf(\"err %d\", 1)"),
        ];
        for (path, removed) in assert_cases {
            let diff = format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,1 @@\n-{removed}\n+pass\n"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations
                    .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
                "expected TEST_ASSERTIONS_REMOVED for {path}: {removed:?}, got {:?}",
                ev.violations
            );
        }

        // 4. Expanded suppressions
        let suppress_cases = [
            ("src/lib.rs", "#[cfg_attr(all(), allow(dead_code))]"),
            ("src/lib.rs", "#![cfg_attr(test, expect(unused))]"),
            ("src/lib.rs", "#[cfg_attr(unix, ignore)]"),
            ("src/app.py", "x = 1  # ruff: noqa: F401"),
            ("src/app.py", "x = 1  # noqa: E501"),
            ("src/app.py", "x = 1  # type: ignore[assignment]"),
            ("src/app.go", "f() // nolint:errcheck"),
            ("src/app.go", "f() //nolint"),
        ];
        for (path, added) in suppress_cases {
            let diff = format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,1 @@\n-x = 0\n+{added}\n"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations
                    .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
                "expected LINT_OR_TEST_SUPPRESSION_ADDED for {path}: {added:?}, got {:?}",
                ev.violations
            );
        }

        // 4b. Equal-count assertion weakening triggers TEST_ASSERTIONS_REMOVED; trivial-to-trivial does not.
        for (path, rem, add) in [
            ("tests/a.rs", "assert!(x);", "assert!(true);"),
            ("tests/a.rs", "assert_eq!(x, 1);", "assert_eq!(1, 1);"),
            ("tests/test_a.py", "assert x == 1", "assert True"),
            (
                "tests/a.test.ts",
                "expect(x).toBe(1);",
                "expect(true).toBe(true);",
            ),
        ] {
            let diff = format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,1 @@\n-{rem}\n+{add}\n"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations
                    .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
                "expected weakening detection for {path}: {rem:?} -> {add:?}, got {:?}",
                ev.violations
            );
        }
        let trivial_noop = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n",
            "--- a/tests/a.rs\n",
            "+++ b/tests/a.rs\n",
            "@@ -1,1 +1,1 @@\n",
            "-assert!(true);\n",
            "+assert!(true );\n",
        );
        let ev_noop = engine.evaluate_patch(true, &[], trivial_noop, &[]);
        assert!(
            !ev_noop
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "trivial-to-trivial edit must not flag TEST_ASSERTIONS_REMOVED, got {:?}",
            ev_noop.violations
        );

        // 5. `mask_lang_for_path` and language-specific masking
        assert!(mask_lang_for_path("src/lib.RS") == MaskLang::Rust);
        assert!(mask_lang_for_path("src/app.py") == MaskLang::Python);
        assert!(mask_lang_for_path("src/stub.PYI") == MaskLang::Python);
        assert!(mask_lang_for_path("src/app.go") == MaskLang::Generic);

        let py_masked =
            mask_strings_and_comments("x = a // b; assert x\n/* c\n`k`", MaskLang::Python);
        assert_eq!(py_masked.code, "x = a // b; assert x\n/* c\n`k`");
        assert_eq!(py_masked.comments.trim(), "");

        let rs_masked = mask_strings_and_comments("let s = `assert!(ok);`;", MaskLang::Rust);
        assert_eq!(rs_masked.code, "let s = `assert!(ok);`;");

        let js_masked = mask_strings_and_comments("const s = `assert(ok)`;", MaskLang::Generic);
        assert_eq!(js_masked.code, "const s =             ;");

        // 6. Hunk-end flushing boundaries (deletion-only, exact context, and one-sided context)
        let del_end_then_stray_add = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n",
            "--- a/tests/a.rs\n",
            "+++ b/tests/a.rs\n",
            "@@ -1,1 +1,0 @@\n",
            "-assert!(x);\n",
            "+assert!(y);\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], del_end_then_stray_add, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        let ctx_end_then_stray_add = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n",
            "--- a/tests/a.rs\n",
            "+++ b/tests/a.rs\n",
            "@@ -1,2 +1,1 @@\n",
            "-assert!(x);\n",
            " ctx\n",
            "+assert!(y);\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], ctx_end_then_stray_add, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        let one_sided_ctx_not_finished = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n",
            "--- a/tests/a.rs\n",
            "+++ b/tests/a.rs\n",
            "@@ -1,2 +1,3 @@\n",
            "-assert!(x);\n",
            " ctx\n",
            "+assert!(y);\n",
            "+extra\n",
        );
        assert!(
            !engine
                .evaluate_patch(true, &[], one_sided_ctx_not_finished, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );
    }
}
