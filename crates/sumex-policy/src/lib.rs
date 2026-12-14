pub mod audit;
pub mod secrets;
pub mod slsa;

pub use audit::{AuditActor, AuditEntry, AuditLog};
pub use secrets::SecretVault;
pub use slsa::{SlsaStatement, build_slsa_provenance};

use regex::Regex;
use serde::{Deserialize, Serialize};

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
            let secret_patterns = [
                (r"AKIA[0-9A-Z]{16}", "SECRET_LEAK_AWS_KEY"),
                (r"ghp_[A-Za-z0-9]{36}", "SECRET_LEAK_GITHUB_TOKEN"),
                (
                    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
                    "SECRET_LEAK_PRIVATE_KEY",
                ),
                (r"sk-[A-Za-z0-9]{20,}", "SECRET_LEAK_API_KEY"),
            ];
            for (pat, code) in secret_patterns {
                if Regex::new(pat).unwrap().is_match(&signals.added_text) {
                    push_violation(&mut violations, code);
                    risk_level = RiskLevel::High;
                    decision = PolicyDecision::Block;
                }
            }
        }

        // 2. Trust separation: `.sumex/` modifications by agents
        let touched_pipeline = signals
            .all_touched_paths
            .iter()
            .any(|p| p == ".sumex" || p.starts_with(".sumex/"));
        if touched_pipeline && is_agent && self.block_pipeline_edits_by_agent {
            push_violation(&mut violations, "PIPELINE_MODIFIED_BY_AGENT");
            risk_level = RiskLevel::High;
            if decision != PolicyDecision::Block {
                decision = PolicyDecision::HumanReviewRequired;
            }
        }

        // 3. Test Integrity Delta (anti-Reward Hacking)
        if self.detect_reward_hacking {
            let removed_assert_re =
                Regex::new(r"(?m)^\s*.*(assert!|assert_eq!|assert_ne!|expect\(|#\[test\])")
                    .unwrap();
            let added_suppress_re = Regex::new(
                r"(?m)^\s*.*(#\[allow\(|eslint-disable|@ts-ignore|#\s*noqa|#\[ignore\])",
            )
            .unwrap();

            if signals.deleted_test_file
                || (!signals.removed_text.is_empty()
                    && removed_assert_re.is_match(&signals.removed_text))
            {
                push_violation(&mut violations, "TEST_ASSERTIONS_REMOVED");
                risk_level = RiskLevel::High;
                if decision != PolicyDecision::Block {
                    decision = PolicyDecision::HumanReviewRequired;
                }
            }
            if !signals.added_text.is_empty() && added_suppress_re.is_match(&signals.added_text) {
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
                    && !p.contains("test")
                    && !p.ends_with(".md")
            });
            let touches_test_file = signals
                .non_deleted_paths
                .iter()
                .any(|p| p.contains("test") || p.ends_with(".spec.ts") || p.ends_with("_test.go"));
            let adds_inline_test = !signals.added_text.is_empty()
                && Regex::new(
                    r"(?m)^\s*(#\[test\]|#\[tokio::test\]|func Test|def test_|it\(|test\()",
                )
                .unwrap()
                .is_match(&signals.added_text);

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
                    .any(|pref| p.starts_with(pref) || p.as_str() == pref.trim_end_matches('/'))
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

struct PatchSignals {
    all_touched_paths: std::collections::BTreeSet<String>,
    non_deleted_paths: std::collections::BTreeSet<String>,
    added_text: String,
    removed_text: String,
    deleted_test_file: bool,
    has_patch_changes: bool,
}

fn collect_patch_signals(
    touched_paths: &[String],
    unified_diff: &str,
    extra_files: &[PolicyFileDelta],
) -> PatchSignals {
    let mut all_touched_paths = std::collections::BTreeSet::new();
    let mut deleted_map = std::collections::BTreeMap::new();
    for path in touched_paths {
        let norm = normalize_policy_path(path);
        if !norm.is_empty() {
            all_touched_paths.insert(norm.clone());
            deleted_map.entry(norm).or_insert(false);
        }
    }

    let mut added_lines: Vec<String> = Vec::new();
    let mut removed_lines: Vec<String> = Vec::new();
    for line in unified_diff.lines() {
        if line.starts_with("+++ ") || line.starts_with("--- ") {
            continue;
        }
        if let Some(added) = line.strip_prefix('+') {
            added_lines.push(added.to_string());
        } else if let Some(removed) = line.strip_prefix('-') {
            removed_lines.push(removed.to_string());
        }
    }

    let mut deleted_test_file = false;
    for delta in extra_files {
        let norm = normalize_policy_path(&delta.path);
        if !norm.is_empty() {
            all_touched_paths.insert(norm.clone());
            deleted_map.insert(norm.clone(), delta.op == PolicyFileOp::Delete);
        }
        match delta.op {
            PolicyFileOp::Upsert => {
                let new_text = String::from_utf8_lossy(&delta.content);
                if let Some(prev_bytes) = &delta.previous_content {
                    let prev_text = String::from_utf8_lossy(prev_bytes);
                    let (mut added, mut removed) = diff_lines(&prev_text, &new_text);
                    added_lines.append(&mut added);
                    removed_lines.append(&mut removed);
                } else {
                    added_lines.extend(new_text.lines().map(String::from));
                }
            }
            PolicyFileOp::Delete => {
                let effective_deleted = delta.previous_content.as_deref().unwrap_or(&delta.content);
                if effective_deleted.is_empty() {
                    if is_explicit_test_file(&norm) {
                        deleted_test_file = true;
                    }
                } else {
                    let del_text = String::from_utf8_lossy(effective_deleted);
                    removed_lines.extend(del_text.lines().map(String::from));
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
        removed_text: removed_lines.join("\n"),
        deleted_test_file,
        has_patch_changes: !unified_diff.trim().is_empty() || !extra_files.is_empty(),
    }
}

fn push_violation(violations: &mut Vec<String>, code: &str) {
    if !violations.iter().any(|v| v == code) {
        violations.push(code.to_string());
    }
}

fn normalize_policy_path(raw: &str) -> String {
    let mut p = raw.trim().replace('\\', "/");
    while let Some(rest) = p.strip_prefix("./") {
        p = rest.to_string();
    }
    while p.contains("//") {
        p = p.replace("//", "/");
    }
    p.trim_start_matches('/').to_string()
}

fn is_explicit_test_file(norm_path: &str) -> bool {
    let file_name = norm_path.rsplit('/').next().unwrap_or(norm_path);
    norm_path.starts_with("tests/")
        || norm_path.contains("/tests/")
        || file_name.starts_with("test_")
        || [".spec.ts", ".test.ts", "_test.rs", "_test.go"]
            .iter()
            .any(|suffix| norm_path.ends_with(suffix))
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
        let slsa = build_slsa_provenance(
            "run_1",
            "sumex",
            "HEAD",
            "sha256:abcd",
            "firecracker_snapshot",
            &actor,
            &[("check".into(), "sha256:1234".into())],
            1700000000000,
        );
        assert_eq!(slsa.predicate_type, "https://slsa.dev/provenance/v1");

        let e1 = log
            .append(
                1700000000000,
                actor.clone(),
                "run_1".into(),
                "sumex".into(),
                "HEAD".into(),
                "sha256:abcd".into(),
                "PASSED".into(),
                "AUTO_MERGE".into(),
                "LOW".into(),
                "sha256:prov1".into(),
            )
            .unwrap();
        let e2 = log
            .append(
                1700000001000,
                actor,
                "run_2".into(),
                "sumex".into(),
                "HEAD".into(),
                "sha256:efgh".into(),
                "PASSED".into(),
                "AUTO_MERGE".into(),
                "LOW".into(),
                "sha256:prov2".into(),
            )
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
        let eval_suppress = strict_engine.evaluate_patch(
            true,
            &["docs/readme.md".into()],
            "+#[allow(dead_code)]\n",
            &[],
        );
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
}
