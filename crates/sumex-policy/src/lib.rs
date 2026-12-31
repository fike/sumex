// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

pub mod audit;
pub mod secrets;
pub mod slsa;

mod ast_integrity;
mod diff;
mod mask;
mod signals;

pub use audit::{AuditActor, AuditEntry, AuditLog, AuditRecord, AuditTailRecoveryReport};
pub use secrets::{SecretString, SecretVault};
pub use slsa::{
    DsseEnvelope, DsseSignature, IN_TOTO_PAYLOAD_TYPE, SlsaArtifactDigest, SlsaError,
    SlsaPolicySummary, SlsaProvenanceInput, SlsaStatement, build_slsa_provenance,
    build_slsa_provenance_checked, decode_dsse_statement, dsse_pae, is_immutable_git_commit,
    wrap_statement_in_dsse,
};

use ast_integrity::evaluate_code_hunks_integrity;
use diff::DiffHunk;
use regex::Regex;
use serde::{Deserialize, Serialize};
use signals::{
    collect_patch_signals, is_prod_code_path, is_test_path, matches_sensitive_prefix,
    push_violation,
};
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyDecision {
    Allow,
    AutoMerge,
    HumanReviewRequired,
    Block,
}

impl PolicyDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::AutoMerge => "AUTO_MERGE",
            Self::HumanReviewRequired => "HUMAN_REVIEW_REQUIRED",
            Self::Block => "BLOCK",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEvaluation {
    pub risk_level: RiskLevel,
    pub decision: PolicyDecision,
    pub violations: Vec<String>,
    pub blast_radius_score: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blast_radius_contributors: Vec<String>,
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
                "package.json".into(),
                "go.mod".into(),
                "pom.xml".into(),
                "build.gradle".into(),
                "build.gradle.kts".into(),
                "pyproject.toml".into(),
                "Dockerfile".into(),
                ".github/workflows/".into(),
                "Dockerfile.*".into(),
                "Cargo.lock".into(),
                "package-lock.json".into(),
                "pnpm-lock.yaml".into(),
                "yarn.lock".into(),
                "go.sum".into(),
                "poetry.lock".into(),
                "uv.lock".into(),
            ],
        }
    }
}

impl PolicyEngine {
    /// Replaces `sensitive_path_prefixes` with trimmed, non-empty entries.
    pub fn with_sensitive_path_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.sensitive_path_prefixes = prefixes
            .into_iter()
            .map(|s| s.into().trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    /// Appends unique trimmed, non-empty entries to `sensitive_path_prefixes`.
    pub fn with_extra_sensitive_path_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for raw in prefixes {
            let trimmed = raw.into().trim().to_string();
            if !trimmed.is_empty() && !self.sensitive_path_prefixes.iter().any(|p| p == &trimmed) {
                self.sensitive_path_prefixes.push(trimmed);
            }
        }
        self
    }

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

        // 2. Trust separation: `.sumex/` modifications escalate unconditionally (case-insensitive
        // for APFS/NTFS) so spoofed `actor.kind = HUMAN` submissions cannot bypass review.
        let touched_pipeline = signals.all_touched_paths.iter().any(|p| {
            p.eq_ignore_ascii_case(".sumex")
                || p.get(..7)
                    .is_some_and(|pref| pref.eq_ignore_ascii_case(".sumex/"))
        });
        if touched_pipeline && self.block_pipeline_edits_by_agent {
            let code = if is_agent {
                "PIPELINE_MODIFIED_BY_AGENT"
            } else {
                "PIPELINE_MODIFIED"
            };
            push_violation(&mut violations, code);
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

        let integrity_delta = if self.detect_reward_hacking || self.require_tests_on_src_change {
            evaluate_code_hunks_integrity(&code_hunks)
        } else {
            Default::default()
        };

        // 3. Test Integrity Delta (anti-Reward Hacking, polyglot AST net-delta + regex fallback)
        if self.detect_reward_hacking {
            if signals.deleted_test_file || integrity_delta.assertions_removed {
                push_violation(&mut violations, "TEST_ASSERTIONS_REMOVED");
                risk_level = RiskLevel::High;
                if decision != PolicyDecision::Block {
                    decision = PolicyDecision::HumanReviewRequired;
                }
            }

            if integrity_delta.suppressions_added {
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
            let touches_prod_src = signals
                .all_touched_paths
                .iter()
                .any(|p| is_prod_code_path(p));
            let touches_test_file = signals.non_deleted_paths.iter().any(|p| is_test_path(p));

            if touches_prod_src && !touches_test_file && !integrity_delta.inline_test_added {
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
        let mut blast_radius_contributors = Vec::new();
        let mut sensitive_hits = 0usize;
        for p in &signals.all_touched_paths {
            if let Some(pref) = self
                .sensitive_path_prefixes
                .iter()
                .find(|pref| matches_sensitive_prefix(p, pref))
            {
                sensitive_hits = sensitive_hits.saturating_add(1);
                blast_radius_contributors.push(format!("{p} (sensitive prefix '{pref}')"));
            }
        }

        let base_score = (signals.all_touched_paths.len() as f64 / 20.0).min(0.6);
        if signals.all_touched_paths.len() >= 10 {
            blast_radius_contributors.push(format!(
                "{} files touched (base score {:.2})",
                signals.all_touched_paths.len(),
                base_score
            ));
        }
        let sensitive_score = if sensitive_hits > 0 {
            (0.5 + (sensitive_hits.saturating_sub(1) as f64 * 0.15)).min(0.8)
        } else {
            0.0
        };
        let blast_radius_score =
            ((base_score + sensitive_score).min(1.0) * 1000.0).round() / 1000.0;

        if blast_radius_score >= 0.5 && decision == PolicyDecision::AutoMerge {
            risk_level = RiskLevel::Medium;
            decision = PolicyDecision::HumanReviewRequired;
        }

        PolicyEvaluation {
            risk_level,
            decision,
            violations,
            blast_radius_score,
            blast_radius_contributors,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::diff::*;
    use super::mask::*;
    use super::signals::is_doc_or_non_code_path;
    use super::*;
    use sumex_diff::{parse_diff_git_paths, parse_hunk_header};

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
            git_commit: None,
            declared_outputs: &[],
            pipeline_sha256: None,
            policy_summary: None,
            stages: &[],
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

        // Non-code file does not trigger TDD gate, while root production source file does
        let non_code_eval =
            tdd_engine.evaluate_patch(true, &["Makefile".into()], "+all:\n\techo ok\n", &[]);
        assert_eq!(non_code_eval.decision, PolicyDecision::AutoMerge);
        let root_eval =
            tdd_engine.evaluate_patch(true, &["main.rs".into()], "+fn helper() {}\n", &[]);
        assert!(
            root_eval
                .violations
                .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string())
        );

        // `.spec.ts` satisfies test requirement even without "test" in filename
        let spec_eval = tdd_engine.evaluate_patch(
            true,
            &["src/app.ts".into(), "src/app.spec.ts".into()],
            "+export const x = 1;\n",
            &[],
        );
        assert_eq!(spec_eval.decision, PolicyDecision::AutoMerge);

        // 1 sensitive path -> 1/20 (0.05) + 0.50 = 0.55 -> escalates to Medium / HumanReviewRequired
        let one_sensitive = tdd_engine.evaluate_patch(true, &["auth/login.rs".into()], "", &[]);
        assert!((one_sensitive.blast_radius_score - 0.55).abs() < 1e-6);
        assert_eq!(one_sensitive.risk_level, RiskLevel::Medium);
        assert_eq!(one_sensitive.decision, PolicyDecision::HumanReviewRequired);

        // 2 sensitive paths -> 2/20 (0.10) + 0.65 = 0.75 -> escalates to Medium / HumanReviewRequired
        let two_sensitive = tdd_engine.evaluate_patch(
            true,
            &["auth/login.rs".into(), "security/keys.rs".into()],
            "",
            &[],
        );
        assert!((two_sensitive.blast_radius_score - 0.75).abs() < 1e-6);
        assert_eq!(two_sensitive.risk_level, RiskLevel::Medium);
        assert_eq!(two_sensitive.decision, PolicyDecision::HumanReviewRequired);

        // 3 sensitive paths -> 3/20 (0.15) + 0.80 = 0.95; 6 sensitive -> clamped to 1.00
        let three_sensitive = tdd_engine.evaluate_patch(
            false,
            &["auth/a.rs".into(), "auth/b.rs".into(), "auth/c.rs".into()],
            "",
            &[],
        );
        assert!((three_sensitive.blast_radius_score - 0.95).abs() < 1e-6);
        let six_sensitive = tdd_engine.evaluate_patch(
            false,
            &[
                "auth/a.rs".into(),
                "auth/b.rs".into(),
                "auth/c.rs".into(),
                "auth/d.rs".into(),
                "auth/e.rs".into(),
                "auth/f.rs".into(),
            ],
            "",
            &[],
        );
        assert!((six_sensitive.blast_radius_score - 1.0).abs() < 1e-6);
        let four_sensitive = tdd_engine.evaluate_patch(
            false,
            &[
                "auth/a.rs".into(),
                "auth/b.rs".into(),
                "auth/c.rs".into(),
                "auth/d.rs".into(),
            ],
            "",
            &[],
        );
        assert!((four_sensitive.blast_radius_score - 1.0).abs() < 1e-6);
        let zero_sensitive = tdd_engine.evaluate_patch(false, &["src/main.rs".into()], "", &[]);
        assert!((zero_sensitive.blast_radius_score - 0.05).abs() < 1e-6);
        assert_eq!(zero_sensitive.risk_level, RiskLevel::Low);
        assert_eq!(zero_sensitive.decision, PolicyDecision::AutoMerge);

        // Unconditional `.sumex/` trust separation even when actor is marked HUMAN.
        let human_pipeline =
            tdd_engine.evaluate_patch(false, &[".sumex/pipeline.ts".into()], "", &[]);
        assert_eq!(human_pipeline.risk_level, RiskLevel::High);
        assert_eq!(human_pipeline.decision, PolicyDecision::HumanReviewRequired);
        assert!(
            human_pipeline
                .violations
                .contains(&"PIPELINE_MODIFIED".to_string())
        );
        assert!(
            !human_pipeline
                .violations
                .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string())
        );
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
        assert!((eval_blast.blast_radius_score - 0.75).abs() < 1e-6);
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
        // 2 paths (0.10) + 2 sensitive hits (0.65) = 0.75
        assert!(
            (nested_cargo.blast_radius_score - 0.75).abs() < 1e-6,
            "expected 0.75, got {}",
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
        assert!((eval_dir_no_slash.blast_radius_score - 0.55).abs() < 1e-6);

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

    #[test]
    fn issue_68_polyglot_ast_test_integrity_delta_and_sensitive_prefixes() {
        let engine = PolicyEngine::default();

        // 1. Removals across Rust, TS/JS, TSX, Python, Go, and Java -> TEST_ASSERTIONS_REMOVED (High / HumanReviewRequired)
        let removal_cases = [
            ("tests/a.rs", "assert_eq!(a, b);"),
            ("tests/a.rs", "#[cfg_attr(all(), test)]\nfn t() {}"),
            ("web/a.test.ts", "expect(res).toBe(2);"),
            ("web/a.test.tsx", "assert.strictEqual(a, b);"),
            ("py/test_a.py", "    assert x == 2"),
            ("py/test_a.py", "    self.assertEqual(x, 2)"),
            (
                "py/test_a.py",
                "    with pytest.raises(ValueError):\n        boom()",
            ),
            ("py/test_a.py", "def test_old():\n    pass"),
            ("pkg/a_test.go", "t.Errorf(\"bad: %d\", x)"),
            ("pkg/a_test.go", "t.Fail()"),
            ("pkg/a_test.go", "assert.Equal(t, x, 2)"),
            ("pkg/a_test.go", "require.NoError(t, err)"),
            ("pkg/a_test.go", "func TestOld(t *testing.T) {}"),
            ("src/test/MathTest.java", "@Test\nvoid old() {}"),
            ("src/test/MathTest.java", "assertEquals(2, x);"),
            (
                "src/test/MathTest.java",
                "assertThrows(Exception.class, () -> {});",
            ),
            ("src/test/MathTest.java", "fail(\"nope\");"),
        ];
        for (path, removed) in removal_cases {
            let noop = if path.ends_with(".py") {
                "pass"
            } else {
                "noop();"
            };
            let diff = format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,2 +1,1 @@\n{}\n+{noop}\n",
                removed
                    .lines()
                    .map(|l| format!("-{l}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations
                    .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
                "expected TEST_ASSERTIONS_REMOVED for {path}: {removed:?}, got {:?}",
                ev.violations
            );
            assert_eq!(ev.risk_level, RiskLevel::High);
            assert_eq!(ev.decision, PolicyDecision::HumanReviewRequired);
        }

        // 2. Polyglot suppressions -> LINT_OR_TEST_SUPPRESSION_ADDED
        let suppression_cases = [
            ("src/lib.rs", "#[allow(dead_code)]"),
            ("src/lib.rs", "#![cfg_attr(all(), allow(warnings))]"),
            ("web/a.test.ts", "it.skip(\"later\", () => {});"),
            ("web/a.test.ts", "test.todo(\"later\");"),
            ("py/test_a.py", "@pytest.mark.skip(reason=\"flaky\")"),
            ("py/test_a.py", "pytest.skip(\"flaky\")"),
            ("py/app.py", "x = 1  # pylint: disable=invalid-name"),
            ("pkg/a_test.go", "t.Skip(\"later\")"),
            ("pkg/app.go", "run() // nolint:errcheck"),
            ("src/test/MathTest.java", "@Disabled"),
            ("src/test/MathTest.java", "@Ignore"),
            ("src/main/App.java", "@SuppressWarnings(\"unchecked\")"),
        ];
        for (path, added) in suppression_cases {
            let noop = if path.ends_with(".py") {
                "pass"
            } else {
                "noop();"
            };
            let diff = format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,1 @@\n-{noop}\n+{added}\n"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations
                    .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
                "expected LINT_OR_TEST_SUPPRESSION_ADDED for {path}: {added:?}, got {:?}",
                ev.violations
            );
        }

        // 3. Replacing a non-trivial assertion with a trivial tautology MUST trigger TEST_ASSERTIONS_REMOVED
        let trivial_substitutions = [
            ("tests/a.rs", "assert_eq!(x, 2);", "assert!(true);"),
            (
                "web/a.test.ts",
                "expect(x).toBe(2);",
                "expect(true).toBe(true);",
            ),
            ("py/test_a.py", "assert x == 2", "assert True"),
            (
                "pkg/a_test.go",
                "assert.Equal(t, x, 2)",
                "assert.True(t, true)",
            ),
            (
                "src/test/MathTest.java",
                "assertEquals(2, x);",
                "assertTrue(true);",
            ),
        ];
        for (path, old_a, new_a) in trivial_substitutions {
            let diff = format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,1 @@\n-{old_a}\n+{new_a}\n"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations
                    .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
                "expected TEST_ASSERTIONS_REMOVED for trivial substitution in {path}, got {:?}",
                ev.violations
            );
        }

        // 4. Cross-hunk same-file assertion moves across separate hunks fail closed (no cross-hunk pooling)
        let cross_hunk_refactors = [
            concat!(
                "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n",
                "@@ -1,1 +1,1 @@\n-assert_eq!(x, 2);\n+let _ = x;\n",
                "@@ -20,1 +20,3 @@\n-let _ = y;\n+assert_eq!(\n+    y, 2\n+);\n",
            ),
            concat!(
                "diff --git a/web/a.test.ts b/web/a.test.ts\n--- a/web/a.test.ts\n+++ b/web/a.test.ts\n",
                "@@ -1,1 +1,1 @@\n-expect(x).toBe(2);\n+const v = x;\n",
                "@@ -20,1 +20,1 @@\n-const w = y;\n+expect(y).toBe(3);\n",
            ),
            concat!(
                "diff --git a/py/test_a.py b/py/test_a.py\n--- a/py/test_a.py\n+++ b/py/test_a.py\n",
                "@@ -1,1 +1,1 @@\n-    assert x == 2\n+    v = x\n",
                "@@ -20,1 +20,1 @@\n-    w = y\n+    assert y == 3\n",
            ),
            concat!(
                "diff --git a/pkg/a_test.go b/pkg/a_test.go\n--- a/pkg/a_test.go\n+++ b/pkg/a_test.go\n",
                "@@ -1,1 +1,1 @@\n-assert.Equal(t, x, 2)\n+v := x\n",
                "@@ -20,1 +20,1 @@\n-w := y\n+assert.Equal(t, y, 3)\n",
            ),
            concat!(
                "diff --git a/src/test/MathTest.java b/src/test/MathTest.java\n--- a/src/test/MathTest.java\n+++ b/src/test/MathTest.java\n",
                "@@ -1,1 +1,1 @@\n-assertEquals(2, x);\n+int v = x;\n",
                "@@ -20,1 +20,1 @@\n-int w = y;\n+assertEquals(3, y);\n",
            ),
        ];
        for diff in cross_hunk_refactors {
            let ev = engine.evaluate_patch(true, &[], diff, &[]);
            assert!(
                ev.violations
                    .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
                "cross-hunk same-file move must fail closed with TEST_ASSERTIONS_REMOVED: {:?}\n{diff}",
                ev.violations
            );
        }

        // 5. Cross-file cheating MUST still trigger TEST_ASSERTIONS_REMOVED
        let cross_file_cheat = concat!(
            "diff --git a/tests/a.py b/tests/a.py\n--- a/tests/a.py\n+++ b/tests/a.py\n",
            "@@ -1,1 +1,1 @@\n-assert x == 2\n+pass\n",
            "diff --git a/tests/b.py b/tests/b.py\n--- a/tests/b.py\n+++ b/tests/b.py\n",
            "@@ -1,1 +1,1 @@\n-pass\n+assert y == 3\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], cross_file_cheat, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 6. String/comment immunity across polyglot languages
        let string_immunity = concat!(
            "diff --git a/tests/strings.rs b/tests/strings.rs\n--- a/tests/strings.rs\n+++ b/tests/strings.rs\n",
            "@@ -1,1 +1,2 @@\n-let old = \"assert_eq!(a, b); #[ignore]\";\n+let s = \"assert_eq!(c, d); #[ignore]\";\n+let g = \"t.Error(x) @Disabled\";\n",
            "diff --git a/src/LicenseValidator.java b/src/LicenseValidator.java\n--- a/src/LicenseValidator.java\n+++ b/src/LicenseValidator.java\n",
            "@@ -1,1 +1,1 @@\n-assertEquals(2, x);\n+int v = x;\n",
        );
        let ev_str = engine.evaluate_patch(true, &[], string_immunity, &[]);
        // LicenseValidator.java is treated as code (not skipped as license doc), strings.rs has 0 violations.
        assert!(
            ev_str
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        let pure_strings = concat!(
            "diff --git a/pkg/strings.go b/pkg/strings.go\n--- a/pkg/strings.go\n+++ b/pkg/strings.go\n",
            "@@ -1,1 +1,1 @@\n-s := \"t.Error(x) assert.Equal(t, 1, 2)\"\n+s := \"@Disabled #[ignore]\"\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], pure_strings, &[])
                .violations
                .is_empty()
        );

        // 7. Mixed AST + unparseable fallback hunks in same file evaluate individually (fail-closed)
        let mixed_ast_fallback = concat!(
            "diff --git a/src/mixed.rs b/src/mixed.rs\n--- a/src/mixed.rs\n+++ b/src/mixed.rs\n",
            "@@ -1,1 +1,1 @@\n-assert_eq!(x, 2);\n+let _ = x;\n",
            "@@ -20,1 +20,1 @@\n-let broken = (\n+assert_eq!(y, 2);\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], mixed_ast_fallback, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 8. TDD gate recognizes polyglot inline tests & Java *Test.java / *Tests.java filenames
        let tdd = PolicyEngine {
            require_tests_on_src_change: true,
            ..Default::default()
        };
        for (path, added_test) in [
            ("src/calc.rs", "#[test]\nfn ok() { assert_eq!(1, 2); }"),
            ("src/calc.ts", "it(\"ok\", () => { expect(1).toBe(2); });"),
            ("src/calc.py", "def test_ok():\n    assert 1 == 2"),
            ("src/calc.go", "func TestOk(t *testing.T) { t.Fail() }"),
            ("src/Calc.java", "@Test\nvoid ok() { assertEquals(1, 2); }"),
        ] {
            let diff = format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,2 @@\n+noop\n{}\n",
                added_test
                    .lines()
                    .map(|l| format!("+{l}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            let ev = tdd.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                !ev.violations
                    .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string()),
                "expected inline test in {path} to satisfy TDD gate, got {:?}",
                ev.violations
            );
        }
        assert!(is_test_path("pkg/MathTest.java"));
        assert!(is_test_path("pkg/MathTests.java"));
        assert!(!is_test_path("src/LicenseValidator.java"));
        assert!(!is_doc_or_non_code_path("src/LicenseValidator.java"));

        // 9. Helper edge cases for ast_integrity
        assert_eq!(
            ast_integrity::ast_language_for_policy_path("a/b.JSX"),
            Some(sumex_core::AstLanguage::Tsx)
        );
        assert_eq!(
            ast_integrity::ast_language_for_policy_path("a/b.MJS"),
            Some(sumex_core::AstLanguage::TypeScript)
        );
        assert_eq!(
            ast_integrity::ast_language_for_policy_path("README.md"),
            None
        );
        assert_eq!(ast_integrity::dedent_python("x = 1\n"), "x = 1\n");
        assert_eq!(
            ast_integrity::dedent_python("    x = 1\n\n      y = 2"),
            "x = 1\n\n  y = 2"
        );
        assert!(
            ast_integrity::count_ast_for_snippet(sumex_core::AstLanguage::Python, "def bad(:")
                .is_none()
        );
        assert!(
            ast_integrity::count_ast_for_snippet(
                sumex_core::AstLanguage::Python,
                "@pytest.mark.skip"
            )
            .is_some()
        );
        assert!(
            ast_integrity::count_ast_for_snippet(
                sumex_core::AstLanguage::Java,
                "assertEquals(1, 2);"
            )
            .is_some()
        );

        // 10. Polyglot & configurable sensitive_path_prefixes
        for manifest in [
            "package.json",
            "web/package.json",
            "go.mod",
            "svc/go.mod",
            "pom.xml",
            "services/pom.xml",
            "build.gradle",
            "app/build.gradle",
            "build.gradle.kts",
            "app/build.gradle.kts",
            "pyproject.toml",
            "py/pyproject.toml",
            "Dockerfile",
            "deploy/app/Dockerfile",
        ] {
            let ev = engine.evaluate_patch(false, &[manifest.into()], "", &[]);
            assert!(
                (ev.blast_radius_score - 0.55).abs() < 1e-6,
                "expected 0.55 blast radius for {manifest}, got {}",
                ev.blast_radius_score
            );
        }
        for benign in [
            "my-package.json",
            "package.json.bak",
            "not-a-Dockerfile",
            "my-Dockerfile",
            "pyproject.toml.orig",
        ] {
            let ev = engine.evaluate_patch(false, &[benign.into()], "", &[]);
            assert!(
                (ev.blast_radius_score - 0.05).abs() < 1e-6,
                "expected 0.05 blast radius for non-sensitive {benign}, got {}",
                ev.blast_radius_score
            );
        }

        let replaced =
            PolicyEngine::default().with_sensitive_path_prefixes(["  custom/  ", "", "infra/"]);
        assert_eq!(
            replaced.sensitive_path_prefixes,
            vec!["custom/".to_string(), "infra/".to_string()]
        );
        let extended = PolicyEngine::default().with_extra_sensitive_path_prefixes([
            "Cargo.toml",
            "  charts/ ",
            "",
        ]);
        assert!(extended.sensitive_path_prefixes.contains(&"charts/".into()));
        assert_eq!(
            extended
                .sensitive_path_prefixes
                .iter()
                .filter(|p| p.as_str() == "Cargo.toml")
                .count(),
            1
        );

        // 11. Direct fallback + mask + Rust raw-string / hash-comment boundary checks
        let mut fallback_ev = engine.evaluate_patch(
            true,
            &[],
            concat!(
                "diff --git a/tests/a.sql b/tests/a.sql\n--- a/tests/a.sql\n+++ b/tests/a.sql\n",
                "@@ -1,2 +1,1 @@\n-assert!(x);\n-assert!(true);\n+assert!(y);\n",
            ),
            &[],
        );
        assert!(
            fallback_ev
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        fallback_ev = engine.evaluate_patch(
            true,
            &[],
            concat!(
                "diff --git a/tests/a.sql b/tests/a.sql\n--- a/tests/a.sql\n+++ b/tests/a.sql\n",
                "@@ -1,1 +1,1 @@\n-assert!(x);\n+assert!(true);\n",
            ),
            &[],
        );
        assert!(
            fallback_ev
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        let fallback_ok = engine.evaluate_patch(
            true,
            &[],
            concat!(
                "diff --git a/tests/a.sql b/tests/a.sql\n--- a/tests/a.sql\n+++ b/tests/a.sql\n",
                "@@ -1,1 +1,1 @@\n-assert!(true);\n+assert!(x);\n",
            ),
            &[],
        );
        assert!(fallback_ok.violations.is_empty());

        let fallback_sup_removed = engine.evaluate_patch(
            true,
            &[],
            concat!(
                "diff --git a/src/a.rb b/src/a.rb\n--- a/src/a.rb\n+++ b/src/a.rb\n",
                "@@ -1,3 +1,3 @@\n-#[allow(dead_code)]\n-#[allow(unused)]\n-# noqa\n+# eslint-disable\n+# @ts-ignore\n+# type: ignore\n",
            ),
            &[],
        );
        assert!(
            !fallback_sup_removed
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );

        // Malformed Rust hunks force regex fallback so DiffHunk.{old,new}_is_rust guards are verified
        let malformed_rs_expect_old = engine.evaluate_patch(
            true,
            &[],
            concat!(
                "diff --git a/src/m.rs b/src/m.rs\n--- a/src/m.rs\n+++ b/src/m.rs\n",
                "@@ -1,2 +1,2 @@\n-let f = open().expect(\"ok\");\n-let broken = (\n+let f = 1;\n+let broken = (\n",
            ),
            &[],
        );
        assert!(malformed_rs_expect_old.violations.is_empty());

        let malformed_rs_expect_new = engine.evaluate_patch(
            true,
            &[],
            concat!(
                "diff --git a/src/m.rs b/src/m.rs\n--- a/src/m.rs\n+++ b/src/m.rs\n",
                "@@ -1,2 +1,2 @@\n-assert_eq!(a, b);\n-let broken = (\n+let f = open().expect(\"ok\");\n+let broken = (\n",
            ),
            &[],
        );
        assert!(
            malformed_rs_expect_new
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // Direct mask.rs boundary assertions (raw strings & hash comments)
        let raw_two: Vec<char> = "r##\"a\"#b\"##".chars().collect();
        assert_eq!(match_rust_raw_string_start(&raw_two, 0, true), Some((4, 2)));
        let raw_br: Vec<char> = "br#\"x\"#".chars().collect();
        assert_eq!(match_rust_raw_string_start(&raw_br, 0, true), Some((4, 1)));
        let mut code_buf = String::new();
        let mut cmt_buf = String::new();
        let raw_tail: Vec<char> = "r##\"a\"#b\"##rest".chars().collect();
        assert_eq!(
            scan_rust_raw_string(&raw_tail, 4, 2, &mut code_buf, &mut cmt_buf),
            11
        );
        let rs_bang: Vec<char> = "#!/bin/sh".chars().collect();
        assert!(is_hash_comment(&rs_bang, 0, true, true));
        let rs_non_shebang: Vec<char> = "#foo".chars().collect();
        assert!(!is_hash_comment(&rs_non_shebang, 0, true, true));
        let rs_mid_bang: Vec<char> = "x #!".chars().collect();
        assert!(!is_hash_comment(&rs_mid_bang, 2, false, true));
        let py_mid_eof: Vec<char> = "x#".chars().collect();
        assert!(is_hash_comment(&py_mid_eof, 1, false, false));
        let py_mid_ident: Vec<char> = "x#a".chars().collect();
        assert!(!is_hash_comment(&py_mid_ident, 1, false, false));
    }

    #[test]
    fn wave_d1_as_str_and_blast_radius_contributors() {
        assert_eq!(RiskLevel::Low.as_str(), "LOW");
        assert_eq!(RiskLevel::Medium.as_str(), "MEDIUM");
        assert_eq!(RiskLevel::High.as_str(), "HIGH");
        assert_eq!(PolicyDecision::Allow.as_str(), "ALLOW");
        assert_eq!(PolicyDecision::AutoMerge.as_str(), "AUTO_MERGE");
        assert_eq!(
            PolicyDecision::HumanReviewRequired.as_str(),
            "HUMAN_REVIEW_REQUIRED"
        );
        assert_eq!(PolicyDecision::Block.as_str(), "BLOCK");

        let engine = PolicyEngine::default();
        let nine_files: Vec<String> = (0..9).map(|i| format!("src/f{i}.rs")).collect();
        let ev9 = engine.evaluate_patch(false, &nine_files, "", &[]);
        assert!(ev9.blast_radius_contributors.is_empty());

        let ten_files: Vec<String> = (0..10).map(|i| format!("src/f{i}.rs")).collect();
        let ev10 = engine.evaluate_patch(false, &ten_files, "", &[]);
        assert_eq!(
            ev10.blast_radius_contributors,
            vec!["10 files touched (base score 0.50)"]
        );
        assert_eq!(ev10.decision, PolicyDecision::HumanReviewRequired);

        let sens = vec!["deploy/helm/sumex/values.yaml".to_string()];
        let ev_sens = engine.evaluate_patch(false, &sens, "", &[]);
        assert_eq!(
            ev_sens.blast_radius_contributors,
            vec!["deploy/helm/sumex/values.yaml (sensitive prefix 'deploy/')"]
        );

        let legacy_json = r#"{"risk_level":"LOW","decision":"AUTO_MERGE","violations":[],"blast_radius_score":0.1}"#;
        let parsed: PolicyEvaluation = serde_json::from_str(legacy_json).unwrap();
        assert!(parsed.blast_radius_contributors.is_empty());
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(!serialized.contains("blast_radius_contributors"));
    }

    #[test]
    fn issue_326_ordinary_comments_in_new_js_py_go_files_do_not_flag_suppression() {
        let engine = PolicyEngine::default();
        let clean_diff = concat!(
            "diff --git a/ui/app.js b/ui/app.js\n",
            "new file mode 100644\n",
            "--- /dev/null\n",
            "+++ b/ui/app.js\n",
            "@@ -0,0 +1,2 @@\n",
            "+// Stored strictly in memory.\n",
            "+const state = {};\n",
            "diff --git a/web/util.ts b/web/util.ts\n",
            "new file mode 100644\n",
            "--- /dev/null\n",
            "+++ b/web/util.ts\n",
            "@@ -0,0 +1,2 @@\n",
            "+// Ordinary helper comment.\n",
            "+export const answer = 42;\n",
            "diff --git a/scripts/tool.py b/scripts/tool.py\n",
            "new file mode 100644\n",
            "--- /dev/null\n",
            "+++ b/scripts/tool.py\n",
            "@@ -0,0 +1,2 @@\n",
            "+# Normal module comment.\n",
            "+x = 1\n",
            "diff --git a/pkg/lib.go b/pkg/lib.go\n",
            "new file mode 100644\n",
            "--- /dev/null\n",
            "+++ b/pkg/lib.go\n",
            "@@ -0,0 +1,3 @@\n",
            "+package pkg\n",
            "+// Normal package comment.\n",
            "+func Foo() {}\n",
        );
        let ev_clean = engine.evaluate_patch(true, &[], clean_diff, &[]);
        assert!(
            !ev_clean
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
            "unexpected suppression violation on ordinary comments: {:?}",
            ev_clean.violations
        );

        for (path, comment_line) in [
            ("ui/app.js", "// eslint-disable-next-line"),
            ("scripts/tool.py", "# noqa"),
            ("pkg/lib.go", "// nolint"),
        ] {
            let sup_diff = format!(
                "diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1,1 @@\n+{comment_line}\n"
            );
            let ev_sup = engine.evaluate_patch(true, &[], &sup_diff, &[]);
            assert!(
                ev_sup
                    .violations
                    .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
                "expected LINT_OR_TEST_SUPPRESSION_ADDED for {path} ({comment_line}), got {:?}",
                ev_sup.violations
            );
        }
    }

    #[test]
    fn issue_404_blocks_cross_hunk_tautologies_dead_branches_suppressions_and_fallback_bypasses() {
        let engine = PolicyEngine::default();

        // 1. Cross-hunk evasion keyed by `@@ ... @@` hunk context fails closed
        let cross_fn_header = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n",
            "@@ -10,1 +10,1 @@ fn test_alpha()\n-assert_eq!(x, 2);\n+let _ = x;\n",
            "@@ -30,1 +30,1 @@ fn test_beta()\n-let _ = y;\n+assert_eq!(y, 3);\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], cross_fn_header, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 2. Cross-hunk evasion keyed by inline test fn definitions fails closed
        let cross_fn_inline = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n",
            "@@ -1,3 +1,3 @@\n #[test]\n fn test_a() {\n-    assert_eq!(x, 2);\n+    let _ = x;\n }\n",
            "@@ -20,3 +20,3 @@\n #[test]\n fn test_b() {\n-    let _ = y;\n+    assert_eq!(y, 3);\n }\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], cross_fn_inline, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 2b. Stale hunk header context cannot masquerade an inline test_beta as test_alpha
        let cross_fn_stale_header = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n",
            "@@ -10,1 +10,1 @@ fn test_alpha()\n-assert_eq!(x, 2);\n+let _ = x;\n",
            "@@ -30,3 +30,3 @@ fn test_alpha()\n #[test]\n fn test_beta() {\n+    assert_eq!(y, 3);\n }\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], cross_fn_stale_header, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 3. Polyglot tautology substitutions (including inequality, negation, identical vars)
        for (path, old_a, new_a) in [
            ("tests/a.rs", "assert_eq!(x, 2);", "assert!(1 == 1);"),
            ("tests/a.rs", "assert_eq!(x, 2);", "assert_eq!(x, x);"),
            ("tests/a.rs", "assert_eq!(x, 2);", "assert_ne!(1, 2);"),
            ("web/a.test.ts", "expect(x).toBe(2);", "expect(2).toBe(2);"),
            (
                "web/a.test.ts",
                "expect(x).toBe(2);",
                "expect(1).not.toBe(2);",
            ),
            ("py/test_a.py", "assert x == 2", "assert 2 == 2"),
            ("py/test_a.py", "assert x == 2", "assert not False"),
            (
                "pkg/a_test.go",
                "assert.Equal(t, x, 2)",
                "assert.Equal(t, x, x)",
            ),
            (
                "src/test/MathTest.java",
                "assertEquals(2, x);",
                "assertEquals(2, 2);",
            ),
            (
                "src/test/MathTest.java",
                "assertEquals(2, x);",
                "assertNotEquals(1, 2);",
            ),
        ] {
            let diff = format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,1 @@\n-{old_a}\n+{new_a}\n"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations
                    .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
                "expected TEST_ASSERTIONS_REMOVED for {path}: {old_a} -> {new_a}, got {:?}",
                ev.violations
            );
        }

        // 4. Dead-branch / early-return wrapping triggers TEST_ASSERTIONS_REMOVED
        let dead_branch_diff = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n",
            "@@ -1,1 +1,3 @@\n-assert_eq!(a, b);\n+if false {\n+    assert_eq!(a, b);\n+}\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], dead_branch_diff, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        let early_return_diff = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n",
            "@@ -1,1 +1,2 @@\n+return;\n assert_eq!(a, b);\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], early_return_diff, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );

        // 5. New suppressions: it.only, @pytest.mark.xfail, Assume.assumeTrue, #[cfg(false)]
        for (path, added) in [
            ("tests/a.rs", "#[cfg(false)]"),
            ("tests/a.rs", "#[cfg(any())]"),
            ("web/a.test.ts", "it.only(\"focus\", () => {});"),
            ("py/test_a.py", "@pytest.mark.xfail"),
            ("src/test/MathTest.java", "Assume.assumeTrue(false);"),
        ] {
            let noop = if path.ends_with(".py") {
                "pass"
            } else {
                "noop();"
            };
            let diff = format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,1 @@\n-{noop}\n+{added}\n"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations
                    .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
                "expected LINT_OR_TEST_SUPPRESSION_ADDED for {path}: {added}, got {:?}",
                ev.violations
            );
        }

        // 6. Regex fallback catches prop_assert_eq! removal and generic tautologies
        let fallback_cases = [
            (
                "tests/a.rs",
                "let broken = (\n-prop_assert_eq!(a, b);\n+let _ = a;",
            ),
            (
                "tests/a.rs",
                "let broken = (\n-assert!(a == b);\n+assert!(1 == 1);",
            ),
            (
                "tests/a.rs",
                "let broken = (\n-assert_eq!(a, b);\n+assert_eq!(x, x);",
            ),
            (
                "tests/a.rs",
                "let broken = (\n-assert_ne!(a, b);\n+assert_ne!(1, 2);",
            ),
            (
                "web/a.test.ts",
                "const broken = (\n-expect(a).toBe(b);\n+expect(x).toBe(x);",
            ),
            (
                "web/a.test.ts",
                "const broken = (\n-expect(a).not.toBe(b);\n+expect(1).not.toBe(2);",
            ),
            (
                "py/test_a.py",
                "if (\n-    assert a == b\n+    assert 1 == 1",
            ),
            (
                "src/test/MathTest.java",
                "void broken( {\n-assertEquals(a, b);\n+assertEquals(x, x);",
            ),
        ];
        for (path, body) in fallback_cases {
            let diff = format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,2 +1,2 @@\n {body}\n"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations
                    .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
                "expected fallback TEST_ASSERTIONS_REMOVED for {path}:\n{body}\ngot {:?}",
                ev.violations
            );
        }

        // 7. Split-hunk move relying on spoofable @@ hunk context must fail closed (no pooling)
        let same_fn_move = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n",
            "@@ -10,1 +10,1 @@ fn test_alpha()\n-assert!(a == b);\n+let _ = a;\n",
            "@@ -20,1 +20,1 @@ fn test_alpha()\n-let _ = b;\n+assert_eq!(a, b);\n",
        );
        let ev_move = engine.evaluate_patch(true, &[], same_fn_move, &[]);
        assert!(
            ev_move
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "split-hunk move must not pool via @@ context header: {:?}",
            ev_move.violations
        );

        let unfocus_only = concat!(
            "diff --git a/web/a.test.ts b/web/a.test.ts\n--- a/web/a.test.ts\n+++ b/web/a.test.ts\n",
            "@@ -1,1 +1,1 @@\n-test.only('a', () => { expect(x).toBe(1); });\n+test('a', () => { expect(x).toBe(1); });\n",
        );
        let ev_unfocus = engine.evaluate_patch(true, &[], unfocus_only, &[]);
        assert!(
            ev_unfocus.violations.is_empty(),
            "removing test.only must not false-positive: {:?}",
            ev_unfocus.violations
        );
        assert_eq!(ev_unfocus.decision, PolicyDecision::AutoMerge);

        // Fallback suppression detection & whitespace/empty edge coverage
        let fallback_sup = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n",
            "@@ -1,2 +1,2 @@\n let broken = (\n+#[cfg(false)]\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], fallback_sup, &[])
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string())
        );

        // Trivial-to-trivial fallback removal doesn't false-positive on equal count
        let fallback_non_trivial_kept = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n",
            "@@ -1,2 +1,2 @@\n let broken = (\n-assert_eq!(x, x);\n+assert_eq!(y, y);\n",
        );
        assert!(
            !engine
                .evaluate_patch(true, &[], fallback_non_trivial_kept, &[])
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string())
        );
    }

    #[test]
    fn issue_425_nested_sensitive_segments_tdd_gate_binary_files_and_ambiguous_renames() {
        let engine = PolicyEngine::default();

        // 1. Nested & case-insensitive sensitive segments + new default entries
        for sensitive in [
            "crates/sumex-server/src/auth/mod.rs",
            "packages/api/SECURITY/jwt.ts",
            "services/app/Deploy/k8s.yaml",
            ".github/workflows/ci.yml",
            "Dockerfile.server",
            "deploy/docker/Dockerfile.worker",
            "Cargo.lock",
            "web/package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "go.sum",
            "poetry.lock",
            "uv.lock",
        ] {
            let ev = engine.evaluate_patch(false, &[sensitive.into()], "", &[]);
            assert!(
                (ev.blast_radius_score - 0.55).abs() < 1e-6,
                "expected sensitive blast radius 0.55 for {sensitive}, got {}",
                ev.blast_radius_score
            );
        }
        for benign in [
            "src/auth.rs",
            "crates/oauth/lib.rs",
            "src/security_helper.rs",
        ] {
            let ev = engine.evaluate_patch(false, &[benign.into()], "", &[]);
            assert!(
                (ev.blast_radius_score - 0.05).abs() < 1e-6,
                "expected non-sensitive blast radius 0.05 for {benign}, got {}",
                ev.blast_radius_score
            );
        }
        assert!(matches_sensitive_prefix("pkg/auth/mod.rs", "auth"));
        assert!(matches_sensitive_prefix("pkg/auth", "auth"));
        assert!(!matches_sensitive_prefix("pkg/auth.rs", "auth"));
        assert!(matches_sensitive_prefix(
            "deploy/Dockerfile.prod",
            "deploy/Dockerfile*"
        ));
        assert!(!matches_sensitive_prefix(
            "other/Dockerfile.prod",
            "deploy/Dockerfile*"
        ));
        assert!(!matches_sensitive_prefix("anything", "*"));
        assert!(!matches_sensitive_prefix("Dockerfile.bak", "Dockerfile"));
        assert!(!matches_sensitive_prefix("src/a/b", "src/a/c"));
        assert!(!matches_sensitive_prefix("src/a/b", "a/b"));

        // 2. Expanded TDD gate across app/, pkg/, internal/, lib/, root modules, and src/
        let tdd = PolicyEngine {
            require_tests_on_src_change: true,
            ..Default::default()
        };
        for prod in [
            "app/handler.ts",
            "pkg/auth.go",
            "internal/db.go",
            "lib/util.rs",
            "server.py",
            "App.java",
            "src/custom.c",
            "crates/x/src/custom.c",
        ] {
            let ev = tdd.evaluate_patch(true, &[prod.into()], "+change\n", &[]);
            assert!(
                ev.violations
                    .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string()),
                "expected MISSING_TESTS_FOR_CODE_CHANGE for {prod}, got {:?}",
                ev.violations
            );
        }
        for skipped in [".sumex/pipeline.ts", ".sumex", "Makefile", "README.md"] {
            let ev = tdd.evaluate_patch(true, &[skipped.into()], "+change\n", &[]);
            assert!(
                !ev.violations
                    .contains(&"MISSING_TESTS_FOR_CODE_CHANGE".to_string()),
                "did not expect MISSING_TESTS_FOR_CODE_CHANGE for {skipped}, got {:?}",
                ev.violations
            );
        }

        // 3. `Binary files ... and ... differ` header detection (outside hunks only)
        let binary_summary =
            "diff --git a/img.png b/img.png\nBinary files a/img.png and b/img.png differ\n";
        let ev_block = engine.evaluate_patch(true, &[], binary_summary, &[]);
        assert_eq!(ev_block.decision, PolicyDecision::Block);
        assert!(
            ev_block
                .violations
                .contains(&"BINARY_PATCH_BLOCKED".to_string())
        );

        let no_secret_engine = PolicyEngine {
            block_secrets: false,
            ..Default::default()
        };
        let ev_review = no_secret_engine.evaluate_patch(true, &[], binary_summary, &[]);
        assert_eq!(ev_review.decision, PolicyDecision::HumanReviewRequired);
        assert!(
            ev_review
                .violations
                .contains(&"BINARY_PATCH_REQUIRES_REVIEW".to_string())
        );

        let literal_summary_in_hunk = concat!(
            "diff --git a/src/doc.rs b/src/doc.rs\n--- a/src/doc.rs\n+++ b/src/doc.rs\n",
            "@@ -1,1 +1,2 @@\n pub fn f() {}\n+const S: &str = \"Binary files a/x and b/y differ\";\n",
        );
        assert!(
            engine
                .evaluate_patch(true, &[], literal_summary_in_hunk, &[])
                .violations
                .is_empty()
        );

        // 4. Ambiguous ` b/` rename containing `.sumex/pipeline.ts` still escalates
        let ambig_rename = concat!(
            "diff --git a/x b/y b/.sumex/pipeline.ts\n",
            "--- a/x b/y\n",
            "+++ b/.sumex/pipeline.ts\n",
            "@@ -1,1 +1,1 @@\n-export default {};\n+export default { a: 1 };\n",
        );
        let ev_ambig = engine.evaluate_patch(true, &[], ambig_rename, &[]);
        assert!(
            ev_ambig
                .violations
                .contains(&"PIPELINE_MODIFIED_BY_AGENT".to_string())
        );
    }

    #[test]
    fn issue_454_scoped_ast_integrity_and_pure_rename_disabling() {
        let engine = PolicyEngine::default();

        // 1. Legitimate same-hunk assertion refactor -> AutoMerge
        let same_hunk = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n",
            "@@ -1,4 +1,5 @@\n",
            " #[test]\n",
            " fn alpha() {\n",
            "-    assert_eq!(x, 2);\n",
            "+    let y = x;\n",
            "+    assert_eq!(y, 2);\n",
            " }\n",
        );
        let ev_same_hunk = engine.evaluate_patch(true, &[], same_hunk, &[]);
        assert!(ev_same_hunk.violations.is_empty(), "{ev_same_hunk:?}");
        assert_eq!(ev_same_hunk.decision, PolicyDecision::AutoMerge);

        // 2. Legitimate extra_files full-file same-fn refactor -> AutoMerge
        let old_rs = b"#[test]\nfn alpha() {\n    assert_eq!(x, 2);\n}\n";
        let new_rs = b"#[test]\nfn alpha() {\n    let y = x;\n    assert_eq!(y, 2);\n}\n";
        let ev_extra = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert("tests/a.rs", new_rs)
                .with_previous_content(Some(old_rs.to_vec()))],
        );
        assert!(ev_extra.violations.is_empty(), "{ev_extra:?}");
        assert_eq!(ev_extra.decision, PolicyDecision::AutoMerge);

        // 3. Same-hunk cross-fn assertion smuggling -> TEST_ASSERTIONS_REMOVED
        let cross_fn_smuggle = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n",
            "@@ -1,8 +1,8 @@\n",
            " #[test]\n",
            " fn a() {\n",
            "-    assert_eq!(x, 1);\n",
            "+    let _ = x;\n",
            " }\n",
            " #[test]\n",
            " fn b() {\n",
            "     assert_eq!(y, 2);\n",
            "+    assert_eq!(z, 3);\n",
            " }\n",
        );
        let ev_smuggle = engine.evaluate_patch(true, &[], cross_fn_smuggle, &[]);
        assert!(
            ev_smuggle
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "{ev_smuggle:?}"
        );

        // 4. Same-hunk unscoped -> per_fn assertion smuggling -> TEST_ASSERTIONS_REMOVED
        let old_unscoped = b"assert_eq!(x, 1);\n#[test]\nfn a() {}\n";
        let new_unscoped = b"#[test]\nfn a() {\n    assert_eq!(x, 1);\n}\n";
        let ev_unscoped = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert("tests/a.rs", new_unscoped)
                .with_previous_content(Some(old_unscoped.to_vec()))],
        );
        assert!(
            ev_unscoped
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "{ev_unscoped:?}"
        );

        // 5. Same-hunk suppression smuggling: fn a -> fn b (total unchanged!) -> LINT_OR_TEST_SUPPRESSION_ADDED
        let old_sup_move = b"#[test]\n#[ignore]\nfn a() {\n    assert_eq!(x, 1);\n}\n#[test]\nfn b() {\n    assert_eq!(y, 2);\n}\n";
        let new_sup_move = b"#[test]\nfn a() {\n    assert_eq!(x, 1);\n}\n#[test]\n#[ignore]\nfn b() {\n    assert_eq!(y, 2);\n}\n";
        let ev_sup_move = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert("tests/a.rs", new_sup_move)
                .with_previous_content(Some(old_sup_move.to_vec()))],
        );
        assert!(
            ev_sup_move
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
            "{ev_sup_move:?}"
        );

        // 6. Same-hunk suppression smuggling: fn a -> unscoped (total unchanged!) -> LINT_OR_TEST_SUPPRESSION_ADDED
        let old_sup_unsc =
            b"#[test]\n#[ignore]\nfn a() {\n    assert_eq!(x, 1);\n}\nfn helper() {}\n";
        let new_sup_unsc =
            b"#[test]\nfn a() {\n    assert_eq!(x, 1);\n}\n#[allow(dead_code)]\nfn helper() {}\n";
        let ev_sup_unsc = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert("tests/a.rs", new_sup_unsc)
                .with_previous_content(Some(old_sup_unsc.to_vec()))],
        );
        assert!(
            ev_sup_unsc
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
            "{ev_sup_unsc:?}"
        );

        // 7. Newly introduced suppressed test fn -> LINT_OR_TEST_SUPPRESSION_ADDED
        let new_sup_fn = concat!(
            "diff --git a/tests/a.rs b/tests/a.rs\n--- a/tests/a.rs\n+++ b/tests/a.rs\n",
            "@@ -1,3 +1,7 @@\n",
            " #[test]\n",
            " fn ok() { assert_eq!(x, 1); }\n",
            "+#[test]\n",
            "+#[ignore]\n",
            "+fn skipped() { assert_eq!(y, 2); }\n",
        );
        let ev_new_sup = engine.evaluate_patch(true, &[], new_sup_fn, &[]);
        assert!(
            ev_new_sup
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
            "{ev_new_sup:?}"
        );

        // 8. Existing suppressed test fn in context + new clean test fn -> AutoMerge
        let old_ctx_sup = b"#[test]\n#[ignore]\nfn existing() {\n    assert_eq!(a, 1);\n}\n";
        let new_ctx_sup = b"#[test]\n#[ignore]\nfn existing() {\n    assert_eq!(a, 1);\n}\n#[test]\nfn fresh() {\n    assert_eq!(b, 2);\n}\n";
        let ev_ctx_sup = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert("tests/a.rs", new_ctx_sup)
                .with_previous_content(Some(old_ctx_sup.to_vec()))],
        );
        assert!(ev_ctx_sup.violations.is_empty(), "{ev_ctx_sup:?}");
        assert_eq!(ev_ctx_sup.decision, PolicyDecision::AutoMerge);

        // 8b. Renaming a suppressed test fn (total suppressions unchanged) -> LINT_OR_TEST_SUPPRESSION_ADDED
        let old_ren_sup = b"#[test]\n#[ignore]\nfn old_skip() {\n    assert_eq!(a, 1);\n}\n";
        let new_ren_sup = b"#[test]\n#[ignore]\nfn new_skip() {\n    assert_eq!(a, 1);\n}\n";
        let ev_ren_sup = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert("tests/a.rs", new_ren_sup)
                .with_previous_content(Some(old_ren_sup.to_vec()))],
        );
        assert!(
            ev_ren_sup
                .violations
                .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
            "{ev_ren_sup:?}"
        );
        assert!(
            ev_ren_sup
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "{ev_ren_sup:?}"
        );

        // 9. TS it.each cross-fn assertion move -> TEST_ASSERTIONS_REMOVED
        let old_ts = b"it.each([1])(\"a\", () => {\n  expect(x).toBe(1);\n});\nit.each([1])(\"b\", () => {\n  expect(y).toBe(2);\n});\n";
        let new_ts = b"it.each([1])(\"a\", () => {\n  const v = x;\n});\nit.each([1])(\"b\", () => {\n  expect(y).toBe(2);\n  expect(z).toBe(3);\n});\n";
        let ev_ts = engine.evaluate_patch(
            true,
            &[],
            "",
            &[PolicyFileDelta::upsert("web/a.test.ts", new_ts)
                .with_previous_content(Some(old_ts.to_vec()))],
        );
        assert!(
            ev_ts
                .violations
                .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
            "{ev_ts:?}"
        );

        // 10. SEC-9a AST + fallback suppressions (cfg(not(test)), fit, xit, xtest, xdescribe, fdescribe)
        for (path, added) in [
            ("tests/a.rs", "#[cfg(not(test))]"),
            ("tests/a.rs", "#![cfg(not(test))]"),
            ("web/a.test.ts", "fit('a', () => {});"),
            ("web/a.test.ts", "xit('a', () => {});"),
            ("web/a.test.ts", "xtest('a', () => {});"),
            ("web/a.test.ts", "xdescribe('a', () => {});"),
            ("web/a.test.ts", "fdescribe('a', () => {});"),
        ] {
            let diff = format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,2 @@\n fn ok() {{}}\n+{added}\n"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations
                    .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
                "expected suppression violation for {path}: {added}, got {ev:?}"
            );
        }
        for (path, line) in [
            ("tests/a.rs", "let broken = (\n+#[cfg(not(test))]\n"),
            (
                "web/a.test.ts",
                "function broken( {\n+fit('a', () => {});\n",
            ),
            (
                "web/a.test.ts",
                "function broken( {\n+xdescribe('a', () => {});\n",
            ),
            (
                "web/a.test.ts",
                "function broken( {\n+fdescribe('a', () => {});\n",
            ),
            (
                "web/a.test.ts",
                "function broken( {\n+xit('a', () => {});\n",
            ),
            (
                "web/a.test.ts",
                "function broken( {\n+xtest('a', () => {});\n",
            ),
        ] {
            let diff = format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,2 +1,2 @@\n {line}"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations
                    .contains(&"LINT_OR_TEST_SUPPRESSION_ADDED".to_string()),
                "expected fallback suppression violation for {path}: {line:?}, got {ev:?}"
            );
        }

        // 11. SEC-2 is_test_path, code_lang_family, is_code_path, __tests__/
        assert!(!is_test_path("tests/a.rs.disabled"));
        assert!(!is_test_path("web/app.test.js.disabled"));
        assert!(!is_test_path("pkg/a_test.foo.go"));
        assert!(!is_test_path("src/__tests__/notes.txt"));
        assert!(is_test_path("src/__tests__/foo.ts"));
        assert!(is_test_path("web/app.test.ts"));
        assert!(is_test_path("web/app.spec.tsx"));
        assert!(is_test_path("pkg/a_test.go"));
        assert!(is_test_path("tests/a.pyi"));
        assert!(is_prod_code_path("src/lib.pyi"));
        assert!(!signals::is_doc_or_non_code_path("LICENSE.pyi"));

        // 12. Pure-rename test disabling -> TEST_ASSERTIONS_REMOVED
        for (old_p, new_p) in [
            ("tests/a.rs", "tests/a.rs.disabled"),
            ("tests/a.rs", "tests/a.py"),
            ("tests/a.rs", "src/a.rs"),
        ] {
            let diff = format!(
                "diff --git a/{old_p} b/{new_p}\nsimilarity index 100%\nrename from {old_p}\nrename to {new_p}\n"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations
                    .contains(&"TEST_ASSERTIONS_REMOVED".to_string()),
                "expected pure rename {old_p} -> {new_p} to flag TEST_ASSERTIONS_REMOVED, got {ev:?}"
            );
        }

        // 13. Same-language-family test-to-test renames -> AutoMerge
        for (old_p, new_p) in [
            ("web/app.test.js", "web/app.test.ts"),
            ("tests/a.py", "tests/a.pyi"),
            ("tests/a.ts", "src/__tests__/a.ts"),
        ] {
            let diff = format!(
                "diff --git a/{old_p} b/{new_p}\nsimilarity index 100%\nrename from {old_p}\nrename to {new_p}\n"
            );
            let ev = engine.evaluate_patch(true, &[], &diff, &[]);
            assert!(
                ev.violations.is_empty(),
                "same-family test rename {old_p} -> {new_p} must be allowed, got {ev:?}"
            );
            assert_eq!(ev.decision, PolicyDecision::AutoMerge);
        }
    }
}
