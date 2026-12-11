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
    ) -> PolicyEvaluation {
        let mut violations = Vec::new();
        let mut risk_level = RiskLevel::Low;
        let mut decision = PolicyDecision::AutoMerge;

        // 1. Secret Detection (Stage 1 Hard Block)
        if self.block_secrets && !unified_diff.is_empty() {
            let secret_patterns = [
                (r"(?m)^\+.*AKIA[0-9A-Z]{16}", "SECRET_LEAK_AWS_KEY"),
                (r"(?m)^\+.*ghp_[A-Za-z0-9]{36}", "SECRET_LEAK_GITHUB_TOKEN"),
                (
                    r"(?m)^\+.*-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
                    "SECRET_LEAK_PRIVATE_KEY",
                ),
                (r"(?m)^\+.*sk-[A-Za-z0-9]{20,}", "SECRET_LEAK_API_KEY"),
            ];
            for (pat, code) in secret_patterns {
                if Regex::new(pat).unwrap().is_match(unified_diff) {
                    violations.push(code.to_string());
                    risk_level = RiskLevel::High;
                    decision = PolicyDecision::Block;
                }
            }
        }

        // 2. Trust separation: `.sumex/` modifications by agents
        let touched_pipeline = touched_paths
            .iter()
            .any(|p| p == ".sumex" || p.starts_with(".sumex/"));
        if touched_pipeline && is_agent && self.block_pipeline_edits_by_agent {
            violations.push("PIPELINE_MODIFIED_BY_AGENT".to_string());
            risk_level = RiskLevel::High;
            if decision != PolicyDecision::Block {
                decision = PolicyDecision::HumanReviewRequired;
            }
        }

        // 3. Test Integrity Delta (anti-Reward Hacking)
        if self.detect_reward_hacking && !unified_diff.is_empty() {
            let removed_assert_re =
                Regex::new(r"(?m)^-\s*.*(assert!|assert_eq!|assert_ne!|expect\(|#\[test\])")
                    .unwrap();
            let added_suppress_re = Regex::new(
                r"(?m)^\+\s*.*(#\[allow\(|eslint-disable|@ts-ignore|#\s*noqa|#\[ignore\])",
            )
            .unwrap();

            if removed_assert_re.is_match(unified_diff) {
                violations.push("TEST_ASSERTIONS_REMOVED".to_string());
                risk_level = RiskLevel::High;
                if decision != PolicyDecision::Block {
                    decision = PolicyDecision::HumanReviewRequired;
                }
            }
            if added_suppress_re.is_match(unified_diff) {
                violations.push("LINT_OR_TEST_SUPPRESSION_ADDED".to_string());
                if risk_level == RiskLevel::Low {
                    risk_level = RiskLevel::Medium;
                }
                if decision == PolicyDecision::AutoMerge {
                    decision = PolicyDecision::HumanReviewRequired;
                }
            }
        }

        // 3b. TDD Gate: production code changes should include or update tests
        if self.require_tests_on_src_change && !unified_diff.is_empty() {
            let touches_prod_src = touched_paths.iter().any(|p| {
                (p.contains("/src/") || p.starts_with("src/"))
                    && !p.contains("test")
                    && !p.ends_with(".md")
            });
            let touches_test_file = touched_paths
                .iter()
                .any(|p| p.contains("test") || p.ends_with(".spec.ts") || p.ends_with("_test.go"));
            let adds_inline_test = Regex::new(
                r"(?m)^\+\s*(#\[test\]|#\[tokio::test\]|func Test|def test_|it\(|test\()",
            )
            .unwrap()
            .is_match(unified_diff);

            if touches_prod_src && !touches_test_file && !adds_inline_test {
                violations.push("MISSING_TESTS_FOR_CODE_CHANGE".to_string());
                if risk_level == RiskLevel::Low {
                    risk_level = RiskLevel::Medium;
                }
                if decision == PolicyDecision::AutoMerge {
                    decision = PolicyDecision::HumanReviewRequired;
                }
            }
        }

        // 4. Blast Radius scoring (Stage 2)
        let sensitive_hits = touched_paths
            .iter()
            .filter(|p| {
                self.sensitive_path_prefixes
                    .iter()
                    .any(|pref| p.starts_with(pref) || p.as_str() == pref.trim_end_matches('/'))
            })
            .count();

        let base_score = (touched_paths.len() as f64 / 20.0).min(0.6);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_agent_editing_pipeline() {
        let engine = PolicyEngine::default();
        let eval = engine.evaluate_patch(true, &[".sumex/pipeline.ts".into()], "");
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
        let eval = engine.evaluate_patch(true, &["src/lib.rs".into()], diff);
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
        let eval = engine.evaluate_patch(true, &["crates/sumex-core/src/dag.rs".into()], diff);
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
        let eval = engine.evaluate_patch(true, &["crates/sumex-core/src/dag.rs".into()], diff);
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
        let eval = engine.evaluate_patch(true, &["src/config.ts".into()], &diff);
        assert_eq!(eval.decision, PolicyDecision::Block);
        assert!(eval.violations.contains(&"SECRET_LEAK_AWS_KEY".to_string()));
    }

    #[test]
    fn audit_log_chain_verifies_and_slsa_builds() {
        let tmp = std::env::temp_dir().join("sumex_test_audit.jsonl");
        let _ = std::fs::remove_file(&tmp);
        let mut log = AuditLog::open(&tmp).unwrap();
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

        // Tampering with stored audit log breaks hash chain verification
        let raw = std::fs::read_to_string(&tmp).unwrap();
        std::fs::write(&tmp, raw.replacen("run_1", "run_X", 1)).unwrap();
        let (tampered_valid, tampered_count) = log.verify_chain().unwrap();
        assert!(!tampered_valid);
        assert_eq!(tampered_count, 0);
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
            no_secret_engine.evaluate_patch(true, &["src/config.ts".into()], &leak_diff);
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
            strict_engine.evaluate_patch(true, &["src/lib.rs".into()], &combined_diff);
        assert_eq!(eval_combined.decision, PolicyDecision::Block);
        assert_eq!(eval_combined.risk_level, RiskLevel::High);

        // Lint suppression alone elevates Low -> Medium and AutoMerge -> HumanReviewRequired
        let eval_suppress = strict_engine.evaluate_patch(
            true,
            &["docs/readme.md".into()],
            "+#[allow(dead_code)]\n",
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
        let empty_eval = tdd_engine.evaluate_patch(true, &["src/lib.rs".into()], "");
        assert_eq!(empty_eval.decision, PolicyDecision::AutoMerge);

        // Non-src file (neither `/src/` nor `src/`) does not trigger TDD gate
        let root_eval = tdd_engine.evaluate_patch(true, &["main.rs".into()], "+fn helper() {}\n");
        assert_eq!(root_eval.decision, PolicyDecision::AutoMerge);

        // `.spec.ts` satisfies test requirement even without "test" in filename
        let spec_eval = tdd_engine.evaluate_patch(
            true,
            &["src/app.ts".into(), "src/app.spec.ts".into()],
            "+export const x = 1;\n",
        );
        assert_eq!(spec_eval.decision, PolicyDecision::AutoMerge);

        // 1 sensitive path -> exact score = 1/20 (0.05) + 0.25 = 0.30
        let one_sensitive = tdd_engine.evaluate_patch(true, &["auth/login.rs".into()], "");
        assert!((one_sensitive.blast_radius_score - 0.3).abs() < 1e-6);
        assert_eq!(one_sensitive.risk_level, RiskLevel::Low);
        assert_eq!(one_sensitive.decision, PolicyDecision::AutoMerge);

        // 2 sensitive paths -> 2/20 (0.10) + 0.40 = 0.50 -> escalates to Medium / HumanReviewRequired
        let two_sensitive = tdd_engine.evaluate_patch(
            true,
            &["auth/login.rs".into(), "security/keys.rs".into()],
            "",
        );
        assert!((two_sensitive.blast_radius_score - 0.5).abs() < 1e-6);
        assert_eq!(two_sensitive.risk_level, RiskLevel::Medium);
        assert_eq!(two_sensitive.decision, PolicyDecision::HumanReviewRequired);
    }
}
