// SPDX-License-Identifier: Apache-2.0

use proptest::prelude::*;
use sumex_policy::{PolicyDecision, PolicyEngine, PolicyFileDelta, RiskLevel, SecretVault};

fn proptest_cfg() -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&c| c > 0)
        .unwrap_or(64);
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(proptest_cfg())]

    #[test]
    fn evaluate_patch_never_panics_and_bounds_blast_radius(
        is_agent in any::<bool>(),
        paths in proptest::collection::vec("[a-zA-Z0-9_./-]{0,32}", 0..8),
        diff in ".*",
        extra in proptest::collection::vec(
            ("[a-zA-Z0-9_./-]{1,24}", proptest::collection::vec(any::<u8>(), 0..64)),
            0..4
        ),
    ) {
        let engine = PolicyEngine::default();
        let deltas: Vec<PolicyFileDelta> = extra
            .into_iter()
            .map(|(p, b)| PolicyFileDelta::upsert(p, b))
            .collect();
        let eval = engine.evaluate_patch(is_agent, &paths, &diff, &deltas);
        prop_assert!(eval.blast_radius_score.is_finite());
        prop_assert!((0.0..=1.0).contains(&eval.blast_radius_score));
    }

    #[test]
    fn adding_aws_or_gh_secret_monotonically_blocks(
        is_agent in any::<bool>(),
        use_aws in any::<bool>(),
        aws_tail in "[0-9A-Z]{16}",
        gh_tail in "[A-Za-z0-9_]{24}",
        benign_prefix in "[a-zA-Z0-9_= ]{0,24}",
    ) {
        let aws_prefix = ["AK", "IA"].concat();
        let gh_prefix = ["gh", "p_"].concat();
        let token = if use_aws {
            format!("{aws_prefix}{aws_tail}")
        } else {
            format!("{gh_prefix}{gh_tail}")
        };
        let diff = format!("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n+{benign_prefix}{token}\n");
        let engine = PolicyEngine::default();
        let eval = engine.evaluate_patch(is_agent, &["src/lib.rs".into()], &diff, &[]);
        prop_assert_eq!(eval.decision, PolicyDecision::Block);
        prop_assert_eq!(eval.risk_level, RiskLevel::High);
    }

    #[test]
    fn secret_vault_redact_removes_registered_secret_and_is_idempotent(
        secret in "[a-z0-9]{10,24}",
        before in "[a-zA-Z0-9 \n:-]{0,32}",
        middle in "[a-zA-Z0-9 \n:-]{0,32}",
        after in "[a-zA-Z0-9 \n:-]{0,32}",
    ) {
        let mut vault = SecretVault::new();
        vault.insert("TEST_TOK", &secret);
        let text = format!("{before}{secret}{middle}{secret}{after}");
        let once = vault.redact_str(&text);
        prop_assert!(!once.contains(&secret));
        let twice = vault.redact_str(&once);
        prop_assert_eq!(twice, once);
    }
}
