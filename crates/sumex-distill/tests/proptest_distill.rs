// SPDX-License-Identifier: Apache-2.0

use proptest::prelude::*;
use sumex_core::DistillerKind;
use sumex_distill::{
    DistillRequest, MAX_DIAG_HINT_BYTES, MAX_DIAG_MESSAGE_BYTES, MAX_DIAG_SNIPPET_BYTES,
    distill_output, estimate_tokens,
};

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
    fn distill_output_never_panics_and_caps_diagnostics(
        kind_idx in 0usize..9,
        stdout in proptest::collection::vec(any::<u8>(), 0..512),
        stderr in proptest::collection::vec(any::<u8>(), 0..512),
        max_diagnostics in 0usize..=64,
        max_tokens in proptest::option::of(0usize..=512),
    ) {
        let kind = match kind_idx {
            0 => DistillerKind::Auto,
            1 => DistillerKind::Cargo,
            2 => DistillerKind::Tsc,
            3 => DistillerKind::Jest,
            4 => DistillerKind::Pytest,
            5 => DistillerKind::Go,
            6 => DistillerKind::Junit,
            7 => DistillerKind::Sarif,
            _ => DistillerKind::Generic,
        };
        let distilled = distill_output(&DistillRequest {
            run_id: "run_prop",
            step_id: "step_prop",
            kind: &kind,
            raw_stdout: &stdout,
            raw_stderr: &stderr,
            raw_log_cas_hash: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            workspace_root: None,
            max_diagnostics,
            max_tokens,
        });
        prop_assert!(distilled.diagnostics.len() <= max_diagnostics);
        if let Some(budget) = max_tokens
            && !distilled.diagnostics.is_empty()
        {
            prop_assert!(estimate_tokens(distilled.compression.distilled_bytes) <= budget);
        }
        for d in &distilled.diagnostics {
            prop_assert!(d.message.len() <= MAX_DIAG_MESSAGE_BYTES);
            prop_assert!(d.hint.as_ref().is_none_or(|h| h.len() <= MAX_DIAG_HINT_BYTES));
            prop_assert!(
                d.ast_context
                    .as_ref()
                    .is_none_or(|c| c.snippet.len() <= MAX_DIAG_SNIPPET_BYTES)
            );
        }
        prop_assert_eq!(distilled.compression.raw_bytes, stdout.len() + stderr.len());
    }
}
