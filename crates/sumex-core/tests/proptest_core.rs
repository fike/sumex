// SPDX-License-Identifier: Apache-2.0

use proptest::prelude::*;
use std::path::Path;
use sumex_core::ast::{AstLanguage, public_api_hash};
use sumex_core::boundary::{SafeGitRev, Sha256Digest, ValidatedGlob, WorkspaceRelPath};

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
    fn public_api_hash_never_panics_and_is_deterministic(
        lang_idx in 0usize..6,
        src in ".*",
    ) {
        let lang = match lang_idx {
            0 => AstLanguage::Rust,
            1 => AstLanguage::TypeScript,
            2 => AstLanguage::Tsx,
            3 => AstLanguage::Python,
            4 => AstLanguage::Go,
            _ => AstLanguage::Java,
        };
        let h1 = public_api_hash(lang, &src);
        let h2 = public_api_hash(lang, &src);
        prop_assert_eq!(&h1, &h2);
        let hex_part = h1.strip_prefix("exact:").unwrap_or(&h1);
        prop_assert!(
            hex_part.len() == 64 && hex_part.bytes().all(|b| b.is_ascii_hexdigit()),
            "unexpected public_api_hash format: {h1}"
        );
    }

    #[test]
    fn public_api_hash_ignores_rust_and_ts_body_only_edits(
        v1 in -10_000i32..10_000,
        v2 in -10_000i32..10_000,
    ) {
        let rs_a = format!("pub fn compute() -> i64 {{\n    let a = {v1};\n    a as i64\n}}\n");
        let rs_b = format!("pub fn compute() -> i64 {{\n    // internal comment\n    let b = {v2};\n    b as i64\n}}\n");
        prop_assert_eq!(
            public_api_hash(AstLanguage::Rust, &rs_a),
            public_api_hash(AstLanguage::Rust, &rs_b),
        );

        let ts_a = format!("export function compute(): number {{\n  return {v1};\n}}\n");
        let ts_b = format!("export function compute(): number {{\n  /* note */\n  return {v2};\n}}\n");
        prop_assert_eq!(
            public_api_hash(AstLanguage::TypeScript, &ts_a),
            public_api_hash(AstLanguage::TypeScript, &ts_b),
        );
    }

    #[test]
    fn boundary_newtypes_never_panic_and_enforce_invariants(
        raw in ".*",
        hex64 in "[0-9a-f]{64}",
        seg in "[a-zA-Z0-9_.-]{1,12}",
        rev_body in "[a-zA-Z0-9._/-]{1,20}",
    ) {
        let _ = Sha256Digest::parse(&raw);
        let _ = WorkspaceRelPath::parse(&raw);
        let _ = SafeGitRev::parse(&raw);
        let _ = ValidatedGlob::parse(&raw);

        let digest = Sha256Digest::parse(&hex64).expect("valid 64-hex digest");
        prop_assert_eq!(digest.hex(), hex64.as_str());
        let prefixed = Sha256Digest::parse(&digest.prefixed()).expect("prefixed digest round-trip");
        prop_assert_eq!(prefixed.hex(), digest.hex());

        let abs_path = format!("/{seg}");
        let trav_path = format!("{seg}/../{seg}");
        let nul_path = format!("{seg}\0bad");
        prop_assert!(WorkspaceRelPath::parse(&abs_path).is_err());
        prop_assert!(WorkspaceRelPath::parse(&trav_path).is_err());
        prop_assert!(WorkspaceRelPath::parse(&nul_path).is_err());

        let leading_dash = format!("-{rev_body}");
        prop_assert!(SafeGitRev::parse(&leading_dash).is_err());
        let with_space = format!("ref {rev_body}");
        prop_assert!(SafeGitRev::parse(&with_space).is_err());
    }
}

#[test]
fn validated_glob_matches_normalized_relative_path() {
    let g = ValidatedGlob::parse("crates/**/*.rs").expect("valid glob");
    assert!(g.is_match(Path::new("crates/sumex-core/src/lib.rs")));
}
