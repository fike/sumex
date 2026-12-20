// SPDX-License-Identifier: Apache-2.0

use std::time::{Duration, Instant};
use sumex_core::{
    ActionKeyInputs, AstLanguage, WorkspaceFileIndex, default_action_platform, public_api_hash,
};

#[test]
fn workspace_index_incremental_exact_cas_and_ast_early_cutoff_perf_gate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    std::fs::create_dir_all(root.join("crates/upstream/src")).expect("mkdir upstream");
    std::fs::create_dir_all(root.join("crates/app/src")).expect("mkdir app");
    std::fs::create_dir_all(root.join("packages/ui/src")).expect("mkdir ui");

    for i in 0..100 {
        std::fs::write(
            root.join(format!("crates/upstream/src/m{i}.rs")),
            format!("pub fn f{i}(x: u32) -> u32 {{ x.wrapping_add({i}) }}\n"),
        )
        .expect("write rust upstream");
        std::fs::write(
            root.join(format!("packages/ui/src/c{i}.ts")),
            format!("export function g{i}(x: number): number {{ return x + {i}; }}\n"),
        )
        .expect("write ts upstream");
    }
    std::fs::write(
        root.join("crates/app/src/main.rs"),
        "pub fn entry() -> u32 { 0 }\n",
    )
    .expect("write app");

    let mut full_idx = WorkspaceFileIndex::scan(root).expect("scan 201 files");
    let self_inputs = vec!["crates/app/**/*.rs".to_string()];
    let iface_inputs = vec![
        "crates/upstream/**/*.rs".to_string(),
        "packages/ui/**/*.ts".to_string(),
    ];
    let cmd = vec!["cargo".to_string(), "test".to_string()];
    let platform = default_action_platform();
    let base_inputs = ActionKeyInputs {
        step_id: "app-test",
        command: &cmd,
        workdir: ".",
        self_inputs: &self_inputs,
        upstream_inputs: &iface_inputs,
        platform: &platform,
        ..ActionKeyInputs::default()
    };

    // 1. EXACT_CAS: identical re-scan must hit 100% of the time.
    let exact_1 = full_idx
        .compute_scoped_action_key(&base_inputs)
        .expect("exact key 1");
    let exact_2 = WorkspaceFileIndex::scan(root)
        .expect("rescan")
        .compute_scoped_action_key(&base_inputs)
        .expect("exact key 2");
    assert_eq!(exact_1, exact_2, "EXACT_CAS must hit on identical inputs");

    // 2. AST_EARLY_CUTOFF baseline key.
    let langs = vec!["rust".to_string(), "typescript".to_string()];
    let ast_base = full_idx
        .compute_ast_action_key(root, &base_inputs, &langs)
        .expect("ast base")
        .expect("ast supported");

    // 3. Body-only edits on upstream Rust + TS files must preserve AST key and match full scan.
    let mut inc_idx = full_idx.clone();
    std::fs::write(
        root.join("crates/upstream/src/m0.rs"),
        "pub fn f0(x: u32) -> u32 { let y = x; y + 0 }\n",
    )
    .expect("edit rust body");
    std::fs::write(
        root.join("packages/ui/src/c0.ts"),
        "export function g0(x: number): number { const y = x; return y + 0; }\n",
    )
    .expect("edit ts body");
    inc_idx
        .refresh_paths(
            root,
            &[
                "crates/upstream/src/m0.rs".to_string(),
                "packages/ui/src/c0.ts".to_string(),
            ],
        )
        .expect("incremental refresh");
    let rescan_after_body = WorkspaceFileIndex::scan(root).expect("rescan after body");
    assert_eq!(
        inc_idx.tree_hash(),
        rescan_after_body.tree_hash(),
        "incremental refresh_paths must match full scan tree_hash"
    );
    assert_eq!(
        inc_idx
            .compute_scoped_action_key(&base_inputs)
            .expect("inc exact key"),
        rescan_after_body
            .compute_scoped_action_key(&base_inputs)
            .expect("full exact key"),
        "incremental refresh_paths must match full scan action_key"
    );
    let ast_body_edit = inc_idx
        .compute_ast_action_key(root, &base_inputs, &langs)
        .expect("ast body edit")
        .expect("ast supported");
    assert_eq!(
        ast_base, ast_body_edit,
        "AST_EARLY_CUTOFF must hit across body-only upstream edits"
    );

    // 4. Public signature edit must invalidate AST_EARLY_CUTOFF.
    std::fs::write(
        root.join("crates/upstream/src/m0.rs"),
        "pub fn f0(x: u64) -> u64 { x }\n",
    )
    .expect("edit rust sig");
    inc_idx
        .refresh_paths(root, &["crates/upstream/src/m0.rs".to_string()])
        .expect("refresh sig");
    let ast_sig_edit = inc_idx
        .compute_ast_action_key(root, &base_inputs, &langs)
        .expect("ast sig edit")
        .expect("ast supported");
    assert_ne!(
        ast_base, ast_sig_edit,
        "AST_EARLY_CUTOFF must invalidate on public signature edits"
    );

    // 5. Linear O(N) scaling regression gate on a 1,000-item private dependency chain.
    let mut big_chain = String::new();
    for i in 0..1_000 {
        if i == 999 {
            big_chain.push_str(&format!("type T{i} = u64;\n"));
        } else {
            big_chain.push_str(&format!("type T{i} = T{};\n", i + 1));
        }
    }
    big_chain.push_str("pub fn api(x: T0) -> u64 { x }\n");
    let start = Instant::now();
    let hash = public_api_hash(AstLanguage::Rust, &big_chain);
    let elapsed = start.elapsed();
    assert!(!hash.starts_with("exact:"));
    assert!(
        elapsed < Duration::from_secs(5),
        "1000-item AST private chain took too long (expected linear scaling): {elapsed:?}"
    );
}
