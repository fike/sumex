// SPDX-License-Identifier: Apache-2.0

mod cache;
mod diff_parse;
mod git;
mod index;
mod outputs;
mod virtual_ws;

pub use cache::{
    BASE_TREE_TEMPDIR_PREFIX, BaseTreeCacheStats, CachedWorkspaceProvider,
    DEFAULT_BASE_TREE_CACHE_CAPACITY, MaterializedBaseTree, WorkspaceProvider,
    global_workspace_provider, sweep_stale_tempdirs,
};
pub use diff_parse::{contains_git_binary_patch, extract_touched_paths_from_diff};
pub use git::{
    DEFAULT_GIT_LOCAL_TIMEOUT, DEFAULT_GIT_MAX_STDERR_BYTES, DEFAULT_GIT_MAX_STDOUT_BYTES,
    DEFAULT_GIT_TAR_TIMEOUT, SCRUBBED_GIT_ENV_VARS, is_safe_repo_slug, is_scrubbed_git_config_env,
    is_valid_git_oid, run_command_with_timeout, safe_directory_for_path, scrub_git_env,
};
pub use index::{
    ActionKeyInputs, WorkspaceFileIndex, default_action_platform, read_full_unix_mode,
};
pub use outputs::{
    CollectedOutput, DEFAULT_MAX_OUTPUT_FILE_BYTES, DEFAULT_MAX_TOTAL_OUTPUT_BYTES, OutputMatcher,
    build_output_globset, collect_declared_output_files, collect_declared_output_files_with_limits,
    write_declared_outputs, write_safe_output_file,
};
pub use virtual_ws::{StackPatch, VirtualWorkspace};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PatchError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsafe path in delta: {0}")]
    UnsafePath(String),
    #[error("invalid glob pattern: {0}")]
    InvalidGlob(#[from] globset::Error),
    #[error("failed to apply unified diff: {0}")]
    GitApplyFailed(String),
    #[error("stacked patch conflict on '{patch_id}': {reason}")]
    StackConflict { patch_id: String, reason: String },
    #[error("size limit exceeded: {0}")]
    SizeLimitExceeded(String),
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileDeltaOp {
    Upsert,
    Delete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDelta {
    pub path: String,
    pub op: FileDeltaOp,
    pub content: Vec<u8>,
    #[serde(default)]
    pub mode: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::cache::*;
    use super::git::*;
    use super::index::*;
    use super::outputs::*;
    use super::virtual_ws::*;
    use super::*;
    use crate::cas::sha256_hex;
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use sumex_diff::parse_diff_git_paths;

    #[test]
    fn materialize_applies_deltas_and_computes_ast_and_exact_keys() {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(base.path().join("src")).unwrap();
        std::fs::write(
            base.path().join("src/lib.rs"),
            "pub fn add(a: u32, b: u32) -> u32 { a + b }\n",
        )
        .unwrap();

        let ws1 = VirtualWorkspace::materialize(Some(base.path()), "", "", &[]).unwrap();
        let scoped_inputs = ActionKeyInputs {
            repo_id: "",
            step_id: "check",
            command: &["cargo".into()],
            workdir: ".",
            self_inputs: &["app/**/*.rs".into()],
            upstream_inputs: &["src/**/*.rs".into()],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        let k1 = ws1.compute_scoped_action_key(&scoped_inputs).unwrap();
        let ast1 = ws1
            .compute_ast_action_key(&scoped_inputs, &["rust".into()])
            .unwrap()
            .unwrap();

        // Body-only change in upstream `src/lib.rs`: exact key changes, AST key stays identical!
        let ws2 = VirtualWorkspace::materialize(
            Some(base.path()),
            "",
            "",
            &[FileDelta {
                path: "src/lib.rs".into(),
                op: FileDeltaOp::Upsert,
                content: b"pub fn add(a: u32, b: u32) -> u32 { let s = a + b; s }\n".to_vec(),
                mode: None,
            }],
        )
        .unwrap();
        let k2 = ws2.compute_scoped_action_key(&scoped_inputs).unwrap();
        let ast2 = ws2
            .compute_ast_action_key(&scoped_inputs, &["rust".into()])
            .unwrap()
            .unwrap();

        assert_ne!(k1, k2);
        assert_eq!(ast1, ast2);

        // Delete file delta
        let ws3 = VirtualWorkspace::materialize(
            Some(base.path()),
            "",
            "",
            &[FileDelta {
                path: "src/lib.rs".into(),
                op: FileDeltaOp::Delete,
                content: vec![],
                mode: None,
            }],
        )
        .unwrap();
        assert!(!ws3.root.join("src/lib.rs").exists());
    }

    #[test]
    fn materialize_rejects_path_traversal() {
        let err = VirtualWorkspace::materialize(
            None,
            "",
            "",
            &[FileDelta {
                path: "../escape.txt".into(),
                op: FileDeltaOp::Upsert,
                content: b"nope".to_vec(),
                mode: None,
            }],
        );
        assert!(matches!(err, Err(PatchError::UnsafePath(_))));
    }

    #[test]
    fn issue_67_materialize_stack_composes_layers_conflicts_and_rejects_escapes() {
        let base = tempfile::tempdir().unwrap();
        let repo = base.path();

        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_TERMINAL_PROMPT", "0")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        git(&["init"]);
        git(&["config", "user.email", "stack-test@example.com"]);
        git(&["config", "user.name", "Stack Test"]);
        git(&["config", "commit.gpgsign", "false"]);

        std::fs::write(repo.join("a.txt"), "base-a\n").unwrap();
        std::fs::write(repo.join("b.txt"), "base-b\n").unwrap();
        std::fs::write(repo.join("shared.txt"), "v0\n").unwrap();
        std::fs::write(repo.join("drop.txt"), "bye\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "base"]);

        // Empty layers slice reproduces base cleanly.
        let ws_empty = VirtualWorkspace::materialize_stack(Some(repo), "HEAD", &[]).unwrap();
        assert!(ws_empty.touched_paths.is_empty());
        assert_eq!(
            std::fs::read_to_string(ws_empty.root.join("a.txt")).unwrap(),
            "base-a\n"
        );

        let diff_p1 = "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-base-a\n+p1-a\n";
        let diff_p2 = "--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-base-b\n+p2-b\n";
        let extra_p1 = vec![FileDelta {
            path: "shared.txt".into(),
            op: FileDeltaOp::Upsert,
            content: b"v1\n".to_vec(),
            mode: None,
        }];
        let extra_p2 = vec![
            FileDelta {
                path: "shared.txt".into(),
                op: FileDeltaOp::Upsert,
                content: b"v2\n".to_vec(),
                mode: None,
            },
            FileDelta {
                path: "drop.txt".into(),
                op: FileDeltaOp::Delete,
                content: vec![],
                mode: None,
            },
        ];

        // Single-layer stack matches materialize parity.
        let ws_single =
            VirtualWorkspace::materialize(Some(repo), "HEAD", diff_p1, &extra_p1).unwrap();
        let ws_stack1 = VirtualWorkspace::materialize_stack(
            Some(repo),
            "HEAD",
            &[StackPatch {
                patch_id: "P1",
                unified_diff: diff_p1,
                extra_files: &extra_p1,
                apply_unified_diff: true,
            }],
        )
        .unwrap();
        assert_eq!(ws_single.virtual_tree_hash, ws_stack1.virtual_tree_hash);
        assert_eq!(ws_single.touched_paths, ws_stack1.touched_paths);

        // Two-layer stack composes P1 + P2 and preserves base preimage (`v0\n`) across overwrites.
        let ws_stack2 = VirtualWorkspace::materialize_stack(
            Some(repo),
            "HEAD",
            &[
                StackPatch {
                    patch_id: "P1",
                    unified_diff: diff_p1,
                    extra_files: &extra_p1,
                    apply_unified_diff: true,
                },
                StackPatch {
                    patch_id: "P2",
                    unified_diff: diff_p2,
                    extra_files: &extra_p2,
                    apply_unified_diff: true,
                },
            ],
        )
        .unwrap();
        assert_ne!(ws_stack1.virtual_tree_hash, ws_stack2.virtual_tree_hash);
        assert_eq!(
            std::fs::read_to_string(ws_stack2.root.join("a.txt")).unwrap(),
            "p1-a\n"
        );
        assert_eq!(
            std::fs::read_to_string(ws_stack2.root.join("b.txt")).unwrap(),
            "p2-b\n"
        );
        assert_eq!(
            std::fs::read_to_string(ws_stack2.root.join("shared.txt")).unwrap(),
            "v2\n"
        );
        assert!(!ws_stack2.root.join("drop.txt").exists());
        assert_eq!(
            ws_stack2
                .extra_file_preimages
                .get("shared.txt")
                .map(Vec::as_slice),
            Some(b"v0\n".as_slice())
        );
        assert_eq!(
            ws_stack2.touched_paths,
            vec!["a.txt", "b.txt", "drop.txt", "shared.txt"]
        );

        // Conflicting second layer returns StackConflict identifying P2_BAD.
        let conflict_diff = "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-base-a\n+bad-a\n";
        let err = VirtualWorkspace::materialize_stack(
            Some(repo),
            "HEAD",
            &[
                StackPatch {
                    patch_id: "P1",
                    unified_diff: diff_p1,
                    extra_files: &[],
                    apply_unified_diff: true,
                },
                StackPatch {
                    patch_id: "P2_BAD",
                    unified_diff: conflict_diff,
                    extra_files: &[],
                    apply_unified_diff: true,
                },
            ],
        );
        assert!(
            matches!(err, Err(PatchError::StackConflict { ref patch_id, .. }) if patch_id == "P2_BAD")
        );

        // Binary patch is rejected inside materialize_stack.
        let bin_err = VirtualWorkspace::materialize_stack(
            Some(repo),
            "HEAD",
            &[StackPatch {
                patch_id: "P_BIN",
                unified_diff: "diff --git a/bin b/bin\nGIT binary patch\nliteral 0\n",
                extra_files: &[],
                apply_unified_diff: true,
            }],
        );
        assert!(matches!(bin_err, Err(PatchError::GitApplyFailed(_))));

        // Cross-layer symlink escape: layer 1 adds a symlink via unified diff, rejected immediately.
        let symlink_diff = "diff --git a/escape b/escape\nnew file mode 120000\nindex 0000000..1111111\n--- /dev/null\n+++ b/escape\n@@ -0,0 +1 @@\n+/etc/passwd\n";
        let sym_err = VirtualWorkspace::materialize_stack(
            Some(repo),
            "HEAD",
            &[
                StackPatch {
                    patch_id: "P_SYM",
                    unified_diff: symlink_diff,
                    extra_files: &[],
                    apply_unified_diff: true,
                },
                StackPatch {
                    patch_id: "P_WRITE",
                    unified_diff: "",
                    extra_files: &[FileDelta {
                        path: "escape".into(),
                        op: FileDeltaOp::Upsert,
                        content: b"nope".to_vec(),
                        mode: None,
                    }],
                    apply_unified_diff: false,
                },
            ],
        );
        assert!(matches!(sym_err, Err(PatchError::UnsafePath(_))));
    }

    #[test]
    fn materialize_git_repo_handles_commit_diff_untracked_pipeline_and_filters() {
        let base = tempfile::tempdir().unwrap();
        let repo = base.path();

        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(repo)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };

        git(&["init"]);
        git(&["config", "user.email", "patch-test@example.com"]);
        git(&["config", "user.name", "Patch Test"]);

        std::fs::create_dir_all(repo.join("sub/src")).unwrap();
        std::fs::write(
            repo.join("sub/src/lib.rs"),
            "pub fn f(x: i32) -> i32 { x + 1 }\n",
        )
        .unwrap();
        std::fs::write(
            repo.join("sub/src/app.ts"),
            "export function g(x: number): number { return x + 1; }\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "init"]);

        // Dirty untracked files & noise dirs that must be excluded from git archive + hash/keys
        std::fs::create_dir_all(repo.join(".sumex")).unwrap();
        std::fs::write(repo.join(".sumex/pipeline.ts"), "// local pipeline").unwrap();
        std::fs::write(repo.join("dirty.txt"), "dirty").unwrap();
        std::fs::create_dir_all(repo.join("target/debug")).unwrap();
        std::fs::write(repo.join("target/debug/out.bin"), "bin").unwrap();
        std::fs::create_dir_all(repo.join("node_modules/pkg")).unwrap();
        std::fs::write(repo.join("node_modules/pkg/idx.js"), "js").unwrap();
        std::fs::create_dir_all(repo.join(".sumex-data")).unwrap();
        std::fs::write(repo.join(".sumex-data/cas.db"), "db").unwrap();

        // 1. Real git repo with HEAD extracts committed state + carries untracked .sumex/pipeline.ts
        let diff = "--- a/sub/src/lib.rs\n+++ b/sub/src/lib.rs\n@@ -1 +1 @@\n-pub fn f(x: i32) -> i32 { x + 1 }\n+pub fn f(x: i32) -> i32 { x + 2 }\n";
        let ws_head = VirtualWorkspace::materialize(Some(repo), "HEAD", diff, &[]).unwrap();
        assert!(ws_head.virtual_tree_hash.starts_with("sha256:"));
        assert_eq!(ws_head.touched_paths, vec!["sub/src/lib.rs"]);
        assert!(!ws_head.root.join("dirty.txt").exists());
        assert!(ws_head.root.join(".sumex/pipeline.ts").exists());
        assert!(
            std::fs::read_to_string(ws_head.root.join("sub/src/lib.rs"))
                .unwrap()
                .contains("x + 2")
        );

        // Trimmed unified_diff without trailing newline must still apply cleanly
        let trimmed_diff = diff.trim_end();
        let ws_trimmed =
            VirtualWorkspace::materialize(Some(repo), "HEAD", trimmed_diff, &[]).unwrap();
        assert!(
            std::fs::read_to_string(ws_trimmed.root.join("sub/src/lib.rs"))
                .unwrap()
                .contains("x + 2")
        );

        // If `.sumex/pipeline.ts` IS committed, local dirty version must NOT overwrite it
        git(&["add", ".sumex/pipeline.ts"]);
        git(&["commit", "-m", "add pipeline"]);
        std::fs::write(repo.join(".sumex/pipeline.ts"), "// dirty override").unwrap();
        let ws_committed = VirtualWorkspace::materialize(Some(repo), "HEAD", "", &[]).unwrap();
        assert_eq!(
            std::fs::read_to_string(ws_committed.root.join(".sumex/pipeline.ts")).unwrap(),
            "// local pipeline"
        );

        // Invalid diff fails with GitApplyFailed
        let bad = VirtualWorkspace::materialize(
            Some(repo),
            "HEAD",
            "--- a/missing.txt\n+++ b/missing.txt\n@@ -1 +1 @@\n-x\n+y\n",
            &[],
        );
        assert!(matches!(bad, Err(PatchError::GitApplyFailed(_))));

        // Invalid commit falls back to copy_tree (copies dirty.txt, excludes .git/target/node_modules/.sumex-data)
        let ws_fallback =
            VirtualWorkspace::materialize(Some(repo), "nonexistent-ref", "", &[]).unwrap();
        assert!(ws_fallback.root.join("dirty.txt").exists());
        assert!(!ws_fallback.root.join("target").exists());
        assert!(!ws_fallback.root.join("node_modules").exists());
        assert!(!ws_fallback.root.join(".sumex-data").exists());

        // Empty base_commit forces copy_tree directly
        let ws_empty = VirtualWorkspace::materialize(Some(repo), "", "", &[]).unwrap();
        assert!(ws_empty.root.join("dirty.txt").exists());
        assert_eq!(
            ws_empty.virtual_tree_hash,
            format!(
                "sha256:{}",
                WorkspaceFileIndex::scan(&ws_empty.root)
                    .unwrap()
                    .tree_hash()
            )
        );

        // Subdir inside git repo has no `.git` directly -> copy_tree (not archive parent repo)
        let ws_sub =
            VirtualWorkspace::materialize(Some(&repo.join("sub")), "HEAD", "", &[]).unwrap();
        assert!(ws_sub.root.join("src/lib.rs").exists());
        assert!(!ws_sub.root.join("sub").exists());

        // Action key + AST action key filter noise dirs & enforce enabled_languages + input_globs
        std::fs::create_dir_all(ws_sub.root.join("target/tmp")).unwrap();
        std::fs::write(ws_sub.root.join("target/tmp/a.rs"), "garbage").unwrap();
        std::fs::create_dir_all(ws_sub.root.join("node_modules/tmp")).unwrap();
        std::fs::write(ws_sub.root.join("node_modules/tmp/a.ts"), "garbage").unwrap();
        let k_all = ws_sub
            .compute_action_key("s", &["cmd".into()], ".", &[])
            .unwrap();
        assert!(k_all.starts_with("sha256:"));
        let k_sub_src = ws_sub
            .compute_action_key("s", &["cmd".into()], ".", &["src/lib.rs".into()])
            .unwrap();
        assert_ne!(k_all, k_sub_src);
        assert_ne!(
            ws_sub
                .compute_action_key("s2", &["cmd".into()], ".", &["src/lib.rs".into()])
                .unwrap(),
            k_sub_src
        );
        assert_ne!(
            ws_sub
                .compute_action_key("s", &["cmd2".into()], ".", &["src/lib.rs".into()])
                .unwrap(),
            k_sub_src
        );
        assert_ne!(
            ws_sub
                .compute_action_key("s", &["cmd".into()], "sub", &["src/lib.rs".into()])
                .unwrap(),
            k_sub_src
        );
        let sub_ast_inputs = ActionKeyInputs {
            repo_id: "",
            step_id: "s",
            command: &["cmd".into()],
            workdir: ".",
            self_inputs: &["self/**".into()],
            upstream_inputs: &["src/**".into()],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        let ast_rust_only = ws_sub
            .compute_ast_action_key(&sub_ast_inputs, &["rust".into()])
            .unwrap()
            .unwrap();
        assert!(ast_rust_only.starts_with("ast_sha256:"));
        // Changing ignored `target/` or `node_modules/` does not alter action or AST keys or tree_hash
        let h_before = WorkspaceFileIndex::scan(&ws_sub.root).unwrap().tree_hash();
        assert_eq!(h_before.len(), 64);
        std::fs::write(ws_sub.root.join("target/tmp/a.rs"), "changed").unwrap();
        std::fs::write(ws_sub.root.join("node_modules/tmp/a.ts"), "changed").unwrap();
        assert_eq!(
            WorkspaceFileIndex::scan(&ws_sub.root).unwrap().tree_hash(),
            h_before
        );
        assert_eq!(
            ws_sub
                .compute_action_key("s", &["cmd".into()], ".", &[])
                .unwrap(),
            k_all
        );
        assert_eq!(
            ws_sub
                .compute_ast_action_key(&sub_ast_inputs, &["rust".into()])
                .unwrap()
                .unwrap(),
            ast_rust_only
        );
        // Changing `.ts` body while only `rust` AST cutoff is enabled MUST invalidate `ast_rust_only` and `tree_hash`
        std::fs::write(
            ws_sub.root.join("src/app.ts"),
            "export function g(x: number): number { return x + 99; }\n",
        )
        .unwrap();
        assert_ne!(
            WorkspaceFileIndex::scan(&ws_sub.root).unwrap().tree_hash(),
            h_before
        );
        assert_ne!(
            ws_sub
                .compute_ast_action_key(&sub_ast_inputs, &["rust".into()])
                .unwrap()
                .unwrap(),
            ast_rust_only
        );

        // Materialize directly from a bare repository (`git clone --bare`) and verify ast_cache hit
        let bare = tempfile::tempdir().unwrap();
        let out = Command::new("git")
            .args([
                "clone",
                "--bare",
                &repo.to_string_lossy(),
                &bare.path().to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
        let mut ws_bare =
            VirtualWorkspace::materialize(Some(bare.path()), "HEAD", "", &[]).unwrap();
        assert!(ws_bare.root.join("sub/src/lib.rs").exists());

        let bare_ast_inputs = ActionKeyInputs {
            repo_id: "",
            step_id: "s",
            command: &["cmd".into()],
            workdir: ".",
            self_inputs: &["sub/self/**".into()],
            upstream_inputs: &["sub/src/**".into()],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        let k_cached1 = ws_bare
            .initial_index
            .compute_ast_action_key(&ws_bare.root, &bare_ast_inputs, &[])
            .unwrap()
            .unwrap();
        let k_empty_globs = ws_bare
            .initial_index
            .compute_action_key("s", &["cmd".into()], ".", &[])
            .unwrap();
        let k_wildcard_globs = ws_bare
            .initial_index
            .compute_action_key("s", &["cmd".into()], ".", &["**/*".into()])
            .unwrap();
        let k_subset_globs = ws_bare
            .initial_index
            .compute_action_key("s", &["cmd".into()], ".", &["sub/src/**".into()])
            .unwrap();
        assert!(k_empty_globs.starts_with("sha256:"));
        assert_eq!(k_empty_globs, k_wildcard_globs);
        assert_ne!(k_empty_globs, k_subset_globs);
        assert_eq!(
            ws_bare
                .initial_index
                .compute_ast_action_key(
                    &ws_bare.root,
                    &ActionKeyInputs {
                        repo_id: "",
                        step_id: "s",
                        command: &["cmd".into()],
                        workdir: ".",
                        self_inputs: &[],
                        upstream_inputs: &["sub/src/**".into()],
                        outputs: &[],
                        env_vars: &[],
                        ..Default::default()
                    },
                    &[],
                )
                .unwrap(),
            None
        );

        // Removing source file on disk proves second call serves from `ast_cache`
        std::fs::remove_file(ws_bare.root.join("sub/src/lib.rs")).unwrap();
        let k_cached2 = ws_bare
            .initial_index
            .compute_ast_action_key(&ws_bare.root, &bare_ast_inputs, &[])
            .unwrap()
            .unwrap();
        assert_eq!(k_cached1, k_cached2);

        // Verify `is_git_repo` detects normal/bare repos while rejecting partial directories
        let tmp_probe = tempfile::tempdir().unwrap();
        assert!(!is_git_repo(tmp_probe.path()));
        let head_only = tmp_probe.path().join("head_only");
        std::fs::create_dir_all(&head_only).unwrap();
        std::fs::write(head_only.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        assert!(!is_git_repo(&head_only));
        let obj_only = tmp_probe.path().join("obj_only");
        std::fs::create_dir_all(obj_only.join("objects")).unwrap();
        assert!(!is_git_repo(&obj_only));
        assert!(is_git_repo(bare.path()));
        assert!(!ws_bare.initial_index.files().is_empty());
        assert!(ws_bare.initial_index.files().contains_key("sub/src/lib.rs"));
    }

    #[test]
    fn ast_action_key_enforces_exact_bytes_on_self_inputs_and_ast_on_upstream_only() {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(base.path().join("crates/core/src")).unwrap();
        std::fs::create_dir_all(base.path().join("crates/app/src")).unwrap();
        std::fs::write(
            base.path().join("crates/core/src/lib.rs"),
            "pub fn add(a: u32, b: u32) -> u32 { a + b }\n",
        )
        .unwrap();
        std::fs::write(
            base.path().join("crates/app/src/lib.rs"),
            "pub fn run() -> u32 { 1 }\n",
        )
        .unwrap();
        std::fs::write(base.path().join("crates/core/README.txt"), "v1\n").unwrap();
        std::fs::write(base.path().join("UNRELATED.md"), "v1\n").unwrap();

        let ws1 = VirtualWorkspace::materialize(Some(base.path()), "", "", &[]).unwrap();

        // 0. Exact `VirtualWorkspace::compute_action_key` detects self file changes.
        let direct_k1 = ws1
            .compute_action_key(
                "core-test",
                &["cargo".into()],
                ".",
                &["crates/core/**".into()],
            )
            .unwrap();
        assert!(direct_k1.starts_with("sha256:"));
        let ws_unrelated = VirtualWorkspace::materialize(
            Some(base.path()),
            "",
            "",
            &[FileDelta {
                path: "UNRELATED.md".into(),
                op: FileDeltaOp::Upsert,
                content: b"v2\n".to_vec(),
                mode: None,
            }],
        )
        .unwrap();
        assert_eq!(
            ws_unrelated
                .compute_action_key(
                    "core-test",
                    &["cargo".into()],
                    ".",
                    &["crates/core/**".into()]
                )
                .unwrap(),
            direct_k1
        );

        // 1. Self inputs only (empty upstream): ast_action_key MUST be None!
        let self_only_inputs = ActionKeyInputs {
            repo_id: "",
            step_id: "core-test",
            command: &["cargo".into(), "test".into()],
            workdir: ".",
            self_inputs: &["crates/core/**/*.rs".into()],
            upstream_inputs: &[],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        assert_eq!(
            ws1.compute_ast_action_key(&self_only_inputs, &["rust".into()])
                .unwrap(),
            None
        );

        // 2. Overlapping self + upstream on the same file: self wins -> ast_action_key MUST be None!
        let overlap_inputs = ActionKeyInputs {
            repo_id: "",
            step_id: "overlap",
            command: &["cargo".into(), "test".into()],
            workdir: ".",
            self_inputs: &["crates/**/*.rs".into()],
            upstream_inputs: &["crates/core/**/*.rs".into()],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        assert_eq!(
            ws1.compute_ast_action_key(&overlap_inputs, &["rust".into()])
                .unwrap(),
            None
        );

        // 3. Disjoint self (`crates/app/**/*.rs`) + upstream (`crates/core/**`):
        let app_inputs = ActionKeyInputs {
            repo_id: "",
            step_id: "app-test",
            command: &["cargo".into(), "test".into()],
            workdir: ".",
            self_inputs: &["crates/app/**/*.rs".into()],
            upstream_inputs: &["crates/core/**".into()],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        let exact1 = ws1.compute_scoped_action_key(&app_inputs).unwrap();
        assert_eq!(
            ws_unrelated.compute_scoped_action_key(&app_inputs).unwrap(),
            exact1
        );
        let ast1 = ws1
            .compute_ast_action_key(&app_inputs, &["rust".into()])
            .unwrap()
            .expect("upstream .rs file should yield AST key");
        assert!(ast1.starts_with("ast_sha256:"));
        assert_ne!(
            ws1.compute_ast_action_key(
                &ActionKeyInputs {
                    step_id: "other-step",
                    ..app_inputs
                },
                &["rust".into()],
            )
            .unwrap()
            .unwrap(),
            ast1
        );

        // 3a. Upstream Rust body-only change: exact key changes, AST key stays identical!
        let ws_upstream_body = VirtualWorkspace::materialize(
            Some(base.path()),
            "",
            "",
            &[FileDelta {
                path: "crates/core/src/lib.rs".into(),
                op: FileDeltaOp::Upsert,
                content: b"pub fn add(a: u32, b: u32) -> u32 { a.saturating_add(b) }\n".to_vec(),
                mode: None,
            }],
        )
        .unwrap();
        assert_ne!(
            ws_upstream_body
                .compute_scoped_action_key(&app_inputs)
                .unwrap(),
            exact1
        );
        assert_eq!(
            ws_upstream_body
                .compute_ast_action_key(&app_inputs, &["rust".into()])
                .unwrap(),
            Some(ast1.clone())
        );

        // 3b. Self Rust body-only change (broken body!): BOTH exact key AND AST key MUST change!
        let ws_self_body = VirtualWorkspace::materialize(
            Some(base.path()),
            "",
            "",
            &[FileDelta {
                path: "crates/app/src/lib.rs".into(),
                op: FileDeltaOp::Upsert,
                content: b"pub fn run() -> u32 { BROKEN_BODY }\n".to_vec(),
                mode: None,
            }],
        )
        .unwrap();
        assert_ne!(
            ws_self_body.compute_scoped_action_key(&app_inputs).unwrap(),
            exact1
        );
        assert_ne!(
            ws_self_body
                .compute_ast_action_key(&app_inputs, &["rust".into()])
                .unwrap(),
            Some(ast1.clone())
        );

        // 3c. Upstream Rust public signature change: BOTH exact key AND AST key MUST change!
        let ws_upstream_sig = VirtualWorkspace::materialize(
            Some(base.path()),
            "",
            "",
            &[FileDelta {
                path: "crates/core/src/lib.rs".into(),
                op: FileDeltaOp::Upsert,
                content: b"pub fn add(a: u64, b: u64) -> u64 { a + b }\n".to_vec(),
                mode: None,
            }],
        )
        .unwrap();
        assert_ne!(
            ws_upstream_sig
                .compute_ast_action_key(&app_inputs, &["rust".into()])
                .unwrap(),
            Some(ast1.clone())
        );

        // 3d. Upstream non-AST file (`README.txt`) change: AST key MUST change!
        let ws_upstream_txt = VirtualWorkspace::materialize(
            Some(base.path()),
            "",
            "",
            &[FileDelta {
                path: "crates/core/README.txt".into(),
                op: FileDeltaOp::Upsert,
                content: b"v2\n".to_vec(),
                mode: None,
            }],
        )
        .unwrap();
        assert_ne!(
            ws_upstream_txt
                .compute_action_key(
                    "core-test",
                    &["cargo".into()],
                    ".",
                    &["crates/core/**".into()]
                )
                .unwrap(),
            direct_k1
        );
        assert_ne!(
            ws_upstream_txt
                .compute_ast_action_key(&app_inputs, &["rust".into()])
                .unwrap(),
            Some(ast1)
        );

        // 4. Upstream with only non-AST files returns Ok(None)
        let txt_only_inputs = ActionKeyInputs {
            repo_id: "",
            step_id: "txt-only",
            command: &["cat".into()],
            workdir: ".",
            self_inputs: &["crates/app/**/*.rs".into()],
            upstream_inputs: &["crates/core/README.txt".into()],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        assert_eq!(
            ws1.compute_ast_action_key(&txt_only_inputs, &["rust".into()])
                .unwrap(),
            None
        );

        // 5. TypeScript & TSX upstream files under `languages: ["typescript"]`
        std::fs::create_dir_all(base.path().join("packages/ui/src")).unwrap();
        std::fs::write(
            base.path().join("packages/ui/src/Button.tsx"),
            "export const Button = ({ label }: { label: string }): JSX.Element => <button>{label}</button>;\n",
        )
        .unwrap();
        let ws_tsx1 = VirtualWorkspace::materialize(Some(base.path()), "", "", &[]).unwrap();
        let tsx_inputs = ActionKeyInputs {
            repo_id: "",
            step_id: "web-e2e",
            command: &["npm".into(), "test".into()],
            workdir: ".",
            self_inputs: &["crates/app/**/*.rs".into()],
            upstream_inputs: &["packages/ui/**/*.tsx".into()],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        let tsx_exact1 = ws_tsx1.compute_scoped_action_key(&tsx_inputs).unwrap();
        let tsx_ast1 = ws_tsx1
            .compute_ast_action_key(&tsx_inputs, &["typescript".into()])
            .unwrap()
            .expect("upstream .tsx under typescript language should yield AST key");

        let ws_tsx2 = VirtualWorkspace::materialize(
            Some(base.path()),
            "",
            "",
            &[FileDelta {
                path: "packages/ui/src/Button.tsx".into(),
                op: FileDeltaOp::Upsert,
                content: b"export const Button = ({ label }: { label: string }): JSX.Element => <span className=\"btn\">{label}</span>;\n".to_vec(),
                mode: None,
            }],
        )
        .unwrap();
        assert_ne!(
            ws_tsx2.compute_scoped_action_key(&tsx_inputs).unwrap(),
            tsx_exact1
        );
        assert_eq!(
            ws_tsx2
                .compute_ast_action_key(&tsx_inputs, &["typescript".into()])
                .unwrap(),
            Some(tsx_ast1)
        );
    }

    #[test]
    fn materialize_captures_extra_file_preimages_and_supports_preapplied_diff() {
        let base = tempfile::tempdir().unwrap();
        let repo = base.path();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(repo)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        git(&["init"]);
        git(&["config", "user.email", "patch-test@example.com"]);
        git(&["config", "user.name", "Patch Test"]);

        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(repo.join("src/lib.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();
        std::fs::write(repo.join("tests_old.rs"), "assert!(true);\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "c1"]);
        let c1 = String::from_utf8_lossy(
            &Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(repo)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        // Untracked local `.sumex/pipeline.ts` must NOT become a base_commit preimage when sent in extra_files
        std::fs::create_dir_all(repo.join(".sumex")).unwrap();
        std::fs::write(repo.join(".sumex/pipeline.ts"), "// untracked\n").unwrap();

        let ws_pre = VirtualWorkspace::materialize(
            Some(repo),
            "HEAD",
            "",
            &[
                FileDelta {
                    path: "src/lib.rs".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"pub fn a() -> i32 { 2 }\n".to_vec(),
                    mode: None,
                },
                FileDelta {
                    path: "tests_old.rs".into(),
                    op: FileDeltaOp::Delete,
                    content: vec![],
                    mode: None,
                },
                FileDelta {
                    path: "src/new_file.rs".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"pub fn b() {}\n".to_vec(),
                    mode: None,
                },
                FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"// untracked\n".to_vec(),
                    mode: None,
                },
            ],
        )
        .unwrap();
        assert_eq!(
            ws_pre.extra_file_preimages.get("src/lib.rs").unwrap(),
            b"pub fn a() -> i32 { 1 }\n"
        );
        assert_eq!(
            ws_pre.extra_file_preimages.get("tests_old.rs").unwrap(),
            b"assert!(true);\n"
        );
        assert!(!ws_pre.extra_file_preimages.contains_key("src/new_file.rs"));
        assert!(
            !ws_pre
                .extra_file_preimages
                .contains_key(".sumex/pipeline.ts")
        );

        // Preapplied diff mode: c2 already has the edit, so apply_unified_diff=false extracts c2 cleanly
        // without double-applying the diff while preserving touched_paths (including renames & empty files)
        std::fs::write(repo.join("src/lib.rs"), "pub fn a() -> i32 { 2 }\n").unwrap();
        git(&["add", "src/lib.rs"]);
        git(&["commit", "-m", "c2"]);
        let c2 = String::from_utf8_lossy(
            &Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(repo)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();
        let diff_c1_c2 = String::from_utf8_lossy(
            &Command::new("git")
                .args(["diff", &format!("{c1}...{c2}")])
                .current_dir(repo)
                .output()
                .unwrap()
                .stdout,
        )
        .to_string();
        let synthetic_diff = format!(
            "{diff_c1_c2}diff --git a/.sumex/empty.ts b/.sumex/empty.ts\nnew file mode 100644\nindex 0000000..e69de29\ndiff --git a/ b/\ndiff --git a/old.rs b/new_name.rs\nrename from old.rs\nrename to new_name.rs\n"
        );

        let ws_head = VirtualWorkspace::materialize_with_options(
            Some(repo),
            &c2,
            &synthetic_diff,
            &[],
            false,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(ws_head.root.join("src/lib.rs")).unwrap(),
            "pub fn a() -> i32 { 2 }\n"
        );
        assert!(ws_head.touched_paths.contains(&"src/lib.rs".to_string()));
        assert!(
            ws_head
                .touched_paths
                .contains(&".sumex/empty.ts".to_string())
        );
        assert!(ws_head.touched_paths.contains(&"old.rs".to_string()));
        assert!(ws_head.touched_paths.contains(&"new_name.rs".to_string()));
        assert!(!ws_head.touched_paths.contains(&String::new()));
    }

    #[test]
    fn extract_touched_paths_handles_cquotes_arbitrary_p1_copy_timestamps_and_hunks() {
        let diff = concat!(
            "diff --git i/src/main.rs w/src/main.rs\n",
            "index 1111111..2222222 100644\n",
            "--- i/src/main.rs\t2026-01-01 00:00:00 +0000\n",
            "+++ w/src/main.rs\t2026-01-01 00:00:01 +0000\n",
            "@@ -1,1 +1,2 @@\n",
            " fn main() {}\n",
            "+++ b/.sumex/fake_inside_hunk.ts\n",
            "diff --git c/src/orig.rs w/src/copied.rs\n",
            "similarity index 100%\n",
            "copy from src/orig.rs\n",
            "copy to src/copied.rs\n",
            "diff --git \"a/.sumex/pipe\\\"line.ts\" \"b/.sumex/pipe\\\"line.ts\"\n",
            "new file mode 100644\n",
            "--- /dev/null\n",
            "+++ \"b/.sumex/pipe\\\"line.ts\"\t2026-01-01 00:00:00 +0000\n",
            "@@ -0,0 +1 @@\n",
            "+export default {};\n",
            "diff --git \"a/caf\\303\\251.rs\" \"b/caf\\303\\251.rs\"\n",
            "--- \"a/caf\\303\\251.rs\"\n",
            "+++ \"b/caf\\303\\251.rs\"\n",
            "@@ -1 +1 @@\n",
            "-let a = 1;\n",
            "+let a = 2;\n",
            "diff --git custom1/my file.rs custom2/my file.rs\n",
            "--- custom1/my file.rs\n",
            "+++ custom2/my file.rs\n",
            "@@ -1 +1 @@\n",
            "-let x = 1;\n",
            "+let x = 2;\n",
            "diff --git a/old_name.rs \"b/new\\tname.rs\"\n",
            "rename from old_name.rs\n",
            "rename to \"new\\tname.rs\"\n",
        );
        let paths = extract_touched_paths_from_diff(diff);
        assert!(paths.contains(&"src/main.rs".to_string()), "got {paths:?}");
        assert!(paths.contains(&"src/orig.rs".to_string()), "got {paths:?}");
        assert!(
            paths.contains(&"src/copied.rs".to_string()),
            "got {paths:?}"
        );
        assert!(
            paths.contains(&".sumex/pipe\"line.ts".to_string()),
            "got {paths:?}"
        );
        assert!(paths.contains(&"café.rs".to_string()), "got {paths:?}");
        assert!(paths.contains(&"my file.rs".to_string()), "got {paths:?}");
        assert!(paths.contains(&"old_name.rs".to_string()), "got {paths:?}");
        assert!(paths.contains(&"new\tname.rs".to_string()), "got {paths:?}");
        assert!(
            !paths.contains(&".sumex/fake_inside_hunk.ts".to_string()),
            "hunk content line must not be parsed as touched path: {paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p.contains("dev/null")),
            "/dev/null must not appear in touched paths: {paths:?}"
        );

        // CRLF, multi-hunk, blank context line, zero-count hunk, deletion-only hunk, `\ No newline`,
        // truncated hunk recovery, and post-hunk `+++`
        let edge_diff = concat!(
            "+++ b/header_without_minus.rs\r\n",
            "--- a/first.rs\r\n",
            "+++ b/first.rs\r\n",
            "@@ -1,2 +1,1 @@\r\n",
            "-a\r\n",
            "\r\n",
            "\\ No newline at end of file\r\n",
            "+++ b/inside_first.rs\r\n",
            "@@ -5,2 +5,2 @@\r\n",
            " ctx\r\n",
            "+++ b/inside_second.rs\r\n",
            "@@ -10,1 +10,0 @@\r\n",
            "--- a/inside_del_only.rs\r\n",
            "@@ -1,2 +1,2 @@\r\n",
            "-a\r\n",
            "\r\n",
            "+b\r\n",
            "--- a/after_blank_ctx.rs\r\n",
            "+++ b/after_blank_ctx.rs\r\n",
            "@@ -0,0 +0,0 @@\r\n",
            "--- a/after_zero_hunk.rs\r\n",
            "+++ b/after_zero_hunk.rs\r\n",
            "@@ -1,1 +1,1 @@\r\n",
            "-x\r\n",
            "+y\r\n",
            "+++ b/after_hunk_without_minus.rs\r\n",
            "@@ -1,5 +1,5 @@\r\n",
            "+line\r\n",
            "@@ -1,0 +1,1 @@\r\n",
            "+new_hunk_from_inside\r\n",
            "@@ -1,5 +1,5 @@\r\n",
            "+line\r\n",
            "diff --git a/after_trunc.rs b/after_trunc.rs\r\n",
            "rename from \r\n",
            "--- a/\r\n",
            "+++ root_file.rs\r\n",
        );
        let edge_paths = extract_touched_paths_from_diff(edge_diff);
        assert!(edge_paths.contains(&"header_without_minus.rs".to_string()));
        assert!(edge_paths.contains(&"first.rs".to_string()));
        assert!(edge_paths.contains(&"after_blank_ctx.rs".to_string()));
        assert!(edge_paths.contains(&"after_trunc.rs".to_string()));
        assert!(edge_paths.contains(&"root_file.rs".to_string()));
        assert!(!edge_paths.contains(&"inside_first.rs".to_string()));
        assert!(!edge_paths.contains(&"inside_second.rs".to_string()));
        assert!(!edge_paths.contains(&"inside_del_only.rs".to_string()));
        assert!(edge_paths.contains(&"after_zero_hunk.rs".to_string()));
        assert!(!edge_paths.contains(&"after_hunk_without_minus.rs".to_string()));
        assert!(!edge_paths.contains(&String::new()));

        // Direct checks for C-quoting, diff --git variations, and hunk header validation
        use sumex_diff::{parse_c_quoted_token, parse_hunk_header};
        assert_eq!(
            parse_c_quoted_token(r#""" tail"#),
            Some(("".to_string(), " tail"))
        );
        assert_eq!(
            parse_c_quoted_token(r#""a\a\b\f\n\r\t\v\\\"\7\q" tail"#),
            Some(("a\x07\x08\x0c\n\r\t\x0b\\\"\x07q".to_string(), " tail"))
        );
        assert_eq!(parse_c_quoted_token(r#""\400""#), None);
        assert_eq!(parse_c_quoted_token("plain"), None);
        assert_eq!(parse_c_quoted_token("\"unterminated"), None);
        assert_eq!(parse_c_quoted_token("\"trailing\\"), None);

        assert_eq!(
            parse_diff_git_paths(r#""a/left space.rs" b/right.rs"#),
            vec!["left space.rs".to_string(), "right.rs".to_string()]
        );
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
        assert_eq!(parse_hunk_header("@@ -1 +1 @@"), Some((1, 1)));
        assert_eq!(parse_hunk_header("@@ -0,0 +0,0 @@"), Some((0, 0)));
        assert_eq!(parse_hunk_header("@@ -bad +1 @@"), None);
        assert_eq!(parse_hunk_header("@@ -1 +1 extra @@"), None);
    }

    #[cfg(unix)]
    #[test]
    fn workspace_file_index_captures_symlinks_in_tree_and_scoped_keys() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(".agents/skills/demo")).unwrap();
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join(".agents/skills/demo/SKILL.md"), "name: demo\n").unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn helper() -> i32 { 1 }\n").unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();

        std::os::unix::fs::symlink("../.agents/skills", root.join(".claude/skills")).unwrap();
        std::os::unix::fs::symlink("lib.rs", root.join("src/alias.rs")).unwrap();

        let idx1 = WorkspaceFileIndex::scan(root).unwrap();
        assert_eq!(
            idx1.symlinks().get(".claude/skills").map(String::as_str),
            Some("../.agents/skills")
        );
        assert_eq!(
            idx1.symlinks().get("src/alias.rs").map(String::as_str),
            Some("lib.rs")
        );
        assert!(!idx1.files().contains_key(".claude/skills"));
        assert!(!idx1.files().contains_key("src/alias.rs"));

        let cmd = vec!["cargo".to_string(), "test".to_string()];
        let all_inputs = ActionKeyInputs {
            repo_id: "",
            step_id: "sync",
            command: &cmd,
            workdir: ".",
            self_inputs: &[],
            upstream_inputs: &[],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        let scoped_self = ActionKeyInputs {
            repo_id: "",
            step_id: "sync",
            command: &cmd,
            workdir: ".",
            self_inputs: &[".claude/**/*".to_string()],
            upstream_inputs: &[],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        let scoped_unrelated = ActionKeyInputs {
            repo_id: "",
            step_id: "sync",
            command: &cmd,
            workdir: ".",
            self_inputs: &["src/*.rs".to_string()],
            upstream_inputs: &[],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        let scoped_upstream = ActionKeyInputs {
            repo_id: "",
            step_id: "downstream",
            command: &cmd,
            workdir: ".",
            self_inputs: &["src/main.rs".to_string()],
            upstream_inputs: &[".claude/**/*".to_string()],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        let ast_inputs = ActionKeyInputs {
            repo_id: "",
            step_id: "downstream",
            command: &cmd,
            workdir: ".",
            self_inputs: &[".claude/**/*".to_string()],
            upstream_inputs: &["src/lib.rs".to_string()],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        let ast_upstream_sym = ActionKeyInputs {
            repo_id: "",
            step_id: "downstream",
            command: &cmd,
            workdir: ".",
            self_inputs: &["src/main.rs".to_string()],
            upstream_inputs: &["src/lib.rs".to_string(), ".claude/**/*".to_string()],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };

        let tree_before = idx1.tree_hash();
        let all_before = idx1.compute_scoped_action_key(&all_inputs).unwrap();
        let self_before = idx1.compute_scoped_action_key(&scoped_self).unwrap();
        let unrelated_before = idx1.compute_scoped_action_key(&scoped_unrelated).unwrap();
        let upstream_before = idx1.compute_scoped_action_key(&scoped_upstream).unwrap();
        let ast_before = {
            let mut idx_mut = idx1.clone();
            idx_mut
                .compute_ast_action_key(root, &ast_inputs, &[])
                .unwrap()
        };
        let ast_up_before = {
            let mut idx_mut = idx1.clone();
            idx_mut
                .compute_ast_action_key(root, &ast_upstream_sym, &[])
                .unwrap()
        };

        // Retarget `.claude/skills` to a sibling target.
        std::fs::create_dir_all(root.join(".agents/skills_v2")).unwrap();
        std::fs::remove_file(root.join(".claude/skills")).unwrap();
        std::os::unix::fs::symlink("../.agents/skills_v2", root.join(".claude/skills")).unwrap();

        let idx2 = WorkspaceFileIndex::scan(root).unwrap();
        assert_ne!(idx2.tree_hash(), tree_before);
        assert_ne!(
            idx2.compute_scoped_action_key(&all_inputs).unwrap(),
            all_before
        );
        assert_ne!(
            idx2.compute_scoped_action_key(&scoped_self).unwrap(),
            self_before
        );
        assert_ne!(
            idx2.compute_scoped_action_key(&scoped_upstream).unwrap(),
            upstream_before
        );
        // Unrelated `src/*.rs` ignores `.claude/skills`
        assert_eq!(
            idx2.compute_scoped_action_key(&scoped_unrelated).unwrap(),
            unrelated_before
        );

        let ast_after = {
            let mut idx_mut = idx2.clone();
            idx_mut
                .compute_ast_action_key(root, &ast_inputs, &[])
                .unwrap()
        };
        let ast_up_after = {
            let mut idx_mut = idx2;
            idx_mut
                .compute_ast_action_key(root, &ast_upstream_sym, &[])
                .unwrap()
        };
        assert_ne!(ast_after, ast_before);
        assert_ne!(ast_up_after, ast_up_before);
    }

    #[test]
    fn materialize_hardens_paths_symlinks_deletes_and_base_commit() {
        let outer = tempfile::tempdir().unwrap();
        let outside_dir = outer.path().join("outside");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_victim = outside_dir.join("victim.txt");
        std::fs::write(&outside_victim, "do-not-touch").unwrap();

        let repo = outer.path().join("repo");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(&repo)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init"]);
        git(&["config", "user.email", "patch-test@example.com"]);
        git(&["config", "user.name", "Patch Test"]);
        std::fs::write(repo.join("src/init.rs"), "pub fn init() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "init"]);

        // 1. Valid filename containing `..` (like `src/range..test.rs`) and `./` prefix must work.
        let ws_dots = VirtualWorkspace::materialize(
            Some(&repo),
            "HEAD",
            "",
            &[
                FileDelta {
                    path: "src/range..test.rs".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"pub fn range_ok() {}\n".to_vec(),
                    mode: None,
                },
                FileDelta {
                    path: "./src/curdir.rs".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"pub fn cur() {}\n".to_vec(),
                    mode: None,
                },
            ],
        )
        .unwrap();
        assert!(ws_dots.root.join("src/range..test.rs").is_file());
        assert!(ws_dots.root.join("src/curdir.rs").is_file());

        // 2. Reject empty, NUL, absolute, `.`, and `..` segment deltas.
        for bad_path in [
            "",
            "src/a\0b.rs",
            "/etc/passwd",
            "../escape.txt",
            "a/../../b",
            ".",
        ] {
            let err = VirtualWorkspace::materialize(
                None,
                "",
                "",
                &[FileDelta {
                    path: bad_path.into(),
                    op: FileDeltaOp::Upsert,
                    content: b"bad".to_vec(),
                    mode: None,
                }],
            );
            assert!(
                matches!(err, Err(PatchError::UnsafePath(_))),
                "expected UnsafePath for {bad_path:?}"
            );
        }

        // 3. Reject unsafe `base_commit` flags and control chars without creating files or falling back to copy_tree.
        let forbidden_out = outer.path().join("forbidden.tar");
        let output_flag = format!("--output={}", forbidden_out.display());
        for bad_commit in [
            output_flag.as_str(),
            "--output=/tmp/sumex-should-not-create.tar",
            "--remote=https://example.com/repo.git",
            "-v",
            "HEAD bad",
            "HEAD\0x",
            "HEAD\n",
            "HEAD\x07",
        ] {
            let err = VirtualWorkspace::materialize(Some(&repo), bad_commit, "", &[]);
            assert!(
                matches!(err, Err(PatchError::UnsafePath(_))),
                "expected UnsafePath for base_commit {bad_commit:?}"
            );
            assert!(!forbidden_out.exists());
            let err_none = VirtualWorkspace::materialize(None, bad_commit, "", &[]);
            assert!(matches!(err_none, Err(PatchError::UnsafePath(_))));
        }

        // 4. Symlink created by `git apply` cannot be written, deleted, or overwritten through.
        #[cfg(unix)]
        {
            let diff_escape_dir = format!(
                "diff --git a/escape_dir b/escape_dir\nnew file mode 120000\nindex 0000000..1111111\n--- /dev/null\n+++ b/escape_dir\n@@ -0,0 +1 @@\n+{}\n\\ No newline at end of file\n",
                outside_dir.display()
            );
            let err_upsert_dir = VirtualWorkspace::materialize(
                Some(&repo),
                "HEAD",
                &diff_escape_dir,
                &[FileDelta {
                    path: "escape_dir/pwn.txt".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"pwn".to_vec(),
                    mode: None,
                }],
            );
            assert!(matches!(err_upsert_dir, Err(PatchError::UnsafePath(_))));
            assert!(!outside_dir.join("pwn.txt").exists());

            let err_delete_dir = VirtualWorkspace::materialize(
                Some(&repo),
                "HEAD",
                &diff_escape_dir,
                &[FileDelta {
                    path: "escape_dir/victim.txt".into(),
                    op: FileDeltaOp::Delete,
                    content: vec![],
                    mode: None,
                }],
            );
            assert!(matches!(err_delete_dir, Err(PatchError::UnsafePath(_))));
            assert!(outside_victim.exists());

            let diff_escape_file = format!(
                "diff --git a/escape_leaf b/escape_leaf\nnew file mode 120000\nindex 0000000..1111111\n--- /dev/null\n+++ b/escape_leaf\n@@ -0,0 +1 @@\n+{}\n\\ No newline at end of file\n",
                outside_victim.display()
            );
            let err_upsert_leaf = VirtualWorkspace::materialize(
                Some(&repo),
                "HEAD",
                &diff_escape_file,
                &[FileDelta {
                    path: "escape_leaf".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"overwritten".to_vec(),
                    mode: None,
                }],
            );
            assert!(matches!(err_upsert_leaf, Err(PatchError::UnsafePath(_))));
            assert_eq!(
                std::fs::read_to_string(&outside_victim).unwrap(),
                "do-not-touch"
            );

            // Dangling symlink in `root` is safely unlinked by `FileDeltaOp::Delete`,
            // while existing directories are preserved without error.
            let diff_dangling = "diff --git a/dangling_link b/dangling_link\nnew file mode 120000\nindex 0000000..1111111\n--- /dev/null\n+++ b/dangling_link\n@@ -0,0 +1 @@\n+does_not_exist_target\n\\ No newline at end of file\n";
            let ws_del = VirtualWorkspace::materialize(
                Some(&repo),
                "HEAD",
                diff_dangling,
                &[
                    FileDelta {
                        path: "dangling_link".into(),
                        op: FileDeltaOp::Delete,
                        content: vec![],
                        mode: None,
                    },
                    FileDelta {
                        path: "src".into(),
                        op: FileDeltaOp::Delete,
                        content: vec![],
                        mode: None,
                    },
                ],
            )
            .unwrap();
            assert!(std::fs::symlink_metadata(ws_del.root.join("dangling_link")).is_err());
            assert!(ws_del.root.join("src").is_dir());

            // Untracked `.sumex/pipeline.ts` carry-over must reject symlink `.sumex` or `.sumex/pipeline.ts`.
            std::fs::create_dir_all(repo.join(".sumex")).unwrap();
            std::fs::write(repo.join(".sumex/pipeline.ts"), "// local untracked\n").unwrap();

            let diff_sumex_dir = format!(
                "diff --git a/.sumex b/.sumex\nnew file mode 120000\nindex 0000000..1111111\n--- /dev/null\n+++ b/.sumex\n@@ -0,0 +1 @@\n+{}\n\\ No newline at end of file\n",
                outside_dir.display()
            );
            let err_sumex_dir =
                VirtualWorkspace::materialize(Some(&repo), "HEAD", &diff_sumex_dir, &[]);
            assert!(matches!(err_sumex_dir, Err(PatchError::UnsafePath(_))));
            assert!(!outside_dir.join("pipeline.ts").exists());

            let outside_pwn_pipeline = outside_dir.join("pwn_pipeline.ts");
            std::fs::remove_file(repo.join(".sumex/pipeline.ts")).unwrap();
            std::os::unix::fs::symlink(&outside_pwn_pipeline, repo.join(".sumex/pipeline.ts"))
                .unwrap();
            git(&["add", ".sumex/pipeline.ts"]);
            git(&["commit", "-m", "commit dangling pipeline symlink"]);
            let symlink_commit = String::from_utf8_lossy(
                &Command::new("git")
                    .args(["rev-parse", "HEAD"])
                    .current_dir(&repo)
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string();
            // Replace symlink locally with a regular file and run against `symlink_commit`.
            std::fs::remove_file(repo.join(".sumex/pipeline.ts")).unwrap();
            std::fs::write(repo.join(".sumex/pipeline.ts"), "// local untracked\n").unwrap();
            let err_sumex_file =
                VirtualWorkspace::materialize(Some(&repo), &symlink_commit, "", &[]);
            assert!(matches!(err_sumex_file, Err(PatchError::UnsafePath(_))));
            assert!(!outside_pwn_pipeline.exists());

            // `ensure_no_symlink_in_path` direct check: leaf symlink allowed only when `check_leaf == false`.
            let sym_dir = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(&outside_victim, sym_dir.path().join("leaf_link")).unwrap();
            assert!(
                ensure_no_symlink_in_path(sym_dir.path(), Path::new("leaf_link"), false).is_ok()
            );
            assert!(matches!(
                ensure_no_symlink_in_path(sym_dir.path(), Path::new("leaf_link"), true),
                Err(PatchError::UnsafePath(_))
            ));
        }

        // 5. Direct helper checks for git OID verification and empty commit rejection.
        let tmp_dst = tempfile::tempdir().unwrap();
        assert!(matches!(
            extract_git_commit(&repo, "", tmp_dst.path()),
            Err(PatchError::UnsafePath(_))
        ));
        let oid40 = "a".repeat(40);
        let oid64 = "b".repeat(64);
        assert!(is_valid_git_oid(&oid40));
        assert!(is_valid_git_oid(&oid64));
        assert!(!is_valid_git_oid(&"a".repeat(39)));
        assert!(!is_valid_git_oid(&"a".repeat(41)));
        assert!(!is_valid_git_oid(&"a".repeat(63)));
        assert!(!is_valid_git_oid(&"a".repeat(65)));
        assert!(!is_valid_git_oid(&format!("{}g", "a".repeat(39))));

        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            let ok_40 = std::process::Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: format!("{oid40}\n").into_bytes(),
                stderr: vec![],
            };
            assert_eq!(parse_verified_tree_oid(&ok_40).unwrap(), oid40);

            let ok_64 = std::process::Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: format!("{oid64}\n").into_bytes(),
                stderr: vec![],
            };
            assert_eq!(parse_verified_tree_oid(&ok_64).unwrap(), oid64);

            let nonzero_with_hex = std::process::Output {
                status: std::process::ExitStatus::from_raw(256),
                stdout: format!("{oid40}\n").into_bytes(),
                stderr: b"bad rev".to_vec(),
            };
            assert!(parse_verified_tree_oid(&nonzero_with_hex).is_err());

            let zero_with_bad_stdout = std::process::Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: b"not-hex\n".to_vec(),
                stderr: vec![],
            };
            assert!(parse_verified_tree_oid(&zero_with_bad_stdout).is_err());
        }
    }

    #[test]
    fn issue_114_red_scan_pruning_walk_errors_exec_mode_non_utf8_and_invalid_glob() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        // Root noise directories should be pruned, while nested dirs and regular files named `target` are preserved.
        std::fs::create_dir_all(root.join(".git/objects")).unwrap();
        std::fs::write(root.join(".git/objects/ignore"), b"git").unwrap();
        std::fs::create_dir_all(root.join("target/debug")).unwrap();
        std::fs::write(root.join("target/debug/ignore"), b"target").unwrap();
        std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        std::fs::write(root.join("node_modules/pkg/ignore.js"), b"nm").unwrap();

        std::fs::create_dir_all(root.join("src/target")).unwrap();
        std::fs::write(root.join("src/target/mod.rs"), b"pub fn nested() {}\n").unwrap();
        std::fs::create_dir_all(root.join("src/node_modules")).unwrap();
        std::fs::write(
            root.join("src/node_modules/index.ts"),
            b"export const x = 1;\n",
        )
        .unwrap();
        std::fs::write(root.join("target_placeholder"), b"keep").unwrap();
        let nested_dir = root.join("app");
        std::fs::create_dir_all(&nested_dir).unwrap();
        std::fs::write(nested_dir.join("target"), b"file named target").unwrap();

        let idx = WorkspaceFileIndex::scan(root).unwrap();
        assert!(idx.files().contains_key("src/target/mod.rs"));
        assert!(idx.files().contains_key("src/node_modules/index.ts"));
        assert!(idx.files().contains_key("app/target"));
        assert!(!idx.files().contains_key(".git/objects/ignore"));
        assert!(!idx.files().contains_key("target/debug/ignore"));
        assert!(!idx.files().contains_key("node_modules/pkg/ignore.js"));

        // WalkDir I/O error must propagate instead of silently returning empty index.
        let missing_dir = dir.path().join("does-not-exist");
        assert!(WorkspaceFileIndex::scan(&missing_dir).is_err());

        // Unix executable bit (mode & 0o111) and distinct non-UTF-8 paths.
        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt;
            use std::os::unix::fs::PermissionsExt;

            let script = root.join("run.sh");
            std::fs::write(&script, b"#!/bin/sh\necho hi\n").unwrap();
            let h_plain = WorkspaceFileIndex::scan(root).unwrap().tree_hash();
            let mut perms = std::fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script, perms).unwrap();
            let h_exec = WorkspaceFileIndex::scan(root).unwrap().tree_hash();
            assert_ne!(
                h_plain, h_exec,
                "executable bit changes must change tree_hash"
            );

            let non_utf8_dir = tempfile::tempdir().unwrap();
            let f_ff = OsString::from_vec(b"up_\xff.rs".to_vec());
            let f_fe = OsString::from_vec(b"up_\xfe.rs".to_vec());
            std::fs::write(
                non_utf8_dir.path().join(&f_ff),
                b"pub fn one() -> u32 { 1 }\n",
            )
            .unwrap();
            std::fs::write(
                non_utf8_dir.path().join(&f_fe),
                b"pub fn two() -> u32 { 2 }\n",
            )
            .unwrap();
            let mut nu_idx = WorkspaceFileIndex::scan(non_utf8_dir.path()).unwrap();
            let hash_1 = nu_idx.tree_hash();
            // Modify the second non-UTF-8 file only; if lossy keys collided or overwrote, tree_hash or AST lookup breaks.
            std::fs::write(
                non_utf8_dir.path().join(&f_fe),
                b"pub fn two() -> u64 { 20 }\n",
            )
            .unwrap();
            let nu_idx2 = WorkspaceFileIndex::scan(non_utf8_dir.path()).unwrap();
            assert_ne!(hash_1, nu_idx2.tree_hash());
            let ast_res = nu_idx.compute_ast_action_key(
                non_utf8_dir.path(),
                &ActionKeyInputs {
                    repo_id: "",
                    step_id: "s",
                    command: &["cmd".into()],
                    workdir: ".",
                    self_inputs: &["self/**".into()],
                    upstream_inputs: &["up_*".into()],
                    outputs: &[],
                    env_vars: &[],
                    ..Default::default()
                },
                &["rust".into()],
            );
            assert!(
                ast_res.unwrap().is_some(),
                "non-UTF-8 .rs upstream path must open without ENOENT"
            );
        }

        // Invalid glob syntax must return Err rather than silently becoming empty GlobSet.
        let mut idx_glob = WorkspaceFileIndex::scan(root).unwrap();
        let bad_glob = ActionKeyInputs {
            repo_id: "",
            step_id: "s",
            command: &["cmd".into()],
            workdir: ".",
            self_inputs: &["[unclosed".into()],
            upstream_inputs: &["src/**".into()],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        assert!(idx_glob.compute_scoped_action_key(&bad_glob).is_err());
        assert!(
            idx_glob
                .compute_ast_action_key(root, &bad_glob, &["rust".into()])
                .is_err()
        );
    }

    #[test]
    fn issue_114_action_keys_copy_tree_outputs_and_git_isolation() {
        // 1. Root regular file named `target` is preserved; nested dirs & unreadable walkdir errors propagate.
        let file_target_root = tempfile::tempdir().unwrap();
        std::fs::write(file_target_root.path().join("target"), b"regular file").unwrap();
        std::fs::create_dir_all(file_target_root.path().join("src")).unwrap();
        std::fs::write(file_target_root.path().join("src/a.rs"), b"pub fn f() {}\n").unwrap();
        let ft_idx = WorkspaceFileIndex::scan(file_target_root.path()).unwrap();
        assert!(ft_idx.files().contains_key("target"));

        // `copy_tree` preserves root file `target` & `src/target/mod.rs` while excluding depth-1 `.git`, `target`, `node_modules`, `.sumex-data`.
        let src_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(src_dir.path().join(".git/refs")).unwrap();
        std::fs::write(src_dir.path().join(".git/refs/h"), b"git").unwrap();
        std::fs::create_dir_all(src_dir.path().join("target/debug")).unwrap();
        std::fs::write(src_dir.path().join("target/debug/x"), b"bin").unwrap();
        std::fs::create_dir_all(src_dir.path().join("node_modules/x")).unwrap();
        std::fs::write(src_dir.path().join("node_modules/x/y.js"), b"js").unwrap();
        std::fs::create_dir_all(src_dir.path().join(".sumex-data/cas")).unwrap();
        std::fs::write(src_dir.path().join(".sumex-data/cas/z"), b"cas").unwrap();
        std::fs::create_dir_all(src_dir.path().join("src/target")).unwrap();
        std::fs::write(src_dir.path().join("src/target/mod.rs"), b"mod m;").unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        copy_tree(src_dir.path(), dst_dir.path()).unwrap();
        assert!(dst_dir.path().join("src/target/mod.rs").exists());
        assert!(!dst_dir.path().join(".git").exists());
        assert!(!dst_dir.path().join("target").exists());
        assert!(!dst_dir.path().join("node_modules").exists());
        assert!(!dst_dir.path().join(".sumex-data").exists());
        assert!(copy_tree(&src_dir.path().join("missing"), dst_dir.path()).is_err());

        let dst_file_target = tempfile::tempdir().unwrap();
        copy_tree(file_target_root.path(), dst_file_target.path()).unwrap();
        assert!(dst_file_target.path().join("target").is_file());

        // 2. ActionKeyInputs: repo_id, outputs, env_allowlist values/order/absence, boundary collision, and chmod +x.
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join("src")).unwrap();
        std::fs::create_dir_all(ws.path().join("up")).unwrap();
        std::fs::write(ws.path().join("src/main.rs"), b"fn main() {}\n").unwrap();
        std::fs::write(ws.path().join("up/lib.rs"), b"pub fn u() -> u32 { 1 }\n").unwrap();
        std::fs::write(ws.path().join("src/run.sh"), b"#!/bin/sh\n").unwrap();

        let mut idx = WorkspaceFileIndex::scan(ws.path()).unwrap();
        let env_ab_1 = vec![
            ("FOO".to_string(), Some("1".to_string())),
            ("BAR".to_string(), None),
        ];
        let env_ba_1 = vec![
            ("BAR".to_string(), None),
            ("FOO".to_string(), Some("1".to_string())),
        ];
        let env_empty = vec![
            ("FOO".to_string(), Some(String::new())),
            ("BAR".to_string(), None),
        ];
        let env_val2 = vec![
            ("FOO".to_string(), Some("2".to_string())),
            ("BAR".to_string(), None),
        ];
        let cmd = vec!["cargo".to_string()];
        let out_a = vec!["dist/a".to_string()];
        let out_b = vec!["dist/b".to_string()];
        let base_inputs = ActionKeyInputs {
            repo_id: "repo-a",
            step_id: "build",
            command: &cmd,
            workdir: ".",
            self_inputs: &["src/**".to_string()],
            upstream_inputs: &["up/**".to_string()],
            outputs: &out_a,
            env_vars: &env_ab_1,
            ..Default::default()
        };
        let k_base = idx.compute_scoped_action_key(&base_inputs).unwrap();
        let ast_base = idx
            .compute_ast_action_key(ws.path(), &base_inputs, &["rust".into()])
            .unwrap()
            .unwrap();
        assert_eq!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                env_vars: &env_ba_1,
                ..base_inputs
            })
            .unwrap(),
            k_base
        );
        assert_ne!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                repo_id: "repo-b",
                ..base_inputs
            })
            .unwrap(),
            k_base
        );
        assert_ne!(
            idx.compute_ast_action_key(
                ws.path(),
                &ActionKeyInputs {
                    repo_id: "repo-b",
                    ..base_inputs
                },
                &["rust".into()]
            )
            .unwrap()
            .unwrap(),
            ast_base
        );
        // Boundary collision guard ("ab" + "c" vs "a" + "bc")
        assert_ne!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                repo_id: "ab",
                step_id: "c",
                ..base_inputs
            })
            .unwrap(),
            idx.compute_scoped_action_key(&ActionKeyInputs {
                repo_id: "a",
                step_id: "bc",
                ..base_inputs
            })
            .unwrap(),
        );
        assert_ne!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                outputs: &out_b,
                ..base_inputs
            })
            .unwrap(),
            k_base
        );
        assert_ne!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                env_vars: &env_empty,
                ..base_inputs
            })
            .unwrap(),
            k_base
        );
        assert_ne!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                env_vars: &env_val2,
                ..base_inputs
            })
            .unwrap(),
            k_base
        );
        assert_ne!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                env_vars: &[],
                ..base_inputs
            })
            .unwrap(),
            k_base
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Changing non-exec permission bits (0o644 -> 0o600) MUST NOT invalidate cached action key.
            let mut perms_rw = std::fs::metadata(ws.path().join("src/run.sh"))
                .unwrap()
                .permissions();
            perms_rw.set_mode(0o600);
            std::fs::set_permissions(ws.path().join("src/run.sh"), perms_rw).unwrap();
            let idx_rw = WorkspaceFileIndex::scan(ws.path()).unwrap();
            assert_eq!(
                idx_rw.compute_scoped_action_key(&base_inputs).unwrap(),
                k_base
            );

            let mut perms = std::fs::metadata(ws.path().join("src/run.sh"))
                .unwrap()
                .permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(ws.path().join("src/run.sh"), perms).unwrap();
            let mut idx_exec = WorkspaceFileIndex::scan(ws.path()).unwrap();
            assert_ne!(
                idx_exec.compute_scoped_action_key(&base_inputs).unwrap(),
                k_base
            );
            assert_ne!(
                idx_exec
                    .compute_ast_action_key(ws.path(), &base_inputs, &["rust".into()])
                    .unwrap()
                    .unwrap(),
                ast_base
            );
        }

        // 3. Declared output collection & safe restoration (including target/ and node_modules/).
        let out_ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(out_ws.path().join("target/release")).unwrap();
        std::fs::create_dir_all(out_ws.path().join("node_modules/.bin")).unwrap();
        std::fs::create_dir_all(out_ws.path().join(".git")).unwrap();
        std::fs::write(out_ws.path().join("target/release/app"), b"ELF").unwrap();
        std::fs::write(out_ws.path().join("node_modules/.bin/cli"), b"#!/bin/sh").unwrap();
        std::fs::write(out_ws.path().join(".git/config"), b"secret").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut p = std::fs::metadata(out_ws.path().join("target/release/app"))
                .unwrap()
                .permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(out_ws.path().join("target/release/app"), p).unwrap();
            std::os::unix::fs::symlink(
                out_ws.path().join("target/release/app"),
                out_ws.path().join("target/release/sym_app"),
            )
            .unwrap();
        }
        assert!(collect_declared_output_files(out_ws.path(), &[String::new()]).is_err());
        assert!(collect_declared_output_files(out_ws.path(), &["bad\0out".into()]).is_err());
        assert!(collect_declared_output_files(out_ws.path(), &["../escape".into()]).is_err());
        assert!(collect_declared_output_files(out_ws.path(), &["/abs/path".into()]).is_err());
        assert!(collect_declared_output_files(out_ws.path(), &["[bad".into()]).is_err());
        let matcher = OutputMatcher::new(&["target/release/*".into()]).unwrap();
        assert!(matcher.is_match(Path::new("target/release/app")));
        assert!(!matcher.is_match(Path::new("src/lib.rs")));
        assert!(
            collect_declared_output_files(out_ws.path(), &[])
                .unwrap()
                .is_empty()
        );
        let collected = collect_declared_output_files(
            out_ws.path(),
            &[
                "./target/release/*".to_string(),
                "node_modules/.bin/*".to_string(),
                ".git/*".to_string(),
            ],
        )
        .unwrap();
        let collected_paths: Vec<&str> = collected.iter().map(|c| c.rel_path.as_str()).collect();
        assert_eq!(
            collected_paths,
            vec!["node_modules/.bin/cli", "target/release/app"]
        );
        #[cfg(unix)]
        {
            let app_out = collected
                .iter()
                .find(|c| c.rel_path == "target/release/app")
                .unwrap();
            assert_eq!(app_out.mode, 0o755);
            let raw_meta = std::fs::metadata(out_ws.path().join("target/release/app")).unwrap();
            assert_eq!(read_full_unix_mode(&raw_meta), 0o755);
        }

        let restore_ws = tempfile::tempdir().unwrap();
        write_declared_outputs(restore_ws.path(), &collected).unwrap();
        assert_eq!(
            std::fs::read(restore_ws.path().join("target/release/app")).unwrap(),
            b"ELF"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(restore_ws.path().join("target/release/app"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o111,
                0o111
            );
            // Masking to `0o777` drops sticky/special bits (`0o1000`) instead of `|`-ing `0o777`.
            write_safe_output_file(restore_ws.path(), "masked.txt", b"ok", 0o1644).unwrap();
            assert_eq!(
                std::fs::metadata(restore_ws.path().join("masked.txt"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o644
            );
            std::os::unix::fs::symlink("/etc", restore_ws.path().join("esc_dir")).unwrap();
            assert!(matches!(
                write_safe_output_file(restore_ws.path(), "esc_dir/pwn", b"x", 0o644),
                Err(PatchError::UnsafePath(_))
            ));
        }
        assert!(matches!(
            write_safe_output_file(restore_ws.path(), "../pwn", b"x", 0o644),
            Err(PatchError::UnsafePath(_))
        ));

        // 4. Git subprocess isolation: scrubs ambient GIT_* variables and keeps temp patch outside workspace.
        let gcmd = git_command(ws.path());
        let removed_vars: Vec<(&str, Option<&str>)> = gcmd
            .get_envs()
            .filter_map(|(k, v)| k.to_str().map(|ks| (ks, v.and_then(|vs| vs.to_str()))))
            .collect();
        for required in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
        ] {
            assert!(
                removed_vars.contains(&(required, None)),
                "{required} must be explicitly removed on git subprocesses: {removed_vars:?}"
            );
        }

        let git_base = tempfile::tempdir().unwrap();
        let g_run = |args: &[&str]| {
            let o = git_command(git_base.path()).args(args).output().unwrap();
            assert!(o.status.success(), "git {args:?} failed");
        };
        g_run(&["init"]);
        g_run(&["config", "user.email", "t@example.com"]);
        g_run(&["config", "user.name", "Tester"]);
        std::fs::write(git_base.path().join("a.txt"), b"hello\n").unwrap();
        g_run(&["add", "."]);
        g_run(&["commit", "-m", "init"]);
        let diff = "diff --git a/a.txt b/a.txt\nindex ce01362..94954ab 100644\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-hello\n+world\n";
        let mat = VirtualWorkspace::materialize(Some(git_base.path()), "HEAD", diff, &[]).unwrap();
        assert!(!mat.root.join(".sumex_patch.diff").exists());
        assert_eq!(
            std::fs::read_to_string(mat.root.join("a.txt")).unwrap(),
            "world\n"
        );

        // 5. `run_streaming_tar_pipeline`: kills & reaps producer if `tar` fails to spawn, and drains >128 KiB stderr without deadlock.
        let tmp_pipe = tempfile::tempdir().unwrap();
        let producer = Command::new("sleep")
            .arg("5")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = producer.id();
        let started = std::time::Instant::now();
        assert!(
            run_streaming_tar_pipeline(
                producer,
                Path::new("/nonexistent/sumex-missing-tar"),
                tmp_pipe.path()
            )
            .is_err()
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        #[cfg(target_os = "linux")]
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                assert!(
                    !stat.contains(") Z "),
                    "producer {pid} leaked as zombie: {stat}"
                );
            }
        }

        // >128 KiB stderr with simultaneous failure must drain without pipe deadlock.
        let awk_child = Command::new("awk")
            .arg("BEGIN { for (i = 0; i < 4000; i++) printf \"errline_%04d_0123456789abcdef0123456789abcdef\\n\", i > \"/dev/stderr\"; exit 1 }")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn();
        if let Ok(child) = awk_child {
            let err =
                run_streaming_tar_pipeline(child, Path::new("tar"), tmp_pipe.path()).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("errline_3999"),
                "expected drained stderr tail, got len={}",
                msg.len()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn issue_406_bounded_command_and_tar_pipeline_timeouts_kill_children() {
        let ok_out = run_command_with_timeout(
            std::process::Command::new("printf").arg("hi"),
            std::time::Duration::from_secs(2),
            2,
            1024,
        )
        .unwrap();
        assert!(ok_out.status.success());
        assert_eq!(ok_out.stdout, b"hi");

        let exact_cap_err = run_command_with_timeout(
            std::process::Command::new("printf").arg("hi"),
            std::time::Duration::from_secs(2),
            1,
            1024,
        )
        .unwrap_err();
        assert_eq!(exact_cap_err.kind(), std::io::ErrorKind::InvalidData);

        let cap_err = run_command_with_timeout(
            std::process::Command::new("printf").arg("abcdef"),
            std::time::Duration::from_secs(2),
            3,
            1024,
        )
        .unwrap_err();
        assert_eq!(cap_err.kind(), std::io::ErrorKind::InvalidData);

        let sleeper = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let sleeper_pid = sleeper.id();
        drop(super::git::ChildKillGuard::new(sleeper));
        let alive = std::process::Command::new("kill")
            .args(["-0", &sleeper_pid.to_string()])
            .status()
            .unwrap();
        assert!(!alive.success(), "ChildKillGuard must kill and reap child");

        let mut done_child = std::process::Command::new("true").spawn().unwrap();
        let _ = done_child.wait().unwrap();
        let mut disarmed_guard = super::git::ChildKillGuard::new(done_child);
        assert!(disarmed_guard.as_mut().is_some());
        disarmed_guard.disarm();
        assert!(disarmed_guard.as_mut().is_none());

        let t0 = std::time::Instant::now();
        let timeout_err = run_command_with_timeout(
            std::process::Command::new("sleep").arg("5"),
            std::time::Duration::from_millis(120),
            1024,
            1024,
        )
        .unwrap_err();
        assert_eq!(timeout_err.kind(), std::io::ErrorKind::TimedOut);
        assert!(t0.elapsed() < std::time::Duration::from_secs(3));

        let tmp = tempfile::tempdir().unwrap();
        let stalled_producer = std::process::Command::new("sleep")
            .arg("5")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let t1 = std::time::Instant::now();
        let pipe_err = super::git::run_streaming_tar_pipeline_with_timeout(
            stalled_producer,
            Path::new("cat"),
            tmp.path(),
            std::time::Duration::from_millis(120),
        )
        .unwrap_err();
        assert!(pipe_err.to_string().contains("timed out"), "got {pipe_err}");
        assert!(t1.elapsed() < std::time::Duration::from_secs(3));
    }

    #[test]
    fn issue_119_red_file_delta_mode_preserves_and_masks_permissions_and_updates_index() {
        // Serde backward compatibility when `mode` is omitted from JSON
        let legacy: FileDelta =
            serde_json::from_str(r#"{"path":"a.sh","op":"upsert","content":[104,105]}"#).unwrap();
        assert_eq!(legacy.mode, None);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let base = tempfile::tempdir().unwrap();
            let base_exec = base.path().join("existing.sh");
            std::fs::write(&base_exec, b"#!/bin/sh\necho old\n").unwrap();
            std::fs::set_permissions(&base_exec, std::fs::Permissions::from_mode(0o755)).unwrap();

            let ws_exec = VirtualWorkspace::materialize(
                Some(base.path()),
                "",
                "",
                &[
                    FileDelta {
                        path: "bin/run.sh".into(),
                        op: FileDeltaOp::Upsert,
                        content: b"#!/bin/sh\necho run\n".to_vec(),
                        mode: Some(0o100755),
                    },
                    FileDelta {
                        path: "bin/special.sh".into(),
                        op: FileDeltaOp::Upsert,
                        content: b"#!/bin/sh\necho spec\n".to_vec(),
                        mode: Some(0o4644),
                    },
                    FileDelta {
                        path: "existing.sh".into(),
                        op: FileDeltaOp::Upsert,
                        content: b"#!/bin/sh\necho new\n".to_vec(),
                        mode: Some(0o100644),
                    },
                ],
            )
            .unwrap();

            let run_mode = std::fs::metadata(ws_exec.root.join("bin/run.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(run_mode, 0o755);

            // Setuid/sticky bits must be masked out (`0o4644 & 0o777 == 0o644`)
            let special_mode = std::fs::metadata(ws_exec.root.join("bin/special.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(special_mode, 0o644);

            // Explicit non-exec mode clears exec bit on an existing executable file
            let existing_mode = std::fs::metadata(ws_exec.root.join("existing.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(existing_mode, 0o644);

            // Executable mode bit must affect `initial_index.tree_hash()`, `virtual_tree_hash`, and action keys
            let ws_plain = VirtualWorkspace::materialize(
                Some(base.path()),
                "",
                "",
                &[
                    FileDelta {
                        path: "bin/run.sh".into(),
                        op: FileDeltaOp::Upsert,
                        content: b"#!/bin/sh\necho run\n".to_vec(),
                        mode: Some(0o100644),
                    },
                    FileDelta {
                        path: "bin/special.sh".into(),
                        op: FileDeltaOp::Upsert,
                        content: b"#!/bin/sh\necho spec\n".to_vec(),
                        mode: Some(0o4644),
                    },
                    FileDelta {
                        path: "existing.sh".into(),
                        op: FileDeltaOp::Upsert,
                        content: b"#!/bin/sh\necho new\n".to_vec(),
                        mode: Some(0o100644),
                    },
                ],
            )
            .unwrap();

            assert_ne!(ws_exec.virtual_tree_hash, ws_plain.virtual_tree_hash);
            let cmd = vec!["bin/run.sh".to_string()];
            assert_ne!(
                ws_exec
                    .initial_index
                    .compute_action_key("run", &cmd, ".", &["bin/**".into()])
                    .unwrap(),
                ws_plain
                    .initial_index
                    .compute_action_key("run", &cmd, ".", &["bin/**".into()])
                    .unwrap()
            );
        }
    }

    #[test]
    fn issue_66_red_refresh_paths_matches_full_scan_and_invalidates_ast_cache() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/target")).unwrap();
        std::fs::create_dir_all(root.join("up")).unwrap();
        std::fs::create_dir_all(root.join("target/debug")).unwrap();
        std::fs::create_dir_all(root.join(".git/objects")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();

        std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(root.join("src/old.rs"), "pub fn old() {}\n").unwrap();
        std::fs::write(root.join("src/target/mod.rs"), "pub fn t() {}\n").unwrap();
        std::fs::write(root.join("up/lib.rs"), "pub fn api(x: u32) -> u32 { x }\n").unwrap();
        std::fs::write(root.join("target/debug/bin"), "bin").unwrap();
        std::fs::write(root.join(".git/objects/x"), "git").unwrap();
        std::fs::write(root.join("node_modules/pkg/i.js"), "js").unwrap();
        std::fs::write(root.join("run.sh"), "#!/bin/sh\necho 1\n").unwrap();
        std::fs::create_dir_all(root.join("dir_to_file")).unwrap();
        std::fs::write(root.join("dir_to_file/inner.txt"), "inner").unwrap();
        std::fs::write(root.join("file_to_dir"), "was_file").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("main.rs", root.join("src/alias.rs")).unwrap();
            std::os::unix::fs::symlink("old.rs", root.join("src/del_link.rs")).unwrap();
        }

        let mut idx = WorkspaceFileIndex::scan(root).unwrap();
        let ast_inputs = ActionKeyInputs {
            repo_id: "r",
            step_id: "s",
            command: &["cargo".into()],
            workdir: ".",
            self_inputs: &["src/**".into()],
            upstream_inputs: &["up/**".into()],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        let ast_before = idx
            .compute_ast_action_key(root, &ast_inputs, &["rust".into()])
            .unwrap()
            .unwrap();

        // Apply mutations: add, modify, delete, chmod +x, AST signature change, dir->file, file->dir, symlink add/retarget/delete, ignored dirs
        std::fs::write(root.join("src/added.rs"), "pub fn added() {}\n").unwrap();
        std::fs::write(
            root.join("src/main.rs"),
            "fn main() { println!(\"v2\"); }\n",
        )
        .unwrap();
        std::fs::remove_file(root.join("src/old.rs")).unwrap();
        std::fs::write(root.join("up/lib.rs"), "pub fn api(x: u64) -> u64 { x }\n").unwrap();
        std::fs::write(root.join("target/debug/new"), "ignored").unwrap();
        std::fs::write(root.join(".git/objects/y"), "ignored").unwrap();
        std::fs::write(root.join("node_modules/pkg/z.js"), "ignored").unwrap();
        std::fs::write(root.join("src/target/mod.rs"), "pub fn t2() {}\n").unwrap();
        std::fs::remove_dir_all(root.join("dir_to_file")).unwrap();
        std::fs::write(root.join("dir_to_file"), "now_file").unwrap();
        std::fs::remove_file(root.join("file_to_dir")).unwrap();
        std::fs::create_dir_all(root.join("file_to_dir")).unwrap();
        std::fs::write(root.join("file_to_dir/nested.txt"), "nested").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.join("run.sh"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::remove_file(root.join("src/alias.rs")).unwrap();
            std::os::unix::fs::symlink("added.rs", root.join("src/alias.rs")).unwrap();
            std::fs::remove_file(root.join("src/del_link.rs")).unwrap();
            std::os::unix::fs::symlink("main.rs", root.join("src/new_link.rs")).unwrap();
        }

        let touched = vec![
            "./src/added.rs".to_string(),
            "src/main.rs".to_string(),
            "src/old.rs".to_string(),
            "up/lib.rs".to_string(),
            "target/debug/new".to_string(),
            ".git/objects/y".to_string(),
            "node_modules/pkg/z.js".to_string(),
            "src/target/mod.rs".to_string(),
            "run.sh".to_string(),
            "dir_to_file".to_string(),
            "file_to_dir".to_string(),
            "file_to_dir/nested.txt".to_string(),
            "src/alias.rs".to_string(),
            "src/del_link.rs".to_string(),
            "src/new_link.rs".to_string(),
            "".to_string(),
            ".".to_string(),
        ];
        idx.refresh_paths(root, &touched).unwrap();

        let full = WorkspaceFileIndex::scan(root).unwrap();
        assert_eq!(idx.files(), full.files());
        assert_eq!(idx.symlinks(), full.symlinks());
        assert_eq!(idx.tree_hash(), full.tree_hash());
        assert_eq!(
            idx.compute_scoped_action_key(&ast_inputs).unwrap(),
            full.compute_scoped_action_key(&ast_inputs).unwrap()
        );
        let ast_after = idx
            .compute_ast_action_key(root, &ast_inputs, &["rust".into()])
            .unwrap()
            .unwrap();
        assert_ne!(
            ast_after, ast_before,
            "refresh_paths must invalidate ast_cache for touched upstream files"
        );
        let mut full_mut = full;
        assert_eq!(
            ast_after,
            full_mut
                .compute_ast_action_key(root, &ast_inputs, &["rust".into()])
                .unwrap()
                .unwrap()
        );

        // Unsafe path and missing root must return Err
        assert!(idx.refresh_paths(root, &["../escape".to_string()]).is_err());
        assert!(idx.refresh_paths(root, &["/abs".to_string()]).is_err());
        assert!(idx.refresh_paths(root, &["a\0b".to_string()]).is_err());
        assert!(
            idx.refresh_paths(&dir.path().join("missing"), &["src/main.rs".to_string()])
                .is_err()
        );
        assert!(
            idx.refresh_paths(&root.join("src/main.rs"), &[]).is_err(),
            "non-directory root must return Err"
        );

        // Edge transitions: file <-> symlink, blocked symlink ancestor, root file named `target`, sibling prefix safety
        let edge_dir = tempfile::tempdir().unwrap();
        let eroot = edge_dir.path();
        std::fs::create_dir_all(eroot.join("real_dir")).unwrap();
        std::fs::write(eroot.join("real_dir/secret.rs"), "pub fn s() {}\n").unwrap();
        std::fs::write(eroot.join("dir_prefix"), "keep_sibling").unwrap();
        std::fs::create_dir_all(eroot.join("dir")).unwrap();
        std::fs::write(eroot.join("dir/a.txt"), "a").unwrap();
        std::fs::write(eroot.join("flip"), "regular").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("real_dir", eroot.join("sym_dir")).unwrap();
            std::os::unix::fs::symlink("dir_prefix", eroot.join("sym_to_file")).unwrap();
        }
        let mut eidx = WorkspaceFileIndex::scan(eroot).unwrap();
        // Inject stale entry under symlinked dir & verify refresh_paths purges it instead of indexing through symlink
        #[cfg(unix)]
        {
            std::fs::remove_file(eroot.join("flip")).unwrap();
            std::os::unix::fs::symlink("dir_prefix", eroot.join("flip")).unwrap();
            std::fs::remove_file(eroot.join("sym_to_file")).unwrap();
            std::fs::write(eroot.join("sym_to_file"), "now_regular").unwrap();
            std::fs::remove_dir_all(eroot.join("dir")).unwrap();
            std::os::unix::fs::symlink("dir_prefix", eroot.join("dir")).unwrap();
        }
        std::fs::write(eroot.join("target"), "root_file_named_target").unwrap();
        eidx.refresh_paths(
            eroot,
            &[
                "flip".into(),
                "sym_to_file".into(),
                "dir".into(),
                "sym_dir/secret.rs".into(),
                "target".into(),
                "missing_dir/ghost.rs".into(),
            ],
        )
        .unwrap();
        let efull = WorkspaceFileIndex::scan(eroot).unwrap();
        assert_eq!(eidx.files(), efull.files());
        assert_eq!(eidx.symlinks(), efull.symlinks());
        assert_eq!(eidx.tree_hash(), efull.tree_hash());
        assert!(eidx.files().contains_key("target"));
        assert!(eidx.files().contains_key("dir_prefix"));
        assert!(!eidx.files().contains_key("sym_dir/secret.rs"));

        // Refreshing an existing directory path keeps its indexed children
        assert!(eidx.files().contains_key("real_dir/secret.rs"));
        eidx.refresh_paths(eroot, &["real_dir".into()]).unwrap();
        assert!(eidx.files().contains_key("real_dir/secret.rs"));

        // Replacing a directory with a non-regular special file (FIFO) purges stale children
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            std::fs::create_dir_all(eroot.join("fifo_dir")).unwrap();
            std::fs::write(eroot.join("fifo_dir/child.txt"), "child").unwrap();
            let mut fidx = WorkspaceFileIndex::scan(eroot).unwrap();
            assert!(fidx.files().contains_key("fifo_dir/child.txt"));
            std::fs::remove_dir_all(eroot.join("fifo_dir")).unwrap();
            if let Ok(st) = Command::new("mkfifo").arg(eroot.join("fifo_dir")).status()
                && st.success()
            {
                fidx.refresh_paths(eroot, &["fifo_dir".into()]).unwrap();
                assert!(!fidx.files().contains_key("fifo_dir/child.txt"));
            }

            // Non-NotFound I/O errors (PermissionDenied) must propagate in refresh_paths & has_blocked_ancestor
            let locked = eroot.join("locked_dir");
            std::fs::create_dir_all(locked.join("sub")).unwrap();
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::symlink_metadata(locked.join("probe")).is_err() {
                assert!(
                    fidx.refresh_paths(eroot, &["locked_dir/leaf".into()])
                        .is_err()
                );
                assert!(
                    fidx.refresh_paths(eroot, &["locked_dir/sub/leaf".into()])
                        .is_err()
                );
            }
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn issue_66_red_base_commit_cache_hit_lru_eviction_and_diff_parity() {
        let outer = tempfile::tempdir().unwrap();
        let repo = outer.path().join("repo");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        let git = |args: &[&str]| {
            let out = git_command(&repo).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init"]);
        git(&["config", "user.email", "cache-test@example.com"]);
        git(&["config", "user.name", "Cache Test"]);

        std::fs::write(repo.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
        std::fs::write(repo.join("keep.txt"), "keep\n").unwrap();
        std::fs::write(repo.join("old_name.txt"), "rename me\n").unwrap();
        std::fs::write(repo.join("to_delete.txt"), "bye\n").unwrap();
        std::fs::write(repo.join("run.sh"), "#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("keep.txt", repo.join("link.txt")).unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "c1"]);
        let c1 = git(&["rev-parse", "HEAD"]);

        std::fs::write(repo.join("src/lib.rs"), "pub fn v() -> i32 { 2 }\n").unwrap();
        git(&["add", "src/lib.rs"]);
        git(&["commit", "-m", "c2"]);
        let c2 = git(&["rev-parse", "HEAD"]);

        std::fs::write(repo.join("src/lib.rs"), "pub fn v() -> i32 { 3 }\n").unwrap();
        git(&["add", "src/lib.rs"]);
        git(&["commit", "-m", "c3"]);
        let c3 = git(&["rev-parse", "HEAD"]);

        // Dirty untracked local `.sumex/pipeline.ts` should be carried over without polluting cached tree
        std::fs::create_dir_all(repo.join(".sumex")).unwrap();
        std::fs::write(repo.join(".sumex/pipeline.ts"), "// untracked\n").unwrap();
        std::fs::write(repo.join("dirty_untracked.txt"), "dirty\n").unwrap();

        let provider = CachedWorkspaceProvider::new(2);

        // 1. First c1 materialization -> miss
        let ws_c1_first =
            VirtualWorkspace::materialize_with_provider(Some(&repo), &c1, "", &[], true, &provider)
                .unwrap();
        assert_eq!(
            provider.stats(),
            BaseTreeCacheStats {
                hits: 0,
                misses: 1,
                evictions: 0,
                cached_entries: 1,
            }
        );

        // 2. Second c1 materialization with rich diff (modify, add, delete, chmod +x, rename, symlink) -> cache HIT!
        let rich_diff = concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -1 +1 @@\n",
            "-pub fn v() -> i32 { 1 }\n",
            "+pub fn v() -> i32 { 42 }\n",
            "diff --git a/added.txt b/added.txt\n",
            "new file mode 100644\n",
            "--- /dev/null\n",
            "+++ b/added.txt\n",
            "@@ -0,0 +1 @@\n",
            "+added\n",
            "diff --git a/to_delete.txt b/to_delete.txt\n",
            "deleted file mode 100644\n",
            "--- a/to_delete.txt\n",
            "+++ /dev/null\n",
            "@@ -1 +0,0 @@\n",
            "-bye\n",
            "diff --git a/run.sh b/run.sh\n",
            "old mode 100644\n",
            "new mode 100755\n",
            "diff --git a/old_name.txt b/new_name.txt\n",
            "similarity index 100%\n",
            "rename from old_name.txt\n",
            "rename to new_name.txt\n",
            "diff --git a/new_sym b/new_sym\n",
            "new file mode 120000\n",
            "--- /dev/null\n",
            "+++ b/new_sym\n",
            "@@ -0,0 +1 @@\n",
            "+keep.txt\n",
            "\\ No newline at end of file\n",
        );
        let ws_c1_patched = VirtualWorkspace::materialize_with_provider(
            Some(&repo),
            &c1,
            rich_diff,
            &[FileDelta {
                path: "extra.rs".into(),
                op: FileDeltaOp::Upsert,
                content: b"pub fn ex() {}\n".to_vec(),
                mode: Some(0o755),
            }],
            true,
            &provider,
        )
        .unwrap();
        assert_eq!(
            provider.stats(),
            BaseTreeCacheStats {
                hits: 1,
                misses: 1,
                evictions: 0,
                cached_entries: 1,
            }
        );

        let full_scan = WorkspaceFileIndex::scan(&ws_c1_patched.root).unwrap();
        assert_eq!(ws_c1_patched.initial_index.files(), full_scan.files());
        assert_eq!(ws_c1_patched.initial_index.symlinks(), full_scan.symlinks());
        assert_eq!(
            ws_c1_patched.initial_index.tree_hash(),
            full_scan.tree_hash()
        );
        let action_inputs = ActionKeyInputs {
            repo_id: "r",
            step_id: "s",
            command: &["test".into()],
            workdir: ".",
            self_inputs: &["**/*".into()],
            upstream_inputs: &[],
            outputs: &[],
            env_vars: &[],
            ..Default::default()
        };
        assert_eq!(
            ws_c1_patched
                .initial_index
                .compute_scoped_action_key(&action_inputs)
                .unwrap(),
            full_scan.compute_scoped_action_key(&action_inputs).unwrap()
        );
        assert_eq!(
            ws_c1_first.initial_index.files().get("src/lib.rs"),
            Some(&sha256_hex(b"pub fn v() -> i32 { 1 }\n"))
        );
        assert!(!ws_c1_patched.root.join("dirty_untracked.txt").exists());
        assert!(ws_c1_patched.root.join(".sumex/pipeline.ts").exists());

        // 3. Mutable ref resolution: `HEAD` -> c3 (miss), then `HEAD` again -> hit!
        let _ws_head_1 = VirtualWorkspace::materialize_with_provider(
            Some(&repo),
            "HEAD",
            "",
            &[],
            true,
            &provider,
        )
        .unwrap();
        assert_eq!(provider.stats().misses, 2);
        assert_eq!(provider.stats().cached_entries, 2);
        let _ws_head_2 = VirtualWorkspace::materialize_with_provider(
            Some(&repo),
            "HEAD",
            "",
            &[],
            true,
            &provider,
        )
        .unwrap();
        assert_eq!(provider.stats().hits, 2);

        // 4. Touch c1 to verify LRU (c1 becomes MRU, c3 becomes LRU), then insert c2 -> evicts c3 (not c1)!
        let _ws_c1_touch =
            VirtualWorkspace::materialize_with_provider(Some(&repo), &c1, "", &[], true, &provider)
                .unwrap();
        assert_eq!(provider.stats().hits, 3);
        let _ws_c2 =
            VirtualWorkspace::materialize_with_provider(Some(&repo), &c2, "", &[], true, &provider)
                .unwrap();
        assert_eq!(
            provider.stats(),
            BaseTreeCacheStats {
                hits: 3,
                misses: 3,
                evictions: 1,
                cached_entries: 2,
            }
        );
        // c1 must still hit!
        let _ws_c1_still_hit =
            VirtualWorkspace::materialize_with_provider(Some(&repo), &c1, "", &[], true, &provider)
                .unwrap();
        assert_eq!(provider.stats().hits, 4);
        // c3 was evicted, so requesting c3 misses and evicts c2!
        let _ws_c3_re =
            VirtualWorkspace::materialize_with_provider(Some(&repo), &c3, "", &[], true, &provider)
                .unwrap();
        assert_eq!(provider.stats().misses, 4);
        assert_eq!(provider.stats().evictions, 2);

        // 5. Capacity == 0 disables caching cleanly without failing or storing entries
        let zero_provider = CachedWorkspaceProvider::new(0);
        let ws_zero = VirtualWorkspace::materialize_with_provider(
            Some(&repo),
            &c1,
            "",
            &[],
            true,
            &zero_provider,
        )
        .unwrap();
        assert!(ws_zero.root.join("src/lib.rs").exists());
        assert_eq!(
            zero_provider.stats(),
            BaseTreeCacheStats {
                hits: 0,
                misses: 1,
                evictions: 0,
                cached_entries: 0,
            }
        );

        // 6. apply_unified_diff == false with cached base commit preserves touched_paths and skips applying diff
        let diff_c1_c2 = git(&["diff", &format!("{c1}...{c2}")]);
        let ws_preapplied = VirtualWorkspace::materialize_with_provider(
            Some(&repo),
            &c2,
            &diff_c1_c2,
            &[],
            false,
            &provider,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(ws_preapplied.root.join("src/lib.rs")).unwrap(),
            "pub fn v() -> i32 { 2 }\n"
        );
        assert!(
            ws_preapplied
                .touched_paths
                .contains(&"src/lib.rs".to_string())
        );
        assert_eq!(
            ws_preapplied.initial_index.tree_hash(),
            WorkspaceFileIndex::scan(&ws_preapplied.root)
                .unwrap()
                .tree_hash()
        );

        // 7. Direct provider.materialize_base rejects unsafe commit flags
        let tmp_dst = tempfile::tempdir().unwrap();
        assert!(matches!(
            provider.materialize_base(&repo, "--output=/tmp/bad.tar", tmp_dst.path()),
            Err(PatchError::UnsafePath(_))
        ));

        // 8. Held Arc<CachedBaseTree> stays valid on disk even when another insert evicts it from the cache
        let cap1 = CachedWorkspaceProvider::new(1);
        let key_c1 = BaseTreeCacheKey {
            canonical_repo: std::fs::canonicalize(&repo).unwrap(),
            commit_oid: c1.clone(),
        };
        let ws_cap1_a =
            VirtualWorkspace::materialize_with_provider(Some(&repo), &c1, "", &[], true, &cap1)
                .unwrap();
        assert!(ws_cap1_a.root.join("src/lib.rs").exists());
        let held_arc = cap1.get_cached(&key_c1).unwrap();
        assert!(held_arc.root.join("src/lib.rs").exists());
        let _ws_cap1_b =
            VirtualWorkspace::materialize_with_provider(Some(&repo), &c2, "", &[], true, &cap1)
                .unwrap();
        assert_eq!(cap1.stats().evictions, 1);
        assert_eq!(cap1.stats().cached_entries, 1);
        assert!(
            held_arc.root.join("src/lib.rs").exists(),
            "evicted CachedBaseTree TempDir must stay intact while borrowed via Arc"
        );
        let held_root_path = held_arc.root.clone();
        drop(held_arc);
        assert!(
            !held_root_path.exists(),
            "dropping last Arc must remove evicted TempDir"
        );

        // 9. Duplicate concurrent insert_or_get reuses existing entry and increments hits without evicting
        let dup_entry = Arc::new(CachedBaseTree {
            _dir: tempfile::tempdir().unwrap(),
            root: tmp_dst.path().to_path_buf(),
            index: WorkspaceFileIndex::default(),
        });
        let key_c2 = BaseTreeCacheKey {
            canonical_repo: std::fs::canonicalize(&repo).unwrap(),
            commit_oid: c2.clone(),
        };
        let prev_stats = cap1.stats();
        let reused = cap1.insert_or_get(key_c2, dup_entry);
        assert_ne!(reused.root, tmp_dst.path());
        assert_eq!(cap1.stats().hits, prev_stats.hits + 1);
        assert_eq!(cap1.stats().misses, prev_stats.misses);
        assert_eq!(cap1.stats().evictions, prev_stats.evictions);

        // 10. Custom WorkspaceProvider returning base_index=None falls back cleanly to full WorkspaceFileIndex::scan
        struct NoIndexProvider;
        impl WorkspaceProvider for NoIndexProvider {
            fn materialize_base(
                &self,
                base_repo: &Path,
                _base_commit: &str,
                dst: &Path,
            ) -> Result<MaterializedBaseTree, PatchError> {
                copy_tree(base_repo, dst)?;
                Ok(MaterializedBaseTree {
                    extracted_via_git: false,
                    base_index: None,
                })
            }
        }
        let ws_custom = VirtualWorkspace::materialize_with_provider(
            Some(&repo),
            &c1,
            "",
            &[],
            true,
            &NoIndexProvider,
        )
        .unwrap();
        assert!(
            ws_custom
                .initial_index
                .files()
                .contains_key("dirty_untracked.txt")
        );
        assert!(ws_custom.root.join("src/lib.rs").exists());

        // 11. Concurrent threads materializing the same commit share/use cached base safely
        let conc_provider = Arc::new(CachedWorkspaceProvider::default());
        assert_eq!(conc_provider.capacity(), DEFAULT_BASE_TREE_CACHE_CAPACITY);
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for i in 0..4 {
                let p = conc_provider.clone();
                let r = repo.as_path();
                let commit = c1.as_str();
                handles.push(s.spawn(move || {
                    VirtualWorkspace::materialize_with_provider(
                        Some(r),
                        commit,
                        "",
                        &[FileDelta {
                            path: format!("thread_{i}.txt"),
                            op: FileDeltaOp::Upsert,
                            content: format!("t{i}").into_bytes(),
                            mode: None,
                        }],
                        true,
                        p.as_ref(),
                    )
                    .unwrap()
                }));
            }
            for h in handles {
                let ws = h.join().unwrap();
                assert!(ws.root.join("src/lib.rs").exists());
                assert_eq!(
                    ws.initial_index.tree_hash(),
                    WorkspaceFileIndex::scan(&ws.root).unwrap().tree_hash()
                );
            }
        });
        assert_eq!(conc_provider.stats().cached_entries, 1);
        assert_eq!(conc_provider.stats().hits + conc_provider.stats().misses, 4);

        // 12. Committed `.sumex-data/committed.txt` is preserved by cached exact copy (unlike copy_tree noise filter)
        std::fs::create_dir_all(repo.join(".sumex-data")).unwrap();
        std::fs::write(repo.join(".sumex-data/committed.txt"), "tracked-data\n").unwrap();
        git(&["add", "-f", ".sumex-data/committed.txt"]);
        git(&["commit", "-m", "c4 with sumex-data"]);
        let c4 = git(&["rev-parse", "HEAD"]);
        let _ws_c4_miss = VirtualWorkspace::materialize_with_provider(
            Some(&repo),
            &c4,
            "",
            &[],
            true,
            conc_provider.as_ref(),
        )
        .unwrap();
        let ws_c4_hit = VirtualWorkspace::materialize_with_provider(
            Some(&repo),
            &c4,
            "",
            &[],
            true,
            conc_provider.as_ref(),
        )
        .unwrap();
        assert!(ws_c4_hit.root.join(".sumex-data/committed.txt").exists());
        assert_eq!(
            ws_c4_hit.initial_index.tree_hash(),
            WorkspaceFileIndex::scan(&ws_c4_hit.root)
                .unwrap()
                .tree_hash()
        );

        // 13. global_workspace_provider returns the singleton instance
        assert!(std::ptr::eq(
            global_workspace_provider(),
            global_workspace_provider()
        ));

        // 14. Sentinel provider proves incremental refresh skips rescanning untouched files on normal diffs,
        //     and falls back to full scan when diff contains non-UTF-8 C-quoted paths (`\u{FFFD}`).
        struct SentinelProvider;
        impl WorkspaceProvider for SentinelProvider {
            fn materialize_base(
                &self,
                base_repo: &Path,
                _base_commit: &str,
                dst: &Path,
            ) -> Result<MaterializedBaseTree, PatchError> {
                copy_tree(base_repo, dst)?;
                let mut idx = WorkspaceFileIndex::scan(dst)?;
                std::sync::Arc::make_mut(&mut idx.files)
                    .insert("untouched.txt".into(), "sentinel-untouched".into());
                Ok(MaterializedBaseTree {
                    extracted_via_git: false,
                    base_index: Some(idx),
                })
            }
        }
        let sent_base = tempfile::tempdir().unwrap();
        std::fs::write(sent_base.path().join("untouched.txt"), "real-content\n").unwrap();
        std::fs::write(sent_base.path().join("edit.txt"), "before\n").unwrap();
        let normal_diff = "--- a/edit.txt\n+++ b/edit.txt\n@@ -1 +1 @@\n-before\n+after\n";
        let ws_inc = VirtualWorkspace::materialize_with_provider(
            Some(sent_base.path()),
            "",
            normal_diff,
            &[],
            true,
            &SentinelProvider,
        )
        .unwrap();
        assert_eq!(
            ws_inc
                .initial_index
                .files()
                .get("untouched.txt")
                .map(String::as_str),
            Some("sentinel-untouched"),
            "normal diff must use incremental refresh_paths without full scan"
        );

        #[cfg(unix)]
        {
            let non_utf8_diff = "diff --git \"a/bad\\377.rs\" \"b/bad\\377.rs\"\nnew file mode 100644\n--- /dev/null\n+++ \"b/bad\\377.rs\"\n@@ -0,0 +1 @@\n+pub fn x() {}\n";
            let ws_fallback_scan = VirtualWorkspace::materialize_with_provider(
                Some(sent_base.path()),
                "",
                non_utf8_diff,
                &[],
                true,
                &SentinelProvider,
            )
            .unwrap();
            assert_eq!(
                ws_fallback_scan
                    .initial_index
                    .files()
                    .get("untouched.txt")
                    .map(String::as_str),
                Some(sha256_hex(b"real-content\n").as_str()),
                "non-UTF-8 diff path must trigger full WorkspaceFileIndex::scan fallback"
            );
        }
    }

    #[test]
    fn issue_164_blocks_binary_patches_symlinks_cas_clobber_and_fixes_diff_and_glob_edges() {
        let outer = tempfile::tempdir().unwrap();
        let outside_dir = outer.path().join("outside");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_secret = outside_dir.join("secret.txt");
        std::fs::write(&outside_secret, "do-not-read-or-write").unwrap();

        let repo = outer.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(&repo)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        git(&["init"]);
        git(&["config", "user.email", "t@example.com"]);
        git(&["config", "user.name", "Tester"]);
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(repo.join("src/lib.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();
        std::fs::write(repo.join("keep.txt"), "keep\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "init"]);

        // 1. P0-1: `contains_git_binary_patch` + `VirtualWorkspace::materialize` rejection
        let bin_diff = concat!(
            "diff --git a/bin.dat b/bin.dat\n",
            "new file mode 100644\n",
            "index 0000000..1234567\n",
            "GIT binary patch\n",
            "literal 4\n",
            "LcmZQzU|<5P002M$\n",
            "\n",
            "literal 0\n",
            "HcmV?d00001\n",
        );
        assert!(contains_git_binary_patch(bin_diff));
        assert!(contains_git_binary_patch(&bin_diff.replace('\n', "\r\n")));
        assert!(contains_git_binary_patch(
            "@@ -1,5 +1,5 @@\n-a\nGIT binary patch\n"
        ));
        assert!(!contains_git_binary_patch(
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n pub fn a() -> i32 { 1 }\n+GIT binary patch\n"
        ));
        assert!(!contains_git_binary_patch(
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -0,0 +1,1 @@\n+GIT binary patch\n"
        ));
        let bin_summary_diff =
            "diff --git a/img.png b/img.png\nBinary files a/img.png and b/img.png differ\n";
        assert!(contains_git_binary_patch(bin_summary_diff));
        assert!(matches!(
            VirtualWorkspace::materialize(Some(&repo), "HEAD", bin_summary_diff, &[]),
            Err(PatchError::GitApplyFailed(_))
        ));
        assert!(!contains_git_binary_patch(
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -0,0 +1,1 @@\n+const S: &str = \"Binary files a/x and b/y differ\";\n"
        ));
        let err_bin = VirtualWorkspace::materialize(Some(&repo), "HEAD", bin_diff, &[]);
        assert!(
            matches!(
                err_bin,
                Err(PatchError::GitApplyFailed(ref msg))
                    if msg.contains("GIT binary patches are not permitted; use extra_files instead")
            ),
            "expected GitApplyFailed for binary patch, got {:?}",
            err_bin.err()
        );
        // Preapplied diff mode (`apply_unified_diff == false`) still materializes so PolicyEngine runs.
        let ws_pre_bin =
            VirtualWorkspace::materialize_with_options(Some(&repo), "HEAD", bin_diff, &[], false)
                .unwrap();
        assert!(ws_pre_bin.touched_paths.contains(&"bin.dat".to_string()));

        // 2. P0-2: Reject escaping symlinks and any `.sumex/pipeline.ts` / `.sumex` symlinks
        #[cfg(unix)]
        {
            let diff_rel_escape = concat!(
                "diff --git a/src/esc b/src/esc\n",
                "new file mode 120000\n",
                "index 0000000..1111111\n",
                "--- /dev/null\n",
                "+++ b/src/esc\n",
                "@@ -0,0 +1 @@\n",
                "+../../outside/secret.txt\n",
                "\\ No newline at end of file\n",
            );
            assert!(matches!(
                VirtualWorkspace::materialize(Some(&repo), "HEAD", diff_rel_escape, &[]),
                Err(PatchError::UnsafePath(_))
            ));

            let diff_chain_escape = concat!(
                "diff --git a/src/up b/src/up\n",
                "new file mode 120000\n",
                "--- /dev/null\n",
                "+++ b/src/up\n",
                "@@ -0,0 +1 @@\n",
                "+..\n",
                "\\ No newline at end of file\n",
                "diff --git a/src/chain_esc b/src/chain_esc\n",
                "new file mode 120000\n",
                "--- /dev/null\n",
                "+++ b/src/chain_esc\n",
                "@@ -0,0 +1 @@\n",
                "+up/../outside/secret.txt\n",
                "\\ No newline at end of file\n",
            );
            assert!(matches!(
                VirtualWorkspace::materialize(Some(&repo), "HEAD", diff_chain_escape, &[]),
                Err(PatchError::UnsafePath(_))
            ));

            let diff_loop = concat!(
                "diff --git a/loop_a b/loop_a\n",
                "new file mode 120000\n",
                "--- /dev/null\n",
                "+++ b/loop_a\n",
                "@@ -0,0 +1 @@\n",
                "+loop_b\n",
                "\\ No newline at end of file\n",
                "diff --git a/loop_b b/loop_b\n",
                "new file mode 120000\n",
                "--- /dev/null\n",
                "+++ b/loop_b\n",
                "@@ -0,0 +1 @@\n",
                "+loop_a\n",
                "\\ No newline at end of file\n",
            );
            assert!(matches!(
                VirtualWorkspace::materialize(Some(&repo), "HEAD", diff_loop, &[]),
                Err(PatchError::UnsafePath(_))
            ));

            let diff_intra_pipeline = concat!(
                "diff --git a/.sumex/pipeline.ts b/.sumex/pipeline.ts\n",
                "new file mode 120000\n",
                "index 0000000..1111111\n",
                "--- /dev/null\n",
                "+++ b/.sumex/pipeline.ts\n",
                "@@ -0,0 +1 @@\n",
                "+../keep.txt\n",
                "\\ No newline at end of file\n",
            );
            assert!(matches!(
                VirtualWorkspace::materialize(Some(&repo), "HEAD", diff_intra_pipeline, &[]),
                Err(PatchError::UnsafePath(_))
            ));

            let diff_intra_sumex_dir = concat!(
                "diff --git a/.sumex b/.sumex\n",
                "new file mode 120000\n",
                "index 0000000..1111111\n",
                "--- /dev/null\n",
                "+++ b/.sumex\n",
                "@@ -0,0 +1 @@\n",
                "+src\n",
                "\\ No newline at end of file\n",
            );
            assert!(matches!(
                VirtualWorkspace::materialize(Some(&repo), "HEAD", diff_intra_sumex_dir, &[]),
                Err(PatchError::UnsafePath(_))
            ));

            // Valid 2-hop intra-repo relative symlink (including `.`) must pass containment check.
            let diff_valid_chain = concat!(
                "diff --git a/src/hop1 b/src/hop1\n",
                "new file mode 120000\n",
                "--- /dev/null\n",
                "+++ b/src/hop1\n",
                "@@ -0,0 +1 @@\n",
                "+./hop2\n",
                "\\ No newline at end of file\n",
                "diff --git a/src/hop2 b/src/hop2\n",
                "new file mode 120000\n",
                "--- /dev/null\n",
                "+++ b/src/hop2\n",
                "@@ -0,0 +1 @@\n",
                "+../keep.txt\n",
                "\\ No newline at end of file\n",
            );
            let ws_chain_ok =
                VirtualWorkspace::materialize(Some(&repo), "HEAD", diff_valid_chain, &[]).unwrap();
            assert!(ws_chain_ok.root.join("src/hop1").is_symlink());
        }

        // 3. P0-4: `write_confined_file` unlinks existing regular file before opening so hardlinked L1 CAS blobs are never mutated in-place
        let cas_dir = outer.path().join("cas_blob");
        std::fs::create_dir_all(&cas_dir).unwrap();
        let cas_blob = cas_dir.join("deadbeef");
        std::fs::write(&cas_blob, b"immutable-l1-cas").unwrap();
        let ws_hl_dir = outer.path().join("ws_hl");
        std::fs::create_dir_all(&ws_hl_dir).unwrap();
        let tracked = ws_hl_dir.join("tracked.rs");
        std::fs::hard_link(&cas_blob, &tracked).unwrap();
        let ws_cap =
            cap_std::fs::Dir::open_ambient_dir(&ws_hl_dir, cap_std::ambient_authority()).unwrap();
        write_confined_file(&ws_cap, Path::new("tracked.rs"), b"new-output", None).unwrap();
        assert_eq!(std::fs::read(&tracked).unwrap(), b"new-output");
        assert_eq!(std::fs::read(&cas_blob).unwrap(), b"immutable-l1-cas");
        std::fs::create_dir_all(ws_hl_dir.join("sub_dir")).unwrap();
        assert!(write_confined_file(&ws_cap, Path::new("sub_dir"), b"x", None).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_secret, ws_hl_dir.join("sym_out")).unwrap();
            assert!(write_confined_file(&ws_cap, Path::new("sym_out"), b"pwn", None).is_err());
            assert_eq!(
                std::fs::read_to_string(&outside_secret).unwrap(),
                "do-not-read-or-write"
            );
        }

        // 4. P2: `extract_touched_paths_from_diff`, `diff_parse_incomplete`, `build_output_globset`, and `extra_file_preimages`
        let format_patch = concat!(
            "From abcdef Mon Sep 17 00:00:00 2001\n",
            "Subject: [PATCH] msg\n\n",
            "--- a/unpaired_preamble.rs\n",
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -0,0 +1,3 @@\n",
            "+let a = 1;\n",
            "--- a/inside_add_hunk.rs\n",
            "+++ b/inside_add_hunk.rs\n",
            "@@ -10,1 +10,0 @@\n",
            "--- a/inside_del_only_hunk.rs\n",
            "+++ b/after_del_only_hunk.rs\n",
            "@@ -1,3 +1,2 @@\n",
            "-a\n",
            "\n",
            "--- a/inside_after_blank.rs\n",
            "+++ b/inside_after_blank.rs\n",
            "--- a/after_add.rs\n",
            "+++ b/after_add.rs\n",
            "@@ -1,1 +1,2 @@\n",
            "-old\n",
            "\\ No newline at end of file\n",
            "+new\n",
            "+++ b/inside_after_no_nl.rs\n",
            "@@ -1 +1 @@\n",
            "-x\n",
            "+y\n",
        );
        let extracted = extract_touched_paths_from_diff(format_patch);
        assert!(!extracted.contains(&"unpaired_preamble.rs".to_string()));
        assert!(!extracted.contains(&"inside_add_hunk.rs".to_string()));
        assert!(!extracted.contains(&"inside_del_only_hunk.rs".to_string()));
        assert!(!extracted.contains(&"after_del_only_hunk.rs".to_string()));
        assert!(!extracted.contains(&"inside_after_blank.rs".to_string()));
        assert!(!extracted.contains(&"inside_after_no_nl.rs".to_string()));
        assert!(extracted.contains(&"src/lib.rs".to_string()));
        assert!(extracted.contains(&"after_add.rs".to_string()));

        assert!(matches!(
            build_output_globset(&["\\abs".into()]),
            Err(PatchError::UnsafePath(_))
        ));
        assert!(matches!(
            build_output_globset(&["C:drive".into()]),
            Err(PatchError::UnsafePath(_))
        ));
        assert!(matches!(
            build_output_globset(&["a\\..\\b".into()]),
            Err(PatchError::UnsafePath(_))
        ));

        let ws_norm = VirtualWorkspace::materialize(
            Some(&repo),
            "HEAD",
            "",
            &[
                FileDelta {
                    path: "./src/lib.rs".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"mid\n".to_vec(),
                    mode: None,
                },
                FileDelta {
                    path: "src/lib.rs".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"final\n".to_vec(),
                    mode: None,
                },
                FileDelta {
                    path: "./src/new_only.rs".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"v1\n".to_vec(),
                    mode: None,
                },
                FileDelta {
                    path: "src/new_only.rs".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"v2\n".to_vec(),
                    mode: None,
                },
            ],
        )
        .unwrap();
        assert_eq!(
            ws_norm.extra_file_preimages.get("src/lib.rs").unwrap(),
            b"pub fn a() -> i32 { 1 }\n"
        );
        assert_eq!(
            ws_norm.extra_file_preimages.get("./src/lib.rs").unwrap(),
            b"pub fn a() -> i32 { 1 }\n"
        );
        assert!(!ws_norm.extra_file_preimages.contains_key("src/new_only.rs"));

        // Invalid path in preamble triggers `diff_parse_incomplete = true` (full scan instead of `refresh_paths` error).
        struct ScanFallbackSentinel;
        impl WorkspaceProvider for ScanFallbackSentinel {
            fn materialize_base(
                &self,
                base_repo: &Path,
                _base_commit: &str,
                dst: &Path,
            ) -> Result<MaterializedBaseTree, PatchError> {
                copy_tree(base_repo, dst)?;
                let mut idx = WorkspaceFileIndex::scan(dst)?;
                std::sync::Arc::make_mut(&mut idx.files)
                    .insert("untouched.txt".into(), "sentinel-untouched".into());
                Ok(MaterializedBaseTree {
                    extracted_via_git: false,
                    base_index: Some(idx),
                })
            }
        }
        let fb_base = tempfile::tempdir().unwrap();
        std::fs::write(fb_base.path().join("untouched.txt"), "real\n").unwrap();
        std::fs::write(fb_base.path().join("edit.txt"), "before\n").unwrap();
        let preamble_unsafe_path_diff = concat!(
            "From abcdef Mon Sep 17 00:00:00 2001\n",
            "Subject: [PATCH] preamble\n\n",
            "+++ b/../outside_note.rs\n",
            "diff --git a/edit.txt b/edit.txt\n",
            "--- a/edit.txt\n",
            "+++ b/edit.txt\n",
            "@@ -1 +1 @@\n",
            "-before\n",
            "+after\n",
        );
        let ws_scan_fb = VirtualWorkspace::materialize_with_provider(
            Some(fb_base.path()),
            "",
            preamble_unsafe_path_diff,
            &[],
            true,
            &ScanFallbackSentinel,
        )
        .unwrap();
        assert_eq!(
            ws_scan_fb
                .initial_index
                .files()
                .get("untouched.txt")
                .map(String::as_str),
            Some(sha256_hex(b"real\n").as_str())
        );
    }

    #[test]
    fn issue_201_action_key_carry_over_outputs_tar_git_and_preapply_symlinks() {
        assert_eq!(DEFAULT_MAX_OUTPUT_FILE_BYTES, 67_108_864);
        assert_eq!(DEFAULT_MAX_TOTAL_OUTPUT_BYTES, 268_435_456);
        assert_eq!(
            default_action_platform(),
            format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
        );
        assert_eq!(
            tar_extract_args(),
            &["-xf", "-", "--no-same-owner", "--no-same-permissions"]
        );

        // 1. Action key completeness: distiller, isolation, runner_backend, platform,
        //    multi-command vs sentinel argv[0], static_env vs `static:` allowlist prefix, and AST exec_mode.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        let up_rs = dir.path().join("src/lib.rs");
        std::fs::write(&up_rs, "pub fn answer() -> u32 { 42 }\n").unwrap();
        let mut idx = WorkspaceFileIndex::scan(dir.path()).unwrap();
        let cmd_single = vec!["__sumex_commands_v1__".to_string(), "1".into(), "a".into()];
        let cmds_multi = vec![vec!["a".to_string()]];
        let env_prefixed = vec![("static:FOO".to_string(), Some("1".to_string()))];
        let static_foo = vec![("FOO".to_string(), "1".to_string())];
        let base_in = ActionKeyInputs {
            repo_id: "org/repo",
            step_id: "lint",
            command: &cmd_single,
            commands: &[],
            workdir: ".",
            self_inputs: &["app/**".into()],
            upstream_inputs: &["src/**".into()],
            outputs: &[],
            env_vars: &[],
            static_env: &[],
            distiller: "generic",
            isolation: "auto",
            runner_backend: "local",
            platform: "linux/x86_64",
            services: &[],
        };
        let k_base = idx.compute_scoped_action_key(&base_in).unwrap();
        assert_ne!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                distiller: "sarif",
                ..base_in
            })
            .unwrap(),
            k_base
        );
        assert_ne!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                isolation: "ephemeral_vm",
                ..base_in
            })
            .unwrap(),
            k_base
        );
        assert_ne!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                runner_backend: "firecracker",
                ..base_in
            })
            .unwrap(),
            k_base
        );
        assert_ne!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                platform: "macos/aarch64",
                ..base_in
            })
            .unwrap(),
            k_base
        );
        assert_ne!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                command: &[],
                commands: &cmds_multi,
                ..base_in
            })
            .unwrap(),
            k_base
        );
        assert_ne!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                env_vars: &env_prefixed,
                static_env: &[],
                ..base_in
            })
            .unwrap(),
            idx.compute_scoped_action_key(&ActionKeyInputs {
                env_vars: &[],
                static_env: &static_foo,
                ..base_in
            })
            .unwrap()
        );
        // Empty platform falls back to host default_action_platform().
        let host_plat = default_action_platform();
        assert_eq!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                platform: "",
                ..base_in
            })
            .unwrap(),
            idx.compute_scoped_action_key(&ActionKeyInputs {
                platform: &host_plat,
                ..base_in
            })
            .unwrap()
        );

        // Empty `services` leaves the action key identical; mutating any ServiceSpec field alters it.
        assert_eq!(
            idx.compute_scoped_action_key(&ActionKeyInputs {
                services: &[],
                ..base_in
            })
            .unwrap(),
            k_base
        );
        let base_svc = crate::dag::ServiceSpec {
            name: "api".into(),
            kind: crate::dag::ServiceKind::Molock,
            command: vec!["molock".into()],
            config_path: Some("mock.json".into()),
            snapshot_dir: Some("snap".into()),
            readiness_path: Some("/health".into()),
            startup_timeout_ms: 5_000,
            env: std::collections::BTreeMap::from([("A".into(), "1".into())]),
            session_isolation: false,
            verify_requests: false,
            branch_hook: None,
        };
        let key_for_svc = |svc: crate::dag::ServiceSpec| {
            let slice = [svc];
            idx.compute_scoped_action_key(&ActionKeyInputs {
                services: &slice,
                ..base_in
            })
            .unwrap()
        };
        let k_svc_base = key_for_svc(base_svc.clone());
        assert_ne!(k_svc_base, k_base);
        let mut s = base_svc.clone();
        s.name = "api2".into();
        assert_ne!(key_for_svc(s), k_svc_base);
        let mut s = base_svc.clone();
        s.kind = crate::dag::ServiceKind::Postgres;
        assert_ne!(key_for_svc(s), k_svc_base);
        let mut s = base_svc.clone();
        s.command = vec!["other".into()];
        assert_ne!(key_for_svc(s), k_svc_base);
        let mut s = base_svc.clone();
        s.config_path = Some("other.json".into());
        assert_ne!(key_for_svc(s), k_svc_base);
        let mut s = base_svc.clone();
        s.config_path = None;
        assert_ne!(key_for_svc(s), k_svc_base);
        let mut s = base_svc.clone();
        s.snapshot_dir = Some("other-snap".into());
        assert_ne!(key_for_svc(s), k_svc_base);
        let mut s = base_svc.clone();
        s.readiness_path = Some("/ready".into());
        assert_ne!(key_for_svc(s), k_svc_base);
        let mut s = base_svc.clone();
        s.startup_timeout_ms = 6_000;
        assert_ne!(key_for_svc(s), k_svc_base);
        let mut s = base_svc.clone();
        s.env.insert("B".into(), "2".into());
        assert_ne!(key_for_svc(s), k_svc_base);
        let mut s = base_svc.clone();
        s.session_isolation = true;
        assert_ne!(key_for_svc(s), k_svc_base);
        let mut s = base_svc.clone();
        s.verify_requests = true;
        assert_ne!(key_for_svc(s), k_svc_base);
        let neon_a = crate::dag::ServiceBranchHook::Neon {
            project_id: "p1".into(),
            parent_branch_id: Some("b1".into()),
            api_base_url: "https://console.neon.tech/api/v2".into(),
        };
        let mut s_neon = base_svc.clone();
        s_neon.branch_hook = Some(neon_a.clone());
        let k_neon = key_for_svc(s_neon);
        assert_ne!(k_neon, k_svc_base);
        let mut s_neon_p = base_svc.clone();
        s_neon_p.branch_hook = Some(crate::dag::ServiceBranchHook::Neon {
            project_id: "p2".into(),
            parent_branch_id: Some("b1".into()),
            api_base_url: "https://console.neon.tech/api/v2".into(),
        });
        assert_ne!(key_for_svc(s_neon_p), k_neon);
        let mut s_neon_parent = base_svc.clone();
        s_neon_parent.branch_hook = Some(crate::dag::ServiceBranchHook::Neon {
            project_id: "p1".into(),
            parent_branch_id: None,
            api_base_url: "https://console.neon.tech/api/v2".into(),
        });
        assert_ne!(key_for_svc(s_neon_parent), k_neon);
        let mut s_neon_url = base_svc.clone();
        s_neon_url.branch_hook = Some(crate::dag::ServiceBranchHook::Neon {
            project_id: "p1".into(),
            parent_branch_id: Some("b1".into()),
            api_base_url: "http://127.0.0.1:9000".into(),
        });
        assert_ne!(key_for_svc(s_neon_url), k_neon);
        let mut s_k8s = base_svc.clone();
        s_k8s.branch_hook = Some(crate::dag::ServiceBranchHook::K8sVolumeSnapshot {
            snapshot_class: "csi".into(),
            source_snapshot: "snap-1".into(),
            namespace: Some("ci".into()),
            storage_size: "1Gi".into(),
        });
        let k_k8s = key_for_svc(s_k8s);
        assert_ne!(k_k8s, k_svc_base);
        assert_ne!(k_k8s, k_neon);
        let mut s_k8s_class = base_svc.clone();
        s_k8s_class.branch_hook = Some(crate::dag::ServiceBranchHook::K8sVolumeSnapshot {
            snapshot_class: "csi-2".into(),
            source_snapshot: "snap-1".into(),
            namespace: Some("ci".into()),
            storage_size: "1Gi".into(),
        });
        assert_ne!(key_for_svc(s_k8s_class), k_k8s);
        let mut s_k8s_src = base_svc.clone();
        s_k8s_src.branch_hook = Some(crate::dag::ServiceBranchHook::K8sVolumeSnapshot {
            snapshot_class: "csi".into(),
            source_snapshot: "snap-2".into(),
            namespace: Some("ci".into()),
            storage_size: "1Gi".into(),
        });
        assert_ne!(key_for_svc(s_k8s_src), k_k8s);
        let mut s_k8s_ns = base_svc.clone();
        s_k8s_ns.branch_hook = Some(crate::dag::ServiceBranchHook::K8sVolumeSnapshot {
            snapshot_class: "csi".into(),
            source_snapshot: "snap-1".into(),
            namespace: None,
            storage_size: "1Gi".into(),
        });
        assert_ne!(key_for_svc(s_k8s_ns), k_k8s);
        let mut s_k8s_sz = base_svc;
        s_k8s_sz.branch_hook = Some(crate::dag::ServiceBranchHook::K8sVolumeSnapshot {
            snapshot_class: "csi".into(),
            source_snapshot: "snap-1".into(),
            namespace: Some("ci".into()),
            storage_size: "2Gi".into(),
        });
        assert_ne!(key_for_svc(s_k8s_sz), k_k8s);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ast_before = idx
                .compute_ast_action_key(dir.path(), &base_in, &["rust".into()])
                .unwrap()
                .unwrap();
            std::fs::set_permissions(&up_rs, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut idx_exec = WorkspaceFileIndex::scan(dir.path()).unwrap();
            let ast_after = idx_exec
                .compute_ast_action_key(dir.path(), &base_in, &["rust".into()])
                .unwrap()
                .unwrap();
            assert_ne!(ast_before, ast_after);
        }

        // 2. is_pipeline_touched_path normalizes weird relative paths.
        assert!(is_pipeline_touched_path(".sumex/pipeline.ts"));
        assert!(is_pipeline_touched_path(".sumex//pipeline.ts"));
        assert!(is_pipeline_touched_path("././.sumex/pipeline.ts"));
        assert!(is_pipeline_touched_path(".SUMEX/PIPELINE.TS"));
        assert!(!is_pipeline_touched_path(".sumex/other.ts"));
        assert!(!is_pipeline_touched_path("../.sumex/pipeline.ts"));

        // 3. Carry-over `.sumex/pipeline.ts` rejects host symlinks and respects normalized deletions.
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("secret_pipe.ts");
            std::fs::write(&outside_file, "export default {}").unwrap();

            let base_file_link = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(base_file_link.path().join(".sumex")).unwrap();
            std::os::unix::fs::symlink(
                &outside_file,
                base_file_link.path().join(".sumex/pipeline.ts"),
            )
            .unwrap();
            assert!(matches!(
                read_confined_local_pipeline(base_file_link.path()),
                Err(PatchError::UnsafePath(_))
            ));

            let base_dir_link = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), base_dir_link.path().join(".sumex"))
                .unwrap();
            assert!(matches!(
                read_confined_local_pipeline(base_dir_link.path()),
                Err(PatchError::UnsafePath(_))
            ));

            // Non-NotFound metadata error (e.g. `.sumex` is a regular file -> ENOTDIR) must fail closed.
            let base_file_as_dir = tempfile::tempdir().unwrap();
            std::fs::write(base_file_as_dir.path().join(".sumex"), b"not-a-dir").unwrap();
            assert!(matches!(
                read_confined_local_pipeline(base_file_as_dir.path()),
                Err(PatchError::Io(_))
            ));

            // Deleting `.sumex//pipeline.ts` or `././.sumex/pipeline.ts` must NOT resurrect untracked local pipeline.
            struct GitBaseStub;
            impl WorkspaceProvider for GitBaseStub {
                fn materialize_base(
                    &self,
                    _base_repo: &Path,
                    _base_commit: &str,
                    _dst: &Path,
                ) -> Result<MaterializedBaseTree, PatchError> {
                    Ok(MaterializedBaseTree {
                        extracted_via_git: true,
                        base_index: None,
                    })
                }
            }
            let repo_local = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(repo_local.path().join(".sumex")).unwrap();
            std::fs::write(
                repo_local.path().join(".sumex/pipeline.ts"),
                "// untracked\n",
            )
            .unwrap();
            assert_eq!(
                read_confined_local_pipeline(repo_local.path()).unwrap(),
                Some(b"// untracked\n".to_vec())
            );
            for del_path in [".sumex//pipeline.ts", "././.sumex/pipeline.ts"] {
                let ws = VirtualWorkspace::materialize_with_provider(
                    Some(repo_local.path()),
                    "",
                    "",
                    &[FileDelta {
                        path: del_path.into(),
                        op: FileDeltaOp::Delete,
                        content: vec![],
                        mode: None,
                    }],
                    false,
                    &GitBaseStub,
                )
                .unwrap();
                assert!(
                    !ws.root.join(".sumex/pipeline.ts").exists(),
                    "deleted {del_path} resurrected local pipeline"
                );
            }
            // Valid untracked regular pipeline carries over cleanly when untouched.
            let ws_carry = VirtualWorkspace::materialize_with_provider(
                Some(repo_local.path()),
                "",
                "",
                &[],
                false,
                &GitBaseStub,
            )
            .unwrap();
            assert_eq!(
                std::fs::read_to_string(ws_carry.root.join(".sumex/pipeline.ts")).unwrap(),
                "// untracked\n"
            );
        }

        // 4. collect_declared_output_files_with_limits exact byte caps (per-file & cumulative).
        let out_dir = tempfile::tempdir().unwrap();
        std::fs::write(out_dir.path().join("a.bin"), b"12345678").unwrap();
        std::fs::write(out_dir.path().join("b.bin"), b"abcdefgh").unwrap();
        let outs = vec!["*.bin".to_string()];
        let ok_exact =
            collect_declared_output_files_with_limits(out_dir.path(), &outs, 8, 16).unwrap();
        assert_eq!(ok_exact.len(), 2);
        assert!(matches!(
            collect_declared_output_files_with_limits(out_dir.path(), &outs, 7, 16),
            Err(PatchError::SizeLimitExceeded(_))
        ));
        assert!(matches!(
            collect_declared_output_files_with_limits(out_dir.path(), &outs, 8, 15),
            Err(PatchError::SizeLimitExceeded(_))
        ));

        // 5. git_command / scrub_git_env removes hostile vars and pins hermetic config.
        let mut cmd = Command::new("git");
        scrub_git_env(
            &mut cmd,
            vec![
                OsString::from("GIT_CONFIG_KEY_0"),
                OsString::from("GIT_CONFIG_VALUE_0"),
                OsString::from("PATH"),
            ],
        );
        let envs: HashMap<String, Option<String>> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().to_string(),
                    v.map(|val| val.to_string_lossy().to_string()),
                )
            })
            .collect();
        for removed in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_CONFIG",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_COUNT",
            "GIT_EXEC_PATH",
            "GIT_TEMPLATE_DIR",
            "GIT_ATTR_NOSYSTEM",
            "GIT_EXTERNAL_DIFF",
            "GIT_SSH",
            "GIT_SSH_COMMAND",
            "GIT_PAGER",
            "GIT_ASKPASS",
            "GIT_EDITOR",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
        ] {
            assert_eq!(envs.get(removed), Some(&None), "var {removed} not removed");
        }
        assert_eq!(
            envs.get("GIT_CONFIG_GLOBAL").and_then(Option::as_deref),
            Some("/dev/null")
        );
        assert_eq!(
            envs.get("GIT_CONFIG_NOSYSTEM").and_then(Option::as_deref),
            Some("1")
        );
        assert_eq!(
            envs.get("GIT_TERMINAL_PROMPT").and_then(Option::as_deref),
            Some("0")
        );
        assert!(!envs.contains_key("PATH"));

        // 6. Bounded stderr stream cap (tail-preserving) & tar stderr capture on failure.
        let mut big_err = vec![b'a'; 60_000];
        big_err.extend(std::iter::repeat_n(b'z', 10_000));
        let captured =
            read_bounded_stream(std::io::Cursor::new(big_err), MAX_CAPTURED_STDERR_BYTES).unwrap();
        assert_eq!(captured.len(), MAX_CAPTURED_STDERR_BYTES as usize);
        assert!(captured.ends_with(&[b'z'; 16]));
        assert_eq!(
            read_bounded_stream(std::io::Cursor::new(b"abcdef"), 4).unwrap(),
            b"cdef"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bin_dir = tempfile::tempdir().unwrap();
            let fake_tar = bin_dir.path().join("fake-tar");
            std::fs::write(
                &fake_tar,
                "#!/bin/sh\necho 'tar-boom-detail' >&2\ncat >/dev/null\nexit 2\n",
            )
            .unwrap();
            std::fs::set_permissions(&fake_tar, std::fs::Permissions::from_mode(0o755)).unwrap();
            let err = {
                let mut last_err = None;
                for attempt in 0..10 {
                    let producer = Command::new("printf")
                        .arg("payload")
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped())
                        .spawn()
                        .unwrap();
                    match run_streaming_tar_pipeline(producer, &fake_tar, bin_dir.path()) {
                        Ok(()) => panic!("expected fake-tar to fail"),
                        Err(PatchError::Io(e))
                            if e.kind() == std::io::ErrorKind::ExecutableFileBusy
                                && attempt < 9 =>
                        {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(other) => {
                            last_err = Some(other);
                            break;
                        }
                    }
                }
                last_err.expect("fake-tar retry loop must return an error")
            };
            assert!(
                err.to_string().contains("tar-boom-detail"),
                "expected captured tar stderr, got: {err}"
            );

            // 7. Pre-apply symlink check blocks escaping symlink BEFORE `git apply` writes outside root.
            struct EscapingBaseProvider(PathBuf);
            impl WorkspaceProvider for EscapingBaseProvider {
                fn materialize_base(
                    &self,
                    _base_repo: &Path,
                    _base_commit: &str,
                    dst: &Path,
                ) -> Result<MaterializedBaseTree, PatchError> {
                    std::os::unix::fs::symlink(&self.0, dst.join("escape_dir"))?;
                    Ok(MaterializedBaseTree {
                        extracted_via_git: false,
                        base_index: None,
                    })
                }
            }
            let outside_target = tempfile::tempdir().unwrap();
            let victim = outside_target.path().join("victim.txt");
            std::fs::write(&victim, "original\n").unwrap();
            let escape_diff = concat!(
                "diff --git a/escape_dir/victim.txt b/escape_dir/victim.txt\n",
                "--- a/escape_dir/victim.txt\n",
                "+++ b/escape_dir/victim.txt\n",
                "@@ -1,1 +1,1 @@\n",
                "-original\n",
                "+pwned\n",
            );
            let dummy_base = tempfile::tempdir().unwrap();
            let err = match VirtualWorkspace::materialize_with_provider(
                Some(dummy_base.path()),
                "",
                escape_diff,
                &[],
                true,
                &EscapingBaseProvider(outside_target.path().to_path_buf()),
            ) {
                Ok(_) => panic!("expected pre-apply escaping symlink to fail"),
                Err(e) => e,
            };
            assert!(matches!(err, PatchError::UnsafePath(_)));
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original\n");
        }
    }

    #[test]
    fn issue_300_shared_git_scrubber_and_repo_slug_validation() {
        let mut cmd = std::process::Command::new("git");
        scrub_git_env(
            &mut cmd,
            [
                std::ffi::OsString::from("GIT_CONFIG_KEY_0"),
                std::ffi::OsString::from("GIT_CONFIG_VALUE_0"),
                std::ffi::OsString::from("SAFE_KEEP"),
            ],
        );
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for removed in [
            "GIT_EXTERNAL_DIFF",
            "GIT_SSH_COMMAND",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
        ] {
            assert_eq!(
                envs.get(removed),
                Some(&None),
                "expected {removed} to be removed"
            );
        }
        assert!(!envs.contains_key("SAFE_KEEP"));
        assert_eq!(
            envs.get("GIT_CONFIG_GLOBAL").and_then(Option::as_deref),
            Some("/dev/null")
        );
        assert_eq!(
            envs.get("GIT_CONFIG_NOSYSTEM").and_then(Option::as_deref),
            Some("1")
        );
        assert_eq!(
            envs.get("GIT_TERMINAL_PROMPT").and_then(Option::as_deref),
            Some("0")
        );

        assert!(is_safe_repo_slug("fike/sumex"));
        assert!(is_safe_repo_slug("org-1/repo.rs_2"));
        for bad in [
            "",
            "noslash",
            "-owner/repo",
            "owner/-repo",
            "owner/..repo",
            "owner/repo/extra",
            "./repo",
            "owner/.",
            "owner/..",
            "owner/re po",
        ] {
            assert!(!is_safe_repo_slug(bad), "expected slug '{bad}' rejected");
        }
    }

    #[test]
    fn git_command_sets_safe_directory_and_materialize_base_fails_closed_for_explicit_oid() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let run_git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "ci@sumex.dev"]);
        run_git(&["config", "user.name", "Sumex"]);
        std::fs::write(repo.join("a.txt"), "hello\n").unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "init"]);

        let canon = std::fs::canonicalize(&repo).unwrap();
        let args: Vec<String> = git_command(&repo)
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let expected_cfg = format!(
            "safe.directory={}",
            canon
                .to_string_lossy()
                .strip_prefix(r"\\?\")
                .unwrap_or(&canon.to_string_lossy())
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["-c", expected_cfg.as_str()]),
            "expected `-c {expected_cfg}` in git_command args: {args:?}"
        );

        let provider = CachedWorkspaceProvider::new(2);
        let dst = dir.path().join("dst");
        std::fs::create_dir_all(&dst).unwrap();
        let missing_oid = "f".repeat(40);
        assert!(
            provider
                .materialize_base(&repo, &missing_oid, &dst)
                .is_err(),
            "explicit nonexistent 40-char OID must fail closed instead of falling back to copy_tree"
        );
        assert!(is_git_ownership_error(&PatchError::Io(
            std::io::Error::other("fatal: detected dubious ownership in repository at '/repo'")
        )));
        assert!(!is_git_ownership_error(&PatchError::Io(
            std::io::Error::other("fatal: Needed a single revision")
        )));

        // Explicit 40-char OID on a non-Git directory skips git resolution and falls back to copy_tree.
        let non_git = dir.path().join("non_git");
        std::fs::create_dir_all(&non_git).unwrap();
        std::fs::write(non_git.join("plain.txt"), "plain\n").unwrap();
        let non_git_dst = dir.path().join("non_git_dst");
        std::fs::create_dir_all(&non_git_dst).unwrap();
        let ng_res = provider
            .materialize_base(&non_git, &missing_oid, &non_git_dst)
            .unwrap();
        assert!(!ng_res.extracted_via_git);
        assert!(non_git_dst.join("plain.txt").exists());

        // Unborn HEAD must still fall back cleanly to copy_tree.
        let unborn = dir.path().join("unborn");
        std::fs::create_dir_all(&unborn).unwrap();
        let uout = Command::new("git")
            .current_dir(&unborn)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-q"])
            .output()
            .unwrap();
        assert!(uout.status.success());
        std::fs::write(unborn.join("draft.txt"), "draft\n").unwrap();
        let unborn_dst = dir.path().join("unborn_dst");
        std::fs::create_dir_all(&unborn_dst).unwrap();
        let res = provider
            .materialize_base(&unborn, "HEAD", &unborn_dst)
            .unwrap();
        assert!(!res.extracted_via_git);
        assert!(unborn_dst.join("draft.txt").exists());
    }

    #[test]
    fn issue_304_sweep_stale_tempdirs_and_prefix() {
        let dir = tempfile::tempdir().unwrap();

        // Verify CachedWorkspaceProvider uses BASE_TREE_TEMPDIR_PREFIX before sweep timing checks.
        let repo = dir.path().join("repo");
        let dst = dir.path().join("dst");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(repo.join("a.txt"), b"hello").unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "ci@sumex.dev"],
            vec!["config", "user.name", "Sumex"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            assert!(
                std::process::Command::new("git")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .args(&args)
                    .current_dir(&repo)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let provider = CachedWorkspaceProvider::new(1);
        let _ = provider.materialize_base(&repo, "HEAD", &dst).unwrap();
        let cached_root = provider.cached_roots().into_iter().next().unwrap();
        assert!(
            cached_root
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(BASE_TREE_TEMPDIR_PREFIX)),
            "expected cached root to start with {BASE_TREE_TEMPDIR_PREFIX}, got {}",
            cached_root.display()
        );

        let old_dir = dir.path().join(format!("{BASE_TREE_TEMPDIR_PREFIX}old"));
        let old_file = dir.path().join(format!("{BASE_TREE_TEMPDIR_PREFIX}file"));
        let fresh_dir = dir.path().join(format!("{BASE_TREE_TEMPDIR_PREFIX}fresh"));
        let unrelated_dir = dir.path().join("other-old");
        let target_dir = dir.path().join("real-target");
        std::fs::create_dir_all(&old_dir).unwrap();
        std::fs::write(old_dir.join("file.txt"), b"old").unwrap();
        std::fs::write(&old_file, b"regular-file").unwrap();
        std::fs::create_dir_all(&unrelated_dir).unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();
        #[cfg(unix)]
        let sym_path = dir.path().join(format!("{BASE_TREE_TEMPDIR_PREFIX}sym"));
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target_dir, &sym_path).unwrap();

        #[cfg(unix)]
        let max_age = {
            for path in [&old_dir, &old_file, &unrelated_dir] {
                assert!(
                    std::process::Command::new("touch")
                        .args(["-t", "202001010000"])
                        .arg(path)
                        .status()
                        .unwrap()
                        .success()
                );
            }
            std::fs::create_dir_all(&fresh_dir).unwrap();
            std::time::Duration::from_secs(3600)
        };
        #[cfg(not(unix))]
        let max_age = {
            std::thread::sleep(std::time::Duration::from_millis(250));
            std::fs::create_dir_all(&fresh_dir).unwrap();
            std::time::Duration::from_millis(150)
        };

        let removed = sweep_stale_tempdirs(dir.path(), max_age);
        assert_eq!(removed, 1);
        assert!(!old_dir.exists());
        assert!(old_file.exists());
        assert!(fresh_dir.exists());
        assert!(unrelated_dir.exists());
        assert!(target_dir.exists());
        #[cfg(unix)]
        assert!(sym_path.symlink_metadata().is_ok());

        // Non-existent root returns 0 cleanly.
        assert_eq!(
            sweep_stale_tempdirs(&dir.path().join("missing"), std::time::Duration::ZERO),
            0
        );
    }

    #[test]
    fn issue_384_nested_build_target_pruning_and_relative_path_permission_errors() {
        #[cfg(unix)]
        struct RestorePerms(Vec<(PathBuf, u32)>);
        #[cfg(unix)]
        impl Drop for RestorePerms {
            fn drop(&mut self) {
                use std::os::unix::fs::PermissionsExt;
                for (path, mode) in self.0.drain(..).rev() {
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode));
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");

        // 1. Cargo sub-crate (`fuzz/Cargo.toml` + `fuzz/target/debug/incremental/.../*.lock`).
        std::fs::create_dir_all(repo.join("fuzz/src")).unwrap();
        std::fs::write(repo.join("fuzz/Cargo.toml"), "[package]\nname = \"f\"\n").unwrap();
        std::fs::write(repo.join("fuzz/src/lib.rs"), "pub fn f() {}\n").unwrap();
        let fuzz_inc = repo.join("fuzz/target/debug/incremental/crate");
        std::fs::create_dir_all(&fuzz_inc).unwrap();
        let fuzz_lock = fuzz_inc.join("s.lock");
        std::fs::write(&fuzz_lock, b"locked").unwrap();

        // 2. Deep nested Cargo sub-crate with unreadable `target/` dir itself.
        std::fs::create_dir_all(repo.join("crates/subcrate/src")).unwrap();
        std::fs::write(
            repo.join("crates/subcrate/Cargo.toml"),
            "[package]\nname = \"sub\"\n",
        )
        .unwrap();
        std::fs::write(repo.join("crates/subcrate/src/lib.rs"), "pub fn s() {}\n").unwrap();
        let sub_target = repo.join("crates/subcrate/target");
        std::fs::create_dir_all(&sub_target).unwrap();

        // 3. Maven sub-module (`java-mod/pom.xml`, no `Cargo.toml` or `CACHEDIR.TAG`).
        std::fs::create_dir_all(repo.join("java-mod/src")).unwrap();
        std::fs::write(repo.join("java-mod/pom.xml"), "<project/>").unwrap();
        std::fs::write(repo.join("java-mod/src/App.java"), "class App {}\n").unwrap();
        let java_cls = repo.join("java-mod/target/classes/App.class");
        std::fs::create_dir_all(java_cls.parent().unwrap()).unwrap();
        std::fs::write(&java_cls, b"class").unwrap();

        // 4. Standalone Cargo target dir (`CACHEDIR.TAG`, no `Cargo.toml` or `pom.xml`).
        std::fs::create_dir_all(repo.join("custom-out/target/debug")).unwrap();
        std::fs::write(
            repo.join("custom-out/target/CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        let custom_lock = repo.join("custom-out/target/debug/lock");
        std::fs::write(&custom_lock, b"locked").unwrap();

        // 5. Regular source directory named `target` (must be preserved).
        std::fs::create_dir_all(repo.join("src/target")).unwrap();
        std::fs::write(repo.join("src/target/mod.rs"), "pub fn keep() {}\n").unwrap();

        #[cfg(unix)]
        let mut _guard = RestorePerms(Vec::new());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for (path, lock_mode, restore_mode) in [
                (&fuzz_lock, 0o000, 0o644),
                (&sub_target, 0o000, 0o755),
                (&java_cls, 0o000, 0o644),
                (&custom_lock, 0o000, 0o644),
            ] {
                _guard.0.push((path.clone(), restore_mode));
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(lock_mode)).unwrap();
            }
        }

        let ws = VirtualWorkspace::materialize(Some(&repo), "", "", &[]).unwrap();
        for kept in [
            "fuzz/Cargo.toml",
            "fuzz/src/lib.rs",
            "crates/subcrate/Cargo.toml",
            "crates/subcrate/src/lib.rs",
            "java-mod/pom.xml",
            "java-mod/src/App.java",
            "src/target/mod.rs",
        ] {
            assert!(ws.root.join(kept).is_file(), "expected {kept} copied");
            assert!(
                ws.initial_index.files().contains_key(kept),
                "expected {kept} indexed"
            );
        }
        for pruned in [
            "fuzz/target",
            "crates/subcrate/target",
            "java-mod/target",
            "custom-out/target",
        ] {
            assert!(!ws.root.join(pruned).exists(), "expected {pruned} excluded");
            assert!(
                !ws.initial_index
                    .files()
                    .keys()
                    .any(|k| k == pruned || k.starts_with(&format!("{pruned}/"))),
                "expected {pruned} absent from index"
            );
        }

        let scanned = WorkspaceFileIndex::scan(&repo).unwrap();
        assert_eq!(scanned.files(), ws.initial_index.files());

        // 6. Root directory itself named `target` whose parent contains `Cargo.toml` (depth == 0 boundary).
        let target_as_root_parent = dir.path().join("parent_crate");
        let target_as_root = target_as_root_parent.join("target");
        std::fs::create_dir_all(&target_as_root).unwrap();
        std::fs::write(
            target_as_root_parent.join("Cargo.toml"),
            "[package]\nname = \"p\"\n",
        )
        .unwrap();
        std::fs::write(target_as_root.join("inside.txt"), "keep-me").unwrap();
        let root_idx = WorkspaceFileIndex::scan(&target_as_root).unwrap();
        assert!(root_idx.files().contains_key("inside.txt"));
        let root_ws = VirtualWorkspace::materialize(Some(&target_as_root), "", "", &[]).unwrap();
        assert!(root_ws.root.join("inside.txt").is_file());
        assert!(root_ws.initial_index.files().contains_key("inside.txt"));

        // 7. refresh_paths parity with WorkspaceFileIndex::scan on nested build targets.
        let mut refreshed = WorkspaceFileIndex::scan(&repo).unwrap();
        refreshed
            .refresh_paths(
                &repo,
                &[
                    "fuzz/target/debug/new.lock".into(),
                    "java-mod/target/x".into(),
                    "custom-out/target/y".into(),
                    "src/target/mod.rs".into(),
                ],
            )
            .unwrap();
        assert_eq!(refreshed.files(), scanned.files());

        // 8. Non-ignored PermissionDenied diagnostics include relative path and omit host root prefix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let bad_file_repo = dir.path().join("bad_file_repo");
            let secret = bad_file_repo.join("private/secret.txt");
            std::fs::create_dir_all(secret.parent().unwrap()).unwrap();
            std::fs::write(&secret, b"secret").unwrap();
            let mut _bad_file_guard = RestorePerms(vec![(secret.clone(), 0o644)]);
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read(&secret).is_err() {
                let host_prefix = bad_file_repo.display().to_string();
                let mat_err = match VirtualWorkspace::materialize(Some(&bad_file_repo), "", "", &[])
                {
                    Ok(_) => panic!("expected PermissionDenied on non-ignored file"),
                    Err(e) => e,
                };
                match mat_err {
                    PatchError::Io(io_err) => {
                        assert_eq!(io_err.kind(), std::io::ErrorKind::PermissionDenied);
                        let msg = io_err.to_string();
                        assert!(
                            msg.contains("private/secret.txt"),
                            "expected relative path in materialize error, got: {msg}"
                        );
                        assert!(
                            !msg.contains(&host_prefix),
                            "materialize error leaked host path: {msg}"
                        );
                    }
                    other => panic!("expected PatchError::Io, got: {other:?}"),
                }
                let scan_err = WorkspaceFileIndex::scan(&bad_file_repo).unwrap_err();
                assert_eq!(scan_err.kind(), std::io::ErrorKind::PermissionDenied);
                let scan_msg = scan_err.to_string();
                assert!(
                    scan_msg.contains("private/secret.txt"),
                    "expected relative path in scan error, got: {scan_msg}"
                );
                assert!(
                    !scan_msg.contains(&host_prefix),
                    "scan error leaked host path: {scan_msg}"
                );
            }

            let bad_dir_repo = dir.path().join("bad_dir_repo");
            let locked_dir = bad_dir_repo.join("private_dir");
            std::fs::create_dir_all(&locked_dir).unwrap();
            let mut _bad_dir_guard = RestorePerms(vec![(locked_dir.clone(), 0o755)]);
            std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read_dir(&locked_dir).is_err() {
                let host_prefix = bad_dir_repo.display().to_string();
                let mat_err = match VirtualWorkspace::materialize(Some(&bad_dir_repo), "", "", &[])
                {
                    Ok(_) => panic!("expected PermissionDenied on non-ignored dir"),
                    Err(e) => e,
                };
                match mat_err {
                    PatchError::Io(io_err) => {
                        assert_eq!(io_err.kind(), std::io::ErrorKind::PermissionDenied);
                        let msg = io_err.to_string();
                        assert!(
                            msg.contains("private_dir"),
                            "expected relative path in materialize dir error, got: {msg}"
                        );
                        assert!(
                            !msg.contains(&host_prefix),
                            "materialize dir error leaked host path: {msg}"
                        );
                    }
                    other => panic!("expected PatchError::Io, got: {other:?}"),
                }
                let scan_err = WorkspaceFileIndex::scan(&bad_dir_repo).unwrap_err();
                assert_eq!(scan_err.kind(), std::io::ErrorKind::PermissionDenied);
                let scan_msg = scan_err.to_string();
                assert!(
                    scan_msg.contains("private_dir"),
                    "expected relative path in scan dir error, got: {scan_msg}"
                );
                assert!(
                    !scan_msg.contains(&host_prefix),
                    "scan dir error leaked host path: {scan_msg}"
                );
            }
        }
    }

    #[test]
    fn issue_402_scrub_git_env_sets_c_locale_and_safe_directory_rejects_wildcards() {
        let mut cmd = std::process::Command::new("git");
        scrub_git_env(&mut cmd, std::iter::empty());
        let envs: std::collections::HashMap<String, Option<String>> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(envs.get("LC_ALL").and_then(|v| v.as_deref()), Some("C"));
        assert_eq!(envs.get("LANGUAGE").and_then(|v| v.as_deref()), Some("C"));
        assert_eq!(
            envs.get("GIT_CONFIG_GLOBAL").and_then(|v| v.as_deref()),
            Some("/dev/null")
        );
        assert_eq!(
            envs.get("GIT_CONFIG_NOSYSTEM").and_then(|v| v.as_deref()),
            Some("1")
        );

        assert_eq!(safe_directory_for_path(Path::new("")), None);
        assert_eq!(safe_directory_for_path(Path::new("*")), None);
        let dir = tempfile::tempdir().unwrap();
        let expected = std::fs::canonicalize(dir.path())
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(safe_directory_for_path(dir.path()), Some(expected));
    }

    #[test]
    fn issue_426_prunes_nested_node_modules_and_sumex_data_streams_sha256_and_shares_arc() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("node_modules");
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        std::fs::create_dir_all(ws.join("packages/web/node_modules/pkg")).unwrap();
        std::fs::write(ws.join("packages/web/package.json"), "{}").unwrap();
        std::fs::write(
            ws.join("packages/web/node_modules/pkg/index.js"),
            "pruned\n",
        )
        .unwrap();
        std::fs::create_dir_all(ws.join("src/node_modules")).unwrap();
        std::fs::write(ws.join("src/node_modules/keep.ts"), "kept\n").unwrap();
        std::fs::create_dir_all(ws.join("sympkg/node_modules")).unwrap();
        std::fs::write(ws.join("sympkg/node_modules/keep.js"), "kept-sym\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            ws.join("packages/web/package.json"),
            ws.join("sympkg/package.json"),
        )
        .unwrap();
        std::fs::create_dir_all(ws.join(".sumex-data")).unwrap();
        std::fs::write(ws.join(".sumex-data/state.db"), "db\n").unwrap();

        let empty_bytes = b"";
        let small_bytes = b"hello streaming";
        let large_bytes = vec![0x5au8; 140_000];
        std::fs::write(ws.join("empty.bin"), empty_bytes).unwrap();
        std::fs::write(ws.join("small.bin"), small_bytes).unwrap();
        std::fs::write(ws.join("large.bin"), &large_bytes).unwrap();

        let mut idx = WorkspaceFileIndex::scan(&ws).unwrap();
        assert!(
            !idx.files()
                .contains_key("packages/web/node_modules/pkg/index.js")
        );
        assert!(!idx.files().contains_key(".sumex-data/state.db"));
        assert!(idx.files().contains_key("src/node_modules/keep.ts"));
        #[cfg(unix)]
        assert!(idx.files().contains_key("sympkg/node_modules/keep.js"));

        assert_eq!(
            idx.files().get("empty.bin").map(String::as_str),
            Some(crate::cas::sha256_hex(empty_bytes).as_str())
        );
        assert_eq!(
            idx.files().get("small.bin").map(String::as_str),
            Some(crate::cas::sha256_hex(small_bytes).as_str())
        );
        assert_eq!(
            idx.files().get("large.bin").map(String::as_str),
            Some(crate::cas::sha256_hex(&large_bytes).as_str())
        );

        let cloned = idx.clone();
        assert!(std::sync::Arc::ptr_eq(
            &idx.files_arc(),
            &cloned.files_arc()
        ));
        assert!(std::sync::Arc::ptr_eq(
            &idx.symlinks_arc(),
            &cloned.symlinks_arc()
        ));

        let large_updated = vec![0xa5u8; 140_000];
        std::fs::write(ws.join("large.bin"), &large_updated).unwrap();
        idx.refresh_paths(
            &ws,
            &[
                "large.bin".into(),
                "packages/web/node_modules/pkg/index.js".into(),
                ".sumex-data/state.db".into(),
            ],
        )
        .unwrap();
        assert_eq!(
            idx.files().get("large.bin").map(String::as_str),
            Some(crate::cas::sha256_hex(&large_updated).as_str())
        );
        assert!(
            !idx.files()
                .contains_key("packages/web/node_modules/pkg/index.js")
        );
        assert!(!idx.files().contains_key(".sumex-data/state.db"));
        // Copy-on-write must leave clone untouched.
        assert_eq!(
            cloned.files().get("large.bin").map(String::as_str),
            Some(crate::cas::sha256_hex(&large_bytes).as_str())
        );
    }

    #[test]
    fn issue_426_single_flight_coalesces_misses_allows_parallel_keys_and_recovers_from_err_or_panic()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        let provider = Arc::new(CachedWorkspaceProvider::new(4));
        let repo = tempfile::tempdir().unwrap();
        let key1 = cache::BaseTreeCacheKey {
            canonical_repo: repo.path().to_path_buf(),
            commit_oid: "1".repeat(40),
        };
        let mk_entry = || {
            let td = tempfile::tempdir().unwrap();
            std::fs::write(td.path().join("f.txt"), "ok\n").unwrap();
            let idx = WorkspaceFileIndex::scan(td.path()).unwrap();
            Arc::new(cache::CachedBaseTree {
                root: td.path().to_path_buf(),
                _dir: td,
                index: idx,
            })
        };

        // 1. 4 concurrent threads on same key coalesce into 1 extraction (1 miss + 3 hits).
        let calls = Arc::new(AtomicUsize::new(0));
        let start_barrier = Arc::new(Barrier::new(4));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let p = Arc::clone(&provider);
                let k = key1.clone();
                let c = Arc::clone(&calls);
                let b = Arc::clone(&start_barrier);
                std::thread::spawn(move || {
                    b.wait();
                    p.get_or_extract_coalesced(&k, || {
                        c.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(60));
                        Ok(mk_entry())
                    })
                    .unwrap()
                    .unwrap()
                })
            })
            .collect();
        let roots: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().unwrap().root.clone())
            .collect();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(roots.iter().all(|r| r == &roots[0]));
        let st = provider.stats();
        assert_eq!((st.misses, st.hits, st.cached_entries), (1, 3, 1));

        // 2. Two distinct keys run concurrently without holding the global cache lock.
        let key_a = cache::BaseTreeCacheKey {
            canonical_repo: repo.path().to_path_buf(),
            commit_oid: "a".repeat(40),
        };
        let key_b = cache::BaseTreeCacheKey {
            canonical_repo: repo.path().to_path_buf(),
            commit_oid: "b".repeat(40),
        };
        let distinct_barrier = Arc::new(Barrier::new(2));
        let ha = std::thread::spawn({
            let (p, k, b) = (Arc::clone(&provider), key_a, Arc::clone(&distinct_barrier));
            move || {
                p.get_or_extract_coalesced(&k, || {
                    b.wait();
                    Ok(mk_entry())
                })
                .unwrap()
                .unwrap()
            }
        });
        let hb = std::thread::spawn({
            let (p, k, b) = (Arc::clone(&provider), key_b, Arc::clone(&distinct_barrier));
            move || {
                p.get_or_extract_coalesced(&k, || {
                    b.wait();
                    Ok(mk_entry())
                })
                .unwrap()
                .unwrap()
            }
        });
        assert!(ha.join().unwrap().root.exists());
        assert!(hb.join().unwrap().root.exists());

        // 3. Solo leader error and panic clear in_flight immediately via Drop guard (before any concurrent waiter).
        let key_solo_err = cache::BaseTreeCacheKey {
            canonical_repo: repo.path().to_path_buf(),
            commit_oid: "c".repeat(40),
        };
        assert!(
            provider
                .get_or_extract_coalesced(&key_solo_err, || {
                    Err(PatchError::Io(std::io::Error::other("solo-err")))
                })
                .is_err()
        );
        assert_eq!(provider.in_flight_len(), 0);

        let key_panic = cache::BaseTreeCacheKey {
            canonical_repo: repo.path().to_path_buf(),
            commit_oid: "f".repeat(40),
        };
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = provider.get_or_extract_coalesced(&key_panic, || panic!("simulated panic"));
        }));
        assert!(panicked.is_err());
        assert_eq!(provider.in_flight_len(), 0);
        assert!(
            provider
                .get_or_extract_coalesced(&key_panic, || Ok(mk_entry()))
                .unwrap()
                .is_some()
        );

        // 4a. Concurrent leader transient error wakes waiter, which retries and succeeds.
        let key_retry = cache::BaseTreeCacheKey {
            canonical_repo: repo.path().to_path_buf(),
            commit_oid: "d".repeat(40),
        };
        let retry_calls = Arc::new(AtomicUsize::new(0));
        let (lead_tx, lead_rx) = std::sync::mpsc::channel::<()>();
        let rh1 = std::thread::spawn({
            let (p, k, c) = (
                Arc::clone(&provider),
                key_retry.clone(),
                Arc::clone(&retry_calls),
            );
            move || {
                p.get_or_extract_coalesced(&k, || {
                    c.fetch_add(1, Ordering::SeqCst);
                    let _ = lead_tx.send(());
                    std::thread::sleep(std::time::Duration::from_millis(40));
                    Err(PatchError::Io(std::io::Error::other("transient")))
                })
            }
        });
        let rh2 = std::thread::spawn({
            let (p, k, c) = (
                Arc::clone(&provider),
                key_retry.clone(),
                Arc::clone(&retry_calls),
            );
            move || {
                lead_rx.recv().unwrap();
                p.get_or_extract_coalesced(&k, || {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(mk_entry())
                })
            }
        });
        let r1 = rh1.join().unwrap();
        let r2 = rh2.join().unwrap();
        assert!(r1.is_err());
        assert!(r2.unwrap().is_some());
        assert_eq!(retry_calls.load(Ordering::SeqCst), 2);
        assert_eq!(provider.in_flight_len(), 0);

        // 4b. Concurrent leader and waiter both fail -> both return Err, in_flight cleared, next call succeeds.
        let key_err = cache::BaseTreeCacheKey {
            canonical_repo: repo.path().to_path_buf(),
            commit_oid: "e".repeat(40),
        };
        let err_calls = Arc::new(AtomicUsize::new(0));
        let err_bar = Arc::new(Barrier::new(2));
        let eh1 = std::thread::spawn({
            let (p, k, c, b) = (
                Arc::clone(&provider),
                key_err.clone(),
                Arc::clone(&err_calls),
                Arc::clone(&err_bar),
            );
            move || {
                b.wait();
                p.get_or_extract_coalesced(&k, || {
                    c.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(30));
                    Err(PatchError::Io(std::io::Error::other("boom")))
                })
            }
        });
        let eh2 = std::thread::spawn({
            let (p, k, c, b) = (
                Arc::clone(&provider),
                key_err.clone(),
                Arc::clone(&err_calls),
                Arc::clone(&err_bar),
            );
            move || {
                b.wait();
                p.get_or_extract_coalesced(&k, || {
                    c.fetch_add(1, Ordering::SeqCst);
                    Err(PatchError::Io(std::io::Error::other("boom")))
                })
            }
        });
        assert!(eh1.join().unwrap().is_err());
        assert!(eh2.join().unwrap().is_err());
        assert_eq!(provider.in_flight_len(), 0);
        assert!(
            provider
                .get_or_extract_coalesced(&key_err, || Ok(mk_entry()))
                .unwrap()
                .is_some()
        );
    }
}
