use crate::cas::sha256_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;
use thiserror::Error;
use walkdir::WalkDir;

#[derive(Debug, Error)]
pub enum PatchError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsafe path in delta: {0}")]
    UnsafePath(String),
    #[error("failed to apply unified diff: {0}")]
    GitApplyFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
}

/// Ephemeral virtual workspace materialized from a base repo + unified diff + extra deltas.
pub struct VirtualWorkspace {
    _dir: TempDir,
    pub root: PathBuf,
    pub virtual_tree_hash: String,
    pub touched_paths: Vec<String>,
}

impl VirtualWorkspace {
    /// Materializes a virtual workspace at the exact `base_commit` (via `git archive` when
    /// `base_repo` is a Git repository, or `copy_tree` fallback) and applies `unified_diff` +
    /// `extra_files`. This guarantees dirty local working trees never double-apply patches.
    pub fn materialize(
        base_repo: Option<&Path>,
        base_commit: &str,
        unified_diff: &str,
        extra_files: &[FileDelta],
    ) -> Result<Self, PatchError> {
        let dir = TempDir::new()?;
        let root = dir.path().to_path_buf();
        let mut touched_paths = Vec::new();

        if let Some(base) = base_repo
            && base.exists()
        {
            let extracted_via_git = base.join(".git").exists()
                && !base_commit.is_empty()
                && extract_git_commit(base, base_commit, &root).is_ok();
            if !extracted_via_git {
                copy_tree(base, &root)?;
            } else {
                // Carry over untracked `.sumex/pipeline.ts` if present locally but not yet committed
                let local_pipeline = base.join(".sumex").join("pipeline.ts");
                let target_pipeline = root.join(".sumex").join("pipeline.ts");
                if local_pipeline.exists() && !target_pipeline.exists() {
                    if let Some(p) = target_pipeline.parent() {
                        std::fs::create_dir_all(p)?;
                    }
                    std::fs::copy(&local_pipeline, &target_pipeline)?;
                }
            }
        }

        if !unified_diff.trim().is_empty() {
            for line in unified_diff.lines() {
                if let Some(p) = line.strip_prefix("+++ b/") {
                    touched_paths.push(p.trim().to_string());
                } else if let Some(p) = line.strip_prefix("--- a/") {
                    touched_paths.push(p.trim().to_string());
                }
            }

            let patch_file = root.join(".sumex_patch.diff");
            std::fs::write(&patch_file, unified_diff)?;
            let out = Command::new("git")
                .args(["apply", "--whitespace=nowarn", ".sumex_patch.diff"])
                .current_dir(&root)
                .output()?;
            let _ = std::fs::remove_file(&patch_file);
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                return Err(PatchError::GitApplyFailed(stderr));
            }
        }

        for delta in extra_files {
            if delta.path.contains("..") || Path::new(&delta.path).is_absolute() {
                return Err(PatchError::UnsafePath(delta.path.clone()));
            }
            let target = root.join(&delta.path);
            touched_paths.push(delta.path.clone());
            match delta.op {
                FileDeltaOp::Upsert => {
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&target, &delta.content)?;
                }
                FileDeltaOp::Delete => {
                    if target.exists() {
                        std::fs::remove_file(&target)?;
                    }
                }
            }
        }

        touched_paths.sort();
        touched_paths.dedup();
        let virtual_tree_hash = format!("sha256:{}", hash_tree(&root)?);

        Ok(Self {
            _dir: dir,
            root,
            virtual_tree_hash,
            touched_paths,
        })
    }

    /// Computes a deterministic action cache key for a step given its spec and matching inputs.
    pub fn compute_action_key(
        &self,
        step_id: &str,
        command: &[String],
        workdir: &str,
        input_globs: &[String],
    ) -> Result<String, PatchError> {
        let mut builder = globset::GlobSetBuilder::new();
        for g in input_globs {
            if let Ok(glob) = globset::Glob::new(g) {
                builder.add(glob);
            }
        }
        let globset = builder
            .build()
            .unwrap_or_else(|_| globset::GlobSet::empty());

        let mut files: BTreeMap<String, String> = BTreeMap::new();
        for entry in WalkDir::new(&self.root)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                name != ".git" && name != "target" && name != "node_modules"
            })
            .flatten()
        {
            if entry.file_type().is_file()
                && let Ok(rel) = entry.path().strip_prefix(&self.root)
            {
                let rel_str = rel.to_string_lossy().to_string();
                if input_globs.is_empty() || globset.is_match(&rel_str) {
                    let bytes = std::fs::read(entry.path())?;
                    files.insert(rel_str, sha256_hex(&bytes));
                }
            }
        }

        let mut hasher = Sha256::new();
        hasher.update(step_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(workdir.as_bytes());
        hasher.update(b"\0");
        for arg in command {
            hasher.update(arg.as_bytes());
            hasher.update(b"\0");
        }
        for (path, fhash) in files {
            hasher.update(path.as_bytes());
            hasher.update(b"=");
            hasher.update(fhash.as_bytes());
            hasher.update(b"\n");
        }
        Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
    }

    /// Computes an AST Early Cutoff action key that hashes supported source files
    /// purely by their public API signatures (via `tree-sitter`), ignoring internal
    /// body edits, comments, and formatting.
    pub fn compute_ast_action_key(
        &self,
        step_id: &str,
        command: &[String],
        workdir: &str,
        input_globs: &[String],
        enabled_languages: &[String],
    ) -> Result<String, PatchError> {
        let mut builder = globset::GlobSetBuilder::new();
        for g in input_globs {
            if let Ok(glob) = globset::Glob::new(g) {
                builder.add(glob);
            }
        }
        let globset = builder
            .build()
            .unwrap_or_else(|_| globset::GlobSet::empty());

        let allowed_langs: Vec<crate::ast::AstLanguage> = if enabled_languages.is_empty() {
            vec![
                crate::ast::AstLanguage::Rust,
                crate::ast::AstLanguage::TypeScript,
            ]
        } else {
            enabled_languages
                .iter()
                .filter_map(|n| crate::ast::AstLanguage::from_name(n))
                .collect()
        };

        let mut files: BTreeMap<String, String> = BTreeMap::new();
        for entry in WalkDir::new(&self.root)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                name != ".git" && name != "target" && name != "node_modules"
            })
            .flatten()
        {
            if entry.file_type().is_file()
                && let Ok(rel) = entry.path().strip_prefix(&self.root)
            {
                let rel_str = rel.to_string_lossy().to_string();
                if input_globs.is_empty() || globset.is_match(&rel_str) {
                    let bytes = std::fs::read(entry.path())?;
                    let hash = match crate::ast::AstLanguage::from_path(entry.path()) {
                        Some(lang) if allowed_langs.contains(&lang) => {
                            let src = String::from_utf8_lossy(&bytes);
                            format!("ast:{}", crate::ast::public_api_hash(lang, &src))
                        }
                        _ => sha256_hex(&bytes),
                    };
                    files.insert(rel_str, hash);
                }
            }
        }

        let mut hasher = Sha256::new();
        hasher.update(b"ast_v1\0");
        hasher.update(step_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(workdir.as_bytes());
        hasher.update(b"\0");
        for arg in command {
            hasher.update(arg.as_bytes());
            hasher.update(b"\0");
        }
        for (path, fhash) in files {
            hasher.update(path.as_bytes());
            hasher.update(b"=");
            hasher.update(fhash.as_bytes());
            hasher.update(b"\n");
        }
        Ok(format!("ast_sha256:{}", hex::encode(hasher.finalize())))
    }
}

fn extract_git_commit(repo: &Path, commit: &str, dst: &Path) -> Result<(), std::io::Error> {
    let out = Command::new("git")
        .args(["archive", "--format=tar", commit])
        .current_dir(repo)
        .output()?;
    if !out.status.success() {
        return Err(std::io::Error::other(
            String::from_utf8_lossy(&out.stderr).to_string(),
        ));
    }
    let mut tar_child = Command::new("tar")
        .args(["-xf", "-"])
        .current_dir(dst)
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = tar_child.stdin.take() {
        use std::io::Write;
        stdin.write_all(&out.stdout)?;
    }
    let status = tar_child.wait()?;
    if !status.success() {
        return Err(std::io::Error::other("tar extract failed"));
    }
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    for entry in WalkDir::new(src)
        .min_depth(1)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != ".git" && name != "target" && name != "node_modules" && name != ".sumex-data"
        })
        .flatten()
    {
        let Ok(rel) = entry.path().strip_prefix(src) else {
            continue;
        };
        let target = dst.join(rel);
        if entry.path_is_symlink() {
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p)?;
            }
            let link_target = std::fs::read_link(entry.path())?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(link_target, &target)?;
        } else if entry.file_type().is_dir() {
            std::fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn hash_tree(root: &Path) -> Result<String, std::io::Error> {
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != ".git" && name != "target" && name != "node_modules"
        })
        .flatten()
    {
        if entry.file_type().is_file()
            && let Ok(rel) = entry.path().strip_prefix(root)
        {
            let bytes = std::fs::read(entry.path())?;
            files.insert(rel.to_string_lossy().to_string(), sha256_hex(&bytes));
        }
    }
    let mut hasher = Sha256::new();
    for (p, h) in files {
        hasher.update(p.as_bytes());
        hasher.update(b":");
        hasher.update(h.as_bytes());
        hasher.update(b"\n");
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let k1 = ws1
            .compute_action_key("check", &["cargo".into()], ".", &["src/**/*.rs".into()])
            .unwrap();
        let ast1 = ws1
            .compute_ast_action_key(
                "check",
                &["cargo".into()],
                ".",
                &["src/**/*.rs".into()],
                &["rust".into()],
            )
            .unwrap();

        // Body-only change: exact key changes, AST key stays identical!
        let ws2 = VirtualWorkspace::materialize(
            Some(base.path()),
            "",
            "",
            &[FileDelta {
                path: "src/lib.rs".into(),
                op: FileDeltaOp::Upsert,
                content: b"pub fn add(a: u32, b: u32) -> u32 { let s = a + b; s }\n".to_vec(),
            }],
        )
        .unwrap();
        let k2 = ws2
            .compute_action_key("check", &["cargo".into()], ".", &["src/**/*.rs".into()])
            .unwrap();
        let ast2 = ws2
            .compute_ast_action_key(
                "check",
                &["cargo".into()],
                ".",
                &["src/**/*.rs".into()],
                &["rust".into()],
            )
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
            }],
        );
        assert!(matches!(err, Err(PatchError::UnsafePath(_))));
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
            format!("sha256:{}", hash_tree(&ws_empty.root).unwrap())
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
        let ast_rust_only = ws_sub
            .compute_ast_action_key("s", &["cmd".into()], ".", &[], &["rust".into()])
            .unwrap();
        assert!(ast_rust_only.starts_with("ast_sha256:"));
        // Changing ignored `target/` or `node_modules/` does not alter action or AST keys or hash_tree
        let h_before = hash_tree(&ws_sub.root).unwrap();
        assert_eq!(h_before.len(), 64);
        std::fs::write(ws_sub.root.join("target/tmp/a.rs"), "changed").unwrap();
        std::fs::write(ws_sub.root.join("node_modules/tmp/a.ts"), "changed").unwrap();
        assert_eq!(hash_tree(&ws_sub.root).unwrap(), h_before);
        assert_eq!(
            ws_sub
                .compute_action_key("s", &["cmd".into()], ".", &[])
                .unwrap(),
            k_all
        );
        assert_eq!(
            ws_sub
                .compute_ast_action_key("s", &["cmd".into()], ".", &[], &["rust".into()])
                .unwrap(),
            ast_rust_only
        );
        // Changing `.ts` body while only `rust` AST cutoff is enabled MUST invalidate `ast_rust_only` and `hash_tree`
        std::fs::write(
            ws_sub.root.join("src/app.ts"),
            "export function g(x: number): number { return x + 99; }\n",
        )
        .unwrap();
        assert_ne!(hash_tree(&ws_sub.root).unwrap(), h_before);
        assert_ne!(
            ws_sub
                .compute_ast_action_key("s", &["cmd".into()], ".", &[], &["rust".into()])
                .unwrap(),
            ast_rust_only
        );
    }
}
