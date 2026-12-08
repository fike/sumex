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

        if let Some(base) = base_repo {
            if base.exists() {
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
        }

        if !unified_diff.trim().is_empty() {
            for line in unified_diff.lines() {
                if let Some(p) = line.strip_prefix("+++ b/") {
                    touched_paths.push(p.trim().to_string());
                } else if let Some(p) = line.strip_prefix("--- a/") {
                    if !touched_paths.iter().any(|x| x == p.trim()) {
                        touched_paths.push(p.trim().to_string());
                    }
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
            if entry.file_type().is_file() {
                if let Ok(rel) = entry.path().strip_prefix(&self.root) {
                    let rel_str = rel.to_string_lossy().to_string();
                    if input_globs.is_empty() || globset.is_match(&rel_str) {
                        let bytes = std::fs::read(entry.path())?;
                        files.insert(rel_str, sha256_hex(&bytes));
                    }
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
            if entry.file_type().is_file() {
                if let Ok(rel) = entry.path().strip_prefix(&self.root) {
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
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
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
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "tar extract failed",
        ));
    }
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    for entry in WalkDir::new(src)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != ".git" && name != "target" && name != "node_modules" && name != ".sumex-data"
        })
        .flatten()
    {
        let rel = match entry.path().strip_prefix(src) {
            Ok(r) if !r.as_os_str().is_empty() => r,
            _ => continue,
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
        if entry.file_type().is_file() {
            if let Ok(rel) = entry.path().strip_prefix(root) {
                let bytes = std::fs::read(entry.path())?;
                files.insert(rel.to_string_lossy().to_string(), sha256_hex(&bytes));
            }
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
}
