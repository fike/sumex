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

/// Scoped step input globs separating self-step inputs (always exact-byte hashed)
/// from upstream dependency interface inputs (eligible for `AST_EARLY_CUTOFF`).
#[derive(Debug, Clone, Copy)]
pub struct ActionKeyInputs<'a> {
    pub step_id: &'a str,
    pub command: &'a [String],
    pub workdir: &'a str,
    pub self_inputs: &'a [String],
    pub upstream_inputs: &'a [String],
}

/// Pre-scanned SHA-256 index of workspace regular files and relative symlinks for fast action/AST key computation.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceFileIndex {
    files: BTreeMap<String, String>,
    symlinks: BTreeMap<String, String>,
    ast_cache: BTreeMap<String, String>,
}

impl WorkspaceFileIndex {
    /// Walks `root` once (excluding `.git`, `target`, and `node_modules`) and indexes regular files and symlinks.
    pub fn scan(root: &Path) -> Result<Self, std::io::Error> {
        let mut files = BTreeMap::new();
        let mut symlinks = BTreeMap::new();
        for entry in WalkDir::new(root)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                name != ".git" && name != "target" && name != "node_modules"
            })
            .flatten()
        {
            let Ok(rel) = entry.path().strip_prefix(root) else {
                continue;
            };
            if entry.file_type().is_symlink() {
                let target = std::fs::read_link(entry.path())?;
                symlinks.insert(
                    rel.to_string_lossy().to_string(),
                    target.to_string_lossy().to_string(),
                );
            } else if entry.file_type().is_file() {
                let bytes = std::fs::read(entry.path())?;
                files.insert(rel.to_string_lossy().to_string(), sha256_hex(&bytes));
            }
        }
        Ok(Self {
            files,
            symlinks,
            ast_cache: BTreeMap::new(),
        })
    }

    /// Returns the indexed mapping of relative file paths to SHA-256 hex digests.
    pub fn files(&self) -> &BTreeMap<String, String> {
        &self.files
    }

    /// Returns the indexed mapping of relative symlink paths to their raw link targets.
    pub fn symlinks(&self) -> &BTreeMap<String, String> {
        &self.symlinks
    }

    /// Computes a canonical SHA-256 digest of the indexed tree.
    pub fn tree_hash(&self) -> String {
        let mut hasher = Sha256::new();
        for (p, h) in &self.files {
            hasher.update(p.as_bytes());
            hasher.update(b":");
            hasher.update(h.as_bytes());
            hasher.update(b"\n");
        }
        for (p, target) in &self.symlinks {
            hasher.update(b"symlink:");
            hasher.update(p.as_bytes());
            hasher.update(b"->");
            hasher.update(target.as_bytes());
            hasher.update(b"\n");
        }
        hex::encode(hasher.finalize())
    }

    /// Computes a deterministic exact action cache key in memory from pre-hashed file entries.
    pub fn compute_action_key(
        &self,
        step_id: &str,
        command: &[String],
        workdir: &str,
        input_globs: &[String],
    ) -> String {
        self.compute_scoped_action_key(&ActionKeyInputs {
            step_id,
            command,
            workdir,
            self_inputs: input_globs,
            upstream_inputs: &[],
        })
    }

    /// Computes a deterministic exact action cache key over self-step inputs and any
    /// upstream dependency interface inputs (both hashed by exact file bytes / symlink target).
    pub fn compute_scoped_action_key(&self, inputs: &ActionKeyInputs<'_>) -> String {
        let self_globset = build_globset(inputs.self_inputs);
        let upstream_globset = build_globset(inputs.upstream_inputs);
        let mut hasher = init_action_hasher(None, inputs);
        let mut upstream_entries: Vec<(&str, String)> = Vec::new();
        for (path, fhash) in &self.files {
            partition_scoped_entry(
                &mut hasher,
                &mut upstream_entries,
                inputs,
                &self_globset,
                &upstream_globset,
                path,
                fhash.as_str(),
            );
        }
        for (path, target) in &self.symlinks {
            let val = format!("symlink:{target}");
            partition_scoped_entry(
                &mut hasher,
                &mut upstream_entries,
                inputs,
                &self_globset,
                &upstream_globset,
                path,
                &val,
            );
        }
        if !upstream_entries.is_empty() {
            hasher.update(b"\0upstream\0");
            for (path, fhash) in upstream_entries {
                hasher.update(path.as_bytes());
                hasher.update(b"=");
                hasher.update(fhash.as_bytes());
                hasher.update(b"\n");
            }
        }
        format!("sha256:{}", hex::encode(hasher.finalize()))
    }

    /// Computes a sound AST Early Cutoff action key separating self-step inputs
    /// (always hashed by exact file bytes) from upstream dependency interface inputs
    /// (hashed by `public_api_hash` when `enabled_languages` matches).
    /// Returns `Ok(None)` when no upstream-only AST-eligible interface files exist.
    pub fn compute_ast_action_key(
        &mut self,
        root: &Path,
        inputs: &ActionKeyInputs<'_>,
        enabled_languages: &[String],
    ) -> Result<Option<String>, PatchError> {
        if inputs.upstream_inputs.is_empty() {
            return Ok(None);
        }

        let self_globset = build_globset(inputs.self_inputs);
        let upstream_globset = build_globset(inputs.upstream_inputs);
        let allowed_langs = resolve_allowed_languages(enabled_languages);

        let mut hasher = init_action_hasher(Some(b"ast_v2\0"), inputs);
        let mut upstream_entries: Vec<(String, String)> = Vec::new();
        let mut has_ast_upstream = false;

        for (rel_str, exact_hash) in &self.files {
            if inputs.self_inputs.is_empty() || self_globset.is_match(rel_str) {
                hasher.update(rel_str.as_bytes());
                hasher.update(b"=");
                hasher.update(exact_hash.as_bytes());
                hasher.update(b"\n");
            } else if upstream_globset.is_match(rel_str) {
                let fhash = match crate::ast::AstLanguage::from_path(Path::new(rel_str)) {
                    Some(lang) if allowed_langs.contains(&lang) => {
                        has_ast_upstream = true;
                        cached_or_compute_ast_hash(&mut self.ast_cache, root, rel_str, lang)?
                    }
                    _ => exact_hash.clone(),
                };
                upstream_entries.push((rel_str.clone(), fhash));
            }
        }

        if !has_ast_upstream {
            return Ok(None);
        }

        for (path, target) in &self.symlinks {
            if inputs.self_inputs.is_empty() || self_globset.is_match(path) {
                hasher.update(path.as_bytes());
                hasher.update(b"=symlink:");
                hasher.update(target.as_bytes());
                hasher.update(b"\n");
            } else if upstream_globset.is_match(path) {
                upstream_entries.push((path.clone(), format!("symlink:{target}")));
            }
        }

        hasher.update(b"\0upstream\0");
        for (rel_str, fhash) in upstream_entries {
            hasher.update(rel_str.as_bytes());
            hasher.update(b"=");
            hasher.update(fhash.as_bytes());
            hasher.update(b"\n");
        }
        Ok(Some(format!(
            "ast_sha256:{}",
            hex::encode(hasher.finalize())
        )))
    }
}

fn partition_scoped_entry<'a>(
    hasher: &mut Sha256,
    upstream_entries: &mut Vec<(&'a str, String)>,
    inputs: &ActionKeyInputs<'_>,
    self_globset: &globset::GlobSet,
    upstream_globset: &globset::GlobSet,
    path: &'a str,
    digest: &str,
) {
    if inputs.self_inputs.is_empty() || self_globset.is_match(path) {
        hasher.update(path.as_bytes());
        hasher.update(b"=");
        hasher.update(digest.as_bytes());
        hasher.update(b"\n");
    } else if !inputs.upstream_inputs.is_empty() && upstream_globset.is_match(path) {
        upstream_entries.push((path, digest.to_string()));
    }
}

fn cached_or_compute_ast_hash(
    ast_cache: &mut BTreeMap<String, String>,
    root: &Path,
    rel_str: &str,
    lang: crate::ast::AstLanguage,
) -> Result<String, PatchError> {
    if let Some(cached) = ast_cache.get(rel_str) {
        return Ok(cached.clone());
    }
    let bytes = std::fs::read(root.join(rel_str))?;
    let src = String::from_utf8_lossy(&bytes);
    let computed = format!("ast:{}", crate::ast::public_api_hash(lang, &src));
    ast_cache.insert(rel_str.to_string(), computed.clone());
    Ok(computed)
}

fn init_action_hasher(domain_tag: Option<&[u8]>, inputs: &ActionKeyInputs<'_>) -> Sha256 {
    let mut hasher = Sha256::new();
    if let Some(tag) = domain_tag {
        hasher.update(tag);
    }
    hasher.update(inputs.step_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(inputs.workdir.as_bytes());
    hasher.update(b"\0");
    for arg in inputs.command {
        hasher.update(arg.as_bytes());
        hasher.update(b"\0");
    }
    hasher
}

fn resolve_allowed_languages(enabled_languages: &[String]) -> Vec<crate::ast::AstLanguage> {
    if enabled_languages.is_empty() {
        vec![
            crate::ast::AstLanguage::Rust,
            crate::ast::AstLanguage::TypeScript,
            crate::ast::AstLanguage::Tsx,
        ]
    } else {
        enabled_languages
            .iter()
            .flat_map(|n| crate::ast::AstLanguage::enabled_for(n).iter().copied())
            .collect()
    }
}

/// Ephemeral virtual workspace materialized from a base repo + unified diff + extra deltas.
pub struct VirtualWorkspace {
    _dir: TempDir,
    pub root: PathBuf,
    pub virtual_tree_hash: String,
    pub touched_paths: Vec<String>,
    pub initial_index: WorkspaceFileIndex,
    pub extra_file_preimages: BTreeMap<String, Vec<u8>>,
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
        Self::materialize_with_options(base_repo, base_commit, unified_diff, extra_files, true)
    }

    /// Materializes a virtual workspace with optional `unified_diff` application (`apply_unified_diff = false`
    /// extracts `base_commit` directly when `base_commit` already includes the diff, e.g. PR head SHAs, while
    /// still parsing `touched_paths` from `unified_diff`).
    pub fn materialize_with_options(
        base_repo: Option<&Path>,
        base_commit: &str,
        unified_diff: &str,
        extra_files: &[FileDelta],
        apply_unified_diff: bool,
    ) -> Result<Self, PatchError> {
        if !base_commit.is_empty() {
            validate_base_commit(base_commit)?;
        }

        let dir = TempDir::new()?;
        let root = dir.path().to_path_buf();
        let mut touched_paths = Vec::new();
        let mut extra_file_preimages = BTreeMap::new();
        let mut extracted_git_base: Option<&Path> = None;

        if let Some(base) = base_repo
            && base.exists()
        {
            let extracted_via_git = is_git_repo(base)
                && !base_commit.is_empty()
                && extract_git_commit(base, base_commit, &root).is_ok();
            if !extracted_via_git {
                copy_tree(base, &root)?;
            } else {
                extracted_git_base = Some(base);
            }
        }

        if !unified_diff.trim().is_empty() {
            touched_paths.extend(extract_touched_paths_from_diff(unified_diff));

            if apply_unified_diff {
                let patch_file = root.join(".sumex_patch.diff");
                let mut patch_bytes = unified_diff.as_bytes().to_vec();
                if !unified_diff.ends_with('\n') {
                    patch_bytes.push(b'\n');
                }
                std::fs::write(&patch_file, patch_bytes)?;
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
        }

        for delta in extra_files {
            let rel = validate_rel_workspace_path(&delta.path)?;
            ensure_no_symlink_in_path(&root, &rel, matches!(delta.op, FileDeltaOp::Upsert))?;
            let target = root.join(&rel);
            if !extra_file_preimages.contains_key(&delta.path)
                && let Ok(meta) = std::fs::symlink_metadata(&target)
                && meta.is_file()
            {
                extra_file_preimages.insert(delta.path.clone(), std::fs::read(&target)?);
            }
            touched_paths.push(delta.path.clone());
            match delta.op {
                FileDeltaOp::Upsert => {
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&target, &delta.content)?;
                }
                FileDeltaOp::Delete => {
                    if let Ok(meta) = std::fs::symlink_metadata(&target)
                        && !meta.file_type().is_dir()
                    {
                        std::fs::remove_file(&target)?;
                    }
                }
            }
        }

        // Carry over untracked `.sumex/pipeline.ts` if present locally but not yet committed or supplied in deltas
        if let Some(base) = extracted_git_base
            && !touched_paths
                .iter()
                .any(|p| p.trim_start_matches("./") == ".sumex/pipeline.ts")
        {
            let local_pipeline = base.join(".sumex").join("pipeline.ts");
            let target_pipeline = root.join(".sumex").join("pipeline.ts");
            if local_pipeline.exists() {
                ensure_no_symlink_in_path(&root, Path::new(".sumex/pipeline.ts"), true)?;
                if std::fs::symlink_metadata(&target_pipeline).is_err() {
                    if let Some(p) = target_pipeline.parent() {
                        std::fs::create_dir_all(p)?;
                    }
                    std::fs::copy(&local_pipeline, &target_pipeline)?;
                }
            }
        }

        touched_paths.sort();
        touched_paths.dedup();
        let initial_index = WorkspaceFileIndex::scan(&root)?;
        let virtual_tree_hash = format!("sha256:{}", initial_index.tree_hash());

        Ok(Self {
            _dir: dir,
            root,
            virtual_tree_hash,
            touched_paths,
            initial_index,
            extra_file_preimages,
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
        Ok(WorkspaceFileIndex::scan(&self.root)?.compute_action_key(
            step_id,
            command,
            workdir,
            input_globs,
        ))
    }

    /// Computes a deterministic exact action cache key separating self and upstream inputs.
    pub fn compute_scoped_action_key(
        &self,
        inputs: &ActionKeyInputs<'_>,
    ) -> Result<String, PatchError> {
        Ok(WorkspaceFileIndex::scan(&self.root)?.compute_scoped_action_key(inputs))
    }

    /// Computes a sound AST Early Cutoff action key separating self-step inputs
    /// (exact bytes) from upstream dependency interface inputs (AST public API signatures).
    pub fn compute_ast_action_key(
        &self,
        inputs: &ActionKeyInputs<'_>,
        enabled_languages: &[String],
    ) -> Result<Option<String>, PatchError> {
        WorkspaceFileIndex::scan(&self.root)?.compute_ast_action_key(
            &self.root,
            inputs,
            enabled_languages,
        )
    }
}

fn extract_touched_paths_from_diff(unified_diff: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut old_rem = 0usize;
    let mut expect_plus_plus_plus = false;
    let mut seen_any_hunk = false;

    for raw_line in unified_diff.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if old_rem > 0 {
            if line.starts_with("diff --git ") {
                old_rem = 0;
            } else if let Some((o, _)) = parse_hunk_header(line) {
                old_rem = o;
                continue;
            } else {
                if line.starts_with('-') || line.starts_with(' ') || line.is_empty() {
                    old_rem = old_rem.saturating_sub(1);
                }
                continue;
            }
        }

        if let Some((o, _)) = parse_hunk_header(line) {
            expect_plus_plus_plus = false;
            seen_any_hunk = true;
            old_rem = o;
            continue;
        }

        if let Some(rest) = line.strip_prefix("diff --git ") {
            expect_plus_plus_plus = false;
            paths.extend(parse_diff_git_paths(rest));
        } else if let Some(rest) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            expect_plus_plus_plus = false;
            let p = parse_diff_header_path(rest);
            if !p.is_empty() {
                paths.push(p);
            }
        } else if let Some(rest) = line.strip_prefix("--- ") {
            expect_plus_plus_plus = true;
            let raw_path = parse_diff_header_path(rest);
            if let Some(p) = strip_p1_prefix(&raw_path) {
                paths.push(p.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("+++ ")
            && (expect_plus_plus_plus || !seen_any_hunk)
        {
            expect_plus_plus_plus = false;
            let raw_path = parse_diff_header_path(rest);
            if let Some(p) = strip_p1_prefix(&raw_path) {
                paths.push(p.to_string());
            }
        }
    }
    paths
}

fn parse_c_quoted_token(input: &str) -> Option<(String, &str)> {
    let rest = input.strip_prefix('"')?;
    let mut out = Vec::new();
    let mut iter = rest.bytes().enumerate().peekable();
    while let Some((idx, b)) = iter.next() {
        match b {
            b'"' => {
                return Some((String::from_utf8_lossy(&out).into_owned(), &rest[idx + 1..]));
            }
            b'\\' => {
                let (_, esc) = iter.next()?;
                match esc {
                    b'a' => out.push(0x07),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'v' => out.push(0x0b),
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'0'..=b'7' => {
                        let mut val = esc - b'0';
                        for _ in 0..2 {
                            if let Some(&(_, d @ b'0'..=b'7')) = iter.peek() {
                                val = val.wrapping_mul(8).wrapping_add(d - b'0');
                                iter.next();
                            } else {
                                break;
                            }
                        }
                        out.push(val);
                    }
                    other => out.push(other),
                }
            }
            b => out.push(b),
        }
    }
    None
}

fn parse_diff_header_path(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('\r');
    if let Some((decoded, _)) = parse_c_quoted_token(trimmed) {
        decoded
    } else {
        trimmed
            .split('\t')
            .next()
            .unwrap_or(trimmed)
            .trim()
            .to_string()
    }
}

fn strip_p1_prefix(path: &str) -> Option<&str> {
    if path == "/dev/null" {
        return None;
    }
    let stripped = match path.split_once('/') {
        Some((_, rest)) => rest,
        None => path,
    };
    if stripped.is_empty() {
        None
    } else {
        Some(stripped)
    }
}

fn push_unique_p1_pair(out: &mut Vec<String>, left: &str, right: &str) {
    if let Some(lp) = strip_p1_prefix(left) {
        out.push(lp.to_string());
    }
    if let Some(rp) = strip_p1_prefix(right)
        && !out.iter().any(|existing| existing == rp)
    {
        out.push(rp.to_string());
    }
}

fn parse_diff_git_paths(rest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let rest = rest.trim_end_matches('\r');
    if let Some((left, after)) = parse_c_quoted_token(rest) {
        let right = parse_diff_header_path(after.trim_start());
        push_unique_p1_pair(&mut out, &left, &right);
        return out;
    }
    if let Some((left_raw, _)) = rest.split_once(" \"") {
        let right_raw = &rest[left_raw.len() + 1..];
        let left = parse_diff_header_path(left_raw);
        let right = parse_diff_header_path(right_raw);
        push_unique_p1_pair(&mut out, &left, &right);
        return out;
    }
    for (idx, _) in rest.match_indices(' ') {
        let l = &rest[..idx];
        let Some(r) = rest[idx..].strip_prefix(' ') else {
            continue;
        };
        if let (Some(lp), Some(rp)) = (strip_p1_prefix(l), strip_p1_prefix(r))
            && lp == rp
        {
            out.push(lp.to_string());
            return out;
        }
    }
    if let Some((l, r)) = rest.split_once(' ')
        && !r.contains(' ')
    {
        push_unique_p1_pair(&mut out, l, r);
    }
    out
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize)> {
    let header = line.strip_prefix("@@ ")?.split(" @@").next()?;
    let mut parts = header.split_whitespace();
    let old_tok = parts.next()?.strip_prefix('-')?;
    let new_tok = parts.next()?.strip_prefix('+')?;
    if parts.next().is_some() {
        return None;
    }
    let parse_count = |tok: &str| -> Option<usize> {
        match tok.split_once(',') {
            Some((start, count)) => {
                start.parse::<usize>().ok()?;
                count.parse::<usize>().ok()
            }
            None => {
                tok.parse::<usize>().ok()?;
                Some(1)
            }
        }
    };
    Some((parse_count(old_tok)?, parse_count(new_tok)?))
}

fn build_globset(input_globs: &[String]) -> globset::GlobSet {
    let mut builder = globset::GlobSetBuilder::new();
    for g in input_globs {
        if let Ok(glob) = globset::Glob::new(g) {
            builder.add(glob);
        }
    }
    builder
        .build()
        .unwrap_or_else(|_| globset::GlobSet::empty())
}

fn validate_rel_workspace_path(raw: &str) -> Result<PathBuf, PatchError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(PatchError::UnsafePath(raw.to_string()));
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            std::path::Component::Normal(seg) => clean.push(seg),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(PatchError::UnsafePath(raw.to_string()));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(PatchError::UnsafePath(raw.to_string()));
    }
    Ok(clean)
}

fn ensure_no_symlink_in_path(root: &Path, rel: &Path, check_leaf: bool) -> Result<(), PatchError> {
    let mut cur = root.to_path_buf();
    let mut comps = rel.components().peekable();
    while let Some(comp) = comps.next() {
        let is_leaf = comps.peek().is_none();
        if let std::path::Component::Normal(seg) = comp {
            cur.push(seg);
            if (!is_leaf || check_leaf)
                && let Ok(meta) = std::fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                return Err(PatchError::UnsafePath(rel.to_string_lossy().to_string()));
            }
        }
    }
    Ok(())
}

fn validate_base_commit(commit: &str) -> Result<(), PatchError> {
    if commit.is_empty()
        || commit.starts_with('-')
        || commit
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return Err(PatchError::UnsafePath(format!(
            "unsafe base_commit: {commit}"
        )));
    }
    Ok(())
}

fn is_valid_git_oid(oid: &str) -> bool {
    (oid.len() == 40 || oid.len() == 64) && oid.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_verified_tree_oid(output: &std::process::Output) -> Result<String, PatchError> {
    if !output.status.success() {
        return Err(
            std::io::Error::other(String::from_utf8_lossy(&output.stderr).to_string()).into(),
        );
    }
    let tree_oid = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !is_valid_git_oid(&tree_oid) {
        return Err(std::io::Error::other(format!("unexpected git tree oid: {tree_oid}")).into());
    }
    Ok(tree_oid)
}

fn is_git_repo(p: &Path) -> bool {
    p.join(".git").exists() || (p.join("HEAD").is_file() && p.join("objects").is_dir())
}

fn extract_git_commit(repo: &Path, commit: &str, dst: &Path) -> Result<(), PatchError> {
    validate_base_commit(commit)?;
    let tree_spec = format!("{commit}^{{tree}}");
    let rev_out = Command::new("git")
        .args(["rev-parse", "--verify", "--end-of-options", &tree_spec])
        .current_dir(repo)
        .output()?;
    let tree_oid = parse_verified_tree_oid(&rev_out)?;

    let mut git_child = Command::new("git")
        .args(["archive", "--format=tar", &tree_oid, "--"])
        .current_dir(repo)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let git_stdout = git_child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("missing git archive stdout pipe"))?;
    let tar_status = Command::new("tar")
        .args(["-xf", "-"])
        .current_dir(dst)
        .stdin(git_stdout)
        .stderr(std::process::Stdio::null())
        .status()?;
    let git_out = git_child.wait_with_output()?;
    if !git_out.status.success() {
        return Err(
            std::io::Error::other(String::from_utf8_lossy(&git_out.stderr).to_string()).into(),
        );
    }
    if !tar_status.success() {
        return Err(std::io::Error::other("tar extract failed").into());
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
        let scoped_inputs = ActionKeyInputs {
            step_id: "check",
            command: &["cargo".into()],
            workdir: ".",
            self_inputs: &["app/**/*.rs".into()],
            upstream_inputs: &["src/**/*.rs".into()],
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
            step_id: "s",
            command: &["cmd".into()],
            workdir: ".",
            self_inputs: &["self/**".into()],
            upstream_inputs: &["src/**".into()],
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
            step_id: "s",
            command: &["cmd".into()],
            workdir: ".",
            self_inputs: &["sub/self/**".into()],
            upstream_inputs: &["sub/src/**".into()],
        };
        let k_cached1 = ws_bare
            .initial_index
            .compute_ast_action_key(&ws_bare.root, &bare_ast_inputs, &[])
            .unwrap()
            .unwrap();
        let k_empty_globs =
            ws_bare
                .initial_index
                .compute_action_key("s", &["cmd".into()], ".", &[]);
        let k_wildcard_globs =
            ws_bare
                .initial_index
                .compute_action_key("s", &["cmd".into()], ".", &["**/*".into()]);
        let k_subset_globs = ws_bare.initial_index.compute_action_key(
            "s",
            &["cmd".into()],
            ".",
            &["sub/src/**".into()],
        );
        assert!(k_empty_globs.starts_with("sha256:"));
        assert_eq!(k_empty_globs, k_wildcard_globs);
        assert_ne!(k_empty_globs, k_subset_globs);
        assert_eq!(
            ws_bare
                .initial_index
                .compute_ast_action_key(
                    &ws_bare.root,
                    &ActionKeyInputs {
                        step_id: "s",
                        command: &["cmd".into()],
                        workdir: ".",
                        self_inputs: &[],
                        upstream_inputs: &["sub/src/**".into()],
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
            step_id: "core-test",
            command: &["cargo".into(), "test".into()],
            workdir: ".",
            self_inputs: &["crates/core/**/*.rs".into()],
            upstream_inputs: &[],
        };
        assert_eq!(
            ws1.compute_ast_action_key(&self_only_inputs, &["rust".into()])
                .unwrap(),
            None
        );

        // 2. Overlapping self + upstream on the same file: self wins -> ast_action_key MUST be None!
        let overlap_inputs = ActionKeyInputs {
            step_id: "overlap",
            command: &["cargo".into(), "test".into()],
            workdir: ".",
            self_inputs: &["crates/**/*.rs".into()],
            upstream_inputs: &["crates/core/**/*.rs".into()],
        };
        assert_eq!(
            ws1.compute_ast_action_key(&overlap_inputs, &["rust".into()])
                .unwrap(),
            None
        );

        // 3. Disjoint self (`crates/app/**/*.rs`) + upstream (`crates/core/**`):
        let app_inputs = ActionKeyInputs {
            step_id: "app-test",
            command: &["cargo".into(), "test".into()],
            workdir: ".",
            self_inputs: &["crates/app/**/*.rs".into()],
            upstream_inputs: &["crates/core/**".into()],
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
            step_id: "txt-only",
            command: &["cat".into()],
            workdir: ".",
            self_inputs: &["crates/app/**/*.rs".into()],
            upstream_inputs: &["crates/core/README.txt".into()],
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
            step_id: "web-e2e",
            command: &["npm".into(), "test".into()],
            workdir: ".",
            self_inputs: &["crates/app/**/*.rs".into()],
            upstream_inputs: &["packages/ui/**/*.tsx".into()],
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
                },
                FileDelta {
                    path: "tests_old.rs".into(),
                    op: FileDeltaOp::Delete,
                    content: vec![],
                },
                FileDelta {
                    path: "src/new_file.rs".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"pub fn b() {}\n".to_vec(),
                },
                FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"// untracked\n".to_vec(),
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
        assert_eq!(
            parse_c_quoted_token(r#""" tail"#),
            Some(("".to_string(), " tail"))
        );
        assert_eq!(
            parse_c_quoted_token(r#""a\a\b\f\n\r\t\v\\\"\7\q" tail"#),
            Some(("a\x07\x08\x0c\n\r\t\x0b\\\"\x07q".to_string(), " tail"))
        );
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
            parse_diff_git_paths("a/old name.rs b/new name.rs"),
            Vec::<String>::new()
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
            step_id: "sync",
            command: &cmd,
            workdir: ".",
            self_inputs: &[],
            upstream_inputs: &[],
        };
        let scoped_self = ActionKeyInputs {
            step_id: "sync",
            command: &cmd,
            workdir: ".",
            self_inputs: &[".claude/**/*".to_string()],
            upstream_inputs: &[],
        };
        let scoped_unrelated = ActionKeyInputs {
            step_id: "sync",
            command: &cmd,
            workdir: ".",
            self_inputs: &["src/*.rs".to_string()],
            upstream_inputs: &[],
        };
        let scoped_upstream = ActionKeyInputs {
            step_id: "downstream",
            command: &cmd,
            workdir: ".",
            self_inputs: &["src/main.rs".to_string()],
            upstream_inputs: &[".claude/**/*".to_string()],
        };
        let ast_inputs = ActionKeyInputs {
            step_id: "downstream",
            command: &cmd,
            workdir: ".",
            self_inputs: &[".claude/**/*".to_string()],
            upstream_inputs: &["src/lib.rs".to_string()],
        };
        let ast_upstream_sym = ActionKeyInputs {
            step_id: "downstream",
            command: &cmd,
            workdir: ".",
            self_inputs: &["src/main.rs".to_string()],
            upstream_inputs: &["src/lib.rs".to_string(), ".claude/**/*".to_string()],
        };

        let tree_before = idx1.tree_hash();
        let all_before = idx1.compute_scoped_action_key(&all_inputs);
        let self_before = idx1.compute_scoped_action_key(&scoped_self);
        let unrelated_before = idx1.compute_scoped_action_key(&scoped_unrelated);
        let upstream_before = idx1.compute_scoped_action_key(&scoped_upstream);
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
        assert_ne!(idx2.compute_scoped_action_key(&all_inputs), all_before);
        assert_ne!(idx2.compute_scoped_action_key(&scoped_self), self_before);
        assert_ne!(
            idx2.compute_scoped_action_key(&scoped_upstream),
            upstream_before
        );
        // Unrelated `src/*.rs` ignores `.claude/skills`
        assert_eq!(
            idx2.compute_scoped_action_key(&scoped_unrelated),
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
                },
                FileDelta {
                    path: "./src/curdir.rs".into(),
                    op: FileDeltaOp::Upsert,
                    content: b"pub fn cur() {}\n".to_vec(),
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
                    },
                    FileDelta {
                        path: "src".into(),
                        op: FileDeltaOp::Delete,
                        content: vec![],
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
}
