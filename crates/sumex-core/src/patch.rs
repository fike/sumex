use crate::cas::sha256_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use tempfile::TempDir;
use thiserror::Error;
use walkdir::WalkDir;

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
    #[error("size limit exceeded: {0}")]
    SizeLimitExceeded(String),
}

/// Default maximum size for a single declared output file read from a workspace (64 MiB).
pub const DEFAULT_MAX_OUTPUT_FILE_BYTES: u64 = 67_108_864;

/// Default maximum cumulative size for all declared output files collected from a step (256 MiB).
pub const DEFAULT_MAX_TOTAL_OUTPUT_BYTES: u64 = 268_435_456;

/// Maximum stderr bytes retained from `git archive` / `tar` subprocesses (64 KiB).
const MAX_CAPTURED_STDERR_BYTES: u64 = 65_536;

/// Maximum permitted byte size for an untracked local `.sumex/pipeline.ts` carry-over (256 KiB).
const MAX_LOCAL_PIPELINE_BYTES: u64 = 262_144;

/// Returns the canonical host platform identifier (`<os>/<arch>`) used in CAS action keys.
pub fn default_action_platform() -> String {
    format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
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
    #[serde(default)]
    pub mode: Option<u32>,
}

/// Scoped step input globs and execution environment inputs separating self-step inputs
/// (always exact-byte hashed) from upstream dependency interface inputs (eligible for `AST_EARLY_CUTOFF`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ActionKeyInputs<'a> {
    pub repo_id: &'a str,
    pub step_id: &'a str,
    pub command: &'a [String],
    pub commands: &'a [Vec<String>],
    pub workdir: &'a str,
    pub self_inputs: &'a [String],
    pub upstream_inputs: &'a [String],
    pub outputs: &'a [String],
    pub env_vars: &'a [(String, Option<String>)],
    pub static_env: &'a [(String, String)],
    pub distiller: &'a str,
    pub isolation: &'a str,
    pub runner_backend: &'a str,
    pub platform: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IndexedFileMeta {
    sha256: String,
    exec_mode: u32,
}

/// Regular file collected from a workspace matching declared `step.outputs` globs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedOutput {
    pub rel_path: String,
    pub bytes: Vec<u8>,
    pub mode: u32,
}

/// Pre-scanned SHA-256 index of workspace regular files and relative symlinks for fast action/AST key computation.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceFileIndex {
    files: BTreeMap<String, String>,
    symlinks: BTreeMap<String, String>,
    path_files: BTreeMap<PathBuf, IndexedFileMeta>,
    path_symlinks: BTreeMap<PathBuf, OsString>,
    ast_cache: BTreeMap<PathBuf, String>,
}

impl WorkspaceFileIndex {
    /// Walks `root` once (pruning only depth-1 `.git`, `target`, and `node_modules` directories)
    /// and indexes regular files (including Unix executable bits) and symlinks.
    pub fn scan(root: &Path) -> Result<Self, std::io::Error> {
        let mut files = BTreeMap::new();
        let mut symlinks = BTreeMap::new();
        let mut path_files = BTreeMap::new();
        let mut path_symlinks = BTreeMap::new();
        for entry_res in WalkDir::new(root)
            .into_iter()
            .filter_entry(|e| should_descend_workspace_entry(e, None))
        {
            let entry = entry_res.map_err(std::io::Error::from)?;
            let Ok(rel) = entry.path().strip_prefix(root) else {
                continue;
            };
            if rel.as_os_str().is_empty() {
                continue;
            }
            if entry.file_type().is_symlink() {
                let target = std::fs::read_link(entry.path())?;
                symlinks.insert(
                    rel.to_string_lossy().to_string(),
                    target.to_string_lossy().to_string(),
                );
                path_symlinks.insert(rel.to_path_buf(), target.into_os_string());
            } else if entry.file_type().is_file() {
                let meta = std::fs::symlink_metadata(entry.path())?;
                let bytes = std::fs::read(entry.path())?;
                let digest = sha256_hex(&bytes);
                let exec_mode = read_exec_bits(&meta);
                files.insert(rel.to_string_lossy().to_string(), digest.clone());
                path_files.insert(
                    rel.to_path_buf(),
                    IndexedFileMeta {
                        sha256: digest,
                        exec_mode,
                    },
                );
            }
        }
        Ok(Self {
            files,
            symlinks,
            path_files,
            path_symlinks,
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

    /// Computes a canonical SHA-256 digest of the indexed tree (including executable bits and raw OS paths).
    pub fn tree_hash(&self) -> String {
        let mut hasher = Sha256::new();
        for (p, meta) in &self.path_files {
            hash_len_bytes(&mut hasher, p.as_os_str().as_encoded_bytes());
            hasher.update(b":");
            hasher.update(meta.sha256.as_bytes());
            hasher.update(meta.exec_mode.to_le_bytes());
            hasher.update(b"\n");
        }
        for (p, target) in &self.path_symlinks {
            hasher.update(b"symlink:");
            hash_len_bytes(&mut hasher, p.as_os_str().as_encoded_bytes());
            hasher.update(b"->");
            hash_len_bytes(&mut hasher, target.as_encoded_bytes());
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
    ) -> Result<String, PatchError> {
        self.compute_scoped_action_key(&ActionKeyInputs {
            repo_id: "",
            step_id,
            command,
            commands: &[],
            workdir,
            self_inputs: input_globs,
            upstream_inputs: &[],
            outputs: &[],
            env_vars: &[],
            static_env: &[],
            distiller: "",
            isolation: "",
            runner_backend: "",
            platform: "",
        })
    }

    /// Computes a deterministic exact action cache key over self-step inputs and any
    /// upstream dependency interface inputs (both hashed by exact file bytes, exec mode, / symlink target).
    pub fn compute_scoped_action_key(
        &self,
        inputs: &ActionKeyInputs<'_>,
    ) -> Result<String, PatchError> {
        let self_globset = build_globset(inputs.self_inputs)?;
        let upstream_globset = build_globset(inputs.upstream_inputs)?;
        let mut hasher = init_action_hasher(None, inputs);
        let mut upstream_entries: Vec<(&Path, Vec<u8>)> = Vec::new();
        for (path, meta) in &self.path_files {
            let val = format!("{}:{:03o}", meta.sha256, meta.exec_mode);
            partition_scoped_entry(
                &mut hasher,
                &mut upstream_entries,
                inputs,
                &self_globset,
                &upstream_globset,
                path,
                val.as_bytes(),
            );
        }
        for (path, target) in &self.path_symlinks {
            let mut val = b"symlink:".to_vec();
            val.extend_from_slice(target.as_encoded_bytes());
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
            for (path, val) in upstream_entries {
                hash_len_bytes(&mut hasher, path.as_os_str().as_encoded_bytes());
                hasher.update(b"=");
                hash_len_bytes(&mut hasher, &val);
            }
        }
        Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
    }

    /// Computes a sound AST Early Cutoff action key separating self-step inputs
    /// (always hashed by exact file bytes and exec bits) from upstream dependency interface inputs
    /// (hashed by `public_api_hash` when `enabled_languages` matches).
    /// Returns `Ok(None)` when no upstream-only AST-eligible interface files exist.
    pub fn compute_ast_action_key(
        &mut self,
        root: &Path,
        inputs: &ActionKeyInputs<'_>,
        enabled_languages: &[String],
    ) -> Result<Option<String>, PatchError> {
        let self_globset = build_globset(inputs.self_inputs)?;
        let upstream_globset = build_globset(inputs.upstream_inputs)?;
        if inputs.upstream_inputs.is_empty() {
            return Ok(None);
        }
        let allowed_langs = resolve_allowed_languages(enabled_languages);

        let mut hasher = init_action_hasher(Some(b"ast_v3\0"), inputs);
        let mut upstream_entries: Vec<(&Path, Vec<u8>)> = Vec::new();
        let mut has_ast_upstream = false;

        for (rel_path, meta) in &self.path_files {
            if inputs.self_inputs.is_empty() || self_globset.is_match(rel_path) {
                let exact_val = format!("{}:{:03o}", meta.sha256, meta.exec_mode);
                hash_len_bytes(&mut hasher, rel_path.as_os_str().as_encoded_bytes());
                hasher.update(b"=");
                hash_len_bytes(&mut hasher, exact_val.as_bytes());
            } else if upstream_globset.is_match(rel_path) {
                let fhash = match crate::ast::AstLanguage::from_path(rel_path) {
                    Some(lang) if allowed_langs.contains(&lang) => {
                        has_ast_upstream = true;
                        format!(
                            "{}:{:03o}",
                            cached_or_compute_ast_hash(&mut self.ast_cache, root, rel_path, lang)?,
                            meta.exec_mode
                        )
                    }
                    _ => format!("{}:{:03o}", meta.sha256, meta.exec_mode),
                };
                upstream_entries.push((rel_path.as_path(), fhash.into_bytes()));
            }
        }

        if !has_ast_upstream {
            return Ok(None);
        }

        for (path, target) in &self.path_symlinks {
            let mut val = b"symlink:".to_vec();
            val.extend_from_slice(target.as_encoded_bytes());
            if inputs.self_inputs.is_empty() || self_globset.is_match(path) {
                hash_len_bytes(&mut hasher, path.as_os_str().as_encoded_bytes());
                hasher.update(b"=");
                hash_len_bytes(&mut hasher, &val);
            } else if upstream_globset.is_match(path) {
                upstream_entries.push((path.as_path(), val));
            }
        }

        hasher.update(b"\0upstream\0");
        for (rel_path, fhash) in upstream_entries {
            hash_len_bytes(&mut hasher, rel_path.as_os_str().as_encoded_bytes());
            hasher.update(b"=");
            hash_len_bytes(&mut hasher, &fhash);
        }
        Ok(Some(format!(
            "ast_sha256:{}",
            hex::encode(hasher.finalize())
        )))
    }

    /// Incrementally refreshes only `rel_paths` in this index without re-scanning untouched files.
    /// Preserves `WorkspaceFileIndex::scan` pruning rules (depth-1 `.git`, `target`, `node_modules`)
    /// and invalidates `ast_cache` entries for refreshed paths.
    pub fn refresh_paths(
        &mut self,
        root: &Path,
        rel_paths: &[String],
    ) -> Result<(), std::io::Error> {
        let root_meta = std::fs::symlink_metadata(root)?;
        if !root_meta.file_type().is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotADirectory,
                format!("workspace root '{}' is not a directory", root.display()),
            ));
        }

        for raw in rel_paths {
            let clean_rel = normalize_refresh_rel_path(raw)?;
            if clean_rel.as_os_str().is_empty() {
                continue;
            }
            self.ast_cache.remove(&clean_rel);

            if is_pruned_workspace_rel_path(&clean_rel) {
                self.remove_exact_entry(&clean_rel);
                continue;
            }

            if has_blocked_ancestor(root, &clean_rel)? {
                self.remove_self_and_descendants(&clean_rel);
                continue;
            }

            let abs = root.join(&clean_rel);
            match std::fs::symlink_metadata(&abs) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let target = std::fs::read_link(&abs)?;
                    let key_str = clean_rel.to_string_lossy().to_string();
                    self.remove_self_and_descendants(&clean_rel);
                    self.symlinks
                        .insert(key_str, target.to_string_lossy().to_string());
                    self.path_symlinks
                        .insert(clean_rel, target.into_os_string());
                }
                Ok(meta) if meta.file_type().is_file() => {
                    let bytes = std::fs::read(&abs)?;
                    let digest = sha256_hex(&bytes);
                    let exec_mode = read_exec_bits(&meta);
                    let key_str = clean_rel.to_string_lossy().to_string();
                    self.remove_self_and_descendants(&clean_rel);
                    self.files.insert(key_str, digest.clone());
                    self.path_files.insert(
                        clean_rel,
                        IndexedFileMeta {
                            sha256: digest,
                            exec_mode,
                        },
                    );
                }
                Ok(meta) if meta.file_type().is_dir() => {
                    self.remove_exact_entry(&clean_rel);
                }
                Ok(_) => {
                    self.remove_self_and_descendants(&clean_rel);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.remove_self_and_descendants(&clean_rel);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn remove_exact_entry(&mut self, clean_rel: &Path) {
        self.ast_cache.remove(clean_rel);
        let key_str = clean_rel.to_string_lossy().to_string();
        self.files.remove(&key_str);
        self.symlinks.remove(&key_str);
        self.path_files.remove(clean_rel);
        self.path_symlinks.remove(clean_rel);
    }

    fn remove_self_and_descendants(&mut self, clean_rel: &Path) {
        let dead_files: Vec<PathBuf> = self
            .path_files
            .keys()
            .filter(|p| p.starts_with(clean_rel))
            .cloned()
            .collect();
        for p in dead_files {
            self.path_files.remove(&p);
            self.ast_cache.remove(&p);
            self.files.remove(&p.to_string_lossy().to_string());
        }
        let dead_symlinks: Vec<PathBuf> = self
            .path_symlinks
            .keys()
            .filter(|p| p.starts_with(clean_rel))
            .cloned()
            .collect();
        for p in dead_symlinks {
            self.path_symlinks.remove(&p);
            self.ast_cache.remove(&p);
            self.symlinks.remove(&p.to_string_lossy().to_string());
        }
    }
}

fn normalize_refresh_rel_path(raw: &str) -> Result<PathBuf, std::io::Error> {
    if raw.contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("NUL byte in relative path: {raw}"),
        ));
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            std::path::Component::Normal(seg) => clean.push(seg),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unsafe relative path in refresh_paths: {raw}"),
                ));
            }
        }
    }
    Ok(clean)
}

fn is_pruned_workspace_rel_path(clean_rel: &Path) -> bool {
    let mut comps = clean_rel.components();
    let Some(std::path::Component::Normal(first)) = comps.next() else {
        return false;
    };
    comps.next().is_some() && (first == ".git" || first == "target" || first == "node_modules")
}

fn has_blocked_ancestor(root: &Path, clean_rel: &Path) -> Result<bool, std::io::Error> {
    let Some(parent) = clean_rel.parent() else {
        return Ok(false);
    };
    let mut cur = root.to_path_buf();
    for comp in parent.components() {
        if let std::path::Component::Normal(seg) = comp {
            cur.push(seg);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_dir() => {}
                Ok(_) => return Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
                Err(e) => return Err(e),
            }
        }
    }
    Ok(false)
}

fn should_descend_workspace_entry(entry: &walkdir::DirEntry, extra_root_dir: Option<&str>) -> bool {
    if entry.depth() == 1 && entry.file_type().is_dir() {
        let name = entry.file_name();
        if name == ".git" || name == "target" || name == "node_modules" {
            return false;
        }
        if let Some(extra) = extra_root_dir
            && name == extra
        {
            return false;
        }
    }
    true
}

fn read_exec_bits(meta: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

/// Returns Unix file mode permission bits (e.g. `0o755`), or `0o644` on non-Unix hosts.
pub fn read_full_unix_mode(meta: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0o644
    }
}

fn hash_len_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn partition_scoped_entry<'a>(
    hasher: &mut Sha256,
    upstream_entries: &mut Vec<(&'a Path, Vec<u8>)>,
    inputs: &ActionKeyInputs<'_>,
    self_globset: &globset::GlobSet,
    upstream_globset: &globset::GlobSet,
    path: &'a Path,
    digest: &[u8],
) {
    if inputs.self_inputs.is_empty() || self_globset.is_match(path) {
        hash_len_bytes(hasher, path.as_os_str().as_encoded_bytes());
        hasher.update(b"=");
        hash_len_bytes(hasher, digest);
    } else if !inputs.upstream_inputs.is_empty() && upstream_globset.is_match(path) {
        upstream_entries.push((path, digest.to_vec()));
    }
}

fn cached_or_compute_ast_hash(
    ast_cache: &mut BTreeMap<PathBuf, String>,
    root: &Path,
    rel_path: &Path,
    lang: crate::ast::AstLanguage,
) -> Result<String, PatchError> {
    if let Some(cached) = ast_cache.get(rel_path) {
        return Ok(cached.clone());
    }
    let bytes = std::fs::read(root.join(rel_path))?;
    let src = String::from_utf8_lossy(&bytes);
    let computed = format!("ast:{}", crate::ast::public_api_hash(lang, &src));
    ast_cache.insert(rel_path.to_path_buf(), computed.clone());
    Ok(computed)
}

fn init_action_hasher(domain_tag: Option<&[u8]>, inputs: &ActionKeyInputs<'_>) -> Sha256 {
    let mut hasher = Sha256::new();
    if let Some(tag) = domain_tag {
        hasher.update(tag);
    }
    hash_len_bytes(&mut hasher, inputs.repo_id.as_bytes());
    hash_len_bytes(&mut hasher, inputs.step_id.as_bytes());
    hash_len_bytes(&mut hasher, inputs.workdir.as_bytes());
    if !inputs.commands.is_empty() {
        hasher.update([1]);
        hasher.update((inputs.commands.len() as u64).to_le_bytes());
        for subcmd in inputs.commands {
            hasher.update((subcmd.len() as u64).to_le_bytes());
            for arg in subcmd {
                hash_len_bytes(&mut hasher, arg.as_bytes());
            }
        }
    } else {
        hasher.update([0]);
        hasher.update((inputs.command.len() as u64).to_le_bytes());
        for arg in inputs.command {
            hash_len_bytes(&mut hasher, arg.as_bytes());
        }
    }
    hasher.update((inputs.outputs.len() as u64).to_le_bytes());
    for out in inputs.outputs {
        hash_len_bytes(&mut hasher, out.as_bytes());
    }
    hasher.update([0]);
    let sorted_env: BTreeMap<&str, Option<&str>> = inputs
        .env_vars
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_deref()))
        .collect();
    hasher.update((sorted_env.len() as u64).to_le_bytes());
    for (key, val) in sorted_env {
        hash_len_bytes(&mut hasher, key.as_bytes());
        match val {
            Some(v) => {
                hasher.update([1]);
                hash_len_bytes(&mut hasher, v.as_bytes());
            }
            None => hasher.update([0]),
        }
    }
    hasher.update([1]);
    let sorted_static: BTreeMap<&str, &str> = inputs
        .static_env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    hasher.update((sorted_static.len() as u64).to_le_bytes());
    for (key, val) in sorted_static {
        hash_len_bytes(&mut hasher, key.as_bytes());
        hash_len_bytes(&mut hasher, val.as_bytes());
    }
    hash_len_bytes(&mut hasher, inputs.distiller.as_bytes());
    hash_len_bytes(&mut hasher, inputs.isolation.as_bytes());
    hash_len_bytes(&mut hasher, inputs.runner_backend.as_bytes());
    if inputs.platform.is_empty() {
        hash_len_bytes(&mut hasher, default_action_platform().as_bytes());
    } else {
        hash_len_bytes(&mut hasher, inputs.platform.as_bytes());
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

/// Default capacity for the bounded process-global `base_commit` tree cache.
pub const DEFAULT_BASE_TREE_CACHE_CAPACITY: usize = 4;

/// Result returned by [`WorkspaceProvider::materialize_base`].
#[derive(Debug, Clone)]
pub struct MaterializedBaseTree {
    pub extracted_via_git: bool,
    pub base_index: Option<WorkspaceFileIndex>,
}

/// Strategy trait for materializing a workspace base tree before applying speculative diffs/deltas.
pub trait WorkspaceProvider: Send + Sync {
    fn materialize_base(
        &self,
        base_repo: &Path,
        base_commit: &str,
        dst: &Path,
    ) -> Result<MaterializedBaseTree, PatchError>;
}

/// Snapshot of [`CachedWorkspaceProvider`] hit/miss/eviction metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BaseTreeCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub cached_entries: usize,
}

#[derive(Debug)]
struct CachedBaseTree {
    _dir: TempDir,
    root: PathBuf,
    index: WorkspaceFileIndex,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BaseTreeCacheKey {
    canonical_repo: PathBuf,
    commit_oid: String,
}

#[derive(Debug)]
struct BaseTreeCache {
    capacity: usize,
    entries: HashMap<BaseTreeCacheKey, Arc<CachedBaseTree>>,
    lru_order: VecDeque<BaseTreeCacheKey>,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl BaseTreeCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashMap::new(),
            lru_order: VecDeque::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    fn touch_lru(&mut self, key: &BaseTreeCacheKey) {
        if let Some(pos) = self.lru_order.iter().position(|k| k == key) {
            self.lru_order.remove(pos);
        }
        self.lru_order.push_back(key.clone());
    }
}

/// Bounded LRU cache of extracted immutable `base_commit` trees and precomputed [`WorkspaceFileIndex`]es.
#[derive(Debug)]
pub struct CachedWorkspaceProvider {
    cache: Mutex<BaseTreeCache>,
}

impl CachedWorkspaceProvider {
    pub fn new(capacity: usize) -> Self {
        Self {
            cache: Mutex::new(BaseTreeCache::new(capacity)),
        }
    }

    pub fn stats(&self) -> BaseTreeCacheStats {
        let guard = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        BaseTreeCacheStats {
            hits: guard.hits,
            misses: guard.misses,
            evictions: guard.evictions,
            cached_entries: guard.entries.len(),
        }
    }

    fn capacity(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .capacity
    }

    fn record_miss(&self) {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.misses += 1;
    }

    fn get_cached(&self, key: &BaseTreeCacheKey) -> Option<Arc<CachedBaseTree>> {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = guard.entries.get(key).cloned()?;
        guard.touch_lru(key);
        guard.hits += 1;
        Some(entry)
    }

    fn insert_or_get(
        &self,
        key: BaseTreeCacheKey,
        entry: Arc<CachedBaseTree>,
    ) -> Arc<CachedBaseTree> {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = guard.entries.get(&key).cloned() {
            guard.touch_lru(&key);
            guard.hits += 1;
            return existing;
        }
        guard.misses += 1;
        while guard.entries.len() >= guard.capacity {
            let Some(evicted_key) = guard.lru_order.pop_front() else {
                break;
            };
            if guard.entries.remove(&evicted_key).is_some() {
                guard.evictions += 1;
            }
        }
        guard.lru_order.push_back(key.clone());
        guard.entries.insert(key, entry.clone());
        entry
    }
}

impl Default for CachedWorkspaceProvider {
    fn default() -> Self {
        Self::new(DEFAULT_BASE_TREE_CACHE_CAPACITY)
    }
}

impl WorkspaceProvider for CachedWorkspaceProvider {
    fn materialize_base(
        &self,
        base_repo: &Path,
        base_commit: &str,
        dst: &Path,
    ) -> Result<MaterializedBaseTree, PatchError> {
        if !base_commit.is_empty() {
            validate_base_commit(base_commit)?;
        }

        if !base_commit.is_empty()
            && is_git_repo(base_repo)
            && let Ok(commit_oid) = resolve_git_commit_oid(base_repo, base_commit)
            && let Ok(canonical_repo) = std::fs::canonicalize(base_repo)
        {
            let key = BaseTreeCacheKey {
                canonical_repo,
                commit_oid: commit_oid.clone(),
            };
            if let Some(cached) = self.get_cached(&key) {
                copy_tree_with_filter(&cached.root, dst, false)?;
                return Ok(MaterializedBaseTree {
                    extracted_via_git: true,
                    base_index: Some(cached.index.clone()),
                });
            }

            if self.capacity() == 0 {
                extract_git_commit(base_repo, &commit_oid, dst)?;
                self.record_miss();
                return Ok(MaterializedBaseTree {
                    extracted_via_git: true,
                    base_index: None,
                });
            }

            let cache_dir = TempDir::new()?;
            extract_git_commit(base_repo, &commit_oid, cache_dir.path())?;
            let index = WorkspaceFileIndex::scan(cache_dir.path())?;
            let entry = Arc::new(CachedBaseTree {
                root: cache_dir.path().to_path_buf(),
                _dir: cache_dir,
                index,
            });
            let cached = self.insert_or_get(key, entry);
            copy_tree_with_filter(&cached.root, dst, false)?;
            return Ok(MaterializedBaseTree {
                extracted_via_git: true,
                base_index: Some(cached.index.clone()),
            });
        }

        copy_tree(base_repo, dst)?;
        Ok(MaterializedBaseTree {
            extracted_via_git: false,
            base_index: None,
        })
    }
}

/// Returns the process-global bounded `base_commit` workspace provider.
pub fn global_workspace_provider() -> &'static CachedWorkspaceProvider {
    static PROVIDER: OnceLock<CachedWorkspaceProvider> = OnceLock::new();
    PROVIDER.get_or_init(CachedWorkspaceProvider::default)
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
        Self::materialize_with_provider(
            base_repo,
            base_commit,
            unified_diff,
            extra_files,
            apply_unified_diff,
            global_workspace_provider(),
        )
    }

    /// Materializes a virtual workspace using a custom [`WorkspaceProvider`].
    pub fn materialize_with_provider(
        base_repo: Option<&Path>,
        base_commit: &str,
        unified_diff: &str,
        extra_files: &[FileDelta],
        apply_unified_diff: bool,
        provider: &dyn WorkspaceProvider,
    ) -> Result<Self, PatchError> {
        if !base_commit.is_empty() {
            validate_base_commit(base_commit)?;
        }

        let dir = TempDir::new()?;
        let root = dir.path().to_path_buf();
        let mut touched_paths = Vec::new();
        let mut index_refresh_paths = Vec::new();
        let mut extra_file_preimages = BTreeMap::new();
        let mut extracted_git_base: Option<&Path> = None;
        let mut incremental_index: Option<WorkspaceFileIndex>;

        if let Some(base) = base_repo
            && base.exists()
        {
            let provided = provider.materialize_base(base, base_commit, &root)?;
            if provided.extracted_via_git {
                extracted_git_base = Some(base);
            }
            incremental_index = provided.base_index;
        } else {
            incremental_index = Some(WorkspaceFileIndex::default());
        }

        validate_workspace_symlinks(&root)?;

        let mut diff_parse_incomplete = false;
        if !unified_diff.trim().is_empty() {
            let diff_paths = extract_touched_paths_from_diff(unified_diff);
            if apply_unified_diff {
                if diff_paths.is_empty()
                    || diff_paths.iter().any(|p| {
                        p.contains('\u{FFFD}')
                            || crate::boundary::WorkspaceRelPath::parse(p).is_err()
                    })
                {
                    diff_parse_incomplete = true;
                }
                index_refresh_paths.extend(diff_paths.iter().cloned());
            }
            touched_paths.extend(diff_paths);

            if apply_unified_diff {
                if contains_git_binary_patch(unified_diff) {
                    return Err(PatchError::GitApplyFailed(
                        "GIT binary patches are not permitted; use extra_files instead".into(),
                    ));
                }
                let mut patch_tmp = tempfile::NamedTempFile::new()?;
                let mut patch_bytes = unified_diff.as_bytes().to_vec();
                if !unified_diff.ends_with('\n') {
                    patch_bytes.push(b'\n');
                }
                patch_tmp.write_all(&patch_bytes)?;
                patch_tmp.flush()?;
                let out = git_command(&root)
                    .arg("apply")
                    .arg("--whitespace=nowarn")
                    .arg(patch_tmp.path())
                    .output()?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                    return Err(PatchError::GitApplyFailed(stderr));
                }
            }
        }

        validate_workspace_symlinks(&root)?;

        let ws_cap_dir = cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority())?;
        let mut base_extra_preimages: HashMap<String, Option<Vec<u8>>> = HashMap::new();
        for delta in extra_files {
            let rel = validate_rel_workspace_path(&delta.path)?;
            ensure_no_symlink_in_path(&root, &rel, matches!(delta.op, FileDeltaOp::Upsert))?;
            let norm_key = rel.to_string_lossy().to_string();
            let orig_bytes = match base_extra_preimages.get(&norm_key) {
                Some(cached) => cached.clone(),
                None => {
                    let loaded = if let Ok(meta) = ws_cap_dir.symlink_metadata(&rel)
                        && meta.is_file()
                    {
                        Some(ws_cap_dir.read(&rel)?)
                    } else {
                        None
                    };
                    base_extra_preimages.insert(norm_key.clone(), loaded.clone());
                    loaded
                }
            };
            if let Some(bytes) = orig_bytes {
                extra_file_preimages
                    .entry(norm_key.clone())
                    .or_insert_with(|| bytes.clone());
                extra_file_preimages
                    .entry(delta.path.clone())
                    .or_insert(bytes);
            }
            touched_paths.push(norm_key.clone());
            index_refresh_paths.push(norm_key);
            match delta.op {
                FileDeltaOp::Upsert => {
                    write_confined_file(&ws_cap_dir, &rel, &delta.content, delta.mode)?;
                }
                FileDeltaOp::Delete => {
                    if let Ok(meta) = ws_cap_dir.symlink_metadata(&rel)
                        && !meta.file_type().is_dir()
                    {
                        ws_cap_dir.remove_file(&rel)?;
                    }
                }
            }
        }

        // Carry over untracked `.sumex/pipeline.ts` if present locally but not yet committed or supplied in deltas
        if let Some(base) = extracted_git_base
            && !touched_paths.iter().any(|p| is_pipeline_touched_path(p))
            && let Some(bytes) = read_confined_local_pipeline(base)?
        {
            let pipeline_rel = Path::new(".sumex/pipeline.ts");
            ensure_no_symlink_in_path(&root, pipeline_rel, true)?;
            if ws_cap_dir.symlink_metadata(pipeline_rel).is_err() {
                write_confined_file(&ws_cap_dir, pipeline_rel, &bytes, None)?;
                index_refresh_paths.push(".sumex/pipeline.ts".to_string());
            }
        }

        touched_paths.sort();
        touched_paths.dedup();
        let initial_index = match incremental_index.take() {
            Some(mut idx) if !diff_parse_incomplete => {
                if !index_refresh_paths.is_empty() {
                    index_refresh_paths.sort();
                    index_refresh_paths.dedup();
                    idx.refresh_paths(&root, &index_refresh_paths)?;
                }
                idx
            }
            _ => WorkspaceFileIndex::scan(&root)?,
        };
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
        WorkspaceFileIndex::scan(&self.root)?.compute_action_key(
            step_id,
            command,
            workdir,
            input_globs,
        )
    }

    /// Computes a deterministic exact action cache key separating self and upstream inputs.
    pub fn compute_scoped_action_key(
        &self,
        inputs: &ActionKeyInputs<'_>,
    ) -> Result<String, PatchError> {
        WorkspaceFileIndex::scan(&self.root)?.compute_scoped_action_key(inputs)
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

use sumex_diff::{
    parse_diff_git_paths, parse_diff_header_path, strip_p1_prefix, visit_diff_header_lines,
};

/// Returns `true` if `diff` contains a `GIT binary patch` header outside `@@ ... @@` hunk bodies.
pub fn contains_git_binary_patch(diff: &str) -> bool {
    let mut found = false;
    visit_diff_header_lines(diff, |line, _is_hunk| {
        if line == "GIT binary patch" {
            found = true;
            return std::ops::ControlFlow::Break(());
        }
        std::ops::ControlFlow::Continue(())
    });
    found
}

fn extract_touched_paths_from_diff(unified_diff: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut expect_plus_plus_plus = false;
    let mut pending_minus_path: Option<String> = None;
    let mut seen_any_hunk = false;

    visit_diff_header_lines(unified_diff, |line, is_hunk| {
        if is_hunk {
            expect_plus_plus_plus = false;
            pending_minus_path = None;
            seen_any_hunk = true;
            return std::ops::ControlFlow::Continue(());
        }

        if let Some(rest) = line.strip_prefix("diff --git ") {
            expect_plus_plus_plus = false;
            pending_minus_path = None;
            paths.extend(parse_diff_git_paths(rest));
        } else if let Some(rest) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            expect_plus_plus_plus = false;
            pending_minus_path = None;
            let p = parse_diff_header_path(rest);
            if !p.is_empty() {
                paths.push(p);
            }
        } else if let Some(rest) = line.strip_prefix("--- ") {
            expect_plus_plus_plus = true;
            let raw_path = parse_diff_header_path(rest);
            pending_minus_path = strip_p1_prefix(&raw_path).map(str::to_string);
        } else if let Some(rest) = line.strip_prefix("+++ ")
            && (expect_plus_plus_plus || !seen_any_hunk)
        {
            if expect_plus_plus_plus && let Some(old_p) = pending_minus_path.take() {
                paths.push(old_p);
            }
            expect_plus_plus_plus = false;
            let raw_path = parse_diff_header_path(rest);
            if let Some(p) = strip_p1_prefix(&raw_path) {
                paths.push(p.to_string());
            }
        }
        std::ops::ControlFlow::Continue(())
    });
    paths
}

fn build_globset(input_globs: &[String]) -> Result<globset::GlobSet, PatchError> {
    let mut builder = globset::GlobSetBuilder::new();
    for g in input_globs {
        builder.add(globset::Glob::new(g)?);
    }
    Ok(builder.build()?)
}

/// Compiled relative glob matcher for declared `step.outputs` patterns.
#[derive(Debug, Clone)]
pub struct OutputMatcher(globset::GlobSet);

impl OutputMatcher {
    /// Compiles and validates relative `step.outputs` globs (rejecting traversal or absolute paths).
    pub fn new(outputs: &[String]) -> Result<Self, PatchError> {
        build_output_globset(outputs).map(Self)
    }

    /// Returns `true` if `rel` matches any declared output pattern.
    pub fn is_match(&self, rel: &Path) -> bool {
        self.0.is_match(rel)
    }
}

/// Compiles and validates relative `step.outputs` glob patterns (rejecting traversal or absolute paths).
pub fn build_output_globset(outputs: &[String]) -> Result<globset::GlobSet, PatchError> {
    let mut builder = globset::GlobSetBuilder::new();
    for raw in outputs {
        let validated = match crate::boundary::ValidatedGlob::parse(raw) {
            Ok(glob) => glob,
            Err(crate::boundary::BoundaryError::InvalidGlob { .. }) => {
                builder.add(globset::Glob::new(raw)?);
                continue;
            }
            Err(_) => return Err(PatchError::UnsafePath(raw.clone())),
        };
        let normalized = validated
            .as_str()
            .strip_prefix("./")
            .unwrap_or(validated.as_str());
        builder.add(globset::Glob::new(normalized)?);
    }
    Ok(builder.build()?)
}

fn is_pipeline_touched_path(raw: &str) -> bool {
    crate::boundary::WorkspaceRelPath::parse(raw).is_ok_and(|p| {
        p.as_path()
            .to_string_lossy()
            .eq_ignore_ascii_case(".sumex/pipeline.ts")
    })
}

fn read_confined_local_pipeline(base: &Path) -> Result<Option<Vec<u8>>, PatchError> {
    let pipeline_rel = Path::new(".sumex/pipeline.ts");
    ensure_no_symlink_in_path(base, pipeline_rel, true)?;
    let base_cap_dir = cap_std::fs::Dir::open_ambient_dir(base, cap_std::ambient_authority())?;
    let meta = match base_cap_dir.symlink_metadata(pipeline_rel) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() {
        return Err(PatchError::UnsafePath(".sumex/pipeline.ts".into()));
    }
    let file = base_cap_dir.open(pipeline_rel)?.into_std();
    let bytes = read_bounded_file_bytes(file, MAX_LOCAL_PIPELINE_BYTES, ".sumex/pipeline.ts")?;
    Ok(Some(bytes))
}

fn read_bounded_file_bytes(
    mut file: std::fs::File,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, PatchError> {
    if file.metadata()?.len() > max_bytes {
        return Err(PatchError::SizeLimitExceeded(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(PatchError::SizeLimitExceeded(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    Ok(bytes)
}

/// Collects regular files matching declared `step.outputs` globs (including under `target/` and
/// `node_modules/` when explicitly matched) without following symlinks, enforcing default byte caps.
pub fn collect_declared_output_files(
    ws_root: &Path,
    outputs: &[String],
) -> Result<Vec<CollectedOutput>, PatchError> {
    collect_declared_output_files_with_limits(
        ws_root,
        outputs,
        DEFAULT_MAX_OUTPUT_FILE_BYTES,
        DEFAULT_MAX_TOTAL_OUTPUT_BYTES,
    )
}

/// Collects regular files matching declared `step.outputs` globs via `cap_std::fs::Dir`
/// without following symlinks, enforcing per-file and cumulative byte limits.
pub fn collect_declared_output_files_with_limits(
    ws_root: &Path,
    outputs: &[String],
    max_file_bytes: u64,
    max_total_bytes: u64,
) -> Result<Vec<CollectedOutput>, PatchError> {
    if outputs.is_empty() {
        return Ok(Vec::new());
    }
    let globset = build_output_globset(outputs)?;
    let ws_cap_dir = cap_std::fs::Dir::open_ambient_dir(ws_root, cap_std::ambient_authority())?;
    let mut collected = Vec::new();
    let mut total_bytes = 0u64;
    for entry_res in WalkDir::new(ws_root)
        .min_depth(1)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !(e.depth() == 1 && e.file_type().is_dir() && e.file_name() == ".git"))
    {
        let entry = entry_res.map_err(std::io::Error::from)?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(ws_root)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if !globset.is_match(rel) {
            continue;
        }
        let rel_str = rel
            .to_str()
            .ok_or_else(|| PatchError::UnsafePath(rel.to_string_lossy().to_string()))?;
        let clean = validate_rel_workspace_path(rel_str)?;
        ensure_no_symlink_in_path(ws_root, &clean, true)?;
        let cap_meta = ws_cap_dir.symlink_metadata(&clean)?;
        if !cap_meta.is_file() {
            return Err(PatchError::UnsafePath(clean.to_string_lossy().to_string()));
        }
        let std_file = ws_cap_dir.open(&clean)?.into_std();
        let meta = std_file.metadata()?;
        let clean_str = clean.to_string_lossy().to_string();
        let bytes = read_bounded_file_bytes(std_file, max_file_bytes, &clean_str)?;
        let next_total = total_bytes.saturating_add(bytes.len() as u64);
        if next_total > max_total_bytes {
            return Err(PatchError::SizeLimitExceeded(format!(
                "declared outputs exceed maximum total size ({max_total_bytes} bytes)"
            )));
        }
        total_bytes = next_total;
        let mode = read_full_unix_mode(&meta);
        collected.push(CollectedOutput {
            rel_path: clean_str,
            bytes,
            mode,
        });
    }
    collected.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(collected)
}

fn write_confined_file(
    ws_dir: &cap_std::fs::Dir,
    rel: &Path,
    bytes: &[u8],
    mode: Option<u32>,
) -> Result<(), PatchError> {
    if let Some(parent) = rel.parent()
        && !parent.as_os_str().is_empty()
    {
        ws_dir.create_dir_all(parent)?;
    }
    if let Ok(meta) = ws_dir.symlink_metadata(rel)
        && meta.is_file()
    {
        ws_dir.remove_file(rel)?;
    }
    let mut opts = cap_std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let mut file = ws_dir.open_with(rel, &opts)?;
    file.write_all(bytes)?;
    #[cfg(unix)]
    if let Some(raw_mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        file.into_std()
            .set_permissions(std::fs::Permissions::from_mode(raw_mode & 0o777))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// Writes a single declared output file into `ws_root`, rejecting path traversal or symlink escapes.
pub fn write_safe_output_file(
    ws_root: &Path,
    rel_path: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<(), PatchError> {
    let clean = validate_rel_workspace_path(rel_path)?;
    ensure_no_symlink_in_path(ws_root, &clean, true)?;
    let ws_cap_dir = cap_std::fs::Dir::open_ambient_dir(ws_root, cap_std::ambient_authority())?;
    write_confined_file(&ws_cap_dir, &clean, bytes, (mode != 0).then_some(mode))
}

/// Restores collected declared output files into `ws_root` safely.
pub fn write_declared_outputs(
    ws_root: &Path,
    outputs: &[CollectedOutput],
) -> Result<(), PatchError> {
    for output in outputs {
        write_safe_output_file(ws_root, &output.rel_path, &output.bytes, output.mode)?;
    }
    Ok(())
}

fn validate_rel_workspace_path(raw: &str) -> Result<PathBuf, PatchError> {
    crate::boundary::WorkspaceRelPath::parse(raw)
        .map(crate::boundary::WorkspaceRelPath::into_path_buf)
        .map_err(|_| PatchError::UnsafePath(raw.to_string()))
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

const MAX_SYMLINK_HOPS: usize = 40;

enum SymlinkPathStep {
    Parent,
    Normal(OsString),
    Unsafe,
}

fn push_symlink_target_steps(target: &Path, pending: &mut VecDeque<SymlinkPathStep>) {
    let mut steps = Vec::new();
    for comp in target.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => steps.push(SymlinkPathStep::Parent),
            std::path::Component::Normal(seg) => {
                steps.push(SymlinkPathStep::Normal(seg.to_os_string()))
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                steps.push(SymlinkPathStep::Unsafe);
            }
        }
    }
    for step in steps.into_iter().rev() {
        pending.push_front(step);
    }
}

fn verify_symlink_contained(root: &Path, link_rel: &Path) -> Result<(), PatchError> {
    let err = || PatchError::UnsafePath(link_rel.to_string_lossy().to_string());
    let raw_target = std::fs::read_link(root.join(link_rel))?;
    let mut cur_comps: Vec<OsString> = link_rel
        .parent()
        .into_iter()
        .flat_map(|p| p.components())
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    let mut pending = VecDeque::new();
    push_symlink_target_steps(&raw_target, &mut pending);
    let mut hops_rem = MAX_SYMLINK_HOPS;
    while let Some(step) = pending.pop_front() {
        match step {
            SymlinkPathStep::Unsafe => return Err(err()),
            SymlinkPathStep::Parent => {
                if cur_comps.pop().is_none() {
                    return Err(err());
                }
            }
            SymlinkPathStep::Normal(seg) => {
                cur_comps.push(seg);
                let mut candidate = root.to_path_buf();
                for c in &cur_comps {
                    candidate.push(c);
                }
                if let Ok(meta) = std::fs::symlink_metadata(&candidate)
                    && meta.file_type().is_symlink()
                {
                    hops_rem = hops_rem.checked_sub(1).ok_or_else(err)?;
                    let nested_target = std::fs::read_link(&candidate)?;
                    cur_comps.pop();
                    push_symlink_target_steps(&nested_target, &mut pending);
                }
            }
        }
    }
    Ok(())
}

fn validate_workspace_symlinks(root: &Path) -> Result<(), PatchError> {
    ensure_no_symlink_in_path(root, Path::new(".sumex/pipeline.ts"), true)?;
    for entry_res in WalkDir::new(root).min_depth(1).follow_links(false) {
        let entry = entry_res.map_err(std::io::Error::from)?;
        if !entry.file_type().is_symlink() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(root)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        verify_symlink_contained(root, rel)?;
    }
    Ok(())
}

fn validate_base_commit(commit: &str) -> Result<(), PatchError> {
    crate::boundary::SafeGitRev::parse(commit)
        .map(|_| ())
        .map_err(|_| PatchError::UnsafePath(format!("unsafe base_commit: {commit}")))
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

fn scrub_git_env(cmd: &mut Command, env_keys: impl IntoIterator<Item = OsString>) {
    for var in [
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
    ] {
        cmd.env_remove(var);
    }
    for key in env_keys {
        if let Some(s) = key.to_str()
            && (s.starts_with("GIT_CONFIG_KEY_") || s.starts_with("GIT_CONFIG_VALUE_"))
        {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_TERMINAL_PROMPT", "0");
}

fn git_command(cwd: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd);
    scrub_git_env(&mut cmd, std::env::vars_os().map(|(k, _)| k));
    cmd
}

fn resolve_git_commit_oid(repo: &Path, commit: &str) -> Result<String, PatchError> {
    validate_base_commit(commit)?;
    let commit_spec = format!("{commit}^{{commit}}");
    let rev_out = git_command(repo)
        .args(["rev-parse", "--verify", "--end-of-options", &commit_spec])
        .output()?;
    Ok(parse_verified_tree_oid(&rev_out)?.to_ascii_lowercase())
}

fn extract_git_commit(repo: &Path, commit: &str, dst: &Path) -> Result<(), PatchError> {
    validate_base_commit(commit)?;
    let tree_spec = format!("{commit}^{{tree}}");
    let rev_out = git_command(repo)
        .args(["rev-parse", "--verify", "--end-of-options", &tree_spec])
        .output()?;
    let tree_oid = parse_verified_tree_oid(&rev_out)?;

    let git_child = git_command(repo)
        .args(["archive", "--format=tar", &tree_oid, "--"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    run_streaming_tar_pipeline(git_child, Path::new("tar"), dst)
}

fn tar_extract_args() -> &'static [&'static str] {
    &["-xf", "-", "--no-same-owner", "--no-same-permissions"]
}

fn read_bounded_stream(mut reader: impl Read, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    let cap = max_bytes as usize;
    let mut tail = Vec::new();
    let mut chunk = [0u8; 8192];
    while let n @ 1.. = reader.read(&mut chunk)? {
        let slice = chunk.get(..n).unwrap_or(&[]);
        if slice.len() >= cap {
            tail.clear();
            let start = slice.len() - cap;
            tail.extend_from_slice(slice.get(start..).unwrap_or(&[]));
        } else {
            let overflow = tail.len().saturating_add(slice.len()).saturating_sub(cap);
            tail.drain(..overflow);
            tail.extend_from_slice(slice);
        }
    }
    Ok(tail)
}

fn run_streaming_tar_pipeline(
    mut producer: std::process::Child,
    tar_program: &Path,
    dst: &Path,
) -> Result<(), PatchError> {
    let stdout = producer
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("missing git archive stdout pipe"))?;
    let stderr = producer
        .stderr
        .take()
        .ok_or_else(|| std::io::Error::other("missing git archive stderr pipe"))?;
    let stderr_thread =
        std::thread::spawn(move || read_bounded_stream(stderr, MAX_CAPTURED_STDERR_BYTES));
    let mut tar_child = match Command::new(tar_program)
        .args(tar_extract_args())
        .current_dir(dst)
        .stdin(stdout)
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            let _ = producer.kill();
            let _ = producer.wait();
            let _ = stderr_thread.join();
            return Err(e.into());
        }
    };
    let tar_stderr_thread = tar_child
        .stderr
        .take()
        .map(|err| std::thread::spawn(move || read_bounded_stream(err, MAX_CAPTURED_STDERR_BYTES)));
    let tar_status = tar_child.wait()?;
    let producer_status = producer.wait()?;
    let stderr_bytes = stderr_thread
        .join()
        .map_err(|_| std::io::Error::other("stderr reader thread panicked"))??;
    let tar_stderr_bytes = match tar_stderr_thread {
        Some(handle) => handle
            .join()
            .map_err(|_| std::io::Error::other("tar stderr reader thread panicked"))??,
        None => Vec::new(),
    };
    if !producer_status.success() {
        return Err(
            std::io::Error::other(String::from_utf8_lossy(&stderr_bytes).to_string()).into(),
        );
    }
    if !tar_status.success() {
        let tar_msg = String::from_utf8_lossy(&tar_stderr_bytes);
        let trimmed = tar_msg.trim();
        let msg = if trimmed.is_empty() {
            "tar extract failed".to_string()
        } else {
            format!("tar extract failed: {trimmed}")
        };
        return Err(std::io::Error::other(msg).into());
    }
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    copy_tree_with_filter(src, dst, true)
}

fn copy_tree_with_filter(src: &Path, dst: &Path, filter_noise: bool) -> Result<(), std::io::Error> {
    for entry_res in WalkDir::new(src)
        .min_depth(1)
        .into_iter()
        .filter_entry(|e| !filter_noise || should_descend_workspace_entry(e, Some(".sumex-data")))
    {
        let entry = entry_res.map_err(std::io::Error::from)?;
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
                idx.files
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
                idx.files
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
            let producer = Command::new("printf")
                .arg("payload")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let err = run_streaming_tar_pipeline(producer, &fake_tar, bin_dir.path()).unwrap_err();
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
}
