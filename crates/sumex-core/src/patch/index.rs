// SPDX-License-Identifier: Apache-2.0

use super::PatchError;
use super::outputs::build_globset;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use walkdir::WalkDir;

const STREAM_HASH_BUF_BYTES: usize = 65_536;

struct Sha256Writer(Sha256);

impl std::io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn sha256_file_streaming(path: &Path) -> std::io::Result<String> {
    let file = std::fs::File::open(path)?;
    let mut reader = std::io::BufReader::with_capacity(STREAM_HASH_BUF_BYTES, file);
    let mut writer = Sha256Writer(Sha256::new());
    std::io::copy(&mut reader, &mut writer)?;
    Ok(hex::encode(writer.0.finalize()))
}

/// Returns the canonical host platform identifier (`<os>/<arch>`) used in CAS action keys.
pub fn default_action_platform() -> String {
    format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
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
    pub services: &'a [crate::dag::ServiceSpec],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct IndexedFileMeta {
    sha256: String,
    exec_mode: u32,
}
/// Pre-scanned SHA-256 index of workspace regular files and relative symlinks for fast action/AST key computation.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceFileIndex {
    pub(super) files: Arc<BTreeMap<String, String>>,
    symlinks: Arc<BTreeMap<String, String>>,
    path_files: Arc<BTreeMap<PathBuf, IndexedFileMeta>>,
    path_symlinks: Arc<BTreeMap<PathBuf, OsString>>,
    ast_cache: BTreeMap<PathBuf, String>,
}

fn ignore_vanished_io_err<T>(res: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match res {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

impl WorkspaceFileIndex {
    /// Walks `root` once (pruning root `.git`, `.sumex-data`, `target`, and `node_modules`
    /// directories plus nested build `target` and `package.json`-scoped `node_modules`
    /// directories) and indexes regular files (streaming SHA-256) and symlinks.
    pub fn scan(root: &Path) -> Result<Self, std::io::Error> {
        let _ = std::fs::metadata(root)?;
        let mut files = BTreeMap::new();
        let mut symlinks = BTreeMap::new();
        let mut path_files = BTreeMap::new();
        let mut path_symlinks = BTreeMap::new();
        for entry_res in WalkDir::new(root)
            .into_iter()
            .filter_entry(should_descend_workspace_entry)
        {
            let Some(entry) = ignore_vanished_io_err(
                entry_res.map_err(|e| walkdir_io_err_with_rel_path(e, root)),
            )?
            else {
                continue;
            };
            let Ok(rel) = entry.path().strip_prefix(root) else {
                continue;
            };
            if rel.as_os_str().is_empty() {
                continue;
            }
            if entry.file_type().is_symlink() {
                let Some(target) = ignore_vanished_io_err(
                    std::fs::read_link(entry.path()).map_err(|e| io_err_with_rel_path(e, rel)),
                )?
                else {
                    continue;
                };
                symlinks.insert(
                    rel.to_string_lossy().to_string(),
                    target.to_string_lossy().to_string(),
                );
                path_symlinks.insert(rel.to_path_buf(), target.into_os_string());
            } else if entry.file_type().is_file() {
                let Some(meta) = ignore_vanished_io_err(
                    std::fs::symlink_metadata(entry.path())
                        .map_err(|e| io_err_with_rel_path(e, rel)),
                )?
                else {
                    continue;
                };
                let Some(digest) = ignore_vanished_io_err(
                    sha256_file_streaming(entry.path()).map_err(|e| io_err_with_rel_path(e, rel)),
                )?
                else {
                    continue;
                };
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
            files: Arc::new(files),
            symlinks: Arc::new(symlinks),
            path_files: Arc::new(path_files),
            path_symlinks: Arc::new(path_symlinks),
            ast_cache: BTreeMap::new(),
        })
    }

    /// Returns the indexed mapping of relative file paths to SHA-256 hex digests.
    pub fn files(&self) -> &BTreeMap<String, String> {
        &self.files
    }

    /// Returns a cheap `Arc` clone of the indexed relative file hash map.
    pub fn files_arc(&self) -> Arc<BTreeMap<String, String>> {
        Arc::clone(&self.files)
    }

    /// Returns the indexed mapping of relative symlink paths to their raw link targets.
    pub fn symlinks(&self) -> &BTreeMap<String, String> {
        &self.symlinks
    }

    /// Returns a cheap `Arc` clone of the indexed relative symlink map.
    pub fn symlinks_arc(&self) -> Arc<BTreeMap<String, String>> {
        Arc::clone(&self.symlinks)
    }

    /// Computes a canonical SHA-256 digest of the indexed tree (including executable bits and raw OS paths).
    pub fn tree_hash(&self) -> String {
        let mut hasher = Sha256::new();
        for (p, meta) in self.path_files.iter() {
            hash_len_bytes(&mut hasher, p.as_os_str().as_encoded_bytes());
            hasher.update(b":");
            hasher.update(meta.sha256.as_bytes());
            hasher.update(meta.exec_mode.to_le_bytes());
            hasher.update(b"\n");
        }
        for (p, target) in self.path_symlinks.iter() {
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
            services: &[],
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
        for (path, meta) in self.path_files.iter() {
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
        for (path, target) in self.path_symlinks.iter() {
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

        for (rel_path, meta) in self.path_files.iter() {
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

        for (path, target) in self.path_symlinks.iter() {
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
    /// Preserves `WorkspaceFileIndex::scan` pruning rules (root `.git`, `target`, `node_modules`
    /// plus nested build `target` directories) and invalidates `ast_cache` entries for refreshed paths.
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

            if is_pruned_workspace_rel_path(root, &clean_rel) {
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
                    Arc::make_mut(&mut self.symlinks)
                        .insert(key_str, target.to_string_lossy().to_string());
                    Arc::make_mut(&mut self.path_symlinks)
                        .insert(clean_rel, target.into_os_string());
                }
                Ok(meta) if meta.file_type().is_file() => {
                    let digest = sha256_file_streaming(&abs)?;
                    let exec_mode = read_exec_bits(&meta);
                    let key_str = clean_rel.to_string_lossy().to_string();
                    self.remove_self_and_descendants(&clean_rel);
                    Arc::make_mut(&mut self.files).insert(key_str, digest.clone());
                    Arc::make_mut(&mut self.path_files).insert(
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
        Arc::make_mut(&mut self.files).remove(&key_str);
        Arc::make_mut(&mut self.symlinks).remove(&key_str);
        Arc::make_mut(&mut self.path_files).remove(clean_rel);
        Arc::make_mut(&mut self.path_symlinks).remove(clean_rel);
    }

    fn remove_self_and_descendants(&mut self, clean_rel: &Path) {
        let dead_files: Vec<PathBuf> = self
            .path_files
            .keys()
            .filter(|p| p.starts_with(clean_rel))
            .cloned()
            .collect();
        for p in dead_files {
            Arc::make_mut(&mut self.path_files).remove(&p);
            self.ast_cache.remove(&p);
            Arc::make_mut(&mut self.files).remove(&p.to_string_lossy().to_string());
        }
        let dead_symlinks: Vec<PathBuf> = self
            .path_symlinks
            .keys()
            .filter(|p| p.starts_with(clean_rel))
            .cloned()
            .collect();
        for p in dead_symlinks {
            Arc::make_mut(&mut self.path_symlinks).remove(&p);
            self.ast_cache.remove(&p);
            Arc::make_mut(&mut self.symlinks).remove(&p.to_string_lossy().to_string());
        }
    }
}

pub(super) fn normalize_refresh_rel_path(raw: &str) -> Result<PathBuf, std::io::Error> {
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

pub(super) fn io_err_with_rel_path(err: std::io::Error, rel: &Path) -> std::io::Error {
    std::io::Error::new(err.kind(), format!("{}: {err}", rel.display()))
}

pub(super) fn walkdir_io_err_with_rel_path(err: walkdir::Error, root: &Path) -> std::io::Error {
    if let Some(rel) = err
        .path()
        .and_then(|p| p.strip_prefix(root).ok())
        .filter(|p| !p.as_os_str().is_empty())
        && let Some(inner) = err.io_error()
    {
        return std::io::Error::new(inner.kind(), format!("{}: {inner}", rel.display()));
    }
    std::io::Error::from(err)
}

pub(super) fn is_nested_build_target_dir(dir_path: &Path) -> bool {
    if let Some(parent) = dir_path.parent()
        && (parent.join("Cargo.toml").is_file() || parent.join("pom.xml").is_file())
    {
        return true;
    }
    dir_path.join("CACHEDIR.TAG").is_file()
}

pub(super) fn is_nested_node_modules_dir(dir_path: &Path) -> bool {
    dir_path.parent().is_some_and(|parent| {
        std::fs::symlink_metadata(parent.join("package.json"))
            .is_ok_and(|meta| meta.file_type().is_file())
    })
}

pub(super) fn is_pruned_workspace_dir_name(
    depth: usize,
    name: &std::ffi::OsStr,
    dir_path: &Path,
) -> bool {
    if depth == 0 {
        return false;
    }
    if depth == 1 {
        return name == ".git"
            || name == ".sumex-data"
            || name == "target"
            || name == "node_modules";
    }
    (name == "target" && is_nested_build_target_dir(dir_path))
        || (name == "node_modules" && is_nested_node_modules_dir(dir_path))
}

pub(super) fn is_pruned_workspace_rel_path(root: &Path, clean_rel: &Path) -> bool {
    let mut comps = clean_rel.components().peekable();
    let mut cur = root.to_path_buf();
    let mut depth = 0usize;
    while let Some(comp) = comps.next() {
        let std::path::Component::Normal(seg) = comp else {
            return false;
        };
        if comps.peek().is_none() {
            return false;
        }
        depth += 1;
        cur.push(seg);
        if is_pruned_workspace_dir_name(depth, seg, &cur) {
            return true;
        }
    }
    false
}

pub(super) fn has_blocked_ancestor(root: &Path, clean_rel: &Path) -> Result<bool, std::io::Error> {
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

pub(super) fn should_descend_workspace_entry(entry: &walkdir::DirEntry) -> bool {
    !(entry.file_type().is_dir()
        && is_pruned_workspace_dir_name(entry.depth(), entry.file_name(), entry.path()))
}

pub(super) fn read_exec_bits(meta: &std::fs::Metadata) -> u32 {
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

pub(super) fn hash_len_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

pub(super) fn partition_scoped_entry<'a>(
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

pub(super) fn cached_or_compute_ast_hash(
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

pub(super) fn init_action_hasher(
    domain_tag: Option<&[u8]>,
    inputs: &ActionKeyInputs<'_>,
) -> Sha256 {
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
    if !inputs.services.is_empty() {
        hash_services(&mut hasher, inputs.services);
    }
    hasher
}

fn hash_opt_str(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.update([1]);
            hash_len_bytes(hasher, v.as_bytes());
        }
        None => hasher.update([0]),
    }
}

fn hash_services(hasher: &mut Sha256, services: &[crate::dag::ServiceSpec]) {
    hasher.update([0x53]);
    hasher.update((services.len() as u64).to_le_bytes());
    for svc in services {
        hash_len_bytes(hasher, svc.name.as_bytes());
        hash_len_bytes(hasher, svc.kind.as_str().as_bytes());
        hasher.update((svc.command.len() as u64).to_le_bytes());
        for arg in &svc.command {
            hash_len_bytes(hasher, arg.as_bytes());
        }
        hash_opt_str(hasher, svc.config_path.as_deref());
        hash_opt_str(hasher, svc.snapshot_dir.as_deref());
        hash_opt_str(hasher, svc.readiness_path.as_deref());
        hasher.update(svc.startup_timeout_ms.to_le_bytes());
        hasher.update((svc.env.len() as u64).to_le_bytes());
        for (k, v) in &svc.env {
            hash_len_bytes(hasher, k.as_bytes());
            hash_len_bytes(hasher, v.as_bytes());
        }
        hasher.update([u8::from(svc.session_isolation)]);
        hasher.update([u8::from(svc.verify_requests)]);
        match &svc.branch_hook {
            None => hasher.update([0]),
            Some(crate::dag::ServiceBranchHook::Neon {
                project_id,
                parent_branch_id,
                api_base_url,
            }) => {
                hasher.update([1]);
                hash_len_bytes(hasher, project_id.as_bytes());
                hash_opt_str(hasher, parent_branch_id.as_deref());
                hash_len_bytes(hasher, api_base_url.as_bytes());
            }
            Some(crate::dag::ServiceBranchHook::K8sVolumeSnapshot {
                snapshot_class,
                source_snapshot,
                namespace,
                storage_size,
            }) => {
                hasher.update([2]);
                hash_len_bytes(hasher, snapshot_class.as_bytes());
                hash_len_bytes(hasher, source_snapshot.as_bytes());
                hash_opt_str(hasher, namespace.as_deref());
                hash_len_bytes(hasher, storage_size.as_bytes());
            }
        }
    }
}

pub(super) fn resolve_allowed_languages(
    enabled_languages: &[String],
) -> Vec<crate::ast::AstLanguage> {
    if enabled_languages.is_empty() {
        crate::ast::AstLanguage::all().to_vec()
    } else {
        enabled_languages
            .iter()
            .flat_map(|n| crate::ast::AstLanguage::enabled_for(n).iter().copied())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn issue_361_scan_tolerates_vanished_entries_and_errors_on_missing_root() {
        assert_eq!(ignore_vanished_io_err(Ok(7usize)).unwrap(), Some(7));
        assert_eq!(
            ignore_vanished_io_err::<usize>(Err(std::io::Error::from(
                std::io::ErrorKind::NotFound
            )))
            .unwrap(),
            None
        );
        assert_eq!(
            ignore_vanished_io_err::<usize>(Err(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied
            )))
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::PermissionDenied
        );

        let dir = tempfile::tempdir().unwrap();
        let missing_root = dir.path().join("missing-root");
        assert_eq!(
            WorkspaceFileIndex::scan(&missing_root).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );

        let root = dir.path().join("ws");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("keep.txt"), "stable\n").unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let root_bg = root.clone();
        let churn = std::thread::spawn(move || {
            let mut seq = 0u64;
            while !stop_bg.load(Ordering::Relaxed) {
                let p = root_bg.join(format!("ephemeral-{}.tmp", seq % 8));
                let _ = std::fs::write(&p, b"transient");
                let _ = std::fs::remove_file(&p);
                seq = seq.wrapping_add(1);
            }
        });

        for _ in 0..200 {
            let idx = WorkspaceFileIndex::scan(&root).unwrap();
            assert!(idx.files().contains_key("keep.txt"));
        }
        stop.store(true, Ordering::Relaxed);
        churn.join().unwrap();
    }
}
