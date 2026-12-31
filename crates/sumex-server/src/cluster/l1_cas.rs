// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};
use sumex_core::{Sha256Digest, WorkspaceRelPath};
use sumex_runner::RunnerError;
use tonic::Status;
use tracing::warn;
use ulid::Ulid;
use walkdir::WalkDir;

const L1_LRU_TOUCH_INTERVAL: Duration = Duration::from_secs(60);

/// Summary returned by [`L1CasStore::evict_lru_to_quota`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct L1CasGcReport {
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub bytes_reclaimed: u64,
    pub entries_removed: u64,
}

fn is_canonical_object_name(name: &str) -> bool {
    !name.contains('.')
}

pub(super) fn cacheable_variant_mode(sanitized_mode: u32, read_only_lowerdir: bool) -> Option<u32> {
    match sanitized_mode {
        0o555 | 0o644 | 0o755 if read_only_lowerdir => Some(sanitized_mode),
        _ => None,
    }
}

pub(super) fn copy_or_reflink_file_with(
    src: &Path,
    dst: &Path,
    try_reflink: impl FnOnce(&std::fs::File, &std::fs::File) -> bool,
) -> std::io::Result<bool> {
    let mut src_file = std::fs::File::open(src)?;
    let mut dst_file = std::fs::File::create(dst)?;
    if try_reflink(&src_file, &dst_file) {
        return Ok(true);
    }
    std::io::copy(&mut src_file, &mut dst_file)?;
    Ok(false)
}

pub(super) fn copy_or_reflink_file(src: &Path, dst: &Path) -> std::io::Result<bool> {
    copy_or_reflink_file_with(src, dst, |s, d| {
        sumex_runner::try_reflink_files(s, d).is_ok()
    })
}

pub(super) fn publish_temp_object_with<FLink, FRename, FExists, FRemove>(
    publish_lock: &std::sync::Mutex<()>,
    hex: &str,
    mut hard_link: FLink,
    mut rename: FRename,
    mut exists: FExists,
    mut remove_tmp: FRemove,
) -> Result<bool, RunnerError>
where
    FLink: FnMut() -> std::io::Result<()>,
    FRename: FnMut() -> std::io::Result<()>,
    FExists: FnMut() -> bool,
    FRemove: FnMut(),
{
    match hard_link() {
        Ok(()) => {
            remove_tmp();
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            remove_tmp();
            Ok(false)
        }
        Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
            let _publish_guard = publish_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let existed = exists();
            if rename().is_err() && !exists() {
                remove_tmp();
                return Err(RunnerError::Remote(format!(
                    "failed persisting L1 CAS blob {hex}"
                )));
            }
            remove_tmp();
            Ok(!existed)
        }
        Err(err) => {
            remove_tmp();
            if !exists() {
                return Err(RunnerError::Remote(format!(
                    "failed persisting L1 CAS blob {hex}: {err}"
                )));
            }
            Ok(false)
        }
    }
}

pub(super) fn touch_path_mtime(path: &Path, now: SystemTime, min_age: Duration) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let is_stale = now.duration_since(modified).is_ok_and(|age| age >= min_age);
    if !is_stale {
        return false;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    file.set_modified(now).is_ok()
}

pub(super) const SYMLINK_UNIX_MODE: u32 = 0o120000;

/// Validates and normalizes a workspace-relative path, rejecting traversal or absolute paths.
pub fn sanitize_rel_path(raw: &str) -> Result<PathBuf, RunnerError> {
    WorkspaceRelPath::parse(raw)
        .map(WorkspaceRelPath::into_path_buf)
        .map_err(|e| RunnerError::Remote(e.to_string()))
}

/// Validates that a symlink's target is non-empty, relative, and lexically confined within `workspace_root`.
pub fn sanitize_symlink_target(
    link_rel_path: &Path,
    raw_target: &str,
) -> Result<PathBuf, RunnerError> {
    if raw_target.is_empty() || raw_target.contains('\0') {
        return Err(RunnerError::Remote(format!(
            "invalid symlink target '{raw_target}' for '{}'",
            link_rel_path.display()
        )));
    }
    let mut depth: usize = link_rel_path
        .parent()
        .map(|p| {
            p.components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count()
        })
        .unwrap_or(0);
    for comp in Path::new(raw_target).components() {
        match comp {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => {
                let Some(next) = depth.checked_sub(1) else {
                    return Err(RunnerError::Remote(format!(
                        "symlink target '{raw_target}' for '{}' escapes workspace root",
                        link_rel_path.display()
                    )));
                };
                depth = next;
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(RunnerError::Remote(format!(
                    "absolute symlink target '{raw_target}' not permitted for '{}'",
                    link_rel_path.display()
                )));
            }
        }
    }
    Ok(PathBuf::from(raw_target))
}

pub(super) const MAX_SYMLINK_HOPS: usize = 40;

/// Validates the manifest-level symlink graph across all relative symlinks before materialization,
/// following chained symlink hops up to `MAX_SYMLINK_HOPS` (40) and rejecting cycles or any chain
/// whose resolved depth drops below workspace root `0`.
pub fn validate_workspace_symlink_graph(
    symlinks: &HashMap<PathBuf, PathBuf>,
) -> Result<(), RunnerError> {
    for link_rel in symlinks.keys() {
        let Some(initial_target) = symlinks.get(link_rel) else {
            continue;
        };
        let mut cur: Vec<std::ffi::OsString> = link_rel
            .parent()
            .map(|p| {
                p.components()
                    .filter_map(|c| match c {
                        Component::Normal(seg) => Some(seg.to_os_string()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut pending: VecDeque<Component<'_>> = initial_target.components().collect();
        let mut hops = 1usize;

        while let Some(comp) = pending.pop_front() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if cur.pop().is_none() {
                        return Err(RunnerError::Remote(format!(
                            "chained symlink '{}' escapes workspace root",
                            link_rel.display()
                        )));
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(RunnerError::Remote(format!(
                        "symlink '{}' resolves to absolute path",
                        link_rel.display()
                    )));
                }
                Component::Normal(seg) => {
                    cur.push(seg.to_os_string());
                    let cur_path: PathBuf = cur.iter().collect();
                    if let Some(next_target) = symlinks.get(&cur_path) {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(RunnerError::Remote(format!(
                                "symlink loop or excessive chain depth (> {MAX_SYMLINK_HOPS}) resolving '{}'",
                                link_rel.display()
                            )));
                        }
                        cur.pop();
                        for c in next_target.components().rev() {
                            pending.push_front(c);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub(super) fn ensure_no_symlink_ancestors(ws_root: &Path, rel: &Path) -> Result<(), RunnerError> {
    let mut cur = ws_root.to_path_buf();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            if let Component::Normal(seg) = comp {
                cur.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    return Err(RunnerError::Remote(format!(
                        "refusing to traverse symlink parent component '{}'",
                        cur.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

pub(super) fn strip_sha256_prefix(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

/// RAII guard pinning L1 CAS digests against concurrent LRU eviction.
pub struct L1DigestPinGuard {
    pinned: std::sync::Arc<std::sync::Mutex<HashMap<String, usize>>>,
    digests: Vec<String>,
}

impl Drop for L1DigestPinGuard {
    fn drop(&mut self) {
        let mut guard = self
            .pinned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for hex in &self.digests {
            if let Some(count) = guard.get_mut(hex) {
                if *count <= 1 {
                    guard.remove(hex);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

/// Worker-local content-addressable store avoiding repeated transfers across incremental runs.
pub struct L1CasStore {
    pub(super) root_dir: PathBuf,
    pub(super) objects_dir: PathBuf,
    pub(super) objects_cap_dir: cap_std::fs::Dir,
    pub(super) blob_count: AtomicU64,
    max_bytes: u64,
    publish_lock: std::sync::Mutex<()>,
    pinned_digests: std::sync::Arc<std::sync::Mutex<HashMap<String, usize>>>,
}

impl L1CasStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root_dir = root.as_ref().to_path_buf();
        let objects_dir = root_dir.join("l1-cas").join("objects");
        std::fs::create_dir_all(&objects_dir)?;
        let objects_cap_dir =
            cap_std::fs::Dir::open_ambient_dir(&objects_dir, cap_std::ambient_authority())
                .with_context(|| format!("open L1 CAS objects dir {}", objects_dir.display()))?;
        let count = WalkDir::new(&objects_dir)
            .into_iter()
            .flatten()
            .filter(|e| {
                e.file_type().is_file()
                    && e.file_name().to_str().is_some_and(is_canonical_object_name)
            })
            .count() as u64;
        Ok(Self {
            root_dir,
            objects_dir,
            objects_cap_dir,
            blob_count: AtomicU64::new(count),
            max_bytes: 0,
            publish_lock: std::sync::Mutex::new(()),
            pinned_digests: std::sync::Arc::new(std::sync::Mutex::new(HashMap::new())),
        })
    }

    /// Pins `digests` in-memory so concurrent `evict_lru_to_quota` sweeps cannot delete them
    /// while a step workspace is fetching or materializing them.
    pub fn pin_digests(&self, digests: &[String]) -> L1DigestPinGuard {
        let mut guard = self
            .pinned_digests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for hex in digests {
            let norm = strip_sha256_prefix(hex).to_ascii_lowercase();
            *guard.entry(norm).or_insert(0) += 1;
        }
        let stored = digests
            .iter()
            .map(|h| strip_sha256_prefix(h).to_ascii_lowercase())
            .collect();
        L1DigestPinGuard {
            pinned: std::sync::Arc::clone(&self.pinned_digests),
            digests: stored,
        }
    }

    /// Sets the maximum L1 CAS disk quota in bytes (`0` disables LRU eviction).
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Returns the configured L1 CAS disk quota in bytes (`0` = unlimited).
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub fn workspaces_dir(&self) -> PathBuf {
        self.root_dir.join("workspaces")
    }

    pub fn blob_count(&self) -> u64 {
        self.blob_count.load(Ordering::Relaxed)
    }

    /// Reaps orphaned `workspaces/step-*` directories and `l1-cas/objects/**.tmp.*` files older than `min_age`.
    /// Never follows symlinks. Returns `(swept_workspaces, swept_tmp_files)`.
    pub fn sweep_stale_artifacts(&self, min_age: Duration) -> (usize, usize) {
        let mut swept_ws = 0usize;
        let ws_dir = self.workspaces_dir();
        if let Ok(entries) = std::fs::read_dir(&ws_dir) {
            for entry in entries.flatten() {
                if !entry.file_name().to_string_lossy().starts_with("step-") {
                    continue;
                }
                let path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.file_type().is_dir() {
                    continue;
                }
                let is_old = meta
                    .modified()
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .is_some_and(|age| age >= min_age);
                if is_old && sumex_runner::remove_dir_all_writable(&path).is_ok() {
                    swept_ws = swept_ws.saturating_add(1);
                }
            }
        }
        let _ = sumex_runner::sweep_stale_temp_dirs_in(
            &ws_dir,
            min_age,
            &std::collections::HashSet::new(),
        );

        let mut swept_tmp = 0usize;
        if let Ok(shards) = std::fs::read_dir(&self.objects_dir) {
            for shard in shards.flatten() {
                let shard_path = shard.path();
                let Ok(smeta) = std::fs::symlink_metadata(&shard_path) else {
                    continue;
                };
                if !smeta.file_type().is_dir() {
                    continue;
                }
                let Ok(files) = std::fs::read_dir(&shard_path) else {
                    continue;
                };
                for file in files.flatten() {
                    if !file.file_name().to_string_lossy().contains(".tmp.") {
                        continue;
                    }
                    let fpath = file.path();
                    let Ok(fmeta) = std::fs::symlink_metadata(&fpath) else {
                        continue;
                    };
                    if !fmeta.file_type().is_file() {
                        continue;
                    }
                    let is_old = fmeta
                        .modified()
                        .ok()
                        .and_then(|m| m.elapsed().ok())
                        .is_some_and(|age| age >= min_age);
                    if is_old && std::fs::remove_file(&fpath).is_ok() {
                        swept_tmp = swept_tmp.saturating_add(1);
                    }
                }
            }
        }

        (swept_ws, swept_tmp)
    }

    pub(super) fn normalize_digest(digest: &str) -> Result<Sha256Digest, RunnerError> {
        Sha256Digest::parse(digest).map_err(|e| RunnerError::Remote(e.to_string()))
    }

    pub fn object_path(&self, digest: &str) -> Result<PathBuf, RunnerError> {
        let parsed = Self::normalize_digest(digest)?;
        Ok(self.objects_dir.join(parsed.relative_object_path()))
    }

    /// Resolves the best source blob path for materializing `digest` with Unix `requested_mode`.
    /// When `requested_mode` is cacheable (e.g. `0o555`, or `0o644`/`0o755` for a read-only
    /// OverlayFS lowerdir) and differs from the canonical `0o444` blob, lazily materializes a
    /// mode-specific sibling `<hex>.m<octal>` using reflink/copy so subsequent steps hardlink.
    pub fn object_path_for_materialize(
        &self,
        digest: &str,
        requested_mode: u32,
        read_only_lowerdir: bool,
    ) -> Result<PathBuf, RunnerError> {
        let parsed = Self::normalize_digest(digest)?;
        let canonical_rel = parsed.relative_object_path();
        let canonical_path = self.objects_dir.join(&canonical_rel);
        let now = SystemTime::now();
        touch_path_mtime(&canonical_path, now, L1_LRU_TOUCH_INTERVAL);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sanitized = requested_mode & 0o777;
            let canonical_mode = std::fs::symlink_metadata(&canonical_path)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            if canonical_mode == sanitized {
                return Ok(canonical_path);
            }
            let Some(variant_mode) = cacheable_variant_mode(sanitized, read_only_lowerdir) else {
                return Ok(canonical_path);
            };
            let variant_rel = PathBuf::from(parsed.shard_prefix())
                .join(format!("{}.m{variant_mode:o}", parsed.hex()));
            let variant_path = self.objects_dir.join(&variant_rel);
            if self.objects_cap_dir.exists(&variant_rel) {
                touch_path_mtime(&variant_path, now, L1_LRU_TOUCH_INTERVAL);
                return Ok(variant_path);
            }
            let tmp_rel = PathBuf::from(parsed.shard_prefix()).join(format!(
                "{}.m{variant_mode:o}.tmp.{}",
                parsed.hex(),
                Ulid::generate()
            ));
            let tmp_path = self.objects_dir.join(&tmp_rel);
            let prep_res = (|| -> std::io::Result<()> {
                copy_or_reflink_file(&canonical_path, &tmp_path)?;
                std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(variant_mode))?;
                Ok(())
            })();
            if let Err(err) = prep_res {
                let _ = self.objects_cap_dir.remove_file(&tmp_rel);
                return Err(err.into());
            }
            if publish_temp_object_with(
                &self.publish_lock,
                parsed.hex(),
                || {
                    self.objects_cap_dir
                        .hard_link(&tmp_rel, &self.objects_cap_dir, &variant_rel)
                },
                || {
                    self.objects_cap_dir
                        .rename(&tmp_rel, &self.objects_cap_dir, &variant_rel)
                },
                || self.objects_cap_dir.exists(&variant_rel),
                || {
                    let _ = self.objects_cap_dir.remove_file(&tmp_rel);
                },
            )
            .is_err()
            {
                return Ok(canonical_path);
            }
            Ok(variant_path)
        }
        #[cfg(not(unix))]
        {
            let _ = (requested_mode, read_only_lowerdir);
            Ok(canonical_path)
        }
    }

    /// Evicts oldest digest groups (canonical blob plus any `.m*` mode variants together) until
    /// total on-disk bytes fit within `self.max_bytes`. No-op when `self.max_bytes == 0`.
    pub fn evict_lru_to_quota(&self) -> L1CasGcReport {
        self.evict_lru_to_limit(self.max_bytes)
    }

    pub(super) fn evict_lru_to_limit(&self, limit: u64) -> L1CasGcReport {
        if limit == 0 {
            return L1CasGcReport::default();
        }
        struct DigestGroup {
            shard_name: String,
            stem: String,
            last_used: SystemTime,
            paths: Vec<(PathBuf, u64, bool)>,
        }
        let mut groups: BTreeMap<(String, String), DigestGroup> = BTreeMap::new();
        let mut bytes_before = 0u64;

        let Ok(shards) = std::fs::read_dir(&self.objects_dir) else {
            return L1CasGcReport::default();
        };
        for shard in shards.flatten() {
            let shard_path = shard.path();
            let Ok(smeta) = std::fs::symlink_metadata(&shard_path) else {
                continue;
            };
            if !smeta.file_type().is_dir() {
                continue;
            }
            let shard_name = shard.file_name().to_string_lossy().into_owned();
            let Ok(files) = std::fs::read_dir(&shard_path) else {
                continue;
            };
            for file in files.flatten() {
                let name = file.file_name().to_string_lossy().into_owned();
                if name.contains(".tmp.") {
                    continue;
                }
                let fpath = file.path();
                let Ok(fmeta) = std::fs::symlink_metadata(&fpath) else {
                    continue;
                };
                if !fmeta.file_type().is_file() {
                    continue;
                }
                let size = fmeta.len();
                let modified = fmeta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                let stem = name
                    .split_once('.')
                    .map_or(name.as_str(), |(s, _)| s)
                    .to_string();
                let is_canonical = name == stem;
                bytes_before = bytes_before.saturating_add(size);
                let key = (shard_name.clone(), stem.clone());
                let entry = groups.entry(key).or_insert_with(|| DigestGroup {
                    shard_name: shard_name.clone(),
                    stem,
                    last_used: modified,
                    paths: Vec::new(),
                });
                entry.last_used = entry.last_used.max(modified);
                entry.paths.push((fpath, size, is_canonical));
            }
        }

        if bytes_before <= limit {
            return L1CasGcReport {
                bytes_before,
                bytes_after: bytes_before,
                bytes_reclaimed: 0,
                entries_removed: 0,
            };
        }

        let mut ordered: Vec<DigestGroup> = groups.into_values().collect();
        ordered.sort_by(|a, b| {
            a.last_used
                .cmp(&b.last_used)
                .then_with(|| a.shard_name.cmp(&b.shard_name))
                .then_with(|| a.stem.cmp(&b.stem))
        });

        let mut current_bytes = bytes_before;
        let mut bytes_reclaimed = 0u64;
        let mut entries_removed = 0u64;
        for group in ordered {
            if current_bytes <= limit {
                break;
            }
            let mut removed_canonical = false;
            {
                let pinned = self
                    .pinned_digests
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if pinned.contains_key(&group.stem) {
                    continue;
                }
                for (path, size, is_canonical) in group.paths {
                    if std::fs::remove_file(&path).is_ok() {
                        current_bytes = current_bytes.saturating_sub(size);
                        bytes_reclaimed = bytes_reclaimed.saturating_add(size);
                        if is_canonical {
                            removed_canonical = true;
                        }
                    }
                }
            }
            if removed_canonical {
                let _ = self
                    .blob_count
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                        Some(c.saturating_sub(1))
                    });
                entries_removed = entries_removed.saturating_add(1);
            }
        }

        L1CasGcReport {
            bytes_before,
            bytes_after: current_bytes,
            bytes_reclaimed,
            entries_removed,
        }
    }

    pub fn has(&self, digest: &str) -> Result<bool, RunnerError> {
        let parsed = Self::normalize_digest(digest)?;
        Ok(self.objects_cap_dir.exists(parsed.relative_object_path()))
    }

    pub fn get(&self, digest: &str) -> Result<Vec<u8>, RunnerError> {
        let expected = Self::normalize_digest(digest)?;
        let bytes = self.objects_cap_dir.read(expected.relative_object_path())?;
        let actual = hex::encode(Sha256::digest(&bytes));
        if actual != expected.hex() {
            return Err(RunnerError::Remote(format!(
                "CAS digest mismatch: expected {}, got {actual}",
                expected.hex()
            )));
        }
        Ok(bytes)
    }

    pub fn put_verified(&self, expected_digest: &str, data: &[u8]) -> Result<(), RunnerError> {
        let expected = Self::normalize_digest(expected_digest)?;
        let actual = hex::encode(Sha256::digest(data));
        if actual != expected.hex() {
            return Err(RunnerError::Remote(format!(
                "CAS digest mismatch: expected {}, got {actual}",
                expected.hex()
            )));
        }
        let rel_path = expected.relative_object_path();
        if self.objects_cap_dir.exists(&rel_path) {
            return Ok(());
        }
        self.objects_cap_dir
            .create_dir_all(expected.shard_prefix())?;
        let tmp_rel = PathBuf::from(expected.shard_prefix()).join(format!(
            "{}.tmp.{}",
            expected.hex(),
            Ulid::generate()
        ));
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut tmp_file = self.objects_cap_dir.open_with(&tmp_rel, &opts)?;
        let write_res = (|| -> std::io::Result<()> {
            tmp_file.write_all(data)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let std_file = tmp_file.into_std();
                std_file.set_permissions(std::fs::Permissions::from_mode(0o444))?;
            }
            #[cfg(not(unix))]
            {
                tmp_file.flush()?;
            }
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = self.objects_cap_dir.remove_file(&tmp_rel);
            return Err(err.into());
        }
        let inserted = publish_temp_object_with(
            &self.publish_lock,
            expected.hex(),
            || {
                self.objects_cap_dir
                    .hard_link(&tmp_rel, &self.objects_cap_dir, &rel_path)
            },
            || {
                self.objects_cap_dir
                    .rename(&tmp_rel, &self.objects_cap_dir, &rel_path)
            },
            || self.objects_cap_dir.exists(&rel_path),
            || {
                let _ = self.objects_cap_dir.remove_file(&tmp_rel);
            },
        )?;
        if inserted {
            self.blob_count.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}
pub(super) fn read_verified_blob_confined(
    ws_root: Option<PathBuf>,
    path: PathBuf,
    expected_hex: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, Status> {
    use std::io::Read as _;

    let (base_dir, rel_path) = if let Some(root) = ws_root {
        let rel_str = path.to_string_lossy();
        let rel = sanitize_rel_path(&rel_str)
            .map_err(|_| Status::permission_denied("unsafe workspace path in FetchBlobs"))?;
        (root, rel)
    } else {
        let Some(parent) = path.parent() else {
            return Err(Status::permission_denied(
                "invalid blob path parent in FetchBlobs",
            ));
        };
        let Some(name) = path.file_name() else {
            return Err(Status::permission_denied(
                "invalid blob filename in FetchBlobs",
            ));
        };
        (parent.to_path_buf(), PathBuf::from(name))
    };

    let cap_dir = match cap_std::fs::Dir::open_ambient_dir(&base_dir, cap_std::ambient_authority())
    {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(Status::permission_denied(
                "workspace directory unavailable for FetchBlobs",
            ));
        }
    };
    let meta = match cap_dir.symlink_metadata(&rel_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(Status::permission_denied(
                "refusing to escape workspace in FetchBlobs",
            ));
        }
        Err(_) => return Ok(None),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Status::permission_denied(
            "refusing to read symlink or non-regular file in FetchBlobs",
        ));
    }

    let file = match cap_dir.open(&rel_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(Status::permission_denied(
                "refusing to follow symlink or escape workspace in FetchBlobs",
            ));
        }
    };
    let file_meta = match file.metadata() {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    if !file_meta.is_file() {
        return Err(Status::permission_denied(
            "refusing to read non-regular file in FetchBlobs",
        ));
    }
    let file_len = file_meta.len();
    if file_len > max_bytes as u64 {
        return Err(Status::resource_exhausted(format!(
            "blob '{expected_hex}' ({file_len} bytes) exceeds unary FetchBlobs limit"
        )));
    }

    let mut bytes = Vec::with_capacity((file_len as usize).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| Status::internal("failed reading confined workspace blob"))?;
    if bytes.len() > max_bytes {
        return Err(Status::resource_exhausted(format!(
            "blob '{expected_hex}' ({} bytes) exceeds unary FetchBlobs limit",
            bytes.len()
        )));
    }

    let actual_hex = hex::encode(Sha256::digest(&bytes));
    if actual_hex != expected_hex {
        warn!(
            expected = expected_hex,
            actual = %actual_hex,
            "workspace blob content drifted before FetchBlobs; falling back to immutable CAS"
        );
        return Ok(None);
    }
    Ok(Some(bytes))
}
