// SPDX-License-Identifier: Apache-2.0

use super::PatchError;
use super::git::{
    copy_tree, copy_tree_with_filter, extract_git_commit, is_git_ownership_error, is_git_repo,
    is_valid_git_oid, resolve_git_commit_oid, validate_base_commit,
};
use super::index::WorkspaceFileIndex;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use tempfile::TempDir;

/// Default capacity for the bounded process-global `base_commit` tree cache.
pub const DEFAULT_BASE_TREE_CACHE_CAPACITY: usize = 4;

/// Directory name prefix used for `CachedWorkspaceProvider` temporary base-tree extractions.
pub const BASE_TREE_TEMPDIR_PREFIX: &str = "sumex-base-tree-";

/// Removes stale [`BASE_TREE_TEMPDIR_PREFIX`] directories directly inside `tmp_root`
/// whose modification time is at least `max_age` old (ignoring symlinks and unrelated entries).
pub fn sweep_stale_tempdirs(tmp_root: &Path, max_age: std::time::Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(tmp_root) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(BASE_TREE_TEMPDIR_PREFIX) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if modified.elapsed().is_ok_and(|age| age >= max_age)
            && std::fs::remove_dir_all(&path).is_ok()
        {
            removed = removed.saturating_add(1);
        }
    }
    removed
}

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
pub(super) struct CachedBaseTree {
    pub(super) _dir: TempDir,
    pub(super) root: PathBuf,
    pub(super) index: WorkspaceFileIndex,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct BaseTreeCacheKey {
    pub(super) canonical_repo: PathBuf,
    pub(super) commit_oid: String,
}

#[derive(Debug)]
enum InFlightState {
    Pending,
    Ready(Arc<CachedBaseTree>),
    Failed,
}

#[derive(Debug)]
struct InFlightSlot {
    state: Mutex<InFlightState>,
    ready: Condvar,
}

impl InFlightSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new(InFlightState::Pending),
            ready: Condvar::new(),
        }
    }
}

enum CacheLookup {
    Hit(Arc<CachedBaseTree>),
    Wait(Arc<InFlightSlot>),
    Lead(Arc<InFlightSlot>),
    Bypass,
}

#[derive(Debug)]
pub(super) struct BaseTreeCache {
    capacity: usize,
    entries: HashMap<BaseTreeCacheKey, Arc<CachedBaseTree>>,
    lru_order: VecDeque<BaseTreeCacheKey>,
    in_flight: HashMap<BaseTreeCacheKey, Arc<InFlightSlot>>,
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
            in_flight: HashMap::new(),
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

    fn insert_entry(
        &mut self,
        key: BaseTreeCacheKey,
        entry: Arc<CachedBaseTree>,
    ) -> Arc<CachedBaseTree> {
        if let Some(existing) = self.entries.get(&key).cloned() {
            self.touch_lru(&key);
            self.hits += 1;
            return existing;
        }
        self.misses += 1;
        while self.entries.len() >= self.capacity {
            let Some(evicted_key) = self.lru_order.pop_front() else {
                break;
            };
            if self.entries.remove(&evicted_key).is_some() {
                self.evictions += 1;
            }
        }
        self.lru_order.push_back(key.clone());
        self.entries.insert(key, Arc::clone(&entry));
        entry
    }
}

struct InFlightLeaderGuard<'a> {
    provider: &'a CachedWorkspaceProvider,
    key: BaseTreeCacheKey,
    slot: Option<Arc<InFlightSlot>>,
}

impl<'a> InFlightLeaderGuard<'a> {
    fn finish(mut self, entry: Arc<CachedBaseTree>) -> Arc<CachedBaseTree> {
        let cached = {
            let mut guard = self
                .provider
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let cached = guard.insert_entry(self.key.clone(), entry);
            guard.in_flight.remove(&self.key);
            cached
        };
        if let Some(s) = self.slot.take() {
            let mut st = s.state.lock().unwrap_or_else(|p| p.into_inner());
            *st = InFlightState::Ready(Arc::clone(&cached));
            s.ready.notify_all();
        }
        cached
    }
}

impl Drop for InFlightLeaderGuard<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            {
                let mut guard = self
                    .provider
                    .cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.in_flight.remove(&self.key);
            }
            let mut st = slot.state.lock().unwrap_or_else(|p| p.into_inner());
            *st = InFlightState::Failed;
            slot.ready.notify_all();
        }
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

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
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

    #[cfg(test)]
    pub(super) fn get_cached(&self, key: &BaseTreeCacheKey) -> Option<Arc<CachedBaseTree>> {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = guard.entries.get(key).cloned()?;
        guard.touch_lru(key);
        guard.hits += 1;
        Some(entry)
    }

    #[cfg(test)]
    pub(super) fn cached_roots(&self) -> Vec<PathBuf> {
        let guard = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.entries.values().map(|e| e.root.clone()).collect()
    }

    #[cfg(test)]
    pub(super) fn in_flight_len(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .in_flight
            .len()
    }

    fn acquire_or_join(&self, key: &BaseTreeCacheKey) -> CacheLookup {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = guard.entries.get(key).cloned() {
            guard.touch_lru(key);
            guard.hits += 1;
            return CacheLookup::Hit(existing);
        }
        if guard.capacity == 0 {
            return CacheLookup::Bypass;
        }
        if let Some(slot) = guard.in_flight.get(key).cloned() {
            return CacheLookup::Wait(slot);
        }
        let slot = Arc::new(InFlightSlot::new());
        guard.in_flight.insert(key.clone(), Arc::clone(&slot));
        CacheLookup::Lead(slot)
    }

    fn record_coalesced_hit(&self, key: &BaseTreeCacheKey) {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.entries.contains_key(key) {
            guard.touch_lru(key);
        }
        guard.hits += 1;
    }

    #[cfg(test)]
    pub(super) fn insert_or_get(
        &self,
        key: BaseTreeCacheKey,
        entry: Arc<CachedBaseTree>,
    ) -> Arc<CachedBaseTree> {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert_entry(key, entry)
    }

    pub(super) fn get_or_extract_coalesced<F>(
        &self,
        key: &BaseTreeCacheKey,
        mut extract_and_scan: F,
    ) -> Result<Option<Arc<CachedBaseTree>>, PatchError>
    where
        F: FnMut() -> Result<Arc<CachedBaseTree>, PatchError>,
    {
        for _ in 0..2 {
            match self.acquire_or_join(key) {
                CacheLookup::Hit(cached) => return Ok(Some(cached)),
                CacheLookup::Bypass => return Ok(None),
                CacheLookup::Lead(slot) => {
                    let leader = InFlightLeaderGuard {
                        provider: self,
                        key: key.clone(),
                        slot: Some(slot),
                    };
                    let entry = extract_and_scan()?;
                    return Ok(Some(leader.finish(entry)));
                }
                CacheLookup::Wait(slot) => {
                    let mut st = slot.state.lock().unwrap_or_else(|p| p.into_inner());
                    while matches!(*st, InFlightState::Pending) {
                        st = slot.ready.wait(st).unwrap_or_else(|p| p.into_inner());
                    }
                    if let InFlightState::Ready(cached) = &*st {
                        let res = Arc::clone(cached);
                        drop(st);
                        self.record_coalesced_hit(key);
                        return Ok(Some(res));
                    }
                    // Leader failed or panicked: loop retries once (2 total attempts).
                }
            }
        }
        Err(PatchError::Io(std::io::Error::other(
            "concurrent base_commit extraction failed",
        )))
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

        if !base_commit.is_empty() && is_git_repo(base_repo) {
            let commit_oid = match resolve_git_commit_oid(base_repo, base_commit) {
                Ok(oid) => Some(oid),
                Err(err) => {
                    if is_valid_git_oid(base_commit) || is_git_ownership_error(&err) {
                        return Err(err);
                    }
                    tracing::warn!(
                        repo = %base_repo.display(),
                        base_commit,
                        error = %err,
                        "falling back to copy_tree because symbolic base_commit could not be resolved via git"
                    );
                    None
                }
            };
            if let Some(commit_oid) = commit_oid
                && let Ok(canonical_repo) = std::fs::canonicalize(base_repo)
            {
                let key = BaseTreeCacheKey {
                    canonical_repo,
                    commit_oid: commit_oid.clone(),
                };
                match self.get_or_extract_coalesced(&key, || {
                    let cache_dir = tempfile::Builder::new()
                        .prefix(BASE_TREE_TEMPDIR_PREFIX)
                        .tempdir()?;
                    extract_git_commit(base_repo, &commit_oid, cache_dir.path())?;
                    let index = WorkspaceFileIndex::scan(cache_dir.path())?;
                    Ok(Arc::new(CachedBaseTree {
                        root: cache_dir.path().to_path_buf(),
                        _dir: cache_dir,
                        index,
                    }))
                })? {
                    Some(cached) => {
                        copy_tree_with_filter(&cached.root, dst, false)?;
                        return Ok(MaterializedBaseTree {
                            extracted_via_git: true,
                            base_index: Some(cached.index.clone()),
                        });
                    }
                    None => {
                        extract_git_commit(base_repo, &commit_oid, dst)?;
                        self.record_miss();
                        return Ok(MaterializedBaseTree {
                            extracted_via_git: true,
                            base_index: None,
                        });
                    }
                }
            }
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
