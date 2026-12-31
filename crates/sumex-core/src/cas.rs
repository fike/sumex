// SPDX-License-Identifier: Apache-2.0

use crate::boundary::Sha256Digest;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
};
use std::collections::{HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::fs;

static TEMP_BLOB_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default maximum size for a single CAS blob read or write (64 MiB).
pub const DEFAULT_MAX_BLOB_BYTES: usize = 67_108_864;

/// Default minimum age in seconds before unreferenced CAS blobs may be pruned by GC (5 minutes).
pub const DEFAULT_GC_MIN_BLOB_AGE_SECS: u64 = 300;

/// Minimum age in seconds before orphaned `.*.tmp.*` crash files may be pruned by GC (1 hour).
const DEFAULT_STALE_TMP_AGE_SECS: u64 = 3_600;

/// Keyset page size used while snapshotting live blob references during GC.
const GC_PAGE_SIZE: i64 = 1_024;

/// Batch size for LRU quota row deletions to keep SQLite write-lock holds short.
const GC_LRU_DELETE_BATCH_SIZE: usize = 1_000;

/// Minimum interval between `action_cache.last_accessed_at` refreshes on cache hits.
const ACTION_CACHE_TOUCH_INTERVAL_MS: i64 = COMPILER_CACHE_TOUCH_INTERVAL_MS;

#[derive(Debug, thiserror::Error)]
pub enum CasError {
    #[error("CAS blob {label} exceeds maximum allowed size ({max_bytes} bytes)")]
    BlobTooLarge { label: String, max_bytes: usize },
    #[error("missing CAS blob {hash}")]
    MissingBlob { hash: String },
    #[error("corrupted CAS blob {hash}: digest mismatch (actual sha256:{actual})")]
    CorruptedBlob { hash: String, actual: String },
    #[error("invalid CAS digest: {0}")]
    InvalidDigest(#[from] crate::boundary::BoundaryError),
    #[error("CAS database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("CAS I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedOutputFile {
    pub path: String,
    pub cas_hash: String,
    #[serde(default)]
    pub mode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionCacheEntry {
    pub action_key: String,
    pub exit_code: i32,
    pub raw_log_cas_hash: String,
    pub distilled_json: Option<String>,
    pub duration_ms: u64,
    #[serde(default)]
    pub outputs: Vec<CachedOutputFile>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredRun {
    pub run_id: String,
    pub repo_id: String,
    pub base_commit: String,
    pub virtual_tree_hash: String,
    pub state: String,
    pub patch_to_feedback_ms: u64,
    pub policy_json: String,
    pub steps_json: String,
    pub diagnostics_json: String,
    #[serde(default)]
    pub provenance_cas_hash: String,
    #[serde(default)]
    pub provenance_bundle_cas_hash: String,
    #[serde(default)]
    pub actor_json: String,
    #[serde(default)]
    pub actor_id: String,
    #[serde(default)]
    pub actor_kind: String,
    #[serde(default)]
    pub model_name: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub attempt_number: u64,
    #[serde(default)]
    pub tokens_saved: u64,
    #[serde(default)]
    pub compute_vcpu_ms: u64,
    #[serde(default)]
    pub cache_hits_exact: u64,
    #[serde(default)]
    pub cache_hits_ast: u64,
    #[serde(default)]
    pub cache_misses: u64,
    #[serde(default)]
    pub eval_verdicts_json: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunSummaryRow {
    pub run_id: String,
    pub repo_id: String,
    pub base_commit: String,
    pub state: String,
    pub patch_to_feedback_ms: u64,
    pub created_at_ms: i64,
    pub actor_id: String,
    pub actor_kind: String,
    pub decision: Option<String>,
    pub risk_level: Option<String>,
    pub cache_hits_exact: u64,
    pub cache_hits_ast: u64,
    pub cache_misses: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RepoFinOpsSummary {
    pub repo_id: String,
    pub runs: u64,
    pub passed_runs: u64,
    pub failed_runs: u64,
    pub blocked_runs: u64,
    pub tokens_saved: u64,
    pub compute_vcpu_ms: u64,
    pub cache_hits_exact: u64,
    pub cache_hits_ast: u64,
    pub cache_misses: u64,
    pub abandonment_rate: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AgentFinOpsSummary {
    pub actor_id: String,
    pub model_name: Option<String>,
    pub runs: u64,
    pub passed_runs: u64,
    pub failed_runs: u64,
    pub blocked_runs: u64,
    pub tokens_saved: u64,
    pub compute_vcpu_ms: u64,
    pub compute_vcpu_seconds: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitHubPrRepoSummary {
    pub repo: String,
    pub distinct_prs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitHubPrRunStateSummary {
    pub repo: String,
    pub state: String,
    pub runs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TriggerRunStateSummary {
    pub trigger: String,
    pub state: String,
    pub runs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FinOpsSummary {
    pub total_runs: u64,
    pub passed_runs: u64,
    pub failed_runs: u64,
    pub blocked_runs: u64,
    pub total_sessions: u64,
    pub converged_sessions: u64,
    pub abandoned_sessions: u64,
    pub abandonment_rate: f64,
    pub avg_convergence_loops: f64,
    pub total_tokens_saved: u64,
    pub total_compute_vcpu_ms: u64,
    pub avg_patch_to_feedback_ms: f64,
    pub cache_hits_exact: u64,
    pub cache_hits_ast: u64,
    pub cache_misses: u64,
    #[serde(default)]
    pub total_steps: u64,
    pub by_repo: Vec<RepoFinOpsSummary>,
    pub by_agent: Vec<AgentFinOpsSummary>,
    #[serde(default)]
    pub github_prs_by_repo: Vec<GitHubPrRepoSummary>,
    #[serde(default)]
    pub github_pr_runs: Vec<GitHubPrRunStateSummary>,
    #[serde(default)]
    pub by_trigger: Vec<TriggerRunStateSummary>,
    #[serde(default)]
    pub compiler_cache: CompilerCacheFinOpsSummary,
}

/// Metadata stored in SQLite for a remote content-addressed `sccache` entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompilerCacheMeta {
    pub cache_key: String,
    pub cas_hash: String,
    pub size_bytes: u64,
    pub created_at: i64,
    pub last_accessed_at: i64,
}

/// Compiler cache hit/miss and L2 remote CAS storage summary exposed via FinOps APIs.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CompilerCacheFinOpsSummary {
    pub entries: u64,
    pub stored_bytes: u64,
    pub step_hits: u64,
    pub step_misses: u64,
    pub step_hit_ratio: f64,
    pub remote_hits: u64,
    pub remote_misses: u64,
    pub remote_hit_ratio: f64,
    pub remote_puts: u64,
    pub remote_bytes_served: u64,
    pub remote_bytes_stored: u64,
    pub pool_a_hits: u64,
    pub pool_a_misses: u64,
    pub pool_b_hits: u64,
    pub pool_b_misses: u64,
}

/// Maximum byte length allowed for a remote `sccache` cache key.
pub const MAX_COMPILER_CACHE_KEY_BYTES: usize = 512;

/// Minimum interval (ms) between `last_accessed_at` DB touches on hot remote compiler cache reads.
const COMPILER_CACHE_TOUCH_INTERVAL_MS: i64 = 60_000;

/// Validates a relative remote compiler cache key (safe URL path segments, no traversal).
pub fn is_valid_compiler_cache_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_COMPILER_CACHE_KEY_BYTES
        && key.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredStepQueueEntry {
    pub ticket_id: String,
    pub run_id: String,
    pub repo_id: String,
    pub pr_key: String,
    pub step_id: String,
    pub concurrency_group: String,
    pub weight: u32,
    pub state: String,
    pub enqueued_at_unix_ms: u64,
    pub started_at_unix_ms: Option<u64>,
}

/// Persisted per-mutant outcome cached across runs for a repository.
/// Only `"caught"` and `"unviable"` outcomes are accepted and stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredMutantOutcome {
    pub mutant_key: String,
    pub repo_id: String,
    pub outcome: String,
    pub package_name: String,
    pub mutated_file: String,
    pub mutant_name: String,
    #[serde(default)]
    pub duration_ms: u64,
}

/// Returns `true` iff `key` is a 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_mutant_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `true` iff `outcome` is an eligible positive cache outcome (`"caught"` or `"unviable"`).
pub fn is_cacheable_mutant_outcome(outcome: &str) -> bool {
    matches!(outcome, "caught" | "unviable")
}

/// Byte deltas written to CAS objects and the distinct `compiler_cache` index after persistence commits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CasWriteDelta {
    pub total_cas_bytes: u64,
    pub compiler_cache_bytes: u64,
}

/// Configuration options for a single CAS garbage collection cycle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GcOptions {
    pub max_age_secs: u64,
    pub min_blob_age_secs: u64,
    pub runs_max_age_secs: Option<u64>,
    pub compiler_cache_max_bytes: Option<u64>,
    pub gc_max_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcStats {
    pub removed_cache_entries: u64,
    #[serde(default)]
    pub removed_runs: u64,
    pub removed_blobs: u64,
    pub freed_bytes: u64,
    #[serde(default)]
    pub quota_evicted_entries: u64,
    #[serde(default)]
    pub quota_evicted_bytes: u64,
    #[serde(default)]
    pub compiler_cache_distinct_bytes: u64,
    #[serde(default)]
    pub cas_objects_bytes: u64,
}

#[derive(Default)]
struct ActiveRunsState {
    next_token: u64,
    epoch: u64,
    runs: HashMap<u64, (u64, HashSet<String>)>,
    pinned_counts: HashMap<String, usize>,
    active_gc_sweeps: usize,
    retired_during_gc: HashSet<String>,
}

impl ActiveRunsState {
    fn begin_gc_sweep(&mut self) -> u64 {
        self.active_gc_sweeps = self.active_gc_sweeps.saturating_add(1);
        self.epoch
    }

    fn end_gc_sweep(&mut self) {
        self.active_gc_sweeps = self.active_gc_sweeps.saturating_sub(1);
        if self.active_gc_sweeps == 0 {
            self.retired_during_gc.clear();
        }
    }

    fn pin_for_active_runs(&mut self, hex: &str) {
        let mut added = 0usize;
        for (_, set) in self.runs.values_mut() {
            if set.insert(hex.to_string()) {
                added += 1;
            }
        }
        if added > 0 {
            *self.pinned_counts.entry(hex.to_string()).or_insert(0) += added;
        }
    }

    fn unpin_run(&mut self, token: u64) {
        if let Some((_, hexes)) = self.runs.remove(&token) {
            self.epoch = self.epoch.wrapping_add(1);
            for hex in hexes {
                if self.active_gc_sweeps > 0 {
                    self.retired_during_gc.insert(hex.clone());
                }
                if let Some(cnt) = self.pinned_counts.get_mut(&hex) {
                    if *cnt <= 1 {
                        self.pinned_counts.remove(&hex);
                    } else {
                        *cnt -= 1;
                    }
                }
            }
        }
    }

    fn protect_after_ms(
        &self,
        explicit_grace_cutoff: Option<u64>,
        start_epoch: u64,
        gc_start_ms: u64,
    ) -> Option<u64> {
        let active_cutoff = self
            .runs
            .values()
            .map(|(start_ms, _)| *start_ms)
            .min()
            .map(|min_start| min_start.saturating_sub(5_000))
            .or_else(|| (self.epoch != start_epoch).then(|| gc_start_ms.saturating_sub(5_000)));
        match (active_cutoff, explicit_grace_cutoff) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn should_preserve_blob(
        &self,
        hex: &str,
        mtime_ms: Option<u64>,
        explicit_grace_cutoff: Option<u64>,
        start_epoch: u64,
        gc_start_ms: u64,
    ) -> bool {
        if self.pinned_counts.contains_key(hex) || self.retired_during_gc.contains(hex) {
            return true;
        }
        if let Some(cutoff) = self.protect_after_ms(explicit_grace_cutoff, start_epoch, gc_start_ms)
            && let Some(m) = mtime_ms
            && m >= cutoff
        {
            return true;
        }
        false
    }
}

struct GcSweepGuard {
    state: Arc<Mutex<ActiveRunsState>>,
}

impl GcSweepGuard {
    fn enter(state: Arc<Mutex<ActiveRunsState>>) -> (Self, u64) {
        let start_epoch = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .begin_gc_sweep();
        (Self { state }, start_epoch)
    }
}

impl Drop for GcSweepGuard {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.end_gc_sweep();
    }
}

/// RAII lease protecting CAS blobs written or deduplicated during an active run from GC.
pub struct ActiveRunGuard {
    token: u64,
    state: Arc<Mutex<ActiveRunsState>>,
}

impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.unpin_run(self.token);
    }
}

#[derive(Clone)]
pub struct CasStore {
    objects_dir: PathBuf,
    objects_cap_dir: Arc<cap_std::fs::Dir>,
    pool: SqlitePool,
    active_runs: Arc<Mutex<ActiveRunsState>>,
    max_blob_bytes: usize,
    write_observer: Option<Arc<dyn Fn(CasWriteDelta) + Send + Sync>>,
}

impl CasStore {
    pub async fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let data_dir = data_dir.as_ref();
        let objects_dir = data_dir.join("cas").join("objects");
        fs::create_dir_all(&objects_dir).await?;
        let objects_cap_dir = Arc::new(
            cap_std::fs::Dir::open_ambient_dir(&objects_dir, cap_std::ambient_authority())
                .with_context(|| format!("open CAS objects dir {}", objects_dir.display()))?,
        );

        let db_path = data_dir.join("sumex.db");
        let init_lock_path = data_dir.join(".sumex.db.init.lock");
        let init_lock = tokio::task::spawn_blocking(move || -> std::io::Result<std::fs::File> {
            let f = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&init_lock_path)?;
            f.lock()?;
            Ok(f)
        })
        .await??;

        let opts = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .pragma("journal_size_limit", "67108864")
            .busy_timeout(std::time::Duration::from_secs(30));
        let pool = SqlitePool::connect_with(opts).await?;

        apply_schema_migrations(&pool).await?;
        let _ = init_lock.unlock();
        drop(init_lock);

        Ok(Self {
            objects_dir,
            objects_cap_dir,
            pool,
            active_runs: Arc::new(Mutex::new(ActiveRunsState::default())),
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            write_observer: None,
        })
    }

    /// Overrides the maximum permitted byte size for single CAS blob reads and writes.
    pub fn with_max_blob_bytes(mut self, max_bytes: usize) -> Self {
        self.max_blob_bytes = max_bytes;
        self
    }

    /// Installs an observer invoked with exact newly written CAS byte deltas after persistence commits.
    pub fn with_write_observer(
        mut self,
        observer: Arc<dyn Fn(CasWriteDelta) + Send + Sync>,
    ) -> Self {
        self.write_observer = Some(observer);
        self
    }

    fn notify_write(&self, delta: CasWriteDelta) {
        if (delta.total_cas_bytes != 0 || delta.compiler_cache_bytes != 0)
            && let Some(ref observer) = self.write_observer
        {
            observer(delta);
        }
    }

    /// Returns the maximum permitted byte size for single CAS blob reads and writes.
    pub fn max_blob_bytes(&self) -> usize {
        self.max_blob_bytes
    }

    /// Registers an in-flight run so blobs created or deduplicated during it are protected from GC.
    pub fn enter_active_run(&self) -> ActiveRunGuard {
        let now_ms = unix_now_ms();
        let mut guard = self
            .active_runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let token = guard.next_token;
        guard.next_token = guard.next_token.wrapping_add(1);
        guard.epoch = guard.epoch.wrapping_add(1);
        guard.runs.insert(token, (now_ms, HashSet::new()));
        ActiveRunGuard {
            token,
            state: Arc::clone(&self.active_runs),
        }
    }

    /// Stores arbitrary bytes in content-addressable storage atomically and returns `sha256:<hex>`.
    pub async fn put_blob(&self, bytes: &[u8]) -> Result<String> {
        let (hash, written_bytes) = self.put_blob_inner(bytes).await?;
        self.notify_write(CasWriteDelta {
            total_cas_bytes: written_bytes,
            compiler_cache_bytes: 0,
        });
        Ok(hash)
    }

    async fn put_blob_inner(&self, bytes: &[u8]) -> Result<(String, u64)> {
        if bytes.len() > self.max_blob_bytes {
            return Err(CasError::BlobTooLarge {
                label: format!("payload ({} bytes)", bytes.len()),
                max_bytes: self.max_blob_bytes,
            }
            .into());
        }
        let digest = Sha256Digest::parse(&sha256_hex(bytes)).map_err(CasError::InvalidDigest)?;
        {
            let mut guard = self
                .active_runs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.pin_for_active_runs(digest.hex());
        }

        let shard = digest.shard_prefix().to_string();
        let expected_hex = digest.hex().to_string();
        let rel_path = digest.relative_object_path();
        let tmp_rel = PathBuf::from(&shard).join(format!(
            ".{}.tmp.{}.{}",
            digest.hex(),
            std::process::id(),
            TEMP_BLOB_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let cap_dir = Arc::clone(&self.objects_cap_dir);
        let shard_dir = self.objects_dir.join(&shard);
        let payload = bytes.to_vec();
        let written_bytes = tokio::task::spawn_blocking(move || -> Result<u64> {
            let needs_write = match cap_dir.metadata(&rel_path) {
                Ok(meta) => !existing_blob_matches(
                    &meta,
                    payload.len() as u64,
                    || cap_dir.read(&rel_path),
                    &expected_hex,
                ),
                Err(_) => true,
            };
            if needs_write {
                cap_dir.create_dir_all(&shard)?;
                let mut opts = cap_std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                let mut tmp_file = cap_dir.open_with(&tmp_rel, &opts)?;
                let res = (|| -> std::io::Result<()> {
                    tmp_file.write_all(&payload)?;
                    tmp_file.sync_all()?;
                    drop(tmp_file);
                    cap_dir.rename(&tmp_rel, &cap_dir, &rel_path)?;
                    sync_dir_path(&shard_dir)
                })();
                if res.is_err() {
                    let _ = cap_dir.remove_file(&tmp_rel);
                }
                res?;
                Ok(payload.len() as u64)
            } else {
                Ok(0)
            }
        })
        .await??;

        Ok((digest.prefixed(), written_bytes))
    }

    pub async fn get_blob(&self, hash: &str) -> Result<Vec<u8>> {
        let digest = Sha256Digest::parse(hash).map_err(CasError::InvalidDigest)?;
        let rel_path = digest.relative_object_path();
        let cap_dir = Arc::clone(&self.objects_cap_dir);
        let hash_owned = hash.to_string();
        let max_blob_bytes = self.max_blob_bytes;
        let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let file = cap_dir.open(&rel_path).map_err(|_| CasError::MissingBlob {
                hash: hash_owned.clone(),
            })?;
            let meta = file.metadata().map_err(CasError::Io)?;
            if meta.len() > max_blob_bytes as u64 {
                return Err(CasError::BlobTooLarge {
                    label: hash_owned,
                    max_bytes: max_blob_bytes,
                }
                .into());
            }
            read_bounded_blob(file, max_blob_bytes, &hash_owned)
        })
        .await??;
        let actual = sha256_hex(&bytes);
        if actual != digest.hex() {
            return Err(CasError::CorruptedBlob {
                hash: hash.to_string(),
                actual,
            }
            .into());
        }
        Ok(bytes)
    }

    pub async fn get_action_cache(&self, action_key: &str) -> Result<Option<ActionCacheEntry>> {
        let row = sqlx::query(
            "SELECT action_key, exit_code, raw_log_cas_hash, distilled_json, duration_ms, outputs_json, last_accessed_at FROM action_cache WHERE action_key = ?",
        )
        .bind(action_key)
        .fetch_optional(&self.pool)
        .await?;

        let mut last_accessed_at = 0i64;
        let entry = row
            .map(|r| {
                last_accessed_at = r.get("last_accessed_at");
                let outputs_raw: Option<String> = r.get("outputs_json");
                let outputs = outputs_raw
                    .as_deref()
                    .map(decode_cached_outputs)
                    .transpose()?
                    .unwrap_or_default();
                Ok::<ActionCacheEntry, anyhow::Error>(ActionCacheEntry {
                    action_key: r.get("action_key"),
                    exit_code: r.get("exit_code"),
                    raw_log_cas_hash: r.get("raw_log_cas_hash"),
                    distilled_json: r.get("distilled_json"),
                    duration_ms: r.get::<i64, _>("duration_ms") as u64,
                    outputs,
                })
            })
            .transpose()?;

        if let Some(ref hit) = entry {
            {
                let mut guard = self
                    .active_runs
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Ok(digest) = Sha256Digest::parse(&hit.raw_log_cas_hash) {
                    guard.pin_for_active_runs(digest.hex());
                }
                for out in &hit.outputs {
                    if let Ok(digest) = Sha256Digest::parse(&out.cas_hash) {
                        guard.pin_for_active_runs(digest.hex());
                    }
                }
            }
            let now_ms = i64::try_from(unix_now_ms()).unwrap_or(i64::MAX);
            if now_ms.saturating_sub(last_accessed_at) >= ACTION_CACHE_TOUCH_INTERVAL_MS {
                sqlx::query("UPDATE action_cache SET last_accessed_at = ? WHERE action_key = ?")
                    .bind(now_ms)
                    .bind(action_key)
                    .execute(&self.pool)
                    .await?;
            }
        }
        Ok(entry)
    }

    pub async fn put_action_cache(&self, entry: &ActionCacheEntry) -> Result<()> {
        let now = unix_now_ms() as i64;
        let outputs_raw = if entry.outputs.is_empty() {
            None
        } else {
            Some(encode_cached_outputs(&entry.outputs)?)
        };
        sqlx::query(
            r#"
            INSERT INTO action_cache
                (action_key, exit_code, raw_log_cas_hash, distilled_json, duration_ms, outputs_json, created_at, last_accessed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(action_key) DO UPDATE SET
                exit_code = excluded.exit_code,
                raw_log_cas_hash = excluded.raw_log_cas_hash,
                distilled_json = excluded.distilled_json,
                duration_ms = excluded.duration_ms,
                outputs_json = excluded.outputs_json,
                created_at = excluded.created_at,
                last_accessed_at = excluded.last_accessed_at
            "#,
        )
        .bind(&entry.action_key)
        .bind(entry.exit_code)
        .bind(&entry.raw_log_cas_hash)
        .bind(&entry.distilled_json)
        .bind(entry.duration_ms as i64)
        .bind(&outputs_raw)
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn upsert_run(&self, run: &StoredRun) -> Result<()> {
        let now = unix_now_ms() as i64;
        execute_upsert_run(&self.pool, run, run.attempt_number, now).await
    }

    /// Transitions a run from `QUEUED` to `RUNNING` without clobbering terminal states.
    pub async fn mark_run_running_if_queued(&self, run_id: &str) -> Result<bool> {
        let res =
            sqlx::query("UPDATE runs SET state = 'RUNNING' WHERE run_id = ? AND state = 'QUEUED'")
                .bind(run_id)
                .execute(&self.pool)
                .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Inserts `run` if missing, or updates it only when the existing row is still active
    /// (`QUEUED` or `RUNNING`), returning `true` when a row was inserted or updated.
    pub async fn upsert_terminal_run_if_active(&self, run: &StoredRun) -> Result<bool> {
        let now = unix_now_ms() as i64;
        let eval_verdicts_json = if run.eval_verdicts_json.is_empty() {
            "[]"
        } else {
            run.eval_verdicts_json.as_str()
        };
        let res = sqlx::query(
            r#"
            INSERT INTO runs
                (run_id, repo_id, base_commit, virtual_tree_hash, state, patch_to_feedback_ms,
                 policy_json, steps_json, diagnostics_json, provenance_cas_hash,
                 provenance_bundle_cas_hash,
                 actor_json, actor_id, actor_kind, model_name, session_id, attempt_number,
                 tokens_saved, compute_vcpu_ms, cache_hits_exact, cache_hits_ast, cache_misses,
                 eval_verdicts_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(run_id) DO UPDATE SET
                repo_id = excluded.repo_id,
                base_commit = excluded.base_commit,
                virtual_tree_hash = excluded.virtual_tree_hash,
                state = excluded.state,
                patch_to_feedback_ms = excluded.patch_to_feedback_ms,
                policy_json = excluded.policy_json,
                steps_json = excluded.steps_json,
                diagnostics_json = excluded.diagnostics_json,
                provenance_cas_hash = excluded.provenance_cas_hash,
                provenance_bundle_cas_hash = excluded.provenance_bundle_cas_hash,
                actor_json = excluded.actor_json,
                actor_id = excluded.actor_id,
                actor_kind = excluded.actor_kind,
                model_name = excluded.model_name,
                session_id = excluded.session_id,
                attempt_number = excluded.attempt_number,
                tokens_saved = excluded.tokens_saved,
                compute_vcpu_ms = excluded.compute_vcpu_ms,
                cache_hits_exact = excluded.cache_hits_exact,
                cache_hits_ast = excluded.cache_hits_ast,
                cache_misses = excluded.cache_misses,
                eval_verdicts_json = excluded.eval_verdicts_json
            WHERE runs.state IN ('QUEUED', 'RUNNING')
            "#,
        )
        .bind(&run.run_id)
        .bind(&run.repo_id)
        .bind(&run.base_commit)
        .bind(&run.virtual_tree_hash)
        .bind(&run.state)
        .bind(run.patch_to_feedback_ms as i64)
        .bind(&run.policy_json)
        .bind(&run.steps_json)
        .bind(&run.diagnostics_json)
        .bind(&run.provenance_cas_hash)
        .bind(&run.provenance_bundle_cas_hash)
        .bind(&run.actor_json)
        .bind(&run.actor_id)
        .bind(&run.actor_kind)
        .bind(&run.model_name)
        .bind(&run.session_id)
        .bind(run.attempt_number as i64)
        .bind(run.tokens_saved as i64)
        .bind(run.compute_vcpu_ms as i64)
        .bind(run.cache_hits_exact as i64)
        .bind(run.cache_hits_ast as i64)
        .bind(run.cache_misses as i64)
        .bind(eval_verdicts_json)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Atomically assigns the next per-session `attempt_number` inside `BEGIN IMMEDIATE`
    /// and upserts `run` while preserving `created_at` on updates.
    pub async fn upsert_run_with_attempt(&self, run: &StoredRun) -> Result<u64> {
        let Some(sid) = run
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            self.upsert_run(run).await?;
            return Ok(run.attempt_number);
        };
        if matches!(run.state.as_str(), "QUEUED" | "RUNNING") {
            self.upsert_run(run).await?;
            return Ok(run.attempt_number);
        }

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let existing_attempt: Option<i64> =
            sqlx::query_scalar("SELECT attempt_number FROM runs WHERE run_id = ?")
                .bind(&run.run_id)
                .fetch_optional(&mut *tx)
                .await?;
        let assigned = if let Some(existing) = existing_attempt
            && existing > 0
        {
            existing as u64
        } else {
            let prior: i64 = sqlx::query_scalar(
                "SELECT MAX(COALESCE(MAX(attempt_number), 0), COUNT(*)) FROM runs WHERE session_id = ? AND state NOT IN ('QUEUED', 'RUNNING') AND run_id != ?",
            )
            .bind(sid)
            .bind(&run.run_id)
            .fetch_one(&mut *tx)
            .await?;
            (prior.max(0) as u64).saturating_add(1)
        };
        let now = unix_now_ms() as i64;
        execute_upsert_run(&mut *tx, run, assigned, now).await?;
        tx.commit().await?;
        Ok(assigned)
    }

    pub async fn get_run(&self, run_id: &str) -> Result<Option<StoredRun>> {
        let row = sqlx::query(
            r#"
            SELECT run_id, repo_id, base_commit, virtual_tree_hash, state, patch_to_feedback_ms,
                   policy_json, steps_json, diagnostics_json, provenance_cas_hash,
                   provenance_bundle_cas_hash,
                   actor_json, actor_id, actor_kind, model_name, session_id, attempt_number,
                   tokens_saved, compute_vcpu_ms, cache_hits_exact, cache_hits_ast, cache_misses,
                   eval_verdicts_json
            FROM runs WHERE run_id = ?
            "#,
        )
        .bind(run_id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| StoredRun {
            run_id: r.get("run_id"),
            repo_id: r.get("repo_id"),
            base_commit: r.get("base_commit"),
            virtual_tree_hash: r.get("virtual_tree_hash"),
            state: r.get("state"),
            patch_to_feedback_ms: r.get::<i64, _>("patch_to_feedback_ms") as u64,
            policy_json: r.get("policy_json"),
            steps_json: r.get("steps_json"),
            diagnostics_json: r.get("diagnostics_json"),
            provenance_cas_hash: r.get("provenance_cas_hash"),
            provenance_bundle_cas_hash: r.get("provenance_bundle_cas_hash"),
            actor_json: r.get("actor_json"),
            actor_id: r.get("actor_id"),
            actor_kind: r.get("actor_kind"),
            model_name: r.get("model_name"),
            session_id: r.get("session_id"),
            attempt_number: r.get::<i64, _>("attempt_number") as u64,
            tokens_saved: r.get::<i64, _>("tokens_saved") as u64,
            compute_vcpu_ms: r.get::<i64, _>("compute_vcpu_ms") as u64,
            cache_hits_exact: r.get::<i64, _>("cache_hits_exact") as u64,
            cache_hits_ast: r.get::<i64, _>("cache_hits_ast") as u64,
            cache_misses: r.get::<i64, _>("cache_misses") as u64,
            eval_verdicts_json: r.get("eval_verdicts_json"),
        }))
    }

    /// Lists recent runs ordered newest-first (`created_at DESC, rowid DESC`), with optional
    /// exact `repo_id` and case-insensitive `state` filters.
    ///
    /// A `limit` of `0` defaults to `25`; values above `200` are clamped to `200`.
    pub async fn list_runs(
        &self,
        repo_id: Option<&str>,
        state: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RunSummaryRow>> {
        let clamped_limit = clamp_list_runs_limit(limit);
        let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            "SELECT run_id, repo_id, base_commit, state, patch_to_feedback_ms, created_at, \
                    actor_id, actor_kind, \
                    CASE WHEN json_valid(policy_json) AND json_type(policy_json, '$.decision') = 'text' \
                         THEN json_extract(policy_json, '$.decision') ELSE NULL END AS policy_decision, \
                    CASE WHEN json_valid(policy_json) AND json_type(policy_json, '$.risk_level') = 'text' \
                         THEN json_extract(policy_json, '$.risk_level') ELSE NULL END AS policy_risk_level, \
                    cache_hits_exact, cache_hits_ast, cache_misses \
             FROM runs WHERE 1 = 1",
        );
        if let Some(repo) = repo_id.map(str::trim).filter(|s| !s.is_empty()) {
            qb.push(" AND repo_id = ");
            qb.push_bind(repo);
        }
        if let Some(st) = state.map(str::trim).filter(|s| !s.is_empty()) {
            qb.push(" AND UPPER(state) = ");
            qb.push_bind(st.to_ascii_uppercase());
        }
        qb.push(" ORDER BY created_at DESC, rowid DESC LIMIT ");
        qb.push_bind(clamped_limit);

        let rows = qb.build().fetch_all(&self.pool).await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let decision_raw: Option<String> = r.get("policy_decision");
            let risk_raw: Option<String> = r.get("policy_risk_level");
            let decision = normalize_policy_decision(decision_raw.as_deref());
            let risk_level = normalize_policy_text(risk_raw.as_deref());
            out.push(RunSummaryRow {
                run_id: r.get("run_id"),
                repo_id: r.get("repo_id"),
                base_commit: r.get("base_commit"),
                state: r.get("state"),
                patch_to_feedback_ms: r.get::<i64, _>("patch_to_feedback_ms").max(0) as u64,
                created_at_ms: r.get("created_at"),
                actor_id: r.get("actor_id"),
                actor_kind: r.get("actor_kind"),
                decision,
                risk_level,
                cache_hits_exact: r.get::<i64, _>("cache_hits_exact").max(0) as u64,
                cache_hits_ast: r.get::<i64, _>("cache_hits_ast").max(0) as u64,
                cache_misses: r.get::<i64, _>("cache_misses").max(0) as u64,
            });
        }
        Ok(out)
    }

    /// Transitions any orphaned `QUEUED` or `RUNNING` rows left behind by an abrupt crash to `FAILED`.
    pub async fn reconcile_orphaned_runs(&self) -> Result<u64> {
        let res = sqlx::query(
            "UPDATE runs SET state = 'FAILED' WHERE state = 'QUEUED' OR state = 'RUNNING'",
        )
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    /// Inserts validated per-mutant cache entries (`"caught"` or `"unviable"` only) inside a
    /// single `BEGIN IMMEDIATE` transaction. Entries with invalid keys, empty `repo_id`, or
    /// non-cacheable outcomes (`"missed"`, `"timeout"`, etc.) are skipped silently.
    pub async fn put_mutant_outcomes(&self, entries: &[StoredMutantOutcome]) -> Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        let now_ms = i64::try_from(unix_now_ms()).unwrap_or(i64::MAX);
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let mut inserted = 0usize;
        for entry in entries {
            if !is_valid_mutant_key(&entry.mutant_key)
                || !is_cacheable_mutant_outcome(&entry.outcome)
                || entry.repo_id.trim().is_empty()
            {
                continue;
            }
            let duration_i64 = i64::try_from(entry.duration_ms).unwrap_or(i64::MAX);
            sqlx::query(
                r#"
                INSERT OR REPLACE INTO mutant_cache (
                    mutant_key, repo_id, outcome, package_name, mutated_file,
                    mutant_name, duration_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                "#,
            )
            .bind(&entry.mutant_key)
            .bind(&entry.repo_id)
            .bind(&entry.outcome)
            .bind(&entry.package_name)
            .bind(&entry.mutated_file)
            .bind(&entry.mutant_name)
            .bind(duration_i64)
            .bind(now_ms)
            .execute(&mut *tx)
            .await?;
            inserted += 1;
        }
        tx.commit().await?;
        Ok(inserted)
    }

    /// Fetches cached per-mutant outcomes for the requested `keys` in parameterized chunks.
    pub async fn get_mutant_outcomes(
        &self,
        keys: &[String],
    ) -> Result<HashMap<String, StoredMutantOutcome>> {
        let mut out = HashMap::new();
        for chunk in keys.chunks(500) {
            let valid: Vec<&str> = chunk
                .iter()
                .map(String::as_str)
                .filter(|k| is_valid_mutant_key(k))
                .collect();
            if valid.is_empty() {
                continue;
            }
            let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                "SELECT mutant_key, repo_id, outcome, package_name, mutated_file, mutant_name, duration_ms \
                 FROM mutant_cache WHERE mutant_key IN (",
            );
            let mut sep = qb.separated(", ");
            for k in &valid {
                sep.push_bind(*k);
            }
            sep.push_unseparated(")");
            let rows = qb.build().fetch_all(&self.pool).await?;
            for r in rows {
                let item = StoredMutantOutcome {
                    mutant_key: r.get("mutant_key"),
                    repo_id: r.get("repo_id"),
                    outcome: r.get("outcome"),
                    package_name: r.get("package_name"),
                    mutated_file: r.get("mutated_file"),
                    mutant_name: r.get("mutant_name"),
                    duration_ms: r.get::<i64, _>("duration_ms").max(0) as u64,
                };
                out.insert(item.mutant_key.clone(), item);
            }
        }
        Ok(out)
    }

    /// Lists up to `limit` most recently recorded mutant outcomes for `repo_id`.
    pub async fn list_mutant_outcomes_for_repo(
        &self,
        repo_id: &str,
        limit: usize,
    ) -> Result<Vec<StoredMutantOutcome>> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = sqlx::query(
            r#"
            SELECT mutant_key, repo_id, outcome, package_name, mutated_file, mutant_name, duration_ms
            FROM mutant_cache
            WHERE repo_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            "#,
        )
        .bind(repo_id)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| StoredMutantOutcome {
                mutant_key: r.get("mutant_key"),
                repo_id: r.get("repo_id"),
                outcome: r.get("outcome"),
                package_name: r.get("package_name"),
                mutated_file: r.get("mutated_file"),
                mutant_name: r.get("mutant_name"),
                duration_ms: r.get::<i64, _>("duration_ms").max(0) as u64,
            })
            .collect())
    }

    /// Computes median live (non-cached, non-cancelled) execution duration in milliseconds per
    /// `step_id` across the last `limit_runs` terminal (`PASSED`/`FAILED`) runs for `repo_id`.
    pub async fn recent_step_durations_ms(
        &self,
        repo_id: &str,
        limit_runs: usize,
    ) -> Result<HashMap<String, u64>> {
        let limit_i64 = i64::try_from(limit_runs).unwrap_or(i64::MAX);
        let rows = sqlx::query(
            r#"
            SELECT
                json_extract(j.value, '$.step_id') AS step_id,
                json_extract(j.value, '$.duration_ms') AS duration_ms
            FROM (
                SELECT steps_json
                FROM runs
                WHERE repo_id = ? AND state IN ('PASSED', 'FAILED')
                ORDER BY created_at DESC
                LIMIT ?
            ) r,
            json_each(
                CASE
                    WHEN json_valid(r.steps_json) AND json_type(r.steps_json) = 'array'
                        THEN r.steps_json
                    ELSE '[]'
                END
            ) j
            WHERE json_type(j.value) = 'object'
              AND json_type(j.value, '$.step_id') = 'text'
              AND json_type(j.value, '$.duration_ms') = 'integer'
              AND json_extract(j.value, '$.cache_hit') = 'NONE'
              AND COALESCE(json_extract(j.value, '$.state'), '') != 'CANCELLED'
              AND json_extract(j.value, '$.duration_ms') > 0
            "#,
        )
        .bind(repo_id)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await?;

        let mut samples_by_step: HashMap<String, Vec<u64>> = HashMap::new();
        for row in rows {
            let step_id: String = row.get("step_id");
            let duration_ms = row.get::<i64, _>("duration_ms").max(0) as u64;
            if !step_id.is_empty() {
                samples_by_step
                    .entry(step_id)
                    .or_default()
                    .push(duration_ms);
            }
        }

        let mut medians = HashMap::with_capacity(samples_by_step.len());
        for (step_id, mut samples) in samples_by_step {
            samples.sort_unstable();
            let mid = samples.len() / 2;
            let median = if samples.len() % 2 == 1 {
                samples.get(mid).copied().unwrap_or(0)
            } else {
                let lo = mid.checked_sub(1).and_then(|i| samples.get(i)).copied();
                let hi = samples.get(mid).copied();
                match (lo, hi) {
                    (Some(a), Some(b)) => a.saturating_add(b) / 2,
                    _ => 0,
                }
            };
            medians.insert(step_id, median);
        }
        Ok(medians)
    }

    /// Persists a queued step concurrency ticket in SQLite WAL.
    pub async fn enqueue_step_queue_entry(&self, entry: &StoredStepQueueEntry) -> Result<()> {
        let weight = i64::from(entry.weight.max(1));
        let enqueued_at = i64::try_from(entry.enqueued_at_unix_ms).unwrap_or(i64::MAX);
        let started_at = entry
            .started_at_unix_ms
            .map(|v| i64::try_from(v).unwrap_or(i64::MAX));
        sqlx::query(
            r#"
            INSERT INTO step_queue_entries (
                ticket_id, run_id, repo_id, pr_key, step_id, concurrency_group,
                weight, state, enqueued_at_unix_ms, started_at_unix_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ticket_id) DO UPDATE SET
                state = excluded.state,
                started_at_unix_ms = excluded.started_at_unix_ms
            "#,
        )
        .bind(&entry.ticket_id)
        .bind(&entry.run_id)
        .bind(&entry.repo_id)
        .bind(&entry.pr_key)
        .bind(&entry.step_id)
        .bind(&entry.concurrency_group)
        .bind(weight)
        .bind(&entry.state)
        .bind(enqueued_at)
        .bind(started_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Transitions a persisted step queue ticket to `RUNNING` and records `started_at_unix_ms`.
    pub async fn mark_step_queue_entry_running(
        &self,
        ticket_id: &str,
        started_at_unix_ms: u64,
    ) -> Result<bool> {
        let started = i64::try_from(started_at_unix_ms).unwrap_or(i64::MAX);
        let res = sqlx::query(
            "UPDATE step_queue_entries SET state = 'RUNNING', started_at_unix_ms = ? WHERE ticket_id = ?",
        )
        .bind(started)
        .bind(ticket_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Removes a step queue ticket row once the permit is released or cancelled.
    pub async fn delete_step_queue_entry(&self, ticket_id: &str) -> Result<bool> {
        let res = sqlx::query("DELETE FROM step_queue_entries WHERE ticket_id = ?")
            .bind(ticket_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Lists all persisted step queue entries ordered by enqueue time and ticket ID.
    pub async fn list_step_queue_entries(&self) -> Result<Vec<StoredStepQueueEntry>> {
        let rows = sqlx::query(
            r#"
            SELECT ticket_id, run_id, repo_id, pr_key, step_id, concurrency_group,
                   weight, state, enqueued_at_unix_ms, started_at_unix_ms
            FROM step_queue_entries
            ORDER BY enqueued_at_unix_ms ASC, ticket_id ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| StoredStepQueueEntry {
                ticket_id: r.get("ticket_id"),
                run_id: r.get("run_id"),
                repo_id: r.get("repo_id"),
                pr_key: r.get("pr_key"),
                step_id: r.get("step_id"),
                concurrency_group: r.get("concurrency_group"),
                weight: u32::try_from(r.get::<i64, _>("weight").max(1)).unwrap_or(u32::MAX),
                state: r.get("state"),
                enqueued_at_unix_ms: u64::try_from(r.get::<i64, _>("enqueued_at_unix_ms"))
                    .unwrap_or(0),
                started_at_unix_ms: r
                    .get::<Option<i64>, _>("started_at_unix_ms")
                    .and_then(|v| u64::try_from(v).ok()),
            })
            .collect())
    }

    /// Clears stale step queue tickets left behind by an abrupt control-plane restart.
    pub async fn recover_stale_step_queue_entries(&self) -> Result<u64> {
        let res = sqlx::query("DELETE FROM step_queue_entries")
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    /// Counts persisted terminal runs for a given `session_id` (excluding transient `QUEUED`/`RUNNING` rows).
    pub async fn count_session_runs(&self, session_id: &str) -> Result<u64> {
        let sid = session_id.trim();
        if sid.is_empty() {
            return Ok(0);
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM runs WHERE session_id = ? AND state NOT IN ('QUEUED', 'RUNNING')",
        )
        .bind(sid)
        .fetch_one(&self.pool)
        .await?;
        Ok(count as u64)
    }

    /// Aggregates persistent Agentic FinOps telemetry in SQL across stored runs,
    /// optionally filtered by `repo_id` and `since_unix_ms`.
    pub async fn finops_summary(
        &self,
        repo_id: Option<&str>,
        since_unix_ms: Option<i64>,
    ) -> Result<FinOpsSummary> {
        let repo_filter = repo_id.map(str::trim).filter(|s| !s.is_empty());
        let mut tx = self.pool.begin().await?;

        // 1. Per-repo totals (summed into global totals)
        let mut repo_qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            r#"
            SELECT repo_id,
                   COUNT(*) AS runs,
                   SUM(CASE WHEN state = 'PASSED' THEN 1 ELSE 0 END) AS passed_runs,
                   SUM(CASE WHEN state = 'FAILED' THEN 1 ELSE 0 END) AS failed_runs,
                   SUM(CASE WHEN state = 'BLOCKED_BY_POLICY' THEN 1 ELSE 0 END) AS blocked_runs,
                   COALESCE(SUM(patch_to_feedback_ms), 0) AS total_patch_ms,
                   COALESCE(SUM(tokens_saved), 0) AS tokens_saved,
                   COALESCE(SUM(compute_vcpu_ms), 0) AS compute_vcpu_ms,
                   COALESCE(SUM(cache_hits_exact), 0) AS cache_hits_exact,
                   COALESCE(SUM(cache_hits_ast), 0) AS cache_hits_ast,
                   COALESCE(SUM(cache_misses), 0) AS cache_misses,
                   COALESCE(SUM(
                       MAX(
                           CASE
                               WHEN json_valid(steps_json) AND json_type(steps_json) = 'array'
                                   THEN json_array_length(steps_json)
                               ELSE 0
                           END,
                           cache_hits_exact + cache_hits_ast + cache_misses
                       )
                   ), 0) AS total_steps
            FROM runs
            WHERE state NOT IN ('QUEUED', 'RUNNING')
            "#,
        );
        push_runs_filters(&mut repo_qb, repo_filter, since_unix_ms);
        repo_qb.push(" GROUP BY repo_id ORDER BY repo_id ASC");
        let repo_rows = repo_qb.build().fetch_all(&mut *tx).await?;

        // 2. Global session convergence
        let mut sess_qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            r#"
            SELECT COUNT(*) AS total_sessions,
                   COALESCE(SUM(has_passed), 0) AS converged_sessions,
                   COALESCE(SUM(CASE WHEN has_passed = 1 THEN MAX(max_attempt, run_count) ELSE 0 END), 0) AS convergence_loops_sum
            FROM (
                SELECT session_id,
                       MAX(CASE WHEN state = 'PASSED' THEN 1 ELSE 0 END) AS has_passed,
                       COUNT(*) AS run_count,
                       MAX(attempt_number) AS max_attempt
                FROM runs
                WHERE state NOT IN ('QUEUED', 'RUNNING')
                  AND session_id IS NOT NULL
                  AND TRIM(session_id, ' ' || char(9) || char(10) || char(13)) != ''
            "#,
        );
        push_runs_filters(&mut sess_qb, repo_filter, since_unix_ms);
        sess_qb.push(" GROUP BY session_id)");
        let sess_row = sess_qb.build().fetch_one(&mut *tx).await?;

        // 3. Per-repo session abandonment
        let mut repo_sess_qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            r#"
            SELECT repo_id,
                   COUNT(*) AS total_sessions,
                   COALESCE(SUM(has_passed), 0) AS converged_sessions
            FROM (
                SELECT repo_id,
                       session_id,
                       MAX(CASE WHEN state = 'PASSED' THEN 1 ELSE 0 END) AS has_passed
                FROM runs
                WHERE state NOT IN ('QUEUED', 'RUNNING')
                  AND session_id IS NOT NULL
                  AND TRIM(session_id, ' ' || char(9) || char(10) || char(13)) != ''
            "#,
        );
        push_runs_filters(&mut repo_sess_qb, repo_filter, since_unix_ms);
        repo_sess_qb.push(" GROUP BY repo_id, session_id) GROUP BY repo_id ORDER BY repo_id ASC");
        let repo_sess_rows = repo_sess_qb.build().fetch_all(&mut *tx).await?;
        let mut repo_sessions: HashMap<String, (u64, u64)> = HashMap::new();
        for r in repo_sess_rows {
            repo_sessions.insert(
                r.get("repo_id"),
                (
                    r.get::<i64, _>("total_sessions") as u64,
                    r.get::<i64, _>("converged_sessions") as u64,
                ),
            );
        }

        // 4. Per-agent totals
        let mut agent_qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            r#"
            SELECT actor_id,
                   NULLIF(model_name, '') AS eff_model,
                   COUNT(*) AS runs,
                   SUM(CASE WHEN state = 'PASSED' THEN 1 ELSE 0 END) AS passed_runs,
                   SUM(CASE WHEN state = 'FAILED' THEN 1 ELSE 0 END) AS failed_runs,
                   SUM(CASE WHEN state = 'BLOCKED_BY_POLICY' THEN 1 ELSE 0 END) AS blocked_runs,
                   COALESCE(SUM(tokens_saved), 0) AS tokens_saved,
                   COALESCE(SUM(compute_vcpu_ms), 0) AS compute_vcpu_ms
            FROM runs
            WHERE state NOT IN ('QUEUED', 'RUNNING')
            "#,
        );
        push_runs_filters(&mut agent_qb, repo_filter, since_unix_ms);
        agent_qb.push(" GROUP BY actor_id, eff_model ORDER BY actor_id ASC, eff_model ASC");
        let agent_rows = agent_qb.build().fetch_all(&mut *tx).await?;

        // 5. Distinct GitHub PRs per repository (bounded cardinality: no pr_number label)
        let mut gh_prs_qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            r#"
            SELECT SUBSTR(session_id, 7, INSTR(SUBSTR(session_id, 7), '#') - 1) AS gh_repo,
                   COUNT(DISTINCT session_id) AS distinct_prs
            FROM runs
            WHERE state NOT IN ('QUEUED', 'RUNNING')
              AND session_id LIKE 'gh-pr-%#%'
              AND INSTR(SUBSTR(session_id, 7), '#') > 1
              AND LENGTH(SUBSTR(session_id, 7)) > INSTR(SUBSTR(session_id, 7), '#')
            "#,
        );
        push_runs_filters(&mut gh_prs_qb, repo_filter, since_unix_ms);
        gh_prs_qb.push(" GROUP BY gh_repo ORDER BY gh_repo ASC");
        let gh_pr_repo_rows = gh_prs_qb.build().fetch_all(&mut *tx).await?;

        // 6. GitHub PR terminal runs partitioned by (repo, state)
        let mut gh_pr_runs_qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            r#"
            SELECT SUBSTR(session_id, 7, INSTR(SUBSTR(session_id, 7), '#') - 1) AS gh_repo,
                   state,
                   COUNT(*) AS runs
            FROM runs
            WHERE state NOT IN ('QUEUED', 'RUNNING')
              AND session_id LIKE 'gh-pr-%#%'
              AND INSTR(SUBSTR(session_id, 7), '#') > 1
              AND LENGTH(SUBSTR(session_id, 7)) > INSTR(SUBSTR(session_id, 7), '#')
            "#,
        );
        push_runs_filters(&mut gh_pr_runs_qb, repo_filter, since_unix_ms);
        gh_pr_runs_qb.push(" GROUP BY gh_repo, state ORDER BY gh_repo ASC, state ASC");
        let gh_pr_run_rows = gh_pr_runs_qb.build().fetch_all(&mut *tx).await?;

        // 7. Terminal runs partitioned by trigger kind and state
        let mut trigger_qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            r#"
            SELECT CASE
                       WHEN session_id LIKE 'gh-pr-%#%'
                            AND INSTR(SUBSTR(session_id, 7), '#') > 1
                            AND LENGTH(SUBSTR(session_id, 7)) > INSTR(SUBSTR(session_id, 7), '#')
                           THEN 'github_pr'
                       WHEN session_id LIKE 'gh-branch-%@%'
                            AND INSTR(SUBSTR(session_id, 11), '@') > 1
                            AND LENGTH(SUBSTR(session_id, 11)) > INSTR(SUBSTR(session_id, 11), '@')
                           THEN 'github_branch'
                       WHEN session_id LIKE 'gh-tag-%@%'
                            AND INSTR(SUBSTR(session_id, 8), '@') > 1
                            AND LENGTH(SUBSTR(session_id, 8)) > INSTR(SUBSTR(session_id, 8), '@')
                           THEN 'github_tag'
                       WHEN session_id IS NULL
                            OR TRIM(session_id, ' ' || char(9) || char(10) || char(13)) = ''
                           THEN 'local'
                       ELSE 'other_session'
                   END AS trigger_kind,
                   state,
                   COUNT(*) AS runs
            FROM runs
            WHERE state NOT IN ('QUEUED', 'RUNNING')
            "#,
        );
        push_runs_filters(&mut trigger_qb, repo_filter, since_unix_ms);
        trigger_qb.push(" GROUP BY trigger_kind, state ORDER BY trigger_kind ASC, state ASC");
        let trigger_rows = trigger_qb.build().fetch_all(&mut *tx).await?;
        tx.commit().await?;

        let mut total_runs = 0u64;
        let mut passed_runs = 0u64;
        let mut failed_runs = 0u64;
        let mut blocked_runs = 0u64;
        let mut total_patch_ms = 0u64;
        let mut total_tokens_saved = 0u64;
        let mut total_compute_vcpu_ms = 0u64;
        let mut cache_hits_exact = 0u64;
        let mut cache_hits_ast = 0u64;
        let mut cache_misses = 0u64;
        let mut total_steps = 0u64;

        let mut by_repo = Vec::with_capacity(repo_rows.len());
        for r in repo_rows {
            let repo_name: String = r.get("repo_id");
            let runs = r.get::<i64, _>("runs") as u64;
            let passed = r.get::<i64, _>("passed_runs") as u64;
            let failed = r.get::<i64, _>("failed_runs") as u64;
            let blocked = r.get::<i64, _>("blocked_runs") as u64;
            let patch_ms = r.get::<i64, _>("total_patch_ms") as u64;
            let tokens = r.get::<i64, _>("tokens_saved") as u64;
            let vcpu_ms = r.get::<i64, _>("compute_vcpu_ms") as u64;
            let exact = r.get::<i64, _>("cache_hits_exact") as u64;
            let ast = r.get::<i64, _>("cache_hits_ast") as u64;
            let misses = r.get::<i64, _>("cache_misses") as u64;
            let steps = r.get::<i64, _>("total_steps") as u64;

            total_runs = total_runs.saturating_add(runs);
            passed_runs = passed_runs.saturating_add(passed);
            failed_runs = failed_runs.saturating_add(failed);
            blocked_runs = blocked_runs.saturating_add(blocked);
            total_patch_ms = total_patch_ms.saturating_add(patch_ms);
            total_tokens_saved = total_tokens_saved.saturating_add(tokens);
            total_compute_vcpu_ms = total_compute_vcpu_ms.saturating_add(vcpu_ms);
            cache_hits_exact = cache_hits_exact.saturating_add(exact);
            cache_hits_ast = cache_hits_ast.saturating_add(ast);
            cache_misses = cache_misses.saturating_add(misses);
            total_steps = total_steps.saturating_add(steps);

            let (repo_total_sessions, repo_converged) =
                repo_sessions.get(&repo_name).copied().unwrap_or((0, 0));
            let repo_abandoned = repo_total_sessions.saturating_sub(repo_converged);
            by_repo.push(RepoFinOpsSummary {
                repo_id: repo_name,
                runs,
                passed_runs: passed,
                failed_runs: failed,
                blocked_runs: blocked,
                tokens_saved: tokens,
                compute_vcpu_ms: vcpu_ms,
                cache_hits_exact: exact,
                cache_hits_ast: ast,
                cache_misses: misses,
                abandonment_rate: ratio_or_zero(repo_abandoned, repo_total_sessions),
            });
        }

        let total_sessions = sess_row.get::<i64, _>("total_sessions") as u64;
        let converged_sessions = sess_row.get::<i64, _>("converged_sessions") as u64;
        let convergence_loops_sum = sess_row.get::<i64, _>("convergence_loops_sum") as u64;
        let abandoned_sessions = total_sessions.saturating_sub(converged_sessions);

        let by_agent = agent_rows
            .into_iter()
            .map(|r| {
                let compute_vcpu_ms = r.get::<i64, _>("compute_vcpu_ms") as u64;
                AgentFinOpsSummary {
                    actor_id: r.get("actor_id"),
                    model_name: r.get("eff_model"),
                    runs: r.get::<i64, _>("runs") as u64,
                    passed_runs: r.get::<i64, _>("passed_runs") as u64,
                    failed_runs: r.get::<i64, _>("failed_runs") as u64,
                    blocked_runs: r.get::<i64, _>("blocked_runs") as u64,
                    tokens_saved: r.get::<i64, _>("tokens_saved") as u64,
                    compute_vcpu_ms,
                    compute_vcpu_seconds: compute_vcpu_ms as f64 / 1000.0,
                }
            })
            .collect();

        let github_prs_by_repo = gh_pr_repo_rows
            .into_iter()
            .map(|r| GitHubPrRepoSummary {
                repo: r.get("gh_repo"),
                distinct_prs: r.get::<i64, _>("distinct_prs") as u64,
            })
            .collect();
        let github_pr_runs = gh_pr_run_rows
            .into_iter()
            .map(|r| GitHubPrRunStateSummary {
                repo: r.get("gh_repo"),
                state: r.get("state"),
                runs: r.get::<i64, _>("runs") as u64,
            })
            .collect();
        let by_trigger = trigger_rows
            .into_iter()
            .map(|r| TriggerRunStateSummary {
                trigger: r.get("trigger_kind"),
                state: r.get("state"),
                runs: r.get::<i64, _>("runs") as u64,
            })
            .collect();

        let (cc_entries, cc_stored_bytes) = self.compiler_cache_stats().await?;

        Ok(FinOpsSummary {
            total_runs,
            passed_runs,
            failed_runs,
            blocked_runs,
            total_sessions,
            converged_sessions,
            abandoned_sessions,
            abandonment_rate: ratio_or_zero(abandoned_sessions, total_sessions),
            avg_convergence_loops: ratio_or_zero(convergence_loops_sum, converged_sessions),
            total_tokens_saved,
            total_compute_vcpu_ms,
            avg_patch_to_feedback_ms: ratio_or_zero(total_patch_ms, total_runs),
            cache_hits_exact,
            cache_hits_ast,
            cache_misses,
            total_steps,
            by_repo,
            by_agent,
            github_prs_by_repo,
            github_pr_runs,
            by_trigger,
            compiler_cache: CompilerCacheFinOpsSummary {
                entries: cc_entries,
                stored_bytes: cc_stored_bytes,
                ..Default::default()
            },
        })
    }

    /// Stores a remote `sccache` artifact in CAS blobs and indexes it in `compiler_cache`,
    /// holding an active-run guard across blob write/dedup and SQLite indexing so concurrent GC
    /// cannot unlink a deduplicated blob before the index row is committed.
    pub async fn put_compiler_cache_entry(
        &self,
        cache_key: &str,
        bytes: &[u8],
    ) -> Result<CompilerCacheMeta> {
        self.put_compiler_cache_entry_with_hook(cache_key, bytes, true, std::future::ready(()))
            .await
    }

    /// Inserts a remote `sccache` entry without overwriting an existing valid blob.
    /// If the existing row points to a missing blob on disk, it self-heals to the new valid blob.
    pub async fn put_compiler_cache_entry_if_absent(
        &self,
        cache_key: &str,
        bytes: &[u8],
    ) -> Result<CompilerCacheMeta> {
        self.put_compiler_cache_entry_with_hook(cache_key, bytes, false, std::future::ready(()))
            .await
    }

    async fn put_compiler_cache_entry_with_hook<F: std::future::Future<Output = ()>>(
        &self,
        cache_key: &str,
        bytes: &[u8],
        overwrite: bool,
        after_put_blob: F,
    ) -> Result<CompilerCacheMeta> {
        self.put_compiler_cache_entry_with_hooks(
            cache_key,
            bytes,
            overwrite,
            after_put_blob,
            std::future::ready(()),
        )
        .await
    }

    async fn put_compiler_cache_entry_with_hooks<
        F1: std::future::Future<Output = ()>,
        F2: std::future::Future<Output = ()>,
    >(
        &self,
        cache_key: &str,
        bytes: &[u8],
        overwrite: bool,
        after_put_blob: F1,
        after_missing_check: F2,
    ) -> Result<CompilerCacheMeta> {
        if !is_valid_compiler_cache_key(cache_key) {
            anyhow::bail!("invalid compiler cache key");
        }
        let active_guard = self.enter_active_run();
        let (cas_hash, written_bytes) = self.put_blob_inner(bytes).await?;
        after_put_blob.await;
        let now_ms = i64::try_from(unix_now_ms()).unwrap_or(i64::MAX);
        let size_bytes = bytes.len() as u64;
        if overwrite {
            let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
            let hash_already_indexed = compiler_cache_has_hash(&mut *tx, &cas_hash).await?;
            sqlx::query(
                r#"
                INSERT INTO compiler_cache (cache_key, cas_hash, size_bytes, created_at, last_accessed_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    cas_hash = excluded.cas_hash,
                    size_bytes = excluded.size_bytes,
                    last_accessed_at = excluded.last_accessed_at
                "#,
            )
            .bind(cache_key)
            .bind(&cas_hash)
            .bind(size_bytes as i64)
            .bind(now_ms)
            .bind(now_ms)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            drop(active_guard);
            self.notify_write(CasWriteDelta {
                total_cas_bytes: written_bytes,
                compiler_cache_bytes: if hash_already_indexed { 0 } else { size_bytes },
            });
            return Ok(CompilerCacheMeta {
                cache_key: cache_key.to_string(),
                cas_hash,
                size_bytes,
                created_at: now_ms,
                last_accessed_at: now_ms,
            });
        }

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let hash_already_indexed = compiler_cache_has_hash(&mut *tx, &cas_hash).await?;
        let inserted = sqlx::query(
            r#"
            INSERT INTO compiler_cache (cache_key, cas_hash, size_bytes, created_at, last_accessed_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(cache_key) DO NOTHING
            "#,
        )
        .bind(cache_key)
        .bind(&cas_hash)
        .bind(size_bytes as i64)
        .bind(now_ms)
        .bind(now_ms)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if inserted > 0 {
            tx.commit().await?;
            drop(active_guard);
            self.notify_write(CasWriteDelta {
                total_cas_bytes: written_bytes,
                compiler_cache_bytes: if hash_already_indexed { 0 } else { size_bytes },
            });
            return Ok(CompilerCacheMeta {
                cache_key: cache_key.to_string(),
                cas_hash,
                size_bytes,
                created_at: now_ms,
                last_accessed_at: now_ms,
            });
        }
        let existing = fetch_compiler_cache_meta(&mut *tx, cache_key)
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("compiler_cache row missing after conflict for {cache_key}")
            })?;
        tx.commit().await?;

        let existing_present = match Sha256Digest::parse(&existing.cas_hash) {
            Ok(d) => fs::try_exists(self.objects_dir.join(d.relative_object_path()))
                .await
                .unwrap_or(false),
            Err(_) => false,
        };
        if existing_present {
            drop(active_guard);
            self.notify_write(CasWriteDelta {
                total_cas_bytes: written_bytes,
                compiler_cache_bytes: 0,
            });
            return Ok(existing);
        }

        after_missing_check.await;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let hash_already_indexed = compiler_cache_has_hash(&mut *tx, &cas_hash).await?;
        let updated = sqlx::query(
            r#"
            UPDATE compiler_cache
            SET cas_hash = ?, size_bytes = ?, last_accessed_at = ?
            WHERE cache_key = ? AND cas_hash = ?
            "#,
        )
        .bind(&cas_hash)
        .bind(size_bytes as i64)
        .bind(now_ms)
        .bind(cache_key)
        .bind(&existing.cas_hash)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let mutated = if updated > 0 {
            true
        } else {
            sqlx::query(
                r#"
                INSERT INTO compiler_cache (cache_key, cas_hash, size_bytes, created_at, last_accessed_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO NOTHING
                "#,
            )
            .bind(cache_key)
            .bind(&cas_hash)
            .bind(size_bytes as i64)
            .bind(now_ms)
            .bind(now_ms)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                > 0
        };
        let final_meta = fetch_compiler_cache_meta(&mut *tx, cache_key)
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("compiler_cache row missing after heal/reinsert for {cache_key}")
            })?;
        tx.commit().await?;
        drop(active_guard);
        self.notify_write(CasWriteDelta {
            total_cas_bytes: written_bytes,
            compiler_cache_bytes: if mutated && !hash_already_indexed {
                size_bytes
            } else {
                0
            },
        });
        Ok(final_meta)
    }

    /// Looks up metadata for a remote `sccache` entry without reading blob bytes.
    pub async fn head_compiler_cache_entry(
        &self,
        cache_key: &str,
    ) -> Result<Option<CompilerCacheMeta>> {
        if !is_valid_compiler_cache_key(cache_key) {
            anyhow::bail!("invalid compiler cache key");
        }
        fetch_compiler_cache_meta(&self.pool, cache_key).await
    }

    async fn self_heal_missing_compiler_cache_row(
        &self,
        cache_key: &str,
        cas_hash: &str,
    ) -> Result<u64> {
        let res = sqlx::query("DELETE FROM compiler_cache WHERE cache_key = ? AND cas_hash = ?")
            .bind(cache_key)
            .bind(cas_hash)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    /// Reads a remote `sccache` entry's metadata and bytes, self-healing orphaned index rows
    /// when the backing CAS blob is missing on disk.
    pub async fn get_compiler_cache_entry(
        &self,
        cache_key: &str,
    ) -> Result<Option<(CompilerCacheMeta, Vec<u8>)>> {
        let Some(mut meta) = self.head_compiler_cache_entry(cache_key).await? else {
            return Ok(None);
        };
        let bytes = match self.get_blob(&meta.cas_hash).await {
            Ok(b) => b,
            Err(err) => {
                let is_not_found = err.chain().any(|cause| {
                    matches!(
                        cause.downcast_ref::<CasError>(),
                        Some(CasError::MissingBlob { .. })
                    )
                });
                if is_not_found {
                    self.self_heal_missing_compiler_cache_row(cache_key, &meta.cas_hash)
                        .await?;
                    return Ok(None);
                }
                return Err(err);
            }
        };
        let now_ms = i64::try_from(unix_now_ms()).unwrap_or(i64::MAX);
        if now_ms.saturating_sub(meta.last_accessed_at) >= COMPILER_CACHE_TOUCH_INTERVAL_MS {
            sqlx::query("UPDATE compiler_cache SET last_accessed_at = ? WHERE cache_key = ?")
                .bind(now_ms)
                .bind(cache_key)
                .execute(&self.pool)
                .await?;
            meta.last_accessed_at = now_ms;
        }
        Ok(Some((meta, bytes)))
    }

    /// Returns `(entry_count, total_stored_bytes)` across all indexed `compiler_cache` entries.
    pub async fn compiler_cache_stats(&self) -> Result<(u64, u64)> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS total_bytes FROM compiler_cache",
        )
        .fetch_one(&self.pool)
        .await?;
        let count = row.get::<i64, _>("cnt").max(0) as u64;
        let stored_bytes = row.get::<i64, _>("total_bytes").max(0) as u64;
        Ok((count, stored_bytes))
    }

    /// Returns deduplicated byte total across distinct `cas_hash` values in `compiler_cache`.
    pub async fn compiler_cache_distinct_bytes(&self) -> Result<u64> {
        let row = sqlx::query(
            "SELECT COALESCE(SUM(size_bytes), 0) AS total_bytes FROM (SELECT cas_hash, MAX(size_bytes) AS size_bytes FROM compiler_cache GROUP BY cas_hash)",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(row.get::<i64, _>("total_bytes").max(0) as u64)
    }

    /// Walks `cas/objects` and returns total bytes of published (non-`.`-prefixed) blob files.
    pub async fn cas_objects_disk_bytes(&self) -> Result<u64> {
        let objects_dir = self.objects_dir.clone();
        tokio::task::spawn_blocking(move || -> Result<u64> {
            let mut total = 0u64;
            for entry_res in walkdir::WalkDir::new(&objects_dir) {
                let entry = entry_res.map_err(|e| anyhow::anyhow!("walk CAS objects: {e}"))?;
                if !entry.file_type().is_file() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str() else {
                    continue;
                };
                if name.starts_with('.') {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    total = total.saturating_add(meta.len());
                }
            }
            Ok(total)
        })
        .await?
    }

    fn snapshot_pinned_hashes(&self) -> HashSet<String> {
        self.active_runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pinned_counts
            .keys()
            .cloned()
            .collect()
    }

    async fn evict_compiler_cache_to_quota(
        &self,
        max_bytes: u64,
        pinned_hashes: &HashSet<String>,
        batch_size: usize,
    ) -> Result<(u64, u64, HashSet<String>)> {
        self.evict_compiler_cache_to_quota_with_hooks(
            max_bytes,
            pinned_hashes,
            batch_size,
            std::future::ready(()),
            std::future::ready(()),
        )
        .await
    }

    async fn evict_compiler_cache_to_quota_with_hooks<
        F1: std::future::Future<Output = ()>,
        F2: std::future::Future<Output = ()>,
    >(
        &self,
        max_bytes: u64,
        pinned_hashes: &HashSet<String>,
        batch_size: usize,
        after_agg: F1,
        after_snapshot: F2,
    ) -> Result<(u64, u64, HashSet<String>)> {
        let mut read_tx = self.pool.begin().await?;
        let agg_rows = sqlx::query(
            "SELECT cas_hash, COUNT(*) AS cnt, MAX(size_bytes) AS sz FROM compiler_cache GROUP BY cas_hash",
        )
        .fetch_all(&mut *read_tx)
        .await?;
        after_agg.await;
        let mut ref_counts: HashMap<String, u64> = HashMap::new();
        let mut hash_sizes: HashMap<String, u64> = HashMap::new();
        for row in agg_rows {
            let raw_hash: String = row.get("cas_hash");
            let cnt = row.get::<i64, _>("cnt").max(0) as u64;
            let sz = row.get::<i64, _>("sz").max(0) as u64;
            let key =
                validate_sha256_hex(&raw_hash).unwrap_or_else(|_| raw_hash.to_ascii_lowercase());
            *ref_counts.entry(key.clone()).or_insert(0) += cnt;
            let entry_sz = hash_sizes.entry(key).or_insert(0);
            *entry_sz = (*entry_sz).max(sz);
        }
        let mut distinct_bytes: u64 = hash_sizes.values().copied().fold(0u64, u64::saturating_add);
        if distinct_bytes <= max_bytes {
            read_tx.commit().await?;
            return Ok((0, 0, HashSet::new()));
        }

        let mut planned_rc = ref_counts.clone();
        let mut to_delete: Vec<(i64, i64)> = Vec::new();
        let mut planned_entries: Vec<(i64, String)> = Vec::new();
        let mut last_ts = i64::MIN;
        let mut last_rowid = 0i64;
        'outer: loop {
            let rows = sqlx::query(
                "SELECT rowid, last_accessed_at, cas_hash FROM compiler_cache \
                 WHERE (last_accessed_at > ?) OR (last_accessed_at = ? AND rowid > ?) \
                 ORDER BY last_accessed_at ASC, rowid ASC LIMIT ?",
            )
            .bind(last_ts)
            .bind(last_ts)
            .bind(last_rowid)
            .bind(GC_PAGE_SIZE)
            .fetch_all(&mut *read_tx)
            .await?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                let rowid: i64 = row.get("rowid");
                let ts: i64 = row.get("last_accessed_at");
                let raw_hash: String = row.get("cas_hash");
                last_ts = ts;
                last_rowid = rowid;
                let key = validate_sha256_hex(&raw_hash)
                    .unwrap_or_else(|_| raw_hash.to_ascii_lowercase());
                if pinned_hashes.contains(&key) {
                    continue;
                }
                to_delete.push((rowid, ts));
                planned_entries.push((rowid, key.clone()));
                if let Some(rc) = planned_rc.get_mut(&key) {
                    *rc = rc.saturating_sub(1);
                    if *rc == 0 {
                        let sz = hash_sizes.get(&key).copied().unwrap_or(0);
                        distinct_bytes = distinct_bytes.saturating_sub(sz);
                    }
                }
                if distinct_bytes <= max_bytes {
                    break 'outer;
                }
            }
        }
        read_tx.commit().await?;

        after_snapshot.await;

        let deleted_rowids =
            delete_rowids_in_batches(&self.pool, "compiler_cache", &to_delete, batch_size).await?;
        let mut evicted_hashes: HashSet<String> = HashSet::new();
        let mut evicted_bytes = 0u64;
        for (rowid, key) in planned_entries {
            if deleted_rowids.contains(&rowid)
                && let Some(rc) = ref_counts.get_mut(&key)
            {
                *rc = rc.saturating_sub(1);
                if *rc == 0 {
                    let sz = hash_sizes.get(&key).copied().unwrap_or(0);
                    evicted_bytes = evicted_bytes.saturating_add(sz);
                    evicted_hashes.insert(key);
                }
            }
        }
        Ok((deleted_rowids.len() as u64, evicted_bytes, evicted_hashes))
    }

    async fn evict_all_caches_to_disk_quota(
        &self,
        max_bytes: u64,
        current_disk_bytes: u64,
        blob_sizes: &HashMap<[u8; 32], u64>,
        pinned_hashes: &HashSet<[u8; 32]>,
        batch_size: usize,
    ) -> Result<Option<(u64, u64, HashSet<[u8; 32]>)>> {
        self.evict_all_caches_to_disk_quota_with_hook(
            max_bytes,
            current_disk_bytes,
            blob_sizes,
            pinned_hashes,
            batch_size,
            std::future::ready(()),
        )
        .await
    }

    async fn evict_all_caches_to_disk_quota_with_hook<F: std::future::Future<Output = ()>>(
        &self,
        max_bytes: u64,
        current_disk_bytes: u64,
        blob_sizes: &HashMap<[u8; 32], u64>,
        pinned_hashes: &HashSet<[u8; 32]>,
        batch_size: usize,
        after_snapshot: F,
    ) -> Result<Option<(u64, u64, HashSet<[u8; 32]>)>> {
        if current_disk_bytes <= max_bytes {
            return Ok(None);
        }
        struct QuotaCandidate {
            ts: i64,
            is_compiler: bool,
            rowid: i64,
            hashes: Vec<[u8; 32]>,
        }

        let mut read_tx = self.pool.begin().await?;
        let mut protected_hashes = gc_collect_run_hashes_paged(&mut read_tx, GC_PAGE_SIZE).await?;
        protected_hashes.extend(pinned_hashes.iter().copied());

        let mut ref_counts: HashMap<[u8; 32], u64> = HashMap::new();
        let mut candidates: Vec<QuotaCandidate> = Vec::new();

        let mut last_cc_rowid = 0i64;
        loop {
            let rows = sqlx::query(
                "SELECT rowid, last_accessed_at, cas_hash FROM compiler_cache WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
            )
            .bind(last_cc_rowid)
            .bind(GC_PAGE_SIZE)
            .fetch_all(&mut *read_tx)
            .await?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                last_cc_rowid = row.get("rowid");
                let ts: i64 = row.get("last_accessed_at");
                let raw_hash: String = row.get("cas_hash");
                let mut hashes = Vec::new();
                if let Some(digest) = decode_sha256_bytes(&raw_hash) {
                    *ref_counts.entry(digest).or_insert(0) += 1;
                    hashes.push(digest);
                }
                candidates.push(QuotaCandidate {
                    ts,
                    is_compiler: true,
                    rowid: last_cc_rowid,
                    hashes,
                });
            }
        }

        let mut last_ac_rowid = 0i64;
        loop {
            let rows = sqlx::query(
                "SELECT rowid, COALESCE(NULLIF(last_accessed_at, 0), created_at) AS effective_ts, raw_log_cas_hash, outputs_json \
                 FROM action_cache WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
            )
            .bind(last_ac_rowid)
            .bind(GC_PAGE_SIZE)
            .fetch_all(&mut *read_tx)
            .await?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                last_ac_rowid = row.get("rowid");
                let ts: i64 = row.get("effective_ts");
                let mut hash_set: HashSet<[u8; 32]> = HashSet::new();
                let raw_log: String = row.get("raw_log_cas_hash");
                if let Some(digest) = decode_sha256_bytes(&raw_log) {
                    hash_set.insert(digest);
                }
                let outputs_json: Option<String> = row.get("outputs_json");
                if let Some(oj) = outputs_json {
                    extract_sha256_digests(&oj, &mut hash_set);
                }
                let hashes: Vec<[u8; 32]> = hash_set.into_iter().collect();
                for &h in &hashes {
                    *ref_counts.entry(h).or_insert(0) += 1;
                }
                candidates.push(QuotaCandidate {
                    ts,
                    is_compiler: false,
                    rowid: last_ac_rowid,
                    hashes,
                });
            }
        }
        read_tx.commit().await?;

        after_snapshot.await;

        candidates.sort_by_key(|c| (c.ts, c.is_compiler, c.rowid));

        let mut remaining_bytes = current_disk_bytes;
        let mut planned_rc = ref_counts.clone();
        let mut cc_targets: Vec<(i64, i64)> = Vec::new();
        let mut ac_targets: Vec<(i64, i64)> = Vec::new();
        let mut cc_planned: Vec<(i64, Vec<[u8; 32]>)> = Vec::new();
        let mut ac_planned: Vec<(i64, Vec<[u8; 32]>)> = Vec::new();

        for c in candidates {
            if remaining_bytes <= max_bytes {
                break;
            }
            if c.hashes.iter().any(|h| pinned_hashes.contains(h)) {
                continue;
            }
            if c.hashes.iter().all(|h| protected_hashes.contains(h)) {
                continue;
            }
            if c.is_compiler {
                cc_targets.push((c.rowid, c.ts));
                cc_planned.push((c.rowid, c.hashes.clone()));
            } else {
                ac_targets.push((c.rowid, c.ts));
                ac_planned.push((c.rowid, c.hashes.clone()));
            }
            for h in c.hashes {
                if let Some(rc) = planned_rc.get_mut(&h) {
                    *rc = rc.saturating_sub(1);
                    if *rc == 0 && !protected_hashes.contains(&h) {
                        let sz = blob_sizes.get(&h).copied().unwrap_or(0);
                        remaining_bytes = remaining_bytes.saturating_sub(sz);
                    }
                }
            }
        }

        if cc_targets.is_empty() && ac_targets.is_empty() {
            return Ok(None);
        }
        let deleted_cc =
            delete_rowids_in_batches(&self.pool, "compiler_cache", &cc_targets, batch_size).await?;
        let deleted_ac =
            delete_rowids_in_batches(&self.pool, "action_cache", &ac_targets, batch_size).await?;
        if deleted_cc.is_empty() && deleted_ac.is_empty() {
            return Ok(None);
        }

        let mut evicted_hashes: HashSet<[u8; 32]> = HashSet::new();
        let mut evicted_bytes = 0u64;
        for (rowid, hashes) in cc_planned {
            if deleted_cc.contains(&rowid) {
                for h in hashes {
                    if let Some(rc) = ref_counts.get_mut(&h) {
                        *rc = rc.saturating_sub(1);
                        if *rc == 0 && !protected_hashes.contains(&h) {
                            let sz = blob_sizes.get(&h).copied().unwrap_or(0);
                            evicted_bytes = evicted_bytes.saturating_add(sz);
                            evicted_hashes.insert(h);
                        }
                    }
                }
            }
        }
        for (rowid, hashes) in ac_planned {
            if deleted_ac.contains(&rowid) {
                for h in hashes {
                    if let Some(rc) = ref_counts.get_mut(&h) {
                        *rc = rc.saturating_sub(1);
                        if *rc == 0 && !protected_hashes.contains(&h) {
                            let sz = blob_sizes.get(&h).copied().unwrap_or(0);
                            evicted_bytes = evicted_bytes.saturating_add(sz);
                            evicted_hashes.insert(h);
                        }
                    }
                }
            }
        }

        Ok(Some((
            (deleted_cc.len() as u64).saturating_add(deleted_ac.len() as u64),
            evicted_bytes,
            evicted_hashes,
        )))
    }

    /// Prunes action_cache entries older than `max_age_secs` and removes unreferenced CAS blobs
    /// (protecting any blobs created or referenced during active in-flight runs).
    pub async fn gc(&self, max_age_secs: u64) -> Result<GcStats> {
        self.gc_with_grace(max_age_secs, 0).await
    }

    /// Prunes stale `action_cache` entries and unreferenced CAS blobs older than `min_blob_age_secs`,
    /// while preserving all blobs rooted in `action_cache`, `runs`, or active in-flight runs.
    pub async fn gc_with_grace(
        &self,
        max_age_secs: u64,
        min_blob_age_secs: u64,
    ) -> Result<GcStats> {
        self.gc_with_options(GcOptions {
            max_age_secs,
            min_blob_age_secs,
            runs_max_age_secs: None,
            compiler_cache_max_bytes: None,
            gc_max_bytes: None,
        })
        .await
    }

    /// Flushes and truncates the SQLite WAL file cleanly (e.g. during graceful shutdown).
    pub async fn checkpoint_wal_truncate(&self) -> Result<()> {
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE);")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Prunes stale `action_cache` entries, optional old terminal `runs` rows, stale `.tmp.` files,
    /// and unreferenced CAS blobs older than `opts.min_blob_age_secs`.
    pub async fn gc_with_options(&self, opts: GcOptions) -> Result<GcStats> {
        self.gc_snapshot_and_sweep(opts, std::future::ready(()))
            .await
    }

    async fn gc_snapshot_and_sweep(
        &self,
        opts: GcOptions,
        on_snapshot: impl std::future::Future<Output = ()>,
    ) -> Result<GcStats> {
        let now_ms = unix_now_ms();
        let (_gc_guard, start_epoch) = GcSweepGuard::enter(Arc::clone(&self.active_runs));
        let max_age_ms = opts.max_age_secs.saturating_mul(1_000);
        let cutoff_ms = i64::try_from(now_ms.saturating_sub(max_age_ms)).unwrap_or(i64::MAX);

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let res = sqlx::query("DELETE FROM action_cache WHERE created_at < ?")
            .bind(cutoff_ms)
            .execute(&mut *tx)
            .await?;
        let mut removed_cache_entries = res.rows_affected();
        let removed_compiler_cache =
            sqlx::query("DELETE FROM compiler_cache WHERE last_accessed_at < ?")
                .bind(cutoff_ms)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        removed_cache_entries = removed_cache_entries.saturating_add(removed_compiler_cache);

        sqlx::query("DELETE FROM mutant_cache WHERE created_at < ?")
            .bind(cutoff_ms)
            .execute(&mut *tx)
            .await?;

        let removed_runs = if let Some(runs_max_age_secs) = opts.runs_max_age_secs {
            let runs_cutoff_ms =
                i64::try_from(now_ms.saturating_sub(runs_max_age_secs.saturating_mul(1_000)))
                    .unwrap_or(i64::MAX);
            sqlx::query(
                "DELETE FROM runs WHERE created_at < ? AND state != 'QUEUED' AND state != 'RUNNING'",
            )
            .bind(runs_cutoff_ms)
            .execute(&mut *tx)
            .await?
            .rows_affected()
        } else {
            0
        };
        tx.commit().await?;

        let mut quota_evicted_entries = 0u64;
        let mut quota_evicted_bytes = 0u64;
        let mut quota_evicted_hashes: HashSet<String> = HashSet::new();
        let pinned_hashes = self.snapshot_pinned_hashes();
        if let Some(cc_cap) = opts.compiler_cache_max_bytes {
            let (ev_cnt, ev_bytes, ev_hashes) = self
                .evict_compiler_cache_to_quota(cc_cap, &pinned_hashes, GC_LRU_DELETE_BATCH_SIZE)
                .await?;
            quota_evicted_entries = quota_evicted_entries.saturating_add(ev_cnt);
            quota_evicted_bytes = quota_evicted_bytes.saturating_add(ev_bytes);
            quota_evicted_hashes.extend(ev_hashes);
        }

        let mut read_tx = self.pool.begin().await?;
        let live_hashes = gc_collect_live_hashes_paged(&mut read_tx, GC_PAGE_SIZE).await?;
        read_tx.commit().await?;

        on_snapshot.await;

        let explicit_grace = if opts.min_blob_age_secs > 0 {
            Some(now_ms.saturating_sub(opts.min_blob_age_secs.saturating_mul(1_000)))
        } else {
            None
        };
        let tmp_cutoff_ms = now_ms.saturating_sub(
            opts.min_blob_age_secs
                .max(DEFAULT_STALE_TMP_AGE_SECS)
                .saturating_mul(1_000),
        );

        let collect_sizes = opts.gc_max_bytes.is_some();
        let (mut removed_blobs, mut freed_bytes, mut cas_objects_bytes, blob_sizes) =
            sweep_cas_objects(
                self.objects_dir.clone(),
                Arc::clone(&self.active_runs),
                live_hashes,
                quota_evicted_hashes.clone(),
                explicit_grace,
                Some(tmp_cutoff_ms),
                start_epoch,
                now_ms,
                collect_sizes,
            )
            .await?;

        if let Some(total_cap) = opts.gc_max_bytes {
            let pinned_now: HashSet<[u8; 32]> = self
                .snapshot_pinned_hashes()
                .iter()
                .filter_map(|h| decode_sha256_bytes(h))
                .collect();
            let mut quota_evicted_digests: HashSet<[u8; 32]> = quota_evicted_hashes
                .iter()
                .filter_map(|h| decode_sha256_bytes(h))
                .collect();
            if let Some((ev_cnt, ev_bytes, ev_hashes)) = self
                .evict_all_caches_to_disk_quota(
                    total_cap,
                    cas_objects_bytes,
                    &blob_sizes,
                    &pinned_now,
                    GC_LRU_DELETE_BATCH_SIZE,
                )
                .await?
            {
                quota_evicted_entries = quota_evicted_entries.saturating_add(ev_cnt);
                quota_evicted_bytes = quota_evicted_bytes.saturating_add(ev_bytes);
                quota_evicted_digests.extend(ev_hashes);
                quota_evicted_hashes.extend(quota_evicted_digests.iter().map(hex::encode));
                let mut read_tx2 = self.pool.begin().await?;
                let live_after = gc_collect_live_hashes_paged(&mut read_tx2, GC_PAGE_SIZE).await?;
                read_tx2.commit().await?;
                let (rm2, freed2, disk2, _) = sweep_cas_objects(
                    self.objects_dir.clone(),
                    Arc::clone(&self.active_runs),
                    live_after,
                    quota_evicted_hashes,
                    explicit_grace,
                    None,
                    start_epoch,
                    now_ms,
                    false,
                )
                .await?;
                removed_blobs = removed_blobs.saturating_add(rm2);
                freed_bytes = freed_bytes.saturating_add(freed2);
                cas_objects_bytes = disk2;
            }
        }

        let compiler_cache_distinct_bytes = self.compiler_cache_distinct_bytes().await?;

        Ok(GcStats {
            removed_cache_entries,
            removed_runs,
            removed_blobs,
            freed_bytes,
            quota_evicted_entries,
            quota_evicted_bytes,
            compiler_cache_distinct_bytes,
            cas_objects_bytes,
        })
    }
}

async fn fetch_compiler_cache_meta<'e, E>(
    executor: E,
    cache_key: &str,
) -> Result<Option<CompilerCacheMeta>>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let row = sqlx::query(
        "SELECT cache_key, cas_hash, size_bytes, created_at, last_accessed_at FROM compiler_cache WHERE cache_key = ?",
    )
    .bind(cache_key)
    .fetch_optional(executor)
    .await?;
    Ok(row.map(|r| CompilerCacheMeta {
        cache_key: r.get("cache_key"),
        cas_hash: r.get("cas_hash"),
        size_bytes: r.get::<i64, _>("size_bytes").max(0) as u64,
        created_at: r.get("created_at"),
        last_accessed_at: r.get("last_accessed_at"),
    }))
}

async fn compiler_cache_has_hash<'e, E>(executor: E, cas_hash: &str) -> Result<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let exists: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM compiler_cache WHERE cas_hash = ? LIMIT 1")
            .bind(cas_hash)
            .fetch_optional(executor)
            .await?;
    Ok(exists.is_some())
}

async fn delete_rowids_in_batches(
    pool: &SqlitePool,
    table: &str,
    targets: &[(i64, i64)],
    batch_size: usize,
) -> Result<HashSet<i64>> {
    let delete_sql = match table {
        "compiler_cache" => "DELETE FROM compiler_cache WHERE rowid = ? AND last_accessed_at <= ?",
        "action_cache" => "DELETE FROM action_cache WHERE rowid = ? AND last_accessed_at <= ?",
        other => anyhow::bail!("unsupported table for batched delete: {other}"),
    };
    if targets.is_empty() {
        return Ok(HashSet::new());
    }
    let step = batch_size.max(1);
    let mut deleted = HashSet::new();
    for chunk in targets.chunks(step) {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        for &(rowid, expected_ts) in chunk {
            let affected = sqlx::query(delete_sql)
                .bind(rowid)
                .bind(expected_ts)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if affected > 0 {
                deleted.insert(rowid);
            }
        }
        tx.commit().await?;
    }
    Ok(deleted)
}

type CasSweepResult = (u64, u64, u64, HashMap<[u8; 32], u64>);

#[allow(clippy::too_many_arguments)]
async fn sweep_cas_objects(
    objects_dir: PathBuf,
    active_runs: Arc<Mutex<ActiveRunsState>>,
    live_hashes: HashSet<[u8; 32]>,
    quota_evicted_hashes: HashSet<String>,
    explicit_grace: Option<u64>,
    tmp_cutoff_ms: Option<u64>,
    start_epoch: u64,
    now_ms: u64,
    collect_sizes: bool,
) -> Result<CasSweepResult> {
    tokio::task::spawn_blocking(move || -> Result<CasSweepResult> {
        let mut removed = 0u64;
        let mut freed = 0u64;
        let mut remaining_bytes = 0u64;
        let mut blob_sizes: HashMap<[u8; 32], u64> = HashMap::new();
        for entry_res in walkdir::WalkDir::new(&objects_dir) {
            let entry = entry_res.map_err(|e| anyhow::anyhow!("walk CAS objects: {e}"))?;
            if !entry.file_type().is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str() else {
                continue;
            };
            if name.starts_with('.') {
                if !name.contains(".tmp.") {
                    continue;
                }
                let Some(cutoff_base) = tmp_cutoff_ms else {
                    continue;
                };
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                let mtime_ms = system_time_ms(meta.modified().ok());
                let guard = active_runs
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let preserve = match (
                    mtime_ms,
                    guard.protect_after_ms(Some(cutoff_base), start_epoch, now_ms),
                ) {
                    (Some(m), Some(cutoff)) => m >= cutoff,
                    _ => true,
                };
                if preserve {
                    continue;
                }
                if std::fs::remove_file(entry.path()).is_ok() {
                    removed += 1;
                    freed += meta.len();
                }
                continue;
            }
            let digest_opt = decode_sha256_bytes(name);
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let file_len = meta.len();
            if let Some(digest) = digest_opt
                && live_hashes.contains(&digest)
            {
                remaining_bytes = remaining_bytes.saturating_add(file_len);
                if collect_sizes {
                    blob_sizes.insert(digest, file_len);
                }
                continue;
            }
            let key = name.to_ascii_lowercase();
            let mtime_ms = system_time_ms(meta.modified().ok());
            let grace = if quota_evicted_hashes.contains(&key) {
                None
            } else {
                explicit_grace
            };
            // Hold `active_runs` lock across pin/grace verification and unlink so
            // concurrent `put_blob` deduplication cannot race with `remove_file`.
            let guard = active_runs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.should_preserve_blob(&key, mtime_ms, grace, start_epoch, now_ms) {
                drop(guard);
                remaining_bytes = remaining_bytes.saturating_add(file_len);
                if collect_sizes && let Some(digest) = digest_opt {
                    blob_sizes.insert(digest, file_len);
                }
                continue;
            }
            if std::fs::remove_file(entry.path()).is_ok() {
                removed += 1;
                freed += file_len;
            } else {
                remaining_bytes = remaining_bytes.saturating_add(file_len);
                if collect_sizes && let Some(digest) = digest_opt {
                    blob_sizes.insert(digest, file_len);
                }
            }
        }
        Ok((removed, freed, remaining_bytes, blob_sizes))
    })
    .await?
}

fn existing_blob_matches(
    meta: &cap_std::fs::Metadata,
    expected_len: u64,
    read_bytes: impl FnOnce() -> std::io::Result<Vec<u8>>,
    expected_hex: &str,
) -> bool {
    meta.is_file()
        && meta.len() == expected_len
        && read_bytes()
            .map(|existing| sha256_hex(&existing) == expected_hex)
            .unwrap_or(false)
}

fn sync_dir_path(path: &Path) -> std::io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

fn read_bounded_blob(
    mut reader: impl std::io::Read,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(CasError::BlobTooLarge {
            label: label.to_string(),
            max_bytes,
        }
        .into());
    }
    Ok(bytes)
}

fn system_time_ms(mtime: Option<std::time::SystemTime>) -> Option<u64> {
    mtime.map(|t| {
        t.duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    })
}

fn clamp_list_runs_limit(limit: usize) -> i64 {
    if limit == 0 {
        25
    } else {
        i64::try_from(limit.min(200)).unwrap_or(200)
    }
}

fn normalize_policy_text(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn normalize_policy_decision(raw: Option<&str>) -> Option<String> {
    normalize_policy_text(raw).map(|s| match s.as_str() {
        "HUMANREVIEWREQUIRED" => "HUMAN_REVIEW_REQUIRED".to_string(),
        "AUTOMERGE" => "AUTO_MERGE".to_string(),
        _ => s,
    })
}

fn push_runs_filters(
    qb: &mut sqlx::QueryBuilder<sqlx::Sqlite>,
    repo_filter: Option<&str>,
    since_unix_ms: Option<i64>,
) {
    if let Some(repo) = repo_filter {
        qb.push(" AND repo_id = ");
        qb.push_bind(repo);
    }
    if let Some(since) = since_unix_ms {
        qb.push(" AND created_at >= ");
        qb.push_bind(since);
    }
}

async fn execute_upsert_run<'e, E>(
    executor: E,
    run: &StoredRun,
    attempt_number: u64,
    now_ms: i64,
) -> Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let eval_verdicts_json = if run.eval_verdicts_json.is_empty() {
        "[]"
    } else {
        run.eval_verdicts_json.as_str()
    };
    sqlx::query(
        r#"
        INSERT INTO runs
            (run_id, repo_id, base_commit, virtual_tree_hash, state, patch_to_feedback_ms,
             policy_json, steps_json, diagnostics_json, provenance_cas_hash,
             provenance_bundle_cas_hash,
             actor_json, actor_id, actor_kind, model_name, session_id, attempt_number,
             tokens_saved, compute_vcpu_ms, cache_hits_exact, cache_hits_ast, cache_misses,
             eval_verdicts_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(run_id) DO UPDATE SET
            repo_id = excluded.repo_id,
            base_commit = excluded.base_commit,
            virtual_tree_hash = excluded.virtual_tree_hash,
            state = excluded.state,
            patch_to_feedback_ms = excluded.patch_to_feedback_ms,
            policy_json = excluded.policy_json,
            steps_json = excluded.steps_json,
            diagnostics_json = excluded.diagnostics_json,
            provenance_cas_hash = excluded.provenance_cas_hash,
            provenance_bundle_cas_hash = excluded.provenance_bundle_cas_hash,
            actor_json = excluded.actor_json,
            actor_id = excluded.actor_id,
            actor_kind = excluded.actor_kind,
            model_name = excluded.model_name,
            session_id = excluded.session_id,
            attempt_number = excluded.attempt_number,
            tokens_saved = excluded.tokens_saved,
            compute_vcpu_ms = excluded.compute_vcpu_ms,
            cache_hits_exact = excluded.cache_hits_exact,
            cache_hits_ast = excluded.cache_hits_ast,
            cache_misses = excluded.cache_misses,
            eval_verdicts_json = excluded.eval_verdicts_json
        "#,
    )
    .bind(&run.run_id)
    .bind(&run.repo_id)
    .bind(&run.base_commit)
    .bind(&run.virtual_tree_hash)
    .bind(&run.state)
    .bind(run.patch_to_feedback_ms as i64)
    .bind(&run.policy_json)
    .bind(&run.steps_json)
    .bind(&run.diagnostics_json)
    .bind(&run.provenance_cas_hash)
    .bind(&run.provenance_bundle_cas_hash)
    .bind(&run.actor_json)
    .bind(&run.actor_id)
    .bind(&run.actor_kind)
    .bind(&run.model_name)
    .bind(&run.session_id)
    .bind(attempt_number as i64)
    .bind(run.tokens_saved as i64)
    .bind(run.compute_vcpu_ms as i64)
    .bind(run.cache_hits_exact as i64)
    .bind(run.cache_hits_ast as i64)
    .bind(run.cache_misses as i64)
    .bind(eval_verdicts_json)
    .bind(now_ms)
    .execute(executor)
    .await?;
    Ok(())
}

async fn gc_collect_run_hashes_paged(
    conn: &mut sqlx::SqliteConnection,
    page_size: i64,
) -> Result<HashSet<[u8; 32]>> {
    let mut live_hashes: HashSet<[u8; 32]> = HashSet::new();
    let mut last_run_rowid = 0i64;
    loop {
        let rows = sqlx::query(
            "SELECT rowid, steps_json, provenance_cas_hash, provenance_bundle_cas_hash FROM runs WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
        )
        .bind(last_run_rowid)
        .bind(page_size)
        .fetch_all(&mut *conn)
        .await?;
        if rows.is_empty() {
            break;
        }
        for r in &rows {
            last_run_rowid = r.get("rowid");
            let s: String = r.get("steps_json");
            extract_sha256_digests(&s, &mut live_hashes);
            let prov: String = r.get("provenance_cas_hash");
            if let Some(digest) = decode_sha256_bytes(&prov) {
                live_hashes.insert(digest);
            }
            let prov_bundle: String = r.get("provenance_bundle_cas_hash");
            if let Some(digest) = decode_sha256_bytes(&prov_bundle) {
                live_hashes.insert(digest);
            }
        }
    }
    Ok(live_hashes)
}

async fn gc_collect_live_hashes_paged(
    conn: &mut sqlx::SqliteConnection,
    page_size: i64,
) -> Result<HashSet<[u8; 32]>> {
    let mut live_hashes = gc_collect_run_hashes_paged(&mut *conn, page_size).await?;
    let mut last_cache_rowid = 0i64;
    loop {
        let rows = sqlx::query(
            "SELECT rowid, raw_log_cas_hash, outputs_json FROM action_cache WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
        )
        .bind(last_cache_rowid)
        .bind(page_size)
        .fetch_all(&mut *conn)
        .await?;
        if rows.is_empty() {
            break;
        }
        for r in &rows {
            last_cache_rowid = r.get("rowid");
            let h: String = r.get("raw_log_cas_hash");
            if let Some(digest) = decode_sha256_bytes(&h) {
                live_hashes.insert(digest);
            }
            let outputs_json: Option<String> = r.get("outputs_json");
            if let Some(oj) = outputs_json {
                extract_sha256_digests(&oj, &mut live_hashes);
            }
        }
    }

    let mut last_cc_rowid = 0i64;
    loop {
        let rows = sqlx::query(
            "SELECT rowid, cas_hash FROM compiler_cache WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
        )
        .bind(last_cc_rowid)
        .bind(page_size)
        .fetch_all(&mut *conn)
        .await?;
        if rows.is_empty() {
            break;
        }
        for r in &rows {
            last_cc_rowid = r.get("rowid");
            let cc_hash: String = r.get("cas_hash");
            if let Some(digest) = decode_sha256_bytes(&cc_hash) {
                live_hashes.insert(digest);
            }
        }
    }
    Ok(live_hashes)
}

async fn apply_schema_migrations(pool: &SqlitePool) -> Result<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at INTEGER NOT NULL
        );
        "#,
    )
    .execute(&mut *tx)
    .await?;
    let applied_rows = sqlx::query("SELECT version FROM schema_migrations")
        .fetch_all(&mut *tx)
        .await?;
    let applied: HashSet<i64> = applied_rows
        .into_iter()
        .map(|r| r.get::<i64, _>("version"))
        .collect();
    let now = unix_now_ms() as i64;

    if !applied.contains(&1) {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS action_cache (
                action_key TEXT PRIMARY KEY,
                exit_code INTEGER NOT NULL,
                raw_log_cas_hash TEXT NOT NULL,
                distilled_json TEXT,
                duration_ms INTEGER NOT NULL,
                outputs_json TEXT,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                repo_id TEXT NOT NULL,
                base_commit TEXT NOT NULL,
                virtual_tree_hash TEXT NOT NULL,
                state TEXT NOT NULL,
                patch_to_feedback_ms INTEGER NOT NULL,
                policy_json TEXT NOT NULL,
                steps_json TEXT NOT NULL,
                diagnostics_json TEXT NOT NULL,
                provenance_cas_hash TEXT NOT NULL DEFAULT '',
                provenance_bundle_cas_hash TEXT NOT NULL DEFAULT '',
                actor_json TEXT NOT NULL DEFAULT '',
                actor_id TEXT NOT NULL DEFAULT '',
                actor_kind TEXT NOT NULL DEFAULT '',
                model_name TEXT,
                session_id TEXT,
                attempt_number INTEGER NOT NULL DEFAULT 0,
                tokens_saved INTEGER NOT NULL DEFAULT 0,
                compute_vcpu_ms INTEGER NOT NULL DEFAULT 0,
                cache_hits_exact INTEGER NOT NULL DEFAULT 0,
                cache_hits_ast INTEGER NOT NULL DEFAULT 0,
                cache_misses INTEGER NOT NULL DEFAULT 0,
                eval_verdicts_json TEXT NOT NULL DEFAULT '[]',
                created_at INTEGER NOT NULL
            );
            "#,
        )
        .execute(&mut *tx)
        .await?;
        record_migration(&mut tx, 1, "v1_initial_tables", now).await?;
    }

    if !applied.contains(&2) {
        let cols = sqlx::query("PRAGMA table_info(action_cache);")
            .fetch_all(&mut *tx)
            .await?;
        if !cols
            .iter()
            .any(|row| row.get::<String, _>("name") == "outputs_json")
        {
            sqlx::query("ALTER TABLE action_cache ADD COLUMN outputs_json TEXT;")
                .execute(&mut *tx)
                .await?;
        }
        record_migration(&mut tx, 2, "v2_action_cache_outputs_json", now).await?;
    }

    if !applied.contains(&3) {
        let cols = sqlx::query("PRAGMA table_info(runs);")
            .fetch_all(&mut *tx)
            .await?;
        let existing: HashSet<String> = cols
            .into_iter()
            .map(|row| row.get::<String, _>("name"))
            .collect();
        for &(col, alter_sql) in RUNS_MIGRATION_COLUMNS {
            if !existing.contains(col) {
                sqlx::query(alter_sql).execute(&mut *tx).await?;
            }
        }
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_runs_repo_created ON runs(repo_id, created_at);",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query("CREATE INDEX IF NOT EXISTS idx_runs_session_id ON runs(session_id);")
            .execute(&mut *tx)
            .await?;
        sqlx::query("CREATE INDEX IF NOT EXISTS idx_runs_created_at ON runs(created_at);")
            .execute(&mut *tx)
            .await?;
        record_migration(&mut tx, 3, "v3_runs_observability_and_indexes", now).await?;
    }

    if !applied.contains(&4) {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS step_queue_entries (
                ticket_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                repo_id TEXT NOT NULL,
                pr_key TEXT NOT NULL,
                step_id TEXT NOT NULL,
                concurrency_group TEXT NOT NULL,
                weight INTEGER NOT NULL DEFAULT 1,
                state TEXT NOT NULL,
                enqueued_at_unix_ms INTEGER NOT NULL,
                started_at_unix_ms INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_step_queue_group_state
                ON step_queue_entries(concurrency_group, state, enqueued_at_unix_ms);
            "#,
        )
        .execute(&mut *tx)
        .await?;
        record_migration(&mut tx, 4, "v4_step_queue_entries", now).await?;
    }

    if !applied.contains(&5) {
        let cols = sqlx::query("PRAGMA table_info(runs);")
            .fetch_all(&mut *tx)
            .await?;
        if !cols
            .iter()
            .any(|row| row.get::<String, _>("name") == "provenance_bundle_cas_hash")
        {
            sqlx::query(
                "ALTER TABLE runs ADD COLUMN provenance_bundle_cas_hash TEXT NOT NULL DEFAULT '';",
            )
            .execute(&mut *tx)
            .await?;
        }
        record_migration(&mut tx, 5, "v5_runs_provenance_bundle", now).await?;
    }

    if !applied.contains(&6) {
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_action_cache_created_at ON action_cache(created_at);",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_runs_state_created ON runs(state, created_at);",
        )
        .execute(&mut *tx)
        .await?;
        record_migration(&mut tx, 6, "v6_perf_indexes", now).await?;
    }

    if !applied.contains(&7) {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS compiler_cache (
                cache_key TEXT PRIMARY KEY,
                cas_hash TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                last_accessed_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_compiler_cache_last_accessed
                ON compiler_cache(last_accessed_at);
            CREATE INDEX IF NOT EXISTS idx_compiler_cache_cas_hash
                ON compiler_cache(cas_hash);
            "#,
        )
        .execute(&mut *tx)
        .await?;
        record_migration(&mut tx, 7, "v7_compiler_cache", now).await?;
    }

    if !applied.contains(&8) {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS mutant_cache (
                mutant_key TEXT PRIMARY KEY,
                repo_id TEXT NOT NULL,
                outcome TEXT NOT NULL,
                package_name TEXT NOT NULL,
                mutated_file TEXT NOT NULL,
                mutant_name TEXT NOT NULL,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_mutant_cache_repo_created
                ON mutant_cache(repo_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_mutant_cache_created_at
                ON mutant_cache(created_at);
            CREATE INDEX IF NOT EXISTS idx_runs_repo_state_created
                ON runs(repo_id, state, created_at DESC);
            "#,
        )
        .execute(&mut *tx)
        .await?;
        record_migration(&mut tx, 8, "v8_mutant_cache", now).await?;
    }

    if !applied.contains(&9) {
        let cols = sqlx::query("PRAGMA table_info(action_cache);")
            .fetch_all(&mut *tx)
            .await?;
        if !cols
            .iter()
            .any(|row| row.get::<String, _>("name") == "last_accessed_at")
        {
            sqlx::query(
                "ALTER TABLE action_cache ADD COLUMN last_accessed_at INTEGER NOT NULL DEFAULT 0;",
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE action_cache SET last_accessed_at = created_at WHERE last_accessed_at = 0;",
            )
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_action_cache_last_accessed ON action_cache(last_accessed_at);",
        )
        .execute(&mut *tx)
        .await?;
        record_migration(&mut tx, 9, "v9_action_cache_last_accessed", now).await?;
    }

    tx.commit().await?;
    Ok(())
}

async fn record_migration(
    conn: &mut sqlx::SqliteConnection,
    version: i64,
    name: &str,
    applied_at: i64,
) -> Result<()> {
    sqlx::query("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)")
        .bind(version)
        .bind(name)
        .bind(applied_at)
        .execute(conn)
        .await?;
    Ok(())
}

const RUNS_MIGRATION_COLUMNS: &[(&str, &str)] = &[
    (
        "provenance_cas_hash",
        "ALTER TABLE runs ADD COLUMN provenance_cas_hash TEXT NOT NULL DEFAULT '';",
    ),
    (
        "actor_json",
        "ALTER TABLE runs ADD COLUMN actor_json TEXT NOT NULL DEFAULT '';",
    ),
    (
        "actor_id",
        "ALTER TABLE runs ADD COLUMN actor_id TEXT NOT NULL DEFAULT '';",
    ),
    (
        "actor_kind",
        "ALTER TABLE runs ADD COLUMN actor_kind TEXT NOT NULL DEFAULT '';",
    ),
    ("model_name", "ALTER TABLE runs ADD COLUMN model_name TEXT;"),
    ("session_id", "ALTER TABLE runs ADD COLUMN session_id TEXT;"),
    (
        "attempt_number",
        "ALTER TABLE runs ADD COLUMN attempt_number INTEGER NOT NULL DEFAULT 0;",
    ),
    (
        "tokens_saved",
        "ALTER TABLE runs ADD COLUMN tokens_saved INTEGER NOT NULL DEFAULT 0;",
    ),
    (
        "compute_vcpu_ms",
        "ALTER TABLE runs ADD COLUMN compute_vcpu_ms INTEGER NOT NULL DEFAULT 0;",
    ),
    (
        "cache_hits_exact",
        "ALTER TABLE runs ADD COLUMN cache_hits_exact INTEGER NOT NULL DEFAULT 0;",
    ),
    (
        "cache_hits_ast",
        "ALTER TABLE runs ADD COLUMN cache_hits_ast INTEGER NOT NULL DEFAULT 0;",
    ),
    (
        "cache_misses",
        "ALTER TABLE runs ADD COLUMN cache_misses INTEGER NOT NULL DEFAULT 0;",
    ),
    (
        "eval_verdicts_json",
        "ALTER TABLE runs ADD COLUMN eval_verdicts_json TEXT NOT NULL DEFAULT '[]';",
    ),
];

fn ratio_or_zero(numerator: u64, denominator: u64) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        numerator as f64 / denominator as f64
    }
}

fn encode_cached_outputs(outputs: &[CachedOutputFile]) -> Result<String> {
    let mut lines = Vec::with_capacity(outputs.len());
    for o in outputs {
        let hex_hash = validate_sha256_hex(&o.cas_hash)?;
        lines.push(format!(
            "{}|sha256:{hex_hash}|{}",
            o.mode,
            hex::encode(o.path.as_bytes())
        ));
    }
    Ok(lines.join("\n"))
}

fn decode_cached_outputs(raw: &str) -> Result<Vec<CachedOutputFile>> {
    let mut out = Vec::new();
    for line in raw.lines().filter(|l| !l.is_empty()) {
        let mut parts = line.splitn(3, '|');
        let mode_str = parts.next().context("missing cached output mode")?;
        let cas_hash = parts.next().context("missing cached output hash")?;
        let path_hex = parts.next().context("missing cached output path")?;
        let mode = mode_str
            .parse::<u32>()
            .with_context(|| format!("invalid cached output mode '{mode_str}'"))?;
        let norm_hex = validate_sha256_hex(cas_hash)?;
        let path_bytes = hex::decode(path_hex)
            .with_context(|| format!("invalid cached output path hex '{path_hex}'"))?;
        let path = String::from_utf8(path_bytes).context("cached output path is not UTF-8")?;
        out.push(CachedOutputFile {
            path,
            cas_hash: format!("sha256:{norm_hex}"),
            mode,
        });
    }
    Ok(out)
}

fn decode_sha256_bytes(raw: &str) -> Option<[u8; 32]> {
    let hex_str = raw.strip_prefix("sha256:").unwrap_or(raw);
    if hex_str.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut out).ok()?;
    Some(out)
}

fn extract_sha256_digests(text: &str, out: &mut HashSet<[u8; 32]>) {
    for token in text.split("sha256:").skip(1) {
        if let Some(prefix64) = token.as_bytes().get(..64) {
            let mut digest = [0u8; 32];
            if hex::decode_to_slice(prefix64, &mut digest).is_ok() {
                out.insert(digest);
            }
        }
    }
}

/// Validates a SHA-256 hex digest (with optional `sha256:` prefix) and returns lowercase 64-char hex.
/// Storage seam for content-addressed blob persistence.
pub trait CasBackend: Send + Sync {
    /// Stores arbitrary bytes atomically and returns the canonical `sha256:<hex>` digest.
    fn put_blob(&self, bytes: &[u8]) -> impl std::future::Future<Output = Result<String>> + Send;

    /// Fetches and digest-verifies the bytes stored under `hash`.
    fn get_blob(&self, hash: &str) -> impl std::future::Future<Output = Result<Vec<u8>>> + Send;

    /// Returns the configured maximum byte length for a single blob read or write.
    fn max_blob_bytes(&self) -> usize;
}

/// Metadata seam for action-cache, run-state, and GC coordination.
pub trait MetadataStore: Send + Sync {
    /// Looks up a cached step outcome by `action_key`.
    fn get_action_cache(
        &self,
        action_key: &str,
    ) -> impl std::future::Future<Output = Result<Option<ActionCacheEntry>>> + Send;

    /// Inserts or replaces an `ActionCacheEntry`.
    fn put_action_cache(
        &self,
        entry: &ActionCacheEntry,
    ) -> impl std::future::Future<Output = Result<()>> + Send;

    /// Inserts or replaces a run record.
    fn upsert_run(&self, run: &StoredRun) -> impl std::future::Future<Output = Result<()>> + Send;

    /// Loads a persisted run record by `run_id`.
    fn get_run(
        &self,
        run_id: &str,
    ) -> impl std::future::Future<Output = Result<Option<StoredRun>>> + Send;

    /// Transitions a run from `QUEUED` to `RUNNING`, returning `true` when updated.
    fn mark_run_running_if_queued(
        &self,
        run_id: &str,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    /// Persists a terminal run only if missing or still active (`QUEUED`/`RUNNING`).
    fn upsert_terminal_run_if_active(
        &self,
        run: &StoredRun,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    /// Runs garbage collection with explicit retention and quota options.
    fn gc_with_options(
        &self,
        opts: GcOptions,
    ) -> impl std::future::Future<Output = Result<GcStats>> + Send;
}

impl CasBackend for CasStore {
    fn put_blob(&self, bytes: &[u8]) -> impl std::future::Future<Output = Result<String>> + Send {
        Self::put_blob(self, bytes)
    }

    fn get_blob(&self, hash: &str) -> impl std::future::Future<Output = Result<Vec<u8>>> + Send {
        Self::get_blob(self, hash)
    }

    fn max_blob_bytes(&self) -> usize {
        Self::max_blob_bytes(self)
    }
}

impl MetadataStore for CasStore {
    fn get_action_cache(
        &self,
        action_key: &str,
    ) -> impl std::future::Future<Output = Result<Option<ActionCacheEntry>>> + Send {
        Self::get_action_cache(self, action_key)
    }

    fn put_action_cache(
        &self,
        entry: &ActionCacheEntry,
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        Self::put_action_cache(self, entry)
    }

    fn upsert_run(&self, run: &StoredRun) -> impl std::future::Future<Output = Result<()>> + Send {
        Self::upsert_run(self, run)
    }

    fn get_run(
        &self,
        run_id: &str,
    ) -> impl std::future::Future<Output = Result<Option<StoredRun>>> + Send {
        Self::get_run(self, run_id)
    }

    fn mark_run_running_if_queued(
        &self,
        run_id: &str,
    ) -> impl std::future::Future<Output = Result<bool>> + Send {
        Self::mark_run_running_if_queued(self, run_id)
    }

    fn upsert_terminal_run_if_active(
        &self,
        run: &StoredRun,
    ) -> impl std::future::Future<Output = Result<bool>> + Send {
        Self::upsert_terminal_run_if_active(self, run)
    }

    fn gc_with_options(
        &self,
        opts: GcOptions,
    ) -> impl std::future::Future<Output = Result<GcStats>> + Send {
        Self::gc_with_options(self, opts)
    }
}

pub fn validate_sha256_hex(hash: &str) -> Result<String> {
    Ok(Sha256Digest::parse(hash)?.hex().to_string())
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn unix_now_secs() -> u64 {
    unix_now_ms() / 1000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cas_gc_prunes_unreferenced_blobs_and_stale_entries() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        assert!(unix_now_ms() > 1_000_000_000_000);

        let live_hash = cas.put_blob(b"live log content").await.unwrap();
        let run_blob_hash = cas.put_blob(b"run referenced blob").await.unwrap();
        let orphan_1 = b"orphan blob one";
        let orphan_2 = b"orphan blob two bytes";
        let orphan_hash_1 = cas.put_blob(orphan_1).await.unwrap();
        let orphan_hash_2 = cas.put_blob(orphan_2).await.unwrap();

        let entry = ActionCacheEntry {
            action_key: "k1".into(),
            exit_code: 0,
            raw_log_cas_hash: live_hash.clone(),
            distilled_json: Some("{\"ok\":true}".into()),
            duration_ms: 10,
            outputs: vec![],
        };
        cas.put_action_cache(&entry).await.unwrap();
        let fetched = cas.get_action_cache("k1").await.unwrap().unwrap();
        assert_eq!(fetched.raw_log_cas_hash, live_hash);
        assert_eq!(fetched.duration_ms, 10);
        assert!(cas.get_action_cache("missing").await.unwrap().is_none());

        let run = StoredRun {
            run_id: "run_gc_keep".into(),
            repo_id: "sumex".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 42,
            policy_json: "{}".into(),
            steps_json: format!("[{{\"raw_log_cas_hash\":\"{run_blob_hash}\"}}]"),
            diagnostics_json: "[]".into(),
            provenance_cas_hash: String::new(),
            ..Default::default()
        };
        cas.upsert_run(&run).await.unwrap();
        let fetched_run = cas.get_run("run_gc_keep").await.unwrap().unwrap();
        assert_eq!(fetched_run.state, "PASSED");
        assert_eq!(fetched_run.patch_to_feedback_ms, 42);
        assert!(cas.get_run("missing_run").await.unwrap().is_none());

        // Age k1 by 2s so gc(5) retains it (5 * 1000ms > 2000ms), whereas 5 + 1000 or 5 / 1000 would delete it.
        let aged_ms = (unix_now_ms() - 2_000) as i64;
        sqlx::query("UPDATE action_cache SET created_at = ? WHERE action_key = 'k1'")
            .bind(aged_ms)
            .execute(&cas.pool)
            .await
            .unwrap();

        let stats = cas.gc(5).await.unwrap();
        assert_eq!(stats.removed_cache_entries, 0);
        assert_eq!(stats.removed_blobs, 2);
        assert_eq!(stats.freed_bytes, (orphan_1.len() + orphan_2.len()) as u64);
        assert_eq!(cas.get_blob(&live_hash).await.unwrap(), b"live log content");
        assert_eq!(
            cas.get_blob(&run_blob_hash).await.unwrap(),
            b"run referenced blob"
        );
        assert!(matches!(
            cas.get_blob(&orphan_hash_1)
                .await
                .unwrap_err()
                .downcast_ref::<CasError>(),
            Some(CasError::MissingBlob { hash }) if hash == &orphan_hash_1
        ));
        assert!(matches!(
            cas.get_blob(&orphan_hash_2)
                .await
                .unwrap_err()
                .downcast_ref::<CasError>(),
            Some(CasError::MissingBlob { hash }) if hash == &orphan_hash_2
        ));
    }

    #[tokio::test]
    async fn cas_get_blob_rejects_traversal_malformed_hashes_and_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let outside_file = dir.path().join("outside_secret.txt");
        std::fs::write(&outside_file, b"top-secret").unwrap();

        let payload = b"valid cas content";
        let hash = cas.put_blob(payload).await.unwrap();
        let hex = hash.strip_prefix("sha256:").unwrap();

        // Uppercase digest is accepted and normalized to lowercase path lookup
        let upper_hash = format!("sha256:{}", hex.to_uppercase());
        assert_eq!(validate_sha256_hex(&hex.to_uppercase()).unwrap(), hex);
        assert_eq!(validate_sha256_hex(&upper_hash).unwrap(), hex);
        assert_eq!(cas.get_blob(&upper_hash).await.unwrap(), payload);

        // Reject path traversal, absolute paths, short/long lengths, non-ASCII UTF-8, and non-hex
        let mut invalid_inputs = vec![
            "sha256:/etc/passwd".to_string(),
            "/etc/passwd".to_string(),
            "sha256:../sumex.db".to_string(),
            format!(
                "sha256:../../{}",
                outside_file.file_name().unwrap().to_str().unwrap()
            ),
            "..".repeat(32),
            String::new(),
            "a".to_string(),
            "sha256:a".to_string(),
            "aé".to_string(),
            "a".repeat(63),
            "a".repeat(65),
            format!("{}z", "a".repeat(63)),
        ];
        if let Some(abs_str) = outside_file.to_str() {
            invalid_inputs.push(abs_str.to_string());
            invalid_inputs.push(format!("sha256:{abs_str}"));
        }
        for bad in invalid_inputs {
            let err = cas
                .get_blob(&bad)
                .await
                .expect_err(&format!("expected invalid digest '{bad}' to be rejected"));
            assert!(
                err.to_string().contains("invalid sha256 digest"),
                "unexpected error for '{bad}': {err}"
            );
        }

        // Tamper blob on disk and verify digest integrity failure
        let blob_path = dir
            .path()
            .join("cas")
            .join("objects")
            .join(hex.get(..2).unwrap())
            .join(hex);
        std::fs::write(&blob_path, b"corrupted payload").unwrap();
        let err = cas.get_blob(&hash).await.unwrap_err();
        assert!(
            err.to_string().contains("digest mismatch"),
            "expected digest mismatch error, got: {err}"
        );
    }

    #[tokio::test]
    async fn cas_open_handles_uri_special_chars_sets_synchronous_normal_and_migrates_schema() {
        let base = tempfile::tempdir().unwrap();
        let weird_dir = base.path().join("cas?mode=test%20#v1");

        // Pre-create a legacy database without `outputs_json` and `provenance_cas_hash`
        std::fs::create_dir_all(&weird_dir).unwrap();
        let legacy_db = weird_dir.join("sumex.db");
        let opts = SqliteConnectOptions::new()
            .filename(&legacy_db)
            .create_if_missing(true);
        let legacy_pool = SqlitePool::connect_with(opts).await.unwrap();
        sqlx::query(
            r#"
            CREATE TABLE action_cache (
                action_key TEXT PRIMARY KEY,
                exit_code INTEGER NOT NULL,
                raw_log_cas_hash TEXT NOT NULL,
                distilled_json TEXT,
                duration_ms INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE runs (
                run_id TEXT PRIMARY KEY,
                repo_id TEXT NOT NULL,
                base_commit TEXT NOT NULL,
                virtual_tree_hash TEXT NOT NULL,
                state TEXT NOT NULL,
                patch_to_feedback_ms INTEGER NOT NULL,
                policy_json TEXT NOT NULL,
                steps_json TEXT NOT NULL,
                diagnostics_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            "#,
        )
        .execute(&legacy_pool)
        .await
        .unwrap();
        drop(legacy_pool);

        let cas = CasStore::open(&weird_dir).await.unwrap();
        // Verify PRAGMA synchronous=NORMAL (1) across connections in pool
        let sync_mode: i64 = sqlx::query_scalar("PRAGMA synchronous;")
            .fetch_one(&cas.pool)
            .await
            .unwrap();
        assert_eq!(sync_mode, 1);

        let log_hash = cas.put_blob(b"migrated log").await.unwrap();
        let out_hash = cas.put_blob(b"built artifact").await.unwrap();
        let prov_hash = cas.put_blob(b"slsa provenance").await.unwrap();

        cas.put_action_cache(&ActionCacheEntry {
            action_key: "migrated-key".into(),
            exit_code: 0,
            raw_log_cas_hash: log_hash.clone(),
            distilled_json: None,
            duration_ms: 12,
            outputs: vec![CachedOutputFile {
                path: "dist/app.bin".into(),
                cas_hash: out_hash.clone(),
                mode: 0o755,
            }],
        })
        .await
        .unwrap();
        let loaded_cache = cas.get_action_cache("migrated-key").await.unwrap().unwrap();
        assert_eq!(loaded_cache.outputs.len(), 1);
        assert_eq!(loaded_cache.outputs[0].path, "dist/app.bin");
        assert_eq!(loaded_cache.outputs[0].cas_hash, out_hash);
        assert_eq!(loaded_cache.outputs[0].mode, 0o755);

        cas.upsert_run(&StoredRun {
            run_id: "run_migrated".into(),
            repo_id: "org/repo".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 5,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            provenance_cas_hash: prov_hash.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
        let loaded_run = cas.get_run("run_migrated").await.unwrap().unwrap();
        assert_eq!(loaded_run.provenance_cas_hash, prov_hash);
    }

    #[tokio::test]
    async fn cas_put_blob_is_atomic_and_heals_truncated_files() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let payload = b"atomic cas payload bytes".to_vec();
        let digest = sha256_hex(&payload);
        let blob_dir = cas.objects_dir.join(digest.get(..2).unwrap());
        let blob_path = blob_dir.join(&digest);
        std::fs::create_dir_all(&blob_dir).unwrap();
        // Simulate a partial/truncated leftover file from a previous crash
        std::fs::write(&blob_path, b"partial").unwrap();

        let hash = cas.put_blob(&payload).await.unwrap();
        assert_eq!(hash, format!("sha256:{digest}"));
        assert_eq!(cas.get_blob(&hash).await.unwrap(), payload);

        // Concurrent writers racing on the same blob leave no temp files and valid content
        let concurrent_payload = vec![0xABu8; 65_536];
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let cas_c = cas.clone();
            let data_c = concurrent_payload.clone();
            tasks.push(tokio::spawn(async move { cas_c.put_blob(&data_c).await }));
        }
        let mut expected_hash = String::new();
        for t in tasks {
            expected_hash = t.await.unwrap().unwrap();
        }
        assert_eq!(
            cas.get_blob(&expected_hash).await.unwrap(),
            concurrent_payload
        );
        let tmp_leftovers: Vec<_> = walkdir::WalkDir::new(&cas.objects_dir)
            .into_iter()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(
            tmp_leftovers.is_empty(),
            "leftover tmp files: {tmp_leftovers:?}"
        );
    }

    #[tokio::test]
    async fn cas_gc_roots_provenance_outputs_utf8_safe_overflow_safe_and_active_grace() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();

        let prov_hash = cas.put_blob(b"slsa provenance json").await.unwrap();
        let step_log_hash = cas.put_blob(b"step raw log").await.unwrap();
        let cache_out_hash = cas.put_blob(b"cached output binary").await.unwrap();
        let cache_log_hash = cas.put_blob(b"cached step log").await.unwrap();
        let utf8_upper_bytes = b"referenced via uppercase sha256 hex";
        let utf8_upper_hash = cas.put_blob(utf8_upper_bytes).await.unwrap();
        let utf8_upper_hex = utf8_upper_hash
            .strip_prefix("sha256:")
            .unwrap()
            .to_uppercase();

        // Construct steps_json with non-ASCII UTF-8 immediately after "sha256:" (must not panic on byte 64!),
        // plus a 63-hex + emoji near-miss, plus uppercase sha256 reference.
        let non_ascii_after_prefix = format!(
            "sha256:{} sha256:{}🦀 sha256:{utf8_upper_hex} sha256:{}",
            "🦀".repeat(30),
            "a".repeat(63),
            step_log_hash.strip_prefix("sha256:").unwrap()
        );
        cas.upsert_run(&StoredRun {
            run_id: "run_roots".into(),
            repo_id: "sumex".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 10,
            policy_json: "{}".into(),
            steps_json: serde_json::json!([
                { "step_id": "s1", "raw_log_cas_hash": step_log_hash, "note": non_ascii_after_prefix }
            ])
            .to_string(),
            diagnostics_json: "[]".into(),
            provenance_cas_hash: prov_hash.clone(),
            ..Default::default()
        })
        .await
        .unwrap();

        cas.put_action_cache(&ActionCacheEntry {
            action_key: "live-with-out".into(),
            exit_code: 0,
            raw_log_cas_hash: cache_log_hash.clone(),
            distilled_json: None,
            duration_ms: 3,
            outputs: vec![CachedOutputFile {
                path: "target/release/tool".into(),
                cas_hash: cache_out_hash.clone(),
                mode: 0o755,
            }],
        })
        .await
        .unwrap();

        // Huge max_age_secs must use saturating_mul and NOT overflow or wipe action_cache!
        let stats_max = cas.gc(u64::MAX).await.unwrap();
        assert_eq!(stats_max.removed_cache_entries, 0);
        assert!(
            cas.get_action_cache("live-with-out")
                .await
                .unwrap()
                .is_some()
        );
        assert!(cas.get_blob(&cache_out_hash).await.is_ok());
        assert!(cas.get_blob(&cache_log_hash).await.is_ok());

        // Backdate cache blobs and pre-existing dedup blob by 120s so we test:
        // 1) pinned_hexes protects deduplicated pre-existing blobs even with old mtime during active run
        // 2) aged-out unpinned blobs ARE pruned even during active run
        // 3) min_blob_age_secs protects recent unreferenced blobs when no active run is held
        let backdate = std::time::SystemTime::now() - std::time::Duration::from_secs(120);
        for h in [&cache_out_hash, &cache_log_hash] {
            let hx = h.strip_prefix("sha256:").unwrap();
            let p = cas.objects_dir.join(hx.get(..2).unwrap()).join(hx);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(backdate)
                .unwrap();
        }

        // Active run protects newly created and deduplicated blobs from concurrent gc(0)
        let orphan_for_active = b"dedup blob re-used in active run";
        let _pre_existing = cas.put_blob(orphan_for_active).await.unwrap();
        let pre_hex = sha256_hex(orphan_for_active);
        let pre_path = cas
            .objects_dir
            .join(pre_hex.get(..2).unwrap())
            .join(&pre_hex);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&pre_path)
            .unwrap()
            .set_modified(backdate)
            .unwrap();

        let guard = cas.enter_active_run();
        let in_flight_hash = cas.put_blob(b"in-flight run output").await.unwrap();
        let dedup_active_hash = cas.put_blob(orphan_for_active).await.unwrap();
        let stats_during_active = cas.gc(u64::MAX).await.unwrap();
        assert_eq!(stats_during_active.removed_blobs, 0);
        assert!(cas.get_blob(&in_flight_hash).await.is_ok());
        assert!(cas.get_blob(&dedup_active_hash).await.is_ok());

        // Even with max_age_secs=0 (ages out action_cache), in-flight blob & run roots survive!
        let old_ms = (unix_now_ms() - 10_000) as i64;
        sqlx::query("UPDATE action_cache SET created_at = ?")
            .bind(old_ms)
            .execute(&cas.pool)
            .await
            .unwrap();
        let stats_zero = cas.gc(0).await.unwrap();
        assert_eq!(stats_zero.removed_cache_entries, 1);
        assert_eq!(stats_zero.removed_blobs, 2);
        assert!(cas.get_blob(&in_flight_hash).await.is_ok());
        assert!(cas.get_blob(&dedup_active_hash).await.is_ok());
        assert!(cas.get_blob(&prov_hash).await.is_ok());
        assert!(cas.get_blob(&step_log_hash).await.is_ok());
        assert!(cas.get_blob(&utf8_upper_hash).await.is_ok());
        // Cache output blob & cache log blob were no longer in action_cache and not in runs -> pruned
        assert!(cas.get_blob(&cache_out_hash).await.is_err());
        assert!(cas.get_blob(&cache_log_hash).await.is_err());

        // Once active run finishes without persisting in_flight_hash:
        // gc_with_grace(0, 60) retains recent in_flight_hash (< 60s), while pruning 120s-old dedup_active_hash.
        drop(guard);
        let stats_graced = cas.gc_with_grace(0, 60).await.unwrap();
        assert_eq!(stats_graced.removed_blobs, 1);
        assert_eq!(stats_graced.freed_bytes, orphan_for_active.len() as u64);
        assert!(cas.get_blob(&in_flight_hash).await.is_ok());
        assert!(cas.get_blob(&dedup_active_hash).await.is_err());

        // With 0 grace and no active run, recent (even current/future-mtime) unreferenced blobs are pruned,
        // and `.tmp` temp files in objects_dir are never pruned/counted as blobs.
        let tmp_guard_path = cas.objects_dir.join("00").join(".inprogress.tmp.123");
        std::fs::create_dir_all(tmp_guard_path.parent().unwrap()).unwrap();
        std::fs::write(&tmp_guard_path, b"partial-write").unwrap();
        let in_flight_hex = in_flight_hash.strip_prefix("sha256:").unwrap();
        let in_flight_path = cas
            .objects_dir
            .join(in_flight_hex.get(..2).unwrap())
            .join(in_flight_hex);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&in_flight_path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5))
            .unwrap();
        let stats_after = cas.gc(0).await.unwrap();
        assert_eq!(stats_after.removed_blobs, 1);
        assert_eq!(stats_after.freed_bytes, "in-flight run output".len() as u64);
        assert!(tmp_guard_path.exists());
        assert!(cas.get_blob(&in_flight_hash).await.is_err());
        // Provenance and run step logs remain intact!
        assert!(cas.get_blob(&prov_hash).await.is_ok());
        assert!(cas.get_blob(&step_log_hash).await.is_ok());
        assert!(cas.get_blob(&utf8_upper_hash).await.is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cas_gc_does_not_count_freed_bytes_when_remove_file_fails() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let orphan_bytes = b"cannot-delete-me";
        let orphan_hash = cas.put_blob(orphan_bytes).await.unwrap();
        let hex = orphan_hash.strip_prefix("sha256:").unwrap();
        let shard_dir = cas.objects_dir.join(hex.get(..2).unwrap());

        // Skip assertion if running as root (uid 0 bypasses directory mode 0o555)
        let is_root = std::env::var("EUID").ok().as_deref() == Some("0")
            || std::fs::metadata("/proc/self")
                .map(|m| {
                    use std::os::unix::fs::MetadataExt;
                    m.uid() == 0
                })
                .unwrap_or(false);
        if is_root {
            return;
        }

        std::fs::set_permissions(&shard_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let stats = cas.gc(0).await.unwrap();
        std::fs::set_permissions(&shard_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(stats.removed_blobs, 0);
        assert_eq!(stats.freed_bytes, 0);
        assert!(cas.get_blob(&orphan_hash).await.is_ok());
    }

    #[tokio::test]
    async fn issue_65_finops_migrations_session_counts_and_rollups() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("sumex.db");

        // 1. Pre-create a legacy `runs` table WITHOUT provenance_cas_hash or observability columns,
        //    and seed a legacy row to verify zero-data-loss migration.
        let opts = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true);
        let legacy_pool = SqlitePool::connect_with(opts).await.unwrap();
        sqlx::query(
            r#"
            CREATE TABLE action_cache (
                action_key TEXT PRIMARY KEY,
                exit_code INTEGER NOT NULL,
                raw_log_cas_hash TEXT NOT NULL,
                distilled_json TEXT,
                duration_ms INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE runs (
                run_id TEXT PRIMARY KEY,
                repo_id TEXT NOT NULL,
                base_commit TEXT NOT NULL,
                virtual_tree_hash TEXT NOT NULL,
                state TEXT NOT NULL,
                patch_to_feedback_ms INTEGER NOT NULL,
                policy_json TEXT NOT NULL,
                steps_json TEXT NOT NULL,
                diagnostics_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            INSERT INTO runs (
                run_id, repo_id, base_commit, virtual_tree_hash, state,
                patch_to_feedback_ms, policy_json, steps_json, diagnostics_json, created_at
            ) VALUES (
                'legacy_run_1', 'legacy/repo', 'abc', 'sha256:vt0', 'PASSED',
                15, '{}', '[]', '[]', 1000
            );
            "#,
        )
        .execute(&legacy_pool)
        .await
        .unwrap();
        drop(legacy_pool);

        // Open CasStore -> migrates columns & creates indexes idempotently
        let cas = CasStore::open(dir.path()).await.unwrap();
        let legacy = cas.get_run("legacy_run_1").await.unwrap().unwrap();
        assert_eq!(legacy.repo_id, "legacy/repo");
        assert_eq!(legacy.state, "PASSED");
        assert_eq!(legacy.patch_to_feedback_ms, 15);
        assert_eq!(legacy.provenance_cas_hash, "");
        assert_eq!(legacy.actor_json, "");
        assert_eq!(legacy.actor_id, "");
        assert_eq!(legacy.actor_kind, "");
        assert_eq!(legacy.model_name, None);
        assert_eq!(legacy.session_id, None);
        assert_eq!(legacy.attempt_number, 0);
        assert_eq!(legacy.tokens_saved, 0);
        assert_eq!(legacy.compute_vcpu_ms, 0);
        assert_eq!(legacy.cache_hits_exact, 0);
        assert_eq!(legacy.cache_hits_ast, 0);
        assert_eq!(legacy.cache_misses, 0);
        assert_eq!(legacy.eval_verdicts_json, "[]");

        // Verify expected indexes on `runs` exist
        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'runs'",
        )
        .fetch_all(&cas.pool)
        .await
        .unwrap();
        assert!(indexes.iter().any(|n| n == "idx_runs_repo_created"));
        assert!(indexes.iter().any(|n| n == "idx_runs_session_id"));

        // Reopen already-migrated DB -> idempotent, zero error
        drop(cas);
        let cas = CasStore::open(dir.path()).await.unwrap();

        // Filter out legacy row via since_unix_ms to verify empty FinOps zero-division guards
        let now_cutoff = (unix_now_ms() + 60_000) as i64;
        let empty = cas.finops_summary(None, Some(now_cutoff)).await.unwrap();
        assert_eq!(empty.total_runs, 0);
        assert_eq!(empty.total_sessions, 0);
        assert_eq!(empty.abandonment_rate, 0.0);
        assert_eq!(empty.avg_convergence_loops, 0.0);
        assert_eq!(empty.avg_patch_to_feedback_ms, 0.0);
        assert!(empty.by_repo.is_empty());
        assert!(empty.by_agent.is_empty());

        // Empty/whitespace session_id always returns 0
        assert_eq!(cas.count_session_runs("").await.unwrap(), 0);
        assert_eq!(cas.count_session_runs("   ").await.unwrap(), 0);

        // Insert multi-repo, multi-model, session-tracked runs + transient QUEUED run
        cas.upsert_run(&StoredRun {
            run_id: "r_queued".into(),
            repo_id: "org/alpha".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: String::new(),
            state: "QUEUED".into(),
            patch_to_feedback_ms: 999,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            actor_id: "agent-a".into(),
            actor_kind: "AGENT".into(),
            model_name: Some("claude-sonnet".into()),
            session_id: Some("sess-conv".into()),
            tokens_saved: 9999,
            eval_verdicts_json: "[]".into(),
            ..Default::default()
        })
        .await
        .unwrap();

        // Session `sess-conv` on org/alpha: attempt 1 FAILED, attempt 2 PASSED (2 loops)
        cas.upsert_run(&StoredRun {
            run_id: "r_a1".into(),
            repo_id: "org/alpha".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:v1".into(),
            state: "FAILED".into(),
            patch_to_feedback_ms: 100,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            actor_json: "{\"identity\":\"agent-a\"}".into(),
            actor_id: "agent-a".into(),
            actor_kind: "AGENT".into(),
            model_name: Some("claude-sonnet".into()),
            session_id: Some("sess-conv".into()),
            attempt_number: 1,
            tokens_saved: 300,
            compute_vcpu_ms: 1500,
            cache_hits_exact: 1,
            cache_hits_ast: 0,
            cache_misses: 2,
            eval_verdicts_json: "[]".into(),
            ..Default::default()
        })
        .await
        .unwrap();

        cas.upsert_run(&StoredRun {
            run_id: "r_a2".into(),
            repo_id: "org/alpha".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:v2".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 60,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            actor_json: "{\"identity\":\"agent-a\"}".into(),
            actor_id: "agent-a".into(),
            actor_kind: "AGENT".into(),
            model_name: Some("claude-sonnet".into()),
            session_id: Some("sess-conv".into()),
            attempt_number: 2,
            tokens_saved: 500,
            compute_vcpu_ms: 500,
            cache_hits_exact: 2,
            cache_hits_ast: 1,
            cache_misses: 1,
            eval_verdicts_json: "[{\"eval_id\":\"e1\",\"model\":\"m\",\"passed\":true,\"score\":1.0,\"reasoning\":\"ok\"}]".into(),
            ..Default::default()
        })
        .await
        .unwrap();

        // Session `sess-aband` on org/beta: BLOCKED_BY_POLICY (abandoned session!)
        cas.upsert_run(&StoredRun {
            run_id: "r_b1".into(),
            repo_id: "org/beta".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:v3".into(),
            state: "BLOCKED_BY_POLICY".into(),
            patch_to_feedback_ms: 20,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            actor_json: "{\"identity\":\"agent-b\"}".into(),
            actor_id: "agent-b".into(),
            actor_kind: "AGENT".into(),
            model_name: Some("gpt-5".into()),
            session_id: Some("sess-aband".into()),
            attempt_number: 1,
            tokens_saved: 0,
            compute_vcpu_ms: 0,
            cache_hits_exact: 0,
            cache_hits_ast: 0,
            cache_misses: 0,
            eval_verdicts_json: "[]".into(),
            ..Default::default()
        })
        .await
        .unwrap();

        // Session `sess-single` on org/beta: PASSED on attempt 1 (1 loop)
        cas.upsert_run(&StoredRun {
            run_id: "r_b2".into(),
            repo_id: "org/beta".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:v4".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 40,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            actor_json: "{\"identity\":\"agent-b\"}".into(),
            actor_id: "agent-b".into(),
            actor_kind: "AGENT".into(),
            model_name: None,
            session_id: Some("sess-single".into()),
            attempt_number: 1,
            tokens_saved: 120,
            compute_vcpu_ms: 250,
            cache_hits_exact: 0,
            cache_hits_ast: 1,
            cache_misses: 1,
            eval_verdicts_json: "[]".into(),
            ..Default::default()
        })
        .await
        .unwrap();

        // Reopen CasStore and verify count_session_runs excludes QUEUED and persists
        drop(cas);
        let cas = CasStore::open(dir.path()).await.unwrap();
        assert_eq!(cas.count_session_runs("sess-conv").await.unwrap(), 2);
        assert_eq!(cas.count_session_runs("sess-aband").await.unwrap(), 1);
        assert_eq!(cas.count_session_runs("sess-missing").await.unwrap(), 0);

        let fetched_a2 = cas.get_run("r_a2").await.unwrap().unwrap();
        assert_eq!(fetched_a2.actor_id, "agent-a");
        assert_eq!(fetched_a2.actor_kind, "AGENT");
        assert_eq!(fetched_a2.model_name.as_deref(), Some("claude-sonnet"));
        assert_eq!(fetched_a2.session_id.as_deref(), Some("sess-conv"));
        assert_eq!(fetched_a2.attempt_number, 2);
        assert_eq!(fetched_a2.tokens_saved, 500);
        assert_eq!(fetched_a2.compute_vcpu_ms, 500);
        assert_eq!(fetched_a2.cache_hits_exact, 2);
        assert_eq!(fetched_a2.cache_hits_ast, 1);
        assert_eq!(fetched_a2.cache_misses, 1);
        assert!(fetched_a2.eval_verdicts_json.contains("e1"));

        // since_unix_ms = 2000 excludes legacy_run_1 (created_at=1000) and includes all 4 recent runs
        let summary = cas.finops_summary(None, Some(2000)).await.unwrap();
        assert_eq!(summary.total_runs, 4);
        assert_eq!(summary.passed_runs, 2);
        assert_eq!(summary.failed_runs, 1);
        assert_eq!(summary.blocked_runs, 1);
        assert_eq!(summary.total_sessions, 3);
        assert_eq!(summary.converged_sessions, 2);
        assert_eq!(summary.abandoned_sessions, 1);
        assert!((summary.abandonment_rate - (1.0 / 3.0)).abs() < 1e-9);
        // Converged sessions: sess-conv (2) + sess-single (1) -> avg = 1.5
        assert!((summary.avg_convergence_loops - 1.5).abs() < 1e-9);
        assert_eq!(summary.total_tokens_saved, 920);
        assert_eq!(summary.total_compute_vcpu_ms, 2250);
        // avg_patch_to_feedback_ms: (100 + 60 + 20 + 40) / 4 = 55.0
        assert!((summary.avg_patch_to_feedback_ms - 55.0).abs() < 1e-9);
        assert_eq!(summary.cache_hits_exact, 3);
        assert_eq!(summary.cache_hits_ast, 2);
        assert_eq!(summary.cache_misses, 4);

        assert_eq!(summary.by_repo.len(), 2);
        assert_eq!(summary.by_repo[0].repo_id, "org/alpha");
        assert_eq!(summary.by_repo[0].runs, 2);
        assert_eq!(summary.by_repo[0].passed_runs, 1);
        assert_eq!(summary.by_repo[0].failed_runs, 1);
        assert_eq!(summary.by_repo[0].blocked_runs, 0);
        assert_eq!(summary.by_repo[0].tokens_saved, 800);
        assert_eq!(summary.by_repo[0].compute_vcpu_ms, 2000);
        assert_eq!(summary.by_repo[0].cache_hits_exact, 3);
        assert_eq!(summary.by_repo[0].cache_hits_ast, 1);
        assert_eq!(summary.by_repo[0].cache_misses, 3);
        assert_eq!(summary.by_repo[0].abandonment_rate, 0.0);

        assert_eq!(summary.by_repo[1].repo_id, "org/beta");
        assert_eq!(summary.by_repo[1].runs, 2);
        assert_eq!(summary.by_repo[1].passed_runs, 1);
        assert_eq!(summary.by_repo[1].failed_runs, 0);
        assert_eq!(summary.by_repo[1].blocked_runs, 1);
        assert_eq!(summary.by_repo[1].tokens_saved, 120);
        assert_eq!(summary.by_repo[1].compute_vcpu_ms, 250);
        assert_eq!(summary.by_repo[1].cache_hits_exact, 0);
        assert_eq!(summary.by_repo[1].cache_hits_ast, 1);
        assert_eq!(summary.by_repo[1].cache_misses, 1);
        assert!((summary.by_repo[1].abandonment_rate - 0.5).abs() < 1e-9);

        // Grouped by (actor_id, model_name): (agent-a, claude-sonnet), (agent-b, None), (agent-b, gpt-5)
        assert_eq!(summary.by_agent.len(), 3);
        assert_eq!(summary.by_agent[0].actor_id, "agent-a");
        assert_eq!(
            summary.by_agent[0].model_name.as_deref(),
            Some("claude-sonnet")
        );
        assert_eq!(summary.by_agent[0].runs, 2);
        assert_eq!(summary.by_agent[0].passed_runs, 1);
        assert_eq!(summary.by_agent[0].failed_runs, 1);
        assert_eq!(summary.by_agent[0].blocked_runs, 0);
        assert_eq!(summary.by_agent[0].tokens_saved, 800);
        assert_eq!(summary.by_agent[0].compute_vcpu_ms, 2000);
        assert!((summary.by_agent[0].compute_vcpu_seconds - 2.0).abs() < 1e-9);

        assert_eq!(summary.by_agent[1].actor_id, "agent-b");
        assert_eq!(summary.by_agent[1].model_name, None);
        assert_eq!(summary.by_agent[1].runs, 1);
        assert_eq!(summary.by_agent[1].passed_runs, 1);
        assert_eq!(summary.by_agent[1].failed_runs, 0);
        assert_eq!(summary.by_agent[1].blocked_runs, 0);
        assert_eq!(summary.by_agent[1].tokens_saved, 120);
        assert_eq!(summary.by_agent[1].compute_vcpu_ms, 250);
        assert!((summary.by_agent[1].compute_vcpu_seconds - 0.25).abs() < 1e-9);

        assert_eq!(summary.by_agent[2].actor_id, "agent-b");
        assert_eq!(summary.by_agent[2].model_name.as_deref(), Some("gpt-5"));
        assert_eq!(summary.by_agent[2].runs, 1);
        assert_eq!(summary.by_agent[2].passed_runs, 0);
        assert_eq!(summary.by_agent[2].failed_runs, 0);
        assert_eq!(summary.by_agent[2].blocked_runs, 1);
        assert_eq!(summary.by_agent[2].tokens_saved, 0);
        assert_eq!(summary.by_agent[2].compute_vcpu_ms, 0);
        assert_eq!(summary.by_agent[2].compute_vcpu_seconds, 0.0);

        // Repo filter + whitespace repo filter + boundary created_at == since_unix_ms
        let alpha_only = cas.finops_summary(Some("org/alpha"), None).await.unwrap();
        assert_eq!(alpha_only.total_runs, 2);
        assert_eq!(alpha_only.by_repo.len(), 1);
        assert_eq!(alpha_only.by_repo[0].repo_id, "org/alpha");

        let blank_repo_all = cas.finops_summary(Some("   "), None).await.unwrap();
        assert_eq!(blank_repo_all.total_runs, 5); // includes legacy_run_1
        assert_eq!(blank_repo_all.total_sessions, 3); // legacy_run_1 has session_id=None

        let exact_since = cas
            .finops_summary(Some("legacy/repo"), Some(1000))
            .await
            .unwrap();
        assert_eq!(exact_since.total_runs, 1);
        assert_eq!(exact_since.by_agent[0].actor_id, "");
        assert_eq!(exact_since.by_agent[0].model_name, None);
        let past_since = cas
            .finops_summary(Some("legacy/repo"), Some(1001))
            .await
            .unwrap();
        assert_eq!(past_since.total_runs, 0);
    }

    #[tokio::test]
    async fn issue_65_finops_counts_legacy_sessions_without_attempt_number() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        for (id, state) in [("leg_1", "FAILED"), ("leg_2", "PASSED")] {
            cas.upsert_run(&StoredRun {
                run_id: id.into(),
                repo_id: "org/legacy".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:v".into(),
                state: state.into(),
                patch_to_feedback_ms: 10,
                policy_json: "{}".into(),
                steps_json: "[]".into(),
                diagnostics_json: "[]".into(),
                session_id: Some("sess-zero-attempt".into()),
                attempt_number: 0,
                ..Default::default()
            })
            .await
            .unwrap();
        }
        let summary = cas.finops_summary(Some("org/legacy"), None).await.unwrap();
        assert_eq!(summary.converged_sessions, 1);
        assert!((summary.avg_convergence_loops - 2.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn issue_165_active_run_guard_unpins_per_run_immediately_and_protects_concurrent_gc() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();

        // Pre-existing unreferenced blobs backdated 120s.
        let pre_1_bytes = b"pre-existing-dedup-run1-165";
        let pre_1_hash = cas.put_blob(pre_1_bytes).await.unwrap();
        let pre_existing_bytes = b"pre-existing-dedup-blob-165";
        let pre_existing_hash = cas.put_blob(pre_existing_bytes).await.unwrap();
        let backdate = std::time::SystemTime::now() - std::time::Duration::from_secs(120);
        for h in [&pre_1_hash, &pre_existing_hash] {
            let hx = h.strip_prefix("sha256:").unwrap();
            let p = cas.objects_dir.join(hx.get(..2).unwrap()).join(hx);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(backdate)
                .unwrap();
        }

        // Run 1 starts, writes blob_1 and deduplicates pre_1; Run 2 starts, deduplicates pre_existing, and writes blob_2.
        let guard_1 = cas.enter_active_run();
        let blob_1 = cas.put_blob(b"run-1-only-blob").await.unwrap();
        let dedup_1 = cas.put_blob(pre_1_bytes).await.unwrap();
        assert_eq!(dedup_1, pre_1_hash);

        let guard_2 = cas.enter_active_run();
        let blob_shared = cas.put_blob(b"shared-while-both-active").await.unwrap();
        let dedup_2 = cas.put_blob(pre_existing_bytes).await.unwrap();
        let blob_2 = cas.put_blob(b"run-2-only-blob").await.unwrap();
        assert_eq!(dedup_2, pre_existing_hash);

        // Drop guard_1 while guard_2 is still active -> Run 1's pins (blob_1, dedup_1) MUST be cleared
        // immediately from pinned_counts, and aged dedup_1 is pruned immediately by gc(0)!
        drop(guard_1);
        {
            let st = cas.active_runs.lock().unwrap();
            let b1_hex = blob_1.strip_prefix("sha256:").unwrap();
            let d1_hex = dedup_1.strip_prefix("sha256:").unwrap();
            let b2_hex = blob_2.strip_prefix("sha256:").unwrap();
            assert!(!st.pinned_counts.contains_key(b1_hex));
            assert!(!st.pinned_counts.contains_key(d1_hex));
            assert!(st.pinned_counts.contains_key(b2_hex));
        }
        let stats_mid = cas.gc(0).await.unwrap();
        assert_eq!(stats_mid.removed_blobs, 1);
        assert!(cas.get_blob(&dedup_1).await.is_err());
        assert!(cas.get_blob(&blob_shared).await.is_ok());
        assert!(cas.get_blob(&dedup_2).await.is_ok());
        assert!(cas.get_blob(&blob_2).await.is_ok());

        // Drop guard_2 -> all remaining unreferenced blobs are unpinned and pruned by gc(0).
        drop(guard_2);
        {
            let st = cas.active_runs.lock().unwrap();
            assert!(st.pinned_counts.is_empty());
        }
        let stats_end = cas.gc(0).await.unwrap();
        assert_eq!(stats_end.removed_blobs, 4);
        assert!(cas.get_blob(&blob_1).await.is_err());
        assert!(cas.get_blob(&blob_shared).await.is_err());
        assert!(cas.get_blob(&dedup_2).await.is_err());
        assert!(cas.get_blob(&blob_2).await.is_err());
    }

    #[tokio::test]
    async fn issue_165_gc_with_grace_protects_concurrent_runs_starting_mid_walk() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();

        // Seed 64 unreferenced blobs in shard dirs so WalkDir takes non-trivial time, plus an aged blob
        // that a concurrent run deduplicates mid-WalkDir.
        let dedup_payload = b"concurrent-dedup-target-165";
        let dedup_hash = cas.put_blob(dedup_payload).await.unwrap();
        let dedup_hex = dedup_hash.strip_prefix("sha256:").unwrap();
        let dedup_path = cas
            .objects_dir
            .join(dedup_hex.get(..2).unwrap())
            .join(dedup_hex);
        let backdate = std::time::SystemTime::now() - std::time::Duration::from_secs(120);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&dedup_path)
            .unwrap()
            .set_modified(backdate)
            .unwrap();

        for i in 0..64u32 {
            let _ = cas
                .put_blob(format!("noise-blob-{i}").as_bytes())
                .await
                .unwrap();
        }

        let cas_gc = cas.clone();
        let cas_run = cas.clone();
        let (tx_start, rx_start) = tokio::sync::oneshot::channel::<()>();
        let gc_task = tokio::spawn(async move {
            let _ = tx_start.send(());
            cas_gc.gc(0).await.unwrap()
        });
        let run_task = tokio::spawn(async move {
            let _ = rx_start.await;
            let guard = cas_run.enter_active_run();
            let h_new = cas_run
                .put_blob(b"concurrent-fresh-blob-165")
                .await
                .unwrap();
            let h_dedup = cas_run.put_blob(dedup_payload).await.unwrap();
            // Even after gc finishes, while guard is still held both blobs must be readable!
            (guard, h_new, h_dedup)
        });

        let (_gc_stats, run_res) = tokio::join!(gc_task, run_task);
        let (guard, h_new, h_dedup) = run_res.unwrap();
        assert!(
            cas.get_blob(&h_new).await.is_ok(),
            "concurrently written blob was deleted during active run"
        );
        assert!(
            cas.get_blob(&h_dedup).await.is_ok(),
            "concurrently deduplicated blob was deleted during active run"
        );
        drop(guard);
    }

    #[test]
    fn issue_165_active_runs_state_protect_after_and_pin_refcounts_exact_boundaries() {
        let mut st = ActiveRunsState::default();
        // Calling pin_for_active_runs when no runs exist must NOT insert zero-count entries.
        st.pin_for_active_runs("deadbeef");
        assert!(st.pinned_counts.is_empty());
        assert_eq!(st.protect_after_ms(None, 0, 50_000), None);
        assert!(!st.should_preserve_blob("deadbeef", Some(50_000), None, 0, 50_000));

        // Explicit grace only
        assert_eq!(st.protect_after_ms(Some(40_000), 0, 50_000), Some(40_000));
        assert!(st.should_preserve_blob("deadbeef", Some(40_000), Some(40_000), 0, 50_000));
        assert!(!st.should_preserve_blob("deadbeef", Some(39_999), Some(40_000), 0, 50_000));
        assert!(!st.should_preserve_blob("deadbeef", None, Some(40_000), 0, 50_000));

        // Concurrent epoch started & finished during GC -> never returns None!
        st.epoch = 1;
        assert_eq!(st.protect_after_ms(None, 0, 50_000), Some(45_000));
        assert_eq!(st.protect_after_ms(Some(40_000), 0, 50_000), Some(40_000));
        assert_eq!(st.protect_after_ms(Some(48_000), 0, 50_000), Some(45_000));

        // Active run cutoff picks min(start_ms) - 5000 and min(active, explicit).
        st.runs.insert(1, (30_000, HashSet::new()));
        st.runs.insert(2, (60_000, HashSet::new()));
        assert_eq!(st.protect_after_ms(None, 1, 70_000), Some(25_000));
        assert_eq!(st.protect_after_ms(Some(20_000), 1, 70_000), Some(20_000));
        assert_eq!(st.protect_after_ms(Some(28_000), 1, 70_000), Some(25_000));

        // Pinning increments by number of active runs inserting hex; duplicate pin on same run does not double-count.
        st.pin_for_active_runs("abcd");
        assert_eq!(st.pinned_counts.get("abcd"), Some(&2));
        st.pin_for_active_runs("abcd");
        assert_eq!(st.pinned_counts.get("abcd"), Some(&2));

        st.unpin_run(1);
        assert_eq!(st.pinned_counts.get("abcd"), Some(&1));
        assert!(st.should_preserve_blob("abcd", Some(0), None, 1, 70_000));

        st.unpin_run(2);
        assert!(!st.pinned_counts.contains_key("abcd"));
        assert!(!st.should_preserve_blob("abcd", Some(0), None, 1, 70_000));
    }

    #[tokio::test]
    async fn issue_201_gc_race_retired_pins_and_cache_hit_pinning() {
        assert_eq!(DEFAULT_MAX_BLOB_BYTES, 67_108_864);
        assert_eq!(DEFAULT_GC_MIN_BLOB_AGE_SECS, 300);

        // 1. Direct ActiveRunsState sweep/epoch/retired_during_gc boundary tests.
        let mut st = ActiveRunsState::default();
        assert_eq!(st.begin_gc_sweep(), 0);
        assert_eq!(st.active_gc_sweeps, 1);
        assert_eq!(st.begin_gc_sweep(), 0);
        assert_eq!(st.active_gc_sweeps, 2);

        st.runs.insert(10, (1_000, HashSet::new()));
        st.pin_for_active_runs("deadbeef");
        let epoch_before = st.epoch;
        st.unpin_run(10);
        assert_eq!(st.epoch, epoch_before.wrapping_add(1));
        assert!(!st.pinned_counts.contains_key("deadbeef"));
        assert!(st.retired_during_gc.contains("deadbeef"));
        assert!(st.should_preserve_blob("deadbeef", Some(0), None, 0, 50_000));

        // Nested end_gc_sweep keeps retired_during_gc until count reaches 0.
        st.end_gc_sweep();
        assert_eq!(st.active_gc_sweeps, 1);
        assert!(st.retired_during_gc.contains("deadbeef"));
        st.end_gc_sweep();
        assert_eq!(st.active_gc_sweeps, 0);
        assert!(st.retired_during_gc.is_empty());
        assert!(!st.should_preserve_blob("deadbeef", Some(0), None, 1, 50_000));

        // 2. Deterministic mid-sweep race: run starts & finishes between SQLite snapshot and disk walk.
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();

        let aged_orphan_bytes = b"unrelated-aged-orphan-201";
        let aged_orphan = cas.put_blob(aged_orphan_bytes).await.unwrap();
        let aged_dedup_bytes = b"mid-sweep-dedup-201";
        let aged_dedup = cas.put_blob(aged_dedup_bytes).await.unwrap();
        let cached_log = cas.put_blob(b"mid-sweep-cached-log-201").await.unwrap();
        let cached_out = cas.put_blob(b"mid-sweep-cached-out-201").await.unwrap();

        cas.put_action_cache(&ActionCacheEntry {
            action_key: "hit-mid-sweep".into(),
            exit_code: 0,
            raw_log_cas_hash: cached_log.clone(),
            distilled_json: None,
            duration_ms: 5,
            outputs: vec![CachedOutputFile {
                path: "out.bin".into(),
                cas_hash: cached_out.clone(),
                mode: 0o644,
            }],
        })
        .await
        .unwrap();

        let backdate = std::time::SystemTime::now() - std::time::Duration::from_secs(7_200);
        for h in [&aged_orphan, &aged_dedup, &cached_log, &cached_out] {
            let hx = h.strip_prefix("sha256:").unwrap();
            let p = cas.objects_dir.join(hx.get(..2).unwrap()).join(hx);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(backdate)
                .unwrap();
        }
        let old_ms = (unix_now_ms() - 10_000) as i64;
        sqlx::query("UPDATE action_cache SET created_at = ?")
            .bind(old_ms)
            .execute(&cas.pool)
            .await
            .unwrap();

        // Capture cache hit while an active run holds a lease, then finish the run mid-sweep.
        let run_guard = cas.enter_active_run();
        let hit = cas
            .get_action_cache("hit-mid-sweep")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hit.raw_log_cas_hash, cached_log);
        let dedup_hit = cas.put_blob(aged_dedup_bytes).await.unwrap();
        assert_eq!(dedup_hit, aged_dedup);
        let cas_for_hook = cas.clone();
        let mut fresh_hash = String::new();
        let fresh_slot = Arc::new(Mutex::new(String::new()));
        let fresh_slot_hook = Arc::clone(&fresh_slot);
        let stats = cas
            .gc_snapshot_and_sweep(
                GcOptions {
                    max_age_secs: 0,
                    min_blob_age_secs: 0,
                    runs_max_age_secs: None,
                    ..Default::default()
                },
                async move {
                    let h = cas_for_hook.put_blob(b"mid-sweep-fresh-201").await.unwrap();
                    *fresh_slot_hook.lock().unwrap() = h;
                    drop(run_guard);
                },
            )
            .await
            .unwrap();
        fresh_hash.push_str(&fresh_slot.lock().unwrap());

        assert_eq!(stats.removed_cache_entries, 1);
        assert_eq!(stats.removed_blobs, 1);
        assert_eq!(stats.freed_bytes, aged_orphan_bytes.len() as u64);
        assert!(cas.get_blob(&aged_orphan).await.is_err());
        assert!(cas.get_blob(&aged_dedup).await.is_ok());
        assert_eq!(
            cas.get_blob(&cached_log).await.unwrap(),
            b"mid-sweep-cached-log-201"
        );
        assert_eq!(
            cas.get_blob(&cached_out).await.unwrap(),
            b"mid-sweep-cached-out-201"
        );
        assert_eq!(
            cas.get_blob(&fresh_hash).await.unwrap(),
            b"mid-sweep-fresh-201"
        );
    }

    #[tokio::test]
    async fn issue_201_blob_caps_same_length_self_heal_and_dir_fsync() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(sync_dir_path(dir.path()).ok(), Some(()));
        assert_eq!(
            sync_dir_path(&dir.path().join("does-not-exist"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );

        // Direct read_bounded_blob boundary tests (exact cap and cap + 1).
        assert_eq!(
            read_bounded_blob(std::io::Cursor::new(b"12345678"), 8, "sha256:x").unwrap(),
            b"12345678"
        );
        assert!(matches!(
            read_bounded_blob(std::io::Cursor::new(b"123456789"), 8, "sha256:x")
                .unwrap_err()
                .downcast_ref::<CasError>(),
            Some(CasError::BlobTooLarge { label, max_bytes: 8 }) if label == "sha256:x"
        ));

        let cas = CasStore::open(dir.path())
            .await
            .unwrap()
            .with_max_blob_bytes(16);
        assert_eq!(cas.max_blob_bytes(), 16);

        let exact_payload = b"0123456789abcdef";
        let hash = cas.put_blob(exact_payload).await.unwrap();
        assert_eq!(cas.get_blob(&hash).await.unwrap(), exact_payload);

        let over_err = cas.put_blob(b"0123456789abcdefX").await.unwrap_err();
        assert!(over_err.to_string().contains("maximum allowed size"));

        // Same-length bit flip on disk is self-healed by put_blob; mismatched length short-circuits before reading.
        let hx = hash.strip_prefix("sha256:").unwrap();
        let blob_path = cas.objects_dir.join(hx.get(..2).unwrap()).join(hx);
        let cap_meta = cas
            .objects_cap_dir
            .metadata(format!("{}/{hx}", hx.get(..2).unwrap()))
            .unwrap();
        let mut read_called = false;
        assert!(!existing_blob_matches(
            &cap_meta,
            (exact_payload.len() + 1) as u64,
            || {
                read_called = true;
                Ok(exact_payload.to_vec())
            },
            hx
        ));
        assert!(!read_called);
        let flipped = b"X123456789abcdef";
        assert_eq!(flipped.len(), exact_payload.len());
        std::fs::write(&blob_path, flipped).unwrap();
        assert_eq!(cas.put_blob(exact_payload).await.unwrap(), hash);
        assert_eq!(cas.get_blob(&hash).await.unwrap(), exact_payload);

        // Oversized existing blob on disk fails closed on get_blob.
        let huge_payload = b"0123456789abcdef0";
        let huge_hex = sha256_hex(huge_payload);
        let huge_path = cas
            .objects_dir
            .join(huge_hex.get(..2).unwrap())
            .join(&huge_hex);
        std::fs::create_dir_all(huge_path.parent().unwrap()).unwrap();
        std::fs::write(&huge_path, huge_payload).unwrap();
        let get_err = cas
            .get_blob(&format!("sha256:{huge_hex}"))
            .await
            .unwrap_err();
        assert!(get_err.to_string().contains("maximum allowed size"));
    }

    #[tokio::test]
    async fn issue_201_migrations_concurrent_attempts_retention_paging_and_tmp_gc() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("sumex.db");
        let opts = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true);
        let legacy_pool = SqlitePool::connect_with(opts).await.unwrap();
        sqlx::query(
            r#"
            CREATE TABLE action_cache (
                action_key TEXT PRIMARY KEY,
                exit_code INTEGER NOT NULL,
                raw_log_cas_hash TEXT NOT NULL,
                distilled_json TEXT,
                duration_ms INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE runs (
                run_id TEXT PRIMARY KEY,
                repo_id TEXT NOT NULL,
                base_commit TEXT NOT NULL,
                virtual_tree_hash TEXT NOT NULL,
                state TEXT NOT NULL,
                patch_to_feedback_ms INTEGER NOT NULL,
                policy_json TEXT NOT NULL,
                steps_json TEXT NOT NULL,
                diagnostics_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            "#,
        )
        .execute(&legacy_pool)
        .await
        .unwrap();
        legacy_pool.close().await;

        // 8 concurrent opens on a legacy database must migrate cleanly with no duplicate-column error.
        let mut opens = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let p = dir.path().to_path_buf();
            opens.spawn(async move { CasStore::open(p).await });
        }
        let mut cas_opt = None;
        while let Some(res) = opens.join_next().await {
            cas_opt = Some(res.unwrap().unwrap());
        }
        let cas = cas_opt.unwrap();

        let busy_timeout: i64 = sqlx::query_scalar("PRAGMA busy_timeout;")
            .fetch_one(&cas.pool)
            .await
            .unwrap();
        assert_eq!(busy_timeout, 30_000);

        let mig_rows: Vec<(i64, i64)> =
            sqlx::query_as("SELECT version, applied_at FROM schema_migrations ORDER BY version")
                .fetch_all(&cas.pool)
                .await
                .unwrap();
        assert_eq!(
            mig_rows.iter().map(|(v, _)| *v).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9]
        );
        let idx_names: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name IN ('idx_action_cache_created_at', 'idx_action_cache_last_accessed', 'idx_mutant_cache_created_at', 'idx_mutant_cache_repo_created', 'idx_runs_repo_state_created', 'idx_runs_state_created') ORDER BY name",
        )
        .fetch_all(&cas.pool)
        .await
        .unwrap();
        assert_eq!(
            idx_names,
            vec![
                "idx_action_cache_created_at",
                "idx_action_cache_last_accessed",
                "idx_mutant_cache_created_at",
                "idx_mutant_cache_repo_created",
                "idx_runs_repo_state_created",
                "idx_runs_state_created",
            ]
        );

        // Reopening is idempotent and does not rewrite applied_at.
        let reopened = CasStore::open(dir.path()).await.unwrap();
        let mig_rows_after: Vec<(i64, i64)> =
            sqlx::query_as("SELECT version, applied_at FROM schema_migrations ORDER BY version")
                .fetch_all(&reopened.pool)
                .await
                .unwrap();
        assert_eq!(mig_rows, mig_rows_after);

        // upsert_run preserves created_at across updates; None/blank/QUEUED preserve attempt_number.
        let run_base = StoredRun {
            run_id: "preserve-ts".into(),
            repo_id: "org/r".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:v".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 10,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            session_id: None,
            attempt_number: 7,
            ..Default::default()
        };
        assert_eq!(cas.upsert_run_with_attempt(&run_base).await.unwrap(), 7);
        sqlx::query("UPDATE runs SET created_at = 123456 WHERE run_id = 'preserve-ts'")
            .execute(&cas.pool)
            .await
            .unwrap();
        let mut updated = run_base.clone();
        updated.state = "FAILED".into();
        cas.upsert_run(&updated).await.unwrap();
        let created_at: i64 =
            sqlx::query_scalar("SELECT created_at FROM runs WHERE run_id = 'preserve-ts'")
                .fetch_one(&cas.pool)
                .await
                .unwrap();
        assert_eq!(created_at, 123_456);

        let queued_run = StoredRun {
            run_id: "queued-attempt".into(),
            session_id: Some("sess-q".into()),
            state: "QUEUED".into(),
            attempt_number: 0,
            ..run_base.clone()
        };
        assert_eq!(cas.upsert_run_with_attempt(&queued_run).await.unwrap(), 0);
        // Transitioning an existing QUEUED row (attempt_number = 0) to PASSED assigns attempt 1 (not 0).
        let promoted = cas
            .upsert_run_with_attempt(&StoredRun {
                state: "PASSED".into(),
                ..queued_run.clone()
            })
            .await
            .unwrap();
        assert_eq!(promoted, 1);
        let blank_run = StoredRun {
            run_id: "blank-attempt".into(),
            session_id: Some("   ".into()),
            state: "PASSED".into(),
            attempt_number: 3,
            ..run_base.clone()
        };
        assert_eq!(cas.upsert_run_with_attempt(&blank_run).await.unwrap(), 3);

        // 4 concurrent upsert_run_with_attempt calls on same session assign distinct {1,2,3,4}.
        let mut attempts_join = tokio::task::JoinSet::new();
        for i in 0..4 {
            let cas_c = cas.clone();
            let base = run_base.clone();
            attempts_join.spawn(async move {
                cas_c
                    .upsert_run_with_attempt(&StoredRun {
                        run_id: format!("conc-{i}"),
                        session_id: Some("sess-conc".into()),
                        state: "FAILED".into(),
                        attempt_number: 0,
                        ..base
                    })
                    .await
                    .unwrap()
            });
        }
        let mut assigned = Vec::new();
        while let Some(res) = attempts_join.join_next().await {
            assigned.push(res.unwrap());
        }
        assigned.sort_unstable();
        assert_eq!(assigned, vec![1, 2, 3, 4]);

        // Re-upsert of existing run preserves its assigned attempt_number and created_at.
        let orig_conc0 = cas.get_run("conc-0").await.unwrap().unwrap();
        let orig_ts: i64 =
            sqlx::query_scalar("SELECT created_at FROM runs WHERE run_id = 'conc-0'")
                .fetch_one(&cas.pool)
                .await
                .unwrap();
        let reassigned = cas
            .upsert_run_with_attempt(&StoredRun {
                state: "PASSED".into(),
                attempt_number: 0,
                ..orig_conc0.clone()
            })
            .await
            .unwrap();
        assert_eq!(reassigned, orig_conc0.attempt_number);
        let after_ts: i64 =
            sqlx::query_scalar("SELECT created_at FROM runs WHERE run_id = 'conc-0'")
                .fetch_one(&cas.pool)
                .await
                .unwrap();
        assert_eq!(after_ts, orig_ts);

        // Keyset paging collects all live hashes across multiple pages (page_size = 2).
        let mut expected_live = HashSet::new();
        for i in 0..5 {
            let log_h = cas
                .put_blob(format!("paged-cache-{i}").as_bytes())
                .await
                .unwrap();
            expected_live.insert(log_h.strip_prefix("sha256:").unwrap().to_string());
            cas.put_action_cache(&ActionCacheEntry {
                action_key: format!("pk-{i}"),
                exit_code: 0,
                raw_log_cas_hash: log_h,
                distilled_json: None,
                duration_ms: 1,
                outputs: vec![],
            })
            .await
            .unwrap();

            let r_h = cas
                .put_blob(format!("paged-run-{i}").as_bytes())
                .await
                .unwrap();
            expected_live.insert(r_h.strip_prefix("sha256:").unwrap().to_string());
            cas.upsert_run(&StoredRun {
                run_id: format!("paged-r-{i}"),
                provenance_cas_hash: r_h,
                ..run_base.clone()
            })
            .await
            .unwrap();
        }
        let mut tx = cas.pool.begin().await.unwrap();
        let paged_live = gc_collect_live_hashes_paged(&mut tx, 2).await.unwrap();
        tx.commit().await.unwrap();
        for h in &expected_live {
            let digest = decode_sha256_bytes(h).unwrap();
            assert!(paged_live.contains(&digest), "missing paged hash {h}");
        }

        // runs_max_age_secs prunes old terminal runs while keeping old QUEUED/RUNNING and fresh runs.
        for (id, state, age_ms) in [
            ("old-passed", "PASSED", 7_200_000i64),
            ("old-queued", "QUEUED", 7_200_000i64),
            ("old-running", "RUNNING", 7_200_000i64),
        ] {
            cas.upsert_run(&StoredRun {
                run_id: id.into(),
                state: state.into(),
                ..run_base.clone()
            })
            .await
            .unwrap();
            sqlx::query("UPDATE runs SET created_at = ? WHERE run_id = ?")
                .bind((unix_now_ms() as i64) - age_ms)
                .bind(id)
                .execute(&cas.pool)
                .await
                .unwrap();
        }

        // Stale `.tmp.` pruning deletes aged `.tmp.`, preserves fresh `.tmp.` and non-tmp dotfiles.
        let shard = cas.objects_dir.join("00");
        std::fs::create_dir_all(&shard).unwrap();
        let stale_tmp = shard.join(".deadbeef.tmp.1.1");
        let fresh_tmp = shard.join(".feedface.tmp.1.2");
        let dot_keep = shard.join(".keep-marker");
        std::fs::write(&stale_tmp, b"stale-tmp-bytes").unwrap();
        std::fs::write(&fresh_tmp, b"fresh-tmp-bytes").unwrap();
        std::fs::write(&dot_keep, b"dot-keep").unwrap();
        let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7_200);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&stale_tmp)
            .unwrap()
            .set_modified(two_hours_ago)
            .unwrap();

        let gc_stats = cas
            .gc_with_options(GcOptions {
                max_age_secs: 3600,
                min_blob_age_secs: 60,
                runs_max_age_secs: Some(3_600),
                ..Default::default()
            })
            .await
            .unwrap();
        // old-passed + preserve-ts (created_at = 123456) are both old terminal runs.
        assert_eq!(gc_stats.removed_runs, 2);
        assert!(cas.get_run("old-passed").await.unwrap().is_none());
        assert!(cas.get_run("preserve-ts").await.unwrap().is_none());
        assert!(cas.get_run("old-queued").await.unwrap().is_some());
        assert!(cas.get_run("old-running").await.unwrap().is_some());
        assert!(cas.get_run("paged-r-0").await.unwrap().is_some());
        assert!(!stale_tmp.exists());
        assert!(fresh_tmp.exists());
        assert!(dot_keep.exists());
        assert_eq!(gc_stats.removed_blobs, 1);
        assert_eq!(gc_stats.freed_bytes, b"stale-tmp-bytes".len() as u64);
    }

    #[tokio::test]
    async fn issue_204_reconciles_orphaned_runs_and_excludes_running_from_attempts_and_finops() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        assert_eq!(cas.reconcile_orphaned_runs().await.unwrap(), 0);

        let mk_run = |id: &str, state: &str, session_id: Option<&str>| StoredRun {
            run_id: id.into(),
            repo_id: "org/repo".into(),
            base_commit: "abc".into(),
            virtual_tree_hash: "sha256:v".into(),
            state: state.into(),
            patch_to_feedback_ms: 10,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            actor_json: "{}".into(),
            actor_id: "agent".into(),
            actor_kind: "AI".into(),
            model_name: Some("m".into()),
            session_id: session_id.map(String::from),
            attempt_number: 0,
            tokens_saved: 5,
            compute_vcpu_ms: 10,
            cache_hits_exact: 0,
            cache_hits_ast: 0,
            cache_misses: 1,
            eval_verdicts_json: "[]".into(),
        };

        assert_eq!(
            cas.upsert_run_with_attempt(&mk_run("r-queued", "QUEUED", Some("s1")))
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            cas.upsert_run_with_attempt(&mk_run("r-running", "RUNNING", Some("s1")))
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            cas.upsert_run_with_attempt(&mk_run("r-running-only", "RUNNING", Some("s-running")))
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            cas.upsert_run_with_attempt(&mk_run("r-passed", "PASSED", Some("s1")))
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            cas.upsert_run_with_attempt(&mk_run("r-failed", "FAILED", Some("s1")))
                .await
                .unwrap(),
            2
        );
        assert_eq!(cas.count_session_runs("s1").await.unwrap(), 2);

        let summary = cas.finops_summary(None, None).await.unwrap();
        assert_eq!(summary.total_runs, 2);
        assert_eq!(summary.total_sessions, 1);
        assert_eq!(summary.converged_sessions, 1);
        assert_eq!(summary.by_repo.len(), 1);
        assert_eq!(summary.by_repo[0].runs, 2);
        assert_eq!(summary.by_repo[0].abandonment_rate, 0.0);
        assert_eq!(summary.by_agent.len(), 1);
        assert_eq!(summary.by_agent[0].runs, 2);

        assert_eq!(cas.reconcile_orphaned_runs().await.unwrap(), 3);
        assert_eq!(
            cas.get_run("r-queued").await.unwrap().unwrap().state,
            "FAILED"
        );
        assert_eq!(
            cas.get_run("r-running").await.unwrap().unwrap().state,
            "FAILED"
        );
        assert_eq!(
            cas.get_run("r-running-only").await.unwrap().unwrap().state,
            "FAILED"
        );
        assert_eq!(
            cas.get_run("r-passed").await.unwrap().unwrap().state,
            "PASSED"
        );
        assert_eq!(
            cas.get_run("r-failed").await.unwrap().unwrap().state,
            "FAILED"
        );
        assert_eq!(cas.reconcile_orphaned_runs().await.unwrap(), 0);
        assert_eq!(cas.count_session_runs("s1").await.unwrap(), 4);
    }

    #[tokio::test]
    async fn issue_226_persists_updates_deletes_and_recovers_step_queue_entries() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        assert!(cas.list_step_queue_entries().await.unwrap().is_empty());
        assert!(
            !cas.mark_step_queue_entry_running("missing", 10)
                .await
                .unwrap()
        );
        assert!(!cas.delete_step_queue_entry("missing").await.unwrap());

        let e1 = StoredStepQueueEntry {
            ticket_id: "t-1".into(),
            run_id: "run-1".into(),
            repo_id: "fike/sumex".into(),
            pr_key: "pr#1".into(),
            step_id: "test-mutation".into(),
            concurrency_group: "mutation".into(),
            weight: 1,
            state: "QUEUED".into(),
            enqueued_at_unix_ms: 100,
            started_at_unix_ms: None,
        };
        let e2 = StoredStepQueueEntry {
            ticket_id: "t-2".into(),
            enqueued_at_unix_ms: 200,
            step_id: "test-mutation-core-0".into(),
            ..e1.clone()
        };
        cas.enqueue_step_queue_entry(&e2).await.unwrap();
        cas.enqueue_step_queue_entry(&e1).await.unwrap();

        let listed = cas.list_step_queue_entries().await.unwrap();
        assert_eq!(listed, vec![e1.clone(), e2.clone()]);

        assert!(cas.mark_step_queue_entry_running("t-1", 555).await.unwrap());
        let after_mark = cas.list_step_queue_entries().await.unwrap();
        assert_eq!(after_mark[0].state, "RUNNING");
        assert_eq!(after_mark[0].started_at_unix_ms, Some(555));
        assert_eq!(after_mark[1].state, "QUEUED");
        assert_eq!(after_mark[1].started_at_unix_ms, None);

        assert!(cas.delete_step_queue_entry("t-1").await.unwrap());
        assert!(!cas.delete_step_queue_entry("t-1").await.unwrap());

        // Reopen across simulated restart: t-2 survives until recovery clears stale entries.
        let reopened = CasStore::open(dir.path()).await.unwrap();
        let survivors = reopened.list_step_queue_entries().await.unwrap();
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].ticket_id, "t-2");

        assert_eq!(
            reopened.recover_stale_step_queue_entries().await.unwrap(),
            1
        );
        assert_eq!(
            reopened.recover_stale_step_queue_entries().await.unwrap(),
            0
        );
        assert!(reopened.list_step_queue_entries().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn issue_233_finops_summary_aggregates_prs_triggers_and_reconciled_steps() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();

        let mk_run = |id: &str,
                      repo: &str,
                      state: &str,
                      session: Option<&str>,
                      steps_json: &str,
                      exact: u64,
                      ast: u64,
                      misses: u64| StoredRun {
            run_id: id.into(),
            repo_id: repo.into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: format!("sha256:{id}"),
            state: state.into(),
            patch_to_feedback_ms: 10,
            policy_json: "{}".into(),
            steps_json: steps_json.into(),
            diagnostics_json: "[]".into(),
            actor_id: "bot".into(),
            actor_kind: "AGENT".into(),
            session_id: session.map(ToString::to_string),
            cache_hits_exact: exact,
            cache_hits_ast: ast,
            cache_misses: misses,
            eval_verdicts_json: "[]".into(),
            ..Default::default()
        };

        // Two runs on same PR (#10) + one on #11 + another repo + malformed PR sessions + non-terminal
        for (run, created_at) in [
            (
                mk_run(
                    "r-pr10-a",
                    "fike/sumex",
                    "FAILED",
                    Some("gh-pr-fike/sumex#10"),
                    "[{},{},{}]", // legacy steps_json > cache columns (3 vs 0)
                    0,
                    0,
                    0,
                ),
                1000i64,
            ),
            (
                mk_run(
                    "r-pr10-b",
                    "fike/sumex",
                    "PASSED",
                    Some("gh-pr-fike/sumex#10"),
                    "[{}]", // cache columns > steps_json (4 vs 1)
                    2,
                    1,
                    1,
                ),
                2000,
            ),
            (
                mk_run(
                    "r-pr11",
                    "fike/sumex",
                    "CANCELLED",
                    Some("gh-pr-fike/sumex#11"),
                    "not-json", // malformed steps_json safely treated as 0
                    1,
                    0,
                    1,
                ),
                3000,
            ),
            (
                mk_run(
                    "r-pr-other-repo",
                    "fike/eris",
                    "PASSED",
                    Some("gh-pr-fike/eris#5"),
                    "[{},{}]",
                    1,
                    1,
                    0,
                ),
                4000,
            ),
            (
                mk_run(
                    "r-pr-running",
                    "fike/sumex",
                    "RUNNING",
                    Some("gh-pr-fike/sumex#99"),
                    "[{},{},{},{}]",
                    0,
                    0,
                    0,
                ),
                5000,
            ),
            (
                mk_run(
                    "r-branch",
                    "fike/sumex",
                    "PASSED",
                    Some("gh-branch-fike/sumex@main"),
                    "[{}]",
                    0,
                    0,
                    1,
                ),
                6000,
            ),
            (
                mk_run(
                    "r-tag",
                    "fike/sumex",
                    "RUNNER_ERROR",
                    Some("gh-tag-fike/sumex@v0.3.0"),
                    "[]",
                    0,
                    0,
                    0,
                ),
                7000,
            ),
            (
                mk_run(
                    "r-local",
                    "fike/sumex",
                    "PASSED",
                    Some("   "),
                    "[]",
                    1,
                    0,
                    0,
                ),
                8000,
            ),
            (
                mk_run(
                    "r-local-null",
                    "fike/sumex",
                    "FAILED",
                    None,
                    "{\"not\":\"array\"}",
                    0,
                    1,
                    0,
                ),
                9000,
            ),
            (
                mk_run(
                    "r-other-1",
                    "fike/sumex",
                    "PASSED",
                    Some("gh-pr-#1"), // empty repo -> other_session
                    "[]",
                    0,
                    0,
                    0,
                ),
                10000,
            ),
            (
                mk_run(
                    "r-other-2",
                    "fike/sumex",
                    "PASSED",
                    Some("gh-pr-fike/sumex#"), // empty PR number -> other_session
                    "[]",
                    0,
                    0,
                    0,
                ),
                11000,
            ),
            (
                mk_run(
                    "r-other-3",
                    "fike/sumex",
                    "PASSED",
                    Some("custom-agent-session"),
                    "[]",
                    0,
                    0,
                    0,
                ),
                12000,
            ),
        ] {
            cas.upsert_run(&run).await.unwrap();
            sqlx::query("UPDATE runs SET created_at = ? WHERE run_id = ?")
                .bind(created_at)
                .bind(&run.run_id)
                .execute(&cas.pool)
                .await
                .unwrap();
        }

        // Reopen to confirm persistence.
        drop(cas);
        let cas = CasStore::open(dir.path()).await.unwrap();
        let all = cas.finops_summary(None, None).await.unwrap();
        // total_steps: 3 + 4 + 2 + 2 + (skip RUNNING) + 1 + 0 + 1 + 1 + 0 + 0 + 0 = 14
        assert_eq!(all.total_steps, 14);
        assert_eq!(
            all.github_prs_by_repo,
            vec![
                GitHubPrRepoSummary {
                    repo: "fike/eris".into(),
                    distinct_prs: 1,
                },
                GitHubPrRepoSummary {
                    repo: "fike/sumex".into(),
                    distinct_prs: 2,
                },
            ]
        );
        assert_eq!(
            all.github_pr_runs,
            vec![
                GitHubPrRunStateSummary {
                    repo: "fike/eris".into(),
                    state: "PASSED".into(),
                    runs: 1,
                },
                GitHubPrRunStateSummary {
                    repo: "fike/sumex".into(),
                    state: "CANCELLED".into(),
                    runs: 1,
                },
                GitHubPrRunStateSummary {
                    repo: "fike/sumex".into(),
                    state: "FAILED".into(),
                    runs: 1,
                },
                GitHubPrRunStateSummary {
                    repo: "fike/sumex".into(),
                    state: "PASSED".into(),
                    runs: 1,
                },
            ]
        );
        assert_eq!(
            all.by_trigger,
            vec![
                TriggerRunStateSummary {
                    trigger: "github_branch".into(),
                    state: "PASSED".into(),
                    runs: 1,
                },
                TriggerRunStateSummary {
                    trigger: "github_pr".into(),
                    state: "CANCELLED".into(),
                    runs: 1,
                },
                TriggerRunStateSummary {
                    trigger: "github_pr".into(),
                    state: "FAILED".into(),
                    runs: 1,
                },
                TriggerRunStateSummary {
                    trigger: "github_pr".into(),
                    state: "PASSED".into(),
                    runs: 2,
                },
                TriggerRunStateSummary {
                    trigger: "github_tag".into(),
                    state: "RUNNER_ERROR".into(),
                    runs: 1,
                },
                TriggerRunStateSummary {
                    trigger: "local".into(),
                    state: "FAILED".into(),
                    runs: 1,
                },
                TriggerRunStateSummary {
                    trigger: "local".into(),
                    state: "PASSED".into(),
                    runs: 1,
                },
                TriggerRunStateSummary {
                    trigger: "other_session".into(),
                    state: "PASSED".into(),
                    runs: 3,
                },
            ]
        );

        // Filters (`repo_id` and `since_unix_ms`) propagate consistently to all new aggregates.
        let filtered = cas
            .finops_summary(Some("fike/sumex"), Some(3000))
            .await
            .unwrap();
        assert_eq!(
            filtered.github_prs_by_repo,
            vec![GitHubPrRepoSummary {
                repo: "fike/sumex".into(),
                distinct_prs: 1,
            }]
        );
        assert_eq!(filtered.total_steps, 5); // 2 + 1 + 0 + 1 + 1
    }

    #[tokio::test]
    async fn migrates_v5_persists_and_gc_pins_provenance_bundle_cas_hash() {
        let dir = tempfile::tempdir().unwrap();
        let cas_root = dir.path().join("cas");
        std::fs::create_dir_all(&cas_root).unwrap();
        let db_path = cas_root.join("index.db");
        let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

        // Simulate a pre-v5 database lacking runs.provenance_bundle_cas_hash.
        {
            let pool = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect(&db_url)
                .await
                .unwrap();
            apply_schema_migrations(&pool).await.unwrap();
            sqlx::query("DELETE FROM schema_migrations WHERE version = 5")
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("ALTER TABLE runs DROP COLUMN provenance_bundle_cas_hash")
                .execute(&pool)
                .await
                .unwrap();
            pool.close().await;
        }

        let cas = CasStore::open(&cas_root).await.unwrap();
        let prov_hash = cas.put_blob(b"{\"stmt\":true}").await.unwrap();
        let bundle_hash = cas.put_blob(b"{\"bundle\":true}").await.unwrap();
        let orphan_hash = cas.put_blob(b"orphan").await.unwrap();
        cas.upsert_run(&StoredRun {
            run_id: "r-bundle".into(),
            repo_id: "fike/sumex".into(),
            base_commit: "abc".into(),
            virtual_tree_hash: "sha256:v".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 5,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            provenance_cas_hash: prov_hash.clone(),
            provenance_bundle_cas_hash: bundle_hash.clone(),
            ..Default::default()
        })
        .await
        .unwrap();

        let fetched = cas.get_run("r-bundle").await.unwrap().unwrap();
        assert_eq!(fetched.provenance_cas_hash, prov_hash);
        assert_eq!(fetched.provenance_bundle_cas_hash, bundle_hash);

        let stats = cas
            .gc_with_options(GcOptions {
                max_age_secs: 0,
                min_blob_age_secs: 0,
                runs_max_age_secs: None,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(stats.removed_blobs, 1);
        assert!(matches!(
            cas.get_blob(&orphan_hash)
                .await
                .unwrap_err()
                .downcast_ref::<CasError>(),
            Some(CasError::MissingBlob { hash }) if hash == &orphan_hash
        ));
        assert_eq!(cas.get_blob(&prov_hash).await.unwrap(), b"{\"stmt\":true}");
        assert_eq!(
            cas.get_blob(&bundle_hash).await.unwrap(),
            b"{\"bundle\":true}"
        );
    }

    #[tokio::test]
    async fn pr_r1_checkpoint_wal_truncate_succeeds_after_writes() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let _ = cas.put_blob(b"wal-checkpoint-payload").await.unwrap();
        cas.upsert_run(&StoredRun {
            run_id: "r-wal".into(),
            repo_id: "fike/sumex".into(),
            base_commit: "abc".into(),
            virtual_tree_hash: "sha256:v".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 1,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let wal_path = dir.path().join("sumex.db-wal");
        assert!(
            std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0) > 0,
            "expected non-empty sumex.db-wal before checkpoint"
        );
        cas.checkpoint_wal_truncate().await.unwrap();
        assert_eq!(
            std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0),
            0,
            "checkpoint_wal_truncate must truncate sumex.db-wal to 0 bytes"
        );
    }

    #[test]
    fn issue_304_unix_now_secs_matches_unix_now_ms() {
        let secs = unix_now_secs();
        let ms = unix_now_ms();
        assert!(secs > 1_700_000_000);
        assert!(secs <= (ms / 1000) + 2);
        assert!(secs >= (ms / 1000).saturating_sub(1));
    }

    #[test]
    fn issue_309_validates_compiler_cache_key_boundaries() {
        for ok in [
            "deadbeef",
            "a/b/c/deadbeef",
            "pool-a/rustc_1.98/01/ab-cd.zst",
            "x",
        ] {
            assert!(is_valid_compiler_cache_key(ok), "expected valid: {ok:?}");
        }
        let max_ok = "a".repeat(MAX_COMPILER_CACHE_KEY_BYTES);
        assert!(is_valid_compiler_cache_key(&max_ok));
        let too_long = "a".repeat(MAX_COMPILER_CACHE_KEY_BYTES + 1);
        assert!(!is_valid_compiler_cache_key(&too_long));

        for bad in [
            "", "/", "/a", "a/", "a//b", ".", "..", "a/./b", "a/../b", "a\\b", "a\0b", "a\nb",
            "a b", "a?b", "a%2fb", "a:b", "a*b",
        ] {
            assert!(
                !is_valid_compiler_cache_key(bad),
                "expected invalid: {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn issue_309_compiler_cache_roundtrip_self_heal_gc_pinning_and_finops() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();

        // Reject invalid keys across all entrypoints.
        assert_eq!(
            cas.put_compiler_cache_entry("../escape", b"x")
                .await
                .unwrap_err()
                .to_string(),
            "invalid compiler cache key"
        );
        assert_eq!(
            cas.head_compiler_cache_entry("../escape")
                .await
                .unwrap_err()
                .to_string(),
            "invalid compiler cache key"
        );
        assert_eq!(
            cas.get_compiler_cache_entry("../escape")
                .await
                .unwrap_err()
                .to_string(),
            "invalid compiler cache key"
        );

        // Missing entry returns None.
        assert!(
            cas.head_compiler_cache_entry("a/b/missing")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cas.get_compiler_cache_entry("a/b/missing")
                .await
                .unwrap()
                .is_none()
        );

        // Put, head, get roundtrip + content-addressed dedup across keys.
        let payload = b"compiled-rlib-bytes";
        let meta1 = cas
            .put_compiler_cache_entry("a/b/k1", payload)
            .await
            .unwrap();
        let meta2 = cas
            .put_compiler_cache_entry("a/b/k2", payload)
            .await
            .unwrap();
        assert_eq!(meta1.cas_hash, meta2.cas_hash);
        assert_eq!(meta1.size_bytes, payload.len() as u64);

        let head = cas
            .head_compiler_cache_entry("a/b/k1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head, meta1);

        let (got_meta, got_bytes) = cas
            .get_compiler_cache_entry("a/b/k1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_bytes, payload);
        assert_eq!(got_meta.last_accessed_at, meta1.last_accessed_at);

        // Stale last_accessed_at (> 60s) is refreshed on read; 59s is not.
        let now_ms = i64::try_from(unix_now_ms()).unwrap();
        let fresh_ts = now_ms - (COMPILER_CACHE_TOUCH_INTERVAL_MS - 5_000);
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = ? WHERE cache_key = ?")
            .bind(fresh_ts)
            .bind("a/b/k1")
            .execute(&cas.pool)
            .await
            .unwrap();
        let (not_touched, _) = cas
            .get_compiler_cache_entry("a/b/k1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(not_touched.last_accessed_at, fresh_ts);

        let exact_boundary_ts = now_ms - COMPILER_CACHE_TOUCH_INTERVAL_MS;
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = ? WHERE cache_key = ?")
            .bind(exact_boundary_ts)
            .bind("a/b/k1")
            .execute(&cas.pool)
            .await
            .unwrap();
        let (touched, _) = cas
            .get_compiler_cache_entry("a/b/k1")
            .await
            .unwrap()
            .unwrap();
        assert!(touched.last_accessed_at > exact_boundary_ts);

        // FinOps reports entries & stored_bytes.
        let finops = cas.finops_summary(None, None).await.unwrap();
        assert_eq!(finops.compiler_cache.entries, 2);
        assert_eq!(
            finops.compiler_cache.stored_bytes,
            (payload.len() * 2) as u64
        );

        // GC pins live compiler_cache blobs while deleting unreferenced orphan blobs.
        let orphan_hash = cas.put_blob(b"orphan-blob").await.unwrap();
        let stats_pin = cas
            .gc_with_options(GcOptions {
                max_age_secs: 3600,
                min_blob_age_secs: 0,
                runs_max_age_secs: None,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(stats_pin.removed_cache_entries, 0);
        assert_eq!(stats_pin.removed_blobs, 1);
        assert!(matches!(
            cas.get_blob(&orphan_hash)
                .await
                .unwrap_err()
                .downcast_ref::<CasError>(),
            Some(CasError::MissingBlob { hash }) if hash == &orphan_hash
        ));
        assert_eq!(cas.get_blob(&meta1.cas_hash).await.unwrap(), payload);

        // Missing backing blob self-heals by removing the orphaned index row.
        let gone_meta = cas
            .put_compiler_cache_entry("a/b/gone", b"to-delete-blob")
            .await
            .unwrap();
        let gone_digest = Sha256Digest::parse(&gone_meta.cas_hash).unwrap();
        let gone_path = cas.objects_dir.join(gone_digest.relative_object_path());
        std::fs::remove_file(&gone_path).unwrap();
        assert!(
            cas.get_compiler_cache_entry("a/b/gone")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cas.head_compiler_cache_entry("a/b/gone")
                .await
                .unwrap()
                .is_none()
        );

        // Corrupted blob must surface an error rather than silently disappearing.
        let bad_meta = cas
            .put_compiler_cache_entry("a/b/corrupt", b"original-bytes")
            .await
            .unwrap();
        let bad_digest = Sha256Digest::parse(&bad_meta.cas_hash).unwrap();
        let bad_path = cas.objects_dir.join(bad_digest.relative_object_path());
        std::fs::write(&bad_path, b"corrupted-data").unwrap();
        assert!(matches!(
            cas.get_compiler_cache_entry("a/b/corrupt")
                .await
                .unwrap_err()
                .downcast_ref::<CasError>(),
            Some(CasError::CorruptedBlob { hash, .. }) if hash == &bad_meta.cas_hash
        ));
        assert!(
            cas.head_compiler_cache_entry("a/b/corrupt")
                .await
                .unwrap()
                .is_some()
        );

        // GC expires stale compiler_cache entries and reports them in removed_cache_entries.
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = ?")
            .bind(now_ms - 1_000)
            .execute(&cas.pool)
            .await
            .unwrap();
        let stats_expire = cas
            .gc_with_options(GcOptions {
                max_age_secs: 0,
                min_blob_age_secs: 0,
                runs_max_age_secs: None,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(stats_expire.removed_cache_entries, 3);
        assert_eq!(cas.compiler_cache_stats().await.unwrap(), (0, 0));
    }

    #[test]
    fn issue_305_clamp_list_runs_limit_and_policy_fields() {
        assert_eq!(clamp_list_runs_limit(0), 25);
        assert_eq!(clamp_list_runs_limit(1), 1);
        assert_eq!(clamp_list_runs_limit(200), 200);
        assert_eq!(clamp_list_runs_limit(201), 200);
        assert_eq!(clamp_list_runs_limit(usize::MAX), 200);

        assert_eq!(normalize_policy_text(None), None);
        assert_eq!(normalize_policy_text(Some("   ")), None);
        assert_eq!(normalize_policy_text(Some(" LOW ")), Some("LOW".into()));
        assert_eq!(normalize_policy_decision(None), None);
        assert_eq!(normalize_policy_decision(Some("")), None);
        assert_eq!(
            normalize_policy_decision(Some("HUMANREVIEWREQUIRED")),
            Some("HUMAN_REVIEW_REQUIRED".into())
        );
        assert_eq!(
            normalize_policy_decision(Some("AUTOMERGE")),
            Some("AUTO_MERGE".into())
        );
        assert_eq!(
            normalize_policy_decision(Some("BLOCKED")),
            Some("BLOCKED".into())
        );
    }

    #[tokio::test]
    async fn issue_305_list_runs_filters_orders_and_clamps_limit() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();

        for idx in 0..27u32 {
            let repo = if idx % 2 == 0 {
                "acme/alpha"
            } else {
                "acme/beta"
            };
            let state = if idx % 3 == 0 { "FAILED" } else { "PASSED" };
            let policy = if idx == 26 {
                r#"{"decision":"AUTO_MERGE","risk_level":"LOW"}"#
            } else if idx == 24 {
                "not-json"
            } else if idx == 23 {
                r#"{"decision":123,"risk_level":"   "}"#
            } else {
                r#"{"decision":"HUMANREVIEWREQUIRED","risk_level":"HIGH"}"#
            };
            cas.upsert_run(&StoredRun {
                run_id: format!("r-{idx:02}"),
                repo_id: repo.into(),
                base_commit: format!("sha-{idx:02}"),
                virtual_tree_hash: "sha256:v".into(),
                state: state.into(),
                patch_to_feedback_ms: u64::from(idx) + 10,
                policy_json: policy.into(),
                steps_json: "[]".into(),
                diagnostics_json: "[]".into(),
                actor_id: "alice".into(),
                actor_kind: "HUMAN".into(),
                cache_hits_exact: 1,
                cache_hits_ast: 2,
                cache_misses: 3,
                ..Default::default()
            })
            .await
            .unwrap();
        }
        // Force identical timestamps on the top two rows to assert rowid DESC tie-breaking.
        sqlx::query("UPDATE runs SET created_at = 5000")
            .execute(&cas.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE runs SET created_at = 6000 WHERE run_id = 'r-05'")
            .execute(&cas.pool)
            .await
            .unwrap();

        let default_rows = cas.list_runs(None, None, 0).await.unwrap();
        assert_eq!(default_rows.len(), 25);
        assert_eq!(default_rows[0].run_id, "r-05");
        assert_eq!(default_rows[1].run_id, "r-26");
        assert_eq!(default_rows[1].decision.as_deref(), Some("AUTO_MERGE"));
        assert_eq!(default_rows[1].risk_level.as_deref(), Some("LOW"));
        assert_eq!(default_rows[1].created_at_ms, 5000);
        assert_eq!(default_rows[1].patch_to_feedback_ms, 36);
        assert_eq!(default_rows[1].cache_hits_exact, 1);
        assert_eq!(default_rows[1].cache_hits_ast, 2);
        assert_eq!(default_rows[1].cache_misses, 3);
        assert_eq!(default_rows[2].run_id, "r-25");
        assert_eq!(
            default_rows[2].decision.as_deref(),
            Some("HUMAN_REVIEW_REQUIRED")
        );
        let malformed = default_rows.iter().find(|r| r.run_id == "r-24").unwrap();
        assert_eq!(malformed.decision, None);
        assert_eq!(malformed.risk_level, None);
        let typed = default_rows.iter().find(|r| r.run_id == "r-23").unwrap();
        assert_eq!(typed.decision, None);
        assert_eq!(typed.risk_level, None);

        let all_rows = cas.list_runs(Some("   "), Some("  "), 500).await.unwrap();
        assert_eq!(all_rows.len(), 27);

        let alpha_failed = cas
            .list_runs(Some(" acme/alpha "), Some(" failed "), 10)
            .await
            .unwrap();
        assert!(!alpha_failed.is_empty());
        assert!(alpha_failed.len() <= 10);
        assert!(
            alpha_failed
                .iter()
                .all(|r| r.repo_id == "acme/alpha" && r.state == "FAILED")
        );
    }

    #[tokio::test]
    async fn issue_299_mutant_cache_roundtrip_validation_and_gc() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();

        let k1 = "a".repeat(64);
        let k2 = "b".repeat(64);
        let k3 = "c".repeat(64);
        let k_upper = "A".repeat(64);
        let k_short = "abc".to_string();

        assert!(is_valid_mutant_key(&k1));
        assert!(!is_valid_mutant_key(&k_upper));
        assert!(!is_valid_mutant_key(&k_short));
        assert!(is_cacheable_mutant_outcome("caught"));
        assert!(is_cacheable_mutant_outcome("unviable"));
        assert!(!is_cacheable_mutant_outcome("missed"));
        assert!(!is_cacheable_mutant_outcome("timeout"));

        assert_eq!(cas.put_mutant_outcomes(&[]).await.unwrap(), 0);
        let inserted = cas
            .put_mutant_outcomes(&[
                StoredMutantOutcome {
                    mutant_key: k1.clone(),
                    repo_id: "fike/sumex".into(),
                    outcome: "caught".into(),
                    package_name: "sumex-core".into(),
                    mutated_file: "crates/sumex-core/src/cas.rs".into(),
                    mutant_name: "replace foo with true".into(),
                    duration_ms: 1200,
                },
                StoredMutantOutcome {
                    mutant_key: k2.clone(),
                    repo_id: "fike/sumex".into(),
                    outcome: "unviable".into(),
                    package_name: "sumex-core".into(),
                    mutated_file: "crates/sumex-core/src/dag.rs".into(),
                    mutant_name: "replace bar with false".into(),
                    duration_ms: 50,
                },
                StoredMutantOutcome {
                    mutant_key: k3.clone(),
                    repo_id: "fike/sumex".into(),
                    outcome: "missed".into(),
                    package_name: "sumex-core".into(),
                    mutated_file: "a.rs".into(),
                    mutant_name: "should be skipped".into(),
                    duration_ms: 100,
                },
                StoredMutantOutcome {
                    mutant_key: "d".repeat(64),
                    repo_id: "fike/sumex".into(),
                    outcome: "timeout".into(),
                    package_name: "sumex-core".into(),
                    mutated_file: "a.rs".into(),
                    mutant_name: "should be skipped".into(),
                    duration_ms: 100,
                },
                StoredMutantOutcome {
                    mutant_key: k_upper.clone(),
                    repo_id: "fike/sumex".into(),
                    outcome: "caught".into(),
                    package_name: "sumex-core".into(),
                    mutated_file: "a.rs".into(),
                    mutant_name: "bad uppercase key".into(),
                    duration_ms: 100,
                },
                StoredMutantOutcome {
                    mutant_key: "e".repeat(64),
                    repo_id: "   ".into(),
                    outcome: "caught".into(),
                    package_name: "sumex-core".into(),
                    mutated_file: "a.rs".into(),
                    mutant_name: "empty repo".into(),
                    duration_ms: 100,
                },
                StoredMutantOutcome {
                    mutant_key: "f".repeat(64),
                    repo_id: "other/repo".into(),
                    outcome: "caught".into(),
                    package_name: "other".into(),
                    mutated_file: "src/lib.rs".into(),
                    mutant_name: "other repo mutant".into(),
                    duration_ms: 200,
                },
            ])
            .await
            .unwrap();
        assert_eq!(inserted, 3);

        let got = cas
            .get_mutant_outcomes(&[k1.clone(), k2.clone(), k3.clone(), k_short])
            .await
            .unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[&k1].outcome, "caught");
        assert_eq!(got[&k2].outcome, "unviable");
        assert!(!got.contains_key(&k3));

        // Only invalid keys returns empty map without SQLite error.
        assert!(
            cas.get_mutant_outcomes(&["INVALID".into()])
                .await
                .unwrap()
                .is_empty()
        );

        assert!(
            cas.list_mutant_outcomes_for_repo("fike/sumex", 0)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            cas.list_mutant_outcomes_for_repo("   ", 10)
                .await
                .unwrap()
                .is_empty()
        );
        let listed = cas
            .list_mutant_outcomes_for_repo("fike/sumex", 10)
            .await
            .unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().all(|e| e.repo_id == "fike/sumex"));
        let capped = cas
            .list_mutant_outcomes_for_repo("fike/sumex", 1)
            .await
            .unwrap();
        assert_eq!(capped.len(), 1);

        // Age only k1 past GC cutoff while keeping k2 fresh.
        sqlx::query("UPDATE mutant_cache SET created_at = 1 WHERE mutant_key = ?")
            .bind(&k1)
            .execute(&cas.pool)
            .await
            .unwrap();
        cas.gc_with_options(GcOptions {
            max_age_secs: 60,
            min_blob_age_secs: 300,
            runs_max_age_secs: None,
            ..Default::default()
        })
        .await
        .unwrap();
        let after_gc = cas.get_mutant_outcomes(&[k1, k2.clone()]).await.unwrap();
        assert_eq!(after_gc.len(), 1);
        assert!(after_gc.contains_key(&k2));
    }

    #[tokio::test]
    async fn issue_299_recent_step_durations_computes_live_medians() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();

        assert!(
            cas.recent_step_durations_ms("fike/sumex", 0)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            cas.recent_step_durations_ms("  ", 10)
                .await
                .unwrap()
                .is_empty()
        );

        let seed_run = |id: &str, repo: &str, state: &str, steps_json: &str| StoredRun {
            run_id: id.into(),
            repo_id: repo.into(),
            base_commit: "abc".into(),
            virtual_tree_hash: "sha256:v".into(),
            state: state.into(),
            patch_to_feedback_ms: 10,
            policy_json: "{}".into(),
            steps_json: steps_json.into(),
            diagnostics_json: "[]".into(),
            ..Default::default()
        };

        // 3 live samples for "mut" (odd median -> 5000), 2 live samples for "unit" (even median -> 1500),
        // ignore EXACT_CAS, AST_EARLY_CUTOFF, duration_ms == 0, CANCELLED, RUNNING, other repo, malformed JSON.
        cas.upsert_run(&seed_run(
            "r1",
            "fike/sumex",
            "PASSED",
            r#"[
                {"step_id":"mut","cache_hit":"NONE","duration_ms":9000,"state":"PASSED"},
                {"step_id":"unit","cache_hit":"NONE","duration_ms":1000,"state":"PASSED"},
                {"step_id":"cached","cache_hit":"EXACT_CAS","duration_ms":50,"state":"PASSED"}
            ]"#,
        ))
        .await
        .unwrap();
        cas.upsert_run(&seed_run(
            "r2",
            "fike/sumex",
            "FAILED",
            r#"[
                {"step_id":"mut","cache_hit":"NONE","duration_ms":1000,"state":"FAILED"},
                {"step_id":"unit","cache_hit":"NONE","duration_ms":2000,"state":"PASSED"},
                {"step_id":"","cache_hit":"NONE","duration_ms":100,"state":"PASSED"},
                {"step_id":"zero","cache_hit":"NONE","duration_ms":0,"state":"PASSED"},
                {"step_id":"canc","cache_hit":"NONE","duration_ms":4000,"state":"CANCELLED"}
            ]"#,
        ))
        .await
        .unwrap();
        cas.upsert_run(&seed_run(
            "r3",
            "fike/sumex",
            "PASSED",
            r#"[
                {"step_id":"mut","cache_hit":"NONE","duration_ms":5000,"state":"PASSED"},
                {"step_id":"ast","cache_hit":"AST_EARLY_CUTOFF","duration_ms":12,"state":"PASSED"}
            ]"#,
        ))
        .await
        .unwrap();
        cas.upsert_run(&seed_run(
            "r4",
            "fike/sumex",
            "RUNNING",
            r#"[{"step_id":"mut","cache_hit":"NONE","duration_ms":99999,"state":"PASSED"}]"#,
        ))
        .await
        .unwrap();
        cas.upsert_run(&seed_run(
            "r5",
            "other/repo",
            "PASSED",
            r#"[{"step_id":"mut","cache_hit":"NONE","duration_ms":88888,"state":"PASSED"}]"#,
        ))
        .await
        .unwrap();
        cas.upsert_run(&seed_run("r6", "fike/sumex", "PASSED", "not-json"))
            .await
            .unwrap();

        let medians = cas
            .recent_step_durations_ms("fike/sumex", 20)
            .await
            .unwrap();
        assert_eq!(medians.get("mut"), Some(&5000));
        assert_eq!(medians.get("unit"), Some(&1500));
        assert!(!medians.contains_key("cached"));
        assert!(!medians.contains_key("ast"));
        assert!(!medians.contains_key("zero"));
        assert!(!medians.contains_key("canc"));
        assert!(!medians.contains_key(""));

        // Limit = 1 returns only the most recent run.
        sqlx::query("UPDATE runs SET created_at = 100 WHERE run_id = 'r1'")
            .execute(&cas.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE runs SET created_at = 200 WHERE run_id = 'r2'")
            .execute(&cas.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE runs SET created_at = 300 WHERE run_id = 'r3'")
            .execute(&cas.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE runs SET created_at = 50 WHERE run_id = 'r6'")
            .execute(&cas.pool)
            .await
            .unwrap();
        let latest = cas.recent_step_durations_ms("fike/sumex", 1).await.unwrap();
        assert_eq!(latest.get("mut"), Some(&5000));
        assert!(!latest.contains_key("unit"));
    }

    #[tokio::test]
    async fn issue_307_cas_error_typed_downcast_for_blob_failures() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path())
            .await
            .unwrap()
            .with_max_blob_bytes(8);

        let too_big = cas.put_blob(b"0123456789").await.unwrap_err();
        assert!(matches!(
            too_big.downcast_ref::<CasError>(),
            Some(CasError::BlobTooLarge { max_bytes: 8, .. })
        ));

        let bad_digest = cas.get_blob("not-a-digest").await.unwrap_err();
        assert!(matches!(
            bad_digest.downcast_ref::<CasError>(),
            Some(CasError::InvalidDigest(_))
        ));

        let missing_hash = format!("sha256:{}", "a".repeat(64));
        let missing = cas.get_blob(&missing_hash).await.unwrap_err();
        assert!(matches!(
            missing.downcast_ref::<CasError>(),
            Some(CasError::MissingBlob { .. })
        ));

        let ok_hash = cas.put_blob(b"hello").await.unwrap();
        let digest = Sha256Digest::parse(&ok_hash).unwrap();
        let obj_path = dir
            .path()
            .join("cas")
            .join("objects")
            .join(digest.relative_object_path());
        std::fs::write(&obj_path, b"corrupt").unwrap();
        let corrupted = cas.get_blob(&ok_hash).await.unwrap_err();
        assert!(matches!(
            corrupted.downcast_ref::<CasError>(),
            Some(CasError::CorruptedBlob { .. })
        ));

        let read_big = read_bounded_blob(std::io::Cursor::new(b"12345"), 4, "unit").unwrap_err();
        assert!(matches!(
            read_big.downcast_ref::<CasError>(),
            Some(CasError::BlobTooLarge { max_bytes: 4, .. })
        ));
    }

    #[tokio::test]
    async fn issue_361_put_compiler_cache_entry_protected_from_concurrent_gc_and_immediate_writes()
    {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let payload = b"issue-361-dedup-compiler-artifact";
        let blob_hash = cas.put_blob(payload).await.unwrap();
        let digest = Sha256Digest::parse(&blob_hash).unwrap();
        let obj_path = cas.objects_dir.join(digest.relative_object_path());
        let backdate = std::time::SystemTime::now() - std::time::Duration::from_secs(7_200);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&obj_path)
            .unwrap()
            .set_modified(backdate)
            .unwrap();

        let cas_for_gc = cas.clone();
        let meta = cas
            .put_compiler_cache_entry_with_hook("a/b/dedup-race", payload, true, async move {
                let stats = cas_for_gc
                    .gc_with_options(GcOptions {
                        max_age_secs: 0,
                        min_blob_age_secs: 0,
                        runs_max_age_secs: None,
                        ..Default::default()
                    })
                    .await
                    .unwrap();
                assert_eq!(
                    stats.removed_blobs, 0,
                    "active_guard must protect deduplicated blob from concurrent GC"
                );
            })
            .await
            .unwrap();
        assert_eq!(meta.cas_hash, blob_hash);
        let (_, stored) = cas
            .get_compiler_cache_entry("a/b/dedup-race")
            .await
            .unwrap()
            .expect("indexed compiler_cache entry and blob must both exist");
        assert_eq!(stored, payload);

        // Concurrent writers using BEGIN IMMEDIATE must complete cleanly without SQLITE_BUSY.
        let mut tasks = Vec::new();
        for i in 0..6u64 {
            let cas_w = cas.clone();
            tasks.push(tokio::spawn(async move {
                let key = format!("a/b/concurrent-{i}");
                let body = format!("artifact-{i}");
                cas_w
                    .put_compiler_cache_entry(&key, body.as_bytes())
                    .await
                    .unwrap();
                cas_w
                    .put_mutant_outcomes(&[StoredMutantOutcome {
                        mutant_key: format!("sha256:{i:064x}"),
                        repo_id: "acme/app".into(),
                        outcome: "caught".into(),
                        package_name: "pkg".into(),
                        mutated_file: "src/lib.rs".into(),
                        mutant_name: format!("mut_{i}"),
                        duration_ms: i,
                    }])
                    .await
                    .unwrap();
                cas_w
                    .gc_with_options(GcOptions {
                        max_age_secs: 3600,
                        min_blob_age_secs: 3600,
                        runs_max_age_secs: None,
                        ..Default::default()
                    })
                    .await
                    .unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    }

    #[tokio::test]
    async fn issue_405_cancelled_begin_immediate_tx_rolls_back_without_write_lock_leak() {
        let dir = tempfile::tempdir().unwrap();
        let cas = Arc::new(CasStore::open(dir.path()).await.unwrap());

        // Dropping an active `begin_with("BEGIN IMMEDIATE")` transaction must roll back cleanly
        // so subsequent writes succeed immediately without SQLITE_BUSY or nested-tx errors.
        {
            let mut tx = cas.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
            sqlx::query(
                "INSERT INTO mutant_cache (mutant_key, repo_id, outcome, package_name, mutated_file, mutant_name, duration_ms, created_at) \
                 VALUES (?, 'acme/app', 'caught', 'pkg', 'src/lib.rs', 'dropped_mut', 1, 1)",
            )
            .bind(format!("{:064x}", 0xabu64))
            .execute(&mut *tx)
            .await
            .unwrap();
            // Intentionally drop `tx` without commit.
        }

        let dropped_key = format!("{:064x}", 0xabu64);
        assert!(
            cas.get_mutant_outcomes(std::slice::from_ref(&dropped_key))
                .await
                .unwrap()
                .is_empty(),
            "dropped transaction must have rolled back uncommitted mutant row"
        );

        let mk_run = |id: &str| StoredRun {
            run_id: id.into(),
            repo_id: "acme/app".into(),
            base_commit: "deadbeef".into(),
            virtual_tree_hash: format!("sha256:{:064x}", 1u64),
            state: "PASSED".into(),
            patch_to_feedback_ms: 10,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            actor_json: "{}".into(),
            actor_id: "dev".into(),
            actor_kind: "human".into(),
            model_name: None,
            session_id: Some("sess-405".into()),
            attempt_number: 0,
            tokens_saved: 0,
            compute_vcpu_ms: 0,
            cache_hits_exact: 0,
            cache_hits_ast: 0,
            cache_misses: 0,
            eval_verdicts_json: "[]".into(),
        };

        // Abort/cancel in-flight write futures and verify immediate subsequent writes succeed.
        for i in 0..10u64 {
            let cas_a = cas.clone();
            let run = mk_run(&format!("run-abort-{i}"));
            let h1 = tokio::spawn(async move { cas_a.upsert_run_with_attempt(&run).await });
            let cas_b = cas.clone();
            let h2 = tokio::spawn(async move {
                cas_b
                    .put_mutant_outcomes(&[StoredMutantOutcome {
                        mutant_key: format!("{:064x}", 100 + i),
                        repo_id: "acme/app".into(),
                        outcome: "caught".into(),
                        package_name: "pkg".into(),
                        mutated_file: "src/lib.rs".into(),
                        mutant_name: format!("m_{i}"),
                        duration_ms: i,
                    }])
                    .await
            });
            tokio::task::yield_now().await;
            h1.abort();
            h2.abort();
            let _ = h1.await;
            let _ = h2.await;
        }

        let attempt = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            cas.upsert_run_with_attempt(&mk_run("run-final")),
        )
        .await
        .expect("write after aborted transactions must not stall on SQLITE_BUSY")
        .unwrap();
        assert!(attempt >= 1);

        let inserted = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            cas.put_mutant_outcomes(&[StoredMutantOutcome {
                mutant_key: format!("{:064x}", 999u64),
                repo_id: "acme/app".into(),
                outcome: "caught".into(),
                package_name: "pkg".into(),
                mutated_file: "src/lib.rs".into(),
                mutant_name: "final_mut".into(),
                duration_ms: 5,
            }]),
        )
        .await
        .expect("mutant insert after aborted transactions must not stall")
        .unwrap();
        assert_eq!(inserted, 1);

        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            cas.gc_with_options(GcOptions {
                max_age_secs: 3600,
                min_blob_age_secs: 0,
                runs_max_age_secs: None,
                ..Default::default()
            }),
        )
        .await
        .expect("gc after aborted transactions must not stall")
        .unwrap();
    }

    #[tokio::test]
    async fn issue_405_compiler_cache_self_heal_preserves_concurrently_overwritten_hash() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let key = "a/b/self-heal-race";
        let bytes_a = b"artifact-old-a";
        let bytes_b = b"artifact-new-b";

        let meta_a = cas.put_compiler_cache_entry(key, bytes_a).await.unwrap();
        let path_a = cas.objects_dir.join(
            Sha256Digest::parse(&meta_a.cas_hash)
                .unwrap()
                .relative_object_path(),
        );
        std::fs::remove_file(&path_a).unwrap();

        // Simulate concurrent overwrite between `head` and self-heal `DELETE`.
        let meta_b = cas.put_compiler_cache_entry(key, bytes_b).await.unwrap();
        assert_ne!(meta_a.cas_hash, meta_b.cas_hash);

        let removed = cas
            .self_heal_missing_compiler_cache_row(key, &meta_a.cas_hash)
            .await
            .unwrap();
        assert_eq!(removed, 0, "stale hash self-heal must not delete newer row");

        let (fetched, data) = cas
            .get_compiler_cache_entry(key)
            .await
            .unwrap()
            .expect("overwritten entry must remain intact");
        assert_eq!(fetched.cas_hash, meta_b.cas_hash);
        assert_eq!(data, bytes_b);

        // Self-heal for the matching missing hash deletes the stale index row cleanly.
        let path_b = cas.objects_dir.join(
            Sha256Digest::parse(&meta_b.cas_hash)
                .unwrap()
                .relative_object_path(),
        );
        std::fs::remove_file(&path_b).unwrap();
        assert!(cas.get_compiler_cache_entry(key).await.unwrap().is_none());
        assert!(cas.head_compiler_cache_entry(key).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn issue_403_put_compiler_cache_entry_if_absent_preserves_valid_and_heals_missing() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let key = "repo-abc/aa/immutable-obj";

        assert!(
            cas.put_compiler_cache_entry_if_absent("../bad", b"x")
                .await
                .is_err()
        );

        let first = cas
            .put_compiler_cache_entry_if_absent(key, b"first-bytes")
            .await
            .unwrap();
        assert_eq!(first.cache_key, key);
        assert_eq!(first.size_bytes, b"first-bytes".len() as u64);

        let dup = cas
            .put_compiler_cache_entry_if_absent(key, b"second-bytes-longer")
            .await
            .unwrap();
        assert_eq!(dup.cas_hash, first.cas_hash);
        assert_eq!(dup.size_bytes, first.size_bytes);
        assert_eq!(dup.created_at, first.created_at);
        let (_, stored) = cas.get_compiler_cache_entry(key).await.unwrap().unwrap();
        assert_eq!(stored, b"first-bytes");

        // Remove underlying blob -> if_absent must self-heal to the new valid blob.
        let first_path = cas.objects_dir.join(
            Sha256Digest::parse(&first.cas_hash)
                .unwrap()
                .relative_object_path(),
        );
        std::fs::remove_file(&first_path).unwrap();
        let healed = cas
            .put_compiler_cache_entry_if_absent(key, b"healed-bytes")
            .await
            .unwrap();
        assert_ne!(healed.cas_hash, first.cas_hash);
        assert_eq!(healed.size_bytes, b"healed-bytes".len() as u64);
        assert_eq!(healed.created_at, first.created_at);
        let (fetched, data) = cas.get_compiler_cache_entry(key).await.unwrap().unwrap();
        assert_eq!(fetched.cas_hash, healed.cas_hash);
        assert_eq!(data, b"healed-bytes");

        // Authoritative overwrite mode still replaces valid entries.
        let overwritten = cas
            .put_compiler_cache_entry(key, b"auth-overwrite")
            .await
            .unwrap();
        assert_ne!(overwritten.cas_hash, healed.cas_hash);
        let (_, data2) = cas.get_compiler_cache_entry(key).await.unwrap().unwrap();
        assert_eq!(data2, b"auth-overwrite");
    }

    #[tokio::test]
    async fn issue_406_conditional_run_state_transitions_protect_terminal_rows() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let mk_run = |run_id: &str, state: &str, ms: u64| StoredRun {
            run_id: run_id.into(),
            repo_id: "org/repo".into(),
            base_commit: "abc123".into(),
            virtual_tree_hash: "tree".into(),
            state: state.into(),
            patch_to_feedback_ms: ms,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            actor_json: "{}".into(),
            actor_id: "u1".into(),
            actor_kind: "human".into(),
            model_name: None,
            session_id: None,
            attempt_number: 1,
            tokens_saved: 0,
            compute_vcpu_ms: 0,
            cache_hits_exact: 0,
            cache_hits_ast: 0,
            cache_misses: 0,
            eval_verdicts_json: String::new(),
        };

        // 1. Missing row inserts via upsert_terminal_run_if_active.
        assert!(
            cas.upsert_terminal_run_if_active(&mk_run("r-miss", "FAILED", 11))
                .await
                .unwrap()
        );
        assert_eq!(
            cas.get_run("r-miss").await.unwrap().unwrap().state,
            "FAILED"
        );
        // Must NOT overwrite terminal rows.
        for term in ["PASSED", "FAILED", "CANCELLED", "BLOCKED_BY_POLICY"] {
            let id = format!("r-term-{term}");
            cas.upsert_run(&mk_run(&id, term, 5)).await.unwrap();
            assert!(!cas.mark_run_running_if_queued(&id).await.unwrap());
            assert!(
                !cas.upsert_terminal_run_if_active(&mk_run(&id, "FAILED", 99))
                    .await
                    .unwrap()
            );
            let stored = cas.get_run(&id).await.unwrap().unwrap();
            assert_eq!(stored.state, term);
            assert_eq!(stored.patch_to_feedback_ms, 5);
        }

        // 2. QUEUED transitions to RUNNING exactly once, and both active states accept terminal update.
        cas.upsert_run(&mk_run("r-active", "QUEUED", 0))
            .await
            .unwrap();
        assert!(cas.mark_run_running_if_queued("r-active").await.unwrap());
        assert!(!cas.mark_run_running_if_queued("r-active").await.unwrap());
        assert_eq!(
            cas.get_run("r-active").await.unwrap().unwrap().state,
            "RUNNING"
        );
        assert!(
            cas.upsert_terminal_run_if_active(&mk_run("r-active", "CANCELLED", 42))
                .await
                .unwrap()
        );
        let fin = cas.get_run("r-active").await.unwrap().unwrap();
        assert_eq!(fin.state, "CANCELLED");
        assert_eq!(fin.patch_to_feedback_ms, 42);
    }

    #[test]
    fn issue_426_decode_sha256_bytes_and_extract_digests_exact_boundaries() {
        let lower = "ab".repeat(32);
        let upper = "AB".repeat(32);
        let expected = [0xabu8; 32];
        assert_eq!(decode_sha256_bytes(&lower), Some(expected));
        assert_eq!(decode_sha256_bytes(&upper), Some(expected));
        assert_eq!(
            decode_sha256_bytes(&format!("sha256:{lower}")),
            Some(expected)
        );
        assert_eq!(decode_sha256_bytes(&"a".repeat(63)), None);
        assert_eq!(decode_sha256_bytes(&"a".repeat(65)), None);
        assert_eq!(decode_sha256_bytes(&format!("zz{}", "a".repeat(62))), None);

        let mut extracted = HashSet::new();
        let text = format!(
            "ok sha256:{upper} short sha256:{} bad sha256:zz{} second sha256:{}",
            "c".repeat(63),
            "d".repeat(62),
            "12".repeat(32)
        );
        extract_sha256_digests(&text, &mut extracted);
        assert_eq!(extracted.len(), 2);
        assert!(extracted.contains(&expected));
        assert!(extracted.contains(&[0x12u8; 32]));
    }

    #[tokio::test]
    async fn issue_405_put_action_cache_preserves_rowid_and_gc_read_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let blob1 = cas.put_blob(b"log-one").await.unwrap();
        let blob2 = cas.put_blob(b"log-two").await.unwrap();

        cas.put_action_cache(&ActionCacheEntry {
            action_key: "k1".into(),
            exit_code: 0,
            raw_log_cas_hash: blob1.clone(),
            distilled_json: Some("{\"ok\":true}".into()),
            duration_ms: 10,
            outputs: vec![],
        })
        .await
        .unwrap();
        let rowid_before: i64 =
            sqlx::query_scalar("SELECT rowid FROM action_cache WHERE action_key = ?")
                .bind("k1")
                .fetch_one(&cas.pool)
                .await
                .unwrap();

        cas.put_action_cache(&ActionCacheEntry {
            action_key: "k1".into(),
            exit_code: 1,
            raw_log_cas_hash: blob2.clone(),
            distilled_json: Some("{\"ok\":false}".into()),
            duration_ms: 25,
            outputs: vec![],
        })
        .await
        .unwrap();
        let rowid_after: i64 =
            sqlx::query_scalar("SELECT rowid FROM action_cache WHERE action_key = ?")
                .bind("k1")
                .fetch_one(&cas.pool)
                .await
                .unwrap();
        assert_eq!(
            rowid_before, rowid_after,
            "ON CONFLICT DO UPDATE must preserve rowid for paged GC scans"
        );

        let updated = cas.get_action_cache("k1").await.unwrap().unwrap();
        assert_eq!(updated.exit_code, 1);
        assert_eq!(updated.raw_log_cas_hash, blob2);
        assert_eq!(updated.duration_ms, 25);
        assert_eq!(updated.distilled_json.as_deref(), Some("{\"ok\":false}"));

        let stats = cas.gc(3600).await.unwrap();
        assert_eq!(stats.removed_cache_entries, 0);
        assert_eq!(cas.get_blob(&blob2).await.unwrap(), b"log-two");
        assert!(matches!(
            cas.get_blob(&blob1)
                .await
                .unwrap_err()
                .downcast_ref::<CasError>(),
            Some(CasError::MissingBlob { hash }) if hash == &blob1
        ));
    }

    #[tokio::test]
    async fn issue_418_migration_v9_action_cache_lru_and_distinct_compiler_cache_quota() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();

        // Simulate a pre-v9 action_cache table lacking last_accessed_at and ensure v9 backfills it.
        let legacy_dir = tempfile::tempdir().unwrap();
        let legacy_db = legacy_dir.path().join("sumex.db");
        std::fs::create_dir_all(legacy_dir.path().join("cas/objects")).unwrap();
        let legacy_pool = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(&legacy_db)
                .create_if_missing(true),
        )
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)",
        )
        .execute(&legacy_pool)
        .await
        .unwrap();
        for v in 1..=8 {
            sqlx::query(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, 1)",
            )
            .bind(v)
            .bind(format!("v{v}"))
            .execute(&legacy_pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "CREATE TABLE action_cache (action_key TEXT PRIMARY KEY, exit_code INTEGER NOT NULL, raw_log_cas_hash TEXT NOT NULL, distilled_json TEXT, duration_ms INTEGER NOT NULL, outputs_json TEXT, created_at INTEGER NOT NULL)",
        )
        .execute(&legacy_pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO action_cache (action_key, exit_code, raw_log_cas_hash, distilled_json, duration_ms, outputs_json, created_at) VALUES ('old', 0, 'sha256:00', NULL, 1, NULL, 12345)",
        )
        .execute(&legacy_pool)
        .await
        .unwrap();
        legacy_pool.close().await;

        let migrated = CasStore::open(legacy_dir.path()).await.unwrap();
        let backfilled: i64 = sqlx::query_scalar(
            "SELECT last_accessed_at FROM action_cache WHERE action_key = 'old'",
        )
        .fetch_one(&migrated.pool)
        .await
        .unwrap();
        assert_eq!(backfilled, 12345);
        // Re-opening is idempotent.
        let _reopened = CasStore::open(legacy_dir.path()).await.unwrap();

        // Action cache hit refreshes last_accessed_at only after ACTION_CACHE_TOUCH_INTERVAL_MS.
        let log_h = cas.put_blob(b"act-log").await.unwrap();
        cas.put_action_cache(&ActionCacheEntry {
            action_key: "touch".into(),
            exit_code: 0,
            raw_log_cas_hash: log_h,
            distilled_json: None,
            duration_ms: 5,
            outputs: vec![],
        })
        .await
        .unwrap();
        let now_ms = unix_now_ms() as i64;
        let recent_ts = now_ms - (ACTION_CACHE_TOUCH_INTERVAL_MS / 2);
        sqlx::query("UPDATE action_cache SET last_accessed_at = ? WHERE action_key = 'touch'")
            .bind(recent_ts)
            .execute(&cas.pool)
            .await
            .unwrap();
        assert!(cas.get_action_cache("touch").await.unwrap().is_some());
        let after_throttled: i64 = sqlx::query_scalar(
            "SELECT last_accessed_at FROM action_cache WHERE action_key = 'touch'",
        )
        .fetch_one(&cas.pool)
        .await
        .unwrap();
        assert_eq!(after_throttled, recent_ts);

        let stale_ts = now_ms - ACTION_CACHE_TOUCH_INTERVAL_MS - 1_000;
        sqlx::query("UPDATE action_cache SET last_accessed_at = ? WHERE action_key = 'touch'")
            .bind(stale_ts)
            .execute(&cas.pool)
            .await
            .unwrap();
        assert!(cas.get_action_cache("touch").await.unwrap().is_some());
        let after_touch: i64 = sqlx::query_scalar(
            "SELECT last_accessed_at FROM action_cache WHERE action_key = 'touch'",
        )
        .fetch_one(&cas.pool)
        .await
        .unwrap();
        assert!(after_touch > stale_ts);

        // Deduplicated compiler_cache quota: two keys sharing a 103-byte blob + one hot 107-byte blob.
        let cc_dir = tempfile::tempdir().unwrap();
        let cc_cas = CasStore::open(cc_dir.path()).await.unwrap();
        let shared = vec![b'a'; 103];
        let hot = vec![b'b'; 107];
        let k_dup1 = "a".repeat(64);
        let k_dup2 = "b".repeat(64);
        let k_hot = "c".repeat(64);
        let m1 = cc_cas
            .put_compiler_cache_entry(&k_dup1, &shared)
            .await
            .unwrap();
        let _m2 = cc_cas
            .put_compiler_cache_entry(&k_dup2, &shared)
            .await
            .unwrap();
        let mh = cc_cas.put_compiler_cache_entry(&k_hot, &hot).await.unwrap();
        std::fs::write(cc_cas.objects_dir.join(".tmp.ignored"), b"1234567890").unwrap();

        sqlx::query("UPDATE compiler_cache SET last_accessed_at = ? WHERE cache_key = ?")
            .bind(now_ms - 30_000)
            .bind(&k_dup1)
            .execute(&cc_cas.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = ? WHERE cache_key = ?")
            .bind(now_ms - 20_000)
            .bind(&k_dup2)
            .execute(&cc_cas.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = ? WHERE cache_key = ?")
            .bind(now_ms - 10_000)
            .bind(&k_hot)
            .execute(&cc_cas.pool)
            .await
            .unwrap();

        assert_eq!(cc_cas.compiler_cache_stats().await.unwrap(), (3, 313));
        assert_eq!(cc_cas.compiler_cache_distinct_bytes().await.unwrap(), 210);
        assert_eq!(cc_cas.cas_objects_disk_bytes().await.unwrap(), 210);

        // Cap of 210 triggers zero evictions because distinct bytes == 210 (even though SUM == 313).
        let noop_stats = cc_cas
            .gc_with_options(GcOptions {
                max_age_secs: 3600,
                min_blob_age_secs: 300,
                runs_max_age_secs: None,
                compiler_cache_max_bytes: Some(210),
                gc_max_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(noop_stats.quota_evicted_entries, 0);
        assert_eq!(noop_stats.quota_evicted_bytes, 0);
        assert_eq!(noop_stats.compiler_cache_distinct_bytes, 210);
        assert_eq!(noop_stats.cas_objects_bytes, 210);

        // Cap of 107 must evict BOTH duplicate keys sharing `shared` before distinct bytes <= 107,
        // reclaiming the blob immediately despite min_blob_age_secs = 300 while keeping `hot`.
        let ev_stats = cc_cas
            .gc_with_options(GcOptions {
                max_age_secs: 3600,
                min_blob_age_secs: 300,
                runs_max_age_secs: None,
                compiler_cache_max_bytes: Some(107),
                gc_max_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(ev_stats.quota_evicted_entries, 2);
        assert_eq!(ev_stats.quota_evicted_bytes, 103);
        assert_eq!(ev_stats.compiler_cache_distinct_bytes, 107);
        assert_eq!(ev_stats.cas_objects_bytes, 107);
        assert!(
            cc_cas
                .head_compiler_cache_entry(&k_dup1)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cc_cas
                .head_compiler_cache_entry(&k_dup2)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            cc_cas
                .head_compiler_cache_entry(&k_hot)
                .await
                .unwrap()
                .is_some()
        );
        assert!(matches!(
            cc_cas
                .get_blob(&m1.cas_hash)
                .await
                .unwrap_err()
                .downcast_ref::<CasError>(),
            Some(CasError::MissingBlob { hash }) if hash == &m1.cas_hash
        ));
        assert_eq!(cc_cas.get_blob(&mh.cas_hash).await.unwrap(), hot);

        // Pinning protects oldest entry while newer unpinned entry is evicted.
        let pin_dir = tempfile::tempdir().unwrap();
        let pin_cas = CasStore::open(pin_dir.path()).await.unwrap();
        let p_old_bytes = vec![b'p'; 80];
        let p_new_bytes = vec![b'q'; 80];
        let k_old = "d".repeat(64);
        let k_new = "e".repeat(64);
        let mo = pin_cas
            .put_compiler_cache_entry(&k_old, &p_old_bytes)
            .await
            .unwrap();
        let mn = pin_cas
            .put_compiler_cache_entry(&k_new, &p_new_bytes)
            .await
            .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = ? WHERE cache_key = ?")
            .bind(now_ms - 20_000)
            .bind(&k_old)
            .execute(&pin_cas.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = ? WHERE cache_key = ?")
            .bind(now_ms - 10_000)
            .bind(&k_new)
            .execute(&pin_cas.pool)
            .await
            .unwrap();
        // Backdate both blobs past the 5s active-run mtime grace window so only explicit pinning protects mo.
        let ten_secs_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        for hash in [&mo.cas_hash, &mn.cas_hash] {
            let p = pin_cas
                .objects_dir
                .join(Sha256Digest::parse(hash).unwrap().relative_object_path());
            std::fs::File::open(&p)
                .unwrap()
                .set_modified(ten_secs_ago)
                .unwrap();
        }
        let active = pin_cas.enter_active_run();
        {
            let mut guard = pin_cas.active_runs.lock().unwrap();
            let d = Sha256Digest::parse(&mo.cas_hash).unwrap();
            guard.pin_for_active_runs(d.hex());
        }
        let pin_stats = pin_cas
            .gc_with_options(GcOptions {
                max_age_secs: 3600,
                min_blob_age_secs: 300,
                runs_max_age_secs: None,
                compiler_cache_max_bytes: Some(80),
                gc_max_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(pin_stats.quota_evicted_entries, 1);
        assert_eq!(pin_stats.quota_evicted_bytes, 80);
        assert!(
            pin_cas
                .head_compiler_cache_entry(&k_old)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            pin_cas
                .head_compiler_cache_entry(&k_new)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(pin_cas.get_blob(&mo.cas_hash).await.unwrap(), p_old_bytes);
        assert!(matches!(
            pin_cas
                .get_blob(&mn.cas_hash)
                .await
                .unwrap_err()
                .downcast_ref::<CasError>(),
            Some(CasError::MissingBlob { hash }) if hash == &mn.cas_hash
        ));
        drop(active);

        // Combined gc_max_bytes evicts across compiler_cache and action_cache (with outputs),
        // tracks shared refcounts accurately, skips runs-rooted blobs, and converges disk <= cap.
        let disk_dir = tempfile::tempdir().unwrap();
        let disk_cas = CasStore::open(disk_dir.path()).await.unwrap();
        let run_blob = disk_cas.put_blob(&[b'r'; 60]).await.unwrap();
        let run_blob2 = disk_cas.put_blob(&[b'x'; 60]).await.unwrap();
        let ac_log = disk_cas.put_blob(&[b'l'; 50]).await.unwrap();
        let ac_out = disk_cas.put_blob(&[b'o'; 50]).await.unwrap();
        let cc_drop_key = "1".repeat(64);
        let cc_blob_key = "f".repeat(64);
        let _cc_drop_meta = disk_cas
            .put_compiler_cache_entry(&cc_drop_key, &[b'c'; 100])
            .await
            .unwrap();
        let cc_meta = disk_cas
            .put_compiler_cache_entry(&cc_blob_key, &[b'c'; 100])
            .await
            .unwrap();
        disk_cas
            .upsert_run(&StoredRun {
                run_id: "r1".into(),
                repo_id: "org/r".into(),
                base_commit: "abc".into(),
                virtual_tree_hash: "sha256:v".into(),
                state: "PASSED".into(),
                patch_to_feedback_ms: 1,
                policy_json: "{}".into(),
                steps_json: "[]".into(),
                diagnostics_json: "[]".into(),
                provenance_cas_hash: run_blob.clone(),
                provenance_bundle_cas_hash: run_blob2.clone(),
                actor_json: "{}".into(),
                actor_id: "a".into(),
                actor_kind: "HUMAN".into(),
                model_name: None,
                session_id: None,
                attempt_number: 0,
                tokens_saved: 0,
                compute_vcpu_ms: 0,
                cache_hits_exact: 0,
                cache_hits_ast: 0,
                cache_misses: 0,
                eval_verdicts_json: "[]".into(),
            })
            .await
            .unwrap();
        disk_cas
            .put_action_cache(&ActionCacheEntry {
                action_key: "ac-run-rooted".into(),
                exit_code: 0,
                raw_log_cas_hash: run_blob.clone(),
                distilled_json: None,
                duration_ms: 1,
                outputs: vec![],
            })
            .await
            .unwrap();
        disk_cas
            .put_action_cache(&ActionCacheEntry {
                action_key: "ac-shared-drop".into(),
                exit_code: 0,
                raw_log_cas_hash: ac_log.clone(),
                distilled_json: None,
                duration_ms: 1,
                outputs: vec![],
            })
            .await
            .unwrap();
        disk_cas
            .put_action_cache(&ActionCacheEntry {
                action_key: "ac-shared-keep".into(),
                exit_code: 0,
                raw_log_cas_hash: ac_log.clone(),
                distilled_json: None,
                duration_ms: 1,
                outputs: vec![],
            })
            .await
            .unwrap();
        disk_cas
            .put_action_cache(&ActionCacheEntry {
                action_key: "ac-evict".into(),
                exit_code: 0,
                raw_log_cas_hash: run_blob2.clone(),
                distilled_json: None,
                duration_ms: 1,
                outputs: vec![CachedOutputFile {
                    path: "out.bin".into(),
                    cas_hash: ac_out.clone(),
                    mode: 0o644,
                }],
            })
            .await
            .unwrap();
        sqlx::query(
            "UPDATE action_cache SET last_accessed_at = ? WHERE action_key = 'ac-run-rooted'",
        )
        .bind(now_ms - 50_000)
        .execute(&disk_cas.pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE action_cache SET last_accessed_at = ? WHERE action_key = 'ac-shared-drop'",
        )
        .bind(now_ms - 40_000)
        .execute(&disk_cas.pool)
        .await
        .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = ? WHERE cache_key = ?")
            .bind(now_ms - 35_000)
            .bind(&cc_drop_key)
            .execute(&disk_cas.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE action_cache SET last_accessed_at = ? WHERE action_key = 'ac-evict'")
            .bind(now_ms - 30_000)
            .execute(&disk_cas.pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE action_cache SET last_accessed_at = ? WHERE action_key = 'ac-shared-keep'",
        )
        .bind(now_ms - 15_000)
        .execute(&disk_cas.pool)
        .await
        .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = ? WHERE cache_key = ?")
            .bind(now_ms - 10_000)
            .bind(&cc_blob_key)
            .execute(&disk_cas.pool)
            .await
            .unwrap();

        let disk_stats = disk_cas
            .gc_with_options(GcOptions {
                max_age_secs: 3600,
                min_blob_age_secs: 300,
                runs_max_age_secs: None,
                compiler_cache_max_bytes: None,
                gc_max_bytes: Some(270),
            })
            .await
            .unwrap();
        assert_eq!(disk_stats.quota_evicted_entries, 3);
        assert_eq!(disk_stats.quota_evicted_bytes, 50);
        assert_eq!(disk_stats.cas_objects_bytes, 270);
        assert!(
            disk_cas
                .get_action_cache("ac-run-rooted")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            disk_cas
                .get_action_cache("ac-shared-drop")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            disk_cas
                .get_action_cache("ac-shared-keep")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            disk_cas
                .head_compiler_cache_entry(&cc_drop_key)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            disk_cas
                .head_compiler_cache_entry(&cc_blob_key)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            disk_cas
                .get_action_cache("ac-evict")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(disk_cas.get_blob(&ac_log).await.unwrap(), [b'l'; 50]);
        assert!(matches!(
            disk_cas
                .get_blob(&ac_out)
                .await
                .unwrap_err()
                .downcast_ref::<CasError>(),
            Some(CasError::MissingBlob { hash }) if hash == &ac_out
        ));
        assert_eq!(disk_cas.get_blob(&run_blob2).await.unwrap(), [b'x'; 60]);
        assert_eq!(
            disk_cas.get_blob(&cc_meta.cas_hash).await.unwrap(),
            [b'c'; 100]
        );

        // Under-quota gc_max_bytes does zero evictions.
        let disk_noop = disk_cas
            .gc_with_options(GcOptions {
                max_age_secs: 3600,
                min_blob_age_secs: 300,
                runs_max_age_secs: None,
                compiler_cache_max_bytes: None,
                gc_max_bytes: Some(270),
            })
            .await
            .unwrap();
        assert_eq!(disk_noop.quota_evicted_entries, 0);
        assert_eq!(disk_noop.cas_objects_bytes, 270);

        // Pinned action_cache blob skips eviction under gc_max_bytes while evicting compiler_cache.
        let active_disk = disk_cas.enter_active_run();
        let ac_hot_log = disk_cas.put_blob(&[b'h'; 40]).await.unwrap();
        disk_cas
            .put_action_cache(&ActionCacheEntry {
                action_key: "ac-pinned".into(),
                exit_code: 0,
                raw_log_cas_hash: ac_hot_log.clone(),
                distilled_json: None,
                duration_ms: 1,
                outputs: vec![],
            })
            .await
            .unwrap();
        sqlx::query("UPDATE action_cache SET last_accessed_at = ? WHERE action_key = 'ac-pinned'")
            .bind(now_ms - 60_000)
            .execute(&disk_cas.pool)
            .await
            .unwrap();
        assert!(
            disk_cas
                .get_action_cache("ac-pinned")
                .await
                .unwrap()
                .is_some()
        );
        let pin_disk_stats = disk_cas
            .gc_with_options(GcOptions {
                max_age_secs: 3600,
                min_blob_age_secs: 300,
                runs_max_age_secs: None,
                compiler_cache_max_bytes: None,
                gc_max_bytes: Some(210),
            })
            .await
            .unwrap();
        assert_eq!(pin_disk_stats.quota_evicted_entries, 2);
        assert_eq!(pin_disk_stats.quota_evicted_bytes, 150);
        // Active run safety window (5s) still shields freshly created blobs from unlink until active_disk drops.
        assert_eq!(pin_disk_stats.cas_objects_bytes, 310);
        assert!(
            disk_cas
                .head_compiler_cache_entry(&cc_blob_key)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            disk_cas
                .get_action_cache("ac-pinned")
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(disk_cas.get_blob(&ac_hot_log).await.unwrap(), [b'h'; 40]);
        drop(active_disk);

        // Single-table eviction under gc_max_bytes (non-empty compiler_cache, empty action_cache).
        let cc_only_dir = tempfile::tempdir().unwrap();
        let cc_only_cas = CasStore::open(cc_only_dir.path()).await.unwrap();
        let cc_only_key = "2".repeat(64);
        cc_only_cas
            .put_compiler_cache_entry(&cc_only_key, &[b'z'; 90])
            .await
            .unwrap();
        let cc_only_stats = cc_only_cas
            .gc_with_options(GcOptions {
                max_age_secs: 3600,
                min_blob_age_secs: 300,
                runs_max_age_secs: None,
                compiler_cache_max_bytes: None,
                gc_max_bytes: Some(10),
            })
            .await
            .unwrap();
        assert_eq!(cc_only_stats.quota_evicted_entries, 1);
        assert_eq!(cc_only_stats.quota_evicted_bytes, 90);
        assert_eq!(cc_only_stats.cas_objects_bytes, 0);

        // Direct test of delete_rowids_in_batches (multiple chunks + invalid table).
        let b_dir = tempfile::tempdir().unwrap();
        let b_cas = CasStore::open(b_dir.path()).await.unwrap();
        assert!(
            delete_rowids_in_batches(&b_cas.pool, "compiler_cache", &[], 2)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            delete_rowids_in_batches(&b_cas.pool, "invalid_table", &[], 2)
                .await
                .is_err()
        );
        assert!(
            delete_rowids_in_batches(&b_cas.pool, "invalid_table", &[(1, i64::MAX)], 2)
                .await
                .is_err()
        );
        let mut rowids = Vec::new();
        for i in 0..5u8 {
            let k = format!("{:064x}", i + 1);
            b_cas.put_compiler_cache_entry(&k, &[i]).await.unwrap();
            let row = sqlx::query(
                "SELECT rowid, last_accessed_at FROM compiler_cache WHERE cache_key = ?",
            )
            .bind(&k)
            .fetch_one(&b_cas.pool)
            .await
            .unwrap();
            rowids.push((
                row.get::<i64, _>("rowid"),
                row.get::<i64, _>("last_accessed_at"),
            ));
        }
        assert_eq!(
            delete_rowids_in_batches(&b_cas.pool, "compiler_cache", &rowids, 2)
                .await
                .unwrap()
                .len(),
            5
        );
        assert_eq!(b_cas.compiler_cache_stats().await.unwrap().0, 0);
    }

    async fn exercise_cas_backend<B: CasBackend>(backend: &B) {
        assert_eq!(backend.max_blob_bytes(), DEFAULT_MAX_BLOB_BYTES);
        let payload = b"cas-backend-polymorphic-payload";
        let hash = backend.put_blob(payload).await.unwrap();
        assert_eq!(hash, format!("sha256:{}", sha256_hex(payload)));
        assert_eq!(backend.get_blob(&hash).await.unwrap(), payload);
        let missing = format!("sha256:{}", "0".repeat(64));
        assert!(matches!(
            backend
                .get_blob(&missing)
                .await
                .unwrap_err()
                .downcast_ref::<CasError>(),
            Some(CasError::MissingBlob { hash }) if hash == &missing
        ));
    }

    async fn exercise_metadata_store<B: CasBackend, M: MetadataStore>(backend: &B, store: &M) {
        let log_hash = backend.put_blob(b"trait-log").await.unwrap();
        assert!(store.get_action_cache("missing-k").await.unwrap().is_none());
        let entry = ActionCacheEntry {
            action_key: "trait-k".into(),
            exit_code: 0,
            raw_log_cas_hash: log_hash.clone(),
            distilled_json: Some("{\"passed\":true}".into()),
            duration_ms: 17,
            outputs: vec![],
        };
        store.put_action_cache(&entry).await.unwrap();
        let loaded = store.get_action_cache("trait-k").await.unwrap().unwrap();
        assert_eq!(loaded.action_key, "trait-k");
        assert_eq!(loaded.exit_code, 0);
        assert_eq!(loaded.raw_log_cas_hash, log_hash);
        assert_eq!(loaded.distilled_json.as_deref(), Some("{\"passed\":true}"));
        assert_eq!(loaded.duration_ms, 17);

        let orphan = backend.put_blob(b"trait-orphan").await.unwrap();
        let queued = StoredRun {
            run_id: "trait-run-1".into(),
            repo_id: "acme/demo".into(),
            base_commit: "abc123".into(),
            virtual_tree_hash: "sha256:v".into(),
            state: "QUEUED".into(),
            patch_to_feedback_ms: 0,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            ..Default::default()
        };
        store.upsert_run(&queued).await.unwrap();
        assert_eq!(
            store.get_run("trait-run-1").await.unwrap().unwrap().state,
            "QUEUED"
        );
        assert!(
            store
                .mark_run_running_if_queued("trait-run-1")
                .await
                .unwrap()
        );
        assert!(
            !store
                .mark_run_running_if_queued("trait-run-1")
                .await
                .unwrap()
        );
        assert_eq!(
            store.get_run("trait-run-1").await.unwrap().unwrap().state,
            "RUNNING"
        );

        let terminal = StoredRun {
            state: "PASSED".into(),
            patch_to_feedback_ms: 55,
            ..queued
        };
        assert!(
            store
                .upsert_terminal_run_if_active(&terminal)
                .await
                .unwrap()
        );
        assert!(
            !store
                .upsert_terminal_run_if_active(&terminal)
                .await
                .unwrap()
        );
        let done = store.get_run("trait-run-1").await.unwrap().unwrap();
        assert_eq!(done.state, "PASSED");
        assert_eq!(done.patch_to_feedback_ms, 55);
        assert!(store.get_run("trait-run-missing").await.unwrap().is_none());

        let stats = store
            .gc_with_options(GcOptions {
                max_age_secs: 3600,
                min_blob_age_secs: 0,
                runs_max_age_secs: None,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(stats.removed_blobs, 1);
        assert_eq!(stats.freed_bytes, b"trait-orphan".len() as u64);
        assert_eq!(backend.get_blob(&log_hash).await.unwrap(), b"trait-log");
        assert!(matches!(
            backend
                .get_blob(&orphan)
                .await
                .unwrap_err()
                .downcast_ref::<CasError>(),
            Some(CasError::MissingBlob { hash }) if hash == &orphan
        ));
    }

    #[tokio::test]
    async fn cas_backend_and_metadata_store_traits_roundtrip() {
        let dir_backend = tempfile::tempdir().unwrap();
        let cas_backend = CasStore::open(dir_backend.path()).await.unwrap();
        exercise_cas_backend(&cas_backend).await;

        let dir_meta = tempfile::tempdir().unwrap();
        let cas_meta = CasStore::open(dir_meta.path()).await.unwrap();
        exercise_metadata_store(&cas_meta, &cas_meta).await;
    }

    #[tokio::test]
    async fn issue_452_sqlite_journal_size_limit_applied_to_all_pool_connections() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let mut conns = Vec::new();
        for _ in 0..5 {
            conns.push(cas.pool.acquire().await.unwrap());
        }
        for (idx, conn) in conns.iter_mut().enumerate() {
            let limit: i64 = sqlx::query_scalar("PRAGMA journal_size_limit;")
                .fetch_one(&mut **conn)
                .await
                .unwrap();
            assert_eq!(
                limit, 67_108_864,
                "pool connection {idx} must enforce journal_size_limit"
            );
        }
    }

    #[tokio::test]
    async fn issue_452_write_observer_reports_exact_deltas_for_blobs_and_compiler_cache() {
        let dir = tempfile::tempdir().unwrap();
        let events: Arc<Mutex<Vec<CasWriteDelta>>> = Arc::new(Mutex::new(Vec::new()));
        let events_obs = Arc::clone(&events);
        let cas = CasStore::open(dir.path())
            .await
            .unwrap()
            .with_write_observer(Arc::new(move |delta| {
                events_obs.lock().unwrap().push(delta);
            }));

        let drain = || -> Vec<CasWriteDelta> { std::mem::take(&mut *events.lock().unwrap()) };

        // Direct notify_write boundary checks (kills || / != mutants).
        cas.notify_write(CasWriteDelta {
            total_cas_bytes: 0,
            compiler_cache_bytes: 0,
        });
        assert!(drain().is_empty());
        cas.notify_write(CasWriteDelta {
            total_cas_bytes: 7,
            compiler_cache_bytes: 0,
        });
        assert_eq!(
            drain(),
            vec![CasWriteDelta {
                total_cas_bytes: 7,
                compiler_cache_bytes: 0
            }]
        );
        cas.notify_write(CasWriteDelta {
            total_cas_bytes: 0,
            compiler_cache_bytes: 9,
        });
        assert_eq!(
            drain(),
            vec![CasWriteDelta {
                total_cas_bytes: 0,
                compiler_cache_bytes: 9
            }]
        );

        // put_blob reports written bytes only on create or heal.
        let blob_hash = cas.put_blob(b"hello-world").await.unwrap();
        assert_eq!(
            drain(),
            vec![CasWriteDelta {
                total_cas_bytes: 11,
                compiler_cache_bytes: 0
            }]
        );
        assert_eq!(cas.put_blob(b"hello-world").await.unwrap(), blob_hash);
        assert!(drain().is_empty());

        // Corrupted/truncated blob triggers heal write delta.
        let blob_path = cas.objects_dir.join(
            Sha256Digest::parse(&blob_hash)
                .unwrap()
                .relative_object_path(),
        );
        std::fs::write(&blob_path, b"bad").unwrap();
        assert_eq!(cas.put_blob(b"hello-world").await.unwrap(), blob_hash);
        assert_eq!(
            drain(),
            vec![CasWriteDelta {
                total_cas_bytes: 11,
                compiler_cache_bytes: 0
            }]
        );

        // Overwrite compiler_cache: new blob emits (sz, sz); duplicate hash emits nothing.
        cas.put_compiler_cache_entry("k/1", b"cc-data-12")
            .await
            .unwrap();
        assert_eq!(
            drain(),
            vec![CasWriteDelta {
                total_cas_bytes: 10,
                compiler_cache_bytes: 10
            }]
        );
        cas.put_compiler_cache_entry("k/2", b"cc-data-12")
            .await
            .unwrap();
        assert!(drain().is_empty());
        cas.put_compiler_cache_entry("k/1", b"cc-data-12")
            .await
            .unwrap();
        assert!(drain().is_empty());

        // Overwrite with brand-new blob notifies strictly after DB commit (not in after_put_blob).
        let events_hook = Arc::clone(&events);
        cas.put_compiler_cache_entry_with_hooks(
            "k/1",
            b"cc-new-12345",
            true,
            async move {
                assert!(
                    events_hook.lock().unwrap().is_empty(),
                    "observer must not fire before DB commit on overwrite"
                );
            },
            std::future::ready(()),
        )
        .await
        .unwrap();
        assert_eq!(
            drain(),
            vec![CasWriteDelta {
                total_cas_bytes: 12,
                compiler_cache_bytes: 12
            }]
        );

        // if_absent: new key + new blob emits (sz, sz) after commit.
        let events_hook2 = Arc::clone(&events);
        let k3_meta = cas
            .put_compiler_cache_entry_with_hooks(
                "k/3",
                b"absent-123456",
                false,
                async move {
                    assert!(
                        events_hook2.lock().unwrap().is_empty(),
                        "observer must not fire before DB commit on if_absent insert"
                    );
                },
                std::future::ready(()),
            )
            .await
            .unwrap();
        assert_eq!(
            drain(),
            vec![CasWriteDelta {
                total_cas_bytes: 13,
                compiler_cache_bytes: 13
            }]
        );

        // if_absent: existing valid key + new blob emits (blob_len, 0).
        cas.put_compiler_cache_entry_if_absent("k/3", b"other-new-payload!")
            .await
            .unwrap();
        assert_eq!(
            drain(),
            vec![CasWriteDelta {
                total_cas_bytes: 18,
                compiler_cache_bytes: 0
            }]
        );

        // if_absent: existing valid key + already-stored blob emits nothing.
        cas.put_compiler_cache_entry_if_absent("k/3", b"cc-new-12345")
            .await
            .unwrap();
        assert!(drain().is_empty());

        // if_absent: new key + already-indexed blob emits nothing.
        cas.put_compiler_cache_entry_if_absent("k/4", b"cc-new-12345")
            .await
            .unwrap();
        assert!(drain().is_empty());

        // if_absent: healing a missing blob with a brand-new blob emits (sz, sz).
        let k3_path = cas.objects_dir.join(
            Sha256Digest::parse(&k3_meta.cas_hash)
                .unwrap()
                .relative_object_path(),
        );
        std::fs::remove_file(&k3_path).unwrap();
        let healed_meta = cas
            .put_compiler_cache_entry_if_absent("k/3", b"healed-blob-999")
            .await
            .unwrap();
        assert_eq!(
            drain(),
            vec![CasWriteDelta {
                total_cas_bytes: 15,
                compiler_cache_bytes: 15
            }]
        );

        // if_absent: healing a missing blob with an already-indexed blob emits (0, 0) -> nothing.
        let healed_path = cas.objects_dir.join(
            Sha256Digest::parse(&healed_meta.cas_hash)
                .unwrap()
                .relative_object_path(),
        );
        std::fs::remove_file(&healed_path).unwrap();
        cas.put_compiler_cache_entry_if_absent("k/3", b"cc-new-12345")
            .await
            .unwrap();
        assert!(drain().is_empty());
    }

    #[tokio::test]
    async fn issue_452_put_compiler_cache_if_absent_races_and_corrupt_hash_heal() {
        let dir = tempfile::tempdir().unwrap();
        let events: Arc<Mutex<Vec<CasWriteDelta>>> = Arc::new(Mutex::new(Vec::new()));
        let events_obs = Arc::clone(&events);
        let cas = CasStore::open(dir.path())
            .await
            .unwrap()
            .with_write_observer(Arc::new(move |delta| {
                events_obs.lock().unwrap().push(delta);
            }));
        let drain = || -> Vec<CasWriteDelta> { std::mem::take(&mut *events.lock().unwrap()) };

        // Race 1: row disappears between Phase 1 and Phase 2 -> Phase 2 re-inserts it.
        let key_del = "race/deleted";
        let orig = cas
            .put_compiler_cache_entry_if_absent(key_del, b"orig-del")
            .await
            .unwrap();
        drain();
        let orig_path = cas.objects_dir.join(
            Sha256Digest::parse(&orig.cas_hash)
                .unwrap()
                .relative_object_path(),
        );
        std::fs::remove_file(&orig_path).unwrap();

        let cas_del = cas.clone();
        let events_p2 = Arc::clone(&events);
        let reinserted = cas
            .put_compiler_cache_entry_with_hooks(
                key_del,
                b"healed-after-delete",
                false,
                std::future::ready(()),
                async move {
                    assert!(
                        events_p2.lock().unwrap().is_empty(),
                        "observer must not fire before Phase 2 commit"
                    );
                    sqlx::query("DELETE FROM compiler_cache WHERE cache_key = ?")
                        .bind(key_del)
                        .execute(&cas_del.pool)
                        .await
                        .unwrap();
                },
            )
            .await
            .unwrap();
        let (fetched, body) = cas
            .get_compiler_cache_entry(key_del)
            .await
            .unwrap()
            .expect("re-inserted row must exist in DB");
        assert_eq!(fetched.cas_hash, reinserted.cas_hash);
        assert_eq!(body, b"healed-after-delete");
        assert_eq!(
            drain(),
            vec![CasWriteDelta {
                total_cas_bytes: b"healed-after-delete".len() as u64,
                compiler_cache_bytes: b"healed-after-delete".len() as u64,
            }]
        );

        // Race 2: row concurrently overwritten by winner between Phase 1 and Phase 2 -> winner kept.
        let key_win = "race/winner";
        let orig_win = cas
            .put_compiler_cache_entry_if_absent(key_win, b"orig-win")
            .await
            .unwrap();
        drain();
        let orig_win_path = cas.objects_dir.join(
            Sha256Digest::parse(&orig_win.cas_hash)
                .unwrap()
                .relative_object_path(),
        );
        std::fs::remove_file(&orig_win_path).unwrap();

        let cas_win = cas.clone();
        let winner_hash_cell = Arc::new(Mutex::new(String::new()));
        let winner_hash_hook = Arc::clone(&winner_hash_cell);
        let loser_res = cas
            .put_compiler_cache_entry_with_hooks(
                key_win,
                b"loser-payload-1",
                false,
                std::future::ready(()),
                async move {
                    let winner = cas_win
                        .put_compiler_cache_entry(key_win, b"winner-payload-22")
                        .await
                        .unwrap();
                    *winner_hash_hook.lock().unwrap() = winner.cas_hash;
                },
            )
            .await
            .unwrap();
        let winner_hash = winner_hash_cell.lock().unwrap().clone();
        assert_eq!(loser_res.cas_hash, winner_hash);
        let (fetched_win, body_win) = cas
            .get_compiler_cache_entry(key_win)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched_win.cas_hash, winner_hash);
        assert_eq!(body_win, b"winner-payload-22");
        let deltas = drain();
        assert_eq!(
            deltas,
            vec![
                CasWriteDelta {
                    total_cas_bytes: b"winner-payload-22".len() as u64,
                    compiler_cache_bytes: b"winner-payload-22".len() as u64,
                },
                CasWriteDelta {
                    total_cas_bytes: b"loser-payload-1".len() as u64,
                    compiler_cache_bytes: 0,
                },
            ]
        );

        // Corrupt/unparseable cas_hash in DB heals cleanly to new blob.
        let key_corrupt = "race/corrupt-hash";
        sqlx::query(
            "INSERT INTO compiler_cache (cache_key, cas_hash, size_bytes, created_at, last_accessed_at) VALUES (?, 'not-a-sha256', 5, 1, 1)",
        )
        .bind(key_corrupt)
        .execute(&cas.pool)
        .await
        .unwrap();
        let healed_corrupt = cas
            .put_compiler_cache_entry_if_absent(key_corrupt, b"valid-healed")
            .await
            .unwrap();
        assert_eq!(healed_corrupt.size_bytes, b"valid-healed".len() as u64);
        assert!(Sha256Digest::parse(&healed_corrupt.cas_hash).is_ok());
        let (_, body_corrupt) = cas
            .get_compiler_cache_entry(key_corrupt)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body_corrupt, b"valid-healed");
        assert_eq!(
            drain(),
            vec![CasWriteDelta {
                total_cas_bytes: b"valid-healed".len() as u64,
                compiler_cache_bytes: b"valid-healed".len() as u64,
            }]
        );
    }

    #[tokio::test]
    async fn issue_452_eviction_snapshot_consistency_and_conditional_rowid_deletes() {
        // 1. Direct conditional rowid delete tests for both compiler_cache and action_cache.
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        assert!(
            delete_rowids_in_batches(&cas.pool, "compiler_cache", &[], 2)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            delete_rowids_in_batches(&cas.pool, "action_cache", &[], 2)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            delete_rowids_in_batches(&cas.pool, "unknown", &[], 2)
                .await
                .is_err()
        );

        let cc_meta = cas
            .put_compiler_cache_entry("cond/cc", b"cc-val")
            .await
            .unwrap();
        let cc_rid: i64 =
            sqlx::query_scalar("SELECT rowid FROM compiler_cache WHERE cache_key = 'cond/cc'")
                .fetch_one(&cas.pool)
                .await
                .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = 200 WHERE rowid = ?")
            .bind(cc_rid)
            .execute(&cas.pool)
            .await
            .unwrap();
        // Older expected_ts does not delete hot row.
        assert!(
            delete_rowids_in_batches(&cas.pool, "compiler_cache", &[(cc_rid, 199)], 2)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            cas.head_compiler_cache_entry("cond/cc")
                .await
                .unwrap()
                .is_some()
        );
        // Matching expected_ts deletes row.
        let del_cc = delete_rowids_in_batches(&cas.pool, "compiler_cache", &[(cc_rid, 200)], 2)
            .await
            .unwrap();
        assert_eq!(del_cc, HashSet::from([cc_rid]));
        assert!(
            cas.head_compiler_cache_entry("cond/cc")
                .await
                .unwrap()
                .is_none()
        );

        cas.put_action_cache(&ActionCacheEntry {
            action_key: "cond/ac".into(),
            exit_code: 0,
            raw_log_cas_hash: cc_meta.cas_hash.clone(),
            distilled_json: None,
            duration_ms: 1,
            outputs: vec![],
        })
        .await
        .unwrap();
        let ac_rid: i64 =
            sqlx::query_scalar("SELECT rowid FROM action_cache WHERE action_key = 'cond/ac'")
                .fetch_one(&cas.pool)
                .await
                .unwrap();
        sqlx::query("UPDATE action_cache SET last_accessed_at = 300 WHERE rowid = ?")
            .bind(ac_rid)
            .execute(&cas.pool)
            .await
            .unwrap();
        // Older expected_ts does not delete hot row.
        assert!(
            delete_rowids_in_batches(&cas.pool, "action_cache", &[(ac_rid, 299)], 2)
                .await
                .unwrap()
                .is_empty()
        );
        let ac_still_present: Option<i64> =
            sqlx::query_scalar("SELECT rowid FROM action_cache WHERE action_key = 'cond/ac'")
                .fetch_optional(&cas.pool)
                .await
                .unwrap();
        assert_eq!(ac_still_present, Some(ac_rid));
        // Matching expected_ts deletes untouched row (using batch_size = 0 guards .max(1)).
        let del_ac = delete_rowids_in_batches(&cas.pool, "action_cache", &[(ac_rid, 300)], 0)
            .await
            .unwrap();
        assert_eq!(del_ac, HashSet::from([ac_rid]));
        assert!(cas.get_action_cache("cond/ac").await.unwrap().is_none());

        // Calling get_action_cache refreshes stale last_accessed_at and protects the row from stale expected_ts.
        cas.put_action_cache(&ActionCacheEntry {
            action_key: "cond/ac-hot".into(),
            exit_code: 0,
            raw_log_cas_hash: cc_meta.cas_hash.clone(),
            distilled_json: None,
            duration_ms: 1,
            outputs: vec![],
        })
        .await
        .unwrap();
        let ac_hot_rid: i64 =
            sqlx::query_scalar("SELECT rowid FROM action_cache WHERE action_key = 'cond/ac-hot'")
                .fetch_one(&cas.pool)
                .await
                .unwrap();
        sqlx::query("UPDATE action_cache SET last_accessed_at = 300 WHERE rowid = ?")
            .bind(ac_hot_rid)
            .execute(&cas.pool)
            .await
            .unwrap();
        assert!(cas.get_action_cache("cond/ac-hot").await.unwrap().is_some());
        assert!(
            delete_rowids_in_batches(&cas.pool, "action_cache", &[(ac_hot_rid, 300)], 2)
                .await
                .unwrap()
                .is_empty()
        );

        // Legacy action_cache row with last_accessed_at = 0 uses created_at and deletes cleanly.
        cas.put_action_cache(&ActionCacheEntry {
            action_key: "cond/ac-zero".into(),
            exit_code: 0,
            raw_log_cas_hash: cc_meta.cas_hash.clone(),
            distilled_json: None,
            duration_ms: 1,
            outputs: vec![],
        })
        .await
        .unwrap();
        let ac_zero_rid: i64 =
            sqlx::query_scalar("SELECT rowid FROM action_cache WHERE action_key = 'cond/ac-zero'")
                .fetch_one(&cas.pool)
                .await
                .unwrap();
        sqlx::query(
            "UPDATE action_cache SET last_accessed_at = 0, created_at = 123 WHERE rowid = ?",
        )
        .bind(ac_zero_rid)
        .execute(&cas.pool)
        .await
        .unwrap();
        let del_zero =
            delete_rowids_in_batches(&cas.pool, "action_cache", &[(ac_zero_rid, 123)], 2)
                .await
                .unwrap();
        assert_eq!(del_zero, HashSet::from([ac_zero_rid]));

        // 2. evict_compiler_cache_to_quota_with_hooks: snapshot isolation across after_agg.
        let snap_dir = tempfile::tempdir().unwrap();
        let snap_cas = CasStore::open(snap_dir.path()).await.unwrap();
        snap_cas
            .put_compiler_cache_entry("snap/k1", &[b'a'; 100])
            .await
            .unwrap();
        snap_cas
            .put_compiler_cache_entry("snap/k2", &[b'b'; 100])
            .await
            .unwrap();
        sqlx::query(
            "UPDATE compiler_cache SET last_accessed_at = 1000 WHERE cache_key = 'snap/k1'",
        )
        .execute(&snap_cas.pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE compiler_cache SET last_accessed_at = 2000 WHERE cache_key = 'snap/k2'",
        )
        .execute(&snap_cas.pool)
        .await
        .unwrap();
        let snap_cas_hook = snap_cas.clone();
        let (cnt, evicted_bytes, evicted_hashes) = snap_cas
            .evict_compiler_cache_to_quota_with_hooks(
                100,
                &HashSet::new(),
                10,
                async move {
                    // Insert an even older key after GROUP BY; snapshot isolation must hide it.
                    snap_cas_hook
                        .put_compiler_cache_entry("snap/k3-new-older", &[b'c'; 50])
                        .await
                        .unwrap();
                    sqlx::query(
                        "UPDATE compiler_cache SET last_accessed_at = 500 WHERE cache_key = 'snap/k3-new-older'",
                    )
                    .execute(&snap_cas_hook.pool)
                    .await
                    .unwrap();
                },
                std::future::ready(()),
            )
            .await
            .unwrap();
        assert_eq!(cnt, 1);
        assert_eq!(evicted_bytes, 100);
        assert_eq!(evicted_hashes.len(), 1);
        assert!(
            snap_cas
                .head_compiler_cache_entry("snap/k1")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            snap_cas
                .head_compiler_cache_entry("snap/k2")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            snap_cas
                .head_compiler_cache_entry("snap/k3-new-older")
                .await
                .unwrap()
                .is_some()
        );

        // 3. evict_compiler_cache_to_quota_with_hooks: concurrent touch preserves shared blob refcount.
        let rc_dir = tempfile::tempdir().unwrap();
        let rc_cas = CasStore::open(rc_dir.path()).await.unwrap();
        let shared = [b's'; 100];
        let _ms1 = rc_cas
            .put_compiler_cache_entry("rc/s1", &shared)
            .await
            .unwrap();
        let _ms2 = rc_cas
            .put_compiler_cache_entry("rc/s2", &shared)
            .await
            .unwrap();
        rc_cas
            .put_compiler_cache_entry("rc/hot", &[b'h'; 50])
            .await
            .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = 100 WHERE cache_key = 'rc/s1'")
            .execute(&rc_cas.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = 200 WHERE cache_key = 'rc/s2'")
            .execute(&rc_cas.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = 300 WHERE cache_key = 'rc/hot'")
            .execute(&rc_cas.pool)
            .await
            .unwrap();
        let rc_cas_hook = rc_cas.clone();
        let (rc_cnt, rc_bytes, rc_hashes) = rc_cas
            .evict_compiler_cache_to_quota_with_hooks(
                50,
                &HashSet::new(),
                10,
                std::future::ready(()),
                async move {
                    sqlx::query(
                        "UPDATE compiler_cache SET last_accessed_at = 5000 WHERE cache_key = 'rc/s2'",
                    )
                    .execute(&rc_cas_hook.pool)
                    .await
                    .unwrap();
                },
            )
            .await
            .unwrap();
        assert_eq!(rc_cnt, 1);
        assert_eq!(rc_bytes, 0);
        assert!(rc_hashes.is_empty());
        assert!(
            rc_cas
                .head_compiler_cache_entry("rc/s1")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            rc_cas
                .head_compiler_cache_entry("rc/s2")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            rc_cas
                .head_compiler_cache_entry("rc/hot")
                .await
                .unwrap()
                .is_some()
        );

        // 4. evict_all_caches_to_disk_quota_with_hook: concurrent touch yields None or recomputed bytes.
        let disk_dir = tempfile::tempdir().unwrap();
        let disk_cas = CasStore::open(disk_dir.path()).await.unwrap();
        let shared_blob = disk_cas.put_blob(&[b'd'; 100]).await.unwrap();
        let shared_digest = decode_sha256_bytes(&shared_blob).unwrap();
        let mut blob_sizes = HashMap::new();
        blob_sizes.insert(shared_digest, 100u64);
        disk_cas
            .put_compiler_cache_entry("d/cc1", &[b'd'; 100])
            .await
            .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = 100 WHERE cache_key = 'd/cc1'")
            .execute(&disk_cas.pool)
            .await
            .unwrap();

        // All planned candidates touched -> returns Ok(None).
        let disk_cas_hook1 = disk_cas.clone();
        let res_none = disk_cas
            .evict_all_caches_to_disk_quota_with_hook(
                10,
                100,
                &blob_sizes,
                &HashSet::new(),
                10,
                async move {
                    sqlx::query(
                        "UPDATE compiler_cache SET last_accessed_at = 999 WHERE cache_key = 'd/cc1'",
                    )
                    .execute(&disk_cas_hook1.pool)
                    .await
                    .unwrap();
                },
            )
            .await
            .unwrap();
        assert!(res_none.is_none());
        assert!(
            disk_cas
                .head_compiler_cache_entry("d/cc1")
                .await
                .unwrap()
                .is_some()
        );

        // Shared across compiler_cache and action_cache: touch action_cache row -> cc deleted, 0 bytes evicted.
        disk_cas
            .put_action_cache(&ActionCacheEntry {
                action_key: "d/ac1".into(),
                exit_code: 0,
                raw_log_cas_hash: shared_blob.clone(),
                distilled_json: None,
                duration_ms: 1,
                outputs: vec![],
            })
            .await
            .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = 100 WHERE cache_key = 'd/cc1'")
            .execute(&disk_cas.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE action_cache SET last_accessed_at = 200 WHERE action_key = 'd/ac1'")
            .execute(&disk_cas.pool)
            .await
            .unwrap();
        let disk_cas_hook2 = disk_cas.clone();
        let (d_cnt, d_bytes, d_hashes) = disk_cas
            .evict_all_caches_to_disk_quota_with_hook(
                10,
                100,
                &blob_sizes,
                &HashSet::new(),
                10,
                async move {
                    sqlx::query(
                        "UPDATE action_cache SET last_accessed_at = 999 WHERE action_key = 'd/ac1'",
                    )
                    .execute(&disk_cas_hook2.pool)
                    .await
                    .unwrap();
                },
            )
            .await
            .unwrap()
            .expect("d/cc1 must still be deleted");
        assert_eq!(d_cnt, 1);
        assert_eq!(d_bytes, 0);
        assert!(d_hashes.is_empty());
        assert!(
            disk_cas
                .head_compiler_cache_entry("d/cc1")
                .await
                .unwrap()
                .is_none()
        );
        assert!(disk_cas.get_action_cache("d/ac1").await.unwrap().is_some());

        // Deleting remaining action_cache row alone evicts the shared blob's 100 bytes.
        let (ac_cnt, ac_bytes, ac_hashes) = disk_cas
            .evict_all_caches_to_disk_quota_with_hook(
                10,
                100,
                &blob_sizes,
                &HashSet::new(),
                10,
                std::future::ready(()),
            )
            .await
            .unwrap()
            .expect("d/ac1 must be deleted");
        assert_eq!(ac_cnt, 1);
        assert_eq!(ac_bytes, 100);
        assert_eq!(ac_hashes, HashSet::from([shared_digest]));

        // Stopping condition decrements remaining_bytes for unprotected blobs only (kills ! mutant).
        let stop_dir = tempfile::tempdir().unwrap();
        let stop_cas = CasStore::open(stop_dir.path()).await.unwrap();
        let stop_m1 = stop_cas
            .put_compiler_cache_entry("stop/k1", &[b'1'; 100])
            .await
            .unwrap();
        let stop_m2 = stop_cas
            .put_compiler_cache_entry("stop/k2", &[b'2'; 100])
            .await
            .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = 100 WHERE cache_key = 'stop/k1'")
            .execute(&stop_cas.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE compiler_cache SET last_accessed_at = 200 WHERE cache_key = 'stop/k2'")
            .execute(&stop_cas.pool)
            .await
            .unwrap();
        let stop_d1 = decode_sha256_bytes(&stop_m1.cas_hash).unwrap();
        let stop_d2 = decode_sha256_bytes(&stop_m2.cas_hash).unwrap();
        let stop_sizes = HashMap::from([(stop_d1, 100u64), (stop_d2, 100u64)]);
        let (stop_cnt, stop_bytes, stop_hashes) = stop_cas
            .evict_all_caches_to_disk_quota_with_hook(
                100,
                200,
                &stop_sizes,
                &HashSet::new(),
                10,
                std::future::ready(()),
            )
            .await
            .unwrap()
            .expect("stop/k1 must be evicted");
        assert_eq!(stop_cnt, 1);
        assert_eq!(stop_bytes, 100);
        assert_eq!(stop_hashes, HashSet::from([stop_d1]));
        assert!(
            stop_cas
                .head_compiler_cache_entry("stop/k1")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            stop_cas
                .head_compiler_cache_entry("stop/k2")
                .await
                .unwrap()
                .is_some()
        );
    }
}
