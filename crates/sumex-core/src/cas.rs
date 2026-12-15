use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
};
use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::fs;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcStats {
    pub removed_cache_entries: u64,
    pub removed_blobs: u64,
    pub freed_bytes: u64,
}

#[derive(Default)]
struct ActiveRunsState {
    next_token: u64,
    runs: HashMap<u64, u64>,
    pinned_hexes: HashSet<String>,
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
        guard.runs.remove(&self.token);
        if guard.runs.is_empty() {
            guard.pinned_hexes.clear();
        }
    }
}

#[derive(Clone)]
pub struct CasStore {
    objects_dir: PathBuf,
    pool: SqlitePool,
    active_runs: Arc<Mutex<ActiveRunsState>>,
}

impl CasStore {
    pub async fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let data_dir = data_dir.as_ref();
        let objects_dir = data_dir.join("cas").join("objects");
        fs::create_dir_all(&objects_dir).await?;

        let db_path = data_dir.join("sumex.db");
        let opts = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal);
        let pool = SqlitePool::connect_with(opts).await?;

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
                created_at INTEGER NOT NULL
            );
            "#,
        )
        .execute(&pool)
        .await?;

        ensure_action_cache_outputs_column(&pool).await?;
        ensure_runs_provenance_column(&pool).await?;

        Ok(Self {
            objects_dir,
            pool,
            active_runs: Arc::new(Mutex::new(ActiveRunsState::default())),
        })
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
        guard.runs.insert(token, now_ms);
        ActiveRunGuard {
            token,
            state: Arc::clone(&self.active_runs),
        }
    }

    /// Stores arbitrary bytes in content-addressable storage atomically and returns `sha256:<hex>`.
    pub async fn put_blob(&self, bytes: &[u8]) -> Result<String> {
        let digest = sha256_hex(bytes);
        {
            let mut guard = self
                .active_runs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !guard.runs.is_empty() {
                guard.pinned_hexes.insert(digest.clone());
            }
        }

        let subdir = self.objects_dir.join(&digest[..2]);
        let path = subdir.join(&digest);
        let tmp_prefix = format!(".{digest}.tmp.");
        let payload = bytes.to_vec();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let needs_write = match std::fs::metadata(&path) {
                Ok(meta) => !meta.is_file() || meta.len() != payload.len() as u64,
                Err(_) => true,
            };
            if needs_write {
                std::fs::create_dir_all(&subdir)?;
                let mut tmp = tempfile::Builder::new()
                    .prefix(&tmp_prefix)
                    .tempfile_in(&subdir)?;
                tmp.as_file_mut().write_all(&payload)?;
                tmp.as_file_mut().sync_all()?;
                tmp.persist(&path).map_err(|e| e.error)?;
            }
            Ok(())
        })
        .await??;

        Ok(format!("sha256:{digest}"))
    }

    pub async fn get_blob(&self, hash: &str) -> Result<Vec<u8>> {
        let hex = validate_sha256_hex(hash)?;
        let path = self.objects_dir.join(&hex[..2]).join(&hex);
        let bytes = fs::read(&path)
            .await
            .with_context(|| format!("missing CAS blob {hash}"))?;
        let actual = sha256_hex(&bytes);
        if actual != hex {
            anyhow::bail!("corrupted CAS blob {hash}: digest mismatch (actual sha256:{actual})");
        }
        Ok(bytes)
    }

    pub async fn get_action_cache(&self, action_key: &str) -> Result<Option<ActionCacheEntry>> {
        let row = sqlx::query(
            "SELECT action_key, exit_code, raw_log_cas_hash, distilled_json, duration_ms, outputs_json FROM action_cache WHERE action_key = ?",
        )
        .bind(action_key)
        .fetch_optional(&self.pool)
        .await?;

        row.map(|r| {
            let outputs_raw: Option<String> = r.get("outputs_json");
            let outputs = outputs_raw
                .as_deref()
                .map(decode_cached_outputs)
                .transpose()?
                .unwrap_or_default();
            Ok(ActionCacheEntry {
                action_key: r.get("action_key"),
                exit_code: r.get("exit_code"),
                raw_log_cas_hash: r.get("raw_log_cas_hash"),
                distilled_json: r.get("distilled_json"),
                duration_ms: r.get::<i64, _>("duration_ms") as u64,
                outputs,
            })
        })
        .transpose()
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
            INSERT OR REPLACE INTO action_cache
                (action_key, exit_code, raw_log_cas_hash, distilled_json, duration_ms, outputs_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(&entry.action_key)
        .bind(entry.exit_code)
        .bind(&entry.raw_log_cas_hash)
        .bind(&entry.distilled_json)
        .bind(entry.duration_ms as i64)
        .bind(&outputs_raw)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn upsert_run(&self, run: &StoredRun) -> Result<()> {
        let now = unix_now_ms() as i64;
        sqlx::query(
            r#"
            INSERT OR REPLACE INTO runs
                (run_id, repo_id, base_commit, virtual_tree_hash, state, patch_to_feedback_ms, policy_json, steps_json, diagnostics_json, provenance_cas_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_run(&self, run_id: &str) -> Result<Option<StoredRun>> {
        let row = sqlx::query(
            "SELECT run_id, repo_id, base_commit, virtual_tree_hash, state, patch_to_feedback_ms, policy_json, steps_json, diagnostics_json, provenance_cas_hash FROM runs WHERE run_id = ?",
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
        }))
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
        let now_ms = unix_now_ms();
        let max_age_ms = max_age_secs.saturating_mul(1000);
        let cutoff_ms = i64::try_from(now_ms.saturating_sub(max_age_ms)).unwrap_or(i64::MAX);
        let res = sqlx::query("DELETE FROM action_cache WHERE created_at < ?")
            .bind(cutoff_ms)
            .execute(&self.pool)
            .await?;
        let removed_cache_entries = res.rows_affected();

        let live_rows = sqlx::query("SELECT raw_log_cas_hash, outputs_json FROM action_cache")
            .fetch_all(&self.pool)
            .await?;
        let mut live_hashes: HashSet<String> = HashSet::new();
        for r in live_rows {
            let h: String = r.get("raw_log_cas_hash");
            if let Ok(hex) = validate_sha256_hex(&h) {
                live_hashes.insert(hex);
            }
            let outputs_json: Option<String> = r.get("outputs_json");
            if let Some(oj) = outputs_json {
                extract_sha256_digests(&oj, &mut live_hashes);
            }
        }

        // Also keep any blob referenced by runs (steps_json and SLSA provenance_cas_hash)
        let run_rows = sqlx::query("SELECT steps_json, provenance_cas_hash FROM runs")
            .fetch_all(&self.pool)
            .await?;
        for r in run_rows {
            let s: String = r.get("steps_json");
            extract_sha256_digests(&s, &mut live_hashes);
            let prov: String = r.get("provenance_cas_hash");
            if let Ok(hex) = validate_sha256_hex(&prov) {
                live_hashes.insert(hex);
            }
        }

        let protect_after_ms: Option<u64> = {
            let guard = self
                .active_runs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            live_hashes.extend(guard.pinned_hexes.iter().cloned());
            let active_cutoff = guard
                .runs
                .values()
                .min()
                .map(|min_start| min_start.saturating_sub(5_000));
            let explicit_grace = if min_blob_age_secs > 0 {
                Some(now_ms.saturating_sub(min_blob_age_secs.saturating_mul(1000)))
            } else {
                None
            };
            match (active_cutoff, explicit_grace) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            }
        };

        let objects_dir = self.objects_dir.clone();
        let (removed_blobs, freed_bytes) =
            tokio::task::spawn_blocking(move || -> Result<(u64, u64)> {
                let mut removed = 0u64;
                let mut freed = 0u64;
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
                    let key = name.to_ascii_lowercase();
                    if live_hashes.contains(&key) {
                        continue;
                    }
                    let Ok(meta) = entry.metadata() else {
                        continue;
                    };
                    if let Some(cutoff) = protect_after_ms
                        && let Ok(mtime) = meta.modified()
                    {
                        let mtime_ms = mtime
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0);
                        if mtime_ms >= cutoff {
                            continue;
                        }
                    }
                    if std::fs::remove_file(entry.path()).is_ok() {
                        removed += 1;
                        freed += meta.len();
                    }
                }
                Ok((removed, freed))
            })
            .await??;

        Ok(GcStats {
            removed_cache_entries,
            removed_blobs,
            freed_bytes,
        })
    }
}

async fn ensure_action_cache_outputs_column(pool: &SqlitePool) -> Result<()> {
    let cols = sqlx::query("PRAGMA table_info(action_cache);")
        .fetch_all(pool)
        .await?;
    if !cols
        .iter()
        .any(|row| row.get::<String, _>("name") == "outputs_json")
    {
        sqlx::query("ALTER TABLE action_cache ADD COLUMN outputs_json TEXT;")
            .execute(pool)
            .await?;
    }
    Ok(())
}

async fn ensure_runs_provenance_column(pool: &SqlitePool) -> Result<()> {
    let cols = sqlx::query("PRAGMA table_info(runs);")
        .fetch_all(pool)
        .await?;
    if !cols
        .iter()
        .any(|row| row.get::<String, _>("name") == "provenance_cas_hash")
    {
        sqlx::query("ALTER TABLE runs ADD COLUMN provenance_cas_hash TEXT NOT NULL DEFAULT '';")
            .execute(pool)
            .await?;
    }
    Ok(())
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

fn extract_sha256_digests(text: &str, out: &mut HashSet<String>) {
    for token in text.split("sha256:").skip(1) {
        if let Some(prefix64) = token.as_bytes().get(..64)
            && prefix64.iter().all(|b| b.is_ascii_hexdigit())
        {
            let hex_str: String = prefix64
                .iter()
                .map(|b| char::from(b.to_ascii_lowercase()))
                .collect();
            out.insert(hex_str);
        }
    }
}

/// Validates a SHA-256 hex digest (with optional `sha256:` prefix) and returns lowercase 64-char hex.
pub fn validate_sha256_hex(hash: &str) -> Result<String> {
    let raw = hash.strip_prefix("sha256:").unwrap_or(hash);
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        anyhow::bail!("invalid sha256 digest '{hash}'");
    }
    Ok(raw.to_ascii_lowercase())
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
        assert!(cas.get_blob(&live_hash).await.is_ok());
        assert!(cas.get_blob(&run_blob_hash).await.is_ok());
        assert!(cas.get_blob(&orphan_hash_1).await.is_err());
        assert!(cas.get_blob(&orphan_hash_2).await.is_err());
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
            .join(&hex[..2])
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
        let blob_dir = cas.objects_dir.join(&digest[..2]);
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
            let p = cas.objects_dir.join(&hx[..2]).join(hx);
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
        let pre_path = cas.objects_dir.join(&pre_hex[..2]).join(&pre_hex);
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
            .join(&in_flight_hex[..2])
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
        let shard_dir = cas.objects_dir.join(&hex[..2]);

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
}
