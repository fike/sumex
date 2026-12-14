use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool, sqlite::SqliteConnectOptions};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use tokio::fs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionCacheEntry {
    pub action_key: String,
    pub exit_code: i32,
    pub raw_log_cas_hash: String,
    pub distilled_json: Option<String>,
    pub duration_ms: u64,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcStats {
    pub removed_cache_entries: u64,
    pub removed_blobs: u64,
    pub freed_bytes: u64,
}

#[derive(Clone)]
pub struct CasStore {
    objects_dir: PathBuf,
    pool: SqlitePool,
}

impl CasStore {
    pub async fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let data_dir = data_dir.as_ref();
        let objects_dir = data_dir.join("cas").join("objects");
        fs::create_dir_all(&objects_dir).await?;

        let db_path = data_dir.join("sumex.db");
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", db_path.display()))?
            .create_if_missing(true);
        let pool = SqlitePool::connect_with(opts).await?;

        sqlx::query("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
            .execute(&pool)
            .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS action_cache (
                action_key TEXT PRIMARY KEY,
                exit_code INTEGER NOT NULL,
                raw_log_cas_hash TEXT NOT NULL,
                distilled_json TEXT,
                duration_ms INTEGER NOT NULL,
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
                created_at INTEGER NOT NULL
            );
            "#,
        )
        .execute(&pool)
        .await?;

        Ok(Self { objects_dir, pool })
    }

    /// Stores arbitrary bytes in content-addressable storage and returns `sha256:<hex>`.
    pub async fn put_blob(&self, bytes: &[u8]) -> Result<String> {
        let digest = sha256_hex(bytes);
        let subdir = self.objects_dir.join(&digest[..2]);
        let path = subdir.join(&digest);
        if !path.exists() {
            fs::create_dir_all(&subdir).await?;
            fs::write(&path, bytes).await?;
        }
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
            "SELECT action_key, exit_code, raw_log_cas_hash, distilled_json, duration_ms FROM action_cache WHERE action_key = ?",
        )
        .bind(action_key)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| ActionCacheEntry {
            action_key: r.get("action_key"),
            exit_code: r.get("exit_code"),
            raw_log_cas_hash: r.get("raw_log_cas_hash"),
            distilled_json: r.get("distilled_json"),
            duration_ms: r.get::<i64, _>("duration_ms") as u64,
        }))
    }

    pub async fn put_action_cache(&self, entry: &ActionCacheEntry) -> Result<()> {
        let now = unix_now_ms() as i64;
        sqlx::query(
            r#"
            INSERT OR REPLACE INTO action_cache
                (action_key, exit_code, raw_log_cas_hash, distilled_json, duration_ms, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(&entry.action_key)
        .bind(entry.exit_code)
        .bind(&entry.raw_log_cas_hash)
        .bind(&entry.distilled_json)
        .bind(entry.duration_ms as i64)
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
                (run_id, repo_id, base_commit, virtual_tree_hash, state, patch_to_feedback_ms, policy_json, steps_json, diagnostics_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_run(&self, run_id: &str) -> Result<Option<StoredRun>> {
        let row = sqlx::query(
            "SELECT run_id, repo_id, base_commit, virtual_tree_hash, state, patch_to_feedback_ms, policy_json, steps_json, diagnostics_json FROM runs WHERE run_id = ?",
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
        }))
    }

    /// Prunes action_cache entries older than `max_age_secs` and removes unreferenced CAS blobs.
    pub async fn gc(&self, max_age_secs: u64) -> Result<GcStats> {
        let cutoff_ms = unix_now_ms().saturating_sub(max_age_secs * 1000) as i64;
        let res = sqlx::query("DELETE FROM action_cache WHERE created_at < ?")
            .bind(cutoff_ms)
            .execute(&self.pool)
            .await?;
        let removed_cache_entries = res.rows_affected();

        let live_rows = sqlx::query("SELECT raw_log_cas_hash FROM action_cache")
            .fetch_all(&self.pool)
            .await?;
        let mut live_hashes: std::collections::HashSet<String> = live_rows
            .into_iter()
            .map(|r| {
                let h: String = r.get("raw_log_cas_hash");
                h.strip_prefix("sha256:").unwrap_or(&h).to_string()
            })
            .collect();

        // Also keep any blob referenced by runs
        let run_rows = sqlx::query("SELECT steps_json FROM runs")
            .fetch_all(&self.pool)
            .await?;
        for r in run_rows {
            let s: String = r.get("steps_json");
            for token in s.split("sha256:").skip(1) {
                if token.len() >= 64 {
                    live_hashes.insert(token[..64].to_string());
                }
            }
        }

        let mut removed_blobs = 0u64;
        let mut freed_bytes = 0u64;
        for entry in walkdir::WalkDir::new(&self.objects_dir)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file()
                && let Some(name) = entry.file_name().to_str()
                && !live_hashes.contains(name)
            {
                if let Ok(meta) = entry.metadata() {
                    freed_bytes += meta.len();
                }
                if std::fs::remove_file(entry.path()).is_ok() {
                    removed_blobs += 1;
                }
            }
        }

        Ok(GcStats {
            removed_cache_entries,
            removed_blobs,
            freed_bytes,
        })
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
}
