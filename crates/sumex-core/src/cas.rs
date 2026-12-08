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
        let hex = hash.strip_prefix("sha256:").unwrap_or(hash);
        let path = self.objects_dir.join(&hex[..2]).join(hex);
        fs::read(&path)
            .await
            .with_context(|| format!("missing CAS blob {hash}"))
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
