use crate::boundary::Sha256Digest;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::fs;

static TEMP_BLOB_SEQ: AtomicU64 = AtomicU64::new(1);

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
    pub by_repo: Vec<RepoFinOpsSummary>,
    pub by_agent: Vec<AgentFinOpsSummary>,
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
    epoch: u64,
    runs: HashMap<u64, (u64, HashSet<String>)>,
    pinned_counts: HashMap<String, usize>,
}

impl ActiveRunsState {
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
            for hex in hexes {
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
        if self.pinned_counts.contains_key(hex) {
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
        .execute(&pool)
        .await?;

        ensure_action_cache_outputs_column(&pool).await?;
        ensure_runs_observability_columns(&pool).await?;

        Ok(Self {
            objects_dir,
            objects_cap_dir,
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
        guard.epoch = guard.epoch.wrapping_add(1);
        guard.runs.insert(token, (now_ms, HashSet::new()));
        ActiveRunGuard {
            token,
            state: Arc::clone(&self.active_runs),
        }
    }

    /// Stores arbitrary bytes in content-addressable storage atomically and returns `sha256:<hex>`.
    pub async fn put_blob(&self, bytes: &[u8]) -> Result<String> {
        let digest = Sha256Digest::parse(&sha256_hex(bytes))?;
        {
            let mut guard = self
                .active_runs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.pin_for_active_runs(digest.hex());
        }

        let shard = digest.shard_prefix().to_string();
        let rel_path = digest.relative_object_path();
        let tmp_rel = PathBuf::from(&shard).join(format!(
            ".{}.tmp.{}.{}",
            digest.hex(),
            std::process::id(),
            TEMP_BLOB_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let cap_dir = Arc::clone(&self.objects_cap_dir);
        let payload = bytes.to_vec();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let needs_write = match cap_dir.metadata(&rel_path) {
                Ok(meta) => !meta.is_file() || meta.len() != payload.len() as u64,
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
                    cap_dir.rename(&tmp_rel, &cap_dir, &rel_path)
                })();
                if res.is_err() {
                    let _ = cap_dir.remove_file(&tmp_rel);
                }
                res?;
            }
            Ok(())
        })
        .await??;

        Ok(digest.prefixed())
    }

    pub async fn get_blob(&self, hash: &str) -> Result<Vec<u8>> {
        let digest = Sha256Digest::parse(hash)?;
        let rel_path = digest.relative_object_path();
        let cap_dir = Arc::clone(&self.objects_cap_dir);
        let hash_owned = hash.to_string();
        let bytes = tokio::task::spawn_blocking(move || {
            cap_dir
                .read(&rel_path)
                .with_context(|| format!("missing CAS blob {hash_owned}"))
        })
        .await??;
        let actual = sha256_hex(&bytes);
        if actual != digest.hex() {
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
        let eval_verdicts_json = if run.eval_verdicts_json.is_empty() {
            "[]"
        } else {
            run.eval_verdicts_json.as_str()
        };
        sqlx::query(
            r#"
            INSERT OR REPLACE INTO runs
                (run_id, repo_id, base_commit, virtual_tree_hash, state, patch_to_feedback_ms,
                 policy_json, steps_json, diagnostics_json, provenance_cas_hash,
                 actor_json, actor_id, actor_kind, model_name, session_id, attempt_number,
                 tokens_saved, compute_vcpu_ms, cache_hits_exact, cache_hits_ast, cache_misses,
                 eval_verdicts_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        Ok(())
    }

    pub async fn get_run(&self, run_id: &str) -> Result<Option<StoredRun>> {
        let row = sqlx::query(
            r#"
            SELECT run_id, repo_id, base_commit, virtual_tree_hash, state, patch_to_feedback_ms,
                   policy_json, steps_json, diagnostics_json, provenance_cas_hash,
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

    /// Counts persisted terminal runs for a given `session_id` (excluding transient `QUEUED` rows).
    pub async fn count_session_runs(&self, session_id: &str) -> Result<u64> {
        let sid = session_id.trim();
        if sid.is_empty() {
            return Ok(0);
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM runs WHERE session_id = ? AND state != 'QUEUED'",
        )
        .bind(sid)
        .fetch_one(&self.pool)
        .await?;
        Ok(count as u64)
    }

    /// Aggregates persistent Agentic FinOps telemetry across stored runs, optionally filtered by `repo_id` and `since_unix_ms`.
    pub async fn finops_summary(
        &self,
        repo_id: Option<&str>,
        since_unix_ms: Option<i64>,
    ) -> Result<FinOpsSummary> {
        let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            "SELECT repo_id, state, patch_to_feedback_ms, actor_id, model_name, session_id, attempt_number, tokens_saved, compute_vcpu_ms, cache_hits_exact, cache_hits_ast, cache_misses FROM runs WHERE state != 'QUEUED'",
        );
        if let Some(repo) = repo_id.map(str::trim).filter(|s| !s.is_empty()) {
            qb.push(" AND repo_id = ");
            qb.push_bind(repo);
        }
        if let Some(since) = since_unix_ms {
            qb.push(" AND created_at >= ");
            qb.push_bind(since);
        }
        let rows = qb.build().fetch_all(&self.pool).await?;

        #[derive(Default)]
        struct SessionAgg {
            has_passed: bool,
            run_count: u64,
            max_attempt: u64,
        }

        #[derive(Default)]
        struct RepoAgg {
            runs: u64,
            passed_runs: u64,
            failed_runs: u64,
            blocked_runs: u64,
            tokens_saved: u64,
            compute_vcpu_ms: u64,
            cache_hits_exact: u64,
            cache_hits_ast: u64,
            cache_misses: u64,
            sessions: HashMap<String, bool>,
        }

        #[derive(Default)]
        struct AgentAgg {
            runs: u64,
            passed_runs: u64,
            failed_runs: u64,
            blocked_runs: u64,
            tokens_saved: u64,
            compute_vcpu_ms: u64,
        }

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

        let mut sessions: HashMap<String, SessionAgg> = HashMap::new();
        let mut repos: BTreeMap<String, RepoAgg> = BTreeMap::new();
        let mut agents: BTreeMap<(String, Option<String>), AgentAgg> = BTreeMap::new();

        for r in rows {
            let row_repo: String = r.get("repo_id");
            let state: String = r.get("state");
            let patch_ms = r.get::<i64, _>("patch_to_feedback_ms") as u64;
            let actor_id: String = r.get("actor_id");
            let model_name: Option<String> = r
                .get::<Option<String>, _>("model_name")
                .filter(|m| !m.is_empty());
            let session_id: Option<String> = r.get("session_id");
            let attempt_number = r.get::<i64, _>("attempt_number") as u64;
            let tokens_saved = r.get::<i64, _>("tokens_saved") as u64;
            let compute_vcpu_ms = r.get::<i64, _>("compute_vcpu_ms") as u64;
            let exact = r.get::<i64, _>("cache_hits_exact") as u64;
            let ast = r.get::<i64, _>("cache_hits_ast") as u64;
            let misses = r.get::<i64, _>("cache_misses") as u64;

            total_runs += 1;
            total_patch_ms = total_patch_ms.saturating_add(patch_ms);
            total_tokens_saved = total_tokens_saved.saturating_add(tokens_saved);
            total_compute_vcpu_ms = total_compute_vcpu_ms.saturating_add(compute_vcpu_ms);
            cache_hits_exact = cache_hits_exact.saturating_add(exact);
            cache_hits_ast = cache_hits_ast.saturating_add(ast);
            cache_misses = cache_misses.saturating_add(misses);

            let is_passed = state == "PASSED";
            let is_failed = state == "FAILED";
            let is_blocked = state == "BLOCKED_BY_POLICY";
            if is_passed {
                passed_runs += 1;
            } else if is_failed {
                failed_runs += 1;
            } else if is_blocked {
                blocked_runs += 1;
            }

            let repo_entry = repos.entry(row_repo).or_default();
            repo_entry.runs += 1;
            repo_entry.passed_runs += u64::from(is_passed);
            repo_entry.failed_runs += u64::from(is_failed);
            repo_entry.blocked_runs += u64::from(is_blocked);
            repo_entry.tokens_saved = repo_entry.tokens_saved.saturating_add(tokens_saved);
            repo_entry.compute_vcpu_ms = repo_entry.compute_vcpu_ms.saturating_add(compute_vcpu_ms);
            repo_entry.cache_hits_exact = repo_entry.cache_hits_exact.saturating_add(exact);
            repo_entry.cache_hits_ast = repo_entry.cache_hits_ast.saturating_add(ast);
            repo_entry.cache_misses = repo_entry.cache_misses.saturating_add(misses);

            if let Some(sid) = session_id.filter(|s| !s.trim().is_empty()) {
                let sess = sessions.entry(sid.clone()).or_default();
                sess.run_count += 1;
                sess.max_attempt = sess.max_attempt.max(attempt_number);
                if is_passed {
                    sess.has_passed = true;
                }

                let repo_passed = repo_entry.sessions.entry(sid).or_insert(false);
                if is_passed {
                    *repo_passed = true;
                }
            }

            let agent_entry = agents.entry((actor_id, model_name)).or_default();
            agent_entry.runs += 1;
            agent_entry.passed_runs += u64::from(is_passed);
            agent_entry.failed_runs += u64::from(is_failed);
            agent_entry.blocked_runs += u64::from(is_blocked);
            agent_entry.tokens_saved = agent_entry.tokens_saved.saturating_add(tokens_saved);
            agent_entry.compute_vcpu_ms =
                agent_entry.compute_vcpu_ms.saturating_add(compute_vcpu_ms);
        }

        let total_sessions = sessions.len() as u64;
        let mut converged_sessions = 0u64;
        let mut convergence_loops_sum = 0u64;
        for sess in sessions.values() {
            if sess.has_passed {
                converged_sessions += 1;
                convergence_loops_sum += sess.max_attempt.max(sess.run_count);
            }
        }
        let abandoned_sessions = total_sessions - converged_sessions;

        let by_repo = repos
            .into_iter()
            .map(|(repo_id, agg)| {
                let repo_total_sessions = agg.sessions.len() as u64;
                let repo_converged = agg.sessions.values().filter(|&&passed| passed).count() as u64;
                let repo_abandoned = repo_total_sessions - repo_converged;
                RepoFinOpsSummary {
                    repo_id,
                    runs: agg.runs,
                    passed_runs: agg.passed_runs,
                    failed_runs: agg.failed_runs,
                    blocked_runs: agg.blocked_runs,
                    tokens_saved: agg.tokens_saved,
                    compute_vcpu_ms: agg.compute_vcpu_ms,
                    cache_hits_exact: agg.cache_hits_exact,
                    cache_hits_ast: agg.cache_hits_ast,
                    cache_misses: agg.cache_misses,
                    abandonment_rate: ratio_or_zero(repo_abandoned, repo_total_sessions),
                }
            })
            .collect();

        let by_agent = agents
            .into_iter()
            .map(|((actor_id, model_name), agg)| AgentFinOpsSummary {
                actor_id,
                model_name,
                runs: agg.runs,
                passed_runs: agg.passed_runs,
                failed_runs: agg.failed_runs,
                blocked_runs: agg.blocked_runs,
                tokens_saved: agg.tokens_saved,
                compute_vcpu_ms: agg.compute_vcpu_ms,
                compute_vcpu_seconds: agg.compute_vcpu_ms as f64 / 1000.0,
            })
            .collect();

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
            by_repo,
            by_agent,
        })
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
        let start_epoch = {
            self.active_runs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .epoch
        };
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

        let explicit_grace = if min_blob_age_secs > 0 {
            Some(now_ms.saturating_sub(min_blob_age_secs.saturating_mul(1000)))
        } else {
            None
        };

        let objects_dir = self.objects_dir.clone();
        let active_runs = Arc::clone(&self.active_runs);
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
                    let mtime_ms = meta.modified().ok().map(|mtime| {
                        mtime
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0)
                    });
                    // Hold `active_runs` lock across pin/grace verification and unlink so
                    // concurrent `put_blob` deduplication cannot race with `remove_file`.
                    let guard = active_runs
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if guard.should_preserve_blob(
                        &key,
                        mtime_ms,
                        explicit_grace,
                        start_epoch,
                        now_ms,
                    ) {
                        continue;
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

async fn ensure_runs_observability_columns(pool: &SqlitePool) -> Result<()> {
    let cols = sqlx::query("PRAGMA table_info(runs);")
        .fetch_all(pool)
        .await?;
    let existing: HashSet<String> = cols
        .into_iter()
        .map(|row| row.get::<String, _>("name"))
        .collect();
    for &(col, alter_sql) in RUNS_MIGRATION_COLUMNS {
        if !existing.contains(col) {
            sqlx::query(alter_sql).execute(pool).await?;
        }
    }
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_runs_repo_created ON runs(repo_id, created_at);")
        .execute(pool)
        .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_runs_session_id ON runs(session_id);")
        .execute(pool)
        .await?;
    Ok(())
}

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
}
