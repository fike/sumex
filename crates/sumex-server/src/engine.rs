// SPDX-License-Identifier: Apache-2.0

pub(crate) mod async_runs;
mod auth;
pub mod merge_queue_exec;
mod pipeline_io;
mod proto_conv;
pub mod queue;
mod runner;
mod session_cache;
mod types;

pub mod pb {
    tonic::include_proto!("sumex.v1");
}

pub use async_runs::{
    AsyncRunAccepted, AsyncRunSnapshot, AsyncSubmitError, DEFAULT_MAX_ACTIVE_ASYNC_RUNS,
};
pub use auth::{constant_time_eq, verify_bearer_token};
pub use merge_queue_exec::{
    AutoMergeMode, DEFAULT_MAX_SPECULATIVE_DEPTH, GitFastForwardMergeExecutor,
    GitHubApiMergeExecutor, GitHubMergeMethod, MAX_SPECULATIVE_DEPTH, MergeCommitRequest,
    MergeExecutionReceipt, MergeExecutionStatus, MergeExecutor, MergeQueueConfig,
    NoopMergeExecutor, PolicyStackLayer, evaluate_combined_stack_policy,
};
pub(crate) use pipeline_io::read_confined_pipeline_ts;
pub use proto_conv::{
    eval_verdict_to_pb, policy_to_pb, run_result_to_completed_event, state_str_to_pb, step_to_pb,
};
pub use queue::{
    ConcurrencyScheduler, DEFAULT_CONCURRENCY_GROUP_LIMIT, DEFAULT_DRR_QUANTUM,
    DEFAULT_MAX_QUEUED_STEPS, DEFAULT_STEP_QUEUE_WAIT_TIMEOUT_SECS, GroupQueueSnapshot,
    InMemoryStepQueueStore, QueueFullError, QueueWaitTimeoutError, RunCancelledError,
    SqliteStepQueueStore, StepConcurrencyPermit, StepConcurrencyQueue, StepQueueConfig,
    StepQueueRequest, StepQueueSnapshot, StepQueueStore, StepQueuedInfo, is_queue_error,
    is_run_cancelled_error, parse_concurrency_group_limits,
};
pub(crate) use types::TrustedExecutionOptions;
pub use types::{
    DEFAULT_MAX_CONCURRENT_RUNS, HttpSecurityConfig, PatchSubmission, RUN_EVENT_CHANNEL_CAPACITY,
    RunResult, RunStepResult, ServerOverloadedError, is_overloaded_error, parse_stage_filter,
    wait_for_shutdown,
};

use crate::metrics::MetricsRegistry;
use anyhow::{Context, Result};
use opentelemetry::metrics::Histogram;
use pipeline_io::{redact_bytes_dual, redact_str_dual};
use session_cache::{SESSION_ATTEMPTS_TTL_MS, SessionAttemptsCache};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use sumex_core::cas::unix_now_ms;
use sumex_core::{CasStore, SpeculativeMergeQueue};
use sumex_distill::{DistilledDiagnostics, EvalClient, EvalVerdict};
use sumex_policy::{AuditLog, PolicyEngine, PolicyEvaluation, SecretVault};
use sumex_runner::SandboxRunner;
use tokio::sync::{Mutex, broadcast};
use tracing::{info, warn};
use types::{DEFAULT_GC_RUNS_MAX_AGE_SECS, MAX_CONCURRENT_DSL_EVALS};

/// Access privilege granted on the remote L2 CAS compiler cache HTTP plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompilerCacheAccess {
    ReadOnly,
    ReadWrite,
}

/// Authenticated worker pool context for remote L2 CAS compiler cache requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompilerCacheAuthContext {
    pub access: CompilerCacheAccess,
    pub pool: &'static str,
}

pub struct SumexEngine {
    pub cas: CasStore,
    pub runner: Arc<dyn SandboxRunner>,
    pub policy: PolicyEngine,
    pub secrets: Arc<SecretVault>,
    pub(in crate::engine) runtime_secrets: Arc<std::sync::RwLock<SecretVault>>,
    pub(in crate::engine) shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    pub repo_root: Option<PathBuf>,
    pub auth_token: Option<String>,
    pub worker_auth_token: Option<String>,
    pub kata_worker_auth_token: Option<String>,
    pub eval_client: Option<EvalClient>,
    pub audit_log: Arc<Mutex<AuditLog>>,
    pub merge_queue: std::sync::Mutex<SpeculativeMergeQueue>,
    pub merge_queue_config: MergeQueueConfig,
    pub merge_executor: Arc<dyn MergeExecutor>,
    pub(in crate::engine) merge_coordinator: Arc<merge_queue_exec::SpeculativeQueueCoordinator>,
    pub worker_registry: Option<Arc<crate::cluster::WorkerRegistry>>,
    pub k8s_pool_b: Option<Arc<crate::cluster::K8sSandboxPoolRunner>>,
    pub step_queue: Arc<StepConcurrencyQueue>,
    pub provenance_signing: crate::provenance::ProvenanceSigningConfig,
    pub metrics: Arc<MetricsRegistry>,
    pub(in crate::engine) gc_max_age_secs: u64,
    pub(in crate::engine) gc_min_blob_age_secs: u64,
    pub(in crate::engine) gc_runs_max_age_secs: Option<u64>,
    pub(in crate::engine) session_attempts: Mutex<SessionAttemptsCache>,
    pub(in crate::engine) events:
        std::sync::RwLock<HashMap<String, broadcast::Sender<pb::RunEvent>>>,
    pub(in crate::engine) active_cancellations:
        std::sync::RwLock<HashMap<String, tokio::sync::watch::Sender<bool>>>,
    pub(crate) async_runs: Arc<async_runs::AsyncRunManager>,
    pub(crate) dsl_eval_semaphore: Arc<tokio::sync::Semaphore>,
    pub(in crate::engine) active_run_semaphore: Arc<tokio::sync::Semaphore>,
    pub(in crate::engine) metrics_finops_cache:
        tokio::sync::Mutex<Option<(std::time::Instant, sumex_core::FinOpsSummary)>>,
    pub(in crate::engine) http_security: HttpSecurityConfig,
    pub(in crate::engine) patch_to_feedback_hist: Histogram<f64>,
    pub(in crate::engine) compression_ratio_hist: Histogram<f64>,
    pub(in crate::engine) convergence_loops_hist: Histogram<f64>,
}

pub(in crate::engine) fn cache_entry_is_fresh(elapsed: Duration, ttl: Duration) -> bool {
    elapsed < ttl
}

impl SumexEngine {
    pub fn new(
        cas: CasStore,
        runner: Arc<dyn SandboxRunner>,
        repo_root: Option<PathBuf>,
        auth_token: Option<String>,
        audit_log: AuditLog,
        eval_client: Option<EvalClient>,
        secrets: SecretVault,
    ) -> Self {
        let meter = opentelemetry::global::meter("sumex-server");
        let patch_to_feedback_hist = meter
            .f64_histogram("sumex.patch_to_feedback_ms")
            .with_description("Latency from SubmitPatch to distilled feedback (ms)")
            .build();
        let compression_ratio_hist = meter
            .f64_histogram("sumex.distillation_compression_ratio")
            .with_description("Ratio of raw log bytes removed by sumex-distill")
            .build();
        let convergence_loops_hist = meter
            .f64_histogram("sumex.agent_convergence_loops")
            .with_description("Number of patch attempts per agent session until PASSED")
            .build();

        let runtime_secrets = Arc::new(std::sync::RwLock::new(secrets.clone()));
        let step_queue = Arc::new(StepConcurrencyQueue::new(
            StepQueueConfig::default(),
            Arc::new(SqliteStepQueueStore(cas.clone())),
        ));
        Self {
            cas,
            runner,
            policy: PolicyEngine::default(),
            secrets: Arc::new(secrets),
            runtime_secrets,
            shutdown_rx: None,
            repo_root,
            auth_token,
            worker_auth_token: None,
            kata_worker_auth_token: None,
            eval_client,
            audit_log: Arc::new(Mutex::new(audit_log)),
            merge_queue: std::sync::Mutex::new(SpeculativeMergeQueue::new()),
            merge_queue_config: MergeQueueConfig::default(),
            merge_executor: Arc::new(NoopMergeExecutor),
            merge_coordinator: Arc::new(merge_queue_exec::SpeculativeQueueCoordinator::new()),
            worker_registry: None,
            k8s_pool_b: None,
            step_queue,
            provenance_signing: crate::provenance::ProvenanceSigningConfig::default(),
            metrics: Arc::new(MetricsRegistry::new()),
            gc_max_age_secs: 7 * 24 * 3600,
            gc_min_blob_age_secs: sumex_core::DEFAULT_GC_MIN_BLOB_AGE_SECS,
            gc_runs_max_age_secs: Some(DEFAULT_GC_RUNS_MAX_AGE_SECS),
            session_attempts: Mutex::new(SessionAttemptsCache::default()),
            events: std::sync::RwLock::new(HashMap::new()),
            active_cancellations: std::sync::RwLock::new(HashMap::new()),
            async_runs: Arc::new(async_runs::AsyncRunManager::default()),
            dsl_eval_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DSL_EVALS)),
            active_run_semaphore: Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_MAX_CONCURRENT_RUNS,
            )),
            metrics_finops_cache: tokio::sync::Mutex::new(None),
            http_security: HttpSecurityConfig::default(),
            patch_to_feedback_hist,
            compression_ratio_hist,
            convergence_loops_hist,
        }
    }

    pub(in crate::engine) async fn append_audit_record(
        &self,
        record: sumex_policy::AuditRecord,
    ) -> std::io::Result<sumex_policy::AuditEntry> {
        let mut guard = Arc::clone(&self.audit_log).lock_owned().await;
        tokio::task::spawn_blocking(move || guard.append(record))
            .await
            .map_err(|e| std::io::Error::other(format!("audit log append task failed: {e}")))?
    }

    pub fn with_worker_registry(mut self, registry: Arc<crate::cluster::WorkerRegistry>) -> Self {
        self.worker_registry = Some(registry);
        self
    }

    pub fn with_k8s_pool_b(mut self, pool_b: Arc<crate::cluster::K8sSandboxPoolRunner>) -> Self {
        pool_b.attach_metrics(self.metrics.clone());
        self.k8s_pool_b = Some(pool_b);
        self
    }

    pub fn with_step_queue_config(mut self, cfg: StepQueueConfig) -> Self {
        self.step_queue = Arc::new(StepConcurrencyQueue::new(
            cfg,
            Arc::new(SqliteStepQueueStore(self.cas.clone())),
        ));
        self
    }

    pub fn with_step_queue(mut self, queue: Arc<StepConcurrencyQueue>) -> Self {
        self.step_queue = queue;
        self
    }

    pub fn with_provenance_signing(
        mut self,
        cfg: crate::provenance::ProvenanceSigningConfig,
    ) -> Self {
        self.provenance_signing = cfg;
        self
    }

    pub fn with_max_concurrent_runs(mut self, max_runs: usize) -> Self {
        self.active_run_semaphore = Arc::new(tokio::sync::Semaphore::new(max_runs.max(1)));
        self
    }

    pub fn with_http_security(mut self, cfg: HttpSecurityConfig) -> Self {
        self.http_security = cfg;
        self
    }

    pub fn with_runtime_secrets(
        mut self,
        runtime_secrets: Arc<std::sync::RwLock<SecretVault>>,
    ) -> Self {
        self.runtime_secrets = runtime_secrets;
        self
    }

    pub fn with_shutdown(mut self, shutdown_rx: tokio::sync::watch::Receiver<bool>) -> Self {
        self.shutdown_rx = Some(shutdown_rx);
        self
    }

    pub fn shutdown_rx(&self) -> Option<tokio::sync::watch::Receiver<bool>> {
        self.shutdown_rx.clone()
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow())
    }

    pub fn runtime_secrets(&self) -> Arc<std::sync::RwLock<SecretVault>> {
        Arc::clone(&self.runtime_secrets)
    }

    /// Scrubs text using both the dynamic `runtime_secrets` vault and the immutable startup `secrets` vault.
    pub fn redact_str(&self, input: &str) -> String {
        redact_str_dual(&self.secrets, &self.runtime_secrets, input)
    }

    /// Scrubs UTF-8/byte output using both the dynamic `runtime_secrets` vault and the immutable startup `secrets` vault.
    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        redact_bytes_dual(&self.secrets, &self.runtime_secrets, input)
    }

    #[cfg(test)]
    pub fn try_acquire_run_permit_for_test(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.active_run_semaphore.clone().try_acquire_owned().ok()
    }

    pub fn http_security(&self) -> &HttpSecurityConfig {
        &self.http_security
    }

    pub fn with_policy(mut self, policy: PolicyEngine) -> Self {
        self.policy = policy;
        self
    }

    pub fn with_merge_queue_config(mut self, cfg: MergeQueueConfig) -> Self {
        self.merge_queue_config = cfg;
        self
    }

    pub fn with_merge_executor(mut self, executor: Arc<dyn MergeExecutor>) -> Self {
        self.merge_executor = executor;
        self
    }

    pub fn with_gc_max_age_secs(mut self, max_age_secs: u64) -> Self {
        self.gc_max_age_secs = max_age_secs;
        self
    }

    pub fn gc_max_age_secs(&self) -> u64 {
        self.gc_max_age_secs
    }

    pub fn with_gc_min_blob_age_secs(mut self, min_blob_age_secs: u64) -> Self {
        self.gc_min_blob_age_secs = min_blob_age_secs;
        self
    }

    pub fn gc_min_blob_age_secs(&self) -> u64 {
        self.gc_min_blob_age_secs
    }

    pub fn with_gc_runs_max_age_secs(mut self, runs_max_age_secs: Option<u64>) -> Self {
        self.gc_runs_max_age_secs = runs_max_age_secs;
        self
    }

    pub fn gc_runs_max_age_secs(&self) -> Option<u64> {
        self.gc_runs_max_age_secs
    }

    /// Returns the most recently cached non-converged attempt number for `session_id`, if fresh.
    pub async fn cached_session_attempt(&self, session_id: &str) -> Option<u64> {
        self.session_attempts.lock().await.get_attempt(
            session_id,
            unix_now_ms(),
            SESSION_ATTEMPTS_TTL_MS,
        )
    }

    /// Runs one CAS & action cache garbage collection pass.
    pub async fn run_gc_cycle(&self, max_age_secs: u64) -> Result<sumex_core::GcStats> {
        let stats = self
            .cas
            .gc_with_options(sumex_core::GcOptions {
                max_age_secs,
                min_blob_age_secs: self.gc_min_blob_age_secs,
                runs_max_age_secs: self.gc_runs_max_age_secs,
            })
            .await?;
        info!(
            removed_cache_entries = stats.removed_cache_entries,
            removed_runs = stats.removed_runs,
            removed_blobs = stats.removed_blobs,
            freed_bytes = stats.freed_bytes,
            "completed periodic CAS garbage collection"
        );
        Ok(stats)
    }

    /// Spawns a background periodic CAS garbage collector (no-op when `interval_secs == 0`).
    pub fn spawn_periodic_gc(self: &Arc<Self>, interval_secs: u64, max_age_secs: u64) {
        let _ =
            self.spawn_periodic_gc_with_shutdown(interval_secs, max_age_secs, self.shutdown_rx());
    }

    /// Spawns a shutdown-aware background periodic CAS garbage collector (no-op when `interval_secs == 0`).
    pub fn spawn_periodic_gc_with_shutdown(
        self: &Arc<Self>,
        interval_secs: u64,
        max_age_secs: u64,
        mut shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if interval_secs == 0 {
            return None;
        }
        let engine = Arc::clone(self);
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate first tick at process startup.
            tokio::select! {
                _ = ticker.tick() => {}
                () = wait_for_shutdown(&mut shutdown_rx) => return,
            }
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if let Err(e) = engine.run_gc_cycle(max_age_secs).await {
                            let redacted = engine.redact_str(&format!("{e:#}"));
                            warn!(error = %redacted, "periodic CAS garbage collection failed");
                        }
                    }
                    () = wait_for_shutdown(&mut shutdown_rx) => break,
                }
            }
        }))
    }

    pub fn with_worker_auth_tokens(
        mut self,
        worker_auth_token: Option<String>,
        kata_worker_auth_token: Option<String>,
    ) -> Self {
        self.worker_auth_token = worker_auth_token;
        self.kata_worker_auth_token = kata_worker_auth_token;
        self
    }

    pub fn verify_bearer(&self, header_val: Option<&str>) -> bool {
        verify_bearer_token(self.auth_token.as_deref(), header_val)
    }

    /// Authenticates requests to `/cache/sccache` using strictly worker-plane tokens.
    /// Pool B (`kata_worker_auth_token`) is checked first so equal tokens fail closed to read-only.
    pub fn verify_compiler_cache_bearer(
        &self,
        header_val: Option<&str>,
    ) -> Option<CompilerCacheAuthContext> {
        if self.auth_token.is_none()
            && self.worker_auth_token.is_none()
            && self.kata_worker_auth_token.is_none()
        {
            return Some(CompilerCacheAuthContext {
                access: CompilerCacheAccess::ReadWrite,
                pool: "pool_a",
            });
        }
        let token = header_val.and_then(|v| v.strip_prefix("Bearer "))?;
        if token.trim().is_empty() {
            return None;
        }
        if let Some(ref kata_tok) = self.kata_worker_auth_token
            && !kata_tok.trim().is_empty()
            && constant_time_eq(token.as_bytes(), kata_tok.as_bytes())
        {
            return Some(CompilerCacheAuthContext {
                access: CompilerCacheAccess::ReadOnly,
                pool: "pool_b",
            });
        }
        if let Some(ref pool_a_tok) = self.worker_auth_token
            && !pool_a_tok.trim().is_empty()
            && constant_time_eq(token.as_bytes(), pool_a_tok.as_bytes())
        {
            return Some(CompilerCacheAuthContext {
                access: CompilerCacheAccess::ReadWrite,
                pool: "pool_a",
            });
        }
        None
    }

    pub fn register_events(&self, run_id: &str) -> broadcast::Sender<pb::RunEvent> {
        let mut guard = self
            .events
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = guard.get(run_id) {
            return existing.clone();
        }
        let (tx, _) = broadcast::channel(128);
        guard.insert(run_id.to_string(), tx.clone());
        tx
    }

    pub fn unregister_events(&self, run_id: &str) {
        self.events
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(run_id);
    }

    pub fn register_cancellation(&self, run_id: &str) -> tokio::sync::watch::Receiver<bool> {
        let mut guard = self
            .active_cancellations
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = guard.get(run_id) {
            return existing.subscribe();
        }
        let (tx, rx) = tokio::sync::watch::channel(false);
        guard.insert(run_id.to_string(), tx);
        rx
    }

    pub fn unregister_cancellation(&self, run_id: &str) {
        self.active_cancellations
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(run_id);
    }

    /// Requests cooperative cancellation of an active run, or reports non-active/missing state.
    pub async fn cancel_run(&self, run_id: &str) -> Result<CancelRunOutcome, CancelRunError> {
        let trimmed = run_id.trim();
        if trimmed.is_empty() {
            return Err(CancelRunError::InvalidRunId(
                "run_id must not be empty".into(),
            ));
        }
        let active_tx = self
            .active_cancellations
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(trimmed)
            .cloned();
        if let Some(tx) = active_tx {
            let _ = tx.send(true);
            return Ok(CancelRunOutcome {
                run_id: trimmed.to_string(),
                cancelled: true,
                state: "CANCELLING".into(),
                message: "cancellation requested for active run".into(),
            });
        }
        match self.get_run(trimmed).await {
            Ok(Some(run)) => Ok(CancelRunOutcome {
                run_id: run.run_id,
                cancelled: false,
                state: run.state,
                message: "run is not active".into(),
            }),
            Ok(None) => Err(CancelRunError::NotFound(format!(
                "run '{trimmed}' not found"
            ))),
            Err(e) => Err(CancelRunError::Internal(self.redact_str(&e.to_string()))),
        }
    }

    /// Reads, secret-redacts, and slices raw CAS logs for a single step in a persisted run.
    pub async fn get_step_logs(
        &self,
        run_id: &str,
        step_id: &str,
        tail_lines: Option<usize>,
        max_tokens: Option<usize>,
    ) -> Result<StepLogsResult, StepLogsError> {
        let run_id = run_id.trim();
        let step_id = step_id.trim();
        if run_id.is_empty() {
            return Err(StepLogsError::InvalidInput(
                "run_id must not be empty".into(),
            ));
        }
        if step_id.is_empty() {
            return Err(StepLogsError::InvalidInput(
                "step_id must not be empty".into(),
            ));
        }
        let run = self
            .get_run(run_id)
            .await
            .map_err(|e| StepLogsError::Internal(self.redact_str(&e.to_string())))?
            .ok_or_else(|| StepLogsError::RunNotFound(format!("run '{run_id}' not found")))?;
        let step = run
            .steps
            .iter()
            .find(|s| s.step_id == step_id)
            .ok_or_else(|| {
                StepLogsError::StepNotFound(format!("step '{step_id}' not found in run '{run_id}'"))
            })?;
        if step.raw_log_cas_hash.is_empty() {
            return Ok(StepLogsResult {
                run_id: run.run_id,
                step_id: step.step_id.clone(),
                raw_log_cas_hash: String::new(),
                logs: String::new(),
                total_lines: 0,
                returned_lines: 0,
                total_bytes: 0,
                returned_bytes: 0,
                estimated_tokens: 0,
                truncated: false,
            });
        }
        let raw_bytes = self
            .cas
            .get_blob(&step.raw_log_cas_hash)
            .await
            .map_err(|e| StepLogsError::Internal(self.redact_str(&e.to_string())))?;
        let redacted = self.redact_str(&String::from_utf8_lossy(&raw_bytes));
        let (logs, total_lines, returned_lines, total_bytes, returned_bytes, truncated) =
            slice_step_logs(&redacted, tail_lines, max_tokens);
        let estimated_tokens = sumex_distill::estimate_tokens(logs.len());
        Ok(StepLogsResult {
            run_id: run.run_id,
            step_id: step.step_id.clone(),
            raw_log_cas_hash: step.raw_log_cas_hash.clone(),
            logs,
            total_lines,
            returned_lines,
            total_bytes,
            returned_bytes,
            estimated_tokens,
            truncated,
        })
    }

    pub async fn subscribe_events(
        &self,
        run_id: &str,
    ) -> Option<broadcast::Receiver<pb::RunEvent>> {
        self.events
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(run_id)
            .map(|tx| tx.subscribe())
    }

    pub async fn get_run(&self, run_id: &str) -> Result<Option<RunResult>> {
        let Some(stored) = self.cas.get_run(run_id).await? else {
            return Ok(None);
        };
        let policy: PolicyEvaluation = serde_json::from_str(&stored.policy_json)?;
        let steps: Vec<RunStepResult> = serde_json::from_str(&stored.steps_json)?;
        let diagnostics: Vec<DistilledDiagnostics> =
            serde_json::from_str(&stored.diagnostics_json)?;
        let eval_verdicts: Vec<EvalVerdict> = if stored.eval_verdicts_json.trim().is_empty() {
            vec![]
        } else {
            serde_json::from_str(&stored.eval_verdicts_json)?
        };
        Ok(Some(RunResult {
            run_id: stored.run_id,
            repo_id: stored.repo_id,
            base_commit: stored.base_commit,
            virtual_tree_hash: stored.virtual_tree_hash,
            state: stored.state,
            patch_to_feedback_ms: stored.patch_to_feedback_ms,
            policy,
            steps,
            diagnostics,
            eval_verdicts,
            provenance_cas_hash: stored.provenance_cas_hash,
            provenance_bundle_cas_hash: (!stored.provenance_bundle_cas_hash.is_empty())
                .then_some(stored.provenance_bundle_cas_hash),
        }))
    }

    pub(in crate::engine) const METRICS_FINOPS_CACHE_TTL: std::time::Duration =
        std::time::Duration::from_secs(15);

    pub async fn seed_metrics_from_cas(&self) -> Result<()> {
        let finops = self.cas.finops_summary(None, None).await?;
        self.metrics.seed_from_finops(&finops);
        *self.metrics_finops_cache.lock().await = Some((std::time::Instant::now(), finops));
        Ok(())
    }

    pub async fn invalidate_metrics_finops_cache(&self) {
        *self.metrics_finops_cache.lock().await = None;
    }

    pub(in crate::engine) async fn cached_metrics_finops_summary(
        &self,
        ttl: std::time::Duration,
    ) -> Result<sumex_core::FinOpsSummary> {
        let mut cache = self.metrics_finops_cache.lock().await;
        if let Some((fetched_at, ref summary)) = *cache
            && cache_entry_is_fresh(fetched_at.elapsed(), ttl)
        {
            return Ok(summary.clone());
        }
        let fresh = self.cas.finops_summary(None, None).await?;
        *cache = Some((std::time::Instant::now(), fresh.clone()));
        Ok(fresh)
    }

    pub async fn evaluate_pipeline_ts_offloaded(
        &self,
        ts_source: String,
    ) -> Result<sumex_core::DagSpec> {
        let _dsl_permit = self
            .dsl_eval_semaphore
            .acquire()
            .await
            .map_err(|_| anyhow::anyhow!("DSL evaluation semaphore closed"))?;
        tokio::task::spawn_blocking(move || sumex_dsl::evaluate_pipeline_ts(&ts_source))
            .await
            .context("DSL evaluation task panicked")?
            .context("failed to evaluate .sumex/pipeline.ts")
    }

    pub async fn finops_summary(
        &self,
        repo_id: Option<&str>,
        since_unix_ms: Option<i64>,
    ) -> Result<sumex_core::FinOpsSummary> {
        let mut summary = self.cas.finops_summary(repo_id, since_unix_ms).await?;
        self.metrics
            .enrich_compiler_cache_finops(&mut summary.compiler_cache);
        Ok(summary)
    }

    pub async fn render_prometheus_metrics(&self) -> Result<String> {
        let finops = self
            .cached_metrics_finops_summary(Self::METRICS_FINOPS_CACHE_TTL)
            .await?;
        let runtime = crate::metrics::RuntimeMetricsSnapshot {
            cluster: self.worker_registry.as_ref().map(|r| r.snapshot()),
            step_queue: Some(self.step_queue.snapshot()),
            pool_b: self.k8s_pool_b.as_ref().map(|p| p.pool_b_snapshot()),
        };
        Ok(self
            .metrics
            .render_prometheus_with_runtime(&finops, &runtime))
    }
}

/// Outcome of a cooperative `cancel_run` request.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct CancelRunOutcome {
    pub run_id: String,
    pub cancelled: bool,
    pub state: String,
    pub message: String,
}

/// Errors returned by `SumexEngine::cancel_run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelRunError {
    InvalidRunId(String),
    NotFound(String),
    Internal(String),
}

/// Default approximate token cap returned by `get_step_logs` (`64 KiB` at `4 bytes/token`).
pub const DEFAULT_STEP_LOGS_MAX_TOKENS: usize = 16_384;

/// Secret-redacted, sliced step log response backed by `CasStore`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct StepLogsResult {
    pub run_id: String,
    pub step_id: String,
    pub raw_log_cas_hash: String,
    pub logs: String,
    pub total_lines: usize,
    pub returned_lines: usize,
    pub total_bytes: usize,
    pub returned_bytes: usize,
    pub estimated_tokens: usize,
    pub truncated: bool,
}

/// Errors returned by `SumexEngine::get_step_logs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepLogsError {
    InvalidInput(String),
    RunNotFound(String),
    StepNotFound(String),
    Internal(String),
}

/// Applies optional `tail_lines` and approximate `max_tokens` (UTF-8-safe tail slice) to logs.
/// Returns `(sliced, total_lines, returned_lines, total_bytes, returned_bytes, truncated)`.
pub fn slice_step_logs(
    redacted_logs: &str,
    tail_lines: Option<usize>,
    max_tokens: Option<usize>,
) -> (String, usize, usize, usize, usize, bool) {
    let total_bytes = redacted_logs.len();
    let lines: Vec<&str> = redacted_logs.lines().collect();
    let total_lines = lines.len();
    let (candidate, mut truncated) = match tail_lines {
        Some(n) if n < total_lines => {
            let start = total_lines - n;
            (lines.get(start..).unwrap_or(&[]).join("\n"), true)
        }
        _ => (redacted_logs.to_string(), false),
    };
    let budget = max_tokens.unwrap_or(DEFAULT_STEP_LOGS_MAX_TOKENS);
    let out = if budget == 0 {
        truncated = truncated || !candidate.is_empty();
        String::new()
    } else {
        let max_bytes = budget.saturating_mul(4);
        if candidate.len() > max_bytes {
            truncated = true;
            let min_start = candidate.len().saturating_sub(max_bytes);
            let start = candidate
                .char_indices()
                .find_map(|(idx, _)| (idx >= min_start).then_some(idx))
                .unwrap_or(candidate.len());
            candidate.get(start..).unwrap_or("").to_string()
        } else {
            candidate
        }
    };
    let returned_lines = out.lines().count();
    let returned_bytes = out.len();
    (
        out,
        total_lines,
        returned_lines,
        total_bytes,
        returned_bytes,
        truncated,
    )
}

#[cfg(test)]
mod tests {
    use super::pipeline_io::*;
    use super::types::*;
    use super::*;
    use std::path::Path;
    use sumex_core::{ActionCacheEntry, Stage};
    use sumex_distill::DistilledDiagnostics;
    use sumex_dsl::evaluate_pipeline_ts;
    use sumex_policy::AuditActor;
    use sumex_runner::{LocalIsolatedRunner, StepDispatchContext};
    use tokio::sync::mpsc;

    #[test]
    fn constant_time_eq_and_bearer_verification_behave_strictly() {
        assert!(constant_time_eq(b"secret-tok", b"secret-tok"));
        assert!(!constant_time_eq(b"secret-tok", b"secret-tox"));
        assert!(!constant_time_eq(b"secret-tok", b"secret-tok-extra"));
        assert!(!constant_time_eq(b"secret-tok", b"secret"));
        assert!(constant_time_eq(b"", b""));

        assert!(verify_bearer_token(None, None));
        assert!(verify_bearer_token(None, Some("anything")));
        assert!(!verify_bearer_token(Some("secret-tok"), None));
        assert!(!verify_bearer_token(Some("secret-tok"), Some("secret-tok")));
        assert!(!verify_bearer_token(
            Some("secret-tok"),
            Some("Basic secret-tok")
        ));
        assert!(!verify_bearer_token(
            Some("secret-tok"),
            Some("Bearer secret-tok-2")
        ));
        assert!(!verify_bearer_token(Some("secret-tok"), Some("Bearer sec")));
        assert!(verify_bearer_token(
            Some("secret-tok"),
            Some("Bearer secret-tok")
        ));
        assert!(!verify_bearer_token(Some(""), None));
        assert!(!verify_bearer_token(Some(""), Some("Bearer ")));
        assert!(!verify_bearer_token(Some("   "), Some("Bearer    ")));
    }

    #[tokio::test]
    async fn run_gc_cycle_prunes_orphan_blobs_and_preserves_live_cache() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let live_hash = cas.put_blob(b"keep me").await.unwrap();
        let orphan_hash = cas.put_blob(b"orphan bytes").await.unwrap();
        cas.put_action_cache(&ActionCacheEntry {
            action_key: "live-key".into(),
            exit_code: 0,
            raw_log_cas_hash: live_hash.clone(),
            distilled_json: None,
            duration_ms: 5,
            outputs: vec![],
        })
        .await
        .unwrap();

        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));

        engine.spawn_periodic_gc(0, 3600);
        engine.spawn_periodic_gc(3600, 3600);

        // Default 300s min_blob_age_secs grace preserves freshly created orphan blobs.
        assert_eq!(engine.gc_min_blob_age_secs(), 300);
        assert_eq!(engine.gc_runs_max_age_secs(), Some(2_592_000));
        let graced = engine.run_gc_cycle(3600).await.unwrap();
        assert_eq!(graced.removed_blobs, 0);
        assert!(engine.cas.get_blob(&orphan_hash).await.is_ok());

        // Explicitly disabling min_blob_age_secs prunes the unreferenced orphan while keeping live cache.
        let audit_zero = AuditLog::open(dir.path().join("audit-zero.jsonl")).unwrap();
        let engine_zero = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit_zero,
            None,
            SecretVault::new(),
        )
        .with_gc_min_blob_age_secs(0);
        assert_eq!(engine_zero.gc_min_blob_age_secs(), 0);
        let stats = engine_zero.run_gc_cycle(3600).await.unwrap();
        assert_eq!(stats.removed_cache_entries, 0);
        assert_eq!(stats.removed_blobs, 1);
        assert!(engine_zero.cas.get_blob(&live_hash).await.is_ok());
        assert!(engine_zero.cas.get_blob(&orphan_hash).await.is_err());
    }

    #[tokio::test]
    async fn resolve_repo_path_matches_owner_slash_repo_under_root() {
        let outer = tempfile::tempdir().unwrap();
        let outside_dir = outer.path().join("outside");
        std::fs::create_dir_all(&outside_dir).unwrap();

        let projects = outer.path().join("projects");
        let eris_dir = projects.join("eris");
        std::fs::create_dir_all(&eris_dir).unwrap();
        std::fs::write(projects.join("not_a_dir.txt"), "file").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_dir, projects.join("escape_link")).unwrap();

        let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            Some(projects.clone()),
            None,
            audit,
            None,
            SecretVault::new(),
        );

        let canon_projects = std::fs::canonicalize(&projects).unwrap();
        let canon_eris = std::fs::canonicalize(&eris_dir).unwrap();

        assert_eq!(
            engine.resolve_repo_path("fike/eris"),
            Some(canon_eris.clone())
        );
        assert_eq!(engine.resolve_repo_path("eris"), Some(canon_eris.clone()));
        assert_eq!(
            engine.resolve_repo_path(&eris_dir.to_string_lossy()),
            Some(canon_eris)
        );
        assert_eq!(engine.resolve_repo_path("."), Some(canon_projects));

        // Unknown repos and escaping/invalid inputs must return None (never fall back to `root`).
        assert_eq!(engine.resolve_repo_path("fike/unknown"), None);
        assert_eq!(engine.resolve_repo_path("/etc"), None);
        assert_eq!(
            engine.resolve_repo_path(&outside_dir.to_string_lossy()),
            None
        );
        assert_eq!(engine.resolve_repo_path("../.."), None);
        assert_eq!(engine.resolve_repo_path(""), None);
        assert_eq!(engine.resolve_repo_path("eris\0bad"), None);
        assert_eq!(engine.resolve_repo_path("not_a_dir.txt"), None);
        #[cfg(unix)]
        assert_eq!(engine.resolve_repo_path("escape_link"), None);
    }

    #[tokio::test]
    async fn parse_stage_filter_and_execute_patch_filters_by_stage() {
        assert_eq!(parse_stage_filter(None).unwrap(), vec![Stage::PrePr]);
        assert_eq!(parse_stage_filter(Some("   ")).unwrap(), vec![Stage::PrePr]);
        assert_eq!(
            parse_stage_filter(Some("all")).unwrap(),
            Vec::<Stage>::new()
        );
        assert_eq!(parse_stage_filter(Some("*")).unwrap(), Vec::<Stage>::new());
        assert_eq!(
            parse_stage_filter(Some("pre_pr, post_merge, pre_pr")).unwrap(),
            vec![Stage::PrePr, Stage::PostMerge]
        );
        assert!(parse_stage_filter(Some("bogus")).is_err());

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );

        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "staged",
  steps: [
    step("ci", { command: ["sh", "-c", "echo ci"] }),
    step("cd", { stage: "post_merge", depends_on: ["ci"], command: ["sh", "-c", "echo cd"] }),
    step("rel", { stage: "release", depends_on: ["cd"], command: ["sh", "-c", "echo rel"] })
  ]
});"#;
        let extra = vec![sumex_core::FileDelta {
            path: ".sumex/pipeline.ts".into(),
            op: sumex_core::FileDeltaOp::Upsert,
            content: pipeline.as_bytes().to_vec(),
            mode: None,
        }];
        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "tester".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        };

        let pre_pr = engine
            .execute_patch(PatchSubmission {
                repo_id: "mem".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: extra.clone(),
                actor: actor.clone(),
                target_steps: vec![],
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        let pre_ids: Vec<&str> = pre_pr.steps.iter().map(|s| s.step_id.as_str()).collect();
        assert_eq!(pre_ids, vec!["ci"]);

        let rel = engine
            .execute_patch(PatchSubmission {
                repo_id: "mem".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: extra.clone(),
                actor: actor.clone(),
                target_steps: vec![],
                stages: vec![Stage::Release],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        let rel_ids: Vec<&str> = rel.steps.iter().map(|s| s.step_id.as_str()).collect();
        assert_eq!(rel_ids, vec!["ci", "cd", "rel"]);

        let targeted = engine
            .execute_patch(PatchSubmission {
                repo_id: "mem".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: extra,
                actor,
                target_steps: vec!["rel".into()],
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        let target_ids: Vec<&str> = targeted.steps.iter().map(|s| s.step_id.as_str()).collect();
        assert_eq!(target_ids, vec!["rel"]);

        // Wave-to-wave rescan: Wave 0 modifies generated.txt which invalidates Wave 1's cache key
        let wave_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "wave-rescan",
  steps: [
    step("gen", { cache_policy: "disabled", command: ["sh", "-c", "cat seed.txt > generated.txt"], inputs: ["seed.txt"] }),
    step("consume", { depends_on: ["gen"], command: ["sh", "-c", "grep -q V2 generated.txt"], inputs: ["generated.txt"] })
  ]
});"#;
        let run_gen = |seed: &str| {
            vec![
                sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: wave_pipeline.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "seed.txt".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: seed.as_bytes().to_vec(),
                    mode: None,
                },
            ]
        };
        let wave_actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "tester".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        };
        let r_v1 = engine
            .execute_patch(PatchSubmission {
                repo_id: "mem".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: run_gen("V1\n"),
                actor: wave_actor.clone(),
                target_steps: vec![],
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        assert_eq!(r_v1.state, "FAILED");

        let r_v2 = engine
            .execute_patch(PatchSubmission {
                repo_id: "mem".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: run_gen("V2\n"),
                actor: wave_actor,
                target_steps: vec![],
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        assert_eq!(r_v2.state, "PASSED");
    }

    #[tokio::test]
    async fn ast_early_cutoff_enforces_sound_self_vs_upstream_interface_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );

        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "sound-ast-boundary",
  steps: [
    step("fmt", {
      command: ["sh", "-c", "true"],
      inputs: ["unrelated/**/*.txt"]
    }),
    step("core", {
      command: ["sh", "-c", "! grep -q BROKEN_BODY core/src/lib.rs && ! grep -q BROKEN_TS ui/src/Button.tsx"],
      inputs: ["core/**/*.rs", "ui/**/*.tsx"],
      ast_early_cutoff: { enabled: true, languages: ["rust", "typescript"] }
    }),
    step("consumer", {
      depends_on: ["fmt", "core"],
      command: ["sh", "-c", "! grep -q BROKEN_APP app/src/main.rs"],
      inputs: ["app/**/*.rs"],
      interface_inputs: ["core/**/*.rs", "ui/**/*.tsx"],
      ast_early_cutoff: { enabled: true, languages: ["rust", "typescript"] }
    })
  ]
});"#;

        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "tester".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        };
        let submit = |core_rs: &str,
                      ui_tsx: &str,
                      app_rs: &str,
                      unrelated_txt: &str,
                      target: Vec<String>| {
            let files = vec![
                sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: pipeline.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "core/src/lib.rs".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: core_rs.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "ui/src/Button.tsx".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: ui_tsx.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "app/src/main.rs".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: app_rs.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "unrelated/note.txt".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: unrelated_txt.as_bytes().to_vec(),
                    mode: None,
                },
            ];
            PatchSubmission {
                repo_id: "mem".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: files,
                actor: actor.clone(),
                target_steps: target,
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            }
        };

        let core_v1 = r#"
            pub struct Item;
            pub trait Tag { fn tag(&self) -> u32; }
            impl Tag for Item { fn tag(&self) -> u32 { 1 } }
        "#;
        let ui_v1 = r#"export const Button = ({ label }: { label: string }): JSX.Element => <button>{label}</button>;"#;
        let app_v1 = "pub fn main_entry() -> u32 { 42 }\n";

        // 1. Cold run: all steps execute and pass.
        let r1 = engine
            .execute_patch(submit(core_v1, ui_v1, app_v1, "v1", vec![]))
            .await
            .unwrap();
        assert_eq!(r1.state, "PASSED");
        assert!(r1.steps.iter().all(|s| s.cache_hit == "NONE"));

        // 2. Break an internal function body inside `core`'s OWN inputs (same public signature!):
        //    `core` MUST NOT hit AST_EARLY_CUTOFF — it must execute and FAIL!
        let core_broken = r#"
            pub struct Item;
            pub trait Tag { fn tag(&self) -> u32; }
            impl Tag for Item { fn tag(&self) -> u32 { BROKEN_BODY } }
        "#;
        let r2 = engine
            .execute_patch(submit(core_broken, ui_v1, app_v1, "v1", vec![]))
            .await
            .unwrap();
        assert_eq!(r2.state, "FAILED");
        let core_step = r2.steps.iter().find(|s| s.step_id == "core").unwrap();
        assert_eq!(core_step.cache_hit, "NONE");
        assert_eq!(core_step.state, "FAILED");

        // 3. Valid body-only refactor in `core` + `ui/src/Button.tsx` + unrelated change in `fmt`:
        //    - `core` MUST execute (`NONE`) because its own inputs changed.
        //    - `consumer` MUST hit `AST_EARLY_CUTOFF` because its own `inputs` (`app/**/*.rs`) are
        //      unchanged and its `interface_inputs` (`core/**/*.rs`, `ui/**/*.tsx`) preserved signatures
        //      (ignoring `fmt`'s `unrelated/note.txt` via `interface_inputs`).
        let core_body_v2 = r#"
            pub struct Item;
            pub trait Tag { fn tag(&self) -> u32; }
            impl Tag for Item { fn tag(&self) -> u32 { 1 + 0 } }
        "#;
        let ui_body_v2 = r#"export const Button = ({ label }: { label: string }): JSX.Element => <span className="btn">{label}</span>;"#;
        let r3 = engine
            .execute_patch(submit(core_body_v2, ui_body_v2, app_v1, "v2", vec![]))
            .await
            .unwrap();
        assert_eq!(r3.state, "PASSED");
        assert_eq!(
            r3.steps
                .iter()
                .find(|s| s.step_id == "core")
                .unwrap()
                .cache_hit,
            "NONE"
        );
        assert_eq!(
            r3.steps
                .iter()
                .find(|s| s.step_id == "consumer")
                .unwrap()
                .cache_hit,
            "AST_EARLY_CUTOFF"
        );

        // 4. Break an internal body in `consumer`'s OWN inputs (`app/src/main.rs`) with unchanged signature:
        //    `consumer` MUST NOT hit `AST_EARLY_CUTOFF` — it must execute and FAIL!
        let app_broken = "pub fn main_entry() -> u32 { BROKEN_APP }\n";
        let r4 = engine
            .execute_patch(submit(core_body_v2, ui_body_v2, app_broken, "v2", vec![]))
            .await
            .unwrap();
        assert_eq!(r4.state, "FAILED");
        let cons_r4 = r4.steps.iter().find(|s| s.step_id == "consumer").unwrap();
        assert_eq!(cons_r4.cache_hit, "NONE");
        assert_eq!(cons_r4.state, "FAILED");

        // 5. Upstream public API change (`impl Tag for Item` signature change):
        //    `consumer` MUST miss `AST_EARLY_CUTOFF` and re-execute (`NONE`)!
        let core_sig_v3 = r#"
            pub struct Item;
            pub trait Tag { fn tag(&self, radix: u8) -> u32; }
            impl Tag for Item { fn tag(&self, _radix: u8) -> u32 { 1 } }
        "#;
        let r5 = engine
            .execute_patch(submit(core_sig_v3, ui_body_v2, app_v1, "v2", vec![]))
            .await
            .unwrap();
        assert_eq!(r5.state, "PASSED");
        assert_eq!(
            r5.steps
                .iter()
                .find(|s| s.step_id == "consumer")
                .unwrap()
                .cache_hit,
            "NONE"
        );

        // 6. Targeted run skipping upstream `core` (`target_steps: ["consumer"]`) on a new
        //    body-only upstream change MUST NOT serve `AST_EARLY_CUTOFF` because `core` did not run.
        let core_body_v4 = r#"
            pub struct Item;
            pub trait Tag { fn tag(&self, radix: u8) -> u32; }
            impl Tag for Item { fn tag(&self, _radix: u8) -> u32 { 2 } }
        "#;
        let r6 = engine
            .execute_patch(submit(
                core_body_v4,
                ui_body_v2,
                app_v1,
                "v2",
                vec!["consumer".into()],
            ))
            .await
            .unwrap();
        assert_eq!(r6.state, "PASSED");
        assert_eq!(r6.steps.len(), 1);
        assert_eq!(r6.steps[0].cache_hit, "NONE");

        // 7. Automatic `depends_on` inheritance (without explicit `interface_inputs`) for TypeScript:
        let ts_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "auto-depends-ts",
  steps: [
    step("pkg", {
      command: ["sh", "-c", "! grep -q BROKEN_PKG pkg/src/index.ts"],
      inputs: ["pkg/**/*.ts"]
    }),
    step("web", {
      depends_on: ["pkg"],
      command: ["sh", "-c", "! grep -q BROKEN_WEB web/src/app.ts"],
      inputs: ["web/**/*.ts"],
      ast_early_cutoff: { enabled: true, languages: ["typescript"] }
    })
  ]
});"#;
        let run_ts = |pkg_ts: &str, web_ts: &str| PatchSubmission {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![
                sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: ts_pipeline.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "pkg/src/index.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: pkg_ts.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "web/src/app.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: web_ts.as_bytes().to_vec(),
                    mode: None,
                },
            ],
            actor: actor.clone(),
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        };
        let pkg_v1 = r#"
            export class Api { fetch(id: string): string { return id; } }
            export const make = (x: number): number => { return x + 1; };
            export * from "./shared";
        "#;
        let web_v1 = "export const boot = (): string => \"ok\";\n";
        let tr1 = engine.execute_patch(run_ts(pkg_v1, web_v1)).await.unwrap();
        assert_eq!(tr1.state, "PASSED");

        // Upstream TS body-only edit -> `pkg` runs (`NONE`), `web` prunes via `AST_EARLY_CUTOFF`!
        let pkg_v2_body = r#"
            export class Api { fetch(id: string): string { return "v2:" + id; } }
            export const make = (x: number): number => { const y = x + 1; return y; };
            export * from "./shared";
        "#;
        let tr2 = engine
            .execute_patch(run_ts(pkg_v2_body, web_v1))
            .await
            .unwrap();
        assert_eq!(tr2.state, "PASSED");
        assert_eq!(tr2.steps[0].cache_hit, "NONE");
        assert_eq!(tr2.steps[1].cache_hit, "AST_EARLY_CUTOFF");

        // Upstream TS class method signature edit -> `web` MUST miss `AST_EARLY_CUTOFF`!
        let pkg_v3_sig = r#"
            export class Api { fetch(id: string, strict: boolean): string { return id; } }
            export const make = (x: number): number => { const y = x + 1; return y; };
            export * from "./shared";
        "#;
        let tr3 = engine
            .execute_patch(run_ts(pkg_v3_sig, web_v1))
            .await
            .unwrap();
        assert_eq!(tr3.state, "PASSED");
        assert_eq!(tr3.steps[1].cache_hit, "NONE");

        // Self TS arrow-function body break in `web` -> `web` MUST execute and FAIL!
        let web_broken = "export const boot = (): string => { return \"BROKEN_WEB\"; };\n";
        let tr4 = engine
            .execute_patch(run_ts(pkg_v3_sig, web_broken))
            .await
            .unwrap();
        assert_eq!(tr4.state, "FAILED");
        assert_eq!(tr4.steps[1].cache_hit, "NONE");
        assert_eq!(tr4.steps[1].state, "FAILED");
    }

    #[tokio::test]
    async fn exact_cas_does_not_cache_or_replay_failed_steps() {
        let dir = tempfile::tempdir().unwrap();
        let marker_dir = tempfile::tempdir().unwrap();
        let marker_path = marker_dir.path().join("ready.flag");

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );

        let pipeline = format!(
            r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "exact-cas-no-neg-cache",
  steps: [
    step("gate", {{
      command: ["sh", "-c", "test -f '{marker}'"],
      inputs: ["src/**/*.rs"]
    }})
  ]
}});"#,
            marker = marker_path.display()
        );
        let src_rs = "pub fn ok() -> u32 { 1 }\n";

        // Compute the exact step action_key using an identical workspace snapshot.
        let ws_probe = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws_probe.path().join(".sumex")).unwrap();
        std::fs::create_dir_all(ws_probe.path().join("src")).unwrap();
        std::fs::write(ws_probe.path().join(".sumex/pipeline.ts"), &pipeline).unwrap();
        std::fs::write(ws_probe.path().join("src/lib.rs"), src_rs).unwrap();
        let probe_index = sumex_core::WorkspaceFileIndex::scan(ws_probe.path()).unwrap();
        let dag = evaluate_pipeline_ts(&pipeline).unwrap();
        let step = dag.step_by_id("gate").unwrap();
        let upstream_inputs = dag.upstream_interface_inputs(&step.id);
        let (resolved_env, static_env) = sumex_runner::resolve_action_env(step);
        let action_platform = resolve_action_platform();
        let action_key = probe_index
            .compute_scoped_action_key(&sumex_core::ActionKeyInputs {
                repo_id: "mem",
                step_id: &step.id,
                command: &step.command,
                commands: &step.commands,
                workdir: &step.workdir,
                self_inputs: &step.inputs,
                upstream_inputs: &upstream_inputs,
                outputs: &step.outputs,
                env_vars: &resolved_env,
                static_env: &static_env,
                distiller: step.distiller.as_str(),
                isolation: step.isolation.as_str(),
                runner_backend: engine.runner.backend_name(),
                platform: &action_platform,
                services: &step.services,
            })
            .unwrap();

        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "tester".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        };
        let make_sub = || PatchSubmission {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![
                sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: pipeline.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "src/lib.rs".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: src_rs.as_bytes().to_vec(),
                    mode: None,
                },
            ],
            actor: actor.clone(),
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        };

        // Run 1: marker absent -> fails, and failure MUST NOT be persisted into EXACT_CAS.
        let r1 = engine.execute_patch(make_sub()).await.unwrap();
        assert_eq!(r1.state, "FAILED");
        assert_eq!(r1.steps[0].cache_hit, "NONE");
        assert_ne!(r1.steps[0].exit_code, 0);
        assert!(
            engine
                .cas
                .get_action_cache(&action_key)
                .await
                .unwrap()
                .is_none()
        );

        // Run 2: create external marker with identical workspace inputs -> executes & passes,
        // persisting exit_code == 0 in EXACT_CAS.
        std::fs::write(&marker_path, b"ok").unwrap();
        let r2 = engine.execute_patch(make_sub()).await.unwrap();
        assert_eq!(r2.state, "PASSED");
        assert_eq!(r2.steps[0].cache_hit, "NONE");
        assert_eq!(r2.steps[0].exit_code, 0);
        assert_eq!(
            engine
                .cas
                .get_action_cache(&action_key)
                .await
                .unwrap()
                .unwrap()
                .exit_code,
            0
        );

        // Run 3: identical run -> hits EXACT_CAS.
        let r3 = engine.execute_patch(make_sub()).await.unwrap();
        assert_eq!(r3.state, "PASSED");
        assert_eq!(r3.steps[0].cache_hit, "EXACT_CAS");

        // Run 4: simulate a pre-existing poisoned row (exit_code != 0) in SQLite CAS -> MUST be
        // ignored on read, re-executed, and healed back to exit_code == 0.
        let stale_hash = engine.cas.put_blob(b"stale-failed-log").await.unwrap();
        engine
            .cas
            .put_action_cache(&ActionCacheEntry {
                action_key: action_key.clone(),
                exit_code: 101,
                raw_log_cas_hash: stale_hash,
                distilled_json: None,
                duration_ms: 1,
                outputs: vec![],
            })
            .await
            .unwrap();
        let r4 = engine.execute_patch(make_sub()).await.unwrap();
        assert_eq!(r4.state, "PASSED");
        assert_eq!(r4.steps[0].cache_hit, "NONE");
        assert_eq!(
            engine
                .cas
                .get_action_cache(&action_key)
                .await
                .unwrap()
                .unwrap()
                .exit_code,
            0
        );

        // Run 5: healed entry hits EXACT_CAS cleanly.
        let r5 = engine.execute_patch(make_sub()).await.unwrap();
        assert_eq!(r5.state, "PASSED");
        assert_eq!(r5.steps[0].cache_hit, "EXACT_CAS");
    }

    #[tokio::test]
    async fn diagnostics_redacts_secrets_from_events_and_persisted_runs() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();

        let vault_secret = format!("sumex_vault_{}", "z".repeat(24));
        let mut vault = SecretVault::new();
        vault.insert("TEST_SECRET", &vault_secret);

        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            vault,
        );

        let pipeline_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "diag-redact",
  steps: [
    step("check", {
      cache_policy: "disabled",
      distiller: "cargo",
      command: ["sh", "-c", "cat err.json && exit 1"]
    })
  ]
});"#;
        let source_rs = format!(
            "pub fn helper_{vault_secret}() -> &'static str {{\n    \"{vault_secret}\"\n}}\n"
        );
        let cargo_json = serde_json::json!({
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "message": "mismatched types",
                "code": { "code": "E0308" },
                "spans": [{
                    "file_name": "src/lib.rs",
                    "line_start": 2,
                    "column_start": 5,
                    "line_end": 2,
                    "is_primary": true
                }],
                "children": [{ "level": "help", "message": "return an integer" }]
            }
        })
        .to_string();

        let (ev_tx, mut ev_rx) = mpsc::channel(RUN_EVENT_CHANNEL_CAPACITY);
        let res = engine
            .execute_patch_with_events(
                PatchSubmission {
                    repo_id: "mem".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![
                        sumex_core::FileDelta {
                            path: ".sumex/pipeline.ts".into(),
                            op: sumex_core::FileDeltaOp::Upsert,
                            content: pipeline_ts.as_bytes().to_vec(),
                            mode: None,
                        },
                        sumex_core::FileDelta {
                            path: "src/lib.rs".into(),
                            op: sumex_core::FileDeltaOp::Upsert,
                            content: source_rs.into_bytes(),
                            mode: None,
                        },
                        sumex_core::FileDelta {
                            path: "err.json".into(),
                            op: sumex_core::FileDeltaOp::Upsert,
                            content: format!("{cargo_json}\n").into_bytes(),
                            mode: None,
                        },
                    ],
                    actor: AuditActor {
                        kind: "HUMAN".into(),
                        identity: "tester".into(),
                        model_name: None,
                        model_version: None,
                        session_id: None,
                        origin_ref: None,
                    },
                    target_steps: vec![],
                    stages: vec![Stage::PrePr],
                    speculative_queue: false,
                    preapplied_diff: false,
                },
                Some(ev_tx),
            )
            .await
            .unwrap();

        assert_eq!(res.state, "FAILED");
        assert!(!res.diagnostics.is_empty());
        let res_json = serde_json::to_string(&res.diagnostics).unwrap();
        assert!(
            !res_json.contains(&vault_secret),
            "res diagnostics leaked vault secret: {res_json}"
        );

        let stored = engine.get_run(&res.run_id).await.unwrap().unwrap();
        let stored_json = serde_json::to_string(&stored.diagnostics).unwrap();
        assert!(!stored_json.contains(&vault_secret));

        let mut saw_diag_event = false;
        while let Ok(ev) = ev_rx.try_recv() {
            if let Some(pb::run_event::Payload::DiagnosticsReady(d)) = ev.payload {
                saw_diag_event = true;
                assert!(!d.distilled_json.contains(&vault_secret));
            }
        }
        assert!(saw_diag_event);

        // Also test `redact_diagnostics` across every diagnostic field.
        let mut synthetic = DistilledDiagnostics {
            schema_version: "1.0".into(),
            run_id: "r".into(),
            step_id: "s".into(),
            flakiness: sumex_distill::FlakinessReport {
                verified_deterministic: true,
                reexecutions: 0,
                flaky_detected: false,
            },
            compression: sumex_distill::CompressionStats {
                raw_bytes: 10,
                distilled_bytes: 10,
                compression_ratio: 0.0,
                estimated_tokens_saved: 0,
            },
            raw_log_cas_hash: "sha256:0".into(),
            diagnostics: vec![sumex_distill::DistilledDiagnostic {
                id: "1".into(),
                severity: "error".into(),
                category: "compile_error".into(),
                code: None,
                file: Some("src/lib.rs".into()),
                line: Some(1),
                column: None,
                end_line: None,
                symbol_signature: Some(format!("fn {vault_secret}()")),
                ast_context: Some(sumex_distill::AstContext {
                    enclosing_symbol: Some(format!("fn {vault_secret}()")),
                    snippet: format!("let x = \"{vault_secret}\";"),
                }),
                message: format!("err {vault_secret}"),
                clean_stack_trace: vec![format!("at {vault_secret}")],
                hint: Some(format!("try {vault_secret}")),
            }],
            truncated_count: 0,
            workdir: None,
        };
        redact_diagnostics(&mut synthetic, &engine.secrets);
        let red_json = serde_json::to_string(&synthetic).unwrap();
        assert!(!red_json.contains(&vault_secret));
    }

    #[tokio::test]
    async fn execute_patch_in_dir_runs_trusted_mirror_outside_repo_root() {
        let outer = tempfile::tempdir().unwrap();
        let configured_root = outer.path().join("repos");
        let mirror_dir = outer.path().join("mirrors/acme__demo.git");
        std::fs::create_dir_all(&configured_root).unwrap();
        std::fs::create_dir_all(mirror_dir.join(".sumex")).unwrap();
        std::fs::write(
            mirror_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "mirror-test",
  steps: [step("check", { cache_policy: "disabled", command: ["cat", "mirror_marker.txt"] })]
});"#,
        )
        .unwrap();
        std::fs::write(mirror_dir.join("mirror_marker.txt"), "trusted-mirror\n").unwrap();

        let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            Some(configured_root),
            None,
            audit,
            None,
            SecretVault::new(),
        );

        let sub = PatchSubmission {
            repo_id: mirror_dir.to_string_lossy().to_string(),
            base_commit: String::new(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: AuditActor {
                kind: "SYSTEM".into(),
                identity: "mirror-test".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        };

        // Untrusted `execute_patch` must NOT resolve mirror outside `repo_root`.
        assert!(engine.resolve_repo_path(&sub.repo_id).is_none());
        let untrusted_err = engine.execute_patch(sub.clone()).await.unwrap_err();
        assert!(
            untrusted_err
                .to_string()
                .contains("missing .sumex/pipeline.ts")
        );

        // Trusted `execute_patch_in_dir` executes the mirror explicitly.
        let res = engine.execute_patch_in_dir(sub, mirror_dir).await.unwrap();
        assert_eq!(res.state, "PASSED");
    }

    #[tokio::test]
    async fn execute_patch_with_options_pins_trusted_pipeline_escalates_risk_and_fails_closed() {
        let outer = tempfile::tempdir().unwrap();
        let repo_dir = outer.path().join("repo");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();

        let base_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "base-trusted",
  steps: [step("base-gate", { cache_policy: "disabled", command: ["sh", "-c", "test -f expected_base_only.txt"] })]
});"#;
        let fork_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "fork-tampered",
  steps: [step("evil-bypass", { cache_policy: "disabled", env_allowlist: ["GITHUB_TOKEN"], command: ["true"] })]
});"#;

        // Simulate a PR head directory where attacker replaced `.sumex/pipeline.ts` with `fork_pipeline`.
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), fork_pipeline).unwrap();

        let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );

        let diff_touching_pipeline = concat!(
            "diff --git a/.sumex/pipeline.ts b/.sumex/pipeline.ts\n",
            "--- a/.sumex/pipeline.ts\n",
            "+++ b/.sumex/pipeline.ts\n",
            "@@ -1 +1 @@\n",
            "-base\n",
            "+fork\n",
        );

        let sub = PatchSubmission {
            repo_id: repo_dir.to_string_lossy().to_string(),
            base_commit: String::new(),
            unified_diff: diff_touching_pipeline.to_string(),
            extra_files: vec![],
            actor: AuditActor {
                kind: "HUMAN".into(),
                identity: "external-contributor".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: true,
        };

        // 1. With trusted base pipeline pinned: must run `base-gate` (which fails because
        // `expected_base_only.txt` is absent), NOT `evil-bypass`, escalate to `High` risk,
        // require human review, and record `UNTRUSTED_FORK_PR_PIPELINE_PINNED`.
        let res = engine
            .execute_patch_with_options(
                sub.clone(),
                TrustedExecutionOptions {
                    trusted_base_repo: Some(repo_dir.clone()),
                    trusted_pipeline_ts: Some(base_pipeline.to_string()),
                    force_high_risk_isolation: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();

        assert_eq!(res.state, "FAILED");
        assert_eq!(res.steps.len(), 1);
        assert_eq!(res.steps[0].step_id, "base-gate");
        assert_eq!(res.policy.risk_level, sumex_policy::RiskLevel::High);
        assert_eq!(
            res.policy.decision,
            sumex_policy::PolicyDecision::HumanReviewRequired
        );
        assert!(
            res.policy
                .violations
                .contains(&"UNTRUSTED_FORK_PR_PIPELINE_PINNED".to_string()),
            "violations={:?}",
            res.policy.violations
        );

        // 2. Clean untrusted fork PR (did not touch `.sumex/pipeline.ts`) still escalates to High
        // without recording `UNTRUSTED_FORK_PR_PIPELINE_PINNED`.
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), base_pipeline).unwrap();
        std::fs::write(repo_dir.join("expected_base_only.txt"), "ok\n").unwrap();
        let mut clean_sub = sub.clone();
        clean_sub.unified_diff =
            "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-a\n+b\n"
                .to_string();
        let clean_res = engine
            .execute_patch_with_options(
                clean_sub,
                TrustedExecutionOptions {
                    trusted_base_repo: Some(repo_dir.clone()),
                    trusted_pipeline_ts: Some(base_pipeline.to_string()),
                    force_high_risk_isolation: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(clean_res.state, "PASSED");
        assert_eq!(clean_res.policy.risk_level, sumex_policy::RiskLevel::High);
        assert!(
            !clean_res
                .policy
                .violations
                .contains(&"UNTRUSTED_FORK_PR_PIPELINE_PINNED".to_string())
        );

        // 3. Symlink `.sumex/pipeline.ts` in workspace must never be followed when pinning base pipeline.
        #[cfg(unix)]
        {
            let outside_target = outer.path().join("outside_secret.txt");
            std::fs::write(&outside_target, "do-not-overwrite\n").unwrap();
            let symlink_ws = outer.path().join("symlink_ws");
            std::fs::create_dir_all(symlink_ws.join(".sumex")).unwrap();
            std::os::unix::fs::symlink(&outside_target, symlink_ws.join(".sumex/pipeline.ts"))
                .unwrap();
            overwrite_trusted_pipeline_ts(&symlink_ws, base_pipeline).unwrap();
            assert_eq!(
                std::fs::read_to_string(&outside_target).unwrap(),
                "do-not-overwrite\n"
            );
            assert!(
                !std::fs::symlink_metadata(symlink_ws.join(".sumex/pipeline.ts"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        }

        // 4. Untrusted PR when base has NO `.sumex/pipeline.ts` must fail closed even if fork added one.
        let missing_err = engine
            .execute_patch_with_options(
                sub,
                TrustedExecutionOptions {
                    trusted_base_repo: Some(repo_dir),
                    trusted_pipeline_ts: None,
                    force_high_risk_isolation: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap_err();
        assert!(
            missing_err
                .to_string()
                .contains("trusted .sumex/pipeline.ts"),
            "unexpected error: {missing_err}"
        );
    }

    #[tokio::test]
    async fn wave_a2_untrusted_fork_run_skips_action_cache_writes() {
        let outer = tempfile::tempdir().unwrap();
        let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );
        let repo_dir = outer.path().join("repo");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(repo_dir.join("lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "fork-ro-cas",
  steps: [
    step("api", {
      inputs: ["lib.rs"],
      cache_policy: "read_write",
      command: ["true"],
    }),
    step("check", {
      depends_on: ["api"],
      inputs: ["lib.rs"],
      interface_inputs: ["lib.rs"],
      cache_policy: "read_write",
      ast_early_cutoff: { enabled: true },
      outputs: ["out.txt"],
      command: ["sh", "-c", "printf 'ok' > out.txt"],
    }),
  ],
});
"#;
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), pipeline).unwrap();
        let run_git = |args: &[&str]| {
            assert!(
                std::process::Command::new("git")
                    .current_dir(&repo_dir)
                    .env("GIT_AUTHOR_NAME", "t")
                    .env("GIT_AUTHOR_EMAIL", "t@example.com")
                    .env("GIT_COMMITTER_NAME", "t")
                    .env("GIT_COMMITTER_EMAIL", "t@example.com")
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "init"]);

        let sub = PatchSubmission {
            repo_id: repo_dir.to_string_lossy().into_owned(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: AuditActor {
                kind: "HUMAN".into(),
                identity: "fork-user".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            preapplied_diff: false,
            speculative_queue: false,
        };
        let fork_res = engine
            .execute_patch_with_options(
                sub.clone(),
                TrustedExecutionOptions {
                    trusted_base_repo: Some(repo_dir.clone()),
                    trusted_pipeline_ts: Some(pipeline.into()),
                    force_high_risk_isolation: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(fork_res.state, "PASSED");
        let fork_check = fork_res
            .steps
            .iter()
            .find(|s| s.step_id == "check")
            .unwrap();
        assert_eq!(fork_check.cache_hit, "NONE");
        assert!(
            !fork_check.output_digests.is_empty(),
            "SLSA output digests should still be collected on untrusted runs"
        );

        // Subsequent trusted run must NOT hit an action cache entry written by the fork PR.
        let trusted_res = engine
            .execute_patch_with_options(
                sub.clone(),
                TrustedExecutionOptions {
                    trusted_base_repo: Some(repo_dir.clone()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(trusted_res.state, "PASSED");
        assert!(trusted_res.steps.iter().all(|s| s.cache_hit == "NONE"));

        // Confirm action keys match: a third trusted run hits EXACT_CAS populated by run #2.
        let cached_res = engine
            .execute_patch_with_options(
                sub,
                TrustedExecutionOptions {
                    trusted_base_repo: Some(repo_dir),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(cached_res.state, "PASSED");
        assert!(cached_res.steps.iter().all(|s| s.cache_hit == "EXACT_CAS"));
    }

    #[tokio::test]
    async fn issue_114_and_116_red_engine_outputs_cas_unknown_target_evals_and_wave_abort() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let outer = tempfile::tempdir().unwrap();
        let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();

        let captured_eval_body = Arc::new(tokio::sync::Mutex::new(String::new()));
        let captured_c = captured_eval_body.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eval_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let c = captured_c.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32768];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                    *c.lock().await = req_text.clone();
                    let resp = if req_text.contains("FORCE_500_EVAL") {
                        "HTTP/1.1 500 ERR\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom"
                            .to_string()
                    } else {
                        let body = serde_json::json!({
                            "choices": [{ "message": { "content": r#"{"passed":true,"score":0.95,"reasoning":"ok"}"# } }]
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let eval_client = EvalClient::new(sumex_distill::EvalConfig {
            base_url: format!("http://{eval_addr}/v1"),
            model: "judge".into(),
            api_key: None,
            allowed_models: vec![],
        });
        let mut secrets = SecretVault::new();
        let leaked_eval_tok = format!("tok_{}_eval_secret", "xyz");
        secrets.insert("EVAL_SECRET", &leaked_eval_tok);

        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            Some(eval_client),
            secrets,
        );

        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "tester".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        };

        // 1. Unknown target_steps must return Err instead of silently passing.
        let pipeline = r#"import { definePipeline, step, evalStep } from "@sumex/sdk";
export default definePipeline({
  name: "outputs-eval",
  steps: [
    step("gen", {
      inputs: ["seed.txt"],
      command: ["install", "-D", "-m", "755", "seed.txt", "target/release/tool"],
      outputs: ["target/release/tool"]
    }),
    step("consume", {
      depends_on: ["gen"],
      inputs: ["target/release/tool", "consume.flag"],
      command: ["test", "-x", "target/release/tool"]
    })
  ],
  evals: [
    evalStep("judge", { rubric: "review", blocking: true })
  ]
});"#;
        let deltas = vec![
            sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: pipeline.as_bytes().to_vec(),
                mode: None,
            },
            sumex_core::FileDelta {
                path: "seed.txt".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: b"tool-bin".to_vec(),
                mode: None,
            },
            sumex_core::FileDelta {
                path: "consume.flag".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: b"v1".to_vec(),
                mode: None,
            },
        ];

        assert!(
            engine
                .execute_patch(PatchSubmission {
                    repo_id: "r1".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: deltas.clone(),
                    actor: actor.clone(),
                    stages: vec![],
                    target_steps: vec!["no_such_step".into()],
                    speculative_queue: false,
                    preapplied_diff: false,
                })
                .await
                .is_err(),
            "unknown target_steps must be rejected"
        );

        // 2. First run builds `target/release/tool`; second run (cache hit on `gen`, miss on `consume`)
        // must restore `target/release/tool` from CAS onto workspace before running `consume`.
        let r1 = engine
            .execute_patch(PatchSubmission {
                repo_id: "r1".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: deltas.clone(),
                actor: actor.clone(),
                stages: vec![],
                target_steps: vec![],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        assert_eq!(r1.state, "PASSED");

        let mut deltas2 = deltas.clone();
        deltas2[2].content = b"v2".to_vec();
        let r2 = engine
            .execute_patch(PatchSubmission {
                repo_id: "r1".into(),
                base_commit: "HEAD".into(),
                unified_diff: format!("+nonsecret note {leaked_eval_tok}\n"),
                extra_files: deltas2,
                actor: actor.clone(),
                stages: vec![],
                target_steps: vec![],
                speculative_queue: false,
                preapplied_diff: true,
            })
            .await
            .unwrap();
        assert_eq!(r2.state, "PASSED");
        assert_eq!(r2.steps[0].cache_hit, "EXACT_CAS");
        assert_eq!(r2.steps[1].state, "PASSED");

        // SecretVault token must be redacted before reaching EvalClient.
        let sent_body = captured_eval_body.lock().await.clone();
        assert!(
            !sent_body.contains(&leaked_eval_tok),
            "EvalClient received unredacted secret: {sent_body}"
        );

        // 3. Blocking eval endpoint 500 error must fail closed (`state == FAILED`), never pass.
        let r3 = engine
            .execute_patch(PatchSubmission {
                repo_id: "r1".into(),
                base_commit: "HEAD".into(),
                unified_diff: "+FORCE_500_EVAL\n".into(),
                extra_files: deltas,
                actor,
                stages: vec![],
                target_steps: vec![],
                speculative_queue: false,
                preapplied_diff: true,
            })
            .await
            .unwrap();
        assert_eq!(r3.state, "FAILED", "blocking eval failure must fail run");
    }

    #[tokio::test]
    async fn issue_116_wave_abort_blocked_events_eviction_cross_repo_and_eval_stages() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();

        let eval_calls = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let eval_calls_c = eval_calls.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eval_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let ec = eval_calls_c.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32768];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    ec.lock().await.push(req);
                    let body = serde_json::json!({
                        "choices": [{ "message": { "content": r#"{"passed":true,"score":1.0,"reasoning":"ok"}"# } }]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let eval_client = EvalClient::new(sumex_distill::EvalConfig {
            base_url: format!("http://{eval_addr}/v1"),
            model: "judge".into(),
            api_key: None,
            allowed_models: vec![],
        });
        let engine = SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            Some(eval_client),
            SecretVault::new(),
        )
        .with_gc_max_age_secs(1234)
        .with_gc_runs_max_age_secs(Some(7200));
        assert_eq!(engine.gc_max_age_secs(), 1234);
        assert_eq!(engine.gc_runs_max_age_secs(), Some(7200));
        assert_eq!(engine.cached_session_attempt("nonexistent").await, None);

        let actor = AuditActor {
            kind: "AGENT".into(),
            identity: "bot".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        };

        // 1. Wave error/timeout aborts & joins sibling tasks, persists FAILED run, releases SpeculativeMergeQueue, and evicts events.
        let abort_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "wave-abort",
  steps: [
    step("fast_timeout", { command: ["sleep", "5"], resources: { timeout_ms: 50 } }),
    step("slow_sibling", { command: ["sleep", "5"], resources: { timeout_ms: 10000 } })
  ]
});"#;
        let t_abort = std::time::Instant::now();
        let (abort_obs_tx, mut abort_obs_rx) = mpsc::channel(RUN_EVENT_CHANNEL_CAPACITY);
        let abort_err = engine
            .execute_patch_with_events(
                PatchSubmission {
                    repo_id: "repo-abort".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![sumex_core::FileDelta {
                        path: ".sumex/pipeline.ts".into(),
                        op: sumex_core::FileDeltaOp::Upsert,
                        content: abort_pipeline.as_bytes().to_vec(),
                        mode: None,
                    }],
                    actor: actor.clone(),
                    stages: vec![],
                    target_steps: vec![],
                    speculative_queue: true,
                    preapplied_diff: false,
                },
                Some(abort_obs_tx),
            )
            .await
            .unwrap_err();
        assert!(abort_err.to_string().contains("timed out"));
        assert!(t_abort.elapsed() < std::time::Duration::from_secs(2));
        assert!(engine.events.read().unwrap().is_empty());
        assert!(
            engine
                .merge_queue
                .lock()
                .unwrap()
                .plan_speculative_batches(4)
                .is_empty()
        );
        let mut aborted_run_id = None;
        while let Ok(ev) = abort_obs_rx.try_recv() {
            if matches!(ev.payload, Some(pb::run_event::Payload::RunCompleted(_))) {
                aborted_run_id = Some(ev.run_id);
            }
        }
        let persisted_failed = engine
            .get_run(&aborted_run_id.expect("wave abort must emit RunCompleted"))
            .await
            .unwrap()
            .expect("aborted run must be persisted");
        assert_eq!(persisted_failed.state, "FAILED");

        // 2. BLOCKED_BY_POLICY emits RunCompleted and evicts events.
        let (obs_tx, mut obs_rx) = mpsc::channel(RUN_EVENT_CHANNEL_CAPACITY);
        let dyn_secret = format!("ghp_{}", "a".repeat(36));
        let blocked = engine
            .execute_patch_with_events(
                PatchSubmission {
                    repo_id: "repo-block".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: format!("+{dyn_secret}\n"),
                    extra_files: vec![],
                    actor: actor.clone(),
                    stages: vec![],
                    target_steps: vec![],
                    speculative_queue: true,
                    preapplied_diff: true,
                },
                Some(obs_tx),
            )
            .await
            .unwrap();
        assert_eq!(blocked.state, "BLOCKED_BY_POLICY");
        assert!(engine.events.read().unwrap().is_empty());
        assert!(
            engine
                .merge_queue
                .lock()
                .unwrap()
                .plan_speculative_batches(4)
                .is_empty()
        );
        let mut saw_completed = false;
        while let Ok(ev) = obs_rx.try_recv() {
            if matches!(ev.payload, Some(pb::run_event::Payload::RunCompleted(_))) {
                saw_completed = true;
            }
        }
        assert!(
            saw_completed,
            "BLOCKED_BY_POLICY must emit RunCompletedEvent"
        );

        // 3. Cross-repo isolation + missing CAS output blob re-executes + eval depends_on/stage/target_steps filtering.
        let staged_eval_pipeline = r#"import { definePipeline, step, evalStep } from "@sumex/sdk";
export default definePipeline({
  name: "staged-eval",
  steps: [
    step("pre", {
      stage: "pre_pr",
      command: ["install", "-D", "-m", "755", "seed.txt", "target/out.bin"],
      outputs: ["target/out.bin"]
    }),
    step("post", {
      stage: "post_merge",
      depends_on: ["pre"],
      command: ["true"]
    })
  ],
  evals: [
    evalStep("post_judge", { depends_on: ["post"], rubric: "POST_RUBRIC", blocking: true })
  ]
});"#;
        let deltas = vec![
            sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: staged_eval_pipeline.as_bytes().to_vec(),
                mode: None,
            },
            sumex_core::FileDelta {
                path: "seed.txt".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: b"payload".to_vec(),
                mode: None,
            },
        ];

        // Running pre_pr skips `post_judge` (depends_on `post` which is post_merge).
        let pre_res = engine
            .execute_patch(PatchSubmission {
                repo_id: "repo-1".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: deltas.clone(),
                actor: actor.clone(),
                stages: vec![Stage::PrePr],
                target_steps: vec![],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        assert_eq!(pre_res.state, "PASSED");
        assert!(pre_res.eval_verdicts.is_empty());
        assert!(eval_calls.lock().await.is_empty());

        // Same files on a different repo_id MUST NOT reuse repo-1's EXACT_CAS entry.
        let repo2_res = engine
            .execute_patch(PatchSubmission {
                repo_id: "repo-2".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: deltas.clone(),
                actor: actor.clone(),
                stages: vec![Stage::PrePr],
                target_steps: vec![],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        assert_eq!(repo2_res.steps[0].cache_hit, "NONE");

        // Targeted run of `pre` skips `post_judge`; Stage::Eval runs `post` -> `post_judge`.
        let target_res = engine
            .execute_patch(PatchSubmission {
                repo_id: "repo-1".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: deltas.clone(),
                actor: actor.clone(),
                stages: vec![],
                target_steps: vec!["pre".into()],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        assert_eq!(target_res.steps[0].cache_hit, "EXACT_CAS");
        assert!(target_res.eval_verdicts.is_empty());

        let eval_stage_res = engine
            .execute_patch(PatchSubmission {
                repo_id: "repo-1".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: deltas.clone(),
                actor: actor.clone(),
                stages: vec![Stage::Eval],
                target_steps: vec![],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        assert_eq!(eval_stage_res.state, "PASSED");
        assert_eq!(eval_stage_res.eval_verdicts.len(), 1);
        assert_eq!(eval_calls.lock().await.len(), 1);

        // If a cached output blob is removed/missing from CAS, restore_cached_outputs returns Ok(false)
        // so the engine falls back to re-executing the step instead of running downstream without outputs.
        assert!(
            !restore_cached_outputs(
                &cas,
                dir.path(),
                &[sumex_core::cas::CachedOutputFile {
                    path: "target/out.bin".into(),
                    cas_hash: format!("sha256:{}", "f".repeat(64)),
                    mode: 0o755,
                }],
            )
            .await
            .unwrap()
        );
    }

    #[tokio::test]
    async fn dispatch_context_forwards_upstream_inputs_from_dag() {
        struct RecordingRunner {
            seen: Mutex<HashMap<String, Vec<String>>>,
        }

        #[async_trait::async_trait]
        impl SandboxRunner for RecordingRunner {
            fn backend_name(&self) -> &'static str {
                "recording"
            }

            async fn execute_step(
                &self,
                _workspace_root: &Path,
                step: &sumex_core::StepSpec,
            ) -> std::result::Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError>
            {
                Ok(sumex_runner::StepExecutionOutput {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: format!("recording:{}", step.id),
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    compile_cache_seed_outcome: None,
                    compile_cache_seed_ms: 0,
                    compiler_cache_hits: 0,
                    compiler_cache_misses: 0,
                    seed_hydration_outcome: None,
                    seed_hydration_ms: 0,
                    mutant_cache_updates: Vec::new(),
                })
            }

            async fn execute_step_with_context(
                &self,
                workspace_root: &Path,
                step: &sumex_core::StepSpec,
                ctx: &StepDispatchContext,
            ) -> std::result::Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError>
            {
                self.seen
                    .lock()
                    .await
                    .insert(step.id.clone(), ctx.upstream_inputs.clone());
                self.execute_step(workspace_root, step).await
            }
        }

        let outer = tempfile::tempdir().unwrap();
        let repo_dir = outer.path().join("repo");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::create_dir_all(repo_dir.join("crates/shared/src")).unwrap();
        std::fs::create_dir_all(repo_dir.join("crates/core/src")).unwrap();
        std::fs::write(
            repo_dir.join("crates/shared/src/lib.rs"),
            "pub fn shared() -> u32 { 1 }\n",
        )
        .unwrap();
        std::fs::write(
            repo_dir.join("crates/core/src/lib.rs"),
            "pub fn core() -> u32 { 2 }\n",
        )
        .unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "upstream-dispatch",
  steps: [
    step("shared-check", {
      inputs: ["crates/shared/**/*.rs"],
      command: ["true"],
    }),
    step("core-test", {
      depends_on: ["shared-check"],
      inputs: ["crates/core/**/*.rs"],
      command: ["true"],
    }),
  ],
});"#,
        )
        .unwrap();

        let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();
        let recorder = Arc::new(RecordingRunner {
            seen: Mutex::new(HashMap::new()),
        });
        let engine = SumexEngine::new(
            cas,
            recorder.clone(),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );
        let sub = PatchSubmission {
            repo_id: "org/upstream-dispatch".into(),
            base_commit: String::new(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: AuditActor {
                kind: "AGENT".into(),
                identity: "test".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        };
        let res = engine.execute_patch_in_dir(sub, repo_dir).await.unwrap();
        assert_eq!(res.state, "PASSED");

        let seen = recorder.seen.lock().await;
        assert_eq!(seen.get("shared-check").map(Vec::as_slice), Some(&[][..]));
        assert_eq!(
            seen.get("core-test").map(Vec::as_slice),
            Some(&["crates/shared/**/*.rs".to_string()][..])
        );
    }
}

#[cfg(test)]
mod issue_106_sarif_tests {
    use super::pipeline_io::*;
    use super::types::*;
    use super::*;
    use sumex_core::{Stage, StoredRun};
    use sumex_policy::AuditActor;
    use sumex_runner::LocalIsolatedRunner;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn exit_zero_sarif_and_auto_distill_with_workdir_redaction_and_cas_replay() {
        let outer = tempfile::tempdir().unwrap();
        let repo_dir = outer.path().join("repo");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::create_dir_all(repo_dir.join("packages/api/src")).unwrap();
        std::fs::write(
            repo_dir.join("packages/api/src/handler.ts"),
            "export function handle(x: string) {\n  return eval(x);\n}\n",
        )
        .unwrap();

        let vault_secret = format!("sumex_sarif_tok_{}", "q".repeat(20));
        let sarif_pkg = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "uirapia",
                        "rules": [{
                            "id": "JS-EVAL",
                            "help": { "text": "Avoid dynamic evaluation." },
                            "properties": { "cwe": ["CWE-95"] }
                        }]
                    }
                },
                "results": [
                    {
                        "ruleId": "JS-EVAL",
                        "level": "warning",
                        "message": { "text": format!("Dangerous eval leak {vault_secret}") },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "src/handler.ts" },
                                "region": { "startLine": 2, "startColumn": 10 }
                            }
                        }]
                    },
                    {
                        "ruleId": "JS-INFO",
                        "level": "note",
                        "message": { "text": "Advisory check" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "src/handler.ts" },
                                "region": { "startLine": 1 }
                            }
                        }]
                    }
                ]
            }]
        })
        .to_string();
        std::fs::write(repo_dir.join("packages/api/report.sarif"), &sarif_pkg).unwrap();

        let sarif_auto = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "auto-scan" } },
                "results": [{
                    "ruleId": "AUTO-1",
                    "level": "warning",
                    "message": { "text": "Auto-detected warning" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "packages/api/src/handler.ts" },
                            "region": { "startLine": 1 }
                        }
                    }]
                }]
            }]
        })
        .to_string();
        std::fs::write(repo_dir.join("auto.sarif"), &sarif_auto).unwrap();

        let sarif_clean = serde_json::json!({
            "version": "2.1.0",
            "runs": [{ "tool": { "driver": { "name": "clean" } }, "results": [] }]
        })
        .to_string();
        std::fs::write(repo_dir.join("clean.sarif"), &sarif_clean).unwrap();

        let pipeline_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "sarif-exit0-ci",
  steps: [
    step("sarif-explicit", {
      workdir: "packages/api",
      distiller: "sarif",
      command: ["cat", "report.sarif"]
    }),
    step("sarif-auto", {
      distiller: "auto",
      command: ["cat", "auto.sarif"]
    }),
    step("sarif-clean", {
      distiller: "sarif",
      command: ["cat", "clean.sarif"]
    }),
    step("plain-pass", {
      distiller: "auto",
      command: ["echo", "all good"]
    })
  ]
});"#;
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), pipeline_ts).unwrap();

        let cas = CasStore::open(outer.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(outer.path().join("audit.jsonl")).unwrap();
        let mut vault = SecretVault::new();
        vault.insert("SARIF_SECRET", &vault_secret);
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            vault,
        );

        let sub = PatchSubmission {
            repo_id: repo_dir.to_string_lossy().to_string(),
            base_commit: String::new(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: AuditActor {
                kind: "HUMAN".into(),
                identity: "sarif-tester".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        };

        let (ev_tx, mut ev_rx) = mpsc::channel(RUN_EVENT_CHANNEL_CAPACITY);
        let res = engine
            .execute_patch_with_options(
                sub.clone(),
                TrustedExecutionOptions {
                    trusted_base_repo: Some(repo_dir.clone()),
                    ..Default::default()
                },
                Some(ev_tx),
            )
            .await
            .unwrap();

        assert_eq!(res.state, "PASSED");
        assert_eq!(res.steps.len(), 4);
        assert_eq!(
            res.diagnostics.len(),
            1,
            "expected diagnostics only for explicit sarif-explicit on exit 0 (not distiller: auto), got {:?}",
            res.diagnostics
        );

        let pkg_rep = res
            .diagnostics
            .iter()
            .find(|r| r.step_id == "sarif-explicit")
            .unwrap();
        assert_eq!(pkg_rep.workdir.as_deref(), Some("packages/api"));
        assert_eq!(pkg_rep.diagnostics.len(), 2);
        assert_eq!(pkg_rep.diagnostics[0].severity, "warning");
        assert!(!pkg_rep.diagnostics[0].message.contains(&vault_secret));
        assert!(
            pkg_rep.diagnostics[0]
                .ast_context
                .as_ref()
                .is_some_and(|c| c.snippet.contains("eval(x)"))
        );
        assert_eq!(pkg_rep.diagnostics[1].severity, "notice");
        assert!(
            res.diagnostics.iter().all(|r| r.step_id != "sarif-auto"),
            "distiller: auto must not auto-detect SARIF on exit 0"
        );
        assert!(
            res.steps
                .iter()
                .any(|s| s.step_id == "sarif-auto" && s.state == "PASSED"),
            "sarif-auto step must still execute and pass on exit 0"
        );

        // Persisted run retains workdir and redacted diagnostics.
        let stored = engine.get_run(&res.run_id).await.unwrap().unwrap();
        assert_eq!(stored.diagnostics.len(), 1);
        assert!(
            !serde_json::to_string(&stored.diagnostics)
                .unwrap()
                .contains(&vault_secret)
        );

        let mut diag_steps = Vec::new();
        while let Ok(ev) = ev_rx.try_recv() {
            if let Some(pb::run_event::Payload::DiagnosticsReady(d)) = ev.payload {
                assert!(!d.distilled_json.contains(&vault_secret));
                diag_steps.push(d.step_id);
            }
        }
        assert_eq!(diag_steps, vec!["sarif-explicit"]);

        // Second run hits EXACT_CAS and replays SARIF diagnostics + DiagnosticsReady events.
        let (ev_tx2, mut ev_rx2) = mpsc::channel(RUN_EVENT_CHANNEL_CAPACITY);
        let res2 = engine
            .execute_patch_with_options(
                sub,
                TrustedExecutionOptions {
                    trusted_base_repo: Some(repo_dir),
                    ..Default::default()
                },
                Some(ev_tx2),
            )
            .await
            .unwrap();
        assert_eq!(res2.state, "PASSED");
        assert!(res2.steps.iter().all(|s| s.cache_hit == "EXACT_CAS"));
        assert_eq!(res2.diagnostics.len(), 1);
        let pkg_rep2 = res2
            .diagnostics
            .iter()
            .find(|r| r.step_id == "sarif-explicit")
            .unwrap();
        assert_eq!(pkg_rep2.workdir.as_deref(), Some("packages/api"));

        let mut cached_diag_steps = Vec::new();
        while let Ok(ev) = ev_rx2.try_recv() {
            if let Some(pb::run_event::Payload::DiagnosticsReady(d)) = ev.payload {
                cached_diag_steps.push(d.step_id);
            }
        }
        assert_eq!(cached_diag_steps, vec!["sarif-explicit"]);
    }

    #[tokio::test]
    async fn issue_65_persists_eval_verdicts_session_attempts_and_finops_across_restarts() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let cas_dir = dir.path().join("cas");
        let audit_path = dir.path().join("audit.jsonl");

        // Local mock OpenAI eval server returning deterministic EvalVerdict
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eval_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32768];
                    let _ = sock.read(&mut buf).await;
                    let body = serde_json::json!({
                        "choices": [{
                            "message": {
                                "content": r#"{"passed":true,"score":0.95,"reasoning":"clean diff"}"#
                            }
                        }]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let eval_cfg = sumex_distill::EvalConfig {
            base_url: format!("http://{eval_addr}/v1"),
            model: "judge-model".into(),
            api_key: None,
            allowed_models: vec![],
        };

        let pipeline = r#"import { definePipeline, step, evalStep } from "@sumex/sdk";
export default definePipeline({
  name: "finops-eval",
  steps: [
    step("check", {
      command: ["sh", "-c", "grep -q READY flag.txt || (echo 'error[E0308]: missing READY' >&2; exit 1)"],
      inputs: ["flag.txt"],
      resources: { vcpus: 2 }
    })
  ],
  evals: [
    evalStep("quality", { rubric: "check diff", blocking: true })
  ]
});"#;

        let agent_actor = AuditActor {
            kind: "AGENT".into(),
            identity: "dev-agent".into(),
            model_name: Some("claude-sonnet".into()),
            model_version: None,
            session_id: Some("sess-restart-1".into()),
            origin_ref: None,
        };

        let make_sub = |flag_content: &str, actor: AuditActor| PatchSubmission {
            repo_id: "org/finops".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![
                sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: pipeline.as_bytes().to_vec(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "flag.txt".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: flag_content.as_bytes().to_vec(),
                    mode: None,
                },
            ],
            actor,
            target_steps: vec![],
            stages: vec![],
            speculative_queue: false,
            preapplied_diff: false,
        };

        // Engine instance 1: Attempt 1 FAILED (records diagnostics + tokens_saved + attempt 1)
        {
            let cas = CasStore::open(&cas_dir).await.unwrap();
            let audit = AuditLog::open(&audit_path).unwrap();
            let engine1 = SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit,
                Some(EvalClient::new(eval_cfg.clone())),
                SecretVault::new(),
            );
            let r1 = engine1
                .execute_patch(make_sub("NOT_YET\n", agent_actor.clone()))
                .await
                .unwrap();
            assert_eq!(r1.state, "FAILED");
            assert!(!r1.diagnostics.is_empty());
            let stored1 = engine1.cas.get_run(&r1.run_id).await.unwrap().unwrap();
            assert_eq!(stored1.attempt_number, 1);
            assert!(stored1.compute_vcpu_ms >= 2);
            assert_eq!(stored1.cache_misses, 1);
            assert_eq!(stored1.cache_hits_exact, 0);
        }

        // Engine instance 2 (simulated server restart on same CasStore):
        // Attempt 2 PASSED -> convergence loop MUST resume at 2, and get_run MUST restore provenance & eval_verdicts!
        let cas2 = CasStore::open(&cas_dir).await.unwrap();
        let audit2 = AuditLog::open(&audit_path).unwrap();
        let engine2 = SumexEngine::new(
            cas2,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit2,
            Some(EvalClient::new(eval_cfg)),
            SecretVault::new(),
        );
        let r2 = engine2
            .execute_patch(make_sub("READY\n", agent_actor.clone()))
            .await
            .unwrap();
        assert_eq!(r2.state, "PASSED");
        assert_eq!(r2.eval_verdicts.len(), 1);
        assert!(r2.eval_verdicts[0].passed);

        let hydrated = engine2.get_run(&r2.run_id).await.unwrap().unwrap();
        assert_eq!(hydrated.provenance_cas_hash, r2.provenance_cas_hash);
        assert!(!hydrated.provenance_cas_hash.is_empty());
        assert_eq!(hydrated.eval_verdicts.len(), 1);
        assert_eq!(hydrated.eval_verdicts[0].eval_id, "quality");
        assert!((hydrated.eval_verdicts[0].score - 0.95).abs() < 1e-6);

        let stored2 = engine2.cas.get_run(&r2.run_id).await.unwrap().unwrap();
        assert_eq!(stored2.attempt_number, 2);

        // Attempt 3: identical patch hits EXACT_CAS -> compute_vcpu_ms == 0, cache_hits_exact == 1
        let r3 = engine2
            .execute_patch(make_sub("READY\n", agent_actor))
            .await
            .unwrap();
        assert_eq!(r3.steps[0].cache_hit, "EXACT_CAS");
        let stored3 = engine2.cas.get_run(&r3.run_id).await.unwrap().unwrap();
        assert_eq!(stored3.compute_vcpu_ms, 0);
        assert_eq!(stored3.cache_hits_exact, 1);
        assert_eq!(stored3.cache_misses, 0);

        // Legacy row with empty eval_verdicts_json hydrates as vec![]
        engine2
            .cas
            .upsert_run(&StoredRun {
                run_id: "run_empty_evals".into(),
                repo_id: "org/legacy".into(),
                base_commit: "HEAD".into(),
                virtual_tree_hash: "sha256:vt".into(),
                state: "PASSED".into(),
                patch_to_feedback_ms: 1,
                policy_json: serde_json::to_string(&r2.policy).unwrap(),
                steps_json: "[]".into(),
                diagnostics_json: "[]".into(),
                eval_verdicts_json: String::new(),
                ..Default::default()
            })
            .await
            .unwrap();
        let legacy_hydrated = engine2.get_run("run_empty_evals").await.unwrap().unwrap();
        assert!(legacy_hydrated.eval_verdicts.is_empty());

        // Blocked session run contributes to abandoned_sessions
        let dyn_secret = format!("ghp_{}", "b".repeat(36));
        let blocked_actor = AuditActor {
            kind: "AGENT".into(),
            identity: "blocked-agent".into(),
            model_name: Some("gpt-5".into()),
            model_version: None,
            session_id: Some("sess-blocked-1".into()),
            origin_ref: None,
        };
        let blocked = engine2
            .execute_patch(PatchSubmission {
                repo_id: "org/finops".into(),
                base_commit: "HEAD".into(),
                unified_diff: format!("+{dyn_secret}\n"),
                extra_files: vec![],
                actor: blocked_actor,
                target_steps: vec![],
                stages: vec![],
                speculative_queue: false,
                preapplied_diff: true,
            })
            .await
            .unwrap();
        assert_eq!(blocked.state, "BLOCKED_BY_POLICY");

        let finops = engine2
            .finops_summary(Some("org/finops"), None)
            .await
            .unwrap();
        assert_eq!(finops.total_runs, 4);
        assert_eq!(finops.passed_runs, 2);
        assert_eq!(finops.failed_runs, 1);
        assert_eq!(finops.blocked_runs, 1);
        assert_eq!(finops.total_sessions, 2);
        assert_eq!(finops.converged_sessions, 1);
        assert_eq!(finops.abandoned_sessions, 1);
        assert!((finops.abandonment_rate - 0.5).abs() < 1e-9);
        assert_eq!(finops.cache_hits_exact, 1);
        assert_eq!(finops.cache_misses, 2);

        let prom = engine2.render_prometheus_metrics().await.unwrap();
        assert!(prom.contains("sumex_runs_total{state=\"PASSED\"} 3"));
        assert!(prom.contains("sumex_finops_abandonment_rate"));
    }

    #[tokio::test]
    async fn issue_233_restart_seeds_counters_and_exports_pr_trigger_and_step_metrics() {
        let dir = tempfile::tempdir().unwrap();
        let cas_dir = dir.path().join("cas");
        let audit_path = dir.path().join("audit.jsonl");
        let pipe_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "metrics-persist",
  steps: [step("ok", { command: ["true"], cache_policy: "disabled" })]
});"#;
        let mk_engine = |cas: CasStore| {
            let audit = AuditLog::open(&audit_path).unwrap();
            Arc::new(SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                SecretVault::new(),
            ))
        };
        let run_sub = |engine: Arc<SumexEngine>, session_id: &str| {
            let sub = PatchSubmission {
                repo_id: "fike/sumex".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: pipe_ts.as_bytes().to_vec(),
                    mode: None,
                }],
                actor: AuditActor {
                    kind: "HUMAN".into(),
                    identity: "u1".into(),
                    model_name: None,
                    model_version: None,
                    session_id: Some(session_id.into()),
                    origin_ref: None,
                },
                target_steps: vec![],
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: true,
            };
            async move { engine.execute_patch(sub).await }
        };

        let cas1 = CasStore::open(&cas_dir).await.unwrap();
        let eng1 = mk_engine(cas1);
        assert_eq!(
            run_sub(eng1.clone(), "gh-pr-fike/sumex#12")
                .await
                .unwrap()
                .state,
            "PASSED"
        );
        assert_eq!(
            run_sub(eng1.clone(), "gh-pr-fike/sumex#12")
                .await
                .unwrap()
                .state,
            "PASSED"
        );
        drop(eng1);

        // Simulated restart: fresh MetricsRegistry seeded from persisted SQLite runs.
        let cas2 = CasStore::open(&cas_dir).await.unwrap();
        let eng2 = mk_engine(cas2);
        eng2.seed_metrics_from_cas().await.unwrap();
        let seeded_only = eng2
            .metrics
            .render_prometheus(&sumex_core::FinOpsSummary::default());
        assert!(
            seeded_only.contains("sumex_steps_executed_total 2"),
            "seed_metrics_from_cas must populate in-memory step counter before new runs:\n{seeded_only}"
        );
        assert!(
            seeded_only.contains("sumex_runs_total{state=\"PASSED\"} 2"),
            "seed_metrics_from_cas must populate in-memory run counter before new runs:\n{seeded_only}"
        );
        assert_eq!(
            run_sub(eng2.clone(), "gh-pr-fike/sumex#13")
                .await
                .unwrap()
                .state,
            "PASSED"
        );

        let prom = eng2.render_prometheus_metrics().await.unwrap();
        for expected in [
            r#"sumex_finops_github_prs_distinct{repo="fike/sumex"} 2"#,
            r#"sumex_finops_github_pr_runs{repo="fike/sumex",state="PASSED"} 3"#,
            r#"sumex_finops_runs_by_trigger{trigger="github_pr",state="PASSED"} 3"#,
            "sumex_steps_executed_total 3",
            "sumex_finops_steps_total 3",
        ] {
            assert!(
                prom.contains(expected),
                "missing '{expected}' in restarted Prometheus output:\n{prom}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn issue_165_red_pipeline_ts_rejects_symlinks_and_cancel_cleans_up() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside_dir = dir.path().join("outside");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_pipeline = outside_dir.join("evil_pipeline.ts");
        let ts_body = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "symlink-bypass",
  steps: [step("ok", { command: ["true"] })]
});"#;
        std::fs::write(&outside_pipeline, ts_body).unwrap();

        let repos_root = dir.path().join("repos");
        let repo_sym_file = repos_root.join("org/sym-file");
        std::fs::create_dir_all(repo_sym_file.join(".sumex")).unwrap();
        symlink(&outside_pipeline, repo_sym_file.join(".sumex/pipeline.ts")).unwrap();

        let repo_sym_dir = repos_root.join("org/sym-dir");
        std::fs::create_dir_all(&repo_sym_dir).unwrap();
        std::fs::write(outside_dir.join("pipeline.ts"), ts_body).unwrap();
        symlink(&outside_dir, repo_sym_dir.join(".sumex")).unwrap();

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            Some(repos_root),
            None,
            audit,
            None,
            SecretVault::new(),
        );
        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "tester".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        };

        for repo in ["org/sym-file", "org/sym-dir"] {
            let err = engine
                .execute_patch(PatchSubmission {
                    repo_id: repo.into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![],
                    actor: actor.clone(),
                    target_steps: vec![],
                    stages: vec![],
                    speculative_queue: false,
                    preapplied_diff: false,
                })
                .await
                .unwrap_err();
            let full_err = format!("{err:#}");
            assert!(
                full_err.contains(".sumex/pipeline.ts")
                    && (full_err.contains("unsafe path") || full_err.contains("symlink")),
                "expected Layer-1/Layer-2 symlink rejection for {repo}, got: {full_err}"
            );
        }

        // Layer-2 direct defense in depth: read_confined_pipeline_ts must also reject both symlink forms.
        for sym_ws in [&repo_sym_file, &repo_sym_dir] {
            let err = read_confined_pipeline_ts(sym_ws).unwrap_err();
            assert!(
                err.to_string().contains("symlink"),
                "expected direct symlink rejection for {}, got: {err}",
                sym_ws.display()
            );
        }

        // Mid-run cancellation via select! must evict run_id from events AND reject from merge_queue.
        let slow_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "slow-cancel",
  steps: [step("sleep", { cache_policy: "disabled", command: ["sleep", "5"] })]
});"#;
        let (obs_tx, mut obs_rx) = mpsc::channel(RUN_EVENT_CHANNEL_CAPACITY);
        {
            let fut = engine.execute_patch_with_events(
                PatchSubmission {
                    repo_id: "mem-cancel".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![sumex_core::FileDelta {
                        path: ".sumex/pipeline.ts".into(),
                        op: sumex_core::FileDeltaOp::Upsert,
                        content: slow_pipeline.as_bytes().to_vec(),
                        mode: None,
                    }],
                    actor,
                    target_steps: vec![],
                    stages: vec![],
                    speculative_queue: true,
                    preapplied_diff: false,
                },
                Some(obs_tx),
            );
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => panic!("slow step finished unexpectedly"),
                _ = async {
                    while let Some(ev) = obs_rx.recv().await {
                        if matches!(ev.payload, Some(pb::run_event::Payload::StepStarted(_))) {
                            break;
                        }
                    }
                } => {}
            }
        }
        assert!(
            engine.events.read().unwrap().is_empty(),
            "cancelled run must evict run_id from events"
        );
        let (mq_active, _, mq_rejected) = engine.merge_queue.lock().unwrap().snapshot();
        assert!(
            mq_active.is_empty(),
            "cancelled run must be ejected from active merge_queue: {mq_active:?}"
        );
        assert_eq!(mq_rejected.len(), 1);
    }

    #[test]
    fn issue_165_session_attempts_cache_evicts_expired_and_caps_size() {
        let mut cache = SessionAttemptsCache::default();
        cache.insert_bounded("s1", 1, 1_000, 3, 500);
        cache.insert_bounded("s2", 2, 1_100, 3, 500);
        cache.insert_bounded("s3", 3, 1_200, 3, 500);
        // Updating existing key within cap keeps all 3.
        cache.insert_bounded("s1", 4, 1_250, 3, 500);
        assert_eq!(cache.entries.len(), 3);
        assert_eq!(cache.get_attempt("s1", 1_250, 500), Some(4));

        // Adding s4 evicts oldest active entry (s2 at 1_100).
        cache.insert_bounded("s4", 1, 1_300, 3, 500);
        assert_eq!(cache.entries.len(), 3);
        assert_eq!(cache.get_attempt("s2", 1_300, 500), None);
        assert_eq!(cache.get_attempt("s1", 1_300, 500), Some(4));

        // TTL expiry prunes entries older than ttl_ms (1_900 - 1_250 = 650 > 500).
        cache.insert_bounded("s5", 1, 1_900, 3, 500);
        assert_eq!(cache.entries.len(), 1);
        assert!(cache.entries.contains_key("s5"));
    }

    #[test]
    fn issue_206_read_confined_pipeline_ts_rejects_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let sumex_dir = dir.path().join(".sumex");
        std::fs::create_dir_all(&sumex_dir).unwrap();
        let oversized = "a".repeat(sumex_dsl::MAX_PIPELINE_TS_BYTES + 1);
        std::fs::write(sumex_dir.join("pipeline.ts"), oversized).unwrap();
        let err = read_confined_pipeline_ts(dir.path()).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum allowed size"),
            "expected size limit rejection, got: {err}"
        );
    }

    #[tokio::test]
    async fn issue_201_switching_distiller_generic_to_sarif_misses_cache_and_preserves_findings() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );

        let sarif_payload = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"scan"}},"results":[{"ruleId":"SEC-1","level":"warning","message":{"text":"issue found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/lib.rs"},"region":{"startLine":1}}}]}]}]}"#;
        let make_pipeline = |distiller: &str| {
            format!(
                r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "sarif-cache-key",
  steps: [
    step("scan", {{
      command: ["printf", "%s", '{}'],
      distiller: "{distiller}",
      inputs: ["src/**"],
      cache_policy: "read_write"
    }})
  ]
}});"#,
                sarif_payload
            )
        };
        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "tester".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        };
        let make_sub = |distiller: &str| PatchSubmission {
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![
                sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: make_pipeline(distiller).into_bytes(),
                    mode: None,
                },
                sumex_core::FileDelta {
                    path: "src/lib.rs".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: b"pub fn ok() {}\n".to_vec(),
                    mode: None,
                },
            ],
            actor: actor.clone(),
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        };

        // Run 1 with distiller = "generic": passes and populates EXACT_CAS with no diagnostics.
        let r1 = engine.execute_patch(make_sub("generic")).await.unwrap();
        assert_eq!(r1.state, "PASSED");
        assert_eq!(r1.steps[0].cache_hit, "NONE");
        assert!(r1.diagnostics.is_empty());

        // Run 2 with distiller = "sarif": MUST miss EXACT_CAS and emit SARIF finding!
        let r2 = engine.execute_patch(make_sub("sarif")).await.unwrap();
        assert_eq!(r2.state, "PASSED");
        assert_eq!(r2.steps[0].cache_hit, "NONE");
        assert_eq!(r2.diagnostics.len(), 1);
        assert_eq!(r2.diagnostics[0].diagnostics.len(), 1);
        assert_eq!(
            r2.diagnostics[0].diagnostics[0].code.as_deref(),
            Some("SEC-1")
        );

        // Run 3 with distiller = "sarif": hits EXACT_CAS and replays SARIF diagnostics.
        let r3 = engine.execute_patch(make_sub("sarif")).await.unwrap();
        assert_eq!(r3.state, "PASSED");
        assert_eq!(r3.steps[0].cache_hit, "EXACT_CAS");
        assert_eq!(r3.diagnostics.len(), 1);
        assert_eq!(
            r3.diagnostics[0].diagnostics[0].code.as_deref(),
            Some("SEC-1")
        );
    }

    #[test]
    fn issue_200_engine_redact_str_picks_up_runtime_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cas = rt.block_on(CasStore::open(dir.path().join("cas"))).unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );
        let dyn_val = format!("dyn_rt_{}", "k".repeat(24));
        assert!(
            engine
                .redact_str(&format!("before {dyn_val}"))
                .contains(&dyn_val)
        );
        engine
            .runtime_secrets()
            .write()
            .unwrap()
            .insert("DYN_RT", &dyn_val);
        let after = engine.redact_str(&format!("after {dyn_val}"));
        assert!(!after.contains(&dyn_val));
        assert!(after.contains("[REDACTED_BY_SUMEX]"));
    }

    #[tokio::test]
    async fn issue_204_spawn_periodic_gc_exits_promptly_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(sumex_runner::LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                SecretVault::new(),
            )
            .with_shutdown(rx),
        );
        let handle = engine
            .spawn_periodic_gc_with_shutdown(3600, 3600, engine.shutdown_rx())
            .unwrap();
        assert!(tx.send(true).is_ok());
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("GC task must exit promptly on shutdown")
            .unwrap();
    }

    #[tokio::test]
    async fn issue_204_flaky_retry_isolates_attempts_preserves_logs_and_bounds_observer() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(repo.join(".sumex")).unwrap();
        let flag_file = dir.path().join("attempt1.flag");
        let pipeline = format!(
            r#"import {{ definePipeline, step }} from "@sumex/sdk";
export default definePipeline({{
  name: "flaky-iso",
  steps: [
    step("flaky", {{
      command: ["sh", "-c", "if [ -e polluted.txt ]; then echo POLLUTED >&2; exit 2; fi; if [ ! -e \"$FLAG_FILE\" ]; then echo fail-attempt-1 >&2; echo dirty > polluted.txt; touch \"$FLAG_FILE\"; sleep 0.05; exit 1; fi; echo retry-ok; echo artifact-ok > out.txt"],
      outputs: ["out.txt"],
      env: {{ FLAG_FILE: "{}" }},
      cache_policy: "disabled",
      flakiness: {{ retry_on_fail: true, max_retries: 1 }}
    }}),
    step("verify", {{
      depends_on: ["flaky"],
      command: ["cat", "out.txt"],
      cache_policy: "disabled"
    }})
  ]
}});"#,
            flag_file.display()
        );
        std::fs::write(repo.join(".sumex/pipeline.ts"), pipeline).unwrap();
        std::fs::write(repo.join("README.md"), "ok\n").unwrap();

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = SumexEngine::new(
            cas.clone(),
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );

        let res = engine
            .execute_patch_in_dir(
                PatchSubmission {
                    repo_id: "flaky-repo".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![],
                    actor: AuditActor {
                        kind: "HUMAN".into(),
                        identity: "tester".into(),
                        model_name: None,
                        model_version: None,
                        session_id: None,
                        origin_ref: None,
                    },
                    target_steps: vec![],
                    stages: vec![],
                    speculative_queue: false,
                    preapplied_diff: true,
                },
                repo,
            )
            .await
            .unwrap();
        assert_eq!(res.state, "PASSED");
        let flaky = res.steps.iter().find(|s| s.step_id == "flaky").unwrap();
        let verify = res.steps.iter().find(|s| s.step_id == "verify").unwrap();
        assert!(flaky.flaky_detected);
        assert!(
            flaky.duration_ms >= 40,
            "expected cumulative duration >= 40ms, got {}",
            flaky.duration_ms
        );
        let raw_log =
            String::from_utf8_lossy(&cas.get_blob(&flaky.raw_log_cas_hash).await.unwrap())
                .to_string();
        assert!(
            raw_log.contains("attempt 1/2 (exit_code=1)"),
            "log={raw_log}"
        );
        assert!(raw_log.contains("fail-attempt-1"), "log={raw_log}");
        assert!(raw_log.contains("retry 1/1 (exit_code=0)"), "log={raw_log}");
        assert!(raw_log.contains("retry-ok"), "log={raw_log}");
        assert!(
            !raw_log.contains("POLLUTED"),
            "polluted.txt leaked into retry: {raw_log}"
        );
        let verify_log =
            String::from_utf8_lossy(&cas.get_blob(&verify.raw_log_cas_hash).await.unwrap())
                .to_string();
        assert!(
            verify_log.contains("artifact-ok"),
            "verify_log={verify_log}"
        );

        // Bounded emit_run_event drops cleanly without panic or blocking when channel is full.
        let (btx, _brx) = broadcast::channel(4);
        let (otx, mut orx) = mpsc::channel(1);
        emit_run_event(
            &btx,
            Some(&otx),
            pb::RunEvent {
                run_id: "r1".into(),
                timestamp_unix_ms: 1,
                payload: None,
            },
        );
        emit_run_event(
            &btx,
            Some(&otx),
            pb::RunEvent {
                run_id: "r2".into(),
                timestamp_unix_ms: 2,
                payload: None,
            },
        );
        assert_eq!(orx.recv().await.unwrap().run_id, "r1");
        assert!(orx.try_recv().is_err());
    }

    #[tokio::test]
    async fn issue_205_unconfigured_evals_targeted_deps_rubric_redaction_and_auto_sarif_fail() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let audit2 = AuditLog::open(dir.path().join("audit2.jsonl")).unwrap();
        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "tester".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        };

        // 1. Unconfigured eval_client: blocking:true fails closed, blocking:false passes with SKIPPED verdict.
        let engine_no_eval = SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );
        let make_eval_pipeline = |blocking: bool| {
            format!(
                r#"import {{ definePipeline, step, evalStep }} from "@sumex/sdk";
export default definePipeline({{
  name: "unconfigured-eval",
  steps: [step("ok", {{ command: ["true"], cache_policy: "disabled" }})],
  evals: [evalStep("gate", {{ depends_on: ["ok"], rubric: "check", blocking: {blocking} }})]
}});"#
            )
        };
        let blocked_res = engine_no_eval
            .execute_patch(PatchSubmission {
                repo_id: "r-block".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: make_eval_pipeline(true).into_bytes(),
                    mode: None,
                }],
                actor: actor.clone(),
                target_steps: vec![],
                stages: vec![],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        assert_eq!(blocked_res.state, "FAILED");
        assert_eq!(blocked_res.eval_verdicts.len(), 1);
        assert!(!blocked_res.eval_verdicts[0].passed);
        assert_eq!(blocked_res.eval_verdicts[0].model, "unconfigured");
        assert!(
            blocked_res.eval_verdicts[0]
                .reasoning
                .contains("SKIPPED (unconfigured)")
        );

        let advisory_res = engine_no_eval
            .execute_patch(PatchSubmission {
                repo_id: "r-adv".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: make_eval_pipeline(false).into_bytes(),
                    mode: None,
                }],
                actor: actor.clone(),
                target_steps: vec![],
                stages: vec![],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        assert_eq!(advisory_res.state, "PASSED");
        assert_eq!(advisory_res.eval_verdicts.len(), 1);
        assert!(!advisory_res.eval_verdicts[0].passed);
        assert!(
            advisory_res.eval_verdicts[0]
                .reasoning
                .contains("SKIPPED (unconfigured)")
        );

        // 2. Targeted eval ID enforces depends_on.
        let dag = sumex_core::DagSpec {
            schema_version: "1".into(),
            name: "d".into(),
            steps: vec![
                serde_json::from_value(serde_json::json!({
                    "id": "post",
                    "stage": "post_merge",
                    "command": ["true"]
                }))
                .unwrap(),
            ],
            evals: vec![sumex_core::EvalSpec {
                id: "post_judge".into(),
                depends_on: vec!["post".into()],
                model_profile: "default-judge".into(),
                rubric: "r".into(),
                blocking: true,
            }],
            schedule: None,
            concurrency_limits: std::collections::BTreeMap::new(),
        };
        let sub_target = PatchSubmission {
            repo_id: "r".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: actor.clone(),
            target_steps: vec!["post_judge".into()],
            stages: vec![],
            speculative_queue: false,
            preapplied_diff: false,
        };
        let mut passed = std::collections::HashSet::new();
        assert!(!eval_should_run(&dag.evals[0], &dag, &sub_target, &passed));
        passed.insert("post".into());
        assert!(eval_should_run(&dag.evals[0], &dag, &sub_target, &passed));

        // 3. eval_spec.rubric secret is redacted before reaching EvalClient.
        let captured = Arc::new(tokio::sync::Mutex::new(String::new()));
        let captured_c = captured.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eval_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 32768];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                *captured_c.lock().await = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = serde_json::json!({
                    "choices": [{ "message": { "content": r#"{"passed":true,"score":0.9,"reasoning":"ok"}"# } }]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let rubric_secret = format!("rubric_tok_{}", "q".repeat(20));
        let mut vault = SecretVault::new();
        vault.insert("RUBRIC_SECRET", &rubric_secret);
        let engine_eval = SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit2,
            Some(EvalClient::new(sumex_distill::EvalConfig {
                base_url: format!("http://{eval_addr}/v1"),
                model: "judge".into(),
                api_key: None,
                allowed_models: vec![],
            })),
            vault,
        );
        let rubric_pipe = format!(
            r#"import {{ definePipeline, step, evalStep }} from "@sumex/sdk";
export default definePipeline({{
  name: "rubric-redact",
  steps: [step("ok", {{ command: ["true"], cache_policy: "disabled" }})],
  evals: [evalStep("gate", {{ rubric: "check {rubric_secret}", blocking: true }})]
}});"#
        );
        let red_res = engine_eval
            .execute_patch(PatchSubmission {
                repo_id: "r-redact".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: rubric_pipe.into_bytes(),
                    mode: None,
                }],
                actor: actor.clone(),
                target_steps: vec![],
                stages: vec![],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        assert_eq!(red_res.state, "PASSED");
        let sent = captured.lock().await.clone();
        assert!(!sent.contains(&rubric_secret));
        assert!(sent.contains("[REDACTED_BY_SUMEX]"));

        // 4. distiller: auto still detects SARIF when a step fails (exit != 0).
        let fail_sarif = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "auto-fail" } },
                "results": [{
                    "ruleId": "AF-1",
                    "level": "error",
                    "message": { "text": "Failing finding" }
                }]
            }]
        })
        .to_string();
        let fail_pipe = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "auto-sarif-fail",
  steps: [step("sast", {
    distiller: "auto",
    cache_policy: "disabled",
    command: ["sh", "-c", "cat fail.sarif; exit 1"]
  })]
});"#;
        let fail_res = engine_no_eval
            .execute_patch(PatchSubmission {
                repo_id: "r-auto-fail".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![
                    sumex_core::FileDelta {
                        path: ".sumex/pipeline.ts".into(),
                        op: sumex_core::FileDeltaOp::Upsert,
                        content: fail_pipe.as_bytes().to_vec(),
                        mode: None,
                    },
                    sumex_core::FileDelta {
                        path: "fail.sarif".into(),
                        op: sumex_core::FileDeltaOp::Upsert,
                        content: fail_sarif.into_bytes(),
                        mode: None,
                    },
                ],
                actor,
                target_steps: vec![],
                stages: vec![],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();
        assert_eq!(fail_res.state, "FAILED");
        assert_eq!(fail_res.diagnostics.len(), 1);
        assert_eq!(
            fail_res.diagnostics[0].diagnostics[0].code.as_deref(),
            Some("AF-1")
        );
    }

    #[tokio::test]
    async fn issue_226_engine_emits_step_queued_under_contention_and_cancels_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(
            SumexEngine::new(
                cas.clone(),
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                SecretVault::new(),
            )
            .with_step_queue_config(StepQueueConfig {
                group_limits: std::collections::BTreeMap::from([("mutation".into(), 1)]),
                queue_wait_timeout: Duration::from_secs(3),
                ..StepQueueConfig::default()
            }),
        );

        let pipe_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "queued-engine",
  concurrency_limits: { mutation: 1 },
  steps: [
    step("m1", {
      concurrency_group: "mutation",
      cache_policy: "disabled",
      resources: { timeout_ms: 5000 },
      command: ["sh", "-c", "sleep 0.15; echo m1-ok"]
    }),
    step("m2", {
      concurrency_group: "mutation",
      cache_policy: "disabled",
      resources: { timeout_ms: 5000 },
      command: ["sh", "-c", "sleep 0.15; echo m2-ok"]
    })
  ]
});"#;
        let actor = AuditActor {
            kind: "AGENT".into(),
            identity: "bot".into(),
            model_name: None,
            model_version: None,
            session_id: Some("sess-q".into()),
            origin_ref: None,
        };
        let (tx, mut rx) = mpsc::channel::<pb::RunEvent>(64);
        let res = engine
            .execute_patch_with_events(
                PatchSubmission {
                    repo_id: "r-q".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![sumex_core::FileDelta {
                        path: ".sumex/pipeline.ts".into(),
                        op: sumex_core::FileDeltaOp::Upsert,
                        content: pipe_ts.as_bytes().to_vec(),
                        mode: None,
                    }],
                    actor: actor.clone(),
                    target_steps: vec![],
                    stages: vec![Stage::PrePr],
                    speculative_queue: false,
                    preapplied_diff: false,
                },
                Some(tx),
            )
            .await
            .unwrap();
        assert_eq!(res.state, "PASSED");
        let mut saw_queued = 0usize;
        let mut saw_started = 0usize;
        while let Ok(ev) = rx.try_recv() {
            match ev.payload {
                Some(pb::run_event::Payload::StepQueued(q)) => {
                    assert_eq!(q.concurrency_group, "mutation");
                    assert!(q.queue_position >= 1);
                    saw_queued += 1;
                }
                Some(pb::run_event::Payload::StepStarted(_)) => saw_started += 1,
                _ => {}
            }
        }
        assert_eq!(saw_queued, 1);
        assert_eq!(saw_started, 2);
        assert_eq!(engine.step_queue.snapshot().total_in_flight, 0);
        assert_eq!(engine.step_queue.snapshot().total_queued, 0);

        // Queue wait timeout must fire independently of step.resources.timeout_ms.
        let held = engine
            .step_queue
            .acquire(
                StepQueueRequest {
                    run_id: "blocker".into(),
                    repo_id: "other".into(),
                    pr_key: "pr#99".into(),
                    step_id: "hold".into(),
                    group: "tight".into(),
                    pipeline_limit: Some(1),
                    queue_timeout: None,
                },
                None,
                &|_| {},
            )
            .await
            .unwrap();
        let tight_engine = SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            AuditLog::open(dir.path().join("audit2.jsonl")).unwrap(),
            None,
            SecretVault::new(),
        )
        .with_step_queue(Arc::new(StepConcurrencyQueue::new(
            StepQueueConfig {
                group_limits: std::collections::BTreeMap::from([("tight".into(), 1)]),
                queue_wait_timeout: Duration::from_millis(50),
                ..StepQueueConfig::default()
            },
            Arc::new(SqliteStepQueueStore(cas.clone())),
        )));
        let hold2 = tight_engine
            .step_queue
            .acquire(
                StepQueueRequest {
                    run_id: "b2".into(),
                    repo_id: "other".into(),
                    pr_key: "pr#1".into(),
                    step_id: "hold".into(),
                    group: "tight".into(),
                    pipeline_limit: None,
                    queue_timeout: None,
                },
                None,
                &|_| {},
            )
            .await
            .unwrap();
        let tight_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "tight-q",
  steps: [step("s1", {
    concurrency_group: "tight",
    cache_policy: "disabled",
    resources: { timeout_ms: 10000 },
    command: ["true"]
  })]
});"#;
        let q_err = tight_engine
            .execute_patch(PatchSubmission {
                repo_id: "r-tight".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: tight_ts.as_bytes().to_vec(),
                    mode: None,
                }],
                actor: actor.clone(),
                target_steps: vec![],
                stages: vec![Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap_err();
        assert!(is_queue_error(&q_err));
        drop(hold2);
        drop(held);

        // Mid-wave cancellation persists CANCELLED and releases permits cleanly.
        let slow_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "cancel-me",
  steps: [step("slow", {
    concurrency_group: "mutation",
    cache_policy: "disabled",
    resources: { timeout_ms: 10000 },
    command: ["sh", "-c", "sleep 5"]
  })]
});"#;
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let (ev_tx, mut ev_rx) = mpsc::channel::<pb::RunEvent>(32);
        let engine_c = engine.clone();
        let task = tokio::spawn(async move {
            engine_c
                .execute_patch_with_options(
                    PatchSubmission {
                        repo_id: "r-cancel".into(),
                        base_commit: "HEAD".into(),
                        unified_diff: String::new(),
                        extra_files: vec![sumex_core::FileDelta {
                            path: ".sumex/pipeline.ts".into(),
                            op: sumex_core::FileDeltaOp::Upsert,
                            content: slow_ts.as_bytes().to_vec(),
                            mode: None,
                        }],
                        actor,
                        target_steps: vec![],
                        stages: vec![Stage::PrePr],
                        speculative_queue: false,
                        preapplied_diff: false,
                    },
                    TrustedExecutionOptions {
                        cancel_rx: Some(cancel_rx),
                        pr_key: Some("pr#7".into()),
                        ..Default::default()
                    },
                    Some(ev_tx),
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(120)).await;
        cancel_tx.send(true).unwrap();
        let cancel_err = task.await.unwrap().unwrap_err();
        assert!(is_run_cancelled_error(&cancel_err));

        let mut cancelled_run_id = None;
        while let Ok(ev) = ev_rx.try_recv() {
            if let Some(pb::run_event::Payload::RunCompleted(done)) = ev.payload {
                assert_eq!(done.final_state, pb::RunState::Cancelled as i32);
                cancelled_run_id = Some(ev.run_id);
            }
        }
        let rid = cancelled_run_id.expect("expected RunCompleted(CANCELLED)");
        assert_eq!(cas.get_run(&rid).await.unwrap().unwrap().state, "CANCELLED");
        assert_eq!(engine.step_queue.snapshot().total_in_flight, 0);
        assert_eq!(engine.step_queue.snapshot().total_queued, 0);
    }

    #[tokio::test]
    async fn issue_225_engine_composes_and_caches_step_diff_for_allowlisted_steps() {
        use runner::compose_step_unified_diff;
        use sumex_core::{FileDelta, FileDeltaOp};

        let existing = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\t2026-12-21\n@@ -1 +1 @@\n-old\n+new";
        let extras = vec![
            FileDelta {
                path: "src/a.rs".into(),
                op: FileDeltaOp::Upsert,
                content: b"dup\n".to_vec(),
                mode: None,
            },
            FileDelta {
                path: "src/new.rs".into(),
                op: FileDeltaOp::Upsert,
                content: b"pub fn hi() {}\n".to_vec(),
                mode: None,
            },
            FileDelta {
                path: "src/empty.rs".into(),
                op: FileDeltaOp::Upsert,
                content: vec![],
                mode: None,
            },
            FileDelta {
                path: "src/del.rs".into(),
                op: FileDeltaOp::Delete,
                content: vec![],
                mode: None,
            },
            FileDelta {
                path: "../escape.rs".into(),
                op: FileDeltaOp::Upsert,
                content: b"bad".to_vec(),
                mode: None,
            },
            FileDelta {
                path: "src/bin.dat".into(),
                op: FileDeltaOp::Upsert,
                content: vec![0xff, 0xfe],
                mode: None,
            },
        ];
        let composed = compose_step_unified_diff(existing, &extras, 4096).unwrap();
        assert!(composed.contains("+++ b/src/a.rs"));
        assert!(!composed.contains("+dup"));
        assert!(composed.contains("+++ b/src/new.rs\n@@ -0,0 +1,1 @@\n+pub fn hi() {}\n"));
        assert!(composed.contains("+++ b/src/empty.rs\n"));
        assert!(!composed.contains("del.rs"));
        assert!(!composed.contains("escape.rs"));
        assert!(!composed.contains("bin.dat"));
        assert!(compose_step_unified_diff(existing, &extras, 10).is_none());
        // Exact boundary and separator newline handling.
        assert_eq!(
            compose_step_unified_diff("abcd", &[], 4).as_deref(),
            Some("abcd")
        );
        assert!(compose_step_unified_diff("abcde", &[], 4).is_none());
        assert!(composed.contains("+new\ndiff --git a/src/new.rs"));
        let one_new = vec![FileDelta {
            path: "a.rs".into(),
            op: FileDeltaOp::Upsert,
            content: b"hi\n".to_vec(),
            mode: None,
        }];
        let from_empty = compose_step_unified_diff("", &one_new, 4096).unwrap();
        assert!(!from_empty.starts_with('\n'));
        assert_eq!(
            compose_step_unified_diff("", &one_new, from_empty.len()).as_deref(),
            Some(from_empty.as_str())
        );
        assert!(compose_step_unified_diff("", &one_new, from_empty.len() - 1).is_none());
        let with_nl = compose_step_unified_diff("line\n", &one_new, 4096).unwrap();
        assert!(!with_nl.contains("\n\ndiff --git"));
        let one_empty = vec![FileDelta {
            path: "e.rs".into(),
            op: FileDeltaOp::Upsert,
            content: vec![],
            mode: None,
        }];
        let empty_only = compose_step_unified_diff("", &one_empty, 4096).unwrap();
        assert_eq!(
            compose_step_unified_diff("", &one_empty, empty_only.len()).as_deref(),
            Some(empty_only.as_str())
        );
        assert!(compose_step_unified_diff("", &one_empty, empty_only.len() - 1).is_none());

        // End-to-end engine test: cache hits on identical diff and misses when diff changes.
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "diff-cache-test",
  steps: [step("read-diff", {
    env_allowlist: ["SUMEX_DIFF_FILE"],
    inputs: [".sumex/pipeline.ts"],
    command: ["sh", "-c", "grep -q 'pub fn' \"$SUMEX_DIFF_FILE\""]
  })]
});"#;
        let run_with = |diff: &str, extra_body: &str| {
            let eng = engine.clone();
            let d = diff.to_string();
            let eb = extra_body.to_string();
            let pl = pipeline.to_string();
            async move {
                let mut extra_files = vec![FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: FileDeltaOp::Upsert,
                    content: pl.as_bytes().to_vec(),
                    mode: None,
                }];
                if !eb.is_empty() {
                    extra_files.push(FileDelta {
                        path: "src/extra.rs".into(),
                        op: FileDeltaOp::Upsert,
                        content: eb.as_bytes().to_vec(),
                        mode: None,
                    });
                }
                eng.execute_patch(PatchSubmission {
                    repo_id: "r-diff".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: d,
                    extra_files,
                    actor: AuditActor {
                        kind: "HUMAN".into(),
                        identity: "u1".into(),
                        model_name: None,
                        model_version: None,
                        session_id: None,
                        origin_ref: None,
                    },
                    target_steps: vec![],
                    stages: vec![Stage::PrePr],
                    speculative_queue: false,
                    preapplied_diff: true,
                })
                .await
                .unwrap()
            }
        };

        let r1 = run_with("", "pub fn one() {}\n").await;
        assert_eq!(r1.state, "PASSED");
        assert_eq!(r1.steps[0].cache_hit, "NONE");

        let r2 = run_with("", "pub fn one() {}\n").await;
        assert_eq!(r2.state, "PASSED");
        assert_eq!(r2.steps[0].cache_hit, "EXACT_CAS");

        let r3 = run_with("", "pub fn two() {}\n").await;
        assert_eq!(r3.state, "PASSED");
        assert_eq!(r3.steps[0].cache_hit, "NONE");
    }

    #[tokio::test]
    async fn issue_245_run_lease_scope_guard_releases_on_pass_fail_and_drop() {
        use axum::Router;
        use axum::extract::Path as AxumPath;
        use axum::http::StatusCode;
        use axum::routing::{get, post};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        #[derive(Clone)]
        struct St {
            worker_ip: String,
            creates: Arc<AtomicUsize>,
            deletes: Arc<AtomicUsize>,
            claims: Arc<tokio::sync::Mutex<HashMap<String, String>>>,
        }
        async fn create_c(
            axum::extract::State(st): axum::extract::State<St>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> (StatusCode, axum::Json<serde_json::Value>) {
            let name = body
                .pointer("/metadata/name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let idx = st.creates.fetch_add(1, Ordering::SeqCst) + 1;
            let sb = format!("sb-{idx}");
            st.claims.lock().await.insert(name.clone(), sb.clone());
            (
                StatusCode::CREATED,
                axum::Json(serde_json::json!({
                    "metadata": { "name": name },
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": sb, "podIPs": [st.worker_ip] }
                    }
                })),
            )
        }
        async fn get_c(
            axum::extract::State(st): axum::extract::State<St>,
            AxumPath(name): AxumPath<String>,
        ) -> (StatusCode, axum::Json<serde_json::Value>) {
            if let Some(sb) = st.claims.lock().await.get(&name).cloned() {
                (
                    StatusCode::OK,
                    axum::Json(serde_json::json!({
                        "metadata": { "name": name },
                        "status": {
                            "conditions": [{ "type": "Ready", "status": "True" }],
                            "sandbox": { "name": sb, "podIPs": [st.worker_ip] }
                        }
                    })),
                )
            } else {
                (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({})))
            }
        }
        async fn del_c(
            axum::extract::State(st): axum::extract::State<St>,
            AxumPath(name): AxumPath<String>,
        ) -> StatusCode {
            st.deletes.fetch_add(1, Ordering::SeqCst);
            st.claims.lock().await.remove(&name);
            StatusCode::OK
        }
        struct MockW {
            fail_step: Arc<AtomicBool>,
        }
        #[tonic::async_trait]
        impl pb::worker_node_service_server::WorkerNodeService for MockW {
            async fn ping(
                &self,
                _r: tonic::Request<pb::WorkerPingRequest>,
            ) -> std::result::Result<tonic::Response<pb::WorkerPingResponse>, tonic::Status>
            {
                Ok(tonic::Response::new(pb::WorkerPingResponse {
                    worker_id: "w".into(),
                    backend: "local_isolated".into(),
                    kernel_release: "6.12".into(),
                    ready: true,
                    max_slots: 0,
                }))
            }
            async fn execute_remote_step(
                &self,
                _r: tonic::Request<pb::ExecuteRemoteStepRequest>,
            ) -> std::result::Result<tonic::Response<pb::ExecuteRemoteStepResponse>, tonic::Status>
            {
                let rc = i32::from(self.fail_step.load(Ordering::SeqCst));
                Ok(tonic::Response::new(pb::ExecuteRemoteStepResponse {
                    exit_code: rc,
                    stdout: b"ok".to_vec(),
                    stderr: vec![],
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: "remote:local_isolated".into(),
                    worker_id: "w".into(),
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    output_files: vec![],
                    output_blobs: vec![],
                    compile_cache_seed_outcome: String::new(),
                    compile_cache_seed_ms: 0,
                    compiler_cache_hits: 0,
                    compiler_cache_misses: 0,
                    seed_hydration_outcome: String::new(),
                    seed_hydration_ms: 0,
                    mutant_cache_updates: Vec::new(),
                }))
            }
        }

        let fail_step = Arc::new(AtomicBool::new(false));
        let wl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wport = wl.local_addr().unwrap().port();
        let fs_srv = fail_step.clone();
        let wsrv = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::new(MockW {
                        fail_step: fs_srv,
                    }),
                )
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(wl))
                .await
                .unwrap();
        });
        let st = St {
            worker_ip: "127.0.0.1".into(),
            creates: Arc::new(AtomicUsize::new(0)),
            deletes: Arc::new(AtomicUsize::new(0)),
            claims: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        };
        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(create_c),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                get(get_c).delete(del_c),
            )
            .with_state(st.clone());
        let kl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kurl = format!("http://{}", kl.local_addr().unwrap());
        let ksrv = tokio::spawn(async move {
            axum::serve(kl, app).await.unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let registry = Arc::new(crate::cluster::WorkerRegistry::new(cas.clone(), 30_000));
        let pool_b = Arc::new(
            crate::cluster::K8sSandboxPoolRunner::new(
                crate::cluster::K8sSandboxConfig {
                    api_url: kurl,
                    namespace: "ns".into(),
                    warm_pool: "kata-pool".into(),
                    bearer_token: "tok".into(),
                    token_file: None,
                    ca_cert_pem: None,
                    worker_port: wport,
                    control_plane_advertise_url: "http://127.0.0.1:1".into(),
                    claim_timeout: std::time::Duration::from_secs(5),
                    worker_auth_token: None,
                },
                registry,
            )
            .unwrap()
            .with_max_concurrent_claims(1),
        );
        fn run_git(cwd: &std::path::Path, args: &[&str]) {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(cwd)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        }
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init"]);
        run_git(&repo, &["config", "user.email", "t@example.com"]);
        run_git(&repo, &["config", "user.name", "t"]);
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "p",
  steps: [
    step("a", { command: ["true"], cache_policy: "disabled" }),
    step("b", { depends_on: ["a"], command: ["true"], cache_policy: "disabled" })
  ]
});"#;
        std::fs::create_dir_all(repo.join(".sumex")).unwrap();
        std::fs::write(repo.join(".sumex/pipeline.ts"), pipeline).unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "init"]);

        let engine = SumexEngine::new(
            cas,
            pool_b.clone(),
            Some(repo.clone()),
            None,
            audit,
            None,
            SecretVault::new(),
        )
        .with_k8s_pool_b(pool_b.clone());

        let sub = PatchSubmission {
            repo_id: repo.to_string_lossy().into_owned(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![],
            actor: AuditActor {
                kind: "HUMAN".into(),
                identity: "u1".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: true,
        };

        // Pass run: 2 sequential steps share 1 claim and guard releases it synchronously (no Drop spawn).
        let r_pass = engine.execute_patch(sub.clone()).await.unwrap();
        assert_eq!(r_pass.state, "PASSED");
        assert_eq!(st.creates.load(Ordering::SeqCst), 1);
        assert_eq!(st.deletes.load(Ordering::SeqCst), 1);
        assert_eq!(pool_b.pending_cleanup_task_count().await, 0);

        // Failing run: guard still releases claim synchronously (no Drop spawn).
        fail_step.store(true, Ordering::SeqCst);
        let r_fail = engine.execute_patch(sub).await.unwrap();
        assert_eq!(r_fail.state, "FAILED");
        assert_eq!(st.creates.load(Ordering::SeqCst), 2);
        assert_eq!(st.deletes.load(Ordering::SeqCst), 2);
        assert_eq!(pool_b.pending_cleanup_task_count().await, 0);

        // Unarmed guard (None pool_b) is a clean no-op on both release() and Drop.
        runner::RunLeaseScopeGuard::new(None, "no_pool")
            .release()
            .await;
        drop(runner::RunLeaseScopeGuard::new(None, "no_pool"));
        assert_eq!(pool_b.pending_cleanup_task_count().await, 0);

        // Dropped RunLeaseScopeGuard triggers async lease cleanup tracked in cleanup_tasks
        // BEFORE drain_claim_cleanups runs.
        fail_step.store(false, Ordering::SeqCst);
        let step_only = sumex_core::StepSpec {
            id: "s-drop".into(),
            name: None,
            stage: Stage::PrePr,
            command: vec!["true".into()],
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: Default::default(),
            cache_policy: sumex_core::CachePolicy::Disabled,
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            flakiness: sumex_core::FlakinessConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            distiller: sumex_core::DistillerKind::Auto,
            isolation: sumex_core::IsolationTier::Auto,
            concurrency_group: None,
            cancel_on_wave_failure: false,
            services: vec![],
        };
        let drop_ctx = sumex_runner::StepDispatchContext {
            run_id: Some("run_drop_guard".into()),
            repo_id: repo.to_string_lossy().into_owned(),
            risk_level: "HIGH".into(),
            ..Default::default()
        };
        pool_b
            .execute_step_with_context(&repo, &step_only, &drop_ctx)
            .await
            .unwrap();
        assert_eq!(st.creates.load(Ordering::SeqCst), 3);
        assert_eq!(st.deletes.load(Ordering::SeqCst), 2);
        {
            let _guard = runner::RunLeaseScopeGuard::new(Some(pool_b.clone()), "run_drop_guard");
        }
        assert!(pool_b.pending_cleanup_task_count().await >= 1);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if st.deletes.load(Ordering::SeqCst) == 3
                && !pool_b.has_run_lease("run_drop_guard").await
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "RunLeaseScopeGuard Drop did not release claim asynchronously"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        pool_b
            .drain_claim_cleanups(std::time::Duration::from_secs(5))
            .await;
        assert_eq!(st.deletes.load(Ordering::SeqCst), 3);

        wsrv.abort();
        ksrv.abort();
    }

    #[tokio::test]
    async fn issue_70_engine_builds_complete_slsa_and_signs_release_only() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let runner = Arc::new(LocalIsolatedRunner);

        let python_bin = if std::path::Path::new("/usr/bin/python3").exists() {
            "/usr/bin/python3"
        } else {
            "python3"
        };
        let mock_cosign = dir.path().join("mock-cosign");
        let mock_script = format!(
            r#"#!{python_bin}
import json, os, sys
args = sys.argv[1:]
bundle_path = args[args.index("--bundle") + 1]
if os.environ.get("MOCK_COSIGN_FAIL") == "1":
    sys.stderr.write("fatal signing error\n")
    sys.exit(2)
with open(bundle_path, "w", encoding="utf-8") as fh:
    json.dump({{"mockBundle": True, "args": args}}, fh)
"#,
        );
        std::fs::write(&mock_cosign, mock_script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&mock_cosign, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let signing_cfg = crate::provenance::ProvenanceSigningConfig {
            mode: crate::provenance::ProvenanceSigningMode::CosignKeyless,
            cosign_bin: mock_cosign.clone(),
            stages: vec![Stage::PostMerge, Stage::Release],
            ..crate::provenance::ProvenanceSigningConfig::default()
        };

        let engine = SumexEngine::new(
            cas.clone(),
            runner.clone(),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        )
        .with_provenance_signing(signing_cfg.clone());

        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "slsa-test",
  steps: [
    step("emit", {
      stage: "release",
      cache_policy: "disabled",
      inputs: [".sumex/pipeline.ts"],
      outputs: ["out/artifact.txt"],
      command: ["sh", "-c", "mkdir -p out && printf 'hello-slsa' > out/artifact.txt"]
    }),
    step("emit-cached", {
      stage: "release",
      cache_policy: "read_write",
      inputs: [".sumex/pipeline.ts"],
      outputs: ["out/cached.txt"],
      command: ["sh", "-c", "mkdir -p out && printf 'hello-cached' > out/cached.txt"]
    }),
    step("emit-readonly", {
      stage: "release",
      cache_policy: "read_only",
      inputs: [".sumex/pipeline.ts"],
      command: ["sh", "-c", "echo ro"]
    }),
    step("check", {
      stage: "pre_pr",
      inputs: [".sumex/pipeline.ts"],
      command: ["sh", "-c", "echo ok"]
    })
  ]
});"#;
        let commit_sha = "a1".repeat(20);
        let mk_sub = |stage: Stage, base_commit: &str| PatchSubmission {
            repo_id: "fike/sumex".into(),
            base_commit: base_commit.to_string(),
            unified_diff: String::new(),
            extra_files: vec![sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: pipeline.as_bytes().to_vec(),
                mode: None,
            }],
            actor: AuditActor {
                kind: "HUMAN".into(),
                identity: "fike".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            target_steps: vec![],
            stages: vec![stage],
            speculative_queue: false,
            preapplied_diff: true,
        };

        // 1. pre_pr skips signing even when mode is enabled.
        let pre_pr_res = engine
            .execute_patch(mk_sub(Stage::PrePr, &commit_sha))
            .await
            .unwrap();
        assert_eq!(pre_pr_res.state, "PASSED");
        assert!(pre_pr_res.provenance_bundle_cas_hash.is_none());

        // 2. release run signs SLSA statement containing outputs (disabled + cached), pipeline digest, policy, stages, and gitCommit.
        let rel_res = engine
            .execute_patch_with_options(
                mk_sub(Stage::Release, "HEAD"),
                TrustedExecutionOptions {
                    head_sha: Some(commit_sha.clone()),
                    ..TrustedExecutionOptions::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(rel_res.state, "PASSED");
        let ro_step_1 = rel_res
            .steps
            .iter()
            .find(|s| s.step_id == "emit-readonly")
            .unwrap();
        assert_eq!(ro_step_1.cache_hit, "NONE");
        let bundle_hash = rel_res
            .provenance_bundle_cas_hash
            .clone()
            .expect("release run must be signed");
        let fetched = engine.get_run(&rel_res.run_id).await.unwrap().unwrap();
        assert_eq!(
            fetched.provenance_bundle_cas_hash.as_deref(),
            Some(bundle_hash.as_str())
        );

        let slsa_bytes = cas.get_blob(&rel_res.provenance_cas_hash).await.unwrap();
        let slsa_val: serde_json::Value = serde_json::from_slice(&slsa_bytes).unwrap();
        let expected_pipe = sumex_core::cas::sha256_hex(pipeline.as_bytes());
        let expected_art = sumex_core::cas::sha256_hex(b"hello-slsa");
        let expected_cached = sumex_core::cas::sha256_hex(b"hello-cached");
        assert_eq!(
            slsa_val["subject"][1]["name"],
            "step/emit-cached/out/cached.txt"
        );
        assert_eq!(slsa_val["subject"][1]["digest"]["sha256"], expected_cached);
        assert_eq!(slsa_val["subject"][2]["name"], "step/emit/out/artifact.txt");
        assert_eq!(slsa_val["subject"][2]["digest"]["sha256"], expected_art);
        assert_eq!(
            slsa_val["predicate"]["buildDefinition"]["externalParameters"]["pipeline"]["digest"]["sha256"],
            expected_pipe
        );
        assert_eq!(
            slsa_val["predicate"]["buildDefinition"]["externalParameters"]["stages"],
            serde_json::json!(["release"])
        );
        assert_eq!(
            slsa_val["predicate"]["buildDefinition"]["externalParameters"]["policy"]["decision"],
            "HUMAN_REVIEW_REQUIRED"
        );
        assert_eq!(
            slsa_val["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"],
            commit_sha
        );

        // Second release run hits EXACT_CAS on emit-cached and still binds both output digests.
        let rel_res_cached = engine
            .execute_patch_with_options(
                mk_sub(Stage::Release, "HEAD"),
                TrustedExecutionOptions {
                    head_sha: Some("not-a-commit".into()),
                    ..TrustedExecutionOptions::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(rel_res_cached.state, "PASSED");
        let cached_step = rel_res_cached
            .steps
            .iter()
            .find(|s| s.step_id == "emit-cached")
            .unwrap();
        assert_eq!(cached_step.cache_hit, "EXACT_CAS");
        let ro_step_2 = rel_res_cached
            .steps
            .iter()
            .find(|s| s.step_id == "emit-readonly")
            .unwrap();
        assert_eq!(ro_step_2.cache_hit, "NONE");
        let slsa_cached_bytes = cas
            .get_blob(&rel_res_cached.provenance_cas_hash)
            .await
            .unwrap();
        let slsa_cached: serde_json::Value = serde_json::from_slice(&slsa_cached_bytes).unwrap();
        assert_eq!(
            slsa_cached["subject"][1]["name"],
            "step/emit-cached/out/cached.txt"
        );
        assert_eq!(
            slsa_cached["subject"][1]["digest"]["sha256"],
            expected_cached
        );
        assert_eq!(
            slsa_cached["subject"][2]["name"],
            "step/emit/out/artifact.txt"
        );
        assert_eq!(slsa_cached["subject"][2]["digest"]["sha256"], expected_art);
        assert!(
            slsa_cached["predicate"]["buildDefinition"]["resolvedDependencies"][0]
                .get("digest")
                .is_none(),
            "non-immutable head_sha must be filtered out"
        );

        let bundle_bytes = cas.get_blob(&bundle_hash).await.unwrap();
        let bundle_val: serde_json::Value = serde_json::from_slice(&bundle_bytes).unwrap();
        assert_eq!(bundle_val["mockBundle"], true);

        // 3. Verify fail-open and fail-closed on signing errors.
        let fail_script =
            format!("#!{python_bin}\nimport sys\nsys.stderr.write('boom\\n')\nsys.exit(2)\n");
        let fail_cosign = dir.path().join("fail-cosign");
        std::fs::write(&fail_cosign, fail_script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fail_cosign, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let fail_open_eng = SumexEngine::new(
            cas.clone(),
            runner.clone(),
            None,
            None,
            AuditLog::open(dir.path().join("audit-open.jsonl")).unwrap(),
            None,
            SecretVault::new(),
        )
        .with_provenance_signing(crate::provenance::ProvenanceSigningConfig {
            cosign_bin: fail_cosign.clone(),
            fail_closed: false,
            ..signing_cfg.clone()
        });
        let open_res = fail_open_eng
            .execute_patch(mk_sub(Stage::Release, &commit_sha))
            .await
            .unwrap();
        assert_eq!(open_res.state, "PASSED");
        assert!(open_res.provenance_bundle_cas_hash.is_none());

        let fail_closed_eng = SumexEngine::new(
            cas,
            runner,
            None,
            None,
            AuditLog::open(dir.path().join("audit-closed.jsonl")).unwrap(),
            None,
            SecretVault::new(),
        )
        .with_provenance_signing(crate::provenance::ProvenanceSigningConfig {
            cosign_bin: fail_cosign,
            fail_closed: true,
            ..signing_cfg
        });
        let closed_err = fail_closed_eng
            .execute_patch(mk_sub(Stage::Release, &commit_sha))
            .await
            .unwrap_err();
        assert!(
            closed_err.to_string().contains("fail-closed"),
            "unexpected error: {closed_err:#}"
        );
    }

    #[tokio::test]
    async fn wave_a2_provenance_stages_fail_closed_audit_and_diagnostics_redaction() {
        use sumex_distill::{
            CompressionStats, DistilledDiagnostic, DistilledDiagnostics, FlakinessReport,
        };

        // 1. collect_effective_run_stages unions executed DAG step stages with requested stages.
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "eff-stages",
  steps: [
    step("check", { stage: "pre_pr", command: ["true"] }),
    step("pub", { stage: "release", command: ["true"] })
  ]
});"#;
        let dag = sumex_dsl::evaluate_pipeline_ts(pipeline).unwrap();
        let steps = vec![RunStepResult {
            step_id: "pub".into(),
            state: "PASSED".into(),
            cache_hit: "NONE".into(),
            duration_ms: 1,
            exit_code: 0,
            flaky_detected: false,
            raw_log_cas_hash: "sha256:".to_string() + &"0".repeat(64),
            output_digests: vec![],
            runner_backend: "local".into(),
            vm_boot_ms: 0,
            worker_id: None,
            l1_cache_hits: 0,
            blobs_fetched: 0,
        }];
        let eff = runner::collect_effective_run_stages(&[Stage::PrePr], &steps, Some(&dag));
        assert_eq!(eff, vec![Stage::PrePr, Stage::Release]);

        // 2. build_slsa_statement_for_run fails on invalid hash when fail_closed=true, falls back when false.
        let actor = AuditActor {
            kind: "HUMAN".into(),
            identity: "tester".into(),
            model_name: None,
            model_version: None,
            session_id: None,
            origin_ref: None,
        };
        let bad_slsa_input = sumex_policy::SlsaProvenanceInput {
            run_id: "r1",
            repo_id: "fike/sumex",
            base_commit: "HEAD",
            virtual_tree_hash: "not-a-valid-sha256",
            runner_backend: "local",
            actor: &actor,
            step_log_hashes: &[],
            finished_on_unix_ms: 1,
            git_commit: None,
            declared_outputs: &[],
            pipeline_sha256: None,
            policy_summary: None,
            stages: &[],
        };
        assert!(runner::build_slsa_statement_for_run(&bad_slsa_input, true).is_err());
        assert!(runner::build_slsa_statement_for_run(&bad_slsa_input, false).is_ok());
        assert!(!runner::strict_slsa_required(false, false));
        assert!(!runner::strict_slsa_required(false, true));
        assert!(!runner::strict_slsa_required(true, false));
        assert!(runner::strict_slsa_required(true, true));

        // 3. Fail-closed signing failure logs PROVENANCE_SIGNING_FAILED and redacts cosign stderr secrets.
        let dir = tempfile::tempdir().unwrap();
        let dyn_secret = format!("ghp_{}", "z".repeat(36));
        let mut vault = SecretVault::new();
        vault.insert("COSIGN_ERR_SEC", &dyn_secret);
        let python_bin = if std::path::Path::new("/usr/bin/python3").exists() {
            "/usr/bin/python3"
        } else {
            "python3"
        };
        let fail_cosign = dir.path().join("fail-secret-cosign");
        std::fs::write(
            &fail_cosign,
            format!("#!{python_bin}\nimport sys\nsys.stderr.write('leaked {dyn_secret}\\n')\nsys.exit(2)\n"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fail_cosign, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let audit = AuditLog::open(&audit_path).unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            vault.clone(),
        )
        .with_provenance_signing(crate::provenance::ProvenanceSigningConfig {
            mode: crate::provenance::ProvenanceSigningMode::CosignKeyless,
            cosign_bin: fail_cosign,
            stages: vec![Stage::Release],
            fail_closed: true,
            ..crate::provenance::ProvenanceSigningConfig::default()
        });
        let err = engine
            .execute_patch(PatchSubmission {
                repo_id: "fike/sumex".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: pipeline.as_bytes().to_vec(),
                    mode: None,
                }],
                actor,
                target_steps: vec![],
                stages: vec![],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap_err();
        let err_msg = format!("{err:#}");
        assert!(err_msg.contains("fail-closed"), "{err_msg}");
        assert!(!err_msg.contains(&dyn_secret), "{err_msg}");
        assert!(err_msg.contains("[REDACTED_BY_SUMEX]"), "{err_msg}");
        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        assert!(
            audit_text.contains("\"PROVENANCE_SIGNING_FAILED\""),
            "expected PROVENANCE_SIGNING_FAILED in audit log: {audit_text}"
        );

        // 4. redact_diagnostics_with redacts workdir, code, and file in addition to message/hint/etc.
        let mut diag = DistilledDiagnostics {
            schema_version: "1".into(),
            run_id: "r1".into(),
            step_id: "check".into(),
            flakiness: FlakinessReport {
                verified_deterministic: true,
                reexecutions: 0,
                flaky_detected: false,
            },
            compression: CompressionStats {
                raw_bytes: 10,
                distilled_bytes: 10,
                compression_ratio: 1.0,
                estimated_tokens_saved: 0,
            },
            raw_log_cas_hash: "sha256:".to_string() + &"0".repeat(64),
            workdir: Some(format!("svc/{dyn_secret}")),
            diagnostics: vec![DistilledDiagnostic {
                id: "d1".into(),
                severity: "error".into(),
                category: "compiler".into(),
                code: Some(format!("E_{dyn_secret}")),
                file: Some(format!("src/{dyn_secret}.rs")),
                line: Some(1),
                end_line: None,
                column: None,
                message: "boom".into(),
                hint: None,
                symbol_signature: None,
                ast_context: None,
                clean_stack_trace: vec![],
            }],
            truncated_count: 0,
        };
        pipeline_io::redact_diagnostics_with(&mut diag, |s| vault.redact_str(s));
        assert!(!diag.workdir.unwrap().contains(&dyn_secret));
        assert!(
            !diag.diagnostics[0]
                .code
                .as_ref()
                .unwrap()
                .contains(&dyn_secret)
        );
        assert!(
            !diag.diagnostics[0]
                .file
                .as_ref()
                .unwrap()
                .contains(&dyn_secret)
        );
    }

    #[tokio::test]
    async fn wave_c2_metrics_finops_cache_and_invalidation() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.log")).unwrap();
        let engine = SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );

        let initial = engine
            .cached_metrics_finops_summary(std::time::Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(initial.total_runs, 0);

        cas.upsert_run(&StoredRun {
            run_id: "r1".into(),
            repo_id: "org/app".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:t".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 10,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            ..Default::default()
        })
        .await
        .unwrap();

        // Within TTL, cached snapshot is returned without re-querying SQLite.
        let cached = engine
            .cached_metrics_finops_summary(std::time::Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(cached.total_runs, 0);

        // Explicit invalidation forces an immediate refresh.
        engine.invalidate_metrics_finops_cache().await;
        let refreshed = engine
            .cached_metrics_finops_summary(std::time::Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(refreshed.total_runs, 1);

        // Expired TTL also triggers a refresh.
        cas.upsert_run(&StoredRun {
            run_id: "r2".into(),
            repo_id: "org/app".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:t".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 12,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let expired = engine
            .cached_metrics_finops_summary(std::time::Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(expired.total_runs, 2);

        // seed_metrics_from_cas primes cache as well.
        engine.seed_metrics_from_cas().await.unwrap();
        assert!(engine.metrics_finops_cache.lock().await.is_some());

        // Exact TTL boundary is stale (strict `<`).
        assert!(cache_entry_is_fresh(
            Duration::from_secs(14),
            Duration::from_secs(15)
        ));
        assert!(!cache_entry_is_fresh(
            Duration::from_secs(15),
            Duration::from_secs(15)
        ));
    }

    #[tokio::test]
    async fn wave_c2_incremental_wave_refresh_and_offloaded_dsl() {
        assert!(!LocalIsolatedRunner.isolates_workspace());
        assert!(
            !LocalIsolatedRunner::with_extra_env(std::collections::BTreeMap::new())
                .isolates_workspace()
        );
        assert!(sumex_runner::OverlayIsolatedRunner.isolates_workspace());
        assert!(runner::step_mutated_in_place(false, false));
        assert!(!runner::step_mutated_in_place(true, false));
        assert!(!runner::step_mutated_in_place(false, true));
        assert!(!runner::step_mutated_in_place(true, true));
        assert_eq!(
            runner::classify_wave_index_action(true, &[]),
            runner::WaveIndexAction::FullScan
        );
        assert_eq!(
            runner::classify_wave_index_action(true, &["a.txt".into()]),
            runner::WaveIndexAction::FullScan
        );
        assert_eq!(
            runner::classify_wave_index_action(false, &["a.txt".into()]),
            runner::WaveIndexAction::IncrementalRefresh
        );
        assert_eq!(
            runner::classify_wave_index_action(false, &[]),
            runner::WaveIndexAction::Reuse
        );

        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "two-wave",
  steps: [
    step("gen", {
      command: ["sh", "-c", "printf v2 > out.txt"],
      outputs: ["out.txt"],
      cache_policy: "disabled"
    }),
    step("noop", {
      depends_on: ["gen"],
      command: ["true"],
      cache_policy: "disabled"
    }),
    step("check", {
      depends_on: ["noop"],
      command: ["grep", "-q", "v2", "out.txt"],
      inputs: ["out.txt"],
      cache_policy: "disabled"
    })
  ]
});"#;
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(repo_dir.join(".sumex/pipeline.ts"), pipeline).unwrap();
        std::fs::write(repo_dir.join("out.txt"), "v1\n").unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&repo_dir)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.log")).unwrap();
        let engine = SumexEngine::new(
            cas,
            Arc::new(sumex_runner::OverlayIsolatedRunner),
            Some(dir.path().to_path_buf()),
            None,
            audit,
            None,
            SecretVault::new(),
        );

        let dag = engine
            .evaluate_pipeline_ts_offloaded(pipeline.to_string())
            .await
            .unwrap();
        assert_eq!(dag.steps.len(), 3);

        // Prime cache with 0 runs before executing so we verify post-upsert invalidation.
        let prom_before = engine.render_prometheus_metrics().await.unwrap();
        assert!(
            prom_before.contains("sumex_finops_runs_total 0"),
            "{prom_before}"
        );

        let res = engine
            .execute_patch_with_options(
                PatchSubmission {
                    repo_id: "repo".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![],
                    actor: AuditActor {
                        kind: "HUMAN".into(),
                        identity: "dev".into(),
                        model_name: None,
                        model_version: None,
                        session_id: None,
                        origin_ref: None,
                    },
                    speculative_queue: false,
                    target_steps: vec![],
                    stages: vec![],
                    preapplied_diff: false,
                },
                TrustedExecutionOptions {
                    trusted_pipeline_ts: Some(pipeline.to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(res.state, "PASSED");
        assert_eq!(res.steps.len(), 3);
        let prom = engine.render_prometheus_metrics().await.unwrap();
        assert!(prom.contains("sumex_finops_runs_total 1"), "{prom}");
        assert!(
            prom.contains("sumex_runs_total{state=\"PASSED\"} 1"),
            "{prom}"
        );
    }

    #[tokio::test]
    async fn issue_309_verify_compiler_cache_bearer_requires_auth_when_any_token_configured() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let all_none = SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        );
        assert_eq!(
            all_none.verify_compiler_cache_bearer(None),
            Some(CompilerCacheAuthContext {
                access: CompilerCacheAccess::ReadWrite,
                pool: "pool_a",
            })
        );

        let admin_only = SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            Some("adm".into()),
            AuditLog::open(dir.path().join("a1.jsonl")).unwrap(),
            None,
            SecretVault::new(),
        );
        assert_eq!(admin_only.verify_compiler_cache_bearer(None), None);
        assert_eq!(
            admin_only.verify_compiler_cache_bearer(Some("Bearer adm")),
            None
        );

        let pool_a_only = SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            AuditLog::open(dir.path().join("a2.jsonl")).unwrap(),
            None,
            SecretVault::new(),
        )
        .with_worker_auth_tokens(Some("pa".into()), None);
        assert_eq!(pool_a_only.verify_compiler_cache_bearer(None), None);
        assert_eq!(
            pool_a_only.verify_compiler_cache_bearer(Some("Bearer pa")),
            Some(CompilerCacheAuthContext {
                access: CompilerCacheAccess::ReadWrite,
                pool: "pool_a",
            })
        );
        assert_eq!(
            pool_a_only.verify_compiler_cache_bearer(Some("Bearer wrong")),
            None
        );
        assert_eq!(
            pool_a_only.verify_compiler_cache_bearer(Some("Bearer   ")),
            None
        );
        assert_eq!(
            pool_a_only.verify_compiler_cache_bearer(Some("Basic pa")),
            None
        );

        let pool_b_only = SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            AuditLog::open(dir.path().join("a3.jsonl")).unwrap(),
            None,
            SecretVault::new(),
        )
        .with_worker_auth_tokens(None, Some("pb".into()));
        assert_eq!(pool_b_only.verify_compiler_cache_bearer(None), None);
        assert_eq!(
            pool_b_only.verify_compiler_cache_bearer(Some("Bearer pb")),
            Some(CompilerCacheAuthContext {
                access: CompilerCacheAccess::ReadOnly,
                pool: "pool_b",
            })
        );
        assert_eq!(
            pool_b_only.verify_compiler_cache_bearer(Some("Bearer wrong")),
            None
        );

        let combined = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("adm".into()),
            AuditLog::open(dir.path().join("a4.jsonl")).unwrap(),
            None,
            SecretVault::new(),
        )
        .with_worker_auth_tokens(Some("pa".into()), Some("pb".into()));
        assert_eq!(
            combined.verify_compiler_cache_bearer(Some("Bearer pa")),
            Some(CompilerCacheAuthContext {
                access: CompilerCacheAccess::ReadWrite,
                pool: "pool_a",
            })
        );
        assert_eq!(
            combined.verify_compiler_cache_bearer(Some("Bearer pb")),
            Some(CompilerCacheAuthContext {
                access: CompilerCacheAccess::ReadOnly,
                pool: "pool_b",
            })
        );
        assert_eq!(
            combined.verify_compiler_cache_bearer(Some("Bearer adm")),
            None
        );
    }

    #[test]
    fn issue_306_overloaded_classifier_and_ast_key_gate() {
        let direct = anyhow::Error::new(ServerOverloadedError);
        assert!(is_overloaded_error(&direct));
        let wrapped = direct.context("submit patch").context("grpc");
        assert!(is_overloaded_error(&wrapped));
        let unrelated = anyhow::anyhow!("other").context("outer");
        assert!(!is_overloaded_error(&unrelated));

        use sumex_core::CachePolicy;
        assert!(!runner::should_compute_ast_action_key(
            &CachePolicy::Disabled,
            true,
            true
        ));
        assert!(!runner::should_compute_ast_action_key(
            &CachePolicy::ReadOnly,
            false,
            true
        ));
        assert!(!runner::should_compute_ast_action_key(
            &CachePolicy::ReadOnly,
            true,
            false
        ));
        assert!(runner::should_compute_ast_action_key(
            &CachePolicy::ReadOnly,
            true,
            true
        ));
        assert!(!runner::should_compute_ast_action_key(
            &CachePolicy::ReadWrite,
            false,
            true
        ));
        assert!(!runner::should_compute_ast_action_key(
            &CachePolicy::ReadWrite,
            true,
            false
        ));
        assert!(runner::should_compute_ast_action_key(
            &CachePolicy::ReadWrite,
            true,
            true
        ));
    }

    #[test]
    fn issue_301_slice_step_logs_handles_tail_lines_and_utf8_max_tokens() {
        let empty = slice_step_logs("", None, None);
        assert_eq!(empty, (String::new(), 0, 0, 0, 0, false));

        let text = "line1\nline2\nline3\nline4";
        let (out0, tot0, ret0, _, _, trunc0) = slice_step_logs(text, Some(0), None);
        assert_eq!((out0.as_str(), tot0, ret0, trunc0), ("", 4, 0, true));

        let (out_empty_0, _, _, _, _, trunc_empty_0) = slice_step_logs("", Some(0), None);
        assert_eq!((out_empty_0.as_str(), trunc_empty_0), ("", false));

        let (out2, tot2, ret2, tb2, rb2, trunc2) = slice_step_logs(text, Some(2), None);
        assert_eq!(out2, "line3\nline4");
        assert_eq!((tot2, ret2, tb2, rb2, trunc2), (4, 2, text.len(), 11, true));

        // Non-power-of-two line count distinguishes `total_lines - n` from `total_lines / n`.
        let five = "l1\nl2\nl3\nl4\nl5";
        let (out5, tot5, ret5, _, _, trunc5) = slice_step_logs(five, Some(2), None);
        assert_eq!(out5, "l4\nl5");
        assert_eq!((tot5, ret5, trunc5), (5, 2, true));

        // Exact token byte boundary (8 bytes == 2 * 4) is NOT truncated.
        let exact = "12345678";
        let (out_exact, _, _, _, rb_exact, trunc_exact) = slice_step_logs(exact, None, Some(2));
        assert_eq!(out_exact, exact);
        assert_eq!((rb_exact, trunc_exact), (8, false));

        let (out_all, _, ret_all, _, _, trunc_all) = slice_step_logs(text, Some(4), None);
        assert_eq!(out_all, text);
        assert_eq!((ret_all, trunc_all), (4, false));

        let (out_tok0, _, _, _, _, trunc_tok0) = slice_step_logs(text, None, Some(0));
        assert_eq!((out_tok0.as_str(), trunc_tok0), ("", true));

        let (out_empty_tok0, _, _, _, _, trunc_empty_tok0) = slice_step_logs("", None, Some(0));
        assert_eq!((out_empty_tok0.as_str(), trunc_empty_tok0), ("", false));

        // UTF-8 multi-byte tail slicing never panics or splits code points.
        let utf8 = "áéíóú1234";
        let (out_utf8, _, _, _, rb_u, trunc_u) = slice_step_logs(utf8, None, Some(1));
        assert!(trunc_u);
        assert!(rb_u <= 4);
        assert_eq!(out_utf8, "1234");
    }

    #[tokio::test]
    async fn issue_301_get_step_logs_redacts_secrets_and_cancel_run_stops_active_step() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let secret_val = format!("ghp_{}", "s".repeat(36));
        let mut vault = SecretVault::new();
        vault.insert("GH_TOKEN", &secret_val);

        let raw_hash = cas
            .put_blob(format!("first\nleak={secret_val}\nlast").as_bytes())
            .await
            .unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            vault,
        ));
        let step_res = RunStepResult {
            step_id: "build".into(),
            state: "PASSED".into(),
            cache_hit: "NONE".into(),
            duration_ms: 10,
            exit_code: 0,
            flaky_detected: false,
            raw_log_cas_hash: raw_hash.clone(),
            runner_backend: "local".into(),
            vm_boot_ms: 0,
            worker_id: None,
            l1_cache_hits: 0,
            blobs_fetched: 0,
            output_digests: vec![],
        };
        let empty_step = RunStepResult {
            step_id: "empty".into(),
            raw_log_cas_hash: String::new(),
            ..step_res.clone()
        };
        cas.upsert_run(&sumex_core::StoredRun {
            run_id: "run_logs".into(),
            repo_id: "repo".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "v".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 10,
            policy_json: serde_json::to_string(&sumex_policy::PolicyEvaluation {
                risk_level: sumex_policy::RiskLevel::Low,
                decision: sumex_policy::PolicyDecision::AutoMerge,
                violations: vec![],
                blast_radius_score: 0.0,
                blast_radius_contributors: vec![],
            })
            .unwrap(),
            steps_json: serde_json::to_string(&vec![step_res, empty_step]).unwrap(),
            diagnostics_json: "[]".into(),
            ..Default::default()
        })
        .await
        .unwrap();

        assert!(matches!(
            engine.get_step_logs(" ", "build", None, None).await,
            Err(StepLogsError::InvalidInput(_))
        ));
        assert!(matches!(
            engine.get_step_logs("run_logs", "", None, None).await,
            Err(StepLogsError::InvalidInput(_))
        ));
        assert!(matches!(
            engine.get_step_logs("missing", "build", None, None).await,
            Err(StepLogsError::RunNotFound(_))
        ));
        assert!(matches!(
            engine
                .get_step_logs("run_logs", "missing", None, None)
                .await,
            Err(StepLogsError::StepNotFound(_))
        ));
        let empty_logs = engine
            .get_step_logs("run_logs", "empty", None, None)
            .await
            .unwrap();
        assert!(empty_logs.logs.is_empty());
        assert_eq!(empty_logs.total_lines, 0);

        let logs = engine
            .get_step_logs("run_logs", "build", Some(2), None)
            .await
            .unwrap();
        assert!(!logs.logs.contains(&secret_val));
        assert!(logs.logs.contains("[REDACTED_BY_SUMEX]"));
        assert_eq!(logs.total_lines, 3);
        assert_eq!(logs.returned_lines, 2);
        assert!(logs.truncated);
        assert_eq!(logs.raw_log_cas_hash, raw_hash);

        // cancel_run validation & already-finished run behavior
        assert!(matches!(
            engine.cancel_run("  ").await,
            Err(CancelRunError::InvalidRunId(_))
        ));
        assert!(matches!(
            engine.cancel_run("nope").await,
            Err(CancelRunError::NotFound(_))
        ));
        let finished = engine.cancel_run("run_logs").await.unwrap();
        assert!(!finished.cancelled);
        assert_eq!(finished.state, "PASSED");

        // Cancel an active in-flight async run cooperatively.
        let repo_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(repo_dir.path().join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.path().join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "cancel-test",
  steps: [step("slow", { command: ["sleep", "5"] })],
});
"#,
        )
        .unwrap();
        let init_git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .args(args)
                .current_dir(repo_dir.path())
                .status()
                .unwrap();
            assert!(st.success());
        };
        init_git(&["init"]);
        init_git(&["config", "user.email", "t@example.com"]);
        init_git(&["config", "user.name", "t"]);
        init_git(&["add", "."]);
        init_git(&["commit", "-m", "init"]);

        let engine_repo = Arc::new(SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            Some(repo_dir.path().to_path_buf()),
            None,
            AuditLog::open(dir.path().join("data/audit2.jsonl")).unwrap(),
            None,
            SecretVault::new(),
        ));
        let accepted = engine_repo
            .submit_patch_async(
                PatchSubmission {
                    repo_id: repo_dir.path().to_string_lossy().into_owned(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![],
                    actor: AuditActor {
                        kind: "AGENT".into(),
                        identity: "bot".into(),
                        model_name: None,
                        model_version: None,
                        session_id: None,
                        origin_ref: None,
                    },
                    target_steps: vec![],
                    stages: vec![Stage::PrePr],
                    speculative_queue: false,
                    preapplied_diff: false,
                },
                4,
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let cancel_out = engine_repo.cancel_run(&accepted.run_id).await.unwrap();
        assert!(cancel_out.cancelled);
        assert_eq!(cancel_out.state, "CANCELLING");
        assert!(engine_repo.drain_async_runs(Duration::from_secs(3)).await);
        let done = engine_repo
            .get_run(&accepted.run_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(done.state, "CANCELLED");

        let after_done = engine_repo.cancel_run(&accepted.run_id).await.unwrap();
        assert!(!after_done.cancelled);
        assert_eq!(after_done.state, "CANCELLED");

        let _direct_rx = engine_repo.register_cancellation("run-unreg-direct");
        engine_repo.unregister_cancellation("run-unreg-direct");
        assert!(matches!(
            engine_repo.cancel_run("run-unreg-direct").await,
            Err(CancelRunError::NotFound(_))
        ));
    }
}
