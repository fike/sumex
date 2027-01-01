// SPDX-License-Identifier: Apache-2.0

pub(crate) mod async_runs;
mod auth;
mod dag_scheduler;
pub mod merge_queue_exec;
mod pipeline_io;
mod proto_conv;
pub mod queue;
mod runner;
mod runner_types;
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
    ReleaseTokenProvider, RunResult, RunStepResult, ServerOverloadedError, is_overloaded_error,
    parse_stage_filter, wait_for_shutdown,
};

use crate::metrics::MetricsRegistry;
use anyhow::{Context, Result};
use opentelemetry::metrics::Histogram;
use pipeline_io::{redact_bytes_dual, redact_str_dual};
use session_cache::{SESSION_ATTEMPTS_TTL_MS, SessionAttemptsCache};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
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
    pub compiler_cache_rw_token: Option<String>,
    pub compiler_cache_ro_token: Option<String>,
    pub eval_client: Option<EvalClient>,
    pub audit_log: Arc<Mutex<AuditLog>>,
    pub merge_queue: std::sync::Mutex<SpeculativeMergeQueue>,
    pub merge_queue_config: MergeQueueConfig,
    pub merge_executor: Arc<dyn MergeExecutor>,
    pub(in crate::engine) merge_coordinator: Arc<merge_queue_exec::SpeculativeQueueCoordinator>,
    pub worker_registry: Option<Arc<crate::cluster::WorkerRegistry>>,
    pub k8s_pool_b: Option<Arc<crate::cluster::K8sSandboxPoolRunner>>,
    pub release_token_provider: Option<Arc<dyn ReleaseTokenProvider>>,
    pub step_queue: Arc<StepConcurrencyQueue>,
    pub provenance_signing: crate::provenance::ProvenanceSigningConfig,
    pub metrics: Arc<MetricsRegistry>,
    pub(in crate::engine) gc_max_age_secs: u64,
    pub(in crate::engine) gc_min_blob_age_secs: u64,
    pub(in crate::engine) gc_runs_max_age_secs: Option<u64>,
    pub(in crate::engine) gc_compiler_cache_max_bytes: Option<u64>,
    pub(in crate::engine) gc_max_bytes: Option<u64>,
    pub(in crate::engine) gc_lock: tokio::sync::Mutex<()>,
    pub(in crate::engine) gc_watermark: Arc<GcWatermarkState>,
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
    pub(in crate::engine) active_run_tracker: Arc<ActiveRunTracker>,
}

pub(in crate::engine) const DEFAULT_GC_WATERMARK_DEBOUNCE_MS: u64 = 30_000;

fn exceeds_watermark_cap(approx_bytes: u64, cap: Option<u64>) -> bool {
    let Some(cap) = cap.filter(|&c| c > 0) else {
        return false;
    };
    let threshold = ((u128::from(cap) * 95) / 100).max(1) as u64;
    approx_bytes >= threshold
}

/// Returns `true` when approximate compiler-cache or total L2 CAS usage reaches 95% of its own
/// active byte cap and the debounce window has elapsed since the previous watermark wakeup.
pub(in crate::engine) fn should_trigger_watermark_gc(
    approx_compiler_bytes: u64,
    approx_total_bytes: u64,
    compiler_cap: Option<u64>,
    total_cap: Option<u64>,
    last_trigger_ms: u64,
    now_ms: u64,
    debounce_ms: u64,
) -> bool {
    let over_cap = exceeds_watermark_cap(approx_compiler_bytes, compiler_cap)
        || exceeds_watermark_cap(approx_total_bytes, total_cap);
    over_cap && now_ms.saturating_sub(last_trigger_ms) >= debounce_ms
}

pub(in crate::engine) struct GcWatermarkState {
    compiler_cache_max_bytes: AtomicU64,
    max_bytes: AtomicU64,
    approx_compiler_cache_bytes: AtomicU64,
    approx_total_cas_bytes: AtomicU64,
    last_trigger_ms: AtomicU64,
    debounce_ms: AtomicU64,
    pub(in crate::engine) wakeup: Arc<tokio::sync::Notify>,
    metrics: Arc<MetricsRegistry>,
}

impl GcWatermarkState {
    fn new(metrics: Arc<MetricsRegistry>) -> Self {
        Self {
            compiler_cache_max_bytes: AtomicU64::new(0),
            max_bytes: AtomicU64::new(0),
            approx_compiler_cache_bytes: AtomicU64::new(0),
            approx_total_cas_bytes: AtomicU64::new(0),
            last_trigger_ms: AtomicU64::new(0),
            debounce_ms: AtomicU64::new(DEFAULT_GC_WATERMARK_DEBOUNCE_MS),
            wakeup: Arc::new(tokio::sync::Notify::new()),
            metrics,
        }
    }

    fn set_quotas(&self, compiler_cache_max_bytes: Option<u64>, max_bytes: Option<u64>) {
        self.compiler_cache_max_bytes
            .store(compiler_cache_max_bytes.unwrap_or(0), Ordering::Relaxed);
        self.max_bytes
            .store(max_bytes.unwrap_or(0), Ordering::Relaxed);
        self.metrics
            .set_l2_cas_quotas(compiler_cache_max_bytes, max_bytes);
    }

    fn set_approx_bytes(&self, compiler_cache_bytes: u64, total_cas_bytes: u64) {
        self.approx_compiler_cache_bytes
            .store(compiler_cache_bytes, Ordering::Relaxed);
        self.approx_total_cas_bytes
            .store(total_cas_bytes, Ordering::Relaxed);
    }

    fn set_debounce_ms(&self, debounce_ms: u64) {
        self.debounce_ms.store(debounce_ms, Ordering::Relaxed);
    }

    pub(in crate::engine) fn note_write(&self, compiler_cache_bytes: u64, total_cas_bytes: u64) {
        if compiler_cache_bytes == 0 && total_cas_bytes == 0 {
            return;
        }
        let approx_cc = self
            .approx_compiler_cache_bytes
            .fetch_add(compiler_cache_bytes, Ordering::Relaxed)
            .saturating_add(compiler_cache_bytes);
        let approx_total = self
            .approx_total_cas_bytes
            .fetch_add(total_cas_bytes, Ordering::Relaxed)
            .saturating_add(total_cas_bytes);
        let cc_cap = match self.compiler_cache_max_bytes.load(Ordering::Relaxed) {
            0 => None,
            v => Some(v),
        };
        let total_cap = match self.max_bytes.load(Ordering::Relaxed) {
            0 => None,
            v => Some(v),
        };
        let debounce_ms = self.debounce_ms.load(Ordering::Relaxed);
        let now_ms = unix_now_ms();
        let last = self.last_trigger_ms.load(Ordering::Relaxed);
        if should_trigger_watermark_gc(
            approx_cc,
            approx_total,
            cc_cap,
            total_cap,
            last,
            now_ms,
            debounce_ms,
        ) && self
            .last_trigger_ms
            .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            self.metrics.record_l2_cas_watermark_trigger();
            self.wakeup.notify_one();
        }
    }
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
        let metrics = Arc::new(MetricsRegistry::new());
        let gc_watermark = Arc::new(GcWatermarkState::new(Arc::clone(&metrics)));
        let gc_watermark_obs = Arc::clone(&gc_watermark);
        let cas = cas.with_write_observer(Arc::new(move |delta| {
            gc_watermark_obs.note_write(delta.compiler_cache_bytes, delta.total_cas_bytes);
        }));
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
            compiler_cache_rw_token: None,
            compiler_cache_ro_token: None,
            eval_client,
            audit_log: Arc::new(Mutex::new(audit_log)),
            merge_queue: std::sync::Mutex::new(SpeculativeMergeQueue::new()),
            merge_queue_config: MergeQueueConfig::default(),
            merge_executor: Arc::new(NoopMergeExecutor),
            merge_coordinator: Arc::new(merge_queue_exec::SpeculativeQueueCoordinator::new()),
            worker_registry: None,
            k8s_pool_b: None,
            release_token_provider: None,
            step_queue,
            provenance_signing: crate::provenance::ProvenanceSigningConfig::default(),
            metrics,
            gc_max_age_secs: 7 * 24 * 3600,
            gc_min_blob_age_secs: sumex_core::DEFAULT_GC_MIN_BLOB_AGE_SECS,
            gc_runs_max_age_secs: Some(DEFAULT_GC_RUNS_MAX_AGE_SECS),
            gc_compiler_cache_max_bytes: None,
            gc_max_bytes: None,
            gc_lock: tokio::sync::Mutex::new(()),
            gc_watermark,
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
            active_run_tracker: Arc::new(ActiveRunTracker::default()),
        }
    }

    pub(crate) async fn append_audit_record(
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

    pub fn with_release_token_provider(mut self, provider: Arc<dyn ReleaseTokenProvider>) -> Self {
        self.release_token_provider = Some(provider);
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
        self.merge_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .set_max_queue_depth(cfg.effective_max_queue_depth());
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

    pub fn with_gc_compiler_cache_max_bytes(mut self, max_bytes: Option<u64>) -> Self {
        let normalized = max_bytes.filter(|&v| v > 0);
        self.gc_compiler_cache_max_bytes = normalized;
        self.gc_watermark.set_quotas(normalized, self.gc_max_bytes);
        self
    }

    pub fn gc_compiler_cache_max_bytes(&self) -> Option<u64> {
        self.gc_compiler_cache_max_bytes
    }

    pub fn with_gc_max_bytes(mut self, max_bytes: Option<u64>) -> Self {
        let normalized = max_bytes.filter(|&v| v > 0);
        self.gc_max_bytes = normalized;
        self.gc_watermark
            .set_quotas(self.gc_compiler_cache_max_bytes, normalized);
        self
    }

    pub fn gc_max_bytes(&self) -> Option<u64> {
        self.gc_max_bytes
    }

    pub fn with_gc_watermark_debounce_ms(self, debounce_ms: u64) -> Self {
        self.gc_watermark.set_debounce_ms(debounce_ms);
        self
    }

    pub fn note_cas_write_bytes(&self, bytes: u64) {
        self.gc_watermark.note_write(0, bytes);
    }

    /// Returns the most recently cached non-converged attempt number for `session_id`, if fresh.
    pub async fn cached_session_attempt(&self, session_id: &str) -> Option<u64> {
        self.session_attempts.lock().await.get_attempt(
            session_id,
            unix_now_ms(),
            SESSION_ATTEMPTS_TTL_MS,
        )
    }

    /// Runs one serialized CAS & action cache garbage collection pass.
    pub async fn run_gc_cycle(&self, max_age_secs: u64) -> Result<sumex_core::GcStats> {
        let _gc_guard = self.gc_lock.lock().await;
        let stats = self
            .cas
            .gc_with_options(sumex_core::GcOptions {
                max_age_secs,
                min_blob_age_secs: self.gc_min_blob_age_secs,
                runs_max_age_secs: self.gc_runs_max_age_secs,
                compiler_cache_max_bytes: self.gc_compiler_cache_max_bytes,
                gc_max_bytes: self.gc_max_bytes,
            })
            .await?;
        self.gc_watermark
            .set_approx_bytes(stats.compiler_cache_distinct_bytes, stats.cas_objects_bytes);
        self.metrics.record_l2_cas_gc(&stats);
        info!(
            removed_cache_entries = stats.removed_cache_entries,
            removed_runs = stats.removed_runs,
            removed_blobs = stats.removed_blobs,
            freed_bytes = stats.freed_bytes,
            quota_evicted_entries = stats.quota_evicted_entries,
            quota_evicted_bytes = stats.quota_evicted_bytes,
            compiler_cache_distinct_bytes = stats.compiler_cache_distinct_bytes,
            cas_objects_bytes = stats.cas_objects_bytes,
            "completed periodic CAS garbage collection"
        );
        Ok(stats)
    }

    /// Spawns a background periodic CAS garbage collector (no-op when `interval_secs == 0`).
    pub fn spawn_periodic_gc(self: &Arc<Self>, interval_secs: u64, max_age_secs: u64) {
        let _ =
            self.spawn_periodic_gc_with_shutdown(interval_secs, max_age_secs, self.shutdown_rx());
    }

    /// Spawns a shutdown-aware background periodic and high-watermark CAS garbage collector
    /// (no-op when `interval_secs == 0` and no byte quotas are configured).
    pub fn spawn_periodic_gc_with_shutdown(
        self: &Arc<Self>,
        interval_secs: u64,
        max_age_secs: u64,
        mut shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let has_quota = self.gc_compiler_cache_max_bytes.is_some() || self.gc_max_bytes.is_some();
        if interval_secs == 0 && !has_quota {
            return None;
        }
        let engine = Arc::clone(self);
        Some(tokio::spawn(async move {
            let wakeup = Arc::clone(&engine.gc_watermark.wakeup);
            if interval_secs == 0 {
                loop {
                    tokio::select! {
                        () = wakeup.notified() => {
                            if let Err(e) = engine.run_gc_cycle(max_age_secs).await {
                                let redacted = engine.redact_str(&format!("{e:#}"));
                                warn!(error = %redacted, "watermark CAS garbage collection failed");
                            }
                        }
                        () = wait_for_shutdown(&mut shutdown_rx) => break,
                    }
                }
                return;
            }
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate first tick at process startup.
            tokio::select! {
                _ = ticker.tick() => {}
                () = wakeup.notified() => {
                    if let Err(e) = engine.run_gc_cycle(max_age_secs).await {
                        let redacted = engine.redact_str(&format!("{e:#}"));
                        warn!(error = %redacted, "watermark CAS garbage collection failed");
                    }
                }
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
                    () = wakeup.notified() => {
                        if let Err(e) = engine.run_gc_cycle(max_age_secs).await {
                            let redacted = engine.redact_str(&format!("{e:#}"));
                            warn!(error = %redacted, "watermark CAS garbage collection failed");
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

    pub fn with_compiler_cache_auth_tokens(
        mut self,
        rw_token: Option<String>,
        ro_token: Option<String>,
    ) -> Self {
        self.compiler_cache_rw_token = rw_token;
        self.compiler_cache_ro_token = ro_token;
        self
    }

    pub fn verify_bearer(&self, header_val: Option<&str>) -> bool {
        verify_bearer_token(self.auth_token.as_deref(), header_val)
    }

    /// Returns `true` if any credential capable of gating `/cache/sccache` is configured and non-blank.
    pub fn has_compiler_cache_auth(&self) -> bool {
        [
            self.compiler_cache_rw_token.as_deref(),
            self.compiler_cache_ro_token.as_deref(),
            self.worker_auth_token.as_deref(),
            self.kata_worker_auth_token.as_deref(),
            self.auth_token.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|t| !t.trim().is_empty())
    }

    /// Authenticates requests to `/cache/sccache` using strictly scoped tokens.
    /// When dedicated compiler-cache tokens are configured, only those tokens are accepted
    /// (decoupling `SCCACHE_WEBDAV_TOKEN` from worker/admin credentials). Read-only is checked
    /// first so equal tokens fail closed to read-only.
    pub fn verify_compiler_cache_bearer(
        &self,
        header_val: Option<&str>,
    ) -> Option<CompilerCacheAuthContext> {
        let dedicated_mode =
            self.compiler_cache_rw_token.is_some() || self.compiler_cache_ro_token.is_some();
        if !dedicated_mode
            && self.auth_token.is_none()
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
        if let Some(admin_tok) = self.auth_token.as_deref()
            && constant_time_eq(token.as_bytes(), admin_tok.as_bytes())
        {
            return None;
        }
        let (ro_candidate, rw_candidate) = if dedicated_mode {
            (
                self.compiler_cache_ro_token.as_deref(),
                self.compiler_cache_rw_token.as_deref(),
            )
        } else {
            (
                self.kata_worker_auth_token.as_deref(),
                self.worker_auth_token.as_deref(),
            )
        };
        if let Some(ro_tok) = ro_candidate
            && !ro_tok.trim().is_empty()
            && constant_time_eq(token.as_bytes(), ro_tok.as_bytes())
        {
            return Some(CompilerCacheAuthContext {
                access: CompilerCacheAccess::ReadOnly,
                pool: "pool_b",
            });
        }
        if let Some(rw_tok) = rw_candidate
            && !rw_tok.trim().is_empty()
            && constant_time_eq(token.as_bytes(), rw_tok.as_bytes())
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

    /// Returns `true` while `run_id` is still active (in `async_runs` non-terminal state or live `events`).
    pub async fn is_run_active(&self, run_id: &str) -> bool {
        let async_entry = self
            .async_runs
            .runs
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(run_id)
            .cloned();
        if let Some(entry) = async_entry {
            let state = entry.lock().await.state.clone();
            return !matches!(
                state.as_str(),
                "PASSED" | "FAILED" | "BLOCKED_BY_POLICY" | "CANCELLED"
            );
        }
        self.events
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(run_id)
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
        let cas_objects_bytes = self.cas.cas_objects_disk_bytes().await?;
        let cc_distinct_bytes = self.cas.compiler_cache_distinct_bytes().await?;
        self.metrics.seed_from_finops(&finops);
        self.gc_watermark
            .set_approx_bytes(cc_distinct_bytes, cas_objects_bytes);
        self.metrics
            .set_l2_cas_usage(cas_objects_bytes, cc_distinct_bytes);
        self.metrics
            .set_l2_cas_quotas(self.gc_compiler_cache_max_bytes, self.gc_max_bytes);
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

/// Hard upper bound on `max_tokens` for `get_step_logs` (`1 MiB` at `4 bytes/token`).
pub const MAX_STEP_LOGS_MAX_TOKENS: usize = 262_144;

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
    let budget = max_tokens
        .unwrap_or(DEFAULT_STEP_LOGS_MAX_TOKENS)
        .min(MAX_STEP_LOGS_MAX_TOKENS);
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

pub(crate) struct ActiveRunTracker {
    active: AtomicUsize,
    notify: tokio::sync::Notify,
}

impl Default for ActiveRunTracker {
    fn default() -> Self {
        Self {
            active: AtomicUsize::new(0),
            notify: tokio::sync::Notify::new(),
        }
    }
}

pub struct EngineActiveRunGuard {
    tracker: Arc<ActiveRunTracker>,
}

impl Drop for EngineActiveRunGuard {
    fn drop(&mut self) {
        if self.tracker.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.notify.notify_waiters();
        }
    }
}

impl SumexEngine {
    pub fn enter_active_run(&self) -> EngineActiveRunGuard {
        self.active_run_tracker
            .active
            .fetch_add(1, Ordering::AcqRel);
        EngineActiveRunGuard {
            tracker: Arc::clone(&self.active_run_tracker),
        }
    }

    pub fn active_run_count(&self) -> usize {
        self.active_run_tracker.active.load(Ordering::Acquire)
    }

    /// Waits up to `timeout` for all tracked in-flight runs (sync, async, scheduler, poller)
    /// to finish.
    pub async fn drain_active_runs(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.active_run_tracker.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.active_run_tracker.active.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }
}

#[cfg(test)]
mod issue_453_active_run_tests {
    use super::*;
    use sumex_policy::{AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;

    #[tokio::test]
    async fn issue_453_active_run_tracker_tracks_and_drains_without_race() {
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

        assert_eq!(engine.active_run_count(), 0);
        assert!(engine.drain_active_runs(Duration::from_millis(50)).await);

        let g1 = engine.enter_active_run();
        let g2 = engine.enter_active_run();
        assert_eq!(engine.active_run_count(), 2);
        assert!(!engine.drain_active_runs(Duration::from_millis(30)).await);

        drop(g1);
        assert_eq!(engine.active_run_count(), 1);
        assert!(!engine.drain_active_runs(Duration::from_millis(30)).await);

        let drain_eng = Arc::clone(&engine);
        let drain_task =
            tokio::spawn(async move { drain_eng.drain_active_runs(Duration::from_secs(2)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(g2);
        assert!(drain_task.await.unwrap());
        assert_eq!(engine.active_run_count(), 0);
    }
}

#[cfg(test)]
mod tests;
