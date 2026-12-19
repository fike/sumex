use crate::metrics::MetricsRegistry;
use anyhow::{Context, Result};
use opentelemetry::metrics::Histogram;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sumex_core::cas::unix_now_ms;
use sumex_core::{
    ActionCacheEntry, CachePolicy, CasStore, FileDelta, QueueItemStatus, QueuedPatch,
    SpeculativeMergeQueue, Stage, StoredRun, VirtualWorkspace,
};
use sumex_distill::{
    DistillRequest, DistilledDiagnostics, EvalClient, EvalVerdict, distill_output,
};
use sumex_dsl::evaluate_pipeline_ts;
use sumex_policy::{
    AuditActor, AuditLog, AuditRecord, PolicyDecision, PolicyEngine, PolicyEvaluation,
    PolicyFileDelta, PolicyFileOp, SecretVault, SlsaProvenanceInput, build_slsa_provenance,
};
use sumex_runner::{SandboxRunner, StepDispatchContext};
use tokio::sync::{Mutex, broadcast, mpsc};
use tracing::{info, warn};
use ulid::Ulid;

pub mod pb {
    tonic::include_proto!("sumex.v1");
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunStepResult {
    pub step_id: String,
    pub state: String,
    pub cache_hit: String,
    pub duration_ms: u64,
    pub exit_code: i32,
    pub flaky_detected: bool,
    pub raw_log_cas_hash: String,
    #[serde(default)]
    pub runner_backend: String,
    #[serde(default)]
    pub vm_boot_ms: u64,
    #[serde(default)]
    pub worker_id: Option<String>,
    #[serde(default)]
    pub l1_cache_hits: u64,
    #[serde(default)]
    pub blobs_fetched: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunResult {
    pub run_id: String,
    pub repo_id: String,
    pub base_commit: String,
    pub virtual_tree_hash: String,
    pub state: String,
    pub patch_to_feedback_ms: u64,
    pub policy: PolicyEvaluation,
    pub steps: Vec<RunStepResult>,
    pub diagnostics: Vec<DistilledDiagnostics>,
    pub eval_verdicts: Vec<EvalVerdict>,
    pub provenance_cas_hash: String,
}

#[derive(Debug, Clone)]
pub struct PatchSubmission {
    pub repo_id: String,
    pub base_commit: String,
    pub unified_diff: String,
    pub extra_files: Vec<FileDelta>,
    pub actor: AuditActor,
    pub target_steps: Vec<String>,
    pub stages: Vec<Stage>,
    pub speculative_queue: bool,
    pub preapplied_diff: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TrustedExecutionOptions {
    pub trusted_base_repo: Option<PathBuf>,
    pub trusted_pipeline_ts: Option<String>,
    pub force_high_risk_isolation: bool,
}

/// Parses a stage filter string (`""` -> `[PrePr]`, `"all"`/`"*"` -> `[]`, or comma-separated stages).
pub fn parse_stage_filter(raw: Option<&str>) -> std::result::Result<Vec<Stage>, String> {
    let Some(s) = raw else {
        return Ok(vec![Stage::PrePr]);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(vec![Stage::PrePr]);
    }
    if matches!(trimmed, "all" | "*") {
        return Ok(vec![]);
    }
    let mut parsed = Vec::new();
    for tok in trimmed.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let st = Stage::parse_opt(tok).ok_or_else(|| {
            format!(
                "unsupported stage '{tok}' (expected pre_pr, post_merge/post_pr, release, scheduled, eval, comma-separated list, or all/*)"
            )
        })?;
        if !parsed.contains(&st) {
            parsed.push(st);
        }
    }
    if parsed.is_empty() {
        return Ok(vec![Stage::PrePr]);
    }
    Ok(parsed)
}

/// Bounded capacity for per-run observer `mpsc` event channels.
pub const RUN_EVENT_CHANNEL_CAPACITY: usize = 1024;

fn emit_run_event(
    tx: &broadcast::Sender<pb::RunEvent>,
    observer: Option<&mpsc::Sender<pb::RunEvent>>,
    ev: pb::RunEvent,
) {
    if let Some(obs) = observer
        && let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) = obs.try_send(ev.clone())
    {
        warn!(run_id = %ev.run_id, "dropping run observer event because bounded channel is full");
    }
    let _ = tx.send(ev);
}

const MAX_SESSION_ATTEMPTS_CACHE: usize = 4096;
const SESSION_ATTEMPTS_TTL_MS: u64 = 24 * 3600 * 1000;

#[derive(Debug, Clone, Copy)]
struct SessionAttemptEntry {
    attempt_number: u64,
    last_updated_ms: u64,
    seq: u64,
}

#[derive(Debug, Default)]
struct SessionAttemptsCache {
    entries: HashMap<String, SessionAttemptEntry>,
    seq: u64,
}

impl SessionAttemptsCache {
    fn get_attempt(&self, session_id: &str, now_ms: u64, ttl_ms: u64) -> Option<u64> {
        self.entries
            .get(session_id)
            .filter(|e| now_ms.saturating_sub(e.last_updated_ms) <= ttl_ms)
            .map(|e| e.attempt_number)
    }

    fn remove_and_prune(&mut self, session_id: &str, now_ms: u64, ttl_ms: u64) {
        self.entries.remove(session_id);
        self.entries
            .retain(|_, v| now_ms.saturating_sub(v.last_updated_ms) <= ttl_ms);
    }

    fn insert_bounded(
        &mut self,
        session_id: &str,
        attempt_number: u64,
        now_ms: u64,
        max_entries: usize,
        ttl_ms: u64,
    ) {
        self.entries
            .retain(|_, v| now_ms.saturating_sub(v.last_updated_ms) <= ttl_ms);
        if !self.entries.contains_key(session_id) && max_entries > 0 {
            while self.entries.len() >= max_entries {
                if let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| (v.last_updated_ms, v.seq))
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&oldest_key);
                } else {
                    break;
                }
            }
        }
        if max_entries > 0 {
            self.seq = self.seq.wrapping_add(1);
            self.entries.insert(
                session_id.to_string(),
                SessionAttemptEntry {
                    attempt_number,
                    last_updated_ms: now_ms,
                    seq: self.seq,
                },
            );
        }
    }
}

pub const DEFAULT_MAX_CONCURRENT_RUNS: usize = 16;

/// Returned when `SumexEngine`'s active-run admission semaphore is saturated.
#[derive(Debug, Clone, Copy)]
pub struct ServerOverloadedError;

impl std::fmt::Display for ServerOverloadedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("server overloaded: too many concurrent runs")
    }
}

impl std::error::Error for ServerOverloadedError {}

/// Returns `true` if `err` represents run admission overload (`ServerOverloadedError`).
pub fn is_overloaded_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<ServerOverloadedError>().is_some()
}

/// Security and admission-control configuration for the HTTP/MCP/SSE router.
#[derive(Debug, Clone)]
pub struct HttpSecurityConfig {
    pub strict_loopback_host: bool,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub rate_limit_per_sec: u32,
    pub rate_limit_burst: u32,
    pub max_http_concurrency: usize,
    pub max_sse_connections: usize,
    pub sse_idle_timeout: Duration,
}

impl Default for HttpSecurityConfig {
    fn default() -> Self {
        Self {
            strict_loopback_host: true,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            rate_limit_per_sec: 120,
            rate_limit_burst: 240,
            max_http_concurrency: 128,
            max_sse_connections: 64,
            sse_idle_timeout: Duration::from_secs(300),
        }
    }
}

/// Awaits the shutdown watch channel becoming `true` (or closing); pends forever when `None`.
pub async fn wait_for_shutdown(rx: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    let Some(r) = rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        if *r.borrow() {
            return;
        }
        if r.changed().await.is_err() {
            return;
        }
    }
}

pub struct SumexEngine {
    pub cas: CasStore,
    pub runner: Arc<dyn SandboxRunner>,
    pub policy: PolicyEngine,
    pub secrets: Arc<SecretVault>,
    runtime_secrets: Arc<std::sync::RwLock<SecretVault>>,
    shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    pub repo_root: Option<PathBuf>,
    pub auth_token: Option<String>,
    pub eval_client: Option<EvalClient>,
    pub audit_log: Mutex<AuditLog>,
    pub merge_queue: std::sync::Mutex<SpeculativeMergeQueue>,
    pub worker_registry: Option<Arc<crate::cluster::WorkerRegistry>>,
    pub metrics: Arc<MetricsRegistry>,
    gc_max_age_secs: u64,
    gc_min_blob_age_secs: u64,
    gc_runs_max_age_secs: Option<u64>,
    session_attempts: Mutex<SessionAttemptsCache>,
    events: std::sync::RwLock<HashMap<String, broadcast::Sender<pb::RunEvent>>>,
    dsl_eval_semaphore: Arc<tokio::sync::Semaphore>,
    active_run_semaphore: Arc<tokio::sync::Semaphore>,
    http_security: HttpSecurityConfig,
    patch_to_feedback_hist: Histogram<f64>,
    compression_ratio_hist: Histogram<f64>,
    convergence_loops_hist: Histogram<f64>,
}

const MAX_CONCURRENT_DSL_EVALS: usize = 4;
const DEFAULT_GC_RUNS_MAX_AGE_SECS: u64 = 2_592_000;

fn resolve_action_platform() -> String {
    let base = sumex_core::default_action_platform();
    match std::env::var("SUMEX_TOOLCHAIN_DIGEST") {
        Ok(digest) if !digest.trim().is_empty() => format!("{base}:{}", digest.trim()),
        _ => base,
    }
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
        Self {
            cas,
            runner,
            policy: PolicyEngine::default(),
            secrets: Arc::new(secrets),
            runtime_secrets,
            shutdown_rx: None,
            repo_root,
            auth_token,
            eval_client,
            audit_log: Mutex::new(audit_log),
            merge_queue: std::sync::Mutex::new(SpeculativeMergeQueue::new()),
            worker_registry: None,
            metrics: Arc::new(MetricsRegistry::new()),
            gc_max_age_secs: 7 * 24 * 3600,
            gc_min_blob_age_secs: sumex_core::DEFAULT_GC_MIN_BLOB_AGE_SECS,
            gc_runs_max_age_secs: Some(DEFAULT_GC_RUNS_MAX_AGE_SECS),
            session_attempts: Mutex::new(SessionAttemptsCache::default()),
            events: std::sync::RwLock::new(HashMap::new()),
            dsl_eval_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DSL_EVALS)),
            active_run_semaphore: Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_MAX_CONCURRENT_RUNS,
            )),
            http_security: HttpSecurityConfig::default(),
            patch_to_feedback_hist,
            compression_ratio_hist,
            convergence_loops_hist,
        }
    }

    pub fn with_worker_registry(mut self, registry: Arc<crate::cluster::WorkerRegistry>) -> Self {
        self.worker_registry = Some(registry);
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

    pub fn verify_bearer(&self, header_val: Option<&str>) -> bool {
        verify_bearer_token(self.auth_token.as_deref(), header_val)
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
        }))
    }

    pub async fn finops_summary(
        &self,
        repo_id: Option<&str>,
        since_unix_ms: Option<i64>,
    ) -> Result<sumex_core::FinOpsSummary> {
        self.cas.finops_summary(repo_id, since_unix_ms).await
    }

    pub async fn render_prometheus_metrics(&self) -> Result<String> {
        let finops = self.cas.finops_summary(None, None).await?;
        Ok(self.metrics.render_prometheus(&finops))
    }

    pub async fn execute_patch(&self, sub: PatchSubmission) -> Result<RunResult> {
        self.execute_patch_with_events(sub, None).await
    }

    pub async fn execute_patch_with_events(
        &self,
        sub: PatchSubmission,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
    ) -> Result<RunResult> {
        self.execute_patch_with_events_and_id(sub, observer, None)
            .await
    }

    pub(crate) async fn execute_patch_with_events_and_id(
        &self,
        sub: PatchSubmission,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
        explicit_run_id: Option<String>,
    ) -> Result<RunResult> {
        let base_repo = self.resolve_repo_path(&sub.repo_id);
        self.execute_patch_inner(
            sub,
            TrustedExecutionOptions {
                trusted_base_repo: base_repo,
                ..Default::default()
            },
            observer,
            explicit_run_id,
        )
        .await
    }

    pub(crate) async fn execute_patch_in_dir(
        &self,
        sub: PatchSubmission,
        trusted_base_repo: PathBuf,
    ) -> Result<RunResult> {
        self.execute_patch_with_events_in_dir(sub, trusted_base_repo, None)
            .await
    }

    pub(crate) async fn execute_patch_with_events_in_dir(
        &self,
        sub: PatchSubmission,
        trusted_base_repo: PathBuf,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
    ) -> Result<RunResult> {
        self.execute_patch_inner(
            sub,
            TrustedExecutionOptions {
                trusted_base_repo: Some(trusted_base_repo),
                ..Default::default()
            },
            observer,
            None,
        )
        .await
    }

    pub(crate) async fn execute_patch_with_options(
        &self,
        sub: PatchSubmission,
        options: TrustedExecutionOptions,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
    ) -> Result<RunResult> {
        self.execute_patch_inner(sub, options, observer, None).await
    }

    async fn execute_patch_inner(
        &self,
        sub: PatchSubmission,
        options: TrustedExecutionOptions,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
        explicit_run_id: Option<String>,
    ) -> Result<RunResult> {
        struct RunExecutionGuard<'a> {
            engine: &'a SumexEngine,
            run_id: String,
            queued_in_mq: bool,
        }

        impl Drop for RunExecutionGuard<'_> {
            fn drop(&mut self) {
                self.engine.unregister_events(&self.run_id);
                if self.queued_in_mq {
                    self.engine
                        .merge_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .report_outcome(&self.run_id, false);
                    self.queued_in_mq = false;
                }
            }
        }

        let _run_permit = self
            .active_run_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::Error::new(ServerOverloadedError))?;
        let _active_run = self.cas.enter_active_run();
        let run_id = explicit_run_id.unwrap_or_else(|| format!("run_{}", Ulid::generate()));
        let tx = self.register_events(&run_id);
        let mut guard = RunExecutionGuard {
            engine: self,
            run_id: run_id.clone(),
            queued_in_mq: false,
        };

        self.execute_patch_core(
            &run_id,
            &tx,
            &mut guard.queued_in_mq,
            sub,
            options,
            observer,
        )
        .await
    }

    async fn execute_patch_core(
        &self,
        run_id: &str,
        tx: &broadcast::Sender<pb::RunEvent>,
        queued_in_mq: &mut bool,
        sub: PatchSubmission,
        options: TrustedExecutionOptions,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
    ) -> Result<RunResult> {
        let base_repo = options.trusted_base_repo;
        let t0 = Instant::now();
        let run_id = run_id.to_string();

        let is_agent = sub.actor.kind == "AGENT";
        let ws = VirtualWorkspace::materialize_with_options(
            base_repo.as_deref(),
            &sub.base_commit,
            &sub.unified_diff,
            &sub.extra_files,
            !sub.preapplied_diff,
        )
        .context("failed to materialize virtual workspace")?;

        if sub.speculative_queue {
            let mut mq = self
                .merge_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if mq.enqueue(QueuedPatch {
                patch_id: run_id.clone(),
                repo_id: sub.repo_id.clone(),
                base_commit: sub.base_commit.clone(),
                touched_paths: ws.touched_paths.clone(),
                unified_diff: sub.unified_diff.clone(),
                extra_files: sub.extra_files.clone(),
                status: QueueItemStatus::Pending,
            }) {
                *queued_in_mq = true;
                let _ = mq.plan_speculative_batches(4);
            }
        }

        // 1. Policy evaluation (Stage 1: Secrets, `.sumex/`, Test Integrity Delta; Stage 2: Blast Radius)
        let mut preimages = ws.extra_file_preimages.clone();
        let policy_files: Vec<PolicyFileDelta> = sub
            .extra_files
            .iter()
            .map(|d| {
                let prev = preimages.get(&d.path).cloned();
                let op = match d.op {
                    sumex_core::FileDeltaOp::Upsert => {
                        preimages.insert(d.path.clone(), d.content.clone());
                        PolicyFileOp::Upsert
                    }
                    sumex_core::FileDeltaOp::Delete => {
                        preimages.remove(&d.path);
                        PolicyFileOp::Delete
                    }
                };
                PolicyFileDelta {
                    path: d.path.clone(),
                    op,
                    content: d.content.clone(),
                    previous_content: prev,
                }
            })
            .collect();
        let mut policy_eval = self.policy.evaluate_patch(
            is_agent,
            &ws.touched_paths,
            &sub.unified_diff,
            &policy_files,
        );
        let touched_pipeline_in_diff = ws.touched_paths.iter().any(|p| {
            let norm = normalize_rel_path_for_check(p);
            norm.eq_ignore_ascii_case(".sumex")
                || norm
                    .get(..7)
                    .is_some_and(|pref| pref.eq_ignore_ascii_case(".sumex/"))
        });
        let disk_pipeline_differs =
            options
                .trusted_pipeline_ts
                .as_deref()
                .is_some_and(|trusted_ts| {
                    let p = ws.root.join(".sumex").join("pipeline.ts");
                    match std::fs::symlink_metadata(&p) {
                        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => true,
                        Ok(_) => std::fs::read_to_string(&p).ok().as_deref() != Some(trusted_ts),
                        Err(_) => true,
                    }
                });
        let fork_touched_pipeline = touched_pipeline_in_diff || disk_pipeline_differs;
        if options.force_high_risk_isolation {
            policy_eval.risk_level = sumex_policy::RiskLevel::High;
            if fork_touched_pipeline {
                if !policy_eval
                    .violations
                    .iter()
                    .any(|v| v == "UNTRUSTED_FORK_PR_PIPELINE_PINNED")
                {
                    policy_eval
                        .violations
                        .push("UNTRUSTED_FORK_PR_PIPELINE_PINNED".to_string());
                }
                if policy_eval.decision == PolicyDecision::AutoMerge {
                    policy_eval.decision = PolicyDecision::HumanReviewRequired;
                }
            }
        }
        emit_run_event(
            tx,
            observer.as_ref(),
            pb::RunEvent {
                run_id: run_id.clone(),
                timestamp_unix_ms: unix_now_ms(),
                payload: Some(pb::run_event::Payload::PolicyEvaluated(
                    pb::PolicyEvaluatedEvent {
                        policy: Some(policy_to_pb(&policy_eval)),
                    },
                )),
            },
        );

        // Hard block on critical policy violations (e.g. secret leaks) before running untrusted code
        if policy_eval.decision == PolicyDecision::Block {
            let patch_to_feedback_ms = t0.elapsed().as_millis() as u64;
            let provenance_cas_hash = self
                .emit_provenance_and_audit(
                    &run_id,
                    &sub,
                    &ws.virtual_tree_hash,
                    "BLOCKED_BY_POLICY",
                    &policy_eval,
                    &[],
                )
                .await?;

            if *queued_in_mq {
                self.merge_queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .report_outcome(&run_id, false);
                *queued_in_mq = false;
            }

            let result = RunResult {
                run_id,
                repo_id: sub.repo_id,
                base_commit: sub.base_commit,
                virtual_tree_hash: ws.virtual_tree_hash,
                state: "BLOCKED_BY_POLICY".to_string(),
                patch_to_feedback_ms,
                policy: policy_eval,
                steps: vec![],
                diagnostics: vec![],
                eval_verdicts: vec![],
                provenance_cas_hash,
            };
            self.record_and_persist_run(&result, &sub.actor, None)
                .await?;
            emit_run_event(
                tx,
                observer.as_ref(),
                run_result_to_completed_event(&result),
            );
            return Ok(result);
        }

        // 2. Load and evaluate `.sumex/pipeline.ts` via oxc + rquickjs sandbox
        let mut pinned_pipeline_written = false;
        let ts_source = if let Some(ref trusted_ts) = options.trusted_pipeline_ts {
            overwrite_trusted_pipeline_ts(&ws.root, trusted_ts)?;
            pinned_pipeline_written = true;
            trusted_ts.clone()
        } else if options.force_high_risk_isolation {
            return Err(anyhow::anyhow!(
                "missing trusted .sumex/pipeline.ts on base commit for untrusted PR"
            ));
        } else {
            read_confined_pipeline_ts(&ws.root)?
        };

        let dag = {
            let _dsl_permit = self
                .dsl_eval_semaphore
                .acquire()
                .await
                .map_err(|_| anyhow::anyhow!("DSL evaluation semaphore closed"))?;
            tokio::task::spawn_blocking(move || evaluate_pipeline_ts(&ts_source))
                .await
                .context("DSL evaluation task panicked")?
                .context("failed to evaluate .sumex/pipeline.ts")?
        };
        for target in &sub.target_steps {
            let known =
                dag.step_by_id(target).is_some() || dag.evals.iter().any(|e| &e.id == target);
            if !known {
                return Err(anyhow::anyhow!("unknown target step or eval '{target}'"));
            }
        }
        let waves = if !sub.target_steps.is_empty() {
            dag.validate_and_plan()?
        } else {
            dag.plan_for_stages(&sub.stages)?
        };

        let mut step_results = Vec::new();
        let mut all_diagnostics = Vec::new();
        let mut any_failed = false;
        let mut file_index = if pinned_pipeline_written {
            sumex_core::WorkspaceFileIndex::scan(&ws.root)?
        } else {
            ws.initial_index.clone()
        };
        let mut wave_had_execution = false;
        let mut passed_steps = std::collections::HashSet::<String>::new();
        let policy_risk_level = format!("{:?}", policy_eval.risk_level).to_uppercase();
        let action_platform = resolve_action_platform();

        for wave in waves {
            if wave_had_execution {
                file_index = sumex_core::WorkspaceFileIndex::scan(&ws.root)?;
                wave_had_execution = false;
            }
            let mut wave_join_set = tokio::task::JoinSet::new();
            for step_id in wave {
                if !sub.target_steps.is_empty() && !sub.target_steps.contains(&step_id) {
                    continue;
                }
                let Some(step) = dag.step_by_id(&step_id).cloned() else {
                    continue;
                };
                let upstream_inputs = dag.upstream_interface_inputs(&step.id);
                let (resolved_env, static_env) = sumex_runner::resolve_action_env(&step);
                let key_inputs = sumex_core::ActionKeyInputs {
                    repo_id: &sub.repo_id,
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
                    runner_backend: self.runner.backend_name(),
                    platform: &action_platform,
                };
                let action_key = file_index.compute_scoped_action_key(&key_inputs)?;
                let all_deps_passed = !step.depends_on.is_empty()
                    && dag
                        .transitive_dependencies(&step.id)
                        .iter()
                        .all(|dep| passed_steps.contains(dep));
                let ast_action_key = if step.ast_early_cutoff.enabled && all_deps_passed {
                    file_index.compute_ast_action_key(
                        &ws.root,
                        &key_inputs,
                        &step.ast_early_cutoff.languages,
                    )?
                } else {
                    None
                };

                // Check CAS Action Cache (Exact match first, then sound upstream-interface AST Early Cutoff).
                // Only cache/replay passing (exit_code == 0) outcomes so transient or pre-fix failures
                // cannot poison subsequent runs across identical step inputs.
                if step.cache_policy != CachePolicy::Disabled {
                    let cached_hit = if let Some(c) = self
                        .cas
                        .get_action_cache(&action_key)
                        .await?
                        .filter(|c| c.exit_code == 0)
                    {
                        Some((c, "EXACT_CAS"))
                    } else if let Some(ref ast_key) = ast_action_key {
                        self.cas
                            .get_action_cache(ast_key)
                            .await?
                            .filter(|c| c.exit_code == 0)
                            .map(|c| (c, "AST_EARLY_CUTOFF"))
                    } else {
                        None
                    };

                    if let Some((cached, hit_kind)) = cached_hit
                        && restore_cached_outputs(&self.cas, &ws.root, &cached.outputs).await?
                    {
                        if !cached.outputs.is_empty() {
                            wave_had_execution = true;
                        }
                        passed_steps.insert(step.id.clone());
                        let summary = RunStepResult {
                            step_id: step.id.clone(),
                            state: "PASSED".to_string(),
                            cache_hit: hit_kind.to_string(),
                            duration_ms: 0,
                            exit_code: cached.exit_code,
                            flaky_detected: false,
                            raw_log_cas_hash: cached.raw_log_cas_hash.clone(),
                            runner_backend: "cas_cache".to_string(),
                            vm_boot_ms: 0,
                            worker_id: None,
                            l1_cache_hits: 0,
                            blobs_fetched: 0,
                        };
                        if let Some(dj) = &cached.distilled_json
                            && let Ok(diag) = serde_json::from_str::<DistilledDiagnostics>(dj)
                        {
                            emit_run_event(
                                tx,
                                observer.as_ref(),
                                pb::RunEvent {
                                    run_id: run_id.clone(),
                                    timestamp_unix_ms: unix_now_ms(),
                                    payload: Some(pb::run_event::Payload::DiagnosticsReady(
                                        pb::DiagnosticsReadyEvent {
                                            step_id: step.id.clone(),
                                            distilled_json: dj.clone(),
                                            compression_ratio: diag.compression.compression_ratio,
                                        },
                                    )),
                                },
                            );
                            all_diagnostics.push(diag);
                        }
                        emit_run_event(
                            tx,
                            observer.as_ref(),
                            pb::RunEvent {
                                run_id: run_id.clone(),
                                timestamp_unix_ms: unix_now_ms(),
                                payload: Some(pb::run_event::Payload::StepFinished(
                                    pb::StepFinishedEvent {
                                        summary: Some(step_to_pb(&summary)),
                                    },
                                )),
                            },
                        );
                        step_results.push(summary);
                        continue;
                    }
                }

                // Cache miss -> run in parallel within the wave
                let runner = self.runner.clone();
                let cas = self.cas.clone();
                let secrets = self.secrets.clone();
                let runtime_secrets = self.runtime_secrets.clone();
                let ws_root = ws.root.clone();
                let run_id_c = run_id.clone();
                let tx_c = tx.clone();
                let observer_c = observer.clone();
                let dispatch_ctx = StepDispatchContext {
                    repo_id: sub.repo_id.clone(),
                    risk_level: policy_risk_level.clone(),
                    file_hashes: file_index.files().clone(),
                    symlinks: file_index.symlinks().clone(),
                    upstream_inputs: upstream_inputs.clone(),
                };

                wave_join_set.spawn(async move {
                    emit_run_event(
                        &tx_c,
                        observer_c.as_ref(),
                        pb::RunEvent {
                            run_id: run_id_c.clone(),
                            timestamp_unix_ms: unix_now_ms(),
                            payload: Some(pb::run_event::Payload::StepStarted(
                                pb::StepStartedEvent {
                                    step_id: step.id.clone(),
                                    runner_backend: runner.backend_name().to_string(),
                                    vm_boot_ms: 0,
                                },
                            )),
                        },
                    );

                    let retry_enabled =
                        step.flakiness.retry_on_fail && step.flakiness.max_retries > 0;
                    let mut reexecutions: u8 = 0;
                    let mut flaky_detected = false;
                    let mut attempt_logs: Vec<(String, i32, Vec<u8>, Vec<u8>)> = Vec::new();
                    let (exec, clean_stdout, clean_stderr) = if retry_enabled {
                        async fn run_isolated_attempt(
                            runner: &Arc<dyn SandboxRunner>,
                            ws_root: &Path,
                            step: &sumex_core::StepSpec,
                            dispatch_ctx: &StepDispatchContext,
                        ) -> anyhow::Result<(
                            sumex_runner::StepExecutionOutput,
                            Vec<sumex_core::patch::CollectedOutput>,
                        )> {
                            let overlay = sumex_runner::OverlayMount::mount_or_copy(ws_root)?;
                            let out = runner
                                .execute_step_with_context(&overlay.merged_dir, step, dispatch_ctx)
                                .await?;
                            let collected = if out.exit_code == 0 && !step.outputs.is_empty() {
                                sumex_core::patch::collect_declared_output_files(
                                    &overlay.merged_dir,
                                    &step.outputs,
                                )?
                            } else {
                                Vec::new()
                            };
                            drop(overlay);
                            Ok((out, collected))
                        }

                        let (first_exec, first_outputs) =
                            run_isolated_attempt(&runner, &ws_root, &step, &dispatch_ctx).await?;
                        let first_out =
                            redact_bytes_dual(&secrets, &runtime_secrets, &first_exec.stdout);
                        let first_err =
                            redact_bytes_dual(&secrets, &runtime_secrets, &first_exec.stderr);
                        let mut total_duration_ms = first_exec.duration_ms;
                        let mut total_vm_boot_ms = first_exec.vm_boot_ms;
                        attempt_logs.push((
                            format!("attempt 1/{}", step.flakiness.max_retries.saturating_add(1)),
                            first_exec.exit_code,
                            first_out.clone(),
                            first_err.clone(),
                        ));

                        let mut chosen_exec = first_exec;
                        let mut chosen_stdout = first_out;
                        let mut chosen_stderr = first_err;
                        let mut winning_outputs = if chosen_exec.exit_code == 0 {
                            Some(first_outputs)
                        } else {
                            None
                        };

                        if chosen_exec.exit_code != 0 {
                            for retry_idx in 1..=step.flakiness.max_retries {
                                reexecutions = reexecutions.saturating_add(1);
                                let (retry_exec, retry_outputs) =
                                    run_isolated_attempt(&runner, &ws_root, &step, &dispatch_ctx)
                                        .await?;
                                total_duration_ms =
                                    total_duration_ms.saturating_add(retry_exec.duration_ms);
                                total_vm_boot_ms =
                                    total_vm_boot_ms.saturating_add(retry_exec.vm_boot_ms);
                                let r_out = redact_bytes_dual(
                                    &secrets,
                                    &runtime_secrets,
                                    &retry_exec.stdout,
                                );
                                let r_err = redact_bytes_dual(
                                    &secrets,
                                    &runtime_secrets,
                                    &retry_exec.stderr,
                                );
                                attempt_logs.push((
                                    format!("retry {retry_idx}/{}", step.flakiness.max_retries),
                                    retry_exec.exit_code,
                                    r_out.clone(),
                                    r_err.clone(),
                                ));
                                if retry_exec.exit_code == 0 {
                                    flaky_detected = true;
                                    chosen_exec = retry_exec;
                                    chosen_stdout = r_out;
                                    chosen_stderr = r_err;
                                    winning_outputs = Some(retry_outputs);
                                    break;
                                }
                            }
                        }

                        if let Some(collected) = winning_outputs
                            && !collected.is_empty()
                        {
                            sumex_core::patch::write_declared_outputs(&ws_root, &collected)?;
                        }
                        chosen_exec.duration_ms = total_duration_ms;
                        chosen_exec.vm_boot_ms = total_vm_boot_ms;
                        (chosen_exec, chosen_stdout, chosen_stderr)
                    } else {
                        let first_exec = runner
                            .execute_step_with_context(&ws_root, &step, &dispatch_ctx)
                            .await?;
                        // Redact any Control Plane secrets or token patterns BEFORE storing in CAS or distilling
                        let clean_stdout =
                            redact_bytes_dual(&secrets, &runtime_secrets, &first_exec.stdout);
                        let clean_stderr =
                            redact_bytes_dual(&secrets, &runtime_secrets, &first_exec.stderr);
                        (first_exec, clean_stdout, clean_stderr)
                    };

                    let raw_combined = if reexecutions == 0 {
                        let mut buf =
                            Vec::with_capacity(clean_stdout.len() + clean_stderr.len() + 1);
                        buf.extend_from_slice(&clean_stdout);
                        if !clean_stderr.is_empty() {
                            buf.push(b'\n');
                            buf.extend_from_slice(&clean_stderr);
                        }
                        buf
                    } else {
                        let mut buf = Vec::new();
                        for (idx, (label, exit_code, out, err)) in attempt_logs.iter().enumerate() {
                            if idx > 0 {
                                buf.push(b'\n');
                            }
                            buf.extend_from_slice(
                                format!("--- [sumex] {label} (exit_code={exit_code}) ---\n")
                                    .as_bytes(),
                            );
                            buf.extend_from_slice(out);
                            if !err.is_empty() {
                                if !out.is_empty() && !out.ends_with(b"\n") {
                                    buf.push(b'\n');
                                }
                                buf.extend_from_slice(err);
                            }
                        }
                        buf
                    };
                    let raw_log_hash = cas.put_blob(&raw_combined).await?;

                    let passed = exec.exit_code == 0;
                    let mut distilled_opt: Option<DistilledDiagnostics> = None;
                    let mut distilled_json: Option<String> = None;
                    let should_distill =
                        !passed || step.distiller == sumex_core::DistillerKind::Sarif;

                    if should_distill {
                        let diag_ws =
                            sumex_runner::resolve_contained_workdir(&ws_root, &step.workdir)
                                .unwrap_or_else(|_| ws_root.clone());
                        let mut diag = distill_output(&DistillRequest {
                            run_id: &run_id_c,
                            step_id: &step.id,
                            kind: &step.distiller,
                            raw_stdout: &clean_stdout,
                            raw_stderr: &clean_stderr,
                            raw_log_cas_hash: &raw_log_hash,
                            workspace_root: Some(&diag_ws),
                            max_diagnostics: 10,
                        });
                        let trimmed_wd = step.workdir.trim();
                        diag.workdir =
                            (!trimmed_wd.is_empty() && trimmed_wd != "." && trimmed_wd != "./")
                                .then(|| trimmed_wd.to_string());
                        diag.flakiness.reexecutions = reexecutions;
                        diag.flakiness.flaky_detected = flaky_detected;
                        diag.flakiness.verified_deterministic = !flaky_detected;
                        redact_diagnostics_with(&mut diag, |s| {
                            redact_str_dual(&secrets, &runtime_secrets, s)
                        });

                        if !passed || !diag.diagnostics.is_empty() {
                            let dj = serde_json::to_string(&diag)?;
                            emit_run_event(
                                &tx_c,
                                observer_c.as_ref(),
                                pb::RunEvent {
                                    run_id: run_id_c.clone(),
                                    timestamp_unix_ms: unix_now_ms(),
                                    payload: Some(pb::run_event::Payload::DiagnosticsReady(
                                        pb::DiagnosticsReadyEvent {
                                            step_id: step.id.clone(),
                                            distilled_json: dj.clone(),
                                            compression_ratio: diag.compression.compression_ratio,
                                        },
                                    )),
                                },
                            );
                            distilled_json = Some(dj);
                            distilled_opt = Some(diag);
                        }
                    }

                    if passed && step.cache_policy == CachePolicy::ReadWrite && !flaky_detected {
                        let cached_outputs =
                            collect_and_store_outputs(&cas, &ws_root, &step.outputs).await?;
                        let entry = ActionCacheEntry {
                            action_key,
                            exit_code: exec.exit_code,
                            raw_log_cas_hash: raw_log_hash.clone(),
                            distilled_json: distilled_json.clone(),
                            duration_ms: exec.duration_ms,
                            outputs: cached_outputs.clone(),
                        };
                        let _ = cas.put_action_cache(&entry).await;

                        if let Some(ast_key) = ast_action_key {
                            let ast_entry = ActionCacheEntry {
                                action_key: ast_key,
                                exit_code: exec.exit_code,
                                raw_log_cas_hash: raw_log_hash.clone(),
                                distilled_json,
                                duration_ms: exec.duration_ms,
                                outputs: cached_outputs,
                            };
                            let _ = cas.put_action_cache(&ast_entry).await;
                        }
                    }

                    let summary = RunStepResult {
                        step_id: step.id.clone(),
                        state: if passed { "PASSED" } else { "FAILED" }.to_string(),
                        cache_hit: "NONE".to_string(),
                        duration_ms: exec.duration_ms,
                        exit_code: exec.exit_code,
                        flaky_detected,
                        raw_log_cas_hash: raw_log_hash,
                        runner_backend: exec.runner_backend,
                        vm_boot_ms: exec.vm_boot_ms,
                        worker_id: exec.worker_id,
                        l1_cache_hits: exec.l1_cache_hits,
                        blobs_fetched: exec.blobs_fetched,
                    };

                    emit_run_event(
                        &tx_c,
                        observer_c.as_ref(),
                        pb::RunEvent {
                            run_id: run_id_c.clone(),
                            timestamp_unix_ms: unix_now_ms(),
                            payload: Some(pb::run_event::Payload::StepFinished(
                                pb::StepFinishedEvent {
                                    summary: Some(step_to_pb(&summary)),
                                },
                            )),
                        },
                    );

                    Ok::<(RunStepResult, Option<DistilledDiagnostics>), anyhow::Error>((
                        summary,
                        distilled_opt,
                    ))
                });
            }

            if !wave_join_set.is_empty() {
                wave_had_execution = true;
            }
            let mut wave_runner_err: Option<anyhow::Error> = None;
            while let Some(joined) = wave_join_set.join_next().await {
                match joined {
                    Ok(Ok((summary, diag_opt))) => {
                        if summary.state == "PASSED" {
                            passed_steps.insert(summary.step_id.clone());
                        } else {
                            any_failed = true;
                        }
                        if let Some(d) = diag_opt {
                            self.compression_ratio_hist
                                .record(d.compression.compression_ratio, &[]);
                            all_diagnostics.push(d);
                        }
                        step_results.push(summary);
                    }
                    Ok(Err(step_err)) => {
                        wave_runner_err = Some(step_err);
                        break;
                    }
                    Err(join_err) => {
                        wave_runner_err =
                            Some(anyhow::anyhow!("step worker task failed: {join_err}"));
                        break;
                    }
                }
            }
            if let Some(err) = wave_runner_err {
                wave_join_set.abort_all();
                while wave_join_set.join_next().await.is_some() {}
                let patch_to_feedback_ms = t0.elapsed().as_millis() as u64;
                if *queued_in_mq {
                    self.merge_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .report_outcome(&run_id, false);
                    *queued_in_mq = false;
                }
                let provenance_cas_hash = self
                    .emit_provenance_and_audit(
                        &run_id,
                        &sub,
                        &ws.virtual_tree_hash,
                        "FAILED",
                        &policy_eval,
                        &step_results,
                    )
                    .await
                    .unwrap_or_default();
                let failed_result = RunResult {
                    run_id: run_id.clone(),
                    repo_id: sub.repo_id.clone(),
                    base_commit: sub.base_commit.clone(),
                    virtual_tree_hash: ws.virtual_tree_hash.clone(),
                    state: "FAILED".to_string(),
                    patch_to_feedback_ms,
                    policy: policy_eval.clone(),
                    steps: step_results,
                    diagnostics: all_diagnostics,
                    eval_verdicts: vec![],
                    provenance_cas_hash,
                };
                let _ = self
                    .record_and_persist_run(&failed_result, &sub.actor, Some(&dag))
                    .await;
                emit_run_event(
                    tx,
                    observer.as_ref(),
                    run_result_to_completed_event(&failed_result),
                );
                drop(ws);
                return Err(err);
            }

            if any_failed {
                break;
            }
        }

        // 3. Optional LLM-as-a-Judge Evals (OpenAI-compatible endpoint)
        let mut eval_verdicts = Vec::new();
        if !any_failed && !dag.evals.is_empty() {
            if let Some(eval_client) = &self.eval_client {
                let raw_summary_json = serde_json::to_string(&step_results).unwrap_or_default();
                let redacted_summary_json = self.redact_str(&raw_summary_json);
                let redacted_diff = self.redact_str(&sub.unified_diff);
                for eval_spec in &dag.evals {
                    if !eval_should_run(eval_spec, &dag, &sub, &passed_steps) {
                        continue;
                    }
                    let mut redacted_spec = eval_spec.clone();
                    redacted_spec.rubric = self.redact_str(&eval_spec.rubric);
                    match eval_client
                        .run_eval(&redacted_spec, &redacted_diff, &redacted_summary_json)
                        .await
                    {
                        Ok(mut verdict) => {
                            verdict.reasoning = self.redact_str(&verdict.reasoning);
                            if eval_spec.blocking && !verdict.passed {
                                any_failed = true;
                            }
                            eval_verdicts.push(verdict);
                        }
                        Err(e) => {
                            let redacted_err = self.redact_str(&format!("eval error: {e}"));
                            warn!(eval_id = %eval_spec.id, error = %redacted_err, "LLM-as-a-Judge eval failed");
                            if eval_spec.blocking {
                                any_failed = true;
                            }
                            eval_verdicts.push(EvalVerdict {
                                eval_id: eval_spec.id.clone(),
                                model: eval_client.model().to_string(),
                                passed: false,
                                score: 0.0,
                                reasoning: redacted_err,
                            });
                        }
                    }
                }
            } else {
                for eval_spec in &dag.evals {
                    if !eval_should_run(eval_spec, &dag, &sub, &passed_steps) {
                        continue;
                    }
                    let reasoning = if eval_spec.blocking {
                        any_failed = true;
                        warn!(
                            eval_id = %eval_spec.id,
                            "blocking evalStep failed closed because --eval-endpoint is not configured"
                        );
                        "SKIPPED (unconfigured): blocking evalStep requires --eval-endpoint (SUMEX_EVAL_ENDPOINT)"
                    } else {
                        "SKIPPED (unconfigured): advisory evalStep skipped because --eval-endpoint (SUMEX_EVAL_ENDPOINT) is not configured"
                    };
                    eval_verdicts.push(EvalVerdict {
                        eval_id: eval_spec.id.clone(),
                        model: "unconfigured".to_string(),
                        passed: false,
                        score: 0.0,
                        reasoning: reasoning.to_string(),
                    });
                }
            }
        }

        let patch_to_feedback_ms = t0.elapsed().as_millis() as u64;
        let final_state = if any_failed { "FAILED" } else { "PASSED" }.to_string();

        if *queued_in_mq {
            self.merge_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .report_outcome(&run_id, !any_failed);
            *queued_in_mq = false;
        }

        // 4. Emit SLSA Provenance v1.0 attestation into CAS + append immutable Audit Trail
        let provenance_cas_hash = self
            .emit_provenance_and_audit(
                &run_id,
                &sub,
                &ws.virtual_tree_hash,
                &final_state,
                &policy_eval,
                &step_results,
            )
            .await?;

        let result = RunResult {
            run_id: run_id.clone(),
            repo_id: sub.repo_id,
            base_commit: sub.base_commit,
            virtual_tree_hash: ws.virtual_tree_hash,
            state: final_state.clone(),
            patch_to_feedback_ms,
            policy: policy_eval,
            steps: step_results,
            diagnostics: all_diagnostics,
            eval_verdicts,
            provenance_cas_hash: provenance_cas_hash.clone(),
        };

        self.record_and_persist_run(&result, &sub.actor, Some(&dag))
            .await?;

        emit_run_event(
            tx,
            observer.as_ref(),
            run_result_to_completed_event(&result),
        );

        info!(
            run_id = %result.run_id,
            state = %result.state,
            patch_to_feedback_ms = result.patch_to_feedback_ms,
            provenance = %result.provenance_cas_hash,
            "completed speculative patch run"
        );

        Ok(result)
    }

    async fn emit_provenance_and_audit(
        &self,
        run_id: &str,
        sub: &PatchSubmission,
        virtual_tree_hash: &str,
        run_state: &str,
        policy_eval: &PolicyEvaluation,
        steps: &[RunStepResult],
    ) -> Result<String> {
        let now = unix_now_ms();
        let step_hashes: Vec<(String, String)> = steps
            .iter()
            .map(|s| (s.step_id.clone(), s.raw_log_cas_hash.clone()))
            .collect();
        let slsa = build_slsa_provenance(&SlsaProvenanceInput {
            run_id,
            repo_id: &sub.repo_id,
            base_commit: &sub.base_commit,
            virtual_tree_hash,
            runner_backend: self.runner.backend_name(),
            actor: &sub.actor,
            step_log_hashes: &step_hashes,
            finished_on_unix_ms: now,
        });
        let slsa_bytes = serde_json::to_vec(&slsa)?;
        let provenance_cas_hash = self.cas.put_blob(&slsa_bytes).await?;

        let mut audit = self.audit_log.lock().await;
        audit.append(AuditRecord {
            timestamp_unix_ms: now,
            actor: sub.actor.clone(),
            run_id: run_id.to_string(),
            repo_id: sub.repo_id.clone(),
            base_commit: sub.base_commit.clone(),
            virtual_tree_hash: virtual_tree_hash.to_string(),
            run_state: run_state.to_string(),
            policy_decision: format!("{:?}", policy_eval.decision).to_uppercase(),
            risk_level: format!("{:?}", policy_eval.risk_level).to_uppercase(),
            provenance_cas_hash: provenance_cas_hash.clone(),
        })?;

        Ok(provenance_cas_hash)
    }

    async fn record_and_persist_run(
        &self,
        result: &RunResult,
        actor: &AuditActor,
        dag: Option<&sumex_core::DagSpec>,
    ) -> Result<()> {
        let mut cache_hits_exact = 0u64;
        let mut cache_hits_ast = 0u64;
        let mut cache_misses = 0u64;
        let mut compute_vcpu_ms = 0u64;

        for step in &result.steps {
            match step.cache_hit.as_str() {
                "EXACT_CAS" => {
                    cache_hits_exact += 1;
                }
                "AST_EARLY_CUTOFF" => {
                    cache_hits_ast += 1;
                }
                _ => {
                    cache_misses += 1;
                    let vcpus = dag
                        .and_then(|d| d.step_by_id(&step.step_id))
                        .map(|spec| u64::from(spec.resources.vcpus.max(1)))
                        .unwrap_or(1);
                    compute_vcpu_ms = compute_vcpu_ms
                        .saturating_add(step.duration_ms.max(1).saturating_mul(vcpus));
                }
            }
        }

        let tokens_saved: u64 = result
            .diagnostics
            .iter()
            .map(|d| d.compression.estimated_tokens_saved as u64)
            .sum();

        self.patch_to_feedback_hist
            .record(result.patch_to_feedback_ms as f64, &[]);
        self.metrics.record_run(&crate::metrics::RunMetricsRecord {
            state: &result.state,
            patch_to_feedback_ms: result.patch_to_feedback_ms,
            tokens_saved,
            compute_vcpu_ms,
            exact_hits: cache_hits_exact,
            ast_hits: cache_hits_ast,
            misses: cache_misses,
        });
        for diag in &result.diagnostics {
            self.metrics
                .record_compression_ratio(diag.compression.compression_ratio);
        }

        let session_id = actor
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let model_name = actor
            .model_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let mut stored = StoredRun {
            run_id: result.run_id.clone(),
            repo_id: result.repo_id.clone(),
            base_commit: result.base_commit.clone(),
            virtual_tree_hash: result.virtual_tree_hash.clone(),
            state: result.state.clone(),
            patch_to_feedback_ms: result.patch_to_feedback_ms,
            policy_json: serde_json::to_string(&result.policy)?,
            steps_json: serde_json::to_string(&result.steps)?,
            diagnostics_json: serde_json::to_string(&result.diagnostics)?,
            provenance_cas_hash: result.provenance_cas_hash.clone(),
            actor_json: serde_json::to_string(actor)?,
            actor_id: actor.identity.clone(),
            actor_kind: actor.kind.clone(),
            model_name,
            session_id: session_id.clone(),
            attempt_number: 0,
            tokens_saved,
            compute_vcpu_ms,
            cache_hits_exact,
            cache_hits_ast,
            cache_misses,
            eval_verdicts_json: serde_json::to_string(&result.eval_verdicts)?,
        };

        if let Some(ref sid) = session_id {
            let now_ms = unix_now_ms();
            let attempt_number = self.cas.upsert_run_with_attempt(&stored).await?;
            stored.attempt_number = attempt_number;
            let mut map = self.session_attempts.lock().await;
            if result.state == "PASSED" {
                self.convergence_loops_hist
                    .record(attempt_number as f64, &[]);
                self.metrics.record_convergence_loops(attempt_number);
                map.remove_and_prune(sid, now_ms, SESSION_ATTEMPTS_TTL_MS);
            } else {
                map.insert_bounded(
                    sid,
                    attempt_number,
                    now_ms,
                    MAX_SESSION_ATTEMPTS_CACHE,
                    SESSION_ATTEMPTS_TTL_MS,
                );
            }
            Ok(())
        } else {
            self.cas.upsert_run(&stored).await
        }
    }

    fn resolve_repo_path(&self, repo_id: &str) -> Option<PathBuf> {
        let root = self.repo_root.as_ref()?;
        let canonical_root = std::fs::canonicalize(root).ok()?;
        if !canonical_root.is_dir() || repo_id.is_empty() || repo_id.contains('\0') {
            return None;
        }
        let p = Path::new(repo_id);
        if p.is_absolute() {
            if let Ok(canon_p) = std::fs::canonicalize(p)
                && canon_p.is_dir()
                && canon_p.starts_with(&canonical_root)
            {
                return Some(canon_p);
            }
            return None;
        }

        let mut normal_count = 0usize;
        for comp in p.components() {
            match comp {
                std::path::Component::Normal(_) => normal_count += 1,
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => return None,
            }
        }
        if normal_count == 0 {
            return Some(canonical_root);
        }

        if let Ok(canon_cand) = std::fs::canonicalize(canonical_root.join(p))
            && canon_cand.is_dir()
            && canon_cand.starts_with(&canonical_root)
        {
            return Some(canon_cand);
        }

        if let Some((owner, name)) = repo_id.split_once('/')
            && !name.contains('/')
            && is_single_normal_component(owner)
            && is_single_normal_component(name)
            && let Ok(canon_name) = std::fs::canonicalize(canonical_root.join(name))
            && canon_name.is_dir()
            && canon_name.starts_with(&canonical_root)
        {
            return Some(canon_name);
        }

        warn!(
            repo_id,
            "no base repo directory found; running purely from extra_files"
        );
        None
    }
}

/// Constant-time comparison of byte slices via fixed-length SHA-256 digests.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = sha2::Sha256::digest(a);
    let hb = sha2::Sha256::digest(b);
    let mut diff = 0u8;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Verifies an optional `Authorization: Bearer <token>` header against `expected` in constant time.
pub fn verify_bearer_token(expected: Option<&str>, header_val: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    if expected.trim().is_empty() {
        return false;
    }
    let Some(token) = header_val.and_then(|v| v.strip_prefix("Bearer ")) else {
        return false;
    };
    constant_time_eq(token.as_bytes(), expected.as_bytes())
}

fn read_confined_pipeline_ts(ws_root: &Path) -> Result<String> {
    let ws_cap_dir = cap_std::fs::Dir::open_ambient_dir(ws_root, cap_std::ambient_authority())
        .context("open workspace root")?;
    let sumex_meta = match ws_cap_dir.symlink_metadata(".sumex") {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(anyhow::anyhow!(
                "missing .sumex/pipeline.ts in workspace (run `sumex init` or include it in extra_files)"
            ));
        }
        Err(e) => return Err(e).context("inspect .sumex directory"),
    };
    if sumex_meta.file_type().is_symlink() || !sumex_meta.is_dir() {
        anyhow::bail!("refusing symlinked or non-directory .sumex path");
    }
    let sumex_dir = ws_cap_dir
        .open_dir(".sumex")
        .context("open .sumex directory")?;
    let pipe_meta = match sumex_dir.symlink_metadata("pipeline.ts") {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(anyhow::anyhow!(
                "missing .sumex/pipeline.ts in workspace (run `sumex init` or include it in extra_files)"
            ));
        }
        Err(e) => return Err(e).context("inspect .sumex/pipeline.ts"),
    };
    if pipe_meta.file_type().is_symlink() || !pipe_meta.is_file() {
        anyhow::bail!("refusing symlinked or non-regular .sumex/pipeline.ts");
    }
    let max_bytes = sumex_dsl::MAX_PIPELINE_TS_BYTES;
    if pipe_meta.len() > max_bytes as u64 {
        anyhow::bail!(
            ".sumex/pipeline.ts ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            pipe_meta.len()
        );
    }
    let mut file = sumex_dir
        .open("pipeline.ts")
        .context("open .sumex/pipeline.ts")?;
    let mut buf = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(&mut file, max_bytes as u64 + 1),
        &mut buf,
    )
    .context("failed to read .sumex/pipeline.ts")?;
    if buf.len() > max_bytes {
        anyhow::bail!(
            ".sumex/pipeline.ts ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            buf.len()
        );
    }
    String::from_utf8(buf).context(".sumex/pipeline.ts must be valid UTF-8")
}

fn is_single_normal_component(seg: &str) -> bool {
    let mut comps = Path::new(seg).components();
    matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
}

fn normalize_rel_path_for_check(raw: &str) -> String {
    let mut p = raw.trim().replace('\\', "/");
    while let Some(rest) = p.strip_prefix("./") {
        p = rest.to_string();
    }
    while p.contains("//") {
        p = p.replace("//", "/");
    }
    p.trim_start_matches('/').to_string()
}

fn overwrite_trusted_pipeline_ts(ws_root: &Path, trusted_ts: &str) -> Result<()> {
    let sumex_dir = ws_root.join(".sumex");
    if let Ok(meta) = std::fs::symlink_metadata(&sumex_dir)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        std::fs::remove_file(&sumex_dir)?;
    }
    std::fs::create_dir_all(&sumex_dir)?;
    let pipeline_path = sumex_dir.join("pipeline.ts");
    if let Ok(meta) = std::fs::symlink_metadata(&pipeline_path) {
        if meta.file_type().is_symlink() {
            std::fs::remove_file(&pipeline_path)?;
        } else if meta.is_dir() {
            std::fs::remove_dir_all(&pipeline_path)?;
        }
    }
    std::fs::write(&pipeline_path, trusted_ts).context("failed to write trusted .sumex/pipeline.ts")
}

fn redact_str_dual(
    secrets: &SecretVault,
    runtime_secrets: &std::sync::RwLock<SecretVault>,
    input: &str,
) -> String {
    let pass1 = runtime_secrets
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .redact_str(input);
    secrets.redact_str(&pass1)
}

fn redact_bytes_dual(
    secrets: &SecretVault,
    runtime_secrets: &std::sync::RwLock<SecretVault>,
    input: &[u8],
) -> Vec<u8> {
    let pass1 = runtime_secrets
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .redact_bytes(input);
    secrets.redact_bytes(&pass1)
}

fn redact_diagnostics_with(diag: &mut DistilledDiagnostics, redact: impl Fn(&str) -> String) {
    for d in &mut diag.diagnostics {
        d.message = redact(&d.message);
        if let Some(ref hint) = d.hint {
            d.hint = Some(redact(hint));
        }
        if let Some(ref sig) = d.symbol_signature {
            d.symbol_signature = Some(redact(sig));
        }
        for line in &mut d.clean_stack_trace {
            *line = redact(line);
        }
        if let Some(ref mut ctx) = d.ast_context {
            ctx.snippet = redact(&ctx.snippet);
            if let Some(ref sym) = ctx.enclosing_symbol {
                ctx.enclosing_symbol = Some(redact(sym));
            }
        }
    }
}

#[cfg(test)]
fn redact_diagnostics(diag: &mut DistilledDiagnostics, secrets: &SecretVault) {
    redact_diagnostics_with(diag, |s| secrets.redact_str(s));
}

async fn restore_cached_outputs(
    cas: &CasStore,
    ws_root: &Path,
    outputs: &[sumex_core::cas::CachedOutputFile],
) -> Result<bool> {
    if outputs.is_empty() {
        return Ok(true);
    }
    let mut restored = Vec::with_capacity(outputs.len());
    for out_meta in outputs {
        match cas.get_blob(&out_meta.cas_hash).await {
            Ok(bytes) => restored.push(sumex_core::patch::CollectedOutput {
                rel_path: out_meta.path.clone(),
                bytes,
                mode: out_meta.mode,
            }),
            Err(e) => {
                warn!(
                    cas_hash = %out_meta.cas_hash,
                    output = %out_meta.path,
                    error = %e,
                    "cached output blob missing or unreadable in CAS; falling back to cache miss"
                );
                return Ok(false);
            }
        }
    }
    sumex_core::patch::write_declared_outputs(ws_root, &restored)?;
    Ok(true)
}

async fn collect_and_store_outputs(
    cas: &CasStore,
    ws_root: &Path,
    outputs: &[String],
) -> Result<Vec<sumex_core::cas::CachedOutputFile>> {
    if outputs.is_empty() {
        return Ok(Vec::new());
    }
    let collected = sumex_core::patch::collect_declared_output_files(ws_root, outputs)?;
    let mut cached_outputs = Vec::with_capacity(collected.len());
    for out in collected {
        let cas_hash = cas.put_blob(&out.bytes).await?;
        cached_outputs.push(sumex_core::cas::CachedOutputFile {
            path: out.rel_path,
            cas_hash,
            mode: out.mode,
        });
    }
    Ok(cached_outputs)
}

fn eval_should_run(
    eval_spec: &sumex_core::EvalSpec,
    dag: &sumex_core::DagSpec,
    sub: &PatchSubmission,
    passed_steps: &std::collections::HashSet<String>,
) -> bool {
    let deps_passed = eval_spec
        .depends_on
        .iter()
        .all(|d| passed_steps.contains(d));
    if !sub.target_steps.is_empty() {
        return deps_passed && sub.target_steps.iter().any(|t| t == &eval_spec.id);
    }
    let stage_allowed = sub.stages.is_empty()
        || sub.stages.contains(&Stage::Eval)
        || if eval_spec.depends_on.is_empty() {
            sub.stages.contains(&Stage::PrePr)
        } else {
            eval_spec.depends_on.iter().any(|d| {
                dag.step_by_id(d)
                    .is_some_and(|s| sub.stages.contains(&s.stage))
            })
        };
    stage_allowed && deps_passed
}

pub fn run_result_to_completed_event(result: &RunResult) -> pb::RunEvent {
    pb::RunEvent {
        run_id: result.run_id.clone(),
        timestamp_unix_ms: unix_now_ms(),
        payload: Some(pb::run_event::Payload::RunCompleted(
            pb::RunCompletedEvent {
                final_state: state_str_to_pb(&result.state),
                patch_to_feedback_ms: result.patch_to_feedback_ms,
                steps: result.steps.iter().map(step_to_pb).collect(),
                policy: Some(policy_to_pb(&result.policy)),
                provenance_cas_hash: result.provenance_cas_hash.clone(),
            },
        )),
    }
}

pub fn state_str_to_pb(state: &str) -> i32 {
    match state {
        "QUEUED" => pb::RunState::Queued as i32,
        "RUNNING" => pb::RunState::Running as i32,
        "PASSED" => pb::RunState::Passed as i32,
        "FAILED" => pb::RunState::Failed as i32,
        "BLOCKED_BY_POLICY" => pb::RunState::BlockedByPolicy as i32,
        "CANCELLED" => pb::RunState::Cancelled as i32,
        _ => pb::RunState::Unspecified as i32,
    }
}

pub fn policy_to_pb(p: &PolicyEvaluation) -> pb::PolicySummary {
    pb::PolicySummary {
        risk_level: format!("{:?}", p.risk_level).to_uppercase(),
        decision: format!("{:?}", p.decision).to_uppercase(),
        violations: p.violations.clone(),
        blast_radius_score: p.blast_radius_score,
    }
}

pub fn step_to_pb(s: &RunStepResult) -> pb::StepSummary {
    let cache_hit = match s.cache_hit.as_str() {
        "EXACT_CAS" => pb::CacheHitKind::CacheHitExactCas as i32,
        "AST_EARLY_CUTOFF" => pb::CacheHitKind::CacheHitAstEarlyCutoff as i32,
        _ => pb::CacheHitKind::CacheHitNone as i32,
    };
    pb::StepSummary {
        step_id: s.step_id.clone(),
        state: state_str_to_pb(&s.state),
        cache_hit,
        duration_ms: s.duration_ms,
        exit_code: s.exit_code,
        flaky_detected: s.flaky_detected,
        raw_log_cas_hash: s.raw_log_cas_hash.clone(),
        runner_backend: s.runner_backend.clone(),
        vm_boot_ms: s.vm_boot_ms,
        worker_id: s.worker_id.clone().unwrap_or_default(),
        l1_cache_hits: s.l1_cache_hits,
        blobs_fetched: s.blobs_fetched,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumex_core::ActionCacheEntry;
    use sumex_runner::LocalIsolatedRunner;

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
    use super::*;
    use sumex_runner::LocalIsolatedRunner;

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
}
