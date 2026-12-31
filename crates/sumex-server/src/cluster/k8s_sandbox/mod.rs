// SPDX-License-Identifier: Apache-2.0

use crate::cluster::endpoint::{
    DEFAULT_EXECUTE_RPC_OVERHEAD, DEFAULT_K8S_MAX_CLAIMS_PER_RUN,
    DEFAULT_K8S_MAX_CONCURRENT_CLAIMS, MAX_EXECUTE_RPC_TIMEOUT, MAX_GRPC_MESSAGE_BYTES,
    PING_RPC_TIMEOUT, compute_execute_rpc_timeout, configure_grpc_endpoint_with_tls,
    format_grpc_endpoint, format_remote_step_rpc_error, validate_k8s_api_url,
    validate_k8s_dns_label, validate_pod_ip, with_bearer_auth,
};
use crate::cluster::k8s_lease_fairness::{
    LeaseWaiter, claim_waiter_ticket, is_explicit_long_running_step, remove_waiter_ticket,
};
use crate::cluster::manifest::{
    build_workspace_manifest, encode_mutant_cache_seed_for_rpc, encode_step_diff_for_rpc,
    write_back_outputs,
};
use crate::cluster::registry::WorkerRegistry;
use crate::engine::pb;
use anyhow::{Context, Result};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use sumex_core::cas::unix_now_ms;
use sumex_core::{IsolationTier, Stage, StepSpec};
use sumex_runner::{RunnerError, SandboxRunner, StepDispatchContext, StepExecutionOutput};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tonic::transport::{Channel, ClientTlsConfig};
use tracing::{debug, warn};
use ulid::Ulid;

pub(in crate::cluster) use crate::cluster::k8s_circuit_breaker::PoolBCircuitBreaker;
pub use crate::cluster::k8s_circuit_breaker::{K8sSandboxConfig, PoolBHealthSnapshot};

mod claim_api;
mod diagnostics;
mod lease;
mod token;
mod worker_rpc;

pub(in crate::cluster) use claim_api::*;
pub(in crate::cluster) use diagnostics::*;
pub(in crate::cluster) use lease::*;
pub(in crate::cluster) use token::*;

pub const DEFAULT_K8S_UNRECONCILED_GRACE_SECS: u64 = 30;
pub const DEFAULT_K8S_CIRCUIT_BREAKER_THRESHOLD: u32 = 3;
pub const DEFAULT_K8S_CIRCUIT_BREAKER_BACKOFF_SECS: u64 = 30;
pub const DEFAULT_K8S_CIRCUIT_BREAKER_MAX_BACKOFF_SECS: u64 = 300;
pub const DEFAULT_K8S_CLAIM_QUEUE_TIMEOUT_SECS: u64 = 1800;
pub const DEFAULT_K8S_REAPER_INTERVAL_SECS: u64 = 60;

/// Claims hardware-isolated Pods (`SandboxClaim`), optionally reusing one ephemeral VM per `run_id`.
pub struct K8sSandboxPoolRunner {
    pub(in crate::cluster) client: reqwest::Client,
    pub(in crate::cluster) cfg: K8sSandboxConfig,
    pub(in crate::cluster) tokens: Arc<K8sTokenProvider>,
    pub(in crate::cluster) registry: Arc<WorkerRegistry>,
    pub(in crate::cluster) rpc_timeout_overhead: Duration,
    pub(in crate::cluster) grpc_client_tls: Option<ClientTlsConfig>,
    pub(in crate::cluster) owner_id: String,
    pub(in crate::cluster) claim_ttl_secs: u64,
    pub(in crate::cluster) cleanup_tasks: ClaimCleanupTaskList,
    pub(in crate::cluster) live_claim_names: Arc<std::sync::Mutex<HashSet<String>>>,
    pub(in crate::cluster) probe_retry_delay: Duration,
    pub(in crate::cluster) max_concurrent_claims: usize,
    pub(in crate::cluster) max_claims_per_run: usize,
    pub(in crate::cluster) claim_semaphore: Arc<Semaphore>,
    pub(in crate::cluster) claim_waiters: Arc<AtomicUsize>,
    pub(in crate::cluster) global_permit_notify: Arc<Notify>,
    pub(in crate::cluster) claim_queue_timeout: Duration,
    pub(in crate::cluster) active_wait_hard_cap: Duration,
    pub(in crate::cluster) unreconciled_grace_timeout: Duration,
    pub(in crate::cluster) claims_in_flight: Arc<AtomicU64>,
    pub(in crate::cluster) circuit_breaker: Arc<PoolBCircuitBreaker>,
    pub(in crate::cluster) metrics: RwLock<Option<Arc<crate::metrics::MetricsRegistry>>>,
    pub(in crate::cluster) shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    pub(in crate::cluster) run_scoped_leases_enabled: bool,
    pub(in crate::cluster) run_leases:
        Arc<tokio::sync::Mutex<HashMap<String, Arc<RunSandboxLease>>>>,
}

impl K8sSandboxPoolRunner {
    pub fn new(mut cfg: K8sSandboxConfig, registry: Arc<WorkerRegistry>) -> Result<Self> {
        cfg.api_url = validate_k8s_api_url(&cfg.api_url)?;
        validate_k8s_dns_label(&cfg.namespace, "namespace")?;
        validate_k8s_dns_label(&cfg.warm_pool, "warm_pool")?;
        let mut builder = reqwest::Client::builder()
            .connect_timeout(crate::http_util::DEFAULT_HTTP_CONNECT_TIMEOUT)
            .timeout(crate::http_util::DEFAULT_HTTP_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(ref pem) = cfg.ca_cert_pem {
            let cert = reqwest::Certificate::from_pem(pem)
                .context("invalid Kubernetes CA PEM certificate")?;
            builder = builder.add_root_certificate(cert);
        }
        let client = builder.build().context("build Kubernetes HTTP client")?;
        let tokens = Arc::new(K8sTokenProvider::new(
            cfg.bearer_token.clone(),
            cfg.token_file.clone(),
            DEFAULT_K8S_TOKEN_REFRESH_TTL,
        )?);
        let owner_id = format!("cp-{}", Ulid::generate().to_string().to_ascii_lowercase());
        Ok(Self {
            client,
            cfg,
            tokens,
            registry,
            rpc_timeout_overhead: DEFAULT_EXECUTE_RPC_OVERHEAD,
            grpc_client_tls: None,
            owner_id,
            claim_ttl_secs: DEFAULT_K8S_CLAIM_TTL_SECS,
            cleanup_tasks: Arc::new(std::sync::Mutex::new(Vec::new())),
            live_claim_names: Arc::new(std::sync::Mutex::new(HashSet::new())),
            probe_retry_delay: Duration::from_millis(250),
            max_concurrent_claims: DEFAULT_K8S_MAX_CONCURRENT_CLAIMS,
            max_claims_per_run: DEFAULT_K8S_MAX_CLAIMS_PER_RUN,
            claim_semaphore: Arc::new(Semaphore::new(DEFAULT_K8S_MAX_CONCURRENT_CLAIMS)),
            claim_waiters: Arc::new(AtomicUsize::new(0)),
            global_permit_notify: Arc::new(Notify::new()),
            claim_queue_timeout: Duration::from_secs(DEFAULT_K8S_CLAIM_QUEUE_TIMEOUT_SECS),
            active_wait_hard_cap: MAX_EXECUTE_RPC_TIMEOUT
                .saturating_add(Duration::from_secs(DEFAULT_K8S_CLAIM_QUEUE_TIMEOUT_SECS)),
            unreconciled_grace_timeout: Duration::from_secs(DEFAULT_K8S_UNRECONCILED_GRACE_SECS),
            claims_in_flight: Arc::new(AtomicU64::new(0)),
            circuit_breaker: Arc::new(PoolBCircuitBreaker::new(
                DEFAULT_K8S_CIRCUIT_BREAKER_THRESHOLD,
                Duration::from_secs(DEFAULT_K8S_CIRCUIT_BREAKER_BACKOFF_SECS),
                Duration::from_secs(DEFAULT_K8S_CIRCUIT_BREAKER_MAX_BACKOFF_SECS),
            )),
            metrics: RwLock::new(None),
            shutdown_rx: None,
            run_scoped_leases_enabled: true,
            run_leases: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        })
    }

    pub fn with_run_scoped_leases(mut self, enabled: bool) -> Self {
        self.run_scoped_leases_enabled = enabled;
        self
    }

    #[cfg(test)]
    pub(crate) async fn pending_cleanup_task_count(&self) -> usize {
        self.cleanup_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    #[cfg(test)]
    pub(crate) fn cleanup_tasks_handle(&self) -> &ClaimCleanupTaskList {
        &self.cleanup_tasks
    }

    pub fn attach_metrics(&self, metrics: Arc<crate::metrics::MetricsRegistry>) {
        *self.metrics.write().unwrap_or_else(|p| p.into_inner()) = Some(metrics);
    }

    pub(in crate::cluster) fn record_claim_ready_ms(&self, ready_ms: u64) {
        if let Some(m) = self
            .metrics
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            m.record_pool_b_claim_ready_ms(ready_ms);
        }
    }

    pub(in crate::cluster) fn record_claim_error(&self, reason: &str) {
        if let Some(m) = self
            .metrics
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            m.record_pool_b_claim_error(reason);
        }
    }

    pub(in crate::cluster) fn record_compile_cache_seed(&self, outcome: &str, duration_ms: u64) {
        if let Some(m) = self
            .metrics
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            m.record_pool_b_compile_cache_seed(outcome, duration_ms);
        }
    }

    pub fn with_unreconciled_grace_timeout(mut self, timeout: Duration) -> Self {
        self.unreconciled_grace_timeout = timeout;
        self
    }

    pub fn with_circuit_breaker(
        mut self,
        threshold: u32,
        base_backoff: Duration,
        max_backoff: Duration,
    ) -> Self {
        self.circuit_breaker = Arc::new(PoolBCircuitBreaker::new(
            threshold,
            base_backoff,
            max_backoff,
        ));
        self
    }

    pub fn pool_b_snapshot(&self) -> PoolBHealthSnapshot {
        let (circuit_breaker_open, consecutive_failures) =
            self.circuit_breaker.snapshot(Instant::now());
        PoolBHealthSnapshot {
            claims_in_flight: self.claims_in_flight.load(Ordering::Acquire),
            circuit_breaker_open,
            consecutive_failures,
        }
    }

    pub fn with_max_concurrent_claims(mut self, max_claims: usize) -> Self {
        let cap = max_claims.max(1);
        self.max_concurrent_claims = cap;
        self.claim_semaphore = Arc::new(Semaphore::new(cap));
        self
    }

    pub fn max_concurrent_claims(&self) -> usize {
        self.max_concurrent_claims
    }

    pub fn with_max_claims_per_run(mut self, max_claims: usize) -> Self {
        self.max_claims_per_run = max_claims.max(1);
        self
    }

    pub fn max_claims_per_run(&self) -> usize {
        self.max_claims_per_run
    }

    pub(in crate::cluster) fn effective_max_claims_per_run(&self) -> usize {
        self.max_claims_per_run
            .min(self.max_concurrent_claims)
            .max(1)
    }

    pub fn with_claim_queue_timeout(mut self, timeout: Duration) -> Self {
        self.claim_queue_timeout = timeout;
        self
    }

    #[cfg(test)]
    pub(in crate::cluster) fn with_active_wait_hard_cap(mut self, cap: Duration) -> Self {
        self.active_wait_hard_cap = cap;
        self
    }

    pub fn with_shutdown(mut self, shutdown_rx: tokio::sync::watch::Receiver<bool>) -> Self {
        self.shutdown_rx = Some(shutdown_rx);
        self
    }

    pub(in crate::cluster) async fn acquire_claim_permit(
        &self,
    ) -> Result<OwnedSemaphorePermit, RunnerError> {
        let mut shutdown_rx = self.shutdown_rx.clone();
        if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(RunnerError::Remote(
                "server shutting down before acquiring Kubernetes SandboxClaim slot".into(),
            ));
        }
        let _waiter_guard = WaiterCountGuard::enter_with_notify(
            Arc::clone(&self.claim_waiters),
            Arc::clone(&self.global_permit_notify),
        );
        let wait_fut = async {
            tokio::select! {
                biased;
                () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => {
                    Err(RunnerError::Remote(
                        "server shutting down while waiting for Kubernetes SandboxClaim slot".into(),
                    ))
                }
                permit = Arc::clone(&self.claim_semaphore).acquire_owned() => {
                    permit.map_err(|_| {
                        RunnerError::Remote("Kubernetes SandboxClaim concurrency limiter closed".into())
                    })
                }
            }
        };
        if self.claim_queue_timeout.is_zero() {
            return wait_fut.await;
        }
        match tokio::time::timeout(self.claim_queue_timeout, wait_fut).await {
            Ok(res) => res,
            Err(_) => Err(RunnerError::Remote(format!(
                "timed out waiting {}ms for Kubernetes SandboxClaim concurrency slot",
                self.claim_queue_timeout.as_millis()
            ))),
        }
    }

    pub fn with_owner_id(mut self, owner_id: impl Into<String>) -> Result<Self> {
        let val = owner_id.into();
        validate_k8s_dns_label(&val, "owner_id")?;
        self.owner_id = val;
        Ok(self)
    }

    pub fn with_claim_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.claim_ttl_secs = ttl_secs.max(1);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_probe_retry_delay(mut self, delay: Duration) -> Self {
        self.probe_retry_delay = delay;
        self
    }

    /// Spawns a shutdown-aware background task that periodically reaps expired orphaned
    /// `SandboxClaim`s. Returns `None` when `interval` is zero.
    pub fn spawn_periodic_reaper(
        self: &Arc<Self>,
        interval: Duration,
        mut shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if interval.is_zero() {
            return None;
        }
        let runner = Arc::clone(self);
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tokio::select! {
                _ = ticker.tick() => {}
                () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => return,
            }
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => break,
                }
                let now_secs = unix_now_ms() / 1000;
                match runner.reap_orphaned_claims(now_secs).await {
                    Ok(0) => {}
                    Ok(reaped) => {
                        tracing::info!(reaped, "reaped expired orphaned Kubernetes SandboxClaims");
                    }
                    Err(e) => {
                        warn!(
                            error = %e,
                            "periodic Kubernetes SandboxClaim reaper sweep failed"
                        );
                    }
                }
            }
        }))
    }

    pub fn with_grpc_tls(mut self, client_tls: Option<ClientTlsConfig>) -> Self {
        self.grpc_client_tls = client_tls;
        self
    }

    pub fn with_rpc_timeout_overhead(mut self, overhead: Duration) -> Self {
        self.rpc_timeout_overhead = overhead;
        self
    }

    pub fn with_token_refresh_ttl(self, ttl: Duration) -> Self {
        self.tokens.set_refresh_ttl(ttl);
        self
    }

    pub fn attach_redaction_vault(&self, vault: Arc<RwLock<sumex_policy::SecretVault>>) {
        self.tokens.attach_redaction_vault(vault);
    }
}

#[async_trait]
impl SandboxRunner for K8sSandboxPoolRunner {
    fn backend_name(&self) -> &'static str {
        "k8s_agent_sandbox_kata"
    }

    fn supports_deferred_concurrency_gate(&self) -> bool {
        true
    }

    async fn execute_step(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
    ) -> Result<StepExecutionOutput, RunnerError> {
        self.execute_step_with_context(workspace_root, step, &StepDispatchContext::default())
            .await
    }

    async fn execute_step_with_context(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
        ctx: &StepDispatchContext,
    ) -> Result<StepExecutionOutput, RunnerError> {
        super::endpoint::validate_remote_step_timeout(
            &step.id,
            step.resources.timeout_ms,
            self.rpc_timeout_overhead,
        )?;
        if step_allows_run_scoped_lease(step, ctx, self.run_scoped_leases_enabled)
            && let Some(rid) = ctx
                .run_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            let (files, by_hash) = build_workspace_manifest(workspace_root, step, ctx)?;
            let ws_token = format!("ws_{}", Ulid::generate());
            let _ws_guard = self.registry.register_workspace_confined(
                ws_token.clone(),
                workspace_root,
                by_hash,
            );
            return self
                .execute_with_run_lease(rid, workspace_root, step, ctx, files, ws_token)
                .await;
        }

        // Fail fast when circuit breaker is open before doing manifest work on the strict path.
        if let Err((failures, remaining)) = self.circuit_breaker.check_open(Instant::now()) {
            return Err(self.circuit_open_err(failures, remaining));
        }

        // Prevent self-deadlock when max_concurrent_claims == 1 and a strict per-step
        // isolation step (Stage::Release / IsolationTier::EphemeralVm) executes in the
        // same run after a run-scoped leased step, without poisoning the run lease.
        if self.claim_semaphore.available_permits() == 0
            && let Some(rid) = ctx
                .run_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && self.has_run_lease(rid).await
        {
            self.evict_run_lease_claim(rid).await;
        }

        let (files, by_hash) = build_workspace_manifest(workspace_root, step, ctx)?;
        let ws_token = format!("ws_{}", Ulid::generate());
        let _ws_guard =
            self.registry
                .register_workspace_confined(ws_token.clone(), workspace_root, by_hash);

        let execute_timeout =
            compute_execute_rpc_timeout(step.resources.timeout_ms, self.rpc_timeout_overhead);
        let claim_wait_start = Instant::now();
        let mut held_concurrency_permit: Option<sumex_runner::ConcurrencyPermitGuard> = None;
        let mut gate_wait_elapsed = Duration::ZERO;
        let claim_permit = loop {
            if let Some(permit) = held_concurrency_permit.take() {
                if let Ok(cp) = Arc::clone(&self.claim_semaphore).try_acquire_owned() {
                    held_concurrency_permit = Some(permit);
                    break cp;
                }
                drop(permit);
            }
            if let Err((failures, remaining)) = self.circuit_breaker.check_open(Instant::now()) {
                return Err(self.circuit_open_err(failures, remaining));
            }
            let cp = self.acquire_claim_permit().await?;
            if let Some(ref gate) = ctx.concurrency_gate {
                match gate.try_acquire()? {
                    Some(permit) => {
                        held_concurrency_permit = Some(permit);
                        break cp;
                    }
                    None => {
                        drop(cp);
                        self.global_permit_notify.notify_waiters();
                        let g_start = Instant::now();
                        let p = gate.acquire().await?;
                        gate_wait_elapsed = gate_wait_elapsed.saturating_add(g_start.elapsed());
                        held_concurrency_permit = Some(p);
                        continue;
                    }
                }
            }
            break cp;
        };
        let (active, vm_boot_ms) = self
            .acquire_new_active_claim_with_permit(false, Some(claim_permit))
            .await?;
        ctx.notify_claimed(sumex_runner::StepClaimInfo {
            runner_backend: self.backend_name().to_string(),
            worker_id: Some(active.sandbox_name.clone()),
            vm_boot_ms,
            queue_wait_ms: claim_wait_start
                .elapsed()
                .saturating_sub(gate_wait_elapsed)
                .as_millis() as u64,
        });
        let exec_res = self
            .execute_rpc_on_client(
                active.client.clone(),
                RemoteStepRpcArgs {
                    sandbox_name: &active.sandbox_name,
                    workspace_root,
                    step,
                    ctx,
                    files,
                    ws_token,
                    vm_boot_ms,
                    execute_timeout,
                },
            )
            .await;
        drop(held_concurrency_permit);
        active.cleanup().await;
        exec_res.map_err(|e| e.err)
    }
}
