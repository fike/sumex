// SPDX-License-Identifier: Apache-2.0

use super::endpoint::{
    DEFAULT_CLUSTER_NO_WORKER_TIMEOUT_SECS, DEFAULT_CLUSTER_QUEUE_TIMEOUT_SECS,
    DEFAULT_EXECUTE_RPC_OVERHEAD, MAX_EXECUTE_RPC_TIMEOUT, MAX_GRPC_MESSAGE_BYTES,
    PING_RPC_TIMEOUT, compute_execute_rpc_timeout, configure_grpc_endpoint_with_tls,
    format_remote_step_rpc_error, with_bearer_auth,
};
use super::manifest::{build_workspace_manifest, write_back_outputs};
use super::registry::{StepResourceDemand, WorkerRegistry};
use crate::engine::pb;
use anyhow::Result;
use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sumex_core::{Stage, StepSpec};
use sumex_runner::{RunnerError, SandboxRunner, StepDispatchContext, StepExecutionOutput};
use tonic::transport::{Channel, ClientTlsConfig};
use tracing::warn;
use ulid::Ulid;

#[derive(Default)]
pub(super) struct ChannelCache {
    pub(super) map:
        HashMap<String, pb::worker_node_service_client::WorkerNodeServiceClient<Channel>>,
    pub(super) seen_topology_version: u64,
}

pub(super) fn should_convert_to_total_queue_timeout(
    attempt: usize,
    queue_elapsed: Duration,
    err: &RunnerError,
) -> bool {
    attempt > 1
        && queue_elapsed > Duration::ZERO
        && matches!(err, RunnerError::PoolQueueTimedOut { .. })
}

pub(super) fn format_queue_timeout_error(
    pool: &str,
    timeout: Duration,
    active_workers: usize,
    queued_steps: u64,
) -> RunnerError {
    RunnerError::PoolQueueTimedOut {
        pool: pool.to_string(),
        timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        active_workers,
        queued_steps,
    }
}

/// Dispatches steps to Pool A long-lived remote `sumex-worker` instances with Consistent Hashing.
pub(super) fn retry_jitter_ms(attempt: usize) -> u64 {
    let base = 50u64.saturating_add(((attempt as u64).saturating_mul(25)).min(100));
    crate::http_util::add_bounded_jitter_ms(base, 25)
}

pub struct RemoteWorkerPoolRunner {
    pub registry: Arc<WorkerRegistry>,
    pub pool: String,
    pub control_plane_advertise_url: String,
    pub wait_timeout: Duration,
    pub queue_timeout: Duration,
    pub max_dispatch_attempts: usize,
    pub rpc_timeout_overhead: Duration,
    pub auth_token: Option<String>,
    pub(super) grpc_client_tls: Option<ClientTlsConfig>,
    pub(super) channels: tokio::sync::Mutex<ChannelCache>,
}

pub(super) const POOL_A_TIMEOUT_PEER_RETRY_MAX_STEP_TIMEOUT_MS: u64 = 300_000;

pub(super) fn step_allows_automatic_retry(step: &StepSpec) -> bool {
    step.stage == Stage::PrePr
}

pub(super) fn should_retry_pool_a_timeout_on_peer(
    step: &StepSpec,
    has_other_active_worker: bool,
    timeout_retries_used: usize,
) -> bool {
    step_allows_automatic_retry(step)
        && step.resources.timeout_ms <= POOL_A_TIMEOUT_PEER_RETRY_MAX_STEP_TIMEOUT_MS
        && has_other_active_worker
        && timeout_retries_used < 1
}

pub(super) enum DispatchFailure {
    DrainingPeer(RunnerError),
    RetryablePeer(RunnerError),
    UnretryablePeer(RunnerError),
    StepTimedOut(RunnerError),
    Fatal(RunnerError),
}

fn classify_rpc_status_failure(
    endpoint: &str,
    step_meta: StepRpcMeta<'_>,
    execute_timeout: Duration,
    status: &tonic::Status,
) -> DispatchFailure {
    let err = format_remote_step_rpc_error(
        "pool_a",
        endpoint,
        step_meta.step_id,
        step_meta.step_timeout_ms,
        execute_timeout,
        status,
    );
    if status.code() == tonic::Code::DeadlineExceeded {
        DispatchFailure::StepTimedOut(err)
    } else {
        DispatchFailure::Fatal(err)
    }
}

#[derive(Clone, Copy)]
pub(super) struct StepRpcMeta<'a> {
    pub(super) step_id: &'a str,
    pub(super) step_timeout_ms: u64,
}

impl RemoteWorkerPoolRunner {
    pub fn new(
        registry: Arc<WorkerRegistry>,
        pool: impl Into<String>,
        control_plane_advertise_url: impl Into<String>,
    ) -> Self {
        Self {
            registry,
            pool: pool.into(),
            control_plane_advertise_url: control_plane_advertise_url.into(),
            wait_timeout: Duration::from_secs(DEFAULT_CLUSTER_NO_WORKER_TIMEOUT_SECS),
            queue_timeout: Duration::from_secs(DEFAULT_CLUSTER_QUEUE_TIMEOUT_SECS),
            max_dispatch_attempts: 3,
            rpc_timeout_overhead: DEFAULT_EXECUTE_RPC_OVERHEAD,
            auth_token: None,
            grpc_client_tls: None,
            channels: tokio::sync::Mutex::new(ChannelCache::default()),
        }
    }

    pub fn with_no_worker_timeout(mut self, timeout: Duration) -> Self {
        self.wait_timeout = timeout;
        self
    }

    pub fn with_queue_timeout(mut self, timeout: Duration) -> Self {
        self.queue_timeout = timeout;
        self
    }

    pub(super) fn total_queue_timeout_error(&self) -> RunnerError {
        let active = self.registry.active_worker_count(&self.pool);
        let queued = self.registry.snapshot().queued_steps;
        format_queue_timeout_error(&self.pool, self.queue_timeout, active, queued)
    }

    pub fn with_auth_token(mut self, token: Option<String>) -> Self {
        self.auth_token = token;
        self
    }

    pub fn with_grpc_tls(mut self, client_tls: Option<ClientTlsConfig>) -> Self {
        self.grpc_client_tls = client_tls;
        self
    }

    pub(super) async fn evict_channel(&self, endpoint: &str) {
        self.channels.lock().await.map.remove(endpoint);
    }

    pub(super) async fn prune_stale_channels(&self) {
        let ver = self.registry.topology_version();
        let mut cache = self.channels.lock().await;
        if cache.seen_topology_version != ver {
            let active = self.registry.active_endpoints();
            cache.map.retain(|ep, _| active.contains(ep));
            cache.seen_topology_version = self.registry.topology_version();
        }
    }

    #[cfg(test)]
    pub(super) async fn cached_channel_endpoints(&self) -> std::collections::HashSet<String> {
        self.channels.lock().await.map.keys().cloned().collect()
    }

    pub(super) async fn connect_worker_client(
        &self,
        endpoint: &str,
    ) -> Result<pb::worker_node_service_client::WorkerNodeServiceClient<Channel>, RunnerError> {
        let channel = configure_grpc_endpoint_with_tls(
            endpoint,
            MAX_EXECUTE_RPC_TIMEOUT,
            self.grpc_client_tls.as_ref(),
        )
        .map_err(|e| RunnerError::Remote(format!("invalid worker endpoint '{endpoint}': {e}")))?
        .connect()
        .await
        .map_err(|e| RunnerError::Remote(format!("connect worker '{endpoint}': {e}")))?;
        Ok(
            pb::worker_node_service_client::WorkerNodeServiceClient::new(channel)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        )
    }

    pub(super) async fn dispatch_once_or_recover_stale(
        &self,
        endpoint: &str,
        req: &pb::ExecuteRemoteStepRequest,
        step_meta: StepRpcMeta<'_>,
        execute_timeout: Duration,
        allow_post_dispatch_retry: bool,
    ) -> Result<pb::ExecuteRemoteStepResponse, DispatchFailure> {
        let mut client = match self.get_worker_client(endpoint).await {
            Ok(c) => c,
            Err(err) => {
                self.evict_channel(endpoint).await;
                return Err(DispatchFailure::RetryablePeer(err));
            }
        };

        let mut first_req = with_bearer_auth(req.clone(), self.auth_token.as_deref())
            .map_err(|e| DispatchFailure::Fatal(RunnerError::Remote(e.to_string())))?;
        first_req.set_timeout(execute_timeout);
        match client.execute_remote_step(first_req).await {
            Ok(resp) => Ok(resp.into_inner()),
            Err(status) if status.code() == tonic::Code::Unavailable => {
                self.evict_channel(endpoint).await;
                if status.message().contains("is draining") {
                    return Err(DispatchFailure::DrainingPeer(format_remote_step_rpc_error(
                        "pool_a",
                        endpoint,
                        step_meta.step_id,
                        step_meta.step_timeout_ms,
                        execute_timeout,
                        &status,
                    )));
                }
                if !allow_post_dispatch_retry {
                    return Err(DispatchFailure::UnretryablePeer(
                        format_remote_step_rpc_error(
                            "pool_a",
                            endpoint,
                            step_meta.step_id,
                            step_meta.step_timeout_ms,
                            execute_timeout,
                            &status,
                        ),
                    ));
                }
                if let Ok(mut fresh) = self.connect_worker_client(endpoint).await
                    && let Ok(mut ping_req) =
                        with_bearer_auth(pb::WorkerPingRequest {}, self.auth_token.as_deref())
                    && {
                        ping_req.set_timeout(PING_RPC_TIMEOUT);
                        true
                    }
                    && let Ok(ping) = fresh.ping(ping_req).await
                    && ping.get_ref().ready
                {
                    let mut retry_req = with_bearer_auth(req.clone(), self.auth_token.as_deref())
                        .map_err(|e| {
                        DispatchFailure::Fatal(RunnerError::Remote(e.to_string()))
                    })?;
                    retry_req.set_timeout(execute_timeout);
                    match fresh.execute_remote_step(retry_req).await {
                        Ok(r) => {
                            let ver = self.registry.topology_version();
                            let mut cache = self.channels.lock().await;
                            cache.map.insert(endpoint.to_string(), fresh);
                            cache.seen_topology_version = ver;
                            return Ok(r.into_inner());
                        }
                        Err(s) if s.code() == tonic::Code::Unavailable => {
                            self.evict_channel(endpoint).await;
                            return Err(DispatchFailure::RetryablePeer(
                                format_remote_step_rpc_error(
                                    "pool_a",
                                    endpoint,
                                    step_meta.step_id,
                                    step_meta.step_timeout_ms,
                                    execute_timeout,
                                    &s,
                                ),
                            ));
                        }
                        Err(s) => {
                            self.evict_channel(endpoint).await;
                            return Err(classify_rpc_status_failure(
                                endpoint,
                                step_meta,
                                execute_timeout,
                                &s,
                            ));
                        }
                    }
                }
                Err(DispatchFailure::RetryablePeer(
                    format_remote_step_rpc_error(
                        "pool_a",
                        endpoint,
                        step_meta.step_id,
                        step_meta.step_timeout_ms,
                        execute_timeout,
                        &status,
                    ),
                ))
            }
            Err(status) => {
                self.evict_channel(endpoint).await;
                Err(classify_rpc_status_failure(
                    endpoint,
                    step_meta,
                    execute_timeout,
                    &status,
                ))
            }
        }
    }

    pub(super) async fn get_worker_client(
        &self,
        endpoint: &str,
    ) -> Result<pb::worker_node_service_client::WorkerNodeServiceClient<Channel>, RunnerError> {
        self.prune_stale_channels().await;
        {
            let guard = self.channels.lock().await;
            if let Some(c) = guard.map.get(endpoint) {
                return Ok(c.clone());
            }
        }
        let client = self.connect_worker_client(endpoint).await?;
        let mut guard = self.channels.lock().await;
        guard.map.insert(endpoint.to_string(), client.clone());
        Ok(client)
    }
}

#[async_trait]
impl SandboxRunner for RemoteWorkerPoolRunner {
    fn backend_name(&self) -> &'static str {
        "remote_worker_pool"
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
        let (files, by_hash) = build_workspace_manifest(workspace_root, step, ctx)?;
        let ws_token = format!("ws_{}", Ulid::generate());
        let _ws_guard =
            self.registry
                .register_workspace_confined(ws_token.clone(), workspace_root, by_hash);

        let step_json = serde_json::to_string(step)
            .map_err(|e| RunnerError::Remote(format!("serialize StepSpec: {e}")))?;

        let (unified_diff, has_unified_diff) =
            super::manifest::encode_step_diff_for_rpc(step, ctx)?;
        let (mutant_cache_seed, has_mutant_cache) =
            super::manifest::encode_mutant_cache_seed_for_rpc(step, ctx)?;
        let req_run_id = ctx
            .run_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| ws_token.clone());
        let req = pb::ExecuteRemoteStepRequest {
            run_id: req_run_id,
            workspace_token: ws_token,
            control_plane_endpoint: self.control_plane_advertise_url.clone(),
            files,
            step_spec_json: step_json,
            unified_diff,
            has_unified_diff,
            repo_id: ctx.repo_id.clone(),
            risk_level: ctx.risk_level.clone(),
            allow_compiler_cache_write: ctx.allow_compiler_cache_write,
            hydrate_cargo_target_seed: ctx.hydrate_cargo_target_seed,
            mutant_cache_seed,
            has_mutant_cache,
            // Pool A warm workers never receive ephemeral release credentials.
            ephemeral_release_env: HashMap::new(),
        };

        let allow_post_dispatch_retry = step_allows_automatic_retry(step);
        let demand = StepResourceDemand::from_step(step);
        let execute_timeout =
            compute_execute_rpc_timeout(step.resources.timeout_ms, self.rpc_timeout_overhead);
        let max_attempts = self.max_dispatch_attempts.max(1);
        let mut resp = None;
        let mut queue_elapsed = Duration::ZERO;
        let mut excluded_workers: HashSet<String> = HashSet::new();
        let empty_excluded: HashSet<String> = HashSet::new();
        let mut timeout_retries_used = 0usize;
        for attempt in 1..=max_attempts {
            let is_last = attempt >= max_attempts;
            let effective_excluded = if !excluded_workers.is_empty()
                && self
                    .registry
                    .has_other_active_worker(&self.pool, &excluded_workers)
            {
                &excluded_workers
            } else {
                &empty_excluded
            };
            let mut held_concurrency_permit: Option<sumex_runner::ConcurrencyPermitGuard> = None;
            let lease = loop {
                if let Some(permit) = held_concurrency_permit.take() {
                    if let Some(reserved) = self.registry.try_reserve_resources_excluding(
                        &self.pool,
                        &ctx.repo_id,
                        demand,
                        effective_excluded,
                    ) {
                        held_concurrency_permit = Some(permit);
                        break reserved;
                    }
                    // Pool became busy while waiting on the concurrency group; release the
                    // concurrency permit before re-entering the Pool A queue.
                    drop(permit);
                }
                let remaining_queue_wait = self.queue_timeout.saturating_sub(queue_elapsed);
                if remaining_queue_wait.is_zero() {
                    return Err(self.total_queue_timeout_error());
                }
                let q_start = Instant::now();
                let acquired = match self
                    .registry
                    .acquire_worker_resources_queued_bounded_excluding(
                        &self.pool,
                        &ctx.repo_id,
                        demand,
                        self.wait_timeout,
                        Some(remaining_queue_wait),
                        effective_excluded,
                    )
                    .await
                {
                    Ok(lease) => {
                        queue_elapsed = queue_elapsed.saturating_add(q_start.elapsed());
                        lease
                    }
                    Err(err) => {
                        if should_convert_to_total_queue_timeout(attempt, queue_elapsed, &err) {
                            return Err(self.total_queue_timeout_error());
                        }
                        return Err(err);
                    }
                };
                if let Some(ref gate) = ctx.concurrency_gate {
                    match gate.try_acquire()? {
                        Some(permit) => {
                            held_concurrency_permit = Some(permit);
                            break acquired;
                        }
                        None => {
                            // Release worker lease immediately while waiting on concurrency group.
                            drop(acquired);
                            held_concurrency_permit = Some(gate.acquire().await?);
                            continue;
                        }
                    }
                }
                break acquired;
            };
            self.prune_stale_channels().await;
            ctx.notify_claimed(sumex_runner::StepClaimInfo {
                runner_backend: self.backend_name().to_string(),
                worker_id: Some(lease.worker_id.clone()),
                vm_boot_ms: 0,
                queue_wait_ms: queue_elapsed.as_millis() as u64,
            });
            let rpc_res = self
                .dispatch_once_or_recover_stale(
                    &lease.endpoint,
                    &req,
                    StepRpcMeta {
                        step_id: &step.id,
                        step_timeout_ms: step.resources.timeout_ms,
                    },
                    execute_timeout,
                    allow_post_dispatch_retry,
                )
                .await;
            match rpc_res {
                Ok(ok) => {
                    self.registry
                        .reset_worker_transport_failures(&lease.worker_id, lease.generation);
                    drop(lease);
                    drop(held_concurrency_permit);
                    resp = Some(ok);
                    break;
                }
                Err(DispatchFailure::Fatal(err)) => {
                    drop(lease);
                    drop(held_concurrency_permit);
                    return Err(err);
                }
                Err(DispatchFailure::DrainingPeer(err)) => {
                    let failed_wid = lease.worker_id.clone();
                    let failed_gen = lease.generation;
                    let failed_ep = lease.endpoint.clone();
                    self.evict_channel(&failed_ep).await;
                    self.registry
                        .deregister_worker_if_generation(&failed_wid, failed_gen);
                    drop(lease);
                    drop(held_concurrency_permit);
                    if is_last {
                        return Err(err);
                    }
                    warn!(
                        attempt,
                        worker_id = %failed_wid,
                        pool = %self.pool,
                        "worker draining; retrying step on peer worker"
                    );
                }
                Err(DispatchFailure::UnretryablePeer(err)) => {
                    let failed_wid = lease.worker_id.clone();
                    let failed_gen = lease.generation;
                    let failed_ep = lease.endpoint.clone();
                    self.evict_channel(&failed_ep).await;
                    self.registry
                        .record_worker_transport_failure(&failed_wid, failed_gen);
                    drop(lease);
                    drop(held_concurrency_permit);
                    return Err(err);
                }
                Err(DispatchFailure::StepTimedOut(err)) => {
                    let failed_wid = lease.worker_id.clone();
                    let failed_ep = lease.endpoint.clone();
                    self.evict_channel(&failed_ep).await;
                    excluded_workers.insert(failed_wid.clone());
                    drop(lease);
                    drop(held_concurrency_permit);
                    let has_peer = self
                        .registry
                        .has_other_active_worker(&self.pool, &excluded_workers);
                    if is_last
                        || !should_retry_pool_a_timeout_on_peer(
                            step,
                            has_peer,
                            timeout_retries_used,
                        )
                    {
                        return Err(err);
                    }
                    timeout_retries_used = timeout_retries_used.saturating_add(1);
                    warn!(
                        attempt,
                        timeout_retries_used,
                        worker_id = %failed_wid,
                        step = %step.id,
                        timeout_ms = step.resources.timeout_ms,
                        pool = %self.pool,
                        "step timed out on worker; retrying once on healthy peer worker"
                    );
                }
                Err(DispatchFailure::RetryablePeer(err)) => {
                    let failed_wid = lease.worker_id.clone();
                    let failed_gen = lease.generation;
                    let failed_ep = lease.endpoint.clone();
                    self.evict_channel(&failed_ep).await;
                    self.registry
                        .record_worker_transport_failure(&failed_wid, failed_gen);
                    excluded_workers.insert(failed_wid.clone());
                    drop(lease);
                    drop(held_concurrency_permit);
                    if is_last {
                        return Err(err);
                    }
                    warn!(
                        attempt,
                        worker_id = %failed_wid,
                        pool = %self.pool,
                        "worker unavailable; retrying step on peer worker"
                    );
                    tokio::time::sleep(Duration::from_millis(retry_jitter_ms(attempt))).await;
                }
            }
        }
        let resp = resp.ok_or_else(|| RunnerError::Remote("worker dispatch exhausted".into()))?;

        write_back_outputs(
            workspace_root,
            step,
            resp.exit_code,
            &resp.output_files,
            &resp.output_blobs,
        )?;

        let compile_cache_seed_outcome = (!resp.compile_cache_seed_outcome.is_empty())
            .then_some(resp.compile_cache_seed_outcome);
        let seed_hydration_outcome =
            (!resp.seed_hydration_outcome.is_empty()).then_some(resp.seed_hydration_outcome);
        let mutant_cache_updates = if ctx.allow_compiler_cache_write {
            let mut raw = resp.mutant_cache_updates;
            sumex_runner::truncate_mutant_cache_updates_to_limit(
                &mut raw,
                sumex_runner::MAX_MUTANT_CACHE_UPDATES_BYTES,
            );
            raw
        } else {
            Vec::new()
        };

        Ok(StepExecutionOutput {
            exit_code: resp.exit_code,
            stdout: resp.stdout,
            stderr: resp.stderr,
            duration_ms: resp.duration_ms,
            vm_boot_ms: resp.vm_boot_ms,
            runner_backend: resp.runner_backend,
            worker_id: Some(resp.worker_id),
            l1_cache_hits: resp.l1_cache_hits,
            blobs_fetched: resp.blobs_fetched,
            compile_cache_seed_outcome,
            compile_cache_seed_ms: resp.compile_cache_seed_ms,
            compiler_cache_hits: resp.compiler_cache_hits,
            compiler_cache_misses: resp.compiler_cache_misses,
            seed_hydration_outcome,
            seed_hydration_ms: resp.seed_hydration_ms,
            mutant_cache_updates,
        })
    }
}
