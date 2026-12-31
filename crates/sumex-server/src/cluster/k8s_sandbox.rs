// SPDX-License-Identifier: Apache-2.0

use super::endpoint::{
    DEFAULT_EXECUTE_RPC_OVERHEAD, DEFAULT_K8S_MAX_CLAIMS_PER_RUN,
    DEFAULT_K8S_MAX_CONCURRENT_CLAIMS, MAX_EXECUTE_RPC_TIMEOUT, MAX_GRPC_MESSAGE_BYTES,
    PING_RPC_TIMEOUT, compute_execute_rpc_timeout, configure_grpc_endpoint_with_tls,
    format_grpc_endpoint, format_remote_step_rpc_error, validate_k8s_api_url,
    validate_k8s_dns_label, validate_pod_ip, with_bearer_auth,
};
use super::k8s_lease_fairness::{
    LeaseWaiter, PoolBWaitDeadlines, claim_waiter_ticket, is_explicit_long_running_step,
    remove_waiter_ticket, select_next_waiter_ticket,
};
use super::manifest::{
    build_workspace_manifest, encode_mutant_cache_seed_for_rpc, encode_step_diff_for_rpc,
    write_back_outputs,
};
use super::registry::WorkerRegistry;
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

pub(super) use super::k8s_circuit_breaker::PoolBCircuitBreaker;
pub use super::k8s_circuit_breaker::{K8sSandboxConfig, PoolBHealthSnapshot};

pub(super) const CLAIM_POLL_INITIAL_BACKOFF: Duration = Duration::from_millis(20);
pub(super) const CLAIM_POLL_MAX_BACKOFF: Duration = Duration::from_millis(500);
pub(super) const DEFAULT_K8S_TOKEN_REFRESH_TTL: Duration = Duration::from_secs(60);

pub(super) fn read_file_mtime(path: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

pub(super) fn load_k8s_token_file(path: &Path) -> Result<(String, Option<std::time::SystemTime>)> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read K8s token file {}", path.display()))?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        anyhow::bail!("K8s token file {} is empty", path.display());
    }
    let mtime = read_file_mtime(path);
    Ok((trimmed, mtime))
}

#[derive(Debug)]
pub(super) struct K8sTokenCache {
    pub(super) token: String,
    pub(super) last_loaded_at: Instant,
    pub(super) last_mtime: Option<std::time::SystemTime>,
}

pub(super) const K8S_TOKEN_RING_SLOTS: u64 = 8;

#[derive(Debug)]
pub(super) struct K8sTokenProvider {
    pub(super) token_file: Option<PathBuf>,
    pub(super) refresh_ttl_ms: AtomicU64,
    pub(super) cache: RwLock<K8sTokenCache>,
    pub(super) redaction_vault: RwLock<Option<Arc<RwLock<sumex_policy::SecretVault>>>>,
    pub(super) secret_ring_seq: AtomicU64,
}

impl K8sTokenProvider {
    pub(super) fn new(
        initial_token: String,
        token_file: Option<PathBuf>,
        refresh_ttl: Duration,
    ) -> Result<Self> {
        let mut token = initial_token.trim().to_string();
        let mut last_mtime = None;
        if let Some(ref path) = token_file {
            last_mtime = read_file_mtime(path);
            if token.is_empty() {
                let (loaded, mtime) = load_k8s_token_file(path)?;
                token = loaded;
                last_mtime = mtime;
            }
        }
        let ttl_ms = u64::try_from(refresh_ttl.as_millis()).unwrap_or(u64::MAX);
        Ok(Self {
            token_file,
            refresh_ttl_ms: AtomicU64::new(ttl_ms),
            cache: RwLock::new(K8sTokenCache {
                token,
                last_loaded_at: Instant::now(),
                last_mtime,
            }),
            redaction_vault: RwLock::new(None),
            secret_ring_seq: AtomicU64::new(0),
        })
    }

    pub(super) fn register_token_in_vault(&self, token: &str) {
        let trimmed = token.trim();
        if trimmed.len() < 4 {
            return;
        }
        let vault_opt = self
            .redaction_vault
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(vault) = vault_opt {
            let slot = self.secret_ring_seq.fetch_add(1, Ordering::Relaxed) % K8S_TOKEN_RING_SLOTS;
            let key = format!("SUMEX_K8S_TOKEN_RING_{slot}");
            vault
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .insert(key, trimmed);
        }
    }

    pub(super) fn attach_redaction_vault(&self, vault: Arc<RwLock<sumex_policy::SecretVault>>) {
        *self
            .redaction_vault
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(vault);
        let current = self
            .cache
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .token
            .clone();
        self.register_token_in_vault(&current);
    }

    pub(super) fn redact(&self, text: &str) -> String {
        let vault_opt = self
            .redaction_vault
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let mut scrubbed = match vault_opt {
            Some(vault) => vault
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .redact_str(text),
            None => sumex_policy::SecretVault::new().redact_str(text),
        };
        let current = self
            .cache
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .token
            .clone();
        let trimmed = current.trim();
        if trimmed.len() >= 4 {
            scrubbed = scrubbed.replace(trimmed, "[REDACTED_BY_SUMEX]");
        }
        scrubbed
    }

    pub(super) fn set_refresh_ttl(&self, ttl: Duration) {
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        self.refresh_ttl_ms.store(ttl_ms, Ordering::Release);
    }

    pub(super) fn current_token(&self) -> String {
        let Some(ref path) = self.token_file else {
            return self
                .cache
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .token
                .clone();
        };

        let ttl = Duration::from_millis(self.refresh_ttl_ms.load(Ordering::Acquire));
        let (cached_token, needs_refresh) = {
            let guard = self.cache.read().unwrap_or_else(|p| p.into_inner());
            let disk_mtime = read_file_mtime(path);
            let mtime_changed = disk_mtime.is_some() && disk_mtime != guard.last_mtime;
            let ttl_elapsed = guard.last_loaded_at.elapsed() >= ttl;
            (guard.token.clone(), mtime_changed || ttl_elapsed)
        };

        if !needs_refresh {
            return cached_token;
        }

        match load_k8s_token_file(path) {
            Ok((fresh_token, mtime)) => {
                let changed = {
                    let mut guard = self.cache.write().unwrap_or_else(|p| p.into_inner());
                    let prev_changed = guard.token != fresh_token;
                    guard.token = fresh_token.clone();
                    guard.last_loaded_at = Instant::now();
                    guard.last_mtime = mtime;
                    prev_changed
                };
                if changed {
                    self.register_token_in_vault(&fresh_token);
                }
                fresh_token
            }
            Err(err) => {
                let redacted_err = self.redact(&format!("{err:#}"));
                warn!(
                    path = %path.display(),
                    error = %redacted_err,
                    "failed refreshing Kubernetes ServiceAccount token; continuing with cached token"
                );
                cached_token
            }
        }
    }

    pub(super) fn reload_on_unauthorized(&self, failed_token: &str) -> Option<String> {
        let path = self.token_file.as_ref()?;
        match load_k8s_token_file(path) {
            Ok((fresh_token, mtime)) => {
                let changed = {
                    let mut guard = self.cache.write().unwrap_or_else(|p| p.into_inner());
                    let prev_changed = guard.token != fresh_token;
                    guard.token = fresh_token.clone();
                    guard.last_loaded_at = Instant::now();
                    guard.last_mtime = mtime;
                    prev_changed
                };
                if changed {
                    self.register_token_in_vault(&fresh_token);
                }
                (fresh_token != failed_token).then_some(fresh_token)
            }
            Err(err) => {
                let redacted_err = self.redact(&format!("{err:#}"));
                warn!(
                    path = %path.display(),
                    error = %redacted_err,
                    "failed reloading Kubernetes ServiceAccount token after 401 Unauthorized"
                );
                None
            }
        }
    }
}

pub(super) async fn send_k8s_auth_request<F>(
    tokens: &K8sTokenProvider,
    operation: &str,
    mut build_request: F,
) -> std::result::Result<reqwest::Response, reqwest::Error>
where
    F: FnMut(&str) -> reqwest::RequestBuilder,
{
    let token = tokens.current_token();
    let resp = build_request(&token).send().await?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED
        && let Some(reloaded) = tokens.reload_on_unauthorized(&token)
    {
        debug!(
            operation = %operation,
            "retrying Kubernetes API request after ServiceAccount token reload"
        );
        return build_request(&reloaded).send().await;
    }
    Ok(resp)
}

pub(super) fn is_non_retryable_k8s_poll_status(status: reqwest::StatusCode) -> bool {
    status.is_client_error()
        && status != reqwest::StatusCode::REQUEST_TIMEOUT
        && status != reqwest::StatusCode::TOO_MANY_REQUESTS
}

pub(super) fn parse_retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
}

const DELETE_CLAIM_MAX_ATTEMPTS: usize = 3;
const DELETE_CLAIM_INITIAL_BACKOFF: Duration = Duration::from_millis(50);
const DELETE_CLAIM_MAX_RETRY_AFTER: Duration = Duration::from_secs(2);
const MAX_REAP_PAGES: usize = 64;

pub(super) fn is_retryable_k8s_delete_status(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::REQUEST_TIMEOUT
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
}

pub(super) async fn delete_claim_request(
    client: &reqwest::Client,
    url: &str,
    tokens: &K8sTokenProvider,
    claim_name: &str,
) -> Result<(), RunnerError> {
    let mut backoff = DELETE_CLAIM_INITIAL_BACKOFF;
    for attempt in 0..DELETE_CLAIM_MAX_ATTEMPTS {
        let is_last = attempt + 1 >= DELETE_CLAIM_MAX_ATTEMPTS;
        let resp = match send_k8s_auth_request(tokens, claim_name, |tok| {
            client.delete(url).bearer_auth(tok)
        })
        .await
        {
            Ok(r) => r,
            Err(e) => {
                let redacted_err = tokens.redact(&e.to_string());
                if !is_last {
                    warn!(
                        claim = %claim_name,
                        attempt = attempt + 1,
                        error = %redacted_err,
                        "transient error deleting SandboxClaim; retrying"
                    );
                    tokio::time::sleep(crate::http_util::jittered_backoff(
                        backoff,
                        DELETE_CLAIM_MAX_RETRY_AFTER,
                    ))
                    .await;
                    backoff = backoff.saturating_mul(2).min(DELETE_CLAIM_MAX_RETRY_AFTER);
                    continue;
                }
                warn!(claim = %claim_name, error = %redacted_err, "failed deleting SandboxClaim");
                return Err(RunnerError::Remote(format!(
                    "delete SandboxClaim {claim_name}: {redacted_err}"
                )));
            }
        };
        let status = resp.status();
        if status.is_success() {
            debug!(claim = %claim_name, %status, "deleted ephemeral SandboxClaim");
            return Ok(());
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            debug!(claim = %claim_name, "ephemeral SandboxClaim already deleted (404 NotFound)");
            return Ok(());
        }
        let retry_after = parse_retry_after(resp.headers());
        if !is_last && is_retryable_k8s_delete_status(status) {
            let sleep_for = retry_after
                .unwrap_or_else(|| {
                    crate::http_util::jittered_backoff(backoff, DELETE_CLAIM_MAX_RETRY_AFTER)
                })
                .min(DELETE_CLAIM_MAX_RETRY_AFTER);
            warn!(
                claim = %claim_name,
                attempt = attempt + 1,
                %status,
                sleep_ms = sleep_for.as_millis() as u64,
                "transient HTTP status deleting SandboxClaim; retrying"
            );
            tokio::time::sleep(sleep_for).await;
            backoff = backoff.saturating_mul(2).min(DELETE_CLAIM_MAX_RETRY_AFTER);
            continue;
        }
        let body = tokens.redact(
            &crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default(),
        );
        warn!(
            claim = %claim_name,
            %status,
            body = %body,
            "failed deleting SandboxClaim"
        );
        return Err(RunnerError::Remote(format!(
            "delete SandboxClaim {claim_name} failed ({status}): {body}"
        )));
    }
    Err(RunnerError::Remote(format!(
        "delete SandboxClaim {claim_name} exhausted retry attempts"
    )))
}

pub(super) const DEFAULT_K8S_CLAIM_TTL_SECS: u64 = 3600;
pub(super) const K8S_MANAGED_BY_LABEL_KEY: &str = "app.kubernetes.io/managed-by";
pub(super) const K8S_MANAGED_BY_LABEL_VAL: &str = "sumex-server";
pub(super) const K8S_OWNER_LABEL_KEY: &str = "sumex.dev/control-plane";
pub(super) const K8S_POOL_LABEL_KEY: &str = "sumex.dev/warm-pool";
pub(super) const K8S_CREATED_AT_ANNOTATION_KEY: &str = "sumex.dev/created-at-unix-secs";
pub(super) const K8S_TTL_SECS_ANNOTATION_KEY: &str = "sumex.dev/ttl-secs";

pub(super) type ClaimCleanupTaskList = Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>;

pub(super) fn register_cleanup_task(
    tasks: &ClaimCleanupTaskList,
    task: tokio::task::JoinHandle<()>,
) {
    let mut list = tasks.lock().unwrap_or_else(|p| p.into_inner());
    push_cleanup_task_pruned(&mut list, task);
}

pub(super) struct SandboxClaimGuard {
    pub(super) client: reqwest::Client,
    pub(super) url: String,
    pub(super) tokens: Arc<K8sTokenProvider>,
    pub(super) claim_name: String,
    pub(super) armed: bool,
    pub(super) cleanup_tasks: Option<ClaimCleanupTaskList>,
    pub(super) live_claims: Option<Arc<std::sync::Mutex<HashSet<String>>>>,
    pub(super) permit: Option<OwnedSemaphorePermit>,
    pub(super) permit_notify: Option<Arc<Notify>>,
}

impl SandboxClaimGuard {
    pub(super) fn new(
        client: reqwest::Client,
        url: String,
        tokens: Arc<K8sTokenProvider>,
        claim_name: String,
    ) -> Self {
        Self {
            client,
            url,
            tokens,
            claim_name,
            armed: true,
            cleanup_tasks: None,
            live_claims: None,
            permit: None,
            permit_notify: None,
        }
    }

    pub(super) fn with_cleanup_tasks(mut self, tasks: ClaimCleanupTaskList) -> Self {
        self.cleanup_tasks = Some(tasks);
        self
    }

    pub(super) fn with_live_claims(
        mut self,
        live_claims: Arc<std::sync::Mutex<HashSet<String>>>,
    ) -> Self {
        live_claims
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(self.claim_name.clone());
        self.live_claims = Some(live_claims);
        self
    }

    pub(super) fn with_permit(mut self, permit: OwnedSemaphorePermit) -> Self {
        self.permit = Some(permit);
        self
    }

    pub(super) fn with_permit_notify(mut self, notify: Arc<Notify>) -> Self {
        self.permit_notify = Some(notify);
        self
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
        if let Some(live) = self.live_claims.take() {
            live.lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&self.claim_name);
        }
    }

    pub(super) async fn cleanup(mut self) {
        if !self.armed {
            if let Some(live) = self.live_claims.take() {
                live.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&self.claim_name);
            }
            drop(self.permit.take());
            if let Some(notify) = self.permit_notify.take() {
                notify.notify_waiters();
            }
            return;
        }
        // Keep armed=true while the awaited DELETE runs so if cleanup itself is cancelled
        // mid-flight, Drop still spawns a best-effort detached DELETE task.
        // self.permit also remains held until DELETE completes (or moves into the Drop task).
        let _ = delete_claim_request(&self.client, &self.url, &self.tokens, &self.claim_name).await;
        self.armed = false;
        if let Some(live) = self.live_claims.take() {
            live.lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&self.claim_name);
        }
        drop(self.permit.take());
        if let Some(notify) = self.permit_notify.take() {
            notify.notify_waiters();
        }
    }
}

impl Drop for SandboxClaimGuard {
    fn drop(&mut self) {
        if !self.armed {
            if let Some(live) = self.live_claims.take() {
                live.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&self.claim_name);
            }
            drop(self.permit.take());
            if let Some(notify) = self.permit_notify.take() {
                notify.notify_waiters();
            }
            return;
        }
        self.armed = false;
        let client = self.client.clone();
        let url = self.url.clone();
        let tokens = self.tokens.clone();
        let claim_name = self.claim_name.clone();
        let live_claims = self.live_claims.take();
        let permit = self.permit.take();
        let permit_notify = self.permit_notify.take();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let join = handle.spawn(async move {
                    let _ = delete_claim_request(&client, &url, &tokens, &claim_name).await;
                    if let Some(live) = live_claims {
                        live.lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .remove(&claim_name);
                    }
                    drop(permit);
                    if let Some(notify) = permit_notify {
                        notify.notify_waiters();
                    }
                });
                if let Some(tasks) = self.cleanup_tasks.clone() {
                    register_cleanup_task(&tasks, join);
                }
            }
            Err(_) => {
                if let Some(live) = live_claims {
                    live.lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&claim_name);
                }
                drop(permit);
                if let Some(notify) = permit_notify {
                    notify.notify_waiters();
                }
                warn!(
                    claim = %claim_name,
                    "SandboxClaim dropped outside active Tokio runtime; skipping async cleanup"
                );
            }
        }
    }
}

pub const DEFAULT_K8S_UNRECONCILED_GRACE_SECS: u64 = 30;
pub const DEFAULT_K8S_CIRCUIT_BREAKER_THRESHOLD: u32 = 3;
pub const DEFAULT_K8S_CIRCUIT_BREAKER_BACKOFF_SECS: u64 = 30;
pub const DEFAULT_K8S_CIRCUIT_BREAKER_MAX_BACKOFF_SECS: u64 = 300;
pub const DEFAULT_K8S_CLAIM_QUEUE_TIMEOUT_SECS: u64 = 1800;
pub const DEFAULT_K8S_REAPER_INTERVAL_SECS: u64 = 60;

fn is_non_empty_json_value(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => m.values().any(is_non_empty_json_value),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

pub(super) fn is_claim_status_reconciled(doc: &Value) -> bool {
    doc.get("status").is_some_and(is_non_empty_json_value)
}

pub(super) struct ClaimsInFlightGuard(Arc<AtomicU64>);

impl ClaimsInFlightGuard {
    pub(super) fn enter(counter: Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for ClaimsInFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

const LEASE_PROBE_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) struct WaiterCountGuard {
    counter: Arc<AtomicUsize>,
    wake_on_empty: Option<Arc<Notify>>,
}

impl WaiterCountGuard {
    pub(super) fn enter_with_notify(counter: Arc<AtomicUsize>, wake_on_empty: Arc<Notify>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter,
            wake_on_empty: Some(wake_on_empty),
        }
    }
}

impl Drop for WaiterCountGuard {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::AcqRel) == 1
            && let Some(ref notify) = self.wake_on_empty
        {
            notify.notify_waiters();
        }
    }
}

pub(super) struct InFlightStepGuard(Arc<AtomicUsize>);

impl InFlightStepGuard {
    pub(super) fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for InFlightStepGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) struct PendingClaimGuard {
    lease: Arc<RunSandboxLease>,
    armed: bool,
}

impl PendingClaimGuard {
    pub(super) fn enter(lease: Arc<RunSandboxLease>) -> Self {
        Self { lease, armed: true }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingClaimGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        {
            let mut inner = self.lease.state.lock().unwrap_or_else(|p| p.into_inner());
            inner.pending_claims = inner.pending_claims.saturating_sub(1);
        }
        self.lease.notify.notify_waiters();
    }
}

pub(super) struct LeaseSlotGuard {
    _permit: Option<OwnedSemaphorePermit>,
    _in_flight: Option<InFlightStepGuard>,
    lease: Arc<RunSandboxLease>,
    evict_target: Option<(Arc<ActiveRunClaim>, ClaimCleanupTaskList)>,
    notify_on_drop: bool,
}

impl LeaseSlotGuard {
    pub(super) fn new(
        permit: Option<OwnedSemaphorePermit>,
        in_flight: InFlightStepGuard,
        lease: Arc<RunSandboxLease>,
    ) -> Self {
        Self {
            _permit: permit,
            _in_flight: Some(in_flight),
            lease,
            evict_target: None,
            notify_on_drop: true,
        }
    }

    pub(super) fn with_idle_eviction(
        mut self,
        active: Arc<ActiveRunClaim>,
        cleanup_tasks: ClaimCleanupTaskList,
    ) -> Self {
        self.evict_target = Some((active, cleanup_tasks));
        self
    }

    pub(super) fn suppress_notify(&mut self) {
        self.notify_on_drop = false;
    }
}

impl Drop for LeaseSlotGuard {
    fn drop(&mut self) {
        drop(self._permit.take());
        drop(self._in_flight.take());
        let mut evicted_idle: Option<(Arc<ActiveRunClaim>, ClaimCleanupTaskList)> = None;
        if let Some((active, cleanup_tasks)) = self.evict_target.take()
            && active.evict_when_idle.load(Ordering::Acquire)
            && active.in_flight_steps.load(Ordering::Acquire) == 0
        {
            let evicted = {
                let mut inner = self.lease.state.lock().unwrap_or_else(|p| p.into_inner());
                if active.in_flight_steps.load(Ordering::Acquire) == 0 {
                    let removed = inner
                        .active
                        .iter()
                        .position(|cur| Arc::ptr_eq(cur, &active))
                        .map(|pos| inner.active.swap_remove(pos));
                    if removed.is_some() {
                        inner.progress_epoch = inner.progress_epoch.saturating_add(1);
                    }
                    removed
                } else {
                    None
                }
            };
            if let Some(ev) = evicted {
                if let Some(ref sem) = ev.dispatch_slots {
                    sem.close();
                }
                evicted_idle = Some((ev, cleanup_tasks));
            }
        }
        if let Some((ev, cleanup_tasks)) = evicted_idle {
            self.lease.notify.notify_waiters();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let task = handle.spawn(cleanup_active_claim_arc(ev));
                register_cleanup_task(&cleanup_tasks, task);
            }
        } else if self.notify_on_drop {
            {
                let mut inner = self.lease.state.lock().unwrap_or_else(|p| p.into_inner());
                inner.progress_epoch = inner.progress_epoch.saturating_add(1);
            }
            self.lease.notify.notify_waiters();
        }
    }
}

pub(super) fn should_listen_global_permit(total: usize, max_for_run: usize) -> bool {
    total < max_for_run
}

pub(super) fn can_scale_out_run_lease(
    active_len: usize,
    pending_claims: usize,
    max_for_run: usize,
    claim_waiters: usize,
) -> bool {
    active_len.saturating_add(pending_claims) < max_for_run && claim_waiters == 0
}

pub(super) fn should_yield_surplus_claim(
    active_len: usize,
    claim_in_flight_steps: usize,
    claim_waiters: usize,
    lease_waiters_empty: bool,
) -> bool {
    claim_in_flight_steps == 1
        && claim_waiters > 0
        && (active_len > 1 || (active_len == 1 && lease_waiters_empty))
}

pub(super) struct LeaseWaiterTicketGuard {
    lease: Arc<RunSandboxLease>,
    pub(super) ticket: Option<u64>,
}

impl LeaseWaiterTicketGuard {
    pub(super) fn new(lease: Arc<RunSandboxLease>) -> Self {
        Self {
            lease,
            ticket: None,
        }
    }

    pub(super) fn ensure_enqueued(
        &mut self,
        inner: &mut RunLeaseInner,
        step_timeout_ms: u64,
        priority_rank: u8,
    ) {
        if self.ticket.is_none() {
            let t = inner.next_waiter_ticket;
            inner.next_waiter_ticket = inner.next_waiter_ticket.saturating_add(1);
            inner.waiter_queue.push_back(LeaseWaiter::with_priority(
                t,
                step_timeout_ms,
                priority_rank,
            ));
            self.ticket = Some(t);
        }
    }

    pub(super) fn clear(&mut self, inner: &mut RunLeaseInner) -> bool {
        if let Some(t) = self.ticket.take() {
            claim_waiter_ticket(&mut inner.waiter_queue, t)
        } else {
            false
        }
    }
}

impl Drop for LeaseWaiterTicketGuard {
    fn drop(&mut self) {
        if let Some(t) = self.ticket.take() {
            let removed = {
                let mut inner = self.lease.state.lock().unwrap_or_else(|p| p.into_inner());
                remove_waiter_ticket(&mut inner.waiter_queue, t)
            };
            if removed {
                self.lease.notify.notify_waiters();
            }
        }
    }
}

pub(super) struct ActiveLongStepGuard {
    lease: Arc<RunSandboxLease>,
    entry_id: Option<u64>,
}

impl ActiveLongStepGuard {
    pub(super) fn enter_locked(
        inner: &mut RunLeaseInner,
        lease: Arc<RunSandboxLease>,
        step_timeout_ms: u64,
        wait_timeout: Duration,
        deadline: Instant,
    ) -> Self {
        if !is_explicit_long_running_step(step_timeout_ms, wait_timeout) {
            return Self {
                lease,
                entry_id: None,
            };
        }
        let entry_id = inner.next_active_long_step_id;
        inner.next_active_long_step_id = inner.next_active_long_step_id.saturating_add(1);
        inner.active_long_step_deadlines.push((entry_id, deadline));
        Self {
            lease,
            entry_id: Some(entry_id),
        }
    }

    #[cfg(test)]
    pub(super) fn enter(
        lease: Arc<RunSandboxLease>,
        step_timeout_ms: u64,
        wait_timeout: Duration,
        deadline: Instant,
    ) -> Self {
        let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
        Self::enter_locked(
            &mut inner,
            Arc::clone(&lease),
            step_timeout_ms,
            wait_timeout,
            deadline,
        )
    }
}

impl Drop for ActiveLongStepGuard {
    fn drop(&mut self) {
        if let Some(id) = self.entry_id.take() {
            let mut inner = self.lease.state.lock().unwrap_or_else(|p| p.into_inner());
            inner
                .active_long_step_deadlines
                .retain(|&(existing_id, _)| existing_id != id);
        }
    }
}

pub(super) fn push_cleanup_task_pruned(
    list: &mut Vec<tokio::task::JoinHandle<()>>,
    task: tokio::task::JoinHandle<()>,
) {
    list.retain(|h| !h.is_finished());
    list.push(task);
}

pub(super) fn update_surplus_claim_drain_state(
    active_claims: &[Arc<ActiveRunClaim>],
    current: &Arc<ActiveRunClaim>,
    in_flight: usize,
    waiters: usize,
) {
    let other_non_draining = active_claims
        .iter()
        .filter(|c| !Arc::ptr_eq(c, current) && !c.draining_for_yield.load(Ordering::Acquire))
        .count();
    if should_drain_surplus_claim(other_non_draining, in_flight, waiters) {
        current.draining_for_yield.store(true, Ordering::Release);
    } else if waiters == 0 && !current.evict_when_idle.load(Ordering::Acquire) {
        current.draining_for_yield.store(false, Ordering::Release);
    }
}

pub(super) fn should_drain_surplus_claim(
    other_non_draining_claims: usize,
    claim_in_flight_steps: usize,
    claim_waiters: usize,
) -> bool {
    other_non_draining_claims > 0 && claim_in_flight_steps > 1 && claim_waiters > 0
}

pub(super) fn select_claim_with_free_slot(
    active: &[Arc<ActiveRunClaim>],
) -> Option<(Arc<ActiveRunClaim>, Option<OwnedSemaphorePermit>)> {
    let mut ranked: Vec<(usize, usize, &Arc<ActiveRunClaim>)> = active
        .iter()
        .enumerate()
        .filter(|(_, claim)| !claim.draining_for_yield.load(Ordering::Acquire))
        .map(|(idx, claim)| (claim.in_flight_steps.load(Ordering::Acquire), idx, claim))
        .collect();
    ranked.sort_by_key(|(in_flight, idx, _)| (*in_flight, *idx));
    for (_, _, claim) in ranked {
        if let Some(ref sem) = claim.dispatch_slots {
            if let Ok(permit) = Arc::clone(sem).try_acquire_owned() {
                return Some((Arc::clone(claim), Some(permit)));
            }
        } else {
            return Some((Arc::clone(claim), None));
        }
    }
    None
}

pub(super) struct ActiveRunClaim {
    pub(super) claim_name: String,
    pub(super) sandbox_name: String,
    pub(super) client: pb::worker_node_service_client::WorkerNodeServiceClient<Channel>,
    pub(super) dispatch_slots: Option<Arc<Semaphore>>,
    pub(super) in_flight_steps: Arc<AtomicUsize>,
    pub(super) draining_for_yield: AtomicBool,
    pub(super) evict_when_idle: AtomicBool,
    pub(super) in_flight_guard: std::sync::Mutex<Option<ClaimsInFlightGuard>>,
    pub(super) guard: std::sync::Mutex<Option<SandboxClaimGuard>>,
}

impl ActiveRunClaim {
    pub(super) async fn cleanup(&self) {
        if let Some(ref sem) = self.dispatch_slots {
            sem.close();
        }
        let guard = self.guard.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(guard) = guard {
            guard.cleanup().await;
        }
        let in_flight = self
            .in_flight_guard
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        drop(in_flight);
    }
}

pub(super) fn dispatch_slots_for_worker(max_slots: u32) -> Arc<Semaphore> {
    let n = usize::try_from(max_slots).unwrap_or(1).max(1);
    Arc::new(Semaphore::new(n))
}

async fn cleanup_active_claim_arc(active: Arc<ActiveRunClaim>) {
    active.cleanup().await;
}

#[derive(Default)]
pub(super) struct RunLeaseInner {
    pub(super) released: bool,
    pub(super) active: Vec<Arc<ActiveRunClaim>>,
    pub(super) pending_claims: usize,
    pub(super) progress_epoch: u64,
    pub(super) next_waiter_ticket: u64,
    pub(super) waiter_queue: VecDeque<LeaseWaiter>,
    pub(super) next_active_long_step_id: u64,
    pub(super) active_long_step_deadlines: Vec<(u64, Instant)>,
}

impl RunLeaseInner {
    pub(super) fn soonest_active_long_step_deadline(&self) -> Option<Instant> {
        self.active_long_step_deadlines
            .iter()
            .map(|&(_, dl)| dl)
            .min()
    }
}

#[derive(Default)]
pub(super) struct RunSandboxLease {
    pub(super) state: std::sync::Mutex<RunLeaseInner>,
    pub(super) notify: Notify,
}

pub(super) struct RemoteStepRpcArgs<'a> {
    pub(super) sandbox_name: &'a str,
    pub(super) workspace_root: &'a Path,
    pub(super) step: &'a StepSpec,
    pub(super) ctx: &'a StepDispatchContext,
    pub(super) files: Vec<pb::WorkspaceFileEntry>,
    pub(super) ws_token: String,
    pub(super) vm_boot_ms: u64,
    pub(super) execute_timeout: Duration,
}

pub(super) fn step_allows_run_scoped_lease(
    step: &StepSpec,
    ctx: &StepDispatchContext,
    enabled: bool,
) -> bool {
    enabled
        && ctx
            .run_id
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty())
        && step.stage != Stage::Release
        && step.isolation != IsolationTier::EphemeralVm
}

/// Claims hardware-isolated Pods (`SandboxClaim`), optionally reusing one ephemeral VM per `run_id`.
pub struct K8sSandboxPoolRunner {
    pub(super) client: reqwest::Client,
    pub(super) cfg: K8sSandboxConfig,
    pub(super) tokens: Arc<K8sTokenProvider>,
    pub(super) registry: Arc<WorkerRegistry>,
    pub(super) rpc_timeout_overhead: Duration,
    pub(super) grpc_client_tls: Option<ClientTlsConfig>,
    pub(super) owner_id: String,
    pub(super) claim_ttl_secs: u64,
    pub(super) cleanup_tasks: ClaimCleanupTaskList,
    pub(super) live_claim_names: Arc<std::sync::Mutex<HashSet<String>>>,
    pub(super) probe_retry_delay: Duration,
    pub(super) max_concurrent_claims: usize,
    pub(super) max_claims_per_run: usize,
    pub(super) claim_semaphore: Arc<Semaphore>,
    pub(super) claim_waiters: Arc<AtomicUsize>,
    pub(super) global_permit_notify: Arc<Notify>,
    pub(super) claim_queue_timeout: Duration,
    pub(super) active_wait_hard_cap: Duration,
    pub(super) unreconciled_grace_timeout: Duration,
    pub(super) claims_in_flight: Arc<AtomicU64>,
    pub(super) circuit_breaker: Arc<PoolBCircuitBreaker>,
    pub(super) metrics: RwLock<Option<Arc<crate::metrics::MetricsRegistry>>>,
    pub(super) shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    pub(super) run_scoped_leases_enabled: bool,
    pub(super) run_leases: Arc<tokio::sync::Mutex<HashMap<String, Arc<RunSandboxLease>>>>,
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

    pub(super) fn record_lease_reuse(&self) {
        if let Some(m) = self
            .metrics
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            m.record_pool_b_lease_reuse();
        }
    }

    pub(crate) async fn has_run_lease(&self, run_id: &str) -> bool {
        self.run_leases.lock().await.contains_key(run_id)
    }

    /// Temporarily evicts active cached `SandboxClaim`s for `run_id` without marking the
    /// run lease permanently released, avoiding mixed-wave poisoning when a strict step needs
    /// the sole concurrency permit.
    pub(super) async fn evict_run_lease_claim(&self, run_id: &str) {
        let lease = {
            let map = self.run_leases.lock().await;
            map.get(run_id).cloned()
        };
        if let Some(lease) = lease {
            let drained: Vec<Arc<ActiveRunClaim>> = {
                let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                let mut idle = Vec::new();
                inner.active.retain(|claim| {
                    if claim.in_flight_steps.load(Ordering::Acquire) == 0 {
                        idle.push(Arc::clone(claim));
                        false
                    } else {
                        true
                    }
                });
                idle
            };
            if !drained.is_empty() {
                lease.notify.notify_waiters();
                for active in drained {
                    cleanup_active_claim_arc(active).await;
                }
            }
        }
    }

    /// Releases and deletes any active run-scoped Pool B `SandboxClaim`s held for `run_id`.
    pub async fn release_run_lease(&self, run_id: &str) {
        let lease = {
            let mut map = self.run_leases.lock().await;
            map.remove(run_id)
        };
        if let Some(lease) = lease {
            let drained: Vec<Arc<ActiveRunClaim>> = {
                let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                inner.released = true;
                std::mem::take(&mut inner.active)
            };
            lease.notify.notify_waiters();
            for active in drained {
                cleanup_active_claim_arc(active).await;
            }
        }
    }

    /// Spawns asynchronous release of a run-scoped Pool B lease and registers it with `cleanup_tasks`.
    pub fn spawn_release_run_lease(self: &Arc<Self>, run_id: String) {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let pool_b = Arc::clone(self);
                let tasks = self.cleanup_tasks.clone();
                let join = handle.spawn(async move {
                    pool_b.release_run_lease(&run_id).await;
                });
                register_cleanup_task(&tasks, join);
            }
            Err(_) => {
                warn!(
                    run_id = %run_id,
                    "RunLeaseScopeGuard dropped outside active Tokio runtime; skipping async lease cleanup"
                );
            }
        }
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

    pub(super) fn record_claim_ready_ms(&self, ready_ms: u64) {
        if let Some(m) = self
            .metrics
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            m.record_pool_b_claim_ready_ms(ready_ms);
        }
    }

    pub(super) fn record_claim_error(&self, reason: &str) {
        if let Some(m) = self
            .metrics
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            m.record_pool_b_claim_error(reason);
        }
    }

    pub(super) fn record_compile_cache_seed(&self, outcome: &str, duration_ms: u64) {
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

    pub(super) fn effective_max_claims_per_run(&self) -> usize {
        self.max_claims_per_run
            .min(self.max_concurrent_claims)
            .max(1)
    }

    pub fn with_claim_queue_timeout(mut self, timeout: Duration) -> Self {
        self.claim_queue_timeout = timeout;
        self
    }

    #[cfg(test)]
    pub(super) fn with_active_wait_hard_cap(mut self, cap: Duration) -> Self {
        self.active_wait_hard_cap = cap;
        self
    }

    pub fn with_shutdown(mut self, shutdown_rx: tokio::sync::watch::Receiver<bool>) -> Self {
        self.shutdown_rx = Some(shutdown_rx);
        self
    }

    pub(super) async fn acquire_claim_permit(&self) -> Result<OwnedSemaphorePermit, RunnerError> {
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

    /// Releases all active run-scoped leases and awaits pending `Drop`-spawned `SandboxClaim` DELETE tasks up to `timeout`.
    pub async fn drain_claim_cleanups(&self, timeout: Duration) -> usize {
        let leased: Vec<Arc<RunSandboxLease>> = {
            let mut map = self.run_leases.lock().await;
            map.drain().map(|(_, lease)| lease).collect()
        };
        let mut cleanups = Vec::new();
        for lease in leased {
            let drained: Vec<Arc<ActiveRunClaim>> = {
                let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                inner.released = true;
                std::mem::take(&mut inner.active)
            };
            lease.notify.notify_waiters();
            cleanups.extend(drained);
        }
        let handles: Vec<tokio::task::JoinHandle<()>> = {
            let mut list = self.cleanup_tasks.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *list)
        };
        let count = cleanups.len() + handles.len();
        if count == 0 {
            return 0;
        }
        let _ = tokio::time::timeout(timeout, async {
            let delete_futs = cleanups.into_iter().map(cleanup_active_claim_arc);
            let join_futs = handles.into_iter().map(|h| async move {
                let _ = h.await;
            });
            let _ = tokio::join!(
                futures::future::join_all(delete_futs),
                futures::future::join_all(join_futs)
            );
        })
        .await;
        count
    }

    /// Lists managed `SandboxClaim`s for this warm pool across all K8s continuation pages and
    /// deletes any whose TTL has expired.
    pub async fn reap_orphaned_claims(&self, now_unix_secs: u64) -> Result<usize, RunnerError> {
        self.reap_orphaned_claims_inner(now_unix_secs, false).await
    }

    /// Reaps expired orphaned claims as well as any claim owned by a previous control-plane
    /// `owner_id` (even before TTL expiry), sparing claims tracked in `run_leases` or
    /// `live_claim_names`.
    pub async fn reap_orphaned_claims_on_startup(
        &self,
        now_unix_secs: u64,
    ) -> Result<usize, RunnerError> {
        self.reap_orphaned_claims_inner(now_unix_secs, true).await
    }

    async fn reap_orphaned_claims_inner(
        &self,
        now_unix_secs: u64,
        reap_stale_owners: bool,
    ) -> Result<usize, RunnerError> {
        let collection_url = self.claim_collection_url();
        let active_claim_names: std::collections::HashSet<String> = {
            let mut names: std::collections::HashSet<String> = self
                .live_claim_names
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .cloned()
                .collect();
            let leases: Vec<Arc<RunSandboxLease>> =
                self.run_leases.lock().await.values().cloned().collect();
            for lease in leases {
                let inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                for claim in &inner.active {
                    names.insert(claim.claim_name.clone());
                }
            }
            names
        };
        let selector = format!(
            "{K8S_MANAGED_BY_LABEL_KEY}={K8S_MANAGED_BY_LABEL_VAL},{K8S_POOL_LABEL_KEY}={}",
            self.cfg.warm_pool
        );
        let mut continue_token: Option<String> = None;
        let mut reaped = 0usize;

        for _page in 0..MAX_REAP_PAGES {
            let mut query: Vec<(&str, &str)> =
                vec![("labelSelector", selector.as_str()), ("limit", "100")];
            if let Some(ref tok) = continue_token {
                query.push(("continue", tok.as_str()));
            }
            let resp = send_k8s_auth_request(&self.tokens, "reap-list", |tok| {
                self.client
                    .get(&collection_url)
                    .query(&query)
                    .bearer_auth(tok)
            })
            .await
            .map_err(|e| {
                RunnerError::Remote(format!(
                    "list SandboxClaims for reap: {}",
                    self.tokens.redact(&e.to_string())
                ))
            })?;
            let status = resp.status();
            if !status.is_success() {
                let body = self.tokens.redact(
                    &crate::http_util::read_capped_text(
                        resp,
                        crate::http_util::MAX_ERROR_BODY_BYTES,
                    )
                    .await
                    .unwrap_or_default(),
                );
                return Err(RunnerError::Remote(format!(
                    "list SandboxClaims failed ({status}): {body}"
                )));
            }
            let doc: Value =
                crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                    .await
                    .map_err(|e| {
                        RunnerError::Remote(format!(
                            "decode SandboxClaim list JSON: {}",
                            self.tokens.redact(&e.to_string())
                        ))
                    })?;
            if let Some(items) = doc.get("items").and_then(Value::as_array) {
                for item in items {
                    let Some(name) = item.pointer("/metadata/name").and_then(Value::as_str) else {
                        continue;
                    };
                    if validate_k8s_dns_label(name, "metadata.name").is_err() {
                        continue;
                    }
                    let created_secs = item
                        .pointer(&format!(
                            "/metadata/annotations/{}",
                            K8S_CREATED_AT_ANNOTATION_KEY.replace('/', "~1")
                        ))
                        .and_then(Value::as_str)
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    let ttl_secs = item
                        .pointer(&format!(
                            "/metadata/annotations/{}",
                            K8S_TTL_SECS_ANNOTATION_KEY.replace('/', "~1")
                        ))
                        .and_then(Value::as_str)
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(self.claim_ttl_secs);
                    let stale_owner = reap_stale_owners
                        && item
                            .pointer(&format!(
                                "/metadata/labels/{}",
                                K8S_OWNER_LABEL_KEY.replace('/', "~1")
                            ))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .is_some_and(|owner| !owner.is_empty() && owner != self.owner_id);
                    let expired = created_secs
                        .is_some_and(|created| created.saturating_add(ttl_secs) <= now_unix_secs);
                    if (expired || stale_owner)
                        && !active_claim_names.contains(name)
                        && delete_claim_request(
                            &self.client,
                            &self.claim_item_url(name),
                            &self.tokens,
                            name,
                        )
                        .await
                        .is_ok()
                    {
                        reaped = reaped.saturating_add(1);
                    }
                }
            }
            let next_continue = doc
                .pointer("/metadata/continue")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            match next_continue {
                Some(tok) => continue_token = Some(tok),
                None => break,
            }
        }
        Ok(reaped)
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

    pub(super) fn claim_collection_url(&self) -> String {
        format!(
            "{}/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/{}/sandboxclaims",
            self.cfg.api_url.trim_end_matches('/'),
            self.cfg.namespace
        )
    }

    pub(super) fn claim_item_url(&self, name: &str) -> String {
        format!("{}/{name}", self.claim_collection_url())
    }

    pub(super) fn pod_item_url(&self, pod_name: &str) -> String {
        format!(
            "{}/api/v1/namespaces/{}/pods/{pod_name}",
            self.cfg.api_url.trim_end_matches('/'),
            self.cfg.namespace
        )
    }

    pub(super) async fn create_claim_guarded(
        &self,
        claim_name: &str,
        guard: &mut SandboxClaimGuard,
    ) -> Result<(), RunnerError> {
        let now_secs = unix_now_ms() / 1000;
        let body = json!({
            "apiVersion": "extensions.agents.x-k8s.io/v1beta1",
            "kind": "SandboxClaim",
            "metadata": {
                "name": claim_name,
                "namespace": self.cfg.namespace,
                "labels": {
                    K8S_MANAGED_BY_LABEL_KEY: K8S_MANAGED_BY_LABEL_VAL,
                    K8S_OWNER_LABEL_KEY: self.owner_id,
                    K8S_POOL_LABEL_KEY: self.cfg.warm_pool,
                },
                "annotations": {
                    K8S_CREATED_AT_ANNOTATION_KEY: now_secs.to_string(),
                    K8S_TTL_SECS_ANNOTATION_KEY: self.claim_ttl_secs.to_string(),
                },
            },
            "spec": {
                "warmPoolRef": {
                    "name": self.cfg.warm_pool,
                }
            }
        });
        let url = self.claim_collection_url();
        let resp = match send_k8s_auth_request(&self.tokens, claim_name, |tok| {
            self.client.post(&url).bearer_auth(tok).json(&body)
        })
        .await
        {
            Ok(r) => r,
            Err(e) => {
                if e.is_connect() {
                    guard.disarm();
                }
                return Err(RunnerError::Remote(format!(
                    "create SandboxClaim {claim_name}: {}",
                    self.tokens.redact(&e.to_string())
                )));
            }
        };
        if !resp.status().is_success() {
            let status = resp.status();
            if matches!(
                status,
                reqwest::StatusCode::BAD_REQUEST
                    | reqwest::StatusCode::UNAUTHORIZED
                    | reqwest::StatusCode::FORBIDDEN
                    | reqwest::StatusCode::NOT_FOUND
                    | reqwest::StatusCode::UNPROCESSABLE_ENTITY
            ) {
                guard.disarm();
            }
            let text = self.tokens.redact(
                &crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
                    .await
                    .unwrap_or_default(),
            );
            return Err(RunnerError::Remote(format!(
                "create SandboxClaim {claim_name} failed ({status}): {text}"
            )));
        }
        Ok(())
    }

    pub(super) async fn wait_for_claim_pod_ip(
        &self,
        claim_name: &str,
    ) -> Result<(String, String), RunnerError> {
        let mut shutdown_rx = self.shutdown_rx.clone();
        let started_at = Instant::now();
        let deadline = started_at + self.cfg.claim_timeout;
        let unreconciled_deadline = (!self.unreconciled_grace_timeout.is_zero())
            .then_some(started_at + self.unreconciled_grace_timeout);
        let mut ever_reconciled = false;
        let mut backoff = CLAIM_POLL_INITIAL_BACKOFF;
        loop {
            if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(RunnerError::Remote(format!(
                    "server shutting down while polling SandboxClaim {claim_name}"
                )));
            }
            let url = self.claim_item_url(claim_name);
            let resp = match send_k8s_auth_request(&self.tokens, claim_name, |tok| {
                self.client.get(&url).bearer_auth(tok)
            })
            .await
            {
                Ok(r) => r,
                Err(e) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(RunnerError::Remote(format!(
                            "poll SandboxClaim {claim_name}: {}",
                            self.tokens.redact(&e.to_string())
                        )));
                    }
                    warn!(
                        claim = %claim_name,
                        error = %self.tokens.redact(&e.to_string()),
                        "transient transport error polling SandboxClaim; retrying with backoff"
                    );
                    let sleep_for =
                        crate::http_util::jittered_backoff(backoff, CLAIM_POLL_MAX_BACKOFF)
                            .min(deadline.saturating_duration_since(now));
                    tokio::select! {
                        biased;
                        () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => {
                            return Err(RunnerError::Remote(format!(
                                "server shutting down while polling SandboxClaim {claim_name}"
                            )));
                        }
                        () = tokio::time::sleep(sleep_for) => {}
                    }
                    backoff = backoff.saturating_mul(2).min(CLAIM_POLL_MAX_BACKOFF);
                    continue;
                }
            };
            let status = resp.status();
            let retry_after = parse_retry_after(resp.headers());
            if status.is_success() {
                let doc: Value = crate::http_util::read_capped_json(
                    resp,
                    crate::http_util::MAX_API_RESPONSE_BYTES,
                )
                .await
                .map_err(|e| {
                    RunnerError::Remote(format!(
                        "decode SandboxClaim JSON: {}",
                        self.tokens.redact(&e.to_string())
                    ))
                })?;
                if !ever_reconciled && is_claim_status_reconciled(&doc) {
                    ever_reconciled = true;
                }
                let is_ready = doc
                    .pointer("/status/conditions")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter().any(|c| {
                            c.get("type").and_then(|v| v.as_str()) == Some("Ready")
                                && c.get("status").and_then(|v| v.as_str()) == Some("True")
                        })
                    })
                    .unwrap_or(false);

                if is_ready {
                    let sb_name = doc
                        .pointer("/status/sandbox/name")
                        .and_then(|v| v.as_str())
                        .unwrap_or(claim_name)
                        .to_string();
                    validate_k8s_dns_label(&sb_name, "sandbox.name")
                        .map_err(|e| RunnerError::Remote(self.tokens.redact(&e.to_string())))?;
                    if let Some(ip) = doc
                        .pointer("/status/sandbox/podIPs")
                        .and_then(|v| v.as_array())
                        .and_then(|ips| ips.first())
                        .and_then(|v| {
                            v.as_str()
                                .or_else(|| v.get("ip").and_then(|ip| ip.as_str()))
                        })
                        && !ip.is_empty()
                    {
                        let parsed_ip = validate_pod_ip(ip)
                            .map_err(|e| RunnerError::Remote(self.tokens.redact(&e.to_string())))?;
                        return Ok((sb_name, parsed_ip.to_string()));
                    }
                    if let Some(ip) = self.fetch_pod_ip(&sb_name).await? {
                        let parsed_ip = validate_pod_ip(&ip)
                            .map_err(|e| RunnerError::Remote(self.tokens.redact(&e.to_string())))?;
                        return Ok((sb_name, parsed_ip.to_string()));
                    }
                } else {
                    if let Some(detail) = detect_terminal_claim_failure(&doc) {
                        return Err(RunnerError::Remote(format!(
                            "SandboxClaim {claim_name} failed scheduling: {}",
                            self.tokens.redact(&detail)
                        )));
                    }
                    if let Some(sb_name) = doc
                        .pointer("/status/sandbox/name")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        && validate_k8s_dns_label(sb_name, "sandbox.name").is_ok()
                        && let Some(detail) = self.fetch_pod_terminal_failure(sb_name).await
                    {
                        return Err(RunnerError::Remote(format!(
                            "SandboxClaim {claim_name} pod '{sb_name}' failed scheduling: {}",
                            self.tokens.redact(&detail)
                        )));
                    }
                }
            } else if is_non_retryable_k8s_poll_status(status) {
                let text = self.tokens.redact(
                    &crate::http_util::read_capped_text(
                        resp,
                        crate::http_util::MAX_ERROR_BODY_BYTES,
                    )
                    .await
                    .unwrap_or_default(),
                );
                return Err(RunnerError::Remote(format!(
                    "poll SandboxClaim {claim_name} failed ({status}): {text}"
                )));
            } else {
                warn!(
                    claim = %claim_name,
                    %status,
                    "transient error polling SandboxClaim; retrying with backoff"
                );
            }

            let now = Instant::now();
            if !ever_reconciled
                && let Some(grace_deadline) = unreconciled_deadline
                && now >= grace_deadline
            {
                return Err(RunnerError::Remote(format!(
                    "Pool B SandboxClaim {claim_name} remained unreconciled (empty status) after {}ms — agent-sandbox-controller may be unavailable",
                    self.unreconciled_grace_timeout.as_millis()
                )));
            }
            if now >= deadline {
                return Err(RunnerError::Remote(format!(
                    "SandboxClaim {claim_name} did not become Ready with podIP within {}ms",
                    self.cfg.claim_timeout.as_millis()
                )));
            }
            let effective_deadline =
                if !ever_reconciled && let Some(grace_deadline) = unreconciled_deadline {
                    deadline.min(grace_deadline)
                } else {
                    deadline
                };
            let sleep_for = retry_after
                .unwrap_or_else(|| {
                    crate::http_util::jittered_backoff(backoff, CLAIM_POLL_MAX_BACKOFF)
                })
                .min(effective_deadline.saturating_duration_since(now));
            tokio::select! {
                biased;
                () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => {
                    return Err(RunnerError::Remote(format!(
                        "server shutting down while polling SandboxClaim {claim_name}"
                    )));
                }
                () = tokio::time::sleep(sleep_for) => {}
            }
            backoff = backoff.saturating_mul(2).min(CLAIM_POLL_MAX_BACKOFF);
        }
    }

    pub(super) async fn fetch_pod_ip(&self, pod_name: &str) -> Result<Option<String>, RunnerError> {
        let url = self.pod_item_url(pod_name);
        let resp = match send_k8s_auth_request(&self.tokens, pod_name, |tok| {
            self.client.get(&url).bearer_auth(tok)
        })
        .await
        {
            Ok(r) => r,
            Err(e) => {
                warn!(
                    pod = %pod_name,
                    error = %self.tokens.redact(&e.to_string()),
                    "transient transport error fetching pod IP; retrying"
                );
                return Ok(None);
            }
        };
        let status = resp.status();
        if !status.is_success() {
            if status != reqwest::StatusCode::NOT_FOUND && is_non_retryable_k8s_poll_status(status)
            {
                let text = self.tokens.redact(
                    &crate::http_util::read_capped_text(
                        resp,
                        crate::http_util::MAX_ERROR_BODY_BYTES,
                    )
                    .await
                    .unwrap_or_default(),
                );
                return Err(RunnerError::Remote(format!(
                    "get pod {pod_name} failed ({status}): {text}"
                )));
            }
            return Ok(None);
        }
        let doc: Value =
            crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                .await
                .map_err(|e| {
                    RunnerError::Remote(format!(
                        "decode pod JSON: {}",
                        self.tokens.redact(&e.to_string())
                    ))
                })?;
        match doc
            .pointer("/status/podIP")
            .and_then(|v| v.as_str())
            .filter(|ip| !ip.is_empty())
        {
            Some(ip) => {
                let parsed = validate_pod_ip(ip)
                    .map_err(|e| RunnerError::Remote(self.tokens.redact(&e.to_string())))?;
                Ok(Some(parsed.to_string()))
            }
            None => Ok(None),
        }
    }

    pub(super) async fn fetch_pod_terminal_failure(&self, pod_name: &str) -> Option<String> {
        let url = self.pod_item_url(pod_name);
        let resp = send_k8s_auth_request(&self.tokens, pod_name, |tok| {
            self.client.get(&url).bearer_auth(tok)
        })
        .await
        .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let doc: Value =
            crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                .await
                .ok()?;
        detect_terminal_claim_failure(&doc)
    }

    pub(super) async fn inspect_pod_oom_killed(&self, pod_name: &str) -> Option<PodOomDiagnostic> {
        validate_k8s_dns_label(pod_name, "sandbox.name").ok()?;
        let url = self.pod_item_url(pod_name);
        for attempt in 0..2 {
            let resp = send_k8s_auth_request(&self.tokens, pod_name, |tok| {
                self.client.get(&url).bearer_auth(tok)
            })
            .await
            .ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let doc: Value =
                crate::http_util::read_capped_json(resp, crate::http_util::MAX_API_RESPONSE_BYTES)
                    .await
                    .ok()?;
            if let Some(oom) = detect_pod_oom_killed(&doc) {
                return Some(oom);
            }
            if attempt == 0
                && doc.pointer("/status/phase").and_then(|v| v.as_str()) == Some("Running")
            {
                tokio::time::sleep(POD_OOM_RECHECK_DELAY).await;
                continue;
            }
            return None;
        }
        None
    }

    #[cfg(test)]
    pub(super) async fn delete_claim_checked(&self, claim_name: &str) -> Result<(), RunnerError> {
        delete_claim_request(
            &self.client,
            &self.claim_item_url(claim_name),
            &self.tokens,
            claim_name,
        )
        .await
    }

    pub(super) async fn connect_ephemeral_worker(
        &self,
        pod_ip: &str,
    ) -> Result<pb::worker_node_service_client::WorkerNodeServiceClient<Channel>, RunnerError> {
        let parsed_ip = validate_pod_ip(pod_ip).map_err(|e| RunnerError::Remote(e.to_string()))?;
        let endpoint = format_grpc_endpoint(
            &parsed_ip.to_string(),
            self.cfg.worker_port,
            self.grpc_client_tls.is_some(),
        );
        let mut shutdown_rx = self.shutdown_rx.clone();
        let deadline = Instant::now() + self.cfg.claim_timeout;
        let mut backoff = Duration::from_millis(25);
        let mut last_err;
        loop {
            if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(RunnerError::Remote(format!(
                    "server shutting down while connecting ephemeral Kata pod worker {endpoint}"
                )));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let connect_timeout =
                Duration::from_secs(3).min(remaining.max(Duration::from_millis(100)));
            match configure_grpc_endpoint_with_tls(
                &endpoint,
                MAX_EXECUTE_RPC_TIMEOUT,
                self.grpc_client_tls.as_ref(),
            )
            .map_err(|e| RunnerError::Remote(format!("invalid endpoint {endpoint}: {e}")))?
            .connect_timeout(connect_timeout)
            .connect()
            .await
            {
                Ok(ch) => {
                    return Ok(
                        pb::worker_node_service_client::WorkerNodeServiceClient::new(ch)
                            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
                    );
                }
                Err(e) => {
                    last_err = e.to_string();
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let sleep_for =
                        crate::http_util::jittered_backoff(backoff, Duration::from_secs(1))
                            .min(deadline.saturating_duration_since(now));
                    tokio::select! {
                        biased;
                        () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => {
                            return Err(RunnerError::Remote(format!(
                                "server shutting down while connecting ephemeral Kata pod worker {endpoint}"
                            )));
                        }
                        () = tokio::time::sleep(sleep_for) => {}
                    }
                    backoff = backoff.saturating_mul(2).min(Duration::from_secs(1));
                }
            }
        }
        Err(RunnerError::Remote(format!(
            "connect ephemeral Kata pod worker {endpoint}: {last_err}"
        )))
    }

    pub(super) async fn probe_worker_ping(
        &self,
        client: &pb::worker_node_service_client::WorkerNodeServiceClient<Channel>,
    ) -> Option<u32> {
        let mut client = client.clone();
        let mut ping_req = with_bearer_auth(
            pb::WorkerPingRequest {},
            self.cfg.worker_auth_token.as_deref(),
        )
        .ok()?;
        ping_req.set_timeout(PING_RPC_TIMEOUT.min(LEASE_PROBE_CONNECT_TIMEOUT));
        let inner = client.ping(ping_req).await.ok()?.into_inner();
        inner.ready.then_some(inner.max_slots)
    }

    pub(super) async fn probe_existing_claim_ping(&self, candidate: &ActiveRunClaim) -> bool {
        if self.probe_worker_ping(&candidate.client).await.is_some() {
            return true;
        }
        if candidate.in_flight_steps.load(Ordering::Acquire) > 1 {
            tokio::time::sleep(self.probe_retry_delay).await;
            return self.probe_worker_ping(&candidate.client).await.is_some();
        }
        false
    }

    #[cfg(test)]
    pub(super) async fn acquire_new_active_claim(
        &self,
        probe_slots: bool,
    ) -> Result<(ActiveRunClaim, u64), RunnerError> {
        self.acquire_new_active_claim_with_permit(probe_slots, None)
            .await
    }

    fn circuit_open_err(&self, failures: u32, remaining: Duration) -> RunnerError {
        self.record_claim_error("circuit_open");
        RunnerError::Remote(format!(
            "Pool B availability circuit breaker open after {failures} consecutive failures (retry in {}ms) — agent-sandbox-controller or SandboxWarmPool unavailable",
            remaining.as_millis()
        ))
    }

    pub(super) async fn acquire_new_active_claim_with_permit(
        &self,
        probe_slots: bool,
        pre_acquired_permit: Option<OwnedSemaphorePermit>,
    ) -> Result<(ActiveRunClaim, u64), RunnerError> {
        let claim_permit = match pre_acquired_permit {
            Some(permit) => permit,
            None => {
                if let Err((failures, remaining)) = self.circuit_breaker.check_open(Instant::now())
                {
                    return Err(self.circuit_open_err(failures, remaining));
                }
                self.acquire_claim_permit().await?
            }
        };
        let _probe_guard = match self
            .circuit_breaker
            .try_acquire_circuit_slot(Instant::now())
        {
            Ok(g) => g,
            Err((failures, remaining)) => {
                drop(claim_permit);
                self.global_permit_notify.notify_waiters();
                return Err(self.circuit_open_err(failures, remaining));
            }
        };
        let claim_name = format!(
            "sumex-claim-{}",
            Ulid::generate().to_string().to_lowercase()
        );
        let t_boot = Instant::now();
        let in_flight_guard = ClaimsInFlightGuard::enter(self.claims_in_flight.clone());
        let mut claim_guard = SandboxClaimGuard::new(
            self.client.clone(),
            self.claim_item_url(&claim_name),
            self.tokens.clone(),
            claim_name.clone(),
        )
        .with_cleanup_tasks(self.cleanup_tasks.clone())
        .with_live_claims(Arc::clone(&self.live_claim_names))
        .with_permit(claim_permit)
        .with_permit_notify(Arc::clone(&self.global_permit_notify));
        let record_cb_failure = |this: &Self| {
            if !this.shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                this.circuit_breaker.record_failure(Instant::now());
            }
        };
        if let Err(err) = self
            .create_claim_guarded(&claim_name, &mut claim_guard)
            .await
        {
            record_cb_failure(self);
            self.record_claim_error("api_error");
            if claim_guard.armed {
                claim_guard.cleanup().await;
            }
            return Err(err);
        }
        let (sandbox_name, pod_ip) = match self.wait_for_claim_pod_ip(&claim_name).await {
            Ok(pair) => pair,
            Err(err) => {
                record_cb_failure(self);
                let msg = err.to_string();
                let reason = if msg.contains("unreconciled") {
                    "unreconciled"
                } else if msg.contains("failed scheduling") {
                    "unschedulable"
                } else if msg.contains("did not become Ready") {
                    "timeout"
                } else {
                    "api_error"
                };
                self.record_claim_error(reason);
                claim_guard.cleanup().await;
                return Err(err);
            }
        };
        let client = match self.connect_ephemeral_worker(&pod_ip).await {
            Ok(c) => c,
            Err(err) => {
                record_cb_failure(self);
                self.record_claim_error("api_error");
                claim_guard.cleanup().await;
                return Err(err);
            }
        };
        let dispatch_slots = if probe_slots {
            match self.probe_worker_ping(&client).await {
                Some(max_slots) => {
                    self.circuit_breaker.record_success();
                    Some(dispatch_slots_for_worker(max_slots))
                }
                None => {
                    record_cb_failure(self);
                    self.record_claim_error("unready");
                    claim_guard.cleanup().await;
                    return Err(RunnerError::Remote(format!(
                        "ephemeral Kata pod worker {sandbox_name} failed readiness ping"
                    )));
                }
            }
        } else {
            self.circuit_breaker.record_success();
            Some(dispatch_slots_for_worker(1))
        };
        let vm_boot_ms = t_boot.elapsed().as_millis() as u64;
        self.record_claim_ready_ms(vm_boot_ms);
        Ok((
            ActiveRunClaim {
                claim_name,
                sandbox_name,
                client,
                dispatch_slots,
                in_flight_steps: Arc::new(AtomicUsize::new(0)),
                draining_for_yield: AtomicBool::new(false),
                evict_when_idle: AtomicBool::new(false),
                in_flight_guard: std::sync::Mutex::new(Some(in_flight_guard)),
                guard: std::sync::Mutex::new(Some(claim_guard)),
            },
            vm_boot_ms,
        ))
    }

    pub(super) async fn execute_rpc_on_client(
        &self,
        mut client: pb::worker_node_service_client::WorkerNodeServiceClient<Channel>,
        args: RemoteStepRpcArgs<'_>,
    ) -> Result<StepExecutionOutput, ExecuteRpcError> {
        let RemoteStepRpcArgs {
            sandbox_name,
            workspace_root,
            step,
            ctx,
            files,
            ws_token,
            vm_boot_ms,
            execute_timeout,
        } = args;
        let step_json = serde_json::to_string(step).map_err(|e| ExecuteRpcError {
            err: RunnerError::Remote(format!("serialize StepSpec: {e}")),
            fatal_pod_loss: false,
        })?;
        let (unified_diff, has_unified_diff) =
            encode_step_diff_for_rpc(step, ctx).map_err(|err| ExecuteRpcError {
                err,
                fatal_pod_loss: false,
            })?;
        let (mutant_cache_seed, has_mutant_cache) = encode_mutant_cache_seed_for_rpc(step, ctx)
            .map_err(|err| ExecuteRpcError {
                err,
                fatal_pod_loss: false,
            })?;
        let req_run_id = ctx
            .run_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| ws_token.clone());
        let mut rpc_req = with_bearer_auth(
            pb::ExecuteRemoteStepRequest {
                run_id: req_run_id,
                workspace_token: ws_token,
                control_plane_endpoint: self.cfg.control_plane_advertise_url.clone(),
                files,
                step_spec_json: step_json,
                unified_diff,
                has_unified_diff,
                repo_id: ctx.repo_id.clone(),
                risk_level: ctx.risk_level.clone(),
                // Pool B sandboxes are strictly untrusted/ephemeral: never write shared caches or seeds.
                allow_compiler_cache_write: false,
                hydrate_cargo_target_seed: false,
                mutant_cache_seed,
                has_mutant_cache,
            },
            self.cfg.worker_auth_token.as_deref(),
        )
        .map_err(|e| ExecuteRpcError {
            err: RunnerError::Remote(e.to_string()),
            fatal_pod_loss: false,
        })?;
        rpc_req.set_timeout(execute_timeout);
        let resp = match client.execute_remote_step(rpc_req).await {
            Ok(r) => r.into_inner(),
            Err(e) => {
                let fatal = is_fatal_pod_loss_status(&e);
                let should_probe_oom = fatal || e.code() == tonic::Code::Unknown;
                if should_probe_oom
                    && let Ok(Some(oom)) = tokio::time::timeout(
                        POD_OOM_INSPECT_TIMEOUT,
                        self.inspect_pod_oom_killed(sandbox_name),
                    )
                    .await
                {
                    let exit_part = oom
                        .exit_code
                        .map(|c| format!(", exit_code={c}"))
                        .unwrap_or_default();
                    let limit_part = oom
                        .memory_limit
                        .as_deref()
                        .map(|m| format!(", limits.memory={m}"))
                        .unwrap_or_default();
                    let last_state_part = if oom.from_last_state {
                        ", observed in lastState.terminated"
                    } else {
                        ""
                    };
                    let orig = e.message().trim();
                    return Err(ExecuteRpcError {
                        err: RunnerError::Remote(format!(
                            "pool_b worker '{sandbox_name}': Pool B Kata worker OOMKilled while running step '{}' (container '{}'{}{}{}; raise kataPool.resources.limits.memory and ensure RuntimeClass.overhead.podFixed.memory >= 512Mi-1Gi under sandbox_cgroup_only=true; original transport error: {orig})",
                            step.id, oom.container, exit_part, limit_part, last_state_part
                        )),
                        fatal_pod_loss: true,
                    });
                }
                return Err(ExecuteRpcError {
                    fatal_pod_loss: fatal,
                    err: format_remote_step_rpc_error(
                        "pool_b",
                        sandbox_name,
                        &step.id,
                        step.resources.timeout_ms,
                        execute_timeout,
                        &e,
                    ),
                });
            }
        };

        write_back_outputs(
            workspace_root,
            step,
            resp.exit_code,
            &resp.output_files,
            &resp.output_blobs,
        )
        .map_err(|err| ExecuteRpcError {
            err,
            fatal_pod_loss: false,
        })?;

        let worker_label = if resp.worker_id.is_empty() {
            sandbox_name.to_string()
        } else {
            resp.worker_id
        };

        let compile_cache_seed_outcome = (!resp.compile_cache_seed_outcome.is_empty())
            .then_some(resp.compile_cache_seed_outcome);
        if let Some(ref outcome) = compile_cache_seed_outcome {
            self.record_compile_cache_seed(outcome, resp.compile_cache_seed_ms);
        }
        let seed_hydration_outcome =
            (!resp.seed_hydration_outcome.is_empty()).then_some(resp.seed_hydration_outcome);

        Ok(StepExecutionOutput {
            exit_code: resp.exit_code,
            stdout: resp.stdout,
            stderr: resp.stderr,
            duration_ms: resp.duration_ms,
            vm_boot_ms,
            runner_backend: self.backend_name().to_string(),
            worker_id: Some(worker_label),
            l1_cache_hits: resp.l1_cache_hits,
            blobs_fetched: resp.blobs_fetched,
            compile_cache_seed_outcome,
            compile_cache_seed_ms: resp.compile_cache_seed_ms,
            compiler_cache_hits: resp.compiler_cache_hits,
            compiler_cache_misses: resp.compiler_cache_misses,
            seed_hydration_outcome,
            seed_hydration_ms: resp.seed_hydration_ms,
            // Pool B sandboxes are strictly untrusted: never accept mutant cache writes.
            mutant_cache_updates: Vec::new(),
        })
    }

    pub(super) async fn execute_with_run_lease(
        &self,
        run_id: &str,
        workspace_root: &Path,
        step: &StepSpec,
        ctx: &StepDispatchContext,
        files: Vec<pb::WorkspaceFileEntry>,
        ws_token: String,
    ) -> Result<StepExecutionOutput, RunnerError> {
        enum AcquireAction {
            ProbeExisting {
                candidate: Arc<ActiveRunClaim>,
                slot_guard: LeaseSlotGuard,
                active_long_guard: ActiveLongStepGuard,
            },
            BootNew {
                pre_acquired_permit: Option<OwnedSemaphorePermit>,
                pending_guard: PendingClaimGuard,
            },
            Wait {
                listen_global: bool,
                soonest_active: Option<Instant>,
            },
        }

        let lease = {
            let mut map = self.run_leases.lock().await;
            map.entry(run_id.to_string())
                .or_insert_with(|| Arc::new(RunSandboxLease::default()))
                .clone()
        };
        let execute_timeout =
            compute_execute_rpc_timeout(step.resources.timeout_ms, self.rpc_timeout_overhead);
        let wait_timeout = if self.claim_queue_timeout.is_zero() {
            self.cfg.claim_timeout.max(Duration::from_secs(30))
        } else {
            self.claim_queue_timeout
        };
        let wait_start = Instant::now();
        let mut deadlines = PoolBWaitDeadlines::new(wait_start, wait_timeout);
        let mut observed_progress_epoch = lease
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .progress_epoch;
        let mut waiter_ticket = LeaseWaiterTicketGuard::new(Arc::clone(&lease));

        let mut held_concurrency_permit: Option<sumex_runner::ConcurrencyPermitGuard> = None;
        let mut gate_wait_elapsed = Duration::ZERO;
        let (active, vm_boot_ms, mut slot_guard, _active_long_guard) = loop {
            let lease_notified = lease.notify.notified();
            tokio::pin!(lease_notified);
            lease_notified.as_mut().enable();
            let global_notified = self.global_permit_notify.notified();
            tokio::pin!(global_notified);
            global_notified.as_mut().enable();

            let (action, wake_waiters) = {
                let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                if inner.released {
                    return Err(RunnerError::Remote(format!(
                        "Pool B run-scoped lease for run '{run_id}' was already released"
                    )));
                }
                if !inner.waiter_queue.is_empty() {
                    waiter_ticket.ensure_enqueued(
                        &mut inner,
                        step.resources.timeout_ms,
                        step.priority.rank(),
                    );
                }
                let turn_ok = select_next_waiter_ticket(&inner.waiter_queue)
                    .is_none_or(|next| waiter_ticket.ticket == Some(next));
                if turn_ok
                    && let Some((candidate, permit)) = select_claim_with_free_slot(&inner.active)
                {
                    let has_more = waiter_ticket.clear(&mut inner);
                    let step_guard =
                        InFlightStepGuard::enter(Arc::clone(&candidate.in_flight_steps));
                    let active_long_guard = ActiveLongStepGuard::enter_locked(
                        &mut inner,
                        Arc::clone(&lease),
                        step.resources.timeout_ms,
                        wait_timeout,
                        Instant::now() + execute_timeout,
                    );
                    (
                        AcquireAction::ProbeExisting {
                            candidate: Arc::clone(&candidate),
                            slot_guard: LeaseSlotGuard::new(permit, step_guard, Arc::clone(&lease))
                                .with_idle_eviction(candidate, Arc::clone(&self.cleanup_tasks)),
                            active_long_guard,
                        },
                        has_more,
                    )
                } else {
                    let max_for_run = self.effective_max_claims_per_run();
                    let active_len = inner.active.len();
                    let pending = inner.pending_claims;
                    let total = active_len.saturating_add(pending);
                    let waiters = self.claim_waiters.load(Ordering::Acquire);
                    if turn_ok && total == 0 {
                        let has_more = waiter_ticket.clear(&mut inner);
                        inner.pending_claims = inner.pending_claims.saturating_add(1);
                        (
                            AcquireAction::BootNew {
                                pre_acquired_permit: None,
                                pending_guard: PendingClaimGuard::enter(Arc::clone(&lease)),
                            },
                            has_more,
                        )
                    } else if turn_ok
                        && can_scale_out_run_lease(active_len, pending, max_for_run, waiters)
                    {
                        if self.shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                            return Err(RunnerError::Remote(format!(
                                "server shutting down while waiting for Pool B slot for run '{run_id}'"
                            )));
                        }
                        match Arc::clone(&self.claim_semaphore).try_acquire_owned() {
                            Ok(pre_permit) => {
                                let has_more = waiter_ticket.clear(&mut inner);
                                inner.pending_claims = inner.pending_claims.saturating_add(1);
                                (
                                    AcquireAction::BootNew {
                                        pre_acquired_permit: Some(pre_permit),
                                        pending_guard: PendingClaimGuard::enter(Arc::clone(&lease)),
                                    },
                                    has_more,
                                )
                            }
                            Err(_) => {
                                waiter_ticket.ensure_enqueued(
                                    &mut inner,
                                    step.resources.timeout_ms,
                                    step.priority.rank(),
                                );
                                (
                                    AcquireAction::Wait {
                                        listen_global: true,
                                        soonest_active: inner.soonest_active_long_step_deadline(),
                                    },
                                    false,
                                )
                            }
                        }
                    } else {
                        waiter_ticket.ensure_enqueued(
                            &mut inner,
                            step.resources.timeout_ms,
                            step.priority.rank(),
                        );
                        (
                            AcquireAction::Wait {
                                listen_global: should_listen_global_permit(total, max_for_run),
                                soonest_active: inner.soonest_active_long_step_deadline(),
                            },
                            false,
                        )
                    }
                }
            };
            if wake_waiters {
                lease.notify.notify_waiters();
            }

            match action {
                AcquireAction::ProbeExisting {
                    candidate,
                    mut slot_guard,
                    active_long_guard,
                } => {
                    if self.probe_existing_claim_ping(&candidate).await {
                        if let Some(ref gate) = ctx.concurrency_gate
                            && held_concurrency_permit.is_none()
                        {
                            match gate.try_acquire()? {
                                Some(p) => held_concurrency_permit = Some(p),
                                None => {
                                    drop(active_long_guard);
                                    drop(slot_guard);
                                    drop(candidate);
                                    let g_start = Instant::now();
                                    let p = gate.acquire().await?;
                                    gate_wait_elapsed =
                                        gate_wait_elapsed.saturating_add(g_start.elapsed());
                                    held_concurrency_permit = Some(p);
                                    continue;
                                }
                            }
                        }
                        self.record_lease_reuse();
                        break (candidate, 0u64, slot_guard, active_long_guard);
                    }
                    drop(held_concurrency_permit.take());
                    drop(active_long_guard);
                    let evicted = {
                        let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                        inner
                            .active
                            .iter()
                            .position(|cur| Arc::ptr_eq(cur, &candidate))
                            .map(|pos| inner.active.swap_remove(pos))
                    };
                    if let Some(ref sem) = candidate.dispatch_slots {
                        sem.close();
                    }
                    slot_guard.suppress_notify();
                    drop(slot_guard);
                    drop(candidate);
                    if let Some(evicted) = evicted {
                        cleanup_active_claim_arc(evicted).await;
                    }
                    lease.notify.notify_waiters();
                }
                AcquireAction::BootNew {
                    pre_acquired_permit,
                    mut pending_guard,
                } => {
                    // Never hold a concurrency group permit idle during a Kata VM boot.
                    drop(held_concurrency_permit.take());
                    let (fresh, boot_ms) = self
                        .acquire_new_active_claim_with_permit(true, pre_acquired_permit)
                        .await?;
                    let arc = Arc::new(fresh);
                    let permit = if let Some(ref sem) = arc.dispatch_slots {
                        match Arc::clone(sem).try_acquire_owned() {
                            Ok(p) => Some(p),
                            Err(_) => {
                                cleanup_active_claim_arc(arc).await;
                                return Err(RunnerError::Remote(format!(
                                    "new Pool B claim for run '{run_id}' had no available slot"
                                )));
                            }
                        }
                    } else {
                        None
                    };
                    let step_guard = InFlightStepGuard::enter(Arc::clone(&arc.in_flight_steps));
                    let mut slot_guard =
                        LeaseSlotGuard::new(permit, step_guard, Arc::clone(&lease))
                            .with_idle_eviction(Arc::clone(&arc), Arc::clone(&self.cleanup_tasks));
                    let (released, active_long_guard) = {
                        let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                        inner.pending_claims = inner.pending_claims.saturating_sub(1);
                        pending_guard.disarm();
                        if inner.released {
                            (true, None)
                        } else {
                            inner.active.push(Arc::clone(&arc));
                            inner.progress_epoch = inner.progress_epoch.saturating_add(1);
                            let lg = ActiveLongStepGuard::enter_locked(
                                &mut inner,
                                Arc::clone(&lease),
                                step.resources.timeout_ms,
                                wait_timeout,
                                Instant::now() + execute_timeout,
                            );
                            (false, Some(lg))
                        }
                    };
                    if released {
                        slot_guard.suppress_notify();
                        drop(slot_guard);
                        cleanup_active_claim_arc(arc).await;
                        lease.notify.notify_waiters();
                        return Err(RunnerError::Remote(format!(
                            "Pool B run-scoped lease for run '{run_id}' was already released"
                        )));
                    }
                    lease.notify.notify_waiters();
                    let Some(active_long_guard) = active_long_guard else {
                        return Err(RunnerError::Remote(format!(
                            "Pool B run-scoped lease for run '{run_id}' was already released"
                        )));
                    };
                    if let Some(ref gate) = ctx.concurrency_gate {
                        match gate.try_acquire()? {
                            Some(p) => held_concurrency_permit = Some(p),
                            None => {
                                drop(active_long_guard);
                                drop(slot_guard);
                                drop(arc);
                                let g_start = Instant::now();
                                let p = gate.acquire().await?;
                                gate_wait_elapsed =
                                    gate_wait_elapsed.saturating_add(g_start.elapsed());
                                held_concurrency_permit = Some(p);
                                continue;
                            }
                        }
                    }
                    break (arc, boot_ms, slot_guard, active_long_guard);
                }
                AcquireAction::Wait {
                    listen_global,
                    soonest_active,
                } => {
                    drop(held_concurrency_permit.take());
                    let mut shutdown_rx = self.shutdown_rx.clone();
                    if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                        return Err(RunnerError::Remote(format!(
                            "server shutting down while waiting for Pool B slot for run '{run_id}'"
                        )));
                    }
                    let now = Instant::now();
                    let effective_deadline = deadlines.resolve_effective(
                        now,
                        wait_start,
                        wait_timeout,
                        soonest_active,
                        self.active_wait_hard_cap,
                    );
                    let Some(rem) = effective_deadline
                        .checked_duration_since(now)
                        .filter(|d| !d.is_zero())
                    else {
                        return Err(RunnerError::Remote(format!(
                            "timed out waiting {}ms for Pool B slot for run '{run_id}'",
                            wait_timeout.as_millis()
                        )));
                    };
                    tokio::select! {
                        biased;
                        () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => {
                            return Err(RunnerError::Remote(format!(
                                "server shutting down while waiting for Pool B slot for run '{run_id}'"
                            )));
                        }
                        () = tokio::time::sleep(rem) => {}
                        () = &mut lease_notified => {
                            let cur_epoch = lease
                                .state
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .progress_epoch;
                            if cur_epoch > observed_progress_epoch {
                                observed_progress_epoch = cur_epoch;
                                deadlines.on_progress(Instant::now(), wait_timeout);
                            }
                        }
                        () = &mut global_notified, if listen_global => {}
                    }
                }
            }
        };
        drop(waiter_ticket);

        // Guard against mid-RPC future cancellation so a cancelled step never leaves a dirty
        // claim pinned inside `lease.state.active` while preserving live sibling steps on a
        // shared multi-slot claim until the last active sibling finishes.
        struct ActiveClaimRpcGuard {
            lease: Arc<RunSandboxLease>,
            active: Arc<ActiveRunClaim>,
            cleanup_tasks: ClaimCleanupTaskList,
            shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
            armed: bool,
        }
        impl Drop for ActiveClaimRpcGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                let shutdown = self.shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow());
                let evicted = {
                    let mut inner = self.lease.state.lock().unwrap_or_else(|p| p.into_inner());
                    self.active
                        .draining_for_yield
                        .store(true, Ordering::Release);
                    self.active.evict_when_idle.store(true, Ordering::Release);
                    let in_flight = self.active.in_flight_steps.load(Ordering::Acquire);
                    if in_flight <= 1 || inner.released || shutdown {
                        inner
                            .active
                            .iter()
                            .position(|cur| Arc::ptr_eq(cur, &self.active))
                            .map(|pos| inner.active.swap_remove(pos))
                    } else {
                        None
                    }
                };
                if let Some(evicted) = evicted {
                    if let Some(ref sem) = evicted.dispatch_slots {
                        sem.close();
                    }
                    self.lease.notify.notify_waiters();
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        let task = handle.spawn(cleanup_active_claim_arc(evicted));
                        register_cleanup_task(&self.cleanup_tasks, task);
                    }
                } else {
                    self.lease.notify.notify_waiters();
                }
            }
        }
        let mut rpc_cancel_guard = ActiveClaimRpcGuard {
            lease: Arc::clone(&lease),
            active: Arc::clone(&active),
            cleanup_tasks: Arc::clone(&self.cleanup_tasks),
            shutdown_rx: self.shutdown_rx.clone(),
            armed: true,
        };

        // Release `lease.state` before dispatching the RPC so parallel steps in the same wave
        // execute concurrently up to the worker's advertised `max_slots` (and up to
        // `--k8s-max-claims-per-run` claims) without starting per-step RPC deadlines while queued.
        ctx.notify_claimed(sumex_runner::StepClaimInfo {
            runner_backend: self.backend_name().to_string(),
            worker_id: Some(active.sandbox_name.clone()),
            vm_boot_ms,
            queue_wait_ms: wait_start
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
        drop(_active_long_guard);
        rpc_cancel_guard.armed = false;
        drop(rpc_cancel_guard);
        if let Err(ref rpc_err) = exec_res {
            let evicted = {
                let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                active.draining_for_yield.store(true, Ordering::Release);
                active.evict_when_idle.store(true, Ordering::Release);
                let in_flight = active.in_flight_steps.load(Ordering::Acquire);
                if rpc_err.fatal_pod_loss || in_flight <= 1 || inner.released {
                    inner
                        .active
                        .iter()
                        .position(|cur| Arc::ptr_eq(cur, &active))
                        .map(|pos| inner.active.swap_remove(pos))
                } else {
                    None
                }
            };
            if let Some(evicted) = evicted {
                if let Some(ref sem) = evicted.dispatch_slots {
                    sem.close();
                }
                slot_guard.suppress_notify();
                drop(slot_guard);
                drop(active);
                cleanup_active_claim_arc(evicted).await;
                lease.notify.notify_waiters();
            } else {
                drop(slot_guard);
                drop(active);
            }
        } else {
            let yielded = {
                let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                let waiters = self.claim_waiters.load(Ordering::Acquire);
                let in_flight = active.in_flight_steps.load(Ordering::Acquire);
                if (active.evict_when_idle.load(Ordering::Acquire) && in_flight <= 1)
                    || should_yield_surplus_claim(
                        inner.active.len(),
                        in_flight,
                        waiters,
                        inner.waiter_queue.is_empty(),
                    )
                {
                    inner
                        .active
                        .iter()
                        .position(|cur| Arc::ptr_eq(cur, &active))
                        .map(|pos| inner.active.swap_remove(pos))
                } else {
                    update_surplus_claim_drain_state(&inner.active, &active, in_flight, waiters);
                    None
                }
            };
            if let Some(evicted) = yielded {
                if let Some(ref sem) = evicted.dispatch_slots {
                    sem.close();
                }
                slot_guard.suppress_notify();
                drop(slot_guard);
                drop(active);
                cleanup_active_claim_arc(evicted).await;
                lease.notify.notify_waiters();
            } else {
                drop(slot_guard);
            }
        }
        exec_res.map_err(|e| e.err)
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

const POD_OOM_INSPECT_TIMEOUT: Duration = Duration::from_secs(2);
const POD_OOM_RECHECK_DELAY: Duration = Duration::from_millis(150);

pub(super) struct ExecuteRpcError {
    pub(super) err: RunnerError,
    pub(super) fatal_pod_loss: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PodOomDiagnostic {
    pub(super) container: String,
    pub(super) reason: String,
    pub(super) exit_code: Option<i64>,
    pub(super) memory_limit: Option<String>,
    pub(super) from_last_state: bool,
}

fn pod_container_memory_limit(doc: &Value, container_name: &str) -> Option<String> {
    let find_in = |ptr: &str| {
        doc.pointer(ptr).and_then(|v| v.as_array()).and_then(|arr| {
            arr.iter()
                .find(|c| c.get("name").and_then(|n| n.as_str()) == Some(container_name))
                .and_then(|c| c.pointer("/resources/limits/memory"))
                .and_then(|m| m.as_str())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
    };
    find_in("/spec/containers")
        .or_else(|| find_in("/spec/initContainers"))
        .or_else(|| {
            doc.pointer("/spec/containers/0/resources/limits/memory")
                .and_then(|m| m.as_str())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
}

pub(super) fn detect_pod_oom_killed(doc: &Value) -> Option<PodOomDiagnostic> {
    for ptr in ["/status/containerStatuses", "/status/initContainerStatuses"] {
        let Some(statuses) = doc.pointer(ptr).and_then(|v| v.as_array()) else {
            continue;
        };
        for st in statuses {
            let name = st
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            for (term_ptr, from_last_state) in [
                ("/state/terminated", false),
                ("/lastState/terminated", true),
            ] {
                let Some(term) = st.pointer(term_ptr) else {
                    continue;
                };
                let reason = term.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                let exit_code = term.get("exitCode").and_then(|v| v.as_i64());
                if reason.eq_ignore_ascii_case("OOMKilled") || exit_code == Some(137) {
                    return Some(PodOomDiagnostic {
                        memory_limit: pod_container_memory_limit(doc, &name),
                        container: name,
                        reason: if reason.is_empty() {
                            "OOMKilled".to_string()
                        } else {
                            reason.to_string()
                        },
                        exit_code,
                        from_last_state,
                    });
                }
            }
        }
    }
    if doc.pointer("/status/phase").and_then(|v| v.as_str()) == Some("Failed") {
        let reason = doc
            .pointer("/status/reason")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let msg_lower = doc
            .pointer("/status/message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if reason.eq_ignore_ascii_case("OOMKilled")
            || msg_lower.contains("oom")
            || msg_lower.contains("out of memory")
        {
            return Some(PodOomDiagnostic {
                container: "pod".to_string(),
                reason: "OOMKilled".to_string(),
                exit_code: Some(137),
                memory_limit: pod_container_memory_limit(doc, ""),
                from_last_state: false,
            });
        }
    }
    None
}

pub(super) fn is_fatal_pod_loss_status(status: &tonic::Status) -> bool {
    if status.code() == tonic::Code::Unavailable {
        return true;
    }
    let lower = status.message().to_ascii_lowercase();
    [
        "oomkilled",
        "http2 error",
        "error reading a body",
        "connection closed",
        "broken pipe",
        "connection reset",
        "transport error",
        "h2 protocol error",
        "unexpected eof",
        "channel closed",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

pub(super) fn detect_terminal_claim_failure(doc: &Value) -> Option<String> {
    if doc.pointer("/status/phase").and_then(|v| v.as_str()) == Some("Failed") {
        let reason = doc
            .pointer("/status/reason")
            .and_then(|v| v.as_str())
            .unwrap_or("Failed");
        let message = doc
            .pointer("/status/message")
            .and_then(|v| v.as_str())
            .unwrap_or("phase Failed");
        return Some(format!("{reason}: {message}"));
    }
    let conds = doc.pointer("/status/conditions")?.as_array()?;
    for cond in conds {
        if cond.get("status").and_then(|v| v.as_str()) != Some("False") {
            continue;
        }
        let reason = cond.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        let message = cond.get("message").and_then(|v| v.as_str()).unwrap_or("");
        let reason_lower = reason.to_ascii_lowercase();
        let msg_lower = message.to_ascii_lowercase();
        let terminal_reason = matches!(
            reason_lower.as_str(),
            "unschedulable"
                | "podunschedulable"
                | "invalidruntimeclass"
                | "runtimeclassnotfound"
                | "sandboxtemplatenotfound"
                | "warmpoolnotfound"
                | "failedcreate"
                | "createcontainerconfigerror"
                | "invalidimagename"
                | "errimageneverpull"
        );
        let terminal_msg = [
            "unschedulable",
            "runtimeclass",
            "runtime class",
            "nodes are available",
            "insufficient cpu",
            "insufficient memory",
        ]
        .iter()
        .any(|marker| msg_lower.contains(marker));
        if terminal_reason || terminal_msg {
            let label = if reason.is_empty() {
                "SchedulingFailed"
            } else {
                reason
            };
            return Some(format!("{label}: {message}"));
        }
    }
    None
}
