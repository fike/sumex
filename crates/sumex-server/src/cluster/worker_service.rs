// SPDX-License-Identifier: Apache-2.0

use super::endpoint::{
    FETCH_BLOBS_RPC_TIMEOUT, MAX_CONTROL_PLANE_CLIENTS, MAX_FETCH_REQUEST_BYTES,
    MAX_FETCH_RESPONSE_BYTES, MAX_GRPC_MESSAGE_BYTES, REGISTRY_RPC_TIMEOUT, blob_chunk_wire_len,
    build_budgeted_digest_batch, check_grpc_bearer_auth, configure_grpc_endpoint_with_tls,
    normalize_endpoint_origin, with_bearer_auth,
};
use super::l1_cas::{
    L1CasStore, SYMLINK_UNIX_MODE, copy_or_reflink_file, ensure_no_symlink_ancestors,
    sanitize_rel_path, sanitize_symlink_target, validate_workspace_symlink_graph,
};
use crate::engine::pb;
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};
use sumex_core::StepSpec;
use sumex_runner::SandboxRunner;
use tokio::sync::{Notify, Semaphore};
use tonic::transport::{Channel, ClientTlsConfig};
use tonic::{Request, Response, Status};
use tracing::{info, warn};
use walkdir::WalkDir;

pub(super) const FETCH_BATCH_SIZE: usize = 128;

pub(super) fn is_retryable_fetch_blobs_code(code: tonic::Code) -> bool {
    matches!(
        code,
        tonic::Code::Unavailable
            | tonic::Code::DeadlineExceeded
            | tonic::Code::ResourceExhausted
            | tonic::Code::Aborted
            | tonic::Code::Internal
    )
}

/// gRPC server executed inside each `sumex-worker` pod/VM.
pub struct WorkerNodeServiceImpl {
    pub(super) worker_id: String,
    pub(super) inner_runner: Arc<dyn SandboxRunner>,
    pub(super) l1_cas: Arc<L1CasStore>,
    pub(super) slot_sem: Arc<Semaphore>,
    pub(super) max_slots: u32,
    pub(super) active_slots: Arc<AtomicU32>,
    pub slot_released_notify: Arc<Notify>,
    pub(super) draining: AtomicBool,
    pub(super) drain_notify: Arc<Notify>,
    pub(super) fetch_lock: tokio::sync::Mutex<()>,
    pub(super) control_plane_clients: tokio::sync::Mutex<
        HashMap<String, pb::worker_registry_service_client::WorkerRegistryServiceClient<Channel>>,
    >,
    pub(super) auth_token: Option<String>,
    pub(super) grpc_client_tls: Option<ClientTlsConfig>,
    pub(super) allowed_control_plane_origins: Vec<(String, String, u16)>,
    pub(super) require_allowed_control_plane: bool,
}

async fn scan_l1_cas_missing(
    l1_cas: Arc<L1CasStore>,
    file_hexes: Vec<String>,
) -> Result<(u64, Vec<String>), Status> {
    tokio::task::spawn_blocking(move || {
        let mut missing = Vec::new();
        let mut seen_missing = HashSet::new();
        let mut hits = 0u64;
        for hex in file_hexes {
            let exists = l1_cas
                .has(&hex)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
            if exists {
                hits += 1;
            } else if seen_missing.insert(hex.clone()) {
                missing.push(hex);
            }
        }
        Ok::<_, Status>((hits, missing))
    })
    .await
    .map_err(|e| Status::internal(format!("L1 CAS lookup task failed: {e}")))?
}

impl WorkerNodeServiceImpl {
    pub fn new(
        worker_id: String,
        inner_runner: Arc<dyn SandboxRunner>,
        l1_cas: Arc<L1CasStore>,
        max_slots: usize,
    ) -> Self {
        let slots = max_slots.max(1);
        Self {
            worker_id,
            inner_runner,
            l1_cas,
            slot_sem: Arc::new(Semaphore::new(slots)),
            max_slots: u32::try_from(slots).unwrap_or(u32::MAX),
            active_slots: Arc::new(AtomicU32::new(0)),
            slot_released_notify: Arc::new(Notify::new()),
            draining: AtomicBool::new(false),
            drain_notify: Arc::new(Notify::new()),
            fetch_lock: tokio::sync::Mutex::new(()),
            control_plane_clients: tokio::sync::Mutex::new(HashMap::new()),
            auth_token: None,
            grpc_client_tls: None,
            allowed_control_plane_origins: Vec::new(),
            require_allowed_control_plane: false,
        }
    }

    pub fn with_auth_token(mut self, token: Option<String>) -> Self {
        self.auth_token = token;
        self
    }

    pub fn with_grpc_tls(mut self, client_tls: Option<ClientTlsConfig>) -> Self {
        self.grpc_client_tls = client_tls;
        self
    }

    pub fn with_allowed_control_plane_endpoints(mut self, endpoints: &[String]) -> Result<Self> {
        let require_tls = self.grpc_client_tls.is_some();
        let mut origins = Vec::with_capacity(endpoints.len());
        for ep in endpoints {
            let trimmed = ep.trim();
            if trimmed.is_empty() {
                continue;
            }
            let origin = normalize_endpoint_origin(trimmed, require_tls)?;
            if !origins.contains(&origin) {
                origins.push(origin);
            }
        }
        self.allowed_control_plane_origins = origins;
        Ok(self)
    }

    pub fn with_require_allowed_control_plane(mut self, required: bool) -> Self {
        self.require_allowed_control_plane = required;
        self
    }

    pub(super) fn check_auth<T>(&self, req: &Request<T>) -> Result<(), Status> {
        check_grpc_bearer_auth(self.auth_token.as_deref(), req)
    }

    pub fn active_slots_count(&self) -> u32 {
        self.active_slots.load(Ordering::Acquire)
    }

    /// Marks the worker as draining so readiness probes and new dispatches reject work.
    pub fn start_drain(&self) {
        self.draining.store(true, Ordering::Release);
        self.drain_notify.notify_waiters();
    }

    /// Returns `true` once graceful shutdown draining has started.
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    /// Waits up to `timeout` for all active RPCs/steps on this worker to complete.
    pub async fn wait_for_drain(&self, timeout: Duration) -> bool {
        if self.active_slots.load(Ordering::Acquire) == 0 {
            return true;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let notified = self.drain_notify.notified();
            tokio::pin!(notified);
            // Register with Notify before checking active_slots so a concurrent drop
            // between the atomic load and polling `select!` cannot lose the wakeup.
            notified.as_mut().enable();
            if self.active_slots.load(Ordering::Acquire) == 0 {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(deadline - now) => {
                    return self.active_slots.load(Ordering::Acquire) == 0;
                }
            }
        }
    }

    /// Marks the worker draining, deregisters from the Control Plane, and drains active steps.
    pub async fn graceful_drain(
        &self,
        control_plane_url: Option<&str>,
        drain_timeout: Duration,
    ) -> bool {
        self.start_drain();
        if let Some(cp_url) = control_plane_url.map(str::trim).filter(|s| !s.is_empty()) {
            match self.get_registry_client(cp_url).await {
                Ok(mut client) => {
                    let dereg_req = with_bearer_auth(
                        pb::DeregisterWorkerRequest {
                            worker_id: self.worker_id.clone(),
                        },
                        self.auth_token.as_deref(),
                    );
                    match dereg_req {
                        Ok(mut req) => {
                            req.set_timeout(REGISTRY_RPC_TIMEOUT);
                            if let Err(err) = client.deregister_worker(req).await {
                                warn!(
                                    worker_id = %self.worker_id,
                                    error = %err,
                                    "deregister_worker failed during graceful drain"
                                );
                            }
                        }
                        Err(err) => {
                            warn!(
                                worker_id = %self.worker_id,
                                error = %err,
                                "deregister_worker auth header invalid during graceful drain"
                            );
                        }
                    }
                }
                Err(err) => {
                    warn!(
                        worker_id = %self.worker_id,
                        error = %err,
                        "control plane unreachable during graceful drain"
                    );
                }
            }
        }
        let drained = self.wait_for_drain(drain_timeout).await;
        if drained {
            info!(worker_id = %self.worker_id, "worker drained all active steps");
        } else {
            warn!(
                worker_id = %self.worker_id,
                remaining_slots = self.active_slots_count(),
                "worker drain timeout elapsed with active steps remaining"
            );
        }
        drained
    }

    pub(super) async fn get_registry_client(
        &self,
        endpoint: &str,
    ) -> Result<pb::worker_registry_service_client::WorkerRegistryServiceClient<Channel>, Status>
    {
        let origin =
            normalize_endpoint_origin(endpoint, self.grpc_client_tls.is_some()).map_err(|e| {
                Status::invalid_argument(format!("invalid control_plane_endpoint: {e}"))
            })?;
        if self.allowed_control_plane_origins.is_empty() {
            if self.require_allowed_control_plane {
                return Err(Status::permission_denied(
                    "control_plane_endpoint rejected: no --allowed-control-plane-url or --control-plane-url configured",
                ));
            }
            if !crate::mcp::is_loopback_name(&origin.1) {
                return Err(Status::permission_denied(
                    "control_plane_endpoint must be loopback when no control-plane allowlist is configured",
                ));
            }
        } else if !self.allowed_control_plane_origins.contains(&origin) {
            return Err(Status::permission_denied(
                "control_plane_endpoint is not in the worker allowlist",
            ));
        }
        {
            let guard = self.control_plane_clients.lock().await;
            if let Some(c) = guard.get(endpoint) {
                return Ok(c.clone());
            }
        }
        let channel = configure_grpc_endpoint_with_tls(
            endpoint,
            FETCH_BLOBS_RPC_TIMEOUT,
            self.grpc_client_tls.as_ref(),
        )
        .map_err(|e| Status::invalid_argument(format!("invalid control_plane_endpoint: {e}")))?
        .connect()
        .await
        .map_err(|e| Status::unavailable(format!("connect control plane {endpoint}: {e}")))?;
        let client = pb::worker_registry_service_client::WorkerRegistryServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let mut guard = self.control_plane_clients.lock().await;
        if !guard.contains_key(endpoint) {
            while guard.len() >= MAX_CONTROL_PLANE_CLIENTS {
                let Some(evict_key) = guard.keys().next().cloned() else {
                    break;
                };
                guard.remove(&evict_key);
            }
        }
        guard.insert(endpoint.to_string(), client.clone());
        Ok(client)
    }

    pub(super) async fn materialize_workspace(
        &self,
        req: &pb::ExecuteRemoteStepRequest,
    ) -> Result<(sumex_runner::WritableTempDir, u64, u64), Status> {
        enum MaterializedEntry {
            File {
                rel: PathBuf,
                hex: String,
                mode: u32,
            },
            Symlink {
                rel: PathBuf,
                target: PathBuf,
            },
        }

        let mut sanitized_entries = Vec::with_capacity(req.files.len());
        let mut seen_paths = HashSet::with_capacity(req.files.len());
        let mut symlink_graph: HashMap<PathBuf, PathBuf> = HashMap::new();
        for entry in &req.files {
            let rel = sanitize_rel_path(&entry.path)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
            if !seen_paths.insert(rel.clone()) {
                return Err(Status::invalid_argument(format!(
                    "duplicate workspace entry path '{}'",
                    rel.display()
                )));
            }
            if !entry.symlink_target.is_empty() || entry.mode == SYMLINK_UNIX_MODE {
                let target = sanitize_symlink_target(&rel, &entry.symlink_target)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                symlink_graph.insert(rel.clone(), target.clone());
                sanitized_entries.push(MaterializedEntry::Symlink { rel, target });
            } else {
                let hex = sumex_core::cas::validate_sha256_hex(&entry.sha256)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                sanitized_entries.push(MaterializedEntry::File {
                    rel,
                    hex,
                    mode: entry.mode,
                });
            }
        }

        validate_workspace_symlink_graph(&symlink_graph)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let file_hexes: Vec<String> = sanitized_entries
            .iter()
            .filter_map(|item| match item {
                MaterializedEntry::File { hex, .. } => Some(hex.clone()),
                MaterializedEntry::Symlink { .. } => None,
            })
            .collect();
        let _pin_guard = self.l1_cas.pin_digests(&file_hexes);
        let (mut hits, initial_missing) =
            scan_l1_cas_missing(self.l1_cas.clone(), file_hexes).await?;

        let (l1_cache_hits, blobs_fetched) = if initial_missing.is_empty() {
            (hits, 0u64)
        } else {
            let _fetch_guard = self.fetch_lock.lock().await;
            let (extra_hits, missing_digests) =
                scan_l1_cas_missing(self.l1_cas.clone(), initial_missing).await?;
            hits = hits.saturating_add(extra_hits);

            let mut fetched = 0u64;
            if !missing_digests.is_empty() {
                if req.control_plane_endpoint.trim().is_empty() {
                    return Err(Status::failed_precondition(
                        "missing blobs in L1 CAS but control_plane_endpoint is empty",
                    ));
                }
                let mut remaining: VecDeque<String> = missing_digests.into_iter().collect();
                let mut pending_set: HashSet<String> = remaining.iter().cloned().collect();
                let mut batch_limit = FETCH_BATCH_SIZE;

                while !remaining.is_empty() {
                    let batch = build_budgeted_digest_batch(
                        &remaining,
                        &req.workspace_token,
                        batch_limit,
                        MAX_FETCH_REQUEST_BYTES,
                    );
                    let requested_count = batch.len();
                    let mut client = self
                        .get_registry_client(&req.control_plane_endpoint)
                        .await?;
                    let mut fetch_req = with_bearer_auth(
                        pb::FetchBlobsRequest {
                            workspace_token: req.workspace_token.clone(),
                            sha256_digests: batch.clone(),
                        },
                        self.auth_token.as_deref(),
                    )?;
                    fetch_req.set_timeout(FETCH_BLOBS_RPC_TIMEOUT);
                    let resp = match client.fetch_blobs(fetch_req).await {
                        Ok(r) => r.into_inner(),
                        Err(err) if !is_retryable_fetch_blobs_code(err.code()) => {
                            return Err(err);
                        }
                        Err(_) => {
                            self.control_plane_clients
                                .lock()
                                .await
                                .remove(&req.control_plane_endpoint);
                            let mut retry_client = self
                                .get_registry_client(&req.control_plane_endpoint)
                                .await?;
                            let mut retry_req = with_bearer_auth(
                                pb::FetchBlobsRequest {
                                    workspace_token: req.workspace_token.clone(),
                                    sha256_digests: batch,
                                },
                                self.auth_token.as_deref(),
                            )?;
                            retry_req.set_timeout(FETCH_BLOBS_RPC_TIMEOUT);
                            match retry_client.fetch_blobs(retry_req).await {
                                Ok(r) => r.into_inner(),
                                Err(err) => {
                                    if is_retryable_fetch_blobs_code(err.code()) {
                                        self.control_plane_clients
                                            .lock()
                                            .await
                                            .remove(&req.control_plane_endpoint);
                                    }
                                    return Err(err);
                                }
                            }
                        }
                    };
                    if resp.blobs.is_empty() {
                        return Err(Status::internal(
                            "control plane returned empty FetchBlobsResponse for pending digests",
                        ));
                    }
                    let l1_put = self.l1_cas.clone();
                    let chunks = resp.blobs;
                    let (stored_hexes, batch_wire_bytes) = tokio::task::spawn_blocking(move || {
                        let mut stored = Vec::with_capacity(chunks.len());
                        let mut wire_bytes = 0usize;
                        for chunk in chunks {
                            let chunk_hex = sumex_core::cas::validate_sha256_hex(&chunk.sha256)
                                .map_err(|e| Status::internal(e.to_string()))?;
                            wire_bytes = wire_bytes.saturating_add(blob_chunk_wire_len(&chunk));
                            l1_put
                                .put_verified(&chunk_hex, &chunk.data)
                                .map_err(|e| Status::internal(e.to_string()))?;
                            stored.push(chunk_hex);
                        }
                        Ok::<_, Status>((stored, wire_bytes))
                    })
                    .await
                    .map_err(|e| Status::internal(format!("L1 CAS store task failed: {e}")))??;
                    let mut batch_matched = 0usize;
                    for chunk_hex in stored_hexes {
                        if pending_set.remove(&chunk_hex) {
                            batch_matched += 1;
                            fetched += 1;
                        }
                    }
                    if batch_matched == 0 {
                        return Err(Status::internal(
                            "control plane FetchBlobsResponse matched zero pending digests",
                        ));
                    }
                    remaining.retain(|d| pending_set.contains(d));
                    if batch_matched < requested_count && batch_wire_bytes > 0 {
                        let avg = (batch_wire_bytes / batch_matched).max(1);
                        batch_limit = (MAX_FETCH_RESPONSE_BYTES / avg).clamp(1, FETCH_BATCH_SIZE);
                    } else if batch_matched == requested_count && batch_limit < FETCH_BATCH_SIZE {
                        batch_limit = batch_limit.saturating_mul(2).min(FETCH_BATCH_SIZE);
                    }
                }
            }
            (hits, fetched)
        };

        // Materialize isolated step workspace under worker data_dir from L1 CAS off the Tokio
        // runtime threads: regular files first, then relative symlinks.
        let l1_mat = self.l1_cas.clone();
        let read_only_lowerdir = self.inner_runner.backend_name() == "overlay_isolated";
        let ws_dir = tokio::task::spawn_blocking(move || {
            let workspaces_root = l1_mat.workspaces_dir();
            std::fs::create_dir_all(&workspaces_root)
                .map_err(|e| Status::internal(format!("create workspaces dir: {e}")))?;
            let ws_dir = tempfile::Builder::new()
                .prefix("step-")
                .tempdir_in(&workspaces_root)
                .map_err(|e| Status::internal(format!("create ephemeral step workspace: {e}")))?;
            // Do not write `.sumex-owner-pid` inside `workspaces/step-*`; it would pollute
            // `git status` and `collect_declared_outputs`.
            let ws_dir = sumex_runner::WritableTempDir::new(ws_dir);
            let mut created_dirs: HashSet<PathBuf> = HashSet::new();
            for item in &sanitized_entries {
                if let MaterializedEntry::File { rel, hex, mode } = item {
                    ensure_no_symlink_ancestors(ws_dir.path(), rel)
                        .map_err(|e| Status::invalid_argument(e.to_string()))?;
                    let src = l1_mat
                        .object_path_for_materialize(hex, *mode, read_only_lowerdir)
                        .map_err(|e| Status::internal(e.to_string()))?;
                    let dst = ws_dir.path().join(rel);
                    if let Some(parent) = dst.parent()
                        && created_dirs.insert(parent.to_path_buf())
                    {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| Status::internal(e.to_string()))?;
                    }
                    materialize_blob_file(&src, &dst, *mode, read_only_lowerdir).map_err(|e| {
                        Status::internal(format!("materialize {}: {e}", rel.display()))
                    })?;
                }
            }
            for item in &sanitized_entries {
                if let MaterializedEntry::Symlink { rel, target } = item {
                    ensure_no_symlink_ancestors(ws_dir.path(), rel)
                        .map_err(|e| Status::invalid_argument(e.to_string()))?;
                    let dst = ws_dir.path().join(rel);
                    if std::fs::symlink_metadata(&dst).is_ok() {
                        return Err(Status::invalid_argument(format!(
                            "symlink destination '{}' already exists",
                            rel.display()
                        )));
                    }
                    if let Some(parent) = dst.parent()
                        && created_dirs.insert(parent.to_path_buf())
                    {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| Status::internal(e.to_string()))?;
                    }
                    create_relative_symlink(target, &dst)?;
                }
            }

            let canon_ws_root = std::fs::canonicalize(ws_dir.path())
                .map_err(|e| Status::internal(e.to_string()))?;
            for item in &sanitized_entries {
                if let MaterializedEntry::Symlink { rel, .. } = item {
                    let link_path = ws_dir.path().join(rel);
                    if let Ok(canon_target) = std::fs::canonicalize(&link_path)
                        && !canon_target.starts_with(&canon_ws_root)
                    {
                        return Err(Status::invalid_argument(format!(
                            "symlink '{}' resolves outside workspace root",
                            rel.display()
                        )));
                    }
                }
            }
            Ok::<_, Status>(ws_dir)
        })
        .await
        .map_err(|e| Status::internal(format!("workspace materialize task failed: {e}")))??;

        Ok((ws_dir, l1_cache_hits, blobs_fetched))
    }
}

pub(super) struct ActiveSlotCounterGuard<'a> {
    pub(super) counter: &'a AtomicU32,
    pub(super) drain_notify: &'a Notify,
    pub(super) slot_released_notify: Option<&'a Notify>,
}

impl<'a> ActiveSlotCounterGuard<'a> {
    pub(super) fn enter_with_release_notify(
        counter: &'a AtomicU32,
        drain_notify: &'a Notify,
        slot_released_notify: Option<&'a Notify>,
    ) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter,
            drain_notify,
            slot_released_notify,
        }
    }
}

impl Drop for ActiveSlotCounterGuard<'_> {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drain_notify.notify_waiters();
        }
        if let Some(rel) = self.slot_released_notify {
            rel.notify_waiters();
        }
    }
}

#[tonic::async_trait]
impl pb::worker_node_service_server::WorkerNodeService for WorkerNodeServiceImpl {
    async fn ping(
        &self,
        request: Request<pb::WorkerPingRequest>,
    ) -> Result<Response<pb::WorkerPingResponse>, Status> {
        self.check_auth(&request)?;
        let kernel_release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        Ok(Response::new(pb::WorkerPingResponse {
            worker_id: self.worker_id.clone(),
            backend: self.inner_runner.backend_name().to_string(),
            kernel_release,
            ready: !self.is_draining(),
            max_slots: self.max_slots,
        }))
    }

    async fn execute_remote_step(
        &self,
        request: Request<pb::ExecuteRemoteStepRequest>,
    ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
        self.check_auth(&request)?;
        let _active_guard = ActiveSlotCounterGuard::enter_with_release_notify(
            &self.active_slots,
            &self.drain_notify,
            Some(&self.slot_released_notify),
        );
        if self.is_draining() {
            return Err(Status::unavailable(format!(
                "worker '{}' is draining",
                self.worker_id
            )));
        }

        let req = request.into_inner();
        let step: StepSpec = serde_json::from_str(&req.step_spec_json)
            .map_err(|e| Status::invalid_argument(format!("invalid step_spec_json: {e}")))?;
        if req.unified_diff.len() > sumex_runner::MAX_STEP_DIFF_BYTES {
            return Err(Status::resource_exhausted(format!(
                "unified_diff ({} bytes) exceeds {} byte limit",
                req.unified_diff.len(),
                sumex_runner::MAX_STEP_DIFF_BYTES
            )));
        }
        let step_diff = if req.has_unified_diff {
            let diff = String::from_utf8(req.unified_diff.clone())
                .map_err(|_| Status::invalid_argument("unified_diff must be valid UTF-8"))?;
            Some(Arc::new(diff))
        } else {
            None
        };
        if req.mutant_cache_seed.len() > sumex_runner::MAX_MUTANT_CACHE_SEED_BYTES {
            return Err(Status::invalid_argument(format!(
                "mutant_cache_seed ({} bytes) exceeds {} byte limit",
                req.mutant_cache_seed.len(),
                sumex_runner::MAX_MUTANT_CACHE_SEED_BYTES
            )));
        }
        let mutant_cache_seed = req
            .has_mutant_cache
            .then(|| Arc::new(req.mutant_cache_seed.clone()));

        let _permit = {
            let drain_notified = self.drain_notify.notified();
            tokio::pin!(drain_notified);
            drain_notified.as_mut().enable();
            if self.is_draining() {
                return Err(Status::unavailable(format!(
                    "worker '{}' is draining",
                    self.worker_id
                )));
            }
            tokio::select! {
                biased;
                () = &mut drain_notified => {
                    return Err(Status::unavailable(format!(
                        "worker '{}' is draining",
                        self.worker_id
                    )));
                }
                res = self.slot_sem.acquire() => {
                    res.map_err(|e| Status::internal(format!("slot semaphore closed: {e}")))?
                }
            }
        };
        if self.is_draining() {
            return Err(Status::unavailable(format!(
                "worker '{}' is draining",
                self.worker_id
            )));
        }

        let (ws_dir, l1_cache_hits, blobs_fetched) = self.materialize_workspace(&req).await?;

        let mut ephemeral_release_env = std::collections::BTreeMap::new();
        if !req.ephemeral_release_env.is_empty() {
            if !sumex_runner::step_allows_ephemeral_release_env(&step, false) {
                return Err(Status::permission_denied(
                    "ephemeral_release_env requires stage=release, isolation=ephemeral_vm, cache_policy=disabled, and GH_TOKEN in env_allowlist",
                ));
            }
            for (k, v) in &req.ephemeral_release_env {
                if !sumex_runner::validate_ephemeral_release_env_entry(k, v) {
                    return Err(Status::invalid_argument(format!(
                        "invalid ephemeral_release_env entry for key '{k}'"
                    )));
                }
                ephemeral_release_env.insert(k.clone(), v.clone());
            }
        }
        let authoritative_release = !ephemeral_release_env.is_empty();

        let dispatch_ctx = sumex_runner::StepDispatchContext {
            run_id: (!req.run_id.trim().is_empty()).then(|| req.run_id.clone()),
            repo_id: req.repo_id.clone(),
            risk_level: req.risk_level.clone(),
            step_diff,
            mutant_cache_seed,
            allow_compiler_cache_write: req.allow_compiler_cache_write,
            hydrate_cargo_target_seed: req.hydrate_cargo_target_seed,
            authoritative_release,
            ephemeral_release_env,
            ..Default::default()
        };
        let out = self
            .inner_runner
            .execute_step_with_context(ws_dir.path(), &step, &dispatch_ctx)
            .await
            .map_err(|e| match e {
                sumex_runner::RunnerError::TimedOut { .. } => {
                    Status::deadline_exceeded(e.to_string())
                }
                other => Status::internal(other.to_string()),
            })?;

        let (output_files, output_blobs) = if out.exit_code == 0 && !step.outputs.is_empty() {
            let ws_path = ws_dir.path().to_path_buf();
            let declared = step.outputs.clone();
            tokio::task::spawn_blocking(move || collect_declared_outputs(&ws_path, &declared))
                .await
                .map_err(|e| Status::internal(format!("collect declared outputs failed: {e}")))??
        } else {
            (Vec::new(), Vec::new())
        };

        let mutant_cache_updates = if req.allow_compiler_cache_write {
            let mut raw = out.mutant_cache_updates;
            sumex_runner::truncate_mutant_cache_updates_to_limit(
                &mut raw,
                sumex_runner::MAX_MUTANT_CACHE_UPDATES_BYTES,
            );
            raw
        } else {
            Vec::new()
        };

        Ok(Response::new(pb::ExecuteRemoteStepResponse {
            exit_code: out.exit_code,
            stdout: out.stdout,
            stderr: out.stderr,
            duration_ms: out.duration_ms,
            vm_boot_ms: out.vm_boot_ms,
            runner_backend: format!("remote:{}", out.runner_backend),
            worker_id: self.worker_id.clone(),
            l1_cache_hits,
            blobs_fetched,
            output_files,
            output_blobs,
            compile_cache_seed_outcome: out.compile_cache_seed_outcome.unwrap_or_default(),
            compile_cache_seed_ms: out.compile_cache_seed_ms,
            compiler_cache_hits: out.compiler_cache_hits,
            compiler_cache_misses: out.compiler_cache_misses,
            seed_hydration_outcome: out.seed_hydration_outcome.unwrap_or_default(),
            seed_hydration_ms: out.seed_hydration_ms,
            mutant_cache_updates,
        }))
    }
}

pub(super) fn collect_declared_outputs(
    ws_root: &Path,
    outputs: &[String],
) -> Result<(Vec<pb::WorkspaceFileEntry>, Vec<pb::BlobChunk>), Status> {
    collect_declared_outputs_with_limit(ws_root, outputs, MAX_FETCH_RESPONSE_BYTES)
}

pub(super) fn collect_declared_outputs_with_limit(
    ws_root: &Path,
    outputs: &[String],
    max_total_bytes: usize,
) -> Result<(Vec<pb::WorkspaceFileEntry>, Vec<pb::BlobChunk>), Status> {
    if outputs.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let matcher = sumex_core::patch::OutputMatcher::new(outputs)
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    let ws_cap_dir = cap_std::fs::Dir::open_ambient_dir(ws_root, cap_std::ambient_authority())
        .map_err(|e| Status::internal(format!("open workspace root: {e}")))?;

    let mut files = Vec::new();
    let mut blobs = Vec::new();
    let mut seen_hashes = HashSet::new();
    let mut total_bytes = 0usize;

    for entry_res in WalkDir::new(ws_root)
        .min_depth(1)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !(e.depth() == 1 && e.file_type().is_dir() && e.file_name() == ".git"))
    {
        let entry = entry_res.map_err(|e| Status::internal(format!("walk outputs: {e}")))?;
        let rel = entry
            .path()
            .strip_prefix(ws_root)
            .map_err(|e| Status::internal(format!("strip workspace prefix: {e}")))?;
        if !matcher.is_match(rel) {
            continue;
        }
        let rel_str = rel
            .to_str()
            .ok_or_else(|| Status::invalid_argument("non-UTF-8 output path"))?
            .to_string();
        if entry.file_type().is_symlink() {
            return Err(Status::invalid_argument(format!(
                "refusing non-regular output '{rel_str}'"
            )));
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let cap_meta = ws_cap_dir
            .symlink_metadata(rel)
            .map_err(|e| Status::invalid_argument(format!("stat output '{rel_str}': {e}")))?;
        if !cap_meta.is_file() {
            return Err(Status::invalid_argument(format!(
                "refusing non-regular output '{rel_str}'"
            )));
        }
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.read(true);
        let file = ws_cap_dir
            .open_with(rel, &opts)
            .map_err(|e| Status::invalid_argument(format!("open output '{rel_str}': {e}")))?;
        let mut std_file = file.into_std();
        let meta = std_file
            .metadata()
            .map_err(|e| Status::internal(format!("fstat output {rel_str}: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(Status::invalid_argument(format!(
                "refusing non-regular output '{rel_str}'"
            )));
        }
        if meta.len() > max_total_bytes as u64 {
            return Err(Status::resource_exhausted(format!(
                "declared output '{rel_str}' ({} bytes) exceeds remote output limit ({max_total_bytes} bytes)",
                meta.len()
            )));
        }
        let mut data = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        use std::io::Read as _;
        std::io::Read::take(&mut std_file, (max_total_bytes as u64).saturating_add(1))
            .read_to_end(&mut data)
            .map_err(|e| Status::internal(format!("read output {rel_str}: {e}")))?;
        if data.len() > max_total_bytes {
            return Err(Status::resource_exhausted(format!(
                "declared output '{rel_str}' exceeded remote output limit ({max_total_bytes} bytes)"
            )));
        }
        let sha = hex::encode(Sha256::digest(&data));
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode = 0o644;
        total_bytes =
            total_bytes.saturating_add(rel_str.len().saturating_add(sha.len()).saturating_add(16));
        if seen_hashes.insert(sha.clone()) {
            let chunk = pb::BlobChunk {
                sha256: sha.clone(),
                data,
            };
            total_bytes = total_bytes.saturating_add(blob_chunk_wire_len(&chunk));
            if total_bytes > max_total_bytes {
                return Err(Status::resource_exhausted(format!(
                    "declared outputs exceed remote output limit ({max_total_bytes} bytes)"
                )));
            }
            blobs.push(chunk);
        } else if total_bytes > max_total_bytes {
            return Err(Status::resource_exhausted(format!(
                "declared outputs exceed remote output limit ({max_total_bytes} bytes)"
            )));
        }
        files.push(pb::WorkspaceFileEntry {
            path: rel_str,
            sha256: sha,
            mode,
            symlink_target: String::new(),
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((files, blobs))
}

#[cfg(unix)]
pub(super) fn read_unix_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o644)
}

#[cfg(not(unix))]
pub(super) fn read_unix_mode(_path: &Path) -> u32 {
    0o644
}

/// Materialization strategy used when staging an L1 CAS blob into a step workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterializeStrategy {
    HardLink,
    Copy,
}

/// Safely materializes a CAS blob file from `src` to `dst`, hardlinking only when `src`
/// already has exact `mode & 0o777` permissions and is destined for a read-only OverlayFS
/// lowerdir; otherwise falls back to copying and applying the sanitized Unix mode so a
/// same-UID step process on `--runner=local` cannot `chmod u+w` and poison the shared L1 CAS inode.
pub fn materialize_blob_file(
    src: &Path,
    dst: &Path,
    mode: u32,
    read_only_lowerdir: bool,
) -> std::io::Result<MaterializeStrategy> {
    let sanitized_mode = mode & 0o777;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let src_meta = std::fs::symlink_metadata(src)?;
        let src_mode = src_meta.permissions().mode() & 0o777;
        if src_meta.file_type().is_file()
            && src_mode == sanitized_mode
            && read_only_lowerdir
            && std::fs::hard_link(src, dst).is_ok()
        {
            return Ok(MaterializeStrategy::HardLink);
        }
    }
    let _ = read_only_lowerdir;
    copy_or_reflink_file(src, dst)?;
    set_unix_mode_io(dst, sanitized_mode)?;
    Ok(MaterializeStrategy::Copy)
}

#[cfg(unix)]
pub(super) fn set_unix_mode_io(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let sanitized_mode = mode & 0o777;
    if sanitized_mode != 0 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(sanitized_mode))?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn set_unix_mode_io(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(super) fn create_relative_symlink(target: &Path, dst: &Path) -> Result<(), Status> {
    std::os::unix::fs::symlink(target, dst)
        .map_err(|e| Status::internal(format!("create symlink {}: {e}", dst.display())))
}

#[cfg(not(unix))]
pub(super) fn create_relative_symlink(_target: &Path, _dst: &Path) -> Result<(), Status> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::pb::worker_node_service_server::WorkerNodeService;
    use sumex_runner::LocalIsolatedRunner;

    fn mk_service(dir: &Path) -> WorkerNodeServiceImpl {
        let l1 = Arc::new(L1CasStore::open(dir.join("l1")).unwrap());
        WorkerNodeServiceImpl::new("worker-test".into(), Arc::new(LocalIsolatedRunner), l1, 2)
    }

    #[test]
    fn retryable_fetch_blobs_codes_cover_all_categories() {
        for code in [
            tonic::Code::Unavailable,
            tonic::Code::DeadlineExceeded,
            tonic::Code::ResourceExhausted,
            tonic::Code::Aborted,
            tonic::Code::Internal,
        ] {
            assert!(is_retryable_fetch_blobs_code(code), "code={code:?}");
        }
        for code in [
            tonic::Code::InvalidArgument,
            tonic::Code::NotFound,
            tonic::Code::PermissionDenied,
            tonic::Code::FailedPrecondition,
            tonic::Code::Ok,
        ] {
            assert!(!is_retryable_fetch_blobs_code(code), "code={code:?}");
        }
    }

    #[tokio::test]
    async fn allowed_endpoints_dedup_empty_skip_and_graceful_drain() {
        let dir = tempfile::tempdir().unwrap();
        let svc = mk_service(dir.path())
            .with_allowed_control_plane_endpoints(&[
                "".into(),
                "   ".into(),
                "http://127.0.0.1:50051".into(),
                "http://127.0.0.1:50051/".into(),
            ])
            .unwrap();
        assert_eq!(svc.allowed_control_plane_origins.len(), 1);
        assert!(
            mk_service(dir.path())
                .with_allowed_control_plane_endpoints(&["ftp://bad".into()])
                .is_err()
        );

        assert!(svc.graceful_drain(None, Duration::from_millis(20)).await);
        assert!(svc.is_draining());
        assert!(
            svc.graceful_drain(Some("http://127.0.0.1:1"), Duration::from_millis(20))
                .await
        );

        // Hold an active slot so drain times out and returns false.
        let svc_busy = mk_service(dir.path());
        let _active = ActiveSlotCounterGuard::enter_with_release_notify(
            &svc_busy.active_slots,
            &svc_busy.drain_notify,
            None,
        );
        assert!(
            !svc_busy
                .graceful_drain(None, Duration::from_millis(15))
                .await
        );
    }

    #[tokio::test]
    async fn materialize_workspace_rejects_dup_invalid_sha_empty_cp_and_symlink_collision() {
        let dir = tempfile::tempdir().unwrap();
        let svc = mk_service(dir.path());
        let valid_hex = hex::encode(Sha256::digest(b"hello"));
        svc.l1_cas.put_verified(&valid_hex, b"hello").unwrap();

        let dup_req = pb::ExecuteRemoteStepRequest {
            files: vec![
                pb::WorkspaceFileEntry {
                    path: "a.txt".into(),
                    sha256: valid_hex.clone(),
                    mode: 0o644,
                    symlink_target: String::new(),
                },
                pb::WorkspaceFileEntry {
                    path: "a.txt".into(),
                    sha256: valid_hex.clone(),
                    mode: 0o644,
                    symlink_target: String::new(),
                },
            ],
            ..Default::default()
        };
        assert_eq!(
            svc.materialize_workspace(&dup_req)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        let bad_sha_req = pb::ExecuteRemoteStepRequest {
            files: vec![pb::WorkspaceFileEntry {
                path: "b.txt".into(),
                sha256: "not-a-sha".into(),
                mode: 0o644,
                symlink_target: String::new(),
            }],
            ..Default::default()
        };
        assert_eq!(
            svc.materialize_workspace(&bad_sha_req)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        let missing_hex = "0".repeat(64);
        let empty_cp_req = pb::ExecuteRemoteStepRequest {
            files: vec![pb::WorkspaceFileEntry {
                path: "missing.txt".into(),
                sha256: missing_hex,
                mode: 0o644,
                symlink_target: String::new(),
            }],
            control_plane_endpoint: String::new(),
            ..Default::default()
        };
        assert_eq!(
            svc.materialize_workspace(&empty_cp_req)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );

        #[cfg(unix)]
        {
            let collision_req = pb::ExecuteRemoteStepRequest {
                files: vec![
                    pb::WorkspaceFileEntry {
                        path: "x".into(),
                        sha256: valid_hex,
                        mode: 0o644,
                        symlink_target: String::new(),
                    },
                    pb::WorkspaceFileEntry {
                        path: "x/link".into(),
                        sha256: String::new(),
                        mode: SYMLINK_UNIX_MODE,
                        symlink_target: "../other".into(),
                    },
                ],
                ..Default::default()
            };
            let collision_err = svc.materialize_workspace(&collision_req).await.unwrap_err();
            assert_eq!(collision_err.code(), tonic::Code::Internal);
        }
    }

    #[tokio::test]
    async fn execute_remote_step_rejects_bad_json_non_utf8_diff_and_oversized_seed() {
        let dir = tempfile::tempdir().unwrap();
        let svc = mk_service(dir.path());

        let bad_json = pb::ExecuteRemoteStepRequest {
            step_spec_json: "{invalid".into(),
            ..Default::default()
        };
        assert_eq!(
            svc.execute_remote_step(Request::new(bad_json))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        let valid_step_json = serde_json::json!({
            "id": "s",
            "command": ["true"]
        })
        .to_string();

        let non_utf8 = pb::ExecuteRemoteStepRequest {
            step_spec_json: valid_step_json.clone(),
            has_unified_diff: true,
            unified_diff: vec![0xff, 0xfe],
            ..Default::default()
        };
        assert_eq!(
            svc.execute_remote_step(Request::new(non_utf8))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        let big_seed = pb::ExecuteRemoteStepRequest {
            step_spec_json: valid_step_json.clone(),
            has_mutant_cache: true,
            mutant_cache_seed: vec![0u8; sumex_runner::MAX_MUTANT_CACHE_SEED_BYTES + 1],
            ..Default::default()
        };
        assert_eq!(
            svc.execute_remote_step(Request::new(big_seed))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        let synth_tok = format!("ghs_{}", "w".repeat(36));
        let non_release_env = pb::ExecuteRemoteStepRequest {
            step_spec_json: valid_step_json,
            ephemeral_release_env: HashMap::from([("GH_TOKEN".into(), synth_tok.clone())]),
            ..Default::default()
        };
        assert_eq!(
            svc.execute_remote_step(Request::new(non_release_env))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );

        let release_step_json = serde_json::json!({
            "id": "rel",
            "stage": "release",
            "isolation": "ephemeral_vm",
            "cache_policy": "disabled",
            "env_allowlist": ["GH_TOKEN"],
            "command": ["/usr/bin/env"]
        })
        .to_string();
        let bad_key_env = pb::ExecuteRemoteStepRequest {
            step_spec_json: release_step_json.clone(),
            ephemeral_release_env: HashMap::from([("OTHER_KEY".into(), "val".into())]),
            ..Default::default()
        };
        assert_eq!(
            svc.execute_remote_step(Request::new(bad_key_env))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let ok_rel_env = pb::ExecuteRemoteStepRequest {
            step_spec_json: release_step_json,
            ephemeral_release_env: HashMap::from([
                ("GH_TOKEN".into(), synth_tok),
                ("GH_REPO".into(), "fike/uirapia".into()),
            ]),
            ..Default::default()
        };
        let ok_resp = svc
            .execute_remote_step(Request::new(ok_rel_env))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(ok_resp.exit_code, 0);
        let ok_stdout = String::from_utf8_lossy(&ok_resp.stdout);
        assert!(
            ok_stdout.contains("GH_REPO=fike/uirapia"),
            "expected authoritative_release env injection, got: {ok_stdout}"
        );
    }

    #[test]
    fn collect_declared_outputs_with_limit_covers_empty_bad_glob_dir_skip_and_dedup() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            collect_declared_outputs_with_limit(dir.path(), &[], 1024).unwrap(),
            (Vec::new(), Vec::new())
        );
        assert_eq!(
            collect_declared_outputs_with_limit(dir.path(), &["../escape".into()], 1024)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        std::fs::create_dir_all(dir.path().join("out/nested")).unwrap();
        std::fs::write(dir.path().join("out/a.bin"), b"dup-bytes").unwrap();
        std::fs::write(dir.path().join("out/nested/b.bin"), b"dup-bytes").unwrap();
        let (files, blobs) =
            collect_declared_outputs_with_limit(dir.path(), &["out/**".into()], 1024).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(blobs.len(), 1);
        assert_eq!(files.first().map(|f| f.path.as_str()), Some("out/a.bin"));
        assert_eq!(
            files.get(1).map(|f| f.path.as_str()),
            Some("out/nested/b.bin")
        );
        assert_eq!(
            files.first().map(|f| f.sha256.as_str()),
            files.get(1).map(|f| f.sha256.as_str())
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn issue_453_materialize_workspace_uses_writable_drop_without_owner_pid_marker() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let svc = mk_service(dir.path());
        let (ws_dir, _, _) = svc
            .materialize_workspace(&pb::ExecuteRemoteStepRequest::default())
            .await
            .unwrap();
        let ws_path = ws_dir.path().to_path_buf();
        assert!(!ws_path.join(".sumex-owner-pid").exists());

        let ro_sub = ws_path.join("go-mod");
        std::fs::create_dir_all(&ro_sub).unwrap();
        let ro_file = ro_sub.join("mod.txt");
        std::fs::write(&ro_file, b"ro").unwrap();
        std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&ro_sub, std::fs::Permissions::from_mode(0o555)).unwrap();
        drop(ws_dir);
        assert!(!ws_path.exists());
    }
}
