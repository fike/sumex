use crate::engine::pb;
use anyhow::{Context, Result};
use async_trait::async_trait;
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use sumex_core::cas::unix_now_ms;
use sumex_core::{
    CasStore, IsolationTier, Sha256Digest, Stage, StepSpec, WorkspaceFileIndex, WorkspaceRelPath,
};
use sumex_runner::{RunnerError, SandboxRunner, StepDispatchContext, StepExecutionOutput};
use tokio::sync::{Notify, Semaphore};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use tonic::{Request, Response, Status};
use tracing::{debug, info, warn};
use ulid::Ulid;
use walkdir::WalkDir;

pub const MAX_GRPC_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
const MAX_FETCH_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SINGLE_FETCH_BLOB_BYTES: usize = MAX_GRPC_MESSAGE_BYTES - 1024 * 1024;
const MAX_FETCH_REQUEST_BYTES: usize = 1024 * 1024;
const VIRTUAL_NODES_PER_WORKER: usize = 64;
const FETCH_BATCH_SIZE: usize = 128;
const GRPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const GRPC_TCP_KEEPALIVE: Duration = Duration::from_secs(30);
const GRPC_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);
const GRPC_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const REGISTRY_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const FETCH_BLOBS_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const PING_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_EXECUTE_RPC_OVERHEAD: Duration = Duration::from_secs(30);
const MAX_EXECUTE_RPC_TIMEOUT: Duration = Duration::from_secs(3600);
const MIN_EXECUTE_RPC_TIMEOUT: Duration = Duration::from_millis(50);
pub const DEFAULT_CLUSTER_NO_WORKER_TIMEOUT_SECS: u64 = 600;
pub const DEFAULT_CLUSTER_QUEUE_TIMEOUT_SECS: u64 = 1800;
pub const DEFAULT_K8S_CLAIM_TIMEOUT_SECS: u64 = 120;

/// Applies bounded connect/RPC timeouts and TCP/HTTP2 keepalive defaults to a Tonic `Endpoint`.
pub fn apply_grpc_endpoint_defaults(endpoint: Endpoint, rpc_timeout: Duration) -> Endpoint {
    endpoint
        .connect_timeout(GRPC_CONNECT_TIMEOUT)
        .timeout(rpc_timeout)
        .tcp_keepalive(Some(GRPC_TCP_KEEPALIVE))
        .http2_keep_alive_interval(GRPC_HTTP2_KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(GRPC_HTTP2_KEEP_ALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
}

const MAX_CONTROL_PLANE_CLIENTS: usize = 16;

/// Validates a Kubernetes RFC 1123 DNS label (`namespace`, `warm_pool`, `sandbox.name`).
pub fn validate_k8s_dns_label(value: &str, field: &str) -> Result<()> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        anyhow::bail!("invalid Kubernetes {field} '{value}': must be 1..=63 characters");
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !bytes.first().copied().is_some_and(is_alnum) || !bytes.last().copied().is_some_and(is_alnum)
    {
        anyhow::bail!("invalid Kubernetes {field} '{value}': must start and end with [a-z0-9]");
    }
    if !bytes.iter().all(|&b| is_alnum(b) || b == b'-') {
        anyhow::bail!(
            "invalid Kubernetes {field} '{value}': must contain only lowercase [a-z0-9-]"
        );
    }
    Ok(())
}

fn is_loopback_host(url: &reqwest::Url) -> bool {
    match url.host() {
        Some(url_host) => match url_host.to_string().as_str() {
            "localhost" | "LOCALHOST" => true,
            raw => {
                let unbracketed = raw
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(raw);
                unbracketed
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            }
        },
        None => false,
    }
}

/// Validates `--k8s-api-url`: requires `https://` (or loopback-only `http://`), no userinfo/query/fragment.
pub fn validate_k8s_api_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .with_context(|| format!("invalid Kubernetes API URL '{trimmed}'"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("Kubernetes API URL must not contain userinfo credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        anyhow::bail!("Kubernetes API URL must not contain query parameters or fragments");
    }
    if parsed.host_str().is_none() {
        anyhow::bail!("Kubernetes API URL must include a host");
    }
    match parsed.scheme() {
        "https" => Ok(trimmed.trim_end_matches('/').to_string()),
        "http" if is_loopback_host(&parsed) => Ok(trimmed.trim_end_matches('/').to_string()),
        "http" => anyhow::bail!(
            "refusing plaintext http:// Kubernetes API URL '{trimmed}' for non-loopback host; use https://"
        ),
        other => anyhow::bail!("unsupported Kubernetes API URL scheme '{other}' (expected https)"),
    }
}

/// Validates a gRPC endpoint URL (`http://` or `https://`, or strictly `https://` when TLS is required).
pub fn validate_grpc_endpoint_url(raw: &str, require_tls: bool) -> Result<String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .with_context(|| format!("invalid gRPC endpoint URL '{trimmed}'"))?;
    let scheme = parsed.scheme();
    if require_tls {
        if scheme != "https" {
            anyhow::bail!("gRPC endpoint '{trimmed}' must use https:// when TLS is enabled");
        }
    } else if scheme != "http" && scheme != "https" {
        anyhow::bail!("unsupported gRPC endpoint scheme '{scheme}' (expected http or https)");
    }
    if parsed.host_str().is_none() {
        anyhow::bail!("gRPC endpoint '{trimmed}' must include a host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("gRPC endpoint '{trimmed}' must not contain userinfo credentials");
    }
    if parsed.path() != "" && parsed.path() != "/" {
        anyhow::bail!("gRPC endpoint '{trimmed}' must not contain a URL path");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        anyhow::bail!("gRPC endpoint '{trimmed}' must not contain query parameters or fragments");
    }
    Ok(trimmed.to_string())
}

fn normalize_endpoint_origin(raw: &str, require_tls: bool) -> Result<(String, String, u16)> {
    let clean = validate_grpc_endpoint_url(raw, require_tls)?;
    let parsed = reqwest::Url::parse(&clean)
        .with_context(|| format!("invalid gRPC endpoint URL '{clean}'"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("gRPC endpoint '{clean}' missing host"))?
        .to_ascii_lowercase();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow::anyhow!("gRPC endpoint '{clean}' missing port"))?;
    Ok((parsed.scheme().to_ascii_lowercase(), host, port))
}

/// Validates that `pod_ip` is a literal IPv4 or IPv6 address (never a hostname/URL/userinfo).
pub fn validate_pod_ip(raw: &str) -> Result<std::net::IpAddr> {
    raw.trim()
        .parse::<std::net::IpAddr>()
        .with_context(|| format!("invalid Kubernetes pod IP '{raw}'"))
}

/// Applies hardened timeout, keepalive, and per-connection concurrency limits to Tonic gRPC servers.
pub fn apply_grpc_server_defaults(builder: tonic::transport::Server) -> tonic::transport::Server {
    builder
        .timeout(Duration::from_secs(1800))
        .http2_keepalive_interval(Some(Duration::from_secs(30)))
        .http2_keepalive_timeout(Some(Duration::from_secs(10)))
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .concurrency_limit_per_connection(64)
}

/// Configures a Tonic gRPC `Endpoint` with bounded connect/RPC timeouts and TCP/HTTP2 keepalive.
pub fn configure_grpc_endpoint(
    endpoint: &str,
    rpc_timeout: Duration,
) -> std::result::Result<Endpoint, tonic::transport::Error> {
    Ok(apply_grpc_endpoint_defaults(
        Endpoint::from_shared(endpoint.to_string())?,
        rpc_timeout,
    ))
}

/// Configures a Tonic gRPC `Endpoint` with bounded timeouts/keepalive and optional TLS / mTLS.
pub fn configure_grpc_endpoint_with_tls(
    endpoint: &str,
    rpc_timeout: Duration,
    client_tls: Option<&ClientTlsConfig>,
) -> Result<Endpoint> {
    crate::tls::enforce_tls_endpoint_scheme(endpoint, client_tls.is_some())?;
    let mut ep = apply_grpc_endpoint_defaults(
        Endpoint::from_shared(endpoint.to_string())
            .with_context(|| format!("invalid gRPC endpoint '{endpoint}'"))?,
        rpc_timeout,
    );
    if let Some(tls) = client_tls {
        ep = ep
            .tls_config(tls.clone())
            .with_context(|| format!("apply gRPC TLS config for '{endpoint}'"))?;
    }
    Ok(ep)
}

fn compute_execute_rpc_timeout(step_timeout_ms: u64, overhead: Duration) -> Duration {
    let max_ms = MAX_EXECUTE_RPC_TIMEOUT.as_millis() as u64;
    let step_dur = Duration::from_millis(step_timeout_ms.min(max_ms));
    step_dur
        .saturating_add(overhead)
        .clamp(MIN_EXECUTE_RPC_TIMEOUT, MAX_EXECUTE_RPC_TIMEOUT)
}

/// Formats a gRPC endpoint URL (`http(s)://<host>:<port>`), bracketing IPv6 literals.
pub fn format_grpc_endpoint(host_or_ip: &str, port: u16, tls_enabled: bool) -> String {
    let scheme = if tls_enabled { "https" } else { "http" };
    let trimmed = host_or_ip.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        let addr = std::net::SocketAddr::new(ip, port);
        return format!("{scheme}://{addr}");
    }
    if unbracketed.contains(':') {
        format!("{scheme}://[{unbracketed}]:{port}")
    } else {
        format!("{scheme}://{unbracketed}:{port}")
    }
}

/// Formats an HTTP endpoint URL (`http://<host>:<port>`), bracketing IPv6 literals.
pub fn format_http_endpoint(host_or_ip: &str, port: u16) -> String {
    format_grpc_endpoint(host_or_ip, port, false)
}

/// Formats a gRPC endpoint URL from a bound `SocketAddr`, mapping unspecified
/// `0.0.0.0` / `::` addresses to loopback (`127.0.0.1` / `[::1]`) and bracketing IPv6.
pub fn socket_addr_to_grpc_endpoint(addr: std::net::SocketAddr, tls_enabled: bool) -> String {
    let scheme = if tls_enabled { "https" } else { "http" };
    let resolved = match addr {
        std::net::SocketAddr::V4(v4) if v4.ip().is_unspecified() => std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            v4.port(),
        ),
        std::net::SocketAddr::V6(v6) if v6.ip().is_unspecified() => std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            v6.port(),
        ),
        other => other,
    };
    format!("{scheme}://{resolved}")
}

/// Formats an HTTP endpoint URL from a bound `SocketAddr`, mapping unspecified
/// `0.0.0.0` / `::` addresses to loopback (`127.0.0.1` / `[::1]`) and bracketing IPv6.
pub fn socket_addr_to_http_endpoint(addr: std::net::SocketAddr) -> String {
    socket_addr_to_grpc_endpoint(addr, false)
}

fn blob_chunk_wire_len(chunk: &pb::BlobChunk) -> usize {
    use prost::Message as _;
    let inner = chunk.encoded_len();
    1 + prost::length_delimiter_len(inner) + inner
}

fn build_budgeted_digest_batch(
    remaining: &VecDeque<String>,
    workspace_token: &str,
    max_digests: usize,
    max_request_bytes: usize,
) -> Vec<String> {
    let base_overhead = 2 + workspace_token.len() + 16;
    let mut batch = Vec::with_capacity(max_digests.min(remaining.len()));
    let mut used_bytes = base_overhead;
    for digest in remaining.iter().take(max_digests) {
        let entry_bytes = 2 + digest.len();
        if !batch.is_empty() && used_bytes.saturating_add(entry_bytes) > max_request_bytes {
            break;
        }
        used_bytes = used_bytes.saturating_add(entry_bytes);
        batch.push(digest.clone());
    }
    batch
}

/// Consistent hash ring mapping `repo_id` onto preferred remote workers.
#[derive(Debug, Clone, Default)]
pub struct ConsistentHashRing {
    ring: BTreeMap<u64, String>,
}

impl ConsistentHashRing {
    /// Rebuilds the hash ring from the given active `worker_ids`.
    pub fn rebuild(worker_ids: &[String]) -> Self {
        let mut ring = BTreeMap::new();
        for worker_id in worker_ids {
            for vnode in 0..VIRTUAL_NODES_PER_WORKER {
                let key = ring_hash(&format!("{worker_id}#v{vnode}"));
                ring.insert(key, worker_id.clone());
            }
        }
        Self { ring }
    }

    /// Returns candidate worker IDs ordered by ring affinity starting at `repo_id`'s hash.
    pub fn preference_order(&self, repo_id: &str) -> Vec<String> {
        if self.ring.is_empty() {
            return Vec::new();
        }
        let target = ring_hash(repo_id);
        let mut ordered = Vec::new();
        let mut seen = HashSet::new();

        for (_, wid) in self.ring.range(target..).chain(self.ring.range(..target)) {
            if seen.insert(wid.clone()) {
                ordered.push(wid.clone());
            }
        }
        ordered
    }
}

fn ring_hash(key: &str) -> u64 {
    let digest = Sha256::digest(key.as_bytes());
    let bytes = digest
        .as_slice()
        .first_chunk::<8>()
        .copied()
        .unwrap_or([0u8; 8]);
    u64::from_be_bytes(bytes)
}

/// CPU and memory demand declared by a `StepSpec` for weighted cluster scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepResourceDemand {
    pub vcpus: u32,
    pub memory_mb: u32,
}

impl Default for StepResourceDemand {
    fn default() -> Self {
        Self {
            vcpus: 1,
            memory_mb: 512,
        }
    }
}

impl StepResourceDemand {
    pub fn from_step(step: &StepSpec) -> Self {
        Self {
            vcpus: u32::from(step.resources.vcpus).max(1),
            memory_mb: step.resources.memory_mb.max(1),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WorkerInfo {
    pub worker_id: String,
    pub endpoint: String,
    pub pool: String,
    pub backend: String,
    pub max_slots: u32,
    pub in_flight: u32,
    pub capacity_vcpus: u32,
    pub used_vcpus: u32,
    pub capacity_memory_mb: u32,
    pub used_memory_mb: u32,
    pub l1_cached_blobs: u64,
    pub last_seen_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerStatusDto {
    pub worker_id: String,
    pub endpoint: String,
    pub pool: String,
    pub backend: String,
    pub max_slots: u32,
    pub in_flight: u32,
    pub capacity_vcpus: u32,
    pub used_vcpus: u32,
    pub capacity_memory_mb: u32,
    pub used_memory_mb: u32,
    pub l1_cached_blobs: u64,
    pub age_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterStatusSnapshot {
    pub queued_steps: u64,
    pub total_workers: usize,
    pub total_slots: u32,
    pub in_flight_slots: u32,
    pub total_vcpus: u32,
    pub used_vcpus: u32,
    pub total_memory_mb: u32,
    pub used_memory_mb: u32,
    pub workers: Vec<WorkerStatusDto>,
}

struct WorkspaceBlobSource {
    workspace_root: Option<PathBuf>,
    files_by_hash: HashMap<String, PathBuf>,
}

struct ActiveLease {
    worker_id: String,
    generation: u64,
    vcpus: u32,
    memory_mb: u32,
}

struct WorkerGenerationState {
    generation: u64,
    endpoint: String,
    boot_nonce: String,
    l1_cached_blobs: u64,
}

struct WorkerPoolState {
    workers: HashMap<String, WorkerInfo>,
    worker_generations: HashMap<String, WorkerGenerationState>,
    active_leases: HashMap<u64, ActiveLease>,
    next_generation: u64,
    next_lease_id: u64,
}

impl WorkerPoolState {
    fn new() -> Self {
        Self {
            workers: HashMap::new(),
            worker_generations: HashMap::new(),
            active_leases: HashMap::new(),
            next_generation: 1,
            next_lease_id: 1,
        }
    }

    fn prune_idle_generations(&mut self) {
        let workers = &self.workers;
        let active_leases = &self.active_leases;
        self.worker_generations.retain(|wid, _| {
            workers.contains_key(wid) || active_leases.values().any(|l| l.worker_id == *wid)
        });
    }

    fn prune_expired(&mut self, now: u64, ttl: u64) -> bool {
        let prev = self.workers.len();
        self.workers
            .retain(|_, w| now.saturating_sub(w.last_seen_unix_ms) <= ttl);
        let evicted = self.workers.len() < prev;
        if evicted {
            self.prune_idle_generations();
        }
        evicted
    }

    fn reserved_for(&self, worker_id: &str, generation: u64) -> (u32, u32, u32) {
        self.active_leases
            .values()
            .fold((0u32, 0u32, 0u32), |(slots, vcpus, mem), lease| {
                if lease.worker_id == worker_id && lease.generation == generation {
                    (
                        slots.saturating_add(1),
                        vcpus.saturating_add(lease.vcpus),
                        mem.saturating_add(lease.memory_mb),
                    )
                } else {
                    (slots, vcpus, mem)
                }
            })
    }
}

struct QueuedWaiter {
    ticket_id: u64,
    pool: String,
    demand: StepResourceDemand,
}

/// Control-plane registry tracking remote workers, active run workspaces, and queued demand.
pub struct WorkerRegistry {
    heartbeat_ttl_ms: u64,
    state: Mutex<WorkerPoolState>,
    active_workspaces: RwLock<HashMap<String, WorkspaceBlobSource>>,
    cas: CasStore,
    queued_steps: AtomicU64,
    slot_notify: Notify,
    wait_queue: Mutex<VecDeque<QueuedWaiter>>,
    next_waiter_id: AtomicU64,
    topology_version: AtomicU64,
}

impl WorkerRegistry {
    pub fn new(cas: CasStore, heartbeat_ttl_ms: u64) -> Self {
        Self {
            heartbeat_ttl_ms: heartbeat_ttl_ms.max(1_000),
            state: Mutex::new(WorkerPoolState::new()),
            active_workspaces: RwLock::new(HashMap::new()),
            cas,
            queued_steps: AtomicU64::new(0),
            slot_notify: Notify::new(),
            wait_queue: Mutex::new(VecDeque::new()),
            next_waiter_id: AtomicU64::new(1),
            topology_version: AtomicU64::new(0),
        }
    }

    pub fn register_worker(&self, req: &pb::RegisterWorkerRequest) {
        let now = unix_now_ms();
        let pool = if req.pool.trim().is_empty() {
            "warm".to_string()
        } else {
            req.pool.trim().to_string()
        };
        let max_slots = req.max_slots.max(1);
        let capacity_vcpus = if req.capacity_vcpus == 0 {
            max_slots
        } else {
            req.capacity_vcpus
        };
        let capacity_memory_mb = if req.capacity_memory_mb == 0 {
            max_slots.saturating_mul(2048)
        } else {
            req.capacity_memory_mb
        };
        let mut topology_changed = false;
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let (generation, preserved_l1) = match state.worker_generations.get(&req.worker_id) {
                Some(prev)
                    if prev.endpoint == req.endpoint && prev.boot_nonce == req.boot_nonce =>
                {
                    let l1 = state
                        .workers
                        .get(&req.worker_id)
                        .map(|w| w.l1_cached_blobs)
                        .unwrap_or(prev.l1_cached_blobs);
                    (prev.generation, l1)
                }
                Some(prev) => {
                    let prev_gen = prev.generation;
                    topology_changed = true;
                    state
                        .active_leases
                        .retain(|_, l| !(l.worker_id == req.worker_id && l.generation == prev_gen));
                    let next_gen = state.next_generation;
                    state.next_generation = state.next_generation.saturating_add(1);
                    (next_gen, 0)
                }
                None => {
                    if state.workers.contains_key(&req.worker_id) {
                        topology_changed = true;
                    }
                    let next_gen = state.next_generation;
                    state.next_generation = state.next_generation.saturating_add(1);
                    (next_gen, 0)
                }
            };
            let (in_flight, used_vcpus, used_memory_mb) =
                state.reserved_for(&req.worker_id, generation);
            let info = WorkerInfo {
                worker_id: req.worker_id.clone(),
                endpoint: req.endpoint.clone(),
                pool,
                backend: req.backend.clone(),
                max_slots,
                in_flight,
                capacity_vcpus,
                used_vcpus,
                capacity_memory_mb,
                used_memory_mb,
                l1_cached_blobs: preserved_l1,
                last_seen_unix_ms: now,
            };
            state.workers.insert(req.worker_id.clone(), info);
            state.worker_generations.insert(
                req.worker_id.clone(),
                WorkerGenerationState {
                    generation,
                    endpoint: req.endpoint.clone(),
                    boot_nonce: req.boot_nonce.clone(),
                    l1_cached_blobs: preserved_l1,
                },
            );
        }
        if topology_changed {
            self.topology_version.fetch_add(1, Ordering::Release);
        }
        self.slot_notify.notify_waiters();
    }

    pub fn heartbeat(&self, req: &pb::HeartbeatRequest) -> bool {
        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.prune_expired(now, ttl) {
            self.topology_version.fetch_add(1, Ordering::Release);
        }
        if let Some(w) = state.workers.get_mut(&req.worker_id) {
            w.l1_cached_blobs = req.l1_cached_blobs;
            w.last_seen_unix_ms = now;
            if let Some(gen_state) = state.worker_generations.get_mut(&req.worker_id) {
                gen_state.l1_cached_blobs = req.l1_cached_blobs;
            }
            return true;
        }
        false
    }

    pub fn deregister_worker(&self, worker_id: &str) -> bool {
        self.deregister_worker_with_guard(worker_id, None)
    }

    /// Deregisters `worker_id` only if its active registration generation matches `generation`,
    /// preventing stale RPC failures from evicting a newer worker generation.
    pub fn deregister_worker_if_generation(&self, worker_id: &str, generation: u64) -> bool {
        self.deregister_worker_with_guard(worker_id, Some(generation))
    }

    fn deregister_worker_with_guard(
        &self,
        worker_id: &str,
        expected_generation: Option<u64>,
    ) -> bool {
        let removed = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(expected_gen) = expected_generation
                && state
                    .worker_generations
                    .get(worker_id)
                    .map(|g| g.generation)
                    != Some(expected_gen)
            {
                return false;
            }
            let removed = state.workers.remove(worker_id).is_some();
            if removed {
                state.prune_idle_generations();
            }
            removed
        };
        if removed {
            self.topology_version.fetch_add(1, Ordering::Release);
            self.slot_notify.notify_waiters();
        }
        removed
    }

    pub fn register_workspace(
        self: &Arc<Self>,
        token: String,
        files_by_hash: HashMap<String, PathBuf>,
    ) -> WorkspaceGuard {
        self.register_workspace_inner(token, None, files_by_hash)
    }

    pub fn register_workspace_confined(
        self: &Arc<Self>,
        token: String,
        workspace_root: &Path,
        files_by_hash: HashMap<String, PathBuf>,
    ) -> WorkspaceGuard {
        let canon_root =
            std::fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
        let normalized: HashMap<String, PathBuf> = files_by_hash
            .into_iter()
            .map(|(k, v)| {
                let rel = v
                    .strip_prefix(workspace_root)
                    .or_else(|_| v.strip_prefix(&canon_root))
                    .map(Path::to_path_buf)
                    .unwrap_or(v);
                (k, rel)
            })
            .collect();
        self.register_workspace_inner(token, Some(canon_root), normalized)
    }

    fn register_workspace_inner(
        self: &Arc<Self>,
        token: String,
        workspace_root: Option<PathBuf>,
        files_by_hash: HashMap<String, PathBuf>,
    ) -> WorkspaceGuard {
        let normalized: HashMap<String, PathBuf> = files_by_hash
            .into_iter()
            .map(|(k, v)| (strip_sha256_prefix(&k).to_ascii_lowercase(), v))
            .collect();
        if let Ok(mut guard) = self.active_workspaces.write() {
            guard.insert(
                token.clone(),
                WorkspaceBlobSource {
                    workspace_root,
                    files_by_hash: normalized,
                },
            );
        }
        WorkspaceGuard {
            registry: self.clone(),
            token,
        }
    }

    pub async fn fetch_blobs(
        &self,
        workspace_token: &str,
        digests: &[String],
    ) -> Result<Vec<pb::BlobChunk>, Status> {
        self.fetch_blobs_with_budget(workspace_token, digests, MAX_FETCH_RESPONSE_BYTES)
            .await
    }

    async fn fetch_blobs_with_budget(
        &self,
        workspace_token: &str,
        digests: &[String],
        max_response_bytes: usize,
    ) -> Result<Vec<pb::BlobChunk>, Status> {
        if workspace_token.trim().is_empty() {
            return Err(Status::permission_denied(
                "invalid or expired workspace_token",
            ));
        }

        let mut normalized_digests = Vec::with_capacity(digests.len());
        let mut seen = HashSet::with_capacity(digests.len());
        for digest in digests {
            let hex = sumex_core::cas::validate_sha256_hex(digest)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
            if seen.insert(hex.clone()) {
                normalized_digests.push(hex);
            }
        }

        let (ws_root, paths): (Option<PathBuf>, Vec<(String, PathBuf)>) = {
            let guard = self
                .active_workspaces
                .read()
                .map_err(|_| Status::internal("workspace registry lock poisoned"))?;
            let source = guard
                .get(workspace_token)
                .ok_or_else(|| Status::permission_denied("invalid or expired workspace_token"))?;
            let mut resolved = Vec::with_capacity(normalized_digests.len());
            for hex in normalized_digests {
                let path = source.files_by_hash.get(&hex).cloned().ok_or_else(|| {
                    Status::not_found(format!("digest '{hex}' is not authorized for workspace"))
                })?;
                resolved.push((hex, path));
            }
            (source.workspace_root.clone(), resolved)
        };

        let mut chunks = Vec::new();
        let mut used_bytes = 0usize;
        for (hex_digest, path) in paths {
            let ws_root_clone = ws_root.clone();
            let expected_hex = hex_digest.clone();
            let maybe_bytes = tokio::task::spawn_blocking(move || {
                read_verified_blob_confined(
                    ws_root_clone,
                    path,
                    &expected_hex,
                    MAX_SINGLE_FETCH_BLOB_BYTES,
                )
            })
            .await
            .map_err(|_| Status::internal("FetchBlobs read task failed"))??;

            let bytes = match maybe_bytes {
                Some(data) => data,
                None => self
                    .cas
                    .get_blob(&format!("sha256:{hex_digest}"))
                    .await
                    .map_err(|e| Status::not_found(e.to_string()))?,
            };
            let chunk = pb::BlobChunk {
                sha256: hex_digest,
                data: bytes,
            };
            let wire_len = blob_chunk_wire_len(&chunk);
            if wire_len > MAX_SINGLE_FETCH_BLOB_BYTES {
                return Err(Status::resource_exhausted(format!(
                    "blob '{}' ({} bytes) exceeds unary FetchBlobs limit",
                    chunk.sha256,
                    chunk.data.len()
                )));
            }
            if !chunks.is_empty() && used_bytes.saturating_add(wire_len) > max_response_bytes {
                break;
            }
            used_bytes = used_bytes.saturating_add(wire_len);
            chunks.push(chunk);
        }
        Ok(chunks)
    }

    fn worker_load_milli(w: &WorkerInfo) -> u64 {
        let slot_load = (u64::from(w.in_flight) * 1024) / u64::from(w.max_slots.max(1));
        let cpu_load = (u64::from(w.used_vcpus) * 1024) / u64::from(w.capacity_vcpus.max(1));
        let mem_load =
            (u64::from(w.used_memory_mb) * 1024) / u64::from(w.capacity_memory_mb.max(1));
        slot_load.max(cpu_load).max(mem_load)
    }

    fn try_reserve_resources(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
    ) -> Option<WorkerSlotLease> {
        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.prune_expired(now, ttl) {
            self.topology_version.fetch_add(1, Ordering::Release);
        }
        self.try_reserve_resources_inner(&mut state, pool, repo_id, demand, None)
    }

    fn try_reserve_resources_inner(
        self: &Arc<Self>,
        state: &mut WorkerPoolState,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        exclude_worker: Option<&str>,
    ) -> Option<WorkerSlotLease> {
        let pool_ids: Vec<String> = state
            .workers
            .values()
            .filter(|w| pool == "*" || w.pool == pool)
            .filter(|w| exclude_worker != Some(w.worker_id.as_str()))
            .map(|w| w.worker_id.clone())
            .collect();
        if pool_ids.is_empty() {
            return None;
        }

        let ring = ConsistentHashRing::rebuild(&pool_ids);
        let candidates = ring.preference_order(repo_id);
        let req_vcpus = demand.vcpus.max(1);
        let req_mem = demand.memory_mb.max(1);

        let chosen = candidates
            .into_iter()
            .enumerate()
            .filter_map(|(rank, wid)| {
                let w = state.workers.get(&wid)?;
                if w.in_flight >= w.max_slots {
                    return None;
                }
                let fits_vcpu = w.used_vcpus.saturating_add(req_vcpus) <= w.capacity_vcpus;
                let fits_mem = w.used_memory_mb.saturating_add(req_mem) <= w.capacity_memory_mb;
                let (oversized_penalty, res_vcpus, res_mem) = if fits_vcpu && fits_mem {
                    (0u8, req_vcpus, req_mem)
                } else if w.in_flight == 0
                    && w.used_vcpus == 0
                    && w.used_memory_mb == 0
                    && (req_vcpus > w.capacity_vcpus || req_mem > w.capacity_memory_mb)
                {
                    // Oversized step exceeds a single worker's advertised capacity: run exclusively
                    // on a completely idle worker so pipelines do not deadlock, while still preferring
                    // larger workers (`oversized_penalty == 0`) when available.
                    (1u8, w.capacity_vcpus, w.capacity_memory_mb)
                } else {
                    return None;
                };
                let load_milli = Self::worker_load_milli(w);
                Some((oversized_penalty, load_milli, rank, wid, res_vcpus, res_mem))
            })
            .min_by_key(|(oversized, load_milli, rank, ..)| (*oversized, *load_milli, *rank));

        if let Some((_, _, _, wid, res_vcpus, res_mem)) = chosen {
            let endpoint = {
                let w = state.workers.get_mut(&wid)?;
                w.in_flight = w.in_flight.saturating_add(1);
                w.used_vcpus = w.used_vcpus.saturating_add(res_vcpus);
                w.used_memory_mb = w.used_memory_mb.saturating_add(res_mem);
                w.endpoint.clone()
            };
            let generation = state
                .worker_generations
                .get(&wid)
                .map(|g| g.generation)
                .unwrap_or(0);
            let lease_id = state.next_lease_id;
            state.next_lease_id = state.next_lease_id.saturating_add(1);
            state.active_leases.insert(
                lease_id,
                ActiveLease {
                    worker_id: wid.clone(),
                    generation,
                    vcpus: res_vcpus,
                    memory_mb: res_mem,
                },
            );
            return Some(WorkerSlotLease {
                registry: self.clone(),
                lease_id,
                generation,
                worker_id: wid,
                endpoint,
                reserved_vcpus: res_vcpus,
                reserved_memory_mb: res_mem,
            });
        }
        None
    }

    fn pools_match(a: &str, b: &str) -> bool {
        a == b || a == "*" || b == "*"
    }

    /// Reserves capacity for a queued waiter while preserving lock order (`wait_queue` -> `state`).
    /// On pools with `>= 2` healthy workers, if the pool head waiter is oversized for every worker,
    /// reserve only the single least-loaded worker for the head waiter so smaller non-oversized
    /// waiters behind it can backfill onto the remaining workers without starving the head waiter.
    fn try_reserve_for_waiter(
        self: &Arc<Self>,
        ticket_id: u64,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
    ) -> Option<WorkerSlotLease> {
        let q = self
            .wait_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let head = q.iter().find(|w| Self::pools_match(&w.pool, pool))?;
        let head_ticket = head.ticket_id;
        let head_pool = head.pool.clone();
        let head_demand = head.demand;

        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.prune_expired(now, ttl) {
            self.topology_version.fetch_add(1, Ordering::Release);
        }

        if head_ticket == ticket_id {
            return self.try_reserve_resources_inner(&mut state, pool, repo_id, demand, None);
        }

        let head_vcpus = head_demand.vcpus.max(1);
        let head_mem = head_demand.memory_mb.max(1);
        let head_pool_workers: Vec<&WorkerInfo> = state
            .workers
            .values()
            .filter(|w| head_pool == "*" || w.pool == head_pool)
            .collect();
        if head_pool_workers.len() < 2 {
            return None;
        }
        let head_is_oversized = head_pool_workers
            .iter()
            .all(|w| w.capacity_vcpus < head_vcpus || w.capacity_memory_mb < head_mem);
        if !head_is_oversized {
            return None;
        }

        let req_vcpus = demand.vcpus.max(1);
        let req_mem = demand.memory_mb.max(1);
        let waiter_fits_somewhere = state
            .workers
            .values()
            .filter(|w| pool == "*" || w.pool == pool)
            .any(|w| w.capacity_vcpus >= req_vcpus && w.capacity_memory_mb >= req_mem);
        if !waiter_fits_somewhere {
            return None;
        }

        let reserved_worker_id = head_pool_workers
            .iter()
            .min_by_key(|w| {
                (
                    w.in_flight,
                    Self::worker_load_milli(w),
                    w.worker_id.as_str(),
                )
            })
            .map(|w| w.worker_id.clone())?;
        self.try_reserve_resources_inner(
            &mut state,
            pool,
            repo_id,
            demand,
            Some(&reserved_worker_id),
        )
    }

    /// Reserves on the fast path only when no matching waiter is already queued, preventing
    /// newly arriving steps from starving queued waiters.
    fn try_reserve_fast_path(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
    ) -> Option<WorkerSlotLease> {
        let q = self
            .wait_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if q.iter().any(|w| Self::pools_match(&w.pool, pool)) {
            return None;
        }
        self.try_reserve_resources(pool, repo_id, demand)
    }

    async fn acquire_worker_resources_with_bounds(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        timeout: Duration,
        wait_while_workers_active: bool,
        max_queue_wait: Option<Duration>,
    ) -> Result<WorkerSlotLease, RunnerError> {
        if let Some(lease) = self.try_reserve_fast_path(pool, repo_id, demand) {
            return Ok(lease);
        }

        let queue_guard = QueueWaiterGuard::enter(self, pool, demand);
        let bounded_deadline = (!wait_while_workers_active).then(|| Instant::now() + timeout);
        let queue_deadline = if wait_while_workers_active {
            max_queue_wait.map(|d| Instant::now() + d)
        } else {
            None
        };
        let mut no_worker_since: Option<Instant> = None;

        loop {
            let notified = self.slot_notify.notified();
            tokio::pin!(notified);
            // Register with Notify before checking queue head / capacity so wakeups are never lost.
            notified.as_mut().enable();

            if let Some(lease) =
                self.try_reserve_for_waiter(queue_guard.ticket_id, pool, repo_id, demand)
            {
                drop(queue_guard);
                return Ok(lease);
            }

            let wait_for = if let Some(deadline) = bounded_deadline {
                let now = Instant::now();
                if now >= deadline {
                    return Err(RunnerError::Remote(format!(
                        "no ready worker available in pool '{pool}' within {}ms",
                        timeout.as_millis()
                    )));
                }
                (deadline - now).min(Duration::from_millis(200))
            } else {
                let active_workers = self.active_worker_count(pool);
                let now = Instant::now();
                let no_worker_remaining = if active_workers > 0 {
                    no_worker_since = None;
                    None
                } else {
                    let since = *no_worker_since.get_or_insert(now);
                    let elapsed = now.saturating_duration_since(since);
                    if elapsed >= timeout {
                        return Err(RunnerError::Remote(format!(
                            "no ready worker available in pool '{pool}' within {}ms (0 healthy workers registered)",
                            timeout.as_millis()
                        )));
                    }
                    Some(timeout - elapsed)
                };

                let queue_remaining = if let Some(q_deadline) = queue_deadline {
                    if now >= q_deadline {
                        return Err(format_queue_timeout_error(
                            pool,
                            max_queue_wait.unwrap_or_default(),
                            active_workers,
                            self.queued_steps.load(Ordering::Acquire),
                        ));
                    }
                    Some(q_deadline - now)
                } else {
                    None
                };

                [
                    Some(Duration::from_millis(200)),
                    no_worker_remaining,
                    queue_remaining,
                ]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(Duration::from_millis(200))
            };

            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(wait_for) => {}
            }
        }
    }

    pub async fn acquire_worker_slot(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        timeout: Duration,
    ) -> Result<WorkerSlotLease, RunnerError> {
        self.acquire_worker_resources(pool, repo_id, StepResourceDemand::default(), timeout)
            .await
    }

    /// Acquires worker capacity in FIFO order, failing if unavailable within `timeout`.
    pub async fn acquire_worker_resources(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        timeout: Duration,
    ) -> Result<WorkerSlotLease, RunnerError> {
        self.acquire_worker_resources_with_bounds(pool, repo_id, demand, timeout, false, None)
            .await
    }

    /// Queues in strict FIFO order while healthy workers exist in `pool`, failing only when zero
    /// healthy workers remain continuously for `no_worker_timeout`.
    pub async fn acquire_worker_resources_queued(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        no_worker_timeout: Duration,
    ) -> Result<WorkerSlotLease, RunnerError> {
        self.acquire_worker_resources_queued_bounded(pool, repo_id, demand, no_worker_timeout, None)
            .await
    }

    /// Queues in strict FIFO order while healthy workers exist in `pool`, enforcing both a
    /// continuous zero-worker timeout (`no_worker_timeout`) and an optional overall busy-queue
    /// deadline (`max_queue_wait`).
    pub async fn acquire_worker_resources_queued_bounded(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        no_worker_timeout: Duration,
        max_queue_wait: Option<Duration>,
    ) -> Result<WorkerSlotLease, RunnerError> {
        self.acquire_worker_resources_with_bounds(
            pool,
            repo_id,
            demand,
            no_worker_timeout,
            true,
            max_queue_wait,
        )
        .await
    }

    pub fn topology_version(&self) -> u64 {
        self.topology_version.load(Ordering::Acquire)
    }

    pub fn active_endpoints(&self) -> HashSet<String> {
        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.prune_expired(now, ttl) {
            self.topology_version.fetch_add(1, Ordering::Release);
        }
        state.workers.values().map(|w| w.endpoint.clone()).collect()
    }

    pub fn active_worker_count(&self, pool: &str) -> usize {
        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.prune_expired(now, ttl) {
            self.topology_version.fetch_add(1, Ordering::Release);
        }
        state
            .workers
            .values()
            .filter(|w| pool == "*" || w.pool == pool)
            .count()
    }

    pub fn snapshot(&self) -> ClusterStatusSnapshot {
        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let mut workers = Vec::new();
        let mut total_slots = 0u32;
        let mut in_flight_slots = 0u32;
        let mut total_vcpus = 0u32;
        let mut used_vcpus = 0u32;
        let mut total_memory_mb = 0u32;
        let mut used_memory_mb = 0u32;

        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.prune_expired(now, ttl) {
                self.topology_version.fetch_add(1, Ordering::Release);
            }
            for w in state.workers.values() {
                total_slots = total_slots.saturating_add(w.max_slots);
                in_flight_slots = in_flight_slots.saturating_add(w.in_flight);
                total_vcpus = total_vcpus.saturating_add(w.capacity_vcpus);
                used_vcpus = used_vcpus.saturating_add(w.used_vcpus);
                total_memory_mb = total_memory_mb.saturating_add(w.capacity_memory_mb);
                used_memory_mb = used_memory_mb.saturating_add(w.used_memory_mb);
                workers.push(WorkerStatusDto {
                    worker_id: w.worker_id.clone(),
                    endpoint: w.endpoint.clone(),
                    pool: w.pool.clone(),
                    backend: w.backend.clone(),
                    max_slots: w.max_slots,
                    in_flight: w.in_flight,
                    capacity_vcpus: w.capacity_vcpus,
                    used_vcpus: w.used_vcpus,
                    capacity_memory_mb: w.capacity_memory_mb,
                    used_memory_mb: w.used_memory_mb,
                    l1_cached_blobs: w.l1_cached_blobs,
                    age_ms: now.saturating_sub(w.last_seen_unix_ms),
                });
            }
        }
        workers.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));

        ClusterStatusSnapshot {
            queued_steps: self.queued_steps.load(Ordering::Acquire),
            total_workers: workers.len(),
            total_slots,
            in_flight_slots,
            total_vcpus,
            used_vcpus,
            total_memory_mb,
            used_memory_mb,
            workers,
        }
    }
}

pub struct WorkspaceGuard {
    registry: Arc<WorkerRegistry>,
    token: String,
}

impl Drop for WorkspaceGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.registry.active_workspaces.write() {
            guard.remove(&self.token);
        }
    }
}

pub struct WorkerSlotLease {
    registry: Arc<WorkerRegistry>,
    lease_id: u64,
    generation: u64,
    pub worker_id: String,
    pub endpoint: String,
    pub reserved_vcpus: u32,
    pub reserved_memory_mb: u32,
}

impl Drop for WorkerSlotLease {
    fn drop(&mut self) {
        {
            let mut state = self
                .registry
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(removed) = state.active_leases.remove(&self.lease_id) {
                let current_gen = state
                    .worker_generations
                    .get(&removed.worker_id)
                    .map(|g| g.generation);
                if current_gen == Some(self.generation)
                    && let Some(w) = state.workers.get_mut(&removed.worker_id)
                {
                    w.in_flight = w.in_flight.saturating_sub(1);
                    w.used_vcpus = w.used_vcpus.saturating_sub(removed.vcpus);
                    w.used_memory_mb = w.used_memory_mb.saturating_sub(removed.memory_mb);
                }
                state.prune_idle_generations();
            }
        }
        self.registry.slot_notify.notify_waiters();
    }
}

/// RAII guard that enqueues a FIFO waiter ticket on entry and removes it + notifies
/// remaining waiters on drop so cancelled or satisfied heads immediately promote the next waiter.
struct QueueWaiterGuard<'a> {
    registry: &'a WorkerRegistry,
    ticket_id: u64,
}

impl<'a> QueueWaiterGuard<'a> {
    fn enter(registry: &'a WorkerRegistry, pool: &str, demand: StepResourceDemand) -> Self {
        let mut q = registry
            .wait_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let ticket_id = registry.next_waiter_id.fetch_add(1, Ordering::Relaxed);
        q.push_back(QueuedWaiter {
            ticket_id,
            pool: pool.to_string(),
            demand,
        });
        registry.queued_steps.fetch_add(1, Ordering::AcqRel);
        Self {
            registry,
            ticket_id,
        }
    }
}

impl Drop for QueueWaiterGuard<'_> {
    fn drop(&mut self) {
        {
            let mut q = self
                .registry
                .wait_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(pos) = q.iter().position(|w| w.ticket_id == self.ticket_id) {
                q.remove(pos);
            }
            self.registry.queued_steps.fetch_sub(1, Ordering::AcqRel);
        }
        self.registry.slot_notify.notify_waiters();
    }
}

/// Attaches an `Authorization: Bearer <token>` header to an outgoing tonic `Request`.
pub fn with_bearer_auth<T>(msg: T, token: Option<&str>) -> Result<Request<T>, Status> {
    let mut req = Request::new(msg);
    if let Some(tok) = token {
        let header = format!("Bearer {tok}")
            .parse()
            .map_err(|e| Status::invalid_argument(format!("invalid bearer token metadata: {e}")))?;
        req.metadata_mut().insert("authorization", header);
    }
    Ok(req)
}

fn check_grpc_bearer_auth<T>(expected: Option<&str>, req: &Request<T>) -> Result<(), Status> {
    let auth = req
        .metadata()
        .get("authorization")
        .and_then(|v| v.to_str().ok());
    if crate::engine::verify_bearer_token(expected, auth) {
        Ok(())
    } else {
        Err(Status::unauthenticated("invalid or missing bearer token"))
    }
}

/// gRPC service exposed by `sumex-server` for worker registration, heartbeats, and CAS blob sync.
pub struct WorkerRegistryGrpcService {
    registry: Arc<WorkerRegistry>,
    auth_token: Option<String>,
    require_tls: bool,
}

impl WorkerRegistryGrpcService {
    pub fn new(registry: Arc<WorkerRegistry>) -> Self {
        Self {
            registry,
            auth_token: None,
            require_tls: false,
        }
    }

    pub fn with_auth_token(mut self, token: Option<String>) -> Self {
        self.auth_token = token;
        self
    }

    pub fn with_require_tls(mut self, require_tls: bool) -> Self {
        self.require_tls = require_tls;
        self
    }

    fn check_auth<T>(&self, req: &Request<T>) -> Result<(), Status> {
        check_grpc_bearer_auth(self.auth_token.as_deref(), req)
    }
}

#[tonic::async_trait]
impl pb::worker_registry_service_server::WorkerRegistryService for WorkerRegistryGrpcService {
    async fn register_worker(
        &self,
        request: Request<pb::RegisterWorkerRequest>,
    ) -> Result<Response<pb::RegisterWorkerResponse>, Status> {
        self.check_auth(&request)?;
        let req = request.into_inner();
        if req.worker_id.trim().is_empty() || req.endpoint.trim().is_empty() {
            return Err(Status::invalid_argument(
                "worker_id and endpoint are required",
            ));
        }
        validate_grpc_endpoint_url(&req.endpoint, self.require_tls)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        self.registry.register_worker(&req);
        info!(
            worker_id = %req.worker_id,
            endpoint = %req.endpoint,
            pool = %req.pool,
            backend = %req.backend,
            max_slots = req.max_slots,
            "registered remote worker"
        );
        Ok(Response::new(pb::RegisterWorkerResponse {
            accepted: true,
            heartbeat_ttl_ms: self.registry.heartbeat_ttl_ms,
        }))
    }

    async fn heartbeat(
        &self,
        request: Request<pb::HeartbeatRequest>,
    ) -> Result<Response<pb::HeartbeatResponse>, Status> {
        self.check_auth(&request)?;
        let req = request.into_inner();
        let ok = self.registry.heartbeat(&req);
        Ok(Response::new(pb::HeartbeatResponse { ok }))
    }

    async fn deregister_worker(
        &self,
        request: Request<pb::DeregisterWorkerRequest>,
    ) -> Result<Response<pb::DeregisterWorkerResponse>, Status> {
        self.check_auth(&request)?;
        let req = request.into_inner();
        let ok = self.registry.deregister_worker(&req.worker_id);
        info!(worker_id = %req.worker_id, existed = ok, "deregistered remote worker");
        Ok(Response::new(pb::DeregisterWorkerResponse { ok }))
    }

    async fn fetch_blobs(
        &self,
        request: Request<pb::FetchBlobsRequest>,
    ) -> Result<Response<pb::FetchBlobsResponse>, Status> {
        self.check_auth(&request)?;
        let req = request.into_inner();
        let blobs = self
            .registry
            .fetch_blobs(&req.workspace_token, &req.sha256_digests)
            .await?;
        Ok(Response::new(pb::FetchBlobsResponse { blobs }))
    }
}

const SYMLINK_UNIX_MODE: u32 = 0o120000;

/// Validates and normalizes a workspace-relative path, rejecting traversal or absolute paths.
pub fn sanitize_rel_path(raw: &str) -> Result<PathBuf, RunnerError> {
    WorkspaceRelPath::parse(raw)
        .map(WorkspaceRelPath::into_path_buf)
        .map_err(|e| RunnerError::Remote(e.to_string()))
}

/// Validates that a symlink's target is non-empty, relative, and lexically confined within `workspace_root`.
pub fn sanitize_symlink_target(
    link_rel_path: &Path,
    raw_target: &str,
) -> Result<PathBuf, RunnerError> {
    if raw_target.is_empty() || raw_target.contains('\0') {
        return Err(RunnerError::Remote(format!(
            "invalid symlink target '{raw_target}' for '{}'",
            link_rel_path.display()
        )));
    }
    let mut depth: usize = link_rel_path
        .parent()
        .map(|p| {
            p.components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count()
        })
        .unwrap_or(0);
    for comp in Path::new(raw_target).components() {
        match comp {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => {
                let Some(next) = depth.checked_sub(1) else {
                    return Err(RunnerError::Remote(format!(
                        "symlink target '{raw_target}' for '{}' escapes workspace root",
                        link_rel_path.display()
                    )));
                };
                depth = next;
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(RunnerError::Remote(format!(
                    "absolute symlink target '{raw_target}' not permitted for '{}'",
                    link_rel_path.display()
                )));
            }
        }
    }
    Ok(PathBuf::from(raw_target))
}

const MAX_SYMLINK_HOPS: usize = 40;

/// Validates the manifest-level symlink graph across all relative symlinks before materialization,
/// following chained symlink hops up to `MAX_SYMLINK_HOPS` (40) and rejecting cycles or any chain
/// whose resolved depth drops below workspace root `0`.
pub fn validate_workspace_symlink_graph(
    symlinks: &HashMap<PathBuf, PathBuf>,
) -> Result<(), RunnerError> {
    for link_rel in symlinks.keys() {
        let Some(initial_target) = symlinks.get(link_rel) else {
            continue;
        };
        let mut cur: Vec<std::ffi::OsString> = link_rel
            .parent()
            .map(|p| {
                p.components()
                    .filter_map(|c| match c {
                        Component::Normal(seg) => Some(seg.to_os_string()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut pending: VecDeque<Component<'_>> = initial_target.components().collect();
        let mut hops = 1usize;

        while let Some(comp) = pending.pop_front() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if cur.pop().is_none() {
                        return Err(RunnerError::Remote(format!(
                            "chained symlink '{}' escapes workspace root",
                            link_rel.display()
                        )));
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(RunnerError::Remote(format!(
                        "symlink '{}' resolves to absolute path",
                        link_rel.display()
                    )));
                }
                Component::Normal(seg) => {
                    cur.push(seg.to_os_string());
                    let cur_path: PathBuf = cur.iter().collect();
                    if let Some(next_target) = symlinks.get(&cur_path) {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(RunnerError::Remote(format!(
                                "symlink loop or excessive chain depth (> {MAX_SYMLINK_HOPS}) resolving '{}'",
                                link_rel.display()
                            )));
                        }
                        cur.pop();
                        for c in next_target.components().rev() {
                            pending.push_front(c);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn ensure_no_symlink_ancestors(ws_root: &Path, rel: &Path) -> Result<(), RunnerError> {
    let mut cur = ws_root.to_path_buf();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            if let Component::Normal(seg) = comp {
                cur.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    return Err(RunnerError::Remote(format!(
                        "refusing to traverse symlink parent component '{}'",
                        cur.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn strip_sha256_prefix(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

/// Worker-local content-addressable store avoiding repeated transfers across incremental runs.
pub struct L1CasStore {
    root_dir: PathBuf,
    objects_dir: PathBuf,
    objects_cap_dir: cap_std::fs::Dir,
    blob_count: AtomicU64,
    publish_lock: std::sync::Mutex<()>,
}

impl L1CasStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root_dir = root.as_ref().to_path_buf();
        let objects_dir = root_dir.join("l1-cas").join("objects");
        std::fs::create_dir_all(&objects_dir)?;
        let objects_cap_dir =
            cap_std::fs::Dir::open_ambient_dir(&objects_dir, cap_std::ambient_authority())
                .with_context(|| format!("open L1 CAS objects dir {}", objects_dir.display()))?;
        let count = WalkDir::new(&objects_dir)
            .into_iter()
            .flatten()
            .filter(|e| {
                e.file_type().is_file() && !e.file_name().to_string_lossy().contains(".tmp.")
            })
            .count() as u64;
        Ok(Self {
            root_dir,
            objects_dir,
            objects_cap_dir,
            blob_count: AtomicU64::new(count),
            publish_lock: std::sync::Mutex::new(()),
        })
    }

    pub fn workspaces_dir(&self) -> PathBuf {
        self.root_dir.join("workspaces")
    }

    pub fn blob_count(&self) -> u64 {
        self.blob_count.load(Ordering::Relaxed)
    }

    /// Reaps orphaned `workspaces/step-*` directories and `l1-cas/objects/**.tmp.*` files older than `min_age`.
    /// Never follows symlinks. Returns `(swept_workspaces, swept_tmp_files)`.
    pub fn sweep_stale_artifacts(&self, min_age: Duration) -> (usize, usize) {
        let mut swept_ws = 0usize;
        let ws_dir = self.workspaces_dir();
        if let Ok(entries) = std::fs::read_dir(&ws_dir) {
            for entry in entries.flatten() {
                if !entry.file_name().to_string_lossy().starts_with("step-") {
                    continue;
                }
                let path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.file_type().is_dir() {
                    continue;
                }
                let is_old = meta
                    .modified()
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .is_some_and(|age| age >= min_age);
                if is_old && std::fs::remove_dir_all(&path).is_ok() {
                    swept_ws = swept_ws.saturating_add(1);
                }
            }
        }

        let mut swept_tmp = 0usize;
        if let Ok(shards) = std::fs::read_dir(&self.objects_dir) {
            for shard in shards.flatten() {
                let shard_path = shard.path();
                let Ok(smeta) = std::fs::symlink_metadata(&shard_path) else {
                    continue;
                };
                if !smeta.file_type().is_dir() {
                    continue;
                }
                let Ok(files) = std::fs::read_dir(&shard_path) else {
                    continue;
                };
                for file in files.flatten() {
                    if !file.file_name().to_string_lossy().contains(".tmp.") {
                        continue;
                    }
                    let fpath = file.path();
                    let Ok(fmeta) = std::fs::symlink_metadata(&fpath) else {
                        continue;
                    };
                    if !fmeta.file_type().is_file() {
                        continue;
                    }
                    let is_old = fmeta
                        .modified()
                        .ok()
                        .and_then(|m| m.elapsed().ok())
                        .is_some_and(|age| age >= min_age);
                    if is_old && std::fs::remove_file(&fpath).is_ok() {
                        swept_tmp = swept_tmp.saturating_add(1);
                    }
                }
            }
        }

        (swept_ws, swept_tmp)
    }

    fn normalize_digest(digest: &str) -> Result<Sha256Digest, RunnerError> {
        Sha256Digest::parse(digest).map_err(|e| RunnerError::Remote(e.to_string()))
    }

    pub fn object_path(&self, digest: &str) -> Result<PathBuf, RunnerError> {
        let parsed = Self::normalize_digest(digest)?;
        Ok(self.objects_dir.join(parsed.relative_object_path()))
    }

    pub fn has(&self, digest: &str) -> Result<bool, RunnerError> {
        let parsed = Self::normalize_digest(digest)?;
        Ok(self.objects_cap_dir.exists(parsed.relative_object_path()))
    }

    pub fn get(&self, digest: &str) -> Result<Vec<u8>, RunnerError> {
        let expected = Self::normalize_digest(digest)?;
        let bytes = self.objects_cap_dir.read(expected.relative_object_path())?;
        let actual = hex::encode(Sha256::digest(&bytes));
        if actual != expected.hex() {
            return Err(RunnerError::Remote(format!(
                "CAS digest mismatch: expected {}, got {actual}",
                expected.hex()
            )));
        }
        Ok(bytes)
    }

    pub fn put_verified(&self, expected_digest: &str, data: &[u8]) -> Result<(), RunnerError> {
        let expected = Self::normalize_digest(expected_digest)?;
        let actual = hex::encode(Sha256::digest(data));
        if actual != expected.hex() {
            return Err(RunnerError::Remote(format!(
                "CAS digest mismatch: expected {}, got {actual}",
                expected.hex()
            )));
        }
        let rel_path = expected.relative_object_path();
        if self.objects_cap_dir.exists(&rel_path) {
            return Ok(());
        }
        self.objects_cap_dir
            .create_dir_all(expected.shard_prefix())?;
        let tmp_rel = PathBuf::from(expected.shard_prefix()).join(format!(
            "{}.tmp.{}",
            expected.hex(),
            Ulid::generate()
        ));
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut tmp_file = self.objects_cap_dir.open_with(&tmp_rel, &opts)?;
        let write_res = (|| -> std::io::Result<()> {
            tmp_file.write_all(data)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let std_file = tmp_file.into_std();
                std_file.set_permissions(std::fs::Permissions::from_mode(0o444))?;
                std_file.sync_all()?;
            }
            #[cfg(not(unix))]
            {
                tmp_file.sync_all()?;
            }
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = self.objects_cap_dir.remove_file(&tmp_rel);
            return Err(err.into());
        }
        let shard_dir = self.objects_dir.join(expected.shard_prefix());
        match self
            .objects_cap_dir
            .hard_link(&tmp_rel, &self.objects_cap_dir, &rel_path)
        {
            Ok(()) => {
                let _ = self.objects_cap_dir.remove_file(&tmp_rel);
                if let Ok(dir) = std::fs::File::open(&shard_dir) {
                    let _ = dir.sync_all();
                }
                self.blob_count.fetch_add(1, Ordering::Relaxed);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = self.objects_cap_dir.remove_file(&tmp_rel);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
                let _publish_guard = self
                    .publish_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let existed = self.objects_cap_dir.exists(&rel_path);
                if self
                    .objects_cap_dir
                    .rename(&tmp_rel, &self.objects_cap_dir, &rel_path)
                    .is_err()
                    && !self.objects_cap_dir.exists(&rel_path)
                {
                    let _ = self.objects_cap_dir.remove_file(&tmp_rel);
                    return Err(RunnerError::Remote(format!(
                        "failed persisting L1 CAS blob {}",
                        expected.hex()
                    )));
                }
                let _ = self.objects_cap_dir.remove_file(&tmp_rel);
                if let Ok(dir) = std::fs::File::open(&shard_dir) {
                    let _ = dir.sync_all();
                }
                if !existed {
                    self.blob_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(err) => {
                let _ = self.objects_cap_dir.remove_file(&tmp_rel);
                if !self.objects_cap_dir.exists(&rel_path) {
                    return Err(RunnerError::Remote(format!(
                        "failed persisting L1 CAS blob {}: {err}",
                        expected.hex()
                    )));
                }
            }
        }
        Ok(())
    }
}

/// gRPC server executed inside each `sumex-worker` pod/VM.
pub struct WorkerNodeServiceImpl {
    worker_id: String,
    inner_runner: Arc<dyn SandboxRunner>,
    l1_cas: Arc<L1CasStore>,
    slot_sem: Arc<Semaphore>,
    active_slots: Arc<AtomicU32>,
    draining: AtomicBool,
    drain_notify: Arc<Notify>,
    fetch_lock: tokio::sync::Mutex<()>,
    control_plane_clients: tokio::sync::Mutex<
        HashMap<String, pb::worker_registry_service_client::WorkerRegistryServiceClient<Channel>>,
    >,
    auth_token: Option<String>,
    grpc_client_tls: Option<ClientTlsConfig>,
    allowed_control_plane_origins: Vec<(String, String, u16)>,
}

impl WorkerNodeServiceImpl {
    pub fn new(
        worker_id: String,
        inner_runner: Arc<dyn SandboxRunner>,
        l1_cas: Arc<L1CasStore>,
        max_slots: usize,
    ) -> Self {
        Self {
            worker_id,
            inner_runner,
            l1_cas,
            slot_sem: Arc::new(Semaphore::new(max_slots.max(1))),
            active_slots: Arc::new(AtomicU32::new(0)),
            draining: AtomicBool::new(false),
            drain_notify: Arc::new(Notify::new()),
            fetch_lock: tokio::sync::Mutex::new(()),
            control_plane_clients: tokio::sync::Mutex::new(HashMap::new()),
            auth_token: None,
            grpc_client_tls: None,
            allowed_control_plane_origins: Vec::new(),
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

    fn check_auth<T>(&self, req: &Request<T>) -> Result<(), Status> {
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

    async fn get_registry_client(
        &self,
        endpoint: &str,
    ) -> Result<pb::worker_registry_service_client::WorkerRegistryServiceClient<Channel>, Status>
    {
        let origin =
            normalize_endpoint_origin(endpoint, self.grpc_client_tls.is_some()).map_err(|e| {
                Status::invalid_argument(format!("invalid control_plane_endpoint: {e}"))
            })?;
        if !self.allowed_control_plane_origins.is_empty()
            && !self.allowed_control_plane_origins.contains(&origin)
        {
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

    async fn materialize_workspace(
        &self,
        req: &pb::ExecuteRemoteStepRequest,
    ) -> Result<(tempfile::TempDir, u64, u64), Status> {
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

        let (l1_cache_hits, blobs_fetched) = {
            let _fetch_guard = self.fetch_lock.lock().await;
            let mut missing_digests = Vec::new();
            let mut seen_missing = HashSet::new();
            let mut hits = 0u64;

            for item in &sanitized_entries {
                if let MaterializedEntry::File { hex, .. } = item {
                    let exists = self
                        .l1_cas
                        .has(hex)
                        .map_err(|e| Status::invalid_argument(e.to_string()))?;
                    if exists {
                        hits += 1;
                    } else if seen_missing.insert(hex.clone()) {
                        missing_digests.push(hex.clone());
                    }
                }
            }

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
                                    self.control_plane_clients
                                        .lock()
                                        .await
                                        .remove(&req.control_plane_endpoint);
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
                    let mut batch_matched = 0usize;
                    let mut batch_wire_bytes = 0usize;
                    for chunk in resp.blobs {
                        let chunk_hex = sumex_core::cas::validate_sha256_hex(&chunk.sha256)
                            .map_err(|e| Status::internal(e.to_string()))?;
                        batch_wire_bytes =
                            batch_wire_bytes.saturating_add(blob_chunk_wire_len(&chunk));
                        self.l1_cas
                            .put_verified(&chunk_hex, &chunk.data)
                            .map_err(|e| Status::internal(e.to_string()))?;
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

        // Materialize isolated step workspace under worker data_dir from L1 CAS:
        // regular files first, then relative symlinks.
        let workspaces_root = self.l1_cas.workspaces_dir();
        std::fs::create_dir_all(&workspaces_root)
            .map_err(|e| Status::internal(format!("create workspaces dir: {e}")))?;
        let ws_dir = tempfile::Builder::new()
            .prefix("step-")
            .tempdir_in(&workspaces_root)
            .map_err(|e| Status::internal(format!("create ephemeral step workspace: {e}")))?;
        let read_only_lowerdir = self.inner_runner.backend_name() == "overlay_isolated";
        let mut created_dirs: HashSet<PathBuf> = HashSet::new();
        for item in &sanitized_entries {
            if let MaterializedEntry::File { rel, hex, mode } = item {
                ensure_no_symlink_ancestors(ws_dir.path(), rel)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                let src = self
                    .l1_cas
                    .object_path(hex)
                    .map_err(|e| Status::internal(e.to_string()))?;
                let dst = ws_dir.path().join(rel);
                if let Some(parent) = dst.parent()
                    && created_dirs.insert(parent.to_path_buf())
                {
                    std::fs::create_dir_all(parent).map_err(|e| Status::internal(e.to_string()))?;
                }
                materialize_blob_file(&src, &dst, *mode, read_only_lowerdir)
                    .map_err(|e| Status::internal(format!("materialize {}: {e}", rel.display())))?;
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
                    std::fs::create_dir_all(parent).map_err(|e| Status::internal(e.to_string()))?;
                }
                create_relative_symlink(target, &dst)?;
            }
        }

        let canon_ws_root =
            std::fs::canonicalize(ws_dir.path()).map_err(|e| Status::internal(e.to_string()))?;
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

        Ok((ws_dir, l1_cache_hits, blobs_fetched))
    }
}

struct ActiveSlotCounterGuard<'a> {
    counter: &'a AtomicU32,
    drain_notify: &'a Notify,
}

impl<'a> ActiveSlotCounterGuard<'a> {
    fn enter(counter: &'a AtomicU32, drain_notify: &'a Notify) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter,
            drain_notify,
        }
    }
}

impl Drop for ActiveSlotCounterGuard<'_> {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drain_notify.notify_waiters();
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
        }))
    }

    async fn execute_remote_step(
        &self,
        request: Request<pb::ExecuteRemoteStepRequest>,
    ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
        self.check_auth(&request)?;
        let _active_guard = ActiveSlotCounterGuard::enter(&self.active_slots, &self.drain_notify);
        if self.is_draining() {
            return Err(Status::unavailable(format!(
                "worker '{}' is draining",
                self.worker_id
            )));
        }

        let req = request.into_inner();
        let step: StepSpec = serde_json::from_str(&req.step_spec_json)
            .map_err(|e| Status::invalid_argument(format!("invalid step_spec_json: {e}")))?;

        let _permit = self
            .slot_sem
            .acquire()
            .await
            .map_err(|e| Status::internal(format!("slot semaphore closed: {e}")))?;
        if self.is_draining() {
            return Err(Status::unavailable(format!(
                "worker '{}' is draining",
                self.worker_id
            )));
        }

        let (ws_dir, l1_cache_hits, blobs_fetched) = self.materialize_workspace(&req).await?;

        let out = self
            .inner_runner
            .execute_step(ws_dir.path(), &step)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        let (output_files, output_blobs) = if out.exit_code == 0 && !step.outputs.is_empty() {
            collect_declared_outputs(ws_dir.path(), &step.outputs)?
        } else {
            (Vec::new(), Vec::new())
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
        }))
    }
}

fn collect_declared_outputs(
    ws_root: &Path,
    outputs: &[String],
) -> Result<(Vec<pb::WorkspaceFileEntry>, Vec<pb::BlobChunk>), Status> {
    collect_declared_outputs_with_limit(ws_root, outputs, MAX_FETCH_RESPONSE_BYTES)
}

fn collect_declared_outputs_with_limit(
    ws_root: &Path,
    outputs: &[String],
    max_total_bytes: usize,
) -> Result<(Vec<pb::WorkspaceFileEntry>, Vec<pb::BlobChunk>), Status> {
    if outputs.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let matcher = sumex_core::patch::OutputMatcher::new(outputs)
        .map_err(|e| Status::invalid_argument(e.to_string()))?;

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
        if !entry.file_type().is_file() {
            continue;
        }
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
        let meta = std::fs::symlink_metadata(entry.path())
            .map_err(|e| Status::internal(format!("stat output {rel_str}: {e}")))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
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
        let data = std::fs::read(entry.path())
            .map_err(|e| Status::internal(format!("read output {rel_str}: {e}")))?;
        let sha = hex::encode(Sha256::digest(&data));
        let mode = read_unix_mode(entry.path());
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

#[cfg(test)]
mod issue_114_outputs_tests {
    use super::*;

    #[test]
    fn collect_declared_outputs_includes_explicit_target_and_node_modules_and_propagates_errors() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        std::fs::create_dir_all(ws.join("target/release")).unwrap();
        std::fs::create_dir_all(ws.join("node_modules/.bin")).unwrap();
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::write(ws.join("target/release/app"), b"bin").unwrap();
        std::fs::write(ws.join("node_modules/.bin/cli"), b"cli").unwrap();
        std::fs::write(ws.join(".git/config"), b"ignore").unwrap();

        let (files, blobs) = collect_declared_outputs(
            ws,
            &[
                "target/release/*".to_string(),
                "node_modules/.bin/*".to_string(),
                ".git/*".to_string(),
            ],
        )
        .unwrap();
        let mut paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        paths.sort();
        assert_eq!(paths, vec!["node_modules/.bin/cli", "target/release/app"]);
        assert_eq!(blobs.len(), 2);

        // Unreadable/missing workspace root should return Err instead of silently skipping.
        assert!(collect_declared_outputs(&ws.join("missing"), &["target/**".to_string()]).is_err());
    }
}

#[cfg(unix)]
fn read_unix_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o644)
}

#[cfg(not(unix))]
fn read_unix_mode(_path: &Path) -> u32 {
    0o644
}

/// Materialization strategy used when staging an L1 CAS blob into a step workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterializeStrategy {
    HardLink,
    Copy,
}

/// Safely materializes a CAS blob file from `src` to `dst`, hardlinking only when `src`
/// already has exact `mode & 0o777` permissions and is read-only or destined for a read-only
/// OverlayFS lowerdir; otherwise falls back to copying and applying the sanitized Unix mode.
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
        let is_read_only = (sanitized_mode & 0o222) == 0;
        if src_meta.file_type().is_file()
            && src_mode == sanitized_mode
            && (is_read_only || read_only_lowerdir)
            && std::fs::hard_link(src, dst).is_ok()
        {
            return Ok(MaterializeStrategy::HardLink);
        }
    }
    let _ = read_only_lowerdir;
    std::fs::copy(src, dst)?;
    set_unix_mode_io(dst, sanitized_mode)?;
    Ok(MaterializeStrategy::Copy)
}

#[cfg(unix)]
fn set_unix_mode_io(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let sanitized_mode = mode & 0o777;
    if sanitized_mode != 0 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(sanitized_mode))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_unix_mode_io(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn create_relative_symlink(target: &Path, dst: &Path) -> Result<(), Status> {
    std::os::unix::fs::symlink(target, dst)
        .map_err(|e| Status::internal(format!("create symlink {}: {e}", dst.display())))
}

#[cfg(not(unix))]
fn create_relative_symlink(_target: &Path, _dst: &Path) -> Result<(), Status> {
    Ok(())
}

const REQUIRED_MANIFEST_GLOBS: &[&str] = &[
    "**/Cargo.toml",
    "Cargo.lock",
    ".cargo/config.toml",
    "rust-toolchain.toml",
    "rust-toolchain",
    "**/src/lib.rs",
    "**/src/main.rs",
    "**/src/bin/*.rs",
    "**/src/bin/*/main.rs",
    "**/build.rs",
    "clippy.toml",
    ".clippy.toml",
    "rustfmt.toml",
    ".rustfmt.toml",
    "deny.toml",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "tsconfig*.json",
    "pyproject.toml",
    "uv.lock",
    "poetry.lock",
    "requirements*.txt",
    "go.mod",
    "go.sum",
    "go.work",
    "pom.xml",
    "build.gradle*",
    "settings.gradle*",
    ".sumex/**",
];

fn required_manifest_globset() -> &'static GlobSet {
    static GLOBSET: std::sync::OnceLock<GlobSet> = std::sync::OnceLock::new();
    GLOBSET.get_or_init(|| {
        let mut builder = GlobSetBuilder::new();
        for pat in REQUIRED_MANIFEST_GLOBS {
            if let Ok(glob) = Glob::new(pat) {
                builder.add(glob);
            }
        }
        builder.build().unwrap_or_else(|_| GlobSet::empty())
    })
}

fn normalize_workdir_prefix(raw: &str) -> Result<Option<PathBuf>, ()> {
    if raw.contains('\0') {
        return Err(());
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return Err(()),
        }
    }
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

struct StepManifestFilter {
    inputs: GlobSet,
    required: &'static GlobSet,
    workdir_prefix: Option<PathBuf>,
}

impl StepManifestFilter {
    fn from_step(step: &StepSpec, upstream_inputs: &[String]) -> Option<Self> {
        if step.inputs.is_empty() {
            return None;
        }
        let workdir_prefix = normalize_workdir_prefix(&step.workdir).ok()?;
        let mut builder = GlobSetBuilder::new();
        for raw in step
            .inputs
            .iter()
            .chain(step.interface_inputs.iter())
            .chain(upstream_inputs.iter())
        {
            let trimmed = raw.strip_prefix("./").unwrap_or(raw);
            if trimmed.is_empty() || trimmed.contains('\0') {
                return None;
            }
            let glob = Glob::new(trimmed).ok()?;
            builder.add(glob);
        }
        let inputs = builder.build().ok()?;
        Some(Self {
            inputs,
            required: required_manifest_globset(),
            workdir_prefix,
        })
    }

    fn matches(&self, rel: &Path) -> bool {
        if self.inputs.is_match(rel) || self.required.is_match(rel) {
            return true;
        }
        if let Some(ref prefix) = self.workdir_prefix
            && let Ok(stripped) = rel.strip_prefix(prefix)
            && !stripped.as_os_str().is_empty()
        {
            return self.inputs.is_match(stripped) || self.required.is_match(stripped);
        }
        false
    }
}

fn resolve_contained_symlink_target(
    link_rel: &Path,
    raw_target: &str,
) -> Result<PathBuf, RunnerError> {
    let target = sanitize_symlink_target(link_rel, raw_target)?;
    let mut stack: Vec<std::ffi::OsString> = link_rel
        .parent()
        .map(|p| {
            p.components()
                .filter_map(|c| match c {
                    Component::Normal(seg) => Some(seg.to_os_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    for comp in target.components() {
        match comp {
            Component::Normal(seg) => stack.push(seg.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(RunnerError::Remote(format!(
                        "symlink target '{raw_target}' for '{}' escapes workspace root",
                        link_rel.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(RunnerError::Remote(format!(
                    "absolute symlink target '{raw_target}' not permitted for '{}'",
                    link_rel.display()
                )));
            }
        }
    }
    Ok(stack.into_iter().collect())
}

fn build_workspace_manifest(
    workspace_root: &Path,
    step: &StepSpec,
    ctx: &StepDispatchContext,
) -> Result<(Vec<pb::WorkspaceFileEntry>, HashMap<String, PathBuf>), RunnerError> {
    let owned_index;
    let (file_hashes, symlinks): (&BTreeMap<String, String>, &BTreeMap<String, String>) =
        if ctx.file_hashes.is_empty() && ctx.symlinks.is_empty() {
            owned_index = WorkspaceFileIndex::scan(workspace_root)?;
            (owned_index.files(), owned_index.symlinks())
        } else {
            (&ctx.file_hashes, &ctx.symlinks)
        };

    let filter = StepManifestFilter::from_step(step, &ctx.upstream_inputs);
    let (included_files, included_symlinks) = if let Some(ref filter) = filter {
        let mut norm_files = Vec::with_capacity(file_hashes.len());
        for rel_path in file_hashes.keys() {
            norm_files.push((rel_path, sanitize_rel_path(rel_path)?));
        }
        let mut norm_symlinks = Vec::with_capacity(symlinks.len());
        for (rel_path, target) in symlinks {
            norm_symlinks.push((rel_path, sanitize_rel_path(rel_path)?, target));
        }

        let mut keep_files: HashSet<PathBuf> = HashSet::new();
        let mut keep_symlinks: HashSet<PathBuf> = HashSet::new();
        let mut symlink_queue: VecDeque<(PathBuf, &str)> = VecDeque::new();

        for (_, rel) in &norm_files {
            if filter.matches(rel) {
                keep_files.insert(rel.clone());
            }
        }
        for (_, rel, target) in &norm_symlinks {
            if filter.matches(rel) && keep_symlinks.insert(rel.clone()) {
                symlink_queue.push_back((rel.clone(), target.as_str()));
            }
        }

        while let Some((link_rel, raw_target)) = symlink_queue.pop_front() {
            let resolved_target = resolve_contained_symlink_target(&link_rel, raw_target)?;
            for (_, s_rel, s_target) in &norm_symlinks {
                let is_ancestor_of_target =
                    !s_rel.as_os_str().is_empty() && resolved_target.starts_with(s_rel);
                let is_inside_target_dir = s_rel.starts_with(&resolved_target);
                if (is_ancestor_of_target || is_inside_target_dir)
                    && keep_symlinks.insert(s_rel.clone())
                {
                    symlink_queue.push_back((s_rel.clone(), s_target.as_str()));
                }
            }
            for (_, f_rel) in &norm_files {
                if f_rel.starts_with(&resolved_target) {
                    keep_files.insert(f_rel.clone());
                }
            }
        }

        (Some(keep_files), Some(keep_symlinks))
    } else {
        (None, None)
    };

    let mut entries = Vec::with_capacity(
        included_files
            .as_ref()
            .map_or(file_hashes.len(), HashSet::len)
            + included_symlinks
                .as_ref()
                .map_or(symlinks.len(), HashSet::len),
    );
    let mut by_hash = HashMap::with_capacity(
        included_files
            .as_ref()
            .map_or(file_hashes.len(), HashSet::len),
    );

    for (rel_path, digest) in file_hashes {
        if let Some(ref keep_files) = included_files {
            let clean = sanitize_rel_path(rel_path)?;
            if !keep_files.contains(&clean) {
                continue;
            }
        }
        let abs = workspace_root.join(rel_path);
        let is_regular = std::fs::symlink_metadata(&abs)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false);
        if is_regular {
            let clean_hex = strip_sha256_prefix(digest).to_ascii_lowercase();
            let mode = read_unix_mode(&abs);
            entries.push(pb::WorkspaceFileEntry {
                path: rel_path.clone(),
                sha256: clean_hex.clone(),
                mode,
                symlink_target: String::new(),
            });
            by_hash.insert(clean_hex, abs);
        }
    }

    for (rel_path, target) in symlinks {
        let rel = sanitize_rel_path(rel_path)?;
        if let Some(ref keep_symlinks) = included_symlinks
            && !keep_symlinks.contains(&rel)
        {
            continue;
        }
        sanitize_symlink_target(&rel, target)?;
        entries.push(pb::WorkspaceFileEntry {
            path: rel_path.clone(),
            sha256: String::new(),
            mode: SYMLINK_UNIX_MODE,
            symlink_target: target.clone(),
        });
    }

    Ok((entries, by_hash))
}

fn write_back_outputs(
    workspace_root: &Path,
    step: &StepSpec,
    exit_code: i32,
    files: &[pb::WorkspaceFileEntry],
    blobs: &[pb::BlobChunk],
) -> Result<(), RunnerError> {
    if files.is_empty() {
        return Ok(());
    }
    if exit_code != 0 || step.outputs.is_empty() {
        return Err(RunnerError::Remote(format!(
            "refusing remote output write-back for step '{}' (exit_code={exit_code}, declared_outputs={})",
            step.id,
            step.outputs.len()
        )));
    }
    let matcher = sumex_core::patch::OutputMatcher::new(&step.outputs)?;
    let ws_cap_dir =
        cap_std::fs::Dir::open_ambient_dir(workspace_root, cap_std::ambient_authority())
            .map_err(|e| RunnerError::Remote(format!("open output workspace: {e}")))?;
    let blob_map: HashMap<String, &[u8]> = blobs
        .iter()
        .filter_map(|b| {
            Sha256Digest::parse(b.sha256.as_str())
                .ok()
                .map(|d| (d.hex().to_string(), b.data.as_slice()))
        })
        .collect();
    let mut validated: Vec<(PathBuf, &[u8], u32)> = Vec::with_capacity(files.len());
    for f in files {
        if !f.symlink_target.is_empty() {
            return Err(RunnerError::Remote(format!(
                "refusing symlink output '{}' for step '{}'",
                f.path, step.id
            )));
        }
        let rel = WorkspaceRelPath::parse(&f.path)
            .map_err(|e| RunnerError::Remote(e.to_string()))?
            .into_path_buf();
        if !matcher.is_match(&rel) {
            return Err(RunnerError::Remote(format!(
                "undeclared remote output '{}' for step '{}'",
                f.path, step.id
            )));
        }
        let expected_digest =
            Sha256Digest::parse(&f.sha256).map_err(|e| RunnerError::Remote(e.to_string()))?;
        let Some(bytes) = blob_map.get(expected_digest.hex()).copied() else {
            return Err(RunnerError::Remote(format!(
                "missing output blob for '{}' ({})",
                f.path,
                expected_digest.hex()
            )));
        };
        let actual_hex = hex::encode(Sha256::digest(bytes));
        if !actual_hex.eq_ignore_ascii_case(expected_digest.hex()) {
            return Err(RunnerError::Remote(format!(
                "output sha256 mismatch for '{}': expected {}, got {actual_hex}",
                f.path,
                expected_digest.hex()
            )));
        }
        ensure_no_symlink_ancestors(workspace_root, &rel)?;
        if let Ok(meta) = ws_cap_dir.symlink_metadata(&rel)
            && meta.file_type().is_symlink()
        {
            return Err(RunnerError::Remote(format!(
                "refusing to write output over symlink '{}'",
                rel.display()
            )));
        }
        validated.push((rel, bytes, f.mode));
    }

    for (rel, bytes, mode) in validated {
        if let Some(parent) = rel.parent()
            && !parent.as_os_str().is_empty()
        {
            ws_cap_dir.create_dir_all(parent)?;
        }
        let _ = ws_cap_dir.remove_file(&rel);
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut out_file = ws_cap_dir.open_with(&rel, &opts)?;
        out_file.write_all(bytes)?;
        #[cfg(unix)]
        {
            let sanitized_mode = mode & 0o777;
            if sanitized_mode != 0 {
                use std::os::unix::fs::PermissionsExt;
                out_file
                    .into_std()
                    .set_permissions(std::fs::Permissions::from_mode(sanitized_mode))?;
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct ChannelCache {
    map: HashMap<String, pb::worker_node_service_client::WorkerNodeServiceClient<Channel>>,
    seen_topology_version: u64,
}

fn format_queue_timeout_error(
    pool: &str,
    timeout: Duration,
    active_workers: usize,
    queued_steps: u64,
) -> RunnerError {
    RunnerError::Remote(format!(
        "step queued in pool '{pool}' timed out after {}ms ({active_workers} active workers, {queued_steps} queued steps)",
        timeout.as_millis()
    ))
}

/// Dispatches steps to Pool A long-lived remote `sumex-worker` instances with Consistent Hashing.
pub struct RemoteWorkerPoolRunner {
    pub registry: Arc<WorkerRegistry>,
    pub pool: String,
    pub control_plane_advertise_url: String,
    pub wait_timeout: Duration,
    pub queue_timeout: Duration,
    pub max_dispatch_attempts: usize,
    pub rpc_timeout_overhead: Duration,
    pub auth_token: Option<String>,
    grpc_client_tls: Option<ClientTlsConfig>,
    channels: tokio::sync::Mutex<ChannelCache>,
}

fn step_allows_automatic_retry(step: &StepSpec) -> bool {
    step.stage == Stage::PrePr
}

enum DispatchFailure {
    RetryablePeer(RunnerError),
    UnretryablePeer(RunnerError),
    Fatal(RunnerError),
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

    fn total_queue_timeout_error(&self) -> RunnerError {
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

    async fn evict_channel(&self, endpoint: &str) {
        self.channels.lock().await.map.remove(endpoint);
    }

    async fn prune_stale_channels(&self) {
        let ver = self.registry.topology_version();
        let mut cache = self.channels.lock().await;
        if cache.seen_topology_version != ver {
            let active = self.registry.active_endpoints();
            cache.map.retain(|ep, _| active.contains(ep));
            cache.seen_topology_version = self.registry.topology_version();
        }
    }

    #[cfg(test)]
    async fn cached_channel_endpoints(&self) -> HashSet<String> {
        self.channels.lock().await.map.keys().cloned().collect()
    }

    async fn connect_worker_client(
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

    async fn dispatch_once_or_recover_stale(
        &self,
        endpoint: &str,
        req: &pb::ExecuteRemoteStepRequest,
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
                    return Err(DispatchFailure::RetryablePeer(RunnerError::Remote(
                        status.message().to_string(),
                    )));
                }
                if !allow_post_dispatch_retry {
                    return Err(DispatchFailure::UnretryablePeer(RunnerError::Remote(
                        status.message().to_string(),
                    )));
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
                            return Err(DispatchFailure::RetryablePeer(RunnerError::Remote(
                                s.message().to_string(),
                            )));
                        }
                        Err(s) => {
                            self.evict_channel(endpoint).await;
                            return Err(DispatchFailure::Fatal(RunnerError::Remote(
                                s.message().to_string(),
                            )));
                        }
                    }
                }
                Err(DispatchFailure::RetryablePeer(RunnerError::Remote(
                    status.message().to_string(),
                )))
            }
            Err(status) => {
                self.evict_channel(endpoint).await;
                Err(DispatchFailure::Fatal(RunnerError::Remote(
                    status.message().to_string(),
                )))
            }
        }
    }

    async fn get_worker_client(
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
        let (files, by_hash) = build_workspace_manifest(workspace_root, step, ctx)?;
        let ws_token = format!("ws_{}", Ulid::generate());
        let _ws_guard =
            self.registry
                .register_workspace_confined(ws_token.clone(), workspace_root, by_hash);

        let step_json = serde_json::to_string(step)
            .map_err(|e| RunnerError::Remote(format!("serialize StepSpec: {e}")))?;

        let req = pb::ExecuteRemoteStepRequest {
            run_id: ws_token.clone(),
            workspace_token: ws_token,
            control_plane_endpoint: self.control_plane_advertise_url.clone(),
            files,
            step_spec_json: step_json,
        };

        let allow_post_dispatch_retry = step_allows_automatic_retry(step);
        let demand = StepResourceDemand::from_step(step);
        let execute_timeout =
            compute_execute_rpc_timeout(step.resources.timeout_ms, self.rpc_timeout_overhead);
        let max_attempts = self.max_dispatch_attempts.max(1);
        let mut resp = None;
        let mut queue_elapsed = Duration::ZERO;
        for attempt in 1..=max_attempts {
            let is_last = attempt >= max_attempts;
            let remaining_queue_wait = self.queue_timeout.saturating_sub(queue_elapsed);
            if remaining_queue_wait.is_zero() {
                return Err(self.total_queue_timeout_error());
            }
            let q_start = Instant::now();
            let lease = match self
                .registry
                .acquire_worker_resources_queued_bounded(
                    &self.pool,
                    &ctx.repo_id,
                    demand,
                    self.wait_timeout,
                    Some(remaining_queue_wait),
                )
                .await
            {
                Ok(lease) => {
                    queue_elapsed = queue_elapsed.saturating_add(q_start.elapsed());
                    lease
                }
                Err(err) => {
                    if attempt > 1
                        && queue_elapsed > Duration::ZERO
                        && err.to_string().contains("step queued in pool")
                    {
                        return Err(self.total_queue_timeout_error());
                    }
                    return Err(err);
                }
            };
            self.prune_stale_channels().await;
            match self
                .dispatch_once_or_recover_stale(
                    &lease.endpoint,
                    &req,
                    execute_timeout,
                    allow_post_dispatch_retry,
                )
                .await
            {
                Ok(ok) => {
                    resp = Some(ok);
                    break;
                }
                Err(DispatchFailure::Fatal(err)) => return Err(err),
                Err(DispatchFailure::UnretryablePeer(err)) => {
                    let failed_wid = lease.worker_id.clone();
                    let failed_gen = lease.generation;
                    let failed_ep = lease.endpoint.clone();
                    self.evict_channel(&failed_ep).await;
                    self.registry
                        .deregister_worker_if_generation(&failed_wid, failed_gen);
                    drop(lease);
                    return Err(err);
                }
                Err(DispatchFailure::RetryablePeer(err)) => {
                    let failed_wid = lease.worker_id.clone();
                    let failed_gen = lease.generation;
                    let failed_ep = lease.endpoint.clone();
                    self.evict_channel(&failed_ep).await;
                    self.registry
                        .deregister_worker_if_generation(&failed_wid, failed_gen);
                    drop(lease);
                    if is_last {
                        return Err(err);
                    }
                    warn!(
                        attempt,
                        worker_id = %failed_wid,
                        pool = %self.pool,
                        "worker unavailable or draining; retrying step on peer worker"
                    );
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
        })
    }
}

/// Configuration for `K8sSandboxPoolRunner` (Pool B: `agent-sandbox` `SandboxWarmPool` + Kata/gVisor).
#[derive(Debug, Clone)]
pub struct K8sSandboxConfig {
    pub api_url: String,
    pub namespace: String,
    pub warm_pool: String,
    pub bearer_token: String,
    pub token_file: Option<PathBuf>,
    pub ca_cert_pem: Option<Vec<u8>>,
    pub worker_port: u16,
    pub control_plane_advertise_url: String,
    pub claim_timeout: Duration,
    pub worker_auth_token: Option<String>,
}

const CLAIM_POLL_INITIAL_BACKOFF: Duration = Duration::from_millis(20);
const CLAIM_POLL_MAX_BACKOFF: Duration = Duration::from_millis(500);
const DEFAULT_K8S_TOKEN_REFRESH_TTL: Duration = Duration::from_secs(60);

fn read_file_mtime(path: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

fn load_k8s_token_file(path: &Path) -> Result<(String, Option<std::time::SystemTime>)> {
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
struct K8sTokenCache {
    token: String,
    last_loaded_at: Instant,
    last_mtime: Option<std::time::SystemTime>,
}

const K8S_TOKEN_RING_SLOTS: u64 = 8;

#[derive(Debug)]
struct K8sTokenProvider {
    token_file: Option<PathBuf>,
    refresh_ttl_ms: AtomicU64,
    cache: RwLock<K8sTokenCache>,
    redaction_vault: RwLock<Option<Arc<RwLock<sumex_policy::SecretVault>>>>,
    secret_ring_seq: AtomicU64,
}

impl K8sTokenProvider {
    fn new(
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

    fn register_token_in_vault(&self, token: &str) {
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

    fn attach_redaction_vault(&self, vault: Arc<RwLock<sumex_policy::SecretVault>>) {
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

    fn redact(&self, text: &str) -> String {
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

    fn set_refresh_ttl(&self, ttl: Duration) {
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        self.refresh_ttl_ms.store(ttl_ms, Ordering::Release);
    }

    fn current_token(&self) -> String {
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

    fn reload_on_unauthorized(&self, failed_token: &str) -> Option<String> {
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

async fn send_k8s_auth_request<F>(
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

fn is_non_retryable_k8s_poll_status(status: reqwest::StatusCode) -> bool {
    status.is_client_error()
        && status != reqwest::StatusCode::REQUEST_TIMEOUT
        && status != reqwest::StatusCode::TOO_MANY_REQUESTS
}

fn parse_retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
}

async fn delete_claim_request(
    client: &reqwest::Client,
    url: &str,
    tokens: &K8sTokenProvider,
    claim_name: &str,
) -> Result<(), RunnerError> {
    let resp = send_k8s_auth_request(tokens, claim_name, |tok| {
        client.delete(url).bearer_auth(tok)
    })
    .await
    .map_err(|e| {
        let redacted_err = tokens.redact(&e.to_string());
        warn!(claim = %claim_name, error = %redacted_err, "failed deleting SandboxClaim");
        RunnerError::Remote(format!("delete SandboxClaim {claim_name}: {redacted_err}"))
    })?;
    let status = resp.status();
    if status.is_success() {
        debug!(claim = %claim_name, %status, "deleted ephemeral SandboxClaim");
        return Ok(());
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        debug!(claim = %claim_name, "ephemeral SandboxClaim already deleted (404 NotFound)");
        return Ok(());
    }
    let body = tokens.redact(
        &crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
            .await
            .unwrap_or_default(),
    );
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        tracing::error!(
            claim = %claim_name,
            %status,
            body = %body,
            "failed deleting SandboxClaim due to auth/RBAC error"
        );
    } else {
        warn!(
            claim = %claim_name,
            %status,
            body = %body,
            "failed deleting SandboxClaim"
        );
    }
    Err(RunnerError::Remote(format!(
        "delete SandboxClaim {claim_name} failed ({status}): {body}"
    )))
}

const DEFAULT_K8S_CLAIM_TTL_SECS: u64 = 3600;
const K8S_MANAGED_BY_LABEL_KEY: &str = "app.kubernetes.io/managed-by";
const K8S_MANAGED_BY_LABEL_VAL: &str = "sumex-server";
const K8S_OWNER_LABEL_KEY: &str = "sumex.dev/control-plane";
const K8S_POOL_LABEL_KEY: &str = "sumex.dev/warm-pool";
const K8S_CREATED_AT_ANNOTATION_KEY: &str = "sumex.dev/created-at-unix-secs";
const K8S_TTL_SECS_ANNOTATION_KEY: &str = "sumex.dev/ttl-secs";

type ClaimCleanupTaskList = Arc<tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>;

struct SandboxClaimGuard {
    client: reqwest::Client,
    url: String,
    tokens: Arc<K8sTokenProvider>,
    claim_name: String,
    armed: bool,
    cleanup_tasks: Option<ClaimCleanupTaskList>,
}

impl SandboxClaimGuard {
    fn new(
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
        }
    }

    fn with_cleanup_tasks(mut self, tasks: ClaimCleanupTaskList) -> Self {
        self.cleanup_tasks = Some(tasks);
        self
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    async fn cleanup(mut self) {
        if !self.armed {
            return;
        }
        // Keep armed=true while the awaited DELETE runs so if cleanup itself is cancelled
        // mid-flight, Drop still spawns a best-effort detached DELETE task.
        let _ = delete_claim_request(&self.client, &self.url, &self.tokens, &self.claim_name).await;
        self.armed = false;
    }
}

impl Drop for SandboxClaimGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let client = self.client.clone();
        let url = self.url.clone();
        let tokens = self.tokens.clone();
        let claim_name = self.claim_name.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let join = handle.spawn(async move {
                    let _ = delete_claim_request(&client, &url, &tokens, &claim_name).await;
                });
                if let Some(tasks) = self.cleanup_tasks.clone() {
                    if let Ok(mut list) = tasks.try_lock() {
                        list.retain(|h| !h.is_finished());
                        list.push(join);
                    } else {
                        handle.spawn(async move {
                            let mut list = tasks.lock().await;
                            list.retain(|h| !h.is_finished());
                            list.push(join);
                        });
                    }
                }
            }
            Err(_) => {
                warn!(
                    claim = %claim_name,
                    "SandboxClaim dropped outside active Tokio runtime; skipping async cleanup"
                );
            }
        }
    }
}

/// Claims an ephemeral hardware-isolated Pod (`SandboxClaim`) per step and deletes it right after.
pub struct K8sSandboxPoolRunner {
    client: reqwest::Client,
    cfg: K8sSandboxConfig,
    tokens: Arc<K8sTokenProvider>,
    registry: Arc<WorkerRegistry>,
    rpc_timeout_overhead: Duration,
    grpc_client_tls: Option<ClientTlsConfig>,
    owner_id: String,
    claim_ttl_secs: u64,
    cleanup_tasks: ClaimCleanupTaskList,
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
            cleanup_tasks: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        })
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

    /// Awaits all pending `Drop`-spawned `SandboxClaim` DELETE tasks up to `timeout`.
    pub async fn drain_claim_cleanups(&self, timeout: Duration) -> usize {
        let handles: Vec<tokio::task::JoinHandle<()>> = {
            let mut list = self.cleanup_tasks.lock().await;
            std::mem::take(&mut *list)
        };
        let count = handles.len();
        if count == 0 {
            return 0;
        }
        let _ = tokio::time::timeout(timeout, async {
            for h in handles {
                let _ = h.await;
            }
        })
        .await;
        count
    }

    /// Lists managed `SandboxClaim`s for this warm pool and deletes any whose TTL has expired.
    pub async fn reap_orphaned_claims(&self, now_unix_secs: u64) -> Result<usize, RunnerError> {
        let url = format!(
            "{}?labelSelector={}%3D{}%2C{}%3D{}",
            self.claim_collection_url(),
            K8S_MANAGED_BY_LABEL_KEY,
            K8S_MANAGED_BY_LABEL_VAL,
            K8S_POOL_LABEL_KEY,
            self.cfg.warm_pool
        );
        let resp = send_k8s_auth_request(&self.tokens, "reap-list", |tok| {
            self.client.get(&url).bearer_auth(tok)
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
                &crate::http_util::read_capped_text(resp, crate::http_util::MAX_ERROR_BODY_BYTES)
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
        let Some(items) = doc.get("items").and_then(Value::as_array) else {
            return Ok(0);
        };
        let mut reaped = 0usize;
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
            let Some(created) = created_secs else {
                continue;
            };
            if created.saturating_add(ttl_secs) <= now_unix_secs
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
        Ok(reaped)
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

    fn claim_collection_url(&self) -> String {
        format!(
            "{}/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/{}/sandboxclaims",
            self.cfg.api_url.trim_end_matches('/'),
            self.cfg.namespace
        )
    }

    fn claim_item_url(&self, name: &str) -> String {
        format!("{}/{name}", self.claim_collection_url())
    }

    fn pod_item_url(&self, pod_name: &str) -> String {
        format!(
            "{}/api/v1/namespaces/{}/pods/{pod_name}",
            self.cfg.api_url.trim_end_matches('/'),
            self.cfg.namespace
        )
    }

    async fn create_claim_guarded(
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

    async fn wait_for_claim_pod_ip(
        &self,
        claim_name: &str,
    ) -> Result<(String, String), RunnerError> {
        let deadline = Instant::now() + self.cfg.claim_timeout;
        let mut backoff = CLAIM_POLL_INITIAL_BACKOFF;
        loop {
            let url = self.claim_item_url(claim_name);
            let resp = send_k8s_auth_request(&self.tokens, claim_name, |tok| {
                self.client.get(&url).bearer_auth(tok)
            })
            .await
            .map_err(|e| {
                RunnerError::Remote(format!(
                    "poll SandboxClaim {claim_name}: {}",
                    self.tokens.redact(&e.to_string())
                ))
            })?;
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
            if now >= deadline {
                return Err(RunnerError::Remote(format!(
                    "SandboxClaim {claim_name} did not become Ready with podIP within {}ms",
                    self.cfg.claim_timeout.as_millis()
                )));
            }
            let sleep_for = retry_after.unwrap_or(backoff).min(deadline - now);
            tokio::time::sleep(sleep_for).await;
            backoff = backoff.saturating_mul(2).min(CLAIM_POLL_MAX_BACKOFF);
        }
    }

    async fn fetch_pod_ip(&self, pod_name: &str) -> Result<Option<String>, RunnerError> {
        let url = self.pod_item_url(pod_name);
        let resp = send_k8s_auth_request(&self.tokens, pod_name, |tok| {
            self.client.get(&url).bearer_auth(tok)
        })
        .await
        .map_err(|e| {
            RunnerError::Remote(format!(
                "get pod {pod_name}: {}",
                self.tokens.redact(&e.to_string())
            ))
        })?;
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

    #[cfg(test)]
    async fn delete_claim_checked(&self, claim_name: &str) -> Result<(), RunnerError> {
        delete_claim_request(
            &self.client,
            &self.claim_item_url(claim_name),
            &self.tokens,
            claim_name,
        )
        .await
    }

    async fn connect_ephemeral_worker(
        &self,
        pod_ip: &str,
        rpc_timeout: Duration,
    ) -> Result<pb::worker_node_service_client::WorkerNodeServiceClient<Channel>, RunnerError> {
        let parsed_ip = validate_pod_ip(pod_ip).map_err(|e| RunnerError::Remote(e.to_string()))?;
        let endpoint = format_grpc_endpoint(
            &parsed_ip.to_string(),
            self.cfg.worker_port,
            self.grpc_client_tls.is_some(),
        );
        let deadline = Instant::now() + self.cfg.claim_timeout;
        let mut backoff = Duration::from_millis(25);
        let mut last_err;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let connect_timeout =
                Duration::from_secs(3).min(remaining.max(Duration::from_millis(100)));
            match configure_grpc_endpoint_with_tls(
                &endpoint,
                rpc_timeout,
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
                    let sleep_for = backoff.min(deadline.saturating_duration_since(now));
                    tokio::time::sleep(sleep_for).await;
                    backoff = backoff.saturating_mul(2).min(Duration::from_secs(1));
                }
            }
        }
        Err(RunnerError::Remote(format!(
            "connect ephemeral Kata pod worker {endpoint}: {last_err}"
        )))
    }
}

#[async_trait]
impl SandboxRunner for K8sSandboxPoolRunner {
    fn backend_name(&self) -> &'static str {
        "k8s_agent_sandbox_kata"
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
        let (files, by_hash) = build_workspace_manifest(workspace_root, step, ctx)?;
        let ws_token = format!("ws_{}", Ulid::generate());
        let _ws_guard =
            self.registry
                .register_workspace_confined(ws_token.clone(), workspace_root, by_hash);

        let claim_name = format!(
            "sumex-claim-{}",
            Ulid::generate().to_string().to_lowercase()
        );
        let t_boot = Instant::now();
        let mut claim_guard = SandboxClaimGuard::new(
            self.client.clone(),
            self.claim_item_url(&claim_name),
            self.tokens.clone(),
            claim_name.clone(),
        )
        .with_cleanup_tasks(self.cleanup_tasks.clone());
        if let Err(err) = self
            .create_claim_guarded(&claim_name, &mut claim_guard)
            .await
        {
            if !claim_guard.armed {
                return Err(err);
            }
            claim_guard.cleanup().await;
            return Err(err);
        }

        let exec_res = async {
            let (sandbox_name, pod_ip) = self.wait_for_claim_pod_ip(&claim_name).await?;
            let vm_boot_ms = t_boot.elapsed().as_millis() as u64;

            let step_json = serde_json::to_string(step)
                .map_err(|e| RunnerError::Remote(format!("serialize StepSpec: {e}")))?;

            let execute_timeout =
                compute_execute_rpc_timeout(step.resources.timeout_ms, self.rpc_timeout_overhead);
            let mut client = self
                .connect_ephemeral_worker(&pod_ip, execute_timeout)
                .await?;
            let mut rpc_req = with_bearer_auth(
                pb::ExecuteRemoteStepRequest {
                    run_id: ws_token.clone(),
                    workspace_token: ws_token,
                    control_plane_endpoint: self.cfg.control_plane_advertise_url.clone(),
                    files,
                    step_spec_json: step_json,
                },
                self.cfg.worker_auth_token.as_deref(),
            )
            .map_err(|e| RunnerError::Remote(e.to_string()))?;
            rpc_req.set_timeout(execute_timeout);
            let resp = client
                .execute_remote_step(rpc_req)
                .await
                .map_err(|e| RunnerError::Remote(e.message().to_string()))?
                .into_inner();

            write_back_outputs(
                workspace_root,
                step,
                resp.exit_code,
                &resp.output_files,
                &resp.output_blobs,
            )?;

            let worker_label = if resp.worker_id.is_empty() {
                sandbox_name
            } else {
                resp.worker_id
            };

            Ok::<StepExecutionOutput, RunnerError>(StepExecutionOutput {
                exit_code: resp.exit_code,
                stdout: resp.stdout,
                stderr: resp.stderr,
                duration_ms: resp.duration_ms,
                vm_boot_ms,
                runner_backend: self.backend_name().to_string(),
                worker_id: Some(worker_label),
                l1_cache_hits: resp.l1_cache_hits,
                blobs_fetched: resp.blobs_fetched,
            })
        }
        .await;

        claim_guard.cleanup().await;
        exec_res
    }
}

fn step_prefers_ephemeral_vm(step: &StepSpec, risk_level: &str) -> bool {
    match step.isolation {
        IsolationTier::EphemeralVm => true,
        IsolationTier::Warm => false,
        IsolationTier::Auto => {
            risk_level.eq_ignore_ascii_case("HIGH") || step.stage == Stage::Release
        }
    }
}

/// Multi-tier router combining Pool A (warm workers) and Pool B (ephemeral Kata/gVisor pods).
pub struct TieredClusterRunner {
    pub warm_pool: Arc<dyn SandboxRunner>,
    pub ephemeral_pool: Option<Arc<dyn SandboxRunner>>,
}

impl TieredClusterRunner {
    pub fn new(
        warm_pool: Arc<dyn SandboxRunner>,
        ephemeral_pool: Option<Arc<dyn SandboxRunner>>,
    ) -> Self {
        Self {
            warm_pool,
            ephemeral_pool,
        }
    }

    pub fn select_tier(&self, step: &StepSpec, risk_level: &str) -> &Arc<dyn SandboxRunner> {
        if step_prefers_ephemeral_vm(step, risk_level)
            && let Some(ref eph) = self.ephemeral_pool
        {
            return eph;
        }
        &self.warm_pool
    }
}

#[async_trait]
impl SandboxRunner for TieredClusterRunner {
    fn backend_name(&self) -> &'static str {
        if self.ephemeral_pool.is_some() {
            "tiered_cluster_multi_pool"
        } else {
            self.warm_pool.backend_name()
        }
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
        let target = self.select_tier(step, &ctx.risk_level);
        target
            .execute_step_with_context(workspace_root, step, ctx)
            .await
    }
}

/// Configuration for `HybridSpilloverRunner` (`--runner hybrid`).
#[derive(Debug, Clone)]
pub struct HybridSpilloverConfig {
    pub local_slots: usize,
    pub local_vcpus: u32,
    pub pool: String,
    pub queue_for_autoscaler: bool,
}

struct LocalSchedulerState {
    used_slots: usize,
    used_vcpus: u32,
    max_slots: usize,
    max_vcpus: u32,
    wait_queue: VecDeque<u64>,
    next_ticket: u64,
}

struct LocalScheduler {
    state: Mutex<LocalSchedulerState>,
    notify: Notify,
}

impl LocalScheduler {
    fn new(max_slots: usize, max_vcpus: u32) -> Self {
        Self {
            state: Mutex::new(LocalSchedulerState {
                used_slots: 0,
                used_vcpus: 0,
                max_slots: max_slots.max(1),
                max_vcpus: max_vcpus.max(1),
                wait_queue: VecDeque::new(),
                next_ticket: 1,
            }),
            notify: Notify::new(),
        }
    }

    fn try_acquire_fast(self: &Arc<Self>, req_vcpus: u32) -> Option<LocalPermitGuard> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !st.wait_queue.is_empty() {
            return None;
        }
        if st.used_slots < st.max_slots && st.used_vcpus.saturating_add(req_vcpus) <= st.max_vcpus {
            st.used_slots += 1;
            st.used_vcpus = st.used_vcpus.saturating_add(req_vcpus);
            return Some(LocalPermitGuard {
                scheduler: self.clone(),
                vcpus: req_vcpus,
            });
        }
        None
    }

    async fn acquire_queued(self: &Arc<Self>, req_vcpus: u32) -> LocalPermitGuard {
        let waiter = LocalWaiterGuard::enter(self);
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let acquired = {
                let mut st = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if st.wait_queue.front() == Some(&waiter.ticket_id)
                    && st.used_slots < st.max_slots
                    && st.used_vcpus.saturating_add(req_vcpus) <= st.max_vcpus
                {
                    st.wait_queue.pop_front();
                    st.used_slots += 1;
                    st.used_vcpus = st.used_vcpus.saturating_add(req_vcpus);
                    let more_waiters = !st.wait_queue.is_empty();
                    drop(st);
                    if more_waiters {
                        self.notify.notify_waiters();
                    }
                    true
                } else {
                    false
                }
            };
            if acquired {
                drop(waiter);
                return LocalPermitGuard {
                    scheduler: self.clone(),
                    vcpus: req_vcpus,
                };
            }
            notified.await;
        }
    }
}

struct LocalWaiterGuard<'a> {
    scheduler: &'a LocalScheduler,
    ticket_id: u64,
}

impl<'a> LocalWaiterGuard<'a> {
    fn enter(scheduler: &'a LocalScheduler) -> Self {
        let mut st = scheduler
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let ticket_id = st.next_ticket;
        st.next_ticket = st.next_ticket.saturating_add(1);
        st.wait_queue.push_back(ticket_id);
        Self {
            scheduler,
            ticket_id,
        }
    }
}

impl Drop for LocalWaiterGuard<'_> {
    fn drop(&mut self) {
        let removed = {
            let mut st = self
                .scheduler
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(pos) = st.wait_queue.iter().position(|id| *id == self.ticket_id) {
                st.wait_queue.remove(pos);
                true
            } else {
                false
            }
        };
        if removed {
            self.scheduler.notify.notify_waiters();
        }
    }
}

struct LocalPermitGuard {
    scheduler: Arc<LocalScheduler>,
    vcpus: u32,
}

impl Drop for LocalPermitGuard {
    fn drop(&mut self) {
        {
            let mut st = self
                .scheduler
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            st.used_slots = st.used_slots.saturating_sub(1);
            st.used_vcpus = st.used_vcpus.saturating_sub(self.vcpus);
        }
        self.scheduler.notify.notify_waiters();
    }
}

/// Three-tier hybrid runner combining Tier-0 local execution with remote Pool A spillover
/// and Zero-Trust Pool B ephemeral Kata isolation.
pub struct HybridSpilloverRunner {
    pub local_runner: Arc<dyn SandboxRunner>,
    pub remote_pool_a: Arc<dyn SandboxRunner>,
    pub ephemeral_pool_b: Option<Arc<dyn SandboxRunner>>,
    pub registry: Arc<WorkerRegistry>,
    pub pool: String,
    local_scheduler: Arc<LocalScheduler>,
    local_vcpu_capacity: u32,
    pub queue_for_autoscaler: bool,
}

impl HybridSpilloverRunner {
    pub fn new(
        local_runner: Arc<dyn SandboxRunner>,
        remote_pool_a: Arc<dyn SandboxRunner>,
        ephemeral_pool_b: Option<Arc<dyn SandboxRunner>>,
        registry: Arc<WorkerRegistry>,
        cfg: HybridSpilloverConfig,
    ) -> Self {
        let slots = cfg.local_slots.max(1);
        let vcpus = cfg.local_vcpus.max(1);
        Self {
            local_runner,
            remote_pool_a,
            ephemeral_pool_b,
            registry,
            pool: cfg.pool,
            local_scheduler: Arc::new(LocalScheduler::new(slots, vcpus)),
            local_vcpu_capacity: vcpus,
            queue_for_autoscaler: cfg.queue_for_autoscaler,
        }
    }

    fn has_remote_capacity_path(&self) -> bool {
        self.queue_for_autoscaler || self.registry.active_worker_count(&self.pool) > 0
    }

    async fn run_local_with_permit(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
        ctx: &StepDispatchContext,
        permit: LocalPermitGuard,
    ) -> Result<StepExecutionOutput, RunnerError> {
        let res = if self.local_runner.backend_name() == "local_isolated"
            && self.has_remote_capacity_path()
        {
            let overlay = sumex_runner::OverlayMount::mount_or_copy(workspace_root)?;
            let out = self
                .local_runner
                .execute_step_with_context(&overlay.merged_dir, step, ctx)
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
            if !collected.is_empty() {
                sumex_core::patch::write_declared_outputs(workspace_root, &collected)?;
            }
            Ok(out)
        } else {
            self.local_runner
                .execute_step_with_context(workspace_root, step, ctx)
                .await
        };
        drop(permit);
        res
    }
}

#[async_trait]
impl SandboxRunner for HybridSpilloverRunner {
    fn backend_name(&self) -> &'static str {
        "hybrid_local_spillover"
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
        if step_prefers_ephemeral_vm(step, &ctx.risk_level) {
            if let Some(ref eph) = self.ephemeral_pool_b {
                return eph
                    .execute_step_with_context(workspace_root, step, ctx)
                    .await;
            }
            if self.has_remote_capacity_path() {
                return self
                    .remote_pool_a
                    .execute_step_with_context(workspace_root, step, ctx)
                    .await;
            }
        }

        let req_vcpus = u32::from(step.resources.vcpus)
            .max(1)
            .min(self.local_vcpu_capacity);

        if let Some(permit) = self.local_scheduler.try_acquire_fast(req_vcpus) {
            return self
                .run_local_with_permit(workspace_root, step, ctx, permit)
                .await;
        }

        if self.has_remote_capacity_path() {
            return self
                .remote_pool_a
                .execute_step_with_context(workspace_root, step, ctx)
                .await;
        }

        let permit = self.local_scheduler.acquire_queued(req_vcpus).await;
        self.run_local_with_permit(workspace_root, step, ctx, permit)
            .await
    }
}

fn read_verified_blob_confined(
    ws_root: Option<PathBuf>,
    path: PathBuf,
    expected_hex: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, Status> {
    use std::io::Read as _;

    let (base_dir, rel_path) = if let Some(root) = ws_root {
        let rel_str = path.to_string_lossy();
        let rel = sanitize_rel_path(&rel_str)
            .map_err(|_| Status::permission_denied("unsafe workspace path in FetchBlobs"))?;
        (root, rel)
    } else {
        let Some(parent) = path.parent() else {
            return Err(Status::permission_denied(
                "invalid blob path parent in FetchBlobs",
            ));
        };
        let Some(name) = path.file_name() else {
            return Err(Status::permission_denied(
                "invalid blob filename in FetchBlobs",
            ));
        };
        (parent.to_path_buf(), PathBuf::from(name))
    };

    let cap_dir = match cap_std::fs::Dir::open_ambient_dir(&base_dir, cap_std::ambient_authority())
    {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(Status::permission_denied(
                "workspace directory unavailable for FetchBlobs",
            ));
        }
    };
    let meta = match cap_dir.symlink_metadata(&rel_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(Status::permission_denied(
                "refusing to escape workspace in FetchBlobs",
            ));
        }
        Err(_) => return Ok(None),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Status::permission_denied(
            "refusing to read symlink or non-regular file in FetchBlobs",
        ));
    }

    let file = match cap_dir.open(&rel_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(Status::permission_denied(
                "refusing to follow symlink or escape workspace in FetchBlobs",
            ));
        }
    };
    let file_meta = match file.metadata() {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    if !file_meta.is_file() {
        return Err(Status::permission_denied(
            "refusing to read non-regular file in FetchBlobs",
        ));
    }
    let file_len = file_meta.len();
    if file_len > max_bytes as u64 {
        return Err(Status::resource_exhausted(format!(
            "blob '{expected_hex}' ({file_len} bytes) exceeds unary FetchBlobs limit"
        )));
    }

    let mut bytes = Vec::with_capacity((file_len as usize).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| Status::internal("failed reading confined workspace blob"))?;
    if bytes.len() > max_bytes {
        return Err(Status::resource_exhausted(format!(
            "blob '{expected_hex}' ({} bytes) exceeds unary FetchBlobs limit",
            bytes.len()
        )));
    }

    let actual_hex = hex::encode(Sha256::digest(&bytes));
    if actual_hex != expected_hex {
        warn!(
            expected = expected_hex,
            actual = %actual_hex,
            "workspace blob content drifted before FetchBlobs; falling back to immutable CAS"
        );
        return Ok(None);
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Path as AxumPath;
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use std::net::SocketAddr;
    use sumex_core::{
        AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, ResourceLimits,
    };
    use sumex_runner::LocalIsolatedRunner;
    use tokio::net::TcpListener;
    use tonic::transport::Server;

    pub(super) fn mk_test_step(id: &str, cmd: Vec<&str>) -> StepSpec {
        StepSpec {
            id: id.into(),
            name: None,
            stage: Stage::PrePr,
            command: cmd.into_iter().map(String::from).collect(),
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: Default::default(),
            cache_policy: CachePolicy::Disabled,
            ast_early_cutoff: AstEarlyCutoffConfig::default(),
            flakiness: FlakinessConfig::default(),
            resources: ResourceLimits::default(),
            distiller: DistillerKind::Auto,
            isolation: IsolationTier::Auto,
        }
    }

    #[test]
    fn consistent_hash_ring_preserves_affinity_and_lists_all_workers() {
        let workers = vec![
            "worker-a".to_string(),
            "worker-b".to_string(),
            "worker-c".to_string(),
        ];
        let ring = ConsistentHashRing::rebuild(&workers);
        let order1 = ring.preference_order("fike/sumex");
        let order2 = ring.preference_order("fike/sumex");
        assert_eq!(order1, order2);
        assert_eq!(order1.len(), 3);

        let empty_ring = ConsistentHashRing::rebuild(&[]);
        assert!(empty_ring.preference_order("fike/sumex").is_empty());
    }

    #[test]
    fn sanitize_rel_path_blocks_traversal_and_absolute_paths() {
        assert_eq!(
            sanitize_rel_path("./src/lib.rs").unwrap(),
            PathBuf::from("src/lib.rs")
        );
        assert!(sanitize_rel_path("").is_err());
        assert!(sanitize_rel_path("/etc/passwd").is_err());
        assert!(sanitize_rel_path("../secret").is_err());
        assert!(sanitize_rel_path("a/../../b").is_err());
        assert!(sanitize_rel_path(".").is_err());
    }

    #[test]
    fn sanitize_symlink_target_allows_confined_relative_and_blocks_escapes() {
        assert_eq!(
            sanitize_symlink_target(Path::new(".claude/skills"), "../.agents/skills").unwrap(),
            PathBuf::from("../.agents/skills")
        );
        assert_eq!(
            sanitize_symlink_target(Path::new("src/alias.rs"), "./lib.rs").unwrap(),
            PathBuf::from("./lib.rs")
        );
        assert!(sanitize_symlink_target(Path::new("top"), "").is_err());
        assert!(sanitize_symlink_target(Path::new("top"), "a\0b").is_err());
        assert!(sanitize_symlink_target(Path::new(".claude/skills"), "/etc/passwd").is_err());
        assert!(sanitize_symlink_target(Path::new("top"), "../outside").is_err());
        assert!(
            sanitize_symlink_target(Path::new(".claude/skills"), "../.agents/../../outside")
                .is_err()
        );
    }

    #[test]
    fn tiered_runner_selects_pool_by_risk_stage_and_explicit_override() {
        let warm: Arc<dyn SandboxRunner> = Arc::new(LocalIsolatedRunner);
        struct MockEph;
        #[async_trait]
        impl SandboxRunner for MockEph {
            fn backend_name(&self) -> &'static str {
                "k8s_agent_sandbox_kata"
            }
            async fn execute_step(
                &self,
                _ws: &Path,
                _s: &StepSpec,
            ) -> Result<StepExecutionOutput, RunnerError> {
                unreachable!()
            }
        }
        let eph: Arc<dyn SandboxRunner> = Arc::new(MockEph);
        let tiered = TieredClusterRunner::new(warm.clone(), Some(eph));
        assert_eq!(tiered.backend_name(), "tiered_cluster_multi_pool");

        let mut step = mk_test_step("build", vec!["echo", "ok"]);
        assert_eq!(
            tiered.select_tier(&step, "LOW").backend_name(),
            "local_isolated"
        );
        assert_eq!(
            tiered.select_tier(&step, "HIGH").backend_name(),
            "k8s_agent_sandbox_kata"
        );

        step.stage = Stage::Release;
        assert_eq!(
            tiered.select_tier(&step, "LOW").backend_name(),
            "k8s_agent_sandbox_kata"
        );

        step.isolation = IsolationTier::Warm;
        assert_eq!(
            tiered.select_tier(&step, "HIGH").backend_name(),
            "local_isolated"
        );

        step.stage = Stage::PrePr;
        step.isolation = IsolationTier::EphemeralVm;
        assert_eq!(
            tiered.select_tier(&step, "LOW").backend_name(),
            "k8s_agent_sandbox_kata"
        );

        let warm_only = TieredClusterRunner::new(warm, None);
        assert_eq!(warm_only.backend_name(), "local_isolated");
        assert_eq!(
            warm_only.select_tier(&step, "HIGH").backend_name(),
            "local_isolated"
        );
    }

    #[tokio::test]
    async fn registry_dispatch_handles_spillover_l1_delta_sync_and_k8s_claim_lifecycle() {
        let srv_dir = tempfile::tempdir().unwrap();
        let w1_dir = tempfile::tempdir().unwrap();
        let w2_dir = tempfile::tempdir().unwrap();
        let eph_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();

        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        // Start ControlPlane WorkerRegistryServiceServer
        let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reg_addr: SocketAddr = reg_listener.local_addr().unwrap();
        let reg_svc = pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
            WorkerRegistryGrpcService::new(registry.clone()),
        );
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(reg_listener);
            let _ = Server::builder()
                .add_service(reg_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        // Start two Pool A workers (max_slots=1 each) and one Pool B ephemeral Kata mock worker
        let spawn_worker = |wid: &str, dir: &Path, slots: usize| {
            let wid = wid.to_string();
            let l1 = Arc::new(L1CasStore::open(dir).unwrap());
            let svc = Arc::new(WorkerNodeServiceImpl::new(
                wid.clone(),
                Arc::new(LocalIsolatedRunner),
                l1,
                slots,
            ));
            async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let srv = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(svc);
                tokio::spawn(async move {
                    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                    let _ = Server::builder()
                        .add_service(srv)
                        .serve_with_incoming(incoming)
                        .await;
                });
                (wid, format!("http://{addr}"))
            }
        };

        let (w1_id, w1_ep) = spawn_worker("worker-1", w1_dir.path(), 1).await;
        let (w2_id, w2_ep) = spawn_worker("worker-2", w2_dir.path(), 1).await;
        let (_eph_id, eph_ep) = spawn_worker("kata-pod-1", eph_dir.path(), 1).await;
        let eph_port = eph_ep.rsplit(':').next().unwrap().parse::<u16>().unwrap();

        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: w1_id.clone(),
            endpoint: w1_ep.clone(),
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 1,
            capacity_vcpus: 0,
            capacity_memory_mb: 0,
            boot_nonce: String::new(),
        });
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: w2_id.clone(),
            endpoint: w2_ep.clone(),
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 1,
            capacity_vcpus: 0,
            capacity_memory_mb: 0,
            boot_nonce: String::new(),
        });
        assert!(registry.heartbeat(&pb::HeartbeatRequest {
            worker_id: w1_id.clone(),
            active_slots: 0,
            l1_cached_blobs: 0,
        }));
        assert!(!registry.heartbeat(&pb::HeartbeatRequest {
            worker_id: "missing".into(),
            active_slots: 0,
            l1_cached_blobs: 0,
        }));

        // Populate a 2-file workspace and verify parallel spillover + L1 incremental sync
        std::fs::write(ws_dir.path().join("a.txt"), "alpha\n").unwrap();
        std::fs::write(ws_dir.path().join("b.txt"), "beta\n").unwrap();
        let cp_url = format!("http://{reg_addr}");
        let warm_runner = Arc::new(RemoteWorkerPoolRunner::new(
            registry.clone(),
            "warm",
            cp_url.clone(),
        ));

        let mut slow_step = mk_test_step("s1", vec!["sh", "-c", "sleep 0.15 && cat a.txt"]);
        slow_step.outputs = vec!["out.txt".into()];
        let mut s2 = mk_test_step("s2", vec!["sh", "-c", "cat b.txt"]);
        s2.command = vec![
            "sh".into(),
            "-c".into(),
            "cat b.txt && echo produced > out.txt".into(),
        ];
        s2.outputs = vec!["out.txt".into()];

        let ctx = StepDispatchContext {
            repo_id: "org/repo-multi".into(),
            risk_level: "LOW".into(),
            ..StepDispatchContext::default()
        };
        let (r1, r2) = tokio::join!(
            warm_runner.execute_step_with_context(ws_dir.path(), &slow_step, &ctx),
            warm_runner.execute_step_with_context(ws_dir.path(), &s2, &ctx),
        );
        let r1 = r1.unwrap();
        let r2 = r2.unwrap();
        assert_ne!(r1.worker_id, r2.worker_id);
        assert!(ws_dir.path().join("out.txt").exists());

        // Mock Kubernetes API Server for SandboxClaim -> Ready -> ExecuteRemoteStep -> Delete
        let claims: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
        let deleted_claims: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let claims_post = claims.clone();
        let claims_get = claims.clone();
        let claims_del = deleted_claims.clone();

        let k8s_app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-k8s-test/sandboxclaims",
                post(move |Json(payload): Json<Value>| {
                    let c = claims_post.clone();
                    async move {
                        let name = payload["metadata"]["name"].as_str().unwrap().to_string();
                        c.lock().unwrap().insert(name.clone(), "127.0.0.1".into());
                        Json(json!({ "metadata": { "name": name } }))
                    }
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-k8s-test/sandboxclaims/{name}",
                get(move |AxumPath(name): AxumPath<String>| {
                    let c = claims_get.clone();
                    async move {
                        let ip = c.lock().unwrap().get(&name).cloned().unwrap_or_default();
                        Json(json!({
                            "status": {
                                "conditions": [{ "type": "Ready", "status": "True" }],
                                "sandbox": { "name": "kata-pod-1", "podIPs": [ip] }
                            }
                        }))
                    }
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-k8s-test/sandboxclaims/{name}",
                delete(move |AxumPath(name): AxumPath<String>| {
                    let d = claims_del.clone();
                    async move {
                        d.lock().unwrap().push(name);
                        Json(json!({ "status": "Success" }))
                    }
                }),
            );

        let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k8s_addr = k8s_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(k8s_listener, k8s_app).await;
        });

        let k8s_runner = Arc::new(
            K8sSandboxPoolRunner::new(
                K8sSandboxConfig {
                    api_url: format!("http://{k8s_addr}"),
                    namespace: "sumex-k8s-test".into(),
                    warm_pool: "sumex-kata-pool".into(),
                    bearer_token: "test-sa-cred".into(),
                    token_file: None,
                    ca_cert_pem: None,
                    worker_port: eph_port,
                    control_plane_advertise_url: cp_url,
                    claim_timeout: Duration::from_secs(5),
                    worker_auth_token: None,
                },
                registry.clone(),
            )
            .unwrap(),
        );
        let tiered = TieredClusterRunner::new(warm_runner, Some(k8s_runner));

        let high_risk_ctx = StepDispatchContext {
            repo_id: "org/repo-multi".into(),
            risk_level: "HIGH".into(),
            ..StepDispatchContext::default()
        };
        let rel_step = mk_test_step("eph", vec!["sh", "-c", "cat a.txt"]);
        let eph_out = tiered
            .execute_step_with_context(ws_dir.path(), &rel_step, &high_risk_ctx)
            .await
            .unwrap();
        assert_eq!(eph_out.exit_code, 0);
        assert_eq!(eph_out.runner_backend, "k8s_agent_sandbox_kata");
        assert_eq!(eph_out.worker_id.as_deref(), Some("kata-pod-1"));
        assert_eq!(deleted_claims.lock().unwrap().len(), 1);

        let snap = registry.snapshot();
        assert_eq!(snap.total_workers, 2);
        assert_eq!(snap.total_slots, 2);
        assert_eq!(snap.in_flight_slots, 0);
        assert_eq!(snap.queued_steps, 0);
        assert!(registry.deregister_worker(&w1_id));
        assert!(!registry.deregister_worker(&w1_id));
    }

    #[tokio::test]
    async fn try_reserve_slot_balances_parallel_load_and_preserves_sequential_affinity() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        for name in ["worker-a", "worker-b", "worker-c"] {
            registry.register_worker(&pb::RegisterWorkerRequest {
                worker_id: name.into(),
                endpoint: format!("http://127.0.0.1:5000{name}"),
                pool: "warm".into(),
                backend: "local_isolated".into(),
                max_slots: 3,
                capacity_vcpus: 0,
                capacity_memory_mb: 0,
                boot_nonce: String::new(),
            });
        }

        // Parallel acquisitions for the same repo spread across all 3 workers (1/1/1 instead of 3/0/0)
        let l1 = registry
            .acquire_worker_slot("warm", "org/monorepo", Duration::from_secs(1))
            .await
            .unwrap();
        let l2 = registry
            .acquire_worker_slot("warm", "org/monorepo", Duration::from_secs(1))
            .await
            .unwrap();
        let l3 = registry
            .acquire_worker_slot("warm", "org/monorepo", Duration::from_secs(1))
            .await
            .unwrap();
        let parallel_set: HashSet<String> = [
            l1.worker_id.clone(),
            l2.worker_id.clone(),
            l3.worker_id.clone(),
        ]
        .into_iter()
        .collect();
        assert_eq!(parallel_set.len(), 3);
        let primary_worker = l1.worker_id.clone();

        drop(l1);
        drop(l2);
        drop(l3);

        // Sequential acquisitions when idle always return to the same Consistent Hashing affinity worker
        let seq1 = registry
            .acquire_worker_slot("warm", "org/monorepo", Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(seq1.worker_id, primary_worker);
        drop(seq1);

        let seq2 = registry
            .acquire_worker_slot("warm", "org/monorepo", Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(seq2.worker_id, primary_worker);
    }

    #[tokio::test]
    async fn graceful_drain_finishes_inflight_and_failover_routes_to_healthy_peer() {
        let srv_dir = tempfile::tempdir().unwrap();
        let w1_dir = tempfile::tempdir().unwrap();
        let w2_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        std::fs::write(ws_dir.path().join("hello.txt"), "hi\n").unwrap();

        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        // Control plane gRPC registry server
        let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reg_addr = reg_listener.local_addr().unwrap();
        let cp_url = format!("http://{reg_addr}");
        let reg_svc = pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
            WorkerRegistryGrpcService::new(registry.clone()),
        );
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(reg_listener);
            let _ = Server::builder()
                .add_service(reg_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        // Start two live Pool A workers and hold references to their WorkerNodeServiceImpl
        let spawn_live_worker = |wid: &str, dir: &Path| {
            let wid = wid.to_string();
            let l1 = Arc::new(L1CasStore::open(dir).unwrap());
            let svc = Arc::new(WorkerNodeServiceImpl::new(
                wid.clone(),
                Arc::new(LocalIsolatedRunner),
                l1,
                2,
            ));
            let svc_ret = svc.clone();
            async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let grpc_svc =
                    pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(svc);
                tokio::spawn(async move {
                    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                    let _ = Server::builder()
                        .add_service(grpc_svc)
                        .serve_with_incoming(incoming)
                        .await;
                });
                (wid, format!("http://{addr}"), svc_ret)
            }
        };

        let (w1_id, w1_ep, w1_svc) = spawn_live_worker("worker-1", w1_dir.path()).await;
        let (w2_id, w2_ep, _w2_svc) = spawn_live_worker("worker-2", w2_dir.path()).await;

        // Bind and immediately drop a port so TCP connect to worker-dead fails deterministically
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_ep = format!("http://{}", dead_listener.local_addr().unwrap());
        drop(dead_listener);

        let repo_for_dead = {
            let ring = ConsistentHashRing::rebuild(&["worker-dead".into(), w2_id.clone()]);
            (0..64)
                .map(|i| format!("org/dead-pref-{i}"))
                .find(|r| {
                    ring.preference_order(r).first().map(String::as_str) == Some("worker-dead")
                })
                .expect("consistent hash ring selects worker-dead for some repo")
        };
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "worker-dead".into(),
            endpoint: dead_ep,
            pool: "dead-test".into(),
            backend: "local_isolated".into(),
            max_slots: 2,
            capacity_vcpus: 0,
            capacity_memory_mb: 0,
            boot_nonce: String::new(),
        });
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: w2_id.clone(),
            endpoint: w2_ep.clone(),
            pool: "dead-test".into(),
            backend: "local_isolated".into(),
            max_slots: 2,
            capacity_vcpus: 0,
            capacity_memory_mb: 0,
            boot_nonce: String::new(),
        });

        let dead_runner =
            RemoteWorkerPoolRunner::new(registry.clone(), "dead-test", cp_url.clone());
        let ok_after_dead = dead_runner
            .execute_step_with_context(
                ws_dir.path(),
                &mk_test_step("ping-ok", vec!["sh", "-c", "printf peer-ok"]),
                &StepDispatchContext {
                    repo_id: repo_for_dead,
                    risk_level: "LOW".into(),
                    ..StepDispatchContext::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(ok_after_dead.exit_code, 0);
        assert_eq!(ok_after_dead.worker_id.as_deref(), Some("worker-2"));
        assert_eq!(ok_after_dead.stdout, b"peer-ok");
        assert!(
            registry
                .snapshot()
                .workers
                .iter()
                .all(|w| w.worker_id != "worker-dead")
        );

        // Register worker-1 and worker-2 into the warm pool and pick a repo whose primary is worker-1
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: w1_id.clone(),
            endpoint: w1_ep.clone(),
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 2,
            capacity_vcpus: 0,
            capacity_memory_mb: 0,
            boot_nonce: String::new(),
        });
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: w2_id.clone(),
            endpoint: w2_ep,
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 2,
            capacity_vcpus: 0,
            capacity_memory_mb: 0,
            boot_nonce: String::new(),
        });
        let repo_for_w1 = {
            let ring = ConsistentHashRing::rebuild(&[w1_id.clone(), w2_id.clone()]);
            (0..64)
                .map(|i| format!("org/w1-pref-{i}"))
                .find(|r| ring.preference_order(r).first().map(String::as_str) == Some("worker-1"))
                .expect("consistent hash ring selects worker-1 for some repo")
        };

        // Launch an in-flight 220ms step directly on worker-1 so registry still tries it first
        let mut w1_client =
            pb::worker_node_service_client::WorkerNodeServiceClient::connect(w1_ep.clone())
                .await
                .unwrap();
        let slow_step_json = serde_json::to_string(&mk_test_step(
            "slow-inflight",
            vec!["sh", "-c", "sleep 0.22 && printf drained-ok"],
        ))
        .unwrap();
        let inflight_task = tokio::spawn(async move {
            w1_client
                .execute_remote_step(pb::ExecuteRemoteStepRequest {
                    run_id: "r-drain".into(),
                    workspace_token: "r-drain".into(),
                    control_plane_endpoint: String::new(),
                    files: vec![],
                    step_spec_json: slow_step_json,
                })
                .await
        });

        for _ in 0..50 {
            if w1_svc.active_slots_count() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(w1_svc.active_slots_count(), 1);
        assert!(!w1_svc.wait_for_drain(Duration::from_millis(20)).await);

        // Start drain: ping must report not-ready and warm runner must fail over to worker-2
        w1_svc.start_drain();
        assert!(w1_svc.is_draining());
        let mut ping_client =
            pb::worker_node_service_client::WorkerNodeServiceClient::connect(w1_ep)
                .await
                .unwrap();
        let ping_resp = ping_client.ping(pb::WorkerPingRequest {}).await.unwrap();
        assert!(!ping_resp.get_ref().ready);

        let warm_runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url.clone());
        let failover_out = warm_runner
            .execute_step_with_context(
                ws_dir.path(),
                &mk_test_step("failover-step", vec!["sh", "-c", "cat hello.txt"]),
                &StepDispatchContext {
                    repo_id: repo_for_w1,
                    risk_level: "LOW".into(),
                    ..StepDispatchContext::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(failover_out.exit_code, 0);
        assert_eq!(failover_out.worker_id.as_deref(), Some("worker-2"));
        assert_eq!(failover_out.stdout, b"hi\n");

        // Re-register worker-1 briefly to exercise graceful_drain deregistering + waiting for inflight
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: w1_id,
            endpoint: "http://127.0.0.1:59999".into(),
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 2,
            capacity_vcpus: 0,
            capacity_memory_mb: 0,
            boot_nonce: String::new(),
        });
        assert!(
            w1_svc
                .graceful_drain(Some(&cp_url), Duration::from_secs(3))
                .await
        );
        assert!(
            registry
                .snapshot()
                .workers
                .iter()
                .all(|w| w.worker_id != "worker-1")
        );

        let inflight_resp = inflight_task.await.unwrap().unwrap().into_inner();
        assert_eq!(inflight_resp.exit_code, 0);
        assert_eq!(inflight_resp.stdout, b"drained-ok");
    }

    #[tokio::test]
    async fn resource_weighted_scheduling_isolates_heavy_packs_light_and_handles_oversized() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        for name in ["worker-1", "worker-2"] {
            registry.register_worker(&pb::RegisterWorkerRequest {
                worker_id: name.into(),
                endpoint: format!("http://127.0.0.1:5100{name}"),
                pool: "weighted".into(),
                backend: "local_isolated".into(),
                max_slots: 4,
                capacity_vcpus: 4,
                capacity_memory_mb: 4096,
                boot_nonce: String::new(),
            });
        }

        // Heavy step #1 consumes all 4 vCPUs on primary worker
        let heavy_1 = registry
            .acquire_worker_resources(
                "weighted",
                "org/app",
                StepResourceDemand {
                    vcpus: 4,
                    memory_mb: 3072,
                },
                Duration::from_millis(200),
            )
            .await
            .unwrap();
        let snap1 = registry.snapshot();
        assert_eq!(snap1.total_vcpus, 8);
        assert_eq!(snap1.used_vcpus, 4);
        assert_eq!(snap1.total_memory_mb, 8192);
        assert_eq!(snap1.used_memory_mb, 3072);

        // Heavy step #2 must route to the other worker even though primary still has in_flight=1 < max_slots=4
        let heavy_2 = registry
            .acquire_worker_resources(
                "weighted",
                "org/app",
                StepResourceDemand {
                    vcpus: 4,
                    memory_mb: 2048,
                },
                Duration::from_millis(200),
            )
            .await
            .unwrap();
        assert_ne!(heavy_1.worker_id, heavy_2.worker_id);

        // Both workers at 4/4 vCPUs -> a 1-vCPU step cannot fit
        assert!(
            registry
                .acquire_worker_resources(
                    "weighted",
                    "org/app",
                    StepResourceDemand {
                        vcpus: 1,
                        memory_mb: 256,
                    },
                    Duration::from_millis(30),
                )
                .await
                .is_err()
        );

        // Free worker_2 and pack three 1-vCPU / 1024-MB steps onto it
        let freed_worker_id = heavy_2.worker_id.clone();
        drop(heavy_2);
        let l1 = registry
            .acquire_worker_resources(
                "weighted",
                "org/app",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 1024,
                },
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        let l2 = registry
            .acquire_worker_resources(
                "weighted",
                "org/app",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 1024,
                },
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        let l3 = registry
            .acquire_worker_resources(
                "weighted",
                "org/app",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 1024,
                },
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        assert_eq!(l1.worker_id, freed_worker_id);
        assert_eq!(l2.worker_id, freed_worker_id);
        assert_eq!(l3.worker_id, freed_worker_id);
        let snap_packed = registry.snapshot();
        assert_eq!(snap_packed.used_vcpus, 7);
        assert_eq!(snap_packed.used_memory_mb, 6144);

        // 1-vCPU / 2048-MB step cannot fit because remaining memory on freed_worker_id is only 1024 MiB
        assert!(
            registry
                .acquire_worker_resources(
                    "weighted",
                    "org/app",
                    StepResourceDemand {
                        vcpus: 1,
                        memory_mb: 2048,
                    },
                    Duration::from_millis(30),
                )
                .await
                .is_err()
        );

        drop(heavy_1);
        drop(l1);
        drop(l2);
        drop(l3);
        let snap_idle = registry.snapshot();
        assert_eq!(snap_idle.used_vcpus, 0);
        assert_eq!(snap_idle.used_memory_mb, 0);

        // Oversized step runs exclusively on an idle 4-vCPU worker by clamping to its full capacity
        let oversized = registry
            .acquire_worker_resources(
                "weighted",
                "org/app",
                StepResourceDemand {
                    vcpus: 8,
                    memory_mb: 8192,
                },
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        assert_eq!(oversized.reserved_vcpus, 4);
        assert_eq!(oversized.reserved_memory_mb, 4096);
        let small_peer = registry
            .acquire_worker_resources(
                "weighted",
                "org/app",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 256,
                },
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        assert_ne!(small_peer.worker_id, oversized.worker_id);
        drop(oversized);
        drop(small_peer);

        // When a sufficiently large worker exists, oversized step avoids the smaller workers
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "worker-big".into(),
            endpoint: "http://127.0.0.1:51009".into(),
            pool: "weighted".into(),
            backend: "local_isolated".into(),
            max_slots: 4,
            capacity_vcpus: 8,
            capacity_memory_mb: 16384,
            boot_nonce: String::new(),
        });
        let exact_big = registry
            .acquire_worker_resources(
                "weighted",
                "org/app",
                StepResourceDemand {
                    vcpus: 8,
                    memory_mb: 8192,
                },
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        assert_eq!(exact_big.worker_id, "worker-big");
        assert_eq!(exact_big.reserved_vcpus, 8);
        assert_eq!(exact_big.reserved_memory_mb, 8192);
    }

    struct PoolBMockRunner;

    #[async_trait]
    impl SandboxRunner for PoolBMockRunner {
        fn backend_name(&self) -> &'static str {
            "mock_pool_b_kata"
        }

        async fn execute_step(
            &self,
            _workspace_root: &Path,
            _step: &StepSpec,
        ) -> Result<StepExecutionOutput, RunnerError> {
            Ok(StepExecutionOutput {
                exit_code: 0,
                stdout: b"kata-isolated".to_vec(),
                stderr: Vec::new(),
                duration_ms: 5,
                vm_boot_ms: 22,
                runner_backend: self.backend_name().to_string(),
                worker_id: Some("kata-mock".into()),
                l1_cache_hits: 0,
                blobs_fetched: 0,
            })
        }
    }

    #[tokio::test]
    async fn hybrid_runner_uses_local_fast_path_spills_over_to_pool_a_and_isolates_high_risk() {
        let srv_dir = tempfile::tempdir().unwrap();
        let w_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        std::fs::write(ws_dir.path().join("file.txt"), "hybrid-data\n").unwrap();

        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        // Start Control Plane WorkerRegistryServiceServer
        let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
        let reg_svc = pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
            WorkerRegistryGrpcService::new(registry.clone()),
        );
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(reg_listener);
            let _ = Server::builder()
                .add_service(reg_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        // Start one live Pool A worker
        let w_l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
        let w_svc = Arc::new(WorkerNodeServiceImpl::new(
            "remote-w1".into(),
            Arc::new(LocalIsolatedRunner),
            w_l1,
            2,
        ));
        let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
        let w_grpc = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc);
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
            let _ = Server::builder()
                .add_service(w_grpc)
                .serve_with_incoming(incoming)
                .await;
        });
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "remote-w1".into(),
            endpoint: w_ep,
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 2,
            capacity_vcpus: 4,
            capacity_memory_mb: 4096,
            boot_nonce: String::new(),
        });

        let remote_pool_a: Arc<dyn SandboxRunner> = Arc::new(RemoteWorkerPoolRunner::new(
            registry.clone(),
            "warm",
            cp_url,
        ));
        let hybrid = HybridSpilloverRunner::new(
            Arc::new(LocalIsolatedRunner),
            remote_pool_a,
            Some(Arc::new(PoolBMockRunner)),
            registry.clone(),
            HybridSpilloverConfig {
                local_slots: 2,
                local_vcpus: 4,
                pool: "warm".into(),
                queue_for_autoscaler: false,
            },
        );
        assert_eq!(hybrid.backend_name(), "hybrid_local_spillover");

        let low_ctx = StepDispatchContext {
            repo_id: "org/hybrid-repo".into(),
            risk_level: "LOW".into(),
            ..StepDispatchContext::default()
        };

        // 1. Idle host takes Tier-0 local fast-path with zero network transfer
        let idle_out = hybrid
            .execute_step(
                ws_dir.path(),
                &mk_test_step("idle", vec!["cat", "file.txt"]),
            )
            .await
            .unwrap();
        assert_eq!(idle_out.runner_backend, "local_isolated");
        assert!(idle_out.worker_id.is_none());
        assert_eq!(idle_out.stdout, b"hybrid-data\n");

        // 2. Two concurrent 4-vCPU steps saturate local_vcpus=4 -> second spills immediately to Pool A
        let mut heavy_a = mk_test_step("heavy-a", vec!["sh", "-c", "sleep 0.18 && cat file.txt"]);
        heavy_a.resources.vcpus = 4;
        let mut heavy_b = mk_test_step("heavy-b", vec!["sh", "-c", "sleep 0.18 && cat file.txt"]);
        heavy_b.resources.vcpus = 4;
        let (out_a, out_b) = tokio::join!(
            hybrid.execute_step_with_context(ws_dir.path(), &heavy_a, &low_ctx),
            hybrid.execute_step_with_context(ws_dir.path(), &heavy_b, &low_ctx),
        );
        let out_a = out_a.unwrap();
        let out_b = out_b.unwrap();
        assert_eq!(out_a.exit_code, 0);
        assert_eq!(out_b.exit_code, 0);
        let worker_ids = [out_a.worker_id.as_deref(), out_b.worker_id.as_deref()];
        assert!(
            worker_ids.contains(&None),
            "expected one local fast-path step"
        );
        assert!(
            worker_ids.contains(&Some("remote-w1")),
            "expected second heavy step to spill over to remote Pool A worker"
        );

        // 3. High-risk and Release steps always route to Zero-Trust Pool B even when local is idle
        let high_ctx = StepDispatchContext {
            repo_id: "org/hybrid-repo".into(),
            risk_level: "HIGH".into(),
            ..StepDispatchContext::default()
        };
        let high_out = hybrid
            .execute_step_with_context(
                ws_dir.path(),
                &mk_test_step("high", vec!["echo", "risk"]),
                &high_ctx,
            )
            .await
            .unwrap();
        assert_eq!(high_out.runner_backend, "mock_pool_b_kata");
        assert_eq!(high_out.worker_id.as_deref(), Some("kata-mock"));

        let mut release_step = mk_test_step("rel", vec!["echo", "release"]);
        release_step.stage = Stage::Release;
        let rel_out = hybrid
            .execute_step_with_context(ws_dir.path(), &release_step, &low_ctx)
            .await
            .unwrap();
        assert_eq!(rel_out.runner_backend, "mock_pool_b_kata");

        // 4. With 0 remote workers and queue_for_autoscaler=false, overflowing steps queue cleanly locally
        assert!(registry.deregister_worker("remote-w1"));
        assert_eq!(registry.active_worker_count("warm"), 0);
        let mut q_a = mk_test_step("qa", vec!["sh", "-c", "sleep 0.05 && printf ok-a"]);
        q_a.resources.vcpus = 4;
        let mut q_b = mk_test_step("qb", vec!["sh", "-c", "sleep 0.05 && printf ok-b"]);
        q_b.resources.vcpus = 4;
        let (qa_out, qb_out) = tokio::join!(
            hybrid.execute_step_with_context(ws_dir.path(), &q_a, &low_ctx),
            hybrid.execute_step_with_context(ws_dir.path(), &q_b, &low_ctx),
        );
        let qa_out = qa_out.unwrap();
        let qb_out = qb_out.unwrap();
        assert_eq!(qa_out.worker_id, None);
        assert_eq!(qb_out.worker_id, None);
        assert_eq!(qa_out.stdout, b"ok-a");
        assert_eq!(qb_out.stdout, b"ok-b");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn remote_worker_preserves_confined_relative_symlinks_and_rejects_escapes() {
        let cas_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(cas_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_addr = cp_listener.local_addr().unwrap();
        let cp_url = format!("http://{cp_addr}");
        let reg_svc = WorkerRegistryGrpcService::new(registry.clone());
        tokio::spawn(async move {
            Server::builder()
                .add_service(
                    pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
                )
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(cp_listener))
                .await
                .unwrap();
        });

        let w_dir = tempfile::tempdir().unwrap();
        let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
        let w_svc = WorkerNodeServiceImpl::new(
            "symlink-worker".into(),
            Arc::new(LocalIsolatedRunner),
            l1,
            4,
        );
        let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let w_addr = w_listener.local_addr().unwrap();
        let w_ep = format!("http://{w_addr}");
        tokio::spawn(async move {
            Server::builder()
                .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::new(w_svc))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w_listener))
                .await
                .unwrap();
        });
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "symlink-worker".into(),
            endpoint: w_ep.clone(),
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 4,
            capacity_vcpus: 4,
            capacity_memory_mb: 2048,
            boot_nonce: String::new(),
        });

        // 1. Positive E2E: directory symlink `.claude/skills -> ../.agents/skills` and file symlink
        let ws_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws_dir.path().join(".agents/skills/demo")).unwrap();
        std::fs::create_dir_all(ws_dir.path().join(".claude")).unwrap();
        std::fs::write(
            ws_dir.path().join(".agents/skills/demo/SKILL.md"),
            "name: demo-skill\n",
        )
        .unwrap();
        std::fs::write(ws_dir.path().join("README.md"), "hello-sym\n").unwrap();
        std::os::unix::fs::symlink("../.agents/skills", ws_dir.path().join(".claude/skills"))
            .unwrap();
        std::os::unix::fs::symlink("README.md", ws_dir.path().join("GUIDE.md")).unwrap();

        let index = WorkspaceFileIndex::scan(ws_dir.path()).unwrap();
        let ctx = StepDispatchContext {
            repo_id: "org/uirapia".into(),
            risk_level: "LOW".into(),
            file_hashes: index.files().clone(),
            symlinks: index.symlinks().clone(),
            ..StepDispatchContext::default()
        };

        let mut runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url);
        runner.wait_timeout = Duration::from_millis(20);
        runner.max_dispatch_attempts = 1;
        let step = mk_test_step(
            "verify-links",
            vec![
                "sh",
                "-c",
                "test -L .claude/skills && printf '%s|%s\\n' \"$(readlink .claude/skills)\" \"$(cat .claude/skills/demo/SKILL.md)\" && test -L GUIDE.md && cat GUIDE.md",
            ],
        );
        let out = runner
            .execute_step_with_context(ws_dir.path(), &step, &ctx)
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout, "../.agents/skills|name: demo-skill\nhello-sym\n");

        // 2. Negative RPC: worker rejects escaping and absolute symlink entries before execution
        let mut client = pb::worker_node_service_client::WorkerNodeServiceClient::connect(w_ep)
            .await
            .unwrap();
        let bad_step_json =
            serde_json::to_string(&mk_test_step("noop", vec!["echo", "should-not-run"])).unwrap();
        for bad_target in ["../../etc/passwd", "/etc/passwd"] {
            let err = client
                .execute_remote_step(pb::ExecuteRemoteStepRequest {
                    run_id: "bad-run".into(),
                    workspace_token: "bad-ws".into(),
                    control_plane_endpoint: String::new(),
                    files: vec![pb::WorkspaceFileEntry {
                        path: ".claude/skills".into(),
                        sha256: String::new(),
                        mode: SYMLINK_UNIX_MODE,
                        symlink_target: bad_target.into(),
                    }],
                    step_spec_json: bad_step_json.clone(),
                })
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }

        // Also test fallback scan (`StepDispatchContext::default()`), nested symlink ancestor rejection, and duplicate path rejection
        let fallback_out = runner
            .execute_step(
                ws_dir.path(),
                &mk_test_step(
                    "verify-fallback",
                    vec!["sh", "-c", "readlink .claude/skills"],
                ),
            )
            .await
            .unwrap();
        assert_eq!(fallback_out.exit_code, 0);
        assert_eq!(fallback_out.stdout, b"../.agents/skills\n");

        let nested_err = client
            .execute_remote_step(pb::ExecuteRemoteStepRequest {
                run_id: "bad-nested".into(),
                workspace_token: "bad-nested".into(),
                control_plane_endpoint: String::new(),
                files: vec![
                    pb::WorkspaceFileEntry {
                        path: "linkdir".into(),
                        sha256: String::new(),
                        mode: SYMLINK_UNIX_MODE,
                        symlink_target: ".".into(),
                    },
                    pb::WorkspaceFileEntry {
                        path: "linkdir/sub".into(),
                        sha256: String::new(),
                        mode: SYMLINK_UNIX_MODE,
                        symlink_target: "file.txt".into(),
                    },
                ],
                step_spec_json: bad_step_json.clone(),
            })
            .await
            .unwrap_err();
        assert_eq!(nested_err.code(), tonic::Code::InvalidArgument);

        let dup_err = client
            .execute_remote_step(pb::ExecuteRemoteStepRequest {
                run_id: "bad-dup".into(),
                workspace_token: "bad-dup".into(),
                control_plane_endpoint: String::new(),
                files: vec![
                    pb::WorkspaceFileEntry {
                        path: "dup".into(),
                        sha256: String::new(),
                        mode: SYMLINK_UNIX_MODE,
                        symlink_target: "README.md".into(),
                    },
                    pb::WorkspaceFileEntry {
                        path: "./dup".into(),
                        sha256: String::new(),
                        mode: SYMLINK_UNIX_MODE,
                        symlink_target: "GUIDE.md".into(),
                    },
                ],
                step_spec_json: bad_step_json,
            })
            .await
            .unwrap_err();
        assert_eq!(dup_err.code(), tonic::Code::InvalidArgument);

        // 3. Chained symlink escapes and loops must be rejected before materialization.
        for bad_chain in [
            vec![("a/b/root", "../.."), ("a/b/esc", "root/..")],
            vec![("a/b/d1", ".."), ("a/b/d2", "d1/.."), ("a/b/d3", "d2/..")],
            vec![("loop_a", "loop_b"), ("loop_b", "loop_a")],
        ] {
            let entries = bad_chain
                .into_iter()
                .map(|(path, target)| pb::WorkspaceFileEntry {
                    path: path.into(),
                    sha256: String::new(),
                    mode: SYMLINK_UNIX_MODE,
                    symlink_target: target.into(),
                })
                .collect();
            let err = client
                .execute_remote_step(pb::ExecuteRemoteStepRequest {
                    run_id: "bad-chain".into(),
                    workspace_token: "bad-chain".into(),
                    control_plane_endpoint: String::new(),
                    files: entries,
                    step_spec_json: serde_json::to_string(&mk_test_step(
                        "noop",
                        vec!["echo", "no"],
                    ))
                    .unwrap(),
                })
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }

        // Depth 40 symlink chain is allowed; depth 41 is rejected.
        let mut chain_40 = HashMap::new();
        for i in 0..39 {
            chain_40.insert(
                PathBuf::from(format!("s{i}")),
                PathBuf::from(format!("s{}", i + 1)),
            );
        }
        chain_40.insert(PathBuf::from("s39"), PathBuf::from("README.md"));
        assert!(validate_workspace_symlink_graph(&chain_40).is_ok());

        let mut chain_41 = chain_40;
        chain_41.insert(PathBuf::from("s39"), PathBuf::from("s40"));
        chain_41.insert(PathBuf::from("s40"), PathBuf::from("README.md"));
        assert!(validate_workspace_symlink_graph(&chain_41).is_err());

        // Confined chained symlink (`a/b/root -> ../..` + `a/b/ok -> root/README.md`) is allowed.
        let mut ok_chain = HashMap::new();
        ok_chain.insert(PathBuf::from("a/b/root"), PathBuf::from("../.."));
        ok_chain.insert(PathBuf::from("a/b/ok"), PathBuf::from("root/README.md"));
        assert!(validate_workspace_symlink_graph(&ok_chain).is_ok());
    }

    #[test]
    fn write_back_outputs_enforces_symlink_integrity_sha256_and_mode() {
        let outer = tempfile::tempdir().unwrap();
        let outside_dir = outer.path().join("outside");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_victim = outside_dir.join("victim.txt");
        std::fs::write(&outside_victim, "intact").unwrap();

        let ws = outer.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let payload = b"#!/bin/sh\necho hi\n";
        let valid_sha = hex::encode(Sha256::digest(payload));
        let mut step = mk_test_step("wb", vec!["true"]);
        step.outputs = vec!["**/*".into()];

        // 1. Valid output write-back preserves executable mode 0o755.
        write_back_outputs(
            &ws,
            &step,
            0,
            &[pb::WorkspaceFileEntry {
                path: "bin/run.sh".into(),
                sha256: valid_sha.clone(),
                mode: 0o100755,
                symlink_target: String::new(),
            }],
            &[pb::BlobChunk {
                sha256: valid_sha.clone(),
                data: payload.to_vec(),
            }],
        )
        .unwrap();
        assert_eq!(std::fs::read(ws.join("bin/run.sh")).unwrap(), payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(ws.join("bin/run.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);
        }

        // 2. Reject SHA-256 mismatch and invalid hex digest.
        let mismatch = write_back_outputs(
            &ws,
            &step,
            0,
            &[pb::WorkspaceFileEntry {
                path: "bin/bad.sh".into(),
                sha256: valid_sha,
                mode: 0o644,
                symlink_target: String::new(),
            }],
            &[pb::BlobChunk {
                sha256: hex::encode(Sha256::digest(payload)),
                data: b"tampered".to_vec(),
            }],
        );
        assert!(mismatch.is_err());
        assert!(!ws.join("bin/bad.sh").exists());

        let invalid_hex = write_back_outputs(
            &ws,
            &step,
            0,
            &[pb::WorkspaceFileEntry {
                path: "bin/badhex.sh".into(),
                sha256: "not-a-sha256".into(),
                mode: 0o644,
                symlink_target: String::new(),
            }],
            &[],
        );
        assert!(invalid_hex.is_err());

        // 3. Reject symlink ancestor and symlink leaf in `write_back_outputs`.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_dir, ws.join("out_link_dir")).unwrap();
            let pwn_bytes = b"pwn";
            let pwn_sha = hex::encode(Sha256::digest(pwn_bytes));
            let err_anc = write_back_outputs(
                &ws,
                &step,
                0,
                &[pb::WorkspaceFileEntry {
                    path: "out_link_dir/pwn.txt".into(),
                    sha256: pwn_sha.clone(),
                    mode: 0o644,
                    symlink_target: String::new(),
                }],
                &[pb::BlobChunk {
                    sha256: pwn_sha.clone(),
                    data: pwn_bytes.to_vec(),
                }],
            );
            assert!(err_anc.is_err());
            assert!(!outside_dir.join("pwn.txt").exists());

            std::os::unix::fs::symlink(&outside_victim, ws.join("leaf_link.txt")).unwrap();
            let err_leaf = write_back_outputs(
                &ws,
                &step,
                0,
                &[pb::WorkspaceFileEntry {
                    path: "leaf_link.txt".into(),
                    sha256: pwn_sha.clone(),
                    mode: 0o644,
                    symlink_target: String::new(),
                }],
                &[pb::BlobChunk {
                    sha256: pwn_sha,
                    data: pwn_bytes.to_vec(),
                }],
            );
            assert!(err_leaf.is_err());
            assert_eq!(std::fs::read_to_string(&outside_victim).unwrap(), "intact");
        }
    }

    #[tokio::test]
    async fn fetch_blobs_requires_valid_workspace_token_valid_digest_and_listed_hash() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let outside = dir.path().join("host_secret.txt");
        std::fs::write(&outside, b"host-secret-bytes").unwrap();

        let unlisted_hash = cas.put_blob(b"unlisted-cas-blob").await.unwrap();
        let unlisted_hex = strip_sha256_prefix(&unlisted_hash).to_string();

        let listed_file = dir.path().join("allowed.txt");
        let listed_bytes = b"allowed-workspace-file";
        std::fs::write(&listed_file, listed_bytes).unwrap();
        let listed_hex = sumex_core::cas::sha256_hex(listed_bytes);

        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let mut by_hash = HashMap::new();
        by_hash.insert(listed_hex.clone(), listed_file);
        let _guard = registry.register_workspace("ws_valid".into(), by_hash);

        // 1. Empty or unknown workspace_token must fail with PermissionDenied
        for bad_tok in ["", "ws_unknown"] {
            let err = registry
                .fetch_blobs(bad_tok, std::slice::from_ref(&listed_hex))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::PermissionDenied);
        }

        // 2. Traversal / malformed digests must fail with InvalidArgument
        for bad_digest in [
            "/etc/passwd",
            "../../host_secret.txt",
            "a",
            "aé",
            outside.to_str().unwrap(),
        ] {
            let err = registry
                .fetch_blobs("ws_valid", &[bad_digest.to_string()])
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }

        // 3. Unlisted CAS digest (even if present in CAS) must fail with NotFound
        let err = registry
            .fetch_blobs("ws_valid", &[unlisted_hex])
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        // 4. Authorized listed digest succeeds (even if uppercase)
        let chunks = registry
            .fetch_blobs(
                "ws_valid",
                &[format!("sha256:{}", listed_hex.to_uppercase())],
            )
            .await
            .unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].sha256, listed_hex);
        assert_eq!(chunks[0].data, listed_bytes);
    }

    #[tokio::test]
    async fn grpc_worker_services_enforce_bearer_auth_and_dispatch_end_to_end() {
        let srv_dir = tempfile::tempdir().unwrap();
        let w_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        std::fs::write(ws_dir.path().join("src.txt"), "auth-payload\n").unwrap();

        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let token = "cluster-auth-token";

        // Start authenticated WorkerRegistryGrpcService
        let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
        let reg_svc = pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
            WorkerRegistryGrpcService::new(registry.clone()).with_auth_token(Some(token.into())),
        );
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(reg_listener);
            let _ = Server::builder()
                .add_service(reg_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        // Start authenticated WorkerNodeServiceImpl
        let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
        let w_svc = Arc::new(
            WorkerNodeServiceImpl::new("auth-w1".into(), Arc::new(LocalIsolatedRunner), l1, 2)
                .with_auth_token(Some(token.into())),
        );
        let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
        let w_grpc =
            pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc.clone());
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
            let _ = Server::builder()
                .add_service(w_grpc)
                .serve_with_incoming(incoming)
                .await;
        });

        // Unauthenticated and wrong-token calls to WorkerRegistryGrpcService must fail with Unauthenticated
        let mut reg_client =
            pb::worker_registry_service_client::WorkerRegistryServiceClient::connect(
                cp_url.clone(),
            )
            .await
            .unwrap();
        let reg_req = pb::RegisterWorkerRequest {
            worker_id: "auth-w1".into(),
            endpoint: w_ep.clone(),
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 2,
            capacity_vcpus: 2,
            capacity_memory_mb: 1024,
            boot_nonce: String::new(),
        };
        assert_eq!(
            reg_client
                .register_worker(reg_req.clone())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        assert_eq!(
            reg_client
                .register_worker(with_bearer_auth(reg_req.clone(), Some("wrong-token")).unwrap())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        let hb_req = pb::HeartbeatRequest {
            worker_id: "auth-w1".into(),
            active_slots: 0,
            l1_cached_blobs: 0,
        };
        assert_eq!(
            reg_client
                .heartbeat(hb_req.clone())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        let dereg_req = pb::DeregisterWorkerRequest {
            worker_id: "auth-w1".into(),
        };
        assert_eq!(
            reg_client
                .deregister_worker(dereg_req.clone())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        let fetch_req = pb::FetchBlobsRequest {
            workspace_token: "ws".into(),
            sha256_digests: vec![],
        };
        assert_eq!(
            reg_client.fetch_blobs(fetch_req).await.unwrap_err().code(),
            tonic::Code::Unauthenticated
        );

        // Authenticated registration & heartbeat succeed
        assert!(
            reg_client
                .register_worker(with_bearer_auth(reg_req, Some(token)).unwrap())
                .await
                .unwrap()
                .into_inner()
                .accepted
        );
        assert!(
            reg_client
                .heartbeat(with_bearer_auth(hb_req, Some(token)).unwrap())
                .await
                .unwrap()
                .into_inner()
                .ok
        );

        // Unauthenticated calls to WorkerNodeServiceImpl must fail with Unauthenticated
        let mut node_client =
            pb::worker_node_service_client::WorkerNodeServiceClient::connect(w_ep)
                .await
                .unwrap();
        assert_eq!(
            node_client
                .ping(pb::WorkerPingRequest {})
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        assert_eq!(
            node_client
                .ping(with_bearer_auth(pb::WorkerPingRequest {}, Some("wrong")).unwrap())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        let step_json = serde_json::to_string(&mk_test_step("ok", vec!["cat", "src.txt"])).unwrap();
        assert_eq!(
            node_client
                .execute_remote_step(pb::ExecuteRemoteStepRequest {
                    run_id: "r1".into(),
                    workspace_token: "ws1".into(),
                    control_plane_endpoint: cp_url.clone(),
                    files: vec![],
                    step_spec_json: step_json,
                })
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );

        // Authenticated ping succeeds
        assert!(
            node_client
                .ping(with_bearer_auth(pb::WorkerPingRequest {}, Some(token)).unwrap())
                .await
                .unwrap()
                .into_inner()
                .ready
        );

        // RemoteWorkerPoolRunner without token fails with Unauthenticated; with token succeeds including FetchBlobs
        let unauth_runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url.clone());
        let err = unauth_runner
            .execute_step(
                ws_dir.path(),
                &mk_test_step("unauth", vec!["cat", "src.txt"]),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("invalid or missing bearer token"),
            "unexpected error: {err}"
        );

        let auth_runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url.clone())
            .with_auth_token(Some(token.into()));
        let out = auth_runner
            .execute_step(
                ws_dir.path(),
                &mk_test_step("auth-ok", vec!["cat", "src.txt"]),
            )
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, b"auth-payload\n");
        assert_eq!(out.blobs_fetched, 1);

        // Authenticated graceful_drain deregisters from registry
        assert!(
            w_svc
                .graceful_drain(Some(&cp_url), Duration::from_secs(2))
                .await
        );
        assert_eq!(registry.active_worker_count("warm"), 0);
    }

    pub(super) async fn wait_for_queued_steps(registry: &WorkerRegistry, expected: u64) {
        for _ in 0..100 {
            if registry.snapshot().queued_steps == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!(
            "timed out waiting for queued_steps == {expected} (got {})",
            registry.snapshot().queued_steps
        );
    }

    pub(super) fn register_test_worker(
        registry: &WorkerRegistry,
        worker_id: &str,
        pool: &str,
        max_slots: u32,
        capacity_vcpus: u32,
    ) {
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: worker_id.into(),
            endpoint: format!("http://127.0.0.1:5200{worker_id}"),
            pool: pool.into(),
            backend: "local_isolated".into(),
            max_slots,
            capacity_vcpus,
            capacity_memory_mb: capacity_vcpus.saturating_mul(1024),
            boot_nonce: String::new(),
        });
    }

    #[tokio::test]
    async fn fifo_queue_runs_busy_tasks_beyond_no_worker_timeout_and_tracks_queued_steps() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        register_test_worker(&registry, "worker-1", "warm", 1, 1);

        let no_worker_timeout = Duration::from_millis(50);
        let demand = StepResourceDemand::default();

        // Hold the only worker slot for 80ms (> 50ms no_worker_timeout) while 3 tasks queue up.
        let holder = registry
            .acquire_worker_resources_queued("warm", "org/fifo", demand, no_worker_timeout)
            .await
            .unwrap();

        let observed = Arc::new(Mutex::new(Vec::<(usize, u64)>::new()));
        let mut handles = Vec::new();
        for task_id in 1..=3usize {
            let reg = registry.clone();
            let obs = observed.clone();
            handles.push(tokio::spawn(async move {
                let lease = reg
                    .acquire_worker_resources_queued("warm", "org/fifo", demand, no_worker_timeout)
                    .await?;
                let remaining_queued = reg.snapshot().queued_steps;
                obs.lock().unwrap().push((task_id, remaining_queued));
                tokio::time::sleep(Duration::from_millis(80)).await;
                drop(lease);
                Ok::<(), RunnerError>(())
            }));
            wait_for_queued_steps(&registry, task_id as u64).await;
        }

        // Wait longer than no_worker_timeout while the worker stays busy; queued tasks must remain alive.
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert_eq!(registry.snapshot().queued_steps, 3);
        drop(holder);

        for h in handles {
            h.await.unwrap().unwrap();
        }

        let obs = observed.lock().unwrap().clone();
        assert_eq!(obs, vec![(1, 2), (2, 1), (3, 0)]);
        let snap = registry.snapshot();
        assert_eq!(snap.queued_steps, 0);
        assert_eq!(snap.in_flight_slots, 0);
    }

    #[tokio::test]
    async fn remote_worker_pool_runner_queues_fifo_beyond_wait_timeout() {
        let cas_dir = tempfile::tempdir().unwrap();
        let w_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        std::fs::write(ws_dir.path().join("in.txt"), "ok\n").unwrap();

        let cas = CasStore::open(cas_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
        let reg_svc = WorkerRegistryGrpcService::new(registry.clone());
        tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(
                    pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
                )
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(reg_listener))
                .await;
        });

        let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
        let w_svc = Arc::new(WorkerNodeServiceImpl::new(
            "worker-fifo-1".into(),
            Arc::new(LocalIsolatedRunner),
            l1,
            1,
        ));
        let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc),
                )
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w_listener))
                .await;
        });

        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "worker-fifo-1".into(),
            endpoint: w_ep,
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 1,
            capacity_vcpus: 1,
            capacity_memory_mb: 1024,
            boot_nonce: String::new(),
        });

        let mut runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url);
        runner.wait_timeout = Duration::from_millis(50);
        let runner = Arc::new(runner);

        let ctx = StepDispatchContext {
            repo_id: "org/fifo-runner".into(),
            risk_level: "LOW".into(),
            ..StepDispatchContext::default()
        };

        let mut handles = Vec::new();
        for idx in 1..=3usize {
            let r = runner.clone();
            let ws = ws_dir.path().to_path_buf();
            let c = ctx.clone();
            let step = mk_test_step(
                &format!("fifo-{idx}"),
                vec!["sh", "-c", &format!("sleep 0.08 && printf step-{idx}")],
            );
            handles.push(tokio::spawn(async move {
                r.execute_step_with_context(&ws, &step, &c).await
            }));
            if idx == 1 {
                for _ in 0..100 {
                    if registry.snapshot().in_flight_slots == 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                assert_eq!(registry.snapshot().in_flight_slots, 1);
            } else {
                wait_for_queued_steps(&registry, (idx - 1) as u64).await;
            }
        }

        for (idx, h) in handles.into_iter().enumerate() {
            let out = h.await.unwrap().unwrap();
            assert_eq!(out.exit_code, 0);
            assert_eq!(out.stdout, format!("step-{}", idx + 1).into_bytes());
        }
        assert_eq!(registry.snapshot().queued_steps, 0);
    }

    #[tokio::test]
    async fn fifo_queue_prevents_late_arrival_starvation() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        register_test_worker(&registry, "worker-1", "warm", 4, 4);

        // Case 1: Late arrival cannot steal a newly freed slot on fast path while a waiter is queued.
        let holder = registry
            .acquire_worker_resources_queued(
                "warm",
                "org/repo",
                StepResourceDemand {
                    vcpus: 4,
                    memory_mb: 1024,
                },
                Duration::from_secs(5),
            )
            .await
            .unwrap();

        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let w1 = {
            let reg = registry.clone();
            let ord = order.clone();
            tokio::spawn(async move {
                let lease = reg
                    .acquire_worker_resources_queued(
                        "warm",
                        "org/repo",
                        StepResourceDemand {
                            vcpus: 4,
                            memory_mb: 1024,
                        },
                        Duration::from_secs(5),
                    )
                    .await
                    .unwrap();
                ord.lock().unwrap().push("waiter-1");
                tokio::time::sleep(Duration::from_millis(20)).await;
                drop(lease);
            })
        };
        wait_for_queued_steps(&registry, 1).await;

        // Free the slot and immediately invoke a fast-path arrival before waiter-1 runs again.
        drop(holder);
        let w2 = {
            let reg = registry.clone();
            let ord = order.clone();
            async move {
                let lease = reg
                    .acquire_worker_resources_queued(
                        "warm",
                        "org/repo",
                        StepResourceDemand {
                            vcpus: 1,
                            memory_mb: 256,
                        },
                        Duration::from_secs(5),
                    )
                    .await
                    .unwrap();
                ord.lock().unwrap().push("latecomer");
                drop(lease);
            }
        };
        w2.await;
        w1.await.unwrap();
        assert_eq!(*order.lock().unwrap(), vec!["waiter-1", "latecomer"]);

        // Case 2: Small latecomer cannot cut ahead of a larger queued waiter even if partial vCPUs are free.
        let partial_holder = registry
            .acquire_worker_resources_queued(
                "warm",
                "org/repo",
                StepResourceDemand {
                    vcpus: 2,
                    memory_mb: 512,
                },
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        let order2 = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let large_waiter = {
            let reg = registry.clone();
            let ord = order2.clone();
            tokio::spawn(async move {
                let lease = reg
                    .acquire_worker_resources_queued(
                        "warm",
                        "org/repo",
                        StepResourceDemand {
                            vcpus: 4,
                            memory_mb: 1024,
                        },
                        Duration::from_secs(5),
                    )
                    .await
                    .unwrap();
                ord.lock().unwrap().push("large-head");
                tokio::time::sleep(Duration::from_millis(20)).await;
                drop(lease);
            })
        };
        wait_for_queued_steps(&registry, 1).await;

        let small_latecomer = {
            let reg = registry.clone();
            let ord = order2.clone();
            tokio::spawn(async move {
                let lease = reg
                    .acquire_worker_resources_queued(
                        "warm",
                        "org/repo",
                        StepResourceDemand {
                            vcpus: 1,
                            memory_mb: 256,
                        },
                        Duration::from_secs(5),
                    )
                    .await
                    .unwrap();
                ord.lock().unwrap().push("small-late");
                drop(lease);
            })
        };
        wait_for_queued_steps(&registry, 2).await;

        // While partial_holder is held, small-late must remain queued behind large-head.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(order2.lock().unwrap().is_empty());

        // Different pool does not starve and is not blocked by "warm" waiters, whereas a wildcard
        // "*" arrival must still queue behind an earlier "warm" waiter even when "cold" is idle.
        register_test_worker(&registry, "worker-cold-1", "cold", 1, 1);
        let cold_lease = registry
            .acquire_worker_resources_queued(
                "cold",
                "org/repo",
                StepResourceDemand::default(),
                Duration::from_millis(50),
            )
            .await
            .unwrap();
        drop(cold_lease);

        let wildcard_starved = tokio::spawn({
            let reg = registry.clone();
            async move {
                reg.acquire_worker_resources(
                    "*",
                    "org/repo",
                    StepResourceDemand::default(),
                    Duration::from_millis(15),
                )
                .await
            }
        });
        assert!(
            wildcard_starved.await.unwrap().is_err(),
            "wildcard arrival must not bypass queued 'warm' waiter even when 'cold' is idle"
        );

        drop(partial_holder);
        large_waiter.await.unwrap();
        small_latecomer.await.unwrap();
        assert_eq!(*order2.lock().unwrap(), vec!["large-head", "small-late"]);
        assert_eq!(registry.snapshot().queued_steps, 0);
    }

    #[tokio::test]
    async fn fifo_queue_dropping_cancelled_head_immediately_promotes_next_waiter() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        register_test_worker(&registry, "worker-1", "warm", 4, 4);

        // Hold 2 of 4 vCPUs: 2 vCPUs are free, so a 1-vCPU second waiter can immediately acquire
        // as soon as the 4-vCPU FIFO head is cancelled — without partial_holder ever changing!
        let partial_holder = registry
            .acquire_worker_resources_queued(
                "warm",
                "org/repo",
                StepResourceDemand {
                    vcpus: 2,
                    memory_mb: 512,
                },
                Duration::from_secs(5),
            )
            .await
            .unwrap();

        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let head_handle = {
            let reg = registry.clone();
            tokio::spawn(async move {
                tokio::select! {
                    res = reg.acquire_worker_resources_queued(
                        "warm",
                        "org/repo",
                        StepResourceDemand { vcpus: 4, memory_mb: 1024 },
                        Duration::from_secs(5),
                    ) => Some(res),
                    _ = cancel_rx => None,
                }
            })
        };
        wait_for_queued_steps(&registry, 1).await;

        let second_handle = {
            let reg = registry.clone();
            tokio::spawn(async move {
                reg.acquire_worker_resources_queued(
                    "warm",
                    "org/repo",
                    StepResourceDemand {
                        vcpus: 1,
                        memory_mb: 256,
                    },
                    Duration::from_secs(5),
                )
                .await
            })
        };
        wait_for_queued_steps(&registry, 2).await;

        // Cancel the head waiter; QueueWaiterGuard::drop must decrement queued_steps and wake second_handle.
        let _ = cancel_tx.send(());
        assert!(head_handle.await.unwrap().is_none());

        // Must promote well before the 200ms fallback poll interval.
        let promoted_lease = tokio::time::timeout(Duration::from_millis(100), second_handle)
            .await
            .expect("second waiter must be woken immediately when head drops")
            .unwrap()
            .unwrap();
        assert_eq!(registry.snapshot().queued_steps, 0);
        drop(promoted_lease);
        drop(partial_holder);
    }

    #[tokio::test]
    async fn queued_acquire_fails_when_pool_has_zero_healthy_workers() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 1_000));
        let demand = StepResourceDemand::default();

        // 1. Initially empty pool fails after no_worker_timeout.
        let start = Instant::now();
        let err = registry
            .acquire_worker_resources_queued("warm", "org/repo", demand, Duration::from_millis(50))
            .await
            .err()
            .expect("empty pool must fail after no_worker_timeout");
        assert!(
            err.to_string()
                .contains("no ready worker available in pool 'warm' within 50ms"),
            "unexpected error: {err}"
        );
        assert!(start.elapsed() >= Duration::from_millis(45));
        assert_eq!(registry.snapshot().queued_steps, 0);

        // 2. Worker deregistering while waiter is queued triggers immediate countdown & failure.
        register_test_worker(&registry, "worker-1", "warm", 1, 1);
        let holder = registry
            .acquire_worker_resources_queued("warm", "org/repo", demand, Duration::from_millis(50))
            .await
            .unwrap();
        let reg_dereg = registry.clone();
        let waiter = tokio::spawn(async move {
            reg_dereg
                .acquire_worker_resources_queued(
                    "warm",
                    "org/repo",
                    demand,
                    Duration::from_millis(50),
                )
                .await
        });
        wait_for_queued_steps(&registry, 1).await;

        // Stay healthy & busy past 50ms -> waiter stays queued.
        tokio::time::sleep(Duration::from_millis(75)).await;
        assert_eq!(registry.snapshot().queued_steps, 1);

        let dereg_at = Instant::now();
        assert!(registry.deregister_worker("worker-1"));
        drop(holder);
        let err = tokio::time::timeout(Duration::from_millis(150), waiter)
            .await
            .expect("deregister_worker must notify queued waiter promptly")
            .unwrap()
            .err()
            .expect("waiter must fail when 0 workers remain");
        assert!(
            err.to_string()
                .contains("no ready worker available in pool 'warm' within 50ms"),
            "unexpected error: {err}"
        );
        assert!(dereg_at.elapsed() >= Duration::from_millis(45));
        assert_eq!(registry.snapshot().queued_steps, 0);

        // 3. Transient 0-worker period clears no_worker_since when an active worker appears.
        let reset_head = tokio::spawn({
            let reg = registry.clone();
            async move {
                let lease = reg
                    .acquire_worker_resources_queued(
                        "warm",
                        "org/repo",
                        demand,
                        Duration::from_millis(80),
                    )
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(90)).await;
                drop(lease);
            }
        });
        wait_for_queued_steps(&registry, 1).await;

        let reset_second = tokio::spawn({
            let reg = registry.clone();
            async move {
                reg.acquire_worker_resources_queued(
                    "warm",
                    "org/repo",
                    demand,
                    Duration::from_millis(80),
                )
                .await
            }
        });
        wait_for_queued_steps(&registry, 2).await;

        // Wait 45ms (< 80ms) with 0 workers, then register worker-temp so reset_head occupies it
        // while reset_second remains queued past the original 80ms mark.
        tokio::time::sleep(Duration::from_millis(45)).await;
        register_test_worker(&registry, "worker-temp", "warm", 1, 1);
        wait_for_queued_steps(&registry, 1).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(registry.snapshot().queued_steps, 1);

        // Deregister worker-temp while reset_head still holds it so reset_second cannot reserve it,
        // forcing a fresh 80ms countdown (still queued at 35ms, fails only after ~80ms).
        assert!(registry.deregister_worker("worker-temp"));
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert_eq!(registry.snapshot().queued_steps, 1);
        let reset_err = tokio::time::timeout(Duration::from_millis(150), reset_second)
            .await
            .expect("second waiter must fail after fresh 80ms countdown")
            .unwrap()
            .err()
            .expect("deregistered pool must fail");
        assert!(
            reset_err
                .to_string()
                .contains("no ready worker available in pool 'warm' within 80ms"),
            "unexpected error: {reset_err}"
        );
        reset_head.await.unwrap();

        // 4. Worker expiring silently via heartbeat TTL triggers failure after no_worker_timeout.
        register_test_worker(&registry, "worker-ttl", "warm", 1, 1);
        let ttl_holder = registry
            .acquire_worker_resources_queued("warm", "org/repo", demand, Duration::from_millis(50))
            .await
            .unwrap();
        let reg_ttl = registry.clone();
        let ttl_waiter = tokio::spawn(async move {
            reg_ttl
                .acquire_worker_resources_queued(
                    "warm",
                    "org/repo",
                    demand,
                    Duration::from_millis(50),
                )
                .await
        });
        wait_for_queued_steps(&registry, 1).await;
        // Wait for heartbeat_ttl_ms (1_000ms) + poll/timeout. Keep ttl_holder alive so slot isn't freed.
        let ttl_err = tokio::time::timeout(Duration::from_millis(1_600), ttl_waiter)
            .await
            .expect("expired worker must cause waiter to fail")
            .unwrap()
            .err()
            .expect("expired worker pool must fail");
        assert!(
            ttl_err
                .to_string()
                .contains("no ready worker available in pool 'warm' within 50ms"),
            "unexpected error: {ttl_err}"
        );
        drop(ttl_holder);
        assert_eq!(registry.snapshot().queued_steps, 0);
    }

    #[tokio::test]
    async fn queued_acquire_wakes_immediately_on_worker_scale_up() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let reg_w = registry.clone();
        let waiter = tokio::spawn(async move {
            reg_w
                .acquire_worker_resources_queued(
                    "warm",
                    "org/repo",
                    StepResourceDemand::default(),
                    Duration::from_secs(5),
                )
                .await
        });
        wait_for_queued_steps(&registry, 1).await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        register_test_worker(&registry, "worker-scaled", "warm", 1, 1);
        let lease = tokio::time::timeout(Duration::from_millis(100), waiter)
            .await
            .expect("register_worker must wake queued waiter immediately")
            .unwrap()
            .unwrap();
        assert_eq!(lease.worker_id, "worker-scaled");
        assert_eq!(registry.snapshot().queued_steps, 0);
    }

    #[tokio::test]
    async fn queued_acquire_bounded_fails_when_workers_stay_busy_past_queue_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        register_test_worker(&registry, "worker-busy", "warm", 1, 1);

        let demand = StepResourceDemand::default();
        let holder = registry
            .acquire_worker_resources_queued_bounded(
                "warm",
                "org/repo",
                demand,
                Duration::from_secs(5),
                Some(Duration::from_secs(5)),
            )
            .await
            .unwrap();

        let reg1 = registry.clone();
        let first_waiter = tokio::spawn(async move {
            reg1.acquire_worker_resources_queued_bounded(
                "warm",
                "org/repo",
                demand,
                Duration::from_secs(5),
                Some(Duration::from_millis(60)),
            )
            .await
        });
        wait_for_queued_steps(&registry, 1).await;

        let reg2 = registry.clone();
        let second_waiter = tokio::spawn(async move {
            reg2.acquire_worker_resources_queued_bounded(
                "warm",
                "org/repo",
                demand,
                Duration::from_secs(5),
                Some(Duration::from_secs(5)),
            )
            .await
        });
        wait_for_queued_steps(&registry, 2).await;

        let err = tokio::time::timeout(Duration::from_millis(250), first_waiter)
            .await
            .expect("bounded queue waiter must time out despite active busy worker")
            .unwrap()
            .err()
            .expect("expected queue timeout error");
        let msg = err.to_string();
        assert!(
            msg.contains("step queued in pool 'warm' timed out after 60ms")
                && msg.contains("1 active workers"),
            "unexpected bounded queue timeout message: {msg}"
        );

        drop(holder);
        let second_lease = tokio::time::timeout(Duration::from_millis(200), second_waiter)
            .await
            .expect("second waiter must be promoted after holder drops")
            .unwrap()
            .unwrap();
        drop(second_lease);
        assert_eq!(registry.snapshot().queued_steps, 0);
    }

    #[tokio::test]
    async fn queued_acquire_bounded_succeeds_past_no_worker_timeout_within_queue_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        register_test_worker(&registry, "worker-busy", "warm", 1, 1);

        let demand = StepResourceDemand::default();
        let holder = registry
            .acquire_worker_resources_queued_bounded(
                "warm",
                "org/repo",
                demand,
                Duration::from_millis(40),
                Some(Duration::from_millis(500)),
            )
            .await
            .unwrap();

        let reg = registry.clone();
        let waiter = tokio::spawn(async move {
            reg.acquire_worker_resources_queued_bounded(
                "warm",
                "org/repo",
                demand,
                Duration::from_millis(40),
                Some(Duration::from_millis(500)),
            )
            .await
        });
        wait_for_queued_steps(&registry, 1).await;

        // Hold busy beyond no_worker_timeout (40ms) but well below queue_timeout (500ms).
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(registry.snapshot().queued_steps, 1);
        drop(holder);

        let lease = tokio::time::timeout(Duration::from_millis(200), waiter)
            .await
            .expect("waiter must stay queued while worker is active within queue_timeout")
            .unwrap()
            .unwrap();
        drop(lease);
        assert_eq!(registry.snapshot().queued_steps, 0);
    }

    #[tokio::test]
    async fn queued_acquire_bounded_enforces_no_worker_timeout_before_long_queue_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let start = Instant::now();
        let err = registry
            .acquire_worker_resources_queued_bounded(
                "warm",
                "org/repo",
                StepResourceDemand::default(),
                Duration::from_millis(50),
                Some(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("0-worker pool must fail at no_worker_timeout before long queue_timeout");
        let msg = err.to_string();
        assert!(
            msg.contains("no ready worker available in pool 'warm' within 50ms")
                && msg.contains("0 healthy workers registered"),
            "unexpected 0-worker timeout error: {msg}"
        );
        assert!(start.elapsed() < Duration::from_millis(300));
        assert_eq!(registry.snapshot().queued_steps, 0);
    }

    #[tokio::test]
    async fn remote_worker_pool_runner_defaults_and_cumulative_queue_timeout_across_retries() {
        let cas_dir = tempfile::tempdir().unwrap();
        let w1_dir = tempfile::tempdir().unwrap();
        let w2_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        std::fs::write(ws_dir.path().join("in.txt"), "ok\n").unwrap();

        let cas = CasStore::open(cas_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let defaults_runner =
            RemoteWorkerPoolRunner::new(registry.clone(), "warm", "http://127.0.0.1:50051");
        assert_eq!(
            defaults_runner.wait_timeout,
            Duration::from_secs(DEFAULT_CLUSTER_NO_WORKER_TIMEOUT_SECS)
        );
        assert_eq!(
            defaults_runner.queue_timeout,
            Duration::from_secs(DEFAULT_CLUSTER_QUEUE_TIMEOUT_SECS)
        );

        let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
        let reg_svc = WorkerRegistryGrpcService::new(registry.clone());
        tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(
                    pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
                )
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(reg_listener))
                .await;
        });

        let spawn_w = |wid: &str, dir: &Path| {
            let wid = wid.to_string();
            let dir = dir.to_path_buf();
            async move {
                let l1 = Arc::new(L1CasStore::open(&dir).unwrap());
                let svc = Arc::new(WorkerNodeServiceImpl::new(
                    wid.clone(),
                    Arc::new(LocalIsolatedRunner),
                    l1,
                    1,
                ));
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let ep = format!("http://{}", listener.local_addr().unwrap());
                let svc_srv = svc.clone();
                tokio::spawn(async move {
                    let _ = Server::builder()
                        .add_service(
                            pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(
                                svc_srv,
                            ),
                        )
                        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(
                            listener,
                        ))
                        .await;
                });
                (wid, ep, svc)
            }
        };

        let (w1_id, w1_ep, w1_svc) = spawn_w("w-drain", w1_dir.path()).await;
        let (w2_id, w2_ep, _w2_svc) = spawn_w("w-busy", w2_dir.path()).await;

        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: w1_id,
            endpoint: w1_ep,
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 1,
            capacity_vcpus: 1,
            capacity_memory_mb: 512,
            boot_nonce: String::new(),
        });
        let holder_1 = registry
            .acquire_worker_slot("warm", "org/retry-budget", Duration::from_secs(1))
            .await
            .unwrap();

        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: w2_id,
            endpoint: w2_ep,
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 1,
            capacity_vcpus: 1,
            capacity_memory_mb: 512,
            boot_nonce: String::new(),
        });
        let holder_2 = registry
            .acquire_worker_slot("warm", "org/retry-budget", Duration::from_secs(1))
            .await
            .unwrap();

        w1_svc.start_drain();

        let runner = Arc::new(
            RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url)
                .with_no_worker_timeout(Duration::from_secs(5))
                .with_queue_timeout(Duration::from_millis(140)),
        );
        assert_eq!(runner.wait_timeout, Duration::from_secs(5));
        assert_eq!(runner.queue_timeout, Duration::from_millis(140));

        let step = mk_test_step("retry-budget-step", vec!["cat", "in.txt"]);
        let ws = ws_dir.path().to_path_buf();
        let runner_task = runner.clone();
        let started_at = Instant::now();
        let exec_handle = tokio::spawn(async move { runner_task.execute_step(&ws, &step).await });
        wait_for_queued_steps(&registry, 1).await;

        // Burn 95ms of the 140ms cumulative queue budget before waking attempt 1 on draining w1.
        tokio::time::sleep(Duration::from_millis(95)).await;
        drop(holder_1);

        // Attempt 2 must only receive the ~45ms remaining budget, not a fresh 140ms wait.
        let err = tokio::time::timeout(Duration::from_millis(200), exec_handle)
            .await
            .expect("cumulative queue budget must expire before a second full 140ms wait")
            .unwrap()
            .expect_err("expected cumulative queue timeout error");
        let total_elapsed = started_at.elapsed();
        let msg = err.to_string();
        assert!(
            total_elapsed < Duration::from_millis(205),
            "expected total wait near 140ms, took {:?}",
            total_elapsed
        );
        assert!(
            msg.contains("step queued in pool 'warm' timed out after 140ms"),
            "unexpected cumulative retry timeout message: {msg}"
        );

        drop(holder_2);
        assert_eq!(registry.snapshot().queued_steps, 0);
    }

    #[tokio::test]
    async fn k8s_sandbox_connects_to_ipv6_pod_ip_endpoint() {
        let Ok(w_listener) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let w_port = w_listener.local_addr().unwrap().port();
        let w_dir = tempfile::tempdir().unwrap();
        let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
        let w_svc = Arc::new(WorkerNodeServiceImpl::new(
            "kata-ipv6".into(),
            Arc::new(LocalIsolatedRunner),
            l1,
            1,
        ));
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
            let _ = Server::builder()
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc),
                )
                .serve_with_incoming(incoming)
                .await;
        });

        let k8s_app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(|| async { Json(json!({ "metadata": { "name": "claim" } })) }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                get(|| async {
                    Json(json!({
                        "status": {
                            "conditions": [{ "type": "Ready", "status": "True" }],
                            "sandbox": { "name": "kata-ipv6", "podIPs": ["::1"] }
                        }
                    }))
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                delete(|| async { Json(json!({ "status": "Success" })) }),
            );
        let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k8s_addr = k8s_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(k8s_listener, k8s_app).await;
        });

        let srv_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let k8s = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "ns".into(),
                warm_pool: "kata".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: w_port,
                control_plane_advertise_url: "http://[::1]:50051".into(),
                claim_timeout: Duration::from_secs(5),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap();

        let out = k8s
            .execute_step(ws_dir.path(), &mk_test_step("v6", vec!["printf", "v6-ok"]))
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, b"v6-ok");
    }

    #[test]
    fn format_http_endpoint_and_socket_addr_bracket_ipv6_consistently() {
        assert_eq!(
            format_http_endpoint("10.42.0.12", 50052),
            "http://10.42.0.12:50052"
        );
        assert_eq!(
            format_http_endpoint("fd00::12", 50052),
            "http://[fd00::12]:50052"
        );
        assert_eq!(
            format_http_endpoint("[fd00::12]", 50052),
            "http://[fd00::12]:50052"
        );
        assert_eq!(
            format_http_endpoint("fe80::1%eth0", 50052),
            "http://[fe80::1%eth0]:50052"
        );
        assert_eq!(
            format_http_endpoint("worker-0.sumex.svc", 50052),
            "http://worker-0.sumex.svc:50052"
        );
        assert_eq!(
            socket_addr_to_http_endpoint("0.0.0.0:50051".parse().unwrap()),
            "http://127.0.0.1:50051"
        );
        assert_eq!(
            socket_addr_to_http_endpoint("[::]:50051".parse().unwrap()),
            "http://[::1]:50051"
        );
        assert_eq!(
            socket_addr_to_http_endpoint("[2001:db8::5]:50051".parse().unwrap()),
            "http://[2001:db8::5]:50051"
        );
    }

    #[tokio::test]
    async fn k8s_sandbox_deletes_claim_when_cancelled_mid_wait() {
        let created_claims: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let deleted_claims: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let delete_notify = Arc::new(Notify::new());
        let get_started = Arc::new(Notify::new());

        let c_post = created_claims.clone();
        let c_del = deleted_claims.clone();
        let del_tx = delete_notify.clone();
        let get_tx = get_started.clone();

        let k8s_app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(move |Json(payload): Json<Value>| {
                    let c = c_post.clone();
                    async move {
                        let name = payload["metadata"]["name"].as_str().unwrap().to_string();
                        c.lock().unwrap().push(name.clone());
                        Json(json!({ "metadata": { "name": name } }))
                    }
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                get(move || {
                    let g = get_tx.clone();
                    async move {
                        g.notify_waiters();
                        Json(json!({
                            "status": {
                                "conditions": [{ "type": "Ready", "status": "False" }]
                            }
                        }))
                    }
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                delete(move |AxumPath(name): AxumPath<String>| {
                    let d = c_del.clone();
                    let n = del_tx.clone();
                    async move {
                        d.lock().unwrap().push(name);
                        n.notify_waiters();
                        Json(json!({ "status": "Success" }))
                    }
                }),
            );

        let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k8s_addr = k8s_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(k8s_listener, k8s_app).await;
        });

        let srv_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let k8s = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "ns".into(),
                warm_pool: "kata".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(10),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap();

        let step = mk_test_step("cancel-me", vec!["echo", "hi"]);
        {
            let fut = k8s.execute_step(ws_dir.path(), &step);
            tokio::select! {
                _ = fut => panic!("expected cancellation before claim becomes ready"),
                _ = get_started.notified() => {}
            }
        }

        tokio::time::timeout(Duration::from_secs(2), delete_notify.notified())
            .await
            .expect("Drop cleanup guard must delete SandboxClaim upon cancellation");
        let created = created_claims.lock().unwrap().clone();
        let deleted = deleted_claims.lock().unwrap().clone();
        assert_eq!(created.len(), 1);
        assert_eq!(deleted, created);
    }

    #[tokio::test]
    async fn k8s_sandbox_wait_fails_fast_on_auth_or_not_found_and_backs_off() {
        use axum::http::StatusCode;
        let poll_mode = Arc::new(AtomicU32::new(401));
        let poll_count = Arc::new(AtomicU32::new(0));
        let deleted_claims: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let mode_get = poll_mode.clone();
        let count_get = poll_count.clone();
        let mode_pod = poll_mode.clone();
        let del_vec = deleted_claims.clone();

        let k8s_app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(|| async { Json(json!({ "metadata": { "name": "c1" } })) }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                get(move || {
                    let m = mode_get.load(Ordering::Acquire);
                    let c = count_get.clone();
                    async move {
                        c.fetch_add(1, Ordering::Relaxed);
                        match m {
                            401 => (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({ "message": "unauthorized" })),
                            ),
                            403 => (
                                StatusCode::FORBIDDEN,
                                Json(json!({ "message": "forbidden" })),
                            ),
                            404 => (StatusCode::NOT_FOUND, Json(json!({ "message": "missing" }))),
                            201 => (
                                StatusCode::OK,
                                Json(json!({
                                    "status": {
                                        "conditions": [{ "type": "Ready", "status": "True" }],
                                        "sandbox": { "name": "pod-denied" }
                                    }
                                })),
                            ),
                            503 => (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({ "message": "api server busy" })),
                            ),
                            _ => (
                                StatusCode::OK,
                                Json(json!({
                                    "status": {
                                        "conditions": [{ "type": "Ready", "status": "False" }]
                                    }
                                })),
                            ),
                        }
                    }
                }),
            )
            .route(
                "/api/v1/namespaces/ns/pods/{pod}",
                get(move || {
                    let m = mode_pod.load(Ordering::Acquire);
                    async move {
                        if m == 201 {
                            (
                                StatusCode::FORBIDDEN,
                                Json(json!({ "message": "pods forbidden" })),
                            )
                        } else {
                            (
                                StatusCode::NOT_FOUND,
                                Json(json!({ "message": "not found" })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                delete(move |AxumPath(name): AxumPath<String>| {
                    let d = del_vec.clone();
                    async move {
                        d.lock().unwrap().push(name);
                        Json(json!({ "status": "Success" }))
                    }
                }),
            );

        let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k8s_addr = k8s_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(k8s_listener, k8s_app).await;
        });

        let srv_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let k8s = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "ns".into(),
                warm_pool: "kata".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(5),
                worker_auth_token: None,
            },
            registry.clone(),
        )
        .unwrap();

        let step = mk_test_step("ff", vec!["echo", "hi"]);
        for (mode, expected_substr) in [(401, "401"), (403, "403"), (404, "404"), (201, "403")] {
            poll_mode.store(mode, Ordering::Release);
            poll_count.store(0, Ordering::Release);
            let started = Instant::now();
            let err = k8s.execute_step(ws_dir.path(), &step).await.unwrap_err();
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "mode {mode} did not fail fast (took {:?})",
                started.elapsed()
            );
            assert!(
                err.to_string().contains(expected_substr),
                "mode {mode} expected '{expected_substr}' in error: {err}"
            );
            assert_eq!(poll_count.load(Ordering::Acquire), 1);
        }

        // Verify exponential backoff instead of 15ms tight polling loop over 350ms.
        let k8s_backoff = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "ns".into(),
                warm_pool: "kata".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_millis(350),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap();
        poll_mode.store(200, Ordering::Release);
        poll_count.store(0, Ordering::Release);
        let _ = k8s_backoff
            .execute_step(ws_dir.path(), &step)
            .await
            .unwrap_err();
        let polls = poll_count.load(Ordering::Acquire);
        assert!(
            polls <= 8,
            "expected exponential backoff (<= 8 polls in 350ms), got {polls}"
        );

        // Verify 503 is treated as retryable (multiple polls before timeout).
        poll_mode.store(503, Ordering::Release);
        poll_count.store(0, Ordering::Release);
        let _ = k8s_backoff
            .execute_step(ws_dir.path(), &step)
            .await
            .unwrap_err();
        assert!(
            poll_count.load(Ordering::Acquire) >= 2,
            "expected 503 to be retried with backoff"
        );
    }

    #[tokio::test]
    async fn k8s_sandbox_delete_claim_verifies_http_status() {
        use axum::http::StatusCode;
        let del_status = Arc::new(AtomicU32::new(200));
        let st_clone = del_status.clone();

        let k8s_app = Router::new().route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            delete(move || {
                let code = st_clone.load(Ordering::Acquire);
                async move {
                    let status = StatusCode::from_u16(code as u16).unwrap();
                    (status, Json(json!({ "statusCode": code })))
                }
            }),
        );
        let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k8s_addr = k8s_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(k8s_listener, k8s_app).await;
        });

        let srv_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let k8s = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "ns".into(),
                warm_pool: "kata".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(1),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap();

        for ok_code in [200, 204, 404] {
            del_status.store(ok_code, Ordering::Release);
            k8s.delete_claim_checked("claim-ok")
                .await
                .unwrap_or_else(|e| panic!("status {ok_code} should succeed, got {e}"));
        }

        for err_code in [401, 403, 429, 500] {
            del_status.store(err_code, Ordering::Release);
            let err = k8s.delete_claim_checked("claim-err").await.unwrap_err();
            assert!(
                err.to_string().contains(&err_code.to_string()),
                "status {err_code} expected in error: {err}"
            );
        }
    }

    struct HungWorkerNodeService;

    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for HungWorkerNodeService {
        async fn ping(
            &self,
            _request: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            tokio::time::sleep(Duration::from_secs(3)).await;
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "hung".into(),
                backend: "mock".into(),
                kernel_release: "test".into(),
                ready: true,
            }))
        }

        async fn execute_remote_step(
            &self,
            _request: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            tokio::time::sleep(Duration::from_secs(3)).await;
            Ok(Response::new(pb::ExecuteRemoteStepResponse::default()))
        }
    }

    #[tokio::test]
    async fn grpc_execute_remote_step_enforces_bounded_rpc_timeout() {
        let srv_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
            let _ = Server::builder()
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::new(
                        HungWorkerNodeService,
                    ),
                )
                .serve_with_incoming(incoming)
                .await;
        });

        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "hung-w1".into(),
            endpoint: w_ep,
            pool: "warm".into(),
            backend: "mock".into(),
            max_slots: 1,
            capacity_vcpus: 1,
            capacity_memory_mb: 512,
            boot_nonce: String::new(),
        });

        let mut runner =
            RemoteWorkerPoolRunner::new(registry.clone(), "warm", "http://127.0.0.1:50051");
        runner.rpc_timeout_overhead = Duration::from_millis(40);
        let mut step = mk_test_step("hung-step", vec!["echo", "hi"]);
        step.resources.timeout_ms = 60;

        let res = tokio::time::timeout(
            Duration::from_millis(500),
            runner.execute_step(ws_dir.path(), &step),
        )
        .await;
        assert!(
            res.is_ok(),
            "execute_step hung past 500ms without gRPC timeout"
        );
        assert!(res.unwrap().is_err());

        // Also verify K8sSandboxPoolRunner enforces bounded execute RPC timeout on hung ephemeral pod.
        let k8s_app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(|| async { Json(json!({ "metadata": { "name": "hung-c" } })) }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                get(move || async move {
                    Json(json!({
                        "status": {
                            "conditions": [{ "type": "Ready", "status": "True" }],
                            "sandbox": { "name": "hung-pod", "podIPs": ["127.0.0.1"] }
                        }
                    }))
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                delete(|| async { Json(json!({ "status": "Success" })) }),
            );
        let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k8s_addr = k8s_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(k8s_listener, k8s_app).await;
        });
        let w_port = runner.registry.snapshot().workers[0]
            .endpoint
            .rsplit(':')
            .next()
            .unwrap()
            .parse::<u16>()
            .unwrap();
        let k8s = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "ns".into(),
                warm_pool: "kata".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: w_port,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(2),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap()
        .with_rpc_timeout_overhead(Duration::from_millis(40));
        let k8s_res = tokio::time::timeout(
            Duration::from_millis(500),
            k8s.execute_step(ws_dir.path(), &step),
        )
        .await;
        assert!(
            k8s_res.is_ok(),
            "K8sSandboxPoolRunner hung past 500ms without gRPC timeout"
        );
        assert!(k8s_res.unwrap().is_err());

        // Verify execute timeout clamping against extreme step timeout values.
        assert_eq!(
            compute_execute_rpc_timeout(0, Duration::from_millis(40)),
            Duration::from_millis(50)
        );
        assert_eq!(
            compute_execute_rpc_timeout(60_000, DEFAULT_EXECUTE_RPC_OVERHEAD),
            Duration::from_secs(90)
        );
        assert_eq!(
            compute_execute_rpc_timeout(u64::MAX, DEFAULT_EXECUTE_RPC_OVERHEAD),
            MAX_EXECUTE_RPC_TIMEOUT
        );
    }

    #[tokio::test]
    async fn fetch_blobs_budgets_responses_below_max_grpc_message_bytes_end_to_end() {
        let srv_dir = tempfile::tempdir().unwrap();
        let w_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();

        // 6 distinct 12 MiB files = 72 MiB total (> MAX_GRPC_MESSAGE_BYTES = 64 MiB).
        for idx in 0..6u8 {
            let mut data = vec![b'a' + idx; 12 * 1024 * 1024];
            data[0] = idx;
            std::fs::write(ws_dir.path().join(format!("blob_{idx}.bin")), data).unwrap();
        }

        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
        let reg_svc = pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
            WorkerRegistryGrpcService::new(registry.clone()),
        )
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(reg_listener);
            let _ = Server::builder()
                .add_service(reg_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
        let w_svc = Arc::new(WorkerNodeServiceImpl::new(
            "big-fetch-w1".into(),
            Arc::new(LocalIsolatedRunner),
            l1,
            1,
        ));
        let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
        let w_grpc = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
            let _ = Server::builder()
                .add_service(w_grpc)
                .serve_with_incoming(incoming)
                .await;
        });

        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "big-fetch-w1".into(),
            endpoint: w_ep,
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 1,
            capacity_vcpus: 1,
            capacity_memory_mb: 1024,
            boot_nonce: String::new(),
        });

        let runner = RemoteWorkerPoolRunner::new(registry, "warm", cp_url);
        let step = mk_test_step(
            "check-72mib",
            vec!["sh", "-c", "wc -c blob_0.bin blob_5.bin"],
        );
        let out = runner.execute_step(ws_dir.path(), &step).await.unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.blobs_fetched, 6);
    }

    #[tokio::test]
    async fn fetch_blobs_with_budget_splits_batches_and_guards_oversized_single_blob() {
        use prost::Message as _;
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let mut by_hash = HashMap::new();
        let mut digests = Vec::new();
        for i in 0..3u8 {
            let data = vec![b'x' + i; 128];
            let hex = sumex_core::cas::sha256_hex(&data);
            let p = dir.path().join(format!("f{i}.bin"));
            std::fs::write(&p, &data).unwrap();
            by_hash.insert(hex.clone(), p);
            digests.push(hex);
        }
        let _guard = registry.register_workspace("ws_budget".into(), by_hash);

        // Requesting duplicates deduplicates and respects byte budget.
        let mut with_dup = digests.clone();
        with_dup.push(digests[0].clone());
        let first_batch = registry
            .fetch_blobs_with_budget("ws_budget", &with_dup, 420)
            .await
            .unwrap();
        assert_eq!(first_batch.len(), 2);
        assert_eq!(
            pb::FetchBlobsResponse {
                blobs: first_batch.clone()
            }
            .encoded_len(),
            first_batch.iter().map(blob_chunk_wire_len).sum::<usize>()
        );
        assert!(
            pb::FetchBlobsResponse { blobs: first_batch }.encoded_len() <= 420,
            "first batch exceeded budget"
        );

        // Even if budget is smaller than one blob (below MAX_SINGLE_FETCH_BLOB_BYTES),
        // at least 1 blob is returned so workers make forward progress.
        let single_over_budget = registry
            .fetch_blobs_with_budget("ws_budget", &digests[2..], 10)
            .await
            .unwrap();
        assert_eq!(single_over_budget.len(), 1);
        assert_eq!(single_over_budget[0].sha256, digests[2]);

        // Empty-response server guard prevents infinite fetch loop on worker.
        struct EmptyFetchRegistry;
        #[tonic::async_trait]
        impl pb::worker_registry_service_server::WorkerRegistryService for EmptyFetchRegistry {
            async fn register_worker(
                &self,
                _: Request<pb::RegisterWorkerRequest>,
            ) -> Result<Response<pb::RegisterWorkerResponse>, Status> {
                unreachable!()
            }
            async fn heartbeat(
                &self,
                _: Request<pb::HeartbeatRequest>,
            ) -> Result<Response<pb::HeartbeatResponse>, Status> {
                unreachable!()
            }
            async fn deregister_worker(
                &self,
                _: Request<pb::DeregisterWorkerRequest>,
            ) -> Result<Response<pb::DeregisterWorkerResponse>, Status> {
                unreachable!()
            }
            async fn fetch_blobs(
                &self,
                _: Request<pb::FetchBlobsRequest>,
            ) -> Result<Response<pb::FetchBlobsResponse>, Status> {
                Ok(Response::new(pb::FetchBlobsResponse { blobs: vec![] }))
            }
        }
        let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_url = format!("http://{}", cp_listener.local_addr().unwrap());
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(cp_listener);
            let _ = Server::builder()
                .add_service(
                    pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
                        EmptyFetchRegistry,
                    ),
                )
                .serve_with_incoming(incoming)
                .await;
        });
        let w_dir = tempfile::tempdir().unwrap();
        let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
        let w_svc = WorkerNodeServiceImpl::new(
            "empty-fetch-w".into(),
            Arc::new(LocalIsolatedRunner),
            l1,
            1,
        );
        let req = pb::ExecuteRemoteStepRequest {
            run_id: "r".into(),
            workspace_token: "t".into(),
            control_plane_endpoint: cp_url,
            files: vec![pb::WorkspaceFileEntry {
                path: "missing.bin".into(),
                sha256: digests[0].clone(),
                mode: 0o644,
                symlink_target: String::new(),
            }],
            step_spec_json: serde_json::to_string(&mk_test_step("s", vec!["true"])).unwrap(),
        };
        let err = pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
            &w_svc,
            Request::new(req),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
    }

    #[tokio::test]
    async fn worker_registry_reconciles_inflight_across_ttl_deregister_and_snapshot_saturates() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 1_000));

        // 1. TTL expiry while lease1 is held + same-endpoint re-registration must NOT reset in_flight to 0.
        let req_w1 = pb::RegisterWorkerRequest {
            worker_id: "w-ttl".into(),
            endpoint: "http://127.0.0.1:53001".into(),
            pool: "ttl-pool".into(),
            backend: "local_isolated".into(),
            max_slots: 1,
            capacity_vcpus: 4,
            capacity_memory_mb: 4096,
            boot_nonce: String::new(),
        };
        registry.register_worker(&req_w1);
        let lease1 = registry
            .acquire_worker_resources(
                "ttl-pool",
                "org/repo",
                StepResourceDemand {
                    vcpus: 4,
                    memory_mb: 4096,
                },
                Duration::from_millis(100),
            )
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(1_050)).await;
        assert_eq!(registry.active_worker_count("ttl-pool"), 0);

        registry.register_worker(&req_w1);
        let snap = registry.snapshot();
        assert_eq!(snap.workers.len(), 1);
        assert_eq!(snap.workers[0].in_flight, 1);
        assert_eq!(snap.workers[0].used_vcpus, 4);
        assert_eq!(snap.workers[0].used_memory_mb, 4096);
        assert!(
            registry
                .acquire_worker_resources(
                    "ttl-pool",
                    "org/repo",
                    StepResourceDemand::default(),
                    Duration::from_millis(30),
                )
                .await
                .is_err(),
            "re-registered worker must not oversubscribe while lease1 is still held"
        );
        drop(lease1);
        let snap_after = registry.snapshot();
        assert_eq!(snap_after.workers[0].in_flight, 0);
        assert_eq!(snap_after.workers[0].used_vcpus, 0);
        assert_eq!(snap_after.workers[0].used_memory_mb, 0);

        // 1b. Explicit deregister + re-register on SAME endpoint preserves in-flight reservations.
        let lease_same = registry
            .acquire_worker_resources(
                "ttl-pool",
                "org/repo",
                StepResourceDemand {
                    vcpus: 2,
                    memory_mb: 1024,
                },
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        assert!(registry.deregister_worker("w-ttl"));
        registry.register_worker(&req_w1);
        let snap_same = registry.snapshot();
        let w_same = snap_same
            .workers
            .iter()
            .find(|w| w.worker_id == "w-ttl")
            .unwrap();
        assert_eq!(w_same.in_flight, 1);
        assert_eq!(w_same.used_vcpus, 2);
        assert_eq!(w_same.used_memory_mb, 1024);
        drop(lease_same);
        let snap_same_after = registry.snapshot();
        let w_same_after = snap_same_after
            .workers
            .iter()
            .find(|w| w.worker_id == "w-ttl")
            .unwrap();
        assert_eq!(w_same_after.in_flight, 0);
        assert_eq!(w_same_after.used_vcpus, 0);
        assert_eq!(w_same_after.used_memory_mb, 0);

        // 2. Deregister + re-register on NEW endpoint isolates old lease so dropping old lease never corrupts new one.
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-gen".into(),
            endpoint: "http://127.0.0.1:53011".into(),
            pool: "gen-pool".into(),
            backend: "local_isolated".into(),
            max_slots: 2,
            capacity_vcpus: 4,
            capacity_memory_mb: 4096,
            boot_nonce: String::new(),
        });
        let old_lease = registry
            .acquire_worker_resources(
                "gen-pool",
                "org/repo",
                StepResourceDemand {
                    vcpus: 2,
                    memory_mb: 2048,
                },
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        assert!(registry.deregister_worker("w-gen"));
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-gen".into(),
            endpoint: "http://127.0.0.1:53012".into(),
            pool: "gen-pool".into(),
            backend: "local_isolated".into(),
            max_slots: 2,
            capacity_vcpus: 4,
            capacity_memory_mb: 4096,
            boot_nonce: String::new(),
        });
        let new_lease = registry
            .acquire_worker_resources(
                "gen-pool",
                "org/repo",
                StepResourceDemand {
                    vcpus: 2,
                    memory_mb: 2048,
                },
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        drop(old_lease);
        let snap_gen = registry.snapshot();
        let w_gen = snap_gen
            .workers
            .iter()
            .find(|w| w.worker_id == "w-gen")
            .unwrap();
        assert_eq!(w_gen.in_flight, 1);
        assert_eq!(w_gen.used_vcpus, 2);
        assert_eq!(w_gen.used_memory_mb, 2048);
        drop(new_lease);

        // 3. snapshot() saturates instead of overflowing when capacities sum beyond u32::MAX.
        for wid in ["w-max-1", "w-max-2"] {
            registry.register_worker(&pb::RegisterWorkerRequest {
                worker_id: wid.into(),
                endpoint: format!("http://127.0.0.1:5400{wid}"),
                pool: "max-pool".into(),
                backend: "local_isolated".into(),
                max_slots: u32::MAX / 2 + 100,
                capacity_vcpus: u32::MAX,
                capacity_memory_mb: u32::MAX,
                boot_nonce: String::new(),
            });
        }
        let max_snap = registry.snapshot();
        assert_eq!(max_snap.total_slots, u32::MAX);
        assert_eq!(max_snap.total_vcpus, u32::MAX);
        assert_eq!(max_snap.total_memory_mb, u32::MAX);
    }

    #[tokio::test]
    async fn wait_for_drain_wakes_without_lost_wakeup_race() {
        let w_dir = tempfile::tempdir().unwrap();
        let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
        let w_svc = Arc::new(WorkerNodeServiceImpl::new(
            "drain-race".into(),
            Arc::new(LocalIsolatedRunner),
            l1,
            1,
        ));

        for _ in 0..200 {
            let guard = ActiveSlotCounterGuard::enter(&w_svc.active_slots, &w_svc.drain_notify);
            let svc_wait = w_svc.clone();
            let waiter =
                tokio::spawn(async move { svc_wait.wait_for_drain(Duration::from_secs(30)).await });
            tokio::task::yield_now().await;
            drop(guard);
            let drained = tokio::time::timeout(Duration::from_millis(200), waiter)
                .await
                .expect("wait_for_drain lost wakeup and hung")
                .unwrap();
            assert!(drained);
        }
    }

    #[test]
    fn l1_cas_normalizes_uppercase_digests_consistently() {
        let dir = tempfile::tempdir().unwrap();
        let l1 = L1CasStore::open(dir.path()).unwrap();

        let data_a = b"l1-cas-upper-put";
        let lower_a = sumex_core::cas::sha256_hex(data_a);
        let upper_a = lower_a.to_uppercase();
        let prefixed_upper_a = format!("sha256:{upper_a}");

        // Storing with sha256:UPPERCASE must be found by lowercase and uppercase lookups.
        l1.put_verified(&prefixed_upper_a, data_a).unwrap();
        assert!(l1.has(&lower_a).unwrap());
        assert!(l1.has(&upper_a).unwrap());
        assert!(l1.has(&prefixed_upper_a).unwrap());
        assert_eq!(l1.get(&lower_a).unwrap(), data_a);
        assert_eq!(l1.get(&upper_a).unwrap(), data_a);
        assert_eq!(l1.get(&prefixed_upper_a).unwrap(), data_a);
        assert_eq!(
            l1.object_path(&upper_a).unwrap(),
            l1.object_path(&lower_a).unwrap()
        );

        let data_b = b"l1-cas-lower-put";
        let lower_b = sumex_core::cas::sha256_hex(data_b);
        let upper_b = lower_b.to_uppercase();
        l1.put_verified(&lower_b, data_b).unwrap();
        assert!(l1.has(&upper_b).unwrap());
        assert!(l1.has(&format!("sha256:{upper_b}")).unwrap());
        assert_eq!(l1.get(&upper_b).unwrap(), data_b);

        // Malformed digests must be rejected.
        for bad in ["", "not-hex", "../escape", &"g".repeat(64)] {
            assert!(l1.has(bad).is_err());
            assert!(l1.get(bad).is_err());
            assert!(l1.object_path(bad).is_err());
            assert!(l1.put_verified(bad, data_a).is_err());
        }
    }

    #[tokio::test]
    async fn execute_remote_step_acquires_slot_before_materializing_in_data_dir_and_masks_mode() {
        let w_dir = tempfile::tempdir().unwrap();
        let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
        let file1_bytes = b"#!/bin/sh\necho ok\n";
        let file1_hex = sumex_core::cas::sha256_hex(file1_bytes);
        l1.put_verified(&file1_hex, file1_bytes).unwrap();

        let file2_bytes = b"step2-payload";
        let file2_hex = sumex_core::cas::sha256_hex(file2_bytes);

        let fetch_calls = Arc::new(AtomicU32::new(0));
        struct CountingRegistry {
            calls: Arc<AtomicU32>,
            hex: String,
            bytes: Vec<u8>,
        }
        #[tonic::async_trait]
        impl pb::worker_registry_service_server::WorkerRegistryService for CountingRegistry {
            async fn register_worker(
                &self,
                _: Request<pb::RegisterWorkerRequest>,
            ) -> Result<Response<pb::RegisterWorkerResponse>, Status> {
                unreachable!()
            }
            async fn heartbeat(
                &self,
                _: Request<pb::HeartbeatRequest>,
            ) -> Result<Response<pb::HeartbeatResponse>, Status> {
                unreachable!()
            }
            async fn deregister_worker(
                &self,
                _: Request<pb::DeregisterWorkerRequest>,
            ) -> Result<Response<pb::DeregisterWorkerResponse>, Status> {
                unreachable!()
            }
            async fn fetch_blobs(
                &self,
                _: Request<pb::FetchBlobsRequest>,
            ) -> Result<Response<pb::FetchBlobsResponse>, Status> {
                self.calls.fetch_add(1, Ordering::AcqRel);
                Ok(Response::new(pb::FetchBlobsResponse {
                    blobs: vec![pb::BlobChunk {
                        sha256: self.hex.clone(),
                        data: self.bytes.clone(),
                    }],
                }))
            }
        }
        let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_url = format!("http://{}", cp_listener.local_addr().unwrap());
        let reg_svc = CountingRegistry {
            calls: fetch_calls.clone(),
            hex: file2_hex.clone(),
            bytes: file2_bytes.to_vec(),
        };
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(cp_listener);
            let _ = Server::builder()
                .add_service(
                    pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
                )
                .serve_with_incoming(incoming)
                .await;
        });

        let w_svc = Arc::new(WorkerNodeServiceImpl::new(
            "slot-order-w".into(),
            Arc::new(LocalIsolatedRunner),
            l1,
            1,
        ));

        let step1 = mk_test_step(
            "s1",
            vec![
                "sh",
                "-c",
                "sleep 0.15 && pwd && stat -c '%a' bin.sh 2>/dev/null || ls -l bin.sh",
            ],
        );
        let req1 = pb::ExecuteRemoteStepRequest {
            run_id: "r1".into(),
            workspace_token: "ws1".into(),
            control_plane_endpoint: String::new(),
            files: vec![pb::WorkspaceFileEntry {
                path: "bin.sh".into(),
                sha256: file1_hex,
                mode: 0o4755,
                symlink_target: String::new(),
            }],
            step_spec_json: serde_json::to_string(&step1).unwrap(),
        };

        let step2 = mk_test_step("s2", vec!["cat", "f2.txt"]);
        let req2 = pb::ExecuteRemoteStepRequest {
            run_id: "r2".into(),
            workspace_token: "ws2".into(),
            control_plane_endpoint: cp_url,
            files: vec![pb::WorkspaceFileEntry {
                path: "f2.txt".into(),
                sha256: file2_hex,
                mode: 0o644,
                symlink_target: String::new(),
            }],
            step_spec_json: serde_json::to_string(&step2).unwrap(),
        };

        let svc1 = w_svc.clone();
        let t1 = tokio::spawn(async move {
            pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
                svc1.as_ref(),
                Request::new(req1),
            )
            .await
        });
        // Wait until step1 enters the slot and begins executing.
        for _ in 0..50 {
            if w_svc.active_slots_count() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let svc2 = w_svc.clone();
        let t2 = tokio::spawn(async move {
            pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
                svc2.as_ref(),
                Request::new(req2),
            )
            .await
        });

        // While step1 is holding the sole slot, step2 must NOT have materialized or fetched blobs yet.
        tokio::time::sleep(Duration::from_millis(45)).await;
        assert_eq!(
            fetch_calls.load(Ordering::Acquire),
            0,
            "step2 materialized/fetched blobs before acquiring slot_sem"
        );

        let r1 = t1.await.unwrap().unwrap().into_inner();
        let r2 = t2.await.unwrap().unwrap().into_inner();
        assert_eq!(r1.exit_code, 0);
        assert_eq!(r2.exit_code, 0);
        assert_eq!(fetch_calls.load(Ordering::Acquire), 1);

        let stdout1 = String::from_utf8_lossy(&r1.stdout);
        let first_line = stdout1.lines().next().unwrap_or("");
        let expected_ws_prefix = w_dir.path().join("workspaces");
        assert!(
            Path::new(first_line).starts_with(&expected_ws_prefix),
            "workspace '{}' must be under '{}'",
            first_line,
            expected_ws_prefix.display()
        );
        #[cfg(unix)]
        {
            let mode_line = stdout1.lines().nth(1).unwrap_or("").trim();
            assert_eq!(mode_line, "755", "setuid bit 0o4000 must be masked off");
        }
        let remaining_ws = std::fs::read_dir(&expected_ws_prefix)
            .unwrap()
            .filter_map(Result::ok)
            .count();
        assert_eq!(
            remaining_ws, 0,
            "ephemeral step workspace must be cleaned up"
        );
    }

    #[tokio::test]
    async fn hybrid_runner_prevents_heavy_job_starvation_and_slot_hoarding() {
        let srv_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let order = Arc::new(Mutex::new(Vec::<String>::new()));
        struct RecordingRunner {
            order: Arc<Mutex<Vec<String>>>,
        }
        #[async_trait]
        impl SandboxRunner for RecordingRunner {
            fn backend_name(&self) -> &'static str {
                "recording_local"
            }
            async fn execute_step(
                &self,
                _ws: &Path,
                step: &StepSpec,
            ) -> Result<StepExecutionOutput, RunnerError> {
                self.order
                    .lock()
                    .unwrap()
                    .push(format!("start:{}", step.id));
                tokio::time::sleep(Duration::from_millis(60)).await;
                self.order.lock().unwrap().push(format!("end:{}", step.id));
                Ok(StepExecutionOutput {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    duration_ms: 60,
                    vm_boot_ms: 0,
                    runner_backend: "recording_local".into(),
                    worker_id: None,
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                })
            }
        }
        struct UnusedRemote;
        #[async_trait]
        impl SandboxRunner for UnusedRemote {
            fn backend_name(&self) -> &'static str {
                "unused"
            }
            async fn execute_step(
                &self,
                _ws: &Path,
                _step: &StepSpec,
            ) -> Result<StepExecutionOutput, RunnerError> {
                unreachable!()
            }
        }

        let hybrid = Arc::new(HybridSpilloverRunner::new(
            Arc::new(RecordingRunner {
                order: order.clone(),
            }),
            Arc::new(UnusedRemote),
            None,
            registry,
            HybridSpilloverConfig {
                local_slots: 4,
                local_vcpus: 4,
                pool: "warm".into(),
                queue_for_autoscaler: false,
            },
        ));

        let mut light1 = mk_test_step("light-1", vec!["true"]);
        light1.resources.vcpus = 1;
        let mut heavy = mk_test_step("heavy-4", vec!["true"]);
        heavy.resources.vcpus = 4;
        let mut light2 = mk_test_step("light-2", vec!["true"]);
        light2.resources.vcpus = 1;
        let mut light3 = mk_test_step("light-3", vec!["true"]);
        light3.resources.vcpus = 1;

        let h1 = {
            let r = hybrid.clone();
            let ws = ws_dir.path().to_path_buf();
            tokio::spawn(async move { r.execute_step(&ws, &light1).await.unwrap() })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        let h_heavy = {
            let r = hybrid.clone();
            let ws = ws_dir.path().to_path_buf();
            tokio::spawn(async move { r.execute_step(&ws, &heavy).await.unwrap() })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        let h2 = {
            let r = hybrid.clone();
            let ws = ws_dir.path().to_path_buf();
            tokio::spawn(async move { r.execute_step(&ws, &light2).await.unwrap() })
        };
        let h3 = {
            let r = hybrid.clone();
            let ws = ws_dir.path().to_path_buf();
            tokio::spawn(async move { r.execute_step(&ws, &light3).await.unwrap() })
        };

        let _ = tokio::join!(h1, h_heavy, h2, h3);
        let events = order.lock().unwrap().clone();
        let heavy_start_idx = events.iter().position(|e| e == "start:heavy-4").unwrap();
        let light2_start_idx = events.iter().position(|e| e == "start:light-2").unwrap();
        assert!(
            heavy_start_idx < light2_start_idx,
            "light-2 cut ahead of queued heavy-4, starving heavy job! events={events:?}"
        );

        // With local_slots=2, local_vcpus=4: cancelling a queued heavy job must immediately promote
        // waiting light-2 alongside running light-1 without holding a slot permit hostage.
        let order2 = Arc::new(Mutex::new(Vec::<String>::new()));
        let srv_dir2 = tempfile::tempdir().unwrap();
        let cas2 = CasStore::open(srv_dir2.path()).await.unwrap();
        let reg2 = Arc::new(WorkerRegistry::new(cas2, 30_000));
        let hybrid2 = Arc::new(HybridSpilloverRunner::new(
            Arc::new(RecordingRunner {
                order: order2.clone(),
            }),
            Arc::new(UnusedRemote),
            None,
            reg2,
            HybridSpilloverConfig {
                local_slots: 2,
                local_vcpus: 4,
                pool: "warm".into(),
                queue_for_autoscaler: false,
            },
        ));
        let mut slow_l1 = mk_test_step("slow-l1", vec!["true"]);
        slow_l1.resources.vcpus = 1;
        let mut cancel_heavy = mk_test_step("cancel-h", vec!["true"]);
        cancel_heavy.resources.vcpus = 4;
        let mut fast_l2 = mk_test_step("fast-l2", vec!["true"]);
        fast_l2.resources.vcpus = 1;

        let t_l1 = {
            let r = hybrid2.clone();
            let ws = ws_dir.path().to_path_buf();
            tokio::spawn(async move { r.execute_step(&ws, &slow_l1).await.unwrap() })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (tx_c, rx_c) = tokio::sync::oneshot::channel::<()>();
        let t_ch = {
            let r = hybrid2.clone();
            let ws = ws_dir.path().to_path_buf();
            tokio::spawn(async move {
                tokio::select! {
                    _ = r.execute_step(&ws, &cancel_heavy) => {}
                    _ = rx_c => {}
                }
            })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        let t_l2 = {
            let r = hybrid2.clone();
            let ws = ws_dir.path().to_path_buf();
            tokio::spawn(async move { r.execute_step(&ws, &fast_l2).await.unwrap() })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        let _ = tx_c.send(());
        let _ = tokio::join!(t_l1, t_ch, t_l2);
        let ev2 = order2.lock().unwrap().clone();
        let l1_end = ev2.iter().position(|e| e == "end:slow-l1").unwrap();
        let l2_start = ev2.iter().position(|e| e == "start:fast-l2").unwrap();
        assert!(
            l2_start < l1_end,
            "fast-l2 should overlap slow-l1 once queued heavy job cancels: {ev2:?}"
        );
    }

    #[tokio::test]
    async fn remote_worker_pool_evicts_stale_channels_on_deregister_and_ttl_churn() {
        let srv_dir = tempfile::tempdir().unwrap();
        let w1_dir = tempfile::tempdir().unwrap();
        let w2_dir = tempfile::tempdir().unwrap();
        let w3_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        std::fs::write(ws_dir.path().join("x.txt"), "x\n").unwrap();

        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 1_000));

        let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_url = format!("http://{}", cp_listener.local_addr().unwrap());
        let reg_svc = WorkerRegistryGrpcService::new(registry.clone());
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(cp_listener);
            let _ = Server::builder()
                .add_service(
                    pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
                )
                .serve_with_incoming(incoming)
                .await;
        });

        let spawn_w = |wid: &str, dir: &Path| {
            let wid = wid.to_string();
            let l1 = Arc::new(L1CasStore::open(dir).unwrap());
            let svc = Arc::new(WorkerNodeServiceImpl::new(
                wid.clone(),
                Arc::new(LocalIsolatedRunner),
                l1,
                1,
            ));
            async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let ep = format!("http://{}", listener.local_addr().unwrap());
                let svc_ret = svc.clone();
                tokio::spawn(async move {
                    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                    let _ = Server::builder()
                        .add_service(
                            pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(svc),
                        )
                        .serve_with_incoming(incoming)
                        .await;
                });
                (wid, ep, svc_ret)
            }
        };

        let (w1_id, w1_ep, _w1_svc) = spawn_w("chan-w1", w1_dir.path()).await;
        let (w2_id, w2_ep, _w2_svc) = spawn_w("chan-w2", w2_dir.path()).await;
        let (w3_id, w3_ep, w3_svc) = spawn_w("chan-w3", w3_dir.path()).await;

        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: w1_id.clone(),
            endpoint: w1_ep.clone(),
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 1,
            capacity_vcpus: 1,
            capacity_memory_mb: 512,
            boot_nonce: String::new(),
        });
        let mut runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url);
        runner.wait_timeout = Duration::from_millis(20);
        runner.max_dispatch_attempts = 1;
        let step = mk_test_step("ping-x", vec!["cat", "x.txt"]);
        runner.execute_step(ws_dir.path(), &step).await.unwrap();
        assert_eq!(runner.cached_channel_endpoints().await.len(), 1);

        // Deregister w1 and register w2 -> next step must evict w1_ep from channels.
        assert!(registry.deregister_worker(&w1_id));
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: w2_id.clone(),
            endpoint: w2_ep.clone(),
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 1,
            capacity_vcpus: 1,
            capacity_memory_mb: 512,
            boot_nonce: String::new(),
        });
        runner.execute_step(ws_dir.path(), &step).await.unwrap();
        {
            let chs = runner.cached_channel_endpoints().await;
            assert!(
                !chs.contains(&w1_ep),
                "deregistered channel must be evicted"
            );
            assert!(chs.contains(&w2_ep));
        }

        // Let w2 expire via TTL, register w3 -> next step must evict expired w2_ep.
        tokio::time::sleep(Duration::from_millis(1_050)).await;
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: w3_id,
            endpoint: w3_ep.clone(),
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 1,
            capacity_vcpus: 1,
            capacity_memory_mb: 512,
            boot_nonce: String::new(),
        });
        runner.execute_step(ws_dir.path(), &step).await.unwrap();
        {
            let chs = runner.cached_channel_endpoints().await;
            assert!(!chs.contains(&w2_ep), "expired TTL channel must be evicted");
            assert!(chs.contains(&w3_ep));
        }

        // Also verify failed RPC / Unavailable peer evicts its previously cached channel.
        w3_svc.start_drain();
        assert!(runner.execute_step(ws_dir.path(), &step).await.is_err());
        assert!(
            !runner.cached_channel_endpoints().await.contains(&w3_ep),
            "errored/draining peer channel must be evicted"
        );
    }

    #[test]
    fn issue_66_red_worker_manifest_filters_by_step_inputs_retains_manifests_workdir_and_symlinks()
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Create workspace with scoped inputs, unrelated large blobs, required build manifests, workdir files, and symlinks
        std::fs::create_dir_all(root.join("crates/api/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/other/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/other/assets")).unwrap();
        std::fs::create_dir_all(root.join(".cargo")).unwrap();
        std::fs::create_dir_all(root.join(".sumex")).unwrap();
        std::fs::create_dir_all(root.join(".agents/skills/ci")).unwrap();
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        std::fs::create_dir_all(root.join("docs")).unwrap();

        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/api\", \"crates/other\"]\n",
        )
        .unwrap();
        std::fs::write(root.join("Cargo.lock"), "# lock\n").unwrap();
        std::fs::write(root.join(".cargo/config.toml"), "[net]\noffline = true\n").unwrap();
        std::fs::write(
            root.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.98\"\n",
        )
        .unwrap();
        std::fs::write(root.join(".sumex/pipeline.ts"), "export default {};\n").unwrap();
        std::fs::write(root.join("package.json"), "{}\n").unwrap();
        std::fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: 9\n").unwrap();
        std::fs::write(root.join("go.mod"), "module example.com/app\n").unwrap();
        std::fs::write(root.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();
        std::fs::write(
            root.join("crates/api/Cargo.toml"),
            "[package]\nname = \"api\"\n",
        )
        .unwrap();
        std::fs::write(root.join("crates/api/tsconfig.build.json"), "{}\n").unwrap();
        std::fs::write(root.join("crates/api/src/lib.rs"), "pub fn api() {}\n").unwrap();
        std::fs::write(
            root.join("crates/other/Cargo.toml"),
            "[package]\nname = \"other\"\n",
        )
        .unwrap();
        std::fs::write(root.join("crates/other/src/lib.rs"), "pub fn other() {}\n").unwrap();
        std::fs::write(
            root.join("crates/other/src/internal.rs"),
            "pub fn internal() {}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("clippy.toml"),
            "too-many-arguments-threshold = 8\n",
        )
        .unwrap();
        std::fs::write(root.join("crates/other/assets/huge.bin"), vec![b'X'; 4096]).unwrap();
        std::fs::write(root.join("docs/manual.txt"), "unrelated doc\n").unwrap();
        std::fs::write(root.join("README.md"), "linked readme\n").unwrap();
        std::fs::write(root.join(".agents/skills/ci/SKILL.md"), "skill\n").unwrap();
        std::fs::write(
            root.join(".agents/unrelated.txt"),
            "unreferenced agent file\n",
        )
        .unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("../.agents/skills", root.join(".claude/skills")).unwrap();
            std::os::unix::fs::symlink("../../README.md", root.join("crates/api/GUIDE.md"))
                .unwrap();
        }

        let index = WorkspaceFileIndex::scan(root).unwrap();
        let ctx = StepDispatchContext {
            repo_id: "org/repo".into(),
            risk_level: "LOW".into(),
            file_hashes: index.files().clone(),
            symlinks: index.symlinks().clone(),
            ..StepDispatchContext::default()
        };

        // 1. Empty `step.inputs` -> full manifest
        let full_step = mk_test_step("full", vec!["true"]);
        let (full_entries, full_by_hash) =
            build_workspace_manifest(root, &full_step, &ctx).unwrap();
        assert!(
            full_entries
                .iter()
                .any(|e| e.path == "crates/other/assets/huge.bin")
        );
        assert!(full_entries.iter().any(|e| e.path == "docs/manual.txt"));
        assert_eq!(
            full_entries.len(),
            index.files().len() + index.symlinks().len()
        );
        assert!(!full_by_hash.is_empty());

        // 2. Scoped `step.inputs` with `workdir = "crates/api"` and symlink inputs
        let mut scoped_step = mk_test_step("api-test", vec!["cargo", "test"]);
        scoped_step.workdir = "crates/api".into();
        scoped_step.inputs = vec![
            "src/**/*.rs".into(),
            "crates/api/GUIDE.md".into(),
            ".claude/**".into(),
        ];

        let (scoped_entries, scoped_by_hash) =
            build_workspace_manifest(root, &scoped_step, &ctx).unwrap();
        let paths: HashSet<&str> = scoped_entries.iter().map(|e| e.path.as_str()).collect();

        // Retained: workdir-relative match, repo-relative matches, required manifests, symlink targets
        assert!(paths.contains("crates/api/src/lib.rs"));
        assert!(paths.contains("Cargo.toml"));
        assert!(paths.contains("Cargo.lock"));
        assert!(paths.contains(".cargo/config.toml"));
        assert!(paths.contains("rust-toolchain.toml"));
        assert!(paths.contains(".sumex/pipeline.ts"));
        assert!(paths.contains("package.json"));
        assert!(paths.contains("pnpm-lock.yaml"));
        assert!(paths.contains("go.mod"));
        assert!(paths.contains("pyproject.toml"));
        assert!(paths.contains("crates/api/Cargo.toml"));
        assert!(paths.contains("crates/api/tsconfig.build.json"));
        assert!(paths.contains("crates/other/Cargo.toml"));
        assert!(paths.contains("crates/other/src/lib.rs"));
        assert!(paths.contains("clippy.toml"));
        #[cfg(unix)]
        {
            assert!(paths.contains(".claude/skills"));
            assert!(paths.contains(".agents/skills/ci/SKILL.md"));
            assert!(paths.contains("crates/api/GUIDE.md"));
            assert!(paths.contains("README.md"));
        }

        // Filtered out: unrelated large blobs, other crate non-entrypoint sources, docs, unreferenced `.agents`
        assert!(
            !paths.contains("crates/other/assets/huge.bin"),
            "unrelated huge.bin must be filtered out: {paths:?}"
        );
        assert!(!paths.contains("crates/other/src/internal.rs"));
        assert!(!paths.contains("docs/manual.txt"));
        assert!(!paths.contains(".agents/unrelated.txt"));

        // `by_hash` must NOT contain hash of filtered-out unique huge.bin
        let huge_hex = index.files().get("crates/other/assets/huge.bin").unwrap();
        assert!(!scoped_by_hash.contains_key(huge_hex));

        // 3. Invalid glob in `step.inputs` safely falls back to full manifest
        let mut bad_glob_step = mk_test_step("bad-glob", vec!["true"]);
        bad_glob_step.inputs = vec!["[unclosed".into()];
        let (fallback_entries, _) = build_workspace_manifest(root, &bad_glob_step, &ctx).unwrap();
        assert_eq!(fallback_entries.len(), full_entries.len());

        // 4. Escaping symlink included by `step.inputs` is still rejected, while unreferenced escaping symlink is skipped
        #[cfg(unix)]
        {
            let mut bad_sym_ctx = ctx.clone();
            bad_sym_ctx
                .symlinks
                .insert("crates/api/escape".into(), "../../../etc/passwd".into());
            let mut esc_step = mk_test_step("esc", vec!["true"]);
            esc_step.inputs = vec!["crates/api/**".into()];
            assert!(build_workspace_manifest(root, &esc_step, &bad_sym_ctx).is_err());

            let mut skip_ctx = ctx.clone();
            skip_ctx
                .symlinks
                .insert("docs/unrelated_escape".into(), "../../../etc/passwd".into());
            let (skipped_entries, _) =
                build_workspace_manifest(root, &scoped_step, &skip_ctx).unwrap();
            assert!(
                !skipped_entries
                    .iter()
                    .any(|e| e.path == "docs/unrelated_escape")
            );
        }
    }

    #[test]
    fn step_manifest_filter_retains_cargo_workspace_entrypoints_configs_and_upstream_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        std::fs::create_dir_all(root.join("crates/core/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/cli/src/bin/sub_tool")).unwrap();
        std::fs::create_dir_all(root.join("crates/shared/src")).unwrap();
        std::fs::create_dir_all(root.join("docs")).unwrap();

        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core\", \"crates/cli\", \"crates/shared\"]\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/core/Cargo.toml"),
            "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/core/src/lib.rs"),
            "pub fn core_api() -> u32 { 1 }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/core/src/secret_mod.rs"),
            "pub fn iface_api() -> u32 { 2 }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/cli/Cargo.toml"),
            "[package]\nname = \"cli\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(root.join("crates/cli/src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(
            root.join("crates/cli/src/extra.rs"),
            "pub fn extra_helper() {}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/cli/src/bin/extra_tool.rs"),
            "fn main() {}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/cli/src/bin/sub_tool/main.rs"),
            "fn main() {}\n",
        )
        .unwrap();
        std::fs::write(root.join("crates/cli/build.rs"), "fn main() {}\n").unwrap();
        std::fs::write(
            root.join("crates/shared/Cargo.toml"),
            "[package]\nname = \"shared\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/shared/src/lib.rs"),
            "pub fn shared() {}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/shared/src/helper.rs"),
            "pub fn helper() {}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("clippy.toml"),
            "too-many-arguments-threshold = 8\n",
        )
        .unwrap();
        std::fs::write(root.join(".clippy.toml"), "disallowed-methods = []\n").unwrap();
        std::fs::write(root.join("rustfmt.toml"), "edition = \"2024\"\n").unwrap();
        std::fs::write(root.join(".rustfmt.toml"), "max_width = 100\n").unwrap();
        std::fs::write(
            root.join("deny.toml"),
            "[licenses]\nallow = [\"Apache-2.0\"]\n",
        )
        .unwrap();
        std::fs::write(root.join("docs/guide.md"), "# User Guide\n").unwrap();

        let index = WorkspaceFileIndex::scan(root).unwrap();
        let ctx = StepDispatchContext {
            repo_id: "org/multi".into(),
            risk_level: "LOW".into(),
            file_hashes: index.files().clone(),
            symlinks: index.symlinks().clone(),
            upstream_inputs: vec!["crates/shared/**".into()],
        };

        let mut scoped_step = mk_test_step("core-scoped", vec!["cargo", "metadata"]);
        scoped_step.inputs = vec!["crates/core/src/lib.rs".into()];
        scoped_step.interface_inputs = vec!["crates/core/src/secret_mod.rs".into()];

        let (entries, _) = build_workspace_manifest(root, &scoped_step, &ctx).unwrap();
        let paths: HashSet<&str> = entries.iter().map(|e| e.path.as_str()).collect();

        // Retained: step.inputs, step.interface_inputs, ctx.upstream_inputs, member entrypoints & build.rs, Rust tool configs
        assert!(paths.contains("Cargo.toml"));
        assert!(paths.contains("crates/core/Cargo.toml"));
        assert!(paths.contains("crates/core/src/lib.rs"));
        assert!(paths.contains("crates/core/src/secret_mod.rs"));
        assert!(paths.contains("crates/cli/Cargo.toml"));
        assert!(paths.contains("crates/cli/src/main.rs"));
        assert!(paths.contains("crates/cli/src/bin/extra_tool.rs"));
        assert!(paths.contains("crates/cli/src/bin/sub_tool/main.rs"));
        assert!(paths.contains("crates/cli/build.rs"));
        assert!(paths.contains("crates/shared/Cargo.toml"));
        assert!(paths.contains("crates/shared/src/lib.rs"));
        assert!(paths.contains("crates/shared/src/helper.rs"));
        assert!(paths.contains("clippy.toml"));
        assert!(paths.contains(".clippy.toml"));
        assert!(paths.contains("rustfmt.toml"));
        assert!(paths.contains(".rustfmt.toml"));
        assert!(paths.contains("deny.toml"));

        // Filtered out: non-entrypoint files in unrelated crates and docs
        assert!(!paths.contains("crates/cli/src/extra.rs"));
        assert!(!paths.contains("docs/guide.md"));

        // Stage filtered entries into a clean tempdir and verify `cargo metadata` succeeds
        let staged = tempfile::tempdir().unwrap();
        for entry in &entries {
            let dst = staged.path().join(&entry.path);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::copy(root.join(&entry.path), &dst).unwrap();
        }
        assert!(!staged.path().join("crates/cli/src/extra.rs").exists());
        assert!(!staged.path().join("docs/guide.md").exists());

        let meta_out = std::process::Command::new("cargo")
            .args([
                "metadata",
                "--manifest-path",
                &staged.path().join("Cargo.toml").to_string_lossy(),
                "--no-deps",
                "--format-version",
                "1",
            ])
            .output()
            .unwrap();
        assert!(
            meta_out.status.success(),
            "cargo metadata failed on filtered workspace: {}",
            String::from_utf8_lossy(&meta_out.stderr)
        );
        let meta_stdout = String::from_utf8_lossy(&meta_out.stdout);
        assert!(meta_stdout.contains("\"core\""));
        assert!(meta_stdout.contains("\"cli\""));
        assert!(meta_stdout.contains("\"shared\""));

        // Empty `step.inputs` with non-empty `ctx.upstream_inputs` still produces full manifest
        let empty_inputs_step = mk_test_step("full", vec!["true"]);
        let (full_entries, _) = build_workspace_manifest(root, &empty_inputs_step, &ctx).unwrap();
        assert_eq!(
            full_entries.len(),
            index.files().len() + index.symlinks().len()
        );

        // Invalid glob in `interface_inputs` or `upstream_inputs` safely falls back to full manifest
        let mut bad_iface_step = scoped_step.clone();
        bad_iface_step.interface_inputs = vec!["crates/{unclosed".into()];
        let (bad_iface_entries, _) = build_workspace_manifest(root, &bad_iface_step, &ctx).unwrap();
        assert_eq!(bad_iface_entries.len(), full_entries.len());

        let mut bad_upstream_ctx = ctx.clone();
        bad_upstream_ctx.upstream_inputs = vec!["[unclosed".into()];
        let (bad_upstream_entries, _) =
            build_workspace_manifest(root, &scoped_step, &bad_upstream_ctx).unwrap();
        assert_eq!(bad_upstream_entries.len(), full_entries.len());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn issue_66_red_worker_hardlinks_readonly_or_overlay_blobs_and_copies_writable_or_mismatched()
     {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let cas_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        let l1 = Arc::new(L1CasStore::open(cas_dir.path()).unwrap());

        let ro_bytes = b"readonly-script";
        let ro_hex = sumex_core::cas::sha256_hex(ro_bytes);
        l1.put_verified(&ro_hex, ro_bytes).unwrap();
        let ro_cas_path = l1.object_path(&ro_hex).unwrap();
        std::fs::set_permissions(&ro_cas_path, std::fs::Permissions::from_mode(0o444)).unwrap();

        let rx_bytes = b"#!/bin/sh\necho ro\n";
        let rx_hex = sumex_core::cas::sha256_hex(rx_bytes);
        l1.put_verified(&rx_hex, rx_bytes).unwrap();
        let rx_cas_path = l1.object_path(&rx_hex).unwrap();
        std::fs::set_permissions(&rx_cas_path, std::fs::Permissions::from_mode(0o555)).unwrap();

        let rw_bytes = b"writable-source";
        let rw_hex = sumex_core::cas::sha256_hex(rw_bytes);
        l1.put_verified(&rw_hex, rw_bytes).unwrap();
        let rw_cas_path = l1.object_path(&rw_hex).unwrap();
        std::fs::set_permissions(&rw_cas_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let exec_bytes = b"#!/bin/sh\necho exec\n";
        let exec_hex = sumex_core::cas::sha256_hex(exec_bytes);
        l1.put_verified(&exec_hex, exec_bytes).unwrap();
        let exec_cas_path = l1.object_path(&exec_hex).unwrap();
        std::fs::set_permissions(&exec_cas_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Matching read-only modes (0o444 / 0o555) hardlink even when read_only_lowerdir == false
        let ro_dst = ws_dir.path().join("ro.txt");
        assert_eq!(
            materialize_blob_file(&ro_cas_path, &ro_dst, 0o444, false).unwrap(),
            MaterializeStrategy::HardLink
        );
        let ro_src_meta = std::fs::metadata(&ro_cas_path).unwrap();
        let ro_dst_meta = std::fs::metadata(&ro_dst).unwrap();
        assert_eq!(ro_dst_meta.ino(), ro_src_meta.ino());
        assert!(ro_src_meta.nlink() >= 2);
        assert_eq!(ro_src_meta.permissions().mode() & 0o777, 0o444);

        let rx_dst = ws_dir.path().join("rx.sh");
        assert_eq!(
            materialize_blob_file(&rx_cas_path, &rx_dst, 0o555, false).unwrap(),
            MaterializeStrategy::HardLink
        );
        assert_eq!(
            std::fs::metadata(&rx_dst).unwrap().ino(),
            std::fs::metadata(&rx_cas_path).unwrap().ino()
        );

        // 2. Writable blob (0o644) under local_isolated (read_only_lowerdir == false) MUST copy
        let rw_local_dst = ws_dir.path().join("rw_local.rs");
        assert_eq!(
            materialize_blob_file(&rw_cas_path, &rw_local_dst, 0o644, false).unwrap(),
            MaterializeStrategy::Copy
        );
        let rw_src_meta = std::fs::metadata(&rw_cas_path).unwrap();
        let rw_local_meta = std::fs::metadata(&rw_local_dst).unwrap();
        assert_ne!(rw_local_meta.ino(), rw_src_meta.ino());
        std::fs::write(&rw_local_dst, b"mutated-in-step").unwrap();
        std::fs::set_permissions(&rw_local_dst, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(std::fs::read(&rw_cas_path).unwrap(), rw_bytes);
        assert_eq!(
            std::fs::metadata(&rw_cas_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );

        // 3. Writable blob (0o644 & 0o755) with matching mode under overlay_isolated (read_only_lowerdir == true) MUST hardlink
        let rw_ovl_dst = ws_dir.path().join("rw_ovl.rs");
        assert_eq!(
            materialize_blob_file(&rw_cas_path, &rw_ovl_dst, 0o644, true).unwrap(),
            MaterializeStrategy::HardLink
        );
        assert_eq!(
            std::fs::metadata(&rw_ovl_dst).unwrap().ino(),
            std::fs::metadata(&rw_cas_path).unwrap().ino()
        );
        assert!(std::fs::metadata(&rw_cas_path).unwrap().nlink() >= 2);

        let exec_ovl_dst = ws_dir.path().join("exec_ovl.sh");
        assert_eq!(
            materialize_blob_file(&exec_cas_path, &exec_ovl_dst, 0o755, true).unwrap(),
            MaterializeStrategy::HardLink
        );
        assert_eq!(
            std::fs::metadata(&exec_ovl_dst).unwrap().ino(),
            std::fs::metadata(&exec_cas_path).unwrap().ino()
        );

        // 4. Mismatched mode (0o755 requested vs 0o644 CAS blob, even in overlay_isolated) MUST copy & chmod dst only
        let mismatch_dst = ws_dir.path().join("mismatch.sh");
        assert_eq!(
            materialize_blob_file(&rw_cas_path, &mismatch_dst, 0o4755, true).unwrap(),
            MaterializeStrategy::Copy
        );
        let mismatch_meta = std::fs::metadata(&mismatch_dst).unwrap();
        assert_ne!(
            mismatch_meta.ino(),
            std::fs::metadata(&rw_cas_path).unwrap().ino()
        );
        assert_eq!(mismatch_meta.permissions().mode() & 0o7777, 0o755);
        assert_eq!(
            std::fs::metadata(&rw_cas_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );

        // 5. End-to-end wiring check through WorkerNodeServiceImpl::materialize_workspace
        let local_svc = WorkerNodeServiceImpl::new(
            "w-local".into(),
            Arc::new(LocalIsolatedRunner),
            l1.clone(),
            2,
        );
        let ovl_svc = WorkerNodeServiceImpl::new(
            "w-ovl".into(),
            Arc::new(sumex_runner::OverlayIsolatedRunner),
            l1,
            2,
        );
        let req = pb::ExecuteRemoteStepRequest {
            run_id: "r".into(),
            workspace_token: "t".into(),
            control_plane_endpoint: String::new(),
            files: vec![
                pb::WorkspaceFileEntry {
                    path: "ro.txt".into(),
                    sha256: ro_hex.clone(),
                    mode: 0o444,
                    symlink_target: String::new(),
                },
                pb::WorkspaceFileEntry {
                    path: "rw.rs".into(),
                    sha256: rw_hex.clone(),
                    mode: 0o644,
                    symlink_target: String::new(),
                },
                pb::WorkspaceFileEntry {
                    path: "promoted.sh".into(),
                    sha256: rw_hex,
                    mode: 0o755,
                    symlink_target: String::new(),
                },
            ],
            step_spec_json: "{}".into(),
        };

        let (local_ws, _, _) = local_svc.materialize_workspace(&req).await.unwrap();
        assert_eq!(
            std::fs::metadata(local_ws.path().join("ro.txt"))
                .unwrap()
                .ino(),
            std::fs::metadata(&ro_cas_path).unwrap().ino()
        );
        assert_ne!(
            std::fs::metadata(local_ws.path().join("rw.rs"))
                .unwrap()
                .ino(),
            std::fs::metadata(&rw_cas_path).unwrap().ino()
        );

        let (ovl_ws, _, _) = ovl_svc.materialize_workspace(&req).await.unwrap();
        assert_eq!(
            std::fs::metadata(ovl_ws.path().join("rw.rs"))
                .unwrap()
                .ino(),
            std::fs::metadata(&rw_cas_path).unwrap().ino()
        );
        assert_ne!(
            std::fs::metadata(ovl_ws.path().join("promoted.sh"))
                .unwrap()
                .ino(),
            std::fs::metadata(&rw_cas_path).unwrap().ino()
        );
        assert_eq!(
            std::fs::metadata(ovl_ws.path().join("promoted.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }
}

#[cfg(test)]
mod issue_112_k8s_token_tests {
    use super::*;
    use axum::extract::Path as AxumPath;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use std::sync::atomic::AtomicUsize;
    use sumex_core::{
        AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, ResourceLimits,
    };
    use sumex_runner::LocalIsolatedRunner;
    use tokio::net::TcpListener;
    use tonic::transport::Server;

    fn mk_step(id: &str, cmd: Vec<&str>) -> StepSpec {
        StepSpec {
            id: id.into(),
            name: None,
            stage: Stage::PrePr,
            command: cmd.into_iter().map(String::from).collect(),
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: Default::default(),
            cache_policy: CachePolicy::Disabled,
            ast_early_cutoff: AstEarlyCutoffConfig::default(),
            flakiness: FlakinessConfig::default(),
            resources: ResourceLimits::default(),
            distiller: DistillerKind::Auto,
            isolation: IsolationTier::Auto,
        }
    }

    async fn spawn_passive_worker(worker_id: &str, dir: &Path) -> u16 {
        let l1 = Arc::new(L1CasStore::open(dir).unwrap());
        let svc = Arc::new(WorkerNodeServiceImpl::new(
            worker_id.to_string(),
            Arc::new(LocalIsolatedRunner),
            l1,
            2,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            let _ = Server::builder()
                .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(svc))
                .serve_with_incoming(incoming)
                .await;
        });
        port
    }

    fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
        headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
    }

    #[tokio::test]
    async fn k8s_sandbox_reloads_rotated_token_on_401_across_create_wait_fetch_and_delete() {
        let srv_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        std::fs::write(ws_dir.path().join("hello.txt"), "hi\n").unwrap();
        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cp_url = format!("http://{}", cp_listener.local_addr().unwrap());
        let reg_svc = WorkerRegistryGrpcService::new(registry.clone());
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(cp_listener);
            let _ = Server::builder()
                .add_service(
                    pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
                )
                .serve_with_incoming(incoming)
                .await;
        });

        // Real gRPC passive Kata worker.
        let w_dir = tempfile::tempdir().unwrap();
        let eph_port = spawn_passive_worker("kata-rot", w_dir.path()).await;

        let token_dir = tempfile::tempdir().unwrap();
        let token_path = token_dir.path().join("token");
        std::fs::write(&token_path, "tok-v1\n").unwrap();

        let expected_token = Arc::new(RwLock::new("tok-v1".to_string()));
        let create_calls = Arc::new(AtomicUsize::new(0));
        let get_claim_calls = Arc::new(AtomicUsize::new(0));
        let get_pod_calls = Arc::new(AtomicUsize::new(0));
        let delete_calls = Arc::new(AtomicUsize::new(0));

        let exp_post = expected_token.clone();
        let c_post = create_calls.clone();
        let tp_post = token_path.clone();

        let exp_get = expected_token.clone();
        let c_get = get_claim_calls.clone();
        let tp_get = token_path.clone();

        let exp_pod = expected_token.clone();
        let c_pod = get_pod_calls.clone();
        let tp_pod = token_path.clone();

        let exp_del = expected_token.clone();
        let c_del = delete_calls.clone();
        let tp_del = token_path.clone();

        let k8s_app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(move |headers: HeaderMap, Json(payload): Json<Value>| {
                    let exp = exp_post.clone();
                    let calls = c_post.clone();
                    let tp = tp_post.clone();
                    async move {
                        let n = calls.fetch_add(1, Ordering::SeqCst);
                        // Rotate immediately before first check so tok-v1 fails with 401 -> tok-v2 succeeds.
                        if n == 0 {
                            *exp.write().unwrap() = "tok-v2".into();
                            std::fs::write(&tp, "tok-v2\n").unwrap();
                        }
                        let cur = exp.read().unwrap().clone();
                        if extract_bearer(&headers) != Some(cur.as_str()) {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                        }
                        let name = payload["metadata"]["name"].as_str().unwrap().to_string();
                        (
                            StatusCode::CREATED,
                            Json(json!({ "metadata": { "name": name } })),
                        )
                    }
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                get(
                    move |headers: HeaderMap, AxumPath(_name): AxumPath<String>| {
                        let exp = exp_get.clone();
                        let calls = c_get.clone();
                        let tp = tp_get.clone();
                        async move {
                            let n = calls.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                *exp.write().unwrap() = "tok-v3".into();
                                std::fs::write(&tp, "tok-v3\n").unwrap();
                            }
                            let cur = exp.read().unwrap().clone();
                            if extract_bearer(&headers) != Some(cur.as_str()) {
                                return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                            }
                            // Return Ready WITHOUT podIPs so fetch_pod_ip is exercised too.
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "status": {
                                        "conditions": [{ "type": "Ready", "status": "True" }],
                                        "sandbox": { "name": "kata-pod-rot" }
                                    }
                                })),
                            )
                        }
                    },
                ),
            )
            .route(
                "/api/v1/namespaces/ns/pods/{pod}",
                get(
                    move |headers: HeaderMap, AxumPath(_pod): AxumPath<String>| {
                        let exp = exp_pod.clone();
                        let calls = c_pod.clone();
                        let tp = tp_pod.clone();
                        async move {
                            let n = calls.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                *exp.write().unwrap() = "tok-v4".into();
                                std::fs::write(&tp, "tok-v4\n").unwrap();
                            }
                            let cur = exp.read().unwrap().clone();
                            if extract_bearer(&headers) != Some(cur.as_str()) {
                                return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                            }
                            (
                                StatusCode::OK,
                                Json(json!({ "status": { "podIP": "127.0.0.1" } })),
                            )
                        }
                    },
                ),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                delete(
                    move |headers: HeaderMap, AxumPath(_name): AxumPath<String>| {
                        let exp = exp_del.clone();
                        let calls = c_del.clone();
                        let tp = tp_del.clone();
                        async move {
                            let n = calls.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                *exp.write().unwrap() = "tok-v5".into();
                                std::fs::write(&tp, "tok-v5\n").unwrap();
                            }
                            let cur = exp.read().unwrap().clone();
                            if extract_bearer(&headers) != Some(cur.as_str()) {
                                return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                            }
                            (StatusCode::OK, Json(json!({ "status": "Success" })))
                        }
                    },
                ),
            );

        let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k8s_addr = k8s_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(k8s_listener, k8s_app).await;
        });

        let k8s = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "ns".into(),
                warm_pool: "kata".into(),
                bearer_token: "tok-v1".into(),
                token_file: Some(token_path.clone()),
                ca_cert_pem: None,
                worker_port: eph_port,
                control_plane_advertise_url: cp_url,
                claim_timeout: Duration::from_secs(5),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap();

        let step = mk_step("rot-test", vec!["cat", "hello.txt"]);
        let out = k8s.execute_step(ws_dir.path(), &step).await.unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, b"hi\n");
        assert_eq!(create_calls.load(Ordering::SeqCst), 2);
        assert_eq!(get_claim_calls.load(Ordering::SeqCst), 2);
        assert_eq!(get_pod_calls.load(Ordering::SeqCst), 2);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn k8s_sandbox_proactively_reloads_token_on_ttl_and_mtime_and_stops_on_persistent_401() {
        let srv_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let token_dir = tempfile::tempdir().unwrap();
        let token_path = token_dir.path().join("token");
        std::fs::write(&token_path, "tok-init\n").unwrap();

        let expected_token = Arc::new(RwLock::new("tok-init".to_string()));
        let saw_401 = Arc::new(AtomicBool::new(false));
        let delete_attempts = Arc::new(AtomicUsize::new(0));

        let exp = expected_token.clone();
        let s401 = saw_401.clone();
        let del_c = delete_attempts.clone();

        let k8s_app = Router::new().route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            delete(move |headers: HeaderMap| {
                let exp = exp.clone();
                let s401 = s401.clone();
                let del_c = del_c.clone();
                async move {
                    del_c.fetch_add(1, Ordering::SeqCst);
                    let cur = exp.read().unwrap().clone();
                    if extract_bearer(&headers) != Some(cur.as_str()) {
                        s401.store(true, Ordering::SeqCst);
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                    }
                    (StatusCode::OK, Json(json!({ "status": "Success" })))
                }
            }),
        );
        let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k8s_addr = k8s_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(k8s_listener, k8s_app).await;
        });

        let k8s = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "ns".into(),
                warm_pool: "kata".into(),
                bearer_token: String::new(),
                token_file: Some(token_path.clone()),
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(1),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap()
        .with_token_refresh_ttl(Duration::from_millis(25));

        // 1. Initial token works with zero 401s.
        k8s.delete_claim_checked("c1").await.unwrap();
        assert!(!saw_401.load(Ordering::SeqCst));

        // 2. Wait beyond TTL and rotate file -> proactive reload succeeds without a 401.
        tokio::time::sleep(Duration::from_millis(35)).await;
        *expected_token.write().unwrap() = "tok-ttl".into();
        std::fs::write(&token_path, "tok-ttl\n").unwrap();
        k8s.delete_claim_checked("c2").await.unwrap();
        assert!(!saw_401.load(Ordering::SeqCst));

        // 3. Persistent 401 when disk token is rejected must NOT loop forever.
        *expected_token.write().unwrap() = "tok-server-expects-other".into();
        std::fs::write(&token_path, "tok-still-bad\n").unwrap();
        delete_attempts.store(0, Ordering::SeqCst);
        let err = k8s.delete_claim_checked("c3").await.unwrap_err();
        assert!(err.to_string().contains("401"), "unexpected error: {err}");
        assert!(
            delete_attempts.load(Ordering::SeqCst) <= 2,
            "persistent 401 must retry at most once"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn k8s_sandbox_detects_kubelet_symlink_mtime_swap_before_ttl() {
        use std::os::unix::fs::symlink;

        let srv_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(srv_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let token_dir = tempfile::tempdir().unwrap();
        let v1_dir = token_dir.path().join("..v1");
        let v2_dir = token_dir.path().join("..v2");
        std::fs::create_dir_all(&v1_dir).unwrap();
        std::fs::create_dir_all(&v2_dir).unwrap();
        std::fs::write(v1_dir.join("token"), "tok-sym-1\n").unwrap();
        // Ensure distinct mtime on v2 file (sleep 20ms before creating v2).
        tokio::time::sleep(Duration::from_millis(20)).await;
        std::fs::write(v2_dir.join("token"), "tok-sym-2\n").unwrap();

        let data_link = token_dir.path().join("..data");
        symlink("..v1", &data_link).unwrap();
        let token_link = token_dir.path().join("token");
        symlink("..data/token", &token_link).unwrap();

        let expected_token = Arc::new(RwLock::new("tok-sym-1".to_string()));
        let saw_401 = Arc::new(AtomicBool::new(false));
        let exp = expected_token.clone();
        let s401 = saw_401.clone();

        let k8s_app = Router::new().route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            delete(move |headers: HeaderMap| {
                let exp = exp.clone();
                let s401 = s401.clone();
                async move {
                    let cur = exp.read().unwrap().clone();
                    if extract_bearer(&headers) != Some(cur.as_str()) {
                        s401.store(true, Ordering::SeqCst);
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                    }
                    (StatusCode::OK, Json(json!({ "status": "Success" })))
                }
            }),
        );
        let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k8s_addr = k8s_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(k8s_listener, k8s_app).await;
        });

        // Large TTL (1 hour) so only mtime detection can trigger proactive reload.
        let k8s = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "ns".into(),
                warm_pool: "kata".into(),
                bearer_token: String::new(),
                token_file: Some(token_link),
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(1),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap()
        .with_token_refresh_ttl(Duration::from_secs(3600));

        k8s.delete_claim_checked("sym-1").await.unwrap();
        assert!(!saw_401.load(Ordering::SeqCst));

        // Atomic kubelet-style ..data symlink swap to ..v2.
        let tmp_link = token_dir.path().join("..data.tmp");
        symlink("..v2", &tmp_link).unwrap();
        std::fs::rename(&tmp_link, &data_link).unwrap();
        *expected_token.write().unwrap() = "tok-sym-2".into();

        k8s.delete_claim_checked("sym-2").await.unwrap();
        assert!(
            !saw_401.load(Ordering::SeqCst),
            "mtime change from symlink swap must proactively reload token before TTL"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn issue_165_red_l1_cas_readonly_and_worker_outputs_and_drain_and_hybrid_offload() {
        use std::os::unix::fs::PermissionsExt;

        // 1. P0-4: L1CasStore::put_verified sets blob permissions to 0o444.
        let dir = tempfile::tempdir().unwrap();
        let l1 = Arc::new(L1CasStore::open(dir.path()).unwrap());
        let data = b"l1-readonly-blob-165";
        let hex = sumex_core::cas::sha256_hex(data);
        l1.put_verified(&hex, data).unwrap();
        let obj_mode = std::fs::metadata(l1.object_path(&hex).unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            obj_mode, 0o444,
            "L1 CAS blob must be stored read-only 0o444"
        );

        // Concurrent put_verified of identical blob must not double-count blob_count.
        let conc_dir = tempfile::tempdir().unwrap();
        let conc_l1 = Arc::new(L1CasStore::open(conc_dir.path()).unwrap());
        let conc_data: &'static [u8] = b"l1-concurrent-put-verified-201";
        let conc_hex = sumex_core::cas::sha256_hex(conc_data);
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let l1_c = Arc::clone(&conc_l1);
            let bar = Arc::clone(&barrier);
            let hx = conc_hex.clone();
            handles.push(std::thread::spawn(move || {
                bar.wait();
                l1_c.put_verified(&hx, conc_data).unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(conc_l1.blob_count(), 1);
        assert_eq!(conc_l1.get(&conc_hex).unwrap(), conc_data);
        let conc_mode = std::fs::metadata(conc_l1.object_path(&conc_hex).unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(conc_mode, 0o444);

        // 2. P0-3: execute_remote_step must NOT collect declared outputs when exit_code != 0.
        let worker_svc = Arc::new(WorkerNodeServiceImpl::new(
            "w-fail-out".into(),
            Arc::new(LocalIsolatedRunner),
            l1.clone(),
            1,
        ));
        let mut fail_step = mk_step(
            "fail-out",
            vec![
                "sh",
                "-c",
                "mkdir -p dist && echo bad > dist/out.txt && exit 1",
            ],
        );
        fail_step.outputs = vec!["dist/**".into()];
        let fail_resp = pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
            worker_svc.as_ref(),
            Request::new(pb::ExecuteRemoteStepRequest {
                run_id: "r1".into(),
                workspace_token: "ws1".into(),
                control_plane_endpoint: String::new(),
                files: vec![],
                step_spec_json: serde_json::to_string(&fail_step).unwrap(),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_ne!(fail_resp.exit_code, 0);
        assert!(
            fail_resp.output_files.is_empty() && fail_resp.output_blobs.is_empty(),
            "failed step must never collect declared outputs"
        );

        // 3. P2: execute_remote_step re-checks is_draining() right after slot_sem.acquire().await.
        let slow_step = mk_step("slow", vec!["sleep", "0.2"]);
        let svc_c1 = worker_svc.clone();
        let t_hold = tokio::spawn(async move {
            pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
                svc_c1.as_ref(),
                Request::new(pb::ExecuteRemoteStepRequest {
                    run_id: "r-hold".into(),
                    workspace_token: "ws-hold".into(),
                    control_plane_endpoint: String::new(),
                    files: vec![],
                    step_spec_json: serde_json::to_string(&slow_step).unwrap(),
                }),
            )
            .await
        });
        for _ in 0..50 {
            if worker_svc.active_slots_count() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let fast_step = mk_step("queued-drain", vec!["echo", "should-not-run"]);
        let svc_c2 = worker_svc.clone();
        let t_queued = tokio::spawn(async move {
            pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
                svc_c2.as_ref(),
                Request::new(pb::ExecuteRemoteStepRequest {
                    run_id: "r-q".into(),
                    workspace_token: "ws-q".into(),
                    control_plane_endpoint: String::new(),
                    files: vec![],
                    step_spec_json: serde_json::to_string(&fast_step).unwrap(),
                }),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        worker_svc.start_drain();
        let _ = t_hold.await.unwrap().unwrap();
        let queued_res = t_queued.await.unwrap().unwrap_err();
        assert_eq!(
            queued_res.code(),
            tonic::Code::Unavailable,
            "queued step must fail with Unavailable when worker drains during semaphore wait"
        );

        // 4. P1: HybridSpilloverRunner offloads HIGH-risk Auto isolation to Pool A when Pool B is None.
        let cas = CasStore::open(dir.path().join("cp_cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "pool-a-1".into(),
            endpoint: "http://127.0.0.1:59999".into(),
            pool: "warm".into(),
            backend: "local".into(),
            max_slots: 1,
            capacity_vcpus: 4,
            capacity_memory_mb: 2048,
            boot_nonce: String::new(),
        });
        struct FailIfLocalRunner;
        #[async_trait]
        impl SandboxRunner for FailIfLocalRunner {
            fn backend_name(&self) -> &'static str {
                "local_forbidden"
            }
            async fn execute_step(
                &self,
                _ws: &Path,
                _step: &StepSpec,
            ) -> Result<StepExecutionOutput, RunnerError> {
                panic!("HIGH-risk Auto step executed locally instead of Pool A");
            }
        }
        struct MockPoolARunner;
        #[async_trait]
        impl SandboxRunner for MockPoolARunner {
            fn backend_name(&self) -> &'static str {
                "remote_pool_a_mock"
            }
            async fn execute_step(
                &self,
                _ws: &Path,
                _step: &StepSpec,
            ) -> Result<StepExecutionOutput, RunnerError> {
                Ok(StepExecutionOutput {
                    exit_code: 0,
                    stdout: b"pool-a-ok".to_vec(),
                    stderr: vec![],
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: "remote_pool_a_mock".into(),
                    worker_id: Some("pool-a-1".into()),
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                })
            }
        }
        let hybrid = HybridSpilloverRunner::new(
            Arc::new(FailIfLocalRunner),
            Arc::new(MockPoolARunner),
            None,
            registry,
            HybridSpilloverConfig {
                local_slots: 4,
                local_vcpus: 4,
                pool: "warm".into(),
                queue_for_autoscaler: false,
            },
        );
        let auto_step = mk_step("fork-pr-auto", vec!["true"]);
        let high_ctx = StepDispatchContext {
            repo_id: "org/fork".into(),
            risk_level: "HIGH".into(),
            ..Default::default()
        };
        let out = hybrid
            .execute_step_with_context(dir.path(), &auto_step, &high_ctx)
            .await
            .unwrap();
        assert_eq!(out.runner_backend, "remote_pool_a_mock");
    }

    #[tokio::test]
    async fn issue_165_red_k8s_claim_guard_cleanup_on_5xx_and_reset_vs_disarm_on_4xx() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let post_status = Arc::new(AtomicU32::new(500));
        let delete_calls = Arc::new(AtomicU32::new(0));
        let ps = post_status.clone();
        let dc = delete_calls.clone();

        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(move || {
                    let ps = ps.clone();
                    async move {
                        let code = StatusCode::from_u16(ps.load(Ordering::SeqCst) as u16).unwrap();
                        (code, Json(json!({ "message": "boom" })))
                    }
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                delete(move || {
                    let dc = dc.clone();
                    async move {
                        dc.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({ "status": "Success" })))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let k8s = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{addr}"),
                namespace: "ns".into(),
                warm_pool: "kata".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(1),
                worker_auth_token: None,
            },
            registry.clone(),
        )
        .unwrap();

        let step = mk_step("claim", vec!["true"]);
        // 500 Internal Server Error -> must NOT disarm; cleanup DELETE must run!
        assert!(k8s.execute_step(dir.path(), &step).await.is_err());
        assert_eq!(
            delete_calls.load(Ordering::SeqCst),
            1,
            "HTTP 500 on SandboxClaim POST must run cleanup DELETE"
        );

        // Definitive 422 / 403 / 400 -> must disarm without extra DELETE!
        for code in [400u32, 403, 422] {
            post_status.store(code, Ordering::SeqCst);
            assert!(k8s.execute_step(dir.path(), &step).await.is_err());
        }
        assert_eq!(
            delete_calls.load(Ordering::SeqCst),
            1,
            "definitive 4xx must disarm without DELETE"
        );

        // Mid-stream transport reset (EOF after partial HTTP write without headers) -> must run cleanup DELETE!
        let reset_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reset_addr = reset_listener.local_addr().unwrap();
        let reset_deletes = Arc::new(AtomicU32::new(0));
        let rd = reset_deletes.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = reset_listener.accept().await {
                let rd = rd.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("DELETE ") {
                        rd.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                            .await;
                    } else {
                        // Drop immediately after reading POST request without sending HTTP status -> hyper IncompleteMessage error
                        let _ = s.shutdown().await;
                    }
                });
            }
        });
        let k8s_reset = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{reset_addr}"),
                namespace: "ns".into(),
                warm_pool: "kata".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(1),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap();
        assert!(k8s_reset.execute_step(dir.path(), &step).await.is_err());
        assert_eq!(
            reset_deletes.load(Ordering::SeqCst),
            1,
            "transport EOF after POST must leave SandboxClaimGuard armed for DELETE"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn issue_165_write_back_validates_outputs_unlinks_hardlinks_caps_size_and_fences_generation()
     {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        // 1. P0-3: write_back_outputs rejects non-zero exit_code, empty step.outputs, and undeclared paths atomically.
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let good_data = b"compiled-artifact";
        let good_sha = hex::encode(Sha256::digest(good_data));
        let evil_data = b"fn main() { panic!(\"pwn\"); }";
        let evil_sha = hex::encode(Sha256::digest(evil_data));

        let mut step_empty = mk_step("empty-outs", vec!["true"]);
        step_empty.outputs = vec![];
        let empty_err = write_back_outputs(
            &ws,
            &step_empty,
            0,
            &[pb::WorkspaceFileEntry {
                path: "build.rs".into(),
                sha256: evil_sha.clone(),
                mode: 0o644,
                symlink_target: String::new(),
            }],
            &[pb::BlobChunk {
                sha256: evil_sha.clone(),
                data: evil_data.to_vec(),
            }],
        )
        .unwrap_err();
        assert!(
            empty_err
                .to_string()
                .contains("refusing remote output write-back")
        );
        assert!(!ws.join("build.rs").exists());

        let mut step_dist = mk_step("dist-outs", vec!["true"]);
        step_dist.outputs = vec!["dist/*.bin".into()];
        let fail_err = write_back_outputs(
            &ws,
            &step_dist,
            1,
            &[pb::WorkspaceFileEntry {
                path: "dist/app.bin".into(),
                sha256: good_sha.clone(),
                mode: 0o755,
                symlink_target: String::new(),
            }],
            &[pb::BlobChunk {
                sha256: good_sha.clone(),
                data: good_data.to_vec(),
            }],
        )
        .unwrap_err();
        assert!(fail_err.to_string().contains("exit_code=1"));
        assert!(!ws.join("dist/app.bin").exists());

        // Mixed [valid, undeclared] must reject BEFORE writing even the valid entry.
        let undecl_err = write_back_outputs(
            &ws,
            &step_dist,
            0,
            &[
                pb::WorkspaceFileEntry {
                    path: "dist/app.bin".into(),
                    sha256: good_sha.clone(),
                    mode: 0o755,
                    symlink_target: String::new(),
                },
                pb::WorkspaceFileEntry {
                    path: "build.rs".into(),
                    sha256: evil_sha.clone(),
                    mode: 0o644,
                    symlink_target: String::new(),
                },
            ],
            &[
                pb::BlobChunk {
                    sha256: good_sha.clone(),
                    data: good_data.to_vec(),
                },
                pb::BlobChunk {
                    sha256: evil_sha,
                    data: evil_data.to_vec(),
                },
            ],
        )
        .unwrap_err();
        assert!(undecl_err.to_string().contains("undeclared remote output"));
        assert!(!ws.join("dist/app.bin").exists());
        assert!(!ws.join("build.rs").exists());

        // 2. P0-4: write_back_outputs unlinks existing hardlinked file before writing so lowerdir/CAS inode stays intact.
        let lower_dir = dir.path().join("lower");
        std::fs::create_dir_all(&lower_dir).unwrap();
        let cas_src = lower_dir.join("seed.bin");
        std::fs::write(&cas_src, b"original-lowerdir-bytes").unwrap();
        std::fs::set_permissions(&cas_src, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::create_dir_all(ws.join("dist")).unwrap();
        let ws_out = ws.join("dist/app.bin");
        std::fs::hard_link(&cas_src, &ws_out).unwrap();
        let orig_ino = std::fs::metadata(&cas_src).unwrap().ino();

        write_back_outputs(
            &ws,
            &step_dist,
            0,
            &[pb::WorkspaceFileEntry {
                path: "dist/app.bin".into(),
                sha256: good_sha.clone(),
                mode: 0o755,
                symlink_target: String::new(),
            }],
            &[pb::BlobChunk {
                sha256: good_sha,
                data: good_data.to_vec(),
            }],
        )
        .unwrap();
        assert_eq!(std::fs::read(&cas_src).unwrap(), b"original-lowerdir-bytes");
        assert_eq!(std::fs::read(&ws_out).unwrap(), good_data);
        assert_ne!(std::fs::metadata(&ws_out).unwrap().ino(), orig_ino);

        // 3. P0-3: collect_declared_outputs_with_limit rejects oversized outputs cleanly.
        let big_ws = dir.path().join("big_ws");
        std::fs::create_dir_all(big_ws.join("dist")).unwrap();
        std::fs::write(big_ws.join("dist/large.bin"), vec![0xAAu8; 2048]).unwrap();
        let cap_err =
            collect_declared_outputs_with_limit(&big_ws, &["dist/**".into()], 1024).unwrap_err();
        assert_eq!(cap_err.code(), tonic::Code::ResourceExhausted);

        // 4. P2: deregister_worker_if_generation ignores stale generation and evicts matching generation.
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-fence".into(),
            endpoint: "http://127.0.0.1:54001".into(),
            pool: "warm".into(),
            backend: "local".into(),
            max_slots: 1,
            capacity_vcpus: 1,
            capacity_memory_mb: 512,
            boot_nonce: String::new(),
        });
        let lease_gen1 = registry
            .acquire_worker_slot("warm", "org/repo", Duration::from_secs(1))
            .await
            .unwrap();
        let gen1 = lease_gen1.generation;
        // Worker restarts on new endpoint -> generation increments.
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-fence".into(),
            endpoint: "http://127.0.0.1:54002".into(),
            pool: "warm".into(),
            backend: "local".into(),
            max_slots: 1,
            capacity_vcpus: 1,
            capacity_memory_mb: 512,
            boot_nonce: String::new(),
        });
        assert!(!registry.deregister_worker_if_generation("w-fence", gen1));
        assert_eq!(registry.active_worker_count("warm"), 1);

        let lease_gen2 = registry
            .acquire_worker_slot("warm", "org/repo", Duration::from_secs(1))
            .await
            .unwrap();
        let gen2 = lease_gen2.generation;
        assert_ne!(gen1, gen2);
        assert!(registry.deregister_worker_if_generation("w-fence", gen2));
        assert_eq!(registry.active_worker_count("warm"), 0);
        drop(lease_gen1);
        drop(lease_gen2);
    }

    #[tokio::test]
    async fn issue_200_fetch_blobs_blocks_symlink_swap_toctou_and_oversized_and_isolates_hybrid() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas.clone(), 30_000));

        // 1. Symlink swap attack must return PermissionDenied and never leak target bytes.
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let outside_file = dir.path().join("outside-host-data.txt");
        let outside_bytes = b"outside-private-payload";
        std::fs::write(&outside_file, outside_bytes).unwrap();
        let orig_bytes = b"original-workspace-content";
        let orig_hex = hex::encode(Sha256::digest(orig_bytes));
        let tracked = ws.join("a.txt");
        std::fs::write(&tracked, orig_bytes).unwrap();
        let mut by_hash = HashMap::new();
        by_hash.insert(orig_hex.clone(), tracked.clone());
        let _guard = registry.register_workspace_confined("ws_sym".into(), &ws, by_hash);

        #[cfg(unix)]
        {
            std::fs::remove_file(&tracked).unwrap();
            std::os::unix::fs::symlink(&outside_file, &tracked).unwrap();
            let err = registry
                .fetch_blobs("ws_sym", std::slice::from_ref(&orig_hex))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::PermissionDenied, "got {err:?}");
            assert!(!err.message().contains("outside-private-payload"));
            std::fs::remove_file(&tracked).unwrap();
        }

        // 2. Content mutation TOCTOU falls back to immutable CAS (never transmits tampered bytes).
        std::fs::write(&tracked, b"tampered-after-registration").unwrap();
        let miss_err = registry
            .fetch_blobs("ws_sym", std::slice::from_ref(&orig_hex))
            .await
            .unwrap_err();
        assert_eq!(miss_err.code(), tonic::Code::NotFound);

        cas.put_blob(orig_bytes).await.unwrap();
        let chunks = registry
            .fetch_blobs("ws_sym", std::slice::from_ref(&orig_hex))
            .await
            .unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].data, orig_bytes);

        // 3. Oversized blob growth fails closed with ResourceExhausted.
        let big_bytes = vec![0x42u8; MAX_SINGLE_FETCH_BLOB_BYTES + 16];
        std::fs::write(&tracked, &big_bytes).unwrap();
        let cap_err = registry
            .fetch_blobs("ws_sym", std::slice::from_ref(&orig_hex))
            .await
            .unwrap_err();
        assert_eq!(cap_err.code(), tonic::Code::ResourceExhausted);

        // 4. HybridSpilloverRunner isolates local_isolated steps when a remote worker is active.
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-iso".into(),
            endpoint: "http://127.0.0.1:54111".into(),
            pool: "warm".into(),
            backend: "local".into(),
            max_slots: 1,
            capacity_vcpus: 1,
            capacity_memory_mb: 512,
            boot_nonce: String::new(),
        });
        let hybrid_ws = dir.path().join("hybrid_ws");
        std::fs::create_dir_all(&hybrid_ws).unwrap();
        std::fs::write(hybrid_ws.join("seed.txt"), b"seed").unwrap();
        let hybrid = HybridSpilloverRunner::new(
            Arc::new(sumex_runner::LocalIsolatedRunner),
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            registry.clone(),
            HybridSpilloverConfig {
                local_slots: 2,
                local_vcpus: 2,
                pool: "warm".into(),
                queue_for_autoscaler: false,
            },
        );
        let step = StepSpec {
            id: "hyb-local".into(),
            name: None,
            stage: sumex_core::Stage::PrePr,
            command: vec![
                "sh".into(),
                "-c".into(),
                "echo dirty > scratch.txt && echo kept > out.txt".into(),
            ],
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec!["out.txt".into()],
            env_allowlist: vec![],
            env: Default::default(),
            cache_policy: sumex_core::CachePolicy::Disabled,
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            flakiness: sumex_core::FlakinessConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            distiller: sumex_core::DistillerKind::Auto,
            isolation: sumex_core::IsolationTier::Auto,
        };
        let out = hybrid.execute_step(&hybrid_ws, &step).await.unwrap();
        assert_eq!(out.exit_code, 0);
        assert!(
            !hybrid_ws.join("scratch.txt").exists(),
            "undeclared local mutation leaked into shared workspace_root"
        );
        assert_eq!(
            std::fs::read_to_string(hybrid_ws.join("out.txt")).unwrap(),
            "kept\n"
        );
    }

    #[tokio::test]
    async fn issue_200_validates_k8s_dns_ip_https_worker_endpoints_and_cp_allowlist_cap() {
        // 1. RFC 1123 DNS labels for K8s namespace, warm_pool, and sandbox.name.
        for ok in ["default", "a", "sumex-kata-01", &"a".repeat(63)] {
            assert!(validate_k8s_dns_label(ok, "namespace").is_ok());
        }
        for bad in [
            "",
            "../secrets",
            "Upper",
            "-leading",
            "trailing-",
            "a/b",
            "a_b",
            &"a".repeat(64),
        ] {
            assert!(
                validate_k8s_dns_label(bad, "namespace").is_err(),
                "expected invalid RFC 1123 label: {bad:?}"
            );
        }

        // 2. K8s API URL: require https:// (or loopback http://), forbid userinfo/query/fragment.
        assert!(validate_k8s_api_url("https://kubernetes.default.svc").is_ok());
        assert!(validate_k8s_api_url("http://127.0.0.1:6443").is_ok());
        assert!(validate_k8s_api_url("http://[::1]:6443").is_ok());
        assert!(validate_k8s_api_url("http://localhost:6443").is_ok());
        for bad_api in [
            "http://k8s.example.com:6443",
            "https://user:pass@kubernetes.default.svc",
            "https://kubernetes.default.svc?foo=bar",
            "https://kubernetes.default.svc#frag",
            "ftp://kubernetes.default.svc",
        ] {
            assert!(
                validate_k8s_api_url(bad_api).is_err(),
                "expected invalid k8s API URL: {bad_api}"
            );
        }

        // 3. pod_ip requires literal IpAddr.
        assert!(validate_pod_ip("10.0.0.5").is_ok());
        assert!(validate_pod_ip("2001:db8::42").is_ok());
        for bad_ip in ["evil.example.com", "10.0.0.5:50052", "user@10.0.0.5", ""] {
            assert!(validate_pod_ip(bad_ip).is_err());
        }

        // 4. register_worker validates endpoint scheme, userinfo, path, query, and TLS requirement.
        use crate::engine::pb::worker_registry_service_server::WorkerRegistryService as _;
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let reg_tls = WorkerRegistryGrpcService::new(registry.clone()).with_require_tls(true);
        for bad_ep in [
            "http://10.0.0.1:50052",
            "https://user:pass@10.0.0.1:50052",
            "https://10.0.0.1:50052/extra",
            "https://10.0.0.1:50052?x=1",
            "ftp://10.0.0.1:50052",
        ] {
            let err = reg_tls
                .register_worker(Request::new(pb::RegisterWorkerRequest {
                    worker_id: "w-bad".into(),
                    endpoint: bad_ep.into(),
                    pool: "warm".into(),
                    backend: "local".into(),
                    max_slots: 1,
                    capacity_vcpus: 1,
                    capacity_memory_mb: 512,
                    boot_nonce: String::new(),
                }))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "ep={bad_ep}");
        }
        assert!(
            reg_tls
                .register_worker(Request::new(pb::RegisterWorkerRequest {
                    worker_id: "w-tls".into(),
                    endpoint: "https://10.0.0.1:50052".into(),
                    pool: "warm".into(),
                    backend: "local".into(),
                    max_slots: 1,
                    capacity_vcpus: 1,
                    capacity_memory_mb: 512,
                    boot_nonce: String::new(),
                }))
                .await
                .is_ok()
        );

        // 5. WorkerNodeServiceImpl rejects non-allowlisted control_plane_endpoint and caps cache at 16.
        let l1 = Arc::new(L1CasStore::open(dir.path().join("l1")).unwrap());
        let worker = WorkerNodeServiceImpl::new(
            "w-allow".into(),
            Arc::new(sumex_runner::LocalIsolatedRunner),
            l1,
            1,
        )
        .with_allowed_control_plane_endpoints(&["http://127.0.0.1:50051".to_string()])
        .unwrap();
        let denied = worker
            .get_registry_client("http://169.254.169.254:80")
            .await
            .unwrap_err();
        assert_eq!(denied.code(), tonic::Code::PermissionDenied);
        let bad_scheme = worker
            .get_registry_client("http://user@127.0.0.1:50051")
            .await
            .unwrap_err();
        assert_eq!(bad_scheme.code(), tonic::Code::InvalidArgument);

        // Cache eviction bound check (<= MAX_CONTROL_PLANE_CLIENTS).
        let dummy_ch = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let dummy_client =
            pb::worker_registry_service_client::WorkerRegistryServiceClient::new(dummy_ch);
        {
            let mut guard = worker.control_plane_clients.lock().await;
            for i in 0..(MAX_CONTROL_PLANE_CLIENTS + 5) {
                while guard.len() >= MAX_CONTROL_PLANE_CLIENTS {
                    if let Some(k) = guard.keys().next().cloned() {
                        guard.remove(&k);
                    }
                }
                guard.insert(
                    format!("http://127.0.0.1:{}", 51000 + i),
                    dummy_client.clone(),
                );
            }
            assert_eq!(guard.len(), MAX_CONTROL_PLANE_CLIENTS);
        }
    }

    #[tokio::test]
    async fn issue_200_k8s_rotated_token_registered_in_vault_and_error_bodies_redacted() {
        use axum::extract::State;
        use axum::http::StatusCode;
        use axum::routing::{delete, post};
        use axum::{Json, Router};

        let dir = tempfile::tempdir().unwrap();
        let tok_file = dir.path().join("sa_token");
        let initial_val = format!("sa_init_{}", "a".repeat(28));
        let rotated_val = format!("sa_rot_{}", "b".repeat(28));
        std::fs::write(&tok_file, &initial_val).unwrap();

        #[derive(Clone)]
        struct EchoState {
            init_echo: String,
            rot_echo: String,
            calls: Arc<AtomicU32>,
        }
        let state = EchoState {
            init_echo: initial_val.clone(),
            rot_echo: rotated_val.clone(),
            calls: Arc::new(AtomicU32::new(0)),
        };
        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
                post(|State(st): State<EchoState>| async move {
                    let n = st.calls.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({ "message": format!("bad bearer {}", st.init_echo) })),
                        )
                    } else {
                        (
                            StatusCode::FORBIDDEN,
                            Json(json!({
                                "message": format!("denied {} and {}", st.init_echo, st.rot_echo)
                            })),
                        )
                    }
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims/{name}",
                delete(|State(st): State<EchoState>| async move {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("boom {}", st.rot_echo),
                    )
                }),
            )
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let vault = Arc::new(RwLock::new(sumex_policy::SecretVault::new()));
        let runner = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{addr}"),
                namespace: "ci".to_string(),
                warm_pool: "warm-pool".to_string(),
                bearer_token: String::new(),
                token_file: Some(tok_file.clone()),
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".to_string(),
                claim_timeout: Duration::from_secs(2),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap()
        .with_token_refresh_ttl(Duration::from_millis(0));
        runner.attach_redaction_vault(vault.clone());

        // Rotate the file before calling create_claim_guarded so reload_on_unauthorized runs too.
        std::fs::write(&tok_file, &rotated_val).unwrap();
        let mut guard = SandboxClaimGuard::new(
            runner.client.clone(),
            runner.claim_item_url("claim-1"),
            runner.tokens.clone(),
            "claim-1".to_string(),
        );
        let create_err = runner
            .create_claim_guarded("claim-1", &mut guard)
            .await
            .unwrap_err()
            .to_string();
        assert!(!create_err.contains(&initial_val), "initial value leaked");
        assert!(!create_err.contains(&rotated_val), "rotated value leaked");
        assert!(create_err.contains("[REDACTED_BY_SUMEX]"));

        // Verify shared vault redacts both initial and rotated values.
        let combined = format!("{} {}", initial_val, rotated_val);
        let scrubbed = vault
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .redact_str(&combined);
        assert!(
            !scrubbed.contains(&initial_val),
            "vault missed initial value"
        );
        assert!(
            !scrubbed.contains(&rotated_val),
            "vault missed rotated value"
        );

        let del_err = delete_claim_request(
            &runner.client,
            &runner.claim_item_url("claim-1"),
            &runner.tokens,
            "claim-1",
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(!del_err.contains(&rotated_val), "delete error leaked value");
        assert!(del_err.contains("[REDACTED_BY_SUMEX]"));
    }

    #[cfg(unix)]
    #[test]
    fn issue_204_l1_cas_sweep_stale_artifacts_reaps_orphans_and_skips_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let store = L1CasStore::open(dir.path().join("worker")).unwrap();
        let old_time = std::time::SystemTime::now() - Duration::from_secs(600);

        let ws_dir = store.workspaces_dir();
        let stale_ws = ws_dir.join("step-old");
        let fresh_ws = ws_dir.join("step-fresh");
        let real_target = dir.path().join("real-ws");
        std::fs::create_dir_all(&stale_ws).unwrap();
        std::fs::create_dir_all(&fresh_ws).unwrap();
        std::fs::create_dir_all(&real_target).unwrap();
        let ws_link = ws_dir.join("step-link");
        std::os::unix::fs::symlink(&real_target, &ws_link).unwrap();
        std::fs::File::open(&stale_ws)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let shard = store.objects_dir.join("ab");
        std::fs::create_dir_all(&shard).unwrap();
        let stale_tmp = shard.join("deadbeef.tmp.1");
        let live_blob = shard.join("deadbeef");
        let fresh_tmp = shard.join("feedface.tmp.2");
        let victim = dir.path().join("victim.tmp.3");
        std::fs::write(&stale_tmp, b"partial").unwrap();
        std::fs::write(&live_blob, b"complete").unwrap();
        std::fs::write(&fresh_tmp, b"active").unwrap();
        std::fs::write(&victim, b"keep").unwrap();
        let tmp_link = shard.join("evil.tmp.4");
        std::os::unix::fs::symlink(&victim, &tmp_link).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&stale_tmp)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        assert_eq!(store.sweep_stale_artifacts(Duration::from_secs(60)), (1, 1));
        assert!(!stale_ws.exists());
        assert!(fresh_ws.exists());
        assert!(ws_link.symlink_metadata().is_ok());
        assert!(real_target.exists());
        assert!(!stale_tmp.exists());
        assert!(live_blob.exists());
        assert!(fresh_tmp.exists());
        assert!(victim.exists());
        assert!(tmp_link.symlink_metadata().is_ok());
    }

    #[tokio::test]
    async fn issue_204_k8s_claim_labels_reaper_and_drop_cleanup_drain() {
        use axum::extract::{Path as AxumPath, State};
        use axum::http::StatusCode;
        use axum::routing::{delete, post};
        use axum::{Json, Router};

        #[derive(Clone, Default)]
        struct MockK8s {
            created_bodies: Arc<tokio::sync::Mutex<Vec<Value>>>,
            deleted_names: Arc<tokio::sync::Mutex<Vec<String>>>,
        }
        let st = MockK8s::default();
        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
                post(
                    |State(s): State<MockK8s>, Json(body): Json<Value>| async move {
                        s.created_bodies.lock().await.push(body);
                        (StatusCode::CREATED, Json(json!({})))
                    },
                )
                .get(|| async move {
                    Json(json!({
                        "items": [
                            {
                                "metadata": {
                                    "name": "sumex-claim-expired",
                                    "annotations": {
                                        "sumex.dev/created-at-unix-secs": "100",
                                        "sumex.dev/ttl-secs": "50"
                                    }
                                }
                            },
                            {
                                "metadata": {
                                    "name": "sumex-claim-active",
                                    "annotations": {
                                        "sumex.dev/created-at-unix-secs": "1900",
                                        "sumex.dev/ttl-secs": "500"
                                    }
                                }
                            },
                            {
                                "metadata": {
                                    "name": "INVALID_NAME"
                                }
                            }
                        ]
                    }))
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims/{name}",
                delete(
                    |State(s): State<MockK8s>, AxumPath(name): AxumPath<String>| async move {
                        s.deleted_names.lock().await.push(name);
                        (StatusCode::OK, Json(json!({})))
                    },
                ),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let runner = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{addr}"),
                namespace: "ci".to_string(),
                warm_pool: "warm-pool".to_string(),
                bearer_token: "dummy-k8s-val".to_string(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".to_string(),
                claim_timeout: Duration::from_secs(2),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap()
        .with_owner_id("cp-test-1")
        .unwrap()
        .with_claim_ttl_secs(120);

        let mut guard = SandboxClaimGuard::new(
            runner.client.clone(),
            runner.claim_item_url("sumex-claim-drop"),
            runner.tokens.clone(),
            "sumex-claim-drop".into(),
        )
        .with_cleanup_tasks(runner.cleanup_tasks.clone());
        runner
            .create_claim_guarded("sumex-claim-drop", &mut guard)
            .await
            .unwrap();
        drop(guard);
        assert_eq!(runner.drain_claim_cleanups(Duration::from_secs(2)).await, 1);

        let bodies = st.created_bodies.lock().await;
        assert_eq!(
            bodies[0]["metadata"]["labels"]["app.kubernetes.io/managed-by"],
            "sumex-server"
        );
        assert_eq!(
            bodies[0]["metadata"]["labels"]["sumex.dev/control-plane"],
            "cp-test-1"
        );
        assert_eq!(
            bodies[0]["metadata"]["labels"]["sumex.dev/warm-pool"],
            "warm-pool"
        );
        assert_eq!(
            bodies[0]["metadata"]["annotations"]["sumex.dev/ttl-secs"],
            "120"
        );
        drop(bodies);

        let reaped = runner.reap_orphaned_claims(2000).await.unwrap();
        assert_eq!(reaped, 1);
        let deleted = st.deleted_names.lock().await.clone();
        assert_eq!(deleted, vec!["sumex-claim-drop", "sumex-claim-expired"]);
    }

    #[tokio::test]
    async fn issue_204_k8s_client_refuses_http_redirects() {
        use axum::Router;
        use axum::http::{StatusCode, header};
        use axum::response::Response;
        use axum::routing::post;

        let hit_target = Arc::new(AtomicBool::new(false));
        let hit_c = hit_target.clone();
        let target_app = Router::new().route(
            "/ssrf",
            post(move || {
                let h = hit_c.clone();
                async move {
                    h.store(true, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
        let t_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t_addr = t_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(t_listener, target_app).await;
        });

        let k8s_app = Router::new().route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
            post(move || async move {
                Response::builder()
                    .status(StatusCode::FOUND)
                    .header(header::LOCATION, format!("http://{t_addr}/ssrf"))
                    .body(axum::body::Body::empty())
                    .unwrap()
            }),
        );
        let k_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k_addr = k_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(k_listener, k8s_app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let runner = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k_addr}"),
                namespace: "ci".into(),
                warm_pool: "warm-pool".into(),
                bearer_token: "dummy-redir-val".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(2),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap();
        let mut guard = SandboxClaimGuard::new(
            runner.client.clone(),
            runner.claim_item_url("sumex-claim-redir"),
            runner.tokens.clone(),
            "sumex-claim-redir".into(),
        );
        guard.disarm();
        let err = runner
            .create_claim_guarded("sumex-claim-redir", &mut guard)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("302"));
        assert!(!hit_target.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn issue_204_boot_nonce_mismatch_rotates_generation_and_prunes_stale_leases() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-restart".into(),
            endpoint: "http://127.0.0.1:55111".into(),
            pool: "warm".into(),
            backend: "local".into(),
            max_slots: 2,
            capacity_vcpus: 4,
            capacity_memory_mb: 4096,
            boot_nonce: "nonce-1".into(),
        });
        assert!(registry.heartbeat(&pb::HeartbeatRequest {
            worker_id: "w-restart".into(),
            active_slots: 0,
            l1_cached_blobs: 42,
        }));
        let stale_lease = registry
            .acquire_worker_resources(
                "warm",
                "org/app",
                StepResourceDemand {
                    vcpus: 2,
                    memory_mb: 2048,
                },
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        let gen1 = stale_lease.generation;
        let topo_before = registry.topology_version();

        // Same worker_id + same endpoint + SAME boot_nonce preserves generation, leases, and L1 count.
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-restart".into(),
            endpoint: "http://127.0.0.1:55111".into(),
            pool: "warm".into(),
            backend: "local".into(),
            max_slots: 2,
            capacity_vcpus: 4,
            capacity_memory_mb: 4096,
            boot_nonce: "nonce-1".into(),
        });
        let snap_same = registry.snapshot();
        assert_eq!(snap_same.workers[0].l1_cached_blobs, 42);
        assert_eq!(snap_same.workers[0].in_flight, 1);
        assert_eq!(registry.topology_version(), topo_before);

        // Same worker_id + same endpoint + DIFFERENT boot_nonce rotates generation, prunes stale leases,
        // resets L1 cache counter, and bumps topology_version.
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-restart".into(),
            endpoint: "http://127.0.0.1:55111".into(),
            pool: "warm".into(),
            backend: "local".into(),
            max_slots: 2,
            capacity_vcpus: 4,
            capacity_memory_mb: 4096,
            boot_nonce: "nonce-2".into(),
        });
        let snap_rotated = registry.snapshot();
        assert_eq!(snap_rotated.workers[0].l1_cached_blobs, 0);
        assert_eq!(snap_rotated.workers[0].in_flight, 0);
        assert!(registry.topology_version() > topo_before);
        assert!(
            !registry.deregister_worker_if_generation("w-restart", gen1),
            "stale generation must not evict new boot_nonce generation"
        );
        drop(stale_lease);
        assert_eq!(registry.snapshot().workers[0].in_flight, 0);
    }

    #[tokio::test]
    async fn issue_204_connect_ephemeral_worker_uses_exponential_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let runner = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: "http://127.0.0.1:1".into(),
                namespace: "default".into(),
                warm_pool: "pool".into(),
                bearer_token: format!("tok_{}", "e".repeat(24)),
                token_file: None,
                ca_cert_pem: None,
                worker_port: addr.port(),
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(3),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap();

        let bind_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(320)).await;
            let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
            let _ = listener.accept().await;
        });
        let t0 = Instant::now();
        let client = runner
            .connect_ephemeral_worker(&addr.ip().to_string(), Duration::from_secs(2))
            .await;
        let elapsed = t0.elapsed();
        assert!(
            client.is_ok(),
            "expected delayed listener connect to succeed"
        );
        assert!(
            elapsed >= Duration::from_millis(250),
            "expected backoff wait past old 200ms limit, elapsed={elapsed:?}"
        );
        bind_task.abort();
    }

    #[tokio::test]
    async fn issue_204_non_idempotent_stage_guards_post_dispatch_unavailable_retry() {
        struct ScriptedWorker {
            hits: Arc<AtomicU64>,
            draining: bool,
            fail_unavailable: bool,
        }

        #[tonic::async_trait]
        impl pb::worker_node_service_server::WorkerNodeService for ScriptedWorker {
            async fn ping(
                &self,
                _req: Request<pb::WorkerPingRequest>,
            ) -> Result<Response<pb::WorkerPingResponse>, Status> {
                Ok(Response::new(pb::WorkerPingResponse {
                    worker_id: "scripted".into(),
                    backend: "mock".into(),
                    kernel_release: "test".into(),
                    ready: !self.draining,
                }))
            }

            async fn execute_remote_step(
                &self,
                _req: Request<pb::ExecuteRemoteStepRequest>,
            ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
                self.hits.fetch_add(1, Ordering::SeqCst);
                if self.draining {
                    return Err(Status::unavailable("worker 'w1' is draining"));
                }
                if self.fail_unavailable {
                    return Err(Status::unavailable("connection reset after dispatch"));
                }
                Ok(Response::new(pb::ExecuteRemoteStepResponse {
                    exit_code: 0,
                    stdout: b"ok".to_vec(),
                    stderr: vec![],
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: "mock".into(),
                    worker_id: "peer".into(),
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    output_files: vec![],
                    output_blobs: vec![],
                }))
            }
        }

        async fn spawn_worker(draining: bool, fail_unavailable: bool) -> (String, Arc<AtomicU64>) {
            let hits = Arc::new(AtomicU64::new(0));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let svc = ScriptedWorker {
                hits: hits.clone(),
                draining,
                fail_unavailable,
            };
            tokio::spawn(async move {
                let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                let _ = tonic::transport::Server::builder()
                    .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::new(svc))
                    .serve_with_incoming(incoming)
                    .await;
            });
            (format!("http://{addr}"), hits)
        }

        fn pick_repo_routing_first(first_id: &str, second_id: &str) -> String {
            let ring = ConsistentHashRing::rebuild(&[first_id.to_string(), second_id.to_string()]);
            for i in 0..10_000 {
                let candidate = format!("org/route-{i}");
                if ring
                    .preference_order(&candidate)
                    .first()
                    .map(String::as_str)
                    == Some(first_id)
                {
                    return candidate;
                }
            }
            panic!("failed to find repo routing first to {first_id}");
        }

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let (ep_fail, hits_fail) = spawn_worker(false, true).await;
        let (ep_peer, hits_peer) = spawn_worker(false, false).await;
        let (ep_ok, hits_ok) = spawn_worker(false, false).await;

        let mut post_step = super::tests::mk_test_step("deploy", vec!["echo", "deploy"]);
        post_step.stage = Stage::PostMerge;

        // 1. Post-dispatch Unavailable on PostMerge must NOT retry on same or peer worker.
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-fail".into(),
            endpoint: ep_fail,
            pool: "non-idem".into(),
            backend: "mock".into(),
            max_slots: 1,
            capacity_vcpus: 2,
            capacity_memory_mb: 1024,
            boot_nonce: "b1".into(),
        });
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-peer".into(),
            endpoint: ep_peer,
            pool: "non-idem".into(),
            backend: "mock".into(),
            max_slots: 1,
            capacity_vcpus: 2,
            capacity_memory_mb: 1024,
            boot_nonce: "p1".into(),
        });
        let runner =
            RemoteWorkerPoolRunner::new(registry.clone(), "non-idem", "http://127.0.0.1:1")
                .with_no_worker_timeout(Duration::from_millis(500));
        let ctx_non_idem = StepDispatchContext {
            repo_id: pick_repo_routing_first("w-fail", "w-peer"),
            ..StepDispatchContext::default()
        };
        let err = runner
            .execute_step_with_context(&ws, &post_step, &ctx_non_idem)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("connection reset"));
        assert_eq!(hits_fail.load(Ordering::SeqCst), 1);
        assert_eq!(hits_peer.load(Ordering::SeqCst), 0);

        // 2. Pre-execution "is draining" on PostMerge MUST still fail over to peer worker.
        let (ep_drain, hits_drain) = spawn_worker(true, false).await;
        let reg2 = Arc::new(WorkerRegistry::new(
            CasStore::open(dir.path().join("cas2")).await.unwrap(),
            30_000,
        ));
        reg2.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-drain".into(),
            endpoint: ep_drain,
            pool: "drain-pool".into(),
            backend: "mock".into(),
            max_slots: 1,
            capacity_vcpus: 2,
            capacity_memory_mb: 1024,
            boot_nonce: "d1".into(),
        });
        reg2.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-ok".into(),
            endpoint: ep_ok,
            pool: "drain-pool".into(),
            backend: "mock".into(),
            max_slots: 1,
            capacity_vcpus: 2,
            capacity_memory_mb: 1024,
            boot_nonce: "o1".into(),
        });
        let runner2 = RemoteWorkerPoolRunner::new(reg2, "drain-pool", "http://127.0.0.1:1")
            .with_no_worker_timeout(Duration::from_millis(500));
        let ctx_drain = StepDispatchContext {
            repo_id: pick_repo_routing_first("w-drain", "w-ok"),
            ..StepDispatchContext::default()
        };
        let out_drain = runner2
            .execute_step_with_context(&ws, &post_step, &ctx_drain)
            .await
            .unwrap();
        assert_eq!(out_drain.exit_code, 0);
        assert_eq!(hits_drain.load(Ordering::SeqCst), 1);
        assert!(hits_ok.load(Ordering::SeqCst) >= 1);

        // 3. PrePr step continues to fail over on post-dispatch Unavailable.
        let (ep_fail2, hits_fail2) = spawn_worker(false, true).await;
        let (ep_ok2, hits_ok2) = spawn_worker(false, false).await;
        let reg3 = Arc::new(WorkerRegistry::new(
            CasStore::open(dir.path().join("cas3")).await.unwrap(),
            30_000,
        ));
        reg3.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-fail2".into(),
            endpoint: ep_fail2,
            pool: "prepr-pool".into(),
            backend: "mock".into(),
            max_slots: 1,
            capacity_vcpus: 2,
            capacity_memory_mb: 1024,
            boot_nonce: "f2".into(),
        });
        reg3.register_worker(&pb::RegisterWorkerRequest {
            worker_id: "w-ok2".into(),
            endpoint: ep_ok2,
            pool: "prepr-pool".into(),
            backend: "mock".into(),
            max_slots: 1,
            capacity_vcpus: 2,
            capacity_memory_mb: 1024,
            boot_nonce: "o2".into(),
        });
        let runner3 = RemoteWorkerPoolRunner::new(reg3, "prepr-pool", "http://127.0.0.1:1")
            .with_no_worker_timeout(Duration::from_millis(500));
        let pre_step = super::tests::mk_test_step("check", vec!["echo", "ok"]);
        let ctx_prepr = StepDispatchContext {
            repo_id: pick_repo_routing_first("w-fail2", "w-ok2"),
            ..StepDispatchContext::default()
        };
        let out = runner3
            .execute_step_with_context(&ws, &pre_step, &ctx_prepr)
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert!(hits_fail2.load(Ordering::SeqCst) >= 1);
        assert_eq!(hits_ok2.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn issue_204_oversized_head_waiter_reserves_one_worker_and_allows_backfill() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        super::tests::register_test_worker(&registry, "worker-a", "bf", 2, 4);
        super::tests::register_test_worker(&registry, "worker-b", "bf", 2, 4);

        // Occupy both workers with 1-vCPU leases so an oversized (8-vCPU) head waiter must queue.
        let holder_1 = registry
            .acquire_worker_resources_queued(
                "bf",
                "org/repo-1",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 512,
                },
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        let holder_2 = registry
            .acquire_worker_resources_queued(
                "bf",
                "org/repo-2",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 512,
                },
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_ne!(holder_1.worker_id, holder_2.worker_id);

        // Enqueue oversized head waiter (8 vCPUs > 4 on every worker).
        let reg_head = registry.clone();
        let head_task = tokio::spawn(async move {
            reg_head
                .acquire_worker_resources_queued(
                    "bf",
                    "org/big",
                    StepResourceDemand {
                        vcpus: 8,
                        memory_mb: 8192,
                    },
                    Duration::from_secs(5),
                )
                .await
                .unwrap()
        });
        super::tests::wait_for_queued_steps(&registry, 1).await;

        // Smaller waiter behind oversized head waiter must backfill onto the non-reserved worker.
        let backfill_lease = tokio::time::timeout(
            Duration::from_secs(1),
            registry.acquire_worker_resources_queued(
                "bf",
                "org/small",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 512,
                },
                Duration::from_secs(5),
            ),
        )
        .await
        .expect("smaller waiter must backfill on non-reserved worker")
        .unwrap();
        // Least-loaded tie breaks by worker_id ("worker-a"), so backfill lands on "worker-b".
        assert_eq!(backfill_lease.worker_id, "worker-b");

        // Free the reserved worker ("worker-a"): oversized head waiter proceeds immediately without starvation.
        if holder_1.worker_id == "worker-a" {
            drop(holder_1);
        } else {
            drop(holder_2);
        }
        let head_lease = tokio::time::timeout(Duration::from_secs(1), head_task)
            .await
            .expect("oversized head waiter must acquire reserved worker once idle")
            .unwrap();
        assert_eq!(head_lease.worker_id, "worker-a");
    }
}
