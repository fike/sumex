// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};
use sumex_runner::{
    CargoTargetSeedConfig, CargoTargetSeedMode, CargoTargetSeedPublishConfig, FirecrackerConfig,
    FirecrackerRunner, KernelIsolationMode, LocalIsolatedRunner, OverlayIsolatedRunner,
    SandboxRunner, SccacheConfig, SccacheRemoteConfig, ToolchainCacheLayout,
    detect_local_rustc_toolchain_fingerprint, is_valid_sccache_bearer_token,
    is_valid_sccache_max_size, resolve_sccache_binary, validate_sccache_key_prefix,
    validate_sccache_remote_endpoint,
};
use sumex_server::cli_common::{
    KernelIsolationArg, WorkerRunnerBackend, detect_secret_flags_in_argv,
    kernel_sandbox_startup_capabilities, resolve_kernel_sandbox_config, shutdown_signal,
    validate_auth_token_arg,
};
use sumex_server::cluster::{L1CasStore, WorkerNodeServiceImpl};
use sumex_server::config::{WORKER_FORBIDDEN_SECRET_KEYS, WorkerConfigFile, load_config_file};
use sumex_server::engine::pb;
use sumex_server::tls::GrpcTlsOptions;
use tonic::transport::{ClientTlsConfig, Server};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use ulid::Ulid;

const MAX_GRPC_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
const BYTES_PER_GIB: u64 = 1_073_741_824;

#[derive(Parser, Debug)]
#[command(
    name = "sumex-worker",
    version,
    about = "Sumex Distributed Remote Worker Node (Pool A / Pool B Kata / Firecracker)"
)]
struct Args {
    /// Path to versioned declarative TOML configuration file (`version = 1`; CLI/env override)
    #[arg(long, env = "SUMEX_CONFIG")]
    config: Option<PathBuf>,

    /// Unique worker ID (defaults to HOSTNAME or generated ULID)
    #[arg(long, env = "SUMEX_WORKER_ID")]
    worker_id: Option<String>,

    /// Address to bind WorkerNodeService gRPC server
    #[arg(
        long,
        env = "SUMEX_WORKER_LISTEN_ADDR",
        default_value = "127.0.0.1:50052"
    )]
    listen_addr: SocketAddr,

    /// Advertised gRPC URL reachable by Control Plane (e.g. http://10.0.0.10:50052)
    #[arg(long, env = "SUMEX_WORKER_ADVERTISE_ENDPOINT")]
    advertise_endpoint: Option<String>,

    /// Control Plane gRPC URL for self-registration (omit for passive Pool B Kata mode)
    #[arg(long, env = "SUMEX_CONTROL_PLANE_URL")]
    control_plane_url: Option<String>,

    /// Comma-separated allowlist of Control Plane gRPC URLs permitted for FetchBlobs (passive Pool B workers)
    #[arg(
        long = "allowed-control-plane-url",
        env = "SUMEX_ALLOWED_CONTROL_PLANE_URLS",
        value_delimiter = ','
    )]
    allowed_control_plane_urls: Vec<String>,

    /// Execution pool name advertised to the Control Plane
    #[arg(long, env = "SUMEX_WORKER_POOL", default_value = "warm")]
    pool: String,

    /// Maximum concurrent step execution slots
    #[arg(long, env = "SUMEX_WORKER_MAX_SLOTS", default_value_t = 4)]
    max_slots: usize,

    /// Advertised vCPU capacity for weighted step scheduling (defaults to cgroup/OS parallelism)
    #[arg(long, env = "SUMEX_WORKER_CAPACITY_VCPUS")]
    capacity_vcpus: Option<u32>,

    /// Advertised memory capacity in MiB for weighted step scheduling (defaults to cgroup/host RAM)
    #[arg(long, env = "SUMEX_WORKER_CAPACITY_MEMORY_MB")]
    capacity_memory_mb: Option<u32>,

    /// Optional CARGO_BUILD_JOBS cap enforced for all Cargo invocations on this worker (must be >= 1)
    #[arg(long, env = "SUMEX_WORKER_CARGO_BUILD_JOBS")]
    cargo_build_jobs: Option<u32>,

    /// Local directory for worker L1 CAS blob cache
    #[arg(long, env = "SUMEX_WORKER_DATA_DIR", default_value = ".sumex-worker")]
    data_dir: PathBuf,

    /// Persistent toolchain cache root directory (defaults to <data_dir>/toolchains)
    #[arg(long, env = "SUMEX_WORKER_TOOLCHAINS_DIR")]
    toolchains_dir: Option<PathBuf>,

    /// Disable automatic ToolchainCacheLayout env injection (Go, Maven, npm, Bun, uv, pip, Playwright)
    #[arg(long, env = "SUMEX_WORKER_NO_TOOLCHAIN_CACHE", default_value_t = false)]
    no_toolchain_cache: bool,

    /// Opt-in: share CARGO_TARGET_DIR across steps executed by this worker
    #[arg(long, env = "SUMEX_WORKER_SHARE_CARGO_TARGET", default_value_t = false)]
    share_cargo_target: bool,

    /// Optional read-only base CARGO_TARGET_DIR seed root directory (scoped by repo and rustc fingerprint)
    #[arg(long, env = "SUMEX_WORKER_CARGO_TARGET_SEED_DIR")]
    cargo_target_seed_dir: Option<PathBuf>,

    /// Strategy for staging read-only CARGO_TARGET_DIR seeds: auto, overlay, or copy
    #[arg(
        long,
        env = "SUMEX_WORKER_CARGO_TARGET_SEED_MODE",
        default_value = "auto"
    )]
    cargo_target_seed_mode: String,

    /// Maximum read-only CARGO_TARGET_DIR seed size in MiB permitted for copy fallback
    #[arg(
        long,
        env = "SUMEX_WORKER_CARGO_TARGET_SEED_MAX_COPY_MB",
        default_value_t = 2048
    )]
    cargo_target_seed_max_copy_mb: u64,

    /// Optional sccache disk cache directory for worker-managed rustc compilation caching
    #[arg(long, env = "SUMEX_WORKER_SCCACHE_DIR")]
    sccache_dir: Option<PathBuf>,

    /// Path or binary name for sccache executable
    #[arg(long, env = "SUMEX_WORKER_SCCACHE_BIN", default_value = "sccache")]
    sccache_bin: PathBuf,

    /// Maximum sccache disk cache size (e.g. 10G, 512MiB)
    #[arg(long, env = "SUMEX_WORKER_SCCACHE_MAX_SIZE", default_value = "10G")]
    sccache_max_size: String,

    /// Force sccache to run strictly in read-only mode (required for Pool B / untrusted workers)
    #[arg(long, env = "SUMEX_WORKER_SCCACHE_READ_ONLY", default_value_t = false)]
    sccache_read_only: bool,

    /// Optional remote WebDAV sccache endpoint URL (e.g. http://sumex-control-plane:8080/cache/sccache)
    #[arg(long, env = "SUMEX_WORKER_SCCACHE_REMOTE_URL")]
    sccache_remote_url: Option<String>,

    /// Optional relative key prefix namespace for remote WebDAV sccache storage
    #[arg(long, env = "SUMEX_WORKER_SCCACHE_REMOTE_KEY_PREFIX")]
    sccache_remote_key_prefix: Option<String>,

    /// Dedicated scoped Bearer token for remote WebDAV sccache (decoupled from worker/auth tokens)
    #[arg(long, env = "SUMEX_WORKER_SCCACHE_REMOTE_TOKEN")]
    sccache_remote_token: Option<String>,

    /// Keep trust-scoped persistent sccache daemons (isolated RO/RW sockets) warm across steps
    #[arg(
        long,
        env = "SUMEX_WORKER_SCCACHE_PERSISTENT_DAEMON",
        default_value_t = false
    )]
    sccache_persistent_daemon: bool,

    /// Optional writable seed root directory for automatic post-merge CARGO_TARGET_DIR hydration
    #[arg(long, env = "SUMEX_WORKER_CARGO_TARGET_SEED_PUBLISH_DIR")]
    cargo_target_seed_publish_dir: Option<PathBuf>,

    /// Minimum interval in seconds between automatic seed publications per repo and toolchain
    #[arg(
        long,
        env = "SUMEX_WORKER_CARGO_TARGET_SEED_PUBLISH_MIN_INTERVAL_SECS",
        default_value_t = 300
    )]
    cargo_target_seed_publish_min_interval_secs: u64,

    /// Maximum worker L1 CAS disk cache size in GiB before LRU eviction (0 = unlimited)
    #[arg(long, env = "SUMEX_L1_CAS_MAX_GB", default_value_t = 10)]
    l1_cas_max_gb: u64,

    /// Maximum shared CARGO_TARGET_DIR size in GiB before idle slots are pruned (0 = unlimited)
    #[arg(long, env = "SUMEX_WORKER_MAX_CARGO_TARGET_GB", default_value_t = 0)]
    max_cargo_target_gb: u64,

    /// Interval in seconds between shared CARGO_TARGET_DIR disk GC sweeps
    #[arg(
        long,
        env = "SUMEX_WORKER_CARGO_TARGET_GC_INTERVAL_SECS",
        default_value_t = 300
    )]
    cargo_target_gc_interval_secs: u64,

    /// Maximum idle age in seconds for cached CARGO_TARGET_DIR slots before pruning (0 = disabled)
    #[arg(
        long,
        env = "SUMEX_WORKER_CARGO_TARGET_IDLE_MAX_AGE_SECS",
        default_value_t = 21_600
    )]
    cargo_target_idle_max_age_secs: u64,

    /// Heartbeat interval in seconds
    #[arg(long, env = "SUMEX_WORKER_HEARTBEAT_SECS", default_value_t = 5)]
    heartbeat_secs: u64,

    /// Maximum seconds to wait for in-flight steps to finish after SIGTERM drain starts
    #[arg(long, env = "SUMEX_WORKER_DRAIN_TIMEOUT_SECS", default_value_t = 30)]
    drain_timeout_secs: u64,

    #[arg(long, env = "SUMEX_RUNNER", value_enum, default_value_t = WorkerRunnerBackend::Local)]
    runner: WorkerRunnerBackend,

    /// Linux kernel isolation mode for `local`/`overlay` worker runners (defaults to `best-effort` on `overlay`, `off` on `local`)
    #[arg(long, env = "SUMEX_KERNEL_ISOLATION", value_enum)]
    kernel_isolation: Option<KernelIsolationArg>,

    /// Isolate step network namespace (`CLONE_NEWNET` with loopback only) when namespaces are active
    #[arg(long, env = "SUMEX_SANDBOX_ISOLATE_NETWORK", default_value_t = false)]
    sandbox_isolate_network: bool,

    /// Optional delegated cgroup v2 parent directory override for per-step CPU/memory limits
    #[arg(long, env = "SUMEX_SANDBOX_CGROUP_PARENT")]
    sandbox_cgroup_parent: Option<PathBuf>,

    #[arg(
        long,
        env = "SUMEX_FC_BIN",
        default_value = "/usr/local/bin/firecracker"
    )]
    fc_bin: PathBuf,

    #[arg(
        long,
        env = "SUMEX_FC_KERNEL",
        default_value = "/var/lib/sumex/fc/vmlinux"
    )]
    fc_kernel: PathBuf,

    #[arg(
        long,
        env = "SUMEX_FC_ROOTFS",
        default_value = "/var/lib/sumex/fc/rootfs.ext4"
    )]
    fc_rootfs: PathBuf,

    #[arg(
        long,
        env = "SUMEX_FC_SNAPSHOT_DIR",
        default_value = "/var/lib/sumex/fc-snaps"
    )]
    fc_snapshot_dir: PathBuf,

    #[arg(long, env = "SUMEX_FC_SLOTS", default_value_t = 4)]
    fc_slots: usize,

    /// Unprivileged UID/GID used inside Firecracker guest microVMs (`0` disables privilege drop)
    #[arg(
        long,
        env = "SUMEX_FC_GUEST_UID",
        default_value_t = sumex_runner::firecracker::DEFAULT_GUEST_UNPRIVILEGED_UID
    )]
    fc_guest_uid: u32,

    /// Optional Bearer token authenticating Control Plane <-> Worker gRPC RPCs
    #[arg(long, env = "SUMEX_AUTH_TOKEN")]
    auth_token: Option<String>,

    /// Dedicated Bearer token authenticating Control Plane <-> Worker gRPC RPCs (takes precedence over --auth-token)
    #[arg(long, env = "SUMEX_WORKER_AUTH_TOKEN")]
    worker_auth_token: Option<String>,

    /// Explicitly allow unauthenticated non-loopback binds (development only; insecure)
    #[arg(long, env = "SUMEX_ALLOW_UNAUTHENTICATED", default_value_t = false)]
    allow_unauthenticated: bool,

    /// Optional PEM certificate enabling TLS (or mTLS with `--grpc-ca-cert`) on WorkerNodeService and peer clients
    #[arg(long, env = "SUMEX_GRPC_TLS_CERT")]
    grpc_tls_cert: Option<PathBuf>,

    /// Optional PEM private key matching `--grpc-tls-cert`
    #[arg(long, env = "SUMEX_GRPC_TLS_KEY")]
    grpc_tls_key: Option<PathBuf>,

    /// Optional PEM CA certificate verifying Control Plane peer identity and mTLS clients
    #[arg(long, env = "SUMEX_GRPC_CA_CERT")]
    grpc_ca_cert: Option<PathBuf>,

    /// Optional TLS server SAN domain override when connecting to the Control Plane
    #[arg(long, env = "SUMEX_GRPC_TLS_DOMAIN")]
    grpc_tls_domain: Option<String>,
}

fn resolve_worker_id(explicit: Option<String>) -> String {
    if let Some(id) = explicit
        && !id.trim().is_empty()
    {
        return id;
    }
    if let Ok(host) = std::env::var("HOSTNAME")
        && !host.trim().is_empty()
    {
        return host;
    }
    format!("worker-{}", Ulid::generate().to_string().to_lowercase())
}

fn resolve_advertise_endpoint_with_pod_ip_and_tls(
    explicit: Option<String>,
    pod_ip: Option<String>,
    listen_addr: SocketAddr,
    tls_enabled: bool,
) -> String {
    if let Some(ep) = explicit
        && !ep.trim().is_empty()
    {
        return ep;
    }
    if let Some(pod_ip) = pod_ip
        && !pod_ip.trim().is_empty()
    {
        return sumex_server::cluster::format_grpc_endpoint(
            &pod_ip,
            listen_addr.port(),
            tls_enabled,
        );
    }
    sumex_server::cluster::socket_addr_to_grpc_endpoint(listen_addr, tls_enabled)
}

#[cfg(test)]
fn resolve_advertise_endpoint_with_pod_ip(
    explicit: Option<String>,
    pod_ip: Option<String>,
    listen_addr: SocketAddr,
) -> String {
    resolve_advertise_endpoint_with_pod_ip_and_tls(explicit, pod_ip, listen_addr, false)
}

fn resolve_advertise_endpoint(
    explicit: Option<String>,
    listen_addr: SocketAddr,
    tls_enabled: bool,
) -> String {
    resolve_advertise_endpoint_with_pod_ip_and_tls(
        explicit,
        std::env::var("POD_IP").ok(),
        listen_addr,
        tls_enabled,
    )
}

fn worker_grpc_tls_options(args: &Args) -> GrpcTlsOptions {
    GrpcTlsOptions {
        cert_path: args.grpc_tls_cert.clone(),
        key_path: args.grpc_tls_key.clone(),
        ca_cert_path: args.grpc_ca_cert.clone(),
        domain_name: args.grpc_tls_domain.clone(),
    }
}

async fn connect_registry_client_with_options(
    url: &str,
    rpc_timeout: Duration,
    client_tls: Option<&ClientTlsConfig>,
) -> Result<
    pb::worker_registry_service_client::WorkerRegistryServiceClient<tonic::transport::Channel>,
> {
    let channel =
        sumex_server::cluster::configure_grpc_endpoint_with_tls(url, rpc_timeout, client_tls)?
            .connect()
            .await?;
    Ok(
        pb::worker_registry_service_client::WorkerRegistryServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
    )
}

#[cfg(test)]
async fn connect_registry_client_with_timeout(
    url: &str,
    rpc_timeout: Duration,
) -> Result<
    pb::worker_registry_service_client::WorkerRegistryServiceClient<tonic::transport::Channel>,
> {
    let channel = sumex_server::cluster::configure_grpc_endpoint(url, rpc_timeout)?
        .connect()
        .await?;
    Ok(
        pb::worker_registry_service_client::WorkerRegistryServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
    )
}

async fn connect_registry_client(
    url: &str,
    client_tls: Option<&ClientTlsConfig>,
) -> Result<
    pb::worker_registry_service_client::WorkerRegistryServiceClient<tonic::transport::Channel>,
> {
    connect_registry_client_with_options(url, Duration::from_secs(15), client_tls).await
}

async fn register_with_retry(
    cp_url: &str,
    req: &pb::RegisterWorkerRequest,
    node: &WorkerNodeServiceImpl,
    auth_token: Option<&str>,
    client_tls: Option<&ClientTlsConfig>,
    shutdown_rx: &mut Option<tokio::sync::watch::Receiver<bool>>,
) -> Option<
    pb::worker_registry_service_client::WorkerRegistryServiceClient<tonic::transport::Channel>,
> {
    let mut attempt: u64 = 0;
    loop {
        if node.is_draining() || shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return None;
        }
        attempt = attempt.saturating_add(1);
        match connect_registry_client(cp_url, client_tls).await {
            Ok(mut client) => {
                match sumex_server::cluster::with_bearer_auth(req.clone(), auth_token) {
                    Ok(auth_req) => match client.register_worker(auth_req).await {
                        Ok(_) => return Some(client),
                        Err(e) => warn!(attempt, error = %e, "register_worker RPC failed"),
                    },
                    Err(e) => {
                        warn!(attempt, error = %e, "register_worker auth metadata invalid");
                        return None;
                    }
                }
            }
            Err(e) => {
                if attempt <= 3 || attempt.is_multiple_of(10) {
                    warn!(attempt, error = %e, control_plane = %cp_url, "connect control plane failed");
                }
            }
        }
        if node.is_draining() {
            return None;
        }
        let sleep_dur = sumex_server::http_util::jittered_backoff(
            Duration::from_millis((attempt * 150).min(1500)),
            Duration::from_millis(1500),
        );
        tokio::select! {
            () = tokio::time::sleep(sleep_dur) => {}
            () = sumex_server::engine::wait_for_shutdown(shutdown_rx) => return None,
        }
    }
}

fn build_worker_extra_env_with(
    data_dir: &Path,
    toolchains_dir: Option<&Path>,
    disable_cache: bool,
    share_cargo_target: bool,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<BTreeMap<String, String>> {
    if disable_cache {
        return Ok(BTreeMap::new());
    }
    let root = toolchains_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| data_dir.join("toolchains"));
    let root = if root.is_absolute() {
        root
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&root))
            .unwrap_or(root)
    };
    let layout = ToolchainCacheLayout::initialize(&root)
        .with_context(|| format!("initialize toolchain cache at {}", root.display()))?;
    // Never let an inherited host CARGO_TARGET_DIR bypass the worker's cache root;
    // EnvLocalRunner / EnvOverlayRunner further isolate CARGO_TARGET_DIR per repo and slot.
    Ok(layout.env_overrides_with(share_cargo_target, |key| {
        if key == "CARGO_TARGET_DIR" {
            None
        } else {
            lookup(key)
        }
    }))
}

fn build_worker_extra_env(
    data_dir: &Path,
    toolchains_dir: Option<&Path>,
    disable_cache: bool,
    share_cargo_target: bool,
) -> Result<BTreeMap<String, String>> {
    build_worker_extra_env_with(
        data_dir,
        toolchains_dir,
        disable_cache,
        share_cargo_target,
        |key| std::env::var(key).ok(),
    )
}

fn apply_cargo_build_jobs_override(
    extra_env: &mut BTreeMap<String, String>,
    cargo_build_jobs: Option<u32>,
) -> Result<()> {
    match cargo_build_jobs {
        None => Ok(()),
        Some(0) => anyhow::bail!("--cargo-build-jobs must be >= 1"),
        Some(jobs) => {
            extra_env.insert("CARGO_BUILD_JOBS".to_string(), jobs.to_string());
            Ok(())
        }
    }
}

fn resolve_capacity_vcpus(
    explicit: Option<u32>,
    detected_parallelism: Option<usize>,
    max_slots: usize,
) -> u32 {
    explicit
        .filter(|&v| v > 0)
        .or_else(|| {
            detected_parallelism
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&v| v > 0)
        })
        .unwrap_or_else(|| u32::try_from(max_slots.max(1)).unwrap_or(1))
}

fn parse_memory_capacity_mb(
    explicit: Option<u32>,
    cgroup_max_raw: Option<&str>,
    meminfo_raw: Option<&str>,
    max_slots: usize,
) -> u32 {
    if let Some(mb) = explicit.filter(|&v| v > 0) {
        return mb;
    }
    if let Some(raw) = cgroup_max_raw.map(str::trim)
        && raw != "max"
        && let Ok(bytes) = raw.parse::<u64>()
        && bytes > 0
        && bytes < (1u64 << 50)
    {
        return u32::try_from((bytes / (1024 * 1024)).max(256)).unwrap_or(u32::MAX);
    }
    if let Some(meminfo) = meminfo_raw {
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:")
                && let Some(tok) = rest.split_whitespace().next()
                && let Ok(kb) = tok.parse::<u64>()
                && kb > 0
            {
                return u32::try_from((kb / 1024).max(256)).unwrap_or(u32::MAX);
            }
        }
    }
    u32::try_from(max_slots.max(1))
        .unwrap_or(1)
        .saturating_mul(2048)
}

fn detect_worker_capacities(
    explicit_vcpus: Option<u32>,
    explicit_mem_mb: Option<u32>,
    max_slots: usize,
) -> (u32, u32) {
    let par = std::thread::available_parallelism().ok().map(|n| n.get());
    let cgroup_max = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
        .or_else(|_| std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes"))
        .ok();
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok();
    (
        resolve_capacity_vcpus(explicit_vcpus, par, max_slots),
        parse_memory_capacity_mb(
            explicit_mem_mb,
            cgroup_max.as_deref(),
            meminfo.as_deref(),
            max_slots,
        ),
    )
}

fn parse_psi_some_avg10(raw: &str) -> Option<f64> {
    for line in raw.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("some") {
            continue;
        }
        for tok in fields {
            if let Some(val) = tok.strip_prefix("avg10=")
                && let Ok(parsed) = val.parse::<f64>()
                && parsed.is_finite()
                && parsed >= 0.0
            {
                return Some(parsed);
            }
        }
    }
    None
}

fn parse_loadavg_1m(raw: &str) -> Option<f64> {
    let tok = raw.split_whitespace().next()?;
    let val = tok.parse::<f64>().ok()?;
    (val.is_finite() && val >= 0.0).then_some(val)
}

fn parse_linux_cpu_list_count(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut total: u32 = 0;
    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return None;
        }
        if let Some((start_s, end_s)) = token.split_once('-') {
            let start = start_s.trim().parse::<u32>().ok()?;
            let end = end_s.trim().parse::<u32>().ok()?;
            if end < start {
                return None;
            }
            let span = end.checked_sub(start)?.checked_add(1)?;
            total = total.checked_add(span)?;
        } else {
            let _cpu = token.parse::<u32>().ok()?;
            total = total.checked_add(1)?;
        }
    }
    Some(total)
}

fn parse_proc_cpuinfo_count(raw: &str) -> Option<u32> {
    let mut count: u32 = 0;
    for line in raw.lines() {
        let Some((key, _)) = line.split_once(':') else {
            continue;
        };
        if key.trim() == "processor" {
            count = count.checked_add(1)?;
        }
    }
    (count > 0).then_some(count)
}

fn resolve_host_vcpus(
    online_cpu_list: Option<&str>,
    proc_cpuinfo: Option<&str>,
    fallback_parallelism: Option<usize>,
) -> u32 {
    online_cpu_list
        .and_then(parse_linux_cpu_list_count)
        .or_else(|| proc_cpuinfo.and_then(parse_proc_cpuinfo_count))
        .or_else(|| fallback_parallelism.and_then(|n| u32::try_from(n).ok()))
        .unwrap_or(0)
}

fn detect_host_vcpus() -> u32 {
    let online = std::fs::read_to_string("/sys/devices/system/cpu/online").ok();
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").ok();
    let par = std::thread::available_parallelism().ok().map(|n| n.get());
    resolve_host_vcpus(online.as_deref(), cpuinfo.as_deref(), par)
}

fn parse_meminfo_kb(meminfo: &str, key: &str) -> Option<u64> {
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix(key)
            && let Some(tok) = rest.split_whitespace().next()
            && let Ok(kb) = tok.parse::<u64>()
        {
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

fn parse_cgroup_inactive_file_bytes(memory_stat: &str) -> u64 {
    let mut v1_total_inactive_file = None;
    for line in memory_stat.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(raw_val) = parts.next() else {
            continue;
        };
        let Ok(val) = raw_val.parse::<u64>() else {
            continue;
        };
        if key == "inactive_file" {
            return val;
        }
        if key == "total_inactive_file" {
            v1_total_inactive_file = Some(val);
        }
    }
    v1_total_inactive_file.unwrap_or(0)
}

fn compute_memory_headroom_bytes(
    cgroup_max: Option<&str>,
    cgroup_current: Option<&str>,
    cgroup_stat: Option<&str>,
    meminfo: Option<&str>,
) -> (u64, u64) {
    if let Some(raw_max) = cgroup_max.map(str::trim)
        && raw_max != "max"
        && let Ok(max_bytes) = raw_max.parse::<u64>()
        && max_bytes > 0
        && max_bytes < (1u64 << 50)
        && let Some(raw_cur) = cgroup_current.map(str::trim)
        && let Ok(cur_bytes) = raw_cur.parse::<u64>()
    {
        let reclaimable = cgroup_stat
            .map(parse_cgroup_inactive_file_bytes)
            .unwrap_or(0);
        let working_set = cur_bytes.saturating_sub(reclaimable);
        return (max_bytes.saturating_sub(working_set), max_bytes);
    }
    if let Some(info) = meminfo {
        let total = parse_meminfo_kb(info, "MemTotal:").unwrap_or(0);
        let avail = parse_meminfo_kb(info, "MemAvailable:").unwrap_or(0);
        return (avail.min(total), total);
    }
    (0, 0)
}

fn select_worst_disk_space(
    spaces: impl IntoIterator<Item = sumex_runner::FilesystemSpace>,
) -> Option<sumex_runner::FilesystemSpace> {
    let mut worst: Option<(f64, sumex_runner::FilesystemSpace)> = None;
    for space in spaces {
        let used_ratio = if space.total_bytes != 0 {
            space.total_bytes.saturating_sub(space.available_bytes) as f64
                / space.total_bytes as f64
        } else {
            0.0
        };
        let replace = match worst {
            None => true,
            Some((cur_ratio, _)) => used_ratio > cur_ratio,
        };
        if replace {
            worst = Some((used_ratio, space));
        }
    }
    worst.map(|(_, s)| s)
}

fn worst_case_disk_space(paths: &[PathBuf]) -> Option<sumex_runner::FilesystemSpace> {
    select_worst_disk_space(
        paths
            .iter()
            .filter_map(|p| sumex_runner::filesystem_space_bytes(p)),
    )
}

fn sample_worker_pressure_paths(
    disk_probe_paths: &[PathBuf],
    cargo_target_bytes: u64,
) -> pb::WorkerPressureTelemetry {
    let psi_cpu = std::fs::read_to_string("/proc/pressure/cpu")
        .ok()
        .and_then(|s| parse_psi_some_avg10(&s))
        .unwrap_or(0.0);
    let psi_io = std::fs::read_to_string("/proc/pressure/io")
        .ok()
        .and_then(|s| parse_psi_some_avg10(&s))
        .unwrap_or(0.0);
    let psi_mem = std::fs::read_to_string("/proc/pressure/memory")
        .ok()
        .and_then(|s| parse_psi_some_avg10(&s))
        .unwrap_or(0.0);
    let load_avg_1m = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| parse_loadavg_1m(&s))
        .unwrap_or(0.0);
    let cgroup_max = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
        .or_else(|_| std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes"))
        .ok();
    let cgroup_current = std::fs::read_to_string("/sys/fs/cgroup/memory.current")
        .or_else(|_| std::fs::read_to_string("/sys/fs/cgroup/memory/memory.usage_in_bytes"))
        .ok();
    let cgroup_stat = std::fs::read_to_string("/sys/fs/cgroup/memory.stat")
        .or_else(|_| std::fs::read_to_string("/sys/fs/cgroup/memory/memory.stat"))
        .ok();
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok();
    let (mem_available_bytes, mem_total_bytes) = compute_memory_headroom_bytes(
        cgroup_max.as_deref(),
        cgroup_current.as_deref(),
        cgroup_stat.as_deref(),
        meminfo.as_deref(),
    );
    let fs_space = worst_case_disk_space(disk_probe_paths);
    pb::WorkerPressureTelemetry {
        psi_cpu_some_avg10: psi_cpu,
        psi_io_some_avg10: psi_io,
        psi_memory_some_avg10: psi_mem,
        load_avg_1m,
        mem_available_bytes,
        mem_total_bytes,
        disk_available_bytes: fs_space.map_or(0, |s| s.available_bytes),
        disk_total_bytes: fs_space.map_or(0, |s| s.total_bytes),
        cargo_target_bytes,
        host_vcpus: detect_host_vcpus(),
    }
}

#[cfg(test)]
fn sample_worker_pressure(
    disk_probe_path: &Path,
    cargo_target_bytes: u64,
) -> pb::WorkerPressureTelemetry {
    sample_worker_pressure_paths(&[disk_probe_path.to_path_buf()], cargo_target_bytes)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CargoTargetGcReport {
    bytes_before: u64,
    bytes_after: u64,
    bytes_reclaimed: u64,
    entries_removed: u64,
    active_skipped: u64,
}

enum SlotLockStatus {
    Unlocked(Option<std::fs::File>),
    Active,
}

fn is_scoped_cargo_dir(name: &str) -> bool {
    name.starts_with("repo-") || name.starts_with("ws-") || name == "default"
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

fn classify_try_lock_error(err: std::fs::TryLockError) -> SlotLockStatus {
    match err {
        std::fs::TryLockError::WouldBlock => SlotLockStatus::Active,
        std::fs::TryLockError::Error(e) if e.kind() == std::io::ErrorKind::Unsupported => {
            SlotLockStatus::Unlocked(None)
        }
        std::fs::TryLockError::Error(_) => SlotLockStatus::Active,
    }
}

fn acquire_idle_slot_lock(lock_path: &Path) -> SlotLockStatus {
    let file = match std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
    {
        Ok(f) => f,
        Err(_) => return SlotLockStatus::Active,
    };
    match file.try_lock() {
        Ok(()) => {
            if sumex_runner::file_matches_path_inode(&file, lock_path) {
                SlotLockStatus::Unlocked(Some(file))
            } else {
                let _ = file.unlock();
                SlotLockStatus::Active
            }
        }
        Err(err) => classify_try_lock_error(err),
    }
}

fn dir_size_and_mtime(root: &Path) -> (u64, SystemTime) {
    let mut total = 0u64;
    let mut newest = std::fs::symlink_metadata(root)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            !sumex_runner::is_cargo_seed_overlay_merged_dir(e.path(), e.file_type().is_dir())
        })
        .filter_map(Result::ok)
    {
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_file() {
            total = total.saturating_add(meta.len());
            if let Ok(modified) = meta.modified() {
                newest = newest.max(modified);
            }
        }
    }
    (total, newest)
}

fn slot_dir_sizes_and_mtimes(slot_path: &Path) -> (u64, SystemTime, Option<(u64, SystemTime)>) {
    let cov_path = slot_path.join("llvm-cov-target");
    let has_cov_dir = is_real_dir(&cov_path);
    let mut slot_total = 0u64;
    let mut slot_newest = std::fs::symlink_metadata(slot_path)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut cov_total = 0u64;
    let mut cov_newest = if has_cov_dir {
        std::fs::symlink_metadata(&cov_path)
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH)
    } else {
        SystemTime::UNIX_EPOCH
    };

    for entry in walkdir::WalkDir::new(slot_path)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            !sumex_runner::is_cargo_seed_overlay_merged_dir(e.path(), e.file_type().is_dir())
        })
        .filter_map(Result::ok)
    {
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_file() {
            let len = meta.len();
            slot_total = slot_total.saturating_add(len);
            let modified = meta.modified().ok();
            if let Some(m) = modified {
                slot_newest = slot_newest.max(m);
            }
            if has_cov_dir && entry.path().starts_with(&cov_path) {
                cov_total = cov_total.saturating_add(len);
                if let Some(m) = modified {
                    cov_newest = cov_newest.max(m);
                }
            }
        }
    }
    (
        slot_total,
        slot_newest,
        has_cov_dir.then_some((cov_total, cov_newest)),
    )
}

struct GcCandidate {
    path: PathBuf,
    lock_path: Option<PathBuf>,
    release_slot_dir: Option<PathBuf>,
    size_bytes: u64,
    mtime: SystemTime,
    priority: u8,
}

fn remove_gc_candidate(
    candidate: &GcCandidate,
    release_slot: &dyn Fn(&Path) -> bool,
) -> Option<u64> {
    let lock_guard = if let Some(ref lp) = candidate.lock_path {
        match acquire_idle_slot_lock(lp) {
            SlotLockStatus::Unlocked(g) => g,
            SlotLockStatus::Active => return None,
        }
    } else {
        None
    };
    if !is_real_dir(&candidate.path) {
        if let Some(ref f) = lock_guard {
            let _ = f.unlock();
        }
        return None;
    }
    if let Some(ref slot_dir) = candidate.release_slot_dir
        && !release_slot(slot_dir)
    {
        warn!(
            slot_dir = %slot_dir.display(),
            "skipping cargo target slot GC because active seed overlay failed to unmount"
        );
        if let Some(ref f) = lock_guard {
            let _ = f.unlock();
        }
        return None;
    }
    let removed = sumex_runner::remove_dir_all_writable(&candidate.path).is_ok();
    if let Some(ref f) = lock_guard {
        let _ = f.unlock();
    }
    removed.then_some(candidate.size_bytes)
}

fn sweep_cargo_target_dir(
    cargo_root: &Path,
    max_bytes: u64,
    idle_max_age: Duration,
    now: SystemTime,
    release_slot: &dyn Fn(&Path) -> bool,
) -> CargoTargetGcReport {
    if !is_real_dir(cargo_root) {
        return CargoTargetGcReport::default();
    }
    let Ok(entries) = std::fs::read_dir(cargo_root) else {
        return CargoTargetGcReport::default();
    };

    let mut bytes_before = 0u64;
    let mut active_skipped = 0u64;
    let mut candidates = Vec::new();
    let mut scope_dirs = Vec::new();

    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if !is_real_dir(&path) {
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && meta.file_type().is_file()
            {
                bytes_before = bytes_before.saturating_add(meta.len());
            }
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_scoped_cargo_dir(&name) {
            scope_dirs.push(path.clone());
            let Ok(children) = std::fs::read_dir(&path) else {
                continue;
            };
            for child in children.filter_map(Result::ok) {
                let child_path = child.path();
                if !is_real_dir(&child_path) {
                    if let Ok(meta) = std::fs::symlink_metadata(&child_path)
                        && meta.file_type().is_file()
                    {
                        bytes_before = bytes_before.saturating_add(meta.len());
                    }
                    continue;
                }
                let child_name = child.file_name().to_string_lossy().into_owned();
                let Some(slot_id) = child_name.strip_prefix("slot-") else {
                    bytes_before = bytes_before.saturating_add(dir_size_and_mtime(&child_path).0);
                    continue;
                };
                if slot_id.is_empty() || !slot_id.bytes().all(|b| b.is_ascii_digit()) {
                    bytes_before = bytes_before.saturating_add(dir_size_and_mtime(&child_path).0);
                    continue;
                }
                let lock_path = path.join(format!(".slot-{slot_id}.lock"));
                match acquire_idle_slot_lock(&lock_path) {
                    SlotLockStatus::Active => {
                        let (slot_size, _) = dir_size_and_mtime(&child_path);
                        bytes_before = bytes_before.saturating_add(slot_size);
                        active_skipped = active_skipped.saturating_add(1);
                        continue;
                    }
                    SlotLockStatus::Unlocked(guard) => {
                        if let Some(ref f) = guard {
                            let _ = f.unlock();
                        }
                    }
                }
                let cov_path = child_path.join("llvm-cov-target");
                let (slot_size, slot_mtime, cov_stats) = slot_dir_sizes_and_mtimes(&child_path);
                if let Some((cov_size, mtime)) = cov_stats {
                    candidates.push(GcCandidate {
                        path: cov_path,
                        lock_path: Some(lock_path.clone()),
                        release_slot_dir: None,
                        size_bytes: cov_size,
                        mtime,
                        priority: 0,
                    });
                }
                bytes_before = bytes_before.saturating_add(slot_size);
                candidates.push(GcCandidate {
                    path: child_path.clone(),
                    lock_path: Some(lock_path),
                    release_slot_dir: Some(child_path),
                    size_bytes: slot_size,
                    mtime: slot_mtime,
                    priority: 1,
                });
            }
        } else {
            let (entry_size, mtime) = dir_size_and_mtime(&path);
            bytes_before = bytes_before.saturating_add(entry_size);
            let priority = u8::from(name != "llvm-cov-target");
            candidates.push(GcCandidate {
                path,
                lock_path: None,
                release_slot_dir: None,
                size_bytes: entry_size,
                mtime,
                priority,
            });
        }
    }

    let mut report = CargoTargetGcReport {
        bytes_before,
        active_skipped,
        ..CargoTargetGcReport::default()
    };

    let mut current_bytes = bytes_before;
    let mut removed_paths = std::collections::HashSet::new();
    let mut removed_cov_bytes: std::collections::HashMap<PathBuf, u64> =
        std::collections::HashMap::new();

    let record_removal =
        |c: &GcCandidate,
         reclaimed: u64,
         current_bytes: &mut u64,
         report: &mut CargoTargetGcReport,
         removed_paths: &mut std::collections::HashSet<PathBuf>,
         removed_cov_bytes: &mut std::collections::HashMap<PathBuf, u64>| {
            let effective = if c.release_slot_dir.is_some() {
                reclaimed.saturating_sub(removed_cov_bytes.remove(&c.path).unwrap_or(0))
            } else {
                if c.lock_path.is_some()
                    && let Some(parent) = c.path.parent()
                {
                    removed_cov_bytes.insert(parent.to_path_buf(), reclaimed);
                }
                reclaimed
            };
            *current_bytes = current_bytes.saturating_sub(effective);
            report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(effective);
            report.entries_removed = report.entries_removed.saturating_add(1);
            removed_paths.insert(c.path.clone());
        };

    // Pass 1: age-based pruning of stale idle directories (llvm-cov-target first).
    if !idle_max_age.is_zero()
        && let Some(cutoff) = now.checked_sub(idle_max_age)
    {
        candidates.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.path.cmp(&b.path))
        });
        for c in &candidates {
            if c.mtime < cutoff
                && let Some(reclaimed) = remove_gc_candidate(c, release_slot)
            {
                record_removal(
                    c,
                    reclaimed,
                    &mut current_bytes,
                    &mut report,
                    &mut removed_paths,
                    &mut removed_cov_bytes,
                );
            }
        }
    }

    // Pass 2: LRU quota pruning (llvm-cov-target first, then oldest mtime).
    if max_bytes != 0 {
        candidates.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.mtime.cmp(&b.mtime))
                .then_with(|| a.path.cmp(&b.path))
        });
        for c in &candidates {
            if current_bytes <= max_bytes {
                break;
            }
            if removed_paths.contains(&c.path) {
                continue;
            }
            if let Some(reclaimed) = remove_gc_candidate(c, release_slot) {
                record_removal(
                    c,
                    reclaimed,
                    &mut current_bytes,
                    &mut report,
                    &mut removed_paths,
                    &mut removed_cov_bytes,
                );
            }
        }
    }

    for scope in scope_dirs {
        let has_remaining_slot = std::fs::read_dir(&scope)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .any(|e| {
                let n = e.file_name();
                let s = n.to_string_lossy();
                s.starts_with("slot-")
            });
        if !has_remaining_slot {
            // Only unlink idle `.slot-N.lock` files while holding their flock so concurrent
            // slot acquisition never races against inode replacement.
            let mut all_locks_idle = true;
            if let Ok(read) = std::fs::read_dir(&scope) {
                for entry in read.filter_map(Result::ok) {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let Some(slot_id) = sumex_runner::parse_cargo_slot_lock_id(&name) else {
                        continue;
                    };
                    let lock_path = entry.path();
                    match acquire_idle_slot_lock(&lock_path) {
                        SlotLockStatus::Active => {
                            all_locks_idle = false;
                        }
                        SlotLockStatus::Unlocked(guard) => {
                            if !scope.join(format!("slot-{slot_id}")).exists() {
                                let _ = std::fs::remove_file(&lock_path);
                            } else {
                                all_locks_idle = false;
                            }
                            if let Some(ref f) = guard {
                                let _ = f.unlock();
                            }
                        }
                    }
                }
            }
            if all_locks_idle {
                let _ = std::fs::remove_dir(&scope);
            }
        }
    }

    let bytes_after = current_bytes;
    report.bytes_after = bytes_after;
    report
}

fn validate_worker_listener_auth(
    listen_addr: SocketAddr,
    auth_token: Option<&str>,
    grpc_mtls: bool,
    allow_unauthenticated: bool,
) -> Result<()> {
    let has_token = auth_token.is_some_and(|t| !t.trim().is_empty());
    if !listen_addr.ip().is_loopback() && !has_token && !grpc_mtls && !allow_unauthenticated {
        anyhow::bail!(
            "refusing unauthenticated non-loopback worker bind {listen_addr}: set --auth-token / SUMEX_AUTH_TOKEN, configure mTLS (--grpc-ca-cert), bind to 127.0.0.1/::1, or pass --allow-unauthenticated for development"
        );
    }
    if allow_unauthenticated && !has_token && !listen_addr.ip().is_loopback() {
        warn!(
            %listen_addr,
            "starting sumex-worker on non-loopback address without --auth-token (--allow-unauthenticated is set)"
        );
    }
    Ok(())
}

fn should_require_allowed_control_plane(
    listen_ip: std::net::IpAddr,
    allow_unauthenticated: bool,
) -> bool {
    !listen_ip.is_loopback() && !allow_unauthenticated
}

fn validate_worker_control_plane_allowlist(
    listen_addr: SocketAddr,
    control_plane_url: Option<&str>,
    allowed_control_plane_urls: &[String],
    allow_unauthenticated: bool,
) -> Result<()> {
    if !listen_addr.ip().is_loopback()
        && !allow_unauthenticated
        && control_plane_url.is_none()
        && allowed_control_plane_urls.is_empty()
    {
        anyhow::bail!(
            "refusing non-loopback worker bind {listen_addr} without --allowed-control-plane-url or --control-plane-url (or pass --allow-unauthenticated for development)"
        );
    }
    Ok(())
}

fn detect_worker_cli_secret_flags(argv: &[String]) -> Vec<&'static str> {
    const SECRET_FLAGS: &[&str] = &[
        "--auth-token",
        "--worker-auth-token",
        "--sccache-remote-token",
    ];
    detect_secret_flags_in_argv(argv, SECRET_FLAGS)
}

fn parse_args_with_config_from<I, T>(argv: I) -> Result<(Args, Option<String>)>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let matches = Args::command().try_get_matches_from(argv)?;
    let mut args = Args::from_arg_matches(&matches)?;
    let mut permission_warning = None;
    if let Some(ref config_path) = args.config {
        let (cfg, warn): (WorkerConfigFile, Option<String>) =
            load_config_file(config_path, WORKER_FORBIDDEN_SECRET_KEYS)?;
        sumex_server::apply_worker_config!(&mut args, cfg, &matches);
        permission_warning = warn;
    }
    Ok((args, permission_warning))
}

fn parse_args_with_config() -> Result<(Args, Option<String>)> {
    parse_args_with_config_from(std::env::args_os()).inspect_err(|err| {
        if let Some(clap_err) = err.downcast_ref::<clap::Error>() {
            clap_err.exit();
        }
    })
}

fn resolve_cargo_target_seed_config_with_fp(
    args: &Args,
    detect_fp: impl FnOnce() -> Option<String>,
) -> Result<Option<CargoTargetSeedConfig>> {
    let Some(seed_root) = args.cargo_target_seed_dir.clone() else {
        return Ok(None);
    };
    let mode = CargoTargetSeedMode::parse_str(&args.cargo_target_seed_mode).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid --cargo-target-seed-mode '{}': expected auto, overlay, or copy",
            args.cargo_target_seed_mode
        )
    })?;
    if !args.share_cargo_target || args.no_toolchain_cache {
        warn!(
            share_cargo_target = args.share_cargo_target,
            no_toolchain_cache = args.no_toolchain_cache,
            "--cargo-target-seed-dir ignored because shared CARGO_TARGET_DIR is disabled"
        );
        return Ok(None);
    }
    let Some(toolchain_fingerprint) = detect_fp() else {
        warn!(
            seed_root = %seed_root.display(),
            "--cargo-target-seed-dir ignored because local rustc toolchain fingerprint could not be detected"
        );
        return Ok(None);
    };
    Ok(Some(CargoTargetSeedConfig {
        seed_root,
        mode,
        max_copy_bytes: args
            .cargo_target_seed_max_copy_mb
            .saturating_mul(1024 * 1024),
        toolchain_fingerprint,
    }))
}

fn resolve_cargo_target_seed_config(args: &Args) -> Result<Option<CargoTargetSeedConfig>> {
    resolve_cargo_target_seed_config_with_fp(args, detect_local_rustc_toolchain_fingerprint)
}

fn resolve_sccache_config_with(
    args: &Args,
    bearer_token: Option<&str>,
    path_env: Option<&str>,
) -> Result<Option<SccacheConfig>> {
    let remote = match &args.sccache_remote_url {
        Some(raw_url) => {
            let endpoint = validate_sccache_remote_endpoint(raw_url)
                .map_err(|e| anyhow::anyhow!("invalid --sccache-remote-url '{raw_url}': {e}"))?;
            let key_prefix = match &args.sccache_remote_key_prefix {
                Some(raw_prefix) => Some(validate_sccache_key_prefix(raw_prefix).map_err(|e| {
                    anyhow::anyhow!("invalid --sccache-remote-key-prefix '{raw_prefix}': {e}")
                })?),
                None => None,
            };
            let effective_remote_token = match (args.sccache_remote_token.as_deref(), bearer_token)
            {
                (Some(tok), _) => Some(tok),
                (None, Some(worker_tok)) if !worker_tok.trim().is_empty() => {
                    anyhow::bail!(
                        "--sccache-remote-token (or SUMEX_WORKER_SCCACHE_REMOTE_TOKEN) is required when --sccache-remote-url is used with worker auth enabled; reusing the worker gRPC bearer token is disallowed"
                    );
                }
                (None, _) => None,
            };
            let remote_token = match effective_remote_token {
                Some(tok) if !is_valid_sccache_bearer_token(tok) => {
                    anyhow::bail!("sccache remote bearer token contains invalid characters");
                }
                Some(tok) => Some(tok.to_string()),
                None => None,
            };
            Some(SccacheRemoteConfig {
                endpoint,
                bearer_token: remote_token,
                key_prefix,
            })
        }
        None => {
            if args.sccache_remote_key_prefix.is_some() {
                anyhow::bail!("--sccache-remote-key-prefix requires --sccache-remote-url");
            }
            if args.sccache_remote_token.is_some() {
                anyhow::bail!("--sccache-remote-token requires --sccache-remote-url");
            }
            None
        }
    };
    let cache_dir = args.sccache_dir.clone();
    if cache_dir.is_none() && remote.is_none() {
        if args.sccache_persistent_daemon {
            warn!(
                "--sccache-persistent-daemon ignored because neither --sccache-dir nor --sccache-remote-url is set"
            );
        }
        return Ok(None);
    }
    if cache_dir.is_some() && !is_valid_sccache_max_size(&args.sccache_max_size) {
        anyhow::bail!(
            "invalid --sccache-max-size '{}': expected positive size such as 10G or 512MiB",
            args.sccache_max_size
        );
    }
    let Some(binary) = resolve_sccache_binary(&args.sccache_bin, path_env) else {
        warn!(
            binary = %args.sccache_bin.display(),
            cache_dir = ?cache_dir,
            remote_enabled = remote.is_some(),
            "sccache flags ignored because sccache binary could not be found"
        );
        return Ok(None);
    };
    Ok(Some(SccacheConfig {
        binary,
        cache_dir,
        max_size: args.sccache_max_size.trim().to_string(),
        force_read_only: args.sccache_read_only,
        remote,
        persistent_daemon: args.sccache_persistent_daemon,
    }))
}

fn resolve_sccache_config(
    args: &Args,
    bearer_token: Option<&str>,
) -> Result<Option<SccacheConfig>> {
    let path_env = std::env::var("PATH").ok();
    resolve_sccache_config_with(args, bearer_token, path_env.as_deref())
}

fn resolve_cargo_target_seed_publish_config_with_fp(
    args: &Args,
    detect_fp: impl FnOnce() -> Option<String>,
) -> Result<Option<CargoTargetSeedPublishConfig>> {
    let Some(seed_root) = args.cargo_target_seed_publish_dir.clone() else {
        return Ok(None);
    };
    if !args.share_cargo_target || args.no_toolchain_cache {
        warn!(
            share_cargo_target = args.share_cargo_target,
            no_toolchain_cache = args.no_toolchain_cache,
            "--cargo-target-seed-publish-dir ignored because shared CARGO_TARGET_DIR is disabled"
        );
        return Ok(None);
    }
    let Some(toolchain_fingerprint) = detect_fp() else {
        warn!(
            seed_root = %seed_root.display(),
            "--cargo-target-seed-publish-dir ignored because local rustc toolchain fingerprint could not be detected"
        );
        return Ok(None);
    };
    Ok(Some(CargoTargetSeedPublishConfig {
        seed_root,
        toolchain_fingerprint,
        min_interval: Duration::from_secs(args.cargo_target_seed_publish_min_interval_secs),
    }))
}

fn resolve_cargo_target_seed_publish_config(
    args: &Args,
) -> Result<Option<CargoTargetSeedPublishConfig>> {
    resolve_cargo_target_seed_publish_config_with_fp(args, detect_local_rustc_toolchain_fingerprint)
}

fn resolve_l1_cas_max_bytes(l1_cas_max_gb: u64) -> u64 {
    l1_cas_max_gb.saturating_mul(BYTES_PER_GIB)
}

fn should_start_gc_task(has_cargo_gc: bool, l1_max_bytes: u64) -> bool {
    has_cargo_gc || l1_max_bytes != 0
}

fn resolve_cargo_target_gc_config(args: &Args) -> Option<(PathBuf, u64, Duration, Duration)> {
    if !args.share_cargo_target || args.no_toolchain_cache {
        return None;
    }
    let cargo_target_root = args
        .toolchains_dir
        .clone()
        .unwrap_or_else(|| args.data_dir.join("toolchains"))
        .join("cargo-target");
    let max_cargo_target_bytes = args.max_cargo_target_gb.saturating_mul(BYTES_PER_GIB);
    let cargo_idle_max_age = Duration::from_secs(args.cargo_target_idle_max_age_secs);
    let cargo_gc_interval = Duration::from_secs(args.cargo_target_gc_interval_secs.max(10));
    Some((
        cargo_target_root,
        max_cargo_target_bytes,
        cargo_idle_max_age,
        cargo_gc_interval,
    ))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    if let Err(err) = sumex_runner::sandbox::harden_process_non_dumpable() {
        warn!(
            error = %err,
            "failed to disable process dumpability (PR_SET_DUMPABLE=0)"
        );
    }

    let raw_argv: Vec<String> = std::env::args().collect();
    for flag in detect_worker_cli_secret_flags(&raw_argv) {
        warn!(
            flag,
            "secret passed on CLI argv is visible in process listings (/proc/<pid>/cmdline); prefer SUMEX_AUTH_TOKEN environment variable"
        );
    }
    let (args, config_perm_warning) = parse_args_with_config()?;
    if let Some(warning) = config_perm_warning {
        warn!("{warning}");
    }
    run_worker_with_shutdown(args, None).await
}

async fn run_worker_with_shutdown(
    args: Args,
    external_shutdown: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<()> {
    validate_auth_token_arg(args.auth_token.as_deref())?;
    validate_auth_token_arg(args.worker_auth_token.as_deref())?;
    validate_auth_token_arg(args.sccache_remote_token.as_deref())?;
    let effective_auth_token = args
        .worker_auth_token
        .clone()
        .or_else(|| args.auth_token.clone());
    let gc_config = resolve_cargo_target_gc_config(&args);
    let cargo_seed_config = resolve_cargo_target_seed_config(&args)?;
    let sccache_config = resolve_sccache_config(&args, effective_auth_token.as_deref())?;
    let cargo_seed_publish_config = resolve_cargo_target_seed_publish_config(&args)?;
    let tls_opts = worker_grpc_tls_options(&args);
    let grpc_server_tls = tls_opts.build_server_tls_config()?;
    let grpc_client_tls = tls_opts.build_client_tls_config()?;
    let tls_enabled = grpc_server_tls.is_some();
    let grpc_mtls = grpc_server_tls.is_some() && args.grpc_ca_cert.is_some();
    validate_worker_listener_auth(
        args.listen_addr,
        effective_auth_token.as_deref(),
        grpc_mtls,
        args.allow_unauthenticated,
    )?;
    validate_worker_control_plane_allowlist(
        args.listen_addr,
        args.control_plane_url.as_deref(),
        &args.allowed_control_plane_urls,
        args.allow_unauthenticated,
    )?;

    let listener = tokio::net::TcpListener::bind(args.listen_addr)
        .await
        .with_context(|| format!("failed to bind worker gRPC listener {}", args.listen_addr))?;
    let bound_addr = listener
        .local_addr()
        .context("resolve bound worker gRPC listener address")?;

    let worker_id = resolve_worker_id(args.worker_id);
    let advertise_endpoint =
        resolve_advertise_endpoint(args.advertise_endpoint, bound_addr, tls_enabled);
    sumex_server::tls::enforce_tls_endpoint_scheme(
        &advertise_endpoint,
        tls_enabled || grpc_client_tls.is_some(),
    )?;
    if let Some(ref cp_url) = args.control_plane_url {
        sumex_server::tls::enforce_tls_endpoint_scheme(cp_url, grpc_client_tls.is_some())?;
    }
    let l1_cas = Arc::new(
        L1CasStore::open(&args.data_dir)
            .with_context(|| format!("open L1 CAS at {}", args.data_dir.display()))?
            .with_max_bytes(resolve_l1_cas_max_bytes(args.l1_cas_max_gb)),
    );
    let (swept_ws, swept_tmp) = l1_cas.sweep_stale_artifacts(Duration::from_secs(0));
    if swept_ws > 0 || swept_tmp > 0 {
        tracing::info!(
            swept_workspaces = swept_ws,
            swept_l1_temps = swept_tmp,
            "reaped stale worker artifacts from prior run"
        );
    }
    let swept_runner = sumex_runner::sweep_stale_runner_artifacts(Duration::from_secs(6 * 3600));
    if swept_runner.any_reaped() {
        tracing::info!(
            reaped_processes = swept_runner.reaped_processes,
            unmounted_overlays = swept_runner.unmounted_overlays,
            removed_temp_dirs = swept_runner.removed_temp_dirs,
            removed_socket_dirs = swept_runner.removed_socket_dirs,
            "reaped stale runner artifacts on worker startup"
        );
    }
    if matches!(args.runner, WorkerRunnerBackend::Firecracker) {
        let swept_snaps = sumex_runner::firecracker::sweep_stale_snapshot_temps(
            &args.fc_snapshot_dir,
            Duration::from_secs(0),
        );
        if swept_snaps > 0 {
            tracing::info!(
                swept_snapshot_temps = swept_snaps,
                "reaped stale Firecracker snapshot temp files on worker startup"
            );
        }
    }

    let mut extra_env = build_worker_extra_env(
        &args.data_dir,
        args.toolchains_dir.as_deref(),
        args.no_toolchain_cache,
        args.share_cargo_target,
    )?;
    apply_cargo_build_jobs_override(&mut extra_env, args.cargo_build_jobs)?;

    let inner_runner: Arc<dyn SandboxRunner> = match args.runner {
        WorkerRunnerBackend::Local => {
            let sandbox_cfg = resolve_kernel_sandbox_config(
                args.kernel_isolation,
                KernelIsolationMode::Off,
                args.sandbox_isolate_network,
                args.sandbox_cgroup_parent.clone(),
            );
            if let Some(caps) = kernel_sandbox_startup_capabilities(&sandbox_cfg) {
                info!(
                    mode = sandbox_cfg.mode.as_str(),
                    platform = caps.platform,
                    cgroup_v2_dir = ?caps.cgroup_v2_dir,
                    cgroup_controllers = ?caps.cgroup_controllers,
                    landlock_abi = ?caps.landlock_abi,
                    seccomp_available = caps.seccomp_available,
                    userns_available = caps.userns_available,
                    userns_reason = ?caps.userns_reason,
                    isolate_network = sandbox_cfg.isolate_network,
                    "configured Linux kernel isolation for worker local runner"
                );
            }
            let mut runner =
                LocalIsolatedRunner::with_extra_env(extra_env).with_sandbox(sandbox_cfg);
            if let Some(seed_cfg) = cargo_seed_config.clone() {
                info!(
                    seed_root = %seed_cfg.seed_root.display(),
                    mode = seed_cfg.mode.as_str(),
                    max_copy_bytes = seed_cfg.max_copy_bytes,
                    toolchain_fingerprint = %seed_cfg.toolchain_fingerprint,
                    "enabled read-only Cargo target seed staging for local runner"
                );
                runner = runner.with_cargo_target_seed(seed_cfg);
            }
            if let Some(sc_cfg) = sccache_config.clone() {
                info!(
                    cache_dir = ?sc_cfg.cache_dir,
                    remote_endpoint = ?sc_cfg.remote.as_ref().map(|r| &r.endpoint),
                    remote_key_prefix = ?sc_cfg.remote.as_ref().and_then(|r| r.key_prefix.as_deref()),
                    persistent_daemon = sc_cfg.persistent_daemon,
                    binary = %sc_cfg.binary.display(),
                    max_size = %sc_cfg.max_size,
                    force_read_only = sc_cfg.force_read_only,
                    "enabled sccache compiler cache for local runner"
                );
                runner = runner.with_sccache(sc_cfg);
            }
            if let Some(pub_cfg) = cargo_seed_publish_config.clone() {
                info!(
                    seed_root = %pub_cfg.seed_root.display(),
                    min_interval_secs = pub_cfg.min_interval.as_secs(),
                    toolchain_fingerprint = %pub_cfg.toolchain_fingerprint,
                    "enabled automatic post-merge Cargo target seed hydration for local runner"
                );
                runner = runner.with_cargo_target_seed_publish(pub_cfg);
            }
            Arc::new(runner)
        }
        WorkerRunnerBackend::Overlay => {
            let sandbox_cfg = resolve_kernel_sandbox_config(
                args.kernel_isolation,
                KernelIsolationMode::BestEffort,
                args.sandbox_isolate_network,
                args.sandbox_cgroup_parent.clone(),
            );
            if let Some(caps) = kernel_sandbox_startup_capabilities(&sandbox_cfg) {
                info!(
                    mode = sandbox_cfg.mode.as_str(),
                    platform = caps.platform,
                    cgroup_v2_dir = ?caps.cgroup_v2_dir,
                    cgroup_controllers = ?caps.cgroup_controllers,
                    landlock_abi = ?caps.landlock_abi,
                    seccomp_available = caps.seccomp_available,
                    userns_available = caps.userns_available,
                    userns_reason = ?caps.userns_reason,
                    isolate_network = sandbox_cfg.isolate_network,
                    "configured Linux kernel isolation for worker overlay runner"
                );
            }
            let mut runner =
                OverlayIsolatedRunner::with_extra_env(extra_env).with_sandbox(sandbox_cfg);
            if let Some(seed_cfg) = cargo_seed_config.clone() {
                info!(
                    seed_root = %seed_cfg.seed_root.display(),
                    mode = seed_cfg.mode.as_str(),
                    max_copy_bytes = seed_cfg.max_copy_bytes,
                    toolchain_fingerprint = %seed_cfg.toolchain_fingerprint,
                    "enabled read-only Cargo target seed staging for overlay runner"
                );
                runner = runner.with_cargo_target_seed(seed_cfg);
            }
            if let Some(sc_cfg) = sccache_config.clone() {
                info!(
                    cache_dir = ?sc_cfg.cache_dir,
                    remote_endpoint = ?sc_cfg.remote.as_ref().map(|r| &r.endpoint),
                    remote_key_prefix = ?sc_cfg.remote.as_ref().and_then(|r| r.key_prefix.as_deref()),
                    persistent_daemon = sc_cfg.persistent_daemon,
                    binary = %sc_cfg.binary.display(),
                    max_size = %sc_cfg.max_size,
                    force_read_only = sc_cfg.force_read_only,
                    "enabled sccache compiler cache for overlay runner"
                );
                runner = runner.with_sccache(sc_cfg);
            }
            if let Some(pub_cfg) = cargo_seed_publish_config.clone() {
                info!(
                    seed_root = %pub_cfg.seed_root.display(),
                    min_interval_secs = pub_cfg.min_interval.as_secs(),
                    toolchain_fingerprint = %pub_cfg.toolchain_fingerprint,
                    "enabled automatic post-merge Cargo target seed hydration for overlay runner"
                );
                runner = runner.with_cargo_target_seed_publish(pub_cfg);
            }
            Arc::new(runner)
        }
        WorkerRunnerBackend::Firecracker => {
            let cfg = FirecrackerConfig {
                firecracker_bin: args.fc_bin.clone(),
                kernel_path: args.fc_kernel.clone(),
                rootfs_path: args.fc_rootfs.clone(),
                snapshot_dir: args.fc_snapshot_dir.clone(),
                pool_slots: args.fc_slots,
                guest_unprivileged_uid: (args.fc_guest_uid != 0).then_some(args.fc_guest_uid),
                ..FirecrackerConfig::default()
            };
            let fc = FirecrackerRunner::new(cfg);
            fc.ensure_snapshot().await?;
            Arc::new(fc)
        }
    };

    let mut allowed_cp_urls = args.allowed_control_plane_urls.clone();
    if let Some(ref cp_url) = args.control_plane_url {
        allowed_cp_urls.push(cp_url.clone());
    }
    let backend_name = inner_runner.backend_name().to_string();
    let gc_runner = inner_runner.clone();
    let node_svc = Arc::new(
        WorkerNodeServiceImpl::new(
            worker_id.clone(),
            inner_runner,
            l1_cas.clone(),
            args.max_slots,
        )
        .with_auth_token(effective_auth_token.clone())
        .with_grpc_tls(grpc_client_tls.clone())
        .with_require_allowed_control_plane(should_require_allowed_control_plane(
            args.listen_addr.ip(),
            args.allow_unauthenticated,
        ))
        .with_allowed_control_plane_endpoints(&allowed_cp_urls)?,
    );

    let grpc_svc =
        pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(node_svc.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let (capacity_vcpus, capacity_memory_mb) =
        detect_worker_capacities(args.capacity_vcpus, args.capacity_memory_mb, args.max_slots);

    info!(
        worker_id = %worker_id,
        listen_addr = %bound_addr,
        advertise_endpoint = %advertise_endpoint,
        grpc_tls_enabled = tls_enabled,
        pool = %args.pool,
        backend = %backend_name,
        max_slots = args.max_slots,
        capacity_vcpus = capacity_vcpus,
        capacity_memory_mb = capacity_memory_mb,
        control_plane_url = ?args.control_plane_url,
        "starting sumex-worker"
    );

    let boot_nonce = Ulid::generate().to_string();
    let register_req = pb::RegisterWorkerRequest {
        worker_id: worker_id.clone(),
        endpoint: advertise_endpoint,
        pool: args.pool.clone(),
        backend: backend_name,
        max_slots: args.max_slots.max(1) as u32,
        capacity_vcpus,
        capacity_memory_mb,
        boot_nonce,
    };

    let cargo_target_bytes = Arc::new(AtomicU64::new(0));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let l1_cas_gc_interval = Duration::from_secs(args.cargo_target_gc_interval_secs.max(10));
    let gc_handle = if should_start_gc_task(gc_config.is_some(), l1_cas.max_bytes()) {
        if let Some((ref cargo_target_root, max_cargo_target_bytes, cargo_idle_max_age, _)) =
            gc_config
        {
            let root_init = cargo_target_root.clone();
            let bytes_init = cargo_target_bytes.clone();
            let gc_runner_init = gc_runner.clone();
            if let Ok(report) = tokio::task::spawn_blocking(move || {
                sweep_cargo_target_dir(
                    &root_init,
                    max_cargo_target_bytes,
                    cargo_idle_max_age,
                    SystemTime::now(),
                    &|slot_dir| gc_runner_init.release_cargo_target_slot(slot_dir),
                )
            })
            .await
            {
                bytes_init.store(report.bytes_after, Ordering::Relaxed);
                tracing::debug!(
                    bytes_before = report.bytes_before,
                    bytes_after = report.bytes_after,
                    bytes_reclaimed = report.bytes_reclaimed,
                    entries_removed = report.entries_removed,
                    active_skipped = report.active_skipped,
                    "completed initial shared CARGO_TARGET_DIR GC sweep"
                );
            }
        }
        {
            let l1_init = l1_cas.clone();
            if let Ok(report) =
                tokio::task::spawn_blocking(move || l1_init.evict_lru_to_quota()).await
            {
                tracing::debug!(
                    bytes_before = report.bytes_before,
                    bytes_after = report.bytes_after,
                    bytes_reclaimed = report.bytes_reclaimed,
                    entries_removed = report.entries_removed,
                    "completed initial L1 CAS LRU eviction sweep"
                );
            }
        }
        let tick_interval = gc_config
            .as_ref()
            .map_or(l1_cas_gc_interval, |(_, _, _, iv)| *iv);
        let cargo_gc_bg = gc_config.clone();
        let bytes_bg = cargo_target_bytes.clone();
        let l1_bg = l1_cas.clone();
        let mut gc_shutdown = Some(shutdown_rx.clone());
        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = interval.tick() => {}
                    () = sumex_server::engine::wait_for_shutdown(&mut gc_shutdown) => break,
                }
                if let Some((
                    ref cargo_target_root,
                    max_cargo_target_bytes,
                    cargo_idle_max_age,
                    _,
                )) = cargo_gc_bg
                {
                    let root_iter = cargo_target_root.clone();
                    let gc_runner_iter = gc_runner.clone();
                    if let Ok(report) = tokio::task::spawn_blocking(move || {
                        sweep_cargo_target_dir(
                            &root_iter,
                            max_cargo_target_bytes,
                            cargo_idle_max_age,
                            SystemTime::now(),
                            &|slot_dir| gc_runner_iter.release_cargo_target_slot(slot_dir),
                        )
                    })
                    .await
                    {
                        bytes_bg.store(report.bytes_after, Ordering::Relaxed);
                        tracing::debug!(
                            bytes_before = report.bytes_before,
                            bytes_after = report.bytes_after,
                            bytes_reclaimed = report.bytes_reclaimed,
                            entries_removed = report.entries_removed,
                            active_skipped = report.active_skipped,
                            "completed periodic shared CARGO_TARGET_DIR GC sweep"
                        );
                    }
                }
                {
                    let l1_iter = l1_bg.clone();
                    if let Ok(report) =
                        tokio::task::spawn_blocking(move || l1_iter.evict_lru_to_quota()).await
                    {
                        tracing::debug!(
                            bytes_before = report.bytes_before,
                            bytes_after = report.bytes_after,
                            bytes_reclaimed = report.bytes_reclaimed,
                            entries_removed = report.entries_removed,
                            "completed periodic L1 CAS LRU eviction sweep"
                        );
                    }
                    let ws_dir = l1_bg.workspaces_dir();
                    if let Ok(runner_rep) = tokio::task::spawn_blocking(move || {
                        let min_age = Duration::from_secs(6 * 3600);
                        let mut rep = sumex_runner::sweep_stale_runner_artifacts(min_age);
                        rep.removed_temp_dirs = rep.removed_temp_dirs.saturating_add(
                            sumex_runner::sweep_stale_temp_dirs_in(
                                &ws_dir,
                                min_age,
                                &std::collections::HashSet::new(),
                            ),
                        );
                        rep
                    })
                    .await
                        && runner_rep.any_reaped()
                    {
                        tracing::info!(
                            reaped_processes = runner_rep.reaped_processes,
                            unmounted_overlays = runner_rep.unmounted_overlays,
                            removed_temp_dirs = runner_rep.removed_temp_dirs,
                            removed_socket_dirs = runner_rep.removed_socket_dirs,
                            "reaped stale runner artifacts during periodic worker GC"
                        );
                    }
                }
            }
        }))
    } else {
        None
    };

    let hb_handle = if let Some(cp_url) = args.control_plane_url.clone() {
        let wid = worker_id;
        let l1 = l1_cas.clone();
        let node = node_svc.clone();
        let hb_secs = args.heartbeat_secs.max(1);
        let reg_req = register_req.clone();
        let auth_tok = effective_auth_token.clone();
        let client_tls = grpc_client_tls.clone();
        let mut disk_probe_paths = vec![args.data_dir.clone()];
        if let Some(ref p) = args.toolchains_dir {
            disk_probe_paths.push(p.clone());
        }
        if let Some(ref p) = args.sccache_dir {
            disk_probe_paths.push(p.clone());
        }
        if let Some(ref p) = args.cargo_target_seed_publish_dir {
            disk_probe_paths.push(p.clone());
        }
        let cargo_bytes_hb = cargo_target_bytes.clone();
        let mut hb_shutdown = Some(shutdown_rx.clone());

        Some(tokio::spawn(async move {
            // Brief yield so gRPC server binds before Control Plane dispatches to it.
            tokio::select! {
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
                () = sumex_server::engine::wait_for_shutdown(&mut hb_shutdown) => return,
            }
            let Some(mut client) = register_with_retry(
                &cp_url,
                &reg_req,
                &node,
                auth_tok.as_deref(),
                client_tls.as_ref(),
                &mut hb_shutdown,
            )
            .await
            else {
                return;
            };
            let mut interval = tokio::time::interval(Duration::from_secs(hb_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let slot_rel = node.slot_released_notify.notified();
                tokio::pin!(slot_rel);
                slot_rel.as_mut().enable();
                tokio::select! {
                    _ = interval.tick() => {}
                    () = &mut slot_rel => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    () = sumex_server::engine::wait_for_shutdown(&mut hb_shutdown) => break,
                }
                if node.is_draining() {
                    break;
                }
                let hb_req = pb::HeartbeatRequest {
                    worker_id: wid.clone(),
                    active_slots: node.active_slots_count(),
                    l1_cached_blobs: l1.blob_count(),
                    pressure: Some(sample_worker_pressure_paths(
                        &disk_probe_paths,
                        cargo_bytes_hb.load(Ordering::Relaxed),
                    )),
                };
                let hb_res =
                    match sumex_server::cluster::with_bearer_auth(hb_req, auth_tok.as_deref()) {
                        Ok(auth_hb) => client.heartbeat(auth_hb).await,
                        Err(e) => Err(e),
                    };
                match hb_res {
                    Ok(resp) if resp.get_ref().ok => {}
                    _ => {
                        if node.is_draining() {
                            break;
                        }
                        let Some(new_client) = register_with_retry(
                            &cp_url,
                            &reg_req,
                            &node,
                            auth_tok.as_deref(),
                            client_tls.as_ref(),
                            &mut hb_shutdown,
                        )
                        .await
                        else {
                            break;
                        };
                        client = new_client;
                    }
                }
            }
        }))
    } else {
        None
    };

    let drain_timeout = Duration::from_secs(args.drain_timeout_secs);
    let cp_down = args.control_plane_url;
    let node_down = node_svc;
    let mut builder = sumex_server::cluster::apply_grpc_server_defaults(Server::builder());
    if let Some(tls) = grpc_server_tls {
        builder = builder
            .tls_config(tls)
            .context("configure gRPC TLS on sumex-worker")?;
    }
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    builder
        .add_service(grpc_svc)
        .serve_with_incoming_shutdown(incoming, async move {
            if let Some(mut ext_rx) = external_shutdown {
                let _ = ext_rx.wait_for(|&s| s).await;
            } else {
                shutdown_signal().await;
            }
            let _ = shutdown_tx.send(true);
            node_down
                .graceful_drain(cp_down.as_deref(), drain_timeout)
                .await;
        })
        .await?;

    if let Some(h) = hb_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }
    if let Some(h) = gc_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_worker_id_and_advertise_endpoint() {
        assert_eq!(
            resolve_worker_id(Some("custom-w1".into())),
            "custom-w1".to_string()
        );
        assert!(!resolve_worker_id(Some("   ".into())).is_empty());

        assert_eq!(
            resolve_advertise_endpoint(
                Some("http://10.0.0.5:50052".into()),
                "0.0.0.0:50052".parse().unwrap(),
                false,
            ),
            "http://10.0.0.5:50052"
        );
        let fallback = resolve_advertise_endpoint(None, "127.0.0.1:50059".parse().unwrap(), false);
        assert!(fallback.ends_with(":50059"));
        assert_eq!(
            resolve_advertise_endpoint(None, "127.0.0.1:50059".parse().unwrap(), true),
            "https://127.0.0.1:50059"
        );
        assert_eq!(
            resolve_advertise_endpoint_with_pod_ip_and_tls(
                None,
                Some("10.42.0.8".into()),
                "0.0.0.0:50052".parse().unwrap(),
                true,
            ),
            "https://10.42.0.8:50052"
        );
        assert_eq!(
            resolve_advertise_endpoint_with_pod_ip(None, None, "[::]:50059".parse().unwrap()),
            "http://[::1]:50059"
        );
        assert_eq!(
            resolve_advertise_endpoint_with_pod_ip(
                None,
                None,
                "[2001:db8::9]:50059".parse().unwrap()
            ),
            "http://[2001:db8::9]:50059"
        );
        assert_eq!(
            resolve_advertise_endpoint_with_pod_ip(
                None,
                Some("fd00:10:244::5".into()),
                "0.0.0.0:50052".parse().unwrap()
            ),
            "http://[fd00:10:244::5]:50052"
        );
        assert_eq!(
            resolve_advertise_endpoint_with_pod_ip(
                None,
                Some("[fd00:10:244::5]".into()),
                "0.0.0.0:50052".parse().unwrap()
            ),
            "http://[fd00:10:244::5]:50052"
        );
        assert_eq!(
            resolve_advertise_endpoint_with_pod_ip(
                None,
                Some("10.42.0.8".into()),
                "0.0.0.0:50052".parse().unwrap()
            ),
            "http://10.42.0.8:50052"
        );
        assert_eq!(
            resolve_advertise_endpoint_with_pod_ip(
                None,
                Some("   ".into()),
                "0.0.0.0:50052".parse().unwrap()
            ),
            "http://127.0.0.1:50052"
        );
    }

    #[test]
    fn build_worker_extra_env_initializes_toolchains_and_respects_flags() {
        let dir = tempfile::tempdir().unwrap();
        let default_env = build_worker_extra_env(dir.path(), None, false, false).unwrap();
        assert!(dir.path().join("toolchains/go-build").is_dir());
        assert!(default_env.contains_key("GOCACHE"));
        assert!(default_env.contains_key("MAVEN_OPTS"));
        assert!(
            default_env["MAVEN_OPTS"].contains("-Daether.syncContext.named.factory=file-lock"),
            "worker MAVEN_OPTS must enable file-lock sync context: {:?}",
            default_env["MAVEN_OPTS"]
        );
        assert!(
            default_env["MAVEN_OPTS"].contains("-Daether.syncContext.named.nameMapper=file-gav"),
            "worker MAVEN_OPTS must enable file-gav nameMapper: {:?}",
            default_env["MAVEN_OPTS"]
        );
        assert!(!default_env.contains_key("CARGO_TARGET_DIR"));

        let custom_dir = dir.path().join("custom-tc");
        let custom_env =
            build_worker_extra_env(dir.path(), Some(&custom_dir), false, true).unwrap();
        assert!(custom_dir.join("cargo-target").is_dir());
        assert!(custom_env.contains_key("CARGO_TARGET_DIR"));
        assert_eq!(
            custom_env.get("CARGO_TARGET_DIR").map(String::as_str),
            Some(custom_dir.join("cargo-target").to_string_lossy().as_ref())
        );

        // Ambient host CARGO_TARGET_DIR must not override the worker's scoped cargo-target root.
        let env_ignoring_ambient =
            build_worker_extra_env_with(dir.path(), Some(&custom_dir), false, true, |k| {
                if k == "CARGO_TARGET_DIR" {
                    Some("/host/contaminated-target".to_string())
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(
            env_ignoring_ambient
                .get("CARGO_TARGET_DIR")
                .map(String::as_str),
            Some(custom_dir.join("cargo-target").to_string_lossy().as_ref())
        );

        let disabled = build_worker_extra_env(dir.path(), None, true, true).unwrap();
        assert!(disabled.is_empty());
    }

    #[tokio::test]
    async fn worker_shared_cargo_target_isolates_repos_and_concurrent_slots() {
        use sumex_core::{
            AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, IsolationTier,
            ResourceLimits, Stage, StepSpec,
        };

        let dir = tempfile::tempdir().unwrap();
        let tc = dir.path().join("tc");
        let extra = build_worker_extra_env(dir.path(), Some(&tc), false, true).unwrap();
        let runner = LocalIsolatedRunner::with_extra_env(extra);

        let ws_a = tempfile::tempdir().unwrap();
        std::fs::write(
            ws_a.path().join("Cargo.toml"),
            "[package]\nname = \"worker-repo-a\"\n",
        )
        .unwrap();
        let ws_b = tempfile::tempdir().unwrap();
        std::fs::write(
            ws_b.path().join("Cargo.toml"),
            "[package]\nname = \"worker-repo-b\"\n",
        )
        .unwrap();

        let step = StepSpec {
            id: "cargo-env".into(),
            name: None,
            stage: Stage::PrePr,
            command: vec!["printenv".into(), "CARGO_TARGET_DIR".into()],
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
            concurrency_group: None,
            concurrency: None,
            priority: sumex_core::StepPriority::Normal,
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            services: vec![],
            schedule: None,
        };

        let out_a = runner.execute_step(ws_a.path(), &step).await.unwrap();
        let out_b = runner.execute_step(ws_b.path(), &step).await.unwrap();
        let target_a = PathBuf::from(String::from_utf8_lossy(&out_a.stdout).trim());
        let target_b = PathBuf::from(String::from_utf8_lossy(&out_b.stdout).trim());
        assert_ne!(target_a, target_b);
        assert!(target_a.starts_with(tc.join("cargo-target")));
        assert!(target_b.starts_with(tc.join("cargo-target")));
    }

    #[test]
    fn resolves_worker_resource_capacities_from_explicit_cgroup_and_meminfo() {
        assert_eq!(resolve_capacity_vcpus(Some(12), Some(32), 4), 12);
        assert_eq!(resolve_capacity_vcpus(Some(0), Some(16), 4), 16);
        assert_eq!(resolve_capacity_vcpus(None, None, 6), 6);

        assert_eq!(
            parse_memory_capacity_mb(Some(8192), Some("1073741824\n"), None, 4),
            8192
        );
        // cgroup v2 byte limit: 4 GiB
        assert_eq!(
            parse_memory_capacity_mb(None, Some("4294967296\n"), None, 4),
            4096
        );
        // cgroup "max" falls back to /proc/meminfo MemTotal (16 GiB)
        let meminfo = "MemTotal:       16777216 kB\nMemFree:         1024000 kB\n";
        assert_eq!(
            parse_memory_capacity_mb(None, Some("max\n"), Some(meminfo), 4),
            16384
        );
        // Huge cgroup v1 unlimited sentinel (>= 1 TiB << 50) also falls back to meminfo
        assert_eq!(
            parse_memory_capacity_mb(None, Some("9223372036854771712\n"), Some(meminfo), 4),
            16384
        );
        // No cgroup or meminfo falls back to 2048 MiB * max_slots
        assert_eq!(parse_memory_capacity_mb(None, None, None, 3), 6144);
    }

    #[test]
    fn parses_optional_worker_auth_token_flag() {
        let default_args = Args::try_parse_from(["sumex-worker"]).unwrap();
        assert!(default_args.auth_token.is_none());

        let authed_args =
            Args::try_parse_from(["sumex-worker", "--auth-token", "worker-tok"]).unwrap();
        assert_eq!(authed_args.auth_token.as_deref(), Some("worker-tok"));
    }

    #[test]
    fn issue_165_validates_worker_auth_token_and_exposes_cli_version() {
        use clap::CommandFactory;
        assert!(validate_auth_token_arg(None).is_ok());
        assert!(validate_auth_token_arg(Some("worker-tok")).is_ok());
        assert!(validate_auth_token_arg(Some("")).is_err());
        assert!(validate_auth_token_arg(Some("   ")).is_err());
        assert_eq!(
            Args::command().get_version(),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }

    #[tokio::test]
    async fn connect_registry_client_enforces_rpc_timeout_and_connects_over_ipv6() {
        struct HungRegistry;

        #[tonic::async_trait]
        impl pb::worker_registry_service_server::WorkerRegistryService for HungRegistry {
            async fn register_worker(
                &self,
                _request: tonic::Request<pb::RegisterWorkerRequest>,
            ) -> std::result::Result<tonic::Response<pb::RegisterWorkerResponse>, tonic::Status>
            {
                tokio::time::sleep(Duration::from_secs(3)).await;
                Ok(tonic::Response::new(pb::RegisterWorkerResponse {
                    accepted: true,
                    heartbeat_ttl_ms: 30_000,
                }))
            }
            async fn heartbeat(
                &self,
                _request: tonic::Request<pb::HeartbeatRequest>,
            ) -> std::result::Result<tonic::Response<pb::HeartbeatResponse>, tonic::Status>
            {
                Ok(tonic::Response::new(pb::HeartbeatResponse { ok: true }))
            }
            async fn deregister_worker(
                &self,
                _request: tonic::Request<pb::DeregisterWorkerRequest>,
            ) -> std::result::Result<tonic::Response<pb::DeregisterWorkerResponse>, tonic::Status>
            {
                Ok(tonic::Response::new(pb::DeregisterWorkerResponse {
                    ok: true,
                }))
            }
            async fn fetch_blobs(
                &self,
                _request: tonic::Request<pb::FetchBlobsRequest>,
            ) -> std::result::Result<tonic::Response<pb::FetchBlobsResponse>, tonic::Status>
            {
                Ok(tonic::Response::new(pb::FetchBlobsResponse {
                    blobs: vec![],
                }))
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            let _ = Server::builder()
                .add_service(
                    pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
                        HungRegistry,
                    ),
                )
                .serve_with_incoming(incoming)
                .await;
        });

        let mut client = connect_registry_client_with_timeout(&url, Duration::from_millis(80))
            .await
            .unwrap();
        let res = tokio::time::timeout(
            Duration::from_millis(500),
            client.register_worker(pb::RegisterWorkerRequest::default()),
        )
        .await;
        assert!(res.is_ok(), "register_worker hung past client timeout");
        assert!(res.unwrap().is_err());

        // Also verify default connect_registry_client works cleanly (e.g. heartbeat).
        let mut default_client = connect_registry_client(&url, None).await.unwrap();
        let hb = default_client
            .heartbeat(pb::HeartbeatRequest::default())
            .await
            .unwrap()
            .into_inner();
        assert!(hb.ok);

        if let Ok(v6_listener) = tokio::net::TcpListener::bind("[::1]:0").await {
            let v6_url = format!("http://{}", v6_listener.local_addr().unwrap());
            tokio::spawn(async move {
                let incoming = tokio_stream::wrappers::TcpListenerStream::new(v6_listener);
                let _ = Server::builder()
                    .add_service(
                        pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
                            HungRegistry,
                        ),
                    )
                    .serve_with_incoming(incoming)
                    .await;
            });
            let mut v6_client = connect_registry_client(&v6_url, None).await.unwrap();
            let v6_hb = v6_client
                .heartbeat(pb::HeartbeatRequest::default())
                .await
                .unwrap()
                .into_inner();
            assert!(v6_hb.ok);
        }
    }

    #[test]
    fn parses_worker_grpc_tls_flags() {
        let parsed = Args::try_parse_from([
            "sumex-worker",
            "--grpc-tls-cert",
            "/tmp/w.crt",
            "--grpc-tls-key",
            "/tmp/w.key",
            "--grpc-ca-cert",
            "/tmp/ca.crt",
            "--grpc-tls-domain",
            "control-plane.sumex.svc",
        ])
        .unwrap();
        let opts = worker_grpc_tls_options(&parsed);
        assert!(opts.is_enabled());
        assert!(opts.has_identity());
        assert_eq!(opts.domain_name.as_deref(), Some("control-plane.sumex.svc"));
    }

    #[test]
    fn issue_200_worker_defaults_loopback_enforces_auth_and_warns_secret_argv() {
        let defaults = Args::try_parse_from(["sumex-worker"]).unwrap();
        assert_eq!(defaults.listen_addr, "127.0.0.1:50052".parse().unwrap());
        assert!(!defaults.allow_unauthenticated);

        let loop_addr = "127.0.0.1:50052".parse().unwrap();
        let any_addr = "0.0.0.0:50052".parse().unwrap();
        assert!(validate_worker_listener_auth(loop_addr, None, false, false).is_ok());
        assert!(validate_worker_listener_auth(any_addr, None, false, false).is_err());
        assert!(validate_worker_listener_auth(any_addr, Some("tok"), false, false).is_ok());
        assert!(validate_worker_listener_auth(any_addr, None, true, false).is_ok());
        assert!(validate_worker_listener_auth(any_addr, None, false, true).is_ok());

        let argv = vec!["sumex-worker".to_string(), "--auth-token=val".to_string()];
        assert_eq!(detect_worker_cli_secret_flags(&argv), vec!["--auth-token"]);
        assert!(detect_worker_cli_secret_flags(&["sumex-worker".to_string()]).is_empty());
    }

    #[tokio::test]
    async fn issue_206_worker_registers_heartbeats_and_drains_gracefully_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let cas = sumex_core::CasStore::open(dir.path().join("cas"))
            .await
            .unwrap();
        let registry = Arc::new(sumex_server::cluster::WorkerRegistry::new(cas, 30_000));
        let reg_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reg_addr = reg_listener.local_addr().unwrap();
        let reg_svc = pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
            sumex_server::cluster::WorkerRegistryGrpcService::new(registry.clone()),
        );
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(reg_listener);
            let _ = Server::builder()
                .add_service(reg_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        let cp_url = format!("http://{reg_addr}");
        let mut args = Args::parse_from([
            "sumex-worker",
            "--worker-id",
            "cov-worker-1",
            "--listen-addr",
            "127.0.0.1:0",
            "--control-plane-url",
            &cp_url,
            "--heartbeat-secs",
            "1",
            "--drain-timeout-secs",
            "2",
            "--runner",
            "local",
        ]);
        args.data_dir = dir.path().join("worker-data");
        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(run_worker_with_shutdown(args, Some(rx)));

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if registry.snapshot().total_workers == 1 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "worker failed to register within 5s"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            registry.snapshot().total_workers,
            0,
            "worker must deregister during graceful drain"
        );
    }

    #[tokio::test]
    async fn issue_206_worker_register_retry_exits_on_shutdown_and_helpers_cover_fallbacks() {
        let dir = tempfile::tempdir().unwrap();
        let l1 = Arc::new(L1CasStore::open(dir.path().join("l1")).unwrap());
        let node =
            WorkerNodeServiceImpl::new("w-retry".into(), Arc::new(LocalIsolatedRunner), l1, 2);
        let req = pb::RegisterWorkerRequest::default();

        // Pre-triggered shutdown returns None immediately without connecting.
        let (_tx1, rx1) = tokio::sync::watch::channel(true);
        let mut opt_rx1 = Some(rx1);
        assert!(
            register_with_retry("http://127.0.0.1:1", &req, &node, None, None, &mut opt_rx1)
                .await
                .is_none()
        );

        // Shutdown triggered during retry sleep exits promptly.
        let (tx2, rx2) = tokio::sync::watch::channel(false);
        let mut opt_rx2 = Some(rx2);
        let tx_bg = tx2.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = tx_bg.send(true);
        });
        assert!(
            tokio::time::timeout(
                Duration::from_secs(2),
                register_with_retry("http://127.0.0.1:1", &req, &node, None, None, &mut opt_rx2)
            )
            .await
            .unwrap()
            .is_none()
        );

        // build_worker_extra_env covers disabled and enabled modes.
        let disabled = build_worker_extra_env(dir.path(), None, true, false).unwrap();
        assert!(disabled.is_empty());
        let enabled = build_worker_extra_env(dir.path(), None, false, false).unwrap();
        assert!(!enabled.is_empty());

        // detect_worker_capacities returns positive values.
        let (vcpus, mem_mb) = detect_worker_capacities(Some(3), Some(768), 2);
        assert_eq!((vcpus, mem_mb), (3, 768));
        let (auto_vcpus, auto_mem) = detect_worker_capacities(None, None, 2);
        assert!(auto_vcpus >= 1);
        assert!(auto_mem >= 256);
    }

    #[test]
    fn issue_226_parses_psi_loadavg_and_memory_headroom() {
        let psi = "some avg10=12.34 avg60=5.00 avg300=1.00 total=99\nfull avg10=4.56 avg60=1.00\n";
        assert_eq!(parse_psi_some_avg10(psi), Some(12.34));
        assert_eq!(parse_psi_some_avg10("full avg10=4.56\n"), None);
        assert_eq!(parse_psi_some_avg10("some avg10=-1.0\n"), None);
        assert_eq!(parse_psi_some_avg10("some avg10=NaN\n"), None);
        assert_eq!(parse_psi_some_avg10(""), None);

        assert_eq!(parse_loadavg_1m("3.25 2.10 1.00 1/200 1234\n"), Some(3.25));
        assert_eq!(parse_loadavg_1m("-0.5 0.0 0.0"), None);
        assert_eq!(parse_loadavg_1m("inf 0.0 0.0"), None);
        assert_eq!(parse_loadavg_1m(""), None);

        assert_eq!(
            compute_memory_headroom_bytes(Some("4096\n"), Some("1024\n"), None, None),
            (3072, 4096)
        );
        // cgroup v2 inactive_file exclusion: 6 GiB limit, 5.3 GiB current, 2.6 GiB inactive_file
        let gib = 1024u64 * 1024 * 1024;
        let max_6g = format!("{}\n", 6 * gib);
        let cur_5_3g = format!("{}\n", (53 * gib) / 10);
        let stat_v2 = format!(
            "anon 345780224\nfile 5208383488\ninactive_file {}\n",
            (26 * gib) / 10
        );
        assert_eq!(
            compute_memory_headroom_bytes(Some(&max_6g), Some(&cur_5_3g), Some(&stat_v2), None),
            ((33 * gib) / 10, 6 * gib)
        );
        // cgroup v1 fallback to total_inactive_file
        let stat_v1 = "cache 1024\ntotal_inactive_file 512\n";
        assert_eq!(
            compute_memory_headroom_bytes(Some("4096\n"), Some("2048\n"), Some(stat_v1), None),
            (2560, 4096)
        );
        // inactive_file preferred over total_inactive_file
        let stat_both = "total_inactive_file 1000\ninactive_file 256\n";
        assert_eq!(parse_cgroup_inactive_file_bytes(stat_both), 256);
        assert_eq!(
            compute_memory_headroom_bytes(Some("4096\n"), Some("2048\n"), Some(stat_both), None),
            (2304, 4096)
        );
        // racy inactive_file > memory.current saturates cleanly to (max_bytes, max_bytes)
        assert_eq!(
            compute_memory_headroom_bytes(
                Some("4096\n"),
                Some("1024\n"),
                Some("inactive_file 9999\n"),
                None
            ),
            (4096, 4096)
        );
        // malformed/empty memory.stat yields 0 reclaimable
        assert_eq!(
            parse_cgroup_inactive_file_bytes("inactive_file notanumber\n\n"),
            0
        );
        assert_eq!(
            compute_memory_headroom_bytes(
                Some("4096\n"),
                Some("1024\n"),
                Some("inactive_file nope\n"),
                None
            ),
            (3072, 4096)
        );
        let meminfo = "MemTotal:       8000 kB\nMemFree:        1000 kB\nMemAvailable:   3000 kB\n";
        assert_eq!(
            compute_memory_headroom_bytes(
                Some("max\n"),
                Some("1024\n"),
                Some(&stat_v2),
                Some(meminfo)
            ),
            (3000 * 1024, 8000 * 1024)
        );
        assert_eq!(
            compute_memory_headroom_bytes(Some("0\n"), Some("0\n"), None, Some(meminfo)),
            (3000 * 1024, 8000 * 1024)
        );
        let cgroup_cap = format!("{}\n", 1u64 << 50);
        assert_eq!(
            compute_memory_headroom_bytes(Some(&cgroup_cap), Some("0\n"), None, Some(meminfo)),
            (3000 * 1024, 8000 * 1024)
        );
        assert_eq!(
            compute_memory_headroom_bytes(None, None, None, None),
            (0, 0)
        );

        let dir = tempfile::tempdir().unwrap();
        let sample = sample_worker_pressure(dir.path(), 4096);
        assert_eq!(sample.cargo_target_bytes, 4096);
        assert!(sample.disk_total_bytes > 0);
        assert!(sample.disk_available_bytes <= sample.disk_total_bytes);
        let min_host_vcpus =
            u32::try_from(std::thread::available_parallelism().map_or(1, |n| n.get())).unwrap_or(1);
        assert!(sample.host_vcpus >= min_host_vcpus);
    }

    #[test]
    fn issue_330_parses_host_vcpus_from_cpu_list_and_cpuinfo() {
        assert_eq!(parse_linux_cpu_list_count("0-31"), Some(32));
        assert_eq!(parse_linux_cpu_list_count("0"), Some(1));
        assert_eq!(parse_linux_cpu_list_count("3-3"), Some(1));
        assert_eq!(parse_linux_cpu_list_count("0,2-3,5"), Some(4));
        assert_eq!(parse_linux_cpu_list_count("0-1,4"), Some(3));
        assert_eq!(parse_linux_cpu_list_count(""), None);
        assert_eq!(parse_linux_cpu_list_count(" \n"), None);
        assert_eq!(parse_linux_cpu_list_count("0,,1"), None);
        assert_eq!(parse_linux_cpu_list_count("0,"), None);
        assert_eq!(parse_linux_cpu_list_count("5-3"), None);
        assert_eq!(parse_linux_cpu_list_count("abc"), None);
        assert_eq!(parse_linux_cpu_list_count("0-abc"), None);

        assert_eq!(
            parse_proc_cpuinfo_count("processor\t: 0\nmodel name : x\nprocessor : 1\n"),
            Some(2)
        );
        assert_eq!(parse_proc_cpuinfo_count(""), None);
        assert_eq!(parse_proc_cpuinfo_count("model name : x\nno colon\n"), None);

        assert_eq!(
            resolve_host_vcpus(Some("0-31"), Some("processor : 0\n"), Some(8)),
            32
        );
        assert_eq!(
            resolve_host_vcpus(Some("bad"), Some("processor : 0\nprocessor : 1\n"), Some(8)),
            2
        );
        assert_eq!(resolve_host_vcpus(None, None, Some(8)), 8);
        assert_eq!(resolve_host_vcpus(None, None, None), 0);
        assert_eq!(resolve_host_vcpus(None, None, Some(usize::MAX)), 0);
    }

    #[test]
    fn issue_226_gc_helpers_classify_locks_dirs_mtimes_and_config() {
        assert!(matches!(
            classify_try_lock_error(std::fs::TryLockError::WouldBlock),
            SlotLockStatus::Active
        ));
        assert!(matches!(
            classify_try_lock_error(std::fs::TryLockError::Error(std::io::Error::from(
                std::io::ErrorKind::Unsupported
            ))),
            SlotLockStatus::Unlocked(None)
        ));
        assert!(matches!(
            classify_try_lock_error(std::fs::TryLockError::Error(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied
            ))),
            SlotLockStatus::Active
        ));

        let dir = tempfile::tempdir().unwrap();
        assert!(is_real_dir(dir.path()));
        let reg_file = dir.path().join("file.txt");
        std::fs::write(&reg_file, b"hi").unwrap();
        assert!(!is_real_dir(&reg_file));
        assert!(!is_real_dir(&dir.path().join("missing")));
        assert!(matches!(
            acquire_idle_slot_lock(&dir.path().join("missing.lock")),
            SlotLockStatus::Unlocked(Some(_))
        ));
        // Passing a directory path yields EISDIR on write open -> Active (not NotFound).
        assert!(matches!(
            acquire_idle_slot_lock(dir.path()),
            SlotLockStatus::Active
        ));
        #[cfg(unix)]
        {
            let link = dir.path().join("dir-link");
            std::os::unix::fs::symlink(dir.path(), &link).unwrap();
            assert!(!is_real_dir(&link));
        }

        let mtime_dir = dir.path().join("mtimes");
        std::fs::create_dir_all(&mtime_dir).unwrap();
        let base_t = SystemTime::now();
        let t_old = base_t - Duration::from_secs(500);
        let t_new = base_t + Duration::from_secs(60);
        let t_mid = base_t + Duration::from_secs(10);
        for (name, ts) in [("old", t_old), ("new", t_new), ("mid", t_mid)] {
            let f = std::fs::File::create(mtime_dir.join(name)).unwrap();
            f.set_modified(ts).unwrap();
        }
        let (_, newest) = dir_size_and_mtime(&mtime_dir);
        assert_eq!(newest, t_new);

        let args_disabled = Args::parse_from(["sumex-worker"]);
        assert!(resolve_cargo_target_gc_config(&args_disabled).is_none());
        let args_no_cache = Args::parse_from([
            "sumex-worker",
            "--share-cargo-target",
            "--no-toolchain-cache",
        ]);
        assert!(resolve_cargo_target_gc_config(&args_no_cache).is_none());
        let args_enabled = Args::parse_from([
            "sumex-worker",
            "--share-cargo-target",
            "--max-cargo-target-gb",
            "2",
        ]);
        let (_, max_bytes, _, _) = resolve_cargo_target_gc_config(&args_enabled).unwrap();
        assert_eq!(max_bytes, 2 * BYTES_PER_GIB);
    }

    #[test]
    fn issue_226_cargo_target_gc_respects_locks_priority_age_lru_and_symlinks() {
        let parsed = Args::try_parse_from([
            "sumex-worker",
            "--max-cargo-target-gb",
            "12",
            "--cargo-target-gc-interval-secs",
            "60",
            "--cargo-target-idle-max-age-secs",
            "3600",
        ])
        .unwrap();
        assert_eq!(parsed.max_cargo_target_gb, 12);
        assert_eq!(parsed.cargo_target_gc_interval_secs, 60);
        assert_eq!(parsed.cargo_target_idle_max_age_secs, 3600);

        let dir = tempfile::tempdir().unwrap();
        let cargo_root = dir.path().join("cargo-target");
        let outside_dir = dir.path().join("outside");
        std::fs::create_dir_all(&cargo_root).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_file = outside_dir.join("keep.txt");
        std::fs::write(&outside_file, vec![b'x'; 200]).unwrap();

        // Active locked slot must never be touched.
        let active_scope = cargo_root.join("repo-active");
        let active_slot = active_scope.join("slot-0");
        std::fs::create_dir_all(&active_slot).unwrap();
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(active_scope.join(".slot-0.lock"))
            .unwrap();
        lock_file.try_lock().unwrap();
        std::fs::write(active_slot.join("active.bin"), vec![b'a'; 1000]).unwrap();

        // Idle slot with llvm-cov-target (priority 0) + regular artifact (priority 1).
        let idle_scope = cargo_root.join("ws-idle");
        let idle_slot = idle_scope.join("slot-0");
        let cov_dir = idle_slot.join("llvm-cov-target");
        std::fs::create_dir_all(&cov_dir).unwrap();
        std::fs::write(cov_dir.join("cov.bin"), vec![b'c'; 600]).unwrap();
        std::fs::write(idle_slot.join("build.bin"), vec![b'b'; 500]).unwrap();

        // Non-numeric slot-abc directory must be ignored by slot scanner.
        let non_numeric_slot = idle_scope.join("slot-abc");
        std::fs::create_dir_all(&non_numeric_slot).unwrap();
        std::fs::write(non_numeric_slot.join("ignore.bin"), vec![b'z'; 10]).unwrap();

        // Dedicated scope for lock/notes cleanup (no slot-abc left behind).
        let cleanup_scope = cargo_root.join("ws-cleanup");
        let cleanup_slot = cleanup_scope.join("slot-0");
        std::fs::create_dir_all(&cleanup_slot).unwrap();
        std::fs::write(cleanup_slot.join("clean.bin"), vec![b'k'; 100]).unwrap();
        let cleanup_lock = cleanup_scope.join(".slot-0.lock");
        std::fs::write(&cleanup_lock, b"").unwrap();
        let slot_notes = cleanup_scope.join(".slot-notes");
        std::fs::write(&slot_notes, b"keep").unwrap();
        let keep_lock = cleanup_scope.join("keep.lock");
        std::fs::write(&keep_lock, b"keep").unwrap();

        // Legacy top-level directory.
        let legacy_dir = cargo_root.join("debug");
        std::fs::create_dir_all(&legacy_dir).unwrap();
        std::fs::write(legacy_dir.join("leg.bin"), vec![b'l'; 400]).unwrap();

        // Symlink pointing outside must never be followed or delete target.
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_dir, cargo_root.join("escape-link")).unwrap();

        let now = SystemTime::now();
        // Zero quota + zero age, and exact-fit quota + zero age must prune nothing.
        let noop_zero =
            sweep_cargo_target_dir(&cargo_root, 0, Duration::from_secs(0), now, &|_| true);
        assert_eq!(noop_zero.entries_removed, 0);
        assert_eq!(noop_zero.bytes_before, 2618);
        let noop_exact =
            sweep_cargo_target_dir(&cargo_root, 2618, Duration::from_secs(0), now, &|_| true);
        assert_eq!(noop_exact.entries_removed, 0);
        assert_eq!(noop_exact.bytes_after, 2618);

        // Quota forces pruning llvm-cov-target first, leaving active (1000) + build (500) + slot-abc (10) + clean (100) + notes/keep (8) + legacy (400) = 2018.
        let rep = sweep_cargo_target_dir(&cargo_root, 2060, Duration::from_secs(0), now, &|_| true);
        assert_eq!(rep.active_skipped, 1);
        assert_eq!(rep.bytes_before, 2618);
        assert!(!cov_dir.exists(), "llvm-cov-target must be pruned first");
        assert!(idle_slot.exists());
        assert!(non_numeric_slot.exists());
        assert!(cleanup_slot.exists());
        assert!(legacy_dir.exists());
        assert!(active_slot.join("active.bin").exists());
        assert!(outside_file.exists());
        assert_eq!(rep.bytes_after, 2018);
        assert_eq!(rep.bytes_reclaimed, 600);
        assert_eq!(rep.entries_removed, 1);

        // Exact cutoff boundary: mtime == cutoff must NOT be pruned; cutoff - 1s MUST be pruned.
        let legacy_mtime = dir_size_and_mtime(&legacy_dir).1;
        let idle_mtime = dir_size_and_mtime(&idle_slot).1;
        let cleanup_mtime = dir_size_and_mtime(&cleanup_slot).1;
        let non_numeric_mtime = dir_size_and_mtime(&non_numeric_slot).1;
        let min_idle_mtime = legacy_mtime.min(idle_mtime).min(cleanup_mtime);
        let max_idle_mtime = legacy_mtime
            .max(idle_mtime)
            .max(cleanup_mtime)
            .max(non_numeric_mtime);
        let at_cutoff = sweep_cargo_target_dir(
            &cargo_root,
            0,
            Duration::from_secs(3600),
            min_idle_mtime + Duration::from_secs(3600),
            &|_| true,
        );
        assert_eq!(at_cutoff.entries_removed, 0);
        assert!(legacy_dir.exists());
        assert!(idle_slot.exists());
        assert!(cleanup_slot.exists());

        let age_rep = sweep_cargo_target_dir(
            &cargo_root,
            0,
            Duration::from_secs(3600),
            max_idle_mtime + Duration::from_secs(3601),
            &|_| true,
        );
        assert_eq!(age_rep.active_skipped, 1);
        assert!(!idle_slot.exists());
        assert!(
            non_numeric_slot.exists(),
            "non-numeric slot-abc must remain untouched"
        );
        assert!(!cleanup_slot.exists());
        assert!(!cleanup_lock.exists(), ".slot-0.lock must be cleaned up");
        assert!(slot_notes.exists(), ".slot-notes must be kept");
        assert!(keep_lock.exists(), "keep.lock must be kept");
        assert!(!legacy_dir.exists());
        assert!(active_slot.join("active.bin").exists());
        assert!(outside_file.exists());
        assert_eq!(age_rep.bytes_after, 1018);

        let _ = lock_file.unlock();
    }

    #[test]
    fn ops_c2_gc_coordinates_overlay_eviction_skips_merged_and_preserves_locked_slot_locks() {
        let root = tempfile::tempdir().unwrap();
        let cargo_root = root.path().join("cargo-target");
        let scope = cargo_root.join("repo-overlay");
        let slot0 = scope.join("slot-0");
        let cov_dir = slot0.join("llvm-cov-target");
        let overlay_upper = slot0.join(".overlay/tmp1/upper");
        let overlay_merged = slot0.join(".overlay/tmp1/merged");
        std::fs::create_dir_all(&cov_dir).unwrap();
        std::fs::create_dir_all(&overlay_upper).unwrap();
        std::fs::create_dir_all(&overlay_merged).unwrap();
        std::fs::write(cov_dir.join("cov.bin"), vec![b'c'; 10]).unwrap();
        std::fs::write(overlay_upper.join("u.bin"), vec![b'u'; 20]).unwrap();
        std::fs::write(overlay_merged.join("lower.bin"), vec![b'm'; 500]).unwrap();
        // Sizing counts upper (20) + cov (10) = 30, skipping .overlay/tmp1/merged (500).
        assert_eq!(dir_size_and_mtime(&slot0).0, 30);

        let released = std::cell::RefCell::new(Vec::<PathBuf>::new());
        let future = SystemTime::now() + Duration::from_secs(7200);
        // When release_slot returns false, slot-0 must stay intact while llvm-cov-target is pruned.
        let blocked = sweep_cargo_target_dir(
            &cargo_root,
            0,
            Duration::from_secs(3600),
            future,
            &|slot_dir| {
                released.borrow_mut().push(slot_dir.to_path_buf());
                false
            },
        );
        assert_eq!(released.borrow().as_slice(), std::slice::from_ref(&slot0));
        assert!(
            !cov_dir.exists(),
            "llvm-cov-target does not require overlay eviction"
        );
        assert!(
            slot0.exists(),
            "slot-0 must not be deleted when unmount fails"
        );
        assert_eq!(blocked.entries_removed, 1);

        // When release_slot returns true, slot-0 is removed cleanly.
        released.borrow_mut().clear();
        let ok = sweep_cargo_target_dir(
            &cargo_root,
            0,
            Duration::from_secs(3600),
            future,
            &|slot_dir| {
                released.borrow_mut().push(slot_dir.to_path_buf());
                true
            },
        );
        assert_eq!(released.borrow().as_slice(), std::slice::from_ref(&slot0));
        assert!(!slot0.exists());
        assert_eq!(ok.entries_removed, 1);

        // An orphan locked .slot-0.lock (no slot-0 dir) must not be unlinked and scope stays alive.
        let locked_scope = cargo_root.join("repo-locked-orphan");
        std::fs::create_dir_all(&locked_scope).unwrap();
        let orphan_lock_path = locked_scope.join(".slot-0.lock");
        let orphan_lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&orphan_lock_path)
            .unwrap();
        orphan_lock.try_lock().unwrap();
        sweep_cargo_target_dir(&cargo_root, 0, Duration::from_secs(3600), future, &|_| true);
        assert!(orphan_lock_path.exists());
        assert!(locked_scope.exists());
        let _ = orphan_lock.unlock();

        // Once unlocked and slot-0 absent, lock and scope are removed.
        sweep_cargo_target_dir(&cargo_root, 0, Duration::from_secs(3600), future, &|_| true);
        assert!(!orphan_lock_path.exists());
        assert!(!locked_scope.exists());

        // Helper rejects non-numeric and malformed lock names.
        assert_eq!(
            sumex_runner::parse_cargo_slot_lock_id(".slot-0.lock"),
            Some("0")
        );
        assert_eq!(
            sumex_runner::parse_cargo_slot_lock_id(".slot-42.lock"),
            Some("42")
        );
        assert_eq!(sumex_runner::parse_cargo_slot_lock_id(".slot-.lock"), None);
        assert_eq!(
            sumex_runner::parse_cargo_slot_lock_id(".slot-abc.lock"),
            None
        );
        assert_eq!(sumex_runner::parse_cargo_slot_lock_id("keep.lock"), None);

        // Unlinked/replaced fd fails acquire_idle_slot_lock inode check.
        let stale_path = root.path().join(".slot-stale.lock");
        let stale_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&stale_path)
            .unwrap();
        std::fs::remove_file(&stale_path).unwrap();
        assert!(!sumex_runner::file_matches_path_inode(
            &stale_file,
            &stale_path
        ));
        assert!(matches!(
            acquire_idle_slot_lock(&stale_path),
            SlotLockStatus::Unlocked(Some(_))
        ));
    }

    #[test]
    fn perf_c1_worker_parses_l1_cas_max_gb_flag() {
        let def = Args::try_parse_from(["sumex-worker"]).unwrap();
        assert_eq!(def.l1_cas_max_gb, 10);
        assert_eq!(
            resolve_l1_cas_max_bytes(def.l1_cas_max_gb),
            10 * BYTES_PER_GIB
        );

        let zero = Args::try_parse_from(["sumex-worker", "--l1-cas-max-gb", "0"]).unwrap();
        assert_eq!(zero.l1_cas_max_gb, 0);
        assert_eq!(resolve_l1_cas_max_bytes(zero.l1_cas_max_gb), 0);

        let custom = Args::try_parse_from(["sumex-worker", "--l1-cas-max-gb", "25"]).unwrap();
        assert_eq!(custom.l1_cas_max_gb, 25);
        assert_eq!(
            resolve_l1_cas_max_bytes(custom.l1_cas_max_gb),
            25 * BYTES_PER_GIB
        );

        assert!(!should_start_gc_task(false, 0));
        assert!(should_start_gc_task(true, 0));
        assert!(should_start_gc_task(false, 1));
        assert!(should_start_gc_task(true, 1));
    }

    #[test]
    fn issue_69_worker_parses_kernel_isolation_flags_and_defaults() {
        let def = resolve_kernel_sandbox_config(None, KernelIsolationMode::BestEffort, false, None);
        assert_eq!(def.mode, KernelIsolationMode::BestEffort);
        assert!(def.is_enabled());

        let local_def = resolve_kernel_sandbox_config(None, KernelIsolationMode::Off, false, None);
        assert_eq!(local_def.mode, KernelIsolationMode::Off);
        assert!(!local_def.is_enabled());

        let parsed = Args::try_parse_from([
            "sumex-worker",
            "--runner",
            "overlay",
            "--kernel-isolation",
            "strict",
            "--sandbox-isolate-network",
            "--sandbox-cgroup-parent",
            "/sys/fs/cgroup/sumex",
        ])
        .expect("worker kernel isolation args");
        let cfg = resolve_kernel_sandbox_config(
            parsed.kernel_isolation,
            KernelIsolationMode::BestEffort,
            parsed.sandbox_isolate_network,
            parsed.sandbox_cgroup_parent,
        );
        assert_eq!(cfg.mode, KernelIsolationMode::Strict);
        assert!(cfg.isolate_network);
        assert_eq!(
            cfg.cgroup_parent,
            Some(PathBuf::from("/sys/fs/cgroup/sumex"))
        );

        let forced_off = resolve_kernel_sandbox_config(
            Some(KernelIsolationArg::Off),
            KernelIsolationMode::BestEffort,
            false,
            None,
        );
        assert_eq!(forced_off.mode, KernelIsolationMode::Off);

        let forced_be = resolve_kernel_sandbox_config(
            Some(KernelIsolationArg::BestEffort),
            KernelIsolationMode::Off,
            false,
            None,
        );
        assert_eq!(forced_be.mode, KernelIsolationMode::BestEffort);
        assert!(
            kernel_sandbox_startup_capabilities(&sumex_runner::KernelSandboxConfig::off())
                .is_none()
        );
        assert!(
            kernel_sandbox_startup_capabilities(&sumex_runner::KernelSandboxConfig::best_effort())
                .is_some()
        );
    }

    #[test]
    fn issue_246_worker_parses_and_validates_cargo_target_seed_flags() {
        let none_args = Args::try_parse_from(["sumex-worker"]).expect("default worker args");
        assert!(
            resolve_cargo_target_seed_config(&none_args)
                .unwrap()
                .is_none()
        );

        let bad_mode = Args::try_parse_from([
            "sumex-worker",
            "--share-cargo-target",
            "--cargo-target-seed-dir",
            "/var/cache/seed",
            "--cargo-target-seed-mode",
            "rw-unsafe",
        ])
        .expect("parse args with invalid mode");
        let err = resolve_cargo_target_seed_config(&bad_mode).unwrap_err();
        assert!(err.to_string().contains("rw-unsafe"));

        let no_share =
            Args::try_parse_from(["sumex-worker", "--cargo-target-seed-dir", "/var/cache/seed"])
                .expect("parse args without share");
        assert!(
            resolve_cargo_target_seed_config_with_fp(&no_share, || {
                panic!("must not probe rustc when --share-cargo-target is false")
            })
            .unwrap()
            .is_none()
        );

        let no_tc = Args::try_parse_from([
            "sumex-worker",
            "--share-cargo-target",
            "--no-toolchain-cache",
            "--cargo-target-seed-dir",
            "/var/cache/seed",
        ])
        .expect("parse args with --no-toolchain-cache");
        assert!(
            resolve_cargo_target_seed_config_with_fp(&no_tc, || {
                panic!("must not probe rustc when --no-toolchain-cache is set")
            })
            .unwrap()
            .is_none()
        );

        let no_fp = Args::try_parse_from([
            "sumex-worker",
            "--share-cargo-target",
            "--cargo-target-seed-dir",
            "/var/cache/seed",
        ])
        .expect("parse args without fp");
        assert!(
            resolve_cargo_target_seed_config_with_fp(&no_fp, || None)
                .unwrap()
                .is_none()
        );

        let valid = Args::try_parse_from([
            "sumex-worker",
            "--share-cargo-target",
            "--cargo-target-seed-dir",
            "/var/cache/seed",
            "--cargo-target-seed-mode",
            "overlay",
            "--cargo-target-seed-max-copy-mb",
            "512",
        ])
        .expect("valid seed args");
        let cfg = resolve_cargo_target_seed_config_with_fp(&valid, || {
            Some("rustc-0123456789abcdef".into())
        })
        .unwrap()
        .expect("seed config expected");
        assert_eq!(cfg.seed_root, PathBuf::from("/var/cache/seed"));
        assert_eq!(cfg.mode, CargoTargetSeedMode::OverlayOnly);
        assert_eq!(cfg.max_copy_bytes, 512 * 1024 * 1024);
        assert_eq!(cfg.toolchain_fingerprint, "rustc-0123456789abcdef");

        let live_cfg = resolve_cargo_target_seed_config(&valid)
            .unwrap()
            .expect("live rustc seed config expected");
        assert!(live_cfg.toolchain_fingerprint.starts_with("rustc-"));
    }

    #[test]
    fn wave_a2_worker_token_flag_and_control_plane_allowlist_validation() {
        let argv = vec!["sumex-worker".into(), "--worker-auth-token=secret".into()];
        assert_eq!(
            detect_worker_cli_secret_flags(&argv),
            vec!["--worker-auth-token"]
        );
        let non_loopback: SocketAddr = "0.0.0.0:50052".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:50052".parse().unwrap();
        assert!(validate_worker_control_plane_allowlist(non_loopback, None, &[], false).is_err());
        assert!(validate_worker_control_plane_allowlist(non_loopback, None, &[], true).is_ok());
        assert!(validate_worker_control_plane_allowlist(loopback, None, &[], false).is_ok());
        assert!(
            validate_worker_control_plane_allowlist(
                non_loopback,
                Some("http://cp:50051"),
                &[],
                false
            )
            .is_ok()
        );
        assert!(
            validate_worker_control_plane_allowlist(
                non_loopback,
                None,
                &["http://cp:50051".into()],
                false
            )
            .is_ok()
        );
        assert!(should_require_allowed_control_plane(
            non_loopback.ip(),
            false
        ));
        assert!(!should_require_allowed_control_plane(
            non_loopback.ip(),
            true
        ));
        assert!(!should_require_allowed_control_plane(loopback.ip(), false));
        assert!(!should_require_allowed_control_plane(loopback.ip(), true));
    }

    #[test]
    fn issue_355_worker_decouples_sccache_remote_token() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_bin = tmp.path().join("fake-sccache");
        std::fs::write(&fake_bin, b"#!/bin/sh\n").unwrap();
        let worker_tok = format!("wk_{}", "w".repeat(20));
        let sc_tok = format!("sc_{}", "s".repeat(20));

        let argv = vec!["sumex-worker".into(), "--sccache-remote-token=val".into()];
        assert_eq!(
            detect_worker_cli_secret_flags(&argv),
            vec!["--sccache-remote-token"]
        );

        let no_url =
            Args::try_parse_from(["sumex-worker", "--sccache-remote-token", &sc_tok]).unwrap();
        assert!(
            resolve_sccache_config_with(&no_url, None, None)
                .unwrap_err()
                .to_string()
                .contains("--sccache-remote-token requires --sccache-remote-url")
        );

        let bad_tok = Args::try_parse_from([
            "sumex-worker",
            "--sccache-bin",
            fake_bin.to_str().unwrap(),
            "--sccache-remote-url",
            "http://127.0.0.1:8080/cache/sccache",
            "--sccache-remote-token",
            "bad\ntok",
        ])
        .unwrap();
        assert!(resolve_sccache_config_with(&bad_tok, Some(&worker_tok), None).is_err());

        let dedicated = Args::try_parse_from([
            "sumex-worker",
            "--sccache-bin",
            fake_bin.to_str().unwrap(),
            "--sccache-remote-url",
            "http://127.0.0.1:8080/cache/sccache",
            "--sccache-remote-token",
            &sc_tok,
        ])
        .unwrap();
        let cfg = resolve_sccache_config_with(&dedicated, Some(&worker_tok), None)
            .unwrap()
            .expect("sccache config");
        assert_eq!(
            cfg.remote.as_ref().and_then(|r| r.bearer_token.as_deref()),
            Some(sc_tok.as_str())
        );

        // Issue #403: omitting --sccache-remote-token while worker auth is enabled must fail closed
        // instead of reusing the worker gRPC bearer token.
        let missing_tok = Args::try_parse_from([
            "sumex-worker",
            "--sccache-bin",
            fake_bin.to_str().unwrap(),
            "--sccache-remote-url",
            "http://127.0.0.1:8080/cache/sccache",
        ])
        .unwrap();
        let err = resolve_sccache_config_with(&missing_tok, Some(&worker_tok), None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("SUMEX_WORKER_SCCACHE_REMOTE_TOKEN"),
            "unexpected error: {err}"
        );

        // Unauthenticated dev mode (no worker bearer token) keeps bearer_token = None.
        let unauth_cfg = resolve_sccache_config_with(&missing_tok, None, None)
            .unwrap()
            .expect("unauth sccache config");
        assert_eq!(
            unauth_cfg
                .remote
                .as_ref()
                .and_then(|r| r.bearer_token.as_deref()),
            None
        );
    }

    #[tokio::test]
    async fn issue_355_worker_rejects_whitespace_sccache_remote_token_at_startup() {
        let dir = tempfile::tempdir().unwrap();
        let mut args = Args::parse_from([
            "sumex-worker",
            "--worker-id",
            "ws-sc-tok",
            "--listen-addr",
            "127.0.0.1:0",
            "--control-plane-url",
            "http://127.0.0.1:8080",
            "--sccache-remote-url",
            "http://127.0.0.1:8080/cache/sccache",
            "--sccache-remote-token",
            "   ",
        ]);
        args.data_dir = dir.path().join("w-data");
        assert!(run_worker_with_shutdown(args, None).await.is_err());
    }

    #[test]
    fn issue_273_worker_parses_and_validates_sccache_and_seed_publish_flags() {
        let defaults = Args::try_parse_from(["sumex-worker"]).unwrap();
        assert!(defaults.sccache_dir.is_none());
        assert_eq!(defaults.sccache_bin, PathBuf::from("sccache"));
        assert_eq!(defaults.sccache_max_size, "10G");
        assert!(!defaults.sccache_read_only);
        assert!(defaults.cargo_target_seed_publish_dir.is_none());
        assert_eq!(defaults.cargo_target_seed_publish_min_interval_secs, 300);
        assert!(
            resolve_sccache_config_with(&defaults, None, None)
                .unwrap()
                .is_none()
        );
        assert!(
            resolve_cargo_target_seed_publish_config(&defaults)
                .unwrap()
                .is_none()
        );

        let bad_size = Args::try_parse_from([
            "sumex-worker",
            "--sccache-dir",
            "/var/cache/sccache",
            "--sccache-max-size",
            "0G",
        ])
        .unwrap();
        assert!(
            resolve_sccache_config_with(&bad_size, None, None)
                .unwrap_err()
                .to_string()
                .contains("0G")
        );

        let tmp = tempfile::tempdir().unwrap();
        let missing_bin = Args::try_parse_from([
            "sumex-worker",
            "--sccache-dir",
            "/var/cache/sccache",
            "--sccache-bin",
            "missing-sccache-bin",
        ])
        .unwrap();
        assert!(
            resolve_sccache_config_with(&missing_bin, None, Some(&tmp.path().to_string_lossy()))
                .unwrap()
                .is_none()
        );

        let fake_bin = tmp.path().join("fake-sccache");
        std::fs::write(&fake_bin, b"#!/bin/sh\n").unwrap();
        let valid_sc = Args::try_parse_from([
            "sumex-worker",
            "--sccache-dir",
            "/var/cache/sccache",
            "--sccache-bin",
            fake_bin.to_str().unwrap(),
            "--sccache-max-size",
            " 20GiB ",
            "--sccache-read-only",
        ])
        .unwrap();
        let sc_cfg = resolve_sccache_config_with(&valid_sc, None, None)
            .unwrap()
            .expect("sccache config expected");
        assert_eq!(sc_cfg.binary, fake_bin);
        assert_eq!(sc_cfg.cache_dir, Some(PathBuf::from("/var/cache/sccache")));
        assert_eq!(sc_cfg.max_size, "20GiB");
        assert!(sc_cfg.force_read_only);

        let live_sc_cfg = resolve_sccache_config(&valid_sc, None)
            .unwrap()
            .expect("live sccache config expected");
        assert_eq!(live_sc_cfg.binary, fake_bin);
        assert_eq!(
            live_sc_cfg.cache_dir,
            Some(PathBuf::from("/var/cache/sccache"))
        );

        // Issue #309: zero-PVC remote WebDAV flags + persistent daemon validation.
        let persistent_only =
            Args::try_parse_from(["sumex-worker", "--sccache-persistent-daemon"]).unwrap();
        assert!(
            resolve_sccache_config_with(&persistent_only, None, None)
                .unwrap()
                .is_none()
        );
        let prefix_no_url =
            Args::try_parse_from(["sumex-worker", "--sccache-remote-key-prefix", "rust/v1"])
                .unwrap();
        assert!(resolve_sccache_config_with(&prefix_no_url, None, None).is_err());

        let bad_url =
            Args::try_parse_from(["sumex-worker", "--sccache-remote-url", "ftp://bad/cache"])
                .unwrap();
        assert!(resolve_sccache_config_with(&bad_url, None, None).is_err());

        let bad_prefix = Args::try_parse_from([
            "sumex-worker",
            "--sccache-remote-url",
            "http://127.0.0.1:8080/cache/sccache",
            "--sccache-remote-key-prefix",
            "../bad",
        ])
        .unwrap();
        assert!(resolve_sccache_config_with(&bad_prefix, None, None).is_err());

        let bad_token_args = Args::try_parse_from([
            "sumex-worker",
            "--sccache-remote-url",
            "http://127.0.0.1:8080/cache/sccache",
            "--sccache-bin",
            fake_bin.to_str().unwrap(),
        ])
        .unwrap();
        assert!(resolve_sccache_config_with(&bad_token_args, Some("tok\nnewline"), None).is_err());

        let wk_tok = format!("wk_{}", "a".repeat(20));
        let cc_tok = format!("cc_{}", "b".repeat(20));
        let remote_missing_tok = Args::try_parse_from([
            "sumex-worker",
            "--sccache-remote-url",
            "http://127.0.0.1:8080/cache/sccache",
            "--sccache-remote-key-prefix",
            "pool-b/v1",
            "--sccache-bin",
            fake_bin.to_str().unwrap(),
            "--sccache-persistent-daemon",
            "--sccache-read-only",
        ])
        .unwrap();
        assert!(resolve_sccache_config_with(&remote_missing_tok, Some(&wk_tok), None).is_err());

        let remote_ok = Args::try_parse_from([
            "sumex-worker",
            "--sccache-remote-url",
            "http://127.0.0.1:8080/cache/sccache",
            "--sccache-remote-key-prefix",
            "pool-b/v1",
            "--sccache-remote-token",
            &cc_tok,
            "--sccache-bin",
            fake_bin.to_str().unwrap(),
            "--sccache-persistent-daemon",
            "--sccache-read-only",
        ])
        .unwrap();
        let remote_cfg = resolve_sccache_config_with(&remote_ok, Some(&wk_tok), None)
            .unwrap()
            .expect("remote sccache config expected");
        assert!(remote_cfg.cache_dir.is_none());
        assert!(remote_cfg.persistent_daemon);
        assert!(remote_cfg.force_read_only);
        let remote = remote_cfg.remote.expect("remote config");
        assert_eq!(remote.endpoint, "http://127.0.0.1:8080/cache/sccache");
        assert_eq!(remote.key_prefix.as_deref(), Some("pool-b/v1"));
        assert_eq!(remote.bearer_token.as_deref(), Some(cc_tok.as_str()));

        let pub_no_share = Args::try_parse_from([
            "sumex-worker",
            "--cargo-target-seed-publish-dir",
            "/var/cache/seed",
        ])
        .unwrap();
        assert!(
            resolve_cargo_target_seed_publish_config_with_fp(&pub_no_share, || {
                panic!("must not probe rustc when --share-cargo-target is false")
            })
            .unwrap()
            .is_none()
        );

        let pub_no_tc = Args::try_parse_from([
            "sumex-worker",
            "--share-cargo-target",
            "--no-toolchain-cache",
            "--cargo-target-seed-publish-dir",
            "/var/cache/seed",
        ])
        .unwrap();
        assert!(
            resolve_cargo_target_seed_publish_config_with_fp(&pub_no_tc, || {
                panic!("must not probe rustc when --no-toolchain-cache is set")
            })
            .unwrap()
            .is_none()
        );

        let pub_no_fp = Args::try_parse_from([
            "sumex-worker",
            "--share-cargo-target",
            "--cargo-target-seed-publish-dir",
            "/var/cache/seed",
        ])
        .unwrap();
        assert!(
            resolve_cargo_target_seed_publish_config_with_fp(&pub_no_fp, || None)
                .unwrap()
                .is_none()
        );

        let pub_valid = Args::try_parse_from([
            "sumex-worker",
            "--share-cargo-target",
            "--cargo-target-seed-publish-dir",
            "/var/cache/seed",
            "--cargo-target-seed-publish-min-interval-secs",
            "120",
        ])
        .unwrap();
        let pub_cfg = resolve_cargo_target_seed_publish_config_with_fp(&pub_valid, || {
            Some("rustc-abcdef0123456789".into())
        })
        .unwrap()
        .expect("seed publish config expected");
        assert_eq!(pub_cfg.seed_root, PathBuf::from("/var/cache/seed"));
        assert_eq!(pub_cfg.toolchain_fingerprint, "rustc-abcdef0123456789");
        assert_eq!(pub_cfg.min_interval, Duration::from_secs(120));

        let live_pub_cfg = resolve_cargo_target_seed_publish_config(&pub_valid)
            .unwrap()
            .expect("live seed publish config expected");
        assert!(live_pub_cfg.toolchain_fingerprint.starts_with("rustc-"));
        assert_eq!(live_pub_cfg.min_interval, Duration::from_secs(120));
    }

    #[test]
    fn pr_r1_worst_case_disk_space_and_gc_no_double_subtract_cov_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist");
        assert!(worst_case_disk_space(&[]).is_none());
        assert!(worst_case_disk_space(std::slice::from_ref(&missing)).is_none());
        assert!(worst_case_disk_space(&[missing, tmp.path().to_path_buf()]).is_some());
        let fs = |total_bytes, available_bytes| sumex_runner::FilesystemSpace {
            total_bytes,
            available_bytes,
        };
        assert_eq!(
            select_worst_disk_space([fs(0, 0), fs(1000, 800), fs(100, 10), fs(2000, 500)]),
            Some(fs(100, 10))
        );
        assert_eq!(
            select_worst_disk_space([fs(100, 50), fs(200, 100)]),
            Some(fs(100, 50))
        );

        let cargo_root = tmp.path().join("cargo-target");
        let slot0 = cargo_root.join("repo-dc").join("slot-0");
        let cov_dir = slot0.join("llvm-cov-target");
        std::fs::create_dir_all(&cov_dir).unwrap();
        std::fs::write(cov_dir.join("cov.bin"), vec![b'c'; 600]).unwrap();
        std::fs::write(slot0.join("build.bin"), vec![b'b'; 500]).unwrap();

        // Quota=1 forces pruning llvm-cov-target (600B) AND slot-0 (1100B total, 500B remaining).
        let quota_rep = sweep_cargo_target_dir(
            &cargo_root,
            1,
            Duration::from_secs(0),
            SystemTime::now(),
            &|_| true,
        );
        assert_eq!(quota_rep.bytes_before, 1100);
        assert_eq!(quota_rep.bytes_reclaimed, 1100);
        assert_eq!(quota_rep.bytes_after, 0);
        assert_eq!(quota_rep.entries_removed, 2);
        assert!(!slot0.exists());

        // Age-based removal of both cov_dir and slot-0 must likewise reclaim 1100B, not 1700B.
        std::fs::create_dir_all(&cov_dir).unwrap();
        std::fs::write(cov_dir.join("cov.bin"), vec![b'c'; 600]).unwrap();
        std::fs::write(slot0.join("build.bin"), vec![b'b'; 500]).unwrap();
        let future = SystemTime::now() + Duration::from_secs(3600);
        let age_rep =
            sweep_cargo_target_dir(&cargo_root, 0, Duration::from_secs(60), future, &|_| true);
        assert_eq!(age_rep.bytes_before, 1100);
        assert_eq!(age_rep.bytes_reclaimed, 1100);
        assert_eq!(age_rep.bytes_after, 0);
        assert_eq!(age_rep.entries_removed, 2);
    }

    #[test]
    fn issue_304_slot_dir_sizes_and_mtimes_single_pass() {
        let dir = tempfile::tempdir().unwrap();
        let slot = dir.path().join("slot-0");
        let cov = slot.join("llvm-cov-target");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&cov).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(cov.join("c.bin"), vec![b'c'; 400]).unwrap();
        std::fs::write(slot.join("s.bin"), vec![b's'; 250]).unwrap();
        std::fs::write(outside.join("o.bin"), vec![b'o'; 999]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("o.bin"), slot.join("sym.bin")).unwrap();

        let (total, total_mtime, cov_stats) = slot_dir_sizes_and_mtimes(&slot);
        let (cov_bytes, cov_mtime) = cov_stats.expect("real llvm-cov-target must be reported");
        assert_eq!(total, 650);
        assert_eq!(cov_bytes, 400);
        assert!(total_mtime >= cov_mtime);

        // Symlinked llvm-cov-target must NOT be reported as a removable cov dir.
        let sym_slot = dir.path().join("slot-1");
        std::fs::create_dir_all(&sym_slot).unwrap();
        std::fs::write(sym_slot.join("a.bin"), vec![b'a'; 123]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, sym_slot.join("llvm-cov-target")).unwrap();
        let (sym_total, _, sym_cov) = slot_dir_sizes_and_mtimes(&sym_slot);
        assert_eq!(sym_total, 123);
        assert!(sym_cov.is_none());
    }

    #[test]
    fn issue_373_cargo_build_jobs_override_and_cli_parsing() {
        let mut env = BTreeMap::new();
        apply_cargo_build_jobs_override(&mut env, None).unwrap();
        assert!(!env.contains_key("CARGO_BUILD_JOBS"));

        apply_cargo_build_jobs_override(&mut env, Some(2)).unwrap();
        assert_eq!(env.get("CARGO_BUILD_JOBS").map(String::as_str), Some("2"));

        // Overwrites any pre-existing entry.
        apply_cargo_build_jobs_override(&mut env, Some(4)).unwrap();
        assert_eq!(env.get("CARGO_BUILD_JOBS").map(String::as_str), Some("4"));

        // Rejects zero.
        let err = apply_cargo_build_jobs_override(&mut env, Some(0)).unwrap_err();
        assert!(err.to_string().contains("--cargo-build-jobs must be >= 1"));

        let parsed = Args::try_parse_from(["sumex-worker", "--cargo-build-jobs", "2"]).unwrap();
        assert_eq!(parsed.cargo_build_jobs, Some(2));
    }

    #[test]
    fn issue_412_worker_config_covers_all_non_secret_args_and_respects_cli_precedence() {
        use std::collections::BTreeSet;
        let cmd = Args::command();
        let clap_ids: BTreeSet<String> = cmd
            .get_arguments()
            .map(|a| a.get_id().as_str().to_string())
            .filter(|id| id != "help" && id != "version" && id != "config")
            .collect();
        let merged_ids: BTreeSet<String> = sumex_server::config::WORKER_CONFIG_FIELD_IDS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let disallowed_keys: BTreeSet<String> = WORKER_FORBIDDEN_SECRET_KEYS
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        for key in &disallowed_keys {
            assert!(
                !merged_ids.contains(key),
                "disallowed key '{key}' must not be in WORKER_CONFIG_FIELD_IDS"
            );
        }
        let expected_ids: BTreeSet<String> =
            clap_ids.difference(&disallowed_keys).cloned().collect();
        assert_eq!(merged_ids, expected_ids);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("worker.toml");
        std::fs::write(
            &cfg_path,
            r#"
version = 1
worker_id = "w-cfg-1"
listen_addr = "0.0.0.0:55052"
pool = "pool-cfg"
max_slots = 12
runner = "overlay"
kernel_isolation = "strict"
share_cargo_target = true
cargo_target_seed_mode = "overlay"
allowed_control_plane_urls = ["http://10.0.0.1:50051"]
"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let (parsed, warn) = parse_args_with_config_from([
            "sumex-worker",
            "--config",
            cfg_path.to_str().unwrap(),
            "--pool",
            "pool-cli",
            "--max-slots",
            "6",
        ])
        .unwrap();
        assert!(warn.is_none());
        assert_eq!(parsed.worker_id.as_deref(), Some("w-cfg-1"));
        assert_eq!(parsed.listen_addr, "0.0.0.0:55052".parse().unwrap());
        assert_eq!(parsed.pool, "pool-cli");
        assert_eq!(parsed.max_slots, 6);
        assert_eq!(parsed.runner, WorkerRunnerBackend::Overlay);
        assert_eq!(parsed.kernel_isolation, Some(KernelIsolationArg::Strict));
        assert!(parsed.share_cargo_target);
        assert_eq!(parsed.cargo_target_seed_mode, "overlay");
        assert_eq!(
            parsed.allowed_control_plane_urls,
            vec!["http://10.0.0.1:50051"]
        );
    }
}
