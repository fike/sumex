// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use sumex_core::CasStore;
use sumex_distill::{EvalClient, EvalConfig};
use sumex_policy::{AuditLog, PolicyEngine, SecretVault};
use sumex_runner::{
    FirecrackerConfig, FirecrackerRunner, KernelIsolationMode, LocalIsolatedRunner,
    OverlayIsolatedRunner, SandboxRunner, ToolchainCacheLayout,
};
use sumex_server::cli_common::{
    AutoMergeModeArg, GitHubMergeMethodArg, HybridLocalBackend, KernelIsolationArg,
    ProvenanceSigningArg, RunnerBackend, detect_secret_flags_in_argv,
    kernel_sandbox_startup_capabilities, resolve_kernel_sandbox_config, shutdown_signal,
    validate_auth_token_arg,
};
use sumex_server::cluster::{
    HybridSpilloverConfig, HybridSpilloverRunner, K8sSandboxConfig, K8sSandboxPoolRunner,
    RemoteWorkerPoolRunner, TieredClusterRunner, WorkerRegistry, WorkerRegistryGrpcService,
};
use sumex_server::config::{SERVER_FORBIDDEN_SECRET_KEYS, ServerConfigFile, load_config_file};
use sumex_server::engine::{SumexEngine, pb};
use sumex_server::github::{GitHubAppAuth, GitHubConfig, GitHubPoller};
use sumex_server::grpc::ControlPlaneService;
use sumex_server::mcp;
use sumex_server::scheduler::PipelineScheduler;
use sumex_server::tls::GrpcTlsOptions;
use tonic::transport::{ClientTlsConfig, Server, ServerTlsConfig};
use tracing::info;
use tracing_subscriber::EnvFilter;

fn resolve_abs_toolchains_root(root: PathBuf) -> PathBuf {
    if root.is_absolute() {
        root
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&root))
            .unwrap_or(root)
    }
}

fn initialize_local_toolchain_env_with(
    data_dir: &std::path::Path,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<std::collections::BTreeMap<String, String>> {
    let tc_root = resolve_abs_toolchains_root(data_dir.join("toolchains"));
    let tc_layout = ToolchainCacheLayout::initialize(&tc_root)
        .with_context(|| format!("initialize toolchain cache at {}", tc_root.display()))?;
    Ok(tc_layout.env_overrides_with(false, lookup))
}

fn initialize_local_toolchain_env(
    data_dir: &std::path::Path,
) -> Result<std::collections::BTreeMap<String, String>> {
    initialize_local_toolchain_env_with(data_dir, |k| std::env::var(k).ok())
}

#[derive(Parser, Debug)]
#[command(
    name = "sumex-server",
    version,
    about = "Sumex Agent-Native CI/CD Control Plane"
)]
struct Args {
    /// Path to versioned declarative TOML configuration file (`version = 1`; CLI/env override)
    #[arg(long, env = "SUMEX_CONFIG")]
    config: Option<PathBuf>,

    #[arg(long, env = "SUMEX_GRPC_ADDR", default_value = "127.0.0.1:50051")]
    grpc_addr: SocketAddr,

    #[arg(long, env = "SUMEX_HTTP_ADDR", default_value = "127.0.0.1:8080")]
    http_addr: SocketAddr,

    #[arg(long, env = "SUMEX_DATA_DIR", default_value = ".sumex-data")]
    data_dir: PathBuf,

    #[arg(long, env = "SUMEX_REPO_ROOT")]
    repo_root: Option<PathBuf>,

    #[arg(long, env = "SUMEX_AUTH_TOKEN")]
    auth_token: Option<String>,

    /// Dedicated Bearer token authenticating Control Plane <-> Worker gRPC RPCs (defaults to --auth-token)
    #[arg(long, env = "SUMEX_WORKER_AUTH_TOKEN")]
    worker_auth_token: Option<String>,

    /// Dedicated fetch-only Bearer token for passive Pool B sandboxes (`FetchBlobs` only)
    #[arg(long, env = "SUMEX_KATA_WORKER_AUTH_TOKEN")]
    kata_worker_auth_token: Option<String>,

    /// Dedicated read-write Bearer token scoped exclusively to `/cache/sccache` (Pool A)
    #[arg(long, env = "SUMEX_COMPILER_CACHE_RW_TOKEN")]
    compiler_cache_rw_token: Option<String>,

    /// Dedicated read-only Bearer token scoped exclusively to `/cache/sccache` (Pool B)
    #[arg(long, env = "SUMEX_COMPILER_CACHE_RO_TOKEN")]
    compiler_cache_ro_token: Option<String>,

    /// Optional comma-separated host/suffix/CIDR allowlist for RegisterWorker endpoints
    #[arg(
        long = "allowed-worker-hosts",
        env = "SUMEX_ALLOWED_WORKER_HOSTS",
        value_delimiter = ','
    )]
    allowed_worker_hosts: Vec<String>,

    /// Explicitly allow unauthenticated non-loopback binds (development only; insecure)
    #[arg(long, env = "SUMEX_ALLOW_UNAUTHENTICATED", default_value_t = false)]
    allow_unauthenticated: bool,

    /// Maximum concurrent pipeline runs permitted before shedding load
    #[arg(long, env = "SUMEX_MAX_CONCURRENT_RUNS", default_value_t = 16)]
    max_concurrent_runs: usize,

    /// Additional allowed Origin headers/hosts for non-`/healthz` HTTP routes (repeatable or comma-separated)
    #[arg(
        long = "http-allowed-origin",
        env = "SUMEX_HTTP_ALLOWED_ORIGINS",
        value_delimiter = ','
    )]
    http_allowed_origins: Vec<String>,

    /// Additional allowed Host headers for non-`/healthz` HTTP routes (DNS-rebinding protection; repeatable or comma-separated)
    #[arg(
        long = "http-allowed-host",
        env = "SUMEX_HTTP_ALLOWED_HOSTS",
        value_delimiter = ','
    )]
    http_allowed_hosts: Vec<String>,

    /// Optional Control Plane JSON secrets file for automatic log redaction
    #[arg(long, env = "SUMEX_SECRETS_FILE")]
    secrets_file: Option<PathBuf>,

    /// Optional OTLP HTTP base endpoint for exporting OpenTelemetry metrics (e.g. `http://127.0.0.1:4318`)
    #[arg(long, env = "SUMEX_OTLP_ENDPOINT")]
    otlp_endpoint: Option<String>,

    #[arg(long, env = "SUMEX_RUNNER", value_enum, default_value_t = RunnerBackend::Local)]
    runner: RunnerBackend,

    /// Linux kernel isolation mode for `local`/`overlay` runners (defaults to `best-effort` on `overlay`, `off` on `local`)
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

    /// Number of concurrent Firecracker microVM snapshot slots
    #[arg(long, env = "SUMEX_FC_SLOTS", default_value_t = 4)]
    fc_slots: usize,

    /// Unprivileged UID/GID used inside Firecracker guest microVMs (`0` disables privilege drop)
    #[arg(
        long,
        env = "SUMEX_FC_GUEST_UID",
        default_value_t = sumex_runner::firecracker::DEFAULT_GUEST_UNPRIVILEGED_UID
    )]
    fc_guest_uid: u32,

    /// Optional OpenAI-compatible base URL for LLM-as-a-Judge evals (e.g. local vLLM/Ollama)
    #[arg(long, env = "SUMEX_EVAL_ENDPOINT")]
    eval_endpoint: Option<String>,

    #[arg(long, env = "SUMEX_EVAL_MODEL", default_value = "default-judge")]
    eval_model: String,

    #[arg(long, env = "SUMEX_EVAL_API_KEY")]
    eval_api_key: Option<String>,

    /// Additional allowed `evalStep` `model_profile` identifiers (repeatable or comma-separated; defaults to `--eval-model` only)
    #[arg(
        long = "eval-allowed-model",
        env = "SUMEX_EVAL_ALLOWED_MODELS",
        value_delimiter = ','
    )]
    eval_allowed_models: Vec<String>,

    /// GitHub repositories to monitor via outbound ETag polling (repeatable, e.g. `fike/uirapia`)
    #[arg(
        long = "github-repo",
        env = "SUMEX_GITHUB_REPOS",
        value_delimiter = ','
    )]
    github_repos: Vec<String>,

    /// GitHub PAT / `gh auth token` for outbound polling & Commit Status updates
    #[arg(long, env = "GITHUB_TOKEN")]
    github_token: Option<String>,

    /// GitHub App ID for RS256 JWT + native Checks API diff annotations
    #[arg(long, env = "SUMEX_GITHUB_APP_ID")]
    github_app_id: Option<String>,

    /// Path to GitHub App RSA private key PEM file
    #[arg(long, env = "SUMEX_GITHUB_APP_PRIVATE_KEY")]
    github_app_private_key: Option<PathBuf>,

    /// Optional GitHub App installation ID (auto-discovered per repo if omitted)
    #[arg(long, env = "SUMEX_GITHUB_APP_INSTALLATION_ID")]
    github_app_installation_id: Option<u64>,

    /// Mint short-lived single-repo `contents: write` GitHub App tokens exclusively for authoritative `stage: "release"` `ephemeral_vm` steps
    #[arg(
        long,
        env = "SUMEX_GITHUB_RELEASE_TOKEN_INJECTION",
        default_value_t = false
    )]
    github_release_token_injection: bool,

    /// Outbound polling interval in seconds (uses If-None-Match ETag; 304s don't burn rate limit)
    #[arg(long, env = "SUMEX_GITHUB_POLL_SECS", default_value_t = 15)]
    github_poll_secs: u64,

    /// GitHub API base URL (override for GitHub Enterprise or local tests)
    #[arg(
        long,
        env = "SUMEX_GITHUB_API_URL",
        default_value = "https://api.github.com"
    )]
    github_api_url: String,

    /// Git clone base URL or local directory (override for local tests)
    #[arg(
        long,
        env = "SUMEX_GITHUB_CLONE_URL",
        default_value = "https://github.com"
    )]
    github_clone_url: String,

    /// If set, logs GitHub Commit Status updates without posting them to GitHub
    #[arg(long, env = "SUMEX_GITHUB_DRY_RUN", default_value_t = false)]
    github_dry_run: bool,

    /// Publish granular live GitHub Check Runs (`Sumex CI / <step>`) with expandable console logs
    #[arg(
        long,
        env = "SUMEX_GITHUB_PER_STEP_CHECKS",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    github_per_step_checks: bool,

    /// Allow trusted PR maintainers (`OWNER`, `MEMBER`, `COLLABORATOR`) to trigger re-runs via `/recheck` or `/sumex rerun` comments
    #[arg(
        long,
        env = "SUMEX_GITHUB_RECHECK_COMMENTS",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    github_recheck_comments: bool,

    /// Opt in all open GitHub PRs to `SpeculativeMergeQueue` lane stacking keyed by `(repo, base.sha)`
    #[arg(long, env = "SUMEX_GITHUB_SPECULATIVE_QUEUE", default_value_t = false)]
    github_speculative_queue: bool,

    /// Optional external base URL attached as `details_url` on GitHub Check Runs
    #[arg(long, env = "SUMEX_GITHUB_DETAILS_BASE_URL")]
    github_details_base_url: Option<String>,

    /// GitHub user logins or glob patterns (repeatable/comma-separated) treated as AGENT actors alongside `[bot]` and `type=Bot`
    #[arg(
        long = "github-bot-actor",
        visible_alias = "github-agent-actor",
        env = "SUMEX_GITHUB_BOT_ACTORS",
        value_delimiter = ','
    )]
    github_bot_actors: Vec<String>,

    /// Require accompanying test updates when production source files under `src/` change
    #[arg(
        long = "require-tests-on-src-change",
        visible_alias = "policy-require-tests-on-src-change",
        env = "SUMEX_REQUIRE_TESTS_ON_SRC_CHANGE",
        default_value_t = false
    )]
    require_tests_on_src_change: bool,

    /// Enforce `.sumex/` trust separation when patches are authored by AI agents (`true` | `false`)
    #[arg(
        long = "policy-block-pipeline-edits-by-agent",
        env = "SUMEX_POLICY_BLOCK_PIPELINE_EDITS_BY_AGENT",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    policy_block_pipeline_edits_by_agent: bool,

    /// Detect removed test assertions and added lint/test suppressions (`true` | `false`)
    #[arg(
        long = "policy-detect-reward-hacking",
        env = "SUMEX_POLICY_DETECT_REWARD_HACKING",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    policy_detect_reward_hacking: bool,

    /// Hard-block patches adding credential/secret patterns (`true` | `false`)
    #[arg(
        long = "policy-block-secrets",
        env = "SUMEX_POLICY_BLOCK_SECRETS",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    policy_block_secrets: bool,

    /// Override Blast Radius sensitive path prefixes (repeatable or comma-separated)
    #[arg(
        long = "policy-sensitive-path-prefix",
        env = "SUMEX_POLICY_SENSITIVE_PATH_PREFIXES",
        value_delimiter = ','
    )]
    policy_sensitive_path_prefixes: Vec<String>,

    /// Periodic CAS garbage collection interval in seconds (0 disables)
    #[arg(long, env = "SUMEX_GC_INTERVAL_SECS", default_value_t = 3600)]
    gc_interval_secs: u64,

    /// Maximum age in seconds for cached actions before GC pruning (default: 7 days)
    #[arg(long, env = "SUMEX_GC_MAX_AGE_SECS", default_value_t = 604_800)]
    gc_max_age_secs: u64,

    /// Minimum age in seconds before unreferenced CAS blobs may be pruned by GC
    #[arg(
        long,
        env = "SUMEX_GC_MIN_BLOB_AGE_SECS",
        default_value_t = sumex_core::DEFAULT_GC_MIN_BLOB_AGE_SECS
    )]
    gc_min_blob_age_secs: u64,

    /// Maximum age in seconds for terminal `runs` rows before GC pruning (0 disables)
    #[arg(long, env = "SUMEX_GC_RUNS_MAX_AGE_SECS", default_value_t = 2_592_000)]
    gc_runs_max_age_secs: u64,

    /// Optional deduplicated byte cap for L2 `compiler_cache` LRU eviction (0 disables)
    #[arg(long, env = "SUMEX_COMPILER_CACHE_MAX_BYTES", default_value_t = 0)]
    compiler_cache_max_bytes: u64,

    /// Optional total L2 CAS `cas/objects` disk byte cap across caches (0 disables)
    #[arg(long, env = "SUMEX_GC_MAX_BYTES", default_value_t = 0)]
    gc_max_bytes: u64,

    /// Explicitly truncate an incomplete trailing `audit.jsonl` line on startup after verifying the prefix hash chain
    #[arg(
        long,
        env = "SUMEX_AUDIT_RECOVER_TRUNCATED_TAIL",
        default_value_t = false
    )]
    audit_recover_truncated_tail: bool,

    /// Pipeline cron/interval scheduler tick period in seconds (0 disables)
    #[arg(long, env = "SUMEX_SCHEDULER_TICK_SECS", default_value_t = 30)]
    scheduler_tick_secs: u64,

    /// Remote worker Pool A name used when `--runner cluster`
    #[arg(long, env = "SUMEX_CLUSTER_POOL", default_value = "warm")]
    cluster_pool: String,

    /// Maximum seconds to wait when 0 healthy workers are available in Pool A
    #[arg(
        long,
        env = "SUMEX_CLUSTER_NO_WORKER_TIMEOUT_SECS",
        default_value_t = sumex_server::cluster::DEFAULT_CLUSTER_NO_WORKER_TIMEOUT_SECS
    )]
    cluster_no_worker_timeout_secs: u64,

    /// Maximum cumulative seconds a step may wait in the Pool A FIFO queue
    #[arg(
        long,
        env = "SUMEX_CLUSTER_QUEUE_TIMEOUT_SECS",
        default_value_t = sumex_server::cluster::DEFAULT_CLUSTER_QUEUE_TIMEOUT_SECS
    )]
    cluster_queue_timeout_secs: u64,

    /// Control Plane gRPC URL advertised to remote workers for FetchBlobs
    #[arg(long, env = "SUMEX_CONTROL_PLANE_ADVERTISE_URL")]
    control_plane_advertise_url: Option<String>,

    /// Optional Kubernetes API base URL for Pool B `agent-sandbox` ephemeral Kata pods
    #[arg(long, env = "SUMEX_K8S_API_URL")]
    k8s_api_url: Option<String>,

    #[arg(long, env = "SUMEX_K8S_NAMESPACE", default_value = "default")]
    k8s_namespace: String,

    /// `SandboxWarmPool` name in Kubernetes for ephemeral Kata steps
    #[arg(long, env = "SUMEX_K8S_WARM_POOL")]
    k8s_warm_pool: Option<String>,

    /// Dedicated `SandboxWarmPool` name for authoritative `Stage::Release` steps requiring HTTPS egress (must differ from `--k8s-warm-pool`)
    #[arg(long, env = "SUMEX_K8S_RELEASE_WARM_POOL")]
    k8s_release_warm_pool: Option<String>,

    #[arg(long, env = "SUMEX_K8S_TOKEN")]
    k8s_token: Option<String>,

    #[arg(long, env = "SUMEX_K8S_TOKEN_FILE")]
    k8s_token_file: Option<PathBuf>,

    #[arg(long, env = "SUMEX_K8S_CA_CERT")]
    k8s_ca_cert: Option<PathBuf>,

    #[arg(long, env = "SUMEX_K8S_WORKER_PORT", default_value_t = 50052)]
    k8s_worker_port: u16,

    /// Maximum seconds to wait for a Pool B Kubernetes `SandboxClaim` to become Ready with a pod IP
    #[arg(
        long,
        env = "SUMEX_K8S_CLAIM_TIMEOUT_SECS",
        default_value_t = sumex_server::cluster::DEFAULT_K8S_CLAIM_TIMEOUT_SECS
    )]
    k8s_claim_timeout_secs: u64,

    /// Maximum concurrent Pool B Kubernetes `SandboxClaim`s in flight (FIFO queued; must be >= 1)
    #[arg(
        long,
        env = "SUMEX_K8S_MAX_CONCURRENT_CLAIMS",
        default_value_t = sumex_server::cluster::DEFAULT_K8S_MAX_CONCURRENT_CLAIMS
    )]
    k8s_max_concurrent_claims: usize,

    /// Maximum concurrent Pool B Kubernetes `SandboxClaim`s leased by a single run (capped by --k8s-max-concurrent-claims; must be >= 1)
    #[arg(
        long,
        env = "SUMEX_K8S_MAX_CLAIMS_PER_RUN",
        default_value_t = sumex_server::cluster::DEFAULT_K8S_MAX_CLAIMS_PER_RUN
    )]
    k8s_max_claims_per_run: usize,

    /// Seconds a Pool B `SandboxClaim` may remain unreconciled (empty status) before fast-failing (0 = disabled)
    #[arg(
        long,
        env = "SUMEX_K8S_UNRECONCILED_GRACE_SECS",
        default_value_t = sumex_server::cluster::DEFAULT_K8S_UNRECONCILED_GRACE_SECS
    )]
    k8s_unreconciled_grace_secs: u64,

    /// Consecutive Pool B availability failures before opening the circuit breaker (0 = disabled)
    #[arg(
        long,
        env = "SUMEX_K8S_CIRCUIT_BREAKER_THRESHOLD",
        default_value_t = sumex_server::cluster::DEFAULT_K8S_CIRCUIT_BREAKER_THRESHOLD
    )]
    k8s_circuit_breaker_threshold: u32,

    /// Base backoff seconds while the Pool B availability circuit breaker is open
    #[arg(
        long,
        env = "SUMEX_K8S_CIRCUIT_BREAKER_BACKOFF_SECS",
        default_value_t = sumex_server::cluster::DEFAULT_K8S_CIRCUIT_BREAKER_BACKOFF_SECS
    )]
    k8s_circuit_breaker_backoff_secs: u64,

    /// Reuse one ephemeral Pool B SandboxClaim per run_id for serialized steps (Stage::Release and IsolationTier::EphemeralVm always use 1 VM per step)
    #[arg(
        long,
        env = "SUMEX_K8S_RUN_SCOPED_LEASES",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    k8s_run_scoped_leases: bool,

    /// Optional per-group concurrency caps formatted as `GROUP=LIMIT` (repeatable or comma-separated)
    #[arg(
        long = "concurrency-group-limit",
        env = "SUMEX_CONCURRENCY_GROUP_LIMITS",
        value_delimiter = ','
    )]
    concurrency_group_limits: Vec<String>,

    /// Maximum queued steps allowed across all `concurrency_group` queues before returning overload
    #[arg(
        long,
        env = "SUMEX_MAX_QUEUED_STEPS",
        default_value_t = sumex_server::engine::DEFAULT_MAX_QUEUED_STEPS
    )]
    max_queued_steps: usize,

    /// Maximum seconds a step may wait in a `concurrency_group` queue (separate from step timeout_ms)
    #[arg(
        long,
        env = "SUMEX_STEP_QUEUE_WAIT_TIMEOUT_SECS",
        default_value_t = sumex_server::engine::DEFAULT_STEP_QUEUE_WAIT_TIMEOUT_SECS
    )]
    step_queue_wait_timeout_secs: u64,

    /// Maximum speculative prefix depth evaluated concurrently per `(repo_id, base_commit)` lane
    #[arg(
        long,
        env = "SUMEX_MERGE_QUEUE_DEPTH",
        default_value_t = sumex_server::engine::DEFAULT_MAX_SPECULATIVE_DEPTH
    )]
    merge_queue_depth: usize,

    /// Opt-in auto-merge executor for promoted `AutoMerge` items in `SpeculativeMergeQueue`
    #[arg(
        long,
        env = "SUMEX_AUTO_MERGE_MODE",
        value_enum,
        default_value_t = AutoMergeModeArg::Disabled
    )]
    auto_merge_mode: AutoMergeModeArg,

    /// Target branch ref updated by `--auto-merge-mode git-ff`
    #[arg(long, env = "SUMEX_AUTO_MERGE_BRANCH", default_value = "main")]
    auto_merge_branch: String,

    /// Pull request merge method used by `--auto-merge-mode github`
    #[arg(
        long,
        env = "SUMEX_GITHUB_MERGE_METHOD",
        value_enum,
        default_value_t = GitHubMergeMethodArg::Squash
    )]
    github_merge_method: GitHubMergeMethodArg,

    /// Concurrent local execution slots before spilling over when `--runner hybrid`
    #[arg(long, env = "SUMEX_LOCAL_SLOTS", default_value_t = 4)]
    local_slots: usize,

    /// Local vCPU budget before spilling over when `--runner hybrid` (defaults to OS parallelism)
    #[arg(long, env = "SUMEX_LOCAL_VCPUS")]
    local_vcpus: Option<u32>,

    /// Local Tier-0 backend used by `--runner hybrid`
    #[arg(
        long,
        env = "SUMEX_HYBRID_LOCAL_BACKEND",
        value_enum,
        default_value_t = HybridLocalBackend::Overlay
    )]
    hybrid_local_backend: HybridLocalBackend,

    /// If true, `--runner hybrid` waits for Pool A autoscaling even when 0 remote workers are online
    #[arg(
        long,
        env = "SUMEX_HYBRID_QUEUE_FOR_AUTOSCALER",
        default_value_t = false
    )]
    hybrid_queue_for_autoscaler: bool,

    /// Optional PEM certificate file enabling TLS (or mTLS with `--grpc-ca-cert`) on gRPC listeners and cluster peers
    #[arg(long, env = "SUMEX_GRPC_TLS_CERT")]
    grpc_tls_cert: Option<PathBuf>,

    /// Optional PEM private key file matching `--grpc-tls-cert`
    #[arg(long, env = "SUMEX_GRPC_TLS_KEY")]
    grpc_tls_key: Option<PathBuf>,

    /// Optional PEM CA certificate file to verify worker/CLI mTLS client certs and peer gRPC endpoints
    #[arg(long, env = "SUMEX_GRPC_CA_CERT")]
    grpc_ca_cert: Option<PathBuf>,

    /// Optional TLS server SAN domain override when connecting to remote workers
    #[arg(long, env = "SUMEX_GRPC_TLS_DOMAIN")]
    grpc_tls_domain: Option<String>,

    /// Optional SLSA v1.0 provenance signing mode (`disabled`, `cosign-keyless`, `cosign-key`)
    #[arg(
        long,
        env = "SUMEX_PROVENANCE_SIGNING",
        value_enum,
        default_value_t = ProvenanceSigningArg::Disabled
    )]
    provenance_signing: ProvenanceSigningArg,

    /// Path to `cosign` executable used for provenance signing
    #[arg(long, env = "SUMEX_PROVENANCE_COSIGN_BIN", default_value = "cosign")]
    provenance_cosign_bin: PathBuf,

    /// Path to Cosign private key used when `--provenance-signing=cosign-key`
    #[arg(long, env = "SUMEX_PROVENANCE_COSIGN_KEY")]
    provenance_cosign_key: Option<PathBuf>,

    /// Optional RFC 3161 Timestamp Authority URL used on Rekor v2 failover
    #[arg(long, env = "SUMEX_PROVENANCE_TSA_URL")]
    provenance_tsa_url: Option<String>,

    /// Optional Rekor transparency log URL override for Cosign signing
    #[arg(long, env = "SUMEX_PROVENANCE_REKOR_URL")]
    provenance_rekor_url: Option<String>,

    /// Fail the run if provenance signing fails instead of keeping the unsigned statement
    #[arg(
        long,
        env = "SUMEX_PROVENANCE_SIGN_FAIL_CLOSED",
        default_value_t = false
    )]
    provenance_sign_fail_closed: bool,
}

fn build_provenance_signing_config(
    args: &Args,
) -> Result<sumex_server::provenance::ProvenanceSigningConfig> {
    let mode = match args.provenance_signing {
        ProvenanceSigningArg::Disabled => sumex_server::provenance::ProvenanceSigningMode::Disabled,
        ProvenanceSigningArg::CosignKeyless => {
            sumex_server::provenance::ProvenanceSigningMode::CosignKeyless
        }
        ProvenanceSigningArg::CosignKey => {
            sumex_server::provenance::ProvenanceSigningMode::CosignKey
        }
    };
    let cfg = sumex_server::provenance::ProvenanceSigningConfig {
        mode,
        cosign_bin: args.provenance_cosign_bin.clone(),
        key_path: args.provenance_cosign_key.clone(),
        tsa_url: args.provenance_tsa_url.clone(),
        rekor_url: args.provenance_rekor_url.clone(),
        fail_closed: args.provenance_sign_fail_closed,
        ..sumex_server::provenance::ProvenanceSigningConfig::default()
    };
    sumex_server::provenance::validate_provenance_signing_config(&cfg)?;
    Ok(cfg)
}

fn build_policy_engine(args: &Args) -> PolicyEngine {
    let mut policy = PolicyEngine {
        block_pipeline_edits_by_agent: args.policy_block_pipeline_edits_by_agent,
        detect_reward_hacking: args.policy_detect_reward_hacking,
        block_secrets: args.policy_block_secrets,
        require_tests_on_src_change: args.require_tests_on_src_change,
        ..PolicyEngine::default()
    };
    let custom_prefixes: Vec<String> = args
        .policy_sensitive_path_prefixes
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !custom_prefixes.is_empty() {
        policy.sensitive_path_prefixes = custom_prefixes;
    }
    policy
}

fn build_merge_queue_config(args: &Args) -> sumex_server::engine::MergeQueueConfig {
    let auto_merge_mode = match args.auto_merge_mode {
        AutoMergeModeArg::Disabled => sumex_server::engine::AutoMergeMode::Disabled,
        AutoMergeModeArg::GitFf => sumex_server::engine::AutoMergeMode::GitFastForward,
        AutoMergeModeArg::Github => sumex_server::engine::AutoMergeMode::GitHubApi,
    };
    let github_merge_method = match args.github_merge_method {
        GitHubMergeMethodArg::Squash => sumex_server::engine::GitHubMergeMethod::Squash,
        GitHubMergeMethodArg::Merge => sumex_server::engine::GitHubMergeMethod::Merge,
        GitHubMergeMethodArg::Rebase => sumex_server::engine::GitHubMergeMethod::Rebase,
    };
    sumex_server::engine::MergeQueueConfig {
        max_speculative_depth: args
            .merge_queue_depth
            .clamp(1, sumex_server::engine::MAX_SPECULATIVE_DEPTH),
        auto_merge_mode,
        auto_merge_branch: args.auto_merge_branch.clone(),
        github_merge_method,
        ..Default::default()
    }
}

fn build_merge_executor(
    args: &Args,
    cfg: &sumex_server::engine::MergeQueueConfig,
    app_auth: Option<&GitHubAppAuth>,
) -> Result<Arc<dyn sumex_server::engine::MergeExecutor>> {
    match cfg.auto_merge_mode {
        sumex_server::engine::AutoMergeMode::Disabled => {
            Ok(Arc::new(sumex_server::engine::NoopMergeExecutor))
        }
        sumex_server::engine::AutoMergeMode::GitFastForward => {
            Ok(Arc::new(sumex_server::engine::GitFastForwardMergeExecutor))
        }
        sumex_server::engine::AutoMergeMode::GitHubApi => {
            if let Some(app) = app_auth {
                let exec = sumex_server::engine::GitHubApiMergeExecutor::with_github_app(
                    args.github_api_url.clone(),
                    app.clone(),
                    cfg.github_merge_method,
                )?;
                return Ok(Arc::new(exec));
            }
            let token = args
                .github_token
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .context(
                    "--github-token (GITHUB_TOKEN) or --github-app-id + --github-app-private-key is required for --auto-merge-mode github",
                )?;
            let exec = sumex_server::engine::GitHubApiMergeExecutor::new(
                args.github_api_url.clone(),
                token.to_string(),
                cfg.github_merge_method,
            )?;
            Ok(Arc::new(exec))
        }
    }
}

fn default_advertise_url_with_tls(
    explicit: Option<String>,
    grpc_addr: SocketAddr,
    tls_enabled: bool,
) -> String {
    if let Some(url) = explicit
        && !url.trim().is_empty()
    {
        return url;
    }
    sumex_server::cluster::socket_addr_to_grpc_endpoint(grpc_addr, tls_enabled)
}

#[cfg(test)]
fn default_advertise_url(explicit: Option<String>, grpc_addr: SocketAddr) -> String {
    default_advertise_url_with_tls(explicit, grpc_addr, false)
}

fn grpc_tls_options(args: &Args) -> GrpcTlsOptions {
    GrpcTlsOptions {
        cert_path: args.grpc_tls_cert.clone(),
        key_path: args.grpc_tls_key.clone(),
        ca_cert_path: args.grpc_ca_cert.clone(),
        domain_name: args.grpc_tls_domain.clone(),
    }
}

fn build_grpc_tls_configs(
    args: &Args,
) -> Result<(Option<ServerTlsConfig>, Option<ClientTlsConfig>)> {
    let opts = grpc_tls_options(args);
    let server_tls = opts.build_server_tls_config()?;
    let client_tls = opts.build_client_tls_config()?;
    Ok((server_tls, client_tls))
}

fn should_warn_shared_worker_token(
    cluster_enabled: bool,
    worker_auth_token: Option<&str>,
    auth_token: Option<&str>,
) -> bool {
    cluster_enabled && worker_auth_token.is_none() && auth_token.is_some()
}

fn worker_registry_requires_tls(grpc_tls_enabled: bool, grpc_client_tls_enabled: bool) -> bool {
    grpc_tls_enabled || grpc_client_tls_enabled
}

fn should_expose_worker_registry(runner: &RunnerBackend) -> bool {
    matches!(
        runner,
        RunnerBackend::Cluster | RunnerBackend::Hybrid | RunnerBackend::K8sSandbox
    )
}

struct K8sPoolBuildCtx<'a> {
    advertise_url: &'a str,
    registry: &'a Arc<WorkerRegistry>,
    grpc_client_tls: Option<ClientTlsConfig>,
    redaction_vault: Option<Arc<std::sync::RwLock<SecretVault>>>,
    shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
}

fn build_k8s_pool_runner_for_name(
    args: &Args,
    api_url: &str,
    warm_pool: &str,
    run_scoped_leases: bool,
    ctx: K8sPoolBuildCtx<'_>,
) -> Result<Arc<K8sSandboxPoolRunner>> {
    let K8sPoolBuildCtx {
        advertise_url,
        registry,
        grpc_client_tls,
        redaction_vault,
        shutdown_rx,
    } = ctx;
    if args.k8s_namespace.trim().is_empty() {
        anyhow::bail!("--k8s-namespace must not be empty");
    }
    if args.k8s_claim_timeout_secs == 0 {
        anyhow::bail!("--k8s-claim-timeout-secs must be >= 1");
    }
    if args.k8s_max_concurrent_claims == 0 {
        anyhow::bail!("--k8s-max-concurrent-claims must be >= 1");
    }
    if args.k8s_max_claims_per_run == 0 {
        anyhow::bail!("--k8s-max-claims-per-run must be >= 1");
    }
    let (bearer_token, token_file) = if let Some(tok) = &args.k8s_token {
        let trimmed = tok.trim();
        if trimmed.is_empty() {
            anyhow::bail!("--k8s-token must not be empty");
        }
        (trimmed.to_string(), None)
    } else if let Some(path) = &args.k8s_token_file {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read K8s token file {}", path.display()))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            anyhow::bail!("K8s token file {} is empty", path.display());
        }
        (trimmed.to_string(), Some(path.clone()))
    } else {
        (String::new(), None)
    };
    let ca_cert_pem = match &args.k8s_ca_cert {
        Some(path) => Some(
            std::fs::read(path).with_context(|| format!("read K8s CA cert {}", path.display()))?,
        ),
        None => None,
    };
    let mut k8s_runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: api_url.to_string(),
            namespace: args.k8s_namespace.trim().to_string(),
            warm_pool: warm_pool.to_string(),
            bearer_token,
            token_file,
            ca_cert_pem,
            worker_port: args.k8s_worker_port,
            control_plane_advertise_url: advertise_url.to_string(),
            claim_timeout: Duration::from_secs(args.k8s_claim_timeout_secs),
            worker_auth_token: args
                .kata_worker_auth_token
                .clone()
                .or_else(|| args.worker_auth_token.clone())
                .or_else(|| args.auth_token.clone()),
        },
        registry.clone(),
    )?
    .with_grpc_tls(grpc_client_tls)
    .with_max_concurrent_claims(args.k8s_max_concurrent_claims)
    .with_max_claims_per_run(args.k8s_max_claims_per_run)
    .with_unreconciled_grace_timeout(Duration::from_secs(args.k8s_unreconciled_grace_secs))
    .with_circuit_breaker(
        args.k8s_circuit_breaker_threshold,
        Duration::from_secs(args.k8s_circuit_breaker_backoff_secs),
        Duration::from_secs(sumex_server::cluster::DEFAULT_K8S_CIRCUIT_BREAKER_MAX_BACKOFF_SECS),
    )
    .with_run_scoped_leases(run_scoped_leases);
    if let Some(rx) = shutdown_rx {
        k8s_runner = k8s_runner.with_shutdown(rx);
    }
    if let Some(vault) = redaction_vault {
        k8s_runner.attach_redaction_vault(vault);
    }
    Ok(Arc::new(k8s_runner))
}

fn build_optional_k8s_runner_with_tls(
    args: &Args,
    advertise_url: &str,
    registry: &Arc<WorkerRegistry>,
    grpc_client_tls: Option<ClientTlsConfig>,
    redaction_vault: Option<Arc<std::sync::RwLock<SecretVault>>>,
    shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<Option<Arc<K8sSandboxPoolRunner>>> {
    let (api_url, warm_pool) = match (&args.k8s_api_url, &args.k8s_warm_pool) {
        (Some(api_url), Some(warm_pool)) => {
            let api = api_url.trim();
            let pool = warm_pool.trim();
            if api.is_empty() || pool.is_empty() {
                anyhow::bail!("--k8s-api-url and --k8s-warm-pool must be non-empty");
            }
            (api.to_string(), pool.to_string())
        }
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!("--k8s-api-url and --k8s-warm-pool must be provided together");
        }
        (None, None) => {
            if args.k8s_release_warm_pool.is_some()
                || args.k8s_token.is_some()
                || args.k8s_token_file.is_some()
                || args.k8s_ca_cert.is_some()
            {
                anyhow::bail!(
                    "--k8s-release-warm-pool, --k8s-token, --k8s-token-file, and --k8s-ca-cert require --k8s-api-url and --k8s-warm-pool"
                );
            }
            return Ok(None);
        }
    };
    build_k8s_pool_runner_for_name(
        args,
        &api_url,
        &warm_pool,
        args.k8s_run_scoped_leases,
        K8sPoolBuildCtx {
            advertise_url,
            registry,
            grpc_client_tls,
            redaction_vault,
            shutdown_rx,
        },
    )
    .map(Some)
}

fn build_optional_k8s_release_runner_with_tls(
    args: &Args,
    advertise_url: &str,
    registry: &Arc<WorkerRegistry>,
    grpc_client_tls: Option<ClientTlsConfig>,
    redaction_vault: Option<Arc<std::sync::RwLock<SecretVault>>>,
    shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<Option<Arc<K8sSandboxPoolRunner>>> {
    let Some(raw_rel_pool) = args.k8s_release_warm_pool.as_deref() else {
        return Ok(None);
    };
    let rel_pool = raw_rel_pool.trim();
    if rel_pool.is_empty() {
        anyhow::bail!("--k8s-release-warm-pool must not be empty");
    }
    let (api_url, default_pool) = match (&args.k8s_api_url, &args.k8s_warm_pool) {
        (Some(api), Some(pool)) => (api.trim(), pool.trim()),
        _ => {
            anyhow::bail!("--k8s-release-warm-pool requires --k8s-api-url and --k8s-warm-pool");
        }
    };
    if rel_pool == default_pool {
        anyhow::bail!(
            "--k8s-release-warm-pool ('{rel_pool}') must differ from --k8s-warm-pool so untrusted PRs never share the release egress pool"
        );
    }
    build_k8s_pool_runner_for_name(
        args,
        api_url,
        rel_pool,
        false,
        K8sPoolBuildCtx {
            advertise_url,
            registry,
            grpc_client_tls,
            redaction_vault,
            shutdown_rx,
        },
    )
    .map(Some)
}

#[cfg(test)]
fn build_optional_k8s_runner(
    args: &Args,
    advertise_url: &str,
    registry: &Arc<WorkerRegistry>,
) -> Result<Option<Arc<dyn SandboxRunner>>> {
    Ok(
        build_optional_k8s_runner_with_tls(args, advertise_url, registry, None, None, None)?
            .map(|r| r as Arc<dyn SandboxRunner>),
    )
}

fn build_optional_eval_client(args: &Args) -> Result<Option<EvalClient>> {
    let Some(base_url) = &args.eval_endpoint else {
        return Ok(None);
    };
    let eval_cfg = EvalConfig {
        base_url: base_url.clone(),
        model: args.eval_model.clone(),
        api_key: args.eval_api_key.clone(),
        allowed_models: args.eval_allowed_models.clone(),
    };
    sumex_distill::validate_eval_config(&eval_cfg)?;
    Ok(Some(EvalClient::try_with_timeout(
        eval_cfg,
        Duration::from_secs(60),
    )?))
}

fn build_secret_vault(args: &Args) -> Result<SecretVault> {
    build_secret_vault_with(args, |k| std::env::var(k).ok())
}

fn build_secret_vault_with(
    args: &Args,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<SecretVault> {
    let mut secrets = SecretVault::load(args.secrets_file.as_deref())?;
    for (name, opt_val) in [
        ("SUMEX_GITHUB_TOKEN", args.github_token.as_deref()),
        ("SUMEX_AUTH_TOKEN", args.auth_token.as_deref()),
        ("SUMEX_WORKER_AUTH_TOKEN", args.worker_auth_token.as_deref()),
        (
            "SUMEX_KATA_WORKER_AUTH_TOKEN",
            args.kata_worker_auth_token.as_deref(),
        ),
        (
            "SUMEX_COMPILER_CACHE_RW_TOKEN",
            args.compiler_cache_rw_token.as_deref(),
        ),
        (
            "SUMEX_COMPILER_CACHE_RO_TOKEN",
            args.compiler_cache_ro_token.as_deref(),
        ),
        ("SUMEX_EVAL_API_KEY", args.eval_api_key.as_deref()),
        ("SUMEX_K8S_TOKEN", args.k8s_token.as_deref()),
    ] {
        if let Some(val) = opt_val.filter(|v| !v.trim().is_empty()) {
            secrets.insert(name, val);
        }
    }
    for name in [
        "SUMEX_NEON_API_KEY",
        "COSIGN_PASSWORD",
        "COSIGN_PRIVATE_KEY",
        "SIGSTORE_ID_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    ] {
        if let Some(val) = lookup(name).filter(|v| !v.trim().is_empty()) {
            secrets.insert(name, val);
        }
    }
    if let Some(path) = &args.k8s_token_file
        && let Ok(raw) = std::fs::read_to_string(path)
    {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            secrets.insert("SUMEX_K8S_TOKEN_FILE", trimmed);
        }
    }
    Ok(secrets)
}

fn build_http_security_config(
    http_addr: SocketAddr,
    auth_token: Option<&str>,
    mut allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
) -> sumex_server::engine::HttpSecurityConfig {
    let has_auth_token = auth_token.is_some_and(|t| !t.trim().is_empty());
    let ip = http_addr.ip();
    let strict_loopback_host = ip.is_loopback() || !has_auth_token;
    if strict_loopback_host && !ip.is_loopback() && !ip.is_unspecified() {
        let bind_ip = ip.to_string();
        if !allowed_hosts
            .iter()
            .any(|h| h.trim().eq_ignore_ascii_case(&bind_ip))
        {
            allowed_hosts.push(bind_ip);
        }
    }
    sumex_server::engine::HttpSecurityConfig {
        strict_loopback_host,
        allowed_hosts,
        allowed_origins,
        ..sumex_server::engine::HttpSecurityConfig::default()
    }
}

fn validate_listener_auth_policy(
    grpc_addr: SocketAddr,
    http_addr: SocketAddr,
    auth_token: Option<&str>,
    grpc_mtls: bool,
    allow_unauthenticated: bool,
) -> Result<()> {
    let has_token = auth_token.is_some_and(|t| !t.trim().is_empty());
    if !grpc_addr.ip().is_loopback() && !has_token && !grpc_mtls && !allow_unauthenticated {
        anyhow::bail!(
            "refusing unauthenticated non-loopback gRPC bind {grpc_addr}: set --auth-token / SUMEX_AUTH_TOKEN, configure mTLS (--grpc-ca-cert), bind to 127.0.0.1/::1, or pass --allow-unauthenticated for development"
        );
    }
    if !http_addr.ip().is_loopback() && !has_token && !allow_unauthenticated {
        anyhow::bail!(
            "refusing unauthenticated non-loopback HTTP/MCP bind {http_addr}: set --auth-token / SUMEX_AUTH_TOKEN, bind to 127.0.0.1/::1, or pass --allow-unauthenticated for development"
        );
    }
    if allow_unauthenticated
        && !has_token
        && (!grpc_addr.ip().is_loopback() || !http_addr.ip().is_loopback())
    {
        tracing::warn!(
            %grpc_addr,
            %http_addr,
            "starting sumex-server on non-loopback address without --auth-token (--allow-unauthenticated is set); HTTP routes still enforce Host DNS-rebinding allowlists (loopback plus any configured --http-allowed-host / SUMEX_HTTP_ALLOWED_HOSTS)"
        );
    }
    Ok(())
}

fn detect_cli_secret_flags(argv: &[String]) -> Vec<&'static str> {
    const SECRET_FLAGS: &[&str] = &[
        "--auth-token",
        "--worker-auth-token",
        "--kata-worker-auth-token",
        "--compiler-cache-rw-token",
        "--compiler-cache-ro-token",
        "--github-token",
        "--eval-api-key",
        "--k8s-token",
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
        let (cfg, warn): (ServerConfigFile, Option<String>) =
            load_config_file(config_path, SERVER_FORBIDDEN_SECRET_KEYS)?;
        sumex_server::apply_server_config!(&mut args, cfg, &matches);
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

fn validate_cluster_timeout_args(args: &Args) -> Result<()> {
    if args.cluster_no_worker_timeout_secs == 0 {
        anyhow::bail!("--cluster-no-worker-timeout-secs must be >= 1");
    }
    if args.cluster_queue_timeout_secs == 0 {
        anyhow::bail!("--cluster-queue-timeout-secs must be >= 1");
    }
    if args.k8s_claim_timeout_secs == 0 {
        anyhow::bail!("--k8s-claim-timeout-secs must be >= 1");
    }
    if args.k8s_max_concurrent_claims == 0 {
        anyhow::bail!("--k8s-max-concurrent-claims must be >= 1");
    }
    if args.k8s_max_claims_per_run == 0 {
        anyhow::bail!("--k8s-max-claims-per-run must be >= 1");
    }
    if args.max_queued_steps == 0 {
        anyhow::bail!("--max-queued-steps must be >= 1");
    }
    if args.step_queue_wait_timeout_secs == 0 {
        anyhow::bail!("--step-queue-wait-timeout-secs must be >= 1");
    }
    Ok(())
}

fn build_step_queue_config(args: &Args) -> Result<sumex_server::engine::StepQueueConfig> {
    let group_limits =
        sumex_server::engine::parse_concurrency_group_limits(&args.concurrency_group_limits)?;
    Ok(sumex_server::engine::StepQueueConfig {
        group_limits,
        max_queue_depth: args.max_queued_steps,
        queue_wait_timeout: Duration::from_secs(args.step_queue_wait_timeout_secs),
        ..sumex_server::engine::StepQueueConfig::default()
    })
}

fn build_remote_pool_runner_with_timeouts(
    registry: Arc<WorkerRegistry>,
    args: &Args,
    advertise_url: String,
) -> RemoteWorkerPoolRunner {
    RemoteWorkerPoolRunner::new(registry, args.cluster_pool.clone(), advertise_url)
        .with_no_worker_timeout(Duration::from_secs(args.cluster_no_worker_timeout_secs))
        .with_queue_timeout(Duration::from_secs(args.cluster_queue_timeout_secs))
}

fn validate_github_app_args(args: &Args) -> Result<()> {
    match (&args.github_app_id, &args.github_app_private_key) {
        (Some(app_id), Some(_)) => {
            if app_id.trim().is_empty() {
                anyhow::bail!("--github-app-id must not be empty");
            }
        }
        (Some(_), None) => {
            anyhow::bail!("--github-app-id requires --github-app-private-key");
        }
        (None, Some(_)) => {
            anyhow::bail!("--github-app-private-key requires --github-app-id");
        }
        (None, None) => {
            if args.github_app_installation_id.is_some() {
                anyhow::bail!(
                    "--github-app-installation-id requires --github-app-id and --github-app-private-key"
                );
            }
        }
    }
    if args.github_release_token_injection
        && (args.github_app_id.is_none() || args.github_app_private_key.is_none())
    {
        anyhow::bail!(
            "--github-release-token-injection requires --github-app-id and --github-app-private-key"
        );
    }
    Ok(())
}

fn load_github_app_auth(args: &Args) -> Result<Option<GitHubAppAuth>> {
    validate_github_app_args(args)?;
    match (
        args.github_app_id.as_ref(),
        args.github_app_private_key.as_ref(),
    ) {
        (Some(app_id), Some(key_path)) => {
            let private_key_pem = std::fs::read(key_path).with_context(|| {
                format!(
                    "failed reading GitHub App private key from {}",
                    key_path.display()
                )
            })?;
            Ok(Some(GitHubAppAuth {
                app_id: app_id.clone(),
                private_key_pem,
                installation_id: args.github_app_installation_id,
            }))
        }
        _ => Ok(None),
    }
}

fn open_audit_log_for_server(
    path: &std::path::Path,
    recover_truncated_tail: bool,
) -> Result<AuditLog> {
    if recover_truncated_tail {
        let report = AuditLog::recover_truncated_tail(path)?;
        if report.recovered {
            tracing::warn!(
                path = %path.display(),
                preserved_entries = report.preserved_entries,
                truncated_bytes = report.truncated_bytes,
                head_hash = %report.head_hash,
                "recovered truncated trailing line from audit log"
            );
        }
    }
    AuditLog::open(path).map_err(Into::into)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    if let Err(err) = sumex_runner::sandbox::harden_process_non_dumpable() {
        tracing::warn!(
            error = %err,
            "failed to disable process dumpability (PR_SET_DUMPABLE=0)"
        );
    }

    let raw_argv: Vec<String> = std::env::args().collect();
    for flag in detect_cli_secret_flags(&raw_argv) {
        tracing::warn!(
            flag,
            "secret passed on CLI argv is visible in process listings (/proc/<pid>/cmdline); prefer environment variables or secret files"
        );
    }
    let (args, config_perm_warning) = parse_args_with_config()?;
    if let Some(warning) = config_perm_warning {
        tracing::warn!("{warning}");
    }
    run_server_with_shutdown(args, None).await
}

async fn run_server_with_shutdown(
    args: Args,
    external_shutdown: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<()> {
    run_server_with_shutdown_and_addrs(args, external_shutdown, None).await
}

async fn run_server_with_shutdown_and_addrs(
    args: Args,
    external_shutdown: Option<tokio::sync::watch::Receiver<bool>>,
    bound_addrs_tx: Option<tokio::sync::oneshot::Sender<(SocketAddr, SocketAddr)>>,
) -> Result<()> {
    validate_auth_token_arg(args.auth_token.as_deref())?;
    validate_auth_token_arg(args.worker_auth_token.as_deref())?;
    validate_auth_token_arg(args.kata_worker_auth_token.as_deref())?;
    validate_auth_token_arg(args.compiler_cache_rw_token.as_deref())?;
    validate_auth_token_arg(args.compiler_cache_ro_token.as_deref())?;
    let effective_worker_token = args
        .worker_auth_token
        .clone()
        .or_else(|| args.auth_token.clone());
    let telemetry_guard = sumex_server::metrics::init_otel_metrics(args.otlp_endpoint.as_deref())?;
    let (grpc_server_tls, grpc_client_tls) = build_grpc_tls_configs(&args)?;
    let grpc_tls_enabled = grpc_server_tls.is_some();
    let grpc_client_tls_enabled = grpc_client_tls.is_some();
    let grpc_mtls = grpc_server_tls.is_some() && args.grpc_ca_cert.is_some();
    validate_listener_auth_policy(
        args.grpc_addr,
        args.http_addr,
        args.auth_token.as_deref(),
        grpc_mtls,
        args.allow_unauthenticated,
    )?;
    let app_auth = load_github_app_auth(&args)?;
    validate_cluster_timeout_args(&args)?;
    let step_queue_config = build_step_queue_config(&args)?;
    let cas = CasStore::open(&args.data_dir).await?;
    match cas.reconcile_orphaned_runs().await {
        Ok(0) => {}
        Ok(count) => {
            tracing::warn!(
                reconciled = count,
                "reconciled orphaned QUEUED/RUNNING runs to FAILED during startup"
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "failed reconciling orphaned runs during startup");
        }
    }
    match cas.recover_stale_step_queue_entries().await {
        Ok(0) => {}
        Ok(count) => {
            tracing::warn!(
                recovered = count,
                "cleared stale step_queue_entries rows during startup"
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "failed clearing stale step_queue_entries rows during startup");
        }
    }
    let swept_runner = sumex_runner::sweep_stale_runner_artifacts(Duration::from_secs(6 * 3600));
    if swept_runner.any_reaped() {
        tracing::info!(
            reaped_processes = swept_runner.reaped_processes,
            unmounted_overlays = swept_runner.unmounted_overlays,
            removed_temp_dirs = swept_runner.removed_temp_dirs,
            removed_socket_dirs = swept_runner.removed_socket_dirs,
            "reaped stale runner artifacts on startup"
        );
    }
    let audit_log = open_audit_log_for_server(
        &args.data_dir.join("audit.jsonl"),
        args.audit_recover_truncated_tail,
    )?;
    let secrets = build_secret_vault(&args)?;
    let runtime_secrets = Arc::new(std::sync::RwLock::new(secrets.clone()));

    let eval_client = build_optional_eval_client(&args)?;

    let cluster_enabled = should_expose_worker_registry(&args.runner);
    if should_warn_shared_worker_token(
        cluster_enabled,
        args.worker_auth_token.as_deref(),
        args.auth_token.as_deref(),
    ) {
        tracing::warn!(
            "WorkerRegistryService is sharing --auth-token with ControlPlane/MCP; set --worker-auth-token / SUMEX_WORKER_AUTH_TOKEN to separate client and worker planes"
        );
    }
    let worker_registry = Arc::new(WorkerRegistry::new(cas.clone(), 30_000));
    // Bind gRPC and HTTP listeners before resolving advertise URL and spawning background loops
    // so `:0` ephemeral ports are never subject to bind-and-drop TOCTOU races.
    let grpc_listener = tokio::net::TcpListener::bind(args.grpc_addr)
        .await
        .with_context(|| format!("failed to bind gRPC listener {}", args.grpc_addr))?;
    let bound_grpc_addr = grpc_listener
        .local_addr()
        .context("resolve bound gRPC listener address")?;
    let http_listener = tokio::net::TcpListener::bind(args.http_addr)
        .await
        .with_context(|| format!("failed to bind HTTP listener {}", args.http_addr))?;
    let bound_http_addr = http_listener
        .local_addr()
        .context("resolve bound HTTP listener address")?;
    let advertise_url = default_advertise_url_with_tls(
        args.control_plane_advertise_url.clone(),
        bound_grpc_addr,
        grpc_tls_enabled,
    );
    sumex_server::tls::enforce_tls_endpoint_scheme(
        &advertise_url,
        grpc_tls_enabled || grpc_client_tls.is_some(),
    )?;

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut k8s_runner_handle: Option<Arc<K8sSandboxPoolRunner>> = None;
    let mut k8s_release_runner_handle: Option<Arc<K8sSandboxPoolRunner>> = None;
    let runner: Arc<dyn SandboxRunner> = match args.runner {
        RunnerBackend::Local => {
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
                    "configured Linux kernel isolation for local runner"
                );
            }
            Arc::new(LocalIsolatedRunner::with_sandbox(sandbox_cfg))
        }
        RunnerBackend::Overlay => {
            let extra_env = initialize_local_toolchain_env(&args.data_dir)?;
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
                    "configured Linux kernel isolation for overlay runner"
                );
            }
            Arc::new(OverlayIsolatedRunner::with_extra_env(extra_env).with_sandbox(sandbox_cfg))
        }
        RunnerBackend::Firecracker => {
            let cfg = FirecrackerConfig {
                firecracker_bin: args.fc_bin.clone(),
                kernel_path: args.fc_kernel.clone(),
                rootfs_path: args.fc_rootfs.clone(),
                snapshot_dir: args.fc_snapshot_dir.clone(),
                pool_slots: args.fc_slots,
                guest_unprivileged_uid: (args.fc_guest_uid != 0).then_some(args.fc_guest_uid),
                ..FirecrackerConfig::default()
            };
            let swept_snaps = sumex_runner::firecracker::sweep_stale_snapshot_temps(
                &args.fc_snapshot_dir,
                Duration::from_secs(0),
            );
            if swept_snaps > 0 {
                tracing::info!(
                    swept_snapshot_temps = swept_snaps,
                    "reaped stale Firecracker snapshot temp files on startup"
                );
            }
            let fc = FirecrackerRunner::new(cfg);
            fc.ensure_snapshot().await?;
            Arc::new(fc)
        }
        RunnerBackend::Cluster => {
            let warm_pool: Arc<dyn SandboxRunner> = Arc::new(
                build_remote_pool_runner_with_timeouts(
                    worker_registry.clone(),
                    &args,
                    advertise_url.clone(),
                )
                .with_auth_token(effective_worker_token.clone())
                .with_grpc_tls(grpc_client_tls.clone()),
            );
            let ephemeral_pool = build_optional_k8s_runner_with_tls(
                &args,
                &advertise_url,
                &worker_registry,
                grpc_client_tls.clone(),
                Some(runtime_secrets.clone()),
                Some(shutdown_rx.clone()),
            )?;
            let release_pool = build_optional_k8s_release_runner_with_tls(
                &args,
                &advertise_url,
                &worker_registry,
                grpc_client_tls.clone(),
                Some(runtime_secrets.clone()),
                Some(shutdown_rx.clone()),
            )?;
            k8s_runner_handle = ephemeral_pool.clone();
            k8s_release_runner_handle = release_pool.clone();
            Arc::new(
                TieredClusterRunner::new(
                    warm_pool,
                    ephemeral_pool.map(|r| r as Arc<dyn SandboxRunner>),
                )
                .with_release_ephemeral_pool(release_pool.map(|r| r as Arc<dyn SandboxRunner>)),
            )
        }
        RunnerBackend::Hybrid => {
            let extra_env = initialize_local_toolchain_env(&args.data_dir)?;
            let local_runner: Arc<dyn SandboxRunner> = match args.hybrid_local_backend {
                HybridLocalBackend::Overlay => {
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
                            "configured Linux kernel isolation for hybrid overlay runner"
                        );
                    }
                    Arc::new(
                        OverlayIsolatedRunner::with_extra_env(extra_env).with_sandbox(sandbox_cfg),
                    )
                }
                HybridLocalBackend::Local => {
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
                            "configured Linux kernel isolation for hybrid local runner"
                        );
                    }
                    Arc::new(
                        LocalIsolatedRunner::with_extra_env(extra_env).with_sandbox(sandbox_cfg),
                    )
                }
            };
            let local_vcpus = args.local_vcpus.filter(|&v| v > 0).unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .ok()
                    .and_then(|n| u32::try_from(n.get()).ok())
                    .unwrap_or((args.local_slots.max(1) as u32) * 2)
            });
            let remote_pool_a: Arc<dyn SandboxRunner> = Arc::new(
                build_remote_pool_runner_with_timeouts(
                    worker_registry.clone(),
                    &args,
                    advertise_url.clone(),
                )
                .with_auth_token(effective_worker_token.clone())
                .with_grpc_tls(grpc_client_tls.clone()),
            );
            let ephemeral_pool_b = build_optional_k8s_runner_with_tls(
                &args,
                &advertise_url,
                &worker_registry,
                grpc_client_tls.clone(),
                Some(runtime_secrets.clone()),
                Some(shutdown_rx.clone()),
            )?;
            let release_pool_b = build_optional_k8s_release_runner_with_tls(
                &args,
                &advertise_url,
                &worker_registry,
                grpc_client_tls.clone(),
                Some(runtime_secrets.clone()),
                Some(shutdown_rx.clone()),
            )?;
            k8s_runner_handle = ephemeral_pool_b.clone();
            k8s_release_runner_handle = release_pool_b.clone();
            Arc::new(
                HybridSpilloverRunner::new(
                    local_runner,
                    remote_pool_a,
                    ephemeral_pool_b.map(|r| r as Arc<dyn SandboxRunner>),
                    worker_registry.clone(),
                    HybridSpilloverConfig {
                        local_slots: args.local_slots,
                        local_vcpus,
                        pool: args.cluster_pool.clone(),
                        queue_for_autoscaler: args.hybrid_queue_for_autoscaler,
                    },
                )
                .with_release_ephemeral_pool(release_pool_b.map(|r| r as Arc<dyn SandboxRunner>)),
            )
        }
        RunnerBackend::K8sSandbox => {
            let k8s = build_optional_k8s_runner_with_tls(
                &args,
                &advertise_url,
                &worker_registry,
                grpc_client_tls.clone(),
                Some(runtime_secrets.clone()),
                Some(shutdown_rx.clone()),
            )?
            .context("--k8s-api-url and --k8s-warm-pool are required for --runner k8s-sandbox")?;
            let release_k8s = build_optional_k8s_release_runner_with_tls(
                &args,
                &advertise_url,
                &worker_registry,
                grpc_client_tls,
                Some(runtime_secrets.clone()),
                Some(shutdown_rx.clone()),
            )?;
            k8s_runner_handle = Some(k8s.clone());
            k8s_release_runner_handle = release_k8s.clone();
            if let Some(rel) = release_k8s {
                Arc::new(sumex_server::cluster::K8sDualSandboxPoolRunner::new(
                    k8s, rel,
                ))
            } else {
                k8s
            }
        }
    };

    let swept_tempdirs =
        sumex_core::sweep_stale_tempdirs(&std::env::temp_dir(), Duration::from_secs(3600));
    tracing::info!(
        swept = swept_tempdirs,
        "checked stale base-tree cache tempdirs on startup"
    );

    let mut k8s_reaper_handle = None;
    if let Some(ref k8s) = k8s_runner_handle {
        let now_secs = sumex_core::cas::unix_now_secs();
        match k8s.reap_orphaned_claims_on_startup(now_secs).await {
            Ok(0) => {}
            Ok(reaped) => {
                tracing::info!(
                    reaped,
                    "reaped expired orphaned Kubernetes SandboxClaims on startup"
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed reaping orphaned Kubernetes SandboxClaims on startup");
            }
        }
        k8s_reaper_handle = k8s.spawn_periodic_reaper(
            Duration::from_secs(sumex_server::cluster::DEFAULT_K8S_REAPER_INTERVAL_SECS),
            Some(shutdown_rx.clone()),
        );
    }
    let mut k8s_release_reaper_handle = None;
    if let Some(ref k8s_rel) = k8s_release_runner_handle {
        let now_secs = sumex_core::cas::unix_now_secs();
        match k8s_rel.reap_orphaned_claims_on_startup(now_secs).await {
            Ok(0) => {}
            Ok(reaped) => {
                tracing::info!(
                    reaped,
                    "reaped expired orphaned Kubernetes release SandboxClaims on startup"
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed reaping orphaned Kubernetes release SandboxClaims on startup");
            }
        }
        k8s_release_reaper_handle = k8s_rel.spawn_periodic_reaper(
            Duration::from_secs(sumex_server::cluster::DEFAULT_K8S_REAPER_INTERVAL_SECS),
            Some(shutdown_rx.clone()),
        );
    }

    let policy = build_policy_engine(&args);
    let provenance_signing = build_provenance_signing_config(&args)?;
    let merge_queue_config = build_merge_queue_config(&args);
    let merge_executor = build_merge_executor(&args, &merge_queue_config, app_auth.as_ref())?;
    let mut engine_builder = SumexEngine::new(
        cas,
        runner.clone(),
        args.repo_root.clone(),
        args.auth_token.clone(),
        audit_log,
        eval_client,
        secrets,
    )
    .with_runtime_secrets(runtime_secrets)
    .with_worker_auth_tokens(
        args.worker_auth_token.clone(),
        args.kata_worker_auth_token.clone(),
    )
    .with_compiler_cache_auth_tokens(
        args.compiler_cache_rw_token.clone(),
        args.compiler_cache_ro_token.clone(),
    )
    .with_shutdown(shutdown_rx.clone())
    .with_policy(policy)
    .with_merge_queue_config(merge_queue_config)
    .with_merge_executor(merge_executor)
    .with_gc_max_age_secs(args.gc_max_age_secs)
    .with_gc_min_blob_age_secs(args.gc_min_blob_age_secs)
    .with_gc_runs_max_age_secs((args.gc_runs_max_age_secs > 0).then_some(args.gc_runs_max_age_secs))
    .with_gc_compiler_cache_max_bytes(
        (args.compiler_cache_max_bytes > 0).then_some(args.compiler_cache_max_bytes),
    )
    .with_gc_max_bytes((args.gc_max_bytes > 0).then_some(args.gc_max_bytes))
    .with_max_concurrent_runs(args.max_concurrent_runs)
    .with_step_queue_config(step_queue_config)
    .with_provenance_signing(provenance_signing)
    .with_http_security(build_http_security_config(
        args.http_addr,
        args.auth_token.as_deref(),
        args.http_allowed_hosts.clone(),
        args.http_allowed_origins.clone(),
    ));
    if cluster_enabled {
        engine_builder = engine_builder.with_worker_registry(worker_registry.clone());
    }
    if let Some(ref k8s) = k8s_runner_handle {
        engine_builder = engine_builder.with_k8s_pool_b(k8s.clone());
    }
    if let Some(ref k8s_rel) = k8s_release_runner_handle {
        k8s_rel.attach_metrics(Arc::clone(&engine_builder.metrics));
    }
    if args.github_release_token_injection {
        let app = app_auth.clone().context(
            "--github-release-token-injection requires --github-app-id and --github-app-private-key",
        )?;
        let provider = sumex_server::github::GitHubAppReleaseTokenProvider::try_new(
            args.github_api_url.clone(),
            app,
        )?;
        engine_builder = engine_builder.with_release_token_provider(Arc::new(provider));
        info!(
            "enabled opt-in ephemeral GitHub release token injection for authoritative Stage::Release ephemeral_vm steps"
        );
    }
    let engine = Arc::new(engine_builder);
    if let Err(err) = engine.seed_metrics_from_cas().await {
        tracing::warn!(error = %err, "failed seeding Prometheus counters from persisted SQLite runs on startup");
    }

    let gc_handle = engine.spawn_periodic_gc_with_shutdown(
        args.gc_interval_secs,
        args.gc_max_age_secs,
        Some(shutdown_rx.clone()),
    );

    let mirrors_dir = args.data_dir.join("mirrors");
    let mut poller_handle = None;
    let github_poller = if !args.github_repos.is_empty() {
        let poller = Arc::new(
            GitHubPoller::new(
                GitHubConfig {
                    repos: args.github_repos.clone(),
                    token: args.github_token.clone(),
                    app_auth,
                    poll_interval_secs: args.github_poll_secs,
                    api_base_url: args.github_api_url.clone(),
                    git_clone_base_url: args.github_clone_url.clone(),
                    mirrors_dir: mirrors_dir.clone(),
                    state_path: Some(args.data_dir.join("github_poller_state.json")),
                    seed_initial_refs: true,
                    dry_run_status: args.github_dry_run,
                },
                engine.clone(),
            )
            .with_per_step_checks(args.github_per_step_checks)
            .with_recheck_comments(args.github_recheck_comments)
            .with_speculative_queue(args.github_speculative_queue)
            .with_details_base_url(args.github_details_base_url.clone())
            .with_bot_actors(args.github_bot_actors.clone()),
        );
        poller_handle = poller
            .clone()
            .spawn_with_shutdown(Some(shutdown_rx.clone()));
        Some(poller)
    } else {
        None
    };

    let mut scheduler_builder =
        PipelineScheduler::new(engine.clone(), args.repo_root.clone(), Some(mirrors_dir))
            .with_state_path(args.data_dir.join("scheduler_state.json"));
    if let Some(ref poller) = github_poller {
        scheduler_builder = scheduler_builder.with_mirror_locks(poller.mirror_locks_handle());
    }
    let scheduler = Arc::new(scheduler_builder);
    let scheduler_handle = scheduler
        .clone()
        .spawn_with_shutdown(args.scheduler_tick_secs, Some(shutdown_rx.clone()));

    let cp_service = ControlPlaneService::new(engine.clone());
    let grpc_service = pb::control_plane_server::ControlPlaneServer::new(cp_service)
        .max_decoding_message_size(sumex_server::cluster::MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(sumex_server::cluster::MAX_GRPC_MESSAGE_BYTES);
    let worker_registry_service = cluster_enabled.then(|| {
        pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
            WorkerRegistryGrpcService::new(worker_registry)
                .with_auth_token(effective_worker_token.clone())
                .with_fetch_only_auth_token(args.kata_worker_auth_token.clone())
                .with_require_tls(worker_registry_requires_tls(
                    grpc_tls_enabled,
                    grpc_client_tls_enabled,
                ))
                .with_allowed_worker_hosts(args.allowed_worker_hosts.clone()),
        )
        .max_decoding_message_size(sumex_server::cluster::MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(sumex_server::cluster::MAX_GRPC_MESSAGE_BYTES)
    });
    let http_router = mcp::build_http_router(engine.clone(), github_poller, Some(scheduler));

    info!(
        grpc_addr = %bound_grpc_addr,
        grpc_tls_enabled = grpc_tls_enabled,
        http_addr = %bound_http_addr,
        runner = runner.backend_name(),
        eval_enabled = args.eval_endpoint.is_some(),
        otlp_enabled = args
            .otlp_endpoint
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        github_repos = ?args.github_repos,
        data_dir = %args.data_dir.display(),
        "starting sumex-server (gRPC + MCP Streamable HTTP/SSE)"
    );

    if let Some(tx) = bound_addrs_tx {
        let _ = tx.send((bound_grpc_addr, bound_http_addr));
    }

    let mut grpc_shutdown = shutdown_rx.clone();
    let mut http_shutdown = shutdown_rx.clone();
    let listener_shutdown = shutdown_rx;
    tokio::spawn(async move {
        if let Some(mut ext_rx) = external_shutdown {
            let _ = ext_rx.wait_for(|&s| s).await;
        } else {
            shutdown_signal().await;
        }
        info!("shutdown signal received; stopping gRPC and HTTP listeners gracefully");
        let _ = shutdown_tx.send(true);
    });

    let grpc_incoming = tokio_stream::wrappers::TcpListenerStream::new(grpc_listener);
    let mut grpc_builder = sumex_server::cluster::apply_grpc_server_defaults(Server::builder());
    if let Some(tls) = grpc_server_tls {
        grpc_builder = grpc_builder
            .tls_config(tls)
            .context("configure gRPC TLS on sumex-server")?;
    }
    let grpc_fut = grpc_builder
        .add_service(grpc_service)
        .add_optional_service(worker_registry_service)
        .serve_with_incoming_shutdown(grpc_incoming, async move {
            let _ = grpc_shutdown.wait_for(|&s| s).await;
        });

    let http_fut = axum::serve(http_listener, http_router).with_graceful_shutdown(async move {
        let _ = http_shutdown.wait_for(|&s| s).await;
    });

    serve_listeners_until_shutdown(
        grpc_fut,
        async { http_fut.await },
        listener_shutdown,
        Duration::from_secs(10),
    )
    .await?;

    drain_server_shutdown(
        &engine,
        ServerShutdownHandles {
            k8s_runner: k8s_runner_handle.as_deref(),
            k8s_release_runner: k8s_release_runner_handle.as_deref(),
            gc_handle,
            scheduler_handle,
            poller_handle,
            k8s_reaper_handle,
            k8s_release_reaper_handle,
        },
        &telemetry_guard,
    )
    .await;

    Ok(())
}

const SHUTDOWN_PRODUCERS_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_ACTIVE_RUNS_TIMEOUT: Duration = Duration::from_secs(25);
const SHUTDOWN_K8S_CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_WAL_TRUNCATE_TIMEOUT: Duration = Duration::from_secs(5);

async fn drain_server_shutdown_phases(
    stop_producers: impl std::future::Future<Output = ()>,
    drain_runs: impl std::future::Future<Output = ()>,
    drain_k8s: impl std::future::Future<Output = ()>,
    checkpoint_wal: impl std::future::Future<Output = ()>,
    shutdown_telemetry: impl FnOnce(),
) {
    stop_producers.await;
    drain_runs.await;
    drain_k8s.await;
    checkpoint_wal.await;
    shutdown_telemetry();
}

struct ServerShutdownHandles<'a> {
    k8s_runner: Option<&'a K8sSandboxPoolRunner>,
    k8s_release_runner: Option<&'a K8sSandboxPoolRunner>,
    gc_handle: Option<tokio::task::JoinHandle<()>>,
    scheduler_handle: Option<tokio::task::JoinHandle<()>>,
    poller_handle: Option<tokio::task::JoinHandle<()>>,
    k8s_reaper_handle: Option<tokio::task::JoinHandle<()>>,
    k8s_release_reaper_handle: Option<tokio::task::JoinHandle<()>>,
}

async fn drain_server_shutdown(
    engine: &SumexEngine,
    handles: ServerShutdownHandles<'_>,
    telemetry_guard: &sumex_server::metrics::TelemetryGuard,
) {
    let ServerShutdownHandles {
        k8s_runner,
        k8s_release_runner,
        gc_handle,
        scheduler_handle,
        poller_handle,
        k8s_reaper_handle,
        k8s_release_reaper_handle,
    } = handles;
    let stop_producers = async {
        let _ = tokio::time::timeout(SHUTDOWN_PRODUCERS_TIMEOUT, async {
            let drain_gc = async {
                if let Some(h) = gc_handle {
                    let _ = h.await;
                }
            };
            let drain_sched = async {
                if let Some(h) = scheduler_handle {
                    let _ = h.await;
                }
            };
            let drain_poller = async {
                if let Some(h) = poller_handle {
                    let _ = h.await;
                }
            };
            let drain_reaper = async {
                if let Some(h) = k8s_reaper_handle {
                    let _ = h.await;
                }
            };
            let drain_release_reaper = async {
                if let Some(h) = k8s_release_reaper_handle {
                    let _ = h.await;
                }
            };
            tokio::join!(
                drain_gc,
                drain_sched,
                drain_poller,
                drain_reaper,
                drain_release_reaper
            );
        })
        .await;
    };
    let drain_runs = async {
        let drained = engine.drain_active_runs(SHUTDOWN_ACTIVE_RUNS_TIMEOUT).await;
        tracing::info!(
            drained,
            remaining = engine.active_run_count(),
            "finished draining active runs"
        );
    };
    let drain_k8s = async {
        if let Some(k8s) = k8s_runner {
            let _ = k8s.drain_claim_cleanups(SHUTDOWN_K8S_CLEANUP_TIMEOUT).await;
        }
        if let Some(k8s_rel) = k8s_release_runner {
            let _ = k8s_rel
                .drain_claim_cleanups(SHUTDOWN_K8S_CLEANUP_TIMEOUT)
                .await;
        }
    };
    let checkpoint_wal = async {
        match tokio::time::timeout(
            SHUTDOWN_WAL_TRUNCATE_TIMEOUT,
            engine.cas.checkpoint_wal_truncate(),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "failed to truncate SQLite WAL during shutdown");
            }
            Err(_) => {
                tracing::warn!("timed out truncating SQLite WAL during shutdown");
            }
        }
    };
    drain_server_shutdown_phases(
        stop_producers,
        drain_runs,
        drain_k8s,
        checkpoint_wal,
        || {
            if let Err(e) = telemetry_guard.shutdown() {
                tracing::warn!(error = %e, "failed to flush OpenTelemetry metrics on shutdown");
            }
        },
    )
    .await;
}

async fn serve_listeners_until_shutdown<G, H, GE, HE>(
    grpc_fut: G,
    http_fut: H,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    drain_timeout: Duration,
) -> Result<()>
where
    G: std::future::Future<Output = std::result::Result<(), GE>>,
    H: std::future::Future<Output = std::result::Result<(), HE>>,
    GE: Into<anyhow::Error>,
    HE: Into<anyhow::Error>,
{
    let serve_fut = async move {
        tokio::try_join!(async { grpc_fut.await.map_err(Into::into) }, async {
            http_fut.await.map_err(Into::into)
        })?;
        Ok::<(), anyhow::Error>(())
    };
    tokio::pin!(serve_fut);
    tokio::select! {
        res = &mut serve_fut => {
            res?;
        }
        () = async {
            let _ = shutdown_rx.wait_for(|&s| s).await;
        } => {
            match tokio::time::timeout(drain_timeout, &mut serve_fut).await {
                Ok(res) => res?,
                Err(_) => {
                    tracing::warn!(
                        timeout_secs = drain_timeout.as_secs(),
                        "timed out waiting for gRPC/HTTP listeners to drain"
                    );
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod issue_112_k8s_runner_tests {
    use super::*;

    #[test]
    fn rejects_partial_k8s_flags_and_missing_token_file() {
        let cas_dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cas = rt.block_on(CasStore::open(cas_dir.path())).unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        // Neither flag set -> Ok(None)
        let none_args = Args::try_parse_from(["sumex-server"]).unwrap();
        assert!(
            build_optional_k8s_runner(&none_args, "http://127.0.0.1:50051", &registry)
                .unwrap()
                .is_none()
        );

        // --k8s-api-url without --k8s-warm-pool -> Err
        let only_api =
            Args::try_parse_from(["sumex-server", "--k8s-api-url", "https://k8s.local"]).unwrap();
        assert!(
            build_optional_k8s_runner(&only_api, "http://127.0.0.1:50051", &registry).is_err(),
            "expected --k8s-api-url without --k8s-warm-pool to fail"
        );

        // --k8s-warm-pool without --k8s-api-url -> Err
        let only_pool =
            Args::try_parse_from(["sumex-server", "--k8s-warm-pool", "kata-pool"]).unwrap();
        assert!(
            build_optional_k8s_runner(&only_pool, "http://127.0.0.1:50051", &registry).is_err(),
            "expected --k8s-warm-pool without --k8s-api-url to fail"
        );

        // --k8s-token-file without --k8s-api-url / --k8s-warm-pool -> Err
        let only_tok_file =
            Args::try_parse_from(["sumex-server", "--k8s-token-file", "/tmp/nonexistent"]).unwrap();
        assert!(
            build_optional_k8s_runner(&only_tok_file, "http://127.0.0.1:50051", &registry).is_err(),
            "expected dangling --k8s-token-file to fail"
        );

        // Missing --k8s-token-file with valid api_url & warm_pool -> Err
        let missing_tok = Args::try_parse_from([
            "sumex-server",
            "--k8s-api-url",
            "https://k8s.local",
            "--k8s-warm-pool",
            "kata-pool",
            "--k8s-token-file",
            "/tmp/definitely-missing-sumex-k8s-token",
        ])
        .unwrap();
        assert!(
            build_optional_k8s_runner(&missing_tok, "http://127.0.0.1:50051", &registry).is_err(),
            "expected unreadable --k8s-token-file to fail"
        );

        // Empty --k8s-token-file -> Err
        let tok_dir = tempfile::tempdir().unwrap();
        let empty_tok_path = tok_dir.path().join("empty-token");
        std::fs::write(&empty_tok_path, "   \n").unwrap();
        let empty_tok_args = Args::try_parse_from([
            "sumex-server",
            "--k8s-api-url",
            "https://k8s.local",
            "--k8s-warm-pool",
            "kata-pool",
            "--k8s-token-file",
            empty_tok_path.to_str().unwrap(),
        ])
        .unwrap();
        assert!(
            build_optional_k8s_runner(&empty_tok_args, "http://127.0.0.1:50051", &registry)
                .is_err(),
            "expected empty --k8s-token-file to fail"
        );

        // Valid --k8s-token-file succeeds and wires runner.
        let valid_tok_path = tok_dir.path().join("valid-token");
        std::fs::write(&valid_tok_path, "tok-initial\n").unwrap();
        let valid_args = Args::try_parse_from([
            "sumex-server",
            "--k8s-api-url",
            "https://k8s.local",
            "--k8s-warm-pool",
            "kata-pool",
            "--k8s-token-file",
            valid_tok_path.to_str().unwrap(),
        ])
        .unwrap();
        assert!(
            build_optional_k8s_runner(&valid_args, "http://127.0.0.1:50051", &registry)
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn build_optional_k8s_runner_wires_token_file_for_dynamic_rotation() {
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::post;
        use axum::{Json, Router};
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let cas_dir = tempfile::tempdir().unwrap();
        let ws_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(cas_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let tok_dir = tempfile::tempdir().unwrap();
        let tok_path = tok_dir.path().join("token");
        std::fs::write(&tok_path, "tok-main-1\n").unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_post = calls.clone();
        let tok_post = tok_path.clone();
        let app = Router::new().route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/default/sandboxclaims",
            post(move |headers: HeaderMap| {
                let c = calls_post.clone();
                let tp = tok_post.clone();
                async move {
                    let n = c.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        std::fs::write(&tp, "tok-main-2\n").unwrap();
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                    }
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok());
                    if auth == Some("Bearer tok-main-2") {
                        // Return 403 after auth succeeded to confirm tok-main-2 was accepted.
                        (
                            StatusCode::FORBIDDEN,
                            Json(json!({ "accepted_new_token": true })),
                        )
                    } else {
                        (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })))
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let args = Args::try_parse_from([
            "sumex-server",
            "--k8s-api-url",
            &format!("http://{addr}"),
            "--k8s-warm-pool",
            "kata-pool",
            "--k8s-token-file",
            tok_path.to_str().unwrap(),
        ])
        .unwrap();
        let runner = build_optional_k8s_runner(&args, "http://127.0.0.1:50051", &registry)
            .unwrap()
            .unwrap();
        let step = sumex_core::StepSpec {
            id: "k8s-wire".into(),
            name: None,
            stage: sumex_core::Stage::PrePr,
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
            concurrency: None,
            priority: sumex_core::StepPriority::Normal,
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            services: vec![],
            schedule: None,
        };
        let err = runner.execute_step(ws_dir.path(), &step).await.unwrap_err();
        assert!(
            err.to_string().contains("403"),
            "expected retried request with tok-main-2 to reach 403, got: {err}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}

#[cfg(test)]
mod cluster_timeout_tests {
    use super::*;

    #[test]
    fn issue_151_parses_validates_and_wires_cluster_and_claim_timeouts() {
        let defaults = Args::try_parse_from(["sumex-server"]).unwrap();
        assert_eq!(defaults.cluster_no_worker_timeout_secs, 600);
        assert_eq!(defaults.cluster_queue_timeout_secs, 1800);
        assert_eq!(defaults.k8s_claim_timeout_secs, 120);
        validate_cluster_timeout_args(&defaults).unwrap();

        let custom = Args::try_parse_from([
            "sumex-server",
            "--cluster-pool",
            "gpu-warm",
            "--cluster-no-worker-timeout-secs",
            "900",
            "--cluster-queue-timeout-secs",
            "3600",
            "--k8s-claim-timeout-secs",
            "180",
        ])
        .unwrap();
        validate_cluster_timeout_args(&custom).unwrap();

        let cas_dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cas = rt.block_on(CasStore::open(cas_dir.path())).unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let runner = build_remote_pool_runner_with_timeouts(
            registry.clone(),
            &custom,
            "http://127.0.0.1:50051".to_string(),
        );
        assert_eq!(runner.pool, "gpu-warm");
        assert_eq!(runner.wait_timeout, Duration::from_secs(900));
        assert_eq!(runner.queue_timeout, Duration::from_secs(3600));

        for (flag, args_vec) in [
            (
                "--cluster-no-worker-timeout-secs",
                vec!["sumex-server", "--cluster-no-worker-timeout-secs", "0"],
            ),
            (
                "--cluster-queue-timeout-secs",
                vec!["sumex-server", "--cluster-queue-timeout-secs", "0"],
            ),
            (
                "--k8s-claim-timeout-secs",
                vec!["sumex-server", "--k8s-claim-timeout-secs", "0"],
            ),
            (
                "--max-queued-steps",
                vec!["sumex-server", "--max-queued-steps", "0"],
            ),
            (
                "--step-queue-wait-timeout-secs",
                vec!["sumex-server", "--step-queue-wait-timeout-secs", "0"],
            ),
        ] {
            let parsed = Args::try_parse_from(args_vec).unwrap();
            let err = validate_cluster_timeout_args(&parsed).unwrap_err();
            assert!(
                err.to_string().contains(flag),
                "expected error referencing {flag}, got: {err}"
            );
        }

        let sq_args = Args::try_parse_from([
            "sumex-server",
            "--concurrency-group-limit",
            "mutation=2,fuzz=1",
            "--max-queued-steps",
            "128",
            "--step-queue-wait-timeout-secs",
            "900",
        ])
        .unwrap();
        let sq_cfg = build_step_queue_config(&sq_args).unwrap();
        assert_eq!(sq_cfg.group_limits.get("mutation"), Some(&2));
        assert_eq!(sq_cfg.group_limits.get("fuzz"), Some(&1));
        assert_eq!(sq_cfg.max_queue_depth, 128);
        assert_eq!(sq_cfg.queue_wait_timeout, Duration::from_secs(900));

        let sq_bad =
            Args::try_parse_from(["sumex-server", "--concurrency-group-limit", "mutation=0"])
                .unwrap();
        assert!(build_step_queue_config(&sq_bad).is_err());

        let k8s_zero = Args::try_parse_from([
            "sumex-server",
            "--k8s-api-url",
            "https://k8s.local",
            "--k8s-warm-pool",
            "kata-pool",
            "--k8s-claim-timeout-secs",
            "0",
        ])
        .unwrap();
        let k8s_err =
            match build_optional_k8s_runner(&k8s_zero, "http://127.0.0.1:50051", &registry) {
                Ok(_) => panic!("expected zero k8s claim timeout to fail"),
                Err(e) => e,
            };
        assert!(
            k8s_err.to_string().contains("--k8s-claim-timeout-secs"),
            "unexpected k8s zero timeout error: {k8s_err}"
        );
    }

    #[test]
    fn issue_217_parses_validates_and_wires_k8s_max_concurrent_claims() {
        let defaults = Args::try_parse_from(["sumex-server"]).unwrap();
        assert_eq!(defaults.k8s_max_concurrent_claims, 2);
        validate_cluster_timeout_args(&defaults).unwrap();

        let cas_dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cas = rt.block_on(CasStore::open(cas_dir.path())).unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let custom = Args::try_parse_from([
            "sumex-server",
            "--k8s-api-url",
            "https://k8s.local",
            "--k8s-warm-pool",
            "kata-pool",
            "--k8s-max-concurrent-claims",
            "5",
        ])
        .unwrap();
        assert_eq!(custom.k8s_max_concurrent_claims, 5);
        validate_cluster_timeout_args(&custom).unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let k8s = build_optional_k8s_runner_with_tls(
            &custom,
            "http://127.0.0.1:50051",
            &registry,
            None,
            None,
            Some(rx),
        )
        .unwrap()
        .expect("expected k8s runner");
        assert_eq!(k8s.max_concurrent_claims(), 5);

        let zero = Args::try_parse_from([
            "sumex-server",
            "--k8s-api-url",
            "https://k8s.local",
            "--k8s-warm-pool",
            "kata-pool",
            "--k8s-max-concurrent-claims",
            "0",
        ])
        .unwrap();
        let val_err = validate_cluster_timeout_args(&zero).unwrap_err();
        assert!(
            val_err.to_string().contains("--k8s-max-concurrent-claims"),
            "unexpected validation error: {val_err}"
        );
        let build_err = match build_optional_k8s_runner_with_tls(
            &zero,
            "http://127.0.0.1:50051",
            &registry,
            None,
            None,
            None,
        ) {
            Ok(_) => panic!("expected zero k8s max concurrent claims to fail"),
            Err(e) => e,
        };
        assert!(
            build_err
                .to_string()
                .contains("--k8s-max-concurrent-claims"),
            "unexpected build error: {build_err}"
        );
    }

    #[test]
    fn issue_274_parses_validates_and_wires_k8s_max_claims_per_run() {
        let defaults = Args::try_parse_from(["sumex-server"]).unwrap();
        assert_eq!(defaults.k8s_max_claims_per_run, 1);
        validate_cluster_timeout_args(&defaults).unwrap();

        let cas_dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cas = rt.block_on(CasStore::open(cas_dir.path())).unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let custom = Args::try_parse_from([
            "sumex-server",
            "--k8s-api-url",
            "https://k8s.local",
            "--k8s-warm-pool",
            "kata-pool",
            "--k8s-max-concurrent-claims",
            "4",
            "--k8s-max-claims-per-run",
            "3",
        ])
        .unwrap();
        assert_eq!(custom.k8s_max_claims_per_run, 3);
        validate_cluster_timeout_args(&custom).unwrap();
        let k8s = build_optional_k8s_runner_with_tls(
            &custom,
            "http://127.0.0.1:50051",
            &registry,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("expected k8s runner");
        assert_eq!(k8s.max_claims_per_run(), 3);

        let zero = Args::try_parse_from([
            "sumex-server",
            "--k8s-api-url",
            "https://k8s.local",
            "--k8s-warm-pool",
            "kata-pool",
            "--k8s-max-claims-per-run",
            "0",
        ])
        .unwrap();
        let val_err = validate_cluster_timeout_args(&zero).unwrap_err();
        assert!(
            val_err.to_string().contains("--k8s-max-claims-per-run"),
            "unexpected validation error: {val_err}"
        );
        let build_err = match build_optional_k8s_runner_with_tls(
            &zero,
            "http://127.0.0.1:50051",
            &registry,
            None,
            None,
            None,
        ) {
            Ok(_) => panic!("expected zero k8s max claims per run to fail"),
            Err(e) => e,
        };
        assert!(
            build_err.to_string().contains("--k8s-max-claims-per-run"),
            "unexpected build error: {build_err}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_policy_and_bot_actor_flags_with_defaults_and_overrides() {
        let defaults = Args::try_parse_from(["sumex-server"]).unwrap();
        let def_policy = build_policy_engine(&defaults);
        assert!(!def_policy.require_tests_on_src_change);
        assert!(def_policy.block_pipeline_edits_by_agent);
        assert!(def_policy.detect_reward_hacking);
        assert!(def_policy.block_secrets);
        for expected in [
            ".sumex/",
            "Cargo.toml",
            "package.json",
            "go.mod",
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "pyproject.toml",
            "Dockerfile",
        ] {
            assert!(
                def_policy
                    .sensitive_path_prefixes
                    .contains(&expected.into()),
                "missing default sensitive prefix {expected}"
            );
        }
        assert!(defaults.github_bot_actors.is_empty());
        assert!(defaults.github_recheck_comments);
        assert_eq!(defaults.gc_min_blob_age_secs, 300);
        assert_eq!(defaults.gc_runs_max_age_secs, 2_592_000);
        assert_eq!(defaults.compiler_cache_max_bytes, 0);
        assert_eq!(defaults.gc_max_bytes, 0);

        let custom = Args::try_parse_from([
            "sumex-server",
            "--require-tests-on-src-change",
            "--policy-block-pipeline-edits-by-agent",
            "false",
            "--policy-detect-reward-hacking",
            "false",
            "--policy-block-secrets",
            "false",
            "--policy-sensitive-path-prefix",
            "infra/,db/migrations/",
            "--github-bot-actor",
            "claude-bot,devin-*",
            "--github-recheck-comments",
            "false",
            "--gc-min-blob-age-secs",
            "60",
            "--gc-runs-max-age-secs",
            "0",
            "--compiler-cache-max-bytes",
            "53687091200",
            "--gc-max-bytes",
            "107374182400",
        ])
        .unwrap();
        assert!(!custom.github_recheck_comments);
        assert_eq!(custom.gc_min_blob_age_secs, 60);
        assert_eq!(custom.gc_runs_max_age_secs, 0);
        assert_eq!(custom.compiler_cache_max_bytes, 53_687_091_200);
        assert_eq!(custom.gc_max_bytes, 107_374_182_400);
        let policy = build_policy_engine(&custom);
        assert!(policy.require_tests_on_src_change);
        assert!(!policy.block_pipeline_edits_by_agent);
        assert!(!policy.detect_reward_hacking);
        assert!(!policy.block_secrets);
        assert_eq!(
            policy.sensitive_path_prefixes,
            vec!["infra/".to_string(), "db/migrations/".to_string()]
        );
        assert_eq!(
            custom.github_bot_actors,
            vec!["claude-bot".to_string(), "devin-*".to_string()]
        );
    }

    #[test]
    fn worker_registry_only_exposed_in_cluster_modes() {
        assert!(!should_expose_worker_registry(&RunnerBackend::Local));
        assert!(!should_expose_worker_registry(&RunnerBackend::Overlay));
        assert!(!should_expose_worker_registry(&RunnerBackend::Firecracker));
        assert!(should_expose_worker_registry(&RunnerBackend::Cluster));
        assert!(should_expose_worker_registry(&RunnerBackend::Hybrid));
        assert!(should_expose_worker_registry(&RunnerBackend::K8sSandbox));
    }

    #[test]
    fn initialize_local_toolchain_env_resolves_relative_roots_and_maven_file_gav() {
        let dir = tempfile::tempdir().unwrap();
        let rel = PathBuf::from(format!("target/tmp-tc-test-{}", std::process::id()));
        let abs_expected = resolve_abs_toolchains_root(rel.join("toolchains"));
        let env = initialize_local_toolchain_env_with(&rel, |_| None).unwrap();
        let _ = std::fs::remove_dir_all(&rel);

        for key in [
            "GOCACHE",
            "GOMODCACHE",
            "npm_config_cache",
            "BUN_INSTALL_CACHE_DIR",
            "UV_CACHE_DIR",
            "PIP_CACHE_DIR",
            "PLAYWRIGHT_BROWSERS_PATH",
        ] {
            let val = env.get(key).unwrap();
            assert!(
                std::path::Path::new(val).is_absolute(),
                "{key} must be absolute, got {val}"
            );
            assert!(val.starts_with(abs_expected.to_string_lossy().as_ref()));
        }
        let maven_opts = env.get("MAVEN_OPTS").unwrap();
        assert!(maven_opts.contains("-Daether.syncContext.named.factory=file-lock"));
        assert!(maven_opts.contains("-Daether.syncContext.named.nameMapper=file-gav"));
        assert!(maven_opts.contains(&abs_expected.join("m2-repository").display().to_string()));

        let abs_env = initialize_local_toolchain_env_with(dir.path(), |_| None).unwrap();
        assert!(
            abs_env
                .get("GOCACHE")
                .unwrap()
                .starts_with(dir.path().to_string_lossy().as_ref())
        );

        let override_env = initialize_local_toolchain_env_with(dir.path(), |k| {
            (k == "GOCACHE").then(|| "/custom/go-build".to_string())
        })
        .unwrap();
        assert_eq!(override_env.get("GOCACHE").unwrap(), "/custom/go-build");
        assert!(
            override_env
                .get("GOMODCACHE")
                .unwrap()
                .starts_with(dir.path().to_string_lossy().as_ref())
        );

        let ambient = initialize_local_toolchain_env(dir.path()).unwrap();
        let ambient_gocache = ambient.get("GOCACHE").unwrap();
        assert!(std::path::Path::new(ambient_gocache).is_absolute());
        let ambient_maven = ambient.get("MAVEN_OPTS").unwrap();
        assert!(ambient_maven.contains("-Daether.syncContext.named.factory=file-lock"));
        assert!(ambient_maven.contains("-Daether.syncContext.named.nameMapper=file-gav"));
    }

    #[test]
    fn build_secret_vault_registers_runtime_cli_tokens() {
        let gh_tok = format!("{}{}", "tok_gh_", "a".repeat(24));
        let auth_tok = format!("{}{}", "tok_auth_", "b".repeat(24));
        let eval_tok = format!("{}{}", "tok_eval_", "c".repeat(24));
        let k8s_tok = format!("{}{}", "tok_k8s_", "d".repeat(24));
        let args = Args::try_parse_from([
            "sumex-server",
            "--github-token",
            &gh_tok,
            "--auth-token",
            &auth_tok,
            "--eval-api-key",
            &eval_tok,
            "--k8s-token",
            &k8s_tok,
        ])
        .unwrap();

        let vault = build_secret_vault(&args).unwrap();
        let combined = format!("gh={gh_tok} auth={auth_tok} eval={eval_tok} k8s={k8s_tok}");
        let redacted = vault.redact_str(&combined);
        assert!(!redacted.contains(&gh_tok), "github_token was not redacted");
        assert!(!redacted.contains(&auth_tok), "auth_token was not redacted");
        assert!(
            !redacted.contains(&eval_tok),
            "eval_api_key was not redacted"
        );
        assert!(!redacted.contains(&k8s_tok), "k8s_token was not redacted");
    }

    #[test]
    fn issue_165_validates_auth_token_and_exposes_cli_version() {
        use clap::CommandFactory;
        assert!(validate_auth_token_arg(None).is_ok());
        assert!(validate_auth_token_arg(Some("valid-token")).is_ok());
        assert!(validate_auth_token_arg(Some("")).is_err());
        assert!(validate_auth_token_arg(Some("   ")).is_err());
        assert_eq!(
            Args::command().get_version(),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn default_advertise_url_brackets_ipv6_and_resolves_unspecified() {
        assert_eq!(
            default_advertise_url(
                Some("http://cp.internal:50051".into()),
                "0.0.0.0:50051".parse().unwrap()
            ),
            "http://cp.internal:50051"
        );
        assert_eq!(
            default_advertise_url(Some("   ".into()), "0.0.0.0:50051".parse().unwrap()),
            "http://127.0.0.1:50051"
        );
        assert_eq!(
            default_advertise_url(None, "10.0.0.10:50051".parse().unwrap()),
            "http://10.0.0.10:50051"
        );
        assert_eq!(
            default_advertise_url(None, "[::]:50051".parse().unwrap()),
            "http://[::1]:50051"
        );
        assert_eq!(
            default_advertise_url(None, "[::1]:50051".parse().unwrap()),
            "http://[::1]:50051"
        );
        assert_eq!(
            default_advertise_url(None, "[2001:db8::42]:50051".parse().unwrap()),
            "http://[2001:db8::42]:50051"
        );
    }

    #[test]
    fn issue_116_rejects_partial_github_app_flag_combinations() {
        let tmp = tempfile::tempdir().unwrap();
        let pem = tmp.path().join("app.pem");
        std::fs::write(&pem, "pem-placeholder").unwrap();

        let base = Args::try_parse_from(["sumex-server"]).unwrap();
        assert!(validate_github_app_args(&base).is_ok());
        assert!(load_github_app_auth(&base).unwrap().is_none());

        let only_id = Args::try_parse_from(["sumex-server", "--github-app-id", "123"]).unwrap();
        assert!(validate_github_app_args(&only_id).is_err());

        let only_key = Args::try_parse_from([
            "sumex-server",
            "--github-app-private-key",
            pem.to_str().unwrap(),
        ])
        .unwrap();
        assert!(validate_github_app_args(&only_key).is_err());

        let only_inst =
            Args::try_parse_from(["sumex-server", "--github-app-installation-id", "42"]).unwrap();
        assert!(validate_github_app_args(&only_inst).is_err());

        let empty_id = Args::try_parse_from([
            "sumex-server",
            "--github-app-id",
            "   ",
            "--github-app-private-key",
            pem.to_str().unwrap(),
        ])
        .unwrap();
        assert!(validate_github_app_args(&empty_id).is_err());

        let valid = Args::try_parse_from([
            "sumex-server",
            "--github-app-id",
            "123",
            "--github-app-private-key",
            pem.to_str().unwrap(),
            "--github-app-installation-id",
            "99",
        ])
        .unwrap();
        let auth = load_github_app_auth(&valid).unwrap().unwrap();
        assert_eq!(auth.app_id, "123");
        assert_eq!(auth.installation_id, Some(99));

        let missing_file = Args::try_parse_from([
            "sumex-server",
            "--github-app-id",
            "123",
            "--github-app-private-key",
            "/nonexistent/app-key-116.pem",
        ])
        .unwrap();
        assert!(load_github_app_auth(&missing_file).is_err());
    }

    #[test]
    fn issue_65_parses_otlp_endpoint_flag() {
        let default_args = Args::try_parse_from(["sumex-server"]).unwrap();
        assert!(default_args.otlp_endpoint.is_none());

        let with_otlp =
            Args::try_parse_from(["sumex-server", "--otlp-endpoint", "http://127.0.0.1:4318"])
                .unwrap();
        assert_eq!(
            with_otlp.otlp_endpoint.as_deref(),
            Some("http://127.0.0.1:4318")
        );
    }

    #[test]
    fn issue_123_parses_and_validates_grpc_tls_flags() {
        let defaults = Args::try_parse_from(["sumex-server"]).unwrap();
        assert!(!grpc_tls_options(&defaults).is_enabled());
        let (srv, cli) = build_grpc_tls_configs(&defaults).unwrap();
        assert!(srv.is_none());
        assert!(cli.is_none());
        assert_eq!(
            default_advertise_url_with_tls(None, "0.0.0.0:50051".parse().unwrap(), true),
            "https://127.0.0.1:50051"
        );

        let partial =
            Args::try_parse_from(["sumex-server", "--grpc-tls-cert", "/tmp/srv.crt"]).unwrap();
        assert!(build_grpc_tls_configs(&partial).is_err());

        let parsed = Args::try_parse_from([
            "sumex-server",
            "--grpc-tls-cert",
            "/tmp/srv.crt",
            "--grpc-tls-key",
            "/tmp/srv.key",
            "--grpc-ca-cert",
            "/tmp/ca.crt",
            "--grpc-tls-domain",
            "worker.sumex.svc",
        ])
        .unwrap();
        assert_eq!(parsed.grpc_tls_domain.as_deref(), Some("worker.sumex.svc"));
    }

    #[test]
    fn issue_200_defaults_loopback_enforces_non_loopback_auth_and_warns_secret_argv() {
        let defaults = Args::try_parse_from(["sumex-server"]).unwrap();
        assert_eq!(defaults.grpc_addr, "127.0.0.1:50051".parse().unwrap());
        assert_eq!(defaults.http_addr, "127.0.0.1:8080".parse().unwrap());
        assert!(!defaults.allow_unauthenticated);

        let loop_grpc = "127.0.0.1:50051".parse().unwrap();
        let loop_http = "127.0.0.1:8080".parse().unwrap();
        let any_grpc = "0.0.0.0:50051".parse().unwrap();
        let any_http = "0.0.0.0:8080".parse().unwrap();

        assert!(validate_listener_auth_policy(loop_grpc, loop_http, None, false, false).is_ok());
        assert!(validate_listener_auth_policy(any_grpc, loop_http, None, false, false).is_err());
        assert!(validate_listener_auth_policy(loop_grpc, any_http, None, false, false).is_err());
        assert!(
            validate_listener_auth_policy(any_grpc, loop_http, Some("tok"), false, false).is_ok()
        );
        assert!(validate_listener_auth_policy(any_grpc, loop_http, None, true, false).is_ok());
        assert!(validate_listener_auth_policy(any_grpc, any_http, None, true, false).is_err());
        assert!(validate_listener_auth_policy(any_grpc, any_http, None, false, true).is_ok());

        let argv = vec![
            "sumex-server".to_string(),
            "--auth-token".to_string(),
            "val".to_string(),
            "--k8s-token=val".to_string(),
            "--k8s-token-file".to_string(),
            "/var/run/token".to_string(),
            "--github-token".to_string(),
            "val".to_string(),
            "--eval-api-key=val".to_string(),
        ];
        assert_eq!(
            detect_cli_secret_flags(&argv),
            vec![
                "--auth-token",
                "--k8s-token",
                "--github-token",
                "--eval-api-key"
            ]
        );
    }

    #[test]
    fn issue_200_build_secret_vault_registers_k8s_token_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sa_jwt");
        let file_val = format!("sa_file_{}", "z".repeat(28));
        std::fs::write(&path, format!("{file_val}\n")).unwrap();

        let mut args = Args::parse_from(["sumex-server"]);
        args.k8s_token_file = Some(path);
        let vault = build_secret_vault(&args).unwrap();
        let scrubbed = vault.redact_str(&format!("leak={file_val}"));
        assert!(!scrubbed.contains(&file_val), "vault missed k8s_token_file");
        assert!(scrubbed.contains("[REDACTED_BY_SUMEX]"));
    }

    #[test]
    fn wave_a1_build_secret_vault_redacts_neon_cosign_and_oidc_env_vars() {
        let neon = format!("neon_env_{}", "n".repeat(20));
        let cosign_pw = format!("cosign_pw_{}", "p".repeat(20));
        let cosign_key = format!("cosign_key_{}", "k".repeat(20));
        let sigstore = format!("sigstore_id_{}", "s".repeat(20));
        let oidc = format!("actions_oidc_{}", "o".repeat(20));
        let args = Args::parse_from(["sumex-server"]);
        let vault = build_secret_vault_with(&args, |k| match k {
            "SUMEX_NEON_API_KEY" => Some(neon.clone()),
            "COSIGN_PASSWORD" => Some(cosign_pw.clone()),
            "COSIGN_PRIVATE_KEY" => Some(cosign_key.clone()),
            "SIGSTORE_ID_TOKEN" => Some(sigstore.clone()),
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN" => Some(oidc.clone()),
            _ => None,
        })
        .unwrap();
        let combined = format!("{neon} {cosign_pw} {cosign_key} {sigstore} {oidc}");
        let scrubbed = vault.redact_str(&combined);
        for tok in [&neon, &cosign_pw, &cosign_key, &sigstore, &oidc] {
            assert!(!scrubbed.contains(tok), "vault failed to redact {tok}");
        }
        assert!(scrubbed.contains("[REDACTED_BY_SUMEX]"));

        let empty_vault = build_secret_vault_with(&args, |_| Some("   ".to_string())).unwrap();
        assert_eq!(empty_vault.redact_str("clean-output"), "clean-output");
    }

    #[test]
    fn issue_205_parses_eval_allowed_models_and_validates_eval_endpoint_at_startup() {
        let args = Args::parse_from([
            "sumex-server",
            "--eval-endpoint",
            "https://eval.example.com/v1",
            "--eval-model",
            "primary-judge",
            "--eval-allowed-model",
            "fast-judge,audit-judge",
            "--eval-allowed-model",
            "extra-judge",
        ]);
        assert_eq!(
            args.eval_allowed_models,
            vec!["fast-judge", "audit-judge", "extra-judge"]
        );
        assert!(build_optional_eval_client(&args).unwrap().is_some());

        let mut bad_args = Args::parse_from([
            "sumex-server",
            "--eval-endpoint",
            "http://eval.example.com/v1",
        ]);
        bad_args.eval_api_key = Some(format!("ek_{}", "s".repeat(16)));
        assert!(build_optional_eval_client(&bad_args).is_err());

        let empty_args = Args::parse_from(["sumex-server"]);
        assert!(build_optional_eval_client(&empty_args).unwrap().is_none());
    }

    #[tokio::test]
    async fn issue_206_main_startup_and_graceful_shutdown_across_local_cluster_and_hybrid_runners()
    {
        use axum::routing::get;
        use axum::{Json, Router};
        use serde_json::json;

        let reaped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reaped_route = Arc::clone(&reaped);
        let k8s_app = Router::new().route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/default/sandboxclaims",
            get(move || {
                reaped_route.store(true, std::sync::atomic::Ordering::SeqCst);
                async move { Json(json!({ "items": [] })) }
            }),
        );
        let k8s_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k8s_addr = k8s_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(k8s_listener, k8s_app).await;
        });

        // 1. --runner local
        let local_dir = tempfile::tempdir().unwrap();
        let mut local_args = Args::parse_from([
            "sumex-server",
            "--grpc-addr",
            "127.0.0.1:0",
            "--http-addr",
            "127.0.0.1:0",
            "--runner",
            "local",
            "--gc-interval-secs",
            "0",
            "--scheduler-tick-secs",
            "0",
        ]);
        local_args.data_dir = local_dir.path().to_path_buf();
        local_args.repo_root = Some(local_dir.path().to_path_buf());
        let (tx1, rx1) = tokio::sync::watch::channel(false);
        let h1 = tokio::spawn(run_server_with_shutdown(local_args, Some(rx1)));
        tokio::time::sleep(Duration::from_millis(40)).await;
        tx1.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), h1)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        // 2. --runner hybrid --hybrid-local-backend local
        let hybrid_dir = tempfile::tempdir().unwrap();
        let mut hybrid_args = Args::parse_from([
            "sumex-server",
            "--grpc-addr",
            "127.0.0.1:0",
            "--http-addr",
            "127.0.0.1:0",
            "--runner",
            "hybrid",
            "--hybrid-local-backend",
            "local",
            "--gc-interval-secs",
            "0",
            "--scheduler-tick-secs",
            "0",
        ]);
        hybrid_args.data_dir = hybrid_dir.path().to_path_buf();
        hybrid_args.repo_root = Some(hybrid_dir.path().to_path_buf());
        let (tx2, rx2) = tokio::sync::watch::channel(false);
        let h2 = tokio::spawn(run_server_with_shutdown(hybrid_args, Some(rx2)));
        tokio::time::sleep(Duration::from_millis(40)).await;
        tx2.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), h2)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        // 3. --runner cluster with mock K8s reap server
        let cluster_dir = tempfile::tempdir().unwrap();
        let k8s_url = format!("http://{k8s_addr}");
        let mut cluster_args = Args::parse_from([
            "sumex-server",
            "--grpc-addr",
            "127.0.0.1:0",
            "--http-addr",
            "127.0.0.1:0",
            "--runner",
            "cluster",
            "--k8s-api-url",
            &k8s_url,
            "--k8s-warm-pool",
            "kata-pool",
            "--k8s-token",
            "dummy-k8s-token",
            "--gc-interval-secs",
            "0",
            "--scheduler-tick-secs",
            "0",
        ]);
        cluster_args.data_dir = cluster_dir.path().to_path_buf();
        cluster_args.repo_root = Some(cluster_dir.path().to_path_buf());
        let (tx3, rx3) = tokio::sync::watch::channel(false);
        let h3 = tokio::spawn(run_server_with_shutdown(cluster_args, Some(rx3)));
        tokio::time::sleep(Duration::from_millis(40)).await;
        tx3.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), h3)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            reaped.load(std::sync::atomic::Ordering::SeqCst),
            "expected startup K8s orphaned claim reaper to run"
        );
    }

    #[tokio::test]
    async fn issue_206_load_github_app_auth_and_optional_eval_client() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("app.pem");
        std::fs::write(&key_path, "dummy-pem-bytes").unwrap();

        let none_args = Args::parse_from(["sumex-server"]);
        assert!(load_github_app_auth(&none_args).unwrap().is_none());

        let valid_args = Args::parse_from([
            "sumex-server",
            "--github-app-id",
            "42",
            "--github-app-private-key",
            key_path.to_str().unwrap(),
            "--github-app-installation-id",
            "99",
        ]);
        let app = load_github_app_auth(&valid_args).unwrap().unwrap();
        assert_eq!(app.app_id, "42");
        assert_eq!(app.installation_id, Some(99));
        assert_eq!(app.private_key_pem, b"dummy-pem-bytes");

        let missing_args = Args::parse_from([
            "sumex-server",
            "--github-app-id",
            "42",
            "--github-app-private-key",
            dir.path().join("missing.pem").to_str().unwrap(),
        ]);
        assert!(load_github_app_auth(&missing_args).is_err());

        let policy_args = Args::parse_from([
            "sumex-server",
            "--policy-sensitive-path-prefix",
            "infra/, secrets/",
        ]);
        let policy = build_policy_engine(&policy_args);
        assert_eq!(policy.sensitive_path_prefixes, vec!["infra/", "secrets/"]);

        let eval_none = Args::parse_from(["sumex-server"]);
        assert!(build_optional_eval_client(&eval_none).unwrap().is_none());
        let eval_ok = Args::parse_from([
            "sumex-server",
            "--eval-endpoint",
            "https://judge.example.com/v1",
        ]);
        assert!(build_optional_eval_client(&eval_ok).unwrap().is_some());
        let eval_bad = Args::parse_from(["sumex-server", "--eval-endpoint", "ftp://invalid"]);
        assert!(build_optional_eval_client(&eval_bad).is_err());

        // Fail-fast: --runner k8s-sandbox without --k8s-api-url / --k8s-warm-pool
        let mut bad_k8s = Args::parse_from([
            "sumex-server",
            "--grpc-addr",
            "127.0.0.1:0",
            "--http-addr",
            "127.0.0.1:0",
            "--runner",
            "k8s-sandbox",
        ]);
        bad_k8s.data_dir = dir.path().join("bad-k8s");
        bad_k8s.repo_root = Some(dir.path().to_path_buf());
        let err = run_server_with_shutdown(bad_k8s, None).await.unwrap_err();
        assert!(
            err.to_string().contains("--k8s-api-url"),
            "unexpected k8s-sandbox missing args error: {err}"
        );
    }

    #[tokio::test]
    async fn issue_229_listeners_run_past_drain_timeout_until_shutdown_and_propagate_errors() {
        // 1. Active listeners must keep running well past drain_timeout until shutdown fires.
        let (tx, rx) = tokio::sync::watch::channel(false);
        let mut g_rx = rx.clone();
        let mut h_rx = rx.clone();
        let grpc_finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let http_finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let g_flag = grpc_finished.clone();
        let h_flag = http_finished.clone();
        let waiter = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = tx.send(true);
        });
        serve_listeners_until_shutdown(
            async move {
                let _ = g_rx.wait_for(|&s| s).await;
                g_flag.store(true, std::sync::atomic::Ordering::Release);
                Ok::<(), std::io::Error>(())
            },
            async move {
                let _ = h_rx.wait_for(|&s| s).await;
                h_flag.store(true, std::sync::atomic::Ordering::Release);
                Ok::<(), std::io::Error>(())
            },
            rx,
            Duration::from_millis(30),
        )
        .await
        .expect("listeners should exit cleanly after shutdown signal");
        waiter.await.expect("waiter join");
        assert!(grpc_finished.load(std::sync::atomic::Ordering::Acquire));
        assert!(http_finished.load(std::sync::atomic::Ordering::Acquire));

        // 2. An early listener error before shutdown must propagate immediately.
        let (_tx2, rx2) = tokio::sync::watch::channel(false);
        let err = serve_listeners_until_shutdown(
            async { Err::<(), anyhow::Error>(anyhow::anyhow!("bind lost")) },
            async {
                std::future::pending::<()>().await;
                Ok::<(), std::io::Error>(())
            },
            rx2,
            Duration::from_millis(50),
        )
        .await
        .expect_err("early listener failure must propagate");
        assert!(err.to_string().contains("bind lost"));

        // 3. A hung listener after shutdown signal times out cleanly and returns Ok(()).
        let (tx3, rx3) = tokio::sync::watch::channel(false);
        let _ = tx3.send(true);
        serve_listeners_until_shutdown(
            async {
                std::future::pending::<()>().await;
                Ok::<(), std::io::Error>(())
            },
            async { Ok::<(), std::io::Error>(()) },
            rx3,
            Duration::from_millis(25),
        )
        .await
        .expect("hung listener after shutdown must drain-timeout cleanly");
    }

    #[test]
    fn issue_67_parses_merge_queue_flags_and_builds_executors() {
        let defaults = Args::try_parse_from(["sumex-server"]).expect("default args");
        assert_eq!(defaults.merge_queue_depth, 4);
        assert!(matches!(
            defaults.auto_merge_mode,
            AutoMergeModeArg::Disabled
        ));
        assert_eq!(defaults.auto_merge_branch, "main");
        assert!(matches!(
            defaults.github_merge_method,
            GitHubMergeMethodArg::Squash
        ));
        let default_cfg = build_merge_queue_config(&defaults);
        assert_eq!(default_cfg.max_speculative_depth, 4);
        assert_eq!(
            default_cfg.auto_merge_mode,
            sumex_server::engine::AutoMergeMode::Disabled
        );
        assert!(build_merge_executor(&defaults, &default_cfg, None).is_ok());

        let git_ff = Args::try_parse_from([
            "sumex-server",
            "--merge-queue-depth",
            "99",
            "--auto-merge-mode",
            "git-ff",
            "--auto-merge-branch",
            "release/v0.3",
        ])
        .expect("git-ff args");
        let git_ff_cfg = build_merge_queue_config(&git_ff);
        assert_eq!(
            git_ff_cfg.max_speculative_depth,
            sumex_server::engine::MAX_SPECULATIVE_DEPTH
        );
        assert_eq!(
            git_ff_cfg.auto_merge_mode,
            sumex_server::engine::AutoMergeMode::GitFastForward
        );
        assert_eq!(git_ff_cfg.auto_merge_branch, "release/v0.3");
        assert!(build_merge_executor(&git_ff, &git_ff_cfg, None).is_ok());

        let gh_no_tok = Args::try_parse_from([
            "sumex-server",
            "--merge-queue-depth",
            "0",
            "--auto-merge-mode",
            "github",
            "--github-merge-method",
            "rebase",
            "--github-speculative-queue",
        ])
        .expect("github args without token");
        assert!(gh_no_tok.github_speculative_queue);
        let gh_cfg = build_merge_queue_config(&gh_no_tok);
        assert_eq!(gh_cfg.max_speculative_depth, 1);
        assert_eq!(
            gh_cfg.auto_merge_mode,
            sumex_server::engine::AutoMergeMode::GitHubApi
        );
        assert_eq!(
            gh_cfg.github_merge_method,
            sumex_server::engine::GitHubMergeMethod::Rebase
        );
        assert!(build_merge_executor(&gh_no_tok, &gh_cfg, None).is_err());

        let app_auth = GitHubAppAuth {
            app_id: "42".into(),
            private_key_pem: b"dummy-pem".to_vec(),
            installation_id: Some(7),
        };
        assert!(build_merge_executor(&gh_no_tok, &gh_cfg, Some(&app_auth)).is_ok());

        let dyn_tok = format!("ghp_{}", "d".repeat(36));
        let gh_with_tok = Args::try_parse_from([
            "sumex-server",
            "--auto-merge-mode",
            "github",
            "--github-token",
            &dyn_tok,
            "--github-merge-method",
            "merge",
        ])
        .expect("github args with token");
        assert!(!gh_with_tok.github_speculative_queue);
        let gh_with_tok_cfg = build_merge_queue_config(&gh_with_tok);
        assert_eq!(
            gh_with_tok_cfg.github_merge_method,
            sumex_server::engine::GitHubMergeMethod::Merge
        );
        assert!(build_merge_executor(&gh_with_tok, &gh_with_tok_cfg, None).is_ok());
    }

    #[test]
    fn issue_69_parses_kernel_isolation_flags_and_defaults() {
        let def = resolve_kernel_sandbox_config(None, KernelIsolationMode::BestEffort, false, None);
        assert_eq!(def.mode, KernelIsolationMode::BestEffort);
        assert!(def.is_enabled());
        assert!(!def.isolate_network);
        assert!(def.cgroup_parent.is_none());

        let local_def = resolve_kernel_sandbox_config(None, KernelIsolationMode::Off, false, None);
        assert_eq!(local_def.mode, KernelIsolationMode::Off);
        assert!(!local_def.is_enabled());

        let parsed = Args::try_parse_from([
            "sumex-server",
            "--runner",
            "overlay",
            "--kernel-isolation",
            "strict",
            "--sandbox-isolate-network",
            "--sandbox-cgroup-parent",
            "/sys/fs/cgroup/sumex",
        ])
        .expect("kernel isolation args");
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
            true,
            None,
        );
        assert_eq!(forced_off.mode, KernelIsolationMode::Off);
        assert!(!forced_off.is_enabled());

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
    fn issue_70_parses_and_validates_provenance_signing_flags() {
        let def = Args::try_parse_from(["sumex-server"]).expect("default args");
        let def_cfg = build_provenance_signing_config(&def).expect("default signing config");
        assert_eq!(
            def_cfg.mode,
            sumex_server::provenance::ProvenanceSigningMode::Disabled
        );
        assert!(!def_cfg.fail_closed);

        let keyless = Args::try_parse_from([
            "sumex-server",
            "--provenance-signing",
            "cosign-keyless",
            "--provenance-cosign-bin",
            "/opt/bin/cosign",
            "--provenance-rekor-url",
            "https://rekor.sigstore.dev",
            "--provenance-tsa-url",
            "https://timestamp.sigstore.dev/api/v1/timestamp",
            "--provenance-sign-fail-closed",
        ])
        .expect("keyless args");
        let keyless_cfg = build_provenance_signing_config(&keyless).expect("valid keyless");
        assert_eq!(
            keyless_cfg.mode,
            sumex_server::provenance::ProvenanceSigningMode::CosignKeyless
        );
        assert_eq!(keyless_cfg.cosign_bin, PathBuf::from("/opt/bin/cosign"));
        assert_eq!(
            keyless_cfg.rekor_url.as_deref(),
            Some("https://rekor.sigstore.dev")
        );
        assert_eq!(
            keyless_cfg.tsa_url.as_deref(),
            Some("https://timestamp.sigstore.dev/api/v1/timestamp")
        );
        assert!(keyless_cfg.fail_closed);

        let key_missing =
            Args::try_parse_from(["sumex-server", "--provenance-signing", "cosign-key"])
                .expect("key args parsed");
        assert!(build_provenance_signing_config(&key_missing).is_err());

        let key_ok = Args::try_parse_from([
            "sumex-server",
            "--provenance-signing",
            "cosign-key",
            "--provenance-cosign-key",
            "/keys/cosign.key",
        ])
        .expect("key args ok");
        let key_cfg = build_provenance_signing_config(&key_ok).expect("valid key config");
        assert_eq!(
            key_cfg.mode,
            sumex_server::provenance::ProvenanceSigningMode::CosignKey
        );
        assert_eq!(key_cfg.key_path, Some(PathBuf::from("/keys/cosign.key")));
    }

    #[test]
    fn issue_355_parses_and_redacts_compiler_cache_tokens() {
        let cc_rw = format!("ccrw_{}", "r".repeat(20));
        let cc_ro = format!("ccro_{}", "o".repeat(20));
        let args = Args::try_parse_from([
            "sumex-server",
            "--compiler-cache-rw-token",
            &cc_rw,
            "--compiler-cache-ro-token",
            &cc_ro,
        ])
        .unwrap();
        assert_eq!(
            args.compiler_cache_rw_token.as_deref(),
            Some(cc_rw.as_str())
        );
        assert_eq!(
            args.compiler_cache_ro_token.as_deref(),
            Some(cc_ro.as_str())
        );
        let argv = vec![
            "sumex-server".into(),
            "--compiler-cache-rw-token=secret".into(),
            "--compiler-cache-ro-token".into(),
            "secret".into(),
        ];
        assert_eq!(
            detect_cli_secret_flags(&argv),
            vec!["--compiler-cache-rw-token", "--compiler-cache-ro-token"]
        );
        let vault = build_secret_vault(&args).unwrap();
        let scrubbed = vault.redact_str(&format!("rw={cc_rw} ro={cc_ro}"));
        assert!(!scrubbed.contains(&cc_rw));
        assert!(!scrubbed.contains(&cc_ro));
        assert!(scrubbed.contains("[REDACTED_BY_SUMEX]"));
        assert!(validate_auth_token_arg(args.compiler_cache_rw_token.as_deref()).is_ok());
        assert!(validate_auth_token_arg(Some("  ")).is_err());
    }

    #[tokio::test]
    async fn issue_355_run_server_validates_and_wires_compiler_cache_tokens() {
        let dir = tempfile::tempdir().unwrap();
        for bad_flag in ["--compiler-cache-rw-token", "--compiler-cache-ro-token"] {
            let mut bad = Args::parse_from([
                "sumex-server",
                "--grpc-addr",
                "127.0.0.1:0",
                "--http-addr",
                "127.0.0.1:0",
                "--runner",
                "local",
                "--gc-interval-secs",
                "0",
                "--scheduler-tick-secs",
                "0",
                bad_flag,
                "   ",
            ]);
            bad.data_dir = dir.path().join("bad-cc");
            bad.repo_root = Some(dir.path().to_path_buf());
            assert!(
                run_server_with_shutdown(bad, None).await.is_err(),
                "{bad_flag} whitespace token must fail startup"
            );
        }

        let admin_tok = format!("adm_{}", "a".repeat(20));
        let worker_tok = format!("wk_{}", "w".repeat(20));
        let cc_rw = format!("ccrw_{}", "r".repeat(20));
        let cc_ro = format!("ccro_{}", "o".repeat(20));
        let mut args = Args::parse_from([
            "sumex-server",
            "--grpc-addr",
            "127.0.0.1:0",
            "--http-addr",
            "127.0.0.1:0",
            "--auth-token",
            &admin_tok,
            "--worker-auth-token",
            &worker_tok,
            "--compiler-cache-rw-token",
            &cc_rw,
            "--compiler-cache-ro-token",
            &cc_ro,
            "--runner",
            "local",
            "--gc-interval-secs",
            "0",
            "--scheduler-tick-secs",
            "0",
        ]);
        args.data_dir = dir.path().join("live-cc");
        args.repo_root = Some(dir.path().to_path_buf());
        let (tx, rx) = tokio::sync::watch::channel(false);
        let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(run_server_with_shutdown_and_addrs(
            args,
            Some(rx),
            Some(bound_tx),
        ));
        let (_bound_grpc_addr, http_addr) = tokio::time::timeout(Duration::from_secs(5), bound_rx)
            .await
            .expect("server did not report bound addresses in time")
            .expect("server exited before reporting bound addresses");

        let client = reqwest::Client::new();
        let url = format!("http://{http_addr}/cache/sccache/probe");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let worker_status = loop {
            match client
                .get(&url)
                .header("authorization", format!("Bearer {worker_tok}"))
                .send()
                .await
            {
                Ok(resp) => break resp.status(),
                Err(_) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("server did not listen in time: {e}"),
            }
        };
        assert_eq!(worker_status, reqwest::StatusCode::UNAUTHORIZED);

        let rw_status = client
            .get(&url)
            .header("authorization", format!("Bearer {cc_rw}"))
            .send()
            .await
            .unwrap()
            .status();
        assert!(
            matches!(
                rw_status,
                reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::OK
            ),
            "unexpected rw status: {rw_status}"
        );

        let ro_put_status = client
            .put(&url)
            .header("authorization", format!("Bearer {cc_ro}"))
            .body("x")
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(ro_put_status, reqwest::StatusCode::FORBIDDEN);

        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[test]
    fn wave_a2_parses_worker_auth_token_and_allowed_worker_hosts() {
        let client_tok = format!("cl_{}", "c".repeat(20));
        let worker_tok = format!("wk_{}", "w".repeat(20));
        let kata_tok = format!("kt_{}", "k".repeat(20));
        let args = Args::try_parse_from([
            "sumex-server",
            "--auth-token",
            &client_tok,
            "--worker-auth-token",
            &worker_tok,
            "--kata-worker-auth-token",
            &kata_tok,
            "--allowed-worker-hosts",
            "10.0.0.0/8,.svc.cluster.local",
        ])
        .unwrap();
        assert_eq!(args.worker_auth_token.as_deref(), Some(worker_tok.as_str()));
        assert_eq!(
            args.kata_worker_auth_token.as_deref(),
            Some(kata_tok.as_str())
        );
        assert_eq!(
            args.allowed_worker_hosts,
            vec!["10.0.0.0/8", ".svc.cluster.local"]
        );
        let argv = vec![
            "sumex-server".into(),
            "--worker-auth-token=secret".into(),
            "--kata-worker-auth-token=secret".into(),
        ];
        assert_eq!(
            detect_cli_secret_flags(&argv),
            vec!["--worker-auth-token", "--kata-worker-auth-token"]
        );
        let vault = build_secret_vault(&args).unwrap();
        let scrubbed = vault.redact_str(&format!("wk={worker_tok} kt={kata_tok}"));
        assert!(!scrubbed.contains(&worker_tok));
        assert!(!scrubbed.contains(&kata_tok));
        assert!(scrubbed.contains("[REDACTED_BY_SUMEX]"));
        assert!(should_warn_shared_worker_token(true, None, Some("cl")));
        assert!(!should_warn_shared_worker_token(false, None, Some("cl")));
        assert!(!should_warn_shared_worker_token(
            true,
            Some("wk"),
            Some("cl")
        ));
        assert!(!should_warn_shared_worker_token(true, None, None));
        assert!(!worker_registry_requires_tls(false, false));
        assert!(worker_registry_requires_tls(true, false));
        assert!(worker_registry_requires_tls(false, true));
    }

    #[test]
    fn issue_358_build_http_security_config_closes_unauth_dns_rebinding() {
        let loop_addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let any_addr: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        let ip_addr: SocketAddr = "10.0.0.5:8080".parse().unwrap();

        // Loopback authenticated -> strict loopback, empty allowlist.
        let c1 = build_http_security_config(loop_addr, Some("tok"), vec![], vec![]);
        assert!(c1.strict_loopback_host);
        assert!(c1.allowed_hosts.is_empty());

        // 0.0.0.0 unauthenticated (None or whitespace) -> strict loopback, does NOT add 0.0.0.0.
        for empty_tok in [None, Some(""), Some("   ")] {
            let c2 = build_http_security_config(any_addr, empty_tok, vec![], vec![]);
            assert!(c2.strict_loopback_host);
            assert!(c2.allowed_hosts.is_empty());
        }

        // Specific non-loopback IP unauthenticated -> strict loopback + bind IP allowed once.
        let c3 = build_http_security_config(ip_addr, None, vec![], vec![]);
        assert!(c3.strict_loopback_host);
        assert_eq!(c3.allowed_hosts, vec!["10.0.0.5"]);
        let c3_dedup = build_http_security_config(ip_addr, None, vec!["10.0.0.5".into()], vec![]);
        assert_eq!(c3_dedup.allowed_hosts, vec!["10.0.0.5"]);

        // 0.0.0.0 authenticated with empty allowlist -> preserves non-strict PodIP/Service compat.
        let c4 = build_http_security_config(any_addr, Some("tok"), vec![], vec![]);
        assert!(!c4.strict_loopback_host);
        assert!(c4.allowed_hosts.is_empty());

        // 0.0.0.0 unauthenticated with explicit allowlist -> keeps strict_loopback_host + allowlist.
        let c5 = build_http_security_config(
            any_addr,
            None,
            vec!["ci.internal".into()],
            vec!["https://ui.internal".into()],
        );
        assert!(c5.strict_loopback_host);
        assert_eq!(c5.allowed_hosts, vec!["ci.internal"]);
        assert_eq!(c5.allowed_origins, vec!["https://ui.internal"]);
    }

    #[test]
    fn issue_412_server_config_covers_all_non_secret_args_and_respects_cli_precedence() {
        use std::collections::BTreeSet;
        let cmd = Args::command();
        let clap_ids: BTreeSet<String> = cmd
            .get_arguments()
            .map(|a| a.get_id().as_str().to_string())
            .filter(|id| id != "help" && id != "version" && id != "config")
            .collect();
        let merged_ids: BTreeSet<String> = sumex_server::config::SERVER_CONFIG_FIELD_IDS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let disallowed_keys: BTreeSet<String> = SERVER_FORBIDDEN_SECRET_KEYS
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        for key in &disallowed_keys {
            assert!(
                !merged_ids.contains(key),
                "disallowed key '{key}' must not be in SERVER_CONFIG_FIELD_IDS"
            );
        }
        let expected_ids: BTreeSet<String> =
            clap_ids.difference(&disallowed_keys).cloned().collect();
        assert_eq!(merged_ids, expected_ids);

        let dir = tempfile::tempdir().unwrap();
        let secret_val = format!("sec_{}", "z".repeat(20));
        let secrets_path = dir.path().join("secrets.json");
        std::fs::write(
            &secrets_path,
            serde_json::json!({ "API_KEY": secret_val }).to_string(),
        )
        .unwrap();
        let cfg_path = dir.path().join("server.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
version = 1
grpc_addr = "0.0.0.0:55051"
http_addr = "0.0.0.0:58080"
data_dir = "/var/lib/sumex-cfg"
runner = "hybrid"
hybrid_local_backend = "local"
auto_merge_mode = "github"
github_merge_method = "rebase"
provenance_signing = "cosign-keyless"
kernel_isolation = "strict"
allow_unauthenticated = true
policy_block_secrets = false
max_concurrent_runs = 64
allowed_worker_hosts = ["10.0.0.0/8"]
secrets_file = "{}"
"#,
                secrets_path.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        // CLI overrides overlapping TOML fields while other TOML fields apply.
        let (parsed, warn) = parse_args_with_config_from([
            "sumex-server",
            "--config",
            cfg_path.to_str().unwrap(),
            "--grpc-addr",
            "127.0.0.1:59051",
            "--policy-block-secrets",
            "true",
            "--max-concurrent-runs",
            "32",
        ])
        .unwrap();
        assert!(warn.is_none());
        assert_eq!(parsed.grpc_addr, "127.0.0.1:59051".parse().unwrap());
        assert_eq!(parsed.http_addr, "0.0.0.0:58080".parse().unwrap());
        assert_eq!(parsed.data_dir, PathBuf::from("/var/lib/sumex-cfg"));
        assert_eq!(parsed.runner, RunnerBackend::Hybrid);
        assert_eq!(parsed.hybrid_local_backend, HybridLocalBackend::Local);
        assert_eq!(parsed.auto_merge_mode, AutoMergeModeArg::Github);
        assert_eq!(parsed.github_merge_method, GitHubMergeMethodArg::Rebase);
        assert_eq!(
            parsed.provenance_signing,
            ProvenanceSigningArg::CosignKeyless
        );
        assert_eq!(parsed.kernel_isolation, Some(KernelIsolationArg::Strict));
        assert!(parsed.allow_unauthenticated);
        assert!(parsed.policy_block_secrets);
        assert_eq!(parsed.max_concurrent_runs, 32);
        assert_eq!(parsed.allowed_worker_hosts, vec!["10.0.0.0/8"]);

        // `secrets_file` loaded via TOML feeds cleanly into `SecretVault`.
        let vault = SecretVault::load(parsed.secrets_file.as_deref()).unwrap();
        assert!(
            !vault
                .redact_cow(&format!("leak={secret_val}"))
                .contains(&secret_val)
        );
    }

    #[test]
    fn issue_453_audit_recover_truncated_tail_flag_config_and_open_helper() {
        let defaults = Args::try_parse_from(["sumex-server"]).unwrap();
        assert!(!defaults.audit_recover_truncated_tail);

        let enabled =
            Args::try_parse_from(["sumex-server", "--audit-recover-truncated-tail"]).unwrap();
        assert!(enabled.audit_recover_truncated_tail);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("recover.toml");
        std::fs::write(
            &cfg_path,
            "version = 1\naudit_recover_truncated_tail = true\n",
        )
        .unwrap();
        let (from_cfg, _) =
            parse_args_with_config_from(["sumex-server", "--config", cfg_path.to_str().unwrap()])
                .unwrap();
        assert!(from_cfg.audit_recover_truncated_tail);

        let audit_path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&audit_path).unwrap();
        log.append(sumex_policy::AuditRecord {
            timestamp_unix_ms: 1000,
            actor: sumex_policy::AuditActor {
                kind: "AGENT".into(),
                identity: "test".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            run_id: "r1".into(),
            repo_id: "repo".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:t".into(),
            run_state: "PASSED".into(),
            policy_decision: "AUTO_MERGE".into(),
            risk_level: "LOW".into(),
            provenance_cas_hash: "sha256:p".into(),
        })
        .unwrap();
        drop(log);

        let mut bytes = std::fs::read(&audit_path).unwrap();
        bytes.extend_from_slice(br#"{"seq":2,"truncated"#);
        std::fs::write(&audit_path, &bytes).unwrap();

        assert!(open_audit_log_for_server(&audit_path, false).is_err());
        let recovered = open_audit_log_for_server(&audit_path, true).unwrap();
        assert_eq!(recovered.verify_chain().unwrap(), (true, 1));
    }

    #[tokio::test]
    async fn issue_453_drain_server_shutdown_enforces_strict_phase_order() {
        let log = Arc::new(tokio::sync::Mutex::new(Vec::<&'static str>::new()));
        let l1 = Arc::clone(&log);
        let l2 = Arc::clone(&log);
        let l3 = Arc::clone(&log);
        let l4 = Arc::clone(&log);
        let l5 = Arc::clone(&log);

        drain_server_shutdown_phases(
            async move {
                l1.lock().await.push("producers");
            },
            async move {
                l2.lock().await.push("runs");
            },
            async move {
                l3.lock().await.push("k8s");
            },
            async move {
                l4.lock().await.push("wal");
            },
            move || {
                l5.try_lock().unwrap().push("telemetry");
            },
        )
        .await;

        assert_eq!(
            *log.lock().await,
            vec!["producers", "runs", "k8s", "wal", "telemetry"]
        );

        // Verify drain_server_shutdown awaits an active sync run guard before WAL/telemetry.
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        cas.upsert_run(&sumex_core::StoredRun {
            run_id: "r-shutdown-wal".into(),
            repo_id: "fike/sumex".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:v".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 1,
            policy_json: "{}".into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            ..Default::default()
        })
        .await
        .unwrap();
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
        let telemetry = sumex_server::metrics::init_otel_metrics(None).unwrap();
        let guard = engine.enter_active_run();
        let eng_drain = Arc::clone(&engine);
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished_bg = Arc::clone(&finished);
        let task = tokio::spawn(async move {
            drain_server_shutdown(
                &eng_drain,
                ServerShutdownHandles {
                    k8s_runner: None,
                    k8s_release_runner: None,
                    gc_handle: None,
                    scheduler_handle: None,
                    poller_handle: None,
                    k8s_reaper_handle: None,
                    k8s_release_reaper_handle: None,
                },
                &telemetry,
            )
            .await;
            finished_bg.store(true, std::sync::atomic::Ordering::Release);
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !finished.load(std::sync::atomic::Ordering::Acquire),
            "shutdown must not finish while an active run guard is still held"
        );
        drop(guard);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("shutdown must finish promptly once active run drains")
            .unwrap();
        assert!(finished.load(std::sync::atomic::Ordering::Acquire));
    }

    #[tokio::test]
    async fn issue_455_run_server_rejects_admin_auth_token_on_compiler_cache() {
        let dir = tempfile::tempdir().unwrap();
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let http_addr = probe.local_addr().unwrap();
        drop(probe);

        let admin_tok = format!("adm_{}", "z".repeat(24));
        let mut args = Args::parse_from([
            "sumex-server",
            "--grpc-addr",
            "127.0.0.1:0",
            "--http-addr",
            &http_addr.to_string(),
            "--auth-token",
            &admin_tok,
            "--runner",
            "local",
            "--gc-interval-secs",
            "0",
            "--scheduler-tick-secs",
            "0",
        ]);
        args.data_dir = dir.path().join("data");
        args.repo_root = Some(dir.path().to_path_buf());
        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(run_server_with_shutdown(args, Some(rx)));

        let client = reqwest::Client::new();
        let cache_url = format!("http://{http_addr}/cache/sccache/probe/key1");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let put_status = loop {
            match client
                .put(&cache_url)
                .header("authorization", format!("Bearer {admin_tok}"))
                .body("payload")
                .send()
                .await
            {
                Ok(resp) => break resp.status(),
                Err(_) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("server did not listen in time: {e}"),
            }
        };
        assert_eq!(put_status, reqwest::StatusCode::UNAUTHORIZED);

        let get_status = client
            .get(&cache_url)
            .header("authorization", format!("Bearer {admin_tok}"))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(get_status, reqwest::StatusCode::UNAUTHORIZED);

        let runs_status = client
            .get(format!("http://{http_addr}/runs"))
            .header("authorization", format!("Bearer {admin_tok}"))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(runs_status, reqwest::StatusCode::OK);

        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn issue_482_validates_k8s_release_warm_pool_and_release_token_injection_flags() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        // 1. --k8s-release-warm-pool without --k8s-api-url/--k8s-warm-pool fails closed.
        let orphan_rel = Args::try_parse_from([
            "sumex-server",
            "--k8s-release-warm-pool",
            "sumex-kata-release-pool",
        ])
        .unwrap();
        assert!(
            build_optional_k8s_runner_with_tls(
                &orphan_rel,
                "http://127.0.0.1:50051",
                &registry,
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            build_optional_k8s_release_runner_with_tls(
                &orphan_rel,
                "http://127.0.0.1:50051",
                &registry,
                None,
                None,
                None,
            )
            .is_err()
        );

        // 2. --k8s-release-warm-pool equal to --k8s-warm-pool fails closed.
        let same_pool = Args::try_parse_from([
            "sumex-server",
            "--k8s-api-url",
            "https://k8s.local",
            "--k8s-warm-pool",
            "sumex-kata-pool",
            "--k8s-release-warm-pool",
            "sumex-kata-pool",
        ])
        .unwrap();
        let same_err = match build_optional_k8s_release_runner_with_tls(
            &same_pool,
            "http://127.0.0.1:50051",
            &registry,
            None,
            None,
            None,
        ) {
            Ok(_) => panic!("expected duplicate warm pool name to fail"),
            Err(e) => e.to_string(),
        };
        assert!(
            same_err.contains("must differ"),
            "unexpected err: {same_err}"
        );

        // 3. Distinct --k8s-release-warm-pool constructs runner with run-scoped leases disabled.
        let valid_rel = Args::try_parse_from([
            "sumex-server",
            "--k8s-api-url",
            "https://k8s.local",
            "--k8s-warm-pool",
            "sumex-kata-pool",
            "--k8s-release-warm-pool",
            "sumex-kata-release-pool",
        ])
        .unwrap();
        assert!(
            build_optional_k8s_release_runner_with_tls(
                &valid_rel,
                "http://127.0.0.1:50051",
                &registry,
                None,
                None,
                None,
            )
            .unwrap()
            .is_some()
        );

        // 4. --github-release-token-injection requires GitHub App credentials.
        let inj_no_app =
            Args::try_parse_from(["sumex-server", "--github-release-token-injection"]).unwrap();
        let inj_err = validate_github_app_args(&inj_no_app)
            .unwrap_err()
            .to_string();
        assert!(
            inj_err.contains("--github-release-token-injection"),
            "unexpected err: {inj_err}"
        );
    }
}
