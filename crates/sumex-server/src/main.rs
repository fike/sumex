mod engine;
mod github;
mod grpc;
mod mcp;
mod scheduler;

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use engine::{SumexEngine, pb};
use github::{GitHubAppAuth, GitHubConfig, GitHubPoller};
use grpc::ControlPlaneService;
use scheduler::PipelineScheduler;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use sumex_core::CasStore;
use sumex_distill::{EvalClient, EvalConfig};
use sumex_policy::{AuditLog, SecretVault};
use sumex_runner::{
    FirecrackerConfig, FirecrackerRunner, LocalIsolatedRunner, OverlayIsolatedRunner, SandboxRunner,
};
use tonic::transport::Server;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, ValueEnum)]
enum RunnerBackend {
    Local,
    Overlay,
    Firecracker,
}

#[derive(Parser, Debug)]
#[command(
    name = "sumex-server",
    about = "Sumex Agent-Native CI/CD Control Plane"
)]
struct Args {
    #[arg(long, env = "SUMEX_GRPC_ADDR", default_value = "0.0.0.0:50051")]
    grpc_addr: SocketAddr,

    #[arg(long, env = "SUMEX_HTTP_ADDR", default_value = "0.0.0.0:8080")]
    http_addr: SocketAddr,

    #[arg(long, env = "SUMEX_DATA_DIR", default_value = ".sumex-data")]
    data_dir: PathBuf,

    #[arg(long, env = "SUMEX_REPO_ROOT")]
    repo_root: Option<PathBuf>,

    #[arg(long, env = "SUMEX_AUTH_TOKEN")]
    auth_token: Option<String>,

    /// Optional Control Plane JSON secrets file for automatic log redaction
    #[arg(long, env = "SUMEX_SECRETS_FILE")]
    secrets_file: Option<PathBuf>,

    #[arg(long, env = "SUMEX_RUNNER", value_enum, default_value_t = RunnerBackend::Local)]
    runner: RunnerBackend,

    #[arg(
        long,
        env = "SUMEX_FC_BIN",
        default_value = "/tmp/sumex-bench/fc/firecracker"
    )]
    fc_bin: PathBuf,

    #[arg(
        long,
        env = "SUMEX_FC_KERNEL",
        default_value = "/tmp/sumex-bench/fc/vmlinux"
    )]
    fc_kernel: PathBuf,

    #[arg(
        long,
        env = "SUMEX_FC_ROOTFS",
        default_value = "/tmp/sumex-bench/fc/rootfs.ext4"
    )]
    fc_rootfs: PathBuf,

    #[arg(
        long,
        env = "SUMEX_FC_SNAPSHOT_DIR",
        default_value = "/tmp/sumex-fc-snaps"
    )]
    fc_snapshot_dir: PathBuf,

    /// Number of concurrent Firecracker microVM snapshot slots
    #[arg(long, env = "SUMEX_FC_SLOTS", default_value_t = 4)]
    fc_slots: usize,

    /// Optional OpenAI-compatible base URL for LLM-as-a-Judge evals (e.g. local vLLM/Ollama)
    #[arg(long, env = "SUMEX_EVAL_ENDPOINT")]
    eval_endpoint: Option<String>,

    #[arg(long, env = "SUMEX_EVAL_MODEL", default_value = "default-judge")]
    eval_model: String,

    #[arg(long, env = "SUMEX_EVAL_API_KEY")]
    eval_api_key: Option<String>,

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

    /// Periodic CAS garbage collection interval in seconds (0 disables)
    #[arg(long, env = "SUMEX_GC_INTERVAL_SECS", default_value_t = 3600)]
    gc_interval_secs: u64,

    /// Maximum age in seconds for cached actions before GC pruning (default: 7 days)
    #[arg(long, env = "SUMEX_GC_MAX_AGE_SECS", default_value_t = 604_800)]
    gc_max_age_secs: u64,

    /// Pipeline cron/interval scheduler tick period in seconds (0 disables)
    #[arg(long, env = "SUMEX_SCHEDULER_TICK_SECS", default_value_t = 30)]
    scheduler_tick_secs: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let cas = CasStore::open(&args.data_dir).await?;
    let audit_log = AuditLog::open(args.data_dir.join("audit.jsonl"))?;
    let secrets = SecretVault::load(args.secrets_file.as_deref())?;

    let eval_client = args.eval_endpoint.as_ref().map(|base_url| {
        EvalClient::new(EvalConfig {
            base_url: base_url.clone(),
            model: args.eval_model.clone(),
            api_key: args.eval_api_key.clone(),
        })
    });

    let runner: Arc<dyn SandboxRunner> = match args.runner {
        RunnerBackend::Local => Arc::new(LocalIsolatedRunner),
        RunnerBackend::Overlay => Arc::new(OverlayIsolatedRunner),
        RunnerBackend::Firecracker => {
            let cfg = FirecrackerConfig {
                firecracker_bin: args.fc_bin.clone(),
                kernel_path: args.fc_kernel.clone(),
                rootfs_path: args.fc_rootfs.clone(),
                snapshot_dir: args.fc_snapshot_dir.clone(),
                pool_slots: args.fc_slots,
                ..FirecrackerConfig::default()
            };
            let fc = FirecrackerRunner::new(cfg);
            fc.ensure_snapshot().await?;
            Arc::new(fc)
        }
    };

    let engine = Arc::new(SumexEngine::new(
        cas,
        runner.clone(),
        args.repo_root.clone(),
        args.auth_token.clone(),
        audit_log,
        eval_client,
        secrets,
    ));
    engine.spawn_periodic_gc(args.gc_interval_secs, args.gc_max_age_secs);

    let mirrors_dir = args.data_dir.join("mirrors");
    let scheduler = Arc::new(PipelineScheduler::new(
        engine.clone(),
        args.repo_root.clone(),
        Some(mirrors_dir.clone()),
    ));
    scheduler.clone().spawn(args.scheduler_tick_secs);

    let github_poller = if !args.github_repos.is_empty() {
        let app_auth = match (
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
                Some(GitHubAppAuth {
                    app_id: app_id.clone(),
                    private_key_pem,
                    installation_id: args.github_app_installation_id,
                })
            }
            _ => None,
        };
        let poller = Arc::new(GitHubPoller::new(
            GitHubConfig {
                repos: args.github_repos.clone(),
                token: args.github_token.clone(),
                app_auth,
                poll_interval_secs: args.github_poll_secs,
                api_base_url: args.github_api_url.clone(),
                git_clone_base_url: args.github_clone_url.clone(),
                mirrors_dir,
                state_path: Some(args.data_dir.join("github_poller_state.json")),
                seed_initial_refs: true,
                dry_run_status: args.github_dry_run,
            },
            engine.clone(),
        ));
        poller.clone().spawn();
        Some(poller)
    } else {
        None
    };

    let grpc_service =
        pb::control_plane_server::ControlPlaneServer::new(ControlPlaneService::new(engine.clone()));
    let http_router = mcp::build_http_router(engine.clone(), github_poller, Some(scheduler));

    info!(
        grpc_addr = %args.grpc_addr,
        http_addr = %args.http_addr,
        runner = runner.backend_name(),
        eval_enabled = args.eval_endpoint.is_some(),
        github_repos = ?args.github_repos,
        data_dir = %args.data_dir.display(),
        "starting sumex-server (gRPC + MCP Streamable HTTP/SSE)"
    );

    let grpc_fut = Server::builder()
        .add_service(grpc_service)
        .serve(args.grpc_addr);

    let listener = tokio::net::TcpListener::bind(args.http_addr).await?;
    let http_fut = axum::serve(listener, http_router);

    tokio::try_join!(
        async { grpc_fut.await.map_err(anyhow::Error::from) },
        async { http_fut.await.map_err(anyhow::Error::from) }
    )?;

    Ok(())
}
