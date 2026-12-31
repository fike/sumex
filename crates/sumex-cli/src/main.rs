// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

mod agent_pack;
mod doctor;
mod http_commands;
mod output;
mod tui;

use sumex_cli::import_gha;
use sumex_cli::validate;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use std::io::IsTerminal;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use tonic::Request;
use tonic::metadata::MetadataValue;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};

pub mod pb {
    tonic::include_proto!("sumex.v1");
}

fn parse_runs_limit(raw: &str) -> std::result::Result<usize, String> {
    let val = raw
        .trim()
        .parse::<usize>()
        .map_err(|e| format!("invalid limit '{raw}': {e}"))?;
    if !(1..=200).contains(&val) {
        return Err(format!("limit must be between 1 and 200 (got {val})"));
    }
    Ok(val)
}

#[derive(Parser, Debug)]
#[command(name = "sumex", version, about = "Sumex Agent-Native CI/CD CLI & TUI")]
struct Cli {
    /// Control plane gRPC server URL (port 50051 by default; port 8080 serves HTTP/MCP)
    #[arg(
        long,
        global = true,
        env = "SUMEX_SERVER",
        default_value = "http://127.0.0.1:50051"
    )]
    server: String,

    /// Control plane HTTP/MCP base URL (defaults to gRPC host on port 8080 only when --server uses port 50051)
    #[arg(long, global = true, env = "SUMEX_HTTP_URL")]
    http_url: Option<String>,

    /// Optional Bearer authentication token for protected `sumex-server` endpoints
    #[arg(long, global = true, env = "SUMEX_AUTH_TOKEN")]
    token: Option<String>,

    /// Optional PEM CA certificate verifying `sumex-server` gRPC TLS
    #[arg(long, global = true, env = "SUMEX_GRPC_CA_CERT")]
    grpc_ca_cert: Option<PathBuf>,

    /// Optional PEM client certificate for gRPC mutual TLS (mTLS)
    #[arg(long, global = true, env = "SUMEX_GRPC_TLS_CERT")]
    grpc_tls_cert: Option<PathBuf>,

    /// Optional PEM client private key matching `--grpc-tls-cert`
    #[arg(long, global = true, env = "SUMEX_GRPC_TLS_KEY")]
    grpc_tls_key: Option<PathBuf>,

    /// Optional TLS server SAN domain override when connecting to `sumex-server`
    #[arg(long, global = true, env = "SUMEX_GRPC_TLS_DOMAIN")]
    grpc_tls_domain: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Default)]
struct CliGrpcTlsOptions {
    ca_cert_path: Option<PathBuf>,
    cert_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
    domain_name: Option<String>,
}

impl Cli {
    fn grpc_tls_options(&self) -> CliGrpcTlsOptions {
        CliGrpcTlsOptions {
            ca_cert_path: self.grpc_ca_cert.clone(),
            cert_path: self.grpc_tls_cert.clone(),
            key_path: self.grpc_tls_key.clone(),
            domain_name: self.grpc_tls_domain.clone(),
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize a starter .sumex/pipeline.ts (and optional AI Agent skills/MCP pack) in the current repository
    Init {
        /// Also install the Sumex AI Agent Pack (skills, sumex-ci-architect subagent, and MCP configs)
        #[arg(long)]
        agents: bool,
        /// Streamable HTTP MCP endpoint written into agent configs when `--agents` is set
        #[arg(
            long,
            env = "SUMEX_MCP_URL",
            default_value = agent_pack::DEFAULT_MCP_URL
        )]
        mcp_url: String,
        /// Overwrite existing pipeline and agent pack files when already present
        #[arg(long)]
        force: bool,
    },
    /// Send uncommitted local git diff to remote sumex-server for speculative execution
    Run {
        /// Repository identifier sent to `sumex-server` (defaults to the repository root path)
        #[arg(long)]
        repo_id: Option<String>,
        /// Run only the specified pipeline step ID (repeatable)
        #[arg(long)]
        step: Vec<String>,
        /// Pipeline stage filter (e.g. `pre_pr`, `post_merge`, `release`, `scheduled`, `eval`, or `all`)
        #[arg(long, default_value = "pre_pr")]
        stage: String,
        /// Launch the interactive ratatui dashboard with live event streaming (falls back to text if non-TTY)
        #[arg(long)]
        tui: bool,
        /// Emit structured JSON output matching the MCP `submit_patch` schema
        #[arg(long, conflicts_with = "tui")]
        json: bool,
        /// Enqueue patch into the OCC SpeculativeMergeQueue
        #[arg(long)]
        speculative_queue: bool,
        /// Allow submitting a patch even when untracked files exceed count or byte caps
        #[arg(long)]
        allow_truncated_untracked: bool,
    },
    /// Import a GitHub Actions workflow (.github/workflows/*.yml) into .sumex/pipeline.ts
    ImportGha {
        /// Path to the GitHub Actions workflow YAML file
        #[arg(long, default_value = ".github/workflows/ci.yml")]
        workflow: PathBuf,
        /// Destination path for the generated `.sumex/pipeline.ts`
        #[arg(long, default_value = ".sumex/pipeline.ts")]
        out: PathBuf,
        /// Overwrite destination file if it already exists
        #[arg(long)]
        force: bool,
    },
    /// Watch uncommitted local git diff and trigger speculative remote runs automatically
    Watch {
        /// Repository identifier sent to `sumex-server` (defaults to the repository root path)
        #[arg(long)]
        repo_id: Option<String>,
        /// Run only the specified pipeline step ID (repeatable)
        #[arg(long)]
        step: Vec<String>,
        /// Pipeline stage filter (e.g. `pre_pr`, `post_merge`, `release`, `scheduled`, `eval`, or `all`)
        #[arg(long, default_value = "pre_pr")]
        stage: String,
        /// Workspace polling interval in milliseconds (minimum 200 ms)
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        /// Debounce quiet window in milliseconds before submitting changed files
        #[arg(long, default_value_t = 300)]
        debounce_ms: u64,
        /// Allow submitting a patch even when untracked files exceed count or byte caps
        #[arg(long)]
        allow_truncated_untracked: bool,
        /// Render live interactive TUI across watch cycles (falls back to plain text on non-TTY)
        #[arg(long)]
        tui: bool,
        /// Emit one structured JSON object per run to stdout (NDJSON)
        #[arg(long, conflicts_with = "tui")]
        json: bool,
        /// Enqueue each patch in the server's optimistic speculative merge queue
        #[arg(long)]
        speculative_queue: bool,
    },
    /// Inspect status and distilled diagnostics for a run
    Status {
        /// Run identifier returned by `sumex run` or MCP `submit_patch`
        run_id: String,
        /// Emit structured JSON output matching the MCP `get_run_status` schema plus `inline_diagnostics`
        #[arg(long)]
        json: bool,
    },
    /// Request cooperative cancellation of an active speculative or asynchronous run
    Cancel {
        /// Run identifier returned by `sumex run` or MCP `submit_patch`
        run_id: String,
        /// Emit structured JSON output matching the MCP `cancel_run` schema
        #[arg(long)]
        json: bool,
    },
    /// Verify local prerequisites, Git workspace, auth/TLS, runner backends, and server connectivity
    Doctor {
        /// Emit structured JSON diagnostics report
        #[arg(long)]
        json: bool,
    },
    /// Fetch secret-redacted console log tail for a run step
    Logs {
        /// Run identifier returned by `sumex run` or MCP `submit_patch`
        run_id: String,
        /// Optional step identifier (defaults to the first failing step, or first step)
        #[arg(long)]
        step: Option<String>,
        /// Maximum trailing bytes returned from the redacted step log (default 65536, max 1048576)
        #[arg(long)]
        tail_bytes: Option<usize>,
        /// Emit structured JSON log payload
        #[arg(long)]
        json: bool,
        /// Emit raw log body to stdout and metadata header to stderr
        #[arg(long, conflicts_with = "json")]
        raw: bool,
    },
    /// List recent speculative runs stored on `sumex-server`
    Runs {
        /// Filter runs by exact repository identifier
        #[arg(long)]
        repo: Option<String>,
        /// Filter runs by state (case-insensitive, e.g. `PASSED`, `FAILED`)
        #[arg(long)]
        state: Option<String>,
        /// Maximum number of runs to return (1..=200, default 25)
        #[arg(long, default_value_t = 25, value_parser = parse_runs_limit)]
        limit: usize,
        /// Emit structured JSON run list
        #[arg(long)]
        json: bool,
    },
    /// Display persistent Agentic FinOps summary metrics from `sumex-server`
    Finops {
        /// Filter metrics by exact repository identifier
        #[arg(long)]
        repo: Option<String>,
        /// Include only runs created at or after this Unix timestamp in milliseconds
        #[arg(long)]
        since_ms: Option<i64>,
        /// Emit structured JSON FinOps summary
        #[arg(long)]
        json: bool,
    },
    /// Validate `.sumex/pipeline.ts` offline and lint for common DAG/cache/timeout traps
    Validate {
        /// Path to the pipeline TypeScript file (relative paths must stay inside the repo root)
        #[arg(long, default_value = ".sumex/pipeline.ts")]
        file: PathBuf,
        /// Emit structured JSON validation report
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let server_url = cli.server.clone();
    let http_url = cli.http_url.clone();
    let tls_opts = cli.grpc_tls_options();
    let auth_token = cli.token.clone();

    match cli.command {
        Commands::Init {
            agents,
            mcp_url,
            force,
        } => {
            let validated_mcp_url = validate_mcp_url(&mcp_url)?;
            let cwd = std::env::current_dir()?;
            let is_git_repo = git_output_in(&cwd, &["rev-parse", "--show-toplevel"]).is_ok();
            if !is_git_repo {
                eprintln!(
                    "warning: {} is not inside a Git repository; initialize Git before running `sumex run` or `sumex watch`.",
                    cwd.display()
                );
            }
            if validated_mcp_url != agent_pack::DEFAULT_MCP_URL && !agents {
                eprintln!("note: --mcp-url only applies when --agents is also passed.");
            }
            let root = resolve_git_repo_root(&cwd);
            let path = root.join(".sumex").join("pipeline.ts");
            let stacks = detect_project_stacks(&root);
            let created = init_pipeline_with_options(&root, force)?;
            if created {
                println!("Created {}", path.display());
                if stacks.is_empty() {
                    println!(
                        "Detected project stack: generic (no Cargo.toml, package.json, go.mod, pom.xml, build.gradle, or Python manifest found)"
                    );
                } else {
                    let labels: Vec<&str> = stacks.iter().map(|s| s.label()).collect();
                    println!("Detected project stack: {}", labels.join(", "));
                }
            } else {
                println!(".sumex/pipeline.ts already exists (pass --force to overwrite)");
            }
            if agents {
                let report = agent_pack::install_agent_pack(&root, &validated_mcp_url, force)?;
                println!(
                    "Installed Sumex Agent Pack ({} file(s) written, {} unchanged)",
                    report.written, report.skipped
                );
                if report.written > 0 {
                    println!(
                        "Heads-up: .sumex/pipeline.ts triggers unconditional PolicyEngine HIGH / HUMAN_REVIEW_REQUIRED (PIPELINE_MODIFIED, Blast Radius >= 0.50) until committed to Git."
                    );
                }
            }
            println!("\nNext steps:");
            println!(
                "  1. Add `.sumex-data/` to `.gitignore` if running `sumex-server` in this repo."
            );
            println!("  2. Validate the generated pipeline offline: `sumex validate`");
            println!(
                "  3. Start the control plane: `sumex-server --repo-root . --runner overlay --data-dir .sumex-data`"
            );
            println!("  4. Verify prerequisites and connectivity: `sumex doctor`");
            println!("  5. Run a speculative check: `sumex run`");
        }
        Commands::Run {
            repo_id,
            step,
            stage,
            tui,
            json,
            speculative_queue,
            allow_truncated_untracked,
        } => {
            let cwd = std::env::current_dir()?;
            let repo_root = resolve_git_repo_root(&cwd);
            let repo = repo_id.unwrap_or_else(|| repo_root.to_string_lossy().to_string());
            let use_tui = tui && tui::can_launch_interactive_tui();
            if tui && !use_tui {
                eprintln!(
                    "sumex: stdout/stdin is not an interactive TTY; falling back to plain text summary."
                );
            }
            if !repo_root.join(".sumex").join("pipeline.ts").exists() && !json {
                eprintln!(
                    "sumex: note: no .sumex/pipeline.ts found under {}; run `sumex init` if the server rejects the repo.",
                    repo_root.display()
                );
            }
            let patch = collect_workspace_patch(&repo_root)?;
            enforce_untracked_truncation(&patch, allow_truncated_untracked)?;
            let untracked_truncation = patch.untracked_truncation.clone();

            let mut client = connect_control_plane(&server_url, &tls_opts).await?;

            if use_tui {
                let mut req = build_submit_patch_request_with_options(
                    repo,
                    patch,
                    step,
                    stage,
                    false,
                    speculative_queue,
                );
                attach_auth(&mut req, auth_token.as_deref())?;
                let initial = client
                    .submit_patch(req)
                    .await
                    .map_err(|status| {
                        output::format_rpc_error("submit_patch", &server_url, status)
                    })?
                    .into_inner();
                let (tx, rx) = tokio::sync::mpsc::channel::<tui::LiveUpdate>(128);
                let (action_tx, mut action_rx) =
                    tokio::sync::mpsc::unbounded_channel::<tui::TuiAction>();
                let stream_tx = tx.clone();
                let stream_task = if !tui::is_terminal_state(initial.state) {
                    let stream_client = client.clone();
                    let run_id = initial.run_id.clone();
                    let token = auth_token.clone();
                    Some(tokio::spawn(async move {
                        stream_run_updates(stream_client, run_id, token, stream_tx).await;
                    }))
                } else {
                    None
                };
                let cancel_client = client.clone();
                let cancel_run_id = initial.run_id.clone();
                let cancel_token = auth_token.clone();
                let cancel_tx = tx.clone();
                let cancel_task = tokio::spawn(async move {
                    while let Some(tui::TuiAction::CancelRun) = action_rx.recv().await {
                        let mut creq = Request::new(pb::CancelRunRequest {
                            run_id: cancel_run_id.clone(),
                        });
                        if attach_auth(&mut creq, cancel_token.as_deref()).is_ok() {
                            let note = match cancel_client.clone().cancel_run(creq).await {
                                Ok(r) => format!("cancel: {}", r.into_inner().message),
                                Err(e) => format!("cancel failed: {}", e.message()),
                            };
                            let _ = cancel_tx
                                .send(tui::LiveUpdate::StatusNote(Some(note)))
                                .await;
                        }
                    }
                });
                let final_resp = tokio::task::spawn_blocking(move || {
                    tui::render_live_run_tui_with_actions(initial, rx, Some(action_tx))
                })
                .await
                .context("TUI task panicked or was cancelled")??;
                if let Some(task) = stream_task {
                    task.abort();
                }
                cancel_task.abort();
                output::print_run_summary_with_truncation(
                    &final_resp,
                    untracked_truncation.as_ref(),
                );
                if !tui::is_terminal_state(final_resp.state) {
                    eprintln!(
                        "sumex: exited TUI while run '{}' is still active. Inspect with `sumex status {}` or cancel with `sumex cancel {}`.",
                        final_resp.run_id, final_resp.run_id, final_resp.run_id
                    );
                }
                if final_resp.state != pb::RunState::Passed as i32 {
                    std::process::exit(1);
                }
            } else {
                let mut req = build_submit_patch_request_with_options(
                    repo,
                    patch,
                    step,
                    stage,
                    true,
                    speculative_queue,
                );
                attach_auth(&mut req, auth_token.as_deref())?;
                let resp = client
                    .submit_patch(req)
                    .await
                    .map_err(|status| {
                        output::format_rpc_error("submit_patch", &server_url, status)
                    })?
                    .into_inner();
                if json {
                    print!(
                        "{}",
                        output::format_run_json_with_truncation(
                            &resp,
                            untracked_truncation.as_ref()
                        )?
                    );
                } else {
                    output::print_run_summary_with_truncation(&resp, untracked_truncation.as_ref());
                }
                if resp.state != pb::RunState::Passed as i32 {
                    std::process::exit(1);
                }
            }
        }
        Commands::ImportGha {
            workflow,
            out,
            force,
        } => {
            let report = import_gha::import_github_actions_with_options(&workflow, &out, force)?;
            println!(
                "Imported {} steps from {} -> {}",
                report.step_count,
                workflow.display(),
                out.display()
            );
            for warning in &report.warnings {
                eprintln!("warning: {warning}");
            }
        }
        Commands::Watch {
            repo_id,
            step,
            stage,
            interval_ms,
            debounce_ms,
            allow_truncated_untracked,
            tui,
            json,
            speculative_queue,
        } => {
            let cwd = std::env::current_dir()?;
            let repo_root = resolve_git_repo_root(&cwd);
            ensure_git_repo(&repo_root)?;
            let repo = repo_id.unwrap_or_else(|| repo_root.to_string_lossy().to_string());
            // Validate static auth token and TLS config upfront before entering the watch loop.
            attach_auth(&mut Request::new(()), auth_token.as_deref())?;
            let _ = build_cli_endpoint(&server_url, &tls_opts)?;
            let (effective_ms, clamp_notice) = effective_watch_interval(interval_ms);
            if let Some(notice) = clamp_notice {
                eprintln!("{notice}");
            }
            let use_tui = tui && tui::can_launch_interactive_tui();
            if tui && !use_tui {
                eprintln!(
                    "sumex watch: stdout/stdin is not an interactive TTY; falling back to plain text."
                );
            }
            if json || use_tui {
                eprintln!(
                    "Watching {} (polling every {}ms, debounce {}ms; press Ctrl+C to stop)...",
                    repo, effective_ms, debounce_ms
                );
            } else {
                println!(
                    "Watching {} (polling every {}ms, debounce {}ms; press Ctrl+C to stop)...",
                    repo, effective_ms, debounce_ms
                );
            }
            if use_tui {
                let (tx, rx) = tokio::sync::mpsc::channel::<tui::LiveUpdate>(128);
                let (action_tx, mut action_rx) =
                    tokio::sync::mpsc::unbounded_channel::<tui::TuiAction>();
                let watch_tx = tx.clone();
                let watch_server = server_url.clone();
                let watch_tls = tls_opts.clone();
                let watch_token = auth_token.clone();
                let watch_repo = repo.clone();
                let watch_root = repo_root.clone();
                let current_run_id = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
                let cancel_run_id = std::sync::Arc::clone(&current_run_id);
                let watch_task = tokio::spawn(async move {
                    let mut last_sig = String::new();
                    let mut debounce = WatchDebounce::new(debounce_ms);
                    let mut backoff = WatchBackoff::new(effective_ms);
                    let mut cached_client = None;
                    let mut active_stream: Option<tokio::task::JoinHandle<()>> = None;
                    loop {
                        if watch_tx.is_closed() {
                            break;
                        }
                        let sleep_dur =
                            match collect_workspace_patch(&watch_root).and_then(|patch| {
                                enforce_untracked_truncation(&patch, allow_truncated_untracked)?;
                                Ok(patch)
                            }) {
                                Ok(patch) => {
                                    let sig = compute_watch_signature(
                                        &patch.base_commit,
                                        &patch.unified_diff,
                                        &patch.extra_files,
                                    );
                                    let now = tokio::time::Instant::now();
                                    if debounce.check(&sig, &last_sig, now) {
                                        let changed = summarize_changed_paths(&patch);
                                        let _ = watch_tx
                                            .send(tui::LiveUpdate::StatusNote(Some(changed)))
                                            .await;
                                        let req = build_submit_patch_request_with_options(
                                            watch_repo.clone(),
                                            patch,
                                            step.clone(),
                                            stage.clone(),
                                            false,
                                            speculative_queue,
                                        )
                                        .into_inner();
                                        match submit_watch_with_reused_client(
                                            &mut cached_client,
                                            &watch_server,
                                            &watch_tls,
                                            watch_token.as_deref(),
                                            req,
                                        )
                                        .await
                                        {
                                            Ok(resp) => {
                                                last_sig = sig;
                                                if let Ok(mut id_guard) = current_run_id.lock() {
                                                    *id_guard = resp.run_id.clone();
                                                }
                                                if let Some(prev) = active_stream.take() {
                                                    prev.abort();
                                                }
                                                let rid = resp.run_id.clone();
                                                let is_done = tui::is_terminal_state(resp.state);
                                                if watch_tx
                                                    .send(tui::LiveUpdate::NewRun(resp))
                                                    .await
                                                    .is_err()
                                                {
                                                    break;
                                                }
                                                if !is_done && let Some(c) = cached_client.clone() {
                                                    let stx = watch_tx.clone();
                                                    let tok = watch_token.clone();
                                                    active_stream =
                                                        Some(tokio::spawn(async move {
                                                            stream_run_updates(c, rid, tok, stx)
                                                                .await;
                                                        }));
                                                }
                                                backoff.on_success()
                                            }
                                            Err(e) => {
                                                let wait = backoff.on_failure();
                                                let _ = watch_tx
                                                    .send(tui::LiveUpdate::StatusNote(Some(
                                                        format!("watch error: {e}"),
                                                    )))
                                                    .await;
                                                wait
                                            }
                                        }
                                    } else {
                                        let poll_dur =
                                            std::time::Duration::from_millis(effective_ms);
                                        debounce
                                            .remaining(now)
                                            .map(|r| r.min(poll_dur))
                                            .unwrap_or(poll_dur)
                                    }
                                }
                                Err(e) => {
                                    let wait = backoff.on_failure();
                                    let _ = watch_tx
                                        .send(tui::LiveUpdate::StatusNote(Some(format!(
                                            "watch error: {e}"
                                        ))))
                                        .await;
                                    wait
                                }
                            };
                        tokio::time::sleep(sleep_dur).await;
                    }
                    if let Some(prev) = active_stream {
                        prev.abort();
                    }
                });
                let cancel_server = server_url.clone();
                let cancel_tls = tls_opts.clone();
                let cancel_token = auth_token.clone();
                let cancel_tx = tx;
                let cancel_task = tokio::spawn(async move {
                    while let Some(tui::TuiAction::CancelRun) = action_rx.recv().await {
                        let rid = cancel_run_id.lock().map(|g| g.clone()).unwrap_or_default();
                        if rid.is_empty() {
                            continue;
                        }
                        if let Ok(mut c) = connect_control_plane(&cancel_server, &cancel_tls).await
                        {
                            let mut creq = Request::new(pb::CancelRunRequest { run_id: rid });
                            if attach_auth(&mut creq, cancel_token.as_deref()).is_ok() {
                                let note = match c.cancel_run(creq).await {
                                    Ok(r) => format!("cancel: {}", r.into_inner().message),
                                    Err(e) => format!("cancel failed: {}", e.message()),
                                };
                                let _ = cancel_tx
                                    .send(tui::LiveUpdate::StatusNote(Some(note)))
                                    .await;
                            }
                        }
                    }
                });
                let initial = pb::SubmitPatchResponse {
                    run_id: "watching...".into(),
                    state: pb::RunState::Queued as i32,
                    ..Default::default()
                };
                let _ = tokio::task::spawn_blocking(move || {
                    tui::render_live_run_tui_with_actions(initial, rx, Some(action_tx))
                })
                .await
                .context("TUI task panicked or was cancelled")??;
                watch_task.abort();
                cancel_task.abort();
            } else {
                let mut last_sig = String::new();
                let mut debounce = WatchDebounce::new(debounce_ms);
                let mut backoff = WatchBackoff::new(effective_ms);
                let mut cached_client = None;
                loop {
                    let sleep_dur = match collect_workspace_patch(&repo_root).and_then(|patch| {
                        enforce_untracked_truncation(&patch, allow_truncated_untracked)?;
                        Ok(patch)
                    }) {
                        Ok(patch) => {
                            let untracked_truncation = patch.untracked_truncation.clone();
                            let sig = compute_watch_signature(
                                &patch.base_commit,
                                &patch.unified_diff,
                                &patch.extra_files,
                            );
                            let now = tokio::time::Instant::now();
                            if debounce.check(&sig, &last_sig, now) {
                                eprintln!(
                                    "sumex watch: submitting changes ({})",
                                    summarize_changed_paths(&patch)
                                );
                                let req = build_submit_patch_request_with_options(
                                    repo.clone(),
                                    patch,
                                    step.clone(),
                                    stage.clone(),
                                    true,
                                    speculative_queue,
                                )
                                .into_inner();
                                let submit_res = tokio::select! {
                                    _ = tokio::signal::ctrl_c() => {
                                        eprintln!("\nsumex watch: stopped by Ctrl+C.");
                                        break;
                                    }
                                    res = submit_watch_with_reused_client(
                                        &mut cached_client,
                                        &server_url,
                                        &tls_opts,
                                        auth_token.as_deref(),
                                        req,
                                    ) => res,
                                };
                                match submit_res {
                                    Ok(resp) => {
                                        last_sig = sig;
                                        if json {
                                            use std::io::Write as _;
                                            print!(
                                                "{}",
                                                output::format_run_ndjson_with_truncation(
                                                    &resp,
                                                    untracked_truncation.as_ref()
                                                )?
                                            );
                                            let _ = std::io::stdout().flush();
                                        } else {
                                            output::print_run_summary_with_truncation(
                                                &resp,
                                                untracked_truncation.as_ref(),
                                            );
                                        }
                                        backoff.on_success()
                                    }
                                    Err(e) => {
                                        let wait = backoff.on_failure();
                                        eprintln!(
                                            "sumex watch error (retry in {}ms): {e:#}",
                                            wait.as_millis()
                                        );
                                        wait
                                    }
                                }
                            } else {
                                let poll_dur = std::time::Duration::from_millis(effective_ms);
                                debounce
                                    .remaining(now)
                                    .map(|r| r.min(poll_dur))
                                    .unwrap_or(poll_dur)
                            }
                        }
                        Err(e) => {
                            let wait = backoff.on_failure();
                            eprintln!("sumex watch error (retry in {}ms): {e:#}", wait.as_millis());
                            wait
                        }
                    };
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {
                            eprintln!("\nsumex watch: stopped by Ctrl+C.");
                            break;
                        }
                        () = tokio::time::sleep(sleep_dur) => {}
                    }
                }
            }
        }
        Commands::Status { run_id, json } => {
            let mut client = connect_control_plane(&server_url, &tls_opts).await?;
            let mut req = Request::new(pb::GetRunStatusRequest { run_id });
            attach_auth(&mut req, auth_token.as_deref())?;
            let resp = client
                .get_run_status(req)
                .await
                .map_err(|status| output::format_rpc_error("get_run_status", &server_url, status))?
                .into_inner();
            if json {
                print!("{}", output::format_status_json(&resp)?);
            } else {
                print!("{}", output::format_status_summary(&resp));
            }
        }
        Commands::Cancel { run_id, json } => {
            let mut client = connect_control_plane(&server_url, &tls_opts).await?;
            let mut req = Request::new(pb::CancelRunRequest { run_id });
            attach_auth(&mut req, auth_token.as_deref())?;
            let resp = client
                .cancel_run(req)
                .await
                .map_err(|status| output::format_rpc_error("cancel_run", &server_url, status))?
                .into_inner();
            if json {
                print!("{}", output::format_cancel_json(&resp)?);
            } else {
                print!("{}", output::format_cancel_summary(&resp));
            }
        }
        Commands::Doctor { json } => {
            let cwd = std::env::current_dir()?;
            let report = doctor::run_doctor(
                &cwd,
                &server_url,
                http_url.as_deref(),
                auth_token.as_deref(),
                &tls_opts,
            )
            .await;
            if json {
                print!("{}", doctor::format_doctor_json(&report)?);
            } else {
                print!("{}", doctor::format_doctor_text(&report));
            }
            if !report.ok {
                std::process::exit(1);
            }
        }
        Commands::Logs {
            run_id,
            step,
            tail_bytes,
            json,
            raw,
        } => {
            let base = doctor::require_http_url(&server_url, http_url.as_deref())?;
            let data = http_commands::fetch_step_logs(
                &base,
                auth_token.as_deref(),
                &run_id,
                step.as_deref(),
                tail_bytes,
            )
            .await?;
            if json {
                print!("{}", http_commands::format_json_pretty(&data)?);
            } else if raw {
                eprint!("{}", http_commands::format_logs_header(&data));
                print!("{}", http_commands::format_logs_raw_body(&data));
            } else if !std::io::stdout().is_terminal() {
                eprint!("{}", http_commands::format_logs_header(&data));
                print!("{}", http_commands::format_logs_body(&data));
            } else {
                print!("{}", http_commands::format_logs_text(&data));
            }
        }
        Commands::Runs {
            repo,
            state,
            limit,
            json,
        } => {
            let base = doctor::require_http_url(&server_url, http_url.as_deref())?;
            let data = http_commands::fetch_runs(
                &base,
                auth_token.as_deref(),
                repo.as_deref(),
                state.as_deref(),
                limit,
            )
            .await?;
            if json {
                print!("{}", http_commands::format_json_pretty(&data)?);
            } else {
                print!("{}", http_commands::format_runs_text(&data));
            }
        }
        Commands::Finops {
            repo,
            since_ms,
            json,
        } => {
            let base = doctor::require_http_url(&server_url, http_url.as_deref())?;
            let data = http_commands::fetch_finops(
                &base,
                auth_token.as_deref(),
                repo.as_deref(),
                since_ms,
            )
            .await?;
            if json {
                print!("{}", http_commands::format_json_pretty(&data)?);
            } else {
                print!("{}", http_commands::format_finops_text(&data));
            }
        }
        Commands::Validate { file, json } => {
            let cwd = std::env::current_dir()?;
            let (rendered, exit_code) = run_validate_subcommand(&file, &cwd, json)?;
            print!("{rendered}");
            if let Some(code) = exit_code {
                std::process::exit(code);
            }
        }
    }

    Ok(())
}

fn run_validate_subcommand(file: &Path, cwd: &Path, json: bool) -> Result<(String, Option<i32>)> {
    let repo_root = resolve_git_repo_root(cwd);
    let report = validate::validate_pipeline_file(file, &repo_root);
    let rendered = if json {
        validate::format_validate_json(&report)?
    } else {
        validate::format_validate_text(&report)
    };
    Ok((rendered, (!report.ok).then_some(1)))
}

#[cfg(test)]
fn init_pipeline_in_dir(base_dir: &std::path::Path) -> Result<bool> {
    init_pipeline_with_options(base_dir, false)
}

fn ensure_contained_pipeline_path(base_dir: &Path) -> Result<(PathBuf, bool)> {
    let effective = if base_dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        base_dir
    };
    std::fs::create_dir_all(effective)
        .with_context(|| format!("failed creating base directory {}", effective.display()))?;
    let canon_base = std::fs::canonicalize(effective)
        .with_context(|| format!("failed canonicalizing {}", effective.display()))?;

    let dir = effective.join(".sumex");
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                let canon_dir = std::fs::canonicalize(&dir)
                    .with_context(|| format!("refusing broken symlink at {}", dir.display()))?;
                if !canon_dir.starts_with(&canon_base) {
                    anyhow::bail!(
                        "refusing symlink escaping {}: {} -> {}",
                        canon_base.display(),
                        dir.display(),
                        canon_dir.display()
                    );
                }
            } else if !meta.is_dir() {
                anyhow::bail!("{} exists and is not a directory", dir.display());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(&dir)
                .with_context(|| format!("failed creating directory {}", dir.display()))?;
        }
        Err(e) => {
            return Err(e).with_context(|| format!("failed inspecting {}", dir.display()));
        }
    }

    let path = dir.join("pipeline.ts");
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!("refusing symlink at target path {}", path.display());
            }
            Ok((path, true))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((path, false)),
        Err(e) => Err(e).with_context(|| format!("failed inspecting {}", path.display())),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProjectStack {
    Rust,
    TypeScript,
    JavaScript,
    Go,
    Python,
    JavaMaven,
    JavaGradle,
}

impl ProjectStack {
    fn label(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::JavaScript => "javascript",
            Self::Go => "go",
            Self::Python => "python",
            Self::JavaMaven => "java-maven",
            Self::JavaGradle => "java-gradle",
        }
    }
}

fn validate_mcp_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("--mcp-url must not be empty");
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        anyhow::bail!("--mcp-url must not contain whitespace or control characters");
    }
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .ok_or_else(|| anyhow::anyhow!("--mcp-url must start with http:// or https://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.starts_with(':') {
        anyhow::bail!("--mcp-url is missing a valid host");
    }
    if authority.starts_with('[') && !authority.contains(']') {
        anyhow::bail!("--mcp-url has an unclosed IPv6 host bracket");
    }
    Ok(trimmed.to_string())
}

fn detect_project_stacks(base_dir: &Path) -> Vec<ProjectStack> {
    let mut stacks = Vec::new();
    if base_dir.join("Cargo.toml").exists() {
        stacks.push(ProjectStack::Rust);
    }
    if base_dir.join("package.json").exists() {
        if base_dir.join("tsconfig.json").exists() {
            stacks.push(ProjectStack::TypeScript);
        } else {
            stacks.push(ProjectStack::JavaScript);
        }
    }
    if base_dir.join("go.mod").exists() {
        stacks.push(ProjectStack::Go);
    }
    if base_dir.join("pyproject.toml").exists()
        || base_dir.join("pytest.ini").exists()
        || base_dir.join("requirements.txt").exists()
    {
        stacks.push(ProjectStack::Python);
    }
    if base_dir.join("pom.xml").exists() {
        stacks.push(ProjectStack::JavaMaven);
    }
    if base_dir.join("build.gradle").exists() || base_dir.join("build.gradle.kts").exists() {
        stacks.push(ProjectStack::JavaGradle);
    }
    stacks
}

fn render_stack_step(id: &str, command: &[&str], inputs: &[&str], distiller: &str) -> String {
    let cmd = serde_json::to_string(command).unwrap_or_else(|_| "[]".to_string());
    let ins = serde_json::to_string(inputs).unwrap_or_else(|_| "[]".to_string());
    format!(
        "    step(\"{id}\", {{\n      command: {cmd},\n      inputs: {ins},\n      distiller: \"{distiller}\",\n      resources: {{ vcpus: 2, memory_mb: 2048, timeout_ms: 300000 }},\n    }}),\n"
    )
}

fn render_rust_starter_steps(multi: bool) -> String {
    let check_id = if multi { "rust-check" } else { "check" };
    let test_id = if multi { "rust-test" } else { "test" };
    format!(
        "    step(\"{check_id}\", {{\n\
      command: [\"cargo\", \"check\", \"--workspace\", \"--message-format=json\"],\n\
      inputs: [\"Cargo.toml\", \"**/Cargo.toml\", \"Cargo.lock\", \"**/*.rs\"],\n\
      env: {{ CARGO_INCREMENTAL: \"0\", CARGO_PROFILE_DEV_DEBUG: \"0\", CARGO_PROFILE_TEST_DEBUG: \"0\" }},\n\
      env_allowlist: [\"CARGO_TARGET_DIR\"],\n\
      distiller: \"cargo\",\n\
      resources: {{ vcpus: 4, memory_mb: 4096, timeout_ms: 300000 }},\n\
    }}),\n\
    step(\"{test_id}\", {{\n\
      depends_on: [\"{check_id}\"],\n\
      command: [\"cargo\", \"test\", \"--workspace\", \"--lib\", \"--bins\"],\n\
      inputs: [\"Cargo.toml\", \"**/Cargo.toml\", \"Cargo.lock\", \"**/*.rs\"],\n\
      env: {{ CARGO_INCREMENTAL: \"0\", CARGO_PROFILE_DEV_DEBUG: \"0\", CARGO_PROFILE_TEST_DEBUG: \"0\" }},\n\
      env_allowlist: [\"CARGO_TARGET_DIR\"],\n\
      distiller: \"cargo\",\n\
      resources: {{ vcpus: 4, memory_mb: 4096, timeout_ms: 600000 }},\n\
    }}),\n\
    // Optional built-in diff-aware mutation gate (requires sumex-worker:*-rust or *-polyglot):\n\
    // step(\"test-mutation-diff\", {{\n\
    //   depends_on: [\"{test_id}\"],\n\
    //   concurrency_group: \"mutation\",\n\
    //   command: [\"sumex-mutants-diff\", \"--allow-no-git\", \"--shard\", \"0/3\", \"-j\", \"1\", \"--timeout\", \"120\", \"--baseline\", \"skip\", \"--build-timeout\", \"600\", \"--min-mutants-per-shard\", \"8\"],\n\
    //   inputs: [\"Cargo.toml\", \"**/Cargo.toml\", \"Cargo.lock\", \"**/*.rs\"],\n\
    //   env_allowlist: [\"CARGO_TARGET_DIR\", \"SUMEX_DIFF_FILE\"],\n\
    //   resources: {{ vcpus: 4, memory_mb: 4096, timeout_ms: 1200000 }},\n\
    // }}),\n\
    // Optional serialized line coverage gate:\n\
    // step(\"test-coverage\", {{\n\
    //   depends_on: [\"{check_id}\"],\n\
    //   concurrency_group: \"coverage\",\n\
    //   command: [\"cargo\", \"llvm-cov\", \"--workspace\", \"--summary-only\", \"--fail-under-lines\", \"80\"],\n\
    //   inputs: [\"Cargo.toml\", \"**/Cargo.toml\", \"Cargo.lock\", \"**/*.rs\"],\n\
    //   env: {{ CARGO_PROFILE_TEST_DEBUG: \"0\" }},\n\
    //   env_allowlist: [\"CARGO_TARGET_DIR\"],\n\
    //   resources: {{ vcpus: 4, memory_mb: 4096, timeout_ms: 600000 }},\n\
    // }}),\n"
    )
}

fn render_starter_pipeline(stacks: &[ProjectStack]) -> String {
    let mut body = String::from(
        "import { definePipeline, step } from \"@sumex/sdk\";\n\nexport default definePipeline({\n  name: \"default-ci\",\n",
    );
    if stacks.contains(&ProjectStack::Rust) {
        body.push_str("  concurrency_limits: { mutation: 2, coverage: 1 },\n");
    }
    body.push_str("  steps: [\n");
    let multi = stacks.len() > 1;
    if stacks.is_empty() {
        body.push_str(&render_stack_step(
            "check",
            &[
                "echo",
                "hello from sumex — edit .sumex/pipeline.ts for your stack",
            ],
            &["README.md"],
            "auto",
        ));
    } else {
        for stack in stacks {
            match stack {
                ProjectStack::Rust => {
                    body.push_str(&render_rust_starter_steps(multi));
                }
                ProjectStack::TypeScript => {
                    let id = if multi { "ts-check" } else { "check" };
                    body.push_str(&render_stack_step(
                        id,
                        &["npx", "tsc", "--noEmit"],
                        &[
                            "package.json",
                            "**/package.json",
                            "package-lock.json",
                            "pnpm-lock.yaml",
                            "yarn.lock",
                            "bun.lock",
                            "tsconfig.json",
                            "**/tsconfig.json",
                            "**/*.ts",
                            "**/*.tsx",
                        ],
                        "tsc",
                    ));
                }
                ProjectStack::JavaScript => {
                    let id = if multi { "js-test" } else { "test" };
                    body.push_str(&render_stack_step(
                        id,
                        &["npm", "test"],
                        &[
                            "package.json",
                            "**/package.json",
                            "package-lock.json",
                            "pnpm-lock.yaml",
                            "yarn.lock",
                            "bun.lock",
                            "**/*.js",
                            "**/*.mjs",
                            "**/*.cjs",
                        ],
                        "auto",
                    ));
                }
                ProjectStack::Go => {
                    let id = if multi { "go-test" } else { "test" };
                    body.push_str(&render_stack_step(
                        id,
                        &["go", "test", "./..."],
                        &["go.mod", "go.sum", "**/*.go"],
                        "go",
                    ));
                }
                ProjectStack::Python => {
                    let id = if multi { "python-test" } else { "test" };
                    body.push_str(&render_stack_step(
                        id,
                        &["pytest", "-q"],
                        &[
                            "pyproject.toml",
                            "requirements.txt",
                            "poetry.lock",
                            "uv.lock",
                            "**/*.py",
                            "**/*.pyi",
                        ],
                        "pytest",
                    ));
                }
                ProjectStack::JavaMaven => {
                    let id = if multi { "maven-test" } else { "test" };
                    body.push_str(&render_stack_step(
                        id,
                        &["mvn", "-B", "test"],
                        &["pom.xml", "**/pom.xml", "**/*.java"],
                        "junit",
                    ));
                }
                ProjectStack::JavaGradle => {
                    let id = if multi { "gradle-test" } else { "test" };
                    body.push_str(&render_stack_step(
                        id,
                        &["./gradlew", "test"],
                        &[
                            "build.gradle",
                            "build.gradle.kts",
                            "settings.gradle",
                            "settings.gradle.kts",
                            "**/*.java",
                            "**/*.kt",
                        ],
                        "junit",
                    ));
                }
            }
        }
    }
    body.push_str("  ],\n});\n");
    body
}

fn ensure_git_repo(dir: &Path) -> Result<()> {
    let inside = git_output_in(dir, &["rev-parse", "--is-inside-work-tree"])
        .map(|s| s.trim() == "true")
        .unwrap_or(false);
    if !inside {
        anyhow::bail!(
            "{} is not inside a Git working tree; run `git init` or cd into a Git repository.",
            dir.display()
        );
    }
    Ok(())
}

fn init_pipeline_with_options(base_dir: &std::path::Path, force: bool) -> Result<bool> {
    let (path, exists) = ensure_contained_pipeline_path(base_dir)?;
    if exists && !force {
        return Ok(false);
    }
    let stacks = detect_project_stacks(base_dir);
    std::fs::write(&path, render_starter_pipeline(&stacks))?;
    Ok(true)
}

fn attach_auth<T>(req: &mut Request<T>, token: Option<&str>) -> Result<()> {
    if let Some(t) = token {
        let val: MetadataValue<_> = format!("Bearer {t}").parse()?;
        req.metadata_mut().insert("authorization", val);
    }
    Ok(())
}

fn read_non_empty_pem(path: &Path, label: &str) -> Result<Vec<u8>> {
    let bytes =
        std::fs::read(path).with_context(|| format!("read {label} at {}", path.display()))?;
    anyhow::ensure!(
        !bytes.iter().all(|b| b.is_ascii_whitespace()),
        "{label} at {} is empty",
        path.display()
    );
    Ok(bytes)
}

fn build_cli_endpoint(server: &str, tls_opts: &CliGrpcTlsOptions) -> Result<Endpoint> {
    match (&tls_opts.cert_path, &tls_opts.key_path) {
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!("--grpc-tls-cert and --grpc-tls-key must be provided together")
        }
        _ => {}
    }
    let trimmed_domain = tls_opts
        .domain_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_tls_flags =
        tls_opts.ca_cert_path.is_some() || tls_opts.cert_path.is_some() || trimmed_domain.is_some();
    let lower = server.trim().to_ascii_lowercase();
    let is_https = lower.starts_with("https://");
    if has_tls_flags && !is_https {
        anyhow::bail!(
            "plaintext gRPC server '{server}' rejected while TLS/mTLS flags are set; use https://"
        );
    }

    let mut endpoint = Endpoint::from_shared(server.to_string())
        .with_context(|| format!("invalid server URL '{server}'"))?
        .connect_timeout(std::time::Duration::from_secs(5));
    if is_https || has_tls_flags {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut tls = ClientTlsConfig::new();
        if let Some(ca_path) = &tls_opts.ca_cert_path {
            let ca = read_non_empty_pem(ca_path, "gRPC CA certificate")?;
            tls = tls.ca_certificate(Certificate::from_pem(ca));
        } else {
            tls = tls.with_webpki_roots();
        }
        if let (Some(cert_path), Some(key_path)) = (&tls_opts.cert_path, &tls_opts.key_path) {
            let cert = read_non_empty_pem(cert_path, "gRPC client certificate")?;
            let key = read_non_empty_pem(key_path, "gRPC client private key")?;
            tls = tls.identity(Identity::from_pem(cert, key));
        }
        if let Some(domain) = trimmed_domain {
            tls = tls.domain_name(domain.to_string());
        }
        endpoint = endpoint
            .tls_config(tls)
            .with_context(|| format!("configure TLS for '{server}'"))?;
    }
    Ok(endpoint)
}

const MAX_GRPC_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

async fn connect_control_plane(
    server: &str,
    tls_opts: &CliGrpcTlsOptions,
) -> Result<pb::control_plane_client::ControlPlaneClient<tonic::transport::Channel>> {
    let channel = build_cli_endpoint(server, tls_opts)?
        .connect()
        .await
        .map_err(|err| output::format_connect_error(server, tls_opts, &anyhow::Error::from(err)))?;
    Ok(pb::control_plane_client::ControlPlaneClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES))
}

const MAX_UNTRACKED_FILE_BYTES: u64 = 1024 * 1024;
const MAX_UNTRACKED_TOTAL_BYTES: usize = 2 * 1024 * 1024;
const MAX_UNTRACKED_FILES: usize = 512;

struct LocalWorkspacePatch {
    base_commit: String,
    unified_diff: String,
    extra_files: Vec<pb::FileDelta>,
    untracked_truncation: Option<output::UntrackedTruncation>,
}

fn enforce_untracked_truncation(patch: &LocalWorkspacePatch, allow_truncated: bool) -> Result<()> {
    if !allow_truncated
        && let Some(ref trunc) = patch.untracked_truncation
        && trunc.is_truncated()
    {
        anyhow::bail!("{}", trunc.summary_message());
    }
    Ok(())
}

const BASE_DIFF_ARGS: &[&str] = &[
    "diff",
    "--no-ext-diff",
    "--no-color",
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "--binary",
];

fn resolve_git_repo_root(cwd: &Path) -> PathBuf {
    git_output_in(cwd, &["rev-parse", "--show-toplevel"])
        .map(PathBuf::from)
        .unwrap_or_else(|_| cwd.to_path_buf())
}

fn collect_diff_and_non_utf8_tracked_deltas(
    repo_root: &Path,
) -> Result<(String, Vec<pb::FileDelta>)> {
    let mut fast_args = BASE_DIFF_ARGS.to_vec();
    fast_args.push("HEAD");
    let raw_bytes = git_raw_bytes_in(repo_root, &fast_args)?;
    if let Ok(diff_utf8) = String::from_utf8(raw_bytes) {
        return Ok((diff_utf8, Vec::new()));
    }

    // Fallback when at least one tracked file diff contains non-UTF-8 bytes.
    let status_bytes = git_raw_bytes_in(
        repo_root,
        &["diff", "--no-renames", "--name-status", "-z", "HEAD"],
    )?;
    let canon_root = std::fs::canonicalize(repo_root)
        .with_context(|| format!("failed canonicalizing {}", repo_root.display()))?;

    let mut excluded_paths: Vec<String> = Vec::new();
    let mut deltas: Vec<pb::FileDelta> = Vec::new();
    let mut tracked_total_bytes = 0usize;

    let mut tokens = status_bytes.split(|&b| b == 0).filter(|s| !s.is_empty());
    while let Some(status_raw) = tokens.next() {
        let Some(path_raw) = tokens.next() else {
            anyhow::bail!("unexpected truncated output from git diff --name-status -z HEAD");
        };
        let status = std::str::from_utf8(status_raw)
            .context("git diff --name-status returned non-UTF-8 status")?;
        let rel_path = std::str::from_utf8(path_raw).map_err(|_| {
            anyhow::anyhow!(
                "tracked file path contains non-UTF-8 bytes; rename the file to valid UTF-8 before running sumex"
            )
        })?;

        let pathspec = format!(":(literal){rel_path}");
        let mut probe_args = BASE_DIFF_ARGS.to_vec();
        probe_args.push("HEAD");
        probe_args.push("--");
        probe_args.push(&pathspec);
        let entry_bytes = git_raw_bytes_in(repo_root, &probe_args)?;
        if std::str::from_utf8(&entry_bytes).is_ok() {
            continue;
        }

        excluded_paths.push(rel_path.to_string());
        match status {
            "D" => {
                deltas.push(pb::FileDelta {
                    path: rel_path.to_string(),
                    op: pb::file_delta::Op::Delete as i32,
                    content: Vec::new(),
                    mode: 0,
                });
            }
            "M" | "A" => {
                let p = Path::new(rel_path);
                if p.is_absolute() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
                    anyhow::bail!(
                        "unsafe non-UTF-8 tracked path '{rel_path}'; commit or rename it before running sumex"
                    );
                }
                let full = repo_root.join(rel_path);
                let meta = std::fs::symlink_metadata(&full).with_context(|| {
                    format!("failed inspecting non-UTF-8 tracked file '{rel_path}'")
                })?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    anyhow::bail!(
                        "non-UTF-8 tracked path '{rel_path}' is not a regular file; commit it directly"
                    );
                }
                let canon_file = std::fs::canonicalize(&full).with_context(|| {
                    format!("failed canonicalizing non-UTF-8 tracked file '{rel_path}'")
                })?;
                if !canon_file.starts_with(&canon_root) {
                    anyhow::bail!("non-UTF-8 tracked file '{rel_path}' escapes repository root");
                }
                if meta.len() > MAX_UNTRACKED_FILE_BYTES {
                    anyhow::bail!(
                        "non-UTF-8 tracked file '{rel_path}' ({} bytes) exceeds {MAX_UNTRACKED_FILE_BYTES}-byte limit",
                        meta.len()
                    );
                }
                let content = std::fs::read(&canon_file).with_context(|| {
                    format!("failed reading non-UTF-8 tracked file '{rel_path}'")
                })?;
                if (content.len() as u64) > MAX_UNTRACKED_FILE_BYTES {
                    anyhow::bail!(
                        "non-UTF-8 tracked file '{rel_path}' ({} bytes) exceeds {MAX_UNTRACKED_FILE_BYTES}-byte limit",
                        content.len()
                    );
                }
                if tracked_total_bytes.saturating_add(content.len()) > MAX_UNTRACKED_TOTAL_BYTES {
                    anyhow::bail!(
                        "non-UTF-8 tracked files exceed {MAX_UNTRACKED_TOTAL_BYTES}-byte total payload limit at '{rel_path}'"
                    );
                }
                tracked_total_bytes += content.len();
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    if meta.permissions().mode() & 0o111 != 0 {
                        0o100755
                    } else {
                        0o100644
                    }
                };
                #[cfg(not(unix))]
                let mode = 0o100644;

                deltas.push(pb::FileDelta {
                    path: rel_path.to_string(),
                    op: pb::file_delta::Op::Upsert as i32,
                    content,
                    mode,
                });
            }
            other => {
                anyhow::bail!(
                    "tracked file '{rel_path}' has non-UTF-8 diff with unsupported git status '{other}'; commit it directly"
                );
            }
        }
    }

    let exclude_specs: Vec<String> = excluded_paths
        .iter()
        .map(|p| format!(":(exclude,literal){p}"))
        .collect();
    let mut filtered_args = BASE_DIFF_ARGS.to_vec();
    filtered_args.push("HEAD");
    if !exclude_specs.is_empty() {
        filtered_args.push("--");
        for spec in &exclude_specs {
            filtered_args.push(spec.as_str());
        }
    }
    let filtered_bytes = git_raw_bytes_in(repo_root, &filtered_args)?;
    let unified_diff = String::from_utf8(filtered_bytes).map_err(|e| {
        anyhow::anyhow!(
            "git diff produced non-UTF-8 bytes at offset {} after excluding modified non-UTF-8 files",
            e.utf8_error().valid_up_to()
        )
    })?;
    Ok((unified_diff, deltas))
}

fn collect_workspace_patch(repo_root: &Path) -> Result<LocalWorkspacePatch> {
    match git_output_in(repo_root, &["rev-parse", "--verify", "HEAD"]) {
        Ok(head_sha) => {
            let (unified_diff, tracked_deltas) =
                collect_diff_and_non_utf8_tracked_deltas(repo_root)?;
            let (mut extra_files, trunc) = collect_untracked_files(repo_root)?;
            if !tracked_deltas.is_empty() {
                let tracked_paths: std::collections::BTreeSet<&str> =
                    tracked_deltas.iter().map(|d| d.path.as_str()).collect();
                extra_files.retain(|d| !tracked_paths.contains(d.path.as_str()));
                extra_files.extend(tracked_deltas);
                extra_files.sort_by(|a, b| a.path.cmp(&b.path));
            }
            Ok(LocalWorkspacePatch {
                base_commit: head_sha,
                unified_diff,
                extra_files,
                untracked_truncation: trunc.is_truncated().then_some(trunc),
            })
        }
        Err(head_err) => {
            let in_tree = git_output_in(repo_root, &["rev-parse", "--is-inside-work-tree"])
                .map(|s| s.trim() == "true")
                .unwrap_or(false);
            if !in_tree {
                return Err(head_err).with_context(|| {
                    format!(
                        "failed to resolve git HEAD (not inside a git working tree at {}); run `git init` or cd into a Git repository",
                        repo_root.display()
                    )
                });
            }
            if git_output_in(repo_root, &["symbolic-ref", "-q", "HEAD"]).is_err() {
                return Err(head_err).context("failed to verify git HEAD");
            }
            // Ship staged + working-tree tracked/untracked files as `extra_files` with empty
            // `unified_diff` so `VirtualWorkspace::materialize` (which copies the working tree on
            // unborn HEAD) never fails `git apply` with "already exists in working directory".
            let (extra_files, trunc) = collect_files_with_ls_args(
                repo_root,
                &[
                    "ls-files",
                    "--cached",
                    "--others",
                    "--exclude-standard",
                    "-z",
                ],
            )?;
            Ok(LocalWorkspacePatch {
                base_commit: String::new(),
                unified_diff: String::new(),
                extra_files,
                untracked_truncation: trunc.is_truncated().then_some(trunc),
            })
        }
    }
}

const MIN_WATCH_INTERVAL_MS: u64 = 200;
const MAX_WATCH_BACKOFF_MS: u64 = 30_000;

fn effective_watch_interval(requested_ms: u64) -> (u64, Option<String>) {
    if requested_ms < MIN_WATCH_INTERVAL_MS {
        (
            MIN_WATCH_INTERVAL_MS,
            Some(format!(
                "sumex watch: clamping --interval-ms from {requested_ms}ms to minimum {MIN_WATCH_INTERVAL_MS}ms."
            )),
        )
    } else {
        (requested_ms, None)
    }
}

struct WatchDebounce {
    window: std::time::Duration,
    pending: Option<(String, tokio::time::Instant)>,
}

impl WatchDebounce {
    fn new(debounce_ms: u64) -> Self {
        Self {
            window: std::time::Duration::from_millis(debounce_ms),
            pending: None,
        }
    }

    fn remaining(&self, now: tokio::time::Instant) -> Option<std::time::Duration> {
        let (_, since) = self.pending.as_ref()?;
        Some(
            self.window
                .saturating_sub(now.saturating_duration_since(*since)),
        )
    }

    fn check(
        &mut self,
        current_sig: &str,
        last_submitted_sig: &str,
        now: tokio::time::Instant,
    ) -> bool {
        if current_sig == last_submitted_sig {
            self.pending = None;
            return false;
        }
        if self.window.is_zero() {
            self.pending = None;
            return true;
        }
        match &self.pending {
            Some((pending_sig, since)) if pending_sig == current_sig => {
                if now.saturating_duration_since(*since) >= self.window {
                    self.pending = None;
                    true
                } else {
                    false
                }
            }
            _ => {
                self.pending = Some((current_sig.to_string(), now));
                false
            }
        }
    }
}

struct WatchBackoff {
    base_ms: u64,
    consecutive_failures: u32,
}

impl WatchBackoff {
    fn new(base_ms: u64) -> Self {
        Self {
            base_ms: base_ms.max(MIN_WATCH_INTERVAL_MS),
            consecutive_failures: 0,
        }
    }

    fn on_success(&mut self) -> std::time::Duration {
        self.consecutive_failures = 0;
        std::time::Duration::from_millis(self.base_ms)
    }

    fn on_failure(&mut self) -> std::time::Duration {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let shift = self.consecutive_failures.saturating_sub(1).min(6);
        let scaled = self.base_ms.saturating_mul(1u64 << shift);
        std::time::Duration::from_millis(scaled.min(MAX_WATCH_BACKOFF_MS))
    }
}

async fn submit_watch_with_reused_client(
    cached_client: &mut Option<
        pb::control_plane_client::ControlPlaneClient<tonic::transport::Channel>,
    >,
    server: &str,
    tls_opts: &CliGrpcTlsOptions,
    token: Option<&str>,
    raw_req: pb::SubmitPatchRequest,
) -> Result<pb::SubmitPatchResponse> {
    if cached_client.is_none() {
        *cached_client = Some(connect_control_plane(server, tls_opts).await?);
    }
    let Some(mut client) = cached_client.clone() else {
        anyhow::bail!("failed to initialize gRPC control plane client");
    };
    let mut req = Request::new(raw_req);
    attach_auth(&mut req, token)?;
    match client.submit_patch(req).await {
        Ok(resp) => Ok(resp.into_inner()),
        Err(status) => {
            if matches!(
                status.code(),
                tonic::Code::Unavailable | tonic::Code::Unknown
            ) {
                *cached_client = None;
            }
            Err(output::format_rpc_error("submit_patch", server, status))
        }
    }
}

/// Runs a single watch polling cycle and updates `last_sig` only when submission succeeds.
#[cfg(test)]
async fn watch_once<F, Fut>(
    repo_root: &Path,
    repo_id: &str,
    step: &[String],
    stage: &str,
    last_sig: &mut String,
    mut submit_fn: F,
) -> Option<Result<pb::SubmitPatchResponse>>
where
    F: FnMut(pb::SubmitPatchRequest) -> Fut,
    Fut: std::future::Future<Output = Result<pb::SubmitPatchResponse>>,
{
    let patch = match collect_workspace_patch(repo_root) {
        Ok(p) => p,
        Err(e) => return Some(Err(e)),
    };
    let sig = compute_watch_signature(&patch.base_commit, &patch.unified_diff, &patch.extra_files);
    if sig == *last_sig {
        return None;
    }
    let req =
        build_submit_patch_request(repo_id.to_string(), patch, step.to_vec(), stage.to_string())
            .into_inner();
    match submit_fn(req).await {
        Ok(resp) => {
            *last_sig = sig;
            Some(Ok(resp))
        }
        Err(e) => Some(Err(e)),
    }
}

fn summarize_changed_paths(patch: &LocalWorkspacePatch) -> String {
    let mut paths = std::collections::BTreeSet::new();
    for line in patch.unified_diff.lines() {
        if let Some(p) = line.strip_prefix("+++ b/") {
            if !p.is_empty() && p != "/dev/null" {
                paths.insert(p.to_string());
            }
        } else if let Some(p) = line.strip_prefix("--- a/")
            && !p.is_empty()
            && p != "/dev/null"
        {
            paths.insert(p.to_string());
        }
    }
    for ef in &patch.extra_files {
        if !ef.path.is_empty() {
            paths.insert(ef.path.clone());
        }
    }
    if paths.is_empty() {
        return "workspace clean".to_string();
    }
    let total = paths.len();
    let preview: Vec<String> = paths.into_iter().take(5).collect();
    if total > preview.len() {
        format!("{} (+{} more)", preview.join(", "), total - preview.len())
    } else {
        preview.join(", ")
    }
}

async fn stream_run_updates(
    mut client: pb::control_plane_client::ControlPlaneClient<tonic::transport::Channel>,
    run_id: String,
    auth_token: Option<String>,
    tx: tokio::sync::mpsc::Sender<tui::LiveUpdate>,
) {
    let mut completed = false;
    let mut req = Request::new(pb::StreamRunEventsRequest {
        run_id: run_id.clone(),
        include_raw_logs: false,
    });
    if attach_auth(&mut req, auth_token.as_deref()).is_ok()
        && let Ok(resp) = client.stream_run_events(req).await
    {
        let mut stream = resp.into_inner();
        while let Ok(Some(ev)) = stream.message().await {
            let is_done = matches!(ev.payload, Some(pb::run_event::Payload::RunCompleted(_)));
            if tx.send(tui::LiveUpdate::Event(ev)).await.is_err() {
                return;
            }
            if is_done {
                completed = true;
                break;
            }
        }
    }

    if !completed
        && tx
            .send(tui::LiveUpdate::StatusNote(Some(
                "stream interrupted — polling status".into(),
            )))
            .await
            .is_err()
    {
        return;
    }

    // Fetch authoritative status snapshot after stream close/error (and once after completion so
    // full distilled diagnostics are guaranteed present). Poll until terminal state or receiver drop.
    let mut consecutive_errors = 0u32;
    let mut poll_delay = std::time::Duration::from_millis(250);
    loop {
        if tx.is_closed() {
            return;
        }
        let mut status_req = Request::new(pb::GetRunStatusRequest {
            run_id: run_id.clone(),
        });
        if attach_auth(&mut status_req, auth_token.as_deref()).is_err() {
            let _ = tx
                .send(tui::LiveUpdate::StreamClosed(Some(
                    "stream auth error".into(),
                )))
                .await;
            return;
        }
        match client.get_run_status(status_req).await {
            Ok(resp) => {
                consecutive_errors = 0;
                poll_delay = std::time::Duration::from_millis(250);
                let s = resp.into_inner();
                let done = tui::is_terminal_state(s.state);
                let snap = pb::SubmitPatchResponse {
                    run_id: s.run_id,
                    virtual_tree_hash: String::new(),
                    state: s.state,
                    policy: s.policy,
                    accepted_at_unix_ms: 0,
                    patch_to_feedback_ms: s.patch_to_feedback_ms,
                    steps: s.steps,
                    distilled_diagnostics_json: s.distilled_diagnostics_json,
                    provenance_cas_hash: s.provenance_cas_hash,
                    provenance_bundle_cas_hash: s.provenance_bundle_cas_hash,
                    eval_verdicts: s.eval_verdicts,
                };
                if tx.send(tui::LiveUpdate::Snapshot(snap)).await.is_err() {
                    return;
                }
                if done || completed {
                    let _ = tx.send(tui::LiveUpdate::StreamClosed(None)).await;
                    return;
                }
            }
            Err(_) if completed => {
                let _ = tx.send(tui::LiveUpdate::StreamClosed(None)).await;
                return;
            }
            Err(_) => {
                consecutive_errors = consecutive_errors.saturating_add(1);
                if consecutive_errors >= 10 {
                    let _ = tx
                        .send(tui::LiveUpdate::StreamClosed(Some(
                            "lost connection while polling run status".into(),
                        )))
                        .await;
                    return;
                }
                poll_delay = poll_delay
                    .saturating_mul(2)
                    .min(std::time::Duration::from_secs(2));
            }
        }
        tokio::time::sleep(poll_delay).await;
    }
}

#[cfg(test)]
fn build_submit_patch_request(
    repo_id: String,
    patch: LocalWorkspacePatch,
    target_steps: Vec<String>,
    stage: String,
) -> Request<pb::SubmitPatchRequest> {
    build_submit_patch_request_with_wait(repo_id, patch, target_steps, stage, true)
}

#[cfg(test)]
fn build_submit_patch_request_with_wait(
    repo_id: String,
    patch: LocalWorkspacePatch,
    target_steps: Vec<String>,
    stage: String,
    wait_for_completion: bool,
) -> Request<pb::SubmitPatchRequest> {
    build_submit_patch_request_with_options(
        repo_id,
        patch,
        target_steps,
        stage,
        wait_for_completion,
        false,
    )
}

fn build_submit_patch_request_with_options(
    repo_id: String,
    patch: LocalWorkspacePatch,
    target_steps: Vec<String>,
    stage: String,
    wait_for_completion: bool,
    speculative_queue: bool,
) -> Request<pb::SubmitPatchRequest> {
    Request::new(pb::SubmitPatchRequest {
        repo_id,
        base_commit: patch.base_commit,
        unified_diff: patch.unified_diff,
        extra_files: patch.extra_files,
        actor: Some(pb::Actor {
            kind: pb::actor::Kind::Human as i32,
            identity: std::env::var("USER").unwrap_or_else(|_| "human".into()),
            model_name: String::new(),
            model_version: String::new(),
            session_id: String::new(),
            origin_ref: String::new(),
        }),
        target_steps,
        stage,
        speculative_queue,
        wait_for_completion,
    })
}

fn compute_watch_signature(
    base_commit: &str,
    unified_diff: &str,
    extra_files: &[pb::FileDelta],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"base\0");
    hasher.update((base_commit.len() as u64).to_le_bytes());
    hasher.update(base_commit.as_bytes());
    hasher.update(b"diff\0");
    hasher.update((unified_diff.len() as u64).to_le_bytes());
    hasher.update(unified_diff.as_bytes());
    for f in extra_files {
        hasher.update(b"file\0");
        hasher.update((f.path.len() as u64).to_le_bytes());
        hasher.update(f.path.as_bytes());
        hasher.update(f.op.to_le_bytes());
        hasher.update(f.mode.to_le_bytes());
        hasher.update((f.content.len() as u64).to_le_bytes());
        hasher.update(&f.content);
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn is_nested_build_target_dir(dir_path: &Path) -> bool {
    if let Some(parent) = dir_path.parent()
        && (parent.join("Cargo.toml").is_file() || parent.join("pom.xml").is_file())
    {
        return true;
    }
    dir_path.join("CACHEDIR.TAG").is_file()
}

fn is_safe_untracked_rel_path_in(repo_root: &Path, rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') {
        return false;
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return false;
    }
    let mut cur = repo_root.to_path_buf();
    let mut depth = 0usize;
    let mut comps = path.components().peekable();
    while let Some(comp) = comps.next() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                let is_dir_component = comps.peek().is_some();
                depth += 1;
                cur.push(seg);
                if s == ".git"
                    || s == "node_modules"
                    || s == ".sumex-data"
                    || s.starts_with(".sumex-data-")
                {
                    return false;
                }
                if s == "target" {
                    if depth == 1 {
                        return false;
                    }
                    if is_dir_component && is_nested_build_target_dir(&cur) {
                        return false;
                    }
                }
            }
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
fn is_safe_untracked_rel_path(rel: &str) -> bool {
    is_safe_untracked_rel_path_in(Path::new("."), rel)
}

fn collect_untracked_files(
    repo_root: &Path,
) -> Result<(Vec<pb::FileDelta>, output::UntrackedTruncation)> {
    collect_files_with_ls_args(
        repo_root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )
}

fn collect_files_with_ls_args(
    repo_root: &Path,
    ls_args: &[&str],
) -> Result<(Vec<pb::FileDelta>, output::UntrackedTruncation)> {
    let out = Command::new("git")
        .args(ls_args)
        .current_dir(repo_root)
        .output()
        .with_context(|| format!("failed running git ls-files in {}", repo_root.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        anyhow::bail!("git ls-files failed: {stderr}");
    }
    let canon_root = std::fs::canonicalize(repo_root)
        .with_context(|| format!("failed canonicalizing {}", repo_root.display()))?;

    let mut rel_paths: Vec<String> = out
        .stdout
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .filter_map(|slice| std::str::from_utf8(slice).ok().map(String::from))
        .filter(|rel| is_safe_untracked_rel_path_in(repo_root, rel))
        .collect();
    rel_paths.sort();
    rel_paths.dedup();

    let mut deltas = Vec::new();
    let mut trunc = output::UntrackedTruncation::default();
    let mut total_bytes = 0usize;

    let total_candidates = rel_paths.len();
    for (idx, rel) in rel_paths.into_iter().enumerate() {
        if deltas.len() >= MAX_UNTRACKED_FILES {
            trunc.skipped_file_limit = total_candidates.saturating_sub(idx);
            eprintln!(
                "sumex: untracked file limit ({MAX_UNTRACKED_FILES}) reached; skipping {} remaining file(s)",
                trunc.skipped_file_limit
            );
            break;
        }
        let full = repo_root.join(&rel);
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(canon_file) = std::fs::canonicalize(&full) else {
            continue;
        };
        if !canon_file.starts_with(&canon_root) {
            continue;
        }
        if meta.len() > MAX_UNTRACKED_FILE_BYTES {
            eprintln!(
                "sumex: skipping oversized untracked file {rel} ({} bytes > {MAX_UNTRACKED_FILE_BYTES} limit)",
                meta.len()
            );
            trunc.skipped_oversized.push(rel);
            continue;
        }
        let Ok(content) = std::fs::read(&canon_file) else {
            continue;
        };
        if (content.len() as u64) > MAX_UNTRACKED_FILE_BYTES {
            eprintln!(
                "sumex: skipping oversized untracked file {rel} ({} bytes > {MAX_UNTRACKED_FILE_BYTES} limit)",
                content.len()
            );
            trunc.skipped_oversized.push(rel);
            continue;
        }
        if total_bytes.saturating_add(content.len()) > MAX_UNTRACKED_TOTAL_BYTES {
            eprintln!(
                "sumex: skipping untracked file {rel} (total payload would exceed {MAX_UNTRACKED_TOTAL_BYTES} bytes)"
            );
            trunc.skipped_total_budget.push(rel);
            continue;
        }
        total_bytes += content.len();

        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 != 0 {
                0o100755
            } else {
                0o100644
            }
        };
        #[cfg(not(unix))]
        let mode = 0o100644;

        deltas.push(pb::FileDelta {
            path: rel,
            op: pb::file_delta::Op::Upsert as i32,
            content,
            mode,
        });
    }

    Ok((deltas, trunc))
}

fn git_output_in(dir: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git").args(args).current_dir(dir).output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if stderr.is_empty() {
            anyhow::bail!("git {:?} failed with status {}", args, out.status);
        }
        anyhow::bail!("git {:?} failed: {}", args, stderr);
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim_end().to_string())
}

fn git_raw_bytes_in(dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git").args(args).current_dir(dir).output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if stderr.is_empty() {
            anyhow::bail!("git {:?} failed with status {}", args, out.status);
        }
        anyhow::bail!("git {:?} failed: {}", args, stderr);
    }
    Ok(out.stdout)
}

#[cfg(test)]
fn git_raw_output_in(dir: &Path, args: &[&str]) -> Result<String> {
    let stdout = git_raw_bytes_in(dir, args)?;
    String::from_utf8(stdout).map_err(|e| {
        anyhow::anyhow!(
            "git {:?} produced non-UTF-8 bytes at offset {}: commit binary/non-UTF-8 changes or mark path binary in .gitattributes",
            args,
            e.utf8_error().valid_up_to()
        )
    })
}

#[cfg(test)]
fn git_output(args: &[&str]) -> Result<String> {
    git_output_in(Path::new("."), args)
}

#[cfg(test)]
fn git_raw_output(args: &[&str]) -> Result<String> {
    git_raw_output_in(Path::new("."), args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_helpers_attach_auth_print_summary_and_run_git() {
        let mut req = Request::new(pb::GetRunStatusRequest {
            run_id: "r1".into(),
        });
        attach_auth(&mut req, Some("my-tok")).unwrap();
        assert_eq!(
            req.metadata()
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap(),
            "Bearer my-tok"
        );
        attach_auth(&mut req, None).unwrap();

        let resp = pb::SubmitPatchResponse {
            run_id: "r1".into(),
            virtual_tree_hash: "sha256:0".into(),
            state: pb::RunState::Passed as i32,
            policy: Some(pb::PolicySummary {
                risk_level: "LOW".into(),
                decision: "AUTO_MERGE".into(),
                violations: vec![],
                blast_radius_score: 0.0,
                blast_radius_contributors: vec![],
            }),
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 15,
            steps: vec![pb::StepSummary {
                step_id: "check".into(),
                state: pb::RunState::Passed as i32,
                cache_hit: pb::CacheHitKind::CacheHitNone as i32,
                duration_ms: 10,
                exit_code: 0,
                flaky_detected: false,
                raw_log_cas_hash: "sha256:1".into(),
                runner_backend: "local_isolated".into(),
                vm_boot_ms: 0,
                worker_id: String::new(),
                l1_cache_hits: 0,
                blobs_fetched: 0,
                advisory: false,
                queue_wait_ms: 0,
            }],
            distilled_diagnostics_json: vec!["{}".into()],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };
        output::print_run_summary(&resp);

        let ver = git_output(&["--version"]).unwrap();
        assert!(ver.contains("git"));
        assert!(git_output(&["unknown-subcommand-xyz"]).is_err());

        let raw_ver = git_raw_output(&["--version"]).unwrap();
        assert!(raw_ver.contains("git") && raw_ver.ends_with('\n'));
        assert!(git_raw_output(&["unknown-subcommand-xyz"]).is_err());

        let formatted = output::format_run_summary(&resp);
        assert!(formatted.contains("Sumex Run r1 => PASSED"));
        assert!(formatted.contains("blast_radius=0.00"));
        assert!(formatted.contains("cache=NONE"));
        assert!(formatted.contains("AUTO_MERGE"));
        assert!(formatted.contains("Distilled Diagnostics"));

        let st = output::format_status_summary(&pb::GetRunStatusResponse {
            run_id: "r1".into(),
            state: pb::RunState::Passed as i32,
            patch_to_feedback_ms: 15,
            steps: resp.steps.clone(),
            policy: resp.policy.clone(),
            distilled_diagnostics_json: vec![r#"{"error":"E0308"}"#.into()],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        });
        assert!(st.contains("Run: r1 | State: PASSED | patch_to_feedback: 15 ms"));
        assert!(st.contains("blast_radius=0.00"));
        assert!(st.contains("cache=NONE"));
        assert!(st.contains("check"));
        assert!(st.contains("AUTO_MERGE"));
        assert!(st.contains("LOW"));
        assert!(st.contains("Distilled Diagnostics"));
        assert!(st.contains("E0308"));
    }

    #[test]
    fn collect_workspace_patch_handles_git_config_binary_unborn_head_and_non_utf8() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(root)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        // 1. Unborn HEAD with staged file + staged+modified file + untracked file
        git(&["init", "-q"]);
        git(&["config", "user.email", "cli@sumex.dev"]);
        git(&["config", "user.name", "Sumex CLI"]);
        std::fs::write(root.join("staged.rs"), "pub fn s() -> u32 { 1 }\n").unwrap();
        git(&["add", "staged.rs"]);
        std::fs::write(root.join("staged_dirty.rs"), "pub fn d() -> u32 { 1 }\n").unwrap();
        git(&["add", "staged_dirty.rs"]);
        std::fs::write(root.join("staged_dirty.rs"), "pub fn d() -> u32 { 2 }\n").unwrap();
        std::fs::write(root.join("untracked.rs"), "pub fn u() {}\n").unwrap();

        let unborn = collect_workspace_patch(root).unwrap();
        assert!(unborn.base_commit.is_empty());
        assert!(
            unborn.unified_diff.is_empty(),
            "expected empty unified_diff on unborn HEAD, got: {}",
            unborn.unified_diff
        );
        let unborn_staged = unborn
            .extra_files
            .iter()
            .find(|f| f.path == "staged.rs")
            .expect("expected staged.rs in extra_files");
        assert_eq!(unborn_staged.op, pb::file_delta::Op::Upsert as i32);
        assert_eq!(unborn_staged.content, b"pub fn s() -> u32 { 1 }\n");
        let unborn_dirty = unborn
            .extra_files
            .iter()
            .find(|f| f.path == "staged_dirty.rs")
            .expect("expected staged_dirty.rs in extra_files");
        assert_eq!(unborn_dirty.op, pb::file_delta::Op::Upsert as i32);
        assert_eq!(unborn_dirty.content, b"pub fn d() -> u32 { 2 }\n");
        assert!(
            unborn
                .extra_files
                .iter()
                .any(|f| f.path == "untracked.rs" && f.op == pb::file_delta::Op::Upsert as i32),
            "expected untracked.rs Upsert in extra_files"
        );

        // Simulate `VirtualWorkspace::materialize` on unborn HEAD:
        // copy working tree -> only run `git apply` when unified_diff is non-empty -> upsert extra_files.
        let mat_dir = tempfile::tempdir().unwrap();
        for name in ["staged.rs", "staged_dirty.rs", "untracked.rs"] {
            std::fs::copy(root.join(name), mat_dir.path().join(name)).unwrap();
        }
        assert!(unborn.unified_diff.trim().is_empty());
        for f in &unborn.extra_files {
            std::fs::write(mat_dir.path().join(&f.path), &f.content).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(mat_dir.path().join("staged_dirty.rs")).unwrap(),
            "pub fn d() -> u32 { 2 }\n"
        );

        // 2. Repo with commit and hostile git diff config (`diff.external`, `color.diff`, `mnemonicPrefix`) + binary
        git(&["add", "staged.rs", "staged_dirty.rs", "untracked.rs"]);
        git(&["commit", "-q", "-m", "initial"]);
        git(&["config", "diff.external", "false"]);
        git(&["config", "color.diff", "always"]);
        git(&["config", "diff.mnemonicPrefix", "true"]);

        std::fs::write(root.join("staged.rs"), "pub fn s() -> u32 { 42 }\n").unwrap();
        std::fs::write(root.join("icon.bin"), [0u8, 1, 2, 0xff, 0xfe]).unwrap();
        git(&["add", "icon.bin"]);

        let normal = collect_workspace_patch(root).unwrap();
        assert_ne!(normal.base_commit, "HEAD");
        assert!(normal.base_commit.len() >= 40);
        assert!(normal.unified_diff.contains("--- a/staged.rs"));
        assert!(normal.unified_diff.contains("+++ b/staged.rs"));
        assert!(normal.unified_diff.contains("GIT binary patch"));
        assert!(!normal.unified_diff.contains('\x1b'));

        // 3. Non-UTF-8 modified/deleted tracked files are routed through `extra_files` while keeping `unified_diff` valid UTF-8.
        std::fs::write(root.join("latin1.txt"), b"hello\n").unwrap();
        std::fs::write(root.join("del_latin1.txt"), b"bye\xff\n").unwrap();
        git(&["add", "latin1.txt", "del_latin1.txt"]);
        git(&["commit", "-q", "-m", "add text"]);
        std::fs::write(root.join("icon.bin"), [0u8, 9, 8, 0xff, 0xfe]).unwrap();
        std::fs::write(root.join("latin1.txt"), b"bad\xff\xfe\n").unwrap();
        std::fs::remove_file(root.join("del_latin1.txt")).unwrap();
        let non_utf8_patch = collect_workspace_patch(root).unwrap();
        assert!(non_utf8_patch.unified_diff.contains("--- a/staged.rs"));
        assert!(non_utf8_patch.unified_diff.contains("GIT binary patch"));
        assert!(!non_utf8_patch.unified_diff.contains("latin1.txt"));
        assert!(!non_utf8_patch.unified_diff.contains("del_latin1.txt"));
        let latin1_delta = non_utf8_patch
            .extra_files
            .iter()
            .find(|f| f.path == "latin1.txt")
            .expect("expected latin1.txt Upsert in extra_files");
        assert_eq!(latin1_delta.op, pb::file_delta::Op::Upsert as i32);
        assert_eq!(latin1_delta.content, b"bad\xff\xfe\n");
        let del_delta = non_utf8_patch
            .extra_files
            .iter()
            .find(|f| f.path == "del_latin1.txt")
            .expect("expected del_latin1.txt Delete in extra_files");
        assert_eq!(del_delta.op, pb::file_delta::Op::Delete as i32);
        assert!(del_delta.content.is_empty());

        // 4. Non-git directory fails loudly instead of returning empty patch
        let non_git = tempfile::tempdir().unwrap();
        assert!(collect_workspace_patch(non_git.path()).is_err());
    }

    #[tokio::test]
    async fn watch_once_retries_transient_failures_and_updates_last_sig_only_on_success() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(root)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "cli@sumex.dev"]);
        git(&["config", "user.name", "Sumex CLI"]);
        std::fs::write(root.join("lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        std::fs::write(root.join("lib.rs"), "pub fn v() -> i32 { 2 }\n").unwrap();

        let mut last_sig = String::new();
        let mut attempts = 0usize;

        // Attempt 1: transient connect error -> Err, last_sig stays empty
        let out1 = watch_once(root, "repo", &[], "pre_pr", &mut last_sig, |_| {
            attempts += 1;
            async { anyhow::bail!("connection refused") }
        })
        .await;
        assert!(out1.unwrap().is_err());
        assert!(last_sig.is_empty());

        // Attempt 2: transient submit_patch RPC error -> Err, last_sig still empty
        let out2 = watch_once(root, "repo", &[], "pre_pr", &mut last_sig, |_| {
            attempts += 1;
            async { anyhow::bail!("service unavailable") }
        })
        .await;
        assert!(out2.unwrap().is_err());
        assert!(last_sig.is_empty());

        // Attempt 3: succeeds -> Ok, last_sig updated
        let out3 = watch_once(root, "repo", &[], "pre_pr", &mut last_sig, |_| {
            attempts += 1;
            async {
                Ok(pb::SubmitPatchResponse {
                    run_id: "r_ok".into(),
                    virtual_tree_hash: "sha256:1".into(),
                    state: pb::RunState::Passed as i32,
                    policy: None,
                    accepted_at_unix_ms: 0,
                    patch_to_feedback_ms: 5,
                    steps: vec![],
                    distilled_diagnostics_json: vec![],
                    provenance_cas_hash: String::new(),
                    provenance_bundle_cas_hash: String::new(),
                    eval_verdicts: vec![],
                })
            }
        })
        .await;
        assert_eq!(out3.unwrap().unwrap().run_id, "r_ok");
        assert!(!last_sig.is_empty());

        // Attempt 4: unchanged workspace -> no submission triggered
        let out4 = watch_once(root, "repo", &[], "pre_pr", &mut last_sig, |_| {
            attempts += 1;
            async { anyhow::bail!("should not be called") }
        })
        .await;
        assert!(out4.is_none());
        assert_eq!(attempts, 3);
    }

    #[test]
    fn cli_parses_all_subcommands_with_stage_and_inits_pipeline_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        assert!(init_pipeline_in_dir(dir.path()).unwrap());
        let created = std::fs::read_to_string(dir.path().join(".sumex/pipeline.ts")).unwrap();
        assert!(created.contains("definePipeline"));
        assert!(!init_pipeline_in_dir(dir.path()).unwrap());

        let c_init = Cli::try_parse_from(["sumex", "init"]).unwrap();
        assert!(matches!(
            c_init.command,
            Commands::Init {
                agents: false,
                force: false,
                ref mcp_url,
            } if mcp_url == agent_pack::DEFAULT_MCP_URL
        ));
        let c_init_agents = Cli::try_parse_from([
            "sumex",
            "init",
            "--agents",
            "--mcp-url",
            "http://127.0.0.1:9090/mcp",
            "--force",
        ])
        .unwrap();
        assert!(matches!(
            c_init_agents.command,
            Commands::Init {
                agents: true,
                force: true,
                ref mcp_url,
            } if mcp_url == "http://127.0.0.1:9090/mcp"
        ));
        assert!(init_pipeline_with_options(dir.path(), true).unwrap());

        let c_run = Cli::try_parse_from([
            "sumex",
            "--server",
            "http://127.0.0.1:50051",
            "--token",
            "tok123",
            "run",
            "--repo-id",
            "fike/sumex",
            "--stage",
            "post_merge",
            "--step",
            "check",
            "--tui",
        ])
        .unwrap();
        match c_run.command {
            Commands::Run {
                repo_id,
                step,
                stage,
                tui,
                json,
                speculative_queue,
                allow_truncated_untracked,
            } => {
                assert_eq!(repo_id.as_deref(), Some("fike/sumex"));
                assert_eq!(step, vec!["check"]);
                assert_eq!(stage, "post_merge");
                assert!(tui);
                assert!(!json);
                assert!(!speculative_queue);
                assert!(!allow_truncated_untracked);
            }
            other => panic!("unexpected command {other:?}"),
        }

        let c_run_allow =
            Cli::try_parse_from(["sumex", "run", "--allow-truncated-untracked"]).unwrap();
        assert!(matches!(
            c_run_allow.command,
            Commands::Run {
                allow_truncated_untracked: true,
                ..
            }
        ));

        let conflict = Cli::try_parse_from(["sumex", "run", "--tui", "--json"]);
        assert!(conflict.is_err());

        let c_watch = Cli::try_parse_from([
            "sumex",
            "watch",
            "--stage",
            "release",
            "--interval-ms",
            "500",
            "--debounce-ms",
            "150",
            "--allow-truncated-untracked",
        ])
        .unwrap();
        match c_watch.command {
            Commands::Watch {
                stage,
                interval_ms,
                debounce_ms,
                allow_truncated_untracked,
                ..
            } => {
                assert_eq!(stage, "release");
                assert_eq!(interval_ms, 500);
                assert_eq!(debounce_ms, 150);
                assert!(allow_truncated_untracked);
            }
            other => panic!("unexpected command {other:?}"),
        }

        let c_import = Cli::try_parse_from([
            "sumex",
            "import-gha",
            "--workflow",
            "a.yml",
            "--out",
            "b.ts",
        ])
        .unwrap();
        assert!(matches!(c_import.command, Commands::ImportGha { .. }));

        let c_status = Cli::try_parse_from(["sumex", "status", "run_abc", "--json"]).unwrap();
        match c_status.command {
            Commands::Status { run_id, json } => {
                assert_eq!(run_id, "run_abc");
                assert!(json);
            }
            other => panic!("unexpected command {other:?}"),
        }

        let c_queue = Cli::try_parse_from(["sumex", "run", "--speculative-queue"]).unwrap();
        match c_queue.command {
            Commands::Run {
                speculative_queue, ..
            } => assert!(speculative_queue),
            other => panic!("unexpected command {other:?}"),
        }
        let queued_req = build_submit_patch_request_with_options(
            "org/repo".into(),
            LocalWorkspacePatch {
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![],
                untracked_truncation: None,
            },
            vec![],
            "pre_pr".into(),
            true,
            true,
        )
        .into_inner();
        assert!(queued_req.speculative_queue);

        let wait_req = build_submit_patch_request_with_wait(
            "org/repo".into(),
            LocalWorkspacePatch {
                base_commit: "abc".into(),
                unified_diff: "diff".into(),
                extra_files: vec![],
                untracked_truncation: None,
            },
            vec!["lint".into()],
            "post_merge".into(),
            false,
        )
        .into_inner();
        assert_eq!(wait_req.repo_id, "org/repo");
        assert_eq!(wait_req.base_commit, "abc");
        assert_eq!(wait_req.unified_diff, "diff");
        assert_eq!(wait_req.target_steps, vec!["lint"]);
        assert_eq!(wait_req.stage, "post_merge");
        assert!(!wait_req.speculative_queue);
        assert!(!wait_req.wait_for_completion);

        let c_logs = Cli::try_parse_from([
            "sumex",
            "logs",
            "run_xyz",
            "--step",
            "test",
            "--tail-bytes",
            "1024",
            "--http-url",
            "http://127.0.0.1:9090",
            "--json",
        ])
        .unwrap();
        assert_eq!(c_logs.http_url.as_deref(), Some("http://127.0.0.1:9090"));
        match c_logs.command {
            Commands::Logs {
                run_id,
                step,
                tail_bytes,
                json,
                raw,
            } => {
                assert_eq!(run_id, "run_xyz");
                assert_eq!(step.as_deref(), Some("test"));
                assert_eq!(tail_bytes, Some(1024));
                assert!(json);
                assert!(!raw);
            }
            other => panic!("unexpected command {other:?}"),
        }

        for argv in [
            vec![
                "sumex",
                "--http-url",
                "http://127.0.0.1:9191",
                "doctor",
                "--json",
            ],
            vec![
                "sumex",
                "--http-url",
                "http://127.0.0.1:9191",
                "logs",
                "run_1",
            ],
            vec![
                "sumex",
                "--http-url",
                "http://127.0.0.1:9191",
                "runs",
                "--limit",
                "5",
            ],
            vec![
                "sumex",
                "--http-url",
                "http://127.0.0.1:9191",
                "finops",
                "--json",
            ],
        ] {
            let parsed = Cli::try_parse_from(argv).unwrap();
            assert_eq!(parsed.http_url.as_deref(), Some("http://127.0.0.1:9191"));
        }

        let c_runs = Cli::try_parse_from([
            "sumex", "runs", "--repo", "acme/app", "--state", "failed", "--limit", "10", "--json",
        ])
        .unwrap();
        match c_runs.command {
            Commands::Runs {
                repo,
                state,
                limit,
                json,
                ..
            } => {
                assert_eq!(repo.as_deref(), Some("acme/app"));
                assert_eq!(state.as_deref(), Some("failed"));
                assert_eq!(limit, 10);
                assert!(json);
            }
            other => panic!("unexpected command {other:?}"),
        }

        let c_finops = Cli::try_parse_from([
            "sumex",
            "finops",
            "--repo",
            "acme/app",
            "--since-ms",
            "5000",
            "--json",
        ])
        .unwrap();
        match c_finops.command {
            Commands::Finops {
                repo,
                since_ms,
                json,
                ..
            } => {
                assert_eq!(repo.as_deref(), Some("acme/app"));
                assert_eq!(since_ms, Some(5000));
                assert!(json);
            }
            other => panic!("unexpected command {other:?}"),
        }

        let c_validate =
            Cli::try_parse_from(["sumex", "validate", "--file", ".sumex/custom.ts", "--json"])
                .unwrap();
        match c_validate.command {
            Commands::Validate { file, json } => {
                assert_eq!(file, PathBuf::from(".sumex/custom.ts"));
                assert!(json);
            }
            other => panic!("unexpected command {other:?}"),
        }

        let c_cancel_txt = Cli::try_parse_from(["sumex", "cancel", "run_123"]).unwrap();
        match c_cancel_txt.command {
            Commands::Cancel { run_id, json } => {
                assert_eq!(run_id, "run_123");
                assert!(!json);
            }
            other => panic!("unexpected command {other:?}"),
        }

        let c_cancel_json = Cli::try_parse_from(["sumex", "cancel", "run_123", "--json"]).unwrap();
        match c_cancel_json.command {
            Commands::Cancel { run_id, json } => {
                assert_eq!(run_id, "run_123");
                assert!(json);
            }
            other => panic!("unexpected command {other:?}"),
        }

        // Every flag/arg across root and all subcommands must define help text.
        use clap::CommandFactory;
        let root_cmd = Cli::command();
        for arg in root_cmd.get_arguments() {
            if matches!(arg.get_id().as_str(), "help" | "version") {
                continue;
            }
            assert!(
                arg.get_help().is_some(),
                "missing help text for root arg '{}'",
                arg.get_id()
            );
        }
        for sub in root_cmd.get_subcommands() {
            for arg in sub.get_arguments() {
                if arg.get_id().as_str() == "help" {
                    continue;
                }
                assert!(
                    arg.get_help().is_some(),
                    "missing help text for '{} {}'",
                    sub.get_name(),
                    arg.get_id()
                );
            }
        }
    }

    #[test]
    fn watch_signature_detects_equal_length_edits_and_untracked_files() {
        let sig_a = compute_watch_signature("abc123", "+let x = 1;\n", &[]);
        let sig_b = compute_watch_signature("abc123", "+let x = 2;\n", &[]);
        assert!(sig_a.starts_with("sha256:"));
        assert_ne!(sig_a, sig_b);

        let file_v1 = vec![pb::FileDelta {
            path: "src/new.rs".into(),
            op: pb::file_delta::Op::Upsert as i32,
            content: b"pub fn n() -> u32 { 1 }\n".to_vec(),
            mode: 0o100644,
        }];
        let file_v2 = vec![pb::FileDelta {
            path: "src/new.rs".into(),
            op: pb::file_delta::Op::Upsert as i32,
            content: b"pub fn n() -> u32 { 2 }\n".to_vec(),
            mode: 0o100644,
        }];
        let sig_u1 = compute_watch_signature("abc123", "", &file_v1);
        let sig_u2 = compute_watch_signature("abc123", "", &file_v2);
        assert_ne!(sig_u1, sig_u2);
        assert_ne!(sig_u1, compute_watch_signature("abc123", "", &[]));
    }

    #[test]
    fn collect_untracked_files_respects_gitignore_containment_and_size_caps() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(root)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "cli@sumex.dev"]);
        git(&["config", "user.name", "Sumex CLI"]);
        std::fs::write(root.join(".gitignore"), "*.log\nignored_dir/\n").unwrap();
        std::fs::write(root.join("tracked.rs"), "pub fn t() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        // Untracked non-ignored files
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/untracked.rs"), "pub fn u() -> u32 { 7 }\n").unwrap();
        std::fs::create_dir_all(root.join(".sumex")).unwrap();
        std::fs::write(root.join(".sumex/pipeline.ts"), "// local\n").unwrap();

        // Ignored files must be excluded
        std::fs::write(root.join("debug.log"), "secret log\n").unwrap();
        std::fs::create_dir_all(root.join("ignored_dir")).unwrap();
        std::fs::write(root.join("ignored_dir/data.txt"), "skip\n").unwrap();

        // Internal build/data dirs even without .gitignore must be excluded
        std::fs::create_dir_all(root.join("target/debug")).unwrap();
        std::fs::write(root.join("target/debug/bin"), "bin").unwrap();

        // Oversized untracked file (> 1 MiB) must be skipped safely
        std::fs::write(root.join("big.bin"), vec![b'x'; 1024 * 1024 + 10]).unwrap();

        // Symlink outside repo must be rejected
        #[cfg(unix)]
        {
            let outside = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(outside.path(), "outside secret").unwrap();
            std::os::unix::fs::symlink(outside.path(), root.join("escape_link.txt")).unwrap();
        }

        // Nested build/data dirs must be excluded while source `src/target/mod.rs` stays included.
        std::fs::create_dir_all(root.join("crates/sub/target/debug")).unwrap();
        std::fs::write(
            root.join("crates/sub/Cargo.toml"),
            "[package]\nname=\"s\"\n",
        )
        .unwrap();
        std::fs::write(root.join("crates/sub/target/debug/out"), "bin").unwrap();
        std::fs::create_dir_all(root.join("nested/.sumex-data")).unwrap();
        std::fs::write(root.join("nested/.sumex-data/state.db"), "db").unwrap();
        std::fs::create_dir_all(root.join("src/target")).unwrap();
        std::fs::write(root.join("src/target/mod.rs"), "pub fn ok() {}\n").unwrap();

        let (collected, trunc) = collect_untracked_files(root).unwrap();
        let paths: Vec<&str> = collected.iter().map(|d| d.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                ".sumex/pipeline.ts",
                "crates/sub/Cargo.toml",
                "src/target/mod.rs",
                "src/untracked.rs"
            ]
        );
        assert_eq!(collected[3].content, b"pub fn u() -> u32 { 7 }\n");
        assert_eq!(collected[3].op, pb::file_delta::Op::Upsert as i32);
        assert!(trunc.is_truncated());
        assert_eq!(trunc.skipped_oversized, vec!["big.bin".to_string()]);

        // Resolving from subdirectory finds repo root and collects repo-relative untracked files
        let sub_root = resolve_git_repo_root(&root.join("src"));
        assert_eq!(
            std::fs::canonicalize(&sub_root).unwrap(),
            std::fs::canonicalize(root).unwrap()
        );
        let patch = collect_workspace_patch(&sub_root).unwrap();
        assert_eq!(patch.extra_files.len(), 4);
        assert!(enforce_untracked_truncation(&patch, false).is_err());
        assert!(enforce_untracked_truncation(&patch, true).is_ok());

        // Total payload cap (2 MiB): three 900 KiB untracked files -> only first 2 collected
        let chunk_dir = tempfile::tempdir().unwrap();
        let croot = chunk_dir.path();
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(croot)
                .status()
                .unwrap()
                .success()
        );
        for name in ["a.txt", "b.txt", "c.txt"] {
            std::fs::write(croot.join(name), vec![b'a'; 900 * 1024]).unwrap();
        }
        let (capped, capped_trunc) = collect_untracked_files(croot).unwrap();
        assert_eq!(capped.len(), 2);
        assert_eq!(capped_trunc.skipped_total_budget, vec!["c.txt".to_string()]);
        let total_size: usize = capped.iter().map(|d| d.content.len()).sum();
        assert!(total_size <= MAX_UNTRACKED_TOTAL_BYTES);

        // JSON formatting omits untracked_truncation when None and emits it when truncated.
        let sample_resp = pb::SubmitPatchResponse {
            run_id: "r_trunc".into(),
            virtual_tree_hash: "sha256:0".into(),
            state: pb::RunState::Passed as i32,
            policy: None,
            accepted_at_unix_ms: 0,
            patch_to_feedback_ms: 1,
            steps: vec![],
            distilled_diagnostics_json: vec![],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };
        assert!(
            !output::format_run_json(&sample_resp)
                .unwrap()
                .contains("untracked_truncation")
        );
        let with_trunc =
            output::format_run_json_with_truncation(&sample_resp, Some(&capped_trunc)).unwrap();
        assert!(with_trunc.contains("untracked_truncation"));
        assert!(with_trunc.contains("c.txt"));
        assert!(
            output::format_run_summary_with_truncation(&sample_resp, Some(&capped_trunc))
                .contains("Warning: untracked payload truncated")
        );

        // Path containment helper rejections
        assert!(!is_safe_untracked_rel_path(""));
        assert!(!is_safe_untracked_rel_path("/etc/passwd"));
        assert!(!is_safe_untracked_rel_path("../secret"));
        assert!(!is_safe_untracked_rel_path("src/../secret"));
        assert!(!is_safe_untracked_rel_path(".git/HEAD"));
        assert!(!is_safe_untracked_rel_path("pkg/node_modules/x.js"));
        assert!(!is_safe_untracked_rel_path(".sumex-data-self/cas.db"));
        assert!(!is_safe_untracked_rel_path(
            "nested/.sumex-data-self/cas.db"
        ));
        assert!(!is_safe_untracked_rel_path("target/debug/x"));
        assert!(is_safe_untracked_rel_path("src/target_utils.rs"));
    }

    #[tokio::test]
    async fn parses_tls_flags_and_completes_mtls_handshake_with_server() {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        };
        use rustls::pki_types::CertificateDer;
        use std::io::Write;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_key);

        let mut srv_params =
            CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_key = KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let mut cli_params = CertificateParams::new(vec!["sumex-cli".into()]).unwrap();
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cli_key = KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

        let ca_path = dir.path().join("ca.crt");
        let cert_path = dir.path().join("cli.crt");
        let key_path = dir.path().join("cli.key");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&cert_path, cli_cert.pem()).unwrap();
        std::fs::write(&key_path, cli_key.serialize_pem()).unwrap();

        // Reject partial cert/key and plaintext http:// when TLS flags are provided.
        let partial = Cli::try_parse_from([
            "sumex",
            "--server",
            "https://127.0.0.1:50051",
            "--grpc-tls-cert",
            cert_path.to_str().unwrap(),
            "status",
            "run_1",
        ])
        .unwrap();
        assert!(build_cli_endpoint(&partial.server, &partial.grpc_tls_options()).is_err());

        let plaintext = Cli::try_parse_from([
            "sumex",
            "--server",
            "http://127.0.0.1:50051",
            "--grpc-ca-cert",
            ca_path.to_str().unwrap(),
            "status",
            "run_1",
        ])
        .unwrap();
        assert!(build_cli_endpoint(&plaintext.server, &plaintext.grpc_tls_options()).is_err());

        // Real mTLS TLS handshake against a rustls server requiring client certificates.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut root_store = rustls::RootCertStore::empty();
        root_store
            .add(CertificateDer::from(ca_cert.der().to_vec()))
            .unwrap();
        let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(root_store),
            provider.clone(),
        )
        .build()
        .unwrap();
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![CertificateDer::from(srv_cert.der().to_vec())],
                rustls::pki_types::PrivatePkcs8KeyDer::from(srv_key.serialize_der()).into(),
            )
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let srv_cfg = Arc::new(srv_cfg);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<bool>();
        let srv_cfg_thread = srv_cfg.clone();
        std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut conn = rustls::ServerConnection::new(srv_cfg_thread.clone()).unwrap();
                let ok = (|| -> std::io::Result<bool> {
                    while conn.is_handshaking() {
                        conn.complete_io(&mut stream)?;
                    }
                    let has_peer_cert = conn.peer_certificates().is_some_and(|c| !c.is_empty());
                    // Send empty HTTP/2 SETTINGS frame so client h2 preface completes cleanly.
                    let mut tls_stream = rustls::Stream::new(&mut conn, &mut stream);
                    let _ = tls_stream.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
                    let _ = tls_stream.flush();
                    Ok(has_peer_cert)
                })()
                .unwrap_or(false);
                let _ = done_tx.send(ok);
            }
        });

        // 1. Client with CA + client cert + key + SAN succeeds mTLS handshake.
        let ok_cli = Cli::try_parse_from([
            "sumex",
            "--server",
            &format!("https://127.0.0.1:{port}"),
            "--grpc-ca-cert",
            ca_path.to_str().unwrap(),
            "--grpc-tls-cert",
            cert_path.to_str().unwrap(),
            "--grpc-tls-key",
            key_path.to_str().unwrap(),
            "--grpc-tls-domain",
            "localhost",
            "status",
            "run_mtls_ok",
        ])
        .unwrap();
        let ch = build_cli_endpoint(&ok_cli.server, &ok_cli.grpc_tls_options())
            .unwrap()
            .connect()
            .await;
        assert!(ch.is_ok(), "mTLS connect should succeed: {:?}", ch.err());
        assert!(done_rx.recv().unwrap());

        // 2. Client WITHOUT client cert fails mTLS handshake/RPC.
        let no_cert_cli = Cli::try_parse_from([
            "sumex",
            "--server",
            &format!("https://127.0.0.1:{port}"),
            "--grpc-ca-cert",
            ca_path.to_str().unwrap(),
            "--grpc-tls-domain",
            "localhost",
            "status",
            "run_mtls_fail",
        ])
        .unwrap();
        let no_cert_ep =
            build_cli_endpoint(&no_cert_cli.server, &no_cert_cli.grpc_tls_options()).unwrap();
        if let Ok(channel) = no_cert_ep.connect().await {
            let mut client = pb::control_plane_client::ControlPlaneClient::new(channel);
            assert!(
                client
                    .get_run_status(pb::GetRunStatusRequest { run_id: "x".into() })
                    .await
                    .is_err()
            );
        }
        assert!(!done_rx.recv().unwrap());
    }

    #[test]
    fn issue_168_cli_exposes_version_and_init_enforces_symlink_containment() {
        let ver_err = Cli::try_parse_from(["sumex", "--version"]).unwrap_err();
        assert_eq!(ver_err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert!(
            ver_err.to_string().contains(env!("CARGO_PKG_VERSION")),
            "expected version in --version output, got: {ver_err}"
        );

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();

            // 1. Escaping `.sumex` directory symlink must be rejected.
            let base_dir_esc = tempfile::tempdir().unwrap();
            let outside_dir = outside.path().join("sumex_escape");
            std::fs::create_dir_all(&outside_dir).unwrap();
            std::os::unix::fs::symlink(&outside_dir, base_dir_esc.path().join(".sumex")).unwrap();
            assert!(init_pipeline_with_options(base_dir_esc.path(), false).is_err());
            assert!(!outside_dir.join("pipeline.ts").exists());

            // 2. Broken `.sumex` directory symlink must be rejected.
            let base_dir_broken = tempfile::tempdir().unwrap();
            let missing_dir = outside.path().join("missing_sumex_dir");
            std::os::unix::fs::symlink(&missing_dir, base_dir_broken.path().join(".sumex"))
                .unwrap();
            assert!(init_pipeline_with_options(base_dir_broken.path(), false).is_err());
            assert!(!missing_dir.exists());

            // 3. Escaping `.sumex/pipeline.ts` symlink must be rejected with force=false and force=true.
            let base_file_esc = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("secret.ts");
            std::fs::write(&outside_file, "KEEP_ME").unwrap();
            std::fs::create_dir_all(base_file_esc.path().join(".sumex")).unwrap();
            std::os::unix::fs::symlink(
                &outside_file,
                base_file_esc.path().join(".sumex/pipeline.ts"),
            )
            .unwrap();
            assert!(init_pipeline_with_options(base_file_esc.path(), false).is_err());
            assert!(init_pipeline_with_options(base_file_esc.path(), true).is_err());
            assert_eq!(std::fs::read_to_string(&outside_file).unwrap(), "KEEP_ME");

            // 4. Broken `.sumex/pipeline.ts` symlink must NOT create outside file even with force=false.
            let base_file_broken = tempfile::tempdir().unwrap();
            let broken_outside = outside.path().join("created_via_broken.ts");
            std::fs::create_dir_all(base_file_broken.path().join(".sumex")).unwrap();
            std::os::unix::fs::symlink(
                &broken_outside,
                base_file_broken.path().join(".sumex/pipeline.ts"),
            )
            .unwrap();
            assert!(init_pipeline_with_options(base_file_broken.path(), false).is_err());
            assert!(!broken_outside.exists());
        }
    }

    #[test]
    fn detects_project_stacks_renders_starters_and_validates_mcp_url() {
        let empty = tempfile::tempdir().unwrap();
        assert!(detect_project_stacks(empty.path()).is_empty());
        let generic = render_starter_pipeline(&[]);
        assert!(generic.contains("\"echo\""));
        assert!(generic.contains("distiller: \"auto\""));
        assert!(generic.contains("timeout_ms: 300000"));
        assert!(!generic.contains("concurrency_limits"));

        let rust_dir = tempfile::tempdir().unwrap();
        std::fs::write(rust_dir.path().join("Cargo.toml"), "[package]\n").unwrap();
        let rust_stacks = detect_project_stacks(rust_dir.path());
        assert_eq!(rust_stacks, vec![ProjectStack::Rust]);
        let rust_ts = render_starter_pipeline(&rust_stacks);
        assert!(rust_ts.contains("concurrency_limits: { mutation: 2, coverage: 1 }"));
        assert!(rust_ts.contains("step(\"check\""));
        assert!(rust_ts.contains("step(\"test\""));
        assert!(rust_ts.contains("depends_on: [\"check\"]"));
        assert!(rust_ts.contains("\"cargo\", \"check\""));
        assert!(rust_ts.contains("CARGO_INCREMENTAL: \"0\""));
        assert!(rust_ts.contains("CARGO_PROFILE_DEV_DEBUG: \"0\""));
        assert!(rust_ts.contains("CARGO_TARGET_DIR"));
        assert!(rust_ts.contains("distiller: \"cargo\""));
        assert!(rust_ts.contains("timeout_ms: 300000"));
        assert!(rust_ts.contains("timeout_ms: 600000"));
        assert!(rust_ts.contains("sumex-mutants-diff"));
        assert!(rust_ts.contains("--min-mutants-per-shard"));
        assert!(rust_ts.contains("llvm-cov"));

        let ts_dir = tempfile::tempdir().unwrap();
        std::fs::write(ts_dir.path().join("package.json"), "{}\n").unwrap();
        std::fs::write(ts_dir.path().join("tsconfig.json"), "{}\n").unwrap();
        let ts_stacks = detect_project_stacks(ts_dir.path());
        assert_eq!(ts_stacks, vec![ProjectStack::TypeScript]);
        let ts_pipe = render_starter_pipeline(&ts_stacks);
        assert!(ts_pipe.contains("\"npx\",\"tsc\",\"--noEmit\""));
        assert!(ts_pipe.contains("distiller: \"tsc\""));

        let js_dir = tempfile::tempdir().unwrap();
        std::fs::write(js_dir.path().join("package.json"), "{}\n").unwrap();
        let js_stacks = detect_project_stacks(js_dir.path());
        assert_eq!(js_stacks, vec![ProjectStack::JavaScript]);
        assert!(render_starter_pipeline(&js_stacks).contains("\"npm\",\"test\""));

        let go_dir = tempfile::tempdir().unwrap();
        std::fs::write(go_dir.path().join("go.mod"), "module ex\n").unwrap();
        let go_stacks = detect_project_stacks(go_dir.path());
        assert_eq!(go_stacks, vec![ProjectStack::Go]);
        assert!(render_starter_pipeline(&go_stacks).contains("distiller: \"go\""));

        let py_dir = tempfile::tempdir().unwrap();
        std::fs::write(py_dir.path().join("pyproject.toml"), "[project]\n").unwrap();
        let py_stacks = detect_project_stacks(py_dir.path());
        assert_eq!(py_stacks, vec![ProjectStack::Python]);
        assert!(render_starter_pipeline(&py_stacks).contains("distiller: \"pytest\""));

        // Polyglot repo generates distinct step IDs per stack.
        let poly = tempfile::tempdir().unwrap();
        std::fs::write(poly.path().join("Cargo.toml"), "[package]\n").unwrap();
        std::fs::write(poly.path().join("go.mod"), "module ex\n").unwrap();
        std::fs::write(poly.path().join("package.json"), "{}\n").unwrap();
        std::fs::write(poly.path().join("tsconfig.json"), "{}\n").unwrap();
        std::fs::write(poly.path().join("requirements.txt"), "pytest\n").unwrap();
        let poly_pipe = render_starter_pipeline(&detect_project_stacks(poly.path()));
        for id in [
            "rust-check",
            "rust-test",
            "ts-check",
            "go-test",
            "python-test",
        ] {
            assert!(poly_pipe.contains(id), "missing {id} in {poly_pipe}");
        }

        assert_eq!(
            validate_mcp_url("  https://ci.example/mcp ").unwrap(),
            "https://ci.example/mcp"
        );
        assert!(validate_mcp_url("").is_err());
        assert!(validate_mcp_url("ftp://ci.example/mcp").is_err());
        assert!(validate_mcp_url("http://ci.example/bad url").is_err());
        assert!(validate_mcp_url("http://:8080/mcp").is_err());
        assert!(validate_mcp_url("http://[::1/mcp").is_err());
        assert!(ensure_git_repo(empty.path()).is_err());
    }

    #[test]
    fn watch_interval_debounce_and_backoff_behave_deterministically() {
        let (clamped, notice) = effective_watch_interval(50);
        assert_eq!(clamped, MIN_WATCH_INTERVAL_MS);
        assert!(notice.unwrap().contains("200ms"));

        let (ok_ms, no_notice) = effective_watch_interval(1000);
        assert_eq!(ok_ms, 1000);
        assert!(no_notice.is_none());

        let base = tokio::time::Instant::now();
        let mut deb = WatchDebounce::new(300);
        assert!(!deb.check("s1", "s1", base));
        assert!(!deb.check("s2", "s1", base));
        assert!(!deb.check("s2", "s1", base + std::time::Duration::from_millis(200)));
        // Change coalesces and resets the quiet window timer.
        assert!(!deb.check("s3", "s1", base + std::time::Duration::from_millis(250)));
        assert!(!deb.check("s3", "s1", base + std::time::Duration::from_millis(500)));
        assert!(deb.check("s3", "s1", base + std::time::Duration::from_millis(560)));
        // Revert clears pending debounce state.
        assert!(!deb.check("s4", "s3", base + std::time::Duration::from_millis(600)));
        assert!(!deb.check("s3", "s3", base + std::time::Duration::from_millis(650)));

        let mut immediate = WatchDebounce::new(0);
        assert!(immediate.check("s2", "s1", base));

        let mut bo = WatchBackoff::new(1000);
        assert_eq!(bo.on_failure(), std::time::Duration::from_millis(1000));
        assert_eq!(bo.on_failure(), std::time::Duration::from_millis(2000));
        assert_eq!(bo.on_failure(), std::time::Duration::from_millis(4000));
        for _ in 0..8 {
            let d = bo.on_failure();
            assert!(d <= std::time::Duration::from_millis(MAX_WATCH_BACKOFF_MS));
        }
        assert_eq!(
            bo.on_failure(),
            std::time::Duration::from_millis(MAX_WATCH_BACKOFF_MS)
        );
        assert_eq!(bo.on_success(), std::time::Duration::from_millis(1000));
    }

    #[tokio::test(start_paused = true)]
    async fn wave_d1_watch_remaining_java_stacks_lockfiles_and_stream_run_updates() {
        // 1. Canonical gRPC message size ceiling and WatchDebounce::remaining
        assert_eq!(MAX_GRPC_MESSAGE_BYTES, 67_108_864);
        let mut deb = WatchDebounce::new(500);
        let base = tokio::time::Instant::now();
        assert_eq!(deb.remaining(base), None);
        assert!(!deb.check("s2", "s1", base));
        assert_eq!(
            deb.remaining(base + std::time::Duration::from_millis(200)),
            Some(std::time::Duration::from_millis(300))
        );
        assert_eq!(
            deb.remaining(base + std::time::Duration::from_millis(900)),
            Some(std::time::Duration::ZERO)
        );

        // 2. JavaMaven, JavaGradle (both .gradle and .gradle.kts), lockfiles, and **/*.pyi
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pom.xml"), "<project/>").unwrap();
        let stacks_mvn = detect_project_stacks(dir.path());
        assert_eq!(stacks_mvn, vec![ProjectStack::JavaMaven]);
        assert_eq!(ProjectStack::JavaMaven.label(), "java-maven");
        let ts_mvn = render_starter_pipeline(&stacks_mvn);
        assert!(ts_mvn.contains("step(\"test\""), "{ts_mvn}");
        assert!(ts_mvn.contains("distiller: \"junit\""), "{ts_mvn}");
        assert!(ts_mvn.contains("\"pom.xml\",\"**/pom.xml\""), "{ts_mvn}");

        let dir_g = tempfile::tempdir().unwrap();
        std::fs::write(dir_g.path().join("build.gradle.kts"), "").unwrap();
        let stacks_g = detect_project_stacks(dir_g.path());
        assert_eq!(stacks_g, vec![ProjectStack::JavaGradle]);
        assert_eq!(ProjectStack::JavaGradle.label(), "java-gradle");
        let ts_g = render_starter_pipeline(&stacks_g);
        assert!(ts_g.contains("build.gradle.kts"), "{ts_g}");
        assert!(ts_g.contains("settings.gradle.kts"), "{ts_g}");

        let multi = render_starter_pipeline(&[
            ProjectStack::TypeScript,
            ProjectStack::JavaScript,
            ProjectStack::Python,
            ProjectStack::JavaMaven,
            ProjectStack::JavaGradle,
        ]);
        for needle in [
            "package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "bun.lock",
            "poetry.lock",
            "uv.lock",
            "**/*.pyi",
            "step(\"maven-test\"",
            "step(\"gradle-test\"",
        ] {
            assert!(multi.contains(needle), "missing {needle} in:\n{multi}");
        }

        // 3. stream_run_updates caps consecutive status poll errors at 10 without hanging.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let channel = Endpoint::from_shared(format!("http://127.0.0.1:{port}"))
            .unwrap()
            .connect_lazy();
        let client = pb::control_plane_client::ControlPlaneClient::new(channel);
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let poll_start = tokio::time::Instant::now();
        stream_run_updates(client, "r-d1".into(), None, tx).await;
        let poll_elapsed = poll_start.elapsed();
        assert!(
            poll_elapsed >= std::time::Duration::from_millis(15_000),
            "expected 10 errors with backoff sleeps, got {poll_elapsed:?}"
        );
        match rx.recv().await.unwrap() {
            tui::LiveUpdate::StatusNote(Some(msg)) => {
                assert!(msg.contains("polling"), "{msg}");
            }
            other => panic!("expected StatusNote(polling), got {other:?}"),
        }
        match rx.recv().await.unwrap() {
            tui::LiveUpdate::StreamClosed(Some(msg)) => {
                assert!(msg.contains("lost connection"), "{msg}");
            }
            other => panic!("expected StreamClosed(Some), got {other:?}"),
        }

        // Global flags before/after subcommands, runs limit bounds, watch flags, and changed paths.
        let after = Cli::try_parse_from([
            "sumex",
            "run",
            "--server",
            "https://ci.example:50051",
            "--token",
            "tok",
            "--json",
        ])
        .unwrap();
        assert_eq!(after.server, "https://ci.example:50051");
        assert_eq!(after.token.as_deref(), Some("tok"));
        assert!(Cli::try_parse_from(["sumex", "runs", "--limit", "0"]).is_err());
        assert!(Cli::try_parse_from(["sumex", "runs", "--limit", "201"]).is_err());
        let w = Cli::try_parse_from(["sumex", "watch", "--json", "--speculative-queue"]).unwrap();
        assert!(matches!(
            w.command,
            Commands::Watch {
                json: true,
                speculative_queue: true,
                tui: false,
                ..
            }
        ));
        let patch = LocalWorkspacePatch {
            base_commit: "abc".into(),
            unified_diff: "--- a/old.rs\n+++ b/a.rs\n+++ b/b.rs\n".into(),
            extra_files: vec![
                pb::FileDelta {
                    path: "c.rs".into(),
                    op: pb::file_delta::Op::Upsert as i32,
                    content: vec![],
                    mode: 0o644,
                },
                pb::FileDelta {
                    path: "d.rs".into(),
                    op: pb::file_delta::Op::Upsert as i32,
                    content: vec![],
                    mode: 0o644,
                },
                pb::FileDelta {
                    path: "e.rs".into(),
                    op: pb::file_delta::Op::Upsert as i32,
                    content: vec![],
                    mode: 0o644,
                },
            ],
            untracked_truncation: None,
        };
        let summary = summarize_changed_paths(&patch);
        assert!(summary.contains("(+1 more)"), "{summary}");
    }

    #[test]
    fn wave_d1_main_entrypoint_rejects_invalid_cli_args() {
        if std::env::var_os("SUMEX_CLI_TEST_INVOKE_MAIN").is_some() {
            let _ = super::main();
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .env("SUMEX_CLI_TEST_INVOKE_MAIN", "1")
            .args([
                "--exact",
                "tests::wave_d1_main_entrypoint_rejects_invalid_cli_args",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "main() must parse CLI args and reject test-harness flags"
        );
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("--exact"), "unexpected stderr: {stderr}");
    }

    #[test]
    fn issue_305_run_validate_subcommand_reports_valid_and_invalid_outputs() {
        let dir = tempfile::tempdir().unwrap();
        let sumex_dir = dir.path().join(".sumex");
        std::fs::create_dir_all(&sumex_dir).unwrap();
        let valid_pipeline = sumex_dir.join("pipeline.ts");
        std::fs::write(
            &valid_pipeline,
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "validate-subcmd-ok",
  steps: [
    step("check", {
      command: ["echo", "ok"],
      inputs: ["src/**/*.rs"],
      timeout_ms: 300000
    })
  ]
});
"#,
        )
        .unwrap();

        let (ok_text, ok_exit) =
            run_validate_subcommand(&valid_pipeline, dir.path(), false).unwrap();
        assert_eq!(ok_exit, None);
        assert!(!ok_text.trim().is_empty(), "{ok_text}");

        let (ok_json, ok_json_exit) =
            run_validate_subcommand(&valid_pipeline, dir.path(), true).unwrap();
        assert_eq!(ok_json_exit, None);
        let parsed_ok: serde_json::Value = serde_json::from_str(&ok_json).unwrap();
        assert_eq!(parsed_ok.get("ok").and_then(|v| v.as_bool()), Some(true));

        let missing = dir.path().join(".sumex/missing.ts");
        let (bad_text, bad_exit) = run_validate_subcommand(&missing, dir.path(), false).unwrap();
        assert_eq!(bad_exit, Some(1));
        assert!(
            bad_text.contains("ERROR") || bad_text.to_ascii_lowercase().contains("fail"),
            "{bad_text}"
        );

        let (bad_json, bad_json_exit) =
            run_validate_subcommand(&missing, dir.path(), true).unwrap();
        assert_eq!(bad_json_exit, Some(1));
        let parsed_bad: serde_json::Value = serde_json::from_str(&bad_json).unwrap();
        assert_eq!(parsed_bad.get("ok").and_then(|v| v.as_bool()), Some(false));
    }
}
