mod import_gha;
mod tui;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::Command;
use tonic::Request;
use tonic::metadata::MetadataValue;

pub mod pb {
    tonic::include_proto!("sumex.v1");
}

#[derive(Parser, Debug)]
#[command(name = "sumex", about = "Sumex Agent-Native CI/CD CLI & TUI")]
struct Cli {
    #[arg(long, env = "SUMEX_SERVER", default_value = "http://127.0.0.1:50051")]
    server: String,

    #[arg(long, env = "SUMEX_AUTH_TOKEN")]
    token: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize a starter .sumex/pipeline.ts in the current repository
    Init,
    /// Send uncommitted local git diff to remote sumex-server for speculative execution
    Run {
        #[arg(long)]
        repo_id: Option<String>,
        #[arg(long)]
        step: Vec<String>,
        #[arg(long)]
        tui: bool,
    },
    /// Import a GitHub Actions workflow (.github/workflows/*.yml) into .sumex/pipeline.ts
    ImportGha {
        #[arg(long, default_value = ".github/workflows/ci.yml")]
        workflow: PathBuf,
        #[arg(long, default_value = ".sumex/pipeline.ts")]
        out: PathBuf,
    },
    /// Watch uncommitted local git diff and trigger speculative remote runs automatically
    Watch {
        #[arg(long)]
        repo_id: Option<String>,
        #[arg(long)]
        step: Vec<String>,
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
    },
    /// Inspect status and distilled diagnostics for a run
    Status { run_id: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init => {
            let dir = PathBuf::from(".sumex");
            std::fs::create_dir_all(&dir)?;
            let path = dir.join("pipeline.ts");
            if path.exists() {
                println!(".sumex/pipeline.ts already exists");
                return Ok(());
            }
            std::fs::write(
                &path,
                r#"import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "default-ci",
  steps: [
    step("check", {
      command: ["cargo", "check", "--workspace", "--message-format=json"],
      inputs: ["Cargo.toml", "Cargo.lock", "**/*.rs"],
      distiller: "cargo",
    }),
  ],
});
"#,
            )?;
            println!("Created {}", path.display());
        }
        Commands::Run { repo_id, step, tui } => {
            let cwd = std::env::current_dir()?;
            let repo = repo_id.unwrap_or_else(|| cwd.to_string_lossy().to_string());
            let base_commit = git_output(&["rev-parse", "HEAD"]).unwrap_or_else(|_| "HEAD".into());
            let unified_diff = git_output(&["diff", "HEAD"]).unwrap_or_default();

            let mut client =
                pb::control_plane_client::ControlPlaneClient::connect(cli.server.clone())
                    .await
                    .with_context(|| format!("failed to connect to {}", cli.server))?;

            let mut req = Request::new(pb::SubmitPatchRequest {
                repo_id: repo,
                base_commit,
                unified_diff,
                extra_files: vec![],
                actor: Some(pb::Actor {
                    kind: pb::actor::Kind::Human as i32,
                    identity: std::env::var("USER").unwrap_or_else(|_| "human".into()),
                    model_name: String::new(),
                    model_version: String::new(),
                    session_id: String::new(),
                    origin_ref: String::new(),
                }),
                target_steps: step,
                stage: "pre_pr".into(),
                speculative_queue: false,
                wait_for_completion: true,
            });
            attach_auth(&mut req, cli.token.as_deref())?;

            let resp = client.submit_patch(req).await?.into_inner();
            if tui {
                tui::render_run_tui(&resp)?;
            } else {
                print_run_summary(&resp);
            }
            if resp.state != pb::RunState::Passed as i32 {
                std::process::exit(1);
            }
        }
        Commands::ImportGha { workflow, out } => {
            let count = import_gha::import_github_actions(&workflow, &out)?;
            println!(
                "Imported {} steps from {} -> {}",
                count,
                workflow.display(),
                out.display()
            );
        }
        Commands::Watch {
            repo_id,
            step,
            interval_ms,
        } => {
            let cwd = std::env::current_dir()?;
            let repo = repo_id.unwrap_or_else(|| cwd.to_string_lossy().to_string());
            println!("Watching {} (polling every {}ms)...", repo, interval_ms);
            let mut last_sig = String::new();
            loop {
                let base_commit =
                    git_output(&["rev-parse", "HEAD"]).unwrap_or_else(|_| "HEAD".into());
                let unified_diff = git_output(&["diff", "HEAD"]).unwrap_or_default();
                let sig = format!("{base_commit}:{}", unified_diff.len());
                if sig != last_sig {
                    last_sig = sig;
                    let mut client =
                        pb::control_plane_client::ControlPlaneClient::connect(cli.server.clone())
                            .await?;
                    let mut req = Request::new(pb::SubmitPatchRequest {
                        repo_id: repo.clone(),
                        base_commit,
                        unified_diff,
                        extra_files: vec![],
                        actor: Some(pb::Actor {
                            kind: pb::actor::Kind::Human as i32,
                            identity: std::env::var("USER").unwrap_or_else(|_| "human".into()),
                            model_name: String::new(),
                            model_version: String::new(),
                            session_id: String::new(),
                            origin_ref: String::new(),
                        }),
                        target_steps: step.clone(),
                        stage: "pre_pr".into(),
                        speculative_queue: false,
                        wait_for_completion: true,
                    });
                    attach_auth(&mut req, cli.token.as_deref())?;
                    match client.submit_patch(req).await {
                        Ok(resp) => print_run_summary(&resp.into_inner()),
                        Err(e) => eprintln!("sumex watch error: {e}"),
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(interval_ms.max(200))).await;
            }
        }
        Commands::Status { run_id } => {
            let mut client =
                pb::control_plane_client::ControlPlaneClient::connect(cli.server.clone()).await?;
            let mut req = Request::new(pb::GetRunStatusRequest { run_id });
            attach_auth(&mut req, cli.token.as_deref())?;
            let resp = client.get_run_status(req).await?.into_inner();
            println!(
                "Run: {} | State: {:?} | patch_to_feedback: {} ms",
                resp.run_id,
                pb::RunState::try_from(resp.state).unwrap_or(pb::RunState::Unspecified),
                resp.patch_to_feedback_ms
            );
            for s in &resp.steps {
                println!(
                    "  - {:<16} {:?} ({:?}, {} ms, exit={})",
                    s.step_id,
                    pb::RunState::try_from(s.state).unwrap_or(pb::RunState::Unspecified),
                    pb::CacheHitKind::try_from(s.cache_hit)
                        .unwrap_or(pb::CacheHitKind::CacheHitNone),
                    s.duration_ms,
                    s.exit_code
                );
            }
        }
    }

    Ok(())
}

fn attach_auth<T>(req: &mut Request<T>, token: Option<&str>) -> Result<()> {
    if let Some(t) = token {
        let val: MetadataValue<_> = format!("Bearer {t}").parse()?;
        req.metadata_mut().insert("authorization", val);
    }
    Ok(())
}

fn git_output(args: &[&str]) -> Result<String> {
    let out = Command::new("git").args(args).output()?;
    if !out.status.success() {
        anyhow::bail!("git {:?} failed", args);
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim_end().to_string())
}

fn print_run_summary(resp: &pb::SubmitPatchResponse) {
    let state = pb::RunState::try_from(resp.state).unwrap_or(pb::RunState::Unspecified);
    println!(
        "Sumex Run {} => {:?} ({} ms) | tree={}",
        resp.run_id, state, resp.patch_to_feedback_ms, resp.virtual_tree_hash
    );
    if let Some(pol) = &resp.policy {
        println!(
            "Policy: risk={} decision={} violations={:?}",
            pol.risk_level, pol.decision, pol.violations
        );
    }
    for s in &resp.steps {
        println!(
            "  - {:<16} {:?} | cache={:?} | {} ms | exit={}",
            s.step_id,
            pb::RunState::try_from(s.state).unwrap_or(pb::RunState::Unspecified),
            pb::CacheHitKind::try_from(s.cache_hit).unwrap_or(pb::CacheHitKind::CacheHitNone),
            s.duration_ms,
            s.exit_code
        );
    }
    for dj in &resp.distilled_diagnostics_json {
        println!("\nDistilled Diagnostics:\n{dj}");
    }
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
            }],
            distilled_diagnostics_json: vec!["{}".into()],
        };
        print_run_summary(&resp);

        let ver = git_output(&["--version"]).unwrap();
        assert!(ver.contains("git"));
        assert!(git_output(&["unknown-subcommand-xyz"]).is_err());
    }
}
