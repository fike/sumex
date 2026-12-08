pub mod firecracker;
pub mod overlay;

pub use firecracker::{FirecrackerConfig, FirecrackerRunner};
pub use overlay::OverlayMount;

use async_trait::async_trait;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use sumex_core::StepSpec;
use thiserror::Error;
use tokio::process::Command;

#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("empty command for step {0}")]
    EmptyCommand(String),
    #[error("failed to spawn process: {0}")]
    SpawnFailed(#[from] std::io::Error),
    #[error("step '{step}' timed out after {timeout_ms}ms")]
    TimedOut { step: String, timeout_ms: u64 },
    #[error("firecracker backend error: {0}")]
    Firecracker(String),
}

#[derive(Debug, Clone)]
pub struct StepExecutionOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration_ms: u64,
    pub vm_boot_ms: u64,
    pub runner_backend: String,
}

#[async_trait]
pub trait SandboxRunner: Send + Sync {
    fn backend_name(&self) -> &'static str;

    async fn execute_step(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
    ) -> Result<StepExecutionOutput, RunnerError>;
}

/// Phase 1 isolated local runner: executes step commands inside the materialized ephemeral
/// workspace with sanitized environment variables and strict timeouts.
#[derive(Debug, Default, Clone)]
pub struct LocalIsolatedRunner;

#[async_trait]
impl SandboxRunner for LocalIsolatedRunner {
    fn backend_name(&self) -> &'static str {
        "local_isolated"
    }

    async fn execute_step(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
    ) -> Result<StepExecutionOutput, RunnerError> {
        let (program, args) = step
            .command
            .split_first()
            .ok_or_else(|| RunnerError::EmptyCommand(step.id.clone()))?;

        let workdir = workspace_root.join(&step.workdir);
        let t0 = Instant::now();

        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(&workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();

        for key in [
            "PATH",
            "HOME",
            "USER",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "TMPDIR",
        ] {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
        for key in &step.env_allowlist {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }

        let timeout = Duration::from_millis(step.resources.timeout_ms);
        let output = tokio::time::timeout(timeout, cmd.output())
            .await
            .map_err(|_| RunnerError::TimedOut {
                step: step.id.clone(),
                timeout_ms: step.resources.timeout_ms,
            })??;

        let duration_ms = t0.elapsed().as_millis() as u64;
        Ok(StepExecutionOutput {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: output.stdout,
            stderr: output.stderr,
            duration_ms,
            vm_boot_ms: 0,
            runner_backend: self.backend_name().to_string(),
        })
    }
}
