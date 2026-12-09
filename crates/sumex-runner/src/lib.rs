pub mod firecracker;
pub mod overlay;

pub use firecracker::{FirecrackerConfig, FirecrackerRunner};
pub use overlay::{OverlayBackend, OverlayMount};

use async_trait::async_trait;
use std::collections::BTreeMap;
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
    #[error("remote runner error: {0}")]
    Remote(String),
}

#[derive(Debug, Clone, Default)]
pub struct StepDispatchContext {
    pub repo_id: String,
    pub risk_level: String,
    pub file_hashes: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct StepExecutionOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration_ms: u64,
    pub vm_boot_ms: u64,
    pub runner_backend: String,
    pub worker_id: Option<String>,
    pub l1_cache_hits: u64,
    pub blobs_fetched: u64,
}

#[async_trait]
pub trait SandboxRunner: Send + Sync {
    fn backend_name(&self) -> &'static str;

    async fn execute_step(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
    ) -> Result<StepExecutionOutput, RunnerError>;

    async fn execute_step_with_context(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
        _ctx: &StepDispatchContext,
    ) -> Result<StepExecutionOutput, RunnerError> {
        self.execute_step(workspace_root, step).await
    }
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
        let workdir = workspace_root.join(&step.workdir);
        execute_in_dir(self.backend_name(), &workdir, step).await
    }
}

/// Rootless Copy-on-Write OverlayFS runner (`fuse-overlayfs` with filtered-copy fallback)
/// ensuring parallel step executions never mutate the base workspace.
#[derive(Debug, Default, Clone)]
pub struct OverlayIsolatedRunner;

#[async_trait]
impl SandboxRunner for OverlayIsolatedRunner {
    fn backend_name(&self) -> &'static str {
        "overlay_isolated"
    }

    async fn execute_step(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
    ) -> Result<StepExecutionOutput, RunnerError> {
        let overlay = OverlayMount::mount_or_copy(workspace_root)?;
        let workdir = overlay.merged_dir.join(&step.workdir);
        execute_in_dir(self.backend_name(), &workdir, step).await
    }
}

async fn execute_in_dir(
    backend_name: &'static str,
    workdir: &Path,
    step: &StepSpec,
) -> Result<StepExecutionOutput, RunnerError> {
    let (program, args) = step
        .command
        .split_first()
        .ok_or_else(|| RunnerError::EmptyCommand(step.id.clone()))?;

    let t0 = Instant::now();

    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(workdir)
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
        runner_backend: backend_name.to_string(),
        worker_id: None,
        l1_cache_hits: 0,
        blobs_fetched: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumex_core::{
        AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, ResourceLimits, Stage,
    };

    fn mk_step(cmd: Vec<&str>, timeout_ms: u64) -> StepSpec {
        StepSpec {
            id: "unit".into(),
            name: None,
            stage: Stage::PrePr,
            command: cmd.into_iter().map(String::from).collect(),
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            outputs: vec![],
            env_allowlist: vec!["SUMEX_TEST_VAR".into()],
            cache_policy: CachePolicy::Disabled,
            ast_early_cutoff: AstEarlyCutoffConfig::default(),
            flakiness: FlakinessConfig::default(),
            resources: ResourceLimits {
                vcpus: 1,
                memory_mb: 256,
                timeout_ms,
            },
            distiller: DistillerKind::Auto,
            isolation: sumex_core::IsolationTier::Auto,
        }
    }

    #[tokio::test]
    async fn local_runner_executes_and_rejects_empty_and_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let runner = LocalIsolatedRunner;
        let out = runner
            .execute_step(
                dir.path(),
                &mk_step(vec!["sh", "-c", "echo ok-runner"], 5000),
            )
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok-runner");

        let empty_err = runner
            .execute_step(dir.path(), &mk_step(vec![], 1000))
            .await
            .unwrap_err();
        assert!(matches!(empty_err, RunnerError::EmptyCommand(_)));

        let to_err = runner
            .execute_step(dir.path(), &mk_step(vec!["sh", "-c", "sleep 2"], 100))
            .await
            .unwrap_err();
        assert!(matches!(to_err, RunnerError::TimedOut { .. }));
    }

    #[tokio::test]
    async fn overlay_runner_executes_without_mutating_base_workspace() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("input.txt"), "hello\n").unwrap();
        let runner = OverlayIsolatedRunner;
        assert_eq!(runner.backend_name(), "overlay_isolated");

        let out = runner
            .execute_step(
                dir.path(),
                &mk_step(
                    vec![
                        "sh",
                        "-c",
                        "cat input.txt && echo dirty > dirty_step_output.txt",
                    ],
                    5000,
                ),
            )
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.runner_backend, "overlay_isolated");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hello");
        assert!(!dir.path().join("dirty_step_output.txt").exists());
        assert!(out.worker_id.is_none());

        let ctx_out = runner
            .execute_step_with_context(
                dir.path(),
                &mk_step(vec!["sh", "-c", "echo ctx-ok"], 5000),
                &StepDispatchContext::default(),
            )
            .await
            .unwrap();
        assert_eq!(ctx_out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&ctx_out.stdout).trim(), "ctx-ok");
    }
}
