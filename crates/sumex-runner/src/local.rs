// SPDX-License-Identifier: Apache-2.0

use super::cargo_slots::{CargoTargetSlotAllocator, scope_extra_env_for_repo};
use super::overlay::OverlayMount;
use super::process::execute_in_dir_with_env;
use super::{RunnerError, SandboxRunner, StepDispatchContext, StepExecutionOutput};
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sumex_core::StepSpec;

/// Phase 1 isolated local runner: executes step commands inside the materialized ephemeral
/// workspace with sanitized environment variables and strict timeouts.
#[derive(Debug, Default, Clone)]
pub struct LocalIsolatedRunner;

impl LocalIsolatedRunner {
    /// Creates a local runner variant that injects additional environment variables into every step.
    pub fn with_extra_env(extra_env: BTreeMap<String, String>) -> EnvLocalRunner {
        EnvLocalRunner {
            extra_env,
            cargo_slots: Arc::new(CargoTargetSlotAllocator::default()),
        }
    }
}

/// Local isolated runner configured with static extra environment variables (e.g. toolchain caches).
#[derive(Debug, Default, Clone)]
pub struct EnvLocalRunner {
    extra_env: BTreeMap<String, String>,
    cargo_slots: Arc<CargoTargetSlotAllocator>,
}

pub(crate) use sumex_diff::has_windows_drive_prefix;

/// Validates that `raw_workdir` is relative and resolves inside canonical `workspace_root` to an existing directory.
pub fn resolve_contained_workdir(
    workspace_root: &Path,
    raw_workdir: &str,
) -> Result<PathBuf, RunnerError> {
    if raw_workdir.contains('\0')
        || raw_workdir.starts_with('\\')
        || has_windows_drive_prefix(raw_workdir)
        || raw_workdir.split('\\').any(|s| s == "..")
    {
        return Err(RunnerError::InvalidWorkdir(raw_workdir.to_string()));
    }
    let rel = Path::new(raw_workdir);
    if !rel.components().all(|c| {
        matches!(
            c,
            std::path::Component::Normal(_) | std::path::Component::CurDir
        )
    }) {
        return Err(RunnerError::InvalidWorkdir(raw_workdir.to_string()));
    }
    let canon_root = std::fs::canonicalize(workspace_root)?;
    let joined = if raw_workdir.is_empty() {
        canon_root.clone()
    } else {
        workspace_root.join(rel)
    };
    let canon_wd = std::fs::canonicalize(&joined)
        .map_err(|_| RunnerError::InvalidWorkdir(raw_workdir.to_string()))?;
    if !canon_wd.starts_with(&canon_root) || !canon_wd.is_dir() {
        return Err(RunnerError::InvalidWorkdir(raw_workdir.to_string()));
    }
    Ok(canon_wd)
}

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
        let workdir = resolve_contained_workdir(workspace_root, &step.workdir)?;
        execute_in_dir_with_env(self.backend_name(), &workdir, step, &BTreeMap::new()).await
    }
}

#[async_trait]
impl SandboxRunner for EnvLocalRunner {
    fn backend_name(&self) -> &'static str {
        "local_isolated"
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
        let workdir = resolve_contained_workdir(workspace_root, &step.workdir)?;
        let (scoped_env, _slot_guard) = scope_extra_env_for_repo(
            &self.extra_env,
            &self.cargo_slots,
            workspace_root,
            &workdir,
            ctx,
        )?;
        execute_in_dir_with_env(self.backend_name(), &workdir, step, &scoped_env).await
    }
}

/// Rootless Copy-on-Write OverlayFS runner (`fuse-overlayfs` with filtered-copy fallback)
/// ensuring parallel step executions never mutate the base workspace.
#[derive(Debug, Default, Clone)]
pub struct OverlayIsolatedRunner;

impl OverlayIsolatedRunner {
    /// Creates an overlay runner variant that injects additional environment variables into every step.
    pub fn with_extra_env(extra_env: BTreeMap<String, String>) -> EnvOverlayRunner {
        EnvOverlayRunner {
            extra_env,
            cargo_slots: Arc::new(CargoTargetSlotAllocator::default()),
        }
    }
}

/// OverlayFS isolated runner configured with static extra environment variables.
#[derive(Debug, Default, Clone)]
pub struct EnvOverlayRunner {
    extra_env: BTreeMap<String, String>,
    cargo_slots: Arc<CargoTargetSlotAllocator>,
}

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
        let workdir = resolve_contained_workdir(&overlay.merged_dir, &step.workdir)?;
        let out =
            execute_in_dir_with_env(self.backend_name(), &workdir, step, &BTreeMap::new()).await?;
        sync_overlay_declared_outputs(overlay, workspace_root, &step.outputs, &out)?;
        Ok(out)
    }
}

#[async_trait]
impl SandboxRunner for EnvOverlayRunner {
    fn backend_name(&self) -> &'static str {
        "overlay_isolated"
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
        let overlay = OverlayMount::mount_or_copy(workspace_root)?;
        let workdir = resolve_contained_workdir(&overlay.merged_dir, &step.workdir)?;
        let (scoped_env, _slot_guard) = scope_extra_env_for_repo(
            &self.extra_env,
            &self.cargo_slots,
            workspace_root,
            &workdir,
            ctx,
        )?;
        let out = execute_in_dir_with_env(self.backend_name(), &workdir, step, &scoped_env).await?;
        sync_overlay_declared_outputs(overlay, workspace_root, &step.outputs, &out)?;
        Ok(out)
    }
}

pub(super) fn sync_overlay_declared_outputs(
    overlay: OverlayMount,
    workspace_root: &Path,
    outputs: &[String],
    exec_out: &StepExecutionOutput,
) -> Result<(), RunnerError> {
    let collected = if exec_out.exit_code == 0 && !outputs.is_empty() {
        sumex_core::patch::collect_declared_output_files(&overlay.merged_dir, outputs)?
    } else {
        Vec::new()
    };
    drop(overlay);
    if !collected.is_empty() {
        sumex_core::patch::write_declared_outputs(workspace_root, &collected)?;
    }
    Ok(())
}
