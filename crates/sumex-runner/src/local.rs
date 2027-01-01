// SPDX-License-Identifier: Apache-2.0

use super::cargo_seed::{
    CargoTargetSeedConfig, CargoTargetSeedPublishConfig, CargoTargetSeedReport,
    SeedHydrationReport, maybe_publish_cargo_target_seed, stage_seed_into_slot,
};
use super::cargo_slots::{
    CargoTargetSlotAllocator, derive_cargo_repo_scope, scope_extra_env_for_repo,
};
use super::overlay::OverlayMount;
use super::process::{StepExecRuntime, execute_in_dir_with_env_and_sandbox};
use super::sandbox::{KernelIsolationReport, KernelSandboxConfig};
use super::sccache::{SccacheConfig, SccacheDaemonPool, prepare_sccache_session};
use super::{RunnerError, SandboxRunner, StepDispatchContext, StepExecutionOutput};
use async_trait::async_trait;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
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
            cargo_seed: None,
            cargo_seed_publish: None,
            last_seed_publish: Arc::new(Mutex::new(HashMap::new())),
            sccache: None,
            sccache_pool: Arc::new(SccacheDaemonPool::default()),
            seed_overlays: Arc::new(Mutex::new(HashMap::new())),
            sandbox: KernelSandboxConfig::off(),
            allowed_branch_hook_origins: Vec::new(),
            last_report: Arc::new(Mutex::new(None)),
        }
    }

    /// Creates a local runner variant configured with explicit Linux kernel isolation settings.
    pub fn with_sandbox(sandbox: KernelSandboxConfig) -> EnvLocalRunner {
        EnvLocalRunner {
            extra_env: BTreeMap::new(),
            cargo_slots: Arc::new(CargoTargetSlotAllocator::default()),
            cargo_seed: None,
            cargo_seed_publish: None,
            last_seed_publish: Arc::new(Mutex::new(HashMap::new())),
            sccache: None,
            sccache_pool: Arc::new(SccacheDaemonPool::default()),
            seed_overlays: Arc::new(Mutex::new(HashMap::new())),
            sandbox,
            allowed_branch_hook_origins: Vec::new(),
            last_report: Arc::new(Mutex::new(None)),
        }
    }
}

/// Local isolated runner configured with static extra environment variables (e.g. toolchain caches).
#[derive(Debug, Default, Clone)]
pub struct EnvLocalRunner {
    extra_env: BTreeMap<String, String>,
    cargo_slots: Arc<CargoTargetSlotAllocator>,
    cargo_seed: Option<CargoTargetSeedConfig>,
    cargo_seed_publish: Option<CargoTargetSeedPublishConfig>,
    last_seed_publish: Arc<Mutex<HashMap<String, Instant>>>,
    sccache: Option<SccacheConfig>,
    sccache_pool: Arc<SccacheDaemonPool>,
    seed_overlays: Arc<Mutex<HashMap<PathBuf, OverlayMount>>>,
    sandbox: KernelSandboxConfig,
    allowed_branch_hook_origins: Vec<String>,
    last_report: Arc<Mutex<Option<KernelIsolationReport>>>,
}

impl EnvLocalRunner {
    /// Configures Linux kernel isolation settings for this runner.
    pub fn with_sandbox(mut self, sandbox: KernelSandboxConfig) -> Self {
        self.sandbox = sandbox;
        self
    }

    /// Configures read-only base `CARGO_TARGET_DIR` seeding for ephemeral slots.
    pub fn with_cargo_target_seed(mut self, seed: CargoTargetSeedConfig) -> Self {
        self.cargo_seed = Some(seed);
        self
    }

    /// Configures automatic post-merge `CARGO_TARGET_DIR` seed hydration from trusted Pool A runs.
    pub fn with_cargo_target_seed_publish(mut self, cfg: CargoTargetSeedPublishConfig) -> Self {
        self.cargo_seed_publish = Some(cfg);
        self
    }

    /// Configures opt-in `sccache` compiler caching with Landlock read-only confinement.
    pub fn with_sccache(mut self, cfg: SccacheConfig) -> Self {
        self.sccache = Some(cfg);
        self
    }

    /// Configures explicitly allowlisted loopback origins for Neon `branch_hook` requests.
    pub fn with_allowed_branch_hook_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_branch_hook_origins = origins;
        self
    }

    /// Returns the isolation report from the most recently completed step execution.
    pub fn last_isolation_report(&self) -> Option<KernelIsolationReport> {
        self.last_report.lock().ok().and_then(|g| g.clone())
    }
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

pub(crate) fn materialize_step_diff_env(
    step: &StepSpec,
    ctx: &StepDispatchContext,
    extra_env: &mut BTreeMap<String, String>,
) -> Result<Option<crate::WritableTempDir>, RunnerError> {
    if !step
        .env_allowlist
        .iter()
        .any(|k| k == super::STEP_DIFF_ENV_VAR)
    {
        return Ok(None);
    }
    let Some(diff) = ctx.step_diff.as_deref() else {
        return Ok(None);
    };
    if diff.len() > super::MAX_STEP_DIFF_BYTES {
        return Err(RunnerError::Remote(format!(
            "step diff ({} bytes) exceeds {} byte limit",
            diff.len(),
            super::MAX_STEP_DIFF_BYTES
        )));
    }
    let tmp_dir = tempfile::Builder::new().prefix("sumex-diff-").tempdir()?;
    crate::fs_cleanup::write_owner_pid_marker(tmp_dir.path());
    let diff_path = tmp_dir.path().join("changes.diff");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&diff_path)?;
    std::io::Write::write_all(&mut file, diff.as_bytes())?;
    extra_env.insert(
        super::STEP_DIFF_ENV_VAR.to_string(),
        diff_path.to_string_lossy().into_owned(),
    );
    Ok(Some(crate::WritableTempDir::new(tmp_dir)))
}

pub(crate) struct MutantCacheGuard {
    _seed_dir: Option<crate::WritableTempDir>,
    _out_dir: Option<crate::WritableTempDir>,
    out_path: Option<PathBuf>,
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    std::io::Write::write_all(&mut file, bytes)
}

pub(crate) fn materialize_mutant_cache_env(
    step: &StepSpec,
    ctx: &StepDispatchContext,
    extra_env: &mut BTreeMap<String, String>,
) -> Result<Option<MutantCacheGuard>, RunnerError> {
    let allows_seed = step
        .env_allowlist
        .iter()
        .any(|k| k == super::STEP_MUTANT_CACHE_SEED_ENV_VAR);
    let allows_out = step
        .env_allowlist
        .iter()
        .any(|k| k == super::STEP_MUTANT_CACHE_OUT_ENV_VAR)
        && ctx.allow_compiler_cache_write;

    let mut seed_dir = None;
    if allows_seed && let Some(seed) = ctx.mutant_cache_seed.as_deref() {
        if seed.len() > super::MAX_MUTANT_CACHE_SEED_BYTES {
            return Err(RunnerError::Remote(format!(
                "mutant cache seed ({} bytes) exceeds {} byte limit",
                seed.len(),
                super::MAX_MUTANT_CACHE_SEED_BYTES
            )));
        }
        let dir = tempfile::Builder::new()
            .prefix("sumex-mutant-seed-")
            .tempdir()?;
        crate::fs_cleanup::write_owner_pid_marker(dir.path());
        let seed_path = dir.path().join("seed.tsv");
        write_private_file(&seed_path, seed)?;
        extra_env.insert(
            super::STEP_MUTANT_CACHE_SEED_ENV_VAR.to_string(),
            seed_path.to_string_lossy().into_owned(),
        );
        seed_dir = Some(crate::WritableTempDir::new(dir));
    }

    let mut out_dir = None;
    let mut out_path = None;
    if allows_out {
        let dir = tempfile::Builder::new()
            .prefix("sumex-mutant-out-")
            .tempdir()?;
        crate::fs_cleanup::write_owner_pid_marker(dir.path());
        let path = dir.path().join("updates.tsv");
        write_private_file(&path, &[])?;
        extra_env.insert(
            super::STEP_MUTANT_CACHE_OUT_ENV_VAR.to_string(),
            path.to_string_lossy().into_owned(),
        );
        out_path = Some(path);
        out_dir = Some(crate::WritableTempDir::new(dir));
    }

    if seed_dir.is_none() && out_dir.is_none() {
        Ok(None)
    } else {
        Ok(Some(MutantCacheGuard {
            _seed_dir: seed_dir,
            _out_dir: out_dir,
            out_path,
        }))
    }
}

pub(crate) fn read_mutant_cache_updates(guard: &Option<MutantCacheGuard>) -> Vec<u8> {
    let Some(path) = guard.as_ref().and_then(|g| g.out_path.as_deref()) else {
        return Vec::new();
    };
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Vec::new();
    };
    if !meta.file_type().is_file() {
        return Vec::new();
    }
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    let limit = super::MAX_MUTANT_CACHE_UPDATES_BYTES;
    let mut reader = std::io::Read::take(file, (limit as u64).saturating_add(1));
    if std::io::Read::read_to_end(&mut reader, &mut buf).is_err() {
        return Vec::new();
    }
    super::truncate_mutant_cache_updates_to_limit(&mut buf, limit);
    buf
}

pub(crate) fn materialize_ephemeral_release_env(
    step: &StepSpec,
    ctx: &StepDispatchContext,
    extra_env: &mut BTreeMap<String, String>,
) -> Vec<String> {
    if !ctx.authoritative_release
        || !super::step_allows_ephemeral_release_env(step, ctx.require_ephemeral_vm)
    {
        return Vec::new();
    }
    let mut redactions = Vec::new();
    for (key, val) in &ctx.ephemeral_release_env {
        if super::validate_ephemeral_release_env_entry(key, val) {
            extra_env.insert(key.clone(), val.clone());
            if key == "GH_TOKEN" {
                redactions.push(val.clone());
            }
        }
    }
    redactions
}

#[async_trait]
impl SandboxRunner for LocalIsolatedRunner {
    fn backend_name(&self) -> &'static str {
        "local_isolated"
    }

    fn isolates_workspace(&self) -> bool {
        false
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
        let mut extra_env = BTreeMap::new();
        let _diff_guard = materialize_step_diff_env(step, ctx, &mut extra_env)?;
        let mutant_cache_guard = materialize_mutant_cache_env(step, ctx, &mut extra_env)?;
        let extra_redactions = materialize_ephemeral_release_env(step, ctx, &mut extra_env);
        ctx.notify_claimed(crate::StepClaimInfo {
            runner_backend: self.backend_name().to_string(),
            worker_id: None,
            vm_boot_ms: 0,
            queue_wait_ms: 0,
        });
        let (mut out, _report) = execute_in_dir_with_env_and_sandbox(
            self.backend_name(),
            workspace_root,
            &workdir,
            step,
            &extra_env,
            StepExecRuntime {
                sandbox_config: &KernelSandboxConfig::off(),
                allowed_branch_hook_origins: &[],
                sccache_session: None,
                extra_redaction_secrets: &extra_redactions,
            },
        )
        .await?;
        out.mutant_cache_updates = read_mutant_cache_updates(&mutant_cache_guard);
        Ok(out)
    }
}

#[async_trait]
impl SandboxRunner for EnvLocalRunner {
    fn backend_name(&self) -> &'static str {
        "local_isolated"
    }

    fn isolates_workspace(&self) -> bool {
        false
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
        let claim_t0 = Instant::now();
        ctx.notify_claimed(crate::StepClaimInfo {
            runner_backend: self.backend_name().to_string(),
            worker_id: None,
            vm_boot_ms: 0,
            queue_wait_ms: 0,
        });
        let (mut scoped_env, slot_guard) = scope_extra_env_for_repo(
            &self.extra_env,
            &self.cargo_slots,
            workspace_root,
            &workdir,
            ctx,
        )?;
        let seed_report = maybe_stage_cargo_seed_async(
            self.cargo_seed.as_ref(),
            slot_guard.as_ref(),
            workspace_root,
            &workdir,
            ctx,
            &self.seed_overlays,
            &mut scoped_env,
        )
        .await;
        let sccache_session = prepare_sccache_session(
            self.sccache.as_ref(),
            &self.sccache_pool,
            &self.sandbox,
            step,
            ctx,
            &mut scoped_env,
        )
        .await?;
        let _diff_guard = materialize_step_diff_env(step, ctx, &mut scoped_env)?;
        let mutant_cache_guard = materialize_mutant_cache_env(step, ctx, &mut scoped_env)?;
        let extra_redactions = materialize_ephemeral_release_env(step, ctx, &mut scoped_env);
        let (mut out, report) = execute_in_dir_with_env_and_sandbox(
            self.backend_name(),
            workspace_root,
            &workdir,
            step,
            &scoped_env,
            StepExecRuntime {
                sandbox_config: &self.sandbox,
                allowed_branch_hook_origins: &self.allowed_branch_hook_origins,
                sccache_session,
                extra_redaction_secrets: &extra_redactions,
            },
        )
        .await?;
        out.duration_ms = out.duration_ms.max(claim_t0.elapsed().as_millis() as u64);
        out.mutant_cache_updates = read_mutant_cache_updates(&mutant_cache_guard);
        let hydration_report = maybe_hydrate_after_step(
            self.cargo_seed_publish.as_ref(),
            slot_guard.as_ref(),
            &scoped_env,
            step,
            ctx,
            out.exit_code,
            &self.last_seed_publish,
        )
        .await;
        if let Some(sr) = seed_report {
            out.compile_cache_seed_outcome = Some(sr.outcome.as_str().to_string());
            out.compile_cache_seed_ms = sr.duration_ms;
        }
        if let Some(hr) = hydration_report {
            out.seed_hydration_outcome = Some(hr.outcome.as_str().to_string());
            out.seed_hydration_ms = hr.duration_ms;
        }
        if let Ok(mut guard) = self.last_report.lock() {
            *guard = Some(report);
        }
        Ok(out)
    }

    fn release_cargo_target_slot(&self, slot_dir: &Path) -> bool {
        super::cargo_seed::evict_seed_overlay_for_slot(&self.seed_overlays, slot_dir)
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
            cargo_seed: None,
            cargo_seed_publish: None,
            last_seed_publish: Arc::new(Mutex::new(HashMap::new())),
            sccache: None,
            sccache_pool: Arc::new(SccacheDaemonPool::default()),
            seed_overlays: Arc::new(Mutex::new(HashMap::new())),
            sandbox: KernelSandboxConfig::best_effort(),
            allowed_branch_hook_origins: Vec::new(),
            last_report: Arc::new(Mutex::new(None)),
        }
    }

    /// Creates an overlay runner variant configured with explicit Linux kernel isolation settings.
    pub fn with_sandbox(sandbox: KernelSandboxConfig) -> EnvOverlayRunner {
        EnvOverlayRunner {
            extra_env: BTreeMap::new(),
            cargo_slots: Arc::new(CargoTargetSlotAllocator::default()),
            cargo_seed: None,
            cargo_seed_publish: None,
            last_seed_publish: Arc::new(Mutex::new(HashMap::new())),
            sccache: None,
            sccache_pool: Arc::new(SccacheDaemonPool::default()),
            seed_overlays: Arc::new(Mutex::new(HashMap::new())),
            sandbox,
            allowed_branch_hook_origins: Vec::new(),
            last_report: Arc::new(Mutex::new(None)),
        }
    }
}

/// OverlayFS isolated runner configured with static extra environment variables and kernel isolation.
#[derive(Debug, Clone)]
pub struct EnvOverlayRunner {
    extra_env: BTreeMap<String, String>,
    cargo_slots: Arc<CargoTargetSlotAllocator>,
    cargo_seed: Option<CargoTargetSeedConfig>,
    cargo_seed_publish: Option<CargoTargetSeedPublishConfig>,
    last_seed_publish: Arc<Mutex<HashMap<String, Instant>>>,
    sccache: Option<SccacheConfig>,
    sccache_pool: Arc<SccacheDaemonPool>,
    seed_overlays: Arc<Mutex<HashMap<PathBuf, OverlayMount>>>,
    sandbox: KernelSandboxConfig,
    allowed_branch_hook_origins: Vec<String>,
    last_report: Arc<Mutex<Option<KernelIsolationReport>>>,
}

impl Default for EnvOverlayRunner {
    fn default() -> Self {
        Self {
            extra_env: BTreeMap::new(),
            cargo_slots: Arc::new(CargoTargetSlotAllocator::default()),
            cargo_seed: None,
            cargo_seed_publish: None,
            last_seed_publish: Arc::new(Mutex::new(HashMap::new())),
            sccache: None,
            sccache_pool: Arc::new(SccacheDaemonPool::default()),
            seed_overlays: Arc::new(Mutex::new(HashMap::new())),
            sandbox: KernelSandboxConfig::best_effort(),
            allowed_branch_hook_origins: Vec::new(),
            last_report: Arc::new(Mutex::new(None)),
        }
    }
}

impl EnvOverlayRunner {
    /// Configures Linux kernel isolation settings for this runner.
    pub fn with_sandbox(mut self, sandbox: KernelSandboxConfig) -> Self {
        self.sandbox = sandbox;
        self
    }

    /// Configures read-only base `CARGO_TARGET_DIR` seeding for ephemeral slots.
    pub fn with_cargo_target_seed(mut self, seed: CargoTargetSeedConfig) -> Self {
        self.cargo_seed = Some(seed);
        self
    }

    /// Configures automatic post-merge `CARGO_TARGET_DIR` seed hydration from trusted Pool A runs.
    pub fn with_cargo_target_seed_publish(mut self, cfg: CargoTargetSeedPublishConfig) -> Self {
        self.cargo_seed_publish = Some(cfg);
        self
    }

    /// Configures opt-in `sccache` compiler caching with Landlock read-only confinement.
    pub fn with_sccache(mut self, cfg: SccacheConfig) -> Self {
        self.sccache = Some(cfg);
        self
    }

    /// Configures explicitly allowlisted loopback origins for Neon `branch_hook` requests.
    pub fn with_allowed_branch_hook_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_branch_hook_origins = origins;
        self
    }

    /// Returns the isolation report from the most recently completed step execution.
    pub fn last_isolation_report(&self) -> Option<KernelIsolationReport> {
        self.last_report.lock().ok().and_then(|g| g.clone())
    }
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
        self.execute_step_with_context(workspace_root, step, &StepDispatchContext::default())
            .await
    }

    async fn execute_step_with_context(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
        ctx: &StepDispatchContext,
    ) -> Result<StepExecutionOutput, RunnerError> {
        let _ = resolve_contained_workdir(workspace_root, &step.workdir)?;
        let claim_t0 = Instant::now();
        ctx.notify_claimed(crate::StepClaimInfo {
            runner_backend: self.backend_name().to_string(),
            worker_id: None,
            vm_boot_ms: 0,
            queue_wait_ms: 0,
        });
        let ws_root_for_ovl = workspace_root.to_path_buf();
        let overlay =
            tokio::task::spawn_blocking(move || OverlayMount::mount_or_copy(&ws_root_for_ovl))
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))??;
        let step_res = async {
            let workdir = resolve_contained_workdir(&overlay.merged_dir, &step.workdir)?;
            let mut extra_env = BTreeMap::new();
            let _diff_guard = materialize_step_diff_env(step, ctx, &mut extra_env)?;
            let mutant_cache_guard = materialize_mutant_cache_env(step, ctx, &mut extra_env)?;
            let extra_redactions = materialize_ephemeral_release_env(step, ctx, &mut extra_env);
            let (mut out, _report) = execute_in_dir_with_env_and_sandbox(
                self.backend_name(),
                &overlay.merged_dir,
                &workdir,
                step,
                &extra_env,
                StepExecRuntime {
                    sandbox_config: &KernelSandboxConfig::best_effort(),
                    allowed_branch_hook_origins: &[],
                    sccache_session: None,
                    extra_redaction_secrets: &extra_redactions,
                },
            )
            .await?;
            out.duration_ms = out.duration_ms.max(claim_t0.elapsed().as_millis() as u64);
            out.mutant_cache_updates = read_mutant_cache_updates(&mutant_cache_guard);
            Ok::<StepExecutionOutput, RunnerError>(out)
        }
        .await;
        let out = match step_res {
            Ok(out) => out,
            Err(err) => {
                let _ = overlay.unmount_async().await;
                return Err(err);
            }
        };
        sync_overlay_declared_outputs_async(overlay, workspace_root, &step.outputs, out.exit_code)
            .await?;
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
        let _ = resolve_contained_workdir(workspace_root, &step.workdir)?;
        let claim_t0 = Instant::now();
        ctx.notify_claimed(crate::StepClaimInfo {
            runner_backend: self.backend_name().to_string(),
            worker_id: None,
            vm_boot_ms: 0,
            queue_wait_ms: 0,
        });
        let ws_root_for_ovl = workspace_root.to_path_buf();
        let overlay =
            tokio::task::spawn_blocking(move || OverlayMount::mount_or_copy(&ws_root_for_ovl))
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))??;
        let step_res = async {
            let workdir = resolve_contained_workdir(&overlay.merged_dir, &step.workdir)?;
            let (mut scoped_env, slot_guard) = scope_extra_env_for_repo(
                &self.extra_env,
                &self.cargo_slots,
                workspace_root,
                &workdir,
                ctx,
            )?;
            let seed_report = maybe_stage_cargo_seed_async(
                self.cargo_seed.as_ref(),
                slot_guard.as_ref(),
                workspace_root,
                &workdir,
                ctx,
                &self.seed_overlays,
                &mut scoped_env,
            )
            .await;
            let sccache_session = prepare_sccache_session(
                self.sccache.as_ref(),
                &self.sccache_pool,
                &self.sandbox,
                step,
                ctx,
                &mut scoped_env,
            )
            .await?;
            let _diff_guard = materialize_step_diff_env(step, ctx, &mut scoped_env)?;
            let mutant_cache_guard = materialize_mutant_cache_env(step, ctx, &mut scoped_env)?;
            let extra_redactions = materialize_ephemeral_release_env(step, ctx, &mut scoped_env);
            let (mut out, report) = execute_in_dir_with_env_and_sandbox(
                self.backend_name(),
                &overlay.merged_dir,
                &workdir,
                step,
                &scoped_env,
                StepExecRuntime {
                    sandbox_config: &self.sandbox,
                    allowed_branch_hook_origins: &self.allowed_branch_hook_origins,
                    sccache_session,
                    extra_redaction_secrets: &extra_redactions,
                },
            )
            .await?;
            out.duration_ms = out.duration_ms.max(claim_t0.elapsed().as_millis() as u64);
            out.mutant_cache_updates = read_mutant_cache_updates(&mutant_cache_guard);
            let hydration_report = maybe_hydrate_after_step(
                self.cargo_seed_publish.as_ref(),
                slot_guard.as_ref(),
                &scoped_env,
                step,
                ctx,
                out.exit_code,
                &self.last_seed_publish,
            )
            .await;
            if let Some(sr) = seed_report {
                out.compile_cache_seed_outcome = Some(sr.outcome.as_str().to_string());
                out.compile_cache_seed_ms = sr.duration_ms;
            }
            if let Some(hr) = hydration_report {
                out.seed_hydration_outcome = Some(hr.outcome.as_str().to_string());
                out.seed_hydration_ms = hr.duration_ms;
            }
            if let Ok(mut guard) = self.last_report.lock() {
                *guard = Some(report);
            }
            Ok::<StepExecutionOutput, RunnerError>(out)
        }
        .await;
        let out = match step_res {
            Ok(out) => out,
            Err(err) => {
                let _ = overlay.unmount_async().await;
                return Err(err);
            }
        };
        sync_overlay_declared_outputs_async(overlay, workspace_root, &step.outputs, out.exit_code)
            .await?;
        Ok(out)
    }

    fn release_cargo_target_slot(&self, slot_dir: &Path) -> bool {
        super::cargo_seed::evict_seed_overlay_for_slot(&self.seed_overlays, slot_dir)
    }
}

async fn maybe_stage_cargo_seed_async(
    seed_cfg: Option<&CargoTargetSeedConfig>,
    slot_guard: Option<&super::cargo_slots::CargoTargetSlotGuard>,
    workspace_root: &Path,
    workdir: &Path,
    ctx: &StepDispatchContext,
    seed_overlays: &Arc<Mutex<HashMap<PathBuf, OverlayMount>>>,
    scoped_env: &mut BTreeMap<String, String>,
) -> Option<CargoTargetSeedReport> {
    let cfg = seed_cfg?.clone();
    let slot_dir = slot_guard?.slot_dir.clone();
    let repo_scope = derive_cargo_repo_scope(workspace_root, workdir, ctx);
    let overlays = Arc::clone(seed_overlays);
    let (target_dir, report) = tokio::task::spawn_blocking(move || {
        stage_seed_into_slot(&slot_dir, &cfg, &repo_scope, &overlays)
    })
    .await
    .ok()?;
    scoped_env.insert(
        "CARGO_TARGET_DIR".to_string(),
        target_dir.to_string_lossy().into_owned(),
    );
    Some(report)
}

async fn maybe_hydrate_after_step(
    publish_cfg: Option<&CargoTargetSeedPublishConfig>,
    slot_guard: Option<&super::cargo_slots::CargoTargetSlotGuard>,
    scoped_env: &BTreeMap<String, String>,
    step: &StepSpec,
    ctx: &StepDispatchContext,
    exit_code: i32,
    last_publish: &Mutex<HashMap<String, Instant>>,
) -> Option<SeedHydrationReport> {
    let cfg = publish_cfg?;
    let guard = slot_guard?;
    let effective_target = scoped_env
        .get("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| guard.slot_dir.clone());
    maybe_publish_cargo_target_seed(cfg, &effective_target, step, ctx, exit_code, last_publish)
        .await
}

pub(super) fn sync_overlay_declared_outputs(
    mut overlay: OverlayMount,
    workspace_root: &Path,
    outputs: &[String],
    exit_code: i32,
) -> Result<(), RunnerError> {
    let collected = if exit_code == 0 && !outputs.is_empty() {
        sumex_core::patch::collect_declared_output_files(&overlay.merged_dir, outputs)?
    } else {
        Vec::new()
    };
    let _ = overlay.unmount();
    if !collected.is_empty() {
        sumex_core::patch::write_declared_outputs(workspace_root, &collected)?;
    }
    Ok(())
}

pub(super) async fn sync_overlay_declared_outputs_async(
    overlay: OverlayMount,
    workspace_root: &Path,
    outputs: &[String],
    exit_code: i32,
) -> Result<(), RunnerError> {
    let ws_root = workspace_root.to_path_buf();
    let outputs = outputs.to_vec();
    tokio::task::spawn_blocking(move || {
        sync_overlay_declared_outputs(overlay, &ws_root, &outputs, exit_code)
    })
    .await
    .map_err(|e| std::io::Error::other(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_allowed_branch_hook_origins_stores_origins() {
        let origins = vec!["http://127.0.0.1:9123".to_string()];
        let local = LocalIsolatedRunner::with_extra_env(BTreeMap::new())
            .with_allowed_branch_hook_origins(origins.clone());
        assert_eq!(local.allowed_branch_hook_origins, origins);
        let overlay = OverlayIsolatedRunner::with_extra_env(BTreeMap::new())
            .with_allowed_branch_hook_origins(origins.clone());
        assert_eq!(overlay.allowed_branch_hook_origins, origins);
    }

    #[test]
    fn env_runners_release_cargo_target_slot_evicts_seed_overlay() {
        let base = tempfile::tempdir().unwrap();
        let slot_dir = tempfile::tempdir().unwrap();
        let slot_key = std::fs::canonicalize(slot_dir.path()).unwrap();

        let local = LocalIsolatedRunner::with_extra_env(BTreeMap::new());
        let m_local = OverlayMount::copy_fallback(base.path()).unwrap();
        local
            .seed_overlays
            .lock()
            .unwrap()
            .insert(slot_key.clone(), m_local);
        assert!(local.release_cargo_target_slot(slot_dir.path()));
        assert!(local.seed_overlays.lock().unwrap().is_empty());

        let overlay = OverlayIsolatedRunner::with_extra_env(BTreeMap::new());
        let m_overlay = OverlayMount::copy_fallback(base.path()).unwrap();
        overlay
            .seed_overlays
            .lock()
            .unwrap()
            .insert(slot_key, m_overlay);
        assert!(overlay.release_cargo_target_slot(slot_dir.path()));
        assert!(overlay.seed_overlays.lock().unwrap().is_empty());
    }

    #[test]
    fn wave_c2_isolates_workspace_distinguishes_local_vs_overlay() {
        assert!(!LocalIsolatedRunner.isolates_workspace());
        assert!(!LocalIsolatedRunner::with_extra_env(BTreeMap::new()).isolates_workspace());
        assert!(OverlayIsolatedRunner.isolates_workspace());
        assert!(OverlayIsolatedRunner::with_extra_env(BTreeMap::new()).isolates_workspace());
    }

    #[test]
    fn issue_273_overlay_runner_builder_sets_cargo_target_seed_publish() {
        let cfg = CargoTargetSeedPublishConfig {
            seed_root: PathBuf::from("/var/cache/sumex-target-seed"),
            toolchain_fingerprint: "rustc-0123456789abcdef".into(),
            min_interval: std::time::Duration::from_secs(120),
        };
        let overlay = OverlayIsolatedRunner::with_extra_env(BTreeMap::new())
            .with_cargo_target_seed_publish(cfg.clone());
        assert_eq!(overlay.cargo_seed_publish, Some(cfg));
    }

    #[tokio::test]
    async fn issue_306_sync_overlay_declared_outputs_requires_zero_exit_and_outputs() {
        let ws = tempfile::tempdir().unwrap();
        let outputs = vec!["out.txt".to_string()];

        // Non-zero exit must NOT sync declared outputs back to workspace_root.
        let ovl_fail = OverlayMount::copy_fallback(ws.path()).unwrap();
        std::fs::write(ovl_fail.merged_dir.join("out.txt"), "fail").unwrap();
        sync_overlay_declared_outputs_async(ovl_fail, ws.path(), &outputs, 1)
            .await
            .unwrap();
        assert!(!ws.path().join("out.txt").exists());

        // Zero exit with empty outputs must NOT sync anything.
        let ovl_empty = OverlayMount::copy_fallback(ws.path()).unwrap();
        std::fs::write(ovl_empty.merged_dir.join("out.txt"), "skip").unwrap();
        sync_overlay_declared_outputs_async(ovl_empty, ws.path(), &[], 0)
            .await
            .unwrap();
        assert!(!ws.path().join("out.txt").exists());

        // Zero exit with declared outputs MUST sync them back.
        let ovl_ok = OverlayMount::copy_fallback(ws.path()).unwrap();
        std::fs::write(ovl_ok.merged_dir.join("out.txt"), "ok").unwrap();
        sync_overlay_declared_outputs_async(ovl_ok, ws.path(), &outputs, 0)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(ws.path().join("out.txt")).unwrap(),
            "ok"
        );
    }

    #[cfg(unix)]
    #[test]
    fn issue_453_diff_and_mutant_guards_write_owner_pid_and_clean_readonly_trees() {
        use std::os::unix::fs::PermissionsExt;

        let step = sumex_core::StepSpec {
            id: "env-guards".into(),
            name: None,
            stage: sumex_core::Stage::PrePr,
            command: vec!["true".into()],
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![
                crate::STEP_DIFF_ENV_VAR.into(),
                crate::STEP_MUTANT_CACHE_SEED_ENV_VAR.into(),
                crate::STEP_MUTANT_CACHE_OUT_ENV_VAR.into(),
            ],
            env: BTreeMap::new(),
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
        let ctx = StepDispatchContext {
            step_diff: Some(Arc::new("diff --git a/a b/a\n".into())),
            mutant_cache_seed: Some(Arc::new(b"k\tCAUGHT\n".to_vec())),
            allow_compiler_cache_write: true,
            ..Default::default()
        };
        let mut extra = BTreeMap::new();
        let diff_guard = materialize_step_diff_env(&step, &ctx, &mut extra)
            .unwrap()
            .unwrap();
        let mutant_guard = materialize_mutant_cache_env(&step, &ctx, &mut extra)
            .unwrap()
            .unwrap();

        let seed_dir = mutant_guard
            ._seed_dir
            .as_ref()
            .unwrap()
            .path()
            .to_path_buf();
        let out_dir = mutant_guard._out_dir.as_ref().unwrap().path().to_path_buf();
        let diff_dir = diff_guard.path().to_path_buf();

        for d in [&diff_dir, &seed_dir, &out_dir] {
            assert!(
                crate::fs_cleanup::is_dir_owner_marker_alive(d),
                "{} must carry a live .sumex-owner-pid marker",
                d.display()
            );
            let ro_sub = d.join("ro-sub");
            std::fs::create_dir_all(&ro_sub).unwrap();
            let ro_file = ro_sub.join("f");
            std::fs::write(&ro_file, b"x").unwrap();
            std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
            std::fs::set_permissions(&ro_sub, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        drop(diff_guard);
        drop(mutant_guard);
        for d in [&diff_dir, &seed_dir, &out_dir] {
            assert!(
                !d.exists(),
                "{} must be removed even with read-only files",
                d.display()
            );
        }
    }
}
