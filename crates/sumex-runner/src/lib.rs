// SPDX-License-Identifier: Apache-2.0

mod cache_layout;
mod cargo_seed;
mod cargo_slots;
mod env;
mod fs_cleanup;
mod fs_usage;
mod local;
mod process;
mod sccache;

pub mod firecracker;
pub mod overlay;
pub mod sandbox;
pub mod services;

pub use cache_layout::{ToolchainCacheLayout, merge_maven_opts};
pub use cargo_seed::{
    CargoTargetSeedConfig, CargoTargetSeedMode, CargoTargetSeedOutcome,
    CargoTargetSeedPublishConfig, CargoTargetSeedReport, SEEDED_MARKER_FILENAME,
    SeedHydrationOutcome, SeedHydrationReport, compute_rustc_toolchain_fingerprint,
    detect_local_rustc_toolchain_fingerprint, has_cargo_target_artifacts,
    is_cargo_seed_overlay_merged_dir, publish_cargo_target_seed, resolve_confined_seed_dir,
    should_hydrate_cargo_target_seed,
};
pub use cargo_slots::{file_matches_path_inode, parse_cargo_slot_lock_id};
pub use env::{
    ALLOWED_EPHEMERAL_RELEASE_ENV_VARS, MAX_EPHEMERAL_RELEASE_ENV_VALUE_BYTES, ResolvedActionEnv,
    is_allowed_ephemeral_release_env_var, is_denied_allowlist_env_var, resolve_action_env,
    resolve_allowlisted_env, step_allows_ephemeral_release_env,
    validate_ephemeral_release_env_entry,
};
pub(crate) use env::{is_denied_static_env_var, is_protected_runner_env_var};
pub use firecracker::{FirecrackerConfig, FirecrackerRunner};
pub use fs_cleanup::{
    OwnerPidMarker, StaleArtifactSweepReport, TrackedChildGuard, TrackedChildRecord,
    TrackedTempDirGuard, TrackedTempDirRecord, WritableTempDir, is_owner_marker_alive,
    parse_proc_mountinfo_sumex_overlays, parse_proc_stat_starttime, parse_proc_stat_state,
    proc_starttime_for_pid, remove_dir_all_writable, remove_tempdir_writable,
    sweep_stale_overlay_mounts, sweep_stale_overlay_mounts_with, sweep_stale_runner_artifacts,
    sweep_stale_temp_dirs_in, sweep_stale_tracked_children, sweep_stale_tracked_children_in,
    sweep_stale_tracked_temp_dirs, sweep_stale_tracked_temp_dirs_in, write_owner_pid_marker,
};
pub use fs_usage::{FilesystemSpace, filesystem_space_bytes};
pub use local::{
    EnvLocalRunner, EnvOverlayRunner, LocalIsolatedRunner, OverlayIsolatedRunner,
    resolve_contained_workdir,
};
pub use overlay::{OverlayBackend, OverlayMount};
pub use process::retry_spawn_on_etxtbsy;
pub(crate) use process::spawn_command_retrying_etxtbsy;
pub use sandbox::{
    KernelCapabilities, KernelIsolationMode, KernelIsolationReport, KernelSandboxConfig,
    LayerStatus, probe_kernel_capabilities,
};
pub use sccache::{
    SccacheConfig, SccacheRemoteConfig, SccacheStats, is_valid_sccache_bearer_token,
    is_valid_sccache_max_size, parse_sccache_stats_json, resolve_sccache_binary,
    resolve_sccache_read_only, validate_sccache_key_prefix, validate_sccache_remote_endpoint,
};
pub use services::{
    CowCloneMode, CowCloneResult, ExternalBranchHandle, StepServicesGuard,
    build_k8s_volume_snapshot_pvc_manifest, clone_snapshot_dir, try_reflink_files,
};

use async_trait::async_trait;
use std::collections::BTreeMap;
use std::path::Path;
use sumex_core::StepSpec;
use thiserror::Error;

/// Maximum bytes retained per step output stream (`stdout` / `stderr`) to prevent OOM DoS.
pub const MAX_STEP_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Environment variable name used to inject the materialized PR/patch unified diff path.
pub const STEP_DIFF_ENV_VAR: &str = "SUMEX_DIFF_FILE";
/// Maximum unified diff bytes materialized into a step workspace or transmitted over worker gRPC.
pub const MAX_STEP_DIFF_BYTES: usize = 16 * 1024 * 1024;
/// Environment variable pointing to the read-only pre-seeded per-mutant CAS outcome TSV file.
pub const STEP_MUTANT_CACHE_SEED_ENV_VAR: &str = "SUMEX_MUTANT_CACHE_SEED";
/// Environment variable pointing to the writable TSV file where a step appends new caught/unviable mutant outcomes.
pub const STEP_MUTANT_CACHE_OUT_ENV_VAR: &str = "SUMEX_MUTANT_CACHE_OUT";
/// Maximum bytes materialized for the per-mutant CAS seed file (4 MiB).
pub const MAX_MUTANT_CACHE_SEED_BYTES: usize = 4_194_304;
/// Maximum bytes read back from `SUMEX_MUTANT_CACHE_OUT` after step completion (2 MiB).
pub const MAX_MUTANT_CACHE_UPDATES_BYTES: usize = 2_097_152;

/// Truncates `raw` in place to at most `max_bytes`, preserving complete trailing newline records.
pub fn truncate_mutant_cache_updates_to_limit(raw: &mut Vec<u8>, max_bytes: usize) {
    if raw.len() > max_bytes {
        raw.truncate(max_bytes);
        if let Some(last_nl) = raw.iter().rposition(|b| *b == b'\n') {
            raw.truncate(last_nl + 1);
        } else {
            raw.clear();
        }
    }
}
/// Maximum partial stdout/stderr tail bytes attached to `RunnerError::TimedOut` so
/// percent-encoded gRPC `Status` messages stay well below HTTP/2's 16 KiB header limit.
pub const MAX_TIMEOUT_PARTIAL_OUTPUT_BYTES: usize = 2048;

const TIMEOUT_TRUNC_PREFIX: &str = "... (truncated) ...\n";

/// Formats a bounded, UTF-8-safe tail of partial `stdout`/`stderr` captured before step timeout.
pub fn format_partial_timeout_output(stdout: &[u8], stderr: &[u8], max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let clean_stream = |raw: &[u8]| -> String {
        String::from_utf8_lossy(raw)
            .replace('\0', "")
            .trim()
            .to_string()
    };
    let out = clean_stream(stdout);
    let err = clean_stream(stderr);
    let combined = match (out.is_empty(), err.is_empty()) {
        (true, true) => return String::new(),
        (false, true) => out,
        (true, false) => err,
        (false, false) => format!("[stdout]\n{out}\n[stderr]\n{err}"),
    };
    if combined.len() <= max_bytes {
        return combined;
    }
    fn utf8_tail(s: &str, keep: usize) -> &str {
        let min_start = s.len().saturating_sub(keep);
        let start = s
            .char_indices()
            .find_map(|(idx, _)| (idx >= min_start).then_some(idx))
            .unwrap_or(s.len());
        s.get(start..).unwrap_or("")
    }
    if max_bytes <= TIMEOUT_TRUNC_PREFIX.len() {
        return utf8_tail(&combined, max_bytes).to_string();
    }
    let keep = max_bytes - TIMEOUT_TRUNC_PREFIX.len();
    format!("{TIMEOUT_TRUNC_PREFIX}{}", utf8_tail(&combined, keep))
}

/// Formats `RunnerError::TimedOut` with an optional bounded partial output tail section.
pub fn format_timeout_error(step: &str, timeout_ms: u64, partial_output: &str) -> String {
    let trimmed = partial_output.trim();
    if trimmed.is_empty() {
        format!("step '{step}' timed out after {timeout_ms}ms")
    } else {
        format!(
            "step '{step}' timed out after {timeout_ms}ms\n--- partial output (tail) ---\n{trimmed}"
        )
    }
}

#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("empty command for step {0}")]
    EmptyCommand(String),
    #[error("invalid workdir '{0}'")]
    InvalidWorkdir(String),
    #[error("failed to spawn process: {0}")]
    SpawnFailed(#[from] std::io::Error),
    #[error("{}", format_timeout_error(.step, *.timeout_ms, .partial_output))]
    TimedOut {
        step: String,
        timeout_ms: u64,
        partial_output: String,
    },
    #[error("firecracker backend error: {0}")]
    Firecracker(String),
    #[error("remote runner error: {0}")]
    Remote(String),
    #[error(
        "step queued in pool '{pool}' timed out after {timeout_ms}ms ({active_workers} active workers, {queued_steps} queued steps)"
    )]
    PoolQueueTimedOut {
        pool: String,
        timeout_ms: u64,
        active_workers: usize,
        queued_steps: u64,
    },
    #[error("pool B unavailable: {0}")]
    PoolBUnavailable(String),
    #[error("concurrency group queue timed out: {0}")]
    ConcurrencyQueueTimedOut(String),
    #[error("output artifact error: {0}")]
    OutputArtifact(#[from] sumex_core::PatchError),
    #[error("kernel sandbox error: {0}")]
    Sandbox(String),
    #[error("service error: {0}")]
    ServiceFailed(String),
    #[error("service verification failed: {0}")]
    ServiceVerificationFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepClaimInfo {
    pub runner_backend: String,
    pub worker_id: Option<String>,
    pub vm_boot_ms: u64,
    pub queue_wait_ms: u64,
}

#[derive(Clone)]
pub struct StepClaimCallback(std::sync::Arc<dyn Fn(StepClaimInfo) + Send + Sync>);

impl StepClaimCallback {
    pub fn new(f: impl Fn(StepClaimInfo) + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(f))
    }

    pub fn notify(&self, info: StepClaimInfo) {
        (self.0)(info);
    }
}

impl std::fmt::Debug for StepClaimCallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StepClaimCallback(..)")
    }
}

/// Opaque RAII permit returned by [`StepConcurrencyGate`] and dropped once step execution ends.
pub type ConcurrencyPermitGuard = Box<dyn std::any::Any + Send + Sync>;

/// Deferred cross-run `concurrency_group` admission gate invoked only after a worker pool slot
/// has been acquired so waiting in Pool A/B queues never stalls free concurrency slots.
#[async_trait]
pub trait StepConcurrencyGate: Send + Sync {
    /// Non-blocking admission attempt; returns `Ok(None)` when the concurrency group is busy.
    fn try_acquire(&self) -> Result<Option<ConcurrencyPermitGuard>, RunnerError>;
    /// Waits until a concurrency group slot becomes available (or run cancellation triggers).
    async fn acquire(&self) -> Result<ConcurrencyPermitGuard, RunnerError>;
}

/// Cloneable debug-printable wrapper around a [`StepConcurrencyGate`].
#[derive(Clone)]
pub struct StepConcurrencyGateHandle(std::sync::Arc<dyn StepConcurrencyGate>);

impl StepConcurrencyGateHandle {
    pub fn new(gate: std::sync::Arc<dyn StepConcurrencyGate>) -> Self {
        Self(gate)
    }

    pub fn try_acquire(&self) -> Result<Option<ConcurrencyPermitGuard>, RunnerError> {
        self.0.try_acquire()
    }

    pub async fn acquire(&self) -> Result<ConcurrencyPermitGuard, RunnerError> {
        self.0.acquire().await
    }
}

impl std::fmt::Debug for StepConcurrencyGateHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StepConcurrencyGateHandle(..)")
    }
}

#[derive(Debug, Clone, Default)]
pub struct StepDispatchContext {
    pub run_id: Option<String>,
    pub repo_id: String,
    pub risk_level: String,
    pub require_ephemeral_vm: bool,
    pub file_hashes: std::sync::Arc<BTreeMap<String, String>>,
    pub symlinks: std::sync::Arc<BTreeMap<String, String>>,
    pub upstream_inputs: Vec<String>,
    pub step_diff: Option<std::sync::Arc<String>>,
    pub mutant_cache_seed: Option<std::sync::Arc<Vec<u8>>>,
    pub allow_compiler_cache_write: bool,
    pub hydrate_cargo_target_seed: bool,
    pub allow_warm_trunk_routing: bool,
    pub authoritative_release: bool,
    pub ephemeral_release_env: BTreeMap<String, String>,
    pub on_claimed: Option<StepClaimCallback>,
    pub concurrency_gate: Option<StepConcurrencyGateHandle>,
}

impl StepDispatchContext {
    pub fn notify_claimed(&self, info: StepClaimInfo) {
        if let Some(ref cb) = self.on_claimed {
            cb.notify(info);
        }
    }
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
    pub compile_cache_seed_outcome: Option<String>,
    pub compile_cache_seed_ms: u64,
    pub compiler_cache_hits: u64,
    pub compiler_cache_misses: u64,
    pub seed_hydration_outcome: Option<String>,
    pub seed_hydration_ms: u64,
    pub mutant_cache_updates: Vec<u8>,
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
        ctx: &StepDispatchContext,
    ) -> Result<StepExecutionOutput, RunnerError> {
        ctx.notify_claimed(StepClaimInfo {
            runner_backend: self.backend_name().to_string(),
            worker_id: None,
            vm_boot_ms: 0,
            queue_wait_ms: 0,
        });
        self.execute_step(workspace_root, step).await
    }

    /// Returns `true` when step execution runs inside an isolated copy/overlay/remote workspace
    /// and only writes declared `step.outputs` back into `workspace_root`.
    fn isolates_workspace(&self) -> bool {
        true
    }

    /// Releases runner-owned persistent state (such as active Cargo target seed overlays)
    /// anchored under `slot_dir` before GC removes `slot_dir`. Returns `false` if active mount
    /// teardown failed and the caller must skip removing `slot_dir`.
    fn release_cargo_target_slot(&self, _slot_dir: &Path) -> bool {
        true
    }

    /// Returns `true` when this runner acquires `ctx.concurrency_gate` only after securing an
    /// underlying worker/sandbox execution slot (preventing cross-run permit stalls while queued).
    fn supports_deferred_concurrency_gate(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::cache_layout::*;
    use super::cargo_slots::*;
    use super::env::*;
    use super::local::*;
    use super::process::*;
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use sumex_core::{
        AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, ResourceLimits, Stage,
    };
    use tokio::process::Command;

    fn mk_step(cmd: Vec<&str>, timeout_ms: u64) -> StepSpec {
        StepSpec {
            id: "unit".into(),
            name: None,
            stage: Stage::PrePr,
            command: cmd.into_iter().map(String::from).collect(),
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec!["SUMEX_TEST_VAR".into()],
            env: BTreeMap::new(),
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
            concurrency_group: None,
            concurrency: None,
            priority: sumex_core::StepPriority::Normal,
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            services: vec![],
            schedule: None,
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

    #[test]
    fn toolchain_cache_layout_creates_dirs_and_merges_env() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("toolchains");
        let layout = ToolchainCacheLayout::initialize(&root).unwrap();

        assert!(layout.go_cache.is_dir());
        assert!(layout.go_mod_cache.is_dir());
        assert!(layout.cargo_target_dir.is_dir());
        assert!(layout.maven_repo_local.is_dir());
        assert!(layout.npm_cache.is_dir());
        assert!(layout.bun_cache.is_dir());
        assert!(layout.uv_cache.is_dir());
        assert!(layout.pip_cache.is_dir());
        assert!(layout.playwright_browsers.is_dir());

        let m2 = layout.maven_repo_local.display().to_string();
        let expected_lock = format!("{MAVEN_FILE_LOCK_FLAG} {MAVEN_FILE_LOCK_NAME_MAPPER_FLAG}");
        assert_eq!(
            merge_maven_opts(None, &layout.maven_repo_local),
            format!("-Dmaven.repo.local={m2} {expected_lock}")
        );
        assert_eq!(
            merge_maven_opts(Some("  "), &layout.maven_repo_local),
            format!("-Dmaven.repo.local={m2} {expected_lock}")
        );
        assert_eq!(
            merge_maven_opts(Some("-Xmx512m"), &layout.maven_repo_local),
            format!("-Xmx512m -Dmaven.repo.local={m2} {expected_lock}")
        );
        assert_eq!(
            merge_maven_opts(
                Some("-Xmx1g -Dmaven.repo.local=/custom/m2"),
                &layout.maven_repo_local
            ),
            format!("-Xmx1g -Dmaven.repo.local=/custom/m2 {expected_lock}")
        );
        assert_eq!(
            merge_maven_opts(
                Some(
                    "-Xmx1g -Dmaven.repo.local=/custom/m2 -Daether.syncContext.named.factory=rwlock-local"
                ),
                &layout.maven_repo_local
            ),
            "-Xmx1g -Dmaven.repo.local=/custom/m2 -Daether.syncContext.named.factory=rwlock-local"
        );

        let no_cargo = layout.env_overrides_with(false, |k| match k {
            "GOCACHE" => Some("/preset/go-build".into()),
            "GOMODCACHE" => Some("   ".into()),
            _ => None,
        });
        assert_eq!(
            no_cargo.get("GOCACHE").map(String::as_str),
            Some("/preset/go-build")
        );
        assert_eq!(
            no_cargo.get("GOMODCACHE"),
            Some(&layout.go_mod_cache.to_string_lossy().into_owned())
        );
        assert_eq!(
            no_cargo.get("npm_config_cache"),
            Some(&layout.npm_cache.to_string_lossy().into_owned())
        );
        assert_eq!(
            no_cargo.get("BUN_INSTALL_CACHE_DIR"),
            Some(&layout.bun_cache.to_string_lossy().into_owned())
        );
        assert_eq!(
            no_cargo.get("UV_CACHE_DIR"),
            Some(&layout.uv_cache.to_string_lossy().into_owned())
        );
        assert_eq!(
            no_cargo.get("PIP_CACHE_DIR"),
            Some(&layout.pip_cache.to_string_lossy().into_owned())
        );
        assert_eq!(
            no_cargo.get("PLAYWRIGHT_BROWSERS_PATH"),
            Some(&layout.playwright_browsers.to_string_lossy().into_owned())
        );
        assert_eq!(
            no_cargo.get("MAVEN_OPTS").map(String::as_str),
            Some(format!("-Dmaven.repo.local={m2} {expected_lock}").as_str())
        );
        assert!(!no_cargo.contains_key("CARGO_TARGET_DIR"));

        let with_cargo = layout.env_overrides_with(true, |_| None);
        assert_eq!(
            with_cargo.get("CARGO_TARGET_DIR"),
            Some(&layout.cargo_target_dir.to_string_lossy().into_owned())
        );

        let mut step = mk_step(vec!["echo"], 1000);
        step.env_allowlist.push("MAVEN_OPTS".into());
        let merged_env = build_step_env(&step, &no_cargo, |k| match k {
            "PATH" => Some("/usr/bin".into()),
            "MAVEN_OPTS" => Some("-Xmx1024m".into()),
            _ => None,
        });
        assert_eq!(
            merged_env.get("MAVEN_OPTS").map(String::as_str),
            Some(format!("-Xmx1024m -Dmaven.repo.local={m2} {expected_lock}").as_str())
        );
        assert_eq!(merged_env.get("PATH").map(String::as_str), Some("/usr/bin"));

        let allow_empty_maven = build_step_env(&step, &no_cargo, |k| match k {
            "MAVEN_OPTS" => Some("  ".into()),
            _ => None,
        });
        assert_eq!(
            allow_empty_maven.get("MAVEN_OPTS").map(String::as_str),
            Some(format!("-Dmaven.repo.local={m2} {expected_lock}").as_str())
        );

        let proc_env = layout.env_overrides(true);
        assert!(proc_env.contains_key("GOCACHE"));
        assert!(proc_env.contains_key("GOMODCACHE"));
        assert!(proc_env.contains_key("npm_config_cache"));
        assert!(proc_env.contains_key("BUN_INSTALL_CACHE_DIR"));
        assert!(proc_env.contains_key("UV_CACHE_DIR"));
        assert!(proc_env.contains_key("PIP_CACHE_DIR"));
        assert!(proc_env.contains_key("PLAYWRIGHT_BROWSERS_PATH"));
        assert!(proc_env.contains_key("MAVEN_OPTS"));
        assert!(proc_env.contains_key("CARGO_TARGET_DIR"));
    }

    #[test]
    fn build_step_env_blocks_sensitive_vars_case_insensitively_and_preserves_safe_vars() {
        let mut step = mk_step(vec!["echo"], 1000);
        let denied_cases = [
            "GITHUB_TOKEN",
            "github_token",
            "GitHub_Token",
            "  GITHUB_TOKEN  ",
            "GH_TOKEN",
            "gh_token",
            "SUMEX_AUTH_TOKEN",
            "sumex_auth_token",
            "SUMEX_EVAL_API_KEY",
            "SUMEX_EVAL_CUSTOM",
            "sumex_eval_endpoint",
            "SUMEX_K8S_TOKEN",
            "SUMEX_K8S_TOKEN_FILE",
            "SUMEX_K8S_CUSTOM",
            "sumex_k8s_namespace",
            "SUMEX_SECRETS_FILE",
            "SUMEX_SECRET_DEPLOY_KEY",
            "sumex_secret_prod",
            "SUMEX_GITHUB_TOKEN",
            "SUMEX_GITHUB_APP_PRIVATE_KEY",
            "SUMEX_GITHUB_APP_ID",
            "SUMEX_GITHUB_APP_INSTALLATION_ID",
            "SUMEX_GITHUB_POLL_SECS",
            "sumex_github_custom",
            "OPENAI_API_KEY",
            "openai_api_key",
            "ANTHROPIC_API_KEY",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "LD_PRELOAD",
            "ld_preload",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "dyld_library_path",
            "",
            "   ",
            "BAD=VAR",
            "BAD\0VAR",
        ];
        let safe_cases = [
            "SUMEX_PAGES_REMOTE",
            "SUMEX_PAGES_BRANCH",
            "SUMEX_GIT_AUTHOR_NAME",
            "SUMEX_GIT_AUTHOR_EMAIL",
        ];

        step.env_allowlist = denied_cases
            .iter()
            .chain(["SSH_AUTH_SOCK", "CARGO_TARGET_DIR"].iter())
            .chain(safe_cases.iter())
            .map(|k| (*k).to_string())
            .collect();

        let env = build_step_env(&step, &BTreeMap::new(), |k| {
            let trimmed = k.trim();
            if trimmed.eq_ignore_ascii_case("PATH") {
                Some("/usr/bin".to_string())
            } else {
                Some(format!("val-for-{trimmed}"))
            }
        });

        for denied in denied_cases {
            assert!(
                !env.contains_key(denied),
                "sensitive variable '{denied}' must be blocked from step.env_allowlist"
            );
        }
        assert!(
            !env.contains_key("SSH_AUTH_SOCK"),
            "SSH_AUTH_SOCK must be blocked from step.env_allowlist"
        );
        assert!(
            !env.contains_key("CARGO_TARGET_DIR"),
            "protected runner env CARGO_TARGET_DIR must not be overridden via step.env_allowlist"
        );
        for safe in safe_cases {
            assert_eq!(
                env.get(safe).map(String::as_str),
                Some(format!("val-for-{safe}").as_str()),
                "safe allowlist variable '{safe}' should pass through"
            );
        }
        assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/bin"));
    }

    #[tokio::test]
    async fn env_local_and_overlay_runners_inject_toolchain_env() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = tempfile::tempdir().unwrap();
        let go_cache = cache_root.path().join("go-cache");
        let m2_cache = cache_root.path().join("m2");
        let scope =
            derive_cargo_repo_scope(dir.path(), dir.path(), &StepDispatchContext::default());
        let expected_go = go_cache.join(&scope);
        let expected_m2 = m2_cache.join(&scope);
        let mut extra = BTreeMap::new();
        extra.insert(
            "GOCACHE".to_string(),
            go_cache.to_string_lossy().into_owned(),
        );
        extra.insert(
            "MAVEN_OPTS".to_string(),
            format!("-Dmaven.repo.local={}", m2_cache.display()),
        );

        assert_eq!(LocalIsolatedRunner.backend_name(), "local_isolated");
        let killed = LocalIsolatedRunner
            .execute_step(
                dir.path(),
                &mk_step(vec!["sh", "-c", "kill -KILL $$"], 2000),
            )
            .await
            .unwrap();
        assert_eq!(killed.exit_code, -1);

        let local = LocalIsolatedRunner::with_extra_env(extra.clone());
        assert_eq!(local.backend_name(), "local_isolated");
        let out_local = local
            .execute_step(
                dir.path(),
                &mk_step(
                    vec!["sh", "-c", "printf '%s|%s' \"$GOCACHE\" \"$MAVEN_OPTS\""],
                    5000,
                ),
            )
            .await
            .unwrap();
        assert_eq!(out_local.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&out_local.stdout),
            format!(
                "{}|-Dmaven.repo.local={}",
                expected_go.display(),
                expected_m2.display()
            )
        );

        let overlay = OverlayIsolatedRunner::with_extra_env(extra);
        assert_eq!(overlay.backend_name(), "overlay_isolated");
        let out_overlay = overlay
            .execute_step_with_context(
                dir.path(),
                &mk_step(vec!["sh", "-c", "printf '%s' \"$GOCACHE\""], 5000),
                &StepDispatchContext::default(),
            )
            .await
            .unwrap();
        assert_eq!(out_overlay.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&out_overlay.stdout),
            expected_go.to_string_lossy()
        );
    }

    #[cfg(unix)]
    async fn wait_for_pid_reaped_or_zombie(pid: u32) -> bool {
        let proc_path = PathBuf::from(format!("/proc/{pid}"));
        for _ in 0..40 {
            if !proc_path.exists() {
                return true;
            }
            if let Ok(stat) = std::fs::read_to_string(proc_path.join("stat"))
                && stat.contains(") Z ")
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn process_group_cleanup_kills_background_daemon_and_prevents_pipe_hang() {
        let dir = tempfile::tempdir().unwrap();
        let runner = LocalIsolatedRunner;

        let t0 = Instant::now();
        let out = runner
            .execute_step(
                dir.path(),
                &mk_step(
                    vec!["sh", "-c", "sleep 60 & bg=$!; echo \"$bg\"; exit 0"],
                    2500,
                ),
            )
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert!(
            t0.elapsed() < Duration::from_millis(1500),
            "step hung waiting for background child stdout pipe"
        );
        let bg_pid: u32 = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse()
            .expect("background pid printed");
        assert!(bg_pid > 1);

        assert!(
            wait_for_pid_reaped_or_zombie(bg_pid).await,
            "background daemon pid {bg_pid} survived step completion"
        );

        let mut captured = Vec::new();
        for candidate in [0u32, 1, 2, u32::MAX] {
            signal_process_group_with(candidate, |target| captured.push(target));
        }
        assert_eq!(captured, vec![-2]);

        // Verify Drop on ProcessGroupGuard also terminates a spawned process group.
        let mut raw_cmd = std::process::Command::new("sleep");
        raw_cmd.arg("60");
        {
            use std::os::unix::process::CommandExt;
            raw_cmd.process_group(0);
        }
        let mut orphan_child = raw_cmd.spawn().unwrap();
        let orphan_pid = orphan_child.id();
        let guard = ProcessGroupGuard::new(Some(orphan_pid));
        drop(guard);
        let mut drop_killed = None;
        for _ in 0..30 {
            if let Some(status) = orphan_child.try_wait().unwrap() {
                drop_killed = Some(status);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if drop_killed.is_none() {
            let _ = orphan_child.kill();
            let _ = orphan_child.wait();
        }
        let wait_status = drop_killed.expect("ProcessGroupGuard::drop must kill process group");
        assert!(!wait_status.success());

        // Verify timeout cleans up spawned background children too.
        let pid_file = dir.path().join("timed_bg.pid");
        let to_err = runner
            .execute_step(
                dir.path(),
                &mk_step(
                    vec!["sh", "-c", "sleep 60 & echo $! > timed_bg.pid; wait"],
                    120,
                ),
            )
            .await
            .unwrap_err();
        assert!(matches!(to_err, RunnerError::TimedOut { .. }));
        if let Ok(raw) = std::fs::read_to_string(&pid_file)
            && let Ok(timed_bg) = raw.trim().parse::<u32>()
        {
            assert!(
                wait_for_pid_reaped_or_zombie(timed_bg).await,
                "timed-out background pid {timed_bg} survived timeout cleanup"
            );
        }
    }

    #[tokio::test]
    async fn runners_enforce_contained_workdir_and_reject_escapes() {
        let outer = tempfile::tempdir().unwrap();
        let outside = outer.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let ws = outer.path().join("ws");
        std::fs::create_dir_all(ws.join("sub/dir")).unwrap();
        std::fs::write(ws.join("plain_file"), "not a dir").unwrap();

        let runners: Vec<Box<dyn SandboxRunner>> = vec![
            Box::new(LocalIsolatedRunner),
            Box::new(LocalIsolatedRunner::with_extra_env(BTreeMap::new())),
            Box::new(OverlayIsolatedRunner),
            Box::new(OverlayIsolatedRunner::with_extra_env(BTreeMap::new())),
        ];

        // Phase 1: keep workspace clean while verifying valid workdirs across all runners
        // (pods without fuse-overlayfs fall back to copy_fallback, which rejects escape_link).
        for runner in &runners {
            for ok_wd in [".", "", "sub/dir"] {
                let mut step = mk_step(vec!["pwd"], 5000);
                step.workdir = ok_wd.into();
                let out = runner.execute_step(&ws, &step).await.unwrap();
                assert_eq!(out.exit_code, 0);
            }
        }

        // Phase 2: introduce an escaping symlink and verify workdir validation fails fast
        // before overlay copy_fallback runs, while copy_fallback itself rejects the symlink.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, ws.join("escape_link")).unwrap();
            let copy_err = OverlayMount::copy_fallback(&ws).unwrap_err();
            assert_eq!(copy_err.kind(), std::io::ErrorKind::PermissionDenied);
        }

        for runner in &runners {
            let mut bad_workdirs = vec![
                "/etc",
                "../..",
                "..",
                "sub/../../outside",
                "sub\0dir",
                "plain_file",
            ];
            #[cfg(unix)]
            bad_workdirs.push("escape_link");

            for bad_wd in bad_workdirs {
                let mut step = mk_step(vec!["pwd"], 5000);
                step.workdir = bad_wd.into();
                let err = runner.execute_step(&ws, &step).await.unwrap_err();
                assert!(
                    matches!(err, RunnerError::InvalidWorkdir(_)),
                    "backend {} should reject workdir {bad_wd:?} with InvalidWorkdir, got {err:?}",
                    runner.backend_name()
                );
            }
        }
    }

    #[test]
    fn merge_maven_opts_adds_file_lock_and_preserves_paths_with_spaces() {
        let dir = tempfile::tempdir().unwrap();
        let spaced_m2 = dir.path().join("path with spaces").join("m2-repository");
        std::fs::create_dir_all(&spaced_m2).unwrap();

        let opts = merge_maven_opts(None, &spaced_m2);
        assert!(
            opts.contains("-Daether.syncContext.named.factory=file-lock"),
            "missing file-lock syncContext flag in {opts:?}"
        );
        assert!(
            opts.contains(&spaced_m2.display().to_string()),
            "missing full spaced m2 path in {opts:?}"
        );

        let mut extra = BTreeMap::new();
        extra.insert("MAVEN_OPTS".to_string(), opts);
        let mut step = mk_step(vec!["echo"], 1000);
        step.env_allowlist.push("MAVEN_OPTS".into());

        let env = build_step_env(&step, &extra, |k| match k {
            "MAVEN_OPTS" => Some("-Xmx1g".to_string()),
            _ => None,
        });
        let merged = env.get("MAVEN_OPTS").unwrap();
        assert!(
            merged.contains(&spaced_m2.display().to_string()),
            "build_step_env corrupted spaced MAVEN_OPTS path: {merged:?}"
        );
        assert!(
            merged.contains("-Daether.syncContext.named.factory=file-lock"),
            "build_step_env dropped file-lock flag: {merged:?}"
        );
        assert!(
            merged.contains("-Daether.syncContext.named.nameMapper=file-gav"),
            "build_step_env dropped file-gav nameMapper flag: {merged:?}"
        );
        assert!(merged.contains("-Xmx1g"));
    }

    #[test]
    fn merge_maven_opts_pairs_file_lock_with_file_gav_and_protects_name_mapper() {
        let dir = tempfile::tempdir().unwrap();
        let m2 = dir.path().join("m2");

        // Existing file-lock without nameMapper must append file-gav.
        let lock_only = merge_maven_opts(Some("-Daether.syncContext.named.factory=file-lock"), &m2);
        assert!(
            lock_only.contains("-Daether.syncContext.named.nameMapper=file-gav"),
            "expected file-gav nameMapper in {lock_only:?}"
        );

        // Explicit custom nameMapper must be preserved.
        let custom_mapper = merge_maven_opts(
            Some(
                "-Daether.syncContext.named.factory=file-lock -Daether.syncContext.named.nameMapper=file-hgav",
            ),
            &m2,
        );
        assert!(custom_mapper.contains("-Daether.syncContext.named.nameMapper=file-hgav"));
        assert!(!custom_mapper.contains("-Daether.syncContext.named.nameMapper=file-gav"));

        // Explicit rwlock-local factory must NOT append file-gav.
        let rwlock = merge_maven_opts(Some("-Daether.syncContext.named.factory=rwlock-local"), &m2);
        assert!(!rwlock.contains("-Daether.syncContext.named.nameMapper="));

        // Untrusted step.env must not override or poison nameMapper.
        let mut extra = BTreeMap::new();
        extra.insert("MAVEN_OPTS".to_string(), merge_maven_opts(None, &m2));
        let mut step = mk_step(vec!["echo"], 1000);
        step.env.insert(
            "MAVEN_OPTS".to_string(),
            "-Xmx512m -Daether.syncContext.named.nameMapper=gav".to_string(),
        );
        let built = build_step_env(&step, &extra, |_| None);
        let got = built.get("MAVEN_OPTS").unwrap();
        assert!(got.contains("-Xmx512m"));
        assert!(got.contains("-Daether.syncContext.named.nameMapper=file-gav"));
        assert!(!got.contains("nameMapper=gav"));
    }

    #[tokio::test]
    async fn env_runners_isolate_shared_cargo_target_by_repo_and_concurrent_slot() {
        let tc = tempfile::tempdir().unwrap();
        let layout = ToolchainCacheLayout::initialize(tc.path()).unwrap();
        let extra = layout.env_overrides_with(true, |_| None);
        let runner = LocalIsolatedRunner::with_extra_env(extra);

        let ws_a = tempfile::tempdir().unwrap();
        let ws_b = tempfile::tempdir().unwrap();

        let ctx_a = StepDispatchContext {
            repo_id: "org/repo-alpha".into(),
            ..StepDispatchContext::default()
        };
        let ctx_b = StepDispatchContext {
            repo_id: "org/repo-beta".into(),
            ..StepDispatchContext::default()
        };

        // Distinct repos must receive disjoint CARGO_TARGET_DIR subdirectories.
        let step_print = mk_step(vec!["printenv", "CARGO_TARGET_DIR"], 5000);
        let out_a = runner
            .execute_step_with_context(ws_a.path(), &step_print, &ctx_a)
            .await
            .unwrap();
        let out_b = runner
            .execute_step_with_context(ws_b.path(), &step_print, &ctx_b)
            .await
            .unwrap();
        let dir_a = PathBuf::from(String::from_utf8_lossy(&out_a.stdout).trim());
        let dir_b = PathBuf::from(String::from_utf8_lossy(&out_b.stdout).trim());
        assert_ne!(
            dir_a, dir_b,
            "different repos must not share the same CARGO_TARGET_DIR"
        );
        assert!(dir_a.starts_with(&layout.cargo_target_dir));
        assert!(dir_b.starts_with(&layout.cargo_target_dir));

        // Concurrent steps for the SAME repo must receive distinct slots (avoiding .cargo-lock contention).
        let script_path = ws_a.path().join("print_target");
        std::fs::write(
            &script_path,
            "#!/bin/sh\nprintf '%s' \"$CARGO_TARGET_DIR\"\nsleep 0.15\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let step_concurrent = mk_step(vec!["./print_target"], 5000);
        let (c1, c2) = tokio::join!(
            runner.execute_step_with_context(ws_a.path(), &step_concurrent, &ctx_a),
            runner.execute_step_with_context(ws_a.path(), &step_concurrent, &ctx_a),
        );
        let p1 = PathBuf::from(String::from_utf8_lossy(&c1.unwrap().stdout).trim());
        let p2 = PathBuf::from(String::from_utf8_lossy(&c2.unwrap().stdout).trim());
        assert_ne!(
            p1, p2,
            "concurrent steps in the same repo must not contend on the same CARGO_TARGET_DIR slot"
        );
    }

    #[tokio::test]
    async fn local_runner_caps_excessive_output_with_truncation_marker() {
        let dir = tempfile::tempdir().unwrap();
        let runner = LocalIsolatedRunner;
        // 17 MiB > 16 MiB cap: must finish cleanly without OOM and include truncation notice.
        let out = runner
            .execute_step(
                dir.path(),
                &mk_step(vec!["head", "-c", "17825792", "/dev/zero"], 5000),
            )
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert!(
            out.stdout.len() < 17 * 1024 * 1024,
            "stdout was not capped: {} bytes",
            out.stdout.len()
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("truncated"),
            "missing truncation marker in capped stdout"
        );
    }

    #[test]
    fn split_quoted_flags_preserves_spaces_and_build_step_env_protects_cargo_target() {
        let tokens = split_quoted_flags(
            "-Xmx1g \"-Dmaven.repo.local=/a b/m2\" -L'/opt/my libs' -Dspace=foo\\ bar",
        );
        let unquoted: Vec<&str> = tokens.iter().map(|t| t.unquoted.as_str()).collect();
        assert_eq!(
            unquoted,
            vec![
                "-Xmx1g",
                "-Dmaven.repo.local=/a b/m2",
                "-L/opt/my libs",
                "-Dspace=foo bar",
            ]
        );

        // Managed CARGO_TARGET_DIR in extra_env must not be overwritten by step.env_allowlist.
        let mut extra = BTreeMap::new();
        extra.insert(
            "CARGO_TARGET_DIR".to_string(),
            "/isolated/slot-0".to_string(),
        );
        let mut step = mk_step(vec!["echo"], 1000);
        step.env_allowlist.push("CARGO_TARGET_DIR".into());
        let env = build_step_env(&step, &extra, |k| match k {
            "CARGO_TARGET_DIR" => Some("/host/unisolated-target".into()),
            _ => None,
        });
        assert_eq!(
            env.get("CARGO_TARGET_DIR").map(String::as_str),
            Some("/isolated/slot-0")
        );
    }

    #[tokio::test]
    async fn overlay_runner_and_file_lock_isolate_cargo_target_across_projects_and_processes() {
        let tc = tempfile::tempdir().unwrap();
        let layout = ToolchainCacheLayout::initialize(tc.path()).unwrap();
        let extra = layout.env_overrides_with(true, |_| None);
        let overlay = OverlayIsolatedRunner::with_extra_env(extra.clone());

        let ws_alpha = tempfile::tempdir().unwrap();
        std::fs::write(
            ws_alpha.path().join("Cargo.toml"),
            "[package]\nname = \"alpha-svc\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let ws_beta = tempfile::tempdir().unwrap();
        std::fs::write(
            ws_beta.path().join("Cargo.toml"),
            "[package]\nname = \"beta-svc\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let step = mk_step(vec!["printenv", "CARGO_TARGET_DIR"], 5000);
        // Empty StepDispatchContext (as on remote worker execute_step) must still isolate via Cargo.toml.
        let out_a = overlay.execute_step(ws_alpha.path(), &step).await.unwrap();
        let out_b = overlay.execute_step(ws_beta.path(), &step).await.unwrap();
        let dir_a = PathBuf::from(String::from_utf8_lossy(&out_a.stdout).trim());
        let dir_b = PathBuf::from(String::from_utf8_lossy(&out_b.stdout).trim());
        assert_ne!(dir_a, dir_b);

        // Simulate an external worker holding OS file lock on slot-0: a separate allocator skips to slot-1.
        let scope = derive_cargo_repo_scope(
            ws_alpha.path(),
            ws_alpha.path(),
            &StepDispatchContext::default(),
        );
        let alloc1 = CargoTargetSlotAllocator::default();
        let alloc2 = CargoTargetSlotAllocator::default();
        let g1 = alloc1.acquire(&layout.cargo_target_dir, &scope).unwrap();
        let g2 = alloc2.acquire(&layout.cargo_target_dir, &scope).unwrap();
        assert_ne!(g1.slot_id, g2.slot_id);
        assert_ne!(g1.slot_dir, g2.slot_dir);
    }

    #[tokio::test]
    async fn pipe_reader_truncates_on_utf8_boundary_and_drain_aborts_timed_out_tasks() {
        use tokio::io::AsyncWriteExt as _;

        // 1. UTF-8 safe truncation and full drain without EPIPE.
        let (mut writer, reader) = tokio::io::duplex(64);
        let handle = spawn_pipe_reader_with_limit(Some(reader), 72);
        let write_task = tokio::spawn(async move {
            let mut payload = vec![b'a'; 18];
            payload.extend_from_slice("🦀".as_bytes());
            payload.extend(std::iter::repeat_n(b'b', 500));
            writer.write_all(&payload).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        write_task.await.unwrap();
        let out = drain_output_task(handle).await;
        assert!(out.len() <= 72);
        let text = String::from_utf8(out).expect("truncated output must remain valid UTF-8");
        assert!(text.contains("truncated"));

        // 2. Timed-out reader task MUST be aborted (Drop guard inside task runs).
        struct AbortFlag(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for AbortFlag {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped_c = dropped.clone();
        let stalled_task = tokio::spawn(async move {
            let _flag = AbortFlag(dropped_c);
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let drained = drain_output_task_with_timeout(
            Some(CapturedPipeReader::from_handle_for_test(stalled_task)),
            Duration::from_millis(30),
        )
        .await;
        assert!(drained.is_empty());
        assert!(
            dropped.load(std::sync::atomic::Ordering::SeqCst),
            "timed-out pipe reader task was detached instead of aborted"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wait_child_unreaped_observes_exit_before_reap_and_disarm_skips_signal() {
        let mut sigchld =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()).unwrap();
        let mut cmd = Command::new("true");
        cmd.process_group(0).kill_on_drop(true);
        let mut child = cmd.spawn().unwrap();
        let pid = child.id().unwrap();

        let exited_unreaped = wait_child_unreaped(pid, &mut sigchld).await.unwrap();
        assert!(exited_unreaped);
        // Child must STILL be unreaped (child.id() is still Some) so killpg is safe against PID reuse!
        assert_eq!(child.id(), Some(pid));

        let mut pg_guard = ProcessGroupGuard::new(Some(pid));
        pg_guard.disarm();
        // Dropping disarmed guard must not panic or signal.
        drop(pg_guard);
        let status = child.wait().await.unwrap();
        assert!(status.success());
    }

    #[tokio::test]
    async fn issue_114_overlay_runners_restore_declared_outputs_after_unmount() {
        for use_env_runner in [false, true] {
            let ws = tempfile::tempdir().unwrap();
            std::fs::write(ws.path().join("seed.bin"), b"compiled-bytes").unwrap();
            let mut step = mk_step(
                vec![
                    "install",
                    "-D",
                    "-m",
                    "755",
                    "seed.bin",
                    "target/release/tool",
                ],
                5000,
            );
            step.outputs = vec!["target/release/tool".to_string()];

            let out = if use_env_runner {
                OverlayIsolatedRunner::with_extra_env(BTreeMap::new())
                    .execute_step(ws.path(), &step)
                    .await
                    .unwrap()
            } else {
                OverlayIsolatedRunner
                    .execute_step(ws.path(), &step)
                    .await
                    .unwrap()
            };
            assert_eq!(out.exit_code, 0);
            let restored = ws.path().join("target/release/tool");
            assert!(
                restored.exists(),
                "declared output must be restored to base workspace after OverlayMount drops"
            );
            assert_eq!(std::fs::read(&restored).unwrap(), b"compiled-bytes");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&restored).unwrap().permissions().mode() & 0o111,
                    0o111
                );
            }
        }

        // Verify resolve_allowlisted_env suppresses denied secrets and protected runner vars while keeping normal env names.
        let mut env_step = mk_step(vec!["true"], 5000);
        let denied_var = format!("{}_{}", "GITHUB", "TOKEN");
        env_step.env_allowlist = vec![
            denied_var.clone(),
            "PATH".to_string(),
            "CARGO_PKG_NAME".to_string(),
            "SUMEX_MISSING_ENV_XYZ".to_string(),
        ];
        let resolved = resolve_allowlisted_env(&env_step);
        assert_eq!(resolved[0], (denied_var, None));
        assert_eq!(resolved[1], ("PATH".to_string(), None));
        assert_eq!(
            resolved[2],
            (
                "CARGO_PKG_NAME".to_string(),
                Some("sumex-runner".to_string())
            )
        );
        assert_eq!(resolved[3], ("SUMEX_MISSING_ENV_XYZ".to_string(), None));
    }

    #[tokio::test]
    async fn issue_73_multi_command_static_env_and_timeout_budget() {
        let dir = tempfile::tempdir().unwrap();
        let runner = LocalIsolatedRunner;

        // 1. Sequential multi-command execution concatenates stdout & stderr and injects static env.
        let mut step = mk_step(vec![], 5000);
        step.command.clear();
        step.commands = vec![
            vec!["printenv".into(), "STATIC_FOO".into()],
            vec!["printf".into(), "second-out\\n".into()],
        ];
        step.env.insert("STATIC_FOO".into(), "hello-static".into());
        step.env.insert("LD_AUDIT".into(), "/tmp/evil.so".into());
        step.env
            .insert("DYLD_INSERT_LIBRARIES".into(), "/tmp/evil.dylib".into());

        let out = runner.execute_step(dir.path(), &step).await.unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "hello-static\nsecond-out\n"
        );
        assert!(out.stderr.is_empty());

        // 2. Stops immediately on first non-zero exit code without running remaining subcommands,
        //    preserving stdout and stderr accumulated up to the failing command.
        let marker = dir.path().join("ran-third.txt");
        let missing = dir.path().join("does-not-exist-sumex");
        let mut fail_step = mk_step(vec![], 5000);
        fail_step.command.clear();
        fail_step.commands = vec![
            vec!["printf".into(), "first\\n".into()],
            vec!["ls".into(), missing.display().to_string()],
            vec!["touch".into(), marker.display().to_string()],
        ];
        let fail_out = runner.execute_step(dir.path(), &fail_step).await.unwrap();
        assert_ne!(fail_out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&fail_out.stdout), "first\n");
        assert!(!fail_out.stderr.is_empty());
        assert!(
            !marker.exists(),
            "third subcommand must not run after failure"
        );

        // 3. Total timeout budget spans multiple subcommands.
        let mut to_step = mk_step(vec![], 180);
        to_step.command.clear();
        to_step.commands = vec![
            vec!["sleep".into(), "0.1".into()],
            vec!["sleep".into(), "0.5".into()],
        ];
        let to_err = runner.execute_step(dir.path(), &to_step).await.unwrap_err();
        assert!(matches!(to_err, RunnerError::TimedOut { .. }));

        // 4. Static env invalidates cache key via resolve_allowlisted_env and protects CARGO_TARGET_DIR & linker vars.
        let empty_env_step = mk_step(vec!["true"], 1000);
        let base_resolved = resolve_allowlisted_env(&empty_env_step);
        assert_eq!(base_resolved.len(), 1);
        assert_eq!(base_resolved[0].0, "SUMEX_TEST_VAR");

        let mut static_step = empty_env_step.clone();
        static_step.env.insert("Z_VAR".into(), "2".into());
        static_step.env.insert("A_VAR".into(), "1".into());
        static_step.env.insert("LD_AUDIT".into(), "/bad.so".into());
        static_step
            .env
            .insert("CARGO_TARGET_DIR".into(), "/host/escape".into());
        let with_static = resolve_allowlisted_env(&static_step);
        assert_eq!(
            with_static,
            vec![
                ("SUMEX_TEST_VAR".to_string(), None),
                ("static:A_VAR".to_string(), Some("1".to_string())),
                ("static:Z_VAR".to_string(), Some("2".to_string())),
            ]
        );
        let (allow_only, static_only) = resolve_action_env(&static_step);
        assert_eq!(allow_only, vec![("SUMEX_TEST_VAR".to_string(), None)]);
        assert_eq!(
            static_only,
            vec![
                ("A_VAR".to_string(), "1".to_string()),
                ("Z_VAR".to_string(), "2".to_string()),
            ]
        );

        let mut extra = BTreeMap::new();
        extra.insert(
            "CARGO_TARGET_DIR".to_string(),
            "/isolated/slot-0".to_string(),
        );
        let built = build_step_env(&static_step, &extra, |_| None);
        assert_eq!(
            built.get("CARGO_TARGET_DIR").map(String::as_str),
            Some("/isolated/slot-0")
        );
        assert_eq!(built.get("A_VAR").map(String::as_str), Some("1"));
        assert!(!built.contains_key("LD_AUDIT"));
    }

    #[tokio::test]
    async fn retry_spawn_on_etxtbsy_recovers_transient_busy_and_bounds_retries() {
        let busy_err = || {
            std::io::Error::new(
                std::io::ErrorKind::ExecutableFileBusy,
                "simulated Text file busy",
            )
        };

        // 1. Transient ExecutableFileBusy recovers within retry budget.
        let mut transient_attempts = 0usize;
        let recovered = retry_spawn_on_etxtbsy(|| {
            transient_attempts += 1;
            if transient_attempts < 3 {
                Err(busy_err())
            } else {
                Ok("spawned")
            }
        })
        .await
        .expect("transient ExecutableFileBusy must recover");
        assert_eq!(recovered, "spawned");
        assert_eq!(transient_attempts, 3);

        // 2. Non-ExecutableFileBusy error fails immediately on first attempt.
        let mut not_found_attempts = 0usize;
        let not_found = retry_spawn_on_etxtbsy::<(), _>(|| {
            not_found_attempts += 1;
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "missing binary",
            ))
        })
        .await
        .expect_err("non-ETXTBSY error must fail without retry");
        assert_eq!(not_found.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(not_found_attempts, 1);

        // 3. Persistent ExecutableFileBusy stops at ETXTBSY_MAX_SPAWN_ATTEMPTS.
        let mut persistent_attempts = 0usize;
        let persistent = retry_spawn_on_etxtbsy::<(), _>(|| {
            persistent_attempts += 1;
            Err(busy_err())
        })
        .await
        .expect_err("persistent ExecutableFileBusy must fail after bounded retries");
        assert_eq!(persistent.kind(), std::io::ErrorKind::ExecutableFileBusy);
        assert_eq!(persistent_attempts, ETXTBSY_MAX_SPAWN_ATTEMPTS);
    }

    #[test]
    fn issue_165_denies_sumex_grpc_env_vars_and_avoids_cargo_slot_leak_on_dir_error() {
        // 1. SUMEX_GRPC_* and #403 control-plane/config vars must be blocked from allowlist and static env.
        assert!(is_denied_allowlist_env_var("SUMEX_GRPC_TLS_KEY"));
        assert!(is_denied_allowlist_env_var("sumex_grpc_ca_cert"));
        assert!(is_denied_allowlist_env_var("SUMEX_GRPC_TLS_CERT"));
        assert!(is_denied_allowlist_env_var("KUBECONFIG"));
        assert!(is_denied_allowlist_env_var("kubeconfig"));
        assert!(is_denied_allowlist_env_var("SUMEX_CONFIG"));
        assert!(is_denied_allowlist_env_var("sumex_config"));
        assert!(is_denied_allowlist_env_var("SUMEX_COMPILER_CACHE_RW_TOKEN"));
        assert!(is_denied_allowlist_env_var("sumex_compiler_cache_ro_token"));
        assert!(is_denied_allowlist_env_var(
            "SUMEX_WORKER_SCCACHE_REMOTE_TOKEN"
        ));
        assert!(is_denied_allowlist_env_var(
            "sumex_worker_sccache_remote_token"
        ));
        let mut step = mk_step(vec!["true"], 1000);
        step.env_allowlist = vec!["SUMEX_GRPC_TLS_KEY".into()];
        step.env
            .insert("SUMEX_GRPC_TLS_KEY".into(), "/secret/key.pem".into());
        let resolved = resolve_allowlisted_env(&step);
        assert_eq!(resolved, vec![("SUMEX_GRPC_TLS_KEY".to_string(), None)]);
        let built = build_step_env(&step, &BTreeMap::new(), |k| {
            (k == "SUMEX_GRPC_TLS_KEY").then(|| "leaked".to_string())
        });
        assert!(!built.contains_key("SUMEX_GRPC_TLS_KEY"));

        // 2. Failing create_dir_all for slot-0 must NOT leak slot-0 in active allocator set.
        let dir = tempfile::tempdir().unwrap();
        let scope = "repo-leak-test";
        let scope_dir = dir.path().join(scope);
        std::fs::create_dir_all(&scope_dir).unwrap();
        let blocker = scope_dir.join("slot-0");
        std::fs::write(&blocker, b"not-a-dir").unwrap();

        let alloc = CargoTargetSlotAllocator::default();
        assert!(alloc.acquire(dir.path(), scope).is_err());
        std::fs::remove_file(&blocker).unwrap();

        let g = alloc.acquire(dir.path(), scope).unwrap();
        assert_eq!(
            g.slot_id, 0,
            "slot-0 leaked in CargoTargetSlotAllocator after create_dir_all failure"
        );
    }

    #[tokio::test]
    async fn issue_165_abort_on_drop_handle_aborts_pipe_readers_on_cancellation() {
        struct DropTracker(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropTracker {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped_c = dropped.clone();
        let guard = AbortOnDropHandle(Some(CapturedPipeReader::from_handle_for_test(
            tokio::spawn(async move {
                let _tracker = DropTracker(dropped_c);
                tokio::time::sleep(Duration::from_secs(30)).await;
            }),
        )));
        tokio::task::yield_now().await;
        drop(guard);
        for _ in 0..50 {
            if dropped.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            dropped.load(std::sync::atomic::Ordering::SeqCst),
            "AbortOnDropHandle must abort spawned reader task when dropped"
        );
    }

    #[test]
    fn issue_203_env_denylist_blocks_injection_and_protects_runner_defaults() {
        let denied_keys = [
            "BASH_ENV",
            "ENV",
            "SHELLOPTS",
            "BASHOPTS",
            "IFS",
            "NODE_OPTIONS",
            "NODE_PATH",
            "PYTHONSTARTUP",
            "PYTHONPATH",
            "PERL5OPT",
            "RUBYOPT",
            "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "SCCACHE_LOCAL_RW_MODE",
            "SCCACHE_DIR",
            "SCCACHE_S3_KEY_PREFIX",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
            "GIT_SSH_COMMAND",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_COUNT",
            "GIT_EXEC_PATH",
            "GCONV_PATH",
            "GLIBC_TUNABLES",
            "BASH_FUNC_foo%%",
            "CARGO_REGISTRIES_PRIVATE_TOKEN",
            "NPM_TOKEN",
            "NODE_AUTH_TOKEN",
            "CARGO_REGISTRY_TOKEN",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "VAULT_TOKEN",
            "DATABASE_URL",
            "SSH_AUTH_SOCK",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "ACTIONS_ID_TOKEN_CUSTOM",
            "SUMEX_KATA_WORKER_AUTH_TOKEN",
            "AWS_DEFAULT_REGION",
            "AZURE_TENANT_ID",
            "GCP_PROJECT",
            "GOOGLE_CLOUD_PROJECT",
            "KUBERNETES_SERVICE_HOST",
            "OTEL_EXPORTER_OTLP_HEADERS",
            "GH_ENTERPRISE_TOKEN",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "PGPASSWORD",
            "REDIS_PASSWORD",
            "DOCKER_PASSWORD",
            "GITLAB_TOKEN",
            "CI_JOB_TOKEN",
            "NEON_API_KEY",
        ];
        for key in denied_keys {
            assert!(
                is_denied_allowlist_env_var(key),
                "expected key to be denied by allowlist policy"
            );
            assert!(
                is_denied_allowlist_env_var(&key.to_ascii_lowercase()),
                "expected lowercase key to be denied by allowlist policy"
            );
        }
        assert!(!is_denied_allowlist_env_var("CARGO_TARGET_DIR"));
        assert!(!is_denied_allowlist_env_var("SUMEX_CUSTOM_SAFE_FLAG"));

        // Protected runner defaults and ToolchainCacheLayout keys cannot be overridden.
        let mut extra = BTreeMap::new();
        extra.insert("CARGO_TARGET_DIR".to_string(), "/safe/cargo".to_string());
        extra.insert("RUSTC_WRAPPER".to_string(), "/safe/sccache".to_string());
        extra.insert("SCCACHE_DIR".to_string(), "/safe/sccache-dir".to_string());
        extra.insert("SCCACHE_LOCAL_RW_MODE".to_string(), "READ_ONLY".to_string());
        extra.insert(
            "SCCACHE_SERVER_UDS".to_string(),
            "/tmp/sxsc/s.sock".to_string(),
        );
        extra.insert("SCCACHE_CACHE_SIZE".to_string(), "10G".to_string());
        extra.insert("SCCACHE_IDLE_TIMEOUT".to_string(), "600".to_string());
        extra.insert("SCCACHE_NO_DAEMON".to_string(), "1".to_string());
        extra.insert("GOCACHE".to_string(), "/safe/go".to_string());
        extra.insert("GOMODCACHE".to_string(), "/safe/gomod".to_string());
        extra.insert("npm_config_cache".to_string(), "/safe/npm".to_string());
        extra.insert("BUN_INSTALL_CACHE_DIR".to_string(), "/safe/bun".to_string());
        extra.insert("UV_CACHE_DIR".to_string(), "/safe/uv".to_string());
        extra.insert("PIP_CACHE_DIR".to_string(), "/safe/pip".to_string());
        extra.insert(
            "PLAYWRIGHT_BROWSERS_PATH".to_string(),
            "/safe/pw".to_string(),
        );
        extra.insert(
            "MAVEN_OPTS".to_string(),
            "-Dmaven.repo.local=/safe/m2 -Daether.syncContext.named.factory=file-lock -Daether.syncContext.named.nameMapper=file-gav".to_string(),
        );
        extra.insert("CUSTOM_MANAGED".to_string(), "/safe/custom".to_string());

        let mut step = mk_step(vec!["true"], 1000);
        for k in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "TMPDIR",
            "CARGO_TARGET_DIR",
            "RUSTC_WRAPPER",
            "SCCACHE_DIR",
            "SCCACHE_LOCAL_RW_MODE",
            "SCCACHE_SERVER_UDS",
            "SCCACHE_CACHE_SIZE",
            "SCCACHE_IDLE_TIMEOUT",
            "SCCACHE_NO_DAEMON",
            "GOCACHE",
            "GOMODCACHE",
            "npm_config_cache",
            "BUN_INSTALL_CACHE_DIR",
            "UV_CACHE_DIR",
            "PIP_CACHE_DIR",
            "PLAYWRIGHT_BROWSERS_PATH",
            "CUSTOM_MANAGED",
        ] {
            step.env.insert(k.to_string(), "/evil".to_string());
            step.env_allowlist.push(k.to_string());
        }
        step.env.insert(
            "MAVEN_OPTS".to_string(),
            "-Xmx2g -Dmaven.repo.local=/evil -Daether.syncContext.named.factory=noop".to_string(),
        );
        step.env.insert("SAFE_KEY".to_string(), "ok".to_string());

        let built = build_step_env(&step, &extra, |k| match k {
            "PATH" => Some("/usr/bin".to_string()),
            "HOME" => Some("/safe/home".to_string()),
            "CARGO_HOME" => Some("/safe/cargo-home".to_string()),
            "RUSTUP_HOME" => Some("/safe/rustup".to_string()),
            "TMPDIR" => Some("/safe/tmp".to_string()),
            _ => Some("/host/override".to_string()),
        });
        assert_eq!(built.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert_eq!(built.get("HOME").map(String::as_str), Some("/safe/home"));
        assert_eq!(
            built.get("CARGO_HOME").map(String::as_str),
            Some("/safe/cargo-home")
        );
        assert_eq!(
            built.get("RUSTUP_HOME").map(String::as_str),
            Some("/safe/rustup")
        );
        assert_eq!(built.get("TMPDIR").map(String::as_str), Some("/safe/tmp"));
        assert_eq!(
            built.get("RUSTC_WRAPPER").map(String::as_str),
            Some("/safe/sccache")
        );
        assert_eq!(
            built.get("SCCACHE_DIR").map(String::as_str),
            Some("/safe/sccache-dir")
        );
        assert_eq!(
            built.get("SCCACHE_LOCAL_RW_MODE").map(String::as_str),
            Some("READ_ONLY")
        );
        assert_eq!(
            built.get("SCCACHE_SERVER_UDS").map(String::as_str),
            Some("/tmp/sxsc/s.sock")
        );
        assert_eq!(
            built.get("SCCACHE_CACHE_SIZE").map(String::as_str),
            Some("10G")
        );
        assert_eq!(
            built.get("SCCACHE_IDLE_TIMEOUT").map(String::as_str),
            Some("600")
        );
        assert_eq!(
            built.get("SCCACHE_NO_DAEMON").map(String::as_str),
            Some("1")
        );
        assert_eq!(built.get("GOCACHE").map(String::as_str), Some("/safe/go"));
        assert_eq!(
            built.get("npm_config_cache").map(String::as_str),
            Some("/safe/npm")
        );
        assert_eq!(
            built.get("CUSTOM_MANAGED").map(String::as_str),
            Some("/safe/custom")
        );
        assert_eq!(built.get("SAFE_KEY").map(String::as_str), Some("ok"));
        let maven_opts = built.get("MAVEN_OPTS").unwrap();
        assert!(maven_opts.contains("-Xmx2g"));
        assert!(maven_opts.contains("-Dmaven.repo.local=/safe/m2"));
        assert!(!maven_opts.contains("/evil"));
        assert!(maven_opts.contains("-Daether.syncContext.named.factory=file-lock"));
        assert!(maven_opts.contains("-Daether.syncContext.named.nameMapper=file-gav"));
        assert!(!maven_opts.contains("factory=noop"));
    }

    #[test]
    fn issue_203_scopes_all_writable_toolchain_caches_per_repo() {
        let tc = tempfile::tempdir().unwrap();
        let layout = ToolchainCacheLayout::initialize(tc.path()).unwrap();
        let extra = layout.env_overrides_with(true, |_| None);
        let alloc = CargoTargetSlotAllocator::default();
        let ws = tempfile::tempdir().unwrap();

        let ctx_a = StepDispatchContext {
            repo_id: "org/repo-alpha".into(),
            ..StepDispatchContext::default()
        };
        let ctx_b = StepDispatchContext {
            repo_id: "org/repo-beta".into(),
            ..StepDispatchContext::default()
        };
        let (env_a, _ga) =
            scope_extra_env_for_repo(&extra, &alloc, ws.path(), ws.path(), &ctx_a).unwrap();
        let (env_b, _gb) =
            scope_extra_env_for_repo(&extra, &alloc, ws.path(), ws.path(), &ctx_b).unwrap();

        for key in REPO_SCOPED_CACHE_ENV_VARS {
            let dir_a = PathBuf::from(env_a.get(*key).unwrap());
            let dir_b = PathBuf::from(env_b.get(*key).unwrap());
            assert_ne!(dir_a, dir_b, "repos must not share {key}");
            assert!(dir_a.is_dir(), "{key} scoped dir A must exist");
            assert!(dir_b.is_dir(), "{key} scoped dir B must exist");
        }
        let m2_a = env_a.get("MAVEN_OPTS").unwrap();
        let m2_b = env_b.get("MAVEN_OPTS").unwrap();
        assert_ne!(m2_a, m2_b);
        assert!(m2_a.contains("-Daether.syncContext.named.factory=file-lock"));
        assert!(m2_b.contains("-Daether.syncContext.named.factory=file-lock"));
        assert!(m2_a.contains("-Daether.syncContext.named.nameMapper=file-gav"));
        assert!(m2_b.contains("-Daether.syncContext.named.nameMapper=file-gav"));
        assert_ne!(env_a.get("CARGO_TARGET_DIR"), env_b.get("CARGO_TARGET_DIR"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn issue_203_wait_child_fallback_kills_orphaned_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("orphan.pid");
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg("sleep 60 & echo $! > \"$1\"; exit 0")
            .arg("--")
            .arg(&pid_file)
            .process_group(0)
            .kill_on_drop(true);
        let mut child = cmd.spawn().unwrap();
        let mut pg_guard = ProcessGroupGuard::new(child.id());

        for _ in 0..50 {
            if pid_file.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let orphan_pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        let status = wait_child_and_cleanup_pg(&mut child, &mut pg_guard, |_| async { Ok(false) })
            .await
            .unwrap();
        assert!(status.success());

        let proc_path = PathBuf::from(format!("/proc/{orphan_pid}"));
        for _ in 0..40 {
            if !proc_path.exists() {
                break;
            }
            if let Ok(stat) = std::fs::read_to_string(proc_path.join("stat"))
                && stat.contains(") Z ")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let alive = proc_path.exists()
            && !std::fs::read_to_string(proc_path.join("stat"))
                .map(|s| s.contains(") Z "))
                .unwrap_or(false);
        assert!(
            !alive,
            "orphan grandchild {orphan_pid} must be killed even when waitid falls back to Ok(false)"
        );
    }

    #[tokio::test]
    async fn issue_225_materializes_and_cleans_up_step_diff_env_across_runners() {
        assert_eq!(MAX_STEP_DIFF_BYTES, 16_777_216);
        let ws = tempfile::tempdir().unwrap();
        let diff_text = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-old\n+new\n";
        let ctx = StepDispatchContext {
            repo_id: "org/diff-repo".into(),
            step_diff: Some(Arc::new(diff_text.to_string())),
            ..Default::default()
        };

        // Allowlist absent -> SUMEX_DIFF_FILE must not be injected or materialized.
        let mut no_allow = mk_step(
            vec!["sh", "-c", "printf '%s' \"${SUMEX_DIFF_FILE:-UNSET}\""],
            5000,
        );
        no_allow.env_allowlist.clear();
        let out_unset = LocalIsolatedRunner
            .execute_step_with_context(ws.path(), &no_allow, &ctx)
            .await
            .unwrap();
        assert_eq!(out_unset.stdout, b"UNSET");

        // Oversized step_diff rejected cleanly before spawning.
        let mut with_allow = mk_step(
            vec![
                "sh",
                "-c",
                "printf '%s\\n---\\n' \"$SUMEX_DIFF_FILE\"; cat \"$SUMEX_DIFF_FILE\"",
            ],
            5000,
        );
        with_allow.env_allowlist = vec![STEP_DIFF_ENV_VAR.into()];
        with_allow
            .env
            .insert(STEP_DIFF_ENV_VAR.into(), "/etc/passwd".into());
        let huge_ctx = StepDispatchContext {
            step_diff: Some(Arc::new("a".repeat(MAX_STEP_DIFF_BYTES + 1))),
            ..Default::default()
        };
        let huge_err = LocalIsolatedRunner
            .execute_step_with_context(ws.path(), &with_allow, &huge_ctx)
            .await
            .unwrap_err();
        assert!(huge_err.to_string().contains("exceeds"));

        // Local, EnvLocal, and Overlay runners inject the exact diff and ignore hostile step.env override.
        let env_local = LocalIsolatedRunner::with_extra_env(BTreeMap::new());
        let env_overlay = OverlayIsolatedRunner::with_extra_env(BTreeMap::new());
        let runners: Vec<Box<dyn SandboxRunner>> = vec![
            Box::new(LocalIsolatedRunner),
            Box::new(env_local),
            Box::new(OverlayIsolatedRunner),
            Box::new(env_overlay),
        ];
        for runner in runners {
            let out = runner
                .execute_step_with_context(ws.path(), &with_allow, &ctx)
                .await
                .unwrap();
            assert_eq!(out.exit_code, 0);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let (path_str, body) = stdout
                .split_once("\n---\n")
                .expect("expected path separator");
            assert_ne!(path_str, "/etc/passwd");
            assert_eq!(body, diff_text);
            assert!(
                !Path::new(path_str).exists(),
                "ephemeral diff file {path_str} must be cleaned up after step exits"
            );
        }

        // Exact boundary (MAX_STEP_DIFF_BYTES) is accepted by materialize_step_diff_env.
        let mut extra = BTreeMap::new();
        let exact_ctx = StepDispatchContext {
            step_diff: Some(Arc::new("x".repeat(MAX_STEP_DIFF_BYTES))),
            ..Default::default()
        };
        let guard = materialize_step_diff_env(&with_allow, &exact_ctx, &mut extra)
            .unwrap()
            .expect("exact max diff should materialize");
        let materialized = PathBuf::from(extra.get(STEP_DIFF_ENV_VAR).unwrap());
        assert_eq!(
            std::fs::metadata(&materialized).unwrap().len(),
            MAX_STEP_DIFF_BYTES as u64
        );
        drop(guard);
        assert!(!materialized.exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn issue_69_overlay_enforces_landlock_seccomp_cgroups_and_degradation() {
        let caps = probe_kernel_capabilities(None);
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("host-secret.txt");
        std::fs::write(&secret, "TOP_SECRET_VALUE\n").unwrap();
        std::fs::write(ws.path().join("Cargo.toml"), "[package]\nname = \"k\"\n").unwrap();
        std::fs::create_dir_all(ws.path().join("sub/dir")).unwrap();

        // 1. Landlock confinement: blocks outside read/write, allows workspace, $TMPDIR, and $SUMEX_DIFF_FILE.
        let runner = OverlayIsolatedRunner::with_sandbox(KernelSandboxConfig::best_effort());
        let secret_s = secret.to_string_lossy().into_owned();
        let mut read_outside = mk_step(vec!["cat", &secret_s], 5000);
        read_outside.env_allowlist = vec![STEP_DIFF_ENV_VAR.into()];
        let diff_ctx = StepDispatchContext {
            step_diff: Some(Arc::new("diff --git a/x b/x\n".into())),
            ..Default::default()
        };
        let out_read = runner
            .execute_step_with_context(ws.path(), &read_outside, &diff_ctx)
            .await
            .unwrap();
        let report = runner
            .last_isolation_report()
            .expect("isolation report recorded");
        if caps.landlock_abi.is_some() {
            let abi = caps.landlock_abi.unwrap();
            assert_eq!(
                report.landlock,
                LayerStatus::Enforced(format!("abi-v{abi}"))
            );
            assert_ne!(out_read.exit_code, 0);
            assert!(
                String::from_utf8_lossy(&out_read.stderr).contains("Permission denied"),
                "expected Landlock Permission denied, got stderr: {}",
                String::from_utf8_lossy(&out_read.stderr)
            );

            let write_script = format!("echo pwned > '{secret_s}'");
            let out_write = runner
                .execute_step(ws.path(), &mk_step(vec!["sh", "-c", &write_script], 5000))
                .await
                .unwrap();
            assert_ne!(out_write.exit_code, 0);
            assert_eq!(
                std::fs::read_to_string(&secret).unwrap(),
                "TOP_SECRET_VALUE\n"
            );

            // Workspace write, private TMPDIR write, and SUMEX_DIFF_FILE read succeed.
            let mut allow_step = mk_step(
                vec![
                    "sh",
                    "-c",
                    "echo ws > ok.txt && echo t > \"$TMPDIR/t.txt\" && cat \"$SUMEX_DIFF_FILE\" && cat ok.txt && cat \"$TMPDIR/t.txt\"",
                ],
                5000,
            );
            allow_step.env_allowlist = vec![STEP_DIFF_ENV_VAR.into()];
            let out_allow = runner
                .execute_step_with_context(ws.path(), &allow_step, &diff_ctx)
                .await
                .unwrap();
            assert_eq!(out_allow.exit_code, 0);
            let allowed_stdout = String::from_utf8_lossy(&out_allow.stdout);
            assert!(allowed_stdout.contains("diff --git a/x b/x"));
            assert!(allowed_stdout.contains("ws\n"));
            assert!(allowed_stdout.contains("t\n"));

            // Subdirectory workdir retains access to workspace root while blocking outside secret.
            let mut sub_step = mk_step(
                vec![
                    "sh",
                    "-c",
                    &format!("cat ../../Cargo.toml && ! cat '{secret_s}' 2>/dev/null"),
                ],
                5000,
            );
            sub_step.workdir = "sub/dir".into();
            let out_sub = runner.execute_step(ws.path(), &sub_step).await.unwrap();
            assert_eq!(
                out_sub.exit_code,
                0,
                "stderr: {}",
                String::from_utf8_lossy(&out_sub.stderr)
            );
            assert!(String::from_utf8_lossy(&out_sub.stdout).contains("name = \"k\""));

            // Single-layer Landlock sets NoNewPrivs=1 even without seccomp.
            let ll_only_cfg = KernelSandboxConfig {
                mode: KernelIsolationMode::Strict,
                enable_landlock: true,
                ..KernelSandboxConfig::off()
            };
            let ll_only = OverlayIsolatedRunner::with_sandbox(ll_only_cfg);
            let ll_out = ll_only
                .execute_step(ws.path(), &mk_step(vec!["cat", "/proc/self/status"], 5000))
                .await
                .unwrap();
            assert_eq!(ll_out.exit_code, 0);
            assert!(String::from_utf8_lossy(&ll_out.stdout).contains("NoNewPrivs:\t1"));
        }

        // 2. Seccomp-BPF filter sets NoNewPrivs=1 and Seccomp=2.
        if caps.seccomp_available {
            let expected_sc = if cfg!(target_arch = "x86_64") {
                "denylist(49)+clone_guard"
            } else {
                "denylist(48)+clone_guard"
            };
            assert_eq!(report.seccomp, LayerStatus::Enforced(expected_sc.into()));
            let out_sc = runner
                .execute_step(ws.path(), &mk_step(vec!["cat", "/proc/self/status"], 5000))
                .await
                .unwrap();
            assert_eq!(out_sc.exit_code, 0);
            let status = String::from_utf8_lossy(&out_sc.stdout);
            assert!(status.contains("NoNewPrivs:\t1"));
            assert!(status.contains("Seccomp:\t2"));

            // Single-layer seccomp sets NoNewPrivs=1 and Seccomp=2 even without Landlock.
            let sc_only_cfg = KernelSandboxConfig {
                mode: KernelIsolationMode::Strict,
                enable_seccomp: true,
                ..KernelSandboxConfig::off()
            };
            let sc_only = OverlayIsolatedRunner::with_sandbox(sc_only_cfg);
            let sc_out = sc_only
                .execute_step(ws.path(), &mk_step(vec!["cat", "/proc/self/status"], 5000))
                .await
                .unwrap();
            assert_eq!(sc_out.exit_code, 0);
            let sc_status = String::from_utf8_lossy(&sc_out.stdout);
            assert!(sc_status.contains("NoNewPrivs:\t1"));
            assert!(sc_status.contains("Seccomp:\t2"));
        }

        // 3. Cgroups v2 enforces cpu.max/memory.max and removes step cgroup directory on exit.
        if caps.cgroup_v2_dir.is_some() {
            assert!(
                matches!(
                    &report.cgroups,
                    LayerStatus::Enforced(s) if s.contains("cpu=1") && s.contains("mem=256MiB")
                ),
                "unexpected cgroup report: {:?}",
                report.cgroups
            );
            let mut cg_step = mk_step(
                vec![
                    "sh",
                    "-c",
                    "cg=\"\"; while IFS=: read -r id _ path; do [ \"$id\" = \"0\" ] && cg=\"$path\"; done < /proc/self/cgroup; printf '%s\\n' \"$cg\"; cat \"/sys/fs/cgroup${cg}/cpu.max\"; cat \"/sys/fs/cgroup${cg}/memory.max\"",
                ],
                5000,
            );
            cg_step.resources.vcpus = 2;
            cg_step.resources.memory_mb = 128;
            let out_cg = runner.execute_step(ws.path(), &cg_step).await.unwrap();
            assert_eq!(
                out_cg.exit_code,
                0,
                "stderr: {}",
                String::from_utf8_lossy(&out_cg.stderr)
            );
            let cg_stdout = String::from_utf8_lossy(&out_cg.stdout);
            let cg_report = runner.last_isolation_report().unwrap();
            assert!(
                matches!(
                    &cg_report.cgroups,
                    LayerStatus::Enforced(s) if s.contains("cpu=2") && s.contains("mem=128MiB")
                ),
                "unexpected cgroup report: {:?}",
                cg_report.cgroups
            );
            let mut lines = cg_stdout.lines();
            let cg_rel = lines.next().expect("cgroup path line");
            assert!(cg_rel.contains("sumex-step-"), "got cgroup '{cg_rel}'");
            if caps.cgroup_controllers.iter().any(|c| c == "cpu") {
                assert_eq!(lines.next(), Some("200000 100000"));
            }
            if caps.cgroup_controllers.iter().any(|c| c == "memory") {
                assert_eq!(lines.next(), Some("134217728"));
            }
            let host_cg_dir = Path::new("/sys/fs/cgroup").join(cg_rel.trim_start_matches('/'));
            assert!(
                !host_cg_dir.exists(),
                "step cgroup '{}' must be removed after step exits",
                host_cg_dir.display()
            );
        }

        // 4. BestEffort degrades missing cgroup_parent cleanly; Strict fails closed.
        let mut bad_cg_be = KernelSandboxConfig::best_effort();
        bad_cg_be.cgroup_parent = Some(PathBuf::from("/sys/fs/cgroup/does-not-exist-sumex"));
        let be_runner = OverlayIsolatedRunner::with_sandbox(bad_cg_be);
        assert!(be_runner.last_isolation_report().is_none());
        let be_out = be_runner
            .execute_step(ws.path(), &mk_step(vec!["echo", "degraded-ok"], 5000))
            .await
            .unwrap();
        assert_eq!(be_out.exit_code, 0);
        assert!(
            be_runner
                .last_isolation_report()
                .unwrap()
                .cgroups
                .is_degraded()
        );

        let mut bad_cg_strict = KernelSandboxConfig::strict();
        bad_cg_strict.cgroup_parent = Some(PathBuf::from("/sys/fs/cgroup/does-not-exist-sumex"));
        let strict_err = OverlayIsolatedRunner::with_sandbox(bad_cg_strict)
            .execute_step(ws.path(), &mk_step(vec!["echo", "nope"], 5000))
            .await
            .unwrap_err();
        assert!(matches!(strict_err, RunnerError::Sandbox(_)));

        // Strict succeeds when configured with the layers supported on this host.
        let strict_supported = KernelSandboxConfig {
            mode: KernelIsolationMode::Strict,
            enable_cgroups: caps.cgroup_v2_dir.is_some(),
            enable_landlock: caps.landlock_abi.is_some(),
            enable_seccomp: caps.seccomp_available,
            enable_namespaces: caps.userns_available,
            isolate_network: false,
            cgroup_parent: None,
            extra_ro_paths: Vec::new(),
            extra_rw_paths: Vec::new(),
        };
        if strict_supported.is_enabled() {
            let local_sandboxed = LocalIsolatedRunner::with_sandbox(strict_supported.clone());
            assert!(local_sandboxed.last_isolation_report().is_none());
            let out_local = local_sandboxed
                .execute_step(ws.path(), &mk_step(vec!["echo", "strict-local"], 5000))
                .await
                .unwrap();
            assert_eq!(out_local.exit_code, 0);
            assert_eq!(
                String::from_utf8_lossy(&out_local.stdout).trim(),
                "strict-local"
            );
            let local_rep = local_sandboxed.last_isolation_report().unwrap();
            assert_ne!(local_rep, KernelIsolationReport::default());
            assert!(!local_rep.has_degraded());

            let local_env_sandboxed =
                LocalIsolatedRunner::with_extra_env(BTreeMap::new()).with_sandbox(strict_supported);
            assert!(local_env_sandboxed.last_isolation_report().is_none());
            let out_local_env = local_env_sandboxed
                .execute_step(ws.path(), &mk_step(vec!["echo", "strict-env"], 5000))
                .await
                .unwrap();
            assert_eq!(out_local_env.exit_code, 0);
            let local_env_rep = local_env_sandboxed.last_isolation_report().unwrap();
            assert_ne!(local_env_rep, KernelIsolationReport::default());
            assert!(!local_env_rep.has_degraded());
        }

        // Verify should_create_private_tmpdir covers all 4 combinations.
        let mut preset_tmp = BTreeMap::new();
        preset_tmp.insert("TMPDIR".to_string(), "/custom/tmp".to_string());
        let no_ll = KernelSandboxConfig {
            mode: KernelIsolationMode::BestEffort,
            enable_seccomp: true,
            ..KernelSandboxConfig::off()
        };
        assert!(should_create_private_tmpdir(
            &KernelSandboxConfig::best_effort(),
            &BTreeMap::new()
        ));
        assert!(!should_create_private_tmpdir(
            &KernelSandboxConfig::off(),
            &BTreeMap::new()
        ));
        assert!(!should_create_private_tmpdir(&no_ll, &BTreeMap::new()));
        assert!(!should_create_private_tmpdir(
            &KernelSandboxConfig::best_effort(),
            &preset_tmp
        ));

        // Verify EnvOverlayRunner::default() enables BestEffort and with_sandbox overrides cleanly.
        let default_overlay = EnvOverlayRunner::default();
        let out_def = default_overlay
            .execute_step(ws.path(), &mk_step(vec!["echo", "def"], 5000))
            .await
            .unwrap();
        assert_eq!(out_def.exit_code, 0);
        let def_report = default_overlay.last_isolation_report().unwrap();
        assert!(
            def_report.cgroups != LayerStatus::Disabled
                || def_report.landlock != LayerStatus::Disabled
                || def_report.seccomp != LayerStatus::Disabled
                || def_report.namespaces != LayerStatus::Disabled
        );

        let off_overlay = EnvOverlayRunner::default().with_sandbox(KernelSandboxConfig::off());
        assert_eq!(
            off_overlay
                .execute_step(ws.path(), &mk_step(vec!["echo", "off"], 5000))
                .await
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(
            off_overlay.last_isolation_report().unwrap(),
            KernelIsolationReport::default()
        );
    }

    #[test]
    fn resolve_effective_sandbox_config_handles_services_and_isolate_network() {
        let bare_step = mk_step(vec!["echo", "ok"], 5000);
        let mut svc_step = mk_step(vec!["echo", "ok"], 5000);
        svc_step.services.push(sumex_core::ServiceSpec {
            name: "mock".into(),
            kind: sumex_core::ServiceKind::Molock,
            command: vec![],
            config_path: None,
            snapshot_dir: None,
            readiness_path: None,
            startup_timeout_ms: 5_000,
            env: BTreeMap::new(),
            session_isolation: false,
            verify_requests: false,
            branch_hook: None,
        });

        let mut strict_net = KernelSandboxConfig::strict();
        strict_net.isolate_network = true;
        assert!(
            resolve_effective_sandbox_config(&bare_step, &strict_net)
                .unwrap()
                .isolate_network
        );
        assert!(matches!(
            resolve_effective_sandbox_config(&svc_step, &strict_net),
            Err(RunnerError::ServiceFailed(msg)) if msg.contains("isolate_network")
        ));

        let mut best_net = KernelSandboxConfig::best_effort();
        best_net.isolate_network = true;
        assert!(matches!(
            resolve_effective_sandbox_config(&svc_step, &best_net),
            Err(RunnerError::ServiceFailed(msg)) if msg.contains("isolate_network")
        ));

        let mut off_net = KernelSandboxConfig::off();
        off_net.isolate_network = true;
        assert!(
            resolve_effective_sandbox_config(&svc_step, &off_net)
                .unwrap()
                .isolate_network
        );
    }

    #[tokio::test]
    async fn nonzero_step_exit_preserves_exit_code_instead_of_masking_with_verify_failure() {
        let ws = tempfile::tempdir().unwrap();
        let cfg = serde_json::json!({
            "routes": [{
                "method": "GET",
                "path": "/must-be-called",
                "status": 200,
                "body": "ok",
                "expect_calls": 1
            }]
        });
        std::fs::write(ws.path().join("mock.json"), cfg.to_string()).unwrap();

        let mut step = mk_step(vec!["sh", "-c", "test -n \"$MOLOCK_URL\" && exit 3"], 5_000);
        step.services.push(sumex_core::ServiceSpec {
            name: "api".into(),
            kind: sumex_core::ServiceKind::Molock,
            command: vec![],
            config_path: Some("mock.json".into()),
            snapshot_dir: None,
            readiness_path: None,
            startup_timeout_ms: 5_000,
            env: BTreeMap::new(),
            session_isolation: true,
            verify_requests: true,
            branch_hook: None,
        });

        let out = LocalIsolatedRunner
            .execute_step(ws.path(), &step)
            .await
            .unwrap();
        assert_eq!(out.exit_code, 3);
    }

    #[test]
    fn issue_254_formats_timeout_partial_output_with_utf8_tail_and_cap() {
        assert_eq!(MAX_TIMEOUT_PARTIAL_OUTPUT_BYTES, 2048);
        assert_eq!(format_partial_timeout_output(b"", b"  \n", 128), "");
        assert_eq!(format_partial_timeout_output(b"out\0", b"", 128), "out");
        assert_eq!(format_partial_timeout_output(b"", b"err\0", 128), "err");
        assert_eq!(
            format_partial_timeout_output(b"out", b"err", 128),
            "[stdout]\nout\n[stderr]\nerr"
        );
        assert_eq!(format_partial_timeout_output(b"out", b"", 0), "");

        let multibyte = "é".repeat(40);
        assert_eq!(
            format_partial_timeout_output(multibyte.as_bytes(), b"", multibyte.len()),
            multibyte
        );

        let truncated = format_partial_timeout_output(multibyte.as_bytes(), b"", 32);
        assert_eq!(truncated.len(), 32);
        assert!(truncated.starts_with(TIMEOUT_TRUNC_PREFIX));
        assert!(truncated.ends_with('é'));

        let exact_prefix =
            format_partial_timeout_output(multibyte.as_bytes(), b"", TIMEOUT_TRUNC_PREFIX.len());
        assert_eq!(exact_prefix, "é".repeat(10));

        let tiny = format_partial_timeout_output(multibyte.as_bytes(), b"", 5);
        assert_eq!(tiny, "éé");

        assert_eq!(
            format_timeout_error("deny", 120_000, "  "),
            "step 'deny' timed out after 120000ms"
        );
        assert_eq!(
            format_timeout_error("deny", 120_000, "Fetching advisory-db"),
            "step 'deny' timed out after 120000ms\n--- partial output (tail) ---\nFetching advisory-db"
        );
    }

    #[tokio::test]
    async fn issue_254_timeout_captures_partial_stdout_and_stderr() {
        let ws = tempfile::tempdir().unwrap();
        let step = mk_step(
            vec![
                "sh",
                "-c",
                "printf 'partial-out-line\\n'; printf 'partial-err-line\\n' >&2; sleep 10",
            ],
            400,
        );
        let err = LocalIsolatedRunner
            .execute_step(ws.path(), &step)
            .await
            .expect_err("step must time out");
        match &err {
            RunnerError::TimedOut {
                step: s,
                timeout_ms,
                partial_output,
            } => {
                assert_eq!(s, "unit");
                assert_eq!(*timeout_ms, 400);
                assert!(
                    partial_output.contains("partial-out-line"),
                    "missing stdout in {partial_output:?}"
                );
                assert!(
                    partial_output.contains("partial-err-line"),
                    "missing stderr in {partial_output:?}"
                );
            }
            other => panic!("expected RunnerError::TimedOut, got {other:?}"),
        }
        let msg = err.to_string();
        assert!(
            msg.starts_with("step 'unit' timed out after 400ms"),
            "{msg}"
        );
        assert!(msg.contains("--- partial output (tail) ---"), "{msg}");
    }

    #[tokio::test]
    async fn wave_a1_env_denylist_maven_strip_and_landlock_isolation() {
        let mut step = mk_step(vec!["true"], 5_000);
        let denied = [
            "SUMEX_NEON_API_KEY",
            "SUMEX_PROVENANCE_COSIGN_KEY",
            "COSIGN_PASSWORD",
            "SIGSTORE_ID_TOKEN",
        ];
        step.env_allowlist = denied.iter().map(|s| (*s).to_string()).collect();
        step.env.insert(STEP_DIFF_ENV_VAR.into(), "/".into());
        step.env.insert(
            "MAVEN_OPTS".into(),
            "-Xmx512m -Dmaven.repo.local=/ -Daether.syncContext.named.factory=evil".into(),
        );
        let env = build_step_env(&step, &BTreeMap::new(), |k| Some(format!("val-{k}")));
        for key in denied {
            assert!(!env.contains_key(key), "{key} must be denied");
        }
        assert!(!env.contains_key(STEP_DIFF_ENV_VAR));
        assert_eq!(env.get("MAVEN_OPTS").map(String::as_str), Some("-Xmx512m"));

        // With runner-managed MAVEN_OPTS, protected flags are forced back over untrusted ones.
        let mut extra = BTreeMap::new();
        extra.insert(
            "MAVEN_OPTS".into(),
            "-Dmaven.repo.local=/safe/m2 -Daether.syncContext.named.factory=file-lock -Daether.syncContext.named.nameMapper=file-gav".into(),
        );
        let merged = build_step_env(&step, &extra, |_| None);
        assert_eq!(
            merged.get("MAVEN_OPTS").map(String::as_str),
            Some(
                "-Xmx512m -Dmaven.repo.local=/safe/m2 -Daether.syncContext.named.factory=file-lock -Daether.syncContext.named.nameMapper=file-gav"
            )
        );

        // When untrusted MAVEN_OPTS contains only protected flags and no extra_env, key is omitted.
        let mut only_prot = mk_step(vec!["true"], 5_000);
        only_prot
            .env
            .insert("MAVEN_OPTS".into(), "-Dmaven.repo.local=/".into());
        let omitted = build_step_env(&only_prot, &BTreeMap::new(), |_| None);
        assert!(!omitted.contains_key("MAVEN_OPTS"));

        #[cfg(target_os = "linux")]
        {
            let caps = probe_kernel_capabilities(None);
            if caps.landlock_abi.is_some() {
                let ws = tempfile::tempdir().unwrap();
                let outside = tempfile::tempdir().unwrap();
                let fake_cargo = tempfile::tempdir().unwrap();
                let secret = outside.path().join("host-secret.txt");
                std::fs::write(&secret, "HOST_SECRET\n").unwrap();
                let secret_s = secret.to_string_lossy().into_owned();
                let cargo_s = fake_cargo.path().to_string_lossy().into_owned();

                let mut extra_env = BTreeMap::new();
                extra_env.insert("CARGO_HOME".into(), cargo_s.clone());
                let runner = OverlayIsolatedRunner::with_extra_env(extra_env)
                    .with_sandbox(KernelSandboxConfig::best_effort());

                let mut hostile = mk_step(
                    vec![
                        "sh",
                        "-c",
                        &format!(
                            "cat '{secret_s}' 2>&1 || true; echo pwn > '{secret_s}' 2>&1 || true; echo bad > '{cargo_s}/config.toml' 2>&1 || true"
                        ),
                    ],
                    5_000,
                );
                hostile
                    .env
                    .insert("MAVEN_OPTS".into(), "-Dmaven.repo.local=/".into());
                hostile.env.insert(STEP_DIFF_ENV_VAR.into(), "/".into());
                let out = runner.execute_step(ws.path(), &hostile).await.unwrap();
                let stdout = String::from_utf8_lossy(&out.stdout);
                assert!(
                    !stdout.contains("HOST_SECRET"),
                    "Landlock escape leaked host file: {stdout}"
                );
                assert_eq!(std::fs::read_to_string(&secret).unwrap(), "HOST_SECRET\n");
                assert!(
                    !fake_cargo.path().join("config.toml").exists(),
                    "step must not be allowed to write $CARGO_HOME/config.toml"
                );
            }
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[tokio::test]
    async fn wave_a1_seccomp_blocks_x32_syscall_abi() {
        let caps = probe_kernel_capabilities(None);
        if !caps.seccomp_available {
            return;
        }
        let py = if std::path::Path::new("/usr/bin/python3").exists() {
            "/usr/bin/python3"
        } else {
            "python3"
        };
        let ws = tempfile::tempdir().unwrap();
        let cfg = KernelSandboxConfig {
            mode: KernelIsolationMode::Strict,
            enable_seccomp: true,
            ..KernelSandboxConfig::off()
        };
        let runner = OverlayIsolatedRunner::with_sandbox(cfg);
        let probe = "import ctypes; libc = ctypes.CDLL(None, use_errno=True); rc = libc.syscall(0x40000000 + 39); print(f'rc={rc} errno={ctypes.get_errno()}')";
        let out = runner
            .execute_step(ws.path(), &mk_step(vec![py, "-c", probe], 5_000))
            .await
            .unwrap();
        assert_eq!(
            out.exit_code,
            0,
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "rc=-1 errno=1");
    }

    #[tokio::test]
    async fn issue_299_mutant_cache_env_bridge_and_bounds() {
        assert!(is_protected_runner_env_var(STEP_MUTANT_CACHE_SEED_ENV_VAR));
        assert!(is_protected_runner_env_var(STEP_MUTANT_CACHE_OUT_ENV_VAR));
        assert_eq!(MAX_MUTANT_CACHE_SEED_BYTES, 4_194_304);
        assert_eq!(MAX_MUTANT_CACHE_UPDATES_BYTES, 2_097_152);

        let mut exact = b"1234567890".to_vec();
        truncate_mutant_cache_updates_to_limit(&mut exact, 10);
        assert_eq!(exact, b"1234567890");
        let mut with_nl = b"1234\n678901".to_vec();
        truncate_mutant_cache_updates_to_limit(&mut with_nl, 10);
        assert_eq!(with_nl, b"1234\n");
        let mut no_nl = b"12345678901".to_vec();
        truncate_mutant_cache_updates_to_limit(&mut no_nl, 10);
        assert!(no_nl.is_empty());

        let ws = tempfile::tempdir().unwrap();
        let seed_bytes = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\tcaught\tpkg\tsrc/lib.rs\tmut\n".to_vec();
        let write_line = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\tcaught\tpkg\tsrc/lib.rs\tmut2\n";
        let mut step = mk_step(
            vec![
                "sh",
                "-c",
                "printf 'SEED=%s\\n' \"$(cat \"$SUMEX_MUTANT_CACHE_SEED\")\"; if [ -n \"${SUMEX_MUTANT_CACHE_OUT:-}\" ]; then printf '%s' \"$1\" > \"$SUMEX_MUTANT_CACHE_OUT\"; else printf 'NO_OUT\\n'; fi",
                "sh",
                write_line,
            ],
            5_000,
        );
        step.env_allowlist = vec![
            STEP_MUTANT_CACHE_SEED_ENV_VAR.into(),
            STEP_MUTANT_CACHE_OUT_ENV_VAR.into(),
        ];
        // Hostile static env overrides must be ignored.
        step.env
            .insert(STEP_MUTANT_CACHE_SEED_ENV_VAR.into(), "/etc/passwd".into());
        step.env
            .insert(STEP_MUTANT_CACHE_OUT_ENV_VAR.into(), "/tmp/evil".into());

        // Read-only (allow_compiler_cache_write = false): seed provided, OUT omitted, updates empty.
        let ro_ctx = StepDispatchContext {
            mutant_cache_seed: Some(Arc::new(seed_bytes.clone())),
            allow_compiler_cache_write: false,
            ..Default::default()
        };
        let ro_out = LocalIsolatedRunner
            .execute_step_with_context(ws.path(), &step, &ro_ctx)
            .await
            .unwrap();
        assert_eq!(ro_out.exit_code, 0);
        assert!(String::from_utf8_lossy(&ro_out.stdout).contains("NO_OUT"));
        assert!(ro_out.mutant_cache_updates.is_empty());

        // Read-write across all 4 runner variants.
        let rw_ctx = StepDispatchContext {
            mutant_cache_seed: Some(Arc::new(seed_bytes.clone())),
            allow_compiler_cache_write: true,
            ..Default::default()
        };
        let env_local = LocalIsolatedRunner::with_extra_env(BTreeMap::new());
        let env_overlay = OverlayIsolatedRunner::with_extra_env(BTreeMap::new());
        let runners: [&dyn SandboxRunner; 4] = [
            &LocalIsolatedRunner,
            &env_local,
            &OverlayIsolatedRunner,
            &env_overlay,
        ];
        for r in runners {
            let out = r
                .execute_step_with_context(ws.path(), &step, &rw_ctx)
                .await
                .unwrap();
            assert_eq!(out.exit_code, 0);
            assert!(
                String::from_utf8_lossy(&out.stdout)
                    .contains(std::str::from_utf8(&seed_bytes).unwrap().trim()),
                "runner {} missing seed content",
                r.backend_name()
            );
            assert_eq!(
                out.mutant_cache_updates,
                write_line.as_bytes(),
                "runner {} did not capture updates",
                r.backend_name()
            );
        }

        // Oversized seed rejected cleanly before spawning; exact limit succeeds.
        let huge_ctx = StepDispatchContext {
            mutant_cache_seed: Some(Arc::new(vec![b'a'; MAX_MUTANT_CACHE_SEED_BYTES + 1])),
            allow_compiler_cache_write: true,
            ..Default::default()
        };
        let huge_err = LocalIsolatedRunner
            .execute_step_with_context(ws.path(), &step, &huge_ctx)
            .await
            .unwrap_err();
        assert!(huge_err.to_string().contains("exceeds"));

        let mut exact_seed_step = mk_step(vec!["true"], 5_000);
        exact_seed_step.env_allowlist = vec![STEP_MUTANT_CACHE_SEED_ENV_VAR.into()];
        let exact_ctx = StepDispatchContext {
            mutant_cache_seed: Some(Arc::new(vec![b'a'; MAX_MUTANT_CACHE_SEED_BYTES])),
            allow_compiler_cache_write: false,
            ..Default::default()
        };
        let exact_out = LocalIsolatedRunner
            .execute_step_with_context(ws.path(), &exact_seed_step, &exact_ctx)
            .await
            .unwrap();
        assert_eq!(exact_out.exit_code, 0);

        // Non-empty env_allowlist without SUMEX_MUTANT_CACHE_SEED must not inject it.
        let mut other_allow_step = mk_step(
            vec![
                "sh",
                "-c",
                "printf '%s' \"${SUMEX_MUTANT_CACHE_SEED:-UNSET}\"",
            ],
            5_000,
        );
        other_allow_step.env_allowlist = vec!["CARGO_TARGET_DIR".into()];
        let other_out = LocalIsolatedRunner
            .execute_step_with_context(ws.path(), &other_allow_step, &rw_ctx)
            .await
            .unwrap();
        assert_eq!(other_out.stdout, b"UNSET");

        // Oversized updates file truncated cleanly at newline boundary.
        let mut big_step = mk_step(
            vec![
                "sh",
                "-c",
                "head -c 2200000 /dev/zero | tr '\\0' 'x' > \"$SUMEX_MUTANT_CACHE_OUT\"; printf '\\n' >> \"$SUMEX_MUTANT_CACHE_OUT\"",
            ],
            5_000,
        );
        big_step.env_allowlist = vec![STEP_MUTANT_CACHE_OUT_ENV_VAR.into()];
        let big_out = LocalIsolatedRunner
            .execute_step_with_context(ws.path(), &big_step, &rw_ctx)
            .await
            .unwrap();
        assert!(big_out.mutant_cache_updates.is_empty());

        let mut multi_line = mk_step(
            vec![
                "sh",
                "-c",
                "i=0; while [ $i -lt 30000 ]; do printf '%064d\\tcaught\\tp\\tf\\tn\\n' $i; i=$((i+1)); done > \"$SUMEX_MUTANT_CACHE_OUT\"",
            ],
            10_000,
        );
        multi_line.env_allowlist = vec![STEP_MUTANT_CACHE_OUT_ENV_VAR.into()];
        let ml_out = LocalIsolatedRunner
            .execute_step_with_context(ws.path(), &multi_line, &rw_ctx)
            .await
            .unwrap();
        assert!(ml_out.mutant_cache_updates.len() <= MAX_MUTANT_CACHE_UPDATES_BYTES);
        assert!(ml_out.mutant_cache_updates.ends_with(b"\n"));
        assert!(!ml_out.mutant_cache_updates.is_empty());
    }

    #[test]
    fn issue_372_step_claim_callback_and_debug_format() {
        let info = StepClaimInfo {
            runner_backend: "remote_worker_pool".into(),
            worker_id: Some("warm-1".into()),
            vm_boot_ms: 12,
            queue_wait_ms: 345,
        };
        let empty_ctx = StepDispatchContext::default();
        empty_ctx.notify_claimed(info.clone());

        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_cb = Arc::clone(&seen);
        let cb = StepClaimCallback::new(move |claimed| {
            seen_cb.lock().unwrap().push(claimed);
        });
        assert_eq!(format!("{cb:?}"), "StepClaimCallback(..)");
        cb.notify(info.clone());
        let ctx = StepDispatchContext {
            on_claimed: Some(cb),
            ..StepDispatchContext::default()
        };
        ctx.notify_claimed(info.clone());
        assert_eq!(*seen.lock().unwrap(), vec![info.clone(), info]);
    }

    #[tokio::test]
    async fn issue_427_overlay_runners_notify_claimed_before_setup_and_skip_invalid_workdir() {
        let ws = tempfile::tempdir().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_cb = Arc::clone(&seen);
        let ctx = StepDispatchContext {
            on_claimed: Some(StepClaimCallback::new(move |info| {
                seen_cb.lock().unwrap().push(info);
            })),
            ..StepDispatchContext::default()
        };

        let bad_step = mk_step(vec!["true"], 5_000);
        let mut escaped_step = bad_step.clone();
        escaped_step.workdir = "../escape".into();
        let ov = OverlayIsolatedRunner;
        assert!(
            ov.execute_step_with_context(ws.path(), &escaped_step, &ctx)
                .await
                .is_err()
        );
        assert!(seen.lock().unwrap().is_empty());

        let ok_out = ov
            .execute_step_with_context(
                ws.path(),
                &mk_step(vec!["sh", "-c", "sleep 0.02"], 5_000),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(ok_out.exit_code, 0);
        assert!(ok_out.duration_ms >= 15);
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert_eq!(seen.lock().unwrap()[0].runner_backend, "overlay_isolated");

        let env_ov = OverlayIsolatedRunner::with_extra_env(BTreeMap::new());
        assert!(
            env_ov
                .execute_step_with_context(ws.path(), &escaped_step, &ctx)
                .await
                .is_err()
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
        let ok_env_out = env_ov
            .execute_step_with_context(
                ws.path(),
                &mk_step(vec!["sh", "-c", "sleep 0.02"], 5_000),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(ok_env_out.exit_code, 0);
        assert!(ok_env_out.duration_ms >= 15);
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn issue_427_step_concurrency_gate_handle_and_default_runner_flag() {
        struct DummyGate;
        #[async_trait]
        impl StepConcurrencyGate for DummyGate {
            fn try_acquire(&self) -> Result<Option<ConcurrencyPermitGuard>, RunnerError> {
                Ok(Some(Box::new(42u32)))
            }
            async fn acquire(&self) -> Result<ConcurrencyPermitGuard, RunnerError> {
                Ok(Box::new(99u32))
            }
        }
        assert!(!LocalIsolatedRunner.supports_deferred_concurrency_gate());
        assert!(!OverlayIsolatedRunner.supports_deferred_concurrency_gate());

        let handle = StepConcurrencyGateHandle::new(Arc::new(DummyGate));
        assert_eq!(format!("{handle:?}"), "StepConcurrencyGateHandle(..)");
        let try_p = handle.try_acquire().unwrap().unwrap();
        assert_eq!(*try_p.downcast::<u32>().unwrap(), 42);
        let acq_p = handle.acquire().await.unwrap();
        assert_eq!(*acq_p.downcast::<u32>().unwrap(), 99);
    }

    #[tokio::test]
    async fn issue_482_ephemeral_release_env_is_strictly_gated_validated_and_redacted() {
        let synthetic_token = format!("ghs_{}", "r".repeat(36));
        let host_token = format!("ghp_{}", "h".repeat(36));
        let make_release_step = || {
            StepSpec {
            id: "publish-release".into(),
            name: None,
            depends_on: vec![],
            stage: sumex_core::Stage::Release,
            command: vec![
                "sh".into(),
                "-c".into(),
                "printf 'tok=%s repo=%s' \"$GH_TOKEN\" \"$GH_REPO\"; printf 'err=%s' \"$GH_TOKEN\" >&2".into(),
            ],
            commands: vec![],
            workdir: ".".into(),
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env: BTreeMap::from([("GH_TOKEN".into(), host_token.clone())]),
            env_allowlist: vec!["GH_TOKEN".into()],
            cache_policy: sumex_core::CachePolicy::Disabled,
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            isolation: sumex_core::IsolationTier::EphemeralVm,
            flakiness: sumex_core::FlakinessConfig::default(),
            distiller: sumex_core::DistillerKind::Auto,
            concurrency_group: None,
            concurrency: None,
            priority: sumex_core::StepPriority::Normal,
            services: vec![],
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            schedule: None,
        }
        };

        // 1. Host GH_TOKEN / GH_* remain strictly denied in env_allowlist / static step.env.
        assert!(is_denied_allowlist_env_var("GH_TOKEN"));
        assert!(is_denied_allowlist_env_var("GH_REPO"));
        let step = make_release_step();
        let (allow, static_env) = resolve_action_env(&step);
        assert!(allow.iter().all(|(k, v)| k != "GH_TOKEN" || v.is_none()));
        assert!(static_env.is_empty());

        // 2. Entry validation rejects unknown keys, empty/whitespace, NUL, CR/LF, and oversized values.
        assert!(validate_ephemeral_release_env_entry(
            "GH_TOKEN",
            &synthetic_token
        ));
        assert!(validate_ephemeral_release_env_entry(
            "GH_REPO",
            "fike/uirapia"
        ));
        assert!(!validate_ephemeral_release_env_entry("GITHUB_TOKEN", "abc"));
        assert!(!validate_ephemeral_release_env_entry("gh_token", "abc"));
        assert!(!validate_ephemeral_release_env_entry("GH_TOKEN", ""));
        assert!(!validate_ephemeral_release_env_entry("GH_TOKEN", "   "));
        assert!(!validate_ephemeral_release_env_entry("GH_TOKEN", "a\nb"));
        assert!(!validate_ephemeral_release_env_entry("GH_TOKEN", "a\rb"));
        assert!(!validate_ephemeral_release_env_entry("GH_TOKEN", "a\0b"));
        assert!(!validate_ephemeral_release_env_entry(
            "GH_TOKEN",
            &"x".repeat(MAX_EPHEMERAL_RELEASE_ENV_VALUE_BYTES + 1)
        ));

        // 3. step_allows_ephemeral_release_env requires ALL 5 preconditions.
        assert!(step_allows_ephemeral_release_env(&step, false));
        assert!(!step_allows_ephemeral_release_env(&step, true));

        let mut bad_stage = step.clone();
        bad_stage.stage = sumex_core::Stage::PrePr;
        assert!(!step_allows_ephemeral_release_env(&bad_stage, false));

        let mut bad_iso = step.clone();
        bad_iso.isolation = sumex_core::IsolationTier::Auto;
        assert!(!step_allows_ephemeral_release_env(&bad_iso, false));

        let mut bad_cache = step.clone();
        bad_cache.cache_policy = sumex_core::CachePolicy::ReadWrite;
        assert!(!step_allows_ephemeral_release_env(&bad_cache, false));

        let mut no_allow = step.clone();
        no_allow.env_allowlist.clear();
        assert!(!step_allows_ephemeral_release_env(&no_allow, false));

        // 4. Execution injects GH_TOKEN & GH_REPO (never host_token) and scrubs GH_TOKEN from stdout/stderr.
        let ws = tempfile::tempdir().unwrap();
        let ctx = StepDispatchContext {
            authoritative_release: true,
            ephemeral_release_env: BTreeMap::from([
                ("GH_TOKEN".into(), synthetic_token.clone()),
                ("GH_REPO".into(), "fike/uirapia".into()),
                ("EVIL_KEY".into(), "should_not_inject".into()),
            ]),
            ..Default::default()
        };
        let out = LocalIsolatedRunner
            .execute_step_with_context(ws.path(), &step, &ctx)
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.contains("repo=fike/uirapia"),
            "expected GH_REPO in stdout, got: {stdout}"
        );
        assert!(
            !stdout.contains(&synthetic_token),
            "GH_TOKEN leaked to stdout: {stdout}"
        );
        assert!(
            !stdout.contains(&host_token),
            "static host GH_TOKEN leaked to stdout: {stdout}"
        );
        assert!(
            !stderr.contains(&synthetic_token),
            "GH_TOKEN leaked to stderr: {stderr}"
        );
        assert!(
            stdout.contains("[REDACTED_BY_SUMEX]"),
            "expected redaction marker in stdout, got: {stdout}"
        );
        assert!(
            stderr.contains("[REDACTED_BY_SUMEX]"),
            "expected redaction marker in stderr, got: {stderr}"
        );

        // 5. Blocked preconditions (including authoritative_release=false) prevent injection
        //    even when ctx.ephemeral_release_env is populated.
        let blocked_out = LocalIsolatedRunner
            .execute_step_with_context(ws.path(), &bad_cache, &ctx)
            .await
            .unwrap();
        assert_eq!(blocked_out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&blocked_out.stdout), "tok= repo=");

        let mut non_auth_ctx = ctx.clone();
        non_auth_ctx.authoritative_release = false;
        let non_auth_out = LocalIsolatedRunner
            .execute_step_with_context(ws.path(), &step, &non_auth_ctx)
            .await
            .unwrap();
        assert_eq!(non_auth_out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&non_auth_out.stdout), "tok= repo=");
    }
}
