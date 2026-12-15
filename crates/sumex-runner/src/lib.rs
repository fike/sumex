pub mod firecracker;
pub mod overlay;

pub use firecracker::{FirecrackerConfig, FirecrackerRunner};
pub use overlay::{OverlayBackend, OverlayMount};

use async_trait::async_trait;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use sumex_core::StepSpec;
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("empty command for step {0}")]
    EmptyCommand(String),
    #[error("invalid workdir '{0}'")]
    InvalidWorkdir(String),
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
    pub symlinks: BTreeMap<String, String>,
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

/// Persistent per-worker toolchain cache directories managed alongside L1 CAS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainCacheLayout {
    pub root_dir: PathBuf,
    pub go_cache: PathBuf,
    pub go_mod_cache: PathBuf,
    pub cargo_target_dir: PathBuf,
    pub maven_repo_local: PathBuf,
    pub npm_cache: PathBuf,
}

impl ToolchainCacheLayout {
    /// Computes standard toolchain cache subdirectories under `root_dir`.
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        let root_dir = root_dir.into();
        Self {
            go_cache: root_dir.join("go-build"),
            go_mod_cache: root_dir.join("go-mod"),
            cargo_target_dir: root_dir.join("cargo-target"),
            maven_repo_local: root_dir.join("m2-repository"),
            npm_cache: root_dir.join("npm-cache"),
            root_dir,
        }
    }

    /// Creates all persistent toolchain cache directories on disk.
    pub fn initialize(root_dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let layout = Self::new(root_dir);
        for dir in [
            &layout.go_cache,
            &layout.go_mod_cache,
            &layout.cargo_target_dir,
            &layout.maven_repo_local,
            &layout.npm_cache,
        ] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(layout)
    }

    /// Builds environment overrides using the current process environment for pre-set keys.
    pub fn env_overrides(&self, share_cargo_target: bool) -> BTreeMap<String, String> {
        self.env_overrides_with(share_cargo_target, |k| std::env::var(k).ok())
    }

    /// Builds environment overrides with a custom environment lookup function.
    pub fn env_overrides_with(
        &self,
        share_cargo_target: bool,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for (key, default_path) in [
            ("GOCACHE", &self.go_cache),
            ("GOMODCACHE", &self.go_mod_cache),
            ("npm_config_cache", &self.npm_cache),
        ] {
            env.insert(
                key.to_string(),
                resolve_env_or_path(key, default_path, &lookup),
            );
        }
        env.insert(
            "MAVEN_OPTS".to_string(),
            merge_maven_opts(lookup("MAVEN_OPTS").as_deref(), &self.maven_repo_local),
        );
        if share_cargo_target {
            env.insert(
                "CARGO_TARGET_DIR".to_string(),
                resolve_env_or_path("CARGO_TARGET_DIR", &self.cargo_target_dir, &lookup),
            );
        }
        env
    }
}

fn resolve_env_or_path(
    key: &str,
    default_path: &Path,
    lookup: &impl Fn(&str) -> Option<String>,
) -> String {
    lookup(key)
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default_path.to_string_lossy().into_owned())
}

/// Ensures `-Dmaven.repo.local=<path>` is present in `MAVEN_OPTS` without overwriting existing flags.
pub fn merge_maven_opts(existing: Option<&str>, maven_repo_local: &Path) -> String {
    let flag = format!("-Dmaven.repo.local={}", maven_repo_local.display());
    merge_maven_flag(existing, &flag)
}

fn merge_maven_flag(existing: Option<&str>, flag: &str) -> String {
    match existing.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) if s.contains("-Dmaven.repo.local=") => s.to_string(),
        Some(s) => format!("{s} {flag}"),
        None => flag.to_string(),
    }
}

/// Phase 1 isolated local runner: executes step commands inside the materialized ephemeral
/// workspace with sanitized environment variables and strict timeouts.
#[derive(Debug, Default, Clone)]
pub struct LocalIsolatedRunner;

impl LocalIsolatedRunner {
    /// Creates a local runner variant that injects additional environment variables into every step.
    pub fn with_extra_env(extra_env: BTreeMap<String, String>) -> EnvLocalRunner {
        EnvLocalRunner { extra_env }
    }
}

/// Local isolated runner configured with static extra environment variables (e.g. toolchain caches).
#[derive(Debug, Default, Clone)]
pub struct EnvLocalRunner {
    extra_env: BTreeMap<String, String>,
}

pub(crate) fn has_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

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
        let workdir = resolve_contained_workdir(workspace_root, &step.workdir)?;
        execute_in_dir_with_env(self.backend_name(), &workdir, step, &self.extra_env).await
    }
}

/// Rootless Copy-on-Write OverlayFS runner (`fuse-overlayfs` with filtered-copy fallback)
/// ensuring parallel step executions never mutate the base workspace.
#[derive(Debug, Default, Clone)]
pub struct OverlayIsolatedRunner;

impl OverlayIsolatedRunner {
    /// Creates an overlay runner variant that injects additional environment variables into every step.
    pub fn with_extra_env(extra_env: BTreeMap<String, String>) -> EnvOverlayRunner {
        EnvOverlayRunner { extra_env }
    }
}

/// OverlayFS isolated runner configured with static extra environment variables.
#[derive(Debug, Default, Clone)]
pub struct EnvOverlayRunner {
    extra_env: BTreeMap<String, String>,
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
        execute_in_dir_with_env(self.backend_name(), &workdir, step, &BTreeMap::new()).await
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
        let overlay = OverlayMount::mount_or_copy(workspace_root)?;
        let workdir = resolve_contained_workdir(&overlay.merged_dir, &step.workdir)?;
        execute_in_dir_with_env(self.backend_name(), &workdir, step, &self.extra_env).await
    }
}

const DENIED_ALLOWLIST_ENV_VARS: &[&str] = &[
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "SUMEX_AUTH_TOKEN",
    "SUMEX_EVAL_API_KEY",
    "SUMEX_K8S_TOKEN",
    "SUMEX_K8S_TOKEN_FILE",
    "SUMEX_SECRETS_FILE",
    "SUMEX_GITHUB_TOKEN",
    "SUMEX_GITHUB_APP_PRIVATE_KEY",
    "SUMEX_GITHUB_APP_ID",
    "SUMEX_GITHUB_APP_INSTALLATION_ID",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
];

const DENIED_ALLOWLIST_ENV_PREFIXES: &[&str] = &[
    "SUMEX_SECRET_",
    "SUMEX_GITHUB_",
    "SUMEX_K8S_",
    "SUMEX_EVAL_",
    "DYLD_",
];

/// Returns `true` if `key` is a sensitive Control Plane secret, credential, or dynamic-linker
/// variable that must never be exposed via `step.env_allowlist`.
fn is_denied_allowlist_env_var(key: &str) -> bool {
    let normalized = key.trim().to_ascii_uppercase();
    if normalized.is_empty() || normalized.contains('=') || normalized.contains('\0') {
        return true;
    }
    DENIED_ALLOWLIST_ENV_VARS
        .iter()
        .any(|denied| normalized == *denied)
        || DENIED_ALLOWLIST_ENV_PREFIXES
            .iter()
            .any(|prefix| normalized.starts_with(prefix))
}

fn build_step_env(
    step: &StepSpec,
    extra_env: &BTreeMap<String, String>,
    lookup: impl Fn(&str) -> Option<String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in [
        "PATH",
        "HOME",
        "USER",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "TMPDIR",
    ] {
        if let Some(val) = lookup(key) {
            env.insert(key.to_string(), val);
        }
    }
    for (k, v) in extra_env {
        env.insert(k.clone(), v.clone());
    }
    for key in &step.env_allowlist {
        if is_denied_allowlist_env_var(key) {
            continue;
        }
        if let Some(val) = lookup(key) {
            if key == "MAVEN_OPTS"
                && let Some(extra_maven) = extra_env.get("MAVEN_OPTS")
                && let Some(repo_flag) = extra_maven
                    .split_whitespace()
                    .find(|tok| tok.starts_with("-Dmaven.repo.local="))
            {
                env.insert(key.clone(), merge_maven_flag(Some(&val), repo_flag));
            } else {
                env.insert(key.clone(), val);
            }
        }
    }
    env
}

#[cfg(unix)]
fn signal_process_group_with(pgid: u32, mut send_sigkill: impl FnMut(i32)) {
    if let Ok(pid) = i32::try_from(pgid)
        && pid > 1
    {
        send_sigkill(-pid);
    }
}

#[cfg(unix)]
fn kill_process_group(pgid: u32) {
    signal_process_group_with(pgid, |target| {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        // SAFETY: `signal_process_group_with` guarantees `target <= -2`, so `kill(target, 9)`
        // never signals PID 0 (own process group) or -1 (all user processes).
        unsafe {
            let _ = kill(target, 9);
        }
    });
}

#[cfg(unix)]
struct ProcessGroupGuard {
    pgid: Option<u32>,
}

#[cfg(unix)]
impl ProcessGroupGuard {
    fn new(pgid: Option<u32>) -> Self {
        Self { pgid }
    }

    fn kill_now(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            kill_process_group(pgid);
        }
    }
}

#[cfg(unix)]
impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

fn spawn_pipe_reader<R>(pipe: Option<R>) -> Option<tokio::task::JoinHandle<Vec<u8>>>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    pipe.map(|mut reader| {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = reader.read_to_end(&mut buf).await;
            buf
        })
    })
}

async fn drain_output_task(task: Option<tokio::task::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    let Some(handle) = task else {
        return Vec::new();
    };
    match tokio::time::timeout(Duration::from_secs(2), handle).await {
        Ok(Ok(bytes)) => bytes,
        _ => Vec::new(),
    }
}

async fn execute_in_dir_with_env(
    backend_name: &'static str,
    workdir: &Path,
    step: &StepSpec,
    extra_env: &BTreeMap<String, String>,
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
        .kill_on_drop(true)
        .env_clear()
        .envs(build_step_env(step, extra_env, |k| std::env::var(k).ok()));
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd.spawn()?;
    #[cfg(unix)]
    let mut pg_guard = ProcessGroupGuard::new(child.id());

    let stdout_task = spawn_pipe_reader(child.stdout.take());
    let stderr_task = spawn_pipe_reader(child.stderr.take());

    let timeout = Duration::from_millis(step.resources.timeout_ms);
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(wait_res) => {
            let status = wait_res?;
            // Terminate orphaned background child daemons immediately so inherited pipe FDs
            // reach EOF and long-lived worker Pods do not leak compiler daemon RAM.
            #[cfg(unix)]
            pg_guard.kill_now();
            status
        }
        Err(_) => {
            #[cfg(unix)]
            pg_guard.kill_now();
            let _ = child.kill().await;
            let _ = child.wait().await;
            if let Some(h) = stdout_task {
                h.abort();
            }
            if let Some(h) = stderr_task {
                h.abort();
            }
            return Err(RunnerError::TimedOut {
                step: step.id.clone(),
                timeout_ms: step.resources.timeout_ms,
            });
        }
    };

    let stdout = drain_output_task(stdout_task).await;
    let stderr = drain_output_task(stderr_task).await;

    let duration_ms = t0.elapsed().as_millis() as u64;
    Ok(StepExecutionOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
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
            interface_inputs: vec![],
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

        let m2 = layout.maven_repo_local.display().to_string();
        assert_eq!(
            merge_maven_opts(None, &layout.maven_repo_local),
            format!("-Dmaven.repo.local={m2}")
        );
        assert_eq!(
            merge_maven_opts(Some("  "), &layout.maven_repo_local),
            format!("-Dmaven.repo.local={m2}")
        );
        assert_eq!(
            merge_maven_opts(Some("-Xmx512m"), &layout.maven_repo_local),
            format!("-Xmx512m -Dmaven.repo.local={m2}")
        );
        assert_eq!(
            merge_maven_opts(
                Some("-Xmx1g -Dmaven.repo.local=/custom/m2"),
                &layout.maven_repo_local
            ),
            "-Xmx1g -Dmaven.repo.local=/custom/m2"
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
            no_cargo.get("MAVEN_OPTS").map(String::as_str),
            Some(format!("-Dmaven.repo.local={m2}").as_str())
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
            Some(format!("-Xmx1024m -Dmaven.repo.local={m2}").as_str())
        );
        assert_eq!(merged_env.get("PATH").map(String::as_str), Some("/usr/bin"));

        let allow_empty_maven = build_step_env(&step, &no_cargo, |k| match k {
            "MAVEN_OPTS" => Some("  ".into()),
            _ => None,
        });
        assert_eq!(
            allow_empty_maven.get("MAVEN_OPTS").map(String::as_str),
            Some(format!("-Dmaven.repo.local={m2}").as_str())
        );

        let proc_env = layout.env_overrides(true);
        assert!(proc_env.contains_key("GOCACHE"));
        assert!(proc_env.contains_key("GOMODCACHE"));
        assert!(proc_env.contains_key("npm_config_cache"));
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
            "CARGO_TARGET_DIR",
            "SUMEX_PAGES_REMOTE",
            "SUMEX_PAGES_BRANCH",
            "SSH_AUTH_SOCK",
            "SUMEX_GIT_AUTHOR_NAME",
            "SUMEX_GIT_AUTHOR_EMAIL",
        ];

        step.env_allowlist = denied_cases
            .iter()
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
        let mut extra = BTreeMap::new();
        extra.insert("GOCACHE".to_string(), "/tmp/sumex-go-cache".to_string());
        extra.insert(
            "MAVEN_OPTS".to_string(),
            "-Dmaven.repo.local=/tmp/sumex-m2".to_string(),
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
            "/tmp/sumex-go-cache|-Dmaven.repo.local=/tmp/sumex-m2"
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
            "/tmp/sumex-go-cache"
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

        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, ws.join("escape_link")).unwrap();

        let runners: Vec<Box<dyn SandboxRunner>> = vec![
            Box::new(LocalIsolatedRunner),
            Box::new(LocalIsolatedRunner::with_extra_env(BTreeMap::new())),
            Box::new(OverlayIsolatedRunner),
            Box::new(OverlayIsolatedRunner::with_extra_env(BTreeMap::new())),
        ];

        for runner in &runners {
            // Valid workdir variants succeed (`"."`, `""`, `"sub/dir"`).
            for ok_wd in [".", "", "sub/dir"] {
                let mut step = mk_step(vec!["pwd"], 5000);
                step.workdir = ok_wd.into();
                let out = runner.execute_step(&ws, &step).await.unwrap();
                assert_eq!(out.exit_code, 0);
            }

            // Reject absolute, traversal, NUL, file-as-workdir, and symlink escape workdir.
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
}
