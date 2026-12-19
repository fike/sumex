pub mod firecracker;
pub mod overlay;

pub use firecracker::{FirecrackerConfig, FirecrackerRunner};
pub use overlay::{OverlayBackend, OverlayMount};

use async_trait::async_trait;
use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sumex_core::StepSpec;
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Maximum bytes retained per step output stream (`stdout` / `stderr`) to prevent OOM DoS.
pub const MAX_STEP_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAVEN_FILE_LOCK_FLAG: &str = "-Daether.syncContext.named.factory=file-lock";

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
    #[error("output artifact error: {0}")]
    OutputArtifact(#[from] sumex_core::PatchError),
}

#[derive(Debug, Clone, Default)]
pub struct StepDispatchContext {
    pub repo_id: String,
    pub risk_level: String,
    pub file_hashes: BTreeMap<String, String>,
    pub symlinks: BTreeMap<String, String>,
    pub upstream_inputs: Vec<String>,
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
    pub bun_cache: PathBuf,
    pub uv_cache: PathBuf,
    pub pip_cache: PathBuf,
    pub playwright_browsers: PathBuf,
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
            bun_cache: root_dir.join("bun-cache"),
            uv_cache: root_dir.join("uv-cache"),
            pip_cache: root_dir.join("pip-cache"),
            playwright_browsers: root_dir.join("playwright-browsers"),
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
            &layout.bun_cache,
            &layout.uv_cache,
            &layout.pip_cache,
            &layout.playwright_browsers,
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
            ("BUN_INSTALL_CACHE_DIR", &self.bun_cache),
            ("UV_CACHE_DIR", &self.uv_cache),
            ("PIP_CACHE_DIR", &self.pip_cache),
            ("PLAYWRIGHT_BROWSERS_PATH", &self.playwright_browsers),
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct QuotedFlag {
    raw: String,
    unquoted: String,
}

/// Splits whitespace-separated CLI flags while honoring `'...'`, `"..."`, and `\` escapes
/// so paths containing spaces are never split or corrupted.
fn split_quoted_flags(input: &str) -> Vec<QuotedFlag> {
    let mut out = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&first) = chars.peek() {
        if first.is_whitespace() {
            chars.next();
            continue;
        }
        let mut raw = String::new();
        let mut unquoted = String::new();
        let mut in_single = false;
        let mut in_double = false;
        while let Some(&ch) = chars.peek() {
            if !in_single && !in_double && ch.is_whitespace() {
                break;
            }
            chars.next();
            raw.push(ch);
            if in_single {
                if ch == '\'' {
                    in_single = false;
                } else {
                    unquoted.push(ch);
                }
            } else if in_double {
                if ch == '"' {
                    in_double = false;
                } else if ch == '\\' {
                    if let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\' | '$' | '`' | '\n')
                    {
                        chars.next();
                        raw.push(next);
                        unquoted.push(next);
                    } else {
                        unquoted.push(ch);
                    }
                } else {
                    unquoted.push(ch);
                }
            } else if ch == '\'' {
                in_single = true;
            } else if ch == '"' {
                in_double = true;
            } else if ch == '\\' {
                if let Some(next) = chars.next() {
                    raw.push(next);
                    unquoted.push(next);
                }
            } else {
                unquoted.push(ch);
            }
        }
        if !raw.is_empty() {
            out.push(QuotedFlag { raw, unquoted });
        }
    }
    out
}

fn format_maven_repo_flag(maven_repo_local: &Path) -> String {
    let raw_flag = format!("-Dmaven.repo.local={}", maven_repo_local.display());
    if raw_flag
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '$' | '`'))
    {
        let mut escaped = String::with_capacity(raw_flag.len() + 4);
        escaped.push('"');
        for ch in raw_flag.chars() {
            if matches!(ch, '"' | '\\' | '$' | '`') {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        escaped.push('"');
        escaped
    } else {
        raw_flag
    }
}

/// Ensures `-Dmaven.repo.local=<path>` and `-Daether.syncContext.named.factory=file-lock`
/// are present in `MAVEN_OPTS` without overwriting existing flags or corrupting spaced paths.
pub fn merge_maven_opts(existing: Option<&str>, maven_repo_local: &Path) -> String {
    let repo_flag = format_maven_repo_flag(maven_repo_local);
    let with_repo = merge_maven_flag(existing, &repo_flag);
    merge_maven_flag(Some(&with_repo), MAVEN_FILE_LOCK_FLAG)
}

fn force_maven_flag(existing: Option<&str>, flag: &str) -> String {
    let parsed_flag = split_quoted_flags(flag);
    let target_unquoted = parsed_flag
        .first()
        .map(|f| f.unquoted.as_str())
        .unwrap_or(flag);
    let prop_prefix = target_unquoted
        .split_once('=')
        .map(|(k, _)| format!("{k}="));

    let mut kept: Vec<String> = Vec::new();
    if let Some(s) = existing.map(str::trim).filter(|s| !s.is_empty()) {
        for tok in split_quoted_flags(s) {
            let matches_target = match &prop_prefix {
                Some(prefix) => tok.unquoted.starts_with(prefix),
                None => tok.unquoted == target_unquoted,
            };
            if !matches_target {
                kept.push(tok.raw);
            }
        }
    }
    kept.push(flag.to_string());
    kept.join(" ")
}

fn merge_maven_flag(existing: Option<&str>, flag: &str) -> String {
    let parsed_flag = split_quoted_flags(flag);
    let target_unquoted = parsed_flag
        .first()
        .map(|f| f.unquoted.as_str())
        .unwrap_or(flag);
    let prop_prefix = target_unquoted
        .split_once('=')
        .map(|(k, _)| format!("{k}="));

    match existing.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            let tokens = split_quoted_flags(s);
            let already_present = tokens.iter().any(|tok| match &prop_prefix {
                Some(prefix) => tok.unquoted.starts_with(prefix),
                None => tok.unquoted == target_unquoted,
            });
            if already_present {
                s.to_string()
            } else {
                format!("{s} {flag}")
            }
        }
        None => flag.to_string(),
    }
}

fn fnv1a_128_parts(parts: &[&[u8]]) -> u128 {
    const OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let mut hash = OFFSET;
    for part in parts {
        for &b in *part {
            hash ^= u128::from(b);
            hash = hash.wrapping_mul(PRIME);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

fn extract_project_identity(dir: &Path, out: &mut Vec<u8>) {
    let cargo_toml = dir.join("Cargo.toml");
    if let Ok(raw) = std::fs::read_to_string(&cargo_toml) {
        out.extend_from_slice(b"cargo:");
        let mut captured = false;
        for line in raw.lines().take(64) {
            let trimmed = line.trim();
            if trimmed == "[package]"
                || trimmed == "[workspace]"
                || trimmed.starts_with("name")
                || trimmed.starts_with("members")
            {
                out.extend_from_slice(trimmed.as_bytes());
                out.push(b'\n');
                captured = true;
            }
        }
        if !captured {
            let slice = raw
                .as_bytes()
                .get(..raw.len().min(1024))
                .unwrap_or_default();
            out.extend_from_slice(slice);
        }
    }
    let pipeline_ts = dir.join(".sumex/pipeline.ts");
    if let Ok(raw) = std::fs::read_to_string(&pipeline_ts) {
        out.extend_from_slice(b"pipeline:");
        let mut captured = false;
        for line in raw.lines().take(40) {
            let trimmed = line.trim();
            if trimmed.starts_with("name:") || trimmed.starts_with("\"name\"") {
                out.extend_from_slice(trimmed.as_bytes());
                out.push(b'\n');
                captured = true;
            }
        }
        if !captured {
            let slice = raw.as_bytes().get(..raw.len().min(512)).unwrap_or_default();
            out.extend_from_slice(slice);
        }
    }
}

fn derive_cargo_repo_scope(
    workspace_root: &Path,
    workdir: &Path,
    ctx: &StepDispatchContext,
) -> String {
    let repo_id = ctx.repo_id.trim();
    if !repo_id.is_empty() {
        return format!(
            "repo-{:032x}",
            fnv1a_128_parts(&[b"repo_id:", repo_id.as_bytes()])
        );
    }
    let mut identity = Vec::new();
    extract_project_identity(workspace_root, &mut identity);
    if workdir != workspace_root {
        extract_project_identity(workdir, &mut identity);
    }
    if identity.is_empty() {
        "default".to_string()
    } else {
        format!("ws-{:032x}", fnv1a_128_parts(&[&identity]))
    }
}

#[derive(Debug, Default)]
struct CargoTargetSlotAllocator {
    active: Arc<Mutex<HashSet<(PathBuf, usize)>>>,
}

struct CargoTargetSlotGuard {
    slot_dir: PathBuf,
    scope_dir: PathBuf,
    slot_id: usize,
    active: Arc<Mutex<HashSet<(PathBuf, usize)>>>,
    _lock_file: Option<File>,
}

impl Drop for CargoTargetSlotGuard {
    fn drop(&mut self) {
        // Explicitly release flock before closing fd so concurrent multi-threaded
        // Command::spawn() fork-before-exec cannot hold the shared open-file lock open.
        if let Some(ref lock_file) = self._lock_file {
            let _ = lock_file.unlock();
        }
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&(self.scope_dir.clone(), self.slot_id));
    }
}

impl CargoTargetSlotAllocator {
    fn acquire(
        &self,
        base_target_dir: &Path,
        repo_scope: &str,
    ) -> std::io::Result<CargoTargetSlotGuard> {
        let scope_dir = base_target_dir.join(repo_scope);
        std::fs::create_dir_all(&scope_dir)?;
        let canon_scope = std::fs::canonicalize(&scope_dir).unwrap_or_else(|_| scope_dir.clone());

        let mut slot_id = 0usize;
        loop {
            {
                let active = self
                    .active
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if active.contains(&(canon_scope.clone(), slot_id)) {
                    slot_id += 1;
                    continue;
                }
            }

            let lock_path = scope_dir.join(format!(".slot-{slot_id}.lock"));
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)?;

            let lock_file = match file.try_lock() {
                Ok(()) => Some(file),
                Err(TryLockError::WouldBlock) => {
                    slot_id += 1;
                    continue;
                }
                Err(TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Unsupported => None,
                Err(TryLockError::Error(e)) => return Err(e),
            };

            let mut active = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !active.insert((canon_scope.clone(), slot_id)) {
                slot_id += 1;
                continue;
            }
            drop(active);

            let slot_dir = scope_dir.join(format!("slot-{slot_id}"));
            let guard = CargoTargetSlotGuard {
                slot_dir,
                scope_dir: canon_scope,
                slot_id,
                active: self.active.clone(),
                _lock_file: lock_file,
            };
            std::fs::create_dir_all(&guard.slot_dir)?;
            return Ok(guard);
        }
    }
}

const REPO_SCOPED_CACHE_ENV_VARS: &[&str] = &[
    "GOCACHE",
    "GOMODCACHE",
    "npm_config_cache",
    "BUN_INSTALL_CACHE_DIR",
    "UV_CACHE_DIR",
    "PIP_CACHE_DIR",
    "PLAYWRIGHT_BROWSERS_PATH",
];

fn scope_extra_env_for_repo(
    extra_env: &BTreeMap<String, String>,
    alloc: &CargoTargetSlotAllocator,
    workspace_root: &Path,
    workdir: &Path,
    ctx: &StepDispatchContext,
) -> std::io::Result<(BTreeMap<String, String>, Option<CargoTargetSlotGuard>)> {
    let has_cargo = extra_env
        .get("CARGO_TARGET_DIR")
        .is_some_and(|v| !v.trim().is_empty());
    let has_maven = extra_env
        .get("MAVEN_OPTS")
        .is_some_and(|v| !v.trim().is_empty());
    let has_scoped_cache = REPO_SCOPED_CACHE_ENV_VARS
        .iter()
        .any(|k| extra_env.get(*k).is_some_and(|v| !v.trim().is_empty()));
    if !has_cargo && !has_maven && !has_scoped_cache {
        return Ok((extra_env.clone(), None));
    }

    let repo_scope = derive_cargo_repo_scope(workspace_root, workdir, ctx);
    let mut scoped = extra_env.clone();

    let cargo_guard = if let Some(base_target) = extra_env
        .get("CARGO_TARGET_DIR")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let guard = alloc.acquire(Path::new(base_target), &repo_scope)?;
        scoped.insert(
            "CARGO_TARGET_DIR".to_string(),
            guard.slot_dir.to_string_lossy().into_owned(),
        );
        Some(guard)
    } else {
        None
    };

    for key in REPO_SCOPED_CACHE_ENV_VARS {
        if let Some(base_val) = extra_env
            .get(*key)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let scoped_dir = Path::new(base_val).join(&repo_scope);
            std::fs::create_dir_all(&scoped_dir)?;
            scoped.insert(
                (*key).to_string(),
                scoped_dir.to_string_lossy().into_owned(),
            );
        }
    }

    if let Some(maven_opts) = extra_env
        .get("MAVEN_OPTS")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        for tok in split_quoted_flags(maven_opts) {
            if let Some(base_repo) = tok
                .unquoted
                .strip_prefix("-Dmaven.repo.local=")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let scoped_m2 = Path::new(base_repo).join(&repo_scope);
                std::fs::create_dir_all(&scoped_m2)?;
                let updated =
                    force_maven_flag(Some(maven_opts), &format_maven_repo_flag(&scoped_m2));
                scoped.insert("MAVEN_OPTS".to_string(), updated);
                break;
            }
        }
    }

    Ok((scoped, cargo_guard))
}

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

fn sync_overlay_declared_outputs(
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

const DENIED_ALLOWLIST_ENV_VARS: &[&str] = &[
    // Control Plane & cloud credentials / sockets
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
    "GEMINI_API_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AZURE_CLIENT_SECRET",
    "GCP_SERVICE_ACCOUNT_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "PYPI_TOKEN",
    "TWINE_PASSWORD",
    "NUGET_API_KEY",
    "DOCKER_AUTH_CONFIG",
    "VAULT_TOKEN",
    "DATABASE_URL",
    "SSH_AUTH_SOCK",
    // Dynamic linker, libc & shell startup injection
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "IFS",
    "CDPATH",
    "ZDOTDIR",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "HOSTALIASES",
    "LOCPATH",
    "NLSPATH",
    "RES_OPTIONS",
    // Language runtime / interpreter hijack
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_EXTRA_CA_CERTS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "JVM_OPTS",
    // Rust / Cargo build-wrapper hijack
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    // Git command / exec injection
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_EXEC_PATH",
    "GIT_ASKPASS",
    "GIT_TEMPLATE_DIR",
    "GIT_PROXY_COMMAND",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_PAGER",
    "GIT_EXTERNAL_DIFF",
];

const DENIED_ALLOWLIST_ENV_PREFIXES: &[&str] = &[
    "SUMEX_SECRET_",
    "SUMEX_GITHUB_",
    "SUMEX_K8S_",
    "SUMEX_EVAL_",
    "SUMEX_GRPC_",
    "DYLD_",
    "LD_",
    "GIT_CONFIG_",
    "BASH_FUNC_",
    "CARGO_REGISTRIES_",
];

const PROTECTED_RUNNER_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "TMPDIR",
    "CARGO_TARGET_DIR",
    "GOCACHE",
    "GOMODCACHE",
    "NPM_CONFIG_CACHE",
    "BUN_INSTALL_CACHE_DIR",
    "UV_CACHE_DIR",
    "PIP_CACHE_DIR",
    "PLAYWRIGHT_BROWSERS_PATH",
];

/// Returns `true` if `key` is a sensitive Control Plane secret, credential, or dynamic-linker
/// variable that must never be exposed via `step.env_allowlist` or static `step.env`.
pub fn is_denied_allowlist_env_var(key: &str) -> bool {
    let normalized = key.trim().to_ascii_uppercase();
    if normalized.is_empty() || normalized.contains('=') || normalized.contains('\0') {
        return true;
    }
    if normalized.starts_with("CARGO_TARGET_")
        && (normalized.ends_with("_RUNNER")
            || normalized.ends_with("_LINKER")
            || normalized.ends_with("_RUSTFLAGS"))
    {
        return true;
    }
    DENIED_ALLOWLIST_ENV_VARS
        .iter()
        .any(|denied| normalized == *denied)
        || DENIED_ALLOWLIST_ENV_PREFIXES
            .iter()
            .any(|prefix| normalized.starts_with(prefix))
}

pub(crate) fn is_protected_runner_env_var(key: &str) -> bool {
    let normalized = key.trim().to_ascii_uppercase();
    PROTECTED_RUNNER_ENV_VARS
        .iter()
        .any(|protected| normalized == *protected)
}

pub(crate) fn is_denied_static_env_var(key: &str) -> bool {
    is_denied_allowlist_env_var(key) || key.chars().any(char::is_whitespace)
}

/// Resolved `(env_allowlist, static_env)` pairs ready for collision-free action-key hashing.
pub type ResolvedActionEnv = (Vec<(String, Option<String>)>, Vec<(String, String)>);

/// Resolves declared `step.env_allowlist` keys against the host environment and returns
/// `(allowlisted_env, static_env)` separately without key-prefix collisions.
pub fn resolve_action_env(step: &StepSpec) -> ResolvedActionEnv {
    let allowlisted: Vec<(String, Option<String>)> = step
        .env_allowlist
        .iter()
        .map(|key| {
            let val = (!is_denied_allowlist_env_var(key))
                .then(|| std::env::var(key).ok())
                .flatten();
            (key.clone(), val)
        })
        .collect();
    let static_env: Vec<(String, String)> = step
        .env
        .iter()
        .filter(|(key, val)| !is_denied_static_env_var(key) && !val.contains('\0'))
        .map(|(key, val)| (key.clone(), val.clone()))
        .collect();
    (allowlisted, static_env)
}

/// Resolves declared `step.env_allowlist` keys against the host environment for action-key hashing,
/// plus deterministic sorted static `step.env` entries when present.
/// Denied variables resolve to `None` (allowlist) or are skipped (static) so secrets never leak into cache keys.
pub fn resolve_allowlisted_env(step: &StepSpec) -> Vec<(String, Option<String>)> {
    let (mut resolved, static_env) = resolve_action_env(step);
    for (key, val) in static_env {
        resolved.push((format!("static:{key}"), Some(val)));
    }
    resolved
}

fn insert_step_env_var(
    env: &mut BTreeMap<String, String>,
    key: &str,
    val: String,
    extra_env: &BTreeMap<String, String>,
) {
    if key.eq_ignore_ascii_case("MAVEN_OPTS")
        && let Some(extra_maven) = extra_env.get("MAVEN_OPTS")
    {
        let mut merged = val;
        for tok in split_quoted_flags(extra_maven) {
            if tok.unquoted.starts_with("-Dmaven.repo.local=")
                || tok
                    .unquoted
                    .starts_with("-Daether.syncContext.named.factory=")
            {
                merged = force_maven_flag(Some(&merged), &tok.raw);
            }
        }
        env.insert("MAVEN_OPTS".to_string(), merged);
    } else if !is_protected_runner_env_var(key)
        && !extra_env.keys().any(|k| k.eq_ignore_ascii_case(key))
    {
        env.insert(key.to_string(), val);
    }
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
    for (key, val) in &step.env {
        if is_denied_static_env_var(key) || val.contains('\0') {
            continue;
        }
        insert_step_env_var(&mut env, key, val.clone(), extra_env);
    }
    for key in &step.env_allowlist {
        if is_denied_allowlist_env_var(key) {
            continue;
        }
        if let Some(val) = lookup(key) {
            insert_step_env_var(&mut env, key, val, extra_env);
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
        // SAFETY: `signal_process_group_with` guarantees `target <= -2`, so `libc::kill`
        // never targets PID 0 (own process group) or -1 (all user processes).
        unsafe {
            let _ = libc::kill(target as libc::pid_t, libc::SIGKILL);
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

    fn disarm(&mut self) {
        self.pgid = None;
    }
}

#[cfg(unix)]
impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn poll_child_unreaped(pid: u32) -> std::io::Result<Option<bool>> {
    loop {
        // SAFETY: `libc::siginfo_t` is a plain C ABI struct where all-zeros is a valid
        // initial representation before the kernel populates it via `waitid`.
        let mut siginfo: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `&raw mut siginfo` points to a valid, properly aligned, writable
        // `libc::siginfo_t` for the duration of the syscall; `WNOWAIT` leaves the child
        // unreaped so the caller can signal its process group before PID/PGID recycling.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &raw mut siginfo,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            return Ok((siginfo.si_signo != 0).then_some(true));
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if matches!(err.raw_os_error(), Some(libc::ENOSYS) | Some(libc::EINVAL)) {
            return Ok(Some(false));
        }
        return Err(err);
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
async fn wait_child_unreaped(
    pid: u32,
    sigchld: &mut tokio::signal::unix::Signal,
) -> std::io::Result<bool> {
    loop {
        if let Some(done) = poll_child_unreaped(pid)? {
            return Ok(done);
        }
        if sigchld.recv().await.is_none() {
            return Ok(false);
        }
    }
}

#[cfg(unix)]
async fn wait_child_and_cleanup_pg<F, Fut>(
    child: &mut tokio::process::Child,
    pg_guard: &mut ProcessGroupGuard,
    wait_unreaped: F,
) -> std::io::Result<std::process::ExitStatus>
where
    F: FnOnce(u32) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<bool>>,
{
    if let Some(pid) = child.id()
        && wait_unreaped(pid).await?
    {
        // Kill orphaned process-group children BEFORE `child.wait()` reaps `pid`,
        // preventing any race with OS PID/PGID recycling.
        pg_guard.kill_now();
        return child.wait().await;
    }
    let status = child.wait().await;
    // Even when `waitid(WNOWAIT)` is unavailable (`ENOSYS`/`EINVAL`/non-Linux),
    // kill any remaining process-group members rather than silently disarming.
    pg_guard.kill_now();
    status
}

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
async fn wait_child_unreaped(
    _pid: u32,
    _sigchld: &mut tokio::signal::unix::Signal,
) -> std::io::Result<bool> {
    Ok(false)
}

fn truncate_buf_to_limit(buf: &mut Vec<u8>, max_bytes: usize) {
    let marker = format!("\n... [sumex: output truncated at {max_bytes} bytes]\n");
    let marker_bytes = marker.as_bytes();
    if max_bytes >= marker_bytes.len() {
        let mut keep = max_bytes - marker_bytes.len();
        while keep > 0
            && buf
                .get(keep)
                .is_some_and(|b| (b & 0b1100_0000) == 0b1000_0000)
        {
            keep -= 1;
        }
        buf.truncate(keep);
        buf.extend_from_slice(marker_bytes);
    } else {
        buf.truncate(max_bytes);
    }
}

fn spawn_pipe_reader<R>(pipe: Option<R>) -> Option<tokio::task::JoinHandle<Vec<u8>>>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    spawn_pipe_reader_with_limit(pipe, MAX_STEP_OUTPUT_BYTES)
}

fn spawn_pipe_reader_with_limit<R>(
    pipe: Option<R>,
    max_bytes: usize,
) -> Option<tokio::task::JoinHandle<Vec<u8>>>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    pipe.map(|mut reader| {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut truncated = false;
            loop {
                match reader.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if buf.len() < max_bytes {
                            let avail = max_bytes - buf.len();
                            let take = avail.min(n);
                            buf.extend_from_slice(chunk.get(..take).unwrap_or_default());
                            if take < n {
                                truncated = true;
                            }
                        } else {
                            truncated = true;
                        }
                    }
                }
            }
            if truncated {
                truncate_buf_to_limit(&mut buf, max_bytes);
            }
            buf
        })
    })
}

async fn drain_output_task(task: Option<tokio::task::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    drain_output_task_with_timeout(task, Duration::from_secs(2)).await
}

async fn drain_output_task_with_timeout(
    task: Option<tokio::task::JoinHandle<Vec<u8>>>,
    timeout: Duration,
) -> Vec<u8> {
    let Some(mut handle) = task else {
        return Vec::new();
    };
    match tokio::time::timeout(timeout, &mut handle).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => Vec::new(),
        Err(_) => {
            handle.abort();
            let _ = handle.await;
            Vec::new()
        }
    }
}

fn append_capped_output(acc: &mut Vec<u8>, chunk: &[u8], truncated: &mut bool, max_bytes: usize) {
    if *truncated || chunk.is_empty() {
        return;
    }
    if acc.len() + chunk.len() <= max_bytes {
        acc.extend_from_slice(chunk);
        return;
    }
    let avail = max_bytes.saturating_sub(acc.len());
    acc.extend_from_slice(chunk.get(..avail).unwrap_or_default());
    truncate_buf_to_limit(acc, max_bytes);
    *truncated = true;
}

const ETXTBSY_MAX_SPAWN_ATTEMPTS: usize = 8;

async fn retry_spawn_on_etxtbsy<T, F>(mut spawn_fn: F) -> std::io::Result<T>
where
    F: FnMut() -> std::io::Result<T>,
{
    let mut backoff_ms = 1u64;
    for attempt in 1..=ETXTBSY_MAX_SPAWN_ATTEMPTS {
        match spawn_fn() {
            Ok(val) => return Ok(val),
            Err(err)
                if err.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && attempt < ETXTBSY_MAX_SPAWN_ATTEMPTS =>
            {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = backoff_ms.saturating_mul(2).min(64);
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!("ETXTBSY_MAX_SPAWN_ATTEMPTS is >= 1")
}

pub(crate) async fn spawn_command_retrying_etxtbsy(
    cmd: &mut Command,
) -> std::io::Result<tokio::process::Child> {
    retry_spawn_on_etxtbsy(|| cmd.spawn()).await
}

struct AbortOnDropHandle(Option<tokio::task::JoinHandle<Vec<u8>>>);

impl AbortOnDropHandle {
    fn take(&mut self) -> Option<tokio::task::JoinHandle<Vec<u8>>> {
        self.0.take()
    }
}

impl Drop for AbortOnDropHandle {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

async fn run_single_command_with_timeout(
    workdir: &Path,
    step_id: &str,
    argv: &[String],
    step_env: &BTreeMap<String, String>,
    timeout: Duration,
    step_timeout_ms: u64,
    #[cfg(unix)] sigchld: &mut tokio::signal::unix::Signal,
) -> Result<(i32, Vec<u8>, Vec<u8>), RunnerError> {
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| RunnerError::EmptyCommand(step_id.to_string()))?;

    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear()
        .envs(step_env);
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = spawn_command_retrying_etxtbsy(&mut cmd).await?;
    #[cfg(unix)]
    let mut pg_guard = ProcessGroupGuard::new(child.id());

    let mut stdout_task = AbortOnDropHandle(spawn_pipe_reader(child.stdout.take()));
    let mut stderr_task = AbortOnDropHandle(spawn_pipe_reader(child.stderr.take()));

    #[cfg(unix)]
    let status = {
        let wait_fut = wait_child_and_cleanup_pg(&mut child, &mut pg_guard, |pid| {
            wait_child_unreaped(pid, sigchld)
        });
        match tokio::time::timeout(timeout, wait_fut).await {
            Ok(wait_res) => wait_res?,
            Err(_) => {
                if child.id().is_some() {
                    pg_guard.kill_now();
                } else {
                    pg_guard.disarm();
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
                if let Some(h) = stdout_task.take() {
                    h.abort();
                    let _ = h.await;
                }
                if let Some(h) = stderr_task.take() {
                    h.abort();
                    let _ = h.await;
                }
                return Err(RunnerError::TimedOut {
                    step: step_id.to_string(),
                    timeout_ms: step_timeout_ms,
                });
            }
        }
    };

    #[cfg(not(unix))]
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(wait_res) => wait_res?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            if let Some(h) = stdout_task.take() {
                h.abort();
                let _ = h.await;
            }
            if let Some(h) = stderr_task.take() {
                h.abort();
                let _ = h.await;
            }
            return Err(RunnerError::TimedOut {
                step: step_id.to_string(),
                timeout_ms: step_timeout_ms,
            });
        }
    };

    let stdout = drain_output_task(stdout_task.take()).await;
    let stderr = drain_output_task(stderr_task.take()).await;
    Ok((status.code().unwrap_or(-1), stdout, stderr))
}

async fn execute_in_dir_with_env(
    backend_name: &'static str,
    workdir: &Path,
    step: &StepSpec,
    extra_env: &BTreeMap<String, String>,
) -> Result<StepExecutionOutput, RunnerError> {
    let commands = step.effective_commands();
    if commands.is_empty()
        || commands
            .iter()
            .any(|argv| argv.first().is_none_or(|p| p.trim().is_empty()))
    {
        return Err(RunnerError::EmptyCommand(step.id.clone()));
    }

    let step_env = build_step_env(step, extra_env, |k| std::env::var(k).ok());
    let clamped_timeout_ms = step.resources.timeout_ms.clamp(
        sumex_core::dag::MIN_TIMEOUT_MS,
        sumex_core::dag::MAX_TIMEOUT_MS,
    );
    let total_timeout = Duration::from_millis(clamped_timeout_ms);
    let t0 = Instant::now();
    let deadline = t0 + total_timeout;

    #[cfg(unix)]
    let mut sigchld = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())?;

    let mut stdout_acc = Vec::new();
    let mut stderr_acc = Vec::new();
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let mut last_exit_code = 0;

    for argv in commands {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(RunnerError::TimedOut {
                step: step.id.clone(),
                timeout_ms: clamped_timeout_ms,
            });
        };
        if remaining.is_zero() {
            return Err(RunnerError::TimedOut {
                step: step.id.clone(),
                timeout_ms: clamped_timeout_ms,
            });
        }

        let (code, cmd_stdout, cmd_stderr) = run_single_command_with_timeout(
            workdir,
            &step.id,
            argv,
            &step_env,
            remaining,
            clamped_timeout_ms,
            #[cfg(unix)]
            &mut sigchld,
        )
        .await?;

        append_capped_output(
            &mut stdout_acc,
            &cmd_stdout,
            &mut stdout_truncated,
            MAX_STEP_OUTPUT_BYTES,
        );
        append_capped_output(
            &mut stderr_acc,
            &cmd_stderr,
            &mut stderr_truncated,
            MAX_STEP_OUTPUT_BYTES,
        );
        last_exit_code = code;
        if code != 0 {
            break;
        }
    }

    let duration_ms = t0.elapsed().as_millis() as u64;
    Ok(StepExecutionOutput {
        exit_code: last_exit_code,
        stdout: stdout_acc,
        stderr: stderr_acc,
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
        assert_eq!(
            merge_maven_opts(None, &layout.maven_repo_local),
            format!("-Dmaven.repo.local={m2} {MAVEN_FILE_LOCK_FLAG}")
        );
        assert_eq!(
            merge_maven_opts(Some("  "), &layout.maven_repo_local),
            format!("-Dmaven.repo.local={m2} {MAVEN_FILE_LOCK_FLAG}")
        );
        assert_eq!(
            merge_maven_opts(Some("-Xmx512m"), &layout.maven_repo_local),
            format!("-Xmx512m -Dmaven.repo.local={m2} {MAVEN_FILE_LOCK_FLAG}")
        );
        assert_eq!(
            merge_maven_opts(
                Some("-Xmx1g -Dmaven.repo.local=/custom/m2"),
                &layout.maven_repo_local
            ),
            format!("-Xmx1g -Dmaven.repo.local=/custom/m2 {MAVEN_FILE_LOCK_FLAG}")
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
            Some(format!("-Dmaven.repo.local={m2} {MAVEN_FILE_LOCK_FLAG}").as_str())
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
            Some(format!("-Xmx1024m -Dmaven.repo.local={m2} {MAVEN_FILE_LOCK_FLAG}").as_str())
        );
        assert_eq!(merged_env.get("PATH").map(String::as_str), Some("/usr/bin"));

        let allow_empty_maven = build_step_env(&step, &no_cargo, |k| match k {
            "MAVEN_OPTS" => Some("  ".into()),
            _ => None,
        });
        assert_eq!(
            allow_empty_maven.get("MAVEN_OPTS").map(String::as_str),
            Some(format!("-Dmaven.repo.local={m2} {MAVEN_FILE_LOCK_FLAG}").as_str())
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
        assert!(merged.contains("-Xmx1g"));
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
            Vec::new()
        });
        let drained =
            drain_output_task_with_timeout(Some(stalled_task), Duration::from_millis(30)).await;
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

        // Verify resolve_allowlisted_env suppresses denied secrets while keeping normal env names.
        let mut env_step = mk_step(vec!["true"], 5000);
        let denied_var = format!("{}_{}", "GITHUB", "TOKEN");
        env_step.env_allowlist = vec![
            denied_var.clone(),
            "PATH".to_string(),
            "SUMEX_MISSING_ENV_XYZ".to_string(),
        ];
        let resolved = resolve_allowlisted_env(&env_step);
        assert_eq!(resolved[0], (denied_var, None));
        assert_eq!(resolved[1].0, "PATH");
        assert!(resolved[1].1.is_some());
        assert_eq!(resolved[2], ("SUMEX_MISSING_ENV_XYZ".to_string(), None));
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
                (
                    "static:CARGO_TARGET_DIR".to_string(),
                    Some("/host/escape".to_string()),
                ),
                ("static:Z_VAR".to_string(), Some("2".to_string())),
            ]
        );
        let (allow_only, static_only) = resolve_action_env(&static_step);
        assert_eq!(allow_only, vec![("SUMEX_TEST_VAR".to_string(), None)]);
        assert_eq!(
            static_only,
            vec![
                ("A_VAR".to_string(), "1".to_string()),
                ("CARGO_TARGET_DIR".to_string(), "/host/escape".to_string()),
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
        // 1. SUMEX_GRPC_* variables must be blocked from allowlist and static env.
        assert!(is_denied_allowlist_env_var("SUMEX_GRPC_TLS_KEY"));
        assert!(is_denied_allowlist_env_var("sumex_grpc_ca_cert"));
        assert!(is_denied_allowlist_env_var("SUMEX_GRPC_TLS_CERT"));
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
        let guard = AbortOnDropHandle(Some(tokio::spawn(async move {
            let _tracker = DropTracker(dropped_c);
            tokio::time::sleep(Duration::from_secs(30)).await;
            Vec::new()
        })));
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
            "-Dmaven.repo.local=/safe/m2 -Daether.syncContext.named.factory=file-lock".to_string(),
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
        assert_ne!(env_a.get("CARGO_TARGET_DIR"), env_b.get("CARGO_TARGET_DIR"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn issue_203_wait_child_fallback_kills_orphaned_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("orphan.pid");
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(format!(
                "sleep 60 & echo $! > '{}'; exit 0",
                pid_file.display()
            ))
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
}
