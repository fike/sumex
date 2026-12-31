// SPDX-License-Identifier: Apache-2.0

//! Ephemeral per-step service lifecycle management: embedded `molock` HTTP/SSE/fault sidecars,
//! CoW `reflink`/copy database snapshots, and pluggable Neon / Kubernetes `VolumeSnapshot` hooks.

pub mod branch_hook;
pub mod cow;
pub mod molock;

pub use branch_hook::{
    ExternalBranchHandle, build_k8s_volume_snapshot_pvc_manifest, parse_allowed_branch_hook_origins,
};
pub use cow::{CowCloneMode, CowCloneResult, clone_snapshot_dir, try_reflink_files};
pub use molock::{EmbeddedMolockServer, MolockConfig, MolockRoute};

use crate::RunnerError;
use crate::env::{is_denied_static_env_var, is_protected_runner_env_var};
use crate::process::kill_process_group;
use crate::sandbox::{KernelIsolationMode, KernelSandboxConfig, PreparedStepSandbox};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use sumex_core::{
    ServiceBranchHook, ServiceKind, ServiceSpec, StepSpec, normalize_service_env_prefix,
};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use ulid::Ulid;

fn is_safe_rel_path(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.contains('\0')
        && !raw.starts_with('/')
        && !raw.starts_with('\\')
        && !sumex_diff::has_windows_drive_prefix(raw)
        && !raw.split(['/', '\\']).any(|seg| seg == "..")
}

/// Resolves a workspace-relative path and rejects traversal or symlink escapes outside `workspace_root`.
pub fn resolve_contained_workspace_path(
    workspace_root: &Path,
    rel: &str,
) -> Result<PathBuf, RunnerError> {
    if !is_safe_rel_path(rel) {
        return Err(RunnerError::ServiceFailed(format!(
            "unsafe service path '{rel}'"
        )));
    }
    let canon_root = std::fs::canonicalize(workspace_root).map_err(|e| {
        RunnerError::ServiceFailed(format!(
            "failed to canonicalize workspace root '{}': {e}",
            workspace_root.display()
        ))
    })?;
    let candidate = workspace_root.join(rel);
    let canon_target = std::fs::canonicalize(&candidate).map_err(|e| {
        RunnerError::ServiceFailed(format!("failed to resolve service path '{rel}': {e}"))
    })?;
    if !canon_target.starts_with(&canon_root) {
        return Err(RunnerError::ServiceFailed(format!(
            "service path '{rel}' escapes workspace root"
        )));
    }
    Ok(canon_target)
}

/// Replaces `{port}`, `{host}`, `{data_dir}`, `{config_path}`, and `{session}` placeholders in argv.
pub fn substitute_service_placeholders(
    args: &[String],
    port: u16,
    data_dir: Option<&Path>,
    config_path: Option<&Path>,
    session: Option<&str>,
) -> Vec<String> {
    let port_str = port.to_string();
    let data_dir_str = data_dir
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let config_str = config_path
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let session_str = session.unwrap_or_default();

    args.iter()
        .map(|arg| {
            arg.replace("{port}", &port_str)
                .replace("{host}", "127.0.0.1")
                .replace("{data_dir}", &data_dir_str)
                .replace("{config_path}", &config_str)
                .replace("{session}", session_str)
        })
        .collect()
}

/// Builds the executable argv for a service, using explicit `svc.command` when provided
/// or returning default flags for `postgres`/`redis` (empty signals embedded `molock`).
pub fn build_default_service_argv(
    svc: &ServiceSpec,
    port: u16,
    data_dir: Option<&Path>,
    config_path: Option<&Path>,
    session: Option<&str>,
) -> Vec<String> {
    if !svc.command.is_empty() {
        return substitute_service_placeholders(&svc.command, port, data_dir, config_path, session);
    }
    let port_str = port.to_string();
    match svc.kind {
        ServiceKind::Molock => Vec::new(),
        ServiceKind::Postgres => {
            let mut argv = vec![
                "postgres".to_string(),
                "-h".to_string(),
                "127.0.0.1".to_string(),
                "-p".to_string(),
                port_str,
            ];
            if let Some(dir) = data_dir {
                argv.push("-D".to_string());
                argv.push(dir.to_string_lossy().into_owned());
            }
            argv
        }
        ServiceKind::Redis => {
            let mut argv = vec![
                "redis-server".to_string(),
                "--bind".to_string(),
                "127.0.0.1".to_string(),
                "--port".to_string(),
                port_str,
                "--save".to_string(),
                String::new(),
                "--appendonly".to_string(),
                "no".to_string(),
            ];
            if let Some(dir) = data_dir {
                argv.push("--dir".to_string());
                argv.push(dir.to_string_lossy().into_owned());
            }
            argv
        }
    }
}

/// Computes environment variables injected into a step for a provisioned service.
pub fn build_service_env_vars(
    svc: &ServiceSpec,
    port: Option<u16>,
    session: Option<&str>,
    branch_handle: Option<&ExternalBranchHandle>,
    pvc_manifest_json: Option<&str>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let prefix = normalize_service_env_prefix(&svc.name);

    if let Some(p) = port {
        let port_str = p.to_string();
        env.insert(format!("SUMEX_SVC_{prefix}_HOST"), "127.0.0.1".to_string());
        env.insert(format!("SUMEX_SVC_{prefix}_PORT"), port_str.clone());
        match svc.kind {
            ServiceKind::Molock => {
                let url = format!("http://127.0.0.1:{p}");
                env.insert(format!("SUMEX_SVC_{prefix}_URL"), url.clone());
                env.insert("MOLOCK_URL".to_string(), url);
                if let Some(tok) = session {
                    env.insert(format!("SUMEX_SVC_{prefix}_SESSION"), tok.to_string());
                    env.insert("MOLOCK_SESSION".to_string(), tok.to_string());
                }
            }
            ServiceKind::Postgres => {
                let url = format!("postgres://postgres@127.0.0.1:{p}/postgres");
                env.insert(format!("SUMEX_SVC_{prefix}_URL"), url.clone());
                env.insert("PGHOST".to_string(), "127.0.0.1".to_string());
                env.insert("PGPORT".to_string(), port_str);
                env.insert("DATABASE_URL".to_string(), url);
            }
            ServiceKind::Redis => {
                let url = format!("redis://127.0.0.1:{p}");
                env.insert(format!("SUMEX_SVC_{prefix}_URL"), url.clone());
                env.insert("REDIS_HOST".to_string(), "127.0.0.1".to_string());
                env.insert("REDIS_PORT".to_string(), port_str);
                env.insert("REDIS_URL".to_string(), url);
            }
        }
    }

    if let Some(handle) = branch_handle {
        env.insert(
            format!("SUMEX_SVC_{prefix}_BRANCH_ID"),
            handle.branch_id.clone(),
        );
        env.insert(
            format!("SUMEX_SVC_{prefix}_BRANCH_PROVIDER"),
            handle.provider.clone(),
        );
        if let Some(ref db_url) = handle.database_url {
            env.insert(format!("SUMEX_SVC_{prefix}_URL"), db_url.clone());
            if svc.kind == ServiceKind::Postgres {
                env.insert("DATABASE_URL".to_string(), db_url.clone());
            }
        }
    }

    if let Some(manifest) = pvc_manifest_json {
        env.insert(
            format!("SUMEX_SVC_{prefix}_PVC_MANIFEST"),
            manifest.to_string(),
        );
    }

    env
}

const LOOPBACK_PORT_RESERVATION_TTL: Duration = Duration::from_secs(10);
const MAX_LOOPBACK_PORT_ATTEMPTS: usize = 32;
static RECENT_LOOPBACK_PORTS: OnceLock<Mutex<HashMap<u16, Instant>>> = OnceLock::new();

fn claim_loopback_port_slot(
    reserved: &mut HashMap<u16, Instant>,
    port: u16,
    now: Instant,
    ttl: Duration,
) -> bool {
    reserved.retain(|_, expires_at| *expires_at > now);
    if reserved.contains_key(&port) {
        return false;
    }
    reserved.insert(port, now + ttl);
    true
}

async fn allocate_loopback_port_from(
    reserved: &Mutex<HashMap<u16, Instant>>,
    ttl: Duration,
    max_attempts: usize,
) -> Result<u16, RunnerError> {
    let mut held_listeners = Vec::new();
    for _ in 0..max_attempts {
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
            RunnerError::ServiceFailed(format!("failed to allocate loopback port: {e}"))
        })?;
        let port = listener
            .local_addr()
            .map_err(|e| RunnerError::ServiceFailed(format!("failed to read loopback port: {e}")))?
            .port();
        let claimed = {
            let mut guard = reserved.lock().unwrap_or_else(|p| p.into_inner());
            claim_loopback_port_slot(&mut guard, port, Instant::now(), ttl)
        };
        if claimed {
            drop(listener);
            drop(held_listeners);
            return Ok(port);
        }
        held_listeners.push(listener);
    }
    Err(RunnerError::ServiceFailed(format!(
        "failed to allocate non-colliding loopback port after {max_attempts} attempts"
    )))
}

async fn allocate_loopback_port() -> Result<u16, RunnerError> {
    let reserved = RECENT_LOOPBACK_PORTS.get_or_init(|| Mutex::new(HashMap::new()));
    allocate_loopback_port_from(
        reserved,
        LOOPBACK_PORT_RESERVATION_TTL,
        MAX_LOOPBACK_PORT_ATTEMPTS,
    )
    .await
}

async fn wait_for_service_readiness(
    svc: &ServiceSpec,
    port: u16,
    readiness_path: Option<&str>,
    session: Option<&str>,
    mut child: Option<&mut Child>,
) -> Result<(), RunnerError> {
    let timeout = Duration::from_millis(svc.startup_timeout_ms);
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(proc_child) = child.as_deref_mut()
            && let Some(status) = proc_child.try_wait().map_err(|e| {
                RunnerError::ServiceFailed(format!(
                    "failed polling service '{}' exit status: {e}",
                    svc.name
                ))
            })?
        {
            return Err(RunnerError::ServiceFailed(format!(
                "service '{}' exited prematurely with status {status}",
                svc.name
            )));
        }

        let ready = if let Some(rp) = readiness_path {
            molock::http_get_loopback(port, rp, session, Duration::from_millis(500))
                .await
                .is_ok_and(|resp| (200..=399).contains(&resp.status))
        } else {
            tokio::time::timeout(
                Duration::from_millis(250),
                TcpStream::connect(("127.0.0.1", port)),
            )
            .await
            .is_ok_and(|res| res.is_ok())
        };
        if ready {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(RunnerError::ServiceFailed(format!(
                "service '{}' failed readiness check on 127.0.0.1:{port} within {}ms",
                svc.name, svc.startup_timeout_ms
            )));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

const MAX_MOLOCK_CONFIG_BYTES: u64 = 1024 * 1024;

fn load_molock_config(path: Option<&Path>) -> Result<MolockConfig, RunnerError> {
    let Some(cfg_path) = path else {
        return Ok(MolockConfig::default());
    };
    let meta = std::fs::metadata(cfg_path).map_err(|e| {
        RunnerError::ServiceFailed(format!(
            "failed to stat molock config '{}': {e}",
            cfg_path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(RunnerError::ServiceFailed(format!(
            "molock config '{}' must be a regular file",
            cfg_path.display()
        )));
    }
    let file = std::fs::File::open(cfg_path).map_err(|e| {
        RunnerError::ServiceFailed(format!(
            "failed to open molock config '{}': {e}",
            cfg_path.display()
        ))
    })?;
    let mut raw = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, MAX_MOLOCK_CONFIG_BYTES + 1),
        &mut raw,
    )
    .map_err(|e| {
        RunnerError::ServiceFailed(format!(
            "failed to read molock config '{}': {e}",
            cfg_path.display()
        ))
    })?;
    if raw.len() as u64 > MAX_MOLOCK_CONFIG_BYTES {
        return Err(RunnerError::ServiceFailed(format!(
            "molock config '{}' exceeds {MAX_MOLOCK_CONFIG_BYTES}-byte limit",
            cfg_path.display()
        )));
    }
    serde_json::from_slice(&raw).map_err(|e| {
        RunnerError::ServiceFailed(format!(
            "invalid molock config JSON '{}': {e}",
            cfg_path.display()
        ))
    })
}

fn build_sidecar_trusted_env(
    step_tmp: Option<&Path>,
    lookup: impl Fn(&str) -> Option<String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in ["PATH", "HOME", "USER", "TMPDIR", "LANG", "LC_ALL"] {
        if let Some(val) = lookup(key) {
            env.insert(key.to_string(), val);
        }
    }
    if let Some(tmp) = step_tmp {
        env.insert("TMPDIR".to_string(), tmp.to_string_lossy().into_owned());
    }
    env
}

fn build_sidecar_env(
    svc: &ServiceSpec,
    port: u16,
    data_dir: Option<&Path>,
    step_tmp: Option<&Path>,
) -> BTreeMap<String, String> {
    let mut env = build_sidecar_trusted_env(step_tmp, |k| std::env::var(k).ok());
    for (k, v) in &svc.env {
        if !is_denied_static_env_var(k)
            && !is_protected_runner_env_var(k)
            && !k.eq_ignore_ascii_case("SUMEX_SVC_PORT")
            && !k.eq_ignore_ascii_case("SUMEX_SVC_DATA_DIR")
            && !v.contains('\0')
        {
            env.insert(k.clone(), v.clone());
        }
    }
    env.insert("SUMEX_SVC_PORT".to_string(), port.to_string());
    if let Some(dir) = data_dir {
        env.insert(
            "SUMEX_SVC_DATA_DIR".to_string(),
            dir.to_string_lossy().into_owned(),
        );
    }
    env
}

enum RunningBackend {
    EmbeddedMolock(EmbeddedMolockServer),
    Subprocess {
        child: Child,
        pgid: Option<u32>,
        _tracked_child: Option<crate::fs_cleanup::TrackedChildGuard>,
    },
    ExternalOnly,
}

struct RunningService {
    name: String,
    verify_requests: bool,
    backend: RunningBackend,
    branch_handle: Option<ExternalBranchHandle>,
    snapshot_tmpdir: Option<crate::WritableTempDir>,
    // Declared AFTER `snapshot_tmpdir` so Drop deletes the dir before removing its tracking marker.
    _tracked_snapshot_dir: Option<crate::TrackedTempDirGuard>,
    _sandbox: Option<Arc<PreparedStepSandbox>>,
}

impl RunningService {
    async fn shutdown(mut self) {
        match std::mem::replace(&mut self.backend, RunningBackend::ExternalOnly) {
            RunningBackend::EmbeddedMolock(srv) => srv.shutdown().await,
            RunningBackend::Subprocess {
                mut child,
                pgid,
                _tracked_child,
            } => {
                #[cfg(unix)]
                if let Some(id) = pgid {
                    kill_process_group(id);
                }
                #[cfg(not(unix))]
                let _ = pgid;
                let _ = child.kill().await;
                let _ = child.wait().await;
                drop(_tracked_child);
            }
            RunningBackend::ExternalOnly => {}
        }
        if let Some(handle) = self.branch_handle.take() {
            let _ = branch_hook::teardown_neon_branch(&handle).await;
        }
        drop(self.snapshot_tmpdir.take());
        drop(self._tracked_snapshot_dir.take());
    }
}

impl Drop for RunningService {
    fn drop(&mut self) {
        if let RunningBackend::Subprocess { pgid: Some(id), .. } = self.backend {
            #[cfg(unix)]
            kill_process_group(id);
            #[cfg(not(unix))]
            let _ = id;
        }
        if let Some(handle) = self.branch_handle.take() {
            match tokio::runtime::Handle::try_current() {
                Ok(rt) => {
                    rt.spawn(async move {
                        let _ = branch_hook::teardown_neon_branch(&handle).await;
                    });
                }
                Err(_) => {
                    tracing::warn!(
                        service = %self.name,
                        branch_id = %handle.branch_id,
                        "RunningService dropped outside Tokio runtime; skipping Neon branch teardown"
                    );
                }
            }
        }
        drop(self.snapshot_tmpdir.take());
        drop(self._tracked_snapshot_dir.take());
    }
}

struct PendingServiceGuard {
    name: String,
    snapshot_tmpdir: Option<crate::WritableTempDir>,
    tracked_snapshot_dir: Option<crate::TrackedTempDirGuard>,
    branch_handle: Option<ExternalBranchHandle>,
    molock: Option<EmbeddedMolockServer>,
    subprocess: Option<(Child, Option<u32>, Option<crate::fs_cleanup::TrackedChildGuard>)>,
    sandbox: Option<Arc<PreparedStepSandbox>>,
}

impl PendingServiceGuard {
    fn new(name: String) -> Self {
        Self {
            name,
            snapshot_tmpdir: None,
            tracked_snapshot_dir: None,
            branch_handle: None,
            molock: None,
            subprocess: None,
            sandbox: None,
        }
    }

    async fn rollback(mut self) {
        if let Some((mut child, pgid, tracked_child)) = self.subprocess.take() {
            #[cfg(unix)]
            if let Some(id) = pgid {
                kill_process_group(id);
            }
            #[cfg(not(unix))]
            let _ = pgid;
            let _ = child.kill().await;
            let _ = child.wait().await;
            drop(tracked_child);
        }
        if let Some(srv) = self.molock.take() {
            srv.shutdown().await;
        }
        if let Some(handle) = self.branch_handle.take() {
            let _ = branch_hook::teardown_neon_branch(&handle).await;
        }
        drop(self.snapshot_tmpdir.take());
        drop(self.tracked_snapshot_dir.take());
    }

    fn into_running(mut self, verify_requests: bool) -> RunningService {
        let backend = if let Some((child, pgid, tracked_child)) = self.subprocess.take() {
            RunningBackend::Subprocess {
                child,
                pgid,
                _tracked_child: tracked_child,
            }
        } else if let Some(srv) = self.molock.take() {
            RunningBackend::EmbeddedMolock(srv)
        } else {
            RunningBackend::ExternalOnly
        };
        RunningService {
            name: std::mem::take(&mut self.name),
            verify_requests,
            backend,
            branch_handle: self.branch_handle.take(),
            snapshot_tmpdir: self.snapshot_tmpdir.take(),
            _tracked_snapshot_dir: self.tracked_snapshot_dir.take(),
            _sandbox: self.sandbox.take(),
        }
    }
}

impl Drop for PendingServiceGuard {
    fn drop(&mut self) {
        if let Some((child, pgid, tracked_child)) = self.subprocess.take() {
            #[cfg(unix)]
            if let Some(id) = pgid {
                kill_process_group(id);
            }
            #[cfg(not(unix))]
            let _ = pgid;
            drop(child);
            drop(tracked_child);
        }
        if let Some(handle) = self.branch_handle.take() {
            match tokio::runtime::Handle::try_current() {
                Ok(rt) => {
                    rt.spawn(async move {
                        let _ = branch_hook::teardown_neon_branch(&handle).await;
                    });
                }
                Err(_) => {
                    tracing::warn!(
                        service = %self.name,
                        branch_id = %handle.branch_id,
                        "PendingServiceGuard dropped outside Tokio runtime; skipping Neon branch teardown"
                    );
                }
            }
        }
        drop(self.molock.take());
        drop(self.snapshot_tmpdir.take());
        drop(self.tracked_snapshot_dir.take());
    }
}

/// RAII guard owning all ephemeral sidecar services, CoW snapshot directories, and external
/// branch handles started for a single pipeline step.
pub struct StepServicesGuard {
    services: Vec<RunningService>,
    env: BTreeMap<String, String>,
    redaction_values: Vec<String>,
}

impl StepServicesGuard {
    /// Returns an empty no-op guard for steps without declarative services.
    pub fn empty() -> Self {
        Self {
            services: Vec::new(),
            env: BTreeMap::new(),
            redaction_values: Vec::new(),
        }
    }

    /// Starts every service declared on `step`, rolling back already-started services on error.
    pub async fn start_all(workspace_root: &Path, step: &StepSpec) -> Result<Self, RunnerError> {
        let allowed_origins = parse_allowed_branch_hook_origins(
            &std::env::var("SUMEX_NEON_ALLOWED_API_ORIGINS").unwrap_or_default(),
        );
        Self::start_all_with_options(
            workspace_root,
            step,
            &KernelSandboxConfig::off(),
            None,
            &allowed_origins,
        )
        .await
    }

    /// Starts every service declared on `step` with kernel sandbox enforcement and explicit
    /// `branch_hook` origin allowlisting, rolling back already-started services on error.
    pub(crate) async fn start_all_with_options(
        workspace_root: &Path,
        step: &StepSpec,
        sandbox_config: &KernelSandboxConfig,
        step_tmp: Option<&Path>,
        allowed_branch_hook_origins: &[String],
    ) -> Result<Self, RunnerError> {
        if step.services.is_empty() {
            return Ok(Self::empty());
        }
        let mut guard = Self::empty();
        for svc in &step.services {
            match start_single_service(
                workspace_root,
                step,
                svc,
                sandbox_config,
                step_tmp,
                allowed_branch_hook_origins,
            )
            .await
            {
                Ok((running, svc_env, svc_redactions)) => {
                    guard.env.extend(svc_env);
                    guard.redaction_values.extend(svc_redactions);
                    guard.services.push(running);
                }
                Err(err) => {
                    guard.shutdown().await;
                    return Err(err);
                }
            }
        }
        Ok(guard)
    }

    /// Returns the combined environment variables exported by all started services.
    pub fn env(&self) -> &BTreeMap<String, String> {
        &self.env
    }

    /// Returns dynamic secrets (such as external database branch passwords) that must be
    /// scrubbed from step stdout/stderr and partial timeout logs.
    pub fn redaction_values(&self) -> &[String] {
        &self.redaction_values
    }

    /// Verifies request expectations on every `molock` service configured with `verify_requests`.
    pub async fn verify_all(&self) -> Result<(), RunnerError> {
        for running in &self.services {
            if running.verify_requests
                && let RunningBackend::EmbeddedMolock(ref srv) = running.backend
            {
                srv.verify().await.map_err(|e| {
                    RunnerError::ServiceVerificationFailed(format!(
                        "molock service '{}' verification failed: {e}",
                        running.name
                    ))
                })?;
            }
        }
        Ok(())
    }

    /// Tears down all services in reverse startup order, including external branch deletion.
    pub async fn shutdown(mut self) {
        while let Some(running) = self.services.pop() {
            running.shutdown().await;
        }
    }
}

fn same_filesystem(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

fn is_usable_snapshot_parent(candidate: &Path, src_dir: &Path) -> bool {
    if candidate == Path::new("/") {
        return false;
    }
    std::fs::symlink_metadata(candidate).is_ok_and(|meta| meta.file_type().is_dir())
        && same_filesystem(candidate, src_dir)
}

fn create_snapshot_tmpdir_with_fallback(
    workspace_root: &Path,
    src_dir: &Path,
    fallback_tmp: &Path,
) -> Result<TempDir, RunnerError> {
    if same_filesystem(fallback_tmp, src_dir)
        && let Ok(tmp) = tempfile::Builder::new()
            .prefix("sumex-svc-snap-")
            .tempdir_in(fallback_tmp)
    {
        return Ok(tmp);
    }

    if let Ok(canon_ws) = std::fs::canonicalize(workspace_root) {
        if let Some(ws_parent) = canon_ws.parent()
            && is_usable_snapshot_parent(ws_parent, src_dir)
            && let Ok(tmp) = tempfile::Builder::new()
                .prefix("sumex-svc-snap-")
                .tempdir_in(ws_parent)
        {
            return Ok(tmp);
        }

        if let Some(src_parent) = src_dir.parent()
            && src_parent != canon_ws
            && src_parent.starts_with(&canon_ws)
            && is_usable_snapshot_parent(src_parent, src_dir)
            && let Ok(tmp) = tempfile::Builder::new()
                .prefix("sumex-svc-snap-")
                .tempdir_in(src_parent)
        {
            return Ok(tmp);
        }
    }

    tempfile::Builder::new()
        .prefix("sumex-svc-snap-")
        .tempdir_in(fallback_tmp)
        .map_err(|e| RunnerError::ServiceFailed(format!("failed to create snapshot tempdir: {e}")))
}

fn create_snapshot_tmpdir(workspace_root: &Path, src_dir: &Path) -> Result<TempDir, RunnerError> {
    create_snapshot_tmpdir_with_fallback(workspace_root, src_dir, &std::env::temp_dir())
}

async fn start_single_service(
    workspace_root: &Path,
    step: &StepSpec,
    svc: &ServiceSpec,
    sandbox_config: &KernelSandboxConfig,
    step_tmp: Option<&Path>,
    allowed_branch_hook_origins: &[String],
) -> Result<(RunningService, BTreeMap<String, String>, Vec<String>), RunnerError> {
    let mut pending = PendingServiceGuard::new(svc.name.clone());
    let config_path = match svc.config_path {
        Some(ref rel) => Some(resolve_contained_workspace_path(workspace_root, rel)?),
        None => None,
    };

    if let Some(ref rel) = svc.snapshot_dir {
        let src_dir = resolve_contained_workspace_path(workspace_root, rel)?;
        let tmp = create_snapshot_tmpdir(workspace_root, &src_dir)?;
        crate::fs_cleanup::write_owner_pid_marker(tmp.path());
        pending.tracked_snapshot_dir = crate::fs_cleanup::TrackedTempDirGuard::register(tmp.path());
        pending.snapshot_tmpdir = Some(crate::WritableTempDir::new(tmp));
        let snap_path = pending
            .snapshot_tmpdir
            .as_ref()
            .expect("snapshot_tmpdir set immediately above")
            .path();
        let clone_stats = clone_snapshot_dir(&src_dir, snap_path)?;
        tracing::debug!(
            service = %svc.name,
            mode = ?clone_stats.mode,
            files_copied = clone_stats.files_copied,
            files_reflinked = clone_stats.files_reflinked,
            bytes_copied = clone_stats.bytes_copied,
            snapshot_dir = %snap_path.display(),
            "cloned service snapshot directory"
        );
    }

    let mut pvc_manifest_json: Option<String> = None;
    let mut redaction_values = Vec::new();
    if let Some(ref hook) = svc.branch_hook {
        match hook {
            ServiceBranchHook::Neon {
                project_id,
                parent_branch_id,
                api_base_url,
            } => {
                let api_key = std::env::var("SUMEX_NEON_API_KEY").ok();
                let branch_name = format!("sumex-{}-{}", step.id, Ulid::generate());
                let handle = branch_hook::provision_neon_branch(
                    project_id,
                    parent_branch_id.as_deref(),
                    api_base_url,
                    &branch_name,
                    api_key.as_deref(),
                    allowed_branch_hook_origins,
                )
                .await?;
                if let Some(uri) = handle.database_url.as_deref() {
                    redaction_values.extend(branch_hook::extract_url_password_redactions(uri));
                }
                pending.branch_handle = Some(handle);
            }
            ServiceBranchHook::K8sVolumeSnapshot {
                snapshot_class,
                source_snapshot,
                namespace,
                storage_size,
            } => {
                let claim_name = format!(
                    "sumex-{}-{}",
                    svc.name.to_ascii_lowercase().replace(['_', ':', '.'], "-"),
                    Ulid::generate().to_string().to_ascii_lowercase()
                );
                let manifest = build_k8s_volume_snapshot_pvc_manifest(
                    &claim_name,
                    snapshot_class,
                    source_snapshot,
                    namespace.as_deref(),
                    storage_size,
                );
                pvc_manifest_json = Some(manifest.to_string());
            }
        }
    }

    let session_token = (svc.kind == ServiceKind::Molock && svc.session_isolation)
        .then(|| format!("molock-{}", Ulid::generate()));

    // Embedded `molock` server path when no custom `command` is supplied.
    if svc.kind == ServiceKind::Molock && svc.command.is_empty() {
        let cfg = load_molock_config(config_path.as_deref())?;
        let srv = EmbeddedMolockServer::start(cfg, session_token.clone()).await?;
        let port = srv.port();
        pending.molock = Some(srv);
        let probe_path = svc.readiness_path.as_deref().unwrap_or("/__molock/health");
        if let Err(err) =
            wait_for_service_readiness(svc, port, Some(probe_path), session_token.as_deref(), None)
                .await
        {
            pending.rollback().await;
            return Err(err);
        }
        let env = build_service_env_vars(
            svc,
            Some(port),
            session_token.as_deref(),
            pending.branch_handle.as_ref(),
            pvc_manifest_json.as_deref(),
        );
        return Ok((
            pending.into_running(svc.verify_requests),
            env,
            redaction_values,
        ));
    }

    // External-only branch hook (no local command or snapshot directory to spawn).
    if pending.branch_handle.is_some() && svc.command.is_empty() && pending.snapshot_tmpdir.is_none()
    {
        let env = build_service_env_vars(
            svc,
            None,
            None,
            pending.branch_handle.as_ref(),
            pvc_manifest_json.as_deref(),
        );
        return Ok((pending.into_running(false), env, redaction_values));
    }

    let port = allocate_loopback_port().await?;
    let data_dir_path = pending
        .snapshot_tmpdir
        .as_ref()
        .map(crate::WritableTempDir::path);
    let argv = build_default_service_argv(
        svc,
        port,
        data_dir_path,
        config_path.as_deref(),
        session_token.as_deref(),
    );
    let (program, args) = argv.split_first().ok_or_else(|| {
        RunnerError::ServiceFailed(format!("service '{}' resolved empty command", svc.name))
    })?;

    if sandbox_config.is_enabled() {
        if sandbox_config.mode == KernelIsolationMode::Strict && sandbox_config.isolate_network {
            pending.rollback().await;
            return Err(RunnerError::ServiceFailed(format!(
                "service '{}' cannot combine strict isolate_network with loopback sidecar",
                svc.name
            )));
        }
        let mut sidecar_cfg = sandbox_config.clone();
        sidecar_cfg.isolate_network = false;
        if let Some(dir) = data_dir_path {
            sidecar_cfg.extra_rw_paths.push(dir.to_path_buf());
        }
        if let Some(tmp) = step_tmp {
            sidecar_cfg.extra_rw_paths.push(tmp.to_path_buf());
        }
        let sidecar_trusted_env = build_sidecar_trusted_env(step_tmp, |k| std::env::var(k).ok());
        match PreparedStepSandbox::prepare(
            &sidecar_cfg,
            workspace_root,
            None,
            &sidecar_trusted_env,
            &step.resources,
            &format!("{}:svc:{}", step.id, svc.name),
        ) {
            Ok(prepared) => pending.sandbox = Some(Arc::new(prepared)),
            Err(err) => {
                pending.rollback().await;
                return Err(err);
            }
        }
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(workspace_root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env_clear()
        .envs(build_sidecar_env(svc, port, data_dir_path, step_tmp));
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(target_os = "linux")]
    if let Some(ref sb) = pending.sandbox
        && sb.has_pre_exec_hooks()
    {
        let sb_for_exec = Arc::clone(sb);
        // SAFETY: `apply_in_pre_exec` performs only async-signal-safe syscalls on
        // pre-allocated buffers and pre-opened descriptors owned by `sb_for_exec`.
        unsafe {
            cmd.pre_exec(move || sb_for_exec.apply_in_pre_exec());
        }
    }

    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            pending.rollback().await;
            return Err(RunnerError::ServiceFailed(format!(
                "failed to spawn service '{}' ({program}): {e}",
                svc.name
            )));
        }
    };
    let pgid = child.id();
    let tracked_child =
        pgid.and_then(|pid| crate::fs_cleanup::TrackedChildGuard::register("svc", pid, true));
    pending.subprocess = Some((child, pgid, tracked_child));

    let readiness_res = {
        let Some((child_ref, _, _)) = pending.subprocess.as_mut() else {
            unreachable!("subprocess populated immediately above")
        };
        wait_for_service_readiness(
            svc,
            port,
            svc.readiness_path.as_deref(),
            session_token.as_deref(),
            Some(child_ref),
        )
        .await
    };
    if let Err(err) = readiness_res {
        pending.rollback().await;
        return Err(err);
    }

    let env = build_service_env_vars(
        svc,
        Some(port),
        session_token.as_deref(),
        pending.branch_handle.as_ref(),
        pvc_manifest_json.as_deref(),
    );
    Ok((pending.into_running(false), env, redaction_values))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumex_core::{
        AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, IsolationTier,
        ResourceLimits, Stage,
    };

    fn mk_svc(name: &str, kind: ServiceKind) -> ServiceSpec {
        ServiceSpec {
            name: name.into(),
            kind,
            command: vec![],
            config_path: None,
            snapshot_dir: None,
            readiness_path: None,
            startup_timeout_ms: 5_000,
            env: BTreeMap::new(),
            session_isolation: false,
            verify_requests: false,
            branch_hook: None,
        }
    }

    fn mk_step(services: Vec<ServiceSpec>) -> StepSpec {
        StepSpec {
            id: "svc-unit".into(),
            name: None,
            stage: Stage::PrePr,
            command: vec!["true".into()],
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: BTreeMap::new(),
            cache_policy: CachePolicy::Disabled,
            ast_early_cutoff: AstEarlyCutoffConfig::default(),
            flakiness: FlakinessConfig::default(),
            resources: ResourceLimits::default(),
            distiller: DistillerKind::Auto,
            isolation: IsolationTier::Auto,
            concurrency_group: None,
            concurrency: None,
            priority: sumex_core::StepPriority::Normal,
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            services,
            schedule: None,
        }
    }

    #[test]
    fn substitutes_placeholders_builds_default_argv_and_env_vars() {
        let substituted = substitute_service_placeholders(
            &[
                "{host}:{port}".into(),
                "{data_dir}".into(),
                "{config_path}".into(),
                "{session}".into(),
            ],
            5432,
            Some(Path::new("/tmp/d")),
            Some(Path::new("/tmp/c.json")),
            Some("tok-1"),
        );
        assert_eq!(
            substituted,
            vec!["127.0.0.1:5432", "/tmp/d", "/tmp/c.json", "tok-1"]
        );

        let pg_argv = build_default_service_argv(
            &mk_svc("db", ServiceKind::Postgres),
            5432,
            Some(Path::new("/tmp/pg")),
            None,
            None,
        );
        assert_eq!(
            pg_argv,
            vec!["postgres", "-h", "127.0.0.1", "-p", "5432", "-D", "/tmp/pg"]
        );

        let redis_argv = build_default_service_argv(
            &mk_svc("cache", ServiceKind::Redis),
            6379,
            Some(Path::new("/tmp/r")),
            None,
            None,
        );
        assert!(redis_argv.contains(&"redis-server".to_string()));
        assert!(redis_argv.contains(&"6379".to_string()));
        assert!(redis_argv.contains(&"/tmp/r".to_string()));

        assert!(
            build_default_service_argv(&mk_svc("m", ServiceKind::Molock), 8080, None, None, None)
                .is_empty()
        );

        let mock_env = build_service_env_vars(
            &mk_svc("stripe-mock", ServiceKind::Molock),
            Some(8088),
            Some("s1"),
            None,
            None,
        );
        assert_eq!(mock_env["SUMEX_SVC_STRIPE_MOCK_PORT"], "8088");
        assert_eq!(mock_env["MOLOCK_URL"], "http://127.0.0.1:8088");
        assert_eq!(mock_env["MOLOCK_SESSION"], "s1");

        let pg_env = build_service_env_vars(
            &mk_svc("main-db", ServiceKind::Postgres),
            Some(5433),
            None,
            None,
            Some("{\"kind\":\"PersistentVolumeClaim\"}"),
        );
        assert_eq!(pg_env["PGPORT"], "5433");
        assert_eq!(
            pg_env["DATABASE_URL"],
            "postgres://postgres@127.0.0.1:5433/postgres"
        );
        assert!(pg_env.contains_key("SUMEX_SVC_MAIN_DB_PVC_MANIFEST"));

        let redis_env = build_service_env_vars(
            &mk_svc("kv", ServiceKind::Redis),
            Some(6380),
            None,
            None,
            None,
        );
        assert_eq!(redis_env["REDIS_URL"], "redis://127.0.0.1:6380");

        // External branch URL overrides DATABASE_URL for postgres only, not redis.
        let branch =
            ExternalBranchHandle::for_test("br-9", Some("postgres://u@127.0.0.1:5432/ephemeral"));
        let pg_branch_env = build_service_env_vars(
            &mk_svc("pg-ext", ServiceKind::Postgres),
            None,
            None,
            Some(&branch),
            None,
        );
        assert_eq!(
            pg_branch_env["DATABASE_URL"],
            "postgres://u@127.0.0.1:5432/ephemeral"
        );
        let redis_branch_env = build_service_env_vars(
            &mk_svc("redis-ext", ServiceKind::Redis),
            None,
            None,
            Some(&branch),
            None,
        );
        assert!(!redis_branch_env.contains_key("DATABASE_URL"));
        assert_eq!(
            redis_branch_env["SUMEX_SVC_REDIS_EXT_URL"],
            "postgres://u@127.0.0.1:5432/ephemeral"
        );
    }

    #[test]
    fn resolves_contained_workspace_path_and_rejects_escape() {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(ws.path().join("mock.json"), "{}").unwrap();
        let ok = resolve_contained_workspace_path(ws.path(), "mock.json").unwrap();
        assert!(ok.ends_with("mock.json"));

        assert!(resolve_contained_workspace_path(ws.path(), "").is_err());
        assert!(resolve_contained_workspace_path(ws.path(), "../x").is_err());
        assert!(resolve_contained_workspace_path(ws.path(), "/etc/passwd").is_err());

        #[cfg(unix)]
        {
            let secret = outside.path().join("secret.json");
            std::fs::write(&secret, "{}").unwrap();
            std::os::unix::fs::symlink(&secret, ws.path().join("escape.json")).unwrap();
            assert!(matches!(
                resolve_contained_workspace_path(ws.path(), "escape.json"),
                Err(RunnerError::ServiceFailed(msg)) if msg.contains("escapes")
            ));
        }
    }

    #[tokio::test]
    async fn starts_verifies_and_rolls_back_services_on_partial_failure() {
        let ws = tempfile::tempdir().unwrap();
        let cfg = serde_json::json!({
            "routes": [{
                "method": "GET",
                "path": "/ping",
                "status": 200,
                "body": "pong",
                "expect_calls": 1
            }]
        });
        std::fs::write(ws.path().join("molock.json"), cfg.to_string()).unwrap();

        let mut molock_svc = mk_svc("api-mock", ServiceKind::Molock);
        molock_svc.config_path = Some("molock.json".into());
        molock_svc.session_isolation = true;
        molock_svc.verify_requests = true;

        let guard = StepServicesGuard::start_all(ws.path(), &mk_step(vec![molock_svc.clone()]))
            .await
            .unwrap();
        let port: u16 = guard.env()["SUMEX_SVC_API_MOCK_PORT"].parse().unwrap();
        let session = guard.env()["MOLOCK_SESSION"].clone();

        assert!(guard.verify_all().await.is_err());
        let resp = molock::http_get_loopback(port, "/ping", Some(&session), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "pong");
        assert!(guard.verify_all().await.is_ok());
        guard.shutdown().await;

        // Second service exits immediately -> startup fails and rolls back first service.
        let mut failing_svc = mk_svc("bad-svc", ServiceKind::Redis);
        failing_svc.command = vec![
            "python3".into(),
            "-c".into(),
            "import sys; sys.exit(7)".into(),
        ];
        let err =
            match StepServicesGuard::start_all(ws.path(), &mk_step(vec![molock_svc, failing_svc]))
                .await
            {
                Ok(_) => panic!("expected startup failure"),
                Err(e) => e,
            };
        assert!(matches!(err, RunnerError::ServiceFailed(msg) if msg.contains("prematurely")));
    }

    #[tokio::test]
    async fn starts_subprocess_with_snapshot_clone_and_k8s_pvc_manifest() {
        let ws = tempfile::tempdir().unwrap();
        let snap = ws.path().join("snap");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::write(snap.join("seed.txt"), "initial-v1").unwrap();

        let py_srv = r#"
import http.server, os, sys
port = int(sys.argv[1])
data_dir = sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = open(os.path.join(data_dir, "seed.txt"), "rb").read()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
"#;
        let mut svc = mk_svc("pg-snap", ServiceKind::Postgres);
        svc.snapshot_dir = Some("snap".into());
        svc.readiness_path = Some("/".into());
        svc.command = vec![
            "python3".into(),
            "-c".into(),
            py_srv.into(),
            "{port}".into(),
            "{data_dir}".into(),
        ];
        svc.branch_hook = Some(ServiceBranchHook::K8sVolumeSnapshot {
            snapshot_class: "csi-snap".into(),
            source_snapshot: "seed-1".into(),
            namespace: Some("ci".into()),
            storage_size: "1Gi".into(),
        });

        let guard = StepServicesGuard::start_all(ws.path(), &mk_step(vec![svc]))
            .await
            .unwrap();
        let port: u16 = guard.env()["SUMEX_SVC_PG_SNAP_PORT"].parse().unwrap();
        assert!(guard.env().contains_key("SUMEX_SVC_PG_SNAP_PVC_MANIFEST"));
        let resp = molock::http_get_loopback(port, "/", None, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "initial-v1");
        guard.shutdown().await;
    }

    #[test]
    fn build_sidecar_env_filters_denied_vars_and_load_molock_config_handles_errors() {
        let mut svc = mk_svc("db", ServiceKind::Postgres);
        svc.env.insert("SAFE_FLAG".into(), "yes".into());
        svc.env.insert("LD_PRELOAD".into(), "/bad.so".into());
        svc.env
            .insert("GITHUB_TOKEN".into(), format!("ghp_{}", "a".repeat(36)));
        svc.env.insert("HAS_NUL".into(), "bad\0val".into());
        svc.env.insert("PATH".into(), "/evil/bin".into());
        svc.env.insert("HOME".into(), "/evil/home".into());
        svc.env.insert("TMPDIR".into(), "/evil/tmp".into());
        svc.env.insert("CARGO_HOME".into(), "/evil/cargo".into());
        svc.env.insert("SUMEX_SVC_PORT".into(), "1".into());
        svc.env.insert("SUMEX_SVC_DATA_DIR".into(), "/evil".into());
        let env = build_sidecar_env(
            &svc,
            5544,
            Some(Path::new("/tmp/snap-data")),
            Some(Path::new("/tmp/step-priv")),
        );
        assert_eq!(env.get("SAFE_FLAG").map(String::as_str), Some("yes"));
        assert_eq!(env.get("SUMEX_SVC_PORT").map(String::as_str), Some("5544"));
        assert_eq!(
            env.get("SUMEX_SVC_DATA_DIR").map(String::as_str),
            Some("/tmp/snap-data")
        );
        assert_eq!(
            env.get("TMPDIR").map(String::as_str),
            Some("/tmp/step-priv")
        );
        assert_ne!(env.get("PATH").map(String::as_str), Some("/evil/bin"));
        assert_ne!(env.get("HOME").map(String::as_str), Some("/evil/home"));
        assert!(!env.contains_key("CARGO_HOME"));
        assert!(!env.contains_key("LD_PRELOAD"));
        assert!(!env.contains_key("GITHUB_TOKEN"));
        assert!(!env.contains_key("HAS_NUL"));

        assert!(load_molock_config(None).unwrap().routes.is_empty());
        let dir = tempfile::tempdir().unwrap();
        assert!(load_molock_config(Some(&dir.path().join("missing.json"))).is_err());
        let bad_json = dir.path().join("bad.json");
        std::fs::write(&bad_json, "{not-json").unwrap();
        assert!(load_molock_config(Some(&bad_json)).is_err());
    }

    #[tokio::test]
    async fn tcp_readiness_timeout_and_drop_cleanup_kill_subprocess_and_remove_snapshot() {
        let ws = tempfile::tempdir().unwrap();
        let snap = ws.path().join("snap");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::write(snap.join("marker.txt"), "seed").unwrap();

        // Closed privileged loopback port (port 1) triggers TCP readiness timeout without racing ephemeral ports.
        let mut timeout_svc = mk_svc("slow", ServiceKind::Redis);
        timeout_svc.startup_timeout_ms = 100;
        let err = wait_for_service_readiness(&timeout_svc, 1, None, None, None)
            .await
            .unwrap_err();
        assert!(matches!(err, RunnerError::ServiceFailed(msg) if msg.contains("readiness check")));

        // Subprocess started with TCP-only readiness (readiness_path: None), then dropped without shutdown().
        let py_srv = r#"
import http.server, sys
port = int(sys.argv[1])
data_dir = sys.argv[2].encode()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(data_dir)))
        self.end_headers()
        self.wfile.write(data_dir)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
"#;
        let mut svc = mk_svc("drop-db", ServiceKind::Postgres);
        svc.snapshot_dir = Some("snap".into());
        svc.command = vec![
            "python3".into(),
            "-c".into(),
            py_srv.into(),
            "{port}".into(),
            "{data_dir}".into(),
        ];
        let guard = StepServicesGuard::start_all(ws.path(), &mk_step(vec![svc]))
            .await
            .unwrap();
        let port: u16 = guard.env()["SUMEX_SVC_DROP_DB_PORT"].parse().unwrap();
        let clone_dir = molock::http_get_loopback(port, "/", None, Duration::from_secs(2))
            .await
            .unwrap()
            .body;
        assert!(Path::new(&clone_dir).exists());

        drop(guard);
        assert!(
            !Path::new(&clone_dir).exists(),
            "snapshot tempdir leaked on drop"
        );
        let mut closed = false;
        for _ in 0..40 {
            if std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                Duration::from_millis(50),
            )
            .is_err()
            {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(closed, "subprocess port leaked on guard drop");
    }

    #[tokio::test]
    async fn covers_molock_session_false_custom_cmd_readiness_path_and_branch_shutdown() {
        let ws = tempfile::tempdir().unwrap();
        let py = if Path::new("/usr/bin/python3").exists() {
            "/usr/bin/python3"
        } else {
            "python3"
        };

        // 1. Embedded molock with session_isolation = false omits MOLOCK_SESSION.
        let no_sess_svc = mk_svc("open-mock", ServiceKind::Molock);
        let guard = StepServicesGuard::start_all(ws.path(), &mk_step(vec![no_sess_svc]))
            .await
            .unwrap();
        assert!(!guard.env().contains_key("MOLOCK_SESSION"));
        guard.shutdown().await;

        // 2. Embedded molock honors explicit readiness_path (fails when path returns 404).
        let mut bad_probe = mk_svc("bad-probe", ServiceKind::Molock);
        bad_probe.readiness_path = Some("/missing-health".into());
        bad_probe.startup_timeout_ms = 100;
        let err = match StepServicesGuard::start_all(ws.path(), &mk_step(vec![bad_probe])).await {
            Ok(_) => panic!("expected readiness failure for custom readiness_path"),
            Err(e) => e,
        };
        assert!(matches!(err, RunnerError::ServiceFailed(msg) if msg.contains("readiness check")));

        // 3. Custom command on molock spawns subprocess instead of embedded server.
        let py_custom = r#"
import http.server, sys
port = int(sys.argv[1])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "6")
        self.end_headers()
        self.wfile.write(b"custom")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
"#;
        let mut custom_molock = mk_svc("custom-mock", ServiceKind::Molock);
        custom_molock.readiness_path = Some("/".into());
        custom_molock.command = vec![py.into(), "-c".into(), py_custom.into(), "{port}".into()];
        let guard = StepServicesGuard::start_all(ws.path(), &mk_step(vec![custom_molock]))
            .await
            .unwrap();
        let port: u16 = guard.env()["SUMEX_SVC_CUSTOM_MOCK_PORT"].parse().unwrap();
        let body = molock::http_get_loopback(port, "/", None, Duration::from_secs(2))
            .await
            .unwrap()
            .body;
        assert_eq!(body, "custom");
        guard.shutdown().await;

        // 4. Neon branch hook + custom command spawns local process AND DELETEs branch on shutdown().
        let neon_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let neon_port = neon_listener.local_addr().unwrap().port();
        let deleted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let deleted_srv = std::sync::Arc::clone(&deleted);
        let neon_srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) =
                    tokio::time::timeout(Duration::from_secs(2), neon_listener.accept())
                        .await
                        .expect("timed out waiting for neon call")
                        .unwrap();
                let mut buf = [0u8; 4096];
                let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                    .await
                    .unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]);
                let resp = if raw.starts_with("POST ") {
                    molock::format_http_response(
                        201,
                        "application/json",
                        &BTreeMap::new(),
                        br#"{"branch":{"id":"br-drop-1"},"connection_uris":[{"connection_uri":"postgres://app:svc_pw_42@127.0.0.1:5432/db"}]}"#,
                    )
                } else {
                    if raw.starts_with("DELETE ") {
                        deleted_srv.store(true, std::sync::atomic::Ordering::Release);
                    }
                    molock::format_http_response(200, "application/json", &BTreeMap::new(), b"{}")
                };
                tokio::io::AsyncWriteExt::write_all(&mut stream, &resp)
                    .await
                    .unwrap();
            }
        });

        let mut pg_hybrid = mk_svc("pg-hyb", ServiceKind::Postgres);
        pg_hybrid.readiness_path = Some("/".into());
        pg_hybrid.command = vec![py.into(), "-c".into(), py_custom.into(), "{port}".into()];
        pg_hybrid.branch_hook = Some(ServiceBranchHook::Neon {
            project_id: "p1".into(),
            parent_branch_id: None,
            api_base_url: format!("http://127.0.0.1:{neon_port}/api/v2"),
        });
        let unallowed_err = match StepServicesGuard::start_all_with_options(
            ws.path(),
            &mk_step(vec![pg_hybrid.clone()]),
            &KernelSandboxConfig::off(),
            None,
            &[],
        )
        .await
        {
            Ok(_) => panic!("expected unallowed branch_hook origin to fail closed"),
            Err(e) => e,
        };
        assert!(
            unallowed_err
                .to_string()
                .contains("SUMEX_NEON_ALLOWED_API_ORIGINS")
        );

        let guard = StepServicesGuard::start_all_with_options(
            ws.path(),
            &mk_step(vec![pg_hybrid]),
            &KernelSandboxConfig::off(),
            None,
            &[format!("http://127.0.0.1:{neon_port}")],
        )
        .await
        .unwrap();
        assert_eq!(guard.env()["SUMEX_SVC_PG_HYB_BRANCH_ID"], "br-drop-1");
        assert!(guard.env().contains_key("SUMEX_SVC_PG_HYB_PORT"));
        assert!(StepServicesGuard::empty().redaction_values().is_empty());
        assert_eq!(guard.redaction_values(), &["svc_pw_42".to_string()]);
        guard.shutdown().await;
        neon_srv.await.unwrap();
        assert!(deleted.load(std::sync::atomic::Ordering::Acquire));

        // 5. Grandchild daemon started under sh is killed by RunningService::drop process-group kill.
        let mut pgid_svc = mk_svc("grandchild", ServiceKind::Redis);
        pgid_svc.readiness_path = Some("/".into());
        pgid_svc.command = vec![
            "sh".into(),
            "-c".into(),
            format!("{py} -c \"$1\" \"$2\" & wait",),
            "sh".into(),
            py_custom.into(),
            "{port}".into(),
        ];
        let guard = StepServicesGuard::start_all(ws.path(), &mk_step(vec![pgid_svc]))
            .await
            .unwrap();
        let gc_port: u16 = guard.env()["SUMEX_SVC_GRANDCHILD_PORT"].parse().unwrap();
        assert_eq!(
            molock::http_get_loopback(gc_port, "/", None, Duration::from_secs(2))
                .await
                .unwrap()
                .body,
            "custom"
        );
        drop(guard);
        let mut gc_closed = false;
        for _ in 0..40 {
            if std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], gc_port)),
                Duration::from_millis(50),
            )
            .is_err()
            {
                gc_closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            gc_closed,
            "grandchild daemon leaked after RunningService::drop"
        );

        // 6. Strict isolate_network rejects loopback sidecar; best-effort or isolate_network=false succeeds.
        let mut net_svc = mk_svc("net-sidecar", ServiceKind::Redis);
        net_svc.readiness_path = Some("/".into());
        net_svc.command = vec![py.into(), "-c".into(), py_custom.into(), "{port}".into()];
        let strict_net = KernelSandboxConfig {
            mode: KernelIsolationMode::Strict,
            enable_landlock: true,
            isolate_network: true,
            ..KernelSandboxConfig::off()
        };
        let strict_err = match StepServicesGuard::start_all_with_options(
            ws.path(),
            &mk_step(vec![net_svc.clone()]),
            &strict_net,
            None,
            &[],
        )
        .await
        {
            Ok(_) => panic!("expected strict isolate_network sidecar rejection"),
            Err(e) => e,
        };
        assert!(strict_err.to_string().contains("strict isolate_network"));

        let be_net = KernelSandboxConfig {
            mode: KernelIsolationMode::BestEffort,
            enable_landlock: true,
            isolate_network: true,
            ..KernelSandboxConfig::off()
        };
        let be_guard = StepServicesGuard::start_all_with_options(
            ws.path(),
            &mk_step(vec![net_svc.clone()]),
            &be_net,
            None,
            &[],
        )
        .await
        .unwrap();
        be_guard.shutdown().await;

        let strict_no_net = KernelSandboxConfig {
            mode: KernelIsolationMode::Strict,
            enable_landlock: true,
            isolate_network: false,
            ..KernelSandboxConfig::off()
        };
        let ok_guard = StepServicesGuard::start_all_with_options(
            ws.path(),
            &mk_step(vec![net_svc]),
            &strict_no_net,
            None,
            &[],
        )
        .await
        .unwrap();
        ok_guard.shutdown().await;
    }

    #[tokio::test]
    async fn wave_b3_running_service_drop_tears_down_neon_branch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(buf.get(..n).unwrap_or_default()).into_owned();
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
            req
        });

        let svc = RunningService {
            name: "neon-db".into(),
            verify_requests: false,
            backend: RunningBackend::ExternalOnly,
            branch_handle: Some(ExternalBranchHandle::for_test_endpoint(
                &format!("http://{addr}"),
                "proj-drop",
                "br-drop-1",
                None,
            )),
            snapshot_tmpdir: None,
            _tracked_snapshot_dir: None,
            _sandbox: None,
        };
        drop(svc);

        let req = tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("Drop must spawn Neon branch DELETE request")
            .unwrap();
        assert!(
            req.starts_with("DELETE /projects/proj-drop/branches/br-drop-1 HTTP/1.1"),
            "unexpected request: {req}"
        );
    }

    #[tokio::test]
    async fn wave_c2_loopback_port_allocator_avoids_recent_collisions_and_prunes_expired() {
        let mut reserved = HashMap::new();
        let t0 = Instant::now();
        let ttl = Duration::from_secs(10);

        assert!(claim_loopback_port_slot(&mut reserved, 41_000, t0, ttl));
        assert!(!claim_loopback_port_slot(
            &mut reserved,
            41_000,
            t0 + ttl - Duration::from_millis(1),
            ttl
        ));
        assert!(claim_loopback_port_slot(
            &mut reserved,
            41_000,
            t0 + ttl,
            ttl
        ));
        assert!(claim_loopback_port_slot(
            &mut reserved,
            41_001,
            t0 + ttl + ttl + Duration::from_millis(1),
            ttl
        ));
        assert_eq!(reserved.len(), 1);
        assert!(reserved.contains_key(&41_001));

        let pool = Mutex::new(HashMap::new());
        let p1 = allocate_loopback_port_from(&pool, ttl, MAX_LOOPBACK_PORT_ATTEMPTS)
            .await
            .unwrap();
        let p2 = allocate_loopback_port_from(&pool, ttl, MAX_LOOPBACK_PORT_ATTEMPTS)
            .await
            .unwrap();
        assert!(p1 > 1);
        assert!(p2 > 1);
        assert_ne!(p1, p2);
        {
            let guard = pool.lock().unwrap();
            assert!(guard.contains_key(&p1));
            assert!(guard.contains_key(&p2));
        }

        let err = allocate_loopback_port_from(&pool, ttl, 0)
            .await
            .unwrap_err();
        assert!(matches!(err, RunnerError::ServiceFailed(_)));

        let g1 = allocate_loopback_port().await.unwrap();
        let g2 = allocate_loopback_port().await.unwrap();
        assert!(g1 > 1);
        assert!(g2 > 1);
        assert_ne!(g1, g2);
    }

    #[test]
    fn issue_300_load_molock_config_caps_size_and_requires_regular_file() {
        assert_eq!(MAX_MOLOCK_CONFIG_BYTES, 1_048_576);
        let dir = tempfile::tempdir().unwrap();
        let ok_path = dir.path().join("ok.json");
        std::fs::write(&ok_path, r#"{"routes":[]}"#).unwrap();
        assert!(load_molock_config(Some(&ok_path)).is_ok());

        let open = br#"{"routes":["#;
        let close = br#"]}"#;
        let mut exact = Vec::with_capacity(MAX_MOLOCK_CONFIG_BYTES as usize);
        exact.extend_from_slice(open);
        exact.resize((MAX_MOLOCK_CONFIG_BYTES as usize) - close.len(), b' ');
        exact.extend_from_slice(close);
        assert_eq!(exact.len() as u64, MAX_MOLOCK_CONFIG_BYTES);
        let exact_path = dir.path().join("exact.json");
        std::fs::write(&exact_path, &exact).unwrap();
        assert!(load_molock_config(Some(&exact_path)).is_ok());

        let mut big = Vec::with_capacity((MAX_MOLOCK_CONFIG_BYTES as usize) + 1);
        big.extend_from_slice(br#"{"routes":[]}"#);
        big.resize((MAX_MOLOCK_CONFIG_BYTES as usize) + 1, b' ');
        let big_path = dir.path().join("big.json");
        std::fs::write(&big_path, &big).unwrap();
        let big_err = load_molock_config(Some(&big_path)).unwrap_err();
        assert!(matches!(big_err, RunnerError::ServiceFailed(msg) if msg.contains("limit")));

        let dir_err = load_molock_config(Some(dir.path())).unwrap_err();
        assert!(matches!(dir_err, RunnerError::ServiceFailed(msg) if msg.contains("regular file")));
    }

    #[test]
    fn issue_426_create_snapshot_tmpdir_prefers_same_fs_without_polluting_workspace_root() {
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        let snap = ws.join("snap");
        let nested_snap = ws.join("fixtures/pg-snap");
        let fb = base.path().join("tmp");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::create_dir_all(&nested_snap).unwrap();
        std::fs::create_dir_all(&fb).unwrap();

        // Root `/` is never usable as a snapshot parent.
        assert!(!is_usable_snapshot_parent(Path::new("/"), &snap));

        // 1. Same-FS fallback_tmp wins without polluting workspace_root.
        let t1 = create_snapshot_tmpdir_with_fallback(&ws, &snap, &fb).unwrap();
        assert_eq!(t1.path().parent(), Some(fb.as_path()));
        assert!(
            t1.path()
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("sumex-svc-snap-"))
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // SAFETY: `geteuid` is a trivial POSIX syscall with no pointer or memory invariants.
            let euid = unsafe { libc::geteuid() };
            if euid != 0 {
                // 2. Read-only fallback_tmp falls through to canon_ws.parent().
                let ro_fb = base.path().join("ro-tmp");
                std::fs::create_dir_all(&ro_fb).unwrap();
                std::fs::set_permissions(&ro_fb, std::fs::Permissions::from_mode(0o555)).unwrap();
                let t2 = create_snapshot_tmpdir_with_fallback(&ws, &snap, &ro_fb).unwrap();
                assert_eq!(t2.path().parent(), Some(base.path()));
                drop(t2);

                // 3. Read-only canon_ws.parent() falls through to nested src_dir.parent() inside canon_ws,
                //    but refuses to place a tempdir directly inside canon_ws for top-level `ws/snap`.
                let ro_parent = base.path().join("ro-parent");
                let inner_ws = ro_parent.join("ws");
                let inner_top_snap = inner_ws.join("snap");
                let inner_nested = inner_ws.join("fixtures/pg-snap");
                std::fs::create_dir_all(&inner_top_snap).unwrap();
                std::fs::create_dir_all(&inner_nested).unwrap();
                std::fs::set_permissions(&ro_parent, std::fs::Permissions::from_mode(0o555))
                    .unwrap();

                let t3 =
                    create_snapshot_tmpdir_with_fallback(&inner_ws, &inner_nested, &ro_fb).unwrap();
                assert_eq!(
                    t3.path().parent(),
                    Some(inner_ws.join("fixtures").as_path())
                );
                drop(t3);

                let err_top =
                    create_snapshot_tmpdir_with_fallback(&inner_ws, &inner_top_snap, &ro_fb);
                assert!(matches!(err_top, Err(RunnerError::ServiceFailed(_))));

                // Restore writable permissions so TempDir cleanup succeeds.
                std::fs::set_permissions(&ro_parent, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
                std::fs::set_permissions(&ro_fb, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn issue_453_pending_service_guard_cleans_up_on_drop_and_rollback() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tracking_dir = tempfile::tempdir().unwrap();
        let pid_dir = tempfile::tempdir().unwrap();

        // 1. Drop cleans up subprocess -pgid, Neon branch DELETE, molock, read-only snapshot dir,
        //    and removes tracked_snapshot_dir marker & tracked_child marker.
        let neon_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let neon_addr = neon_listener.local_addr().unwrap();
        let neon_srv = tokio::spawn(async move {
            let (mut sock, _) = neon_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(buf.get(..n).unwrap_or_default()).into_owned();
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
            req
        });

        let snap_td = tempfile::Builder::new()
            .prefix("sumex-svc-snap-")
            .tempdir()
            .unwrap();
        let snap_path = snap_td.path().to_path_buf();
        let ro_sub = snap_path.join("ro");
        std::fs::create_dir_all(&ro_sub).unwrap();
        let ro_file = ro_sub.join("data");
        std::fs::write(&ro_file, b"seed").unwrap();
        std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&ro_sub, std::fs::Permissions::from_mode(0o555)).unwrap();
        let tracked_snap =
            crate::fs_cleanup::TrackedTempDirGuard::register_in(tracking_dir.path(), &snap_path)
                .unwrap();

        let molock = EmbeddedMolockServer::start(MolockConfig::default(), None)
            .await
            .unwrap();
        let molock_port = molock.port();

        let mut cmd = Command::new("sleep");
        cmd.arg("60").process_group(0).kill_on_drop(true);
        let child = cmd.spawn().unwrap();
        let pgid = child.id();
        let tracked_child = pgid.and_then(|pid| {
            crate::fs_cleanup::TrackedChildGuard::register_in(pid_dir.path(), "svc", pid, true)
        });

        let mut pending = PendingServiceGuard::new("pending-drop".into());
        pending.snapshot_tmpdir = Some(crate::WritableTempDir::new(snap_td));
        pending.tracked_snapshot_dir = Some(tracked_snap);
        pending.branch_handle = Some(ExternalBranchHandle::for_test_endpoint(
            &format!("http://{neon_addr}"),
            "proj-pending",
            "br-pending-1",
            None,
        ));
        pending.molock = Some(molock);
        pending.subprocess = Some((child, pgid, tracked_child));
        drop(pending);

        assert!(!snap_path.exists());
        assert_eq!(
            std::fs::read_dir(tracking_dir.path()).unwrap().count(),
            0,
            "tracked snapshot marker must be removed on Drop"
        );
        assert_eq!(
            std::fs::read_dir(pid_dir.path()).unwrap().count(),
            0,
            "tracked child marker must be removed on Drop"
        );
        let req = tokio::time::timeout(Duration::from_secs(2), neon_srv)
            .await
            .expect("PendingServiceGuard::drop must spawn Neon branch DELETE")
            .unwrap();
        assert!(req.starts_with("DELETE /projects/proj-pending/branches/br-pending-1 HTTP/1.1"));

        let mut molock_closed = false;
        for _ in 0..40 {
            if std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], molock_port)),
                Duration::from_millis(25),
            )
            .is_err()
            {
                molock_closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(molock_closed, "molock port leaked on PendingServiceGuard drop");

        // 2. Explicit async rollback tears down snapshot, marker, and subprocess.
        let rb_td = tempfile::Builder::new()
            .prefix("sumex-svc-snap-")
            .tempdir()
            .unwrap();
        let rb_path = rb_td.path().to_path_buf();
        let rb_tracked =
            crate::fs_cleanup::TrackedTempDirGuard::register_in(tracking_dir.path(), &rb_path)
                .unwrap();
        let mut rb_cmd = Command::new("sleep");
        rb_cmd.arg("60").process_group(0).kill_on_drop(true);
        let rb_child = rb_cmd.spawn().unwrap();
        let rb_pgid = rb_child.id();
        let rb_child_guard = rb_pgid.and_then(|pid| {
            crate::fs_cleanup::TrackedChildGuard::register_in(pid_dir.path(), "svc", pid, true)
        });
        let mut rb_pending = PendingServiceGuard::new("pending-rb".into());
        rb_pending.snapshot_tmpdir = Some(crate::WritableTempDir::new(rb_td));
        rb_pending.tracked_snapshot_dir = Some(rb_tracked);
        rb_pending.subprocess = Some((rb_child, rb_pgid, rb_child_guard));
        rb_pending.rollback().await;
        assert!(!rb_path.exists());
        assert_eq!(std::fs::read_dir(tracking_dir.path()).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(pid_dir.path()).unwrap().count(), 0);
    }
}
