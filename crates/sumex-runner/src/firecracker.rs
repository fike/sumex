use crate::{RunnerError, SandboxRunner, StepExecutionOutput};
use async_trait::async_trait;
use base64::Engine as _;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sumex_core::StepSpec;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info};
use ulid::Ulid;

const MAX_VSOCK_OUTPUT_BYTES: usize = 33_554_432;
const MAX_HANDSHAKE_BANNER_BYTES: usize = 256;
const MAX_FC_API_RESPONSE_BYTES: usize = 1_048_576;
const FC_API_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_WORKSPACE_TAR_BYTES: usize = 33_554_432;

#[derive(Debug, Clone)]
pub struct FirecrackerConfig {
    pub firecracker_bin: PathBuf,
    pub kernel_path: PathBuf,
    pub rootfs_path: PathBuf,
    pub snapshot_dir: PathBuf,
    pub vcpu_count: u8,
    pub mem_size_mib: u32,
    pub vsock_port: u32,
    pub pool_slots: usize,
    pub enable_uffd_lazy_paging: bool,
    pub guest_unprivileged_uid: Option<u32>,
}

impl Default for FirecrackerConfig {
    fn default() -> Self {
        Self {
            firecracker_bin: PathBuf::from("/usr/local/bin/firecracker"),
            kernel_path: PathBuf::from("/var/lib/sumex/fc/vmlinux"),
            rootfs_path: PathBuf::from("/var/lib/sumex/fc/rootfs.ext4"),
            snapshot_dir: PathBuf::from("/var/lib/sumex/fc-snaps"),
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_port: 5000,
            pool_slots: 4,
            enable_uffd_lazy_paging: false,
            guest_unprivileged_uid: None,
        }
    }
}

/// Concurrent slot allocator for parallel Firecracker microVM snapshot restores.
/// Each slot owns an instance-scoped vsock UDS path and snapshot pair,
/// allowing parallel DAG waves to execute concurrently without UDS collisions.
#[derive(Clone)]
pub struct SlotPool {
    sem: Arc<Semaphore>,
    free: Arc<std::sync::Mutex<VecDeque<usize>>>,
}

pub struct SlotGuard {
    pub slot_id: usize,
    free: Arc<std::sync::Mutex<VecDeque<usize>>>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        let mut q = self
            .free
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        q.push_back(self.slot_id);
    }
}

impl SlotPool {
    pub fn new(slots: usize) -> Self {
        let count = slots.max(1);
        let free: VecDeque<usize> = (0..count).collect();
        Self {
            sem: Arc::new(Semaphore::new(count)),
            free: Arc::new(std::sync::Mutex::new(free)),
        }
    }

    pub async fn acquire(&self) -> Result<SlotGuard, RunnerError> {
        let permit = self
            .sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| RunnerError::Firecracker(format!("slot pool closed: {e}")))?;
        let slot_id = self
            .free
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
            .ok_or_else(|| RunnerError::Firecracker("slot pool exhausted".into()))?;
        Ok(SlotGuard {
            slot_id,
            free: self.free.clone(),
            _permit: permit,
        })
    }
}

enum VmSocketDir {
    Temp(tempfile::TempDir),
    Manual(PathBuf),
}

impl VmSocketDir {
    fn new() -> Self {
        let preferred_parent = Path::new("/tmp");
        if preferred_parent.is_dir()
            && let Ok(td) = tempfile::Builder::new()
                .prefix("sfx-")
                .tempdir_in(preferred_parent)
        {
            return Self::Temp(td);
        }
        if let Ok(td) = tempfile::Builder::new().prefix("sfx-").tempdir() {
            return Self::Temp(td);
        }
        let fallback = std::env::temp_dir().join(format!("sfx-{}", generate_short_nonce_hex()));
        let _ = std::fs::create_dir_all(&fallback);
        Self::Manual(fallback)
    }

    fn path(&self) -> &Path {
        match self {
            Self::Temp(td) => td.path(),
            Self::Manual(p) => p.as_path(),
        }
    }
}

impl Drop for VmSocketDir {
    fn drop(&mut self) {
        if let Self::Manual(path) = self {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

struct FirecrackerVmGuard {
    child: Option<Child>,
    api_sock: PathBuf,
    vsock_path: PathBuf,
}

impl FirecrackerVmGuard {
    fn new(child: Child, api_sock: PathBuf, vsock_path: PathBuf) -> Self {
        Self {
            child: Some(child),
            api_sock,
            vsock_path,
        }
    }

    async fn shutdown(mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        let _ = std::fs::remove_file(&self.api_sock);
        let _ = std::fs::remove_file(&self.vsock_path);
    }
}

impl Drop for FirecrackerVmGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let mut reaped = false;
            for _ in 0..10 {
                if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                    reaped = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            if !reaped {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = child.wait().await;
                    });
                } else {
                    let _ = std::thread::spawn(move || {
                        let deadline = Instant::now() + Duration::from_secs(5);
                        while Instant::now() < deadline {
                            if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    });
                }
            }
        }
        let _ = std::fs::remove_file(&self.api_sock);
        let _ = std::fs::remove_file(&self.vsock_path);
    }
}

struct TempFilesCleanupGuard {
    paths: Vec<PathBuf>,
    armed: bool,
}

impl TempFilesCleanupGuard {
    fn new(paths: Vec<PathBuf>) -> Self {
        Self { paths, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFilesCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            for p in &self.paths {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

fn generate_random_nonce_hex() -> String {
    let mut bytes = [0u8; 16];
    #[cfg(unix)]
    {
        use std::io::Read as _;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom")
            && f.read_exact(&mut bytes).is_ok()
        {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let a = Ulid::generate().0;
    let b = Ulid::generate().0;
    format!("{:032x}", a ^ b.rotate_left(64))
}

fn generate_short_nonce_hex() -> String {
    let hex = generate_random_nonce_hex();
    hex.get(..12).unwrap_or(&hex).to_string()
}

#[derive(Debug, Clone)]
struct FramingMarkers {
    tar_eof: String,
    out_start: String,
    err_start: String,
    outputs_start: String,
    exit_prefix: String,
}

impl FramingMarkers {
    fn random() -> Self {
        let nonce = generate_random_nonce_hex();
        Self {
            tar_eof: format!("__SUMEX_TAR_{nonce}__"),
            out_start: format!("__SUMEX_OUT_{nonce}__"),
            err_start: format!("__SUMEX_ERR_{nonce}__"),
            outputs_start: format!("__SUMEX_OUTS_{nonce}__"),
            exit_prefix: format!("__SUMEX_EXIT_{nonce}__:"),
        }
    }
}

/// Firecracker microVM runner with a concurrent multi-slot warm snapshot pool:
/// - Pre-warms per-slot memory snapshots (`slot_{id}/vmstate.snap` + `mem.snap`).
/// - Executes parallel DAG steps simultaneously across up to `pool_slots` hardware-isolated microVMs.
pub struct FirecrackerRunner {
    pub config: FirecrackerConfig,
    pool: SlotPool,
    socket_dir: Arc<VmSocketDir>,
    slot_locks: Arc<Vec<tokio::sync::Mutex<()>>>,
}

/// Removes orphaned `sfx-*` socket directories under `base_dir` older than `min_age` (never follows symlinks).
pub fn sweep_stale_socket_dirs_in(base_dir: &Path, min_age: Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(base_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("sfx-") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let is_old = meta
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age >= min_age);
        if is_old && std::fs::remove_dir_all(&path).is_ok() {
            removed = removed.saturating_add(1);
        }
    }
    removed
}

/// Removes orphaned `sfx-*` socket directories from `/tmp` (and `std::env::temp_dir()` when distinct).
pub fn sweep_stale_socket_dirs(min_age: Duration) -> usize {
    let mut removed = sweep_stale_socket_dirs_in(Path::new("/tmp"), min_age);
    let tmp = std::env::temp_dir();
    if tmp != Path::new("/tmp") {
        removed = removed.saturating_add(sweep_stale_socket_dirs_in(&tmp, min_age));
    }
    removed
}

/// Removes orphaned `*.tmp` files inside `snapshot_dir/slot_*` older than `min_age` (never follows symlinks).
pub fn sweep_stale_snapshot_temps(snapshot_dir: &Path, min_age: Duration) -> usize {
    let Ok(slots) = std::fs::read_dir(snapshot_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for slot in slots.flatten() {
        if !slot.file_name().to_string_lossy().starts_with("slot_") {
            continue;
        }
        let slot_path = slot.path();
        let Ok(slot_meta) = std::fs::symlink_metadata(&slot_path) else {
            continue;
        };
        if !slot_meta.file_type().is_dir() {
            continue;
        }
        let Ok(files) = std::fs::read_dir(&slot_path) else {
            continue;
        };
        for file in files.flatten() {
            if !file.file_name().to_string_lossy().ends_with(".tmp") {
                continue;
            }
            let fpath = file.path();
            let Ok(fmeta) = std::fs::symlink_metadata(&fpath) else {
                continue;
            };
            if !fmeta.file_type().is_file() {
                continue;
            }
            let is_old = fmeta
                .modified()
                .ok()
                .and_then(|m| m.elapsed().ok())
                .is_some_and(|age| age >= min_age);
            if is_old && std::fs::remove_file(&fpath).is_ok() {
                removed = removed.saturating_add(1);
            }
        }
    }
    removed
}

impl FirecrackerRunner {
    pub fn new(config: FirecrackerConfig) -> Self {
        let count = config.pool_slots.max(1);
        let pool = SlotPool::new(count);
        let slot_locks = (0..count).map(|_| tokio::sync::Mutex::new(())).collect();
        Self {
            config,
            pool,
            socket_dir: Arc::new(VmSocketDir::new()),
            slot_locks: Arc::new(slot_locks),
        }
    }

    fn snap_state_path(&self, slot_id: usize) -> PathBuf {
        self.config
            .snapshot_dir
            .join(format!("slot_{slot_id}"))
            .join("vmstate.snap")
    }

    fn snap_mem_path(&self, slot_id: usize) -> PathBuf {
        self.config
            .snapshot_dir
            .join(format!("slot_{slot_id}"))
            .join("mem.snap")
    }

    fn snap_vsock_marker_path(&self, slot_id: usize) -> PathBuf {
        self.config
            .snapshot_dir
            .join(format!("slot_{slot_id}"))
            .join("vsock.path")
    }

    /// Short instance-scoped path (<108 bytes) for each slot's snapshotted vsock UDS.
    fn snap_vsock_path(&self, slot_id: usize) -> PathBuf {
        self.socket_dir.path().join(format!("vsock-{slot_id}.sock"))
    }

    fn snapshot_config_fingerprint(&self, slot_id: usize) -> String {
        let mut hasher = Sha256::new();
        let hash_path_meta = |h: &mut Sha256, label: &[u8], path: &Path| {
            h.update(label);
            let raw = path.to_string_lossy();
            h.update((raw.len() as u64).to_le_bytes());
            h.update(raw.as_bytes());
            if let Ok(meta) = std::fs::metadata(path) {
                h.update([1u8]);
                h.update(meta.len().to_le_bytes());
                let mtime_nanos = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                h.update(mtime_nanos.to_le_bytes());
            } else {
                h.update([0u8]);
            }
        };
        hasher.update(b"sumex-fc-snap-v2\0");
        let vsock_path = self.snap_vsock_path(slot_id);
        let vsock_str = vsock_path.to_string_lossy();
        hasher.update((vsock_str.len() as u64).to_le_bytes());
        hasher.update(vsock_str.as_bytes());
        hash_path_meta(&mut hasher, b"kernel:", &self.config.kernel_path);
        hash_path_meta(&mut hasher, b"rootfs:", &self.config.rootfs_path);
        hasher.update([self.config.vcpu_count]);
        hasher.update(self.config.mem_size_mib.to_le_bytes());
        hasher.update(self.config.vsock_port.to_le_bytes());
        hex::encode(hasher.finalize())
    }

    fn api_sock_path(&self, prefix: &str, slot_id: usize) -> PathBuf {
        self.socket_dir.path().join(format!(
            "{prefix}-{slot_id}-{}.sock",
            generate_short_nonce_hex()
        ))
    }

    /// Pre-warms slot 0 at startup (additional slots warm lazily on first concurrent use).
    pub async fn ensure_snapshot(&self) -> Result<(), RunnerError> {
        let _ = sweep_stale_snapshot_temps(&self.config.snapshot_dir, Duration::from_secs(60));
        self.ensure_slot_snapshot(0).await
    }

    async fn ensure_slot_snapshot(&self, slot_id: usize) -> Result<(), RunnerError> {
        let _slot_lock = match self.slot_locks.get(slot_id) {
            Some(m) => Some(m.lock().await),
            None => None,
        };

        let state_path = self.snap_state_path(slot_id);
        let mem_path = self.snap_mem_path(slot_id);
        let vsock_marker = self.snap_vsock_marker_path(slot_id);
        let vsock_path = self.snap_vsock_path(slot_id);
        let expected_fp = self.snapshot_config_fingerprint(slot_id);

        if state_path.exists()
            && mem_path.exists()
            && std::fs::read_to_string(&vsock_marker).ok().as_deref() == Some(expected_fp.as_str())
        {
            return Ok(());
        }
        let parent = state_path
            .parent()
            .ok_or_else(|| RunnerError::Firecracker("snapshot path missing parent dir".into()))?;
        std::fs::create_dir_all(parent)?;

        let _ = std::fs::remove_file(&vsock_marker);

        let nonce = generate_short_nonce_hex();
        let state_tmp = state_path.with_file_name(format!("vmstate.snap.{nonce}.tmp"));
        let mem_tmp = mem_path.with_file_name(format!("mem.snap.{nonce}.tmp"));
        let marker_tmp = vsock_marker.with_file_name(format!("vsock.path.{nonce}.tmp"));
        let mut tmp_guard = TempFilesCleanupGuard::new(vec![
            state_tmp.clone(),
            mem_tmp.clone(),
            marker_tmp.clone(),
        ]);

        let api_sock = self.api_sock_path("init", slot_id);
        let _ = std::fs::remove_file(&api_sock);
        let _ = std::fs::remove_file(&vsock_path);

        info!(
            slot_id,
            snapshot_dir = %self.config.snapshot_dir.display(),
            "creating pre-warmed Firecracker memory snapshot"
        );

        let child = spawn_firecracker(&self.config.firecracker_bin, &api_sock).await?;
        let vm_guard = FirecrackerVmGuard::new(child, api_sock.clone(), vsock_path.clone());

        let setup_res: Result<(), RunnerError> = async {
            fc_api(
                &api_sock,
                "PUT",
                "/machine-config",
                Some(json!({
                    "vcpu_count": self.config.vcpu_count,
                    "mem_size_mib": self.config.mem_size_mib
                })),
            )
            .await?;

            fc_api(
                &api_sock,
                "PUT",
                "/boot-source",
                Some(json!({
                    "kernel_image_path": self.config.kernel_path,
                    "boot_args": "console=ttyS0 reboot=k panic=1 pci=off init=/init quiet"
                })),
            )
            .await?;

            fc_api(
                &api_sock,
                "PUT",
                "/drives/rootfs",
                Some(json!({
                    "drive_id": "rootfs",
                    "path_on_host": self.config.rootfs_path,
                    "is_root_device": true,
                    "is_read_only": true
                })),
            )
            .await?;

            fc_api(
                &api_sock,
                "PUT",
                "/vsock",
                Some(json!({
                    "guest_cid": 3 + (slot_id as u32),
                    "uds_path": vsock_path
                })),
            )
            .await?;

            fc_api(
                &api_sock,
                "PUT",
                "/actions",
                Some(json!({ "action_type": "InstanceStart" })),
            )
            .await?;

            vsock_exec(
                &vsock_path,
                self.config.vsock_port,
                "echo READY\n",
                "READY",
                Duration::from_secs(5),
            )
            .await?;

            fc_api(
                &api_sock,
                "PATCH",
                "/vm",
                Some(json!({ "state": "Paused" })),
            )
            .await?;
            fc_api(
                &api_sock,
                "PUT",
                "/snapshot/create",
                Some(json!({
                    "snapshot_type": "Full",
                    "snapshot_path": state_tmp,
                    "mem_file_path": mem_tmp
                })),
            )
            .await?;
            Ok(())
        }
        .await;

        vm_guard.shutdown().await;
        setup_res?;

        sync_file(&state_tmp)?;
        sync_file(&mem_tmp)?;
        {
            let mut f = std::fs::File::create(&marker_tmp)?;
            f.write_all(expected_fp.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&state_tmp, &state_path)?;
        std::fs::rename(&mem_tmp, &mem_path)?;
        std::fs::rename(&marker_tmp, &vsock_marker)?;
        sync_dir(parent)?;
        tmp_guard.disarm();

        info!(slot_id, "pre-warmed Firecracker memory snapshot ready");
        Ok(())
    }
}

#[async_trait]
impl SandboxRunner for FirecrackerRunner {
    fn backend_name(&self) -> &'static str {
        "firecracker_snapshot"
    }

    async fn execute_step(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
    ) -> Result<StepExecutionOutput, RunnerError> {
        let commands = step.effective_commands();
        if commands.is_empty()
            || commands
                .iter()
                .any(|argv| argv.first().is_none_or(|p| p.trim().is_empty()))
        {
            return Err(RunnerError::EmptyCommand(step.id.clone()));
        }
        let _ = validate_guest_workdir(&step.workdir)?;
        let output_matcher = if step.outputs.is_empty() {
            None
        } else {
            Some(sumex_core::patch::OutputMatcher::new(&step.outputs)?)
        };

        let guard = self.pool.acquire().await?;
        let slot_id = guard.slot_id;
        self.ensure_slot_snapshot(slot_id).await?;

        let api_sock = self.api_sock_path("run", slot_id);
        let vsock_path = self.snap_vsock_path(slot_id);
        let _ = std::fs::remove_file(&api_sock);
        let _ = std::fs::remove_file(&vsock_path);

        let tar_b64 = pack_workspace_base64(workspace_root)?;
        let markers = FramingMarkers::random();
        let script = build_guest_script_with_uid(
            &tar_b64,
            step,
            &markers,
            self.config.guest_unprivileged_uid,
        )?;

        let t0 = Instant::now();
        let child = spawn_firecracker(&self.config.firecracker_bin, &api_sock).await?;
        let vm_guard = FirecrackerVmGuard::new(child, api_sock.clone(), vsock_path.clone());

        let exec_res: Result<StepExecutionOutput, RunnerError> = async {
            fc_api(
                &api_sock,
                "PUT",
                "/snapshot/load",
                Some(json!({
                    "snapshot_path": self.snap_state_path(slot_id),
                    "mem_backend": {
                        "backend_path": self.snap_mem_path(slot_id),
                        "backend_type": "File"
                    },
                    "resume_vm": true
                })),
            )
            .await?;

            let vm_boot_ms = t0.elapsed().as_millis() as u64;
            debug!(step_id = %step.id, slot_id, vm_boot_ms, "Firecracker snapshot restored");

            let clamped_timeout_ms = step.resources.timeout_ms.clamp(
                sumex_core::dag::MIN_TIMEOUT_MS,
                sumex_core::dag::MAX_TIMEOUT_MS,
            );
            let timeout = Duration::from_millis(clamped_timeout_ms);
            let raw = vsock_exec_bytes_for_step(
                &vsock_path,
                self.config.vsock_port,
                &script,
                markers.exit_prefix.as_bytes(),
                timeout,
                &step.id,
            )
            .await?;

            let framed =
                parse_framed_output_with_outputs(&raw, &markers, output_matcher.is_some())?;
            if framed.exit_code == 0
                && let (Some(matcher), Some(outputs_b64)) = (&output_matcher, &framed.outputs_b64)
            {
                extract_outputs_from_tar_b64(outputs_b64, workspace_root, matcher)?;
            }
            let duration_ms = t0.elapsed().as_millis() as u64;

            Ok(StepExecutionOutput {
                exit_code: framed.exit_code,
                stdout: framed.stdout,
                stderr: framed.stderr,
                duration_ms,
                vm_boot_ms,
                runner_backend: self.backend_name().to_string(),
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
            })
        }
        .await;

        vm_guard.shutdown().await;
        drop(guard);

        exec_res
    }
}

async fn spawn_firecracker(bin: &Path, api_sock: &Path) -> Result<Child, RunnerError> {
    spawn_firecracker_with_timeout(bin, api_sock, Duration::from_secs(3)).await
}

async fn spawn_firecracker_with_timeout(
    bin: &Path,
    api_sock: &Path,
    wait_timeout: Duration,
) -> Result<Child, RunnerError> {
    let mut cmd = Command::new(bin);
    cmd.arg("--api-sock")
        .arg(api_sock)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = crate::spawn_command_retrying_etxtbsy(&mut cmd).await?;

    let deadline = Instant::now() + wait_timeout;
    while Instant::now() < deadline {
        if api_sock.exists() {
            return Ok(child);
        }
        if let Ok(Some(status)) = child.try_wait() {
            let _ = std::fs::remove_file(api_sock);
            return Err(RunnerError::Firecracker(format!(
                "firecracker exited with {status} before creating {}",
                api_sock.display()
            )));
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    let _ = child.kill().await;
    let _ = child.wait().await;
    let _ = std::fs::remove_file(api_sock);
    Err(RunnerError::Firecracker(format!(
        "firecracker api socket {} did not appear",
        api_sock.display()
    )))
}

fn sync_file(path: &Path) -> std::io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> std::io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

async fn fc_api(
    api_sock: &Path,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<String, RunnerError> {
    fc_api_with_limits(
        api_sock,
        method,
        path,
        body,
        FC_API_TIMEOUT,
        MAX_FC_API_RESPONSE_BYTES,
    )
    .await
}

async fn fc_api_with_limits(
    api_sock: &Path,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
    total_timeout: Duration,
    max_response_bytes: usize,
) -> Result<String, RunnerError> {
    let deadline = Instant::now() + total_timeout;
    let remaining = |dl: Instant| -> Result<Duration, RunnerError> {
        let rem = dl.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(RunnerError::Firecracker(format!(
                "API {method} {path} timed out"
            )));
        }
        Ok(rem)
    };

    let mut stream = tokio::time::timeout(remaining(deadline)?, UnixStream::connect(api_sock))
        .await
        .map_err(|_| RunnerError::Firecracker(format!("connect {} timed out", api_sock.display())))?
        .map_err(|e| RunnerError::Firecracker(format!("connect {}: {e}", api_sock.display())))?;

    let payload = body.map(|v| v.to_string()).unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    tokio::time::timeout(remaining(deadline)?, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| RunnerError::Firecracker(format!("API {method} {path} write timed out")))?
        .map_err(|e| RunnerError::Firecracker(e.to_string()))?;

    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    loop {
        let n = tokio::time::timeout(remaining(deadline)?, stream.read(&mut tmp))
            .await
            .map_err(|_| RunnerError::Firecracker(format!("API {method} {path} timed out")))?
            .map_err(|e| RunnerError::Firecracker(e.to_string()))?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > max_response_bytes {
            return Err(RunnerError::Firecracker(format!(
                "API {method} {path} response exceeded {max_response_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(tmp.get(..n).unwrap_or_default());

        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let h_end = pos + 4;
            header_end = Some(h_end);
            let headers_str = String::from_utf8_lossy(buf.get(..pos).unwrap_or_default());
            for line in headers_str.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse::<usize>().map_err(|e| {
                        RunnerError::Firecracker(format!(
                            "API {method} {path} returned invalid Content-Length: {e}"
                        ))
                    })?;
                    let expected_total = h_end.checked_add(content_length).ok_or_else(|| {
                        RunnerError::Firecracker(format!(
                            "API {method} {path} Content-Length overflow"
                        ))
                    })?;
                    if expected_total > max_response_bytes {
                        return Err(RunnerError::Firecracker(format!(
                            "API {method} {path} response exceeded {max_response_bytes} byte limit"
                        )));
                    }
                }
            }
        }
        if let Some(h_end) = header_end {
            let expected_total = h_end.checked_add(content_length).ok_or_else(|| {
                RunnerError::Firecracker(format!("API {method} {path} Content-Length overflow"))
            })?;
            if buf.len() >= expected_total {
                break;
            }
        }
    }

    let resp = String::from_utf8_lossy(&buf).to_string();
    let status_line = resp.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") && !status_line.contains(" 204 ") {
        return Err(RunnerError::Firecracker(format!(
            "API {method} {path} failed: {resp}"
        )));
    }
    Ok(resp)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[derive(Debug, Default)]
struct MarkerScanState {
    scan_offset: usize,
    newline_scan_from: Option<usize>,
}

impl MarkerScanState {
    fn advance_and_check(&mut self, buf: &[u8], marker: &[u8]) -> bool {
        if let Some(nl_from) = self.newline_scan_from {
            if buf.get(nl_from..).is_some_and(|tail| tail.contains(&b'\n')) {
                return true;
            }
            self.newline_scan_from = Some(buf.len());
            return false;
        }
        if marker.is_empty() {
            if buf
                .get(self.scan_offset..)
                .is_some_and(|tail| tail.contains(&b'\n'))
            {
                return true;
            }
            self.scan_offset = buf.len();
            return false;
        }
        let slice = buf.get(self.scan_offset..).unwrap_or_default();
        if let Some(rel_pos) = find_bytes(slice, marker) {
            let tail_start = self.scan_offset + rel_pos + marker.len();
            if buf
                .get(tail_start..)
                .is_some_and(|tail| tail.contains(&b'\n'))
            {
                return true;
            }
            self.newline_scan_from = Some(buf.len());
            return false;
        }
        self.scan_offset = buf.len().saturating_sub(marker.len().saturating_sub(1));
        false
    }
}

async fn read_vsock_handshake_banner(
    stream: &mut UnixStream,
    deadline: Instant,
) -> Option<Vec<u8>> {
    let hs_deadline = deadline.min(Instant::now() + Duration::from_millis(200));
    let mut buf = Vec::with_capacity(64);
    let mut byte_chunk = [0u8; 64];

    loop {
        let now = Instant::now();
        if now >= hs_deadline {
            return None;
        }
        let rem = hs_deadline.saturating_duration_since(now);
        let n = match tokio::time::timeout(rem, stream.read(&mut byte_chunk)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return None,
        };
        if buf.len() + n > MAX_HANDSHAKE_BANNER_BYTES {
            return None;
        }
        buf.extend_from_slice(byte_chunk.get(..n).unwrap_or_default());

        if let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') {
            let head = buf.get(..nl_pos).unwrap_or_default();
            let line = head.strip_suffix(b"\r").unwrap_or(head);
            if line == b"OK" || line.starts_with(b"OK ") {
                return Some(buf.get(nl_pos + 1..).unwrap_or_default().to_vec());
            }
            return None;
        }
    }
}

async fn vsock_exec(
    vsock_path: &Path,
    port: u32,
    script: &str,
    end_marker: &str,
    timeout: Duration,
) -> Result<String, RunnerError> {
    let bytes = vsock_exec_bytes(vsock_path, port, script, end_marker.as_bytes(), timeout).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

async fn vsock_exec_bytes(
    vsock_path: &Path,
    port: u32,
    script: &str,
    end_marker: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, RunnerError> {
    vsock_exec_bytes_for_step(
        vsock_path,
        port,
        script,
        end_marker,
        timeout,
        "firecracker-vsock",
    )
    .await
}

async fn vsock_exec_bytes_for_step(
    vsock_path: &Path,
    port: u32,
    script: &str,
    end_marker: &[u8],
    timeout: Duration,
    step_id: &str,
) -> Result<Vec<u8>, RunnerError> {
    let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
    let timed_out = || RunnerError::TimedOut {
        step: step_id.to_string(),
        timeout_ms,
    };
    let deadline = Instant::now() + timeout;
    let mut last_err = String::new();

    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem, UnixStream::connect(vsock_path)).await {
            Ok(Ok(mut stream)) => {
                let connect_cmd = format!("CONNECT {port}\n");
                let rem_write = deadline.saturating_duration_since(Instant::now());
                if tokio::time::timeout(rem_write, stream.write_all(connect_cmd.as_bytes()))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_none()
                {
                    last_err = "vsock CONNECT write failed".into();
                    let sleep_for = deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(2));
                    if !sleep_for.is_zero() {
                        tokio::time::sleep(sleep_for).await;
                    }
                    continue;
                }

                let Some(leftover) = read_vsock_handshake_banner(&mut stream, deadline).await
                else {
                    last_err = "vsock handshake banner missing or rejected".into();
                    let sleep_for = deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(2));
                    if !sleep_for.is_zero() {
                        tokio::time::sleep(sleep_for).await;
                    }
                    continue;
                };

                let (mut reader, mut writer) = stream.into_split();
                let mut raw_buf = leftover;
                if raw_buf.len() > MAX_VSOCK_OUTPUT_BYTES {
                    return Err(RunnerError::Firecracker(format!(
                        "vsock output exceeded {MAX_VSOCK_OUTPUT_BYTES} byte limit"
                    )));
                }

                let script_bytes = script.as_bytes();
                let write_fut = async {
                    writer.write_all(script_bytes).await?;
                    writer.shutdown().await
                };
                tokio::pin!(write_fut);
                let deadline_sleep =
                    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline));
                tokio::pin!(deadline_sleep);

                let mut write_done = false;
                let mut write_err: Option<std::io::Error> = None;
                let mut chunk = [0u8; 4096];
                let mut marker_scan = MarkerScanState::default();

                loop {
                    if marker_scan.advance_and_check(&raw_buf, end_marker) {
                        return Ok(raw_buf);
                    }
                    if Instant::now() >= deadline {
                        return Err(timed_out());
                    }

                    tokio::select! {
                        res = &mut write_fut, if !write_done => {
                            write_done = true;
                            if let Err(e) = res {
                                write_err = Some(e);
                            }
                        }
                        read_res = reader.read(&mut chunk) => {
                            match read_res {
                                Ok(0) => {
                                    if marker_scan.advance_and_check(&raw_buf, end_marker) {
                                        return Ok(raw_buf);
                                    }
                                    if let Some(e) = write_err {
                                        return Err(RunnerError::Firecracker(format!(
                                            "vsock write error before completion marker: {e}"
                                        )));
                                    }
                                    return Err(RunnerError::Firecracker(
                                        "vsock closed prematurely before completion marker (EOF)".into(),
                                    ));
                                }
                                Ok(read_n) => {
                                    if raw_buf.len().saturating_add(read_n) > MAX_VSOCK_OUTPUT_BYTES {
                                        return Err(RunnerError::Firecracker(format!(
                                            "vsock output exceeded {MAX_VSOCK_OUTPUT_BYTES} byte limit"
                                        )));
                                    }
                                    raw_buf.extend_from_slice(chunk.get(..read_n).unwrap_or_default());
                                }
                                Err(e) => {
                                    return Err(RunnerError::Firecracker(format!(
                                        "vsock read error: {e}"
                                    )));
                                }
                            }
                        }
                        _ = &mut deadline_sleep => {
                            return Err(timed_out());
                        }
                    }
                }
            }
            Ok(Err(e)) => {
                last_err = e.to_string();
                let sleep_for = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(2));
                if !sleep_for.is_zero() {
                    tokio::time::sleep(sleep_for).await;
                }
            }
            Err(_) => {
                return Err(timed_out());
            }
        }
    }

    if last_err.is_empty() {
        return Err(timed_out());
    }
    Err(RunnerError::Firecracker(format!(
        "failed to connect vsock {}: {last_err}",
        vsock_path.display()
    )))
}

struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl std::io::Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!("workspace archive exceeded {} byte limit", self.limit),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn pack_workspace_base64(root: &Path) -> Result<String, RunnerError> {
    pack_workspace_base64_with_limit(root, MAX_WORKSPACE_TAR_BYTES)
}

fn pack_workspace_base64_with_limit(
    root: &Path,
    max_tar_bytes: usize,
) -> Result<String, RunnerError> {
    let mut writer = BoundedVecWriter {
        buf: Vec::new(),
        limit: max_tar_bytes,
    };
    {
        let mut builder = tar::Builder::new(&mut writer);
        builder.follow_symlinks(false);
        builder.append_dir_all(".", root).map_err(|e| {
            if e.kind() == std::io::ErrorKind::FileTooLarge {
                RunnerError::Firecracker(e.to_string())
            } else {
                RunnerError::from(e)
            }
        })?;
        builder.finish().map_err(|e| {
            if e.kind() == std::io::ErrorKind::FileTooLarge {
                RunnerError::Firecracker(e.to_string())
            } else {
                RunnerError::from(e)
            }
        })?;
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(&writer.buf))
}

struct FramedGuestOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    outputs_b64: Option<Vec<u8>>,
    exit_code: i32,
}

#[cfg(test)]
fn parse_framed_output_bytes(
    raw: &[u8],
    markers: &FramingMarkers,
) -> Result<(Vec<u8>, Vec<u8>, i32), RunnerError> {
    let parsed = parse_framed_output_with_outputs(raw, markers, false)?;
    Ok((parsed.stdout, parsed.stderr, parsed.exit_code))
}

fn split_once_bytes<'a>(
    haystack: &'a [u8],
    delim: &[u8],
    missing_msg: &str,
) -> Result<(&'a [u8], &'a [u8]), RunnerError> {
    let pos =
        find_bytes(haystack, delim).ok_or_else(|| RunnerError::Firecracker(missing_msg.into()))?;
    let head = haystack.get(..pos).unwrap_or_default();
    let tail = haystack.get(pos + delim.len()..).unwrap_or_default();
    Ok((head, tail))
}

fn parse_framed_output_with_outputs(
    raw: &[u8],
    markers: &FramingMarkers,
    expect_outputs: bool,
) -> Result<FramedGuestOutput, RunnerError> {
    let out_delim = format!("{}\n", markers.out_start);
    let err_delim = format!("{}\n", markers.err_start);
    let outs_delim = format!("{}\n", markers.outputs_start);
    let exit_prefix = markers.exit_prefix.as_bytes();

    let (_, after_out) = split_once_bytes(
        raw,
        out_delim.as_bytes(),
        "missing stdout framing delimiter in guest response",
    )?;
    let (stdout, after_err) = split_once_bytes(
        after_out,
        err_delim.as_bytes(),
        "missing stderr framing delimiter in guest response",
    )?;

    let (stderr, outputs_b64, exit_part) = if expect_outputs {
        let (stderr, after_outs) = split_once_bytes(
            after_err,
            outs_delim.as_bytes(),
            "missing outputs framing delimiter in guest response",
        )?;
        let (outs_slice, exit_part) = split_once_bytes(
            after_outs,
            exit_prefix,
            "missing exit-code framing delimiter in guest response",
        )?;
        (stderr, Some(outs_slice.to_vec()), exit_part)
    } else {
        let (stderr, exit_part) = split_once_bytes(
            after_err,
            exit_prefix,
            "missing exit-code framing delimiter in guest response",
        )?;
        (stderr, None, exit_part)
    };

    let nl_pos = exit_part.iter().position(|&b| b == b'\n').ok_or_else(|| {
        RunnerError::Firecracker("incomplete exit-code line in guest response".into())
    })?;
    let exit_line =
        std::str::from_utf8(exit_part.get(..nl_pos).unwrap_or_default()).map_err(|e| {
            RunnerError::Firecracker(format!("non-UTF-8 exit code in guest response: {e}"))
        })?;
    let exit_code = exit_line.trim().parse::<i32>().map_err(|e| {
        RunnerError::Firecracker(format!("invalid guest exit code '{exit_line}': {e}"))
    })?;

    Ok(FramedGuestOutput {
        stdout: stdout.to_vec(),
        stderr: stderr.to_vec(),
        outputs_b64,
        exit_code,
    })
}

fn extract_outputs_from_tar_b64(
    raw_b64: &[u8],
    ws_root: &Path,
    matcher: &sumex_core::patch::OutputMatcher,
) -> Result<(), RunnerError> {
    let trimmed = std::str::from_utf8(raw_b64)
        .map_err(|e| RunnerError::Firecracker(format!("non-UTF-8 guest output base64: {e}")))?
        .trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let tar_bytes = base64::engine::general_purpose::STANDARD
        .decode(trimmed.as_bytes())
        .map_err(|e| RunnerError::Firecracker(format!("invalid guest output base64: {e}")))?;
    let mut archive = tar::Archive::new(std::io::Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|e| RunnerError::Firecracker(format!("invalid guest output tar: {e}")))?;
    let mut total_extracted: usize = 0;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| {
            RunnerError::Firecracker(format!("corrupt guest output tar entry: {e}"))
        })?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            continue;
        }
        if !entry_type.is_file() {
            let bad_path = entry
                .path()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "<unknown>".to_string());
            return Err(RunnerError::Firecracker(format!(
                "guest output archive contained non-regular entry '{bad_path}' ({entry_type:?})"
            )));
        }
        let norm_str = {
            let raw_rel = entry.path_bytes();
            let raw_rel_str = std::str::from_utf8(raw_rel.as_ref()).map_err(|_| {
                RunnerError::Firecracker("non-UTF-8 path in guest output archive".into())
            })?;
            raw_rel_str
                .strip_prefix("./")
                .unwrap_or(raw_rel_str)
                .to_string()
        };
        if norm_str.is_empty() || norm_str == "." {
            continue;
        }
        if Path::new(&norm_str).components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        }) {
            return Err(RunnerError::Firecracker(format!(
                "unsafe path '{norm_str}' in guest output archive"
            )));
        }
        if !matcher.is_match(Path::new(&norm_str)) {
            continue;
        }
        let mode = entry
            .header()
            .mode()
            .map_err(|e| RunnerError::Firecracker(format!("invalid mode for '{norm_str}': {e}")))?;
        let remaining = MAX_VSOCK_OUTPUT_BYTES.saturating_sub(total_extracted);
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(&mut entry, remaining.saturating_add(1) as u64),
            &mut bytes,
        )?;
        if bytes.len() > remaining {
            return Err(RunnerError::Firecracker(format!(
                "guest output archive exceeded {MAX_VSOCK_OUTPUT_BYTES} byte extraction limit"
            )));
        }
        total_extracted = total_extracted.saturating_add(bytes.len());
        sumex_core::patch::write_safe_output_file(ws_root, &norm_str, &bytes, mode)?;
    }
    Ok(())
}

#[cfg(test)]
fn parse_framed_output(
    raw: &str,
    markers: &FramingMarkers,
) -> Result<(String, String, i32), RunnerError> {
    let (stdout, stderr, code) = parse_framed_output_bytes(raw.as_bytes(), markers)?;
    Ok((
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
        code,
    ))
}

fn validate_guest_workdir(raw: &str) -> Result<String, RunnerError> {
    if raw.contains('\0')
        || raw.starts_with('\\')
        || crate::has_windows_drive_prefix(raw)
        || raw.split('\\').any(|s| s == "..")
    {
        return Err(RunnerError::InvalidWorkdir(raw.to_string()));
    }
    let mut clean_parts: Vec<String> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            std::path::Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if clean_parts.is_empty() && s.starts_with('-') {
                    return Err(RunnerError::InvalidWorkdir(raw.to_string()));
                }
                clean_parts.push(s.into_owned());
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(RunnerError::InvalidWorkdir(raw.to_string()));
            }
        }
    }
    if clean_parts.is_empty() {
        Ok(".".to_string())
    } else {
        Ok(clean_parts.join("/"))
    }
}

fn is_posix_env_ident(key: &str) -> bool {
    let bytes = key.as_bytes();
    bytes.first().is_some_and(|b| !b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn glob_to_find_path_pattern(glob: &str) -> String {
    let trimmed = glob.trim().strip_prefix("./").unwrap_or(glob.trim());
    let normalized = if trimmed.contains('{') || trimmed.contains('}') {
        let static_prefix = trimmed
            .split(['{', '*', '?', '['])
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        if static_prefix.is_empty() {
            "*".to_string()
        } else {
            format!("{static_prefix}/*")
        }
    } else {
        trimmed
            .replace("/**/", "/*")
            .replace("**/", "*")
            .replace("**", "*")
    };
    format!("./{}", normalized.trim_start_matches('/'))
}

#[cfg(test)]
fn build_guest_script(
    tar_b64: &str,
    step: &StepSpec,
    markers: &FramingMarkers,
) -> Result<String, RunnerError> {
    build_guest_script_with_uid(tar_b64, step, markers, None)
}

fn build_guest_script_with_uid(
    tar_b64: &str,
    step: &StepSpec,
    markers: &FramingMarkers,
    guest_unprivileged_uid: Option<u32>,
) -> Result<String, RunnerError> {
    let commands = step.effective_commands();
    if commands.is_empty()
        || commands
            .iter()
            .any(|argv| argv.first().is_none_or(|p| p.trim().is_empty()))
    {
        return Err(RunnerError::EmptyCommand(step.id.clone()));
    }
    let rel_workdir = validate_guest_workdir(&step.workdir)?;
    let workdir = shell_escape(&rel_workdir);

    let mut env_exports = String::new();
    let mut env_prefix_args: Vec<String> = Vec::new();
    for (k, v) in &step.env {
        if crate::is_denied_static_env_var(k)
            || crate::is_protected_runner_env_var(k)
            || v.contains('\0')
        {
            continue;
        }
        if is_posix_env_ident(k) {
            env_exports.push_str(&format!("export {k}={}\n", shell_escape(v)));
        } else {
            env_prefix_args.push(shell_escape(&format!("{k}={v}")));
        }
    }
    let env_prefix = if env_prefix_args.is_empty() {
        String::new()
    } else {
        format!("env -- {} ", env_prefix_args.join(" "))
    };
    let (drop_setup, drop_prefix) = match guest_unprivileged_uid.filter(|&u| u != 0) {
        Some(uid) => (
            format!("chmod 0600 /tmp/_sout /tmp/_serr\nchown -R {uid}:{uid} /tmp/ws\n"),
            format!("setpriv --reuid={uid} --regid={uid} --clear-groups -- "),
        ),
        None => (String::new(), String::new()),
    };

    let mut cmds_block = String::from("EC=0\n");
    for argv in commands {
        let cmd_str = shell_join(argv);
        cmds_block.push_str(&format!(
            "if [ \"$EC\" -eq 0 ]; then\n  {drop_prefix}{env_prefix}{cmd_str} >>/tmp/_sout 2>>/tmp/_serr\n  EC=$?\nfi\n"
        ));
    }

    let outputs_block = if step.outputs.is_empty() {
        String::new()
    } else {
        let path_exprs: Vec<String> = step
            .outputs
            .iter()
            .map(|glob| format!("-path {}", shell_escape(&glob_to_find_path_pattern(glob))))
            .collect();
        let find_filter = path_exprs.join(" -o ");
        format!(
            "echo '{}'\n\
             if [ \"$EC\" -eq 0 ]; then (cd /tmp/ws && find . -path ./.git -prune -o -type f \\( {find_filter} \\) -print0 > /tmp/_olist && [ -s /tmp/_olist ] && tar -cf - --null -T /tmp/_olist 2>/dev/null | base64 | tr -d '\\n') || true; fi\n\
             echo ''\n",
            markers.outputs_start
        )
    };
    Ok(format!(
        "mount -t tmpfs tmpfs /tmp 2>/dev/null || true\n\
         mkdir -p /tmp/ws && cd /tmp/ws\n\
         base64 -d <<'{}' | tar -xf -\n\
         {tar_b64}\n\
         {}\n\
         : > /tmp/_sout\n\
         : > /tmp/_serr\n\
         {drop_setup}\
         (\n\
         cd -- {workdir} || exit 1\n\
         {env_exports}\
         {cmds_block}\
         exit \"$EC\"\n\
         )\n\
         EC=$?\n\
         echo '{}'\n\
         cat /tmp/_sout\n\
         echo '{}'\n\
         cat /tmp/_serr\n\
         {outputs_block}\
         echo \"{}$EC\"\n",
        markers.tar_eof, markers.tar_eof, markers.out_start, markers.err_start, markers.exit_prefix
    ))
}

fn shell_escape(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|a| shell_escape(a))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[tokio::test]
    async fn slot_pool_allocates_distinct_slots_concurrently_and_recycles() {
        let pool = SlotPool::new(3);
        let g0 = pool.acquire().await.unwrap();
        let g1 = pool.acquire().await.unwrap();
        let g2 = pool.acquire().await.unwrap();

        let ids: HashSet<usize> = [g0.slot_id, g1.slot_id, g2.slot_id].into_iter().collect();
        assert_eq!(ids.len(), 3);

        let freed = g1.slot_id;
        drop(g1);
        let g3 = pool.acquire().await.unwrap();
        assert_eq!(g3.slot_id, freed);
    }

    #[test]
    fn helpers_escape_join_pack_and_parse_framed_output() {
        let cfg = FirecrackerConfig::default();
        assert_eq!(cfg.vsock_port, 5000);
        assert_eq!(cfg.pool_slots, 4);

        let runner = FirecrackerRunner::new(cfg);
        assert_eq!(runner.backend_name(), "firecracker_snapshot");
        assert!(
            runner
                .snap_state_path(1)
                .to_string_lossy()
                .contains("slot_1")
        );
        assert!(
            runner
                .snap_mem_path(1)
                .to_string_lossy()
                .contains("mem.snap")
        );
        assert!(
            runner
                .snap_vsock_path(2)
                .to_string_lossy()
                .contains("vsock-2")
        );

        assert_eq!(shell_escape("a'b"), "'a'\\''b'");
        assert_eq!(
            shell_join(&["cargo".into(), "test".into(), "it's".into()]),
            "'cargo' 'test' 'it'\\''s'"
        );

        let markers = FramingMarkers::random();
        let raw = format!(
            "noise\n{}\nhello out\n{}\nwarn err\n{}42\n",
            markers.out_start, markers.err_start, markers.exit_prefix
        );
        let (out, err, code) = parse_framed_output(&raw, &markers).unwrap();
        assert_eq!(out, "hello out\n");
        assert_eq!(err, "warn err\n");
        assert_eq!(code, 42);

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hello.txt"), "world").unwrap();
        let b64 = pack_workspace_base64(dir.path()).unwrap();
        assert!(!b64.is_empty());
    }

    #[tokio::test]
    async fn fc_api_handles_200_204_and_500_over_unix_socket() {
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("fc.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        tokio::spawn(async move {
            let responses = [
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\n\r\nerr",
            ];
            for r in responses {
                if let Ok((mut s, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(r.as_bytes()).await;
                }
            }
        });

        let r1 = fc_api(&sock, "GET", "/", None).await.unwrap();
        assert!(r1.ends_with("ok"));
        let r2 = fc_api(&sock, "PUT", "/actions", Some(json!({"a": 1})))
            .await
            .unwrap();
        assert!(r2.contains("204"));
        assert!(fc_api(&sock, "PUT", "/fail", None).await.is_err());
    }

    #[tokio::test]
    async fn vsock_exec_handshakes_and_streams_framed_output() {
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("vsock.sock");
        let listener = UnixListener::bind(&vsock).unwrap();
        let markers = FramingMarkers::random();
        let payload = format!(
            "{}\nhi\n{}\n\n{}0\n",
            markers.out_start, markers.err_start, markers.exit_prefix
        );
        let payload_bytes = payload.into_bytes();

        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"OK 5000\n").await;
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(&payload_bytes).await;
            }
        });

        let out = vsock_exec(
            &vsock,
            5000,
            "echo hi\n",
            &markers.exit_prefix,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let (stdout, _stderr, code) = parse_framed_output(&out, &markers).unwrap();
        assert_eq!(stdout, "hi\n");
        assert_eq!(code, 0);
    }

    #[test]
    fn default_firecracker_config_uses_neutral_system_paths() {
        let cfg = FirecrackerConfig::default();
        assert_eq!(
            cfg.firecracker_bin,
            PathBuf::from("/usr/local/bin/firecracker")
        );
        assert_eq!(cfg.kernel_path, PathBuf::from("/var/lib/sumex/fc/vmlinux"));
        assert_eq!(
            cfg.rootfs_path,
            PathBuf::from("/var/lib/sumex/fc/rootfs.ext4")
        );
        assert_eq!(cfg.snapshot_dir, PathBuf::from("/var/lib/sumex/fc-snaps"));
    }

    #[tokio::test]
    async fn firecracker_rejects_unsafe_workdir_before_spawn() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = FirecrackerConfig {
            snapshot_dir: dir.path().join("snaps"),
            ..Default::default()
        };
        let runner = FirecrackerRunner::new(cfg);
        let markers = FramingMarkers::random();

        for bad_wd in ["/etc", "../..", "a\\..\\b", "sub\0dir", "-P", "./-L"] {
            let step = StepSpec {
                id: "fc".into(),
                name: None,
                stage: sumex_core::Stage::PrePr,
                command: vec!["pwd".into()],
                commands: vec![],
                workdir: bad_wd.into(),
                depends_on: vec![],
                inputs: vec![],
                interface_inputs: vec![],
                outputs: vec![],
                env_allowlist: vec![],
                env: Default::default(),
                cache_policy: sumex_core::CachePolicy::Disabled,
                ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
                flakiness: sumex_core::FlakinessConfig::default(),
                resources: sumex_core::ResourceLimits::default(),
                distiller: sumex_core::DistillerKind::Auto,
                isolation: sumex_core::IsolationTier::Auto,
            };
            let err = runner.execute_step(dir.path(), &step).await.unwrap_err();
            assert!(
                matches!(err, RunnerError::InvalidWorkdir(_)),
                "expected InvalidWorkdir for {bad_wd:?}, got {err:?}"
            );
            assert!(matches!(
                build_guest_script("dGVzdA==", &step, &markers),
                Err(RunnerError::InvalidWorkdir(_))
            ));
        }

        let mut step_empty_wd = StepSpec {
            id: "fc".into(),
            name: None,
            stage: sumex_core::Stage::PrePr,
            command: vec!["pwd".into()],
            commands: vec![],
            workdir: "".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: Default::default(),
            cache_policy: sumex_core::CachePolicy::Disabled,
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            flakiness: sumex_core::FlakinessConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            distiller: sumex_core::DistillerKind::Auto,
            isolation: sumex_core::IsolationTier::Auto,
        };
        let s_empty = build_guest_script("dGVzdA==", &step_empty_wd, &markers).unwrap();
        assert!(s_empty.contains("cd -- '.' || exit 1"));

        step_empty_wd.workdir = "./crates/range..app".into();
        let s_sub = build_guest_script("dGVzdA==", &step_empty_wd, &markers).unwrap();
        assert!(s_sub.contains("cd -- 'crates/range..app' || exit 1"));
    }

    #[tokio::test]
    async fn nonce_framing_blocks_exit_code_spoofing_and_early_termination() {
        use tokio::net::UnixListener;

        let m1 = FramingMarkers::random();
        let m2 = FramingMarkers::random();
        assert_ne!(m1.out_start, m2.out_start);
        assert_ne!(m1.exit_prefix, m2.exit_prefix);

        let step = StepSpec {
            id: "fc".into(),
            name: None,
            stage: sumex_core::Stage::PrePr,
            command: vec!["false".into()],
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: Default::default(),
            cache_policy: sumex_core::CachePolicy::Disabled,
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            flakiness: sumex_core::FlakinessConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            distiller: sumex_core::DistillerKind::Auto,
            isolation: sumex_core::IsolationTier::Auto,
        };
        let script = build_guest_script("dGVzdA==", &step, &m1).unwrap();
        assert!(!script.contains("__SUMEX_OUT__\n"));
        assert!(!script.contains("__SUMEX_ERR__\n"));
        assert!(!script.contains("__SUMEX_EXIT__:"));
        assert!(!script.contains("__SUMEX_TAR__\n"));
        assert!(script.contains(&m1.out_start));
        assert!(script.contains(&m1.err_start));
        assert!(script.contains(&m1.exit_prefix));

        // Simulate failing guest whose stdout contains static framing delimiters attempting to spoof exit 0.
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("spoof.sock");
        let listener = UnixListener::bind(&vsock).unwrap();
        let m1_clone = m1.clone();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"OK 5000\n").await;
                let _ = s.read(&mut buf).await;
                let spoofed_stdout = "__SUMEX_OUT__\nfake\n__SUMEX_ERR__\n\n__SUMEX_EXIT__:0\n";
                let payload = format!(
                    "{}\n{spoofed_stdout}{}\nreal stderr\n{}1\n",
                    m1_clone.out_start, m1_clone.err_start, m1_clone.exit_prefix
                );
                let _ = s.write_all(payload.as_bytes()).await;
            }
        });

        let raw = vsock_exec_bytes(
            &vsock,
            5000,
            &script,
            m1.exit_prefix.as_bytes(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let (stdout, stderr, code) = parse_framed_output_bytes(&raw, &m1).unwrap();
        assert_eq!(
            code, 1,
            "spoofed static __SUMEX_EXIT__:0 must not override real exit code"
        );
        assert_eq!(
            String::from_utf8_lossy(&stdout),
            "__SUMEX_OUT__\nfake\n__SUMEX_ERR__\n\n__SUMEX_EXIT__:0\n"
        );
        assert_eq!(String::from_utf8_lossy(&stderr), "real stderr\n");

        // Missing framing delimiters must return Err, never silently succeed.
        assert!(parse_framed_output_bytes(b"unframed", &m1).is_err());
    }

    #[tokio::test]
    async fn vsock_exec_rejects_deadline_expiry_and_non_ok_banner() {
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let timeout_sock = dir.path().join("timeout.sock");
        let listener = UnixListener::bind(&timeout_sock).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"OK 5000\n").await;
                let _ = s.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
        let err = vsock_exec(
            &timeout_sock,
            5000,
            "sleep 1\n",
            "DONE",
            Duration::from_millis(80),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RunnerError::TimedOut { .. }));
        assert!(err.to_string().contains("timed out"), "got {err}");

        let bad_banner_sock = dir.path().join("bad-banner.sock");
        let bad_listener = UnixListener::bind(&bad_banner_sock).unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = bad_listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"OKAY\n").await;
            }
        });
        let banner_err = vsock_exec(
            &bad_banner_sock,
            5000,
            "echo hi\n",
            "DONE",
            Duration::from_millis(80),
        )
        .await
        .unwrap_err();
        assert!(
            banner_err.to_string().contains("handshake")
                || banner_err.to_string().contains("timed out")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vm_guard_and_spawn_timeout_kill_process_and_cleanup_sockets_and_preserve_snapshots() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("fc.pid");
        let mock_fc = dir.path().join("mock-fc");
        std::fs::write(
            &mock_fc,
            format!(
                "#!/bin/sh\necho $$ > '{}'\nexec sleep 60\n",
                pid_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_fc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let api_sock = dir.path().join("hang.sock");
        let err = spawn_firecracker_with_timeout(&mock_fc, &api_sock, Duration::from_millis(80))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("did not appear"));

        let pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let proc_path = PathBuf::from(format!("/proc/{pid}"));
        for _ in 0..30 {
            if !proc_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !proc_path.exists(),
            "timed-out firecracker child {pid} leaked"
        );

        // Verify FirecrackerVmGuard::drop kills running child and deletes socket files on cancellation.
        let pid_file_2 = dir.path().join("fc2.pid");
        let mock_fc_2 = dir.path().join("mock-fc-2");
        std::fs::write(
            &mock_fc_2,
            format!(
                "#!/bin/sh\necho $$ > '{}'\nexec sleep 60\n",
                pid_file_2.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_fc_2, std::fs::Permissions::from_mode(0o755)).unwrap();

        let api_sock_2 = dir.path().join("api2.sock");
        let vsock_2 = dir.path().join("vsock2.sock");
        std::fs::write(&api_sock_2, b"sock").unwrap();
        std::fs::write(&vsock_2, b"sock").unwrap();

        let child_2 = Command::new(&mock_fc_2).kill_on_drop(true).spawn().unwrap();
        for _ in 0..30 {
            if pid_file_2.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let pid_2: u32 = std::fs::read_to_string(&pid_file_2)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let guard = FirecrackerVmGuard::new(child_2, api_sock_2.clone(), vsock_2.clone());
        drop(guard);
        assert!(
            !api_sock_2.exists(),
            "api_sock must be deleted on VM guard drop"
        );
        assert!(
            !vsock_2.exists(),
            "vsock_path must be deleted on VM guard drop"
        );

        let proc_path_2 = PathBuf::from(format!("/proc/{pid_2}"));
        for _ in 0..40 {
            if !proc_path_2.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !proc_path_2.exists(),
            "FirecrackerVmGuard::drop must kill and reap child {pid_2} (no zombie)"
        );

        // Failed ensure_snapshot must not leave poisoned snapshot files behind.
        let snap_dir = dir.path().join("snaps");
        let cfg = FirecrackerConfig {
            firecracker_bin: dir.path().join("missing-fc-bin"),
            snapshot_dir: snap_dir.clone(),
            ..Default::default()
        };
        let runner = FirecrackerRunner::new(cfg);
        assert!(runner.ensure_snapshot().await.is_err());
        assert!(!runner.snap_state_path(0).exists());
        assert!(!runner.snap_mem_path(0).exists());
        assert!(!runner.snap_vsock_marker_path(0).exists());
    }

    #[cfg(unix)]
    #[test]
    fn pack_workspace_base64_does_not_follow_symlinks_and_handles_broken_symlinks() {
        let outer = tempfile::tempdir().unwrap();
        let secret_file = outer.path().join("host_secret.txt");
        std::fs::write(&secret_file, "TOP_SECRET_HOST_EXFIL_PAYLOAD").unwrap();

        let ws = tempfile::tempdir().unwrap();
        std::fs::write(ws.path().join("hello.txt"), "safe-content").unwrap();
        std::os::unix::fs::symlink(&secret_file, ws.path().join("exfil.txt")).unwrap();
        std::os::unix::fs::symlink("/nonexistent/broken/target", ws.path().join("dangling.txt"))
            .unwrap();

        let b64 = pack_workspace_base64(ws.path()).unwrap();
        let tar_bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let tar_text = String::from_utf8_lossy(&tar_bytes);
        assert!(
            !tar_text.contains("TOP_SECRET_HOST_EXFIL_PAYLOAD"),
            "host symlink target content leaked into tar archive"
        );

        let mut archive = tar::Archive::new(std::io::Cursor::new(tar_bytes));
        let mut saw_exfil_symlink = false;
        let mut saw_dangling_symlink = false;
        for entry in archive.entries().unwrap() {
            let entry = entry.unwrap();
            let path = entry.path().unwrap().to_path_buf();
            if path.ends_with("exfil.txt") {
                assert_eq!(entry.header().entry_type(), tar::EntryType::Symlink);
                saw_exfil_symlink = true;
            } else if path.ends_with("dangling.txt") {
                assert_eq!(entry.header().entry_type(), tar::EntryType::Symlink);
                saw_dangling_symlink = true;
            }
        }
        assert!(saw_exfil_symlink);
        assert!(saw_dangling_symlink);
    }

    #[test]
    fn instance_scoped_vsock_paths_are_unique_and_under_sun_path_limit() {
        let r1 = FirecrackerRunner::new(FirecrackerConfig::default());
        let r2 = FirecrackerRunner::new(FirecrackerConfig::default());
        let p1 = r1.snap_vsock_path(0);
        let p2 = r2.snap_vsock_path(0);
        assert_ne!(
            p1, p2,
            "separate runner instances must not share global vsock socket path"
        );
        assert_ne!(p1, PathBuf::from("/tmp/sumex-fc-vsock-0.sock"));
        assert!(p1.to_string_lossy().len() < 108);
        assert!(p2.to_string_lossy().len() < 108);
    }

    #[tokio::test]
    async fn slot_pool_drop_outside_tokio_and_concurrent_stress() {
        let pool = SlotPool::new(2);
        let g = pool.acquire().await.unwrap();
        // Dropping SlotGuard on an OS thread without a Tokio runtime must never panic.
        std::thread::spawn(move || {
            drop(g);
        })
        .join()
        .unwrap();

        let mut tasks = Vec::new();
        for _ in 0..40 {
            let p = pool.clone();
            tasks.push(tokio::spawn(async move {
                let guard = p.acquire().await.unwrap();
                tokio::task::yield_now().await;
                drop(guard);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    }

    #[tokio::test]
    async fn vsock_exec_rejects_premature_eof_preserves_split_handshake_and_utf8_across_4k_chunks()
    {
        use tokio::net::UnixListener;

        // 1. Premature EOF must return Err, never Ok.
        let dir = tempfile::tempdir().unwrap();
        let eof_sock = dir.path().join("eof.sock");
        let eof_listener = UnixListener::bind(&eof_sock).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = eof_listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"OK 5000\n").await;
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"partial-without-end-marker").await;
            }
        });
        let eof_res = vsock_exec(
            &eof_sock,
            5000,
            "echo hi\n",
            "READY",
            Duration::from_secs(1),
        )
        .await;
        assert!(eof_res.is_err(), "premature EOF must fail, got {eof_res:?}");

        // 2. Split handshake banner + trailing data in one packet + 4 KiB-split UTF-8 emoji.
        let utf8_sock = dir.path().join("utf8.sock");
        let utf8_listener = UnixListener::bind(&utf8_sock).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = utf8_listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"O").await;
                tokio::time::sleep(Duration::from_millis(5)).await;
                // Leftover output immediately after `\n` in the same write!
                let mut first_chunk = b"K 5000\n".to_vec();
                first_chunk.extend(std::iter::repeat_n(b'a', 4094));
                first_chunk.extend_from_slice(&[0xF0, 0x9F]); // first 2 bytes of 🦀
                let _ = s.write_all(&first_chunk).await;
                let _ = s.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(5)).await;
                let mut second_chunk = vec![0xA6, 0x80]; // last 2 bytes of 🦀
                second_chunk.extend_from_slice(b"\nDONE\n");
                let _ = s.write_all(&second_chunk).await;
            }
        });

        let out = vsock_exec(
            &utf8_sock,
            5000,
            "echo utf8\n",
            "DONE",
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(
            !out.contains('\u{FFFD}'),
            "split multi-byte UTF-8 character across 4 KiB chunks was corrupted: {out:?}"
        );
        assert!(out.contains("🦀"), "missing expected 🦀 emoji in {out:?}");
        assert_eq!(out.matches('a').count(), 4094);
    }

    #[tokio::test]
    async fn vsock_exec_handles_large_concurrent_duplex_write_without_deadlock() {
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("duplex.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        // 2 MiB script exceeds typical Unix socket buffer so sequential write-then-read would block/stall.
        let large_script = "a".repeat(2 * 1024 * 1024) + "\n";
        let expected_len = large_script.len();

        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut hs = [0u8; 64];
                let _ = s.read(&mut hs).await;
                let _ = s.write_all(b"OK 5000\n").await;
                // Write response concurrently while draining script.
                let (mut r, mut w) = s.into_split();
                let reader = tokio::spawn(async move {
                    let mut total = 0usize;
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = r.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        total += n;
                    }
                    total
                });
                let _ = w.write_all(b"EARLY_OUTPUT\n").await;
                let got = reader.await.unwrap();
                assert_eq!(got, expected_len);
                let _ = w.write_all(b"DONE\n").await;
            }
        });

        let out = vsock_exec(&sock, 5000, &large_script, "DONE", Duration::from_secs(3))
            .await
            .unwrap();
        assert!(out.contains("EARLY_OUTPUT"));
        assert!(out.contains("DONE"));
    }

    #[test]
    fn issue_114_guest_script_and_tar_outputs_restore_safely_and_reject_symlinks() {
        let mut step = StepSpec {
            id: "build".into(),
            name: None,
            stage: sumex_core::Stage::PrePr,
            command: vec!["cargo".into(), "build".into()],
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: Default::default(),
            cache_policy: sumex_core::CachePolicy::default(),
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            flakiness: sumex_core::FlakinessConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            distiller: sumex_core::DistillerKind::Auto,
            isolation: sumex_core::IsolationTier::Auto,
        };
        let markers = FramingMarkers::random();
        let script_no_outs = build_guest_script("", &step, &markers).unwrap();
        assert!(!script_no_outs.contains(&markers.outputs_start));

        step.outputs = vec!["target/release/app".into(), "dist/*.txt".into()];
        let script_with_outs = build_guest_script("", &step, &markers).unwrap();
        assert!(script_with_outs.contains(&markers.outputs_start));

        // Build clean tar archive containing declared outputs + extra ignored file.
        let mut tar_buf = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_buf);
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(3);
            h1.set_mode(0o755);
            h1.set_cksum();
            b.append_data(&mut h1, "./target/release/app", &b"ELF"[..])
                .unwrap();

            let mut h2 = tar::Header::new_gnu();
            h2.set_size(4);
            h2.set_mode(0o644);
            h2.set_cksum();
            b.append_data(&mut h2, "dist/note.txt", &b"note"[..])
                .unwrap();

            let mut h3 = tar::Header::new_gnu();
            h3.set_size(4);
            h3.set_mode(0o644);
            h3.set_cksum();
            b.append_data(&mut h3, "scratch.tmp", &b"skip"[..]).unwrap();
            b.finish().unwrap();
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(&tar_buf);
        let framed = format!(
            "boot\n{}\nok out\n{}\nwarn\n{}\n{b64}\n{}0\n",
            markers.out_start, markers.err_start, markers.outputs_start, markers.exit_prefix
        );
        let parsed = parse_framed_output_with_outputs(framed.as_bytes(), &markers, true).unwrap();
        assert_eq!(parsed.stdout, b"ok out\n");
        assert_eq!(parsed.stderr, b"warn\n");
        assert_eq!(parsed.exit_code, 0);

        let matcher = sumex_core::patch::OutputMatcher::new(&step.outputs).unwrap();
        let host_ws = tempfile::tempdir().unwrap();
        extract_outputs_from_tar_b64(&parsed.outputs_b64.unwrap(), host_ws.path(), &matcher)
            .unwrap();
        assert_eq!(
            std::fs::read(host_ws.path().join("target/release/app")).unwrap(),
            b"ELF"
        );
        assert_eq!(
            std::fs::read(host_ws.path().join("dist/note.txt")).unwrap(),
            b"note"
        );
        assert!(!host_ws.path().join("scratch.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(host_ws.path().join("target/release/app"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o111,
                0o111
            );
        }

        // Reject symlink entry in guest archive even if unrelated.
        let mut sym_tar2 = Vec::new();
        {
            let mut b = tar::Builder::new(&mut sym_tar2);
            let mut hs = tar::Header::new_gnu();
            hs.set_entry_type(tar::EntryType::Symlink);
            hs.set_size(0);
            hs.set_mode(0o777);
            b.append_link(&mut hs, "dist/evil_link", "/etc/passwd")
                .unwrap();
            b.finish().unwrap();
        }
        let sym_b64 = base64::engine::general_purpose::STANDARD.encode(&sym_tar2);
        assert!(
            extract_outputs_from_tar_b64(sym_b64.as_bytes(), host_ws.path(), &matcher).is_err()
        );

        // Reject traversal path even in regular tar entry (`tar` Header::set_path rejects `..`,
        // so write a raw ustar header path to verify host validation).
        let mut trav_tar = vec![0u8; 1024];
        trav_tar[..14].copy_from_slice(b"../escape.txt\0");
        trav_tar[100..108].copy_from_slice(b"0000644\0");
        trav_tar[108..116].copy_from_slice(b"0000000\0");
        trav_tar[116..124].copy_from_slice(b"0000000\0");
        trav_tar[124..136].copy_from_slice(b"00000000000\0");
        trav_tar[136..148].copy_from_slice(b"00000000000\0");
        trav_tar[148..156].copy_from_slice(b"        ");
        trav_tar[156] = b'0';
        let cksum: u32 = trav_tar[..512].iter().map(|&b| u32::from(b)).sum();
        let cksum_bytes = format!("{cksum:06o}\0 ");
        trav_tar[148..156].copy_from_slice(cksum_bytes.as_bytes());
        let trav_b64 = base64::engine::general_purpose::STANDARD.encode(&trav_tar);
        let star_matcher = sumex_core::patch::OutputMatcher::new(&["**/*".into()]).unwrap();
        assert!(
            extract_outputs_from_tar_b64(trav_b64.as_bytes(), host_ws.path(), &star_matcher)
                .is_err()
        );
    }

    #[tokio::test]
    async fn issue_73_firecracker_guest_script_supports_multi_command_and_sanitized_static_env() {
        let markers = FramingMarkers::random();
        let mut step = StepSpec {
            id: "fc-multi".into(),
            name: None,
            stage: sumex_core::Stage::PrePr,
            command: vec![],
            commands: vec![
                vec!["echo".into(), "one".into()],
                vec!["echo".into(), "it's two".into()],
            ],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: Default::default(),
            cache_policy: sumex_core::CachePolicy::Disabled,
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            flakiness: sumex_core::FlakinessConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            distiller: sumex_core::DistillerKind::Auto,
            isolation: sumex_core::IsolationTier::Auto,
        };
        step.env.insert("SAFE_VAR".into(), "it's ok".into());
        step.env.insert("custom-key".into(), "v1".into());
        step.env.insert("LD_PRELOAD".into(), "/bad.so".into());
        step.env.insert("LD_AUDIT".into(), "/bad2.so".into());
        step.env
            .insert("DYLD_INSERT_LIBRARIES".into(), "/bad.dylib".into());

        let script = build_guest_script("", &step, &markers).unwrap();
        assert!(script.contains("export SAFE_VAR='it'\\''s ok'"));
        assert!(script.contains("env -- 'custom-key=v1' 'echo' 'one' >>/tmp/_sout 2>>/tmp/_serr"));
        assert!(
            script.contains(
                "env -- 'custom-key=v1' 'echo' 'it'\\''s two' >>/tmp/_sout 2>>/tmp/_serr"
            )
        );
        assert!(script.contains("(\ncd -- '.' || exit 1\n"));
        assert!(script.contains("if [ \"$EC\" -eq 0 ]; then"));
        assert!(!script.contains("LD_PRELOAD"));
        assert!(!script.contains("LD_AUDIT"));
        assert!(!script.contains("DYLD_INSERT_LIBRARIES"));

        // Reject empty commands in both build_guest_script and FirecrackerRunner::execute_step.
        let dir = tempfile::tempdir().unwrap();
        let runner = FirecrackerRunner::new(FirecrackerConfig {
            snapshot_dir: dir.path().join("snaps"),
            ..Default::default()
        });
        step.commands = vec![vec!["true".into()], vec![]];
        assert!(matches!(
            build_guest_script("", &step, &markers),
            Err(RunnerError::EmptyCommand(_))
        ));
        assert!(matches!(
            runner.execute_step(dir.path(), &step).await,
            Err(RunnerError::EmptyCommand(_))
        ));
    }

    #[test]
    fn issue_165_extract_outputs_preserves_pax_gnu_long_paths_over_100_bytes() {
        let deep_seg = "nested_component_dir/".repeat(5); // 105 bytes
        let long_rel = format!("dist/{deep_seg}final_output_artifact.bin");
        assert!(long_rel.len() > 120);

        let mut tar_buf = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_buf);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(7);
            hdr.set_mode(0o644);
            b.append_data(&mut hdr, &long_rel, &b"payload"[..]).unwrap();
            b.finish().unwrap();
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(&tar_buf);
        let matcher = sumex_core::patch::OutputMatcher::new(&["dist/**".into()]).unwrap();
        let host_ws = tempfile::tempdir().unwrap();
        extract_outputs_from_tar_b64(b64.as_bytes(), host_ws.path(), &matcher).unwrap();

        let extracted_path = host_ws.path().join(&long_rel);
        assert!(
            extracted_path.exists(),
            "expected full >100-byte tar path '{}' to be extracted without truncation",
            long_rel
        );
        assert_eq!(std::fs::read(&extracted_path).unwrap(), b"payload");
    }

    #[tokio::test]
    async fn issue_165_vsock_marker_scan_handles_split_chunks_and_large_streams() {
        use tokio::net::UnixListener;

        // 1. Unit-test incremental cursor across every split point of marker and trailing newline.
        let marker = b"__END_MARKER__";
        for split in 1..marker.len() {
            let mut st = MarkerScanState::default();
            let mut buf = vec![b'x'; 5000];
            buf.extend_from_slice(&marker[..split]);
            assert!(!st.advance_and_check(&buf, marker));
            assert_eq!(st.scan_offset, buf.len() - (marker.len() - 1));
            assert!(st.newline_scan_from.is_none());

            buf.extend_from_slice(&marker[split..]);
            assert!(!st.advance_and_check(&buf, marker));
            assert_eq!(st.newline_scan_from, Some(buf.len()));

            buf.extend_from_slice(b"123");
            assert!(!st.advance_and_check(&buf, marker));
            assert_eq!(st.newline_scan_from, Some(buf.len()));

            buf.push(b'\n');
            assert!(st.advance_and_check(&buf, marker));
        }

        // 2. End-to-end 4 MiB stream via vsock_exec_bytes with split marker and newline.
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("large.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut hs = [0u8; 64];
                let _ = s.read(&mut hs).await;
                let _ = s.write_all(b"OK 5000\n").await;
                let chunk = vec![b'z'; 64 * 1024];
                for _ in 0..64 {
                    let _ = s.write_all(&chunk).await;
                }
                let _ = s.write_all(b"__END_").await;
                tokio::time::sleep(Duration::from_millis(2)).await;
                let _ = s.write_all(b"MARKER__").await;
                tokio::time::sleep(Duration::from_millis(2)).await;
                let _ = s.write_all(b"\n").await;
            }
        });

        let out = vsock_exec_bytes(&sock, 5000, "run\n", marker, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(out.len(), 64 * 64 * 1024 + marker.len() + 1);
    }

    #[tokio::test]
    async fn issue_203_fc_api_enforces_overflow_cap_and_total_deadline() {
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();

        // 1. Content-Length overflow fails closed.
        let overflow_sock = dir.path().join("overflow.sock");
        let l1 = UnixListener::bind(&overflow_sock).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l1.accept().await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n")
                    .await;
            }
        });
        let err = fc_api_with_limits(
            &overflow_sock,
            "GET",
            "/vm",
            None,
            Duration::from_secs(2),
            1024,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("overflow") || err.to_string().contains("exceeded"),
            "got {err}"
        );

        // 2. Oversized response body is rejected.
        let big_sock = dir.path().join("big.sock");
        let l2 = UnixListener::bind(&big_sock).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l2.accept().await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let body = vec![b'A'; 4096];
                let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&body).await;
            }
        });
        let big_err =
            fc_api_with_limits(&big_sock, "GET", "/vm", None, Duration::from_secs(2), 512)
                .await
                .unwrap_err();
        assert!(big_err.to_string().contains("exceeded"), "got {big_err}");

        // 3. Total deadline applies across slow trickling chunks (not reset per read).
        let drip_sock = dir.path().join("drip.sock");
        let l3 = UnixListener::bind(&drip_sock).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l3.accept().await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n")
                    .await;
                for _ in 0..40 {
                    if s.write_all(b"x").await.is_err() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        });
        let start = Instant::now();
        let drip_err = fc_api_with_limits(
            &drip_sock,
            "GET",
            "/vm",
            None,
            Duration::from_millis(120),
            1024,
        )
        .await
        .unwrap_err();
        assert!(drip_err.to_string().contains("timed out"), "got {drip_err}");
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn issue_203_guest_script_isolates_subshell_env_uid_and_nul_safe_outputs() {
        let markers = FramingMarkers::random();
        let mut step = StepSpec {
            id: "fc-hardened".into(),
            name: None,
            stage: sumex_core::Stage::PrePr,
            command: vec!["true".into()],
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec!["dist/**".into()],
            env_allowlist: vec![],
            env: Default::default(),
            cache_policy: sumex_core::CachePolicy::Disabled,
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            flakiness: sumex_core::FlakinessConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            distiller: sumex_core::DistillerKind::Auto,
            isolation: sumex_core::IsolationTier::Auto,
        };
        step.env.insert("PATH".into(), "/tmp/ws/bin".into());
        step.env.insert("HOME".into(), "/evil".into());
        step.env.insert("TMPDIR".into(), "/evil".into());
        step.env.insert("BASH_ENV".into(), "/evil.sh".into());
        step.env
            .insert("NODE_OPTIONS".into(), "--require /evil".into());
        step.env.insert("SSH_AUTH_SOCK".into(), "/evil.sock".into());
        step.env.insert("-S".into(), "evil".into());
        step.env.insert("SAFE_FLAG".into(), "yes".into());

        let script = build_guest_script_with_uid("", &step, &markers, Some(65534)).unwrap();
        for blocked in [
            "export PATH=",
            "export HOME=",
            "export TMPDIR=",
            "BASH_ENV",
            "NODE_OPTIONS",
            "SSH_AUTH_SOCK",
        ] {
            assert!(!script.contains(blocked), "guest script leaked {blocked}");
        }
        assert!(script.contains("env -- '-S=evil' 'true'"));
        assert!(script.contains("chmod 0600 /tmp/_sout /tmp/_serr"));
        assert!(script.contains("chown -R 65534:65534 /tmp/ws"));
        assert!(script.contains("setpriv --reuid=65534 --regid=65534 --clear-groups -- "));
        let subshell_end = script.find(")\nEC=$?\n").unwrap();
        let cat_pos = script.find("cat /tmp/_sout").unwrap();
        assert!(subshell_end < cat_pos);

        // Verify exact generated NUL-safe collector and execute `find -print0` + `tar --null -T`
        // directly (without shell interpolation) on a filename containing `\n`.
        #[cfg(unix)]
        {
            let pattern = glob_to_find_path_pattern("dist/**");
            assert!(script.contains(&format!(
                "find . -path ./.git -prune -o -type f \\( -path {} \\) -print0 > /tmp/_olist && [ -s /tmp/_olist ] && tar -cf - --null -T /tmp/_olist",
                shell_escape(&pattern)
            )));

            let ws = tempfile::tempdir().unwrap();
            let dist = ws.path().join("dist");
            let src = ws.path().join("src");
            std::fs::create_dir_all(&dist).unwrap();
            std::fs::create_dir_all(&src).unwrap();
            let nl_name = "line1\nline2.txt";
            std::fs::write(dist.join(nl_name), b"nl-payload").unwrap();
            std::fs::write(src.join("ignore.rs"), b"skip").unwrap();

            let olist = ws.path().join("_olist");
            let find_out = std::process::Command::new("find")
                .current_dir(ws.path())
                .args([
                    ".", "-path", "./.git", "-prune", "-o", "-type", "f", "(", "-path", &pattern,
                    ")", "-print0",
                ])
                .output()
                .unwrap();
            assert!(find_out.status.success());
            assert!(!find_out.stdout.is_empty());
            std::fs::write(&olist, &find_out.stdout).unwrap();

            let tar_out = std::process::Command::new("tar")
                .current_dir(ws.path())
                .args(["-cf", "-", "--null", "-T"])
                .arg(&olist)
                .output()
                .unwrap();
            assert!(tar_out.status.success());
            let b64 = base64::engine::general_purpose::STANDARD.encode(&tar_out.stdout);

            let matcher = sumex_core::patch::OutputMatcher::new(&step.outputs).unwrap();
            let host_ws = tempfile::tempdir().unwrap();
            extract_outputs_from_tar_b64(b64.as_bytes(), host_ws.path(), &matcher).unwrap();
            assert_eq!(
                std::fs::read(host_ws.path().join("dist").join(nl_name)).unwrap(),
                b"nl-payload"
            );
            assert!(!host_ws.path().join("src/ignore.rs").exists());
        }
    }

    #[test]
    fn issue_203_pack_limit_and_snapshot_fingerprint_invalidation() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("big.bin"), vec![0u8; 4096]).unwrap();
        let err = pack_workspace_base64_with_limit(&ws, 1024).unwrap_err();
        assert!(err.to_string().contains("exceeded"), "got {err}");

        let kernel = dir.path().join("vmlinux");
        let rootfs = dir.path().join("rootfs.ext4");
        std::fs::write(&kernel, b"k1").unwrap();
        std::fs::write(&rootfs, b"r1").unwrap();

        let base_cfg = FirecrackerConfig {
            kernel_path: kernel.clone(),
            rootfs_path: rootfs.clone(),
            snapshot_dir: dir.path().join("snaps"),
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_port: 5000,
            ..Default::default()
        };
        let runner = FirecrackerRunner::new(base_cfg.clone());
        let base_fp = runner.snapshot_config_fingerprint(0);
        assert_eq!(base_fp, runner.snapshot_config_fingerprint(0));

        // Changing vcpu_count, mem_size_mib, vsock_port, kernel_path, or rootfs_path must invalidate.
        for mut_fn in [
            Box::new(|c: &mut FirecrackerConfig| c.vcpu_count = 2)
                as Box<dyn FnOnce(&mut FirecrackerConfig)>,
            Box::new(|c: &mut FirecrackerConfig| c.mem_size_mib = 256),
            Box::new(|c: &mut FirecrackerConfig| c.vsock_port = 5001),
            Box::new(|c: &mut FirecrackerConfig| c.kernel_path = PathBuf::from("/other/vmlinux")),
            Box::new(|c: &mut FirecrackerConfig| c.rootfs_path = PathBuf::from("/other/rootfs")),
        ] {
            let mut changed = base_cfg.clone();
            mut_fn(&mut changed);
            let r = FirecrackerRunner::new(changed);
            assert_ne!(r.snapshot_config_fingerprint(0), base_fp);
        }

        // Changing kernel/rootfs file size also invalidates snapshot fingerprint.
        std::fs::write(&kernel, b"k1-updated").unwrap();
        assert_ne!(runner.snapshot_config_fingerprint(0), base_fp);
    }

    #[cfg(unix)]
    #[test]
    fn issue_204_sweeps_stale_socket_dirs_and_snapshot_temps_without_following_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let old_time = std::time::SystemTime::now() - Duration::from_secs(600);

        let stale_sock = dir.path().join("sfx-old");
        let fresh_sock = dir.path().join("sfx-fresh");
        let unrelated = dir.path().join("keep-dir");
        let real_target = dir.path().join("real-target");
        std::fs::create_dir_all(&stale_sock).unwrap();
        std::fs::create_dir_all(&fresh_sock).unwrap();
        std::fs::create_dir_all(&unrelated).unwrap();
        std::fs::create_dir_all(&real_target).unwrap();
        let sock_link = dir.path().join("sfx-link");
        std::os::unix::fs::symlink(&real_target, &sock_link).unwrap();
        filetime_set_modified_dir(&stale_sock, old_time);

        assert_eq!(
            sweep_stale_socket_dirs_in(dir.path(), Duration::from_secs(60)),
            1
        );
        assert!(!stale_sock.exists());
        assert!(fresh_sock.exists());
        assert!(unrelated.exists());
        assert!(sock_link.symlink_metadata().is_ok());
        assert!(real_target.exists());

        let snap_root = dir.path().join("snaps");
        let slot0 = snap_root.join("slot_0");
        std::fs::create_dir_all(&slot0).unwrap();
        let stale_tmp = slot0.join("vmstate.snap.1.tmp");
        let fresh_tmp = slot0.join("mem.snap.2.tmp");
        let keep_snap = slot0.join("vmstate.snap");
        let target_file = dir.path().join("victim.tmp");
        std::fs::write(&stale_tmp, b"old").unwrap();
        std::fs::write(&fresh_tmp, b"new").unwrap();
        std::fs::write(&keep_snap, b"ok").unwrap();
        std::fs::write(&target_file, b"keep").unwrap();
        let tmp_link = slot0.join("evil.tmp");
        std::os::unix::fs::symlink(&target_file, &tmp_link).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&stale_tmp)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        assert_eq!(
            sweep_stale_snapshot_temps(&snap_root, Duration::from_secs(60)),
            1
        );
        assert!(!stale_tmp.exists());
        assert!(fresh_tmp.exists());
        assert!(keep_snap.exists());
        assert!(target_file.exists());
        assert!(tmp_link.symlink_metadata().is_ok());
    }

    #[cfg(unix)]
    fn filetime_set_modified_dir(path: &Path, time: std::time::SystemTime) {
        let dir_file = std::fs::File::open(path).unwrap();
        let _ = dir_file.set_modified(time);
    }
}
