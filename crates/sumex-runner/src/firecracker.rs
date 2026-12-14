use crate::{RunnerError, SandboxRunner, StepExecutionOutput};
use async_trait::async_trait;
use base64::Engine as _;
use serde_json::json;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sumex_core::StepSpec;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info};
use ulid::Ulid;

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
        }
    }
}

/// Concurrent slot allocator for parallel Firecracker microVM snapshot restores.
/// Each slot owns an isolated vsock UDS path (`/tmp/sumex-fc-vsock-{slot}.sock`) and snapshot pair,
/// allowing parallel DAG waves to execute concurrently without UDS collisions.
#[derive(Clone)]
pub struct SlotPool {
    sem: Arc<Semaphore>,
    free: Arc<Mutex<VecDeque<usize>>>,
}

pub struct SlotGuard {
    pub slot_id: usize,
    free: Arc<Mutex<VecDeque<usize>>>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if let Ok(mut q) = self.free.try_lock() {
            q.push_back(self.slot_id);
        } else {
            let free = self.free.clone();
            let id = self.slot_id;
            tokio::spawn(async move {
                free.lock().await.push_back(id);
            });
        }
    }
}

impl SlotPool {
    pub fn new(slots: usize) -> Self {
        let count = slots.max(1);
        let free: VecDeque<usize> = (0..count).collect();
        Self {
            sem: Arc::new(Semaphore::new(count)),
            free: Arc::new(Mutex::new(free)),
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
            .await
            .pop_front()
            .ok_or_else(|| RunnerError::Firecracker("slot pool exhausted".into()))?;
        Ok(SlotGuard {
            slot_id,
            free: self.free.clone(),
            _permit: permit,
        })
    }
}

/// Firecracker microVM runner with a concurrent multi-slot warm snapshot pool:
/// - Pre-warms per-slot memory snapshots (`slot_{id}/vmstate.snap` + `mem.snap`).
/// - Executes parallel DAG steps simultaneously across up to `pool_slots` hardware-isolated microVMs.
pub struct FirecrackerRunner {
    pub config: FirecrackerConfig,
    pool: SlotPool,
}

impl FirecrackerRunner {
    pub fn new(config: FirecrackerConfig) -> Self {
        let pool = SlotPool::new(config.pool_slots);
        Self { config, pool }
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

    /// Short path (<108 bytes) for each slot's snapshotted vsock UDS.
    fn snap_vsock_path(&self, slot_id: usize) -> PathBuf {
        PathBuf::from(format!("/tmp/sumex-fc-vsock-{slot_id}.sock"))
    }

    /// Pre-warms slot 0 at startup (additional slots warm lazily on first concurrent use).
    pub async fn ensure_snapshot(&self) -> Result<(), RunnerError> {
        self.ensure_slot_snapshot(0).await
    }

    async fn ensure_slot_snapshot(&self, slot_id: usize) -> Result<(), RunnerError> {
        let state_path = self.snap_state_path(slot_id);
        let mem_path = self.snap_mem_path(slot_id);
        if state_path.exists() && mem_path.exists() {
            return Ok(());
        }
        if let Some(parent) = state_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let api_sock = PathBuf::from(format!(
            "/tmp/sumex-fc-init-{slot_id}-{}.sock",
            Ulid::generate()
        ));
        let vsock_path = self.snap_vsock_path(slot_id);
        let _ = std::fs::remove_file(&api_sock);
        let _ = std::fs::remove_file(&vsock_path);

        info!(
            slot_id,
            snapshot_dir = %self.config.snapshot_dir.display(),
            "creating pre-warmed Firecracker memory snapshot"
        );

        let mut child = spawn_firecracker(&self.config.firecracker_bin, &api_sock).await?;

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
                    "snapshot_path": state_path,
                    "mem_file_path": mem_path
                })),
            )
            .await?;
            Ok(())
        }
        .await;

        let _ = child.kill().await;
        let _ = child.wait().await;
        let _ = std::fs::remove_file(&api_sock);
        let _ = std::fs::remove_file(&vsock_path);

        setup_res?;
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
        if step.command.is_empty() {
            return Err(RunnerError::EmptyCommand(step.id.clone()));
        }
        let _ = validate_guest_workdir(&step.workdir)?;

        let guard = self.pool.acquire().await?;
        let slot_id = guard.slot_id;
        self.ensure_slot_snapshot(slot_id).await?;

        let api_sock = PathBuf::from(format!(
            "/tmp/sumex-fc-run-{slot_id}-{}.sock",
            Ulid::generate()
        ));
        let vsock_path = self.snap_vsock_path(slot_id);
        let _ = std::fs::remove_file(&api_sock);
        let _ = std::fs::remove_file(&vsock_path);

        let tar_b64 = pack_workspace_base64(workspace_root)?;
        let script = build_guest_script(&tar_b64, step)?;

        let t0 = Instant::now();
        let mut child = spawn_firecracker(&self.config.firecracker_bin, &api_sock).await?;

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

            let timeout = Duration::from_millis(step.resources.timeout_ms);
            let raw = vsock_exec(
                &vsock_path,
                self.config.vsock_port,
                &script,
                "__SUMEX_EXIT__:",
                timeout,
            )
            .await?;

            let (stdout, stderr, exit_code) = parse_framed_output(&raw);
            let duration_ms = t0.elapsed().as_millis() as u64;

            Ok(StepExecutionOutput {
                exit_code,
                stdout: stdout.into_bytes(),
                stderr: stderr.into_bytes(),
                duration_ms,
                vm_boot_ms,
                runner_backend: self.backend_name().to_string(),
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
            })
        }
        .await;

        let _ = child.kill().await;
        let _ = child.wait().await;
        let _ = std::fs::remove_file(&api_sock);
        let _ = std::fs::remove_file(&vsock_path);
        drop(guard);

        exec_res
    }
}

async fn spawn_firecracker(bin: &Path, api_sock: &Path) -> Result<Child, RunnerError> {
    let child = Command::new(bin)
        .arg("--api-sock")
        .arg(api_sock)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if api_sock.exists() {
            return Ok(child);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    Err(RunnerError::Firecracker(format!(
        "firecracker api socket {} did not appear",
        api_sock.display()
    )))
}

async fn fc_api(
    api_sock: &Path,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<String, RunnerError> {
    let mut stream = UnixStream::connect(api_sock)
        .await
        .map_err(|e| RunnerError::Firecracker(format!("connect {}: {e}", api_sock.display())))?;

    let payload = body.map(|v| v.to_string()).unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| RunnerError::Firecracker(e.to_string()))?;

    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .map_err(|_| RunnerError::Firecracker(format!("API {method} {path} timed out")))?
            .map_err(|e| RunnerError::Firecracker(e.to_string()))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);

        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let h_end = pos + 4;
            header_end = Some(h_end);
            let headers_str = String::from_utf8_lossy(&buf[..pos]);
            for line in headers_str.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(h_end) = header_end
            && buf.len() >= h_end + content_length
        {
            break;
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

async fn vsock_exec(
    vsock_path: &Path,
    port: u32,
    script: &str,
    end_marker: &str,
    timeout: Duration,
) -> Result<String, RunnerError> {
    let deadline = Instant::now() + timeout;
    let mut last_err = String::new();

    while Instant::now() < deadline {
        match UnixStream::connect(vsock_path).await {
            Ok(mut stream) => {
                let connect_cmd = format!("CONNECT {port}\n");
                if stream.write_all(connect_cmd.as_bytes()).await.is_err() {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    continue;
                }
                let mut banner = [0u8; 64];
                let n = match tokio::time::timeout(
                    Duration::from_millis(200),
                    stream.read(&mut banner),
                )
                .await
                {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        continue;
                    }
                };
                if !banner[..n].starts_with(b"OK") {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    continue;
                }

                stream
                    .write_all(script.as_bytes())
                    .await
                    .map_err(|e| RunnerError::Firecracker(e.to_string()))?;

                let mut collected = String::new();
                let mut chunk = [0u8; 4096];
                while Instant::now() < deadline {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    match tokio::time::timeout(rem, stream.read(&mut chunk)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(read_n)) => {
                            collected.push_str(&String::from_utf8_lossy(&chunk[..read_n]));
                            if let Some(pos) = collected.find(end_marker)
                                && collected[pos..].contains('\n')
                            {
                                return Ok(collected);
                            }
                        }
                        Ok(Err(e)) => {
                            return Err(RunnerError::Firecracker(format!("vsock read error: {e}")));
                        }
                        Err(_) => {
                            return Err(RunnerError::Firecracker(format!(
                                "vsock command timed out after {}ms",
                                timeout.as_millis()
                            )));
                        }
                    }
                }
                return Ok(collected);
            }
            Err(e) => {
                last_err = e.to_string();
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    }

    Err(RunnerError::Firecracker(format!(
        "failed to connect vsock {}: {last_err}",
        vsock_path.display()
    )))
}

fn pack_workspace_base64(root: &Path) -> Result<String, RunnerError> {
    let mut buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut buf);
        builder.append_dir_all(".", root)?;
        builder.finish()?;
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(&buf))
}

fn parse_framed_output(raw: &str) -> (String, String, i32) {
    let after_out = raw
        .split_once("__SUMEX_OUT__\n")
        .map(|(_, r)| r)
        .unwrap_or(raw);
    let (stdout, after_err) = after_out
        .split_once("__SUMEX_ERR__\n")
        .unwrap_or((after_out, ""));
    let (stderr, exit_part) = after_err
        .split_once("__SUMEX_EXIT__:")
        .unwrap_or((after_err, "1"));
    let exit_code = exit_part
        .lines()
        .next()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(1);
    (stdout.to_string(), stderr.to_string(), exit_code)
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

fn build_guest_script(tar_b64: &str, step: &StepSpec) -> Result<String, RunnerError> {
    let rel_workdir = validate_guest_workdir(&step.workdir)?;
    let workdir = shell_escape(&rel_workdir);
    let cmd_str = shell_join(&step.command);
    Ok(format!(
        "mount -t tmpfs tmpfs /tmp 2>/dev/null || true\n\
         mkdir -p /tmp/ws && cd /tmp/ws\n\
         base64 -d <<'__SUMEX_TAR__' | tar -xf -\n\
         {tar_b64}\n\
         __SUMEX_TAR__\n\
         cd -- {workdir} || exit 1\n\
         {cmd_str} >/tmp/_sout 2>/tmp/_serr\n\
         EC=$?\n\
         echo '__SUMEX_OUT__'\n\
         cat /tmp/_sout\n\
         echo '__SUMEX_ERR__'\n\
         cat /tmp/_serr\n\
         echo \"__SUMEX_EXIT__:$EC\"\n"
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

        let raw = "noise\n__SUMEX_OUT__\nhello out\n__SUMEX_ERR__\nwarn err\n__SUMEX_EXIT__:42\n";
        let (out, err, code) = parse_framed_output(raw);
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

        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"OK 5000\n").await;
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"__SUMEX_OUT__\nhi\n__SUMEX_ERR__\n\n__SUMEX_EXIT__:0\n")
                    .await;
            }
        });

        let out = vsock_exec(
            &vsock,
            5000,
            "echo hi\n",
            "__SUMEX_EXIT__:",
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let (stdout, _stderr, code) = parse_framed_output(&out);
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

        for bad_wd in ["/etc", "../..", "a\\..\\b", "sub\0dir", "-P", "./-L"] {
            let step = StepSpec {
                id: "fc".into(),
                name: None,
                stage: sumex_core::Stage::PrePr,
                command: vec!["pwd".into()],
                workdir: bad_wd.into(),
                depends_on: vec![],
                inputs: vec![],
                interface_inputs: vec![],
                outputs: vec![],
                env_allowlist: vec![],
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
                build_guest_script("dGVzdA==", &step),
                Err(RunnerError::InvalidWorkdir(_))
            ));
        }

        let mut step_empty_wd = StepSpec {
            id: "fc".into(),
            name: None,
            stage: sumex_core::Stage::PrePr,
            command: vec!["pwd".into()],
            workdir: "".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            cache_policy: sumex_core::CachePolicy::Disabled,
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            flakiness: sumex_core::FlakinessConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            distiller: sumex_core::DistillerKind::Auto,
            isolation: sumex_core::IsolationTier::Auto,
        };
        let s_empty = build_guest_script("dGVzdA==", &step_empty_wd).unwrap();
        assert!(s_empty.contains("cd -- '.' || exit 1"));

        step_empty_wd.workdir = "./crates/range..app".into();
        let s_sub = build_guest_script("dGVzdA==", &step_empty_wd).unwrap();
        assert!(s_sub.contains("cd -- 'crates/range..app' || exit 1"));
    }
}
