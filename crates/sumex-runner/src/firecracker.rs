use crate::{RunnerError, SandboxRunner, StepExecutionOutput};
use async_trait::async_trait;
use base64::Engine as _;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sumex_core::StepSpec;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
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
    pub enable_uffd_lazy_paging: bool,
}

impl Default for FirecrackerConfig {
    fn default() -> Self {
        Self {
            firecracker_bin: PathBuf::from("/tmp/sumex-bench/fc/firecracker"),
            kernel_path: PathBuf::from("/tmp/sumex-bench/fc/vmlinux"),
            rootfs_path: PathBuf::from("/tmp/sumex-bench/fc/rootfs.ext4"),
            snapshot_dir: PathBuf::from("/tmp/sumex-fc-snaps"),
            vcpu_count: 1,
            mem_size_mib: 128,
            vsock_port: 5000,
            enable_uffd_lazy_paging: false,
        }
    }
}

/// Phase 2 Firecracker microVM runner:
/// - Boots a base microVM once and captures a full memory snapshot (`vmstate.snap` + `mem.snap`).
/// - On every step execution, restores a fresh hardware-isolated microVM from snapshot (~17ms),
///   streams the virtual workspace over `AF_VSOCK`, executes the command, and tears down the VM.
pub struct FirecrackerRunner {
    pub config: FirecrackerConfig,
    /// Serializes snapshot slot vsock UDS binding (Firecracker restores the snapshotted uds_path).
    slot_lock: Arc<Mutex<()>>,
}

impl FirecrackerRunner {
    pub fn new(config: FirecrackerConfig) -> Self {
        Self {
            config,
            slot_lock: Arc::new(Mutex::new(())),
        }
    }

    fn snap_state_path(&self) -> PathBuf {
        self.config.snapshot_dir.join("vmstate.snap")
    }

    fn snap_mem_path(&self) -> PathBuf {
        self.config.snapshot_dir.join("mem.snap")
    }

    /// Short path (<108 bytes) for Firecracker's snapshotted vsock UDS.
    fn snap_vsock_path(&self) -> PathBuf {
        PathBuf::from("/tmp/sumex-fc-vsock.sock")
    }

    /// Ensures the pre-warmed memory snapshot exists on disk; creates it via a single cold boot if missing.
    pub async fn ensure_snapshot(&self) -> Result<(), RunnerError> {
        if self.snap_state_path().exists() && self.snap_mem_path().exists() {
            return Ok(());
        }
        std::fs::create_dir_all(&self.config.snapshot_dir)?;

        let api_sock = PathBuf::from(format!("/tmp/sumex-fc-init-{}.sock", Ulid::new()));
        let vsock_path = self.snap_vsock_path();
        let _ = std::fs::remove_file(&api_sock);
        let _ = std::fs::remove_file(&vsock_path);

        info!(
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
                    "guest_cid": 3,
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

            // Wait until guest init/socat responds on AF_VSOCK
            vsock_exec(
                &vsock_path,
                self.config.vsock_port,
                "echo READY\n",
                "READY",
                Duration::from_secs(5),
            )
            .await?;

            // Pause VM and capture full memory snapshot
            fc_api(&api_sock, "PATCH", "/vm", Some(json!({ "state": "Paused" }))).await?;
            fc_api(
                &api_sock,
                "PUT",
                "/snapshot/create",
                Some(json!({
                    "snapshot_type": "Full",
                    "snapshot_path": self.snap_state_path(),
                    "mem_file_path": self.snap_mem_path()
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
        info!("pre-warmed Firecracker memory snapshot ready");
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

        let _guard = self.slot_lock.lock().await;
        self.ensure_snapshot().await?;

        let api_sock = PathBuf::from(format!("/tmp/sumex-fc-run-{}.sock", Ulid::new()));
        let vsock_path = self.snap_vsock_path();
        let _ = std::fs::remove_file(&api_sock);
        let _ = std::fs::remove_file(&vsock_path);

        let tar_b64 = pack_workspace_base64(workspace_root)?;
        let cmd_str = shell_join(&step.command);
        let workdir = shell_escape(&step.workdir);

        let t0 = Instant::now();
        let mut child = spawn_firecracker(&self.config.firecracker_bin, &api_sock).await?;

        let exec_res: Result<StepExecutionOutput, RunnerError> = async {
            fc_api(
                &api_sock,
                "PUT",
                "/snapshot/load",
                Some(json!({
                    "snapshot_path": self.snap_state_path(),
                    "mem_backend": {
                        "backend_path": self.snap_mem_path(),
                        "backend_type": "File"
                    },
                    "resume_vm": true
                })),
            )
            .await?;

            let vm_boot_ms = t0.elapsed().as_millis() as u64;
            debug!(step_id = %step.id, vm_boot_ms, "Firecracker snapshot restored");

            let script = format!(
                "mount -t tmpfs tmpfs /tmp 2>/dev/null || true\n\
                 mkdir -p /tmp/ws && cd /tmp/ws\n\
                 base64 -d <<'__SUMEX_TAR__' | tar -xf -\n\
                 {tar_b64}\n\
                 __SUMEX_TAR__\n\
                 cd {workdir}\n\
                 {cmd_str} >/tmp/_sout 2>/tmp/_serr\n\
                 EC=$?\n\
                 echo '__SUMEX_OUT__'\n\
                 cat /tmp/_sout\n\
                 echo '__SUMEX_ERR__'\n\
                 cat /tmp/_serr\n\
                 echo \"__SUMEX_EXIT__:$EC\"\n"
            );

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
            })
        }
        .await;

        let _ = child.kill().await;
        let _ = child.wait().await;
        let _ = std::fs::remove_file(&api_sock);
        let _ = std::fs::remove_file(&vsock_path);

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

        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let h_end = pos + 4;
                header_end = Some(h_end);
                let headers_str = String::from_utf8_lossy(&buf[..pos]);
                for line in headers_str.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(h_end) = header_end {
            if buf.len() >= h_end + content_length {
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
                let n = match tokio::time::timeout(Duration::from_millis(200), stream.read(&mut banner)).await {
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
                            if let Some(pos) = collected.find(end_marker) {
                                if collected[pos..].contains('\n') {
                                    return Ok(collected);
                                }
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

fn shell_escape(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|a| shell_escape(a))
        .collect::<Vec<_>>()
        .join(" ")
}
