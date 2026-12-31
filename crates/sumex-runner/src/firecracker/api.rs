// SPDX-License-Identifier: Apache-2.0

use crate::RunnerError;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};

pub(super) const MAX_FC_API_RESPONSE_BYTES: usize = 1_048_576;
pub(super) const FC_API_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) async fn spawn_firecracker(bin: &Path, api_sock: &Path) -> Result<Child, RunnerError> {
    spawn_firecracker_with_timeout(bin, api_sock, Duration::from_secs(3)).await
}

pub(super) async fn spawn_firecracker_with_timeout(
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

pub(super) fn sync_file(path: &Path) -> std::io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

#[cfg(unix)]
pub(super) fn sync_dir(path: &Path) -> std::io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

#[cfg(not(unix))]
pub(super) fn sync_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

pub(super) async fn fc_api(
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

pub(super) async fn fc_api_with_limits(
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_firecracker_with_timeout_handles_success_and_early_exit() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let ok_sock = dir.path().join("ok.sock");
        let ok_script = dir.path().join("mock-fc-ok.sh");
        std::fs::write(&ok_script, "#!/bin/sh\ntouch \"$2\"\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&ok_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut child =
            spawn_firecracker_with_timeout(&ok_script, &ok_sock, Duration::from_secs(2))
                .await
                .unwrap();
        assert!(ok_sock.exists());
        let _ = child.kill().await;
        let _ = child.wait().await;

        let fail_sock = dir.path().join("fail.sock");
        let fail_script = dir.path().join("mock-fc-exit7.sh");
        std::fs::write(&fail_script, "#!/bin/sh\nexit 7\n").unwrap();
        std::fs::set_permissions(&fail_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let err = spawn_firecracker_with_timeout(&fail_script, &fail_sock, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("7"),
            "expected exit 7 error, got {err}"
        );
    }

    #[test]
    fn sync_file_and_sync_dir_handle_valid_and_missing_paths() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("file.bin");
        std::fs::write(&f, b"data").unwrap();
        assert_eq!(sync_file(&f).ok(), Some(()));
        assert_eq!(sync_dir(dir.path()).ok(), Some(()));

        let missing = dir.path().join("missing");
        assert_eq!(
            sync_file(&missing).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        #[cfg(unix)]
        assert_eq!(
            sync_dir(&missing).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fc_api_with_limits_handles_missing_invalid_cl_eof_and_error_status() {
        let dir = tempfile::tempdir().unwrap();

        let missing_err = fc_api_with_limits(
            &dir.path().join("missing.sock"),
            "GET",
            "/vm",
            None,
            Duration::from_secs(1),
            1024,
        )
        .await
        .unwrap_err();
        assert!(
            missing_err.to_string().contains("connect"),
            "got {missing_err}"
        );

        let bad_cl_sock = dir.path().join("bad_cl.sock");
        let l1 = UnixListener::bind(&bad_cl_sock).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l1.accept().await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n")
                    .await;
            }
        });
        let bad_cl_err = fc_api_with_limits(
            &bad_cl_sock,
            "GET",
            "/vm",
            None,
            Duration::from_secs(1),
            1024,
        )
        .await
        .unwrap_err();
        assert!(
            bad_cl_err.to_string().contains("invalid Content-Length"),
            "got {bad_cl_err}"
        );

        let eof_sock = dir.path().join("eof.sock");
        let l2 = UnixListener::bind(&eof_sock).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l2.accept().await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}").await;
                let _ = s.shutdown().await;
            }
        });
        let resp = fc_api_with_limits(
            &eof_sock,
            "PUT",
            "/actions",
            Some(serde_json::json!({ "action_type": "FlushMetrics" })),
            Duration::from_secs(1),
            1024,
        )
        .await
        .unwrap();
        assert!(resp.contains("{\"ok\":true}"), "got {resp}");

        let err_sock = dir.path().join("err500.sock");
        let l3 = UnixListener::bind(&err_sock).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l3.accept().await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nfail",
                    )
                    .await;
            }
        });
        let status_err =
            fc_api_with_limits(&err_sock, "GET", "/vm", None, Duration::from_secs(1), 1024)
                .await
                .unwrap_err();
        assert!(status_err.to_string().contains("500"), "got {status_err}");
    }
}
