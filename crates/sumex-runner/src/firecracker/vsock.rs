// SPDX-License-Identifier: Apache-2.0

use crate::RunnerError;
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

pub(super) const MAX_VSOCK_OUTPUT_BYTES: usize = 33_554_432;
pub(super) const MAX_HANDSHAKE_BANNER_BYTES: usize = 256;
pub(super) fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[derive(Debug, Default)]
pub(super) struct MarkerScanState {
    pub(super) scan_offset: usize,
    pub(super) newline_scan_from: Option<usize>,
}

impl MarkerScanState {
    pub(super) fn advance_and_check(&mut self, buf: &[u8], marker: &[u8]) -> bool {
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

pub(super) async fn read_vsock_handshake_banner(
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

pub(super) async fn vsock_exec(
    vsock_path: &Path,
    port: u32,
    script: &str,
    end_marker: &str,
    timeout: Duration,
) -> Result<String, RunnerError> {
    let bytes = vsock_exec_bytes(vsock_path, port, script, end_marker.as_bytes(), timeout).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(super) async fn vsock_exec_bytes(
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

pub(super) async fn vsock_exec_bytes_for_step(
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
        partial_output: String::new(),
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
                    writer.flush().await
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
                        let _ = writer.shutdown().await;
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
