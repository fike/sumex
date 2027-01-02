// SPDX-License-Identifier: Apache-2.0

use super::env::{build_step_env, build_trusted_runner_env};
use super::sandbox::{KernelIsolationReport, KernelSandboxConfig, PreparedStepSandbox};
use super::services::{StepServicesGuard, parse_allowed_branch_hook_origins};
use super::{
    MAX_STEP_OUTPUT_BYTES, MAX_TIMEOUT_PARTIAL_OUTPUT_BYTES, RunnerError, StepExecutionOutput,
    format_partial_timeout_output,
};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sumex_core::StepSpec;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

#[cfg(unix)]
pub(super) const TIMEOUT_TERM_GRACE: Duration = Duration::from_millis(500);

#[cfg(unix)]
pub(super) fn signal_process_group_with(pgid: u32, mut send_sigkill: impl FnMut(i32)) {
    if let Ok(pid) = i32::try_from(pgid)
        && pid > 1
    {
        send_sigkill(-pid);
    }
}

#[cfg(unix)]
pub(super) fn send_sigterm_process_group(pgid: u32) {
    signal_process_group_with(pgid, |target| {
        // SAFETY: `signal_process_group_with` guarantees `target <= -2`, so `libc::kill`
        // never targets PID 0 (own process group) or -1 (all user processes).
        unsafe {
            let _ = libc::kill(target as libc::pid_t, libc::SIGTERM);
        }
    });
}

#[cfg(unix)]
pub(super) fn kill_process_group(pgid: u32) {
    signal_process_group_with(pgid, |target| {
        // SAFETY: `signal_process_group_with` guarantees `target <= -2`, so `libc::kill`
        // never targets PID 0 (own process group) or -1 (all user processes).
        unsafe {
            let _ = libc::kill(target as libc::pid_t, libc::SIGKILL);
        }
    });
}

/// Force-kills a step process group along with any nested-PGID descendants discovered via `/proc`.
#[cfg(unix)]
pub(super) fn kill_process_tree(root_pgid: u32) {
    let initial = crate::fs_cleanup::snapshot_descendant_targets(root_pgid, root_pgid);
    kill_process_group(root_pgid);
    crate::fs_cleanup::signal_descendant_targets(&initial, libc::SIGKILL);
    let follow_up = crate::fs_cleanup::snapshot_descendant_targets(root_pgid, root_pgid);
    if !follow_up.pgids.is_empty() || !follow_up.pids.is_empty() {
        kill_process_group(root_pgid);
        crate::fs_cleanup::signal_descendant_targets(&follow_up, libc::SIGKILL);
    }
}

#[cfg(unix)]
pub(super) struct ProcessGroupGuard {
    pub(super) pgid: Option<u32>,
}

#[cfg(unix)]
impl ProcessGroupGuard {
    pub(super) fn new(pgid: Option<u32>) -> Self {
        Self { pgid }
    }

    pub(super) fn kill_now(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            kill_process_tree(pgid);
        }
    }

    pub(super) fn disarm(&mut self) {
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
const WAITID_UNREAPED_OPTIONS: libc::c_int = libc::WEXITED + libc::WNOHANG + libc::WNOWAIT;

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitidErrAction {
    Retry,
    Unsupported,
    Fatal,
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn classify_waitid_error(err: &std::io::Error) -> WaitidErrAction {
    if err.kind() == std::io::ErrorKind::Interrupted {
        WaitidErrAction::Retry
    } else if matches!(err.raw_os_error(), Some(libc::ENOSYS) | Some(libc::EINVAL)) {
        WaitidErrAction::Unsupported
    } else {
        WaitidErrAction::Fatal
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
pub(super) fn poll_child_unreaped(pid: u32) -> std::io::Result<Option<bool>> {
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
                WAITID_UNREAPED_OPTIONS,
            )
        };
        if rc == 0 {
            return Ok((siginfo.si_signo != 0).then_some(true));
        }
        let err = std::io::Error::last_os_error();
        match classify_waitid_error(&err) {
            WaitidErrAction::Retry => continue,
            WaitidErrAction::Unsupported => return Ok(Some(false)),
            WaitidErrAction::Fatal => return Err(err),
        }
    }
}

#[cfg(unix)]
pub(super) async fn wait_child_unreaped(
    pid: u32,
    sigchld: &mut tokio::signal::unix::Signal,
) -> std::io::Result<bool> {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    {
        loop {
            if let Some(done) = poll_child_unreaped(pid)? {
                return Ok(done);
            }
            if sigchld.recv().await.is_none() {
                return Ok(false);
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = (pid, sigchld);
        Ok(false)
    }
}

#[cfg(unix)]
async fn terminate_timed_out_child(
    child: &mut tokio::process::Child,
    pg_guard: &mut ProcessGroupGuard,
    sigchld: &mut tokio::signal::unix::Signal,
    grace: Duration,
) -> Vec<String> {
    let Some(root_pid) = child.id() else {
        pg_guard.disarm();
        return Vec::new();
    };
    let active_processes =
        crate::fs_cleanup::snapshot_active_process_diagnostics(root_pid, root_pid, 8);
    let mut targets = crate::fs_cleanup::snapshot_descendant_targets(root_pid, root_pid);
    if !grace.is_zero() {
        send_sigterm_process_group(root_pid);
        // Keep `root_pid` unreaped (`wait_child_unreaped` uses `WNOWAIT`) so PGID recycling
        // cannot happen before `pg_guard.kill_now()` finishes signalling the tree.
        let _ = tokio::time::timeout(grace, wait_child_unreaped(root_pid, sigchld)).await;
    }
    let extra = crate::fs_cleanup::snapshot_descendant_targets(root_pid, root_pid);
    crate::fs_cleanup::merge_descendant_targets(&mut targets, extra);
    pg_guard.kill_now();
    crate::fs_cleanup::signal_descendant_targets(&targets, libc::SIGKILL);
    let _ = child.kill().await;
    let _ = child.wait().await;
    crate::fs_cleanup::signal_descendant_targets(&targets, libc::SIGKILL);
    active_processes
}

#[cfg(unix)]
pub(super) async fn wait_child_and_cleanup_pg<F, Fut>(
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

fn utf8_safe_prefix_len(buf: &[u8], max_len: usize) -> usize {
    (0..=max_len)
        .rev()
        .find(|&i| buf.get(i).is_none_or(|b| (b & 0b1100_0000) != 0b1000_0000))
        .unwrap_or(0)
}

fn utf8_safe_suffix_start(buf: &[u8], max_keep: usize) -> usize {
    let min_start = buf.len().saturating_sub(max_keep);
    (min_start..=buf.len())
        .find(|&i| buf.get(i).is_none_or(|b| (b & 0b1100_0000) != 0b1000_0000))
        .unwrap_or(buf.len())
}

pub(super) fn truncate_buf_to_limit(buf: &mut Vec<u8>, max_bytes: usize) {
    let marker = format!("\n... [sumex: output truncated at {max_bytes} bytes]\n");
    let marker_bytes = marker.as_bytes();
    if max_bytes >= marker_bytes.len() {
        let keep = utf8_safe_prefix_len(buf, max_bytes - marker_bytes.len());
        buf.truncate(keep);
        buf.extend_from_slice(marker_bytes);
    } else {
        buf.truncate(max_bytes);
    }
}

struct PipeCaptureState {
    bytes: Vec<u8>,
    truncated: bool,
    max_bytes: usize,
}

pub(super) struct CapturedPipeReader {
    handle: tokio::task::JoinHandle<()>,
    state: Arc<std::sync::Mutex<PipeCaptureState>>,
}

impl CapturedPipeReader {
    fn take_bytes_from_state(state: &Arc<std::sync::Mutex<PipeCaptureState>>) -> Vec<u8> {
        let (mut out, truncated, max_bytes) = {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            (
                std::mem::take(&mut guard.bytes),
                guard.truncated,
                guard.max_bytes,
            )
        };
        if truncated {
            truncate_buf_to_limit(&mut out, max_bytes);
        }
        out
    }

    #[cfg(test)]
    pub(super) fn from_handle_for_test(handle: tokio::task::JoinHandle<()>) -> Self {
        Self {
            handle,
            state: Arc::new(std::sync::Mutex::new(PipeCaptureState {
                bytes: Vec::new(),
                truncated: false,
                max_bytes: MAX_STEP_OUTPUT_BYTES,
            })),
        }
    }
}

pub(super) fn spawn_pipe_reader<R>(pipe: Option<R>) -> Option<CapturedPipeReader>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    spawn_pipe_reader_with_limit(pipe, MAX_STEP_OUTPUT_BYTES)
}

pub(super) fn spawn_pipe_reader_with_limit<R>(
    pipe: Option<R>,
    max_bytes: usize,
) -> Option<CapturedPipeReader>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    pipe.map(|mut reader| {
        let state = Arc::new(std::sync::Mutex::new(PipeCaptureState {
            bytes: Vec::new(),
            truncated: false,
            max_bytes,
        }));
        let state_for_task = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            let mut chunk = [0u8; 8192];
            loop {
                match reader.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut guard = state_for_task.lock().unwrap_or_else(|e| e.into_inner());
                        let avail = guard.max_bytes.saturating_sub(guard.bytes.len());
                        let take = avail.min(n);
                        guard
                            .bytes
                            .extend_from_slice(chunk.get(..take).unwrap_or_default());
                        if take < n {
                            guard.truncated = true;
                        }
                    }
                }
            }
        });
        CapturedPipeReader { handle, state }
    })
}

pub(super) async fn drain_output_task(task: Option<CapturedPipeReader>) -> Vec<u8> {
    drain_output_task_with_timeout(task, Duration::from_secs(2)).await
}

pub(super) async fn drain_output_task_with_timeout(
    task: Option<CapturedPipeReader>,
    timeout: Duration,
) -> Vec<u8> {
    let Some(CapturedPipeReader { mut handle, state }) = task else {
        return Vec::new();
    };
    match tokio::time::timeout(timeout, &mut handle).await {
        Ok(Ok(())) | Ok(Err(_)) => CapturedPipeReader::take_bytes_from_state(&state),
        Err(_) => {
            handle.abort();
            let _ = handle.await;
            CapturedPipeReader::take_bytes_from_state(&state)
        }
    }
}

pub(super) fn append_capped_output(
    acc: &mut Vec<u8>,
    chunk: &[u8],
    truncated: &mut bool,
    max_bytes: usize,
) {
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

/// Appends a diagnostic note even when `acc` has already hit `max_bytes`, replacing the tail
/// on a UTF-8 boundary so cgroup OOM diagnostics are never silently dropped.
pub(super) fn append_diagnostic_note_forcing_tail(
    acc: &mut Vec<u8>,
    truncated: &mut bool,
    note: &[u8],
    max_bytes: usize,
) {
    if note.is_empty() || max_bytes == 0 {
        return;
    }
    if acc.len().saturating_add(note.len()) <= max_bytes {
        acc.extend_from_slice(note);
        return;
    }
    if note.len() >= max_bytes {
        let start = utf8_safe_suffix_start(note, max_bytes);
        let tail = note.get(start..).unwrap_or_default().to_vec();
        *acc = tail;
        *truncated = true;
        return;
    }
    let keep = utf8_safe_prefix_len(acc, max_bytes - note.len());
    acc.truncate(keep);
    acc.extend_from_slice(note);
    *truncated = true;
}

pub(super) fn append_cgroup_oom_note_with_limit(
    stderr_acc: &mut Vec<u8>,
    stderr_truncated: &mut bool,
    exit_code: i32,
    stats: Option<&super::sandbox::cgroups::CgroupV2Stats>,
    resources: &sumex_core::ResourceLimits,
    max_bytes: usize,
) {
    if exit_code == 0 {
        return;
    }
    if let Some(note) = stats.and_then(|s| {
        super::sandbox::cgroups::format_cgroup_oom_note(s, resources.vcpus, resources.memory_mb)
    }) {
        append_diagnostic_note_forcing_tail(
            stderr_acc,
            stderr_truncated,
            note.as_bytes(),
            max_bytes,
        );
    }
}

pub(super) fn append_cgroup_oom_note_if_needed(
    stderr_acc: &mut Vec<u8>,
    stderr_truncated: &mut bool,
    exit_code: i32,
    stats: Option<&super::sandbox::cgroups::CgroupV2Stats>,
    resources: &sumex_core::ResourceLimits,
) {
    append_cgroup_oom_note_with_limit(
        stderr_acc,
        stderr_truncated,
        exit_code,
        stats,
        resources,
        MAX_STEP_OUTPUT_BYTES,
    );
}

pub(super) fn attach_cgroup_note_to_timeout_output(
    partial_output: &mut String,
    note: &str,
    max_bytes: usize,
) {
    const TRUNC_PREFIX: &str = "... (truncated) ...\n";
    let trimmed = note.trim();
    if trimmed.is_empty() || max_bytes == 0 {
        return;
    }
    if partial_output.trim().is_empty() {
        let start = utf8_safe_suffix_start(trimmed.as_bytes(), max_bytes);
        *partial_output = trimmed.get(start..).unwrap_or("").to_string();
        return;
    }
    if partial_output
        .len()
        .saturating_add(1)
        .saturating_add(trimmed.len())
        <= max_bytes
    {
        partial_output.push('\n');
        partial_output.push_str(trimmed);
        return;
    }
    if trimmed.len() >= max_bytes {
        let start = utf8_safe_suffix_start(trimmed.as_bytes(), max_bytes);
        *partial_output = trimmed.get(start..).unwrap_or("").to_string();
        return;
    }
    let body_budget = max_bytes - trimmed.len() - 1;
    let body = if body_budget > TRUNC_PREFIX.len() {
        let keep = body_budget - TRUNC_PREFIX.len();
        let start = utf8_safe_suffix_start(partial_output.as_bytes(), keep);
        format!(
            "{TRUNC_PREFIX}{}",
            partial_output.get(start..).unwrap_or("")
        )
    } else {
        let start = utf8_safe_suffix_start(partial_output.as_bytes(), body_budget);
        partial_output.get(start..).unwrap_or("").to_string()
    };
    *partial_output = if body.is_empty() {
        trimmed.to_string()
    } else {
        format!("{body}\n{trimmed}")
    };
}

pub(super) const ETXTBSY_MAX_SPAWN_ATTEMPTS: usize = 8;

pub async fn retry_spawn_on_etxtbsy<T, F>(mut spawn_fn: F) -> std::io::Result<T>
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

pub(super) struct AbortOnDropHandle(pub(super) Option<CapturedPipeReader>);

impl AbortOnDropHandle {
    fn take(&mut self) -> Option<CapturedPipeReader> {
        self.0.take()
    }
}

impl Drop for AbortOnDropHandle {
    fn drop(&mut self) {
        if let Some(reader) = self.0.take() {
            reader.handle.abort();
        }
    }
}

pub(super) struct SingleCommandRequest<'a> {
    workdir: &'a Path,
    step_id: &'a str,
    argv: &'a [String],
    step_env: &'a BTreeMap<String, String>,
    sandbox: &'a Arc<PreparedStepSandbox>,
    timeout: Duration,
}

pub(super) enum SingleCommandOutcome {
    Completed {
        code: i32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    TimedOut {
        partial_stdout: Vec<u8>,
        partial_stderr: Vec<u8>,
        active_processes: Vec<String>,
    },
}

pub(super) async fn run_single_command_with_timeout(
    req: SingleCommandRequest<'_>,
    #[cfg(unix)] sigchld: &mut tokio::signal::unix::Signal,
) -> Result<SingleCommandOutcome, RunnerError> {
    let SingleCommandRequest {
        workdir,
        step_id,
        argv,
        step_env,
        sandbox,
        timeout,
    } = req;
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
    #[cfg(target_os = "linux")]
    if sandbox.has_pre_exec_hooks() {
        let sandbox_for_child = Arc::clone(sandbox);
        // SAFETY: `PreparedStepSandbox::apply_in_pre_exec` performs only async-signal-safe
        // syscalls on pre-opened fds and pre-formatted buffers owned by `sandbox_for_child`.
        unsafe {
            cmd.pre_exec(move || sandbox_for_child.apply_in_pre_exec());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = sandbox;

    let mut child = spawn_command_retrying_etxtbsy(&mut cmd).await?;
    // Register the tracking marker BEFORE `ProcessGroupGuard` so reverse Drop order
    // kills `-pgid` first and removes the `.pid` marker second.
    #[cfg(unix)]
    let mut tracked_child = child
        .id()
        .and_then(|pid| crate::fs_cleanup::TrackedChildGuard::register("step", pid, true));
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
            Ok(wait_res) => {
                let status = wait_res?;
                if let Some(tc) = tracked_child.take() {
                    tc.clear();
                }
                status
            }
            Err(_) => {
                let active_processes = terminate_timed_out_child(
                    &mut child,
                    &mut pg_guard,
                    sigchld,
                    TIMEOUT_TERM_GRACE,
                )
                .await;
                if let Some(tc) = tracked_child.take() {
                    tc.clear();
                }
                let partial_stdout =
                    drain_output_task_with_timeout(stdout_task.take(), Duration::from_millis(500))
                        .await;
                let partial_stderr =
                    drain_output_task_with_timeout(stderr_task.take(), Duration::from_millis(500))
                        .await;
                return Ok(SingleCommandOutcome::TimedOut {
                    partial_stdout,
                    partial_stderr,
                    active_processes,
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
            let partial_stdout =
                drain_output_task_with_timeout(stdout_task.take(), Duration::from_millis(500))
                    .await;
            let partial_stderr =
                drain_output_task_with_timeout(stderr_task.take(), Duration::from_millis(500))
                    .await;
            return Ok(SingleCommandOutcome::TimedOut {
                partial_stdout,
                partial_stderr,
                active_processes: Vec::new(),
            });
        }
    };

    let stdout = drain_output_task(stdout_task.take()).await;
    let stderr = drain_output_task(stderr_task.take()).await;
    Ok(SingleCommandOutcome::Completed {
        code: status.code().unwrap_or(-1),
        stdout,
        stderr,
    })
}

pub(super) fn should_create_private_tmpdir(
    sandbox_config: &KernelSandboxConfig,
    extra_env: &BTreeMap<String, String>,
) -> bool {
    sandbox_config.is_enabled()
        && sandbox_config.enable_landlock
        && !extra_env.contains_key("TMPDIR")
}

pub(super) fn resolve_effective_sandbox_config<'a>(
    step: &StepSpec,
    sandbox_config: &'a KernelSandboxConfig,
) -> Result<Cow<'a, KernelSandboxConfig>, RunnerError> {
    if !step.services.is_empty() && sandbox_config.is_enabled() && sandbox_config.isolate_network {
        return Err(RunnerError::ServiceFailed(format!(
            "step '{}' cannot combine declarative services with isolate_network (mode={:?})",
            step.id, sandbox_config.mode
        )));
    }
    Ok(Cow::Borrowed(sandbox_config))
}

fn scrub_sensitive_bytes(buf: &[u8], secrets: &[String]) -> Vec<u8> {
    if secrets.is_empty() {
        return buf.to_vec();
    }
    let text = String::from_utf8_lossy(buf);
    let mut scrubbed: Option<String> = None;
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        let current = scrubbed.as_deref().unwrap_or(text.as_ref());
        if current.contains(secret.as_str()) {
            scrubbed = Some(current.replace(secret.as_str(), "[REDACTED_BY_SUMEX]"));
        }
    }
    scrubbed.map_or_else(|| buf.to_vec(), String::into_bytes)
}

fn resolve_orig_cargo_home(
    extra_env: &BTreeMap<String, String>,
    lookup: impl Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    extra_env
        .get("CARGO_HOME")
        .filter(|v| !v.trim().is_empty())
        .cloned()
        .or_else(|| lookup("CARGO_HOME").filter(|v| !v.trim().is_empty()))
        .or_else(|| {
            extra_env
                .get("HOME")
                .filter(|v| !v.trim().is_empty())
                .cloned()
                .or_else(|| lookup("HOME").filter(|v| !v.trim().is_empty()))
                .map(|h| {
                    PathBuf::from(h)
                        .join(".cargo")
                        .to_string_lossy()
                        .into_owned()
                })
        })
        .map(PathBuf::from)
}

fn maybe_stage_ephemeral_cargo_home(
    effective_sandbox: &mut Cow<'_, KernelSandboxConfig>,
    effective_extra_env: &mut Cow<'_, BTreeMap<String, String>>,
    lookup: impl Fn(&str) -> Option<String>,
) -> Option<super::cache_layout::EphemeralCargoHome> {
    if !effective_sandbox.is_enabled() || !effective_sandbox.enable_landlock {
        return None;
    }
    let orig = resolve_orig_cargo_home(effective_extra_env.as_ref(), lookup)?;
    let eph = super::cache_layout::stage_ephemeral_cargo_home_with_advisory_dbs(&orig)?;
    let sb = effective_sandbox.to_mut();
    sb.extra_ro_paths
        .extend(eph.orig_cargo_home_ro_paths.iter().cloned());
    sb.extra_rw_paths.push(eph.advisory_dbs_rw.clone());
    effective_extra_env.to_mut().insert(
        "CARGO_HOME".to_string(),
        eph.cargo_home.to_string_lossy().into_owned(),
    );
    Some(eph)
}

pub(super) struct StepExecRuntime<'a> {
    pub(super) sandbox_config: &'a KernelSandboxConfig,
    pub(super) allowed_branch_hook_origins: &'a [String],
    pub(super) sccache_session: Option<super::sccache::PreparedSccacheSession>,
    pub(super) extra_redaction_secrets: &'a [String],
}

pub(super) async fn execute_in_dir_with_env_and_sandbox(
    backend_name: &'static str,
    workspace_root: &Path,
    workdir: &Path,
    step: &StepSpec,
    extra_env: &BTreeMap<String, String>,
    runtime: StepExecRuntime<'_>,
) -> Result<(StepExecutionOutput, KernelIsolationReport), RunnerError> {
    let StepExecRuntime {
        sandbox_config,
        allowed_branch_hook_origins,
        sccache_session,
        extra_redaction_secrets,
    } = runtime;
    let commands = step.effective_commands();
    if commands.is_empty()
        || commands
            .iter()
            .any(|argv| argv.first().is_none_or(|p| p.trim().is_empty()))
    {
        return Err(RunnerError::EmptyCommand(step.id.clone()));
    }

    let mut effective_sandbox = resolve_effective_sandbox_config(step, sandbox_config)?;
    let env_origins;
    let resolved_allowed_origins: &[String] = if allowed_branch_hook_origins.is_empty() {
        env_origins = parse_allowed_branch_hook_origins(
            &std::env::var("SUMEX_NEON_ALLOWED_API_ORIGINS").unwrap_or_default(),
        );
        &env_origins
    } else {
        allowed_branch_hook_origins
    };
    let step_tmp = if should_create_private_tmpdir(effective_sandbox.as_ref(), extra_env) {
        let td = tempfile::Builder::new()
            .prefix("sumex-sandbox-tmp-")
            .tempdir()?;
        crate::fs_cleanup::write_owner_pid_marker(td.path());
        Some(crate::WritableTempDir::new(td))
    } else {
        None
    };
    let _step_tmp_guard = step_tmp;
    let step_tmp_path = _step_tmp_guard.as_ref().map(crate::WritableTempDir::path);
    let services_guard = StepServicesGuard::start_all_with_options(
        workspace_root,
        step,
        effective_sandbox.as_ref(),
        step_tmp_path,
        resolved_allowed_origins,
    )
    .await?;

    let mut effective_extra_env: Cow<'_, BTreeMap<String, String>> =
        if _step_tmp_guard.is_some() || !services_guard.env().is_empty() {
            let mut cloned = extra_env.clone();
            if let Some(t) = step_tmp_path {
                cloned.insert("TMPDIR".to_string(), t.to_string_lossy().into_owned());
            }
            for (k, v) in services_guard.env() {
                cloned.insert(k.clone(), v.clone());
            }
            Cow::Owned(cloned)
        } else {
            Cow::Borrowed(extra_env)
        };

    let _ephemeral_cargo_home =
        maybe_stage_ephemeral_cargo_home(&mut effective_sandbox, &mut effective_extra_env, |k| {
            std::env::var(k).ok()
        });

    let mut trusted_env =
        build_trusted_runner_env(effective_extra_env.as_ref(), |k| std::env::var(k).ok());
    let mut step_env = build_step_env(step, effective_extra_env.as_ref(), |k| {
        std::env::var(k).ok()
    });
    let mut redaction_secrets = services_guard.redaction_values().to_vec();
    redaction_secrets.extend(extra_redaction_secrets.iter().cloned());
    let (sccache_guard, sccache_persistent) = match sccache_session {
        Some(session) => {
            redaction_secrets.extend(session.redaction_secrets);
            match session.mode {
                super::sccache::SccacheRuntimeMode::PerStep {
                    mut daemon_env,
                    apply_step_sandbox,
                    _sock_dir,
                    proxy,
                } => {
                    if let Some(tmp) = step_tmp_path {
                        daemon_env.insert("TMPDIR".to_string(), tmp.to_string_lossy().into_owned());
                    }
                    // Prepare the daemon sandbox BEFORE `s.sock` exists so the daemon receives RW
                    // on `sock_dir` to bind `s.sock`, and start `sccache` inside that sandbox.
                    // The step sandbox is built right afterward, once `s.sock` exists, so Landlock
                    // grants the untrusted step file-only RW on `s.sock` rather than `sock_dir`.
                    let daemon_sandbox = if apply_step_sandbox {
                        match PreparedStepSandbox::prepare_with_tmp_path(
                            effective_sandbox.as_ref(),
                            workspace_root,
                            step_tmp_path,
                            &trusted_env,
                            &step.resources,
                            &format!("{}:sccache", step.id),
                        ) {
                            Ok(s) => Some(Arc::new(s)),
                            Err(err) => {
                                services_guard.shutdown().await;
                                return Err(err);
                            }
                        }
                    } else {
                        None
                    };
                    let guard = super::sccache::SccacheServerGuard::maybe_start_with_env(
                        &daemon_env,
                        daemon_sandbox.as_ref(),
                        proxy,
                    )
                    .await;
                    if guard.is_none() {
                        super::sccache::strip_sccache_env(&mut step_env);
                        trusted_env.remove("SCCACHE_SERVER_UDS");
                        if let Some(dsb) = daemon_sandbox {
                            let _ = dsb.cleanup().await;
                        }
                    }
                    (guard.map(|g| (g, _sock_dir)), None)
                }
                super::sccache::SccacheRuntimeMode::Persistent { pool, read_only } => {
                    (None, Some((pool, read_only)))
                }
            }
        }
        None => (None, None),
    };
    let sandbox = match PreparedStepSandbox::prepare_with_tmp_path(
        effective_sandbox.as_ref(),
        workspace_root,
        step_tmp_path,
        &trusted_env,
        &step.resources,
        &step.id,
    ) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            if let Some((guard, _sock_dir)) = sccache_guard {
                let _ = guard.collect_stats_and_stop(false).await;
            }
            services_guard.shutdown().await;
            return Err(err);
        }
    };
    let report = sandbox.report.clone();

    let clamped_timeout_ms = step.resources.timeout_ms.clamp(
        sumex_core::dag::MIN_TIMEOUT_MS,
        sumex_core::dag::MAX_TIMEOUT_MS,
    );
    let total_timeout = Duration::from_millis(clamped_timeout_ms);
    let t0 = Instant::now();
    let deadline = t0 + total_timeout;

    #[cfg(unix)]
    let mut sigchld = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()) {
        Ok(s) => s,
        Err(err) => {
            services_guard.shutdown().await;
            let _ = sandbox.cleanup().await;
            return Err(err.into());
        }
    };

    let mut stdout_acc = Vec::new();
    let mut stderr_acc = Vec::new();
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;

    let mut exec_res: Result<i32, RunnerError> = async {
        let mut last_exit_code = 0;
        let redactions = redaction_secrets.as_slice();
        for argv in commands {
            let Some(remaining) = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            else {
                let s_out = scrub_sensitive_bytes(&stdout_acc, redactions);
                let s_err = scrub_sensitive_bytes(&stderr_acc, redactions);
                return Err(RunnerError::TimedOut {
                    step: step.id.clone(),
                    timeout_ms: clamped_timeout_ms,
                    partial_output: format_partial_timeout_output(
                        &s_out,
                        &s_err,
                        MAX_TIMEOUT_PARTIAL_OUTPUT_BYTES,
                    ),
                });
            };

            let (code, cmd_stdout, cmd_stderr) = match run_single_command_with_timeout(
                SingleCommandRequest {
                    workdir,
                    step_id: &step.id,
                    argv,
                    step_env: &step_env,
                    sandbox: &sandbox,
                    timeout: remaining,
                },
                #[cfg(unix)]
                &mut sigchld,
            )
            .await?
            {
                SingleCommandOutcome::Completed {
                    code,
                    stdout,
                    stderr,
                } => (code, stdout, stderr),
                SingleCommandOutcome::TimedOut {
                    partial_stdout,
                    partial_stderr,
                    active_processes,
                } => {
                    append_capped_output(
                        &mut stdout_acc,
                        &partial_stdout,
                        &mut stdout_truncated,
                        MAX_STEP_OUTPUT_BYTES,
                    );
                    append_capped_output(
                        &mut stderr_acc,
                        &partial_stderr,
                        &mut stderr_truncated,
                        MAX_STEP_OUTPUT_BYTES,
                    );
                    let s_out = scrub_sensitive_bytes(&stdout_acc, redactions);
                    let s_err = scrub_sensitive_bytes(&stderr_acc, redactions);
                    let mut partial_output = format_partial_timeout_output(
                        &s_out,
                        &s_err,
                        MAX_TIMEOUT_PARTIAL_OUTPUT_BYTES,
                    );
                    if !active_processes.is_empty() {
                        let raw_note = format!(
                            "[active processes at timeout]\n{}",
                            active_processes.join("\n")
                        );
                        let scrubbed_note = scrub_sensitive_bytes(raw_note.as_bytes(), redactions);
                        let note = String::from_utf8_lossy(&scrubbed_note);
                        attach_cgroup_note_to_timeout_output(
                            &mut partial_output,
                            &note,
                            MAX_TIMEOUT_PARTIAL_OUTPUT_BYTES,
                        );
                    }
                    return Err(RunnerError::TimedOut {
                        step: step.id.clone(),
                        timeout_ms: clamped_timeout_ms,
                        partial_output,
                    });
                }
            };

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
        Ok(last_exit_code)
    }
    .await;

    let collect_sccache_stats = !matches!(exec_res, Err(RunnerError::TimedOut { .. }));
    let sccache_stats = match (sccache_guard, sccache_persistent) {
        (Some((guard, _sock_dir)), _) => guard.collect_stats_and_stop(collect_sccache_stats).await,
        (None, Some((pool, read_only))) => {
            pool.collect_stats_delta(read_only, collect_sccache_stats)
                .await
        }
        (None, None) => super::sccache::SccacheStats::default(),
    };
    let verify_res = match &exec_res {
        Ok(0) => services_guard.verify_all().await,
        _ => Ok(()),
    };
    services_guard.shutdown().await;
    let cgroup_stats = sandbox.read_cgroup_stats();
    if let Some(ref stats) = cgroup_stats {
        if stats.is_heavily_throttled() {
            tracing::warn!(
                step = %step.id,
                vcpus = step.resources.vcpus,
                nr_throttled = stats.nr_throttled,
                throttled_ms = stats.throttled_usec / 1_000,
                memory_peak_bytes = stats.memory_peak_bytes,
                "step hit heavy cgroup v2 CPU quota throttling; consider bounding worker concurrency (e.g. --maxWorkers) to match resources.vcpus"
            );
        }
        match &mut exec_res {
            Ok(code) => {
                append_cgroup_oom_note_if_needed(
                    &mut stderr_acc,
                    &mut stderr_truncated,
                    *code,
                    Some(stats),
                    &step.resources,
                );
            }
            Err(RunnerError::TimedOut { partial_output, .. }) => {
                if let Some(note) = super::sandbox::cgroups::format_cgroup_timeout_note(
                    stats,
                    step.resources.vcpus,
                    step.resources.memory_mb,
                ) {
                    attach_cgroup_note_to_timeout_output(
                        partial_output,
                        &note,
                        MAX_TIMEOUT_PARTIAL_OUTPUT_BYTES,
                    );
                }
            }
            Err(_) => {}
        }
    }
    let _ = sandbox.cleanup().await;

    let last_exit_code = exec_res?;
    verify_res?;

    stdout_acc = scrub_sensitive_bytes(&stdout_acc, &redaction_secrets);
    stderr_acc = scrub_sensitive_bytes(&stderr_acc, &redaction_secrets);

    let duration_ms = t0.elapsed().as_millis() as u64;
    Ok((
        StepExecutionOutput {
            exit_code: last_exit_code,
            stdout: stdout_acc,
            stderr: stderr_acc,
            duration_ms,
            vm_boot_ms: 0,
            runner_backend: backend_name.to_string(),
            worker_id: None,
            l1_cache_hits: 0,
            blobs_fetched: 0,
            compile_cache_seed_outcome: None,
            compile_cache_seed_ms: 0,
            compiler_cache_hits: sccache_stats.hits,
            compiler_cache_misses: sccache_stats.misses,
            seed_hydration_outcome: None,
            seed_hydration_ms: 0,
            mutant_cache_updates: Vec::new(),
        },
        report,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumex_core::{
        AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, IsolationTier,
        ResourceLimits, Stage, StepSpec,
    };

    #[tokio::test]
    async fn issue_273_does_not_strip_rustc_wrapper_without_sccache_server_uds() {
        let ws = tempfile::tempdir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let mut extra = BTreeMap::new();
        extra.insert("RUSTC_WRAPPER".into(), "/nonexistent/custom-wrapper".into());
        let step = StepSpec {
            id: "print-wrapper".into(),
            name: None,
            stage: Stage::PrePr,
            command: vec!["printenv".into(), "RUSTC_WRAPPER".into()],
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
            resources: ResourceLimits {
                timeout_ms: 5_000,
                ..ResourceLimits::default()
            },
            distiller: DistillerKind::Auto,
            isolation: IsolationTier::Auto,
            concurrency_group: None,
            concurrency: None,
            priority: sumex_core::StepPriority::Normal,
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            services: vec![],
            schedule: None,
        };
        let (out, _report) = execute_in_dir_with_env_and_sandbox(
            "test_local",
            tmp.path(),
            ws.path(),
            &step,
            &extra,
            StepExecRuntime {
                sandbox_config: &KernelSandboxConfig::off(),
                allowed_branch_hook_origins: &[],
                sccache_session: None,
                extra_redaction_secrets: &[],
            },
        )
        .await
        .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "/nonexistent/custom-wrapper"
        );
    }

    #[cfg(unix)]
    #[test]
    fn issue_300_maybe_stage_ephemeral_cargo_home_respects_sandbox_and_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let orig = dir.path().join("cargo-orig");
        std::fs::create_dir_all(orig.join("advisory-db")).unwrap();
        let empty = BTreeMap::new();

        // Precedence and whitespace filtering.
        assert_eq!(resolve_orig_cargo_home(&empty, |_| None), None);
        assert_eq!(
            resolve_orig_cargo_home(&empty, |k| { (k == "HOME").then(|| "   ".to_string()) }),
            None
        );
        assert_eq!(
            resolve_orig_cargo_home(&empty, |k| { (k == "HOME").then(|| "/h".to_string()) }),
            Some(PathBuf::from("/h/.cargo"))
        );
        let mut home_ws = BTreeMap::new();
        home_ws.insert("HOME".to_string(), "  ".to_string());
        assert_eq!(
            resolve_orig_cargo_home(&home_ws, |k| {
                (k == "HOME").then(|| "/fallback".to_string())
            }),
            Some(PathBuf::from("/fallback/.cargo"))
        );
        let mut home_env = BTreeMap::new();
        home_env.insert("HOME".to_string(), "/envhome".to_string());
        assert_eq!(
            resolve_orig_cargo_home(&home_env, |k| {
                (k == "CARGO_HOME").then(|| "   ".to_string())
            }),
            Some(PathBuf::from("/envhome/.cargo"))
        );
        assert_eq!(
            resolve_orig_cargo_home(&home_env, |k| match k {
                "CARGO_HOME" => Some("/lookup-cargo".to_string()),
                _ => None,
            }),
            Some(PathBuf::from("/lookup-cargo"))
        );
        let mut cargo_ws = BTreeMap::new();
        cargo_ws.insert("CARGO_HOME".to_string(), "  ".to_string());
        assert_eq!(
            resolve_orig_cargo_home(&cargo_ws, |k| {
                (k == "CARGO_HOME").then(|| "/lookup-cargo".to_string())
            }),
            Some(PathBuf::from("/lookup-cargo"))
        );
        let mut cargo_env = BTreeMap::new();
        cargo_env.insert(
            "CARGO_HOME".to_string(),
            orig.to_string_lossy().into_owned(),
        );
        assert_eq!(
            resolve_orig_cargo_home(&cargo_env, |_| Some("/ignored".to_string())),
            Some(orig.clone())
        );

        // Disabled sandbox or disabled landlock must NOT stage ephemeral CARGO_HOME.
        let off_cfg = KernelSandboxConfig::off();
        let mut sb_off = Cow::Borrowed(&off_cfg);
        let mut env_off = Cow::Owned(cargo_env.clone());
        assert!(maybe_stage_ephemeral_cargo_home(&mut sb_off, &mut env_off, |_| None).is_none());

        let mut off_with_ll = KernelSandboxConfig::off();
        off_with_ll.enable_landlock = true;
        let mut sb_off_ll = Cow::Borrowed(&off_with_ll);
        let mut env_off_ll = Cow::Owned(cargo_env.clone());
        assert!(
            maybe_stage_ephemeral_cargo_home(&mut sb_off_ll, &mut env_off_ll, |_| None).is_none()
        );

        let mut no_ll_cfg = KernelSandboxConfig::best_effort();
        no_ll_cfg.enable_landlock = false;
        let mut sb_no_ll = Cow::Borrowed(&no_ll_cfg);
        let mut env_no_ll = Cow::Owned(cargo_env.clone());
        assert!(
            maybe_stage_ephemeral_cargo_home(&mut sb_no_ll, &mut env_no_ll, |_| None).is_none()
        );

        // Enabled sandbox + landlock stages ephemeral CARGO_HOME and updates ro/rw/env.
        let on_cfg = KernelSandboxConfig::best_effort();
        let mut sb_on = Cow::Borrowed(&on_cfg);
        let mut env_on = Cow::Owned(cargo_env);
        let eph = maybe_stage_ephemeral_cargo_home(&mut sb_on, &mut env_on, |_| None)
            .expect("should stage ephemeral CARGO_HOME");
        assert!(
            eph.orig_cargo_home_ro_paths
                .iter()
                .all(|p| sb_on.extra_ro_paths.contains(p))
        );
        assert!(sb_on.extra_rw_paths.contains(&eph.advisory_dbs_rw));
        assert_eq!(
            env_on.get("CARGO_HOME").map(String::as_str),
            Some(eph.cargo_home.to_string_lossy().as_ref())
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn issue_319_waitid_unreaped_options_and_error_classification() {
        assert_eq!(
            WAITID_UNREAPED_OPTIONS,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT
        );
        assert_eq!(
            classify_waitid_error(&std::io::Error::from(std::io::ErrorKind::Interrupted)),
            WaitidErrAction::Retry
        );
        assert_eq!(
            classify_waitid_error(&std::io::Error::from_raw_os_error(libc::ENOSYS)),
            WaitidErrAction::Unsupported
        );
        assert_eq!(
            classify_waitid_error(&std::io::Error::from_raw_os_error(libc::EINVAL)),
            WaitidErrAction::Unsupported
        );
        assert_eq!(
            classify_waitid_error(&std::io::Error::from_raw_os_error(libc::ECHILD)),
            WaitidErrAction::Fatal
        );
    }

    #[cfg(unix)]
    #[test]
    fn issue_319_process_group_guard_disarm_clears_pgid() {
        let mut guard = ProcessGroupGuard::new(Some(999_999));
        guard.disarm();
        assert!(guard.pgid.is_none());
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[tokio::test]
    async fn issue_319_poll_child_unreaped_reports_running_and_exited() {
        let mut sleeper = Command::new("sleep").arg("0.4").spawn().unwrap();
        let sleeper_pid = sleeper.id().unwrap();
        assert_eq!(poll_child_unreaped(sleeper_pid).unwrap(), None);
        let _ = sleeper.kill().await;
        let _ = sleeper.wait().await;

        let mut quick = Command::new("true").spawn().unwrap();
        let quick_pid = quick.id().unwrap();
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut observed_done = false;
        while Instant::now() < deadline {
            if poll_child_unreaped(quick_pid).unwrap() == Some(true) {
                observed_done = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let _ = quick.wait().await;
        assert!(
            observed_done,
            "poll_child_unreaped must report Some(true) for exited unreaped child within 500ms"
        );
    }

    #[test]
    fn issue_319_truncate_buf_to_limit_respects_utf8_and_exact_boundaries() {
        let max_bytes = 64usize;
        let marker = format!("\n... [sumex: output truncated at {max_bytes} bytes]\n");
        let keep = max_bytes - marker.len();
        assert_eq!(keep, 21);

        // ASCII '@' (0x40 = 0b0100_0000) right at index `keep` must keep full prefix untouched.
        let mut ascii = vec![b'a'; keep];
        ascii.push(b'@');
        ascii.extend_from_slice(b"trailing-bytes");
        truncate_buf_to_limit(&mut ascii, max_bytes);
        let mut expected_ascii = vec![b'a'; keep];
        expected_ascii.extend_from_slice(marker.as_bytes());
        assert_eq!(ascii, expected_ascii);

        // 4-byte UTF-8 crab emoji straddling `keep` (starts at index 19, bytes 19..23).
        let mut utf8 = vec![b'x'; keep - 2];
        utf8.extend_from_slice("🦀".as_bytes());
        utf8.extend_from_slice(b"overflow-tail-bytes");
        truncate_buf_to_limit(&mut utf8, max_bytes);
        let expected_utf8 = format!("{}{marker}", "x".repeat(keep - 2));
        assert_eq!(utf8, expected_utf8.as_bytes());

        // All continuation bytes (0x80) collapse prefix to 0.
        let mut cont = vec![0x80u8; max_bytes + 5];
        truncate_buf_to_limit(&mut cont, max_bytes);
        assert_eq!(cont, marker.as_bytes());
    }

    #[tokio::test]
    async fn issue_319_spawn_pipe_reader_with_limit_handles_chunk_boundaries() {
        use tokio::io::AsyncWriteExt;

        // Exact fit across two chunks must NOT truncate.
        let (mut w_exact, r_exact) = tokio::io::duplex(256);
        let t_exact = spawn_pipe_reader_with_limit(Some(r_exact), 8);
        w_exact.write_all(b"aaaa").await.unwrap();
        w_exact.flush().await.unwrap();
        tokio::task::yield_now().await;
        w_exact.write_all(b"bbbb").await.unwrap();
        drop(w_exact);
        assert_eq!(drain_output_task(t_exact).await, b"aaaabbbb");

        // Overflow on second chunk truncates to <= max_bytes with marker.
        let max_bytes = 64usize;
        let marker = format!("\n... [sumex: output truncated at {max_bytes} bytes]\n");
        let (mut w_ov2, r_ov2) = tokio::io::duplex(256);
        let t_ov2 = spawn_pipe_reader_with_limit(Some(r_ov2), max_bytes);
        w_ov2.write_all(&[b'a'; 10]).await.unwrap();
        w_ov2.flush().await.unwrap();
        tokio::task::yield_now().await;
        w_ov2.write_all(&[b'b'; 60]).await.unwrap();
        drop(w_ov2);
        let out_ov2 = drain_output_task(t_ov2).await;
        assert!(out_ov2.len() <= max_bytes);
        assert!(out_ov2.ends_with(marker.as_bytes()));

        // Overflow on first chunk followed by second chunk stays truncated at <= max_bytes.
        let (mut w_ov1, r_ov1) = tokio::io::duplex(256);
        let t_ov1 = spawn_pipe_reader_with_limit(Some(r_ov1), max_bytes);
        w_ov1.write_all(&[b'c'; 70]).await.unwrap();
        w_ov1.flush().await.unwrap();
        tokio::task::yield_now().await;
        w_ov1.write_all(&[b'd'; 16]).await.unwrap();
        drop(w_ov1);
        let out_ov1 = drain_output_task(t_ov1).await;
        assert!(out_ov1.len() <= max_bytes);
        assert!(out_ov1.ends_with(marker.as_bytes()));
    }

    #[test]
    fn issue_319_append_capped_output_guards_truncated_empty_and_overflow() {
        let mut acc = b"kept".to_vec();
        let mut truncated = true;
        append_capped_output(&mut acc, b"more", &mut truncated, 64);
        assert_eq!(acc, b"kept");
        assert!(truncated);

        let mut acc_empty = b"kept".to_vec();
        let mut truncated_empty = false;
        append_capped_output(&mut acc_empty, b"", &mut truncated_empty, 64);
        assert_eq!(acc_empty, b"kept");
        assert!(!truncated_empty);

        // len=1, chunk=64, max=64 -> 1 + 64 > 64 (unlike 1 * 64 <= 64).
        let max_bytes = 64usize;
        let marker = format!("\n... [sumex: output truncated at {max_bytes} bytes]\n");
        let mut acc_ov = vec![b'a'];
        let mut truncated_ov = false;
        append_capped_output(&mut acc_ov, &[b'b'; 64], &mut truncated_ov, max_bytes);
        assert!(truncated_ov);
        assert!(acc_ov.len() <= max_bytes);
        assert!(acc_ov.ends_with(marker.as_bytes()));
    }

    #[test]
    fn issue_401_append_cgroup_oom_note_respects_exit_code_and_oom_state() {
        let resources = sumex_core::ResourceLimits {
            vcpus: 4,
            memory_mb: 2048,
            timeout_ms: 180_000,
        };
        let oom = crate::sandbox::cgroups::CgroupV2Stats {
            oom_kill: 1,
            ..crate::sandbox::cgroups::CgroupV2Stats::default()
        };
        let no_oom = crate::sandbox::cgroups::CgroupV2Stats::default();

        // Exit code 0 never appends OOM note.
        let mut ok_err = Vec::new();
        let mut ok_trunc = false;
        append_cgroup_oom_note_if_needed(&mut ok_err, &mut ok_trunc, 0, Some(&oom), &resources);
        assert!(ok_err.is_empty());

        // Non-zero without OOM never appends OOM note.
        let mut plain_err = b"boom".to_vec();
        let mut plain_trunc = false;
        append_cgroup_oom_note_if_needed(
            &mut plain_err,
            &mut plain_trunc,
            1,
            Some(&no_oom),
            &resources,
        );
        assert_eq!(plain_err, b"boom");

        // Non-zero with OOM appends actionable diagnostic note.
        let mut oom_err = b"killed".to_vec();
        let mut oom_trunc = false;
        append_cgroup_oom_note_if_needed(&mut oom_err, &mut oom_trunc, -1, Some(&oom), &resources);
        let text = String::from_utf8(oom_err).unwrap();
        assert!(text.starts_with("killed\n[sumex: step killed by cgroup v2 OOM"));
        assert!(text.contains("--maxWorkers=4"));
        assert!(text.contains("memory_mb=2048"));
    }

    #[test]
    fn issue_427_cgroup_oom_note_surfaces_on_truncated_stderr_and_timeout() {
        let resources = sumex_core::ResourceLimits {
            vcpus: 2,
            memory_mb: 1024,
            timeout_ms: 60_000,
        };
        let oom = crate::sandbox::cgroups::CgroupV2Stats {
            oom_kill: 1,
            oom_group_kill: 1,
            nr_throttled: 12,
            throttled_usec: 15_000_000,
            memory_peak_bytes: Some(1024 * 1024 * 1024),
        };
        let expected_note = crate::sandbox::cgroups::format_cgroup_oom_note(&oom, 2, 1024).unwrap();

        // Already-truncated stderr (simulating 16 MiB cap) MUST still surface full OOM note.
        let max_bytes = expected_note.len() + 24;
        let mut truncated_err = format!("{}🦀", "e".repeat(max_bytes)).into_bytes();
        let mut truncated_flag = true;
        append_cgroup_oom_note_with_limit(
            &mut truncated_err,
            &mut truncated_flag,
            137,
            Some(&oom),
            &resources,
            max_bytes,
        );
        assert!(truncated_flag);
        assert!(truncated_err.len() <= max_bytes);
        let text = String::from_utf8(truncated_err).unwrap();
        assert!(text.ends_with(&expected_note), "got: {text:?}");

        // Non-truncated stderr that overflows when adding the note replaces the tail cleanly.
        let mut near_full = vec![b'z'; max_bytes - 4];
        let mut near_trunc = false;
        append_cgroup_oom_note_with_limit(
            &mut near_full,
            &mut near_trunc,
            -1,
            Some(&oom),
            &resources,
            max_bytes,
        );
        assert!(near_trunc);
        assert!(near_full.len() <= max_bytes);
        assert!(
            String::from_utf8(near_full)
                .unwrap()
                .ends_with(&expected_note)
        );

        // TimedOut partial_output keeps full OOM/throttle note within MAX_TIMEOUT_PARTIAL_OUTPUT_BYTES.
        let to_note = crate::sandbox::cgroups::format_cgroup_timeout_note(&oom, 2, 1024).unwrap();
        assert!(to_note.contains("oom_kill=1"));
        assert!(to_note.contains("throttled_ms=15000"));
        assert!(to_note.contains("memory_peak_mb=1024"));

        let mut empty_partial = String::new();
        attach_cgroup_note_to_timeout_output(
            &mut empty_partial,
            &to_note,
            MAX_TIMEOUT_PARTIAL_OUTPUT_BYTES,
        );
        assert_eq!(empty_partial, to_note.trim());

        let mut long_partial = "x".repeat(MAX_TIMEOUT_PARTIAL_OUTPUT_BYTES);
        attach_cgroup_note_to_timeout_output(
            &mut long_partial,
            &to_note,
            MAX_TIMEOUT_PARTIAL_OUTPUT_BYTES,
        );
        assert!(long_partial.len() <= MAX_TIMEOUT_PARTIAL_OUTPUT_BYTES);
        assert!(long_partial.ends_with(to_note.trim()));
        assert!(long_partial.starts_with("... (truncated) ...\n"));

        let throttled_only = crate::sandbox::cgroups::CgroupV2Stats {
            nr_throttled: 5,
            throttled_usec: 12_500_000,
            memory_peak_bytes: Some(512 * 1024 * 1024),
            ..Default::default()
        };
        let throttle_note =
            crate::sandbox::cgroups::format_cgroup_timeout_note(&throttled_only, 2, 1024).unwrap();
        assert!(throttle_note.contains("CPU throttling before timeout"));
        assert!(throttle_note.contains("throttled_ms=12500"));
        assert!(
            crate::sandbox::cgroups::format_cgroup_timeout_note(
                &crate::sandbox::cgroups::CgroupV2Stats::default(),
                2,
                1024
            )
            .is_none()
        );

        // Exact boundary checks killing remaining process.rs diff mutants.
        let mut empty_note_buf = b"keep".to_vec();
        let mut empty_note_trunc = false;
        append_diagnostic_note_forcing_tail(&mut empty_note_buf, &mut empty_note_trunc, b"", 16);
        assert_eq!(empty_note_buf, b"keep");
        assert!(!empty_note_trunc);

        let mut zero_cap_buf = b"keep".to_vec();
        let mut zero_cap_trunc = false;
        append_diagnostic_note_forcing_tail(&mut zero_cap_buf, &mut zero_cap_trunc, b"note", 0);
        assert_eq!(zero_cap_buf, b"keep");
        assert!(!zero_cap_trunc);

        let mut exact_note_buf = b"old".to_vec();
        let mut exact_note_trunc = false;
        append_diagnostic_note_forcing_tail(&mut exact_note_buf, &mut exact_note_trunc, b"1234", 4);
        assert_eq!(exact_note_buf, b"1234");
        assert!(exact_note_trunc);

        let mut utf8_note_buf = b"old".to_vec();
        let mut utf8_note_trunc = false;
        append_diagnostic_note_forcing_tail(
            &mut utf8_note_buf,
            &mut utf8_note_trunc,
            "a🦀bc".as_bytes(),
            4,
        );
        assert_eq!(String::from_utf8(utf8_note_buf).unwrap(), "bc");
        assert!(utf8_note_trunc);

        // Distinguish `max_bytes - note.len()` (4) from `max_bytes / note.len()` (3).
        let mut exact_keep_buf = b"abcdef".to_vec();
        let mut exact_keep_trunc = false;
        append_diagnostic_note_forcing_tail(&mut exact_keep_buf, &mut exact_keep_trunc, b"XY", 6);
        assert_eq!(exact_keep_buf, b"abcdXY");
        assert!(exact_keep_trunc);

        // attach_cgroup_note_to_timeout_output boundary checks.
        let mut ws_note_partial = "keep".to_string();
        attach_cgroup_note_to_timeout_output(&mut ws_note_partial, "   ", 32);
        assert_eq!(ws_note_partial, "keep");

        let mut zero_timeout_partial = "keep".to_string();
        attach_cgroup_note_to_timeout_output(&mut zero_timeout_partial, "note", 0);
        assert_eq!(zero_timeout_partial, "keep");

        // body_budget == TRUNC_PREFIX.len() must NOT emit an empty truncation prefix.
        let short_note = "[oom]";
        let exact_prefix_cap = short_note.len() + 1 + "... (truncated) ...\n".len();
        let mut exact_prefix_partial = "abcdefghijklmnopqrstuvwxyz".to_string();
        attach_cgroup_note_to_timeout_output(
            &mut exact_prefix_partial,
            short_note,
            exact_prefix_cap,
        );
        assert!(!exact_prefix_partial.starts_with("... (truncated) ...\n"));
        assert!(exact_prefix_partial.ends_with("\n[oom]"));
        assert_eq!(exact_prefix_partial.len(), exact_prefix_cap);

        // body_budget == TRUNC_PREFIX.len() + 5 keeps UTF-8-safe tail of partial_output.
        let utf8_partial_cap = exact_prefix_cap + 5;
        let mut utf8_partial = format!("{}🦀yz", "p".repeat(40));
        attach_cgroup_note_to_timeout_output(&mut utf8_partial, short_note, utf8_partial_cap);
        assert_eq!(utf8_partial, "... (truncated) ...\nyz\n[oom]");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn issue_453_step_registers_and_clears_tracked_child_marker_on_exit_and_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let pid_dir = crate::fs_cleanup::default_pid_tracking_dir().unwrap();
        let my_prefix = format!("step-{}-", std::process::id());
        let marker_for_child = |child_pid: u32| -> bool {
            std::fs::read_dir(&pid_dir)
                .into_iter()
                .flatten()
                .flatten()
                .any(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with(&format!("{my_prefix}{child_pid}-"))
                })
        };

        let sandbox = Arc::new(
            PreparedStepSandbox::prepare(
                &KernelSandboxConfig::off(),
                dir.path(),
                None,
                &BTreeMap::new(),
                &sumex_core::ResourceLimits::default(),
                "track-step",
            )
            .unwrap(),
        );
        let mut sigchld =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()).unwrap();

        // 1. Normal exit: marker exists while child runs and is cleared after completion.
        let pid_file = dir.path().join("child.pid");
        let argv_ok = vec![
            "sh".to_string(),
            "-c".to_string(),
            format!("echo $$ > {}; sleep 0.25", pid_file.display()),
        ];
        let empty_env = BTreeMap::new();
        let pid_file_poll = pid_file.clone();
        let saw_marker = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_marker_poll = Arc::clone(&saw_marker);
        let seen_pid = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen_pid_poll = Arc::clone(&seen_pid);
        let (out, ()) = tokio::join!(
            run_single_command_with_timeout(
                SingleCommandRequest {
                    workdir: dir.path(),
                    step_id: "track-ok",
                    argv: &argv_ok,
                    step_env: &empty_env,
                    sandbox: &sandbox,
                    timeout: Duration::from_secs(5),
                },
                &mut sigchld,
            ),
            async move {
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    if let Ok(raw) = std::fs::read_to_string(&pid_file_poll)
                        && let Ok(pid) = raw.trim().parse::<u32>()
                    {
                        seen_pid_poll.store(pid, std::sync::atomic::Ordering::Release);
                        if std::fs::read_dir(crate::fs_cleanup::default_pid_tracking_dir().unwrap())
                            .into_iter()
                            .flatten()
                            .flatten()
                            .any(|e| {
                                e.file_name()
                                    .to_string_lossy()
                                    .starts_with(&format!("step-{}-{pid}-", std::process::id()))
                            })
                        {
                            saw_marker_poll.store(true, std::sync::atomic::Ordering::Release);
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        );
        assert!(matches!(
            out.unwrap(),
            SingleCommandOutcome::Completed { code: 0, .. }
        ));
        let ok_pid = seen_pid.load(std::sync::atomic::Ordering::Acquire);
        assert!(ok_pid > 1);
        assert!(
            saw_marker.load(std::sync::atomic::Ordering::Acquire),
            "expected step TrackedChildGuard marker while child pid {ok_pid} ran"
        );
        assert!(
            !marker_for_child(ok_pid),
            "step TrackedChildGuard marker must be cleared after completion"
        );

        // 2. Timeout: marker exists while child runs and is cleared after timeout kill/wait.
        let pid_file_to = dir.path().join("child_to.pid");
        let argv_to = vec![
            "sh".to_string(),
            "-c".to_string(),
            format!("echo $$ > {}; sleep 10", pid_file_to.display()),
        ];
        let mut sigchld_to =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()).unwrap();
        let to_out = run_single_command_with_timeout(
            SingleCommandRequest {
                workdir: dir.path(),
                step_id: "track-timeout",
                argv: &argv_to,
                step_env: &BTreeMap::new(),
                sandbox: &sandbox,
                timeout: Duration::from_millis(150),
            },
            &mut sigchld_to,
        )
        .await
        .unwrap();
        assert!(matches!(to_out, SingleCommandOutcome::TimedOut { .. }));
        if let Ok(raw) = std::fs::read_to_string(&pid_file_to)
            && let Ok(to_pid) = raw.trim().parse::<u32>()
        {
            assert!(
                !marker_for_child(to_pid),
                "step TrackedChildGuard marker must be cleared after timeout"
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn is_process_alive(pid: u32) -> bool {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        crate::fs_cleanup::parse_proc_stat_state(&stat) != Some('Z')
    }

    #[cfg(target_os = "linux")]
    async fn wait_for_pid_file(path: &Path, timeout: Duration) -> u32 {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(raw) = std::fs::read_to_string(path)
                && let Ok(pid) = raw.trim().parse::<u32>()
                && pid > 1
            {
                return pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for pid file {}", path.display());
    }

    #[cfg(target_os = "linux")]
    async fn wait_until_dead(pid: u32, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if !is_process_alive(pid) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        !is_process_alive(pid)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn issue_481_timeout_kills_nested_pgid_grandchild_without_cgroups() {
        let dir = tempfile::tempdir().unwrap();
        let leader_pid_file = dir.path().join("leader.pid");
        let gc_pid_file = dir.path().join("gc.pid");
        let gc_pgid_file = dir.path().join("gc.pgid");

        let sandbox = Arc::new(
            PreparedStepSandbox::prepare(
                &KernelSandboxConfig::off(),
                dir.path(),
                None,
                &BTreeMap::new(),
                &sumex_core::ResourceLimits::default(),
                "nested-pgid-timeout",
            )
            .unwrap(),
        );
        let mut sigchld =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()).unwrap();

        let py = r#"import os, time
with open("__LEADER__", "w") as f:
    f.write(str(os.getpid()))
p = os.fork()
if p == 0:
    os.setsid()
    with open("__GC_PID__", "w") as f:
        f.write(str(os.getpid()))
    with open("__GC_PGID__", "w") as f:
        f.write(str(os.getpgrp()))
    time.sleep(60)
time.sleep(60)
"#
        .replace("__LEADER__", &leader_pid_file.to_string_lossy())
        .replace("__GC_PID__", &gc_pid_file.to_string_lossy())
        .replace("__GC_PGID__", &gc_pgid_file.to_string_lossy());
        let argv = vec!["/usr/bin/python3".to_string(), "-c".to_string(), py];
        let env = BTreeMap::new();
        let out = run_single_command_with_timeout(
            SingleCommandRequest {
                workdir: dir.path(),
                step_id: "nested-pgid-timeout",
                argv: &argv,
                step_env: &env,
                sandbox: &sandbox,
                timeout: Duration::from_millis(300),
            },
            &mut sigchld,
        )
        .await
        .unwrap();
        assert!(matches!(out, SingleCommandOutcome::TimedOut { .. }));

        let leader_pid = wait_for_pid_file(&leader_pid_file, Duration::from_secs(1)).await;
        let gc_pid = wait_for_pid_file(&gc_pid_file, Duration::from_secs(1)).await;
        let gc_pgid = wait_for_pid_file(&gc_pgid_file, Duration::from_secs(1)).await;
        assert_ne!(
            gc_pgid, leader_pid,
            "grandchild must occupy a separate PGID"
        );
        assert!(
            wait_until_dead(leader_pid, Duration::from_millis(1500)).await,
            "leader pid {leader_pid} must be terminated on timeout"
        );
        assert!(
            wait_until_dead(gc_pid, Duration::from_millis(1500)).await,
            "nested-PGID grandchild pid {gc_pid} must be terminated on timeout"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn issue_481_cancel_drop_kills_nested_pgid_grandchild_without_cgroups() {
        let dir = tempfile::tempdir().unwrap();
        let leader_pid_file = dir.path().join("leader.pid");
        let gc_pid_file = dir.path().join("gc.pid");
        let gc_pgid_file = dir.path().join("gc.pgid");

        let sandbox = Arc::new(
            PreparedStepSandbox::prepare(
                &KernelSandboxConfig::off(),
                dir.path(),
                None,
                &BTreeMap::new(),
                &sumex_core::ResourceLimits::default(),
                "nested-pgid-cancel",
            )
            .unwrap(),
        );
        let py = r#"import os, time
with open("__LEADER__", "w") as f:
    f.write(str(os.getpid()))
p = os.fork()
if p == 0:
    os.setsid()
    with open("__GC_PID__", "w") as f:
        f.write(str(os.getpid()))
    with open("__GC_PGID__", "w") as f:
        f.write(str(os.getpgrp()))
    time.sleep(60)
time.sleep(60)
"#
        .replace("__LEADER__", &leader_pid_file.to_string_lossy())
        .replace("__GC_PID__", &gc_pid_file.to_string_lossy())
        .replace("__GC_PGID__", &gc_pgid_file.to_string_lossy());
        let argv = vec!["/usr/bin/python3".to_string(), "-c".to_string(), py];
        let workdir = dir.path().to_path_buf();
        let handle = tokio::spawn(async move {
            let mut sigchld =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()).unwrap();
            let _ = run_single_command_with_timeout(
                SingleCommandRequest {
                    workdir: &workdir,
                    step_id: "nested-pgid-cancel",
                    argv: &argv,
                    step_env: &BTreeMap::new(),
                    sandbox: &sandbox,
                    timeout: Duration::from_secs(30),
                },
                &mut sigchld,
            )
            .await;
        });

        let leader_pid = wait_for_pid_file(&leader_pid_file, Duration::from_secs(3)).await;
        let gc_pid = wait_for_pid_file(&gc_pid_file, Duration::from_secs(3)).await;
        let gc_pgid = wait_for_pid_file(&gc_pgid_file, Duration::from_secs(3)).await;
        assert_ne!(
            gc_pgid, leader_pid,
            "grandchild must occupy a separate PGID"
        );

        handle.abort();
        let _ = handle.await;

        assert!(
            wait_until_dead(leader_pid, Duration::from_millis(1500)).await,
            "leader pid {leader_pid} must be terminated on cancel/drop"
        );
        assert!(
            wait_until_dead(gc_pid, Duration::from_millis(1500)).await,
            "nested-PGID grandchild pid {gc_pid} must be terminated on cancel/drop"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn issue_481_timeout_graceful_sigterm_allows_cleanup_and_escalates_to_sigkill() {
        let dir = tempfile::tempdir().unwrap();
        let sandbox = Arc::new(
            PreparedStepSandbox::prepare(
                &KernelSandboxConfig::off(),
                dir.path(),
                None,
                &BTreeMap::new(),
                &sumex_core::ResourceLimits::default(),
                "term-grace",
            )
            .unwrap(),
        );

        // Subcase A: Cooperative leader removes its temp dir upon SIGTERM within grace window.
        let cleanup_dir = dir.path().join("coop-tmp");
        std::fs::create_dir_all(&cleanup_dir).unwrap();
        let argv_coop = vec![
            "sh".to_string(),
            "-c".to_string(),
            format!(
                "trap 'rm -rf \"{}\"; exit 0' TERM; while true; do sleep 0.05; done",
                cleanup_dir.display()
            ),
        ];
        let mut sigchld_a =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()).unwrap();
        let out_a = run_single_command_with_timeout(
            SingleCommandRequest {
                workdir: dir.path(),
                step_id: "term-grace-coop",
                argv: &argv_coop,
                step_env: &BTreeMap::new(),
                sandbox: &sandbox,
                timeout: Duration::from_millis(200),
            },
            &mut sigchld_a,
        )
        .await
        .unwrap();
        assert!(matches!(out_a, SingleCommandOutcome::TimedOut { .. }));
        assert!(
            !cleanup_dir.exists(),
            "cooperative leader must get SIGTERM grace window to remove tempdir"
        );

        // Subcase B: Stubborn leader + nested-PGID grandchild ignoring SIGTERM escalate to SIGKILL.
        let leader_pid_file = dir.path().join("stubborn_leader.pid");
        let gc_pid_file = dir.path().join("stubborn_gc.pid");
        let py = r#"import os, signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
with open("__LEADER__", "w") as f:
    f.write(str(os.getpid()))
p = os.fork()
if p == 0:
    os.setsid()
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    with open("__GC_PID__", "w") as f:
        f.write(str(os.getpid()))
    time.sleep(60)
time.sleep(60)
"#
        .replace("__LEADER__", &leader_pid_file.to_string_lossy())
        .replace("__GC_PID__", &gc_pid_file.to_string_lossy());
        let argv_stubborn = vec!["/usr/bin/python3".to_string(), "-c".to_string(), py];
        let mut sigchld_b =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()).unwrap();
        let out_b = run_single_command_with_timeout(
            SingleCommandRequest {
                workdir: dir.path(),
                step_id: "term-grace-escalate",
                argv: &argv_stubborn,
                step_env: &BTreeMap::new(),
                sandbox: &sandbox,
                timeout: Duration::from_millis(250),
            },
            &mut sigchld_b,
        )
        .await
        .unwrap();
        assert!(matches!(out_b, SingleCommandOutcome::TimedOut { .. }));

        let leader_pid = wait_for_pid_file(&leader_pid_file, Duration::from_secs(1)).await;
        let gc_pid = wait_for_pid_file(&gc_pid_file, Duration::from_secs(1)).await;
        assert!(
            wait_until_dead(leader_pid, Duration::from_millis(1500)).await,
            "SIGTERM-ignoring leader pid {leader_pid} must be SIGKILLed"
        );
        assert!(
            wait_until_dead(gc_pid, Duration::from_millis(1500)).await,
            "SIGTERM-ignoring nested-PGID grandchild pid {gc_pid} must be SIGKILLed"
        );
    }

    #[tokio::test]
    async fn issue_485_drain_output_task_with_timeout_preserves_partial_bytes_and_truncates() {
        use tokio::io::AsyncWriteExt;

        let (mut writer, reader) = tokio::io::duplex(256);
        let task = spawn_pipe_reader_with_limit(Some(reader), 128);
        writer
            .write_all(b"partial stdout before hang\n")
            .await
            .unwrap();
        writer.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        // Keep `writer` open across drain timeout to simulate a leaked descendant pipe fd.
        let drained = drain_output_task_with_timeout(task, Duration::from_millis(30)).await;
        drop(writer);
        assert_eq!(drained, b"partial stdout before hang\n");

        let max_bytes = 64usize;
        let marker = format!("\n... [sumex: output truncated at {max_bytes} bytes]\n");
        let (mut writer2, reader2) = tokio::io::duplex(256);
        let task2 = spawn_pipe_reader_with_limit(Some(reader2), max_bytes);
        let mut payload = vec![b'x'; 20];
        payload.extend_from_slice("🦀".as_bytes());
        payload.extend(std::iter::repeat_n(b'y', 80));
        writer2.write_all(&payload).await.unwrap();
        writer2.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        let drained2 = drain_output_task_with_timeout(task2, Duration::from_millis(30)).await;
        drop(writer2);
        assert!(drained2.len() <= max_bytes);
        let text2 = String::from_utf8(drained2).expect("must remain valid UTF-8");
        assert!(
            text2.ends_with(&marker),
            "missing truncation marker: {text2}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn issue_485_silent_timeout_captures_active_processes_and_redacts_secrets() {
        use sumex_core::{
            AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, IsolationTier,
            ResourceLimits, Stage, StepPriority, StepSpec,
        };

        let dir = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let dummy_secret = format!("tok_{}", "z".repeat(24));
        let step = StepSpec {
            id: "silent-hang".into(),
            name: None,
            stage: Stage::PrePr,
            command: vec![],
            commands: vec![vec![
                "/usr/bin/python3".into(),
                "-c".into(),
                "import time; time.sleep(5)".into(),
                dummy_secret.clone(),
            ]],
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env: BTreeMap::new(),
            env_allowlist: vec![],
            workdir: ".".into(),
            cache_policy: CachePolicy::Disabled,
            ast_early_cutoff: AstEarlyCutoffConfig::default(),
            flakiness: FlakinessConfig::default(),
            resources: ResourceLimits {
                timeout_ms: 100,
                ..ResourceLimits::default()
            },
            distiller: DistillerKind::Auto,
            isolation: IsolationTier::Auto,
            concurrency_group: None,
            concurrency: None,
            priority: StepPriority::Normal,
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            services: vec![],
            schedule: None,
        };
        let extra_redactions = [dummy_secret.clone()];
        let err = execute_in_dir_with_env_and_sandbox(
            "test_local",
            dir.path(),
            ws.path(),
            &step,
            &BTreeMap::new(),
            StepExecRuntime {
                sandbox_config: &KernelSandboxConfig::off(),
                allowed_branch_hook_origins: &[],
                sccache_session: None,
                extra_redaction_secrets: &extra_redactions,
            },
        )
        .await
        .unwrap_err();
        match err {
            RunnerError::TimedOut {
                step,
                timeout_ms,
                partial_output,
            } => {
                assert_eq!(step, "silent-hang");
                assert_eq!(timeout_ms, 100);
                assert!(
                    partial_output.contains("[active processes at timeout]"),
                    "missing active process header: {partial_output}"
                );
                assert!(
                    partial_output.contains("python3"),
                    "missing hung process name: {partial_output}"
                );
                assert!(
                    !partial_output.contains(&dummy_secret),
                    "secret leaked into process snapshot: {partial_output}"
                );
                assert!(
                    partial_output.contains("[REDACTED_BY_SUMEX]"),
                    "expected redaction placeholder: {partial_output}"
                );
            }
            other => panic!("expected RunnerError::TimedOut, got {other:?}"),
        }
    }
}
