// SPDX-License-Identifier: Apache-2.0

//! Linux cgroup v2 per-step CPU, memory, and PID resource enforcement.

#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use sumex_core::ResourceLimits;

/// Extracts the relative cgroup v2 hierarchy path from `/proc/self/cgroup` (`0::<path>`).
pub fn parse_proc_cgroup_v2_path(content: &str) -> Option<&str> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim();
            if trimmed.starts_with('/') {
                return Some(trimmed);
            }
        }
    }
    None
}

/// Parses whitespace-separated controller names from `cgroup.controllers` or `cgroup.subtree_control`.
pub fn parse_controllers(content: &str) -> Vec<String> {
    content
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Returns `true` when either the `cpu` or `memory` controller is present.
pub fn has_cpu_or_memory(controllers: &[String]) -> bool {
    controllers.iter().any(|c| c == "cpu" || c == "memory")
}

/// Builds a `cgroup.subtree_control` write command enabling available `cpu`/`memory`/`pids`.
pub fn build_enable_controllers_cmd(avail: &[String]) -> Option<String> {
    let mut enable = Vec::new();
    for ctrl in ["cpu", "memory", "pids"] {
        if avail.iter().any(|c| c == ctrl) {
            enable.push(format!("+{ctrl}"));
        }
    }
    (!enable.is_empty()).then(|| enable.join(" "))
}

/// Formats a `cpu.max` quota string for a `100ms` CFS period (`<vcpus * 100000> 100000`).
pub fn format_cpu_max(vcpus: u8) -> String {
    format!("{} 100000", u64::from(vcpus.max(1)) * 100_000)
}

/// Formats a `memory.max` hard byte limit (`>= 16 MiB`).
pub fn format_memory_max(memory_mb: u32) -> String {
    format!("{}", u64::from(memory_mb.max(16)) * 1024 * 1024)
}

/// Cumulative CFS CPU throttling duration (10 s) above which `sumex-runner` logs a warning.
pub const CGROUP_THROTTLE_WARN_USEC: u64 = 10_000_000;

/// Best-effort cgroup v2 resource telemetry captured before tearing down a step cgroup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CgroupV2Stats {
    pub oom_kill: u64,
    pub oom_group_kill: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
    pub memory_peak_bytes: Option<u64>,
}

impl CgroupV2Stats {
    /// Returns `true` when the kernel recorded any OOM kill inside the step cgroup.
    pub fn had_oom_kill(&self) -> bool {
        self.oom_kill > 0 || self.oom_group_kill > 0
    }

    /// Returns `true` when cumulative CFS quota throttling reached `CGROUP_THROTTLE_WARN_USEC`.
    pub fn is_heavily_throttled(&self) -> bool {
        self.throttled_usec >= CGROUP_THROTTLE_WARN_USEC
    }
}

/// Extracts `(oom_kill, oom_group_kill)` counters from cgroup v2 `memory.events`.
pub fn parse_cgroup_memory_events(raw: &str) -> (u64, u64) {
    let mut oom_kill = 0u64;
    let mut oom_group_kill = 0u64;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val_str) = parts.next() else {
            continue;
        };
        if let Ok(val) = val_str.parse::<u64>() {
            match key {
                "oom_kill" => oom_kill = val,
                "oom_group_kill" => oom_group_kill = val,
                _ => {}
            }
        }
    }
    (oom_kill, oom_group_kill)
}

/// Extracts `(nr_throttled, throttled_usec)` counters from cgroup v2 `cpu.stat`.
pub fn parse_cgroup_cpu_stat(raw: &str) -> (u64, u64) {
    let mut nr_throttled = 0u64;
    let mut throttled_usec = 0u64;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val_str) = parts.next() else {
            continue;
        };
        if let Ok(val) = val_str.parse::<u64>() {
            match key {
                "nr_throttled" => nr_throttled = val,
                "throttled_usec" => throttled_usec = val,
                _ => {}
            }
        }
    }
    (nr_throttled, throttled_usec)
}

/// Reads best-effort cgroup v2 memory/CPU event counters from `step_dir`.
#[cfg(target_os = "linux")]
pub fn read_cgroup_stats_from_dir(step_dir: &Path) -> CgroupV2Stats {
    let (oom_kill, oom_group_kill) = std::fs::read_to_string(step_dir.join("memory.events"))
        .map(|raw| parse_cgroup_memory_events(&raw))
        .unwrap_or((0, 0));
    let (nr_throttled, throttled_usec) = std::fs::read_to_string(step_dir.join("cpu.stat"))
        .map(|raw| parse_cgroup_cpu_stat(&raw))
        .unwrap_or((0, 0));
    let memory_peak_bytes = std::fs::read_to_string(step_dir.join("memory.peak"))
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok());
    CgroupV2Stats {
        oom_kill,
        oom_group_kill,
        nr_throttled,
        throttled_usec,
        memory_peak_bytes,
    }
}

/// Formats an actionable stderr diagnostic note when a step cgroup recorded an OOM kill.
pub fn format_cgroup_oom_note(stats: &CgroupV2Stats, vcpus: u8, memory_mb: u32) -> Option<String> {
    if !stats.had_oom_kill() {
        return None;
    }
    Some(format!(
        "\n[sumex: step killed by cgroup v2 OOM (memory_mb={}, oom_kill={}, oom_group_kill={}); bound test worker concurrency (e.g. Jest --maxWorkers={}) or increase resources.memory_mb]\n",
        memory_mb.max(16),
        stats.oom_kill,
        stats.oom_group_kill,
        vcpus.max(1),
    ))
}

/// Formats an actionable diagnostic note for a timed-out step that experienced cgroup v2 OOM
/// kills and/or heavy CFS CPU quota throttling.
pub fn format_cgroup_timeout_note(
    stats: &CgroupV2Stats,
    vcpus: u8,
    memory_mb: u32,
) -> Option<String> {
    let eff_vcpus = vcpus.max(1);
    let eff_mem = memory_mb.max(16);
    let peak_part = stats
        .memory_peak_bytes
        .map(|b| format!(", memory_peak_mb={}", b / (1024 * 1024)))
        .unwrap_or_default();
    if stats.had_oom_kill() {
        let mut note = format!(
            "\n[sumex: step killed by cgroup v2 OOM (memory_mb={eff_mem}, oom_kill={}, oom_group_kill={}{peak_part}",
            stats.oom_kill, stats.oom_group_kill
        );
        if stats.is_heavily_throttled() {
            note.push_str(&format!(
                ", nr_throttled={}, throttled_ms={}",
                stats.nr_throttled,
                stats.throttled_usec / 1_000
            ));
        }
        note.push_str(&format!(
            "); bound test worker concurrency (e.g. Jest --maxWorkers={eff_vcpus}) or increase resources.memory_mb]\n"
        ));
        return Some(note);
    }
    if stats.is_heavily_throttled() {
        return Some(format!(
            "\n[sumex: step hit heavy cgroup v2 CPU throttling before timeout (vcpus={eff_vcpus}, nr_throttled={}, throttled_ms={}{peak_part}); bound test worker concurrency (e.g. Jest --maxWorkers={eff_vcpus}) or increase resources.vcpus]\n",
            stats.nr_throttled,
            stats.throttled_usec / 1_000
        ));
    }
    None
}

/// Sanitizes a step ID into a safe cgroup directory name segment (`[a-zA-Z0-9_-]`, max 40 chars).
pub fn sanitize_cgroup_step_component(step_id: &str) -> String {
    let mut out = String::with_capacity(step_id.len().min(40));
    for ch in step_id.chars() {
        if out.len() >= 40 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "step".to_string()
    } else {
        out
    }
}

#[cfg(target_os = "linux")]
const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";
#[cfg(target_os = "linux")]
const DEFAULT_PIDS_MAX: &str = "2048";
#[cfg(target_os = "linux")]
const OPEN_WRONLY_CLOEXEC: libc::c_int = libc::O_WRONLY + libc::O_CLOEXEC;

/// Returns candidate cgroup v2 directories from the process's own cgroup up to `root`.
#[cfg(target_os = "linux")]
pub(crate) fn candidate_cgroup_ancestors(
    root: &Path,
    proc_cgroup_content: &str,
) -> Result<Vec<PathBuf>, String> {
    let rel = parse_proc_cgroup_v2_path(proc_cgroup_content)
        .ok_or_else(|| "process is not attached to a cgroup v2 unified hierarchy".to_string())?;
    let trimmed_rel = rel.trim_start_matches('/');
    let mut candidate = if trimmed_rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(trimmed_rel)
    };
    let mut out = Vec::new();
    while candidate.starts_with(root) {
        out.push(candidate.clone());
        if candidate == root {
            break;
        }
        match candidate.parent() {
            Some(parent) => candidate = parent.to_path_buf(),
            None => break,
        }
    }
    Ok(out)
}

/// Checks whether `path` is writable by the current process via `access(W_OK)`.
///
/// # Safety
/// Callers must pass a valid filesystem path; the internal `CString` outlives `libc::access`.
#[cfg(target_os = "linux")]
unsafe fn is_writable_path(path: &Path) -> bool {
    let Ok(cpath) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) else {
        return false;
    };
    // SAFETY: `cpath` is a valid NUL-terminated path pointer for the duration of `access`.
    unsafe { libc::access(cpath.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(target_os = "linux")]
fn is_writable(path: &Path) -> bool {
    // SAFETY: `is_writable_path` accepts any valid `&Path`.
    unsafe { is_writable_path(path) }
}

/// Opens a `cgroup.procs` descriptor with `O_WRONLY | O_CLOEXEC`.
///
/// # Safety
/// Returns a uniquely owned `OwnedFd` valid until closed or dropped.
#[cfg(target_os = "linux")]
unsafe fn open_cgroup_procs_fd(procs_path: &Path) -> Result<std::os::fd::OwnedFd, String> {
    use std::os::fd::FromRawFd;

    let cpath = std::ffi::CString::new(procs_path.to_string_lossy().as_bytes())
        .map_err(|_| "invalid NUL byte in cgroup.procs path".to_string())?;
    // SAFETY: `cpath` is a valid NUL-terminated path pointer. On success, `raw_fd >= 0`
    // is uniquely owned and wrapped immediately in `OwnedFd`.
    let raw_fd = unsafe { libc::open(cpath.as_ptr(), OPEN_WRONLY_CLOEXEC) };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("open {}: {err}", procs_path.display()));
    }
    // SAFETY: `raw_fd` was just returned by `libc::open` with no other owner.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) })
}

#[cfg(target_os = "linux")]
fn read_subtree_or_enable_with(
    dir: &Path,
    enable_fn: impl FnOnce(&Path, &str) -> std::io::Result<()>,
) -> Result<Vec<String>, String> {
    let subtree_path = dir.join("cgroup.subtree_control");
    let current = std::fs::read_to_string(&subtree_path)
        .map_err(|e| format!("read {}: {e}", subtree_path.display()))?;
    let parsed = parse_controllers(&current);
    if has_cpu_or_memory(&parsed) {
        return Ok(parsed);
    }

    // Attempt enabling controllers only when this cgroup has no internal processes and is writable.
    let procs_empty = std::fs::read_to_string(dir.join("cgroup.procs"))
        .map(|s| s.trim().is_empty())
        .unwrap_or(false);
    if procs_empty && is_writable(&subtree_path) {
        let avail = std::fs::read_to_string(dir.join("cgroup.controllers"))
            .map(|s| parse_controllers(&s))
            .unwrap_or_default();
        if let Some(cmd) = build_enable_controllers_cmd(&avail)
            && enable_fn(&subtree_path, &cmd).is_ok()
        {
            let updated = std::fs::read_to_string(&subtree_path)
                .map_err(|e| format!("re-read {}: {e}", subtree_path.display()))?;
            let updated_parsed = parse_controllers(&updated);
            if has_cpu_or_memory(&updated_parsed) {
                return Ok(updated_parsed);
            }
        }
    }
    Err(format!(
        "cgroup '{}' lacks delegated cpu/memory subtree controllers",
        dir.display()
    ))
}

#[cfg(target_os = "linux")]
fn validate_cgroup_parent_dir(dir: &Path) -> Result<Vec<String>, String> {
    if !dir.is_dir() {
        return Err(format!(
            "cgroup v2 directory '{}' does not exist",
            dir.display()
        ));
    }
    let procs = dir.join("cgroup.procs");
    let controllers_file = dir.join("cgroup.controllers");
    if !procs.exists() || !controllers_file.exists() {
        return Err(format!(
            "directory '{}' is not a cgroup v2 hierarchy directory",
            dir.display()
        ));
    }
    if !is_writable(dir) || !is_writable(&procs) {
        return Err(format!(
            "cgroup v2 directory '{}' is not writable by current process",
            dir.display()
        ));
    }
    read_subtree_or_enable_with(dir, |path, cmd| std::fs::write(path, cmd))
}

#[cfg(target_os = "linux")]
pub(crate) fn discover_delegated_cgroup_parent_in(
    root: &Path,
    proc_cgroup_content: &str,
    override_parent: Option<&Path>,
) -> Result<(PathBuf, Vec<String>), String> {
    if !root.join("cgroup.controllers").exists() {
        return Err("cgroup v2 unified hierarchy not mounted at /sys/fs/cgroup".into());
    }
    if let Some(explicit) = override_parent {
        let ctrls = validate_cgroup_parent_dir(explicit)?;
        return Ok((explicit.to_path_buf(), ctrls));
    }
    let candidates = candidate_cgroup_ancestors(root, proc_cgroup_content)?;
    let mut last_err = "no writable delegated cgroup v2 parent found".to_string();
    for candidate in candidates {
        match validate_cgroup_parent_dir(&candidate) {
            Ok(ctrls) => return Ok((candidate, ctrls)),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

#[cfg(target_os = "linux")]
pub(crate) fn discover_delegated_cgroup_parent(
    override_parent: Option<&Path>,
) -> Result<(PathBuf, Vec<String>), String> {
    let proc_cg = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("read /proc/self/cgroup: {e}"))?;
    discover_delegated_cgroup_parent_in(Path::new(CGROUP_V2_ROOT), &proc_cg, override_parent)
}

/// Writes `cpu.max`, `memory.max`, `memory.oom.group`, and `pids.max` into a step cgroup dir.
#[cfg(target_os = "linux")]
pub(crate) fn configure_step_cgroup_dir(
    step_dir: &Path,
    controllers: &[String],
    resources: &ResourceLimits,
) -> Result<String, String> {
    let mut enforced = Vec::new();
    let cpu_max_path = step_dir.join("cpu.max");
    if controllers.iter().any(|c| c == "cpu") && cpu_max_path.exists() {
        let quota = format_cpu_max(resources.vcpus);
        std::fs::write(&cpu_max_path, &quota).map_err(|e| format!("write cpu.max: {e}"))?;
        enforced.push(format!("cpu={}", resources.vcpus.max(1)));
    }

    let mem_max_path = step_dir.join("memory.max");
    if controllers.iter().any(|c| c == "memory") && mem_max_path.exists() {
        let limit = format_memory_max(resources.memory_mb);
        std::fs::write(&mem_max_path, &limit).map_err(|e| format!("write memory.max: {e}"))?;
        let _ = std::fs::write(step_dir.join("memory.oom.group"), "1");
        enforced.push(format!("mem={}MiB", resources.memory_mb.max(16)));
    }

    let pids_max_path = step_dir.join("pids.max");
    if controllers.iter().any(|c| c == "pids") && pids_max_path.exists() {
        let _ = std::fs::write(&pids_max_path, DEFAULT_PIDS_MAX);
        enforced.push(format!("pids={DEFAULT_PIDS_MAX}"));
    }

    if enforced.is_empty() {
        return Err("no cpu or memory controller files available in step cgroup".into());
    }
    Ok(enforced.join(","))
}

#[cfg(target_os = "linux")]
pub(crate) struct CgroupV2Guard {
    step_dir: PathBuf,
    procs_fd: std::os::fd::OwnedFd,
    summary: String,
    remove_on_drop: bool,
}

#[cfg(target_os = "linux")]
impl CgroupV2Guard {
    pub(crate) fn create(
        parent: &Path,
        controllers: &[String],
        step_id: &str,
        resources: &ResourceLimits,
    ) -> Result<Self, String> {
        let name = format!(
            "sumex-step-{}-{}",
            sanitize_cgroup_step_component(step_id),
            ulid::Ulid::generate().to_string().to_lowercase()
        );
        let step_dir = parent.join(name);
        std::fs::create_dir(&step_dir)
            .map_err(|e| format!("create cgroup '{}': {e}", step_dir.display()))?;

        let summary = match configure_step_cgroup_dir(&step_dir, controllers, resources) {
            Ok(s) => s,
            Err(err) => {
                let _ = std::fs::remove_dir(&step_dir);
                return Err(err);
            }
        };

        let procs_path = step_dir.join("cgroup.procs");
        // SAFETY: `open_cgroup_procs_fd` wraps the returned fd immediately in `OwnedFd`.
        let procs_fd = match unsafe { open_cgroup_procs_fd(&procs_path) } {
            Ok(fd) => fd,
            Err(err) => {
                let _ = std::fs::remove_dir(&step_dir);
                return Err(err);
            }
        };

        Ok(Self {
            step_dir,
            procs_fd,
            summary,
            remove_on_drop: true,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_test_file(step_dir: PathBuf, procs_file: &Path) -> Self {
        Self::from_test_file_with_cleanup(step_dir, procs_file, false)
    }

    #[cfg(test)]
    pub(crate) fn from_test_file_with_cleanup(
        step_dir: PathBuf,
        procs_file: &Path,
        remove_on_drop: bool,
    ) -> Self {
        // SAFETY: test helper opens a regular file inside a `TempDir`.
        let procs_fd = unsafe { open_cgroup_procs_fd(procs_file) }.unwrap();
        Self {
            step_dir,
            procs_fd,
            summary: "test".into(),
            remove_on_drop,
        }
    }

    pub(crate) fn summary(&self) -> &str {
        &self.summary
    }

    pub(crate) fn read_stats(&self) -> CgroupV2Stats {
        read_cgroup_stats_from_dir(&self.step_dir)
    }

    pub(crate) async fn cleanup_async(mut self) {
        if !self.remove_on_drop {
            return;
        }
        self.remove_on_drop = false;
        for _ in 0..20 {
            kill_cgroup_processes(&self.step_dir);
            if std::fs::remove_dir(&self.step_dir).is_ok() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// Moves the calling forked child process into this step's cgroup v2 directory.
    ///
    /// # Safety
    /// Must only be called in a freshly forked child process before `execve`. Performs only
    /// async-signal-safe `write` and `close` calls on the pre-opened descriptor.
    pub(crate) unsafe fn attach_self_pre_exec(&self) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;

        const SELF_PID: &[u8] = b"0\n";
        let fd = self.procs_fd.as_raw_fd();
        // SAFETY: `fd` is a valid open `cgroup.procs` descriptor kept alive by the parent
        // across `spawn`; writing `"0\n"` moves the calling child process into the cgroup.
        let written = unsafe { libc::write(fd, SELF_PID.as_ptr().cast(), SELF_PID.len()) };
        if written != SELF_PID.len() as isize {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: closing the child's inherited copy prevents the exec'd command from seeing it.
        // The parent's copy remains valid until `CgroupV2Guard::drop`.
        let _ = unsafe { libc::close(fd) };
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn parse_cgroup_procs_pids(raw: &str, self_pid: u32) -> Vec<i32> {
    raw.lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .filter(|&pid| pid > 1 && pid != self_pid)
        .filter_map(|pid| i32::try_from(pid).ok())
        .collect()
}

#[cfg(target_os = "linux")]
fn kill_cgroup_processes_with(step_dir: &Path, self_pid: u32, mut kill_pid: impl FnMut(i32)) {
    let kill_path = step_dir.join("cgroup.kill");
    if kill_path.exists() && std::fs::write(&kill_path, "1").is_ok() {
        return;
    }
    let Ok(procs_raw) = std::fs::read_to_string(step_dir.join("cgroup.procs")) else {
        return;
    };
    for pid in parse_cgroup_procs_pids(&procs_raw, self_pid) {
        kill_pid(pid);
    }
}

#[cfg(target_os = "linux")]
fn kill_cgroup_processes(step_dir: &Path) {
    kill_cgroup_processes_with(step_dir, std::process::id(), |pid| {
        // SAFETY: `pid` is strictly > 1 and != self_pid parsed from this step's `cgroup.procs`.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    });
}

#[cfg(target_os = "linux")]
fn cleanup_cgroup_dir_sync(step_dir: &Path) {
    for _ in 0..20 {
        kill_cgroup_processes(step_dir);
        if std::fs::remove_dir(step_dir).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[cfg(target_os = "linux")]
impl Drop for CgroupV2Guard {
    fn drop(&mut self) {
        if !self.remove_on_drop {
            return;
        }
        self.remove_on_drop = false;
        let step_dir = std::mem::take(&mut self.step_dir);
        if step_dir.as_os_str().is_empty() {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || cleanup_cgroup_dir_sync(&step_dir));
        } else {
            cleanup_cgroup_dir_sync(&step_dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cgroup_v2_paths_controllers_and_formats_limits() {
        assert_eq!(
            parse_proc_cgroup_v2_path(
                "12:memory:/legacy\n0::/user.slice/user@1000.service/app.scope\n"
            ),
            Some("/user.slice/user@1000.service/app.scope")
        );
        assert_eq!(parse_proc_cgroup_v2_path("0::/\n"), Some("/"));
        assert_eq!(parse_proc_cgroup_v2_path("1:cpu:/v1only\n"), None);
        assert_eq!(parse_proc_cgroup_v2_path("0::relative/path\n"), None);

        assert_eq!(
            parse_controllers("cpu memory  pids\n"),
            vec!["cpu", "memory", "pids"]
        );
        assert!(parse_controllers("  \n").is_empty());

        assert!(!has_cpu_or_memory(&[]));
        assert!(!has_cpu_or_memory(&["pids".into()]));
        assert!(has_cpu_or_memory(&["cpu".into()]));
        assert!(has_cpu_or_memory(&["memory".into()]));

        assert_eq!(build_enable_controllers_cmd(&[]), None);
        assert_eq!(build_enable_controllers_cmd(&["io".into()]), None);
        assert_eq!(
            build_enable_controllers_cmd(&["cpu".into()]),
            Some("+cpu".into())
        );
        assert_eq!(
            build_enable_controllers_cmd(&["cpu".into(), "memory".into(), "pids".into()]),
            Some("+cpu +memory +pids".into())
        );

        assert_eq!(format_cpu_max(0), "100000 100000");
        assert_eq!(format_cpu_max(1), "100000 100000");
        assert_eq!(format_cpu_max(4), "400000 100000");

        assert_eq!(format_memory_max(1), "16777216");
        assert_eq!(format_memory_max(16), "16777216");
        assert_eq!(format_memory_max(128), "134217728");

        assert_eq!(
            sanitize_cgroup_step_component("build/test:1"),
            "build-test-1"
        );
        assert_eq!(sanitize_cgroup_step_component("a_b-1/2"), "a_b-1-2");
        assert_eq!(sanitize_cgroup_step_component("AZaz09"), "AZaz09");
        assert_eq!(sanitize_cgroup_step_component(""), "step");
        assert_eq!(sanitize_cgroup_step_component(&"a".repeat(60)).len(), 40);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn validates_discovers_and_configures_cgroup_dirs_in_tempdir() {
        use std::os::unix::fs::PermissionsExt;

        let root_tmp = tempfile::tempdir().unwrap();
        let root = root_tmp.path();

        // Missing root cgroup.controllers fails cleanly.
        assert!(
            discover_delegated_cgroup_parent_in(root, "0::/leaf\n", None).is_err(),
            "missing root cgroup.controllers must fail"
        );
        std::fs::write(root.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        std::fs::write(root.join("cgroup.subtree_control"), "").unwrap();
        std::fs::write(root.join("cgroup.procs"), "1\n").unwrap();

        let parent = root.join("user.slice/user@1000.service");
        let leaf = parent.join("app.scope");
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::write(parent.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        std::fs::write(parent.join("cgroup.subtree_control"), "cpu memory\n").unwrap();
        std::fs::write(parent.join("cgroup.procs"), "").unwrap();

        std::fs::write(leaf.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        std::fs::write(leaf.join("cgroup.subtree_control"), "").unwrap();
        std::fs::write(leaf.join("cgroup.procs"), "1234\n").unwrap();

        // Candidate ancestry walks from leaf -> parent -> user.slice -> root.
        let ancestors =
            candidate_cgroup_ancestors(root, "0::/user.slice/user@1000.service/app.scope\n")
                .unwrap();
        assert_eq!(
            ancestors,
            vec![
                leaf.clone(),
                parent.clone(),
                root.join("user.slice"),
                root.to_path_buf()
            ]
        );
        assert_eq!(
            candidate_cgroup_ancestors(root, "0::/\n").unwrap(),
            vec![root.to_path_buf()]
        );
        assert!(candidate_cgroup_ancestors(root, "1:cpu:/v1\n").is_err());

        // Discovers delegated parent by skipping busy leaf.
        let (found_dir, found_ctrls) = discover_delegated_cgroup_parent_in(
            root,
            "0::/user.slice/user@1000.service/app.scope\n",
            None,
        )
        .unwrap();
        assert_eq!(found_dir, parent);
        assert_eq!(found_ctrls, vec!["cpu", "memory"]);

        // Explicit override works for valid parent and fails for missing/incomplete dirs.
        assert_eq!(
            discover_delegated_cgroup_parent_in(root, "0::/\n", Some(&parent))
                .unwrap()
                .0,
            parent
        );
        assert!(validate_cgroup_parent_dir(&root.join("missing")).is_err());
        let no_procs = root.join("no-procs");
        std::fs::create_dir_all(&no_procs).unwrap();
        std::fs::write(no_procs.join("cgroup.controllers"), "cpu\n").unwrap();
        assert!(
            validate_cgroup_parent_dir(&no_procs)
                .unwrap_err()
                .contains("is not a cgroup v2 hierarchy directory")
        );
        let no_ctrls = root.join("no-ctrls");
        std::fs::create_dir_all(&no_ctrls).unwrap();
        std::fs::write(no_ctrls.join("cgroup.procs"), "").unwrap();
        assert!(
            validate_cgroup_parent_dir(&no_ctrls)
                .unwrap_err()
                .contains("is not a cgroup v2 hierarchy directory")
        );
        assert_eq!(OPEN_WRONLY_CLOEXEC, libc::O_WRONLY | libc::O_CLOEXEC);

        // Empty subtree_control with empty procs enables controllers via enable_fn.
        let empty_cg = root.join("empty-cg");
        std::fs::create_dir_all(&empty_cg).unwrap();
        std::fs::write(empty_cg.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        std::fs::write(empty_cg.join("cgroup.subtree_control"), "").unwrap();
        std::fs::write(empty_cg.join("cgroup.procs"), "").unwrap();
        let mut enabled_cmd = None;
        let enabled_ctrls = read_subtree_or_enable_with(&empty_cg, |path, cmd| {
            enabled_cmd = Some(cmd.to_string());
            std::fs::write(path, "cpu memory pids\n")
        })
        .unwrap();
        assert_eq!(enabled_cmd.as_deref(), Some("+cpu +memory +pids"));
        assert_eq!(enabled_ctrls, vec!["cpu", "memory", "pids"]);

        // Non-empty procs with empty subtree_control refuses to enable controllers even if enable_fn succeeds.
        let busy_cg = root.join("busy-cg");
        std::fs::create_dir_all(&busy_cg).unwrap();
        std::fs::write(busy_cg.join("cgroup.controllers"), "cpu memory\n").unwrap();
        std::fs::write(busy_cg.join("cgroup.subtree_control"), "").unwrap();
        std::fs::write(busy_cg.join("cgroup.procs"), "42\n").unwrap();
        assert!(
            read_subtree_or_enable_with(&busy_cg, |path, _| std::fs::write(path, "cpu memory\n"))
                .is_err()
        );

        // Read-only dir and read-only cgroup.procs rejected for non-root users.
        // SAFETY: `geteuid()` takes no pointers and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            let ro_procs = root.join("ro-procs");
            std::fs::create_dir_all(&ro_procs).unwrap();
            std::fs::write(ro_procs.join("cgroup.controllers"), "cpu\n").unwrap();
            std::fs::write(ro_procs.join("cgroup.subtree_control"), "cpu\n").unwrap();
            let procs_path = ro_procs.join("cgroup.procs");
            std::fs::write(&procs_path, "").unwrap();
            std::fs::set_permissions(&procs_path, std::fs::Permissions::from_mode(0o444)).unwrap();
            assert!(validate_cgroup_parent_dir(&ro_procs).is_err());
            std::fs::set_permissions(&procs_path, std::fs::Permissions::from_mode(0o644)).unwrap();

            let ro_dir = root.join("ro-dir");
            std::fs::create_dir_all(&ro_dir).unwrap();
            std::fs::write(ro_dir.join("cgroup.controllers"), "cpu\n").unwrap();
            std::fs::write(ro_dir.join("cgroup.subtree_control"), "cpu\n").unwrap();
            std::fs::write(ro_dir.join("cgroup.procs"), "").unwrap();
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            assert!(validate_cgroup_parent_dir(&ro_dir).is_err());
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // configure_step_cgroup_dir writes exact limits for cpu/memory/pids subsets.
        let step_dir = root.join("step-cg");
        std::fs::create_dir_all(&step_dir).unwrap();
        let res = ResourceLimits {
            vcpus: 3,
            memory_mb: 256,
            timeout_ms: 5000,
        };
        assert!(configure_step_cgroup_dir(&step_dir, &["pids".into()], &res).is_err());
        std::fs::write(step_dir.join("cpu.max"), "").unwrap();
        std::fs::write(step_dir.join("memory.max"), "").unwrap();
        std::fs::write(step_dir.join("memory.oom.group"), "").unwrap();
        std::fs::write(step_dir.join("pids.max"), "").unwrap();
        assert_eq!(
            configure_step_cgroup_dir(&step_dir, &["cpu".into()], &res).unwrap(),
            "cpu=3"
        );
        assert_eq!(
            std::fs::read_to_string(step_dir.join("cpu.max")).unwrap(),
            "300000 100000"
        );
        assert_eq!(
            configure_step_cgroup_dir(&step_dir, &["memory".into()], &res).unwrap(),
            "mem=256MiB"
        );
        assert_eq!(
            std::fs::read_to_string(step_dir.join("memory.max")).unwrap(),
            "268435456"
        );
        assert_eq!(
            std::fs::read_to_string(step_dir.join("memory.oom.group")).unwrap(),
            "1"
        );
        assert_eq!(
            configure_step_cgroup_dir(
                &step_dir,
                &["cpu".into(), "memory".into(), "pids".into()],
                &res
            )
            .unwrap(),
            "cpu=3,mem=256MiB,pids=2048"
        );
        assert_eq!(
            std::fs::read_to_string(step_dir.join("pids.max")).unwrap(),
            "2048"
        );

        let guard = CgroupV2Guard::from_test_file(step_dir.clone(), &root.join("cgroup.procs"));
        assert_eq!(guard.summary(), "test");
        drop(guard);

        // Deterministic Drop verification in TempDir (independent of read-only /sys/fs/cgroup).
        let keep_dir = root.join("keep-cg");
        std::fs::create_dir_all(&keep_dir).unwrap();
        let keep_guard = CgroupV2Guard::from_test_file_with_cleanup(
            keep_dir.clone(),
            &root.join("cgroup.procs"),
            false,
        );
        drop(keep_guard);
        assert!(keep_dir.exists(), "remove_on_drop=false must preserve dir");

        let rm_dir = root.join("rm-cg");
        std::fs::create_dir_all(&rm_dir).unwrap();
        let rm_guard = CgroupV2Guard::from_test_file_with_cleanup(
            rm_dir.clone(),
            &root.join("cgroup.procs"),
            true,
        );
        drop(rm_guard);
        assert!(!rm_dir.exists(), "remove_on_drop=true must remove dir");

        let kill_dir = root.join("kill-cg");
        std::fs::create_dir_all(&kill_dir).unwrap();
        let kill_file = kill_dir.join("cgroup.kill");
        std::fs::write(&kill_file, "").unwrap();
        let kill_guard = CgroupV2Guard::from_test_file_with_cleanup(
            kill_dir.clone(),
            &root.join("cgroup.procs"),
            true,
        );
        drop(kill_guard);
        assert_eq!(std::fs::read_to_string(&kill_file).unwrap(), "1");

        // Pre-5.14 fallback parses cgroup.procs (skipping 0, 1, self_pid, and invalid lines).
        assert_eq!(
            parse_cgroup_procs_pids("0\n1\nbad\n42\n99\n42\n-5\n", 99),
            vec![42, 42]
        );
        let mut killed_with_kill_file = Vec::new();
        kill_cgroup_processes_with(&kill_dir, 99, |pid| killed_with_kill_file.push(pid));
        assert!(killed_with_kill_file.is_empty());

        let fallback_dir = root.join("fallback-cg");
        std::fs::create_dir_all(&fallback_dir).unwrap();
        std::fs::write(fallback_dir.join("cgroup.procs"), "1\n1234\n99\n5678\n").unwrap();
        let mut killed = Vec::new();
        kill_cgroup_processes_with(&fallback_dir, 99, |pid| killed.push(pid));
        assert_eq!(killed, vec![1234, 5678]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn cgroup_guard_cleanup_async_yields_and_honors_remove_flag() {
        let root_tmp = tempfile::tempdir().unwrap();
        let root = root_tmp.path();
        let procs_file = root.join("cgroup.procs");
        std::fs::write(&procs_file, "").unwrap();

        let keep_dir = root.join("keep-async-cg");
        std::fs::create_dir_all(&keep_dir).unwrap();
        let keep_guard =
            CgroupV2Guard::from_test_file_with_cleanup(keep_dir.clone(), &procs_file, false);
        keep_guard.cleanup_async().await;
        assert!(keep_dir.exists(), "remove_on_drop=false must preserve dir");

        let empty_dir = root.join("empty-async-cg");
        std::fs::create_dir_all(&empty_dir).unwrap();
        let empty_guard =
            CgroupV2Guard::from_test_file_with_cleanup(empty_dir.clone(), &procs_file, true);
        empty_guard.cleanup_async().await;
        assert!(
            !empty_dir.exists(),
            "remove_on_drop=true must remove empty dir"
        );

        let retry_dir = root.join("retry-async-cg");
        std::fs::create_dir_all(&retry_dir).unwrap();
        let kill_file = retry_dir.join("cgroup.kill");
        let blocker_file = retry_dir.join("blocker");
        std::fs::write(&kill_file, "").unwrap();
        std::fs::write(&blocker_file, "hold").unwrap();
        let retry_guard =
            CgroupV2Guard::from_test_file_with_cleanup(retry_dir.clone(), &procs_file, true);
        let kill_path_bg = kill_file.clone();
        let blocker_path_bg = blocker_file.clone();
        let unblocker = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            let written = std::fs::read_to_string(&kill_path_bg).unwrap();
            std::fs::remove_file(&blocker_path_bg).unwrap();
            std::fs::remove_file(&kill_path_bg).unwrap();
            written
        });
        retry_guard.cleanup_async().await;
        assert_eq!(unblocker.await.unwrap(), "1");
        assert!(
            !retry_dir.exists(),
            "cleanup_async must yield on current_thread runtime until blocker clears"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn issue_361_cgroup_drop_offloads_off_current_thread_worker() {
        let root_tmp = tempfile::tempdir().unwrap();
        let root = root_tmp.path();
        let procs_file = root.join("cgroup.procs");
        std::fs::write(&procs_file, "").unwrap();

        let dir = root.join("drop-offload-cg");
        std::fs::create_dir_all(&dir).unwrap();
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "hold").unwrap();
        let guard = CgroupV2Guard::from_test_file_with_cleanup(dir.clone(), &procs_file, true);

        let blocker_bg = blocker.clone();
        let unblocker = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            std::fs::remove_file(&blocker_bg).unwrap();
        });
        drop(guard);
        unblocker.await.unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        while dir.exists() && std::time::Instant::now() < deadline {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            !dir.exists(),
            "offloaded CgroupV2Guard::drop must remove cgroup dir without blocking current_thread worker"
        );
    }

    #[test]
    fn issue_401_parses_cgroup_events_stats_and_formats_oom_note() {
        assert_eq!(parse_cgroup_memory_events(""), (0, 0));
        assert_eq!(
            parse_cgroup_memory_events(
                "low 0\nhigh 3\nmax 12\noom 4\noom_kill 2\noom_group_kill 0\n"
            ),
            (2, 0)
        );
        assert_eq!(
            parse_cgroup_memory_events("oom_kill 0\noom_group_kill 1\nbadline\noom_kill nope\n"),
            (0, 1)
        );
        assert_eq!(
            parse_cgroup_memory_events("oom_kill 3\noom_group_kill 2\n"),
            (3, 2)
        );

        assert_eq!(parse_cgroup_cpu_stat(""), (0, 0));
        assert_eq!(
            parse_cgroup_cpu_stat(
                "usage_usec 1234\nnr_periods 90\nnr_throttled 45\nthrottled_usec 10000000\nbad\nnr_throttled nope\n"
            ),
            (45, 10_000_000)
        );

        let none = CgroupV2Stats::default();
        assert!(!none.had_oom_kill());
        assert!(!none.is_heavily_throttled());
        assert_eq!(format_cgroup_oom_note(&none, 4, 2048), None);

        let just_below = CgroupV2Stats {
            throttled_usec: CGROUP_THROTTLE_WARN_USEC - 1,
            ..CgroupV2Stats::default()
        };
        assert!(!just_below.is_heavily_throttled());

        let at_limit = CgroupV2Stats {
            throttled_usec: CGROUP_THROTTLE_WARN_USEC,
            ..CgroupV2Stats::default()
        };
        assert!(at_limit.is_heavily_throttled());

        let oom_only = CgroupV2Stats {
            oom_kill: 1,
            ..CgroupV2Stats::default()
        };
        assert!(oom_only.had_oom_kill());
        let note = format_cgroup_oom_note(&oom_only, 0, 1).unwrap();
        assert_eq!(
            note,
            "\n[sumex: step killed by cgroup v2 OOM (memory_mb=16, oom_kill=1, oom_group_kill=0); bound test worker concurrency (e.g. Jest --maxWorkers=1) or increase resources.memory_mb]\n"
        );

        let group_oom = CgroupV2Stats {
            oom_group_kill: 2,
            ..CgroupV2Stats::default()
        };
        assert!(group_oom.had_oom_kill());
        assert!(
            format_cgroup_oom_note(&group_oom, 4, 2048)
                .unwrap()
                .contains("memory_mb=2048, oom_kill=0, oom_group_kill=2")
        );

        #[cfg(target_os = "linux")]
        {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(
                tmp.path().join("memory.events"),
                "oom_kill 5\noom_group_kill 1\n",
            )
            .unwrap();
            std::fs::write(
                tmp.path().join("cpu.stat"),
                "nr_throttled 77\nthrottled_usec 25000000\n",
            )
            .unwrap();
            std::fs::write(tmp.path().join("memory.peak"), "2147483648\n").unwrap();
            let stats = read_cgroup_stats_from_dir(tmp.path());
            assert_eq!(
                stats,
                CgroupV2Stats {
                    oom_kill: 5,
                    oom_group_kill: 1,
                    nr_throttled: 77,
                    throttled_usec: 25_000_000,
                    memory_peak_bytes: Some(2_147_483_648),
                }
            );
            let procs_file = tmp.path().join("cgroup.procs");
            std::fs::write(&procs_file, "").unwrap();
            let guard = CgroupV2Guard::from_test_file(tmp.path().to_path_buf(), &procs_file);
            assert_eq!(guard.read_stats(), stats);
        }
    }
}
