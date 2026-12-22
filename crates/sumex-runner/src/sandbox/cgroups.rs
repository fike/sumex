// SPDX-License-Identifier: Apache-2.0

//! Linux cgroup v2 per-step CPU, memory, and PID resource enforcement.

#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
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

/// Formats a `cpu.max` quota string for a `100ms` CFS period (`<vcpus * 100000> 100000`).
pub fn format_cpu_max(vcpus: u8) -> String {
    format!("{} 100000", u64::from(vcpus.max(1)) * 100_000)
}

/// Formats a `memory.max` hard byte limit (`>= 16 MiB`).
pub fn format_memory_max(memory_mb: u32) -> String {
    format!("{}", u64::from(memory_mb.max(16)) * 1024 * 1024)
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
fn is_writable(path: &Path) -> bool {
    let Ok(cpath) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) else {
        return false;
    };
    // SAFETY: `cpath` is a valid NUL-terminated path pointer for the duration of `access`.
    unsafe { libc::access(cpath.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(target_os = "linux")]
fn has_cpu_or_memory(controllers: &[String]) -> bool {
    controllers.iter().any(|c| c == "cpu" || c == "memory")
}

#[cfg(target_os = "linux")]
fn read_subtree_or_enable(dir: &Path) -> Result<Vec<String>, String> {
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
        let mut enable = Vec::new();
        for ctrl in ["cpu", "memory", "pids"] {
            if avail.iter().any(|c| c == ctrl) {
                enable.push(format!("+{ctrl}"));
            }
        }
        if !enable.is_empty() && std::fs::write(&subtree_path, enable.join(" ")).is_ok() {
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
    read_subtree_or_enable(dir)
}

#[cfg(target_os = "linux")]
pub(crate) fn discover_delegated_cgroup_parent(
    override_parent: Option<&Path>,
) -> Result<(PathBuf, Vec<String>), String> {
    let root = Path::new(CGROUP_V2_ROOT);
    if !root.join("cgroup.controllers").exists() {
        return Err("cgroup v2 unified hierarchy not mounted at /sys/fs/cgroup".into());
    }

    if let Some(explicit) = override_parent {
        let ctrls = validate_cgroup_parent_dir(explicit)?;
        return Ok((explicit.to_path_buf(), ctrls));
    }

    let proc_cg = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("read /proc/self/cgroup: {e}"))?;
    let rel = parse_proc_cgroup_v2_path(&proc_cg)
        .ok_or_else(|| "process is not attached to a cgroup v2 unified hierarchy".to_string())?;
    let trimmed_rel = rel.trim_start_matches('/');
    let mut candidate = if trimmed_rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(trimmed_rel)
    };

    let mut last_err = "no writable delegated cgroup v2 parent found".to_string();
    loop {
        if !candidate.starts_with(root) {
            break;
        }
        match validate_cgroup_parent_dir(&candidate) {
            Ok(ctrls) => return Ok((candidate, ctrls)),
            Err(err) => last_err = err,
        }
        if candidate == root {
            break;
        }
        match candidate.parent() {
            Some(parent) => candidate = parent.to_path_buf(),
            None => break,
        }
    }
    Err(last_err)
}

#[cfg(target_os = "linux")]
pub(crate) struct CgroupV2Guard {
    step_dir: PathBuf,
    procs_fd: std::os::fd::OwnedFd,
    summary: String,
}

#[cfg(target_os = "linux")]
impl CgroupV2Guard {
    pub(crate) fn create(
        parent: &Path,
        controllers: &[String],
        step_id: &str,
        resources: &ResourceLimits,
    ) -> Result<Self, String> {
        use std::os::fd::FromRawFd;

        let name = format!(
            "sumex-step-{}-{}",
            sanitize_cgroup_step_component(step_id),
            ulid::Ulid::generate().to_string().to_lowercase()
        );
        let step_dir = parent.join(name);
        std::fs::create_dir(&step_dir)
            .map_err(|e| format!("create cgroup '{}': {e}", step_dir.display()))?;

        let cleanup_on_err = || {
            let _ = std::fs::remove_dir(&step_dir);
        };

        let mut enforced = Vec::new();
        let cpu_max_path = step_dir.join("cpu.max");
        if controllers.iter().any(|c| c == "cpu") && cpu_max_path.exists() {
            let quota = format_cpu_max(resources.vcpus);
            if let Err(e) = std::fs::write(&cpu_max_path, &quota) {
                cleanup_on_err();
                return Err(format!("write cpu.max: {e}"));
            }
            enforced.push(format!("cpu={}", resources.vcpus.max(1)));
        }

        let mem_max_path = step_dir.join("memory.max");
        if controllers.iter().any(|c| c == "memory") && mem_max_path.exists() {
            let limit = format_memory_max(resources.memory_mb);
            if let Err(e) = std::fs::write(&mem_max_path, &limit) {
                cleanup_on_err();
                return Err(format!("write memory.max: {e}"));
            }
            let _ = std::fs::write(step_dir.join("memory.oom.group"), "1");
            enforced.push(format!("mem={}MiB", resources.memory_mb.max(16)));
        }

        let pids_max_path = step_dir.join("pids.max");
        if controllers.iter().any(|c| c == "pids") && pids_max_path.exists() {
            let _ = std::fs::write(&pids_max_path, DEFAULT_PIDS_MAX);
            enforced.push(format!("pids={DEFAULT_PIDS_MAX}"));
        }

        if enforced.is_empty() {
            cleanup_on_err();
            return Err("no cpu or memory controller files available in step cgroup".into());
        }

        let procs_path = step_dir.join("cgroup.procs");
        let cpath = std::ffi::CString::new(procs_path.to_string_lossy().as_bytes())
            .map_err(|_| "invalid NUL byte in cgroup.procs path".to_string())?;
        // SAFETY: `cpath` is a valid NUL-terminated path pointer. On success, `raw_fd >= 0`
        // is uniquely owned and wrapped immediately in `OwnedFd`.
        let raw_fd = unsafe { libc::open(cpath.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            cleanup_on_err();
            return Err(format!("open {}: {err}", procs_path.display()));
        }
        // SAFETY: `raw_fd` was just returned by `libc::open` with no other owner.
        let procs_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) };

        Ok(Self {
            step_dir,
            procs_fd,
            summary: enforced.join(","),
        })
    }

    pub(crate) fn summary(&self) -> &str {
        &self.summary
    }

    pub(crate) fn attach_self_pre_exec(&self) -> std::io::Result<()> {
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
impl Drop for CgroupV2Guard {
    fn drop(&mut self) {
        let kill_path = self.step_dir.join("cgroup.kill");
        if kill_path.exists() {
            let _ = std::fs::write(&kill_path, "1");
        }
        for _ in 0..20 {
            if std::fs::remove_dir(&self.step_dir).is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) struct CgroupV2Guard {
    _unused: PathBuf,
}

#[cfg(not(target_os = "linux"))]
impl CgroupV2Guard {
    pub(crate) fn create(
        _parent: &std::path::Path,
        _controllers: &[String],
        _step_id: &str,
        _resources: &ResourceLimits,
    ) -> Result<Self, String> {
        Err("cgroups v2 unavailable on non-Linux host".into())
    }

    pub(crate) fn summary(&self) -> &str {
        "unavailable"
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn discover_delegated_cgroup_parent(
    _override_parent: Option<&std::path::Path>,
) -> Result<(PathBuf, Vec<String>), String> {
    Err("cgroups v2 unavailable on non-Linux host".into())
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
        assert_eq!(sanitize_cgroup_step_component(""), "step");
        assert_eq!(sanitize_cgroup_step_component(&"a".repeat(60)).len(), 40);
    }
}
