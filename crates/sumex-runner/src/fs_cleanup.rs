// SPDX-License-Identifier: Apache-2.0

//! Read-only-safe directory removal and PID-reuse-safe orphan process/mount reaping.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const MAX_CHMOD_DEPTH: usize = 128;
const OWNER_PID_MARKER_FILE: &str = ".sumex-owner-pid";
const TRACKED_CHILD_DIR_PREFIX: &str = "sumex-pids-";
const TRACKED_TEMP_DIR_PREFIX: &str = "sumex-dirs-";
const TRACKED_SVC_SNAP_PREFIX: &str = "sumex-svc-snap-";
const STALE_TEMP_PREFIXES: &[&str] = &[
    "sumex-ovl-",
    "sumex-sandbox-tmp-",
    "sumex-svc-snap-",
    "sumex-cargo-home-",
    "sumex-diff-",
    "sumex-mutant-seed-",
    "sumex-mutant-out-",
    "sxsc-",
];

static TRACKED_CHILD_SEQ: AtomicU64 = AtomicU64::new(0);
static TRACKED_TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Summary counts returned by [`sweep_stale_runner_artifacts`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StaleArtifactSweepReport {
    pub reaped_processes: usize,
    pub unmounted_overlays: usize,
    pub removed_temp_dirs: usize,
    pub removed_socket_dirs: usize,
}

impl StaleArtifactSweepReport {
    /// Returns `true` when at least one orphaned process, mount, temp dir, or socket dir was reaped.
    pub fn any_reaped(&self) -> bool {
        self.reaped_processes > 0
            || self.unmounted_overlays > 0
            || self.removed_temp_dirs > 0
            || self.removed_socket_dirs > 0
    }
}

/// Owner process identity recorded inside runner-owned temp directories to guard against PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerPidMarker {
    pub owner_pid: u32,
    pub owner_starttime: Option<u64>,
}

/// Tracked child-process identity stored in a per-UID `0700` directory so orphans left by `SIGKILL`
/// can be reaped safely without killing reused PIDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrackedChildRecord {
    pub owner_pid: u32,
    pub owner_starttime: Option<u64>,
    pub child_pid: u32,
    pub child_starttime: Option<u64>,
    pub is_pgid: bool,
}

/// Removes a directory tree, restoring owner write permissions on `PermissionDenied` (for example
/// read-only `go-mod` caches `0444`/`0555` or read-only Cargo seeds) without following symlinks.
pub fn remove_dir_all_writable(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
        Err(e) => return Err(e),
    }

    #[cfg(unix)]
    restore_owner_write_bits(path, 0);

    match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Drops a [`tempfile::TempDir`] via [`remove_dir_all_writable`] so read-only trees do not leak.
pub fn remove_tempdir_writable(dir: tempfile::TempDir) {
    let path = dir.keep();
    if let Err(err) = remove_dir_all_writable(&path) {
        tracing::debug!(
            path = %path.display(),
            error = %err,
            "failed removing temporary directory"
        );
    }
}

/// Wrapper around [`tempfile::TempDir`] whose `Drop` restores owner write bits before removal
/// so read-only trees (such as Go module caches or Cargo seeds) never leak on exit or unwind.
#[derive(Debug)]
pub struct WritableTempDir {
    dir: Option<tempfile::TempDir>,
    path: PathBuf,
}

impl WritableTempDir {
    /// Wraps `dir` so it is cleaned up via [`remove_tempdir_writable`] on drop.
    pub fn new(dir: tempfile::TempDir) -> Self {
        let path = dir.path().to_path_buf();
        Self {
            dir: Some(dir),
            path,
        }
    }

    /// Returns the path to the underlying temporary directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WritableTempDir {
    fn drop(&mut self) {
        if let Some(dir) = self.dir.take() {
            remove_tempdir_writable(dir);
        }
    }
}

#[cfg(unix)]
pub(crate) fn current_euid() -> u32 {
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn restore_owner_write_bits(path: &Path, depth: usize) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if depth > MAX_CHMOD_DEPTH {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return;
    }
    let euid = current_euid();
    if meta.uid() != euid {
        return;
    }
    let mode = meta.permissions().mode();
    if ft.is_dir() {
        if (mode & 0o700) != 0o700 {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | 0o700));
        }
        let Ok(entries) = std::fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            restore_owner_write_bits(&entry.path(), depth + 1);
        }
    } else if ft.is_file() && (mode & 0o200) == 0 {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | 0o200));
    }
}

/// Parses the process state character (field 3) from a Linux `/proc/<pid>/stat` line.
pub fn parse_proc_stat_state(stat: &str) -> Option<char> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().next()?.chars().next()
}

/// Parses the process `starttime` clock ticks (field 22) from a Linux `/proc/<pid>/stat` line.
pub fn parse_proc_stat_starttime(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(19)?.parse::<u64>().ok()
}

fn read_proc_stat_for_pid(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Reads the current process's `/proc/<pid>/stat` `starttime` on Linux (`None` elsewhere).
pub fn proc_starttime_for_pid(pid: u32) -> Option<u64> {
    let stat = read_proc_stat_for_pid(pid)?;
    parse_proc_stat_starttime(&stat)
}

#[cfg(unix)]
fn is_pid_alive_with_starttime(pid: u32, expected_starttime: Option<u64>) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let Some(stat) = read_proc_stat_for_pid(pid) else {
            return false;
        };
        if parse_proc_stat_state(&stat) == Some('Z') {
            return false;
        }
        if let Some(expected) = expected_starttime {
            return parse_proc_stat_starttime(&stat) == Some(expected);
        }
        true
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = expected_starttime;
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: signal 0 only checks process existence without delivering a signal.
        let rc = unsafe { libc::kill(raw_pid, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

#[cfg(not(unix))]
fn is_pid_alive_with_starttime(_pid: u32, _expected_starttime: Option<u64>) -> bool {
    false
}

/// Returns `true` when the owning process recorded in `marker` is still running.
pub fn is_owner_marker_alive(marker: &OwnerPidMarker) -> bool {
    is_pid_alive_with_starttime(marker.owner_pid, marker.owner_starttime)
}

fn format_owner_marker(marker: &OwnerPidMarker) -> String {
    match marker.owner_starttime {
        Some(st) => format!("owner_pid={}\nowner_starttime={st}\n", marker.owner_pid),
        None => format!("owner_pid={}\n", marker.owner_pid),
    }
}

fn parse_owner_marker(raw: &str) -> Option<OwnerPidMarker> {
    let mut owner_pid = None;
    let mut owner_starttime = None;
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "owner_pid" => owner_pid = v.trim().parse::<u32>().ok().filter(|&p| p > 0),
            "owner_starttime" => owner_starttime = v.trim().parse::<u64>().ok(),
            _ => {}
        }
    }
    Some(OwnerPidMarker {
        owner_pid: owner_pid?,
        owner_starttime,
    })
}

/// Writes `.sumex-owner-pid` inside `dir` with the current process PID and Linux `starttime`.
pub fn write_owner_pid_marker(dir: &Path) {
    let marker = OwnerPidMarker {
        owner_pid: std::process::id(),
        owner_starttime: proc_starttime_for_pid(std::process::id()),
    };
    let path = dir.join(OWNER_PID_MARKER_FILE);
    let _ = std::fs::write(path, format_owner_marker(&marker));
}

fn read_owner_pid_marker(dir: &Path) -> Option<OwnerPidMarker> {
    let path = dir.join(OWNER_PID_MARKER_FILE);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    parse_owner_marker(&raw)
}

/// Returns `true` when `dir` carries a `.sumex-owner-pid` marker whose owning process is alive.
pub(crate) fn is_dir_owner_marker_alive(dir: &Path) -> bool {
    read_owner_pid_marker(dir).is_some_and(|marker| is_owner_marker_alive(&marker))
}

fn format_tracked_child_record(rec: &TrackedChildRecord) -> String {
    let mut out = format!(
        "owner_pid={}\nchild_pid={}\nis_pgid={}\n",
        rec.owner_pid,
        rec.child_pid,
        if rec.is_pgid { "1" } else { "0" }
    );
    if let Some(st) = rec.owner_starttime {
        out.push_str(&format!("owner_starttime={st}\n"));
    }
    if let Some(st) = rec.child_starttime {
        out.push_str(&format!("child_starttime={st}\n"));
    }
    out
}

fn parse_tracked_child_record(raw: &str) -> Option<TrackedChildRecord> {
    let mut owner_pid = None;
    let mut owner_starttime = None;
    let mut child_pid = None;
    let mut child_starttime = None;
    let mut is_pgid = false;
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "owner_pid" => owner_pid = v.parse::<u32>().ok().filter(|&p| p > 0),
            "owner_starttime" => owner_starttime = v.parse::<u64>().ok(),
            "child_pid" => child_pid = v.parse::<u32>().ok().filter(|&p| p > 0),
            "child_starttime" => child_starttime = v.parse::<u64>().ok(),
            "is_pgid" => is_pgid = v == "1" || v.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    Some(TrackedChildRecord {
        owner_pid: owner_pid?,
        owner_starttime,
        child_pid: child_pid?,
        child_starttime,
        is_pgid,
    })
}

/// Tracked temporary snapshot directory identity stored in a per-UID `0700` directory so
/// `sumex-svc-snap-*` directories outside `/tmp` can be reaped safely after `SIGKILL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedTempDirRecord {
    pub owner_pid: u32,
    pub owner_starttime: Option<u64>,
    pub dir_path: PathBuf,
}

fn format_tracked_temp_dir_record(rec: &TrackedTempDirRecord) -> String {
    let mut out = format!("owner_pid={}\n", rec.owner_pid);
    if let Some(st) = rec.owner_starttime {
        out.push_str(&format!("owner_starttime={st}\n"));
    }
    out.push_str(&format!("dir_path={}\n", rec.dir_path.to_string_lossy()));
    out
}

fn parse_tracked_temp_dir_record(raw: &str) -> Option<TrackedTempDirRecord> {
    let mut owner_pid = None;
    let mut owner_starttime = None;
    let mut dir_path = None;
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "owner_pid" => owner_pid = v.trim().parse::<u32>().ok().filter(|&p| p > 0),
            "owner_starttime" => owner_starttime = v.trim().parse::<u64>().ok(),
            "dir_path" if !v.is_empty() && !v.contains('\0') => {
                dir_path = Some(PathBuf::from(v));
            }
            _ => {}
        }
    }
    Some(TrackedTempDirRecord {
        owner_pid: owner_pid?,
        owner_starttime,
        dir_path: dir_path?,
    })
}

fn default_private_tracking_dir(prefix: &str) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        let euid = current_euid();
        let dir = PathBuf::from(format!("/tmp/{prefix}{euid}"));
        if let Ok(meta) = std::fs::symlink_metadata(&dir) {
            if !meta.file_type().is_dir() || meta.uid() != euid {
                return None;
            }
            if (meta.permissions().mode() & 0o077) != 0 {
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            }
            return Some(dir);
        }
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => Some(dir),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let meta = std::fs::symlink_metadata(&dir).ok()?;
                (meta.file_type().is_dir() && meta.uid() == euid).then_some(dir)
            }
            Err(_) => None,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = prefix;
        None
    }
}

pub(crate) fn default_pid_tracking_dir() -> Option<PathBuf> {
    default_private_tracking_dir(TRACKED_CHILD_DIR_PREFIX)
}

fn default_temp_dir_tracking_dir() -> Option<PathBuf> {
    default_private_tracking_dir(TRACKED_TEMP_DIR_PREFIX)
}

/// RAII marker file recording an active `sumex-svc-snap-*` directory (including those placed
/// outside `/tmp` for same-filesystem CoW reflinks) so a startup/periodic reaper can clean it up
/// if this process dies with `SIGKILL`.
pub struct TrackedTempDirGuard {
    marker_path: Option<PathBuf>,
}

impl TrackedTempDirGuard {
    /// Registers `dir_path` under the private per-UID tracking directory.
    pub fn register(dir_path: &Path) -> Option<Self> {
        let tracking_dir = default_temp_dir_tracking_dir()?;
        Self::register_in(&tracking_dir, dir_path)
    }

    /// Registers `dir_path` inside an explicit tracking directory (primarily for tests).
    pub fn register_in(tracking_dir: &Path, dir_path: &Path) -> Option<Self> {
        let raw_path = dir_path.to_str()?;
        if !dir_path.is_absolute()
            || raw_path.contains('\n')
            || raw_path.contains('\r')
            || raw_path.contains('\0')
        {
            return None;
        }
        let owner_pid = std::process::id();
        let rec = TrackedTempDirRecord {
            owner_pid,
            owner_starttime: proc_starttime_for_pid(owner_pid),
            dir_path: dir_path.to_path_buf(),
        };
        let seq = TRACKED_TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let marker_path = tracking_dir.join(format!("dir-{owner_pid}-{seq}.dir"));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write as _;
        let mut file = opts.open(&marker_path).ok()?;
        if file
            .write_all(format_tracked_temp_dir_record(&rec).as_bytes())
            .is_err()
        {
            let _ = std::fs::remove_file(&marker_path);
            return None;
        }
        Some(Self {
            marker_path: Some(marker_path),
        })
    }

    /// Explicitly removes the tracking marker (after the directory has been cleaned up).
    pub fn clear(mut self) {
        if let Some(path) = self.marker_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for TrackedTempDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.marker_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn sweep_stale_tracked_temp_dirs_with_env(
    tracking_dir: &Path,
    _min_age: Duration,
    mounted_work_roots: &HashSet<PathBuf>,
    active_tmpdir: Option<&std::ffi::OsStr>,
    active_sccache_uds: Option<&std::ffi::OsStr>,
) -> usize {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let Ok(dir_meta) = std::fs::symlink_metadata(tracking_dir) else {
            return 0;
        };
        if !dir_meta.file_type().is_dir() || dir_meta.uid() != current_euid() {
            return 0;
        }
        let Ok(entries) = std::fs::read_dir(tracking_dir) else {
            return 0;
        };
        let mut removed = 0usize;
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().ends_with(".dir") {
                continue;
            }
            let marker_path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&marker_path) else {
                continue;
            };
            if !meta.file_type().is_file() || meta.uid() != current_euid() {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&marker_path) else {
                continue;
            };
            let Some(rec) = parse_tracked_temp_dir_record(&raw) else {
                let _ = std::fs::remove_file(&marker_path);
                continue;
            };
            if is_pid_alive_with_starttime(rec.owner_pid, rec.owner_starttime) {
                continue;
            }
            let target = &rec.dir_path;
            let valid_name = target
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(TRACKED_SVC_SNAP_PREFIX));
            if !target.is_absolute() || !valid_name {
                let _ = std::fs::remove_file(&marker_path);
                continue;
            }
            if mounted_work_roots.contains(target)
                || is_active_env_dir_with(target, active_tmpdir, active_sccache_uds)
            {
                continue;
            }
            let target_meta = match std::fs::symlink_metadata(target) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    let _ = std::fs::remove_file(&marker_path);
                    continue;
                }
                Err(_) => continue,
            };
            if !target_meta.file_type().is_dir() || target_meta.uid() != current_euid() {
                let _ = std::fs::remove_file(&marker_path);
                continue;
            }
            if is_dir_owner_marker_alive(target) {
                continue;
            }
            if remove_dir_all_writable(target).is_ok() {
                let _ = std::fs::remove_file(&marker_path);
                removed = removed.saturating_add(1);
            }
        }
        removed
    }
    #[cfg(not(unix))]
    {
        let _ = (
            tracking_dir,
            mounted_work_roots,
            active_tmpdir,
            active_sccache_uds,
        );
        0
    }
}

/// Removes stale `sumex-svc-snap-*` directories recorded under `tracking_dir` whose owners exited.
pub fn sweep_stale_tracked_temp_dirs_in(
    tracking_dir: &Path,
    min_age: Duration,
    mounted_work_roots: &HashSet<PathBuf>,
) -> usize {
    sweep_stale_tracked_temp_dirs_with_env(
        tracking_dir,
        min_age,
        mounted_work_roots,
        std::env::var_os("TMPDIR").as_deref(),
        std::env::var_os("SCCACHE_SERVER_UDS").as_deref(),
    )
}

/// Removes stale `sumex-svc-snap-*` directories recorded in the default per-UID tracking directory.
pub fn sweep_stale_tracked_temp_dirs(
    min_age: Duration,
    mounted_work_roots: &HashSet<PathBuf>,
) -> usize {
    let Some(dir) = default_temp_dir_tracking_dir() else {
        return 0;
    };
    sweep_stale_tracked_temp_dirs_in(&dir, min_age, mounted_work_roots)
}

fn sanitize_tracking_kind(kind: &str) -> String {
    let mut out = String::with_capacity(kind.len().min(24));
    for ch in kind.chars() {
        if out.len() >= 24 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "child".to_string()
    } else {
        out
    }
}

/// RAII marker file recording a spawned child process (or process group) so a startup/periodic
/// reaper can terminate it if this process is killed with `SIGKILL`.
pub struct TrackedChildGuard {
    marker_path: Option<PathBuf>,
}

impl TrackedChildGuard {
    /// Registers `child_pid` under the private per-UID tracking directory.
    pub fn register(kind: &str, child_pid: u32, is_pgid: bool) -> Option<Self> {
        let dir = default_pid_tracking_dir()?;
        Self::register_in(&dir, kind, child_pid, is_pgid)
    }

    /// Registers `child_pid` inside an explicit directory (primarily for tests).
    pub fn register_in(dir: &Path, kind: &str, child_pid: u32, is_pgid: bool) -> Option<Self> {
        if child_pid <= 1 {
            return None;
        }
        let owner_pid = std::process::id();
        let rec = TrackedChildRecord {
            owner_pid,
            owner_starttime: proc_starttime_for_pid(owner_pid),
            child_pid,
            child_starttime: proc_starttime_for_pid(child_pid),
            is_pgid,
        };
        let seq = TRACKED_CHILD_SEQ.fetch_add(1, Ordering::Relaxed);
        let safe_kind = sanitize_tracking_kind(kind);
        let marker_path = dir.join(format!("{safe_kind}-{owner_pid}-{child_pid}-{seq}.pid"));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write as _;
        let mut file = opts.open(&marker_path).ok()?;
        if file
            .write_all(format_tracked_child_record(&rec).as_bytes())
            .is_err()
        {
            let _ = std::fs::remove_file(&marker_path);
            return None;
        }
        Some(Self {
            marker_path: Some(marker_path),
        })
    }

    /// Explicitly removes the tracking marker (for example after the child has been waited on).
    pub fn clear(mut self) {
        if let Some(path) = self.marker_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for TrackedChildGuard {
    fn drop(&mut self) {
        if let Some(path) = self.marker_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(unix)]
fn process_owned_by_current_euid(pid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;

    #[cfg(target_os = "linux")]
    {
        std::fs::metadata(format!("/proc/{pid}"))
            .map(|m| m.uid() == current_euid())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        true
    }
}

/// Parsed subset of a Linux `/proc/<pid>/stat` line used for descendant process-tree teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcTreeEntry {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub starttime: u64,
    pub state: char,
}

/// Descendant process groups and individual `(pid, starttime)` pairs collected from a snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DescendantTargets {
    pub pgids: Vec<u32>,
    pub pids: Vec<(u32, u64)>,
}

/// Parses `(pid, ppid, pgid, starttime, state)` from a Linux `/proc/<pid>/stat` line,
/// safely handling `comm` names that contain spaces or nested parentheses.
pub fn parse_proc_stat_entry(stat: &str) -> Option<ProcTreeEntry> {
    let (pid_raw, _) = stat.split_once('(')?;
    let pid = pid_raw.trim().parse::<u32>().ok().filter(|&p| p > 0)?;
    let (_, rest) = stat.rsplit_once(')')?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    let pgid = fields.next()?.parse::<u32>().ok()?;
    let starttime = fields.nth(16)?.parse::<u64>().ok()?;
    Some(ProcTreeEntry {
        pid,
        ppid,
        pgid,
        starttime,
        state,
    })
}

/// Collects all descendant process groups and individual `(pid, starttime)` targets under
/// `(root_pid, root_pgid)` while strictly protecting `self_pid`, its ancestors, `self_pgid`,
/// PID `<= 1`, zombies, and any PGID shared with an unrelated living process.
pub fn collect_descendant_targets(
    entries: &[ProcTreeEntry],
    root_pid: u32,
    root_pgid: u32,
    self_pid: u32,
    self_pgid: u32,
) -> DescendantTargets {
    let mut by_pid: HashMap<u32, ProcTreeEntry> = HashMap::with_capacity(entries.len());
    let mut children_by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut total_pgid_counts: HashMap<u32, usize> = HashMap::new();

    for &entry in entries {
        by_pid.insert(entry.pid, entry);
        children_by_ppid
            .entry(entry.ppid)
            .or_default()
            .push(entry.pid);
        if entry.state != 'Z' {
            *total_pgid_counts.entry(entry.pgid).or_insert(0) += 1;
        }
    }

    let mut protected_pids: HashSet<u32> = HashSet::new();
    let mut cur = self_pid;
    let max_steps = entries.len().saturating_add(1);
    for _ in 0..max_steps {
        if cur == 0 || !protected_pids.insert(cur) {
            break;
        }
        let Some(entry) = by_pid.get(&cur) else {
            break;
        };
        cur = entry.ppid;
    }

    let mut visited: HashSet<u32> = HashSet::new();
    let mut order: Vec<ProcTreeEntry> = Vec::new();
    let mut queue: VecDeque<u32> = VecDeque::new();

    if root_pid > 1
        && !protected_pids.contains(&root_pid)
        && by_pid.contains_key(&root_pid)
        && visited.insert(root_pid)
    {
        queue.push_back(root_pid);
    }
    if root_pgid > 1 && root_pgid != self_pgid && !protected_pids.contains(&root_pgid) {
        for &entry in entries {
            if entry.pgid == root_pgid
                && entry.pid > 1
                && !protected_pids.contains(&entry.pid)
                && visited.insert(entry.pid)
            {
                queue.push_back(entry.pid);
            }
        }
    }

    while let Some(pid) = queue.pop_front() {
        if let Some(&entry) = by_pid.get(&pid) {
            order.push(entry);
        }
        if let Some(children) = children_by_ppid.get(&pid) {
            for &child_pid in children {
                if child_pid > 1
                    && !protected_pids.contains(&child_pid)
                    && visited.insert(child_pid)
                {
                    queue.push_back(child_pid);
                }
            }
        }
    }

    let mut desc_pgid_counts: HashMap<u32, usize> = HashMap::new();
    for entry in &order {
        if entry.state != 'Z' {
            *desc_pgid_counts.entry(entry.pgid).or_insert(0) += 1;
        }
    }

    let mut pgids: Vec<u32> = Vec::new();
    let mut seen_pgids: HashSet<u32> = HashSet::new();
    let mut pids: Vec<(u32, u64)> = Vec::new();

    for entry in order.iter().rev() {
        let pg = entry.pgid;
        if pg > 1
            && pg != self_pgid
            && !protected_pids.contains(&pg)
            && (pg == root_pgid
                || visited.contains(&pg)
                || desc_pgid_counts.get(&pg) == total_pgid_counts.get(&pg))
            && seen_pgids.insert(pg)
        {
            pgids.push(pg);
        }
        if entry.pid > 1 && entry.state != 'Z' && !protected_pids.contains(&entry.pid) {
            pids.push((entry.pid, entry.starttime));
        }
    }

    DescendantTargets { pgids, pids }
}

/// Appends unique PGIDs and `(pid, starttime)` targets from `extra` into `base`, preserving order.
pub fn merge_descendant_targets(base: &mut DescendantTargets, extra: DescendantTargets) {
    for pg in extra.pgids {
        if !base.pgids.contains(&pg) {
            base.pgids.push(pg);
        }
    }
    for pair in extra.pids {
        if !base.pids.contains(&pair) {
            base.pids.push(pair);
        }
    }
}

#[cfg(unix)]
fn snapshot_owned_proc_tree() -> Vec<ProcTreeEntry> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;

        let euid = current_euid();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let proc_dir = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&proc_dir) else {
                continue;
            };
            if !meta.file_type().is_dir() || meta.uid() != euid {
                continue;
            }
            let Ok(stat) = std::fs::read_to_string(proc_dir.join("stat")) else {
                continue;
            };
            if let Some(parsed) = parse_proc_stat_entry(&stat) {
                out.push(parsed);
            }
        }
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

#[cfg(unix)]
const MAX_DIAG_CMDLINE_CHARS: usize = 160;
#[cfg(unix)]
const MAX_PROC_CMDLINE_READ_BYTES: usize = 4096;

/// Redacts `scheme://userinfo@host` credentials from URLs while leaving all other text intact.
pub(crate) fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rest) = input.get(cursor..) {
        let Some(rel_sep) = rest.find("://") else {
            out.push_str(rest);
            break;
        };
        let after_sep = cursor + rel_sep + 3;
        let Some(prefix) = input.get(cursor..after_sep) else {
            break;
        };
        out.push_str(prefix);
        let Some(after) = input.get(after_sep..) else {
            break;
        };
        let auth_len = after
            .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_ascii_whitespace())
            .unwrap_or(after.len());
        let authority = after.get(..auth_len).unwrap_or("");
        if let Some((_, host)) = authority.rsplit_once('@') {
            out.push_str("[REDACTED]@");
            out.push_str(host);
        } else {
            out.push_str(authority);
        }
        cursor = after_sep + auth_len;
    }
    out
}

#[cfg(unix)]
fn sanitize_diag_field(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Formats a single active process diagnostic line with control chars stripped, URL userinfo
/// redacted, and cmdline bounded to `MAX_DIAG_CMDLINE_CHARS` characters.
#[cfg(unix)]
pub(crate) fn format_active_process_line(
    pid: u32,
    comm: &str,
    cmdline_bytes: &[u8],
    wchan: Option<&str>,
) -> String {
    let comm_clean = sanitize_diag_field(comm);
    let comm_label = if comm_clean.is_empty() {
        "?"
    } else {
        comm_clean.as_str()
    };
    let bounded = cmdline_bytes
        .get(..MAX_PROC_CMDLINE_READ_BYTES)
        .unwrap_or(cmdline_bytes);
    let args: Vec<String> = bounded
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| {
            let raw = String::from_utf8_lossy(part);
            redact_url_userinfo(&sanitize_diag_field(&raw))
        })
        .filter(|s| !s.is_empty())
        .collect();
    let mut cmdline = args.join(" ");
    if cmdline.chars().count() > MAX_DIAG_CMDLINE_CHARS {
        let keep = MAX_DIAG_CMDLINE_CHARS.saturating_sub(3);
        let mut truncated: String = cmdline.chars().take(keep).collect();
        truncated.push_str("...");
        cmdline = truncated;
    }
    let wchan_clean = wchan
        .map(sanitize_diag_field)
        .filter(|w| !w.is_empty() && w != "0");
    let mut line = format!("pid={pid} ({comm_label})");
    if let Some(w) = wchan_clean {
        line.push_str(&format!(" [wchan={w}]"));
    }
    if !cmdline.is_empty() {
        line.push_str(&format!(": {cmdline}"));
    }
    line
}

/// Snapshots bounded diagnostic lines for `root_pid` and its same-UID descendants on Linux.
/// Never reads `/proc/*/environ`.
#[cfg(unix)]
pub(crate) fn snapshot_active_process_diagnostics(
    root_pid: u32,
    root_pgid: u32,
    max_entries: usize,
) -> Vec<String> {
    if max_entries == 0 {
        return Vec::new();
    }
    #[cfg(target_os = "linux")]
    {
        let targets = snapshot_descendant_targets(root_pid, root_pgid);
        let mut desc_pids: Vec<u32> = targets
            .pids
            .into_iter()
            .map(|(pid, _)| pid)
            .filter(|&pid| pid != root_pid)
            .collect();
        desc_pids.sort_unstable();
        desc_pids.dedup();
        let mut candidate_pids = Vec::with_capacity(1 + desc_pids.len());
        candidate_pids.push(root_pid);
        candidate_pids.extend(desc_pids);
        candidate_pids.truncate(max_entries);

        let mut out = Vec::new();
        for pid in candidate_pids {
            if !process_owned_by_current_euid(pid) {
                continue;
            }
            let Some(comm) = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok() else {
                continue;
            };
            let Some(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")).ok() else {
                continue;
            };
            let wchan_opt = std::fs::read_to_string(format!("/proc/{pid}/wchan")).ok();
            out.push(format_active_process_line(
                pid,
                &comm,
                &cmdline,
                wchan_opt.as_deref(),
            ));
        }
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (root_pid, root_pgid);
        Vec::new()
    }
}

#[cfg(unix)]
pub(crate) fn snapshot_descendant_targets(root_pid: u32, root_pgid: u32) -> DescendantTargets {
    let entries = snapshot_owned_proc_tree();
    if entries.is_empty() {
        return DescendantTargets::default();
    }
    // SAFETY: `getpgrp` takes no arguments and cannot fail.
    let self_pgid = u32::try_from(unsafe { libc::getpgrp() }).unwrap_or(0);
    collect_descendant_targets(&entries, root_pid, root_pgid, std::process::id(), self_pgid)
}

#[cfg(unix)]
pub(crate) fn signal_descendant_targets(targets: &DescendantTargets, sig: libc::c_int) {
    for &pg in &targets.pgids {
        let Ok(raw_pg) = libc::pid_t::try_from(pg) else {
            continue;
        };
        if raw_pg <= 1 {
            continue;
        }
        // SAFETY: `raw_pg` is verified > 1 and excludes `self_pgid`, init, and unrelated groups.
        unsafe {
            let _ = libc::kill(-raw_pg, sig);
        }
    }
    for &(pid, starttime) in &targets.pids {
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            continue;
        };
        if raw_pid <= 1 {
            continue;
        }
        if is_pid_alive_with_starttime(pid, Some(starttime)) && process_owned_by_current_euid(pid) {
            // SAFETY: `raw_pid` is verified > 1 and matched current effective UID and starttime.
            unsafe {
                let _ = libc::kill(raw_pid, sig);
            }
        }
    }
}

#[cfg(unix)]
fn send_signal_to_tracked_child(rec: &TrackedChildRecord, sig: libc::c_int) {
    let Ok(raw_pid) = libc::pid_t::try_from(rec.child_pid) else {
        return;
    };
    if raw_pid <= 1 {
        return;
    }
    let target = if rec.is_pgid { -raw_pid } else { raw_pid };
    // SAFETY: `target` is verified > 1 (or < -1 for process group) and matched owner UID + starttime.
    let rc = unsafe { libc::kill(target, sig) };
    if rc != 0 && rec.is_pgid {
        // Fallback to direct PID if the child is no longer a process-group leader.
        // SAFETY: `raw_pid` is verified > 1 and matched current effective UID and starttime.
        unsafe {
            let _ = libc::kill(raw_pid, sig);
        }
    }
}

/// Reaps orphaned children tracked in `pid_dir` whose owning process has exited.
pub fn sweep_stale_tracked_children_in(pid_dir: &Path) -> usize {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let Ok(dir_meta) = std::fs::symlink_metadata(pid_dir) else {
            return 0;
        };
        if !dir_meta.file_type().is_dir() || dir_meta.uid() != current_euid() {
            return 0;
        }
        let Ok(entries) = std::fs::read_dir(pid_dir) else {
            return 0;
        };
        let mut reaped = 0usize;
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().ends_with(".pid") {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() || meta.uid() != current_euid() {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Some(rec) = parse_tracked_child_record(&raw) else {
                let _ = std::fs::remove_file(&path);
                continue;
            };
            if is_pid_alive_with_starttime(rec.owner_pid, rec.owner_starttime) {
                continue;
            }
            let child_matches = is_pid_alive_with_starttime(rec.child_pid, rec.child_starttime)
                && process_owned_by_current_euid(rec.child_pid);
            if child_matches {
                let mut descendants = snapshot_descendant_targets(rec.child_pid, rec.child_pid);
                send_signal_to_tracked_child(&rec, libc::SIGTERM);
                signal_descendant_targets(&descendants, libc::SIGTERM);
                let deadline = std::time::Instant::now() + Duration::from_millis(150);
                while std::time::Instant::now() < deadline {
                    if !is_pid_alive_with_starttime(rec.child_pid, rec.child_starttime) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                let extra = snapshot_descendant_targets(rec.child_pid, rec.child_pid);
                merge_descendant_targets(&mut descendants, extra);
                if is_pid_alive_with_starttime(rec.child_pid, rec.child_starttime)
                    && process_owned_by_current_euid(rec.child_pid)
                {
                    send_signal_to_tracked_child(&rec, libc::SIGKILL);
                }
                signal_descendant_targets(&descendants, libc::SIGKILL);
                reaped = reaped.saturating_add(1);
            }
            let _ = std::fs::remove_file(&path);
        }
        reaped
    }
    #[cfg(not(unix))]
    {
        let _ = pid_dir;
        0
    }
}

/// Reaps orphaned children tracked in the default per-UID tracking directory.
pub fn sweep_stale_tracked_children() -> usize {
    let Some(dir) = default_pid_tracking_dir() else {
        return 0;
    };
    sweep_stale_tracked_children_in(&dir)
}

fn unescape_mountinfo_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Candidate overlay mount parsed from `/proc/self/mountinfo`: `(work_root, merged_dir, is_legacy_tmp)`.
pub fn parse_proc_mountinfo_sumex_overlays(mountinfo: &str) -> Vec<(PathBuf, PathBuf, bool)> {
    let mut out = Vec::new();
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let Some(fstype) = right.split_whitespace().next() else {
            continue;
        };
        if fstype != "fuse.fuse-overlayfs" && fstype != "overlay" {
            continue;
        }
        let Some(raw_mp) = left.split_whitespace().nth(4) else {
            continue;
        };
        let mp = PathBuf::from(unescape_mountinfo_path(raw_mp));
        if mp.file_name().and_then(|n| n.to_str()) != Some("merged") {
            continue;
        }
        let Some(work_root) = mp.parent().map(Path::to_path_buf) else {
            continue;
        };
        let Some(root_name) = work_root.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if root_name.starts_with("sumex-ovl-") {
            out.push((work_root, mp, false));
        } else if root_name.starts_with(".tmp") && work_root.parent() == Some(Path::new("/tmp")) {
            out.push((work_root, mp, true));
        }
    }
    out
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

fn is_stale_dir_for_reap(work_root: &Path, min_age: Duration) -> bool {
    if let Some(marker) = read_owner_pid_marker(work_root) {
        return !is_owner_marker_alive(&marker);
    }
    std::fs::symlink_metadata(work_root)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|mtime| mtime.elapsed().ok())
        .is_some_and(|age| age >= min_age)
}

/// Unmounts and removes stale Sumex overlay mounts listed in `mountinfo`, skipping live owners
/// and mounts not owned by the current effective UID.
pub fn sweep_stale_overlay_mounts_with(
    mountinfo: &str,
    min_age: Duration,
    mut unmount_fn: impl FnMut(&Path) -> bool,
) -> usize {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    let mut unmounted = 0usize;
    for (work_root, merged_dir, is_legacy_tmp) in parse_proc_mountinfo_sumex_overlays(mountinfo) {
        let Ok(meta) = std::fs::symlink_metadata(&work_root) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        #[cfg(unix)]
        if meta.uid() != current_euid() {
            continue;
        }
        if is_legacy_tmp
            && (!is_real_dir(&work_root.join("upper")) || !is_real_dir(&work_root.join("work")))
        {
            continue;
        }
        if !is_stale_dir_for_reap(&work_root, min_age) {
            continue;
        }
        if unmount_fn(&merged_dir) {
            let _ = remove_dir_all_writable(&work_root);
            unmounted = unmounted.saturating_add(1);
        }
    }
    unmounted
}

fn read_current_mountinfo() -> String {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        String::new()
    }
}

/// Unmounts and removes orphaned `sumex-ovl-*` (and legacy `/tmp/.tmp*` overlay) mounts owned by
/// the current UID.
pub fn sweep_stale_overlay_mounts(min_age: Duration) -> usize {
    let mountinfo = read_current_mountinfo();
    if mountinfo.is_empty() {
        return 0;
    }
    sweep_stale_overlay_mounts_with(&mountinfo, min_age, |merged_dir| {
        crate::overlay::unmount_overlay_path(crate::OverlayBackend::FuseOverlayfs, merged_dir)
    })
}

fn has_stale_temp_prefix(name: &str) -> bool {
    STALE_TEMP_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn is_active_env_dir_with(
    dir: &Path,
    active_tmpdir: Option<&std::ffi::OsStr>,
    active_sccache_uds: Option<&std::ffi::OsStr>,
) -> bool {
    if active_tmpdir
        .filter(|v| !v.is_empty())
        .is_some_and(|v| Path::new(v) == dir)
    {
        return true;
    }
    if active_sccache_uds
        .filter(|v| !v.is_empty())
        .is_some_and(|v| Path::new(v).starts_with(dir))
    {
        return true;
    }
    false
}

#[cfg(unix)]
fn is_live_socket_connect_error(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::WouldBlock | ErrorKind::PermissionDenied | ErrorKind::TimedOut
    )
}

fn is_live_sccache_socket_dir(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;

        let sock = dir.join("s.sock");
        let Ok(meta) = std::fs::symlink_metadata(&sock) else {
            return false;
        };
        if !meta.file_type().is_socket() {
            return false;
        }
        match std::os::unix::net::UnixStream::connect(&sock) {
            Ok(_) => true,
            Err(err) => is_live_socket_connect_error(err.kind()),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        false
    }
}

fn sweep_stale_temp_dirs_with_env(
    base_dir: &Path,
    min_age: Duration,
    mounted_work_roots: &HashSet<PathBuf>,
    active_tmpdir: Option<&std::ffi::OsStr>,
    active_sccache_uds: Option<&std::ffi::OsStr>,
) -> usize {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    let Ok(entries) = std::fs::read_dir(base_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !has_stale_temp_prefix(&name_str) {
            continue;
        }
        let path = entry.path();
        if mounted_work_roots.contains(&path)
            || is_active_env_dir_with(&path, active_tmpdir, active_sccache_uds)
        {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        #[cfg(unix)]
        if meta.uid() != current_euid() {
            continue;
        }
        if name_str.starts_with("sxsc-") && is_live_sccache_socket_dir(&path) {
            continue;
        }
        if !is_stale_dir_for_reap(&path, min_age) {
            continue;
        }
        if remove_dir_all_writable(&path).is_ok() {
            removed = removed.saturating_add(1);
        }
    }
    removed
}

/// Removes stale Sumex temporary directories under `base_dir` owned by the current UID, skipping
/// directories whose owner process is alive, whose `merged` subdirectory is still mounted, that
/// match active `TMPDIR`/`SCCACHE_SERVER_UDS` env vars, or that host a live `sccache` socket.
pub fn sweep_stale_temp_dirs_in(
    base_dir: &Path,
    min_age: Duration,
    mounted_work_roots: &HashSet<PathBuf>,
) -> usize {
    sweep_stale_temp_dirs_with_env(
        base_dir,
        min_age,
        mounted_work_roots,
        std::env::var_os("TMPDIR").as_deref(),
        std::env::var_os("SCCACHE_SERVER_UDS").as_deref(),
    )
}

/// Reaps orphaned tracked processes, stale `fuse-overlayfs` mounts, stale Sumex temp directories,
/// and stale Firecracker socket directories owned by the current UID.
pub fn sweep_stale_runner_artifacts(min_age: Duration) -> StaleArtifactSweepReport {
    let reaped_processes = sweep_stale_tracked_children();
    let unmounted_overlays = sweep_stale_overlay_mounts(min_age);

    let mountinfo_after = read_current_mountinfo();
    let mounted_work_roots: HashSet<PathBuf> =
        parse_proc_mountinfo_sumex_overlays(&mountinfo_after)
            .into_iter()
            .map(|(root, _, _)| root)
            .collect();

    let mut removed_temp_dirs =
        sweep_stale_temp_dirs_in(Path::new("/tmp"), min_age, &mounted_work_roots);
    let env_tmp = std::env::temp_dir();
    if env_tmp != Path::new("/tmp") {
        removed_temp_dirs = removed_temp_dirs.saturating_add(sweep_stale_temp_dirs_in(
            &env_tmp,
            min_age,
            &mounted_work_roots,
        ));
    }
    removed_temp_dirs = removed_temp_dirs
        .saturating_add(sweep_stale_tracked_temp_dirs(min_age, &mounted_work_roots));
    let removed_socket_dirs = crate::firecracker::sweep_stale_socket_dirs(min_age);

    StaleArtifactSweepReport {
        reaped_processes,
        unmounted_overlays,
        removed_temp_dirs,
        removed_socket_dirs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn issue_419_remove_dir_all_writable_cleans_readonly_tree_without_touching_symlink_targets() {
        let outside = tempfile::tempdir().unwrap();
        let target_file = outside.path().join("outside-ro.txt");
        std::fs::write(&target_file, b"keep-me").unwrap();
        std::fs::set_permissions(&target_file, std::fs::Permissions::from_mode(0o444)).unwrap();

        let root = tempfile::tempdir().unwrap();
        let ro_root = root.path().join("go-mod");
        let nested = ro_root.join("pkg/mod/example.com@v1.0.0");
        std::fs::create_dir_all(&nested).unwrap();
        let ro_file = nested.join("go.mod");
        std::fs::write(&ro_file, b"module example.com\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target_file, nested.join("ext-link")).unwrap();

        std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::set_permissions(
            ro_root.join("pkg/mod"),
            std::fs::Permissions::from_mode(0o555),
        )
        .unwrap();
        std::fs::set_permissions(ro_root.join("pkg"), std::fs::Permissions::from_mode(0o555))
            .unwrap();
        std::fs::set_permissions(&ro_root, std::fs::Permissions::from_mode(0o555)).unwrap();

        remove_dir_all_writable(&ro_root).unwrap();
        assert!(!ro_root.exists());
        assert!(target_file.exists());
        assert_eq!(
            std::fs::metadata(&target_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444,
            "symlink target outside tree must not be chmod'd"
        );
        // Restore write permission on outside test fixture so TempDir drops cleanly.
        std::fs::set_permissions(&target_file, std::fs::Permissions::from_mode(0o644)).unwrap();

        // Missing path succeeds idempotently.
        remove_dir_all_writable(&ro_root).unwrap();

        // remove_tempdir_writable handles read-only TempDir contents.
        let td = tempfile::Builder::new()
            .prefix("sumex-ro-td-")
            .tempdir()
            .unwrap();
        let td_path = td.path().to_path_buf();
        let inner = td_path.join("ro");
        std::fs::create_dir_all(&inner).unwrap();
        let inner_file = inner.join("f");
        std::fs::write(&inner_file, b"x").unwrap();
        std::fs::set_permissions(&inner_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o555)).unwrap();
        remove_tempdir_writable(td);
        assert!(!td_path.exists());
    }

    #[test]
    fn issue_419_parses_proc_stat_with_parens_and_mountinfo_escapes() {
        let stat_sleep = "4242 (my (odd) comm) S 1 4242 4242 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 1 0 987654 12345 100";
        assert_eq!(parse_proc_stat_state(stat_sleep), Some('S'));
        assert_eq!(parse_proc_stat_starttime(stat_sleep), Some(987654));

        let stat_zombie =
            "4243 (gone) Z 1 4243 4243 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 111 0 0";
        assert_eq!(parse_proc_stat_state(stat_zombie), Some('Z'));
        assert_eq!(parse_proc_stat_starttime(stat_zombie), Some(111));

        let mountinfo = "\
101 25 0:50 / /tmp/sumex-ovl-abc/merged rw,nosuid - fuse.fuse-overlayfs fuse-overlayfs rw
102 25 0:51 / /tmp/.tmpXYZ/merged rw,nosuid - fuse.fuse-overlayfs fuse-overlayfs rw
103 25 0:52 / /tmp/sumex-ovl-space\\040dir/merged rw - overlay overlay rw
104 25 0:53 / /tmp/other-dir/merged rw - fuse.fuse-overlayfs fuse-overlayfs rw
105 25 0:54 / /tmp/sumex-ovl-not-merged/data rw - fuse.fuse-overlayfs fuse-overlayfs rw
106 25 0:55 / /tmp/sumex-ovl-ext4/merged rw - ext4 /dev/sda1 rw
";
        let parsed = parse_proc_mountinfo_sumex_overlays(mountinfo);
        assert_eq!(
            parsed,
            vec![
                (
                    PathBuf::from("/tmp/sumex-ovl-abc"),
                    PathBuf::from("/tmp/sumex-ovl-abc/merged"),
                    false,
                ),
                (
                    PathBuf::from("/tmp/.tmpXYZ"),
                    PathBuf::from("/tmp/.tmpXYZ/merged"),
                    true,
                ),
                (
                    PathBuf::from("/tmp/sumex-ovl-space dir"),
                    PathBuf::from("/tmp/sumex-ovl-space dir/merged"),
                    false,
                ),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn issue_419_sweep_stale_overlay_mounts_and_temp_dirs_respect_live_owners() {
        let base = tempfile::tempdir().unwrap();

        // 1. Live owner overlay dir must be skipped by both overlay reaper and temp dir reaper.
        let live_ovl = base.path().join("sumex-ovl-live");
        std::fs::create_dir_all(live_ovl.join("merged")).unwrap();
        write_owner_pid_marker(&live_ovl);

        // 2. Dead owner overlay dir must be reaped immediately even when min_age is huge.
        let mut exited = std::process::Command::new("true").spawn().unwrap();
        let dead_pid = exited.id();
        let _ = exited.wait().unwrap();
        let dead_ovl = base.path().join("sumex-ovl-dead");
        std::fs::create_dir_all(dead_ovl.join("merged")).unwrap();
        std::fs::write(
            dead_ovl.join(OWNER_PID_MARKER_FILE),
            format!("owner_pid={dead_pid}\nowner_starttime=1\n"),
        )
        .unwrap();

        // 3. Unmounted dir with dead owner containing read-only file is removed; mounted one is kept.
        let dead_ro = base.path().join("sumex-sandbox-tmp-ro");
        std::fs::create_dir_all(dead_ro.join("sub")).unwrap();
        let ro_f = dead_ro.join("sub/ro");
        std::fs::write(&ro_f, b"ro").unwrap();
        std::fs::set_permissions(&ro_f, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(dead_ro.join("sub"), std::fs::Permissions::from_mode(0o555))
            .unwrap();
        std::fs::write(
            dead_ro.join(OWNER_PID_MARKER_FILE),
            format!("owner_pid={dead_pid}\nowner_starttime=1\n"),
        )
        .unwrap();

        let still_mounted = base.path().join("sumex-ovl-mounted");
        std::fs::create_dir_all(still_mounted.join("merged")).unwrap();
        std::fs::write(
            still_mounted.join(OWNER_PID_MARKER_FILE),
            format!("owner_pid={dead_pid}\nowner_starttime=1\n"),
        )
        .unwrap();

        let mountinfo = format!(
            "1 2 0:1 / {} rw - fuse.fuse-overlayfs fuse-overlayfs rw\n\
             2 2 0:2 / {} rw - fuse.fuse-overlayfs fuse-overlayfs rw\n",
            live_ovl.join("merged").display(),
            dead_ovl.join("merged").display(),
        );
        let mut unmounted_targets = Vec::new();
        let count =
            sweep_stale_overlay_mounts_with(&mountinfo, Duration::from_secs(3600), |merged| {
                unmounted_targets.push(merged.to_path_buf());
                true
            });
        assert_eq!(count, 1);
        assert_eq!(unmounted_targets, vec![dead_ovl.join("merged")]);
        assert!(live_ovl.exists());
        assert!(!dead_ovl.exists());

        // If unmount fails, work_root must be preserved.
        let fail_ovl = base.path().join("sumex-ovl-fail");
        std::fs::create_dir_all(fail_ovl.join("merged")).unwrap();
        std::fs::write(
            fail_ovl.join(OWNER_PID_MARKER_FILE),
            format!("owner_pid={dead_pid}\nowner_starttime=1\n"),
        )
        .unwrap();
        let fail_mi = format!(
            "3 2 0:3 / {} rw - fuse.fuse-overlayfs fuse-overlayfs rw\n",
            fail_ovl.join("merged").display(),
        );
        assert_eq!(
            sweep_stale_overlay_mounts_with(&fail_mi, Duration::from_secs(0), |_| false),
            0
        );
        assert!(fail_ovl.exists());

        let mut mounted_set = HashSet::new();
        mounted_set.insert(still_mounted.clone());
        let swept = sweep_stale_temp_dirs_in(base.path(), Duration::from_secs(3600), &mounted_set);
        assert_eq!(swept, 2); // dead_ro + fail_ovl (not in mounted_set)
        assert!(!dead_ro.exists());
        assert!(live_ovl.exists());
        assert!(still_mounted.exists());

        // 4. Unmarked legacy `sxsc-*` dir with a live listening UDS socket MUST NOT be deleted;
        //    once the listener closes, it becomes eligible for sweeping.
        let sxsc_live = base.path().join("sxsc-live");
        std::fs::create_dir_all(&sxsc_live).unwrap();
        let sock_path = sxsc_live.join("s.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        std::fs::File::open(&sxsc_live)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(10))
            .unwrap();
        assert!(is_live_sccache_socket_dir(&sxsc_live));
        assert_eq!(
            sweep_stale_temp_dirs_in(base.path(), Duration::from_secs(0), &mounted_set),
            0
        );
        assert!(sxsc_live.exists());
        drop(listener);
        // Under parallel `cargo test`, sibling tests calling `fork()` can hold a brief
        // inherited reference to `listener`'s `SOCK_CLOEXEC` fd until `execve()` completes.
        let close_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while is_live_sccache_socket_dir(&sxsc_live) && std::time::Instant::now() < close_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!is_live_sccache_socket_dir(&sxsc_live));
        assert_eq!(
            sweep_stale_temp_dirs_in(base.path(), Duration::from_secs(0), &mounted_set),
            1
        );
        assert!(!sxsc_live.exists());
    }

    #[cfg(unix)]
    #[test]
    fn issue_419_active_env_dir_and_socket_probe_guards() {
        assert!(is_live_socket_connect_error(ErrorKind::WouldBlock));
        assert!(is_live_socket_connect_error(ErrorKind::PermissionDenied));
        assert!(is_live_socket_connect_error(ErrorKind::TimedOut));
        assert!(!is_live_socket_connect_error(ErrorKind::ConnectionRefused));
        assert!(!is_live_socket_connect_error(ErrorKind::NotFound));

        let base = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let external_sock = outside.path().join("external.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&external_sock).unwrap();

        // Missing s.sock -> false
        let sxsc_missing = base.path().join("sxsc-missing");
        std::fs::create_dir_all(&sxsc_missing).unwrap();
        assert!(!is_live_sccache_socket_dir(&sxsc_missing));

        // Regular file s.sock -> false
        let sxsc_file = base.path().join("sxsc-file");
        std::fs::create_dir_all(&sxsc_file).unwrap();
        std::fs::write(sxsc_file.join("s.sock"), b"not-a-socket").unwrap();
        assert!(!is_live_sccache_socket_dir(&sxsc_file));

        // Symlink s.sock pointing to a live external socket -> false (must not follow symlinks)
        let sxsc_symlink = base.path().join("sxsc-symlink");
        std::fs::create_dir_all(&sxsc_symlink).unwrap();
        std::os::unix::fs::symlink(&external_sock, sxsc_symlink.join("s.sock")).unwrap();
        assert!(!is_live_sccache_socket_dir(&sxsc_symlink));

        // Active TMPDIR and SCCACHE_SERVER_UDS skip stale matching dirs, ignore empty values,
        // and allow sweeping once unset or pointing elsewhere.
        let env_base = tempfile::tempdir().unwrap();
        let tmp_dir = env_base.path().join("sumex-sandbox-tmp-active");
        let uds_dir = env_base.path().join("sxsc-active");
        std::fs::create_dir_all(&tmp_dir).unwrap();
        std::fs::create_dir_all(&uds_dir).unwrap();
        let aged = std::time::SystemTime::now() - Duration::from_secs(10);
        std::fs::File::open(&tmp_dir)
            .unwrap()
            .set_modified(aged)
            .unwrap();
        std::fs::File::open(&uds_dir)
            .unwrap()
            .set_modified(aged)
            .unwrap();
        let uds_sock = uds_dir.join("s.sock");
        let empty = std::ffi::OsStr::new("");
        let other = outside.path().join("other");
        let mounted_set = HashSet::new();

        assert!(is_active_env_dir_with(
            &tmp_dir,
            Some(tmp_dir.as_os_str()),
            None
        ));
        assert!(is_active_env_dir_with(
            &uds_dir,
            None,
            Some(uds_sock.as_os_str())
        ));
        assert!(!is_active_env_dir_with(&tmp_dir, Some(empty), Some(empty)));
        assert!(!is_active_env_dir_with(
            &tmp_dir,
            Some(other.as_os_str()),
            Some(other.as_os_str())
        ));

        assert_eq!(
            sweep_stale_temp_dirs_with_env(
                env_base.path(),
                Duration::from_secs(0),
                &mounted_set,
                Some(tmp_dir.as_os_str()),
                Some(uds_sock.as_os_str()),
            ),
            0
        );
        assert!(tmp_dir.exists());
        assert!(uds_dir.exists());

        assert_eq!(
            sweep_stale_temp_dirs_with_env(
                env_base.path(),
                Duration::from_secs(0),
                &mounted_set,
                Some(empty),
                Some(other.as_os_str()),
            ),
            2
        );
        assert!(!tmp_dir.exists());
        assert!(!uds_dir.exists());
    }

    #[cfg(unix)]
    #[test]
    fn issue_419_sweep_stale_tracked_children_reaps_dead_owner_and_keeps_live_owner() {
        let pid_dir = tempfile::tempdir().unwrap();

        // 1. Live owner child must NOT be killed.
        let mut live_child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let live_guard =
            TrackedChildGuard::register_in(pid_dir.path(), "test-live", live_child.id(), false)
                .unwrap();
        assert_eq!(sweep_stale_tracked_children_in(pid_dir.path()), 0);
        assert!(live_child.try_wait().unwrap().is_none());
        drop(live_guard);
        let _ = live_child.kill();
        let _ = live_child.wait();

        // 2. Dead owner child MUST be killed and marker removed.
        let mut dead_owner = std::process::Command::new("true").spawn().unwrap();
        let dead_owner_pid = dead_owner.id();
        let _ = dead_owner.wait().unwrap();

        let mut orphan_child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let orphan_pid = orphan_child.id();
        let orphan_start = proc_starttime_for_pid(orphan_pid);
        let rec = TrackedChildRecord {
            owner_pid: dead_owner_pid,
            owner_starttime: Some(1),
            child_pid: orphan_pid,
            child_starttime: orphan_start,
            is_pgid: false,
        };
        let marker = pid_dir.path().join("orphan.pid");
        std::fs::write(&marker, format_tracked_child_record(&rec)).unwrap();

        assert_eq!(sweep_stale_tracked_children_in(pid_dir.path()), 1);
        assert!(!marker.exists());

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut reaped = false;
        while std::time::Instant::now() < deadline {
            if orphan_child.try_wait().unwrap().is_some() {
                reaped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if !reaped {
            let _ = orphan_child.kill();
        }
        let _ = orphan_child.wait();
        assert!(reaped, "orphaned child pid {orphan_pid} must be reaped");
    }

    #[cfg(unix)]
    #[test]
    fn issue_453_writable_tempdir_and_extra_stale_prefixes_cleanup() {
        // 1. WritableTempDir removes read-only dirs/files on drop.
        let td = tempfile::Builder::new()
            .prefix("sumex-diff-")
            .tempdir()
            .unwrap();
        let td_path = td.path().to_path_buf();
        let ro_sub = td_path.join("ro");
        std::fs::create_dir_all(&ro_sub).unwrap();
        let ro_file = ro_sub.join("patch.diff");
        std::fs::write(&ro_file, b"diff").unwrap();
        std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&ro_sub, std::fs::Permissions::from_mode(0o555)).unwrap();
        let wrapped = WritableTempDir::new(td);
        assert_eq!(wrapped.path(), td_path.as_path());
        drop(wrapped);
        assert!(!td_path.exists());

        // 2. sumex-diff-, sumex-mutant-seed-, sumex-mutant-out- are swept when owner is dead,
        //    and preserved when owner is live.
        let base = tempfile::tempdir().unwrap();
        let mut exited = std::process::Command::new("true").spawn().unwrap();
        let dead_pid = exited.id();
        let _ = exited.wait().unwrap();

        let prefixes = ["sumex-diff-", "sumex-mutant-seed-", "sumex-mutant-out-"];
        let mut dead_dirs = Vec::new();
        let mut live_dirs = Vec::new();
        for pref in prefixes {
            let dead = base.path().join(format!("{pref}dead"));
            std::fs::create_dir_all(&dead).unwrap();
            std::fs::write(
                dead.join(OWNER_PID_MARKER_FILE),
                format!("owner_pid={dead_pid}\nowner_starttime=1\n"),
            )
            .unwrap();
            dead_dirs.push(dead);

            let live = base.path().join(format!("{pref}live"));
            std::fs::create_dir_all(&live).unwrap();
            write_owner_pid_marker(&live);
            live_dirs.push(live);
        }

        let mounted = HashSet::new();
        assert_eq!(
            sweep_stale_temp_dirs_in(base.path(), Duration::from_secs(3600), &mounted),
            3
        );
        for d in dead_dirs {
            assert!(!d.exists(), "{} must be swept", d.display());
        }
        for l in live_dirs {
            assert!(
                l.exists(),
                "{} must be kept while owner is alive",
                l.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn issue_453_sweep_stale_tracked_temp_dirs_enforces_containment_and_owner_markers() {
        let tracking = tempfile::tempdir().unwrap();
        let parent = tempfile::tempdir().unwrap();
        let mut exited = std::process::Command::new("true").spawn().unwrap();
        let dead_pid = exited.id();
        let _ = exited.wait().unwrap();

        let write_dead_marker = |name: &str, target: &Path| {
            let marker = tracking.path().join(name);
            let rec = TrackedTempDirRecord {
                owner_pid: dead_pid,
                owner_starttime: Some(1),
                dir_path: target.to_path_buf(),
            };
            std::fs::write(&marker, format_tracked_temp_dir_record(&rec)).unwrap();
            marker
        };

        // 1. Dead owner + read-only sumex-svc-snap-* outside /tmp -> swept and marker unlinked.
        let dead_snap = parent.path().join("sumex-svc-snap-dead");
        let dead_ro_sub = dead_snap.join("pg");
        std::fs::create_dir_all(&dead_ro_sub).unwrap();
        let ro_file = dead_ro_sub.join("data");
        std::fs::write(&ro_file, b"seed").unwrap();
        std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&dead_ro_sub, std::fs::Permissions::from_mode(0o555)).unwrap();
        let dead_marker = write_dead_marker("dead.dir", &dead_snap);

        // 2. Live owner guard -> preserved.
        let live_snap = parent.path().join("sumex-svc-snap-live");
        std::fs::create_dir_all(&live_snap).unwrap();
        let live_guard = TrackedTempDirGuard::register_in(tracking.path(), &live_snap).unwrap();

        // 3. Dead tracking marker but live `.sumex-owner-pid` inside target -> preserved.
        let reused_snap = parent.path().join("sumex-svc-snap-reused");
        std::fs::create_dir_all(&reused_snap).unwrap();
        write_owner_pid_marker(&reused_snap);
        let reused_marker = write_dead_marker("reused.dir", &reused_snap);

        // 4. Wrong prefix -> target preserved, marker unlinked.
        let wrong_prefix = parent.path().join("not-a-snap-dir");
        std::fs::create_dir_all(&wrong_prefix).unwrap();
        let wrong_marker = write_dead_marker("wrong.dir", &wrong_prefix);

        // 5. Symlink target -> real target preserved, marker unlinked.
        let real_target = parent.path().join("real-target");
        std::fs::create_dir_all(&real_target).unwrap();
        let symlink_snap = parent.path().join("sumex-svc-snap-symlink");
        std::os::unix::fs::symlink(&real_target, &symlink_snap).unwrap();
        let symlink_marker = write_dead_marker("symlink.dir", &symlink_snap);

        // 6. Mounted work root & active TMPDIR -> preserved.
        let mounted_snap = parent.path().join("sumex-svc-snap-mounted");
        std::fs::create_dir_all(&mounted_snap).unwrap();
        let mounted_marker = write_dead_marker("mounted.dir", &mounted_snap);
        let tmpdir_snap = parent.path().join("sumex-svc-snap-tmpdir");
        std::fs::create_dir_all(&tmpdir_snap).unwrap();
        let tmpdir_marker = write_dead_marker("tmpdir.dir", &tmpdir_snap);

        // 7. Corrupt marker -> unlinked cleanly.
        let corrupt_marker = tracking.path().join("corrupt.dir");
        std::fs::write(&corrupt_marker, "garbage").unwrap();

        let mut mounted_set = HashSet::new();
        mounted_set.insert(mounted_snap.clone());
        let swept = sweep_stale_tracked_temp_dirs_with_env(
            tracking.path(),
            Duration::from_secs(3600),
            &mounted_set,
            Some(tmpdir_snap.as_os_str()),
            None,
        );
        assert_eq!(swept, 1);
        assert!(!dead_snap.exists());
        assert!(!dead_marker.exists());
        assert!(live_snap.exists());
        assert!(reused_snap.exists());
        assert!(reused_marker.exists());
        assert!(wrong_prefix.exists());
        assert!(!wrong_marker.exists());
        assert!(real_target.exists());
        assert!(!symlink_marker.exists());
        assert!(mounted_snap.exists());
        assert!(mounted_marker.exists());
        assert!(tmpdir_snap.exists());
        assert!(tmpdir_marker.exists());
        assert!(!corrupt_marker.exists());

        // Clearing live guard removes marker.
        live_guard.clear();
        assert_eq!(
            std::fs::read_dir(tracking.path())
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().ends_with(".dir"))
                .count(),
            3 // reused, mounted, tmpdir
        );
    }

    #[test]
    fn issue_481_parse_proc_stat_entry_handles_nested_parens_and_invalid_lines() {
        let standard = "1234 (cargo) S 100 200 200 0 -1 4194304 1 2 3 4 5 6 7 8 20 0 1 0 99999 0";
        let entry = parse_proc_stat_entry(standard).unwrap();
        assert_eq!(
            entry,
            ProcTreeEntry {
                pid: 1234,
                ppid: 100,
                pgid: 200,
                starttime: 99999,
                state: 'S',
            }
        );

        let nested = "4321 (foo (bar) baz) R 10 20 20 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 77777 0";
        let entry_nested = parse_proc_stat_entry(nested).unwrap();
        assert_eq!(
            entry_nested,
            ProcTreeEntry {
                pid: 4321,
                ppid: 10,
                pgid: 20,
                starttime: 77777,
                state: 'R',
            }
        );

        assert!(parse_proc_stat_entry("not-a-stat-line").is_none());
        assert!(
            parse_proc_stat_entry("0 (zero) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 1 0 1").is_none()
        );
        assert!(parse_proc_stat_entry("12 (short) S 1 2").is_none());

        #[cfg(target_os = "linux")]
        {
            let self_stat = std::fs::read_to_string("/proc/self/stat").unwrap();
            let parsed = parse_proc_stat_entry(&self_stat).unwrap();
            assert_eq!(parsed.pid, std::process::id());
            assert_eq!(Some(parsed.state), parse_proc_stat_state(&self_stat));
            assert_eq!(
                Some(parsed.starttime),
                parse_proc_stat_starttime(&self_stat)
            );
        }
    }

    #[test]
    fn issue_481_collect_descendant_targets_handles_nested_pgids_and_protects_self_and_shared_pgids()
     {
        let mk = |pid, ppid, pgid, state| ProcTreeEntry {
            pid,
            ppid,
            pgid,
            starttime: u64::from(pid) * 10,
            state,
        };
        let entries = vec![
            mk(1, 0, 1, 'S'),       // init
            mk(50, 1, 50, 'S'),     // ancestor of self
            mk(60, 50, 60, 'S'),    // self
            mk(90, 50, 90, 'S'),    // unrelated process sharing pgid 90 with descendant 105
            mk(100, 60, 100, 'S'),  // step root
            mk(101, 100, 100, 'S'), // child in root_pgid
            mk(102, 101, 102, 'S'), // grandchild in its own nested PGID (setsid/setpgid)
            mk(103, 102, 102, 'R'), // great-grandchild inside nested PGID 102
            mk(104, 102, 104, 'Z'), // zombie descendant -> excluded from pids
            mk(105, 100, 90, 'S'),  // descendant sharing pgid 90 with non-descendant 90
            mk(106, 999, 100, 'S'), // reparented survivor still in root_pgid
            mk(107, 106, 107, 'S'), // nested PGID spawned by reparented root_pgid member
            mk(108, 100, 60, 'S'),  // descendant somehow in self_pgid -> pgid protected
        ];

        let targets = collect_descendant_targets(&entries, 100, 100, 60, 60);
        // Nested PGIDs 102 and 107 are safe to signal as groups; root_pgid 100 too.
        assert!(targets.pgids.contains(&100));
        assert!(targets.pgids.contains(&102));
        assert!(targets.pgids.contains(&107));
        // Must NEVER signal init, self, ancestor, or shared non-descendant PGID 90.
        for forbidden in [0, 1, 50, 60, 90] {
            assert!(
                !targets.pgids.contains(&forbidden),
                "forbidden pgid {forbidden} in {:?}",
                targets.pgids
            );
        }
        // Individual alive descendants (including 105 whose pgid 90 was excluded and 108 whose pgid
        // was self_pgid) are captured with their starttime.
        for expected_pid in [100, 101, 102, 103, 105, 106, 107, 108] {
            assert!(
                targets
                    .pids
                    .contains(&(expected_pid, u64::from(expected_pid) * 10)),
                "missing pid {expected_pid} in {:?}",
                targets.pids
            );
        }
        // Zombies and protected/unrelated processes are excluded.
        for excluded_pid in [1, 50, 60, 90, 104] {
            assert!(
                !targets.pids.iter().any(|&(p, _)| p == excluded_pid),
                "unexpected pid {excluded_pid} in {:?}",
                targets.pids
            );
        }

        // Deeper descendants appear before root in reverse BFS order.
        let pos_103 = targets.pids.iter().position(|&(p, _)| p == 103).unwrap();
        let pos_100 = targets.pids.iter().position(|&(p, _)| p == 100).unwrap();
        assert!(pos_103 < pos_100);

        // merge_descendant_targets deduplicates preserving order.
        let mut base = DescendantTargets {
            pgids: vec![102, 100],
            pids: vec![(102, 1020), (100, 1000)],
        };
        merge_descendant_targets(
            &mut base,
            DescendantTargets {
                pgids: vec![102, 107],
                pids: vec![(102, 1020), (107, 1070)],
            },
        );
        assert_eq!(base.pgids, vec![102, 100, 107]);
        assert_eq!(base.pids, vec![(102, 1020), (100, 1000), (107, 1070)]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue_481_sweep_stale_tracked_children_kills_nested_pgid_grandchild() {
        use std::os::unix::process::CommandExt;

        let tracking = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let gc_pid_file = work.path().join("gc.pid");
        let gc_pgid_file = work.path().join("gc.pgid");

        let mut exited = std::process::Command::new("true").spawn().unwrap();
        let dead_owner_pid = exited.id();
        let _ = exited.wait().unwrap();

        let py = r#"import os, time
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
        .replace("__GC_PID__", &gc_pid_file.to_string_lossy())
        .replace("__GC_PGID__", &gc_pgid_file.to_string_lossy());
        let mut child = std::process::Command::new("/usr/bin/python3")
            .args(["-c", &py])
            .process_group(0)
            .spawn()
            .unwrap();
        let child_pid = child.id();

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while (!gc_pid_file.exists() || !gc_pgid_file.exists())
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        let gc_pid: u32 = std::fs::read_to_string(&gc_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let gc_pgid: u32 = std::fs::read_to_string(&gc_pgid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_ne!(gc_pgid, child_pid, "grandchild must be in its own PGID");

        let rec = TrackedChildRecord {
            owner_pid: dead_owner_pid,
            owner_starttime: Some(1),
            child_pid,
            child_starttime: proc_starttime_for_pid(child_pid),
            is_pgid: true,
        };
        std::fs::write(
            tracking.path().join("orphan.pid"),
            format_tracked_child_record(&rec),
        )
        .unwrap();

        let reaped = sweep_stale_tracked_children_in(tracking.path());
        assert_eq!(reaped, 1);
        let _ = child.wait();

        let dead_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while is_pid_alive_with_starttime(gc_pid, None) && std::time::Instant::now() < dead_deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !is_pid_alive_with_starttime(gc_pid, None),
            "nested-PGID grandchild pid {gc_pid} must be terminated by stale reap"
        );
    }

    #[test]
    fn issue_485_redact_url_userinfo_handles_credentials_and_boundaries() {
        assert_eq!(
            redact_url_userinfo("https://github.com/RustSec/advisory-db"),
            "https://github.com/RustSec/advisory-db"
        );
        assert_eq!(
            redact_url_userinfo("https://user:pass@github.com/org/repo.git"),
            "https://[REDACTED]@github.com/org/repo.git"
        );
        assert_eq!(
            redact_url_userinfo("https://user:p@ss@github.com/org/repo.git"),
            "https://[REDACTED]@github.com/org/repo.git"
        );
        assert_eq!(
            redact_url_userinfo("a=https://u1:p1@h1/x b=http://u2:p2@h2?k=v"),
            "a=https://[REDACTED]@h1/x b=http://[REDACTED]@h2?k=v"
        );
        assert_eq!(
            redact_url_userinfo("https://tok@example.com"),
            "https://[REDACTED]@example.com"
        );
        assert_eq!(
            redact_url_userinfo("git@github.com:org/repo.git"),
            "git@github.com:org/repo.git"
        );
        assert_eq!(
            redact_url_userinfo("foo://a/b?next=https://tok@h.example/z"),
            "foo://a/b?next=https://[REDACTED]@h.example/z"
        );
    }

    #[cfg(unix)]
    #[test]
    fn issue_485_format_active_process_line_sanitizes_redacts_and_bounds() {
        assert_eq!(
            format_active_process_line(42, "  ", b"", None),
            "pid=42 (?)"
        );
        assert_eq!(
            format_active_process_line(42, "git\n", b"", Some("0")),
            "pid=42 (git)"
        );
        assert_eq!(
            format_active_process_line(42, "git", b"", Some("do_epoll_wait\n")),
            "pid=42 (git) [wchan=do_epoll_wait]"
        );
        assert_eq!(
            format_active_process_line(
                7,
                "git-remote-http",
                b"git\0fetch\0https://x:secret@github.com/a/b\0",
                Some("pipe_read"),
            ),
            "pid=7 (git-remote-http) [wchan=pipe_read]: git fetch https://[REDACTED]@github.com/a/b"
        );
        let exact_arg = "b".repeat(MAX_DIAG_CMDLINE_CHARS);
        let exact_line = format_active_process_line(9, "cmd", exact_arg.as_bytes(), None);
        assert!(
            !exact_line.ends_with("..."),
            "exact MAX_DIAG_CMDLINE_CHARS must not truncate: {exact_line}"
        );
        assert_eq!(exact_line.split_once(": ").unwrap().1, exact_arg);
        let long_arg = "a".repeat(220);
        let line = format_active_process_line(9, "cmd", long_arg.as_bytes(), None);
        assert!(line.ends_with("..."), "expected truncation: {line}");
        let cmd_part = line.split_once(": ").unwrap().1;
        assert_eq!(cmd_part.chars().count(), MAX_DIAG_CMDLINE_CHARS);
        let control_arg = b"foo\nbar\0\t\r\0baz";
        assert_eq!(
            format_active_process_line(11, "c", control_arg, Some("  ")),
            "pid=11 (c): foo bar baz"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue_485_snapshot_active_process_diagnostics_captures_child_and_respects_limit() {
        use std::os::unix::process::CommandExt;

        assert!(snapshot_active_process_diagnostics(1, 1, 0).is_empty());

        let mut child = std::process::Command::new("/usr/bin/python3")
            .args([
                "-c",
                "import subprocess, time; p = subprocess.Popen(['sleep', '5']); time.sleep(5); p.kill()",
            ])
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut lines = Vec::new();
        while std::time::Instant::now() < deadline {
            lines = snapshot_active_process_diagnostics(pid, pid, 4);
            if lines.len() >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // SAFETY: `pid` is the positive process-group leader spawned directly by this test.
        unsafe {
            let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
        let _ = child.wait();
        assert!(
            lines.len() >= 2,
            "expected parent and child snapshot lines, got: {lines:?}"
        );
        assert!(
            lines[0].contains(&format!("pid={pid}")) && lines[0].contains("python3"),
            "unexpected root diagnostic line: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .skip(1)
                .any(|l| l.contains("sleep") && !l.contains(&format!("pid={pid} "))),
            "expected distinct child snapshot line: {lines:?}"
        );
        assert!(lines.len() <= 4);
    }
}
