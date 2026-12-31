// SPDX-License-Identifier: Apache-2.0

//! Linux Landlock filesystem confinement scoped to the step workspace, private temp dir,
//! toolchain caches, and read-only system runtime paths.

use crate::cache_layout::split_quoted_flags;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

const ABI_V1_FS_MASK: u64 = 0x1FFF;
const RO_DIR_MASK: u64 = 0x000D;
const RO_FILE_MASK: u64 = 0x0005;
const RW_DEVICE_DENY_MASK: u64 = 0x0840;
const RW_FILE_BASE_MASK: u64 = 0x0007;
const RW_SOCKET_FILE_MASK: u64 = 0x0006;

#[cfg(target_os = "linux")]
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
#[cfg(target_os = "linux")]
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
#[cfg(target_os = "linux")]
const OPEN_PATH_CLOEXEC: libc::c_int = libc::O_PATH + libc::O_CLOEXEC;

const RW_TOOLCHAIN_ENV_VARS: &[&str] = &[
    "CARGO_TARGET_DIR",
    "GOCACHE",
    "GOMODCACHE",
    "npm_config_cache",
    "BUN_INSTALL_CACHE_DIR",
    "UV_CACHE_DIR",
    "PIP_CACHE_DIR",
    "PLAYWRIGHT_BROWSERS_PATH",
];

const SAFE_DEV_RW_PATHS: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/urandom",
    "/dev/random",
];

const SYSTEM_RO_PATHS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/lib32",
    "/opt",
    // Explicitly curated non-PID /proc entries: never grant broad `/proc` access so
    // sandboxed steps cannot read `/proc/<pid>/environ` of same-UID child helpers
    // (`sccache`, `cosign`, sidecars, or sibling steps). `/proc/self` is added per-child
    // in `restrict_self_pre_exec` after `fork()` so it binds strictly to the step's own PID.
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/proc/stat",
    "/proc/uptime",
    "/proc/loadavg",
    "/proc/filesystems",
    "/proc/version",
    "/proc/cgroups",
    "/proc/sys/kernel",
    "/proc/sys/vm",
    "/sys/devices/system/cpu",
    "/sys/fs/cgroup",
    // Explicitly curated /etc entries: never expose /etc/shadow, /etc/ssh, /etc/sudoers, or /etc/kubernetes.
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/localtime",
    "/etc/timezone",
    "/etc/magic",
    "/etc/mime.types",
    "/etc/protocols",
    "/etc/services",
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/maven",
    "/etc/java",
    "/etc/java-11-openjdk",
    "/etc/java-17-openjdk",
    "/etc/java-21-openjdk",
    "/etc/java-25-openjdk",
];

/// Returns the Landlock filesystem access bitmask handled for a given kernel ABI version.
pub fn handled_access_fs_for_abi(abi: u32) -> u64 {
    let mut mask = ABI_V1_FS_MASK;
    if abi >= 2 {
        mask += LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask += LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    mask
}

/// Read-only access mask for directories.
pub fn ro_dir_access() -> u64 {
    RO_DIR_MASK
}

/// Read-only access mask for regular files.
pub fn ro_file_access() -> u64 {
    RO_FILE_MASK
}

/// Read-write access mask for directories (explicitly denies `MAKE_CHAR` and `MAKE_BLOCK`).
pub fn rw_dir_access(abi: u32) -> u64 {
    handled_access_fs_for_abi(abi) & !RW_DEVICE_DENY_MASK
}

/// Read-write access mask for regular files.
pub fn rw_file_access(abi: u32) -> u64 {
    let mut mask = RW_FILE_BASE_MASK;
    if abi >= 3 {
        mask += LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    mask
}

/// Parses the raw `landlock_create_ruleset(NULL, 0, VERSION)` return code into an ABI version.
pub fn parse_landlock_abi_rc(rc: i64) -> Option<u32> {
    (rc > 0).then(|| u32::try_from(rc).ok()).flatten()
}

/// Extracts `-Dmaven.repo.local=<path>` from `MAVEN_OPTS` respecting shell quotes.
pub fn extract_maven_repo_local(maven_opts: &str) -> Option<PathBuf> {
    for tok in split_quoted_flags(maven_opts) {
        if let Some(val) = tok.unquoted.strip_prefix("-Dmaven.repo.local=")
            && !val.trim().is_empty()
        {
            return Some(PathBuf::from(val));
        }
    }
    None
}

/// Resolved read-write and read-only path allowlists for a step's Landlock ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockPolicyPaths {
    pub rw_paths: Vec<PathBuf>,
    pub rw_file_paths: Vec<PathBuf>,
    pub ro_paths: Vec<PathBuf>,
}

fn push_unique_path(out: &mut Vec<PathBuf>, path: PathBuf) {
    if !path.as_os_str().is_empty() && !out.iter().any(|existing| existing == &path) {
        out.push(path);
    }
}

/// Validates that a runner-environment-derived Landlock path is absolute, contains no parent
/// traversal, and does not grant access to `/` directly or via symlink resolution.
pub fn is_safe_landlock_derived_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() || !path.is_absolute() || path == Path::new("/") {
        return false;
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    if let Ok(canon) = std::fs::canonicalize(path)
        && canon == Path::new("/")
    {
        return false;
    }
    true
}

fn push_safe_derived_path(out: &mut Vec<PathBuf>, path: PathBuf) {
    if is_safe_landlock_derived_path(&path) {
        push_unique_path(out, path);
    }
}

fn is_cargo_offline_env(env: &BTreeMap<String, String>) -> bool {
    env.get("CARGO_NET_OFFLINE").is_some_and(|v| {
        let trimmed = v.trim();
        trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
    })
}

/// Builds deterministic Landlock RW and RO allowlists from workspace, private temp dir,
/// trusted runner environment, and operator-configured extra paths.
pub fn build_landlock_policy_paths(
    workspace_root: &Path,
    step_tmp: Option<&Path>,
    step_env: &BTreeMap<String, String>,
    extra_ro: &[PathBuf],
    extra_rw: &[PathBuf],
) -> LandlockPolicyPaths {
    let mut rw_paths = Vec::new();
    let mut rw_file_paths = Vec::new();
    let mut ro_paths = Vec::new();

    push_unique_path(&mut rw_paths, workspace_root.to_path_buf());
    if let Some(tmp) = step_tmp {
        push_unique_path(&mut rw_paths, tmp.to_path_buf());
    }
    for key in RW_TOOLCHAIN_ENV_VARS {
        if let Some(val) = step_env.get(*key).filter(|v| !v.trim().is_empty()) {
            push_safe_derived_path(&mut rw_paths, PathBuf::from(val));
        }
    }
    if let Some(wrapper) = step_env
        .get("RUSTC_WRAPPER")
        .filter(|v| !v.trim().is_empty())
    {
        push_safe_derived_path(&mut ro_paths, PathBuf::from(wrapper));
    }
    if let Some(sccache_dir) = step_env.get("SCCACHE_DIR").filter(|v| !v.trim().is_empty()) {
        let is_rw = step_env
            .get("SCCACHE_LOCAL_RW_MODE")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("READ_WRITE"));
        if is_rw {
            push_safe_derived_path(&mut rw_paths, PathBuf::from(sccache_dir));
        } else {
            push_safe_derived_path(&mut ro_paths, PathBuf::from(sccache_dir));
        }
    }
    if let Some(sock_path) = step_env
        .get("SCCACHE_SERVER_UDS")
        .filter(|v| !v.trim().is_empty())
    {
        let sock = Path::new(sock_path);
        #[cfg(unix)]
        let is_existing_socket = {
            use std::os::unix::fs::FileTypeExt;
            std::fs::symlink_metadata(sock).is_ok_and(|m| m.file_type().is_socket())
        };
        #[cfg(not(unix))]
        let is_existing_socket = false;
        if is_existing_socket {
            // Restrict untrusted steps strictly to the existing Unix socket file so they cannot
            // unlink/replace `s.sock` or use the parent directory as a covert channel.
            push_safe_derived_path(&mut rw_file_paths, sock.to_path_buf());
        } else if let Some(parent) = sock.parent() {
            // Daemon sandbox runs before `s.sock` is bound, so the daemon gets parent RW to bind.
            push_safe_derived_path(&mut rw_paths, parent.to_path_buf());
        }
    }
    if let Some(maven_opts) = step_env.get("MAVEN_OPTS")
        && let Some(repo_local) = extract_maven_repo_local(maven_opts)
    {
        push_safe_derived_path(&mut rw_paths, repo_local);
    }
    let resolved_cargo_home =
        if let Some(cargo_home) = step_env.get("CARGO_HOME").filter(|v| !v.trim().is_empty()) {
            let p = PathBuf::from(cargo_home);
            if is_safe_landlock_derived_path(&p) {
                push_unique_path(&mut ro_paths, p.clone());
                Some(p)
            } else {
                None
            }
        } else if let Some(home) = step_env.get("HOME").filter(|v| !v.trim().is_empty()) {
            let dot_cargo = PathBuf::from(home).join(".cargo");
            if dot_cargo.exists() && is_safe_landlock_derived_path(&dot_cargo) {
                push_unique_path(&mut ro_paths, dot_cargo.clone());
                Some(dot_cargo)
            } else {
                None
            }
        } else {
            None
        };
    if let Some(ref cargo_home) = resolved_cargo_home {
        if !is_cargo_offline_env(step_env) {
            for sub in ["registry", "git", ".package-cache", ".package-cache-mutate"] {
                let candidate = cargo_home.join(sub);
                if candidate.exists() {
                    push_safe_derived_path(&mut rw_paths, candidate);
                }
            }
        } else {
            for sub in ["registry/src", ".package-cache", ".package-cache-mutate"] {
                let candidate = cargo_home.join(sub);
                if let Ok(meta) = std::fs::symlink_metadata(&candidate)
                    && !meta.file_type().is_symlink()
                {
                    push_safe_derived_path(&mut rw_paths, candidate);
                }
            }
        }
    }
    for dev_path in SAFE_DEV_RW_PATHS {
        push_unique_path(&mut rw_paths, PathBuf::from(dev_path));
    }
    for p in extra_rw {
        push_unique_path(&mut rw_paths, p.clone());
    }

    for sys_path in SYSTEM_RO_PATHS {
        push_unique_path(&mut ro_paths, PathBuf::from(sys_path));
    }
    if let Some(path_var) = step_env.get("PATH") {
        for entry in std::env::split_paths(path_var) {
            if !entry.as_os_str().is_empty() && entry.exists() {
                push_safe_derived_path(&mut ro_paths, entry);
            }
        }
    }
    if let Some(rustup_home) = step_env.get("RUSTUP_HOME").filter(|v| !v.trim().is_empty()) {
        push_safe_derived_path(&mut ro_paths, PathBuf::from(rustup_home));
    } else if let Some(home) = step_env.get("HOME").filter(|v| !v.trim().is_empty()) {
        let dot_rustup = PathBuf::from(home).join(".rustup");
        if dot_rustup.exists() {
            push_safe_derived_path(&mut ro_paths, dot_rustup);
        }
    }
    if let Some(diff_file) = step_env
        .get(crate::STEP_DIFF_ENV_VAR)
        .filter(|v| !v.trim().is_empty())
    {
        push_safe_derived_path(&mut ro_paths, PathBuf::from(diff_file));
    }
    if let Some(seed_file) = step_env
        .get(crate::STEP_MUTANT_CACHE_SEED_ENV_VAR)
        .filter(|v| !v.trim().is_empty())
    {
        push_safe_derived_path(&mut ro_paths, PathBuf::from(seed_file));
    }
    if let Some(out_file) = step_env
        .get(crate::STEP_MUTANT_CACHE_OUT_ENV_VAR)
        .filter(|v| !v.trim().is_empty())
    {
        let out_path = PathBuf::from(out_file);
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            push_safe_derived_path(&mut rw_paths, parent.to_path_buf());
        } else {
            push_safe_derived_path(&mut rw_paths, out_path);
        }
    }
    if let Some(ref cargo_home) = resolved_cargo_home {
        let ch_canon = std::fs::canonicalize(cargo_home).unwrap_or_else(|_| cargo_home.clone());
        for rel in ["advisory-db", "registry/index", "registry/cache", "git/db"] {
            if let Ok(canon) = std::fs::canonicalize(cargo_home.join(rel))
                && canon.is_dir()
                && !canon.starts_with(&ch_canon)
            {
                push_safe_derived_path(&mut ro_paths, canon);
            }
        }
    }
    for p in extra_ro {
        push_unique_path(&mut ro_paths, p.clone());
    }

    LandlockPolicyPaths {
        rw_paths,
        rw_file_paths,
        ro_paths,
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[cfg(target_os = "linux")]
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

/// Issues `landlock_create_ruleset(NULL, 0, VERSION)` directly.
///
/// # Safety
/// Takes no dereferenced pointers and performs a read-only kernel capability query.
#[cfg(target_os = "linux")]
unsafe fn syscall_landlock_abi() -> libc::c_long {
    // SAFETY: passing `(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` queries the Landlock ABI
    // version without allocating a ruleset fd or dereferencing any pointer.
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    }
}

/// Probes the kernel's supported Landlock ABI version, returning `None` if unavailable.
#[cfg(target_os = "linux")]
pub fn probe_landlock_abi() -> Option<u32> {
    // SAFETY: read-only kernel ABI query.
    parse_landlock_abi_rc(unsafe { syscall_landlock_abi() })
}

/// Adds a single `LANDLOCK_RULE_PATH_BENEATH` rule using async-signal-safe raw syscalls.
/// Returns `Ok(true)` if the rule was added, or `Ok(false)` if the path was skipped.
///
/// # Safety
/// `ruleset_fd` must be a valid open Landlock ruleset descriptor owned by the caller.
#[cfg(target_os = "linux")]
unsafe fn syscall_add_cpath_rule_raw(
    ruleset_fd: libc::c_int,
    cpath: &std::ffi::CStr,
    dir_access: u64,
    file_access: u64,
) -> std::io::Result<bool> {
    // SAFETY: `cpath` is a valid NUL-terminated path; `O_PATH | O_CLOEXEC` opens without
    // reading file data and follows symlinks so `/bin` and `/etc/resolv.conf` resolve cleanly.
    let path_fd = unsafe { libc::open(cpath.as_ptr(), OPEN_PATH_CLOEXEC) };
    if path_fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOENT) | Some(libc::ENOTDIR) | Some(libc::EACCES)
        ) {
            return Ok(false);
        }
        return Err(err);
    }

    // SAFETY: `st` is plain C ABI memory populated completely by `fstat` before reading `st_mode`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `path_fd` is valid and `&raw mut st` points to writable aligned `libc::stat`.
    let stat_rc = unsafe { libc::fstat(path_fd, &raw mut st) };
    if stat_rc != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `path_fd` is owned solely by this function.
        unsafe {
            libc::close(path_fd);
        }
        return Err(err);
    }

    let allowed_access = if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
        dir_access
    } else {
        file_access
    };
    let attr = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: path_fd,
    };
    // SAFETY: `ruleset_fd` and `attr` are valid; the kernel reads `size_of::<LandlockPathBeneathAttr>()`
    // bytes from `&attr` synchronously and does not retain pointers.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &raw const attr,
            0u32,
        )
    };
    let saved_err = (rc != 0).then(std::io::Error::last_os_error);
    // SAFETY: `path_fd` is owned solely by this function and closed before returning.
    unsafe {
        libc::close(path_fd);
    }
    if let Some(err) = saved_err {
        return Err(err);
    }
    Ok(true)
}

/// Validates and adds a single `LANDLOCK_RULE_PATH_BENEATH` rule to the probe ruleset.
/// Returns `Ok(Some(cpath))` when the path exists and was accepted, or `Ok(None)` when skipped.
///
/// # Safety
/// `ruleset_fd` must be a valid open Landlock ruleset descriptor owned by the caller.
#[cfg(target_os = "linux")]
unsafe fn syscall_add_path_rule(
    ruleset_fd: libc::c_int,
    path: &Path,
    dir_access: u64,
    file_access: u64,
) -> Result<Option<std::ffi::CString>, String> {
    let Ok(cpath) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) else {
        return Err(format!("path contains NUL byte: '{}'", path.display()));
    };
    // SAFETY: `ruleset_fd` and `cpath` are valid for the duration of this call.
    match unsafe { syscall_add_cpath_rule_raw(ruleset_fd, &cpath, dir_access, file_access) } {
        Ok(true) => Ok(Some(cpath)),
        Ok(false) => Ok(None),
        Err(err) => Err(format!(
            "landlock rule failed for '{}': {err}",
            path.display()
        )),
    }
}

/// Creates a new `FD_CLOEXEC` Landlock ruleset descriptor handling `handled_access_fs`.
///
/// # Safety
/// Returns a uniquely owned `OwnedFd` valid until closed or dropped.
#[cfg(target_os = "linux")]
unsafe fn syscall_create_ruleset(handled_access_fs: u64) -> Result<std::os::fd::OwnedFd, String> {
    use std::os::fd::FromRawFd;

    let attr = LandlockRulesetAttr { handled_access_fs };
    // SAFETY: `attr` is initialized and valid for the duration of `landlock_create_ruleset`.
    let raw_fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if raw_fd < 0 {
        return Err(format!(
            "landlock_create_ruleset failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let fd = libc::c_int::try_from(raw_fd)
        .map_err(|_| "landlock ruleset fd out of range".to_string())?;
    // SAFETY: `fd` was just returned by `landlock_create_ruleset` with no other owner.
    let ruleset_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    // SAFETY: `fd` is valid and `F_SETFD`/`FD_CLOEXEC` takes a scalar flag argument.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(format!(
            "set FD_CLOEXEC on landlock ruleset fd: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(ruleset_fd)
}

#[cfg(target_os = "linux")]
struct PreparedLandlockRule {
    cpath: std::ffi::CString,
    dir_access: u64,
    file_access: u64,
}

#[cfg(target_os = "linux")]
pub(crate) struct PreparedLandlock {
    handled_access_fs: u64,
    rules: Vec<PreparedLandlockRule>,
    abi: u32,
}

#[cfg(target_os = "linux")]
impl PreparedLandlock {
    pub(crate) fn build(paths: &LandlockPolicyPaths) -> Result<Self, String> {
        use std::os::fd::AsRawFd;

        let abi = probe_landlock_abi()
            .ok_or_else(|| "Landlock LSM is unavailable on this kernel".to_string())?;
        let handled_access_fs = handled_access_fs_for_abi(abi);
        // SAFETY: temporary probe ruleset validates rules before `fork()` and is dropped on return
        // so each forked child builds a private ruleset without sharing `/proc/<pid>` entries.
        let probe_ruleset_fd = unsafe { syscall_create_ruleset(handled_access_fs) }?;
        let fd = probe_ruleset_fd.as_raw_fd();
        let mut rules = Vec::new();

        let rw_dir = rw_dir_access(abi);
        let rw_file = rw_file_access(abi);
        for p in &paths.rw_paths {
            // SAFETY: `fd` is valid and owned by `probe_ruleset_fd` for the duration of this loop.
            if let Some(cpath) = unsafe { syscall_add_path_rule(fd, p, rw_dir, rw_file) }? {
                rules.push(PreparedLandlockRule {
                    cpath,
                    dir_access: rw_dir,
                    file_access: rw_file,
                });
            }
        }

        let sock_rw_file = RW_SOCKET_FILE_MASK;
        for p in &paths.rw_file_paths {
            // SAFETY: `fd` is valid and owned by `probe_ruleset_fd`; grants file-only RW without
            // directory mutation rights (used for existing `sccache` Unix domain sockets).
            if let Some(cpath) = unsafe { syscall_add_path_rule(fd, p, 0, sock_rw_file) }? {
                rules.push(PreparedLandlockRule {
                    cpath,
                    dir_access: 0,
                    file_access: sock_rw_file,
                });
            }
        }

        let ro_dir = ro_dir_access();
        let ro_file = ro_file_access();
        for p in &paths.ro_paths {
            // SAFETY: `fd` is valid and owned by `probe_ruleset_fd` for the duration of this loop.
            if let Some(cpath) = unsafe { syscall_add_path_rule(fd, p, ro_dir, ro_file) }? {
                rules.push(PreparedLandlockRule {
                    cpath,
                    dir_access: ro_dir,
                    file_access: ro_file,
                });
            }
        }

        Ok(Self {
            handled_access_fs,
            rules,
            abi,
        })
    }

    pub(crate) fn abi(&self) -> u32 {
        self.abi
    }

    /// Builds and applies a child-private Landlock ruleset in the calling forked child process.
    ///
    /// # Safety
    /// Must only be called in a freshly forked child process after `PR_SET_NO_NEW_PRIVS` and
    /// before `execve`. Performs only async-signal-safe syscalls with zero heap allocations.
    pub(crate) unsafe fn restrict_self_pre_exec(&self) -> std::io::Result<()> {
        let attr = LandlockRulesetAttr {
            handled_access_fs: self.handled_access_fs,
        };
        // SAFETY: `attr` is initialized and valid; creates a child-private ruleset so concurrent
        // or sequential spawns sharing `Arc<PreparedStepSandbox>` never inherit another child's
        // `/proc/<pid>` rule.
        let raw_fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &raw const attr,
                std::mem::size_of::<LandlockRulesetAttr>(),
                0u32,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let Ok(child_fd) = libc::c_int::try_from(raw_fd) else {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        };
        for rule in &self.rules {
            // SAFETY: `child_fd` is valid and `rule.cpath` is a pre-allocated NUL-terminated path.
            if let Err(err) = unsafe {
                syscall_add_cpath_rule_raw(child_fd, &rule.cpath, rule.dir_access, rule.file_access)
            } {
                // SAFETY: `child_fd` is owned solely by this child process.
                unsafe {
                    libc::close(child_fd);
                }
                return Err(err);
            }
        }
        // SAFETY: `child_fd` is private to this forked child; `/proc/self` resolves strictly to
        // this child process's own `/proc/<pid>` directory.
        unsafe {
            add_proc_self_rule_pre_exec(child_fd);
        }
        // SAFETY: `child_fd` is a valid Landlock ruleset descriptor and `PR_SET_NO_NEW_PRIVS` was
        // already applied by the caller in `PreparedStepSandbox::apply_in_pre_exec`.
        let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, child_fd, 0u32) };
        let saved_err = (rc != 0).then(std::io::Error::last_os_error);
        // SAFETY: closes this child's private ruleset descriptor before returning.
        unsafe {
            libc::close(child_fd);
        }
        if let Some(err) = saved_err {
            return Err(err);
        }
        Ok(())
    }
}

/// Grants read-only access to the child process's own `/proc/self` directory after `fork()`.
///
/// # Safety
/// Must only be called inside a freshly forked child process with a valid `ruleset_fd`.
#[cfg(target_os = "linux")]
unsafe fn add_proc_self_rule_pre_exec(ruleset_fd: libc::c_int) {
    // SAFETY: static NUL-terminated path opened with O_PATH | O_CLOEXEC after `fork()`,
    // resolving strictly to this child process's own `/proc/<pid>` directory.
    let self_fd = unsafe { libc::open(c"/proc/self".as_ptr(), OPEN_PATH_CLOEXEC) };
    if self_fd < 0 {
        return;
    }
    let attr = LandlockPathBeneathAttr {
        allowed_access: RO_DIR_MASK,
        parent_fd: self_fd,
    };
    // SAFETY: `ruleset_fd` and `attr` are valid; `landlock_add_rule` reads `attr` synchronously
    // and is async-signal-safe.
    let _ = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &raw const attr,
            0u32,
        )
    };
    // SAFETY: `self_fd` is owned solely by this helper.
    unsafe {
        libc::close(self_fd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landlock_abi_masks_and_rw_policy_match_exact_bits() {
        assert_eq!(handled_access_fs_for_abi(1), 0x1FFF);
        assert_eq!(handled_access_fs_for_abi(2), 0x3FFF);
        assert_eq!(handled_access_fs_for_abi(3), 0x7FFF);

        assert_eq!(ro_dir_access(), 0x000D);
        assert_eq!(ro_file_access(), 0x0005);
        assert_eq!(rw_dir_access(3), 0x77BF);
        assert_eq!(rw_file_access(2), 0x0007);
        assert_eq!(rw_file_access(3), 0x4007);

        assert_eq!(
            ABI_V1_FS_MASK,
            LANDLOCK_ACCESS_FS_EXECUTE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
                | LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_READ_DIR
                | LANDLOCK_ACCESS_FS_REMOVE_DIR
                | LANDLOCK_ACCESS_FS_REMOVE_FILE
                | LANDLOCK_ACCESS_FS_MAKE_CHAR
                | LANDLOCK_ACCESS_FS_MAKE_DIR
                | LANDLOCK_ACCESS_FS_MAKE_REG
                | LANDLOCK_ACCESS_FS_MAKE_SOCK
                | LANDLOCK_ACCESS_FS_MAKE_FIFO
                | LANDLOCK_ACCESS_FS_MAKE_BLOCK
                | LANDLOCK_ACCESS_FS_MAKE_SYM
        );
        assert_eq!(
            RO_DIR_MASK,
            LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR
        );
        assert_eq!(
            RO_FILE_MASK,
            LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE
        );
        assert_eq!(
            RW_DEVICE_DENY_MASK,
            LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        );
        assert_eq!(
            RW_FILE_BASE_MASK,
            LANDLOCK_ACCESS_FS_EXECUTE
                | LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_WRITE_FILE
        );
        assert_eq!(
            RW_SOCKET_FILE_MASK,
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE
        );
        #[cfg(target_os = "linux")]
        assert_eq!(OPEN_PATH_CLOEXEC, libc::O_PATH | libc::O_CLOEXEC);

        assert_eq!(parse_landlock_abi_rc(-1), None);
        assert_eq!(parse_landlock_abi_rc(0), None);
        assert_eq!(parse_landlock_abi_rc(1), Some(1));
        assert_eq!(parse_landlock_abi_rc(5), Some(5));
    }

    #[test]
    fn landlock_policy_paths_include_toolchains_maven_and_diff_without_exposing_home() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let step_tmp = tmp.path().join("step-tmp");
        let fake_home = tmp.path().join("home");
        let cargo_dir = fake_home.join(".cargo");
        let rustup_dir = fake_home.join(".rustup");
        let explicit_cargo = tmp.path().join("explicit-cargo");
        let explicit_rustup = tmp.path().join("explicit-rustup");
        let target_dir = tmp.path().join("target-cache");
        let m2_dir = tmp.path().join("m2 repo");
        let diff_file = tmp.path().join("changes.diff");
        let bin_dir = tmp.path().join("custom-bin");
        let missing_bin = tmp.path().join("does-not-exist");
        for d in [
            &ws,
            &step_tmp,
            &cargo_dir,
            &rustup_dir,
            &explicit_cargo,
            &explicit_rustup,
            &target_dir,
            &m2_dir,
            &bin_dir,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(&diff_file, "diff").unwrap();

        let mut unique = Vec::new();
        push_unique_path(&mut unique, PathBuf::new());
        push_unique_path(&mut unique, ws.clone());
        push_unique_path(&mut unique, ws.clone());
        push_unique_path(&mut unique, step_tmp.clone());
        assert_eq!(unique, vec![ws.clone(), step_tmp.clone()]);

        // Fallback to $HOME/.cargo and $HOME/.rustup when explicit vars are blank.
        let mut env = BTreeMap::new();
        env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
        env.insert(
            "CARGO_TARGET_DIR".into(),
            target_dir.to_string_lossy().into_owned(),
        );
        env.insert("GOCACHE".into(), "   ".into());
        env.insert("CARGO_HOME".into(), "   ".into());
        env.insert("RUSTUP_HOME".into(), "   ".into());
        env.insert(
            "MAVEN_OPTS".into(),
            format!("-Xmx1g \"-Dmaven.repo.local={}\"", m2_dir.display()),
        );
        env.insert(
            "PATH".into(),
            format!("{}:{}", bin_dir.display(), missing_bin.display()),
        );
        env.insert(
            crate::STEP_DIFF_ENV_VAR.into(),
            diff_file.to_string_lossy().into_owned(),
        );

        let policy = build_landlock_policy_paths(
            &ws,
            Some(&step_tmp),
            &env,
            &[PathBuf::from("/extra/ro")],
            &[PathBuf::from("/extra/rw")],
        );
        assert!(policy.rw_paths.contains(&ws));
        assert!(policy.rw_paths.contains(&step_tmp));
        assert!(policy.rw_paths.contains(&target_dir));
        assert!(!policy.rw_paths.contains(&cargo_dir));
        assert!(policy.ro_paths.contains(&cargo_dir));
        assert!(policy.rw_paths.contains(&m2_dir));
        assert!(policy.rw_paths.contains(&PathBuf::from("/extra/rw")));
        assert!(policy.rw_paths.contains(&PathBuf::from("/dev/null")));
        assert!(!policy.rw_paths.contains(&PathBuf::from("   ")));
        assert!(!policy.rw_paths.contains(&fake_home));

        assert!(policy.ro_paths.contains(&rustup_dir));
        assert!(policy.ro_paths.contains(&bin_dir));
        assert!(!policy.ro_paths.contains(&missing_bin));
        assert!(policy.ro_paths.contains(&diff_file));
        assert!(policy.ro_paths.contains(&PathBuf::from("/extra/ro")));
        assert!(!policy.ro_paths.contains(&fake_home));
        assert!(!policy.ro_paths.contains(&PathBuf::from("/etc/shadow")));
        assert!(!policy.ro_paths.contains(&PathBuf::from("/etc/ssh")));
        assert!(!policy.ro_paths.contains(&PathBuf::from("/etc/kubernetes")));
        for toolchain_cfg in ["/etc/maven", "/etc/java-17-openjdk"] {
            assert!(
                policy.ro_paths.contains(&PathBuf::from(toolchain_cfg)),
                "expected curated toolchain config dir {toolchain_cfg} in ro_paths"
            );
            assert!(
                !policy.rw_paths.contains(&PathBuf::from(toolchain_cfg)),
                "toolchain config dir {toolchain_cfg} must remain read-only"
            );
        }
        assert!(!policy.ro_paths.contains(&PathBuf::from("/proc")));
        assert!(!policy.ro_paths.contains(&PathBuf::from("/proc/self")));
        for static_proc in [
            "/proc/cpuinfo",
            "/proc/meminfo",
            "/proc/stat",
            "/proc/sys/kernel",
            "/proc/sys/vm",
        ] {
            assert!(
                policy.ro_paths.contains(&PathBuf::from(static_proc)),
                "expected curated static procfs entry {static_proc}"
            );
        }

        // Explicit CARGO_HOME / RUSTUP_HOME override $HOME fallback; whitespace diff ignored.
        env.insert(
            "CARGO_HOME".into(),
            explicit_cargo.to_string_lossy().into_owned(),
        );
        env.insert(
            "RUSTUP_HOME".into(),
            explicit_rustup.to_string_lossy().into_owned(),
        );
        env.insert(crate::STEP_DIFF_ENV_VAR.into(), "  ".into());
        let explicit_policy = build_landlock_policy_paths(&ws, None, &env, &[], &[]);
        assert!(!explicit_policy.rw_paths.contains(&explicit_cargo));
        assert!(explicit_policy.ro_paths.contains(&explicit_cargo));
        assert!(!explicit_policy.ro_paths.contains(&cargo_dir));
        assert!(explicit_policy.ro_paths.contains(&explicit_rustup));

        // Online vs offline CARGO_HOME writable subdirs.
        for sub in ["registry", "git", ".package-cache", ".package-cache-mutate"] {
            let p = explicit_cargo.join(sub);
            if sub.starts_with('.') {
                std::fs::write(&p, "").unwrap();
            } else {
                std::fs::create_dir_all(&p).unwrap();
            }
        }
        std::fs::create_dir_all(explicit_cargo.join("registry/src")).unwrap();
        let online_policy = build_landlock_policy_paths(&ws, None, &env, &[], &[]);
        for sub in ["registry", "git", ".package-cache", ".package-cache-mutate"] {
            assert!(online_policy.rw_paths.contains(&explicit_cargo.join(sub)));
        }
        env.insert("CARGO_NET_OFFLINE".into(), "true".into());
        let offline_policy = build_landlock_policy_paths(&ws, None, &env, &[], &[]);
        for sub in ["registry", "git"] {
            assert!(!offline_policy.rw_paths.contains(&explicit_cargo.join(sub)));
        }
        for sub in ["registry/src", ".package-cache", ".package-cache-mutate"] {
            assert!(
                offline_policy.rw_paths.contains(&explicit_cargo.join(sub)),
                "offline CARGO_HOME must keep non-symlink {sub} writable"
            );
        }
        env.insert("CARGO_NET_OFFLINE".into(), "1".into());
        let offline_one = build_landlock_policy_paths(&ws, None, &env, &[], &[]);
        assert!(
            !offline_one
                .rw_paths
                .contains(&explicit_cargo.join("registry"))
        );
        assert!(
            offline_one
                .rw_paths
                .contains(&explicit_cargo.join("registry/src"))
        );
        assert!(
            offline_one
                .rw_paths
                .contains(&explicit_cargo.join(".package-cache"))
        );
        assert!(
            offline_one
                .rw_paths
                .contains(&explicit_cargo.join(".package-cache-mutate"))
        );
        env.remove("CARGO_NET_OFFLINE");

        // Reject empty, relative, root, parent-traversal, and root-symlink derived paths.
        assert!(!is_safe_landlock_derived_path(Path::new("")));
        assert!(!is_safe_landlock_derived_path(Path::new("relative/dir")));
        assert!(!is_safe_landlock_derived_path(Path::new("/")));
        assert!(!is_safe_landlock_derived_path(Path::new("/tmp/../etc")));
        assert!(is_safe_landlock_derived_path(&explicit_cargo));
        #[cfg(unix)]
        {
            let root_link = tmp.path().join("root-link");
            std::os::unix::fs::symlink("/", &root_link).unwrap();
            assert!(!is_safe_landlock_derived_path(&root_link));
        }
        let mut hostile_env = BTreeMap::new();
        hostile_env.insert("MAVEN_OPTS".into(), "-Dmaven.repo.local=/".into());
        hostile_env.insert(crate::STEP_DIFF_ENV_VAR.into(), "/".into());
        hostile_env.insert("CARGO_TARGET_DIR".into(), "/".into());
        hostile_env.insert("CARGO_HOME".into(), "/".into());
        hostile_env.insert("RUSTUP_HOME".into(), "/".into());
        hostile_env.insert("PATH".into(), "/:/tmp/../etc".into());
        let hostile_policy = build_landlock_policy_paths(&ws, None, &hostile_env, &[], &[]);
        assert!(!hostile_policy.rw_paths.contains(&PathBuf::from("/")));
        assert!(!hostile_policy.ro_paths.contains(&PathBuf::from("/")));
        assert!(
            !hostile_policy
                .ro_paths
                .contains(&PathBuf::from("/tmp/../etc"))
        );

        // Symlinked advisory-db outside CARGO_HOME is added to ro_paths; persistent advisory-dbs is never RW.
        #[cfg(unix)]
        {
            let ext_db = tmp.path().join("external-advisory-db");
            std::fs::create_dir_all(&ext_db).unwrap();
            let ext_canon = std::fs::canonicalize(&ext_db).unwrap();
            std::os::unix::fs::symlink(&ext_db, explicit_cargo.join("advisory-db")).unwrap();
            let adv_dbs = explicit_cargo.join("advisory-dbs");
            std::fs::create_dir_all(&adv_dbs).unwrap();
            std::os::unix::fs::symlink(
                &ext_db,
                adv_dbs.join(crate::cache_layout::CARGO_DENY_DEFAULT_ADVISORY_DB_DIR),
            )
            .unwrap();
            let symlink_policy = build_landlock_policy_paths(&ws, None, &env, &[], &[]);
            assert!(symlink_policy.ro_paths.contains(&ext_canon));
            assert!(!symlink_policy.rw_paths.contains(&adv_dbs));
            assert!(!symlink_policy.rw_paths.contains(&ext_canon));

            env.insert("CARGO_NET_OFFLINE".into(), "true".into());
            let offline_adv_policy = build_landlock_policy_paths(&ws, None, &env, &[], &[]);
            assert!(!offline_adv_policy.rw_paths.contains(&adv_dbs));
            assert!(offline_adv_policy.ro_paths.contains(&ext_canon));
            assert!(!offline_adv_policy.rw_paths.contains(&ext_canon));

            // External symlinks for registry/index, registry/cache, and git/db are added RO;
            // a symlinked registry/src must NOT be granted RW.
            let ext_root = tmp.path().join("external-offline-cargo");
            for rel in ["registry/index", "registry/cache", "git/db", "registry/src"] {
                let target = ext_root.join(rel);
                std::fs::create_dir_all(&target).unwrap();
                let link = explicit_cargo.join(rel);
                if link.exists() {
                    std::fs::remove_dir_all(&link).unwrap();
                }
                if let Some(parent) = link.parent() {
                    std::fs::create_dir_all(parent).unwrap();
                }
                std::os::unix::fs::symlink(&target, &link).unwrap();
            }
            let offline_sym_policy = build_landlock_policy_paths(&ws, None, &env, &[], &[]);
            for rel in ["registry/index", "registry/cache", "git/db"] {
                let canon = std::fs::canonicalize(ext_root.join(rel)).unwrap();
                assert!(
                    offline_sym_policy.ro_paths.contains(&canon),
                    "expected external offline symlink {rel} target in ro_paths"
                );
                assert!(
                    !offline_sym_policy.rw_paths.contains(&canon),
                    "external offline symlink {rel} target must never be in rw_paths"
                );
            }
            assert!(
                !offline_sym_policy
                    .rw_paths
                    .contains(&explicit_cargo.join("registry/src")),
                "symlinked registry/src must not be granted RW offline"
            );
            env.remove("CARGO_NET_OFFLINE");

            let local_db = cargo_dir.join("advisory-db");
            std::fs::create_dir_all(&local_db).unwrap();
            env.insert(
                "CARGO_HOME".into(),
                cargo_dir.to_string_lossy().into_owned(),
            );
            let in_tree_policy = build_landlock_policy_paths(&ws, None, &env, &[], &[]);
            assert!(
                !in_tree_policy
                    .ro_paths
                    .contains(&std::fs::canonicalize(&local_db).unwrap())
            );
        }
        assert!(!explicit_policy.ro_paths.contains(&rustup_dir));
        assert!(!explicit_policy.ro_paths.contains(&PathBuf::from("  ")));

        let empty_home = tmp.path().join("empty-home");
        std::fs::create_dir_all(&empty_home).unwrap();
        let mut no_cargo_env = BTreeMap::new();
        no_cargo_env.insert("HOME".into(), empty_home.to_string_lossy().into_owned());
        let no_cargo_policy = build_landlock_policy_paths(&ws, None, &no_cargo_env, &[], &[]);
        assert!(
            !no_cargo_policy
                .ro_paths
                .contains(&empty_home.join(".cargo"))
        );

        assert_eq!(
            extract_maven_repo_local("-Xmx512m -Dmaven.repo.local=/opt/m2"),
            Some(PathBuf::from("/opt/m2"))
        );
        assert_eq!(extract_maven_repo_local("-Xmx512m"), None);

        // Issue #273: SCCACHE_DIR is RO unless SCCACHE_LOCAL_RW_MODE=READ_WRITE; socket parent is RW.
        let sccache_dir = tmp.path().join("sccache");
        let sccache_sock_dir = tmp.path().join("sccache-sock");
        std::fs::create_dir_all(&sccache_dir).unwrap();
        std::fs::create_dir_all(&sccache_sock_dir).unwrap();
        let sock_file = sccache_sock_dir.join("s.sock");

        let mut sc_default = BTreeMap::new();
        sc_default.insert(
            "SCCACHE_DIR".into(),
            sccache_dir.to_string_lossy().into_owned(),
        );
        sc_default.insert(
            "SCCACHE_SERVER_UDS".into(),
            sock_file.to_string_lossy().into_owned(),
        );
        let p_sc_def = build_landlock_policy_paths(&ws, None, &sc_default, &[], &[]);
        assert!(p_sc_def.ro_paths.contains(&sccache_dir));
        assert!(!p_sc_def.rw_paths.contains(&sccache_dir));
        assert!(p_sc_def.rw_paths.contains(&sccache_sock_dir));

        // Issue #403: once `s.sock` exists as a Unix socket, grant file-only RW on `s.sock`
        // rather than RW on its parent directory.
        #[cfg(unix)]
        {
            let _sock_listener = std::os::unix::net::UnixListener::bind(&sock_file).unwrap();
            let p_sc_bound = build_landlock_policy_paths(&ws, None, &sc_default, &[], &[]);
            assert!(!p_sc_bound.rw_paths.contains(&sccache_sock_dir));
            assert!(p_sc_bound.rw_file_paths.contains(&sock_file));
            #[cfg(target_os = "linux")]
            {
                let built_sock = PreparedLandlock::build(&p_sc_bound).unwrap();
                assert!(built_sock.abi() >= 1);
            }
        }

        sc_default.insert("SCCACHE_LOCAL_RW_MODE".into(), "READ_ONLY".into());
        let p_sc_ro = build_landlock_policy_paths(&ws, None, &sc_default, &[], &[]);
        assert!(p_sc_ro.ro_paths.contains(&sccache_dir));
        assert!(!p_sc_ro.rw_paths.contains(&sccache_dir));

        sc_default.insert("SCCACHE_LOCAL_RW_MODE".into(), "read_write".into());
        let p_sc_rw = build_landlock_policy_paths(&ws, None, &sc_default, &[], &[]);
        assert!(p_sc_rw.rw_paths.contains(&sccache_dir));
        assert!(!p_sc_rw.ro_paths.contains(&sccache_dir));

        let mut sc_hostile = BTreeMap::new();
        sc_hostile.insert("SCCACHE_DIR".into(), "/".into());
        sc_hostile.insert("SCCACHE_LOCAL_RW_MODE".into(), "READ_WRITE".into());
        sc_hostile.insert("SCCACHE_SERVER_UDS".into(), "/tmp/../etc/s.sock".into());
        let p_sc_bad = build_landlock_policy_paths(&ws, None, &sc_hostile, &[], &[]);
        assert!(!p_sc_bad.rw_paths.contains(&PathBuf::from("/")));
        assert!(!p_sc_bad.ro_paths.contains(&PathBuf::from("/")));
        assert!(!p_sc_bad.rw_paths.contains(&PathBuf::from("/tmp/../etc")));

        // Issue #299: SUMEX_MUTANT_CACHE_SEED is RO and SUMEX_MUTANT_CACHE_OUT parent dir is RW.
        let mseed_dir = tmp.path().join("mutant-seed");
        let mout_dir = tmp.path().join("mutant-out");
        std::fs::create_dir_all(&mseed_dir).unwrap();
        std::fs::create_dir_all(&mout_dir).unwrap();
        let mseed_file = mseed_dir.join("seed.tsv");
        let mout_file = mout_dir.join("updates.tsv");
        std::fs::write(&mseed_file, b"").unwrap();
        std::fs::write(&mout_file, b"").unwrap();
        let mut mc_env = BTreeMap::new();
        mc_env.insert(
            crate::STEP_MUTANT_CACHE_SEED_ENV_VAR.into(),
            mseed_file.to_string_lossy().into_owned(),
        );
        mc_env.insert(
            crate::STEP_MUTANT_CACHE_OUT_ENV_VAR.into(),
            mout_file.to_string_lossy().into_owned(),
        );
        let p_mc = build_landlock_policy_paths(&ws, None, &mc_env, &[], &[]);
        assert!(p_mc.ro_paths.contains(&mseed_file));
        assert!(!p_mc.rw_paths.contains(&mseed_file));
        assert!(p_mc.rw_paths.contains(&mout_dir));
        assert!(!p_mc.ro_paths.contains(&mout_dir));

        #[cfg(target_os = "linux")]
        {
            let abi = probe_landlock_abi().expect("Landlock ABI on Linux 5.13+");
            // SAFETY: read-only kernel ABI query.
            let direct_abi = parse_landlock_abi_rc(unsafe { syscall_landlock_abi() }).unwrap();
            assert_eq!(abi, direct_abi);
            assert!(abi >= 1);
            let built = PreparedLandlock::build(&policy).unwrap();
            assert_eq!(built.abi(), abi);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn issue_355_landlock_blocks_sibling_proc_environ_and_allows_proc_self_and_static_proc() {
        use crate::SandboxRunner;

        struct ChildKillGuard(Option<std::process::Child>);
        impl Drop for ChildKillGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }

        let sentinel = format!("sentinel_355_{}", "k".repeat(24));
        let helper = std::process::Command::new("sleep")
            .arg("30")
            .env("SUMEX_I355_SENTINEL", &sentinel)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn same-UID helper");
        let helper_pid = helper.id();
        let mut guard = ChildKillGuard(Some(helper));
        assert!(
            guard.0.as_mut().unwrap().try_wait().unwrap().is_none(),
            "helper exited unexpectedly before /proc probe"
        );

        let helper_env_path = format!("/proc/{helper_pid}/environ");
        let mut parent_saw_sentinel = false;
        let mut env_blocked_by_outer = false;
        for _ in 0..20 {
            match std::fs::read(&helper_env_path) {
                Ok(bytes) => {
                    if String::from_utf8_lossy(&bytes).contains(&sentinel) {
                        parent_saw_sentinel = true;
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    env_blocked_by_outer = true;
                    break;
                }
                Err(_) => {}
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            parent_saw_sentinel || env_blocked_by_outer,
            "unconfined test process should read same-UID child {helper_env_path} unless blocked by outer sandbox"
        );

        let helper_cmdline_path = format!("/proc/{helper_pid}/cmdline");
        let mut parent_saw_cmdline = false;
        let mut cmdline_blocked_by_outer = false;
        for _ in 0..20 {
            match std::fs::read(&helper_cmdline_path) {
                Ok(bytes) => {
                    if String::from_utf8_lossy(&bytes).contains("sleep") {
                        parent_saw_cmdline = true;
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    cmdline_blocked_by_outer = true;
                    break;
                }
                Err(_) => {}
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            parent_saw_cmdline || cmdline_blocked_by_outer,
            "unconfined test process should read same-UID child {helper_cmdline_path} unless blocked by outer sandbox"
        );
        assert!(
            guard.0.as_mut().unwrap().try_wait().unwrap().is_none(),
            "helper exited unexpectedly after /proc probe"
        );

        let ws = tempfile::tempdir().unwrap();
        let runner =
            crate::EnvLocalRunner::default().with_sandbox(crate::sandbox::KernelSandboxConfig {
                mode: crate::sandbox::KernelIsolationMode::Strict,
                enable_landlock: true,
                enable_cgroups: false,
                enable_seccomp: false,
                enable_namespaces: false,
                ..crate::sandbox::KernelSandboxConfig::off()
            });
        let mk_step = |id: &str, commands: Vec<Vec<&str>>| sumex_core::StepSpec {
            id: id.into(),
            name: None,
            stage: sumex_core::Stage::PrePr,
            command: vec![],
            commands: commands
                .into_iter()
                .map(|c| c.into_iter().map(ToOwned::to_owned).collect())
                .collect(),
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: BTreeMap::new(),
            cache_policy: sumex_core::CachePolicy::Disabled,
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            flakiness: sumex_core::FlakinessConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            distiller: sumex_core::DistillerKind::Auto,
            isolation: sumex_core::IsolationTier::Auto,
            concurrency_group: None,
            concurrency: None,
            priority: sumex_core::StepPriority::Normal,
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            services: vec![],
            schedule: None,
        };

        // 1. Multi-command step proves `/proc/self` (per-child after fork) and static `/proc/cpuinfo` work.
        let self_step = mk_step(
            "proc-self-and-static",
            vec![
                vec!["cat", "/proc/self/status"],
                vec!["cat", "/proc/cpuinfo"],
            ],
        );
        let self_out = runner.execute_step(ws.path(), &self_step).await.unwrap();
        let self_stdout = String::from_utf8_lossy(&self_out.stdout);
        let self_stderr = String::from_utf8_lossy(&self_out.stderr);
        assert_eq!(self_out.exit_code, 0, "stderr={self_stderr}");
        assert!(self_stdout.contains("Pid:"), "stdout={self_stdout}");
        assert!(
            self_stdout.contains("processor") || self_stdout.len() > 32,
            "expected cpuinfo content"
        );
        assert!(
            runner
                .last_isolation_report()
                .expect("report")
                .landlock
                .is_enforced()
        );

        // 2. Direct child process cannot read sibling `/proc/<helper_pid>/environ`.
        let direct_step = mk_step("proc-direct", vec![vec!["cat", &helper_env_path]]);
        let direct_out = runner.execute_step(ws.path(), &direct_step).await.unwrap();
        let direct_stdout = String::from_utf8_lossy(&direct_out.stdout);
        let direct_stderr = String::from_utf8_lossy(&direct_out.stderr);
        assert_ne!(direct_out.exit_code, 0);
        assert!(!direct_stdout.contains(&sentinel));
        assert!(!direct_stderr.contains(&sentinel));
        assert!(
            direct_stderr.contains("Permission denied"),
            "stderr={direct_stderr}"
        );

        // 3. Grandchild process (via `timeout`, zero shell interpolation) also cannot read sibling environ.
        let grand_step = mk_step(
            "proc-grandchild",
            vec![vec!["timeout", "5", "cat", &helper_env_path]],
        );
        let grand_out = runner.execute_step(ws.path(), &grand_step).await.unwrap();
        let grand_stdout = String::from_utf8_lossy(&grand_out.stdout);
        let grand_stderr = String::from_utf8_lossy(&grand_out.stderr);
        assert_ne!(grand_out.exit_code, 0);
        assert!(!grand_stdout.contains(&sentinel));
        assert!(!grand_stderr.contains(&sentinel));
        assert!(
            grand_stderr.contains("Permission denied"),
            "stderr={grand_stderr}"
        );

        // 4. Sibling `/proc/<helper_pid>/cmdline` (readable under container AppArmor ptrace rules)
        // must also be blocked by our Landlock ruleset.
        let cmdline_step = mk_step("proc-cmdline", vec![vec!["cat", &helper_cmdline_path]]);
        let cmdline_out = runner.execute_step(ws.path(), &cmdline_step).await.unwrap();
        let cmdline_stdout = String::from_utf8_lossy(&cmdline_out.stdout);
        let cmdline_stderr = String::from_utf8_lossy(&cmdline_out.stderr);
        assert_ne!(cmdline_out.exit_code, 0);
        assert!(!cmdline_stdout.contains("sleep"));
        assert!(
            cmdline_stderr.contains("Permission denied"),
            "stderr={cmdline_stderr}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue_355_shared_prepared_sandbox_does_not_leak_proc_self_across_children() {
        use std::os::unix::process::CommandExt;
        use std::sync::Arc;

        struct ChildKillGuard(Option<std::process::Child>);
        impl Drop for ChildKillGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }

        let ws = tempfile::tempdir().unwrap();
        let cfg = crate::sandbox::KernelSandboxConfig {
            mode: crate::sandbox::KernelIsolationMode::Strict,
            enable_landlock: true,
            enable_cgroups: false,
            enable_seccomp: false,
            enable_namespaces: false,
            ..crate::sandbox::KernelSandboxConfig::off()
        };
        let mut env = BTreeMap::new();
        env.insert("PATH".into(), "/usr/bin:/bin".into());
        let sandbox = Arc::new(
            crate::sandbox::PreparedStepSandbox::prepare(
                &cfg,
                ws.path(),
                None,
                &env,
                &sumex_core::ResourceLimits::default(),
                "shared-ll-355",
            )
            .unwrap(),
        );

        let sentinel = format!("shared_sentinel_355_{}", "s".repeat(24));
        let mut helper_cmd = std::process::Command::new("sleep");
        helper_cmd
            .arg("30")
            .env("SUMEX_I355_SHARED_SENTINEL", &sentinel)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let sb_helper = Arc::clone(&sandbox);
        // SAFETY: `apply_in_pre_exec` performs only async-signal-safe syscalls.
        unsafe {
            helper_cmd.pre_exec(move || sb_helper.apply_in_pre_exec());
        }
        let helper = helper_cmd.spawn().expect("spawn sandboxed helper");
        let helper_pid = helper.id();
        let mut guard = ChildKillGuard(Some(helper));
        assert!(
            guard.0.as_mut().unwrap().try_wait().unwrap().is_none(),
            "helper exited unexpectedly before /proc probe"
        );

        let helper_env_path = format!("/proc/{helper_pid}/environ");
        let mut parent_saw_sentinel = false;
        let mut env_blocked_by_outer = false;
        for _ in 0..20 {
            match std::fs::read(&helper_env_path) {
                Ok(bytes) => {
                    if String::from_utf8_lossy(&bytes).contains(&sentinel) {
                        parent_saw_sentinel = true;
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    env_blocked_by_outer = true;
                    break;
                }
                Err(_) => {}
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            parent_saw_sentinel || env_blocked_by_outer,
            "parent should observe helper env at {helper_env_path} unless blocked by outer sandbox"
        );

        let helper_cmdline_path = format!("/proc/{helper_pid}/cmdline");
        let mut parent_saw_cmdline = false;
        let mut cmdline_blocked_by_outer = false;
        for _ in 0..20 {
            match std::fs::read(&helper_cmdline_path) {
                Ok(bytes) => {
                    if String::from_utf8_lossy(&bytes).contains("sleep") {
                        parent_saw_cmdline = true;
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    cmdline_blocked_by_outer = true;
                    break;
                }
                Err(_) => {}
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            parent_saw_cmdline || cmdline_blocked_by_outer,
            "parent should observe helper cmdline at {helper_cmdline_path} unless blocked by outer sandbox"
        );
        assert!(
            guard.0.as_mut().unwrap().try_wait().unwrap().is_none(),
            "helper exited unexpectedly after /proc probe"
        );

        let mut reader_cmd = std::process::Command::new("cat");
        reader_cmd.arg(&helper_env_path);
        let sb_reader = Arc::clone(&sandbox);
        // SAFETY: `apply_in_pre_exec` performs only async-signal-safe syscalls.
        unsafe {
            reader_cmd.pre_exec(move || sb_reader.apply_in_pre_exec());
        }
        let out = reader_cmd.output().expect("spawn second sandboxed child");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "child 2 must not read child 1 env");
        assert!(!stdout.contains(&sentinel));
        assert!(!stderr.contains(&sentinel));
        assert!(stderr.contains("Permission denied"), "stderr={stderr}");

        let mut cmdline_reader_cmd = std::process::Command::new("cat");
        cmdline_reader_cmd.arg(&helper_cmdline_path);
        let sb_cmdline_reader = Arc::clone(&sandbox);
        // SAFETY: `apply_in_pre_exec` performs only async-signal-safe syscalls.
        unsafe {
            cmdline_reader_cmd.pre_exec(move || sb_cmdline_reader.apply_in_pre_exec());
        }
        let cmdline_out = cmdline_reader_cmd
            .output()
            .expect("spawn third sandboxed child");
        let cmdline_stdout = String::from_utf8_lossy(&cmdline_out.stdout);
        let cmdline_stderr = String::from_utf8_lossy(&cmdline_out.stderr);
        assert!(
            !cmdline_out.status.success(),
            "child 3 must not read child 1 cmdline"
        );
        assert!(!cmdline_stdout.contains("sleep"));
        assert!(
            cmdline_stderr.contains("Permission denied"),
            "stderr={cmdline_stderr}"
        );
    }
}
