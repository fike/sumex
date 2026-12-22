// SPDX-License-Identifier: Apache-2.0

//! Linux Landlock filesystem confinement scoped to the step workspace, private temp dir,
//! toolchain caches, and read-only system runtime paths.

use crate::cache_layout::split_quoted_flags;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
#[cfg(any(target_os = "linux", test))]
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

#[cfg(target_os = "linux")]
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
#[cfg(target_os = "linux")]
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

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
    "/proc",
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
];

/// Returns the Landlock filesystem access bitmask handled for a given kernel ABI version.
#[cfg(any(target_os = "linux", test))]
pub fn handled_access_fs_for_abi(abi: u32) -> u64 {
    let mut mask = LANDLOCK_ACCESS_FS_EXECUTE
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
        | LANDLOCK_ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    mask
}

/// Read-only access mask for directories.
#[cfg(any(target_os = "linux", test))]
pub fn ro_dir_access() -> u64 {
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR
}

/// Read-only access mask for regular files.
#[cfg(any(target_os = "linux", test))]
pub fn ro_file_access() -> u64 {
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE
}

/// Read-write access mask for directories (explicitly denies `MAKE_CHAR` and `MAKE_BLOCK`).
#[cfg(any(target_os = "linux", test))]
pub fn rw_dir_access(abi: u32) -> u64 {
    let mut mask = handled_access_fs_for_abi(abi);
    mask &= !(LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_BLOCK);
    mask
}

/// Read-write access mask for regular files.
#[cfg(any(target_os = "linux", test))]
pub fn rw_file_access(abi: u32) -> u64 {
    let mut mask =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    mask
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
    pub ro_paths: Vec<PathBuf>,
}

fn push_unique_path(out: &mut Vec<PathBuf>, path: PathBuf) {
    if !path.as_os_str().is_empty() && !out.iter().any(|existing| existing == &path) {
        out.push(path);
    }
}

/// Builds deterministic Landlock RW and RO allowlists from workspace, private temp dir,
/// step environment, and operator-configured extra paths.
pub fn build_landlock_policy_paths(
    workspace_root: &Path,
    step_tmp: Option<&Path>,
    step_env: &BTreeMap<String, String>,
    extra_ro: &[PathBuf],
    extra_rw: &[PathBuf],
) -> LandlockPolicyPaths {
    let mut rw_paths = Vec::new();
    let mut ro_paths = Vec::new();

    push_unique_path(&mut rw_paths, workspace_root.to_path_buf());
    if let Some(tmp) = step_tmp {
        push_unique_path(&mut rw_paths, tmp.to_path_buf());
    }
    for key in RW_TOOLCHAIN_ENV_VARS {
        if let Some(val) = step_env.get(*key).filter(|v| !v.trim().is_empty()) {
            push_unique_path(&mut rw_paths, PathBuf::from(val));
        }
    }
    if let Some(maven_opts) = step_env.get("MAVEN_OPTS")
        && let Some(repo_local) = extract_maven_repo_local(maven_opts)
    {
        push_unique_path(&mut rw_paths, repo_local);
    }
    if let Some(cargo_home) = step_env.get("CARGO_HOME").filter(|v| !v.trim().is_empty()) {
        push_unique_path(&mut rw_paths, PathBuf::from(cargo_home));
    } else if let Some(home) = step_env.get("HOME").filter(|v| !v.trim().is_empty()) {
        let dot_cargo = PathBuf::from(home).join(".cargo");
        if dot_cargo.exists() {
            push_unique_path(&mut rw_paths, dot_cargo);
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
                push_unique_path(&mut ro_paths, entry);
            }
        }
    }
    if let Some(rustup_home) = step_env.get("RUSTUP_HOME").filter(|v| !v.trim().is_empty()) {
        push_unique_path(&mut ro_paths, PathBuf::from(rustup_home));
    } else if let Some(home) = step_env.get("HOME").filter(|v| !v.trim().is_empty()) {
        let dot_rustup = PathBuf::from(home).join(".rustup");
        if dot_rustup.exists() {
            push_unique_path(&mut ro_paths, dot_rustup);
        }
    }
    if let Some(diff_file) = step_env
        .get(crate::STEP_DIFF_ENV_VAR)
        .filter(|v| !v.trim().is_empty())
    {
        push_unique_path(&mut ro_paths, PathBuf::from(diff_file));
    }
    for p in extra_ro {
        push_unique_path(&mut ro_paths, p.clone());
    }

    LandlockPolicyPaths { rw_paths, ro_paths }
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

/// Probes the kernel's supported Landlock ABI version, returning `None` if unavailable.
#[cfg(target_os = "linux")]
pub fn probe_landlock_abi() -> Option<u32> {
    // SAFETY: passing `(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` queries the Landlock ABI
    // version without allocating a ruleset fd or dereferencing any pointer.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi > 0 {
        u32::try_from(abi).ok()
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn add_path_rule(
    ruleset_fd: libc::c_int,
    path: &Path,
    dir_access: u64,
    file_access: u64,
) -> Result<(), String> {
    let Ok(cpath) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) else {
        return Err(format!("path contains NUL byte: '{}'", path.display()));
    };
    // SAFETY: `cpath` is a valid NUL-terminated path; `O_PATH | O_CLOEXEC` opens without
    // reading file data and follows symlinks so `/bin` and `/etc/resolv.conf` resolve cleanly.
    let path_fd = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if path_fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOENT) | Some(libc::ENOTDIR) | Some(libc::EACCES)
        ) {
            return Ok(());
        }
        return Err(format!(
            "open '{}' for Landlock rule: {err}",
            path.display()
        ));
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
        return Err(format!(
            "fstat '{}' for Landlock rule: {err}",
            path.display()
        ));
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
        return Err(format!(
            "landlock_add_rule failed for '{}': {err}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) struct PreparedLandlock {
    ruleset_fd: std::os::fd::OwnedFd,
    abi: u32,
}

#[cfg(target_os = "linux")]
impl PreparedLandlock {
    pub(crate) fn build(paths: &LandlockPolicyPaths) -> Result<Self, String> {
        use std::os::fd::FromRawFd;

        let abi = probe_landlock_abi()
            .ok_or_else(|| "Landlock LSM is unavailable on this kernel".to_string())?;
        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_access_fs_for_abi(abi),
        };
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
        // Ensure ruleset fd never leaks into exec'd step processes.
        // SAFETY: `fd` is valid and `F_SETFD`/`FD_CLOEXEC` takes a scalar flag argument.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(format!(
                "set FD_CLOEXEC on landlock ruleset fd: {}",
                std::io::Error::last_os_error()
            ));
        }

        let rw_dir = rw_dir_access(abi);
        let rw_file = rw_file_access(abi);
        for p in &paths.rw_paths {
            add_path_rule(fd, p, rw_dir, rw_file)?;
        }

        let ro_dir = ro_dir_access();
        let ro_file = ro_file_access();
        for p in &paths.ro_paths {
            add_path_rule(fd, p, ro_dir, ro_file)?;
        }

        Ok(Self { ruleset_fd, abi })
    }

    pub(crate) fn abi(&self) -> u32 {
        self.abi
    }

    pub(crate) fn restrict_self_pre_exec(&self) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;

        let fd = self.ruleset_fd.as_raw_fd();
        // SAFETY: `fd` is a valid Landlock ruleset descriptor and `PR_SET_NO_NEW_PRIVS` was
        // already applied by the caller in `PreparedStepSandbox::apply_in_pre_exec`.
        let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, fd, 0u32) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: closes only the child's copy of `fd`; parent's `OwnedFd` remains valid.
        let _ = unsafe { libc::close(fd) };
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) struct PreparedLandlock;

#[cfg(not(target_os = "linux"))]
impl PreparedLandlock {
    pub(crate) fn build(_paths: &LandlockPolicyPaths) -> Result<Self, String> {
        Err("Landlock unavailable on non-Linux host".into())
    }

    pub(crate) fn abi(&self) -> u32 {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landlock_abi_masks_and_rw_policy_exclude_device_creation() {
        let v1 = handled_access_fs_for_abi(1);
        let v2 = handled_access_fs_for_abi(2);
        let v3 = handled_access_fs_for_abi(3);
        assert_eq!(v1 & LANDLOCK_ACCESS_FS_REFER, 0);
        assert_eq!(v1 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
        assert_ne!(v2 & LANDLOCK_ACCESS_FS_REFER, 0);
        assert_eq!(v2 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
        assert_ne!(v3 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);

        let rw_dir = rw_dir_access(3);
        assert_eq!(rw_dir & LANDLOCK_ACCESS_FS_MAKE_CHAR, 0);
        assert_eq!(rw_dir & LANDLOCK_ACCESS_FS_MAKE_BLOCK, 0);
        assert_ne!(rw_dir & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
        assert_ne!(rw_dir & LANDLOCK_ACCESS_FS_TRUNCATE, 0);

        assert_eq!(ro_file_access() & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
        assert_eq!(ro_dir_access() & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
        assert_eq!(rw_file_access(2) & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
        assert_ne!(rw_file_access(3) & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
    }

    #[test]
    fn landlock_policy_paths_include_toolchains_maven_and_diff_without_exposing_home() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let step_tmp = tmp.path().join("step-tmp");
        let fake_home = tmp.path().join("home");
        let cargo_dir = fake_home.join(".cargo");
        let rustup_dir = fake_home.join(".rustup");
        let m2_dir = tmp.path().join("m2 repo");
        let diff_file = tmp.path().join("changes.diff");
        let bin_dir = tmp.path().join("custom-bin");
        for d in [&ws, &step_tmp, &cargo_dir, &rustup_dir, &m2_dir, &bin_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(&diff_file, "diff").unwrap();

        let mut env = BTreeMap::new();
        env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
        env.insert(
            "MAVEN_OPTS".into(),
            format!("-Xmx1g \"-Dmaven.repo.local={}\"", m2_dir.display()),
        );
        env.insert("PATH".into(), bin_dir.to_string_lossy().into_owned());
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
        assert!(policy.rw_paths.contains(&cargo_dir));
        assert!(policy.rw_paths.contains(&m2_dir));
        assert!(policy.rw_paths.contains(&PathBuf::from("/extra/rw")));
        assert!(policy.rw_paths.contains(&PathBuf::from("/dev/null")));
        assert!(!policy.rw_paths.contains(&fake_home));

        assert!(policy.ro_paths.contains(&rustup_dir));
        assert!(policy.ro_paths.contains(&bin_dir));
        assert!(policy.ro_paths.contains(&diff_file));
        assert!(policy.ro_paths.contains(&PathBuf::from("/extra/ro")));
        assert!(!policy.ro_paths.contains(&fake_home));
        assert!(!policy.ro_paths.contains(&PathBuf::from("/etc/shadow")));
        assert!(!policy.ro_paths.contains(&PathBuf::from("/etc/ssh")));
        assert!(!policy.ro_paths.contains(&PathBuf::from("/etc/kubernetes")));

        assert_eq!(
            extract_maven_repo_local("-Xmx512m -Dmaven.repo.local=/opt/m2"),
            Some(PathBuf::from("/opt/m2"))
        );
        assert_eq!(extract_maven_repo_local("-Xmx512m"), None);
    }
}
