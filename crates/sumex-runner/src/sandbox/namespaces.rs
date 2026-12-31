// SPDX-License-Identifier: Apache-2.0

//! Linux namespace isolation (mount, UTS, IPC, optional network, and unprivileged userns
//! when permitted by host policy) with a one-time pre-fork capability probe.

const CLONE_FLAG_NEWNS: i32 = 0x0002_0000;
const CLONE_FLAG_NEWUTS: i32 = 0x0400_0000;
const CLONE_FLAG_NEWIPC: i32 = 0x0800_0000;
const CLONE_FLAG_NEWUSER: i32 = 0x1000_0000;
const CLONE_FLAG_NEWNET: i32 = 0x4000_0000;
const BASE_UNSHARE_FLAGS: i32 = CLONE_FLAG_NEWNS + CLONE_FLAG_NEWUTS + CLONE_FLAG_NEWIPC;

/// Formats a single-entry `/proc/self/{uid,gid}_map` identity mapping (`<id> <id> 1\n`).
pub fn format_single_id_map(id: u32) -> String {
    format!("{id} {id} 1\n")
}

/// Parses a `0`/`1` sysctl flag file.
pub fn parse_sysctl_bool(raw: &str) -> Option<bool> {
    match raw.trim() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Computes `unshare(2)` clone flags for mount/UTS/IPC and optional user/network namespaces.
pub fn compute_unshare_flags(needs_userns: bool, isolate_network: bool) -> i32 {
    let mut flags = BASE_UNSHARE_FLAGS;
    if needs_userns {
        flags += CLONE_FLAG_NEWUSER;
    }
    if isolate_network {
        flags += CLONE_FLAG_NEWNET;
    }
    flags
}

/// Privilege level determined before calling `unshare(2)`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NamespacePrivilege {
    Root,
    UnprivilegedUserns,
}

/// Evaluates EUID and sysctl flags before running the one-time userns fork probe.
/// Returns `Ok(Some(Root))` when EUID is 0, `Ok(None)` when unprivileged userns probing should run,
/// or `Err(reason)` when sysctl policy forbids unprivileged user namespaces.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn classify_namespace_sysctls(
    euid: u32,
    userns_clone: Option<&str>,
    apparmor_restrict: Option<&str>,
) -> Result<Option<NamespacePrivilege>, String> {
    if euid == 0 {
        return Ok(Some(NamespacePrivilege::Root));
    }
    if let Some(raw) = userns_clone
        && parse_sysctl_bool(raw) == Some(false)
    {
        return Err("unprivileged user namespaces disabled (unprivileged_userns_clone=0)".into());
    }
    if let Some(raw) = apparmor_restrict
        && parse_sysctl_bool(raw) == Some(true)
    {
        return Err(
            "unprivileged user namespaces restricted by AppArmor (apparmor_restrict_unprivileged_userns=1)".into(),
        );
    }
    Ok(None)
}

/// Pre-allocated namespace isolation plan applied after `fork()`.
#[cfg(any(target_os = "linux", test))]
pub(crate) struct NamespacePlan {
    flags: i32,
    needs_userns: bool,
    isolate_network: bool,
    uid_map_bytes: Vec<u8>,
    gid_map_bytes: Vec<u8>,
    summary: String,
}

#[cfg(any(target_os = "linux", test))]
impl NamespacePlan {
    pub(crate) fn summary(&self) -> &str {
        &self.summary
    }
}

/// Constructs a `NamespacePlan` from already-probed privilege and IDs.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn build_namespace_plan(
    privilege: NamespacePrivilege,
    uid: u32,
    gid: u32,
    isolate_network: bool,
) -> NamespacePlan {
    let needs_userns = privilege == NamespacePrivilege::UnprivilegedUserns;
    let flags = compute_unshare_flags(needs_userns, isolate_network);
    let mut parts = Vec::new();
    if needs_userns {
        parts.push("user");
    }
    parts.push("mnt");
    parts.push("uts");
    parts.push("ipc");
    if isolate_network {
        parts.push("net");
    }
    NamespacePlan {
        flags,
        needs_userns,
        isolate_network,
        uid_map_bytes: format_single_id_map(uid).into_bytes(),
        gid_map_bytes: format_single_id_map(gid).into_bytes(),
        summary: parts.join("+"),
    }
}

/// Writes `bytes` to a `/proc/self/*` control file using async-signal-safe syscalls.
///
/// # Safety
/// `path` must be a valid NUL-terminated path and `bytes` must remain readable for the syscall.
#[cfg(target_os = "linux")]
unsafe fn write_proc_bytes(path: &std::ffi::CStr, bytes: &[u8]) -> std::io::Result<()> {
    // SAFETY: `path` is a valid static NUL-terminated `/proc/self/*` path.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is open and valid, and `bytes` points to readable memory for `bytes.len()`.
    let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    let write_err = (written != bytes.len() as isize).then(std::io::Error::last_os_error);
    // SAFETY: `fd` is owned solely by this helper.
    unsafe {
        libc::close(fd);
    }
    if let Some(err) = write_err {
        return Err(err);
    }
    Ok(())
}

/// Classifies the `waitpid` result of the one-time unprivileged userns fork probe.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn classify_userns_probe_status(exited: bool, exit_code: i32) -> Result<(), String> {
    if exited && exit_code == 0 {
        Ok(())
    } else if exited {
        let detail = match exit_code {
            10 => "unshare(CLONE_NEWUSER) denied",
            11 => "write /proc/self/setgroups denied",
            12 => "write /proc/self/uid_map denied",
            _ => "probe exited non-zero",
        };
        Err(detail.into())
    } else {
        Err("userns probe terminated abnormally".into())
    }
}

/// Performs a one-time forked child probe to verify `unshare(CLONE_NEWUSER)` + `uid_map`.
///
/// Note: LLVM coverage instrumentation cannot flush profraw counters across `_exit()` in the
/// forked child, and AppArmor-restricted hosts reject unprivileged userns paths inside
/// `apply_namespaces_pre_exec`.
///
/// # Safety
/// The forked child runs only async-signal-safe syscalls and exits immediately via `_exit`.
#[cfg(target_os = "linux")]
unsafe fn probe_userns_via_fork() -> Result<(), String> {
    // SAFETY: `geteuid()` is always safe and returns the caller's effective UID.
    let uid = unsafe { libc::geteuid() };
    let uid_map = format_single_id_map(uid);
    // SAFETY: `fork()` creates a minimal child that calls only async-signal-safe syscalls.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!(
            "fork for userns probe failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if pid == 0 {
        // SAFETY: only async-signal-safe syscalls (`unshare`, `open`/`write`/`close`, `_exit`).
        unsafe {
            if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                libc::_exit(10);
            }
            if write_proc_bytes(c"/proc/self/setgroups", b"deny").is_err() {
                libc::_exit(11);
            }
            if write_proc_bytes(c"/proc/self/uid_map", uid_map.as_bytes()).is_err() {
                libc::_exit(12);
            }
            libc::_exit(0);
        }
    }
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `pid` is our just-forked child and `status` is valid writable memory.
        let rc = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("waitpid for userns probe failed: {err}"));
        }
        break;
    }
    classify_userns_probe_status(libc::WIFEXITED(status), libc::WEXITSTATUS(status))
}

#[cfg(target_os = "linux")]
pub(crate) fn probe_namespace_privilege() -> Result<NamespacePrivilege, String> {
    static CACHED: std::sync::OnceLock<Result<NamespacePrivilege, String>> =
        std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            // SAFETY: `geteuid()` takes no pointers and cannot fail.
            let euid = unsafe { libc::geteuid() };
            let userns_clone =
                std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone").ok();
            let apparmor_restrict =
                std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
                    .ok();
            if let Some(priv_level) = classify_namespace_sysctls(
                euid,
                userns_clone.as_deref(),
                apparmor_restrict.as_deref(),
            )? {
                return Ok(priv_level);
            }
            // SAFETY: forked probe performs only async-signal-safe syscalls and calls `_exit`.
            unsafe { probe_userns_via_fork()? };
            Ok(NamespacePrivilege::UnprivilegedUserns)
        })
        .clone()
}

#[cfg(target_os = "linux")]
pub(crate) fn prepare_namespace_plan(isolate_network: bool) -> Result<NamespacePlan, String> {
    let privilege = probe_namespace_privilege()?;
    // SAFETY: `geteuid()` and `getegid()` take no pointers and cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    Ok(build_namespace_plan(privilege, uid, gid, isolate_network))
}

/// Brings up `lo` inside a freshly unshared network namespace.
///
/// # Safety
/// Must only be called in a freshly forked child process after `unshare(CLONE_NEWNET)`.
#[cfg(target_os = "linux")]
unsafe fn bring_up_loopback() -> std::io::Result<()> {
    // SAFETY: opens an AF_INET datagram socket solely for loopback flag ioctls and closes it.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `ifreq` is plain C ABI bytes where zero-initialization is valid.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in req.ifr_name.iter_mut().zip(b"lo") {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: `sock` is valid and `&raw mut req` points to a properly aligned `ifreq`.
    let get_rc = unsafe { libc::ioctl(sock, libc::SIOCGIFFLAGS, &raw mut req) };
    if get_rc != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `sock` is owned solely by this helper.
        unsafe {
            libc::close(sock);
        }
        return Err(err);
    }
    // SAFETY: `SIOCGIFFLAGS` just populated `ifr_ifru.ifru_flags`.
    unsafe {
        req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }
    // SAFETY: `sock` is valid and `req` carries the updated loopback flags.
    let set_rc = unsafe { libc::ioctl(sock, libc::SIOCSIFFLAGS, &raw const req) };
    let saved_err = (set_rc != 0).then(std::io::Error::last_os_error);
    // SAFETY: `sock` is owned solely by this helper.
    unsafe {
        libc::close(sock);
    }
    if let Some(err) = saved_err {
        return Err(err);
    }
    Ok(())
}

/// Applies the prepared namespace plan inside a freshly forked child process.
///
/// # Safety
/// Must only be called in a freshly forked child process before `execve`.
#[cfg(target_os = "linux")]
pub(crate) unsafe fn apply_namespaces_pre_exec(plan: &NamespacePlan) -> std::io::Result<()> {
    // SAFETY: `plan.flags` contains only pre-validated `CLONE_NEW*` flags.
    if unsafe { libc::unshare(plan.flags) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if plan.needs_userns {
        // SAFETY: static/pre-allocated buffers written inside freshly unshared userns.
        unsafe {
            write_proc_bytes(c"/proc/self/setgroups", b"deny")?;
            write_proc_bytes(c"/proc/self/uid_map", &plan.uid_map_bytes)?;
            write_proc_bytes(c"/proc/self/gid_map", &plan.gid_map_bytes)?;
        }
    }
    // SAFETY: remounts `/` privately inside the child's new mount namespace so mounts cannot
    // propagate back to the host namespace.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if plan.isolate_network {
        // SAFETY: called immediately after `unshare(CLONE_NEWNET)`.
        unsafe {
            bring_up_loopback()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_id_maps_sysctls_unshare_flags_and_plans() {
        assert_eq!(format_single_id_map(1000), "1000 1000 1\n");
        assert_eq!(format_single_id_map(0), "0 0 1\n");

        assert_eq!(parse_sysctl_bool("0\n"), Some(false));
        assert_eq!(parse_sysctl_bool("1\n"), Some(true));
        assert_eq!(parse_sysctl_bool("2"), None);

        assert_eq!(
            BASE_UNSHARE_FLAGS,
            CLONE_FLAG_NEWNS | CLONE_FLAG_NEWUTS | CLONE_FLAG_NEWIPC
        );
        let base = compute_unshare_flags(false, false);
        assert_eq!(base, BASE_UNSHARE_FLAGS);
        assert_eq!(
            compute_unshare_flags(true, false),
            BASE_UNSHARE_FLAGS + CLONE_FLAG_NEWUSER
        );
        assert_eq!(
            compute_unshare_flags(false, true),
            BASE_UNSHARE_FLAGS + CLONE_FLAG_NEWNET
        );
        assert_eq!(
            compute_unshare_flags(true, true),
            BASE_UNSHARE_FLAGS + CLONE_FLAG_NEWUSER + CLONE_FLAG_NEWNET
        );

        assert_eq!(
            classify_namespace_sysctls(0, Some("0"), Some("1")).unwrap(),
            Some(NamespacePrivilege::Root)
        );
        assert!(classify_namespace_sysctls(1000, Some("0"), Some("0")).is_err());
        assert!(classify_namespace_sysctls(1000, Some("1"), Some("1")).is_err());
        assert_eq!(
            classify_namespace_sysctls(1000, Some("1"), Some("0")).unwrap(),
            None
        );
        assert_eq!(classify_namespace_sysctls(1000, None, None).unwrap(), None);

        let root_no_net = build_namespace_plan(NamespacePrivilege::Root, 0, 0, false);
        assert_eq!(root_no_net.summary(), "mnt+uts+ipc");
        assert!(!root_no_net.needs_userns);
        assert!(!root_no_net.isolate_network);
        assert_eq!(root_no_net.flags, BASE_UNSHARE_FLAGS);
        assert_eq!(root_no_net.uid_map_bytes, b"0 0 1\n");
        assert_eq!(root_no_net.gid_map_bytes, b"0 0 1\n");

        let root_net = build_namespace_plan(NamespacePrivilege::Root, 0, 0, true);
        assert_eq!(root_net.summary(), "mnt+uts+ipc+net");
        assert!(root_net.isolate_network);
        assert_eq!(root_net.flags, BASE_UNSHARE_FLAGS + CLONE_FLAG_NEWNET);

        let user_net =
            build_namespace_plan(NamespacePrivilege::UnprivilegedUserns, 1000, 1001, true);
        assert_eq!(user_net.summary(), "user+mnt+uts+ipc+net");
        assert!(user_net.needs_userns);
        assert_eq!(
            user_net.flags,
            BASE_UNSHARE_FLAGS + CLONE_FLAG_NEWUSER + CLONE_FLAG_NEWNET
        );
        assert_eq!(user_net.uid_map_bytes, b"1000 1000 1\n");
        assert_eq!(user_net.gid_map_bytes, b"1001 1001 1\n");
    }

    #[test]
    fn classifies_all_userns_probe_exit_statuses() {
        assert_eq!(classify_userns_probe_status(true, 0), Ok(()));
        assert_eq!(
            classify_userns_probe_status(true, 10),
            Err("unshare(CLONE_NEWUSER) denied".into())
        );
        assert_eq!(
            classify_userns_probe_status(true, 11),
            Err("write /proc/self/setgroups denied".into())
        );
        assert_eq!(
            classify_userns_probe_status(true, 12),
            Err("write /proc/self/uid_map denied".into())
        );
        assert_eq!(
            classify_userns_probe_status(true, 99),
            Err("probe exited non-zero".into())
        );
        assert_eq!(
            classify_userns_probe_status(false, 0),
            Err("userns probe terminated abnormally".into())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn write_proc_bytes_and_namespace_probes_behave_cleanly_on_linux() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("proc-sim");
        std::fs::write(&target, b"").unwrap();
        let target_c = std::ffi::CString::new(target.to_str().unwrap()).unwrap();
        // SAFETY: `target_c` is a valid NUL-terminated path to our temp file.
        unsafe { write_proc_bytes(&target_c, b"deny") }.unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"deny");

        let missing_c =
            std::ffi::CString::new(dir.path().join("missing").to_str().unwrap()).unwrap();
        assert_eq!(
            // SAFETY: `missing_c` is a valid NUL-terminated path.
            unsafe { write_proc_bytes(&missing_c, b"deny") }
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );

        let priv_res = probe_namespace_privilege();
        let plan_res = prepare_namespace_plan(false);
        assert_eq!(priv_res.is_ok(), plan_res.is_ok());
        match plan_res {
            Ok(plan) => assert!(plan.summary().contains("mnt+uts+ipc")),
            Err(reason) => assert!(!reason.trim().is_empty()),
        }
    }
}
