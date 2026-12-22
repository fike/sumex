// SPDX-License-Identifier: Apache-2.0

//! Linux namespace isolation (mount, UTS, IPC, optional network, and unprivileged userns
//! when permitted by host policy) with a one-time pre-fork capability probe.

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
#[cfg(target_os = "linux")]
pub fn compute_unshare_flags(needs_userns: bool, isolate_network: bool) -> libc::c_int {
    let mut flags = libc::CLONE_NEWNS | libc::CLONE_NEWUTS | libc::CLONE_NEWIPC;
    if needs_userns {
        flags |= libc::CLONE_NEWUSER;
    }
    if isolate_network {
        flags |= libc::CLONE_NEWNET;
    }
    flags
}

/// Non-Linux helper mirror for cross-platform unit tests.
#[cfg(not(target_os = "linux"))]
pub fn compute_unshare_flags(needs_userns: bool, isolate_network: bool) -> i32 {
    const NEWNS: i32 = 0x0002_0000;
    const NEWUTS: i32 = 0x0400_0000;
    const NEWIPC: i32 = 0x0800_0000;
    const NEWUSER: i32 = 0x1000_0000;
    const NEWNET: i32 = 0x4000_0000;
    let mut flags = NEWNS | NEWUTS | NEWIPC;
    if needs_userns {
        flags |= NEWUSER;
    }
    if isolate_network {
        flags |= NEWNET;
    }
    flags
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NamespacePrivilege {
    Root,
    UnprivilegedUserns,
}

#[cfg(target_os = "linux")]
fn write_proc_bytes(path: &std::ffi::CStr, bytes: &[u8]) -> std::io::Result<()> {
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

#[cfg(target_os = "linux")]
fn probe_userns_via_fork() -> Result<(), String> {
    // SAFETY: `geteuid()` is always safe and returns the caller's effective UID.
    let uid = unsafe { libc::geteuid() };
    let uid_map = format_single_id_map(uid);
    // SAFETY: `fork()` creates a minimal single-threaded probe child that performs only
    // async-signal-safe syscalls and exits immediately via `_exit`.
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
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
        Ok(())
    } else if libc::WIFEXITED(status) {
        let code = libc::WEXITSTATUS(status);
        let detail = match code {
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

#[cfg(target_os = "linux")]
pub(crate) fn probe_namespace_privilege() -> Result<NamespacePrivilege, String> {
    static CACHED: std::sync::OnceLock<Result<NamespacePrivilege, String>> =
        std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            // SAFETY: `geteuid()` takes no pointers and cannot fail.
            if unsafe { libc::geteuid() } == 0 {
                return Ok(NamespacePrivilege::Root);
            }
            if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
                && parse_sysctl_bool(&raw) == Some(false)
            {
                return Err("unprivileged user namespaces disabled (unprivileged_userns_clone=0)".into());
            }
            if let Ok(raw) =
                std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
                && parse_sysctl_bool(&raw) == Some(true)
            {
                return Err(
                    "unprivileged user namespaces restricted by AppArmor (apparmor_restrict_unprivileged_userns=1)".into(),
                );
            }
            probe_userns_via_fork()?;
            Ok(NamespacePrivilege::UnprivilegedUserns)
        })
        .clone()
}

#[cfg(target_os = "linux")]
pub(crate) struct NamespacePlan {
    flags: libc::c_int,
    needs_userns: bool,
    isolate_network: bool,
    uid_map_bytes: Vec<u8>,
    gid_map_bytes: Vec<u8>,
    summary: String,
}

#[cfg(target_os = "linux")]
impl NamespacePlan {
    pub(crate) fn summary(&self) -> &str {
        &self.summary
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn prepare_namespace_plan(isolate_network: bool) -> Result<NamespacePlan, String> {
    let privilege = probe_namespace_privilege()?;
    let needs_userns = privilege == NamespacePrivilege::UnprivilegedUserns;
    // SAFETY: `geteuid()` and `getegid()` take no pointers and cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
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
    Ok(NamespacePlan {
        flags,
        needs_userns,
        isolate_network,
        uid_map_bytes: format_single_id_map(uid).into_bytes(),
        gid_map_bytes: format_single_id_map(gid).into_bytes(),
        summary: parts.join("+"),
    })
}

#[cfg(target_os = "linux")]
fn bring_up_loopback() -> std::io::Result<()> {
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

#[cfg(target_os = "linux")]
pub(crate) fn apply_namespaces_pre_exec(plan: &NamespacePlan) -> std::io::Result<()> {
    // SAFETY: `plan.flags` contains only pre-validated `CLONE_NEW*` flags.
    if unsafe { libc::unshare(plan.flags) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if plan.needs_userns {
        write_proc_bytes(c"/proc/self/setgroups", b"deny")?;
        write_proc_bytes(c"/proc/self/uid_map", &plan.uid_map_bytes)?;
        write_proc_bytes(c"/proc/self/gid_map", &plan.gid_map_bytes)?;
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
        bring_up_loopback()?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) struct NamespacePlan;

#[cfg(not(target_os = "linux"))]
impl NamespacePlan {
    pub(crate) fn summary(&self) -> &str {
        "unavailable"
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn prepare_namespace_plan(_isolate_network: bool) -> Result<NamespacePlan, String> {
    Err("Linux namespaces unavailable on non-Linux host".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_id_maps_parses_sysctls_and_computes_unshare_flags() {
        assert_eq!(format_single_id_map(1000), "1000 1000 1\n");
        assert_eq!(format_single_id_map(0), "0 0 1\n");

        assert_eq!(parse_sysctl_bool("0\n"), Some(false));
        assert_eq!(parse_sysctl_bool("1\n"), Some(true));
        assert_eq!(parse_sysctl_bool("2"), None);

        #[cfg(target_os = "linux")]
        {
            let base = compute_unshare_flags(false, false);
            assert_ne!(base & libc::CLONE_NEWNS, 0);
            assert_ne!(base & libc::CLONE_NEWUTS, 0);
            assert_ne!(base & libc::CLONE_NEWIPC, 0);
            assert_eq!(base & libc::CLONE_NEWUSER, 0);
            assert_eq!(base & libc::CLONE_NEWNET, 0);

            let full = compute_unshare_flags(true, true);
            assert_ne!(full & libc::CLONE_NEWUSER, 0);
            assert_ne!(full & libc::CLONE_NEWNET, 0);
        }
    }
}
