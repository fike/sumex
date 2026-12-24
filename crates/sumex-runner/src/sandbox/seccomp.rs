// SPDX-License-Identifier: Apache-2.0

//! Baseline `seccomp-bpf` denylist blocking high-risk kernel syscalls (module loading,
//! tracing, mount/namespace escapes, keyring, `io_uring`, and time/hostname mutation).

/// Classic BPF instruction matching Linux `struct sock_filter`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

pub const BPF_LD_W_ABS: u16 = 0x20;
pub const BPF_JMP_JEQ_K: u16 = 0x15;
pub const BPF_JMP_JGE_K: u16 = 0x35;
pub const BPF_JMP_JSET_K: u16 = 0x45;
pub const BPF_RET_K: u16 = 0x06;

pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;
pub const SECCOMP_DATA_ARG0_LO_OFFSET: u32 = 16;
/// Bitmask covering `CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET`.
pub const CLONE_NEW_NAMESPACE_MASK: u32 = 0x7E02_0000;

/// Builds a classic BPF seccomp filter that enforces `expected_arch` and rejects every syscall
/// number in `denied_syscalls` with `SECCOMP_RET_ERRNO + errno_val`.
pub fn build_seccomp_bpf(
    expected_arch: u32,
    denied_syscalls: &[u32],
    errno_val: u16,
) -> Result<Vec<SockFilter>, String> {
    build_seccomp_bpf_with_guards(expected_arch, denied_syscalls, errno_val, &[], 0, None)
}

/// Builds a classic BPF seccomp filter enforcing `expected_arch`, optional `ENOSYS` fallbacks
/// (e.g. `clone3`), optional `clone(flags)` namespace-bit blocking, and an exact-match denylist.
pub fn build_seccomp_bpf_with_guards(
    expected_arch: u32,
    denied_syscalls: &[u32],
    errno_val: u16,
    enosys_syscalls: &[u32],
    enosys_errno: u16,
    clone_ns_guard: Option<(u32, u32)>,
) -> Result<Vec<SockFilter>, String> {
    if denied_syscalls.len() > usize::from(u8::MAX) {
        return Err(format!(
            "seccomp denylist length {} exceeds single-jump BPF limit {}",
            denied_syscalls.len(),
            u8::MAX
        ));
    }
    let deny_ret = SECCOMP_RET_ERRNO + u32::from(errno_val);
    let enosys_ret = SECCOMP_RET_ERRNO + u32::from(enosys_errno);
    let mut filter = Vec::with_capacity(denied_syscalls.len() + enosys_syscalls.len() * 2 + 13);
    // Load `seccomp_data.arch` (offset 4).
    filter.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    // Jump over the arch-mismatch RET if `arch == expected_arch`.
    filter.push(SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: expected_arch,
    });
    filter.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: deny_ret,
    });
    // Load `seccomp_data.nr` (offset 0).
    filter.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });
    // Reject Linux x32 ABI syscalls (`nr | 0x4000_0000`) on x86_64 so callers cannot bypass
    // the exact-match denylist while preserving `AUDIT_ARCH_X86_64`.
    if expected_arch == AUDIT_ARCH_X86_64 {
        filter.push(SockFilter {
            code: BPF_JMP_JGE_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        });
        filter.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: deny_ret,
        });
    }
    for &nr in enosys_syscalls {
        filter.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: nr,
        });
        filter.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: enosys_ret,
        });
    }
    if let Some((clone_nr, ns_mask)) = clone_ns_guard {
        filter.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 4,
            k: clone_nr,
        });
        filter.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARG0_LO_OFFSET,
        });
        filter.push(SockFilter {
            code: BPF_JMP_JSET_K,
            jt: 0,
            jf: 1,
            k: ns_mask,
        });
        filter.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: deny_ret,
        });
        filter.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
    }
    let total = denied_syscalls.len();
    for (idx, &nr) in denied_syscalls.iter().enumerate() {
        let jt =
            u8::try_from(total - idx).map_err(|_| "seccomp jump offset exceeded u8".to_string())?;
        filter.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt,
            jf: 0,
            k: nr,
        });
    }
    filter.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    filter.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: deny_ret,
    });
    Ok(filter)
}

/// Parses the return code of `prctl(PR_GET_SECCOMP)`.
pub fn parse_pr_get_seccomp_rc(rc: i32) -> bool {
    rc >= 0
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn target_arch_and_denylist() -> (u32, Vec<u32>) {
    #[cfg(target_arch = "x86_64")]
    let arch = AUDIT_ARCH_X86_64;
    #[cfg(target_arch = "aarch64")]
    let arch = AUDIT_ARCH_AARCH64;

    let raw: &[libc::c_long] = &[
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_acct,
        libc::SYS_syslog,
        libc::SYS_vhangup,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_kcmp,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_fsmount,
        libc::SYS_fsopen,
        libc::SYS_fspick,
        libc::SYS_fsconfig,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_mount_setattr,
        libc::SYS_settimeofday,
        libc::SYS_clock_settime,
        libc::SYS_adjtimex,
        libc::SYS_clock_adjtime,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_keyctl,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_pidfd_getfd,
        libc::SYS_personality,
        libc::SYS_vmsplice,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_modify_ldt,
    ];
    let list = raw
        .iter()
        .filter_map(|&nr| u32::try_from(nr).ok())
        .collect();
    (arch, list)
}

/// Calls `prctl(PR_GET_SECCOMP)` directly.
///
/// # Safety
/// Takes no pointers and queries the calling thread's seccomp mode.
#[cfg(target_os = "linux")]
pub(crate) unsafe fn syscall_pr_get_seccomp() -> i32 {
    // SAFETY: `prctl(PR_GET_SECCOMP)` takes no pointers and reports the current thread's mode.
    unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) }
}

#[cfg(target_os = "linux")]
pub(crate) struct PreparedSeccomp {
    filter: Vec<SockFilter>,
    summary: String,
}

#[cfg(target_os = "linux")]
impl PreparedSeccomp {
    pub(crate) fn build() -> Result<Self, String> {
        // SAFETY: read-only seccomp mode query.
        if !parse_pr_get_seccomp_rc(unsafe { syscall_pr_get_seccomp() }) {
            return Err("seccomp is unavailable on this kernel".into());
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let (arch, denied) = target_arch_and_denylist();
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        return Err("baseline seccomp-bpf filter is only defined for x86_64 and aarch64".into());
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let count = denied.len();
            let filter = build_seccomp_bpf_with_guards(
                arch,
                &denied,
                libc::EPERM as u16,
                &[libc::SYS_clone3 as u32],
                libc::ENOSYS as u16,
                Some((libc::SYS_clone as u32, CLONE_NEW_NAMESPACE_MASK)),
            )?;
            Ok(Self {
                filter,
                summary: format!("denylist({count})+clone_guard"),
            })
        }
    }

    pub(crate) fn summary(&self) -> &str {
        &self.summary
    }

    /// Installs the prepared seccomp-bpf filter in the calling forked child process.
    ///
    /// # Safety
    /// Must only be called in a freshly forked child process after `PR_SET_NO_NEW_PRIVS` and
    /// before `execve`. `self.filter` must remain live and unmodified for the syscall duration.
    pub(crate) unsafe fn install_pre_exec(&self) -> std::io::Result<()> {
        let len = u16::try_from(self.filter.len()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seccomp filter exceeds u16 instruction count",
            )
        })?;
        let prog = SockFprog {
            len,
            filter: self.filter.as_ptr(),
        };
        // SAFETY: `PR_SET_NO_NEW_PRIVS` was already enabled in `PreparedStepSandbox::apply_in_pre_exec`,
        // `self.filter` lives in the parent across `spawn` and is unchanged in the forked child,
        // and `prog` points to a valid classic BPF instruction array.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &raw const prog,
                0,
                0,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_bpf(filter: &[SockFilter], arch: u32, nr: u32) -> u32 {
        eval_bpf_with_arg0(filter, arch, nr, 0)
    }

    fn eval_bpf_with_arg0(filter: &[SockFilter], arch: u32, nr: u32, arg0_lo: u32) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        for _ in 0..filter.len().saturating_add(4) {
            let ins = filter[pc];
            pc += 1;
            match ins.code {
                BPF_LD_W_ABS => {
                    acc = match ins.k {
                        0 => nr,
                        4 => arch,
                        SECCOMP_DATA_ARG0_LO_OFFSET => arg0_lo,
                        other => panic!("unexpected seccomp_data offset {other}"),
                    };
                }
                BPF_JMP_JEQ_K => {
                    let jump = if acc == ins.k { ins.jt } else { ins.jf };
                    pc += usize::from(jump);
                }
                BPF_JMP_JGE_K => {
                    let jump = if acc >= ins.k { ins.jt } else { ins.jf };
                    pc += usize::from(jump);
                }
                BPF_JMP_JSET_K => {
                    let jump = if (acc & ins.k) != 0 { ins.jt } else { ins.jf };
                    pc += usize::from(jump);
                }
                BPF_RET_K => return ins.k,
                other => panic!("unexpected BPF opcode {other:#x}"),
            }
        }
        panic!("BPF program did not terminate");
    }

    #[test]
    fn bpf_builder_enforces_arch_blocks_all_denied_and_checks_boundaries() {
        let denied = [101u32, 165, 321, 425];
        let filter = build_seccomp_bpf(AUDIT_ARCH_X86_64, &denied, 1).unwrap();

        assert_eq!(
            eval_bpf(&filter, AUDIT_ARCH_AARCH64, 0),
            SECCOMP_RET_ERRNO | 1
        );
        assert_eq!(eval_bpf(&filter, 0x4000_0003, 1), SECCOMP_RET_ERRNO | 1);

        for nr in denied {
            assert_eq!(
                eval_bpf(&filter, AUDIT_ARCH_X86_64, nr),
                SECCOMP_RET_ERRNO | 1
            );
        }
        for nr in [0u32, 1, 59, 257] {
            assert_eq!(eval_bpf(&filter, AUDIT_ARCH_X86_64, nr), SECCOMP_RET_ALLOW);
        }
        assert_eq!(
            eval_bpf(&filter, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT - 1),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(&filter, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT),
            SECCOMP_RET_ERRNO | 1
        );
        assert_eq!(
            eval_bpf(&filter, AUDIT_ARCH_X86_64, 101 | X32_SYSCALL_BIT),
            SECCOMP_RET_ERRNO | 1
        );

        let empty = build_seccomp_bpf(AUDIT_ARCH_AARCH64, &[], 1).unwrap();
        assert_eq!(eval_bpf(&empty, AUDIT_ARCH_AARCH64, 63), SECCOMP_RET_ALLOW);
        assert_eq!(
            eval_bpf(&empty, AUDIT_ARCH_AARCH64, X32_SYSCALL_BIT),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(&empty, AUDIT_ARCH_X86_64, 63),
            SECCOMP_RET_ERRNO | 1
        );

        // Exact boundary: 255 fits in u8 jump offset, 256 is rejected.
        let exact_max: Vec<u32> = (0..255).collect();
        let max_filter = build_seccomp_bpf(AUDIT_ARCH_X86_64, &exact_max, 1).unwrap();
        assert_eq!(
            eval_bpf(&max_filter, AUDIT_ARCH_X86_64, 0),
            SECCOMP_RET_ERRNO | 1
        );
        assert_eq!(
            eval_bpf(&max_filter, AUDIT_ARCH_X86_64, 254),
            SECCOMP_RET_ERRNO | 1
        );
        assert_eq!(
            eval_bpf(&max_filter, AUDIT_ARCH_X86_64, 255),
            SECCOMP_RET_ALLOW
        );

        let too_many: Vec<u32> = (0..256).collect();
        assert!(build_seccomp_bpf(AUDIT_ARCH_X86_64, &too_many, 1).is_err());

        assert!(!parse_pr_get_seccomp_rc(-1));
        assert!(parse_pr_get_seccomp_rc(0));
        assert!(parse_pr_get_seccomp_rc(2));

        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            // SAFETY: read-only seccomp mode query.
            assert!(parse_pr_get_seccomp_rc(unsafe { syscall_pr_get_seccomp() }));
            let built = PreparedSeccomp::build().unwrap();
            #[cfg(target_arch = "x86_64")]
            let (arch, expected_count) = (AUDIT_ARCH_X86_64, 49);
            #[cfg(target_arch = "aarch64")]
            let (arch, expected_count) = (AUDIT_ARCH_AARCH64, 48);
            assert_eq!(
                built.summary(),
                format!("denylist({expected_count})+clone_guard")
            );
            assert_eq!(
                eval_bpf(&built.filter, arch, libc::SYS_clone3 as u32),
                SECCOMP_RET_ERRNO | libc::ENOSYS as u32
            );
            assert_eq!(
                eval_bpf_with_arg0(&built.filter, arch, libc::SYS_clone as u32, 0),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_bpf_with_arg0(
                    &built.filter,
                    arch,
                    libc::SYS_clone as u32,
                    (libc::CLONE_VM | libc::CLONE_THREAD) as u32,
                ),
                SECCOMP_RET_ALLOW
            );
            for ns_flag in [
                libc::CLONE_NEWNS,
                libc::CLONE_NEWCGROUP,
                libc::CLONE_NEWUTS,
                libc::CLONE_NEWIPC,
                libc::CLONE_NEWUSER,
                libc::CLONE_NEWPID,
                libc::CLONE_NEWNET,
            ] {
                assert_eq!(
                    eval_bpf_with_arg0(&built.filter, arch, libc::SYS_clone as u32, ns_flag as u32,),
                    SECCOMP_RET_ERRNO | libc::EPERM as u32
                );
            }
            for nr in [
                libc::SYS_pidfd_getfd,
                libc::SYS_personality,
                libc::SYS_vmsplice,
                #[cfg(target_arch = "x86_64")]
                libc::SYS_modify_ldt,
            ] {
                assert_eq!(
                    eval_bpf(&built.filter, arch, nr as u32),
                    SECCOMP_RET_ERRNO | libc::EPERM as u32
                );
            }
        }
    }
}
