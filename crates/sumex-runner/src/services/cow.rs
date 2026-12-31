// SPDX-License-Identifier: Apache-2.0

//! Copy-on-Write (`FICLONE` reflink with recursive full-copy fallback) snapshot cloning
//! for ephemeral step database services.

use crate::RunnerError;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

/// Copy strategy used when materializing an ephemeral snapshot directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowCloneMode {
    /// Every cloned regular file succeeded via kernel `FICLONE` reflink sharing extents.
    Reflink,
    /// At least one file fell back to full byte copy (or no regular files were present).
    FullCopy,
}

/// Summary metrics for a snapshot directory clone operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CowCloneResult {
    pub files_copied: usize,
    pub files_reflinked: usize,
    pub bytes_copied: u64,
    pub mode: CowCloneMode,
}

#[cfg(target_os = "linux")]
const FICLONE_IOCTL: libc::c_ulong = 0x4004_9409;

#[cfg(target_os = "linux")]
/// Attempts a kernel `FICLONE` copy-on-write reflink from `src` to `dst`.
///
/// # Safety
/// Both `src` and `dst` must refer to open, valid regular file descriptors owned by the caller.
unsafe fn try_reflink_file_ioctl(src: &File, dst: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: Caller guarantees both raw fds remain open regular files for the duration of the ioctl.
    let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE_IOCTL as _, src.as_raw_fd()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Attempts a Linux `FICLONE` copy-on-write reflink between two open regular files.
/// Returns `Ok(())` when the kernel cloned extents without copying data, or an `io::Error`.
pub fn try_reflink_files(src: &File, dst: &File) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: Both `src` and `dst` are valid open File handles borrowed for this ioctl.
        unsafe { try_reflink_file_ioctl(src, dst) }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (src, dst);
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }
}

fn compute_clone_mode(files_copied: usize, files_reflinked: usize) -> CowCloneMode {
    if files_reflinked > 0 && files_reflinked == files_copied {
        CowCloneMode::Reflink
    } else {
        CowCloneMode::FullCopy
    }
}

fn apply_clone_stats(result: &mut CowCloneResult, reflinked: bool, bytes: u64) {
    result.files_copied += 1;
    if reflinked {
        result.files_reflinked += 1;
    }
    result.bytes_copied += bytes;
}

fn clone_regular_file_with(
    src: &Path,
    dst: &Path,
    try_reflink: impl FnOnce(&File, &File) -> std::io::Result<()>,
) -> std::io::Result<(bool, u64)> {
    let mut src_file = File::open(src)?;
    let meta = src_file.metadata()?;
    let mut dst_file = File::create(dst)?;

    let reflinked = try_reflink(&src_file, &dst_file).is_ok();
    let bytes = if reflinked {
        meta.len()
    } else {
        std::io::copy(&mut src_file, &mut dst_file)?
    };
    dst_file.set_permissions(meta.permissions())?;
    Ok((reflinked, bytes))
}

fn clone_regular_file(src: &Path, dst: &Path) -> std::io::Result<(bool, u64)> {
    clone_regular_file_with(src, dst, |src_file, dst_file| {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: Both `src_file` and `dst_file` are open regular files owned by `clone_regular_file_with`.
            unsafe { try_reflink_file_ioctl(src_file, dst_file) }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (src_file, dst_file);
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        }
    })
}

fn clone_dir_recursive(
    src: &Path,
    dst: &Path,
    result: &mut CowCloneResult,
    dir_perms: &mut Vec<(PathBuf, fs::Permissions)>,
) -> Result<(), RunnerError> {
    let mut entries: Vec<_> = fs::read_dir(src)
        .map_err(|e| {
            RunnerError::ServiceFailed(format!(
                "failed to read snapshot dir '{}': {e}",
                src.display()
            ))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            RunnerError::ServiceFailed(format!(
                "failed to iterate snapshot dir '{}': {e}",
                src.display()
            ))
        })?;
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path).map_err(|e| {
            RunnerError::ServiceFailed(format!(
                "failed to stat snapshot entry '{}': {e}",
                src_path.display()
            ))
        })?;
        let ftype = meta.file_type();
        if ftype.is_symlink() {
            return Err(RunnerError::ServiceFailed(format!(
                "snapshot entry '{}' must not be a symlink",
                src_path.display()
            )));
        }
        if ftype.is_dir() {
            fs::create_dir_all(&dst_path).map_err(|e| {
                RunnerError::ServiceFailed(format!(
                    "failed to create dir '{}': {e}",
                    dst_path.display()
                ))
            })?;
            clone_dir_recursive(&src_path, &dst_path, result, dir_perms)?;
            // Record post-order so restrictive modes (e.g. 0o555) are only applied after
            // every descendant in the entire snapshot tree succeeds.
            dir_perms.push((dst_path, meta.permissions()));
        } else if ftype.is_file() {
            let (reflinked, bytes) = clone_regular_file(&src_path, &dst_path).map_err(|e| {
                RunnerError::ServiceFailed(format!(
                    "failed to clone snapshot file '{}': {e}",
                    src_path.display()
                ))
            })?;
            apply_clone_stats(result, reflinked, bytes);
        } else {
            return Err(RunnerError::ServiceFailed(format!(
                "unsupported special file in snapshot dir: '{}'",
                src_path.display()
            )));
        }
    }
    Ok(())
}

/// Clones `src` snapshot directory into `dst` using Linux `FICLONE` CoW reflinks where supported,
/// falling back cleanly to full byte copy while rejecting symlinks and special files.
pub fn clone_snapshot_dir(src: &Path, dst: &Path) -> Result<CowCloneResult, RunnerError> {
    let src_meta = fs::symlink_metadata(src).map_err(|e| {
        RunnerError::ServiceFailed(format!(
            "snapshot_dir '{}' is unreadable: {e}",
            src.display()
        ))
    })?;
    if src_meta.file_type().is_symlink() {
        return Err(RunnerError::ServiceFailed(format!(
            "snapshot_dir '{}' must not be a symlink",
            src.display()
        )));
    }
    if !src_meta.is_dir() {
        return Err(RunnerError::ServiceFailed(format!(
            "snapshot_dir '{}' must be a directory",
            src.display()
        )));
    }
    fs::create_dir_all(dst).map_err(|e| {
        RunnerError::ServiceFailed(format!(
            "failed to create snapshot target '{}': {e}",
            dst.display()
        ))
    })?;

    let mut result = CowCloneResult {
        files_copied: 0,
        files_reflinked: 0,
        bytes_copied: 0,
        mode: CowCloneMode::FullCopy,
    };
    let mut dir_perms = Vec::new();
    clone_dir_recursive(src, dst, &mut result, &mut dir_perms)?;
    for (dir_path, perms) in dir_perms {
        fs::set_permissions(&dir_path, perms).map_err(|e| {
            RunnerError::ServiceFailed(format!(
                "failed to preserve permissions on '{}': {e}",
                dir_path.display()
            ))
        })?;
    }
    result.mode = compute_clone_mode(result.files_copied, result.files_reflinked);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_clone_mode_boundaries() {
        assert_eq!(compute_clone_mode(0, 0), CowCloneMode::FullCopy);
        assert_eq!(compute_clone_mode(2, 0), CowCloneMode::FullCopy);
        assert_eq!(compute_clone_mode(2, 1), CowCloneMode::FullCopy);
        assert_eq!(compute_clone_mode(2, 2), CowCloneMode::Reflink);
    }

    #[test]
    fn clones_nested_snapshot_without_mutating_source_and_preserves_permissions() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let sub = src.path().join("base");
        fs::create_dir_all(&sub).unwrap();
        let data_file = sub.join("state.bin");
        let payload = b"seed-postgres-page-v1";
        fs::write(&data_file, payload).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&data_file, fs::Permissions::from_mode(0o640)).unwrap();
            fs::set_permissions(&sub, fs::Permissions::from_mode(0o750)).unwrap();
        }

        let target = dst.path().join("clone");
        let stats = clone_snapshot_dir(src.path(), &target).unwrap();
        assert_eq!(stats.files_copied, 1);
        assert_eq!(stats.bytes_copied, payload.len() as u64);
        assert_eq!(fs::read(target.join("base/state.bin")).unwrap(), payload);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(target.join("base/state.bin"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let dir_mode = fs::metadata(target.join("base"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o640);
            assert_eq!(dir_mode, 0o750);
        }

        fs::write(target.join("base/state.bin"), b"mutated").unwrap();
        assert_eq!(fs::read(&data_file).unwrap(), payload);
    }

    #[test]
    fn clones_empty_directory_and_rejects_missing_file_and_symlinks() {
        let empty = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let stats = clone_snapshot_dir(empty.path(), &dst.path().join("out")).unwrap();
        assert_eq!(stats.files_copied, 0);
        assert_eq!(stats.files_reflinked, 0);
        assert_eq!(stats.bytes_copied, 0);
        assert_eq!(stats.mode, CowCloneMode::FullCopy);

        let missing = empty.path().join("does-not-exist");
        assert!(clone_snapshot_dir(&missing, &dst.path().join("m")).is_err());

        let file_path = empty.path().join("regular.txt");
        fs::write(&file_path, b"x").unwrap();
        assert!(clone_snapshot_dir(&file_path, &dst.path().join("f")).is_err());

        #[cfg(unix)]
        {
            let link_root = dst.path().join("root-link");
            std::os::unix::fs::symlink(empty.path(), &link_root).unwrap();
            assert!(matches!(
                clone_snapshot_dir(&link_root, &dst.path().join("l1")),
                Err(RunnerError::ServiceFailed(msg)) if msg.contains("symlink")
            ));

            let with_inner_link = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(&file_path, with_inner_link.path().join("evil")).unwrap();
            assert!(matches!(
                clone_snapshot_dir(with_inner_link.path(), &dst.path().join("l2")),
                Err(RunnerError::ServiceFailed(msg)) if msg.contains("symlink")
            ));
        }
    }

    #[test]
    fn clone_regular_file_with_handles_reflink_and_fallback_and_stats() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.bin");
        let dst_reflink = dir.path().join("reflink.bin");
        let dst_copy = dir.path().join("copy.bin");
        let payload = b"cow-payload-bytes";
        fs::write(&src, payload).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&src, fs::Permissions::from_mode(0o640)).unwrap();
        }

        let (reflinked, r_bytes) =
            clone_regular_file_with(&src, &dst_reflink, |_, _| Ok(())).unwrap();
        assert!(reflinked);
        assert_eq!(r_bytes, payload.len() as u64);

        let (copied_reflinked, c_bytes) = clone_regular_file_with(&src, &dst_copy, |_, _| {
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        })
        .unwrap();
        assert!(!copied_reflinked);
        assert_eq!(c_bytes, payload.len() as u64);
        assert_eq!(fs::read(&dst_copy).unwrap(), payload);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&dst_reflink).unwrap().permissions().mode() & 0o777,
                0o640
            );
            assert_eq!(
                fs::metadata(&dst_copy).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }

        let mut stats = CowCloneResult {
            files_copied: 0,
            files_reflinked: 0,
            bytes_copied: 0,
            mode: CowCloneMode::FullCopy,
        };
        apply_clone_stats(&mut stats, true, 12);
        assert_eq!(stats.files_copied, 1);
        assert_eq!(stats.files_reflinked, 1);
        assert_eq!(stats.bytes_copied, 12);
        apply_clone_stats(&mut stats, false, 8);
        assert_eq!(stats.files_copied, 2);
        assert_eq!(stats.files_reflinked, 1);
        assert_eq!(stats.bytes_copied, 20);

        // `try_reflink_files` must match `try_reflink_file_ioctl` on both CoW (btrfs/xfs) and
        // non-CoW (tmpfs/ext4) filesystems without failing fatally.
        let target_parent =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target");
        let reflink_dir = if target_parent.is_dir() {
            tempfile::tempdir_in(&target_parent).unwrap()
        } else {
            tempfile::tempdir().unwrap()
        };
        let rf_src = reflink_dir.path().join("src.bin");
        fs::write(&rf_src, payload).unwrap();
        let src_file = File::open(&rf_src).unwrap();
        let dst_file = File::create(reflink_dir.path().join("try_reflink.bin")).unwrap();
        let reflinked_os = try_reflink_files(&src_file, &dst_file).is_ok();
        #[cfg(target_os = "linux")]
        {
            let dst_ioctl = File::create(reflink_dir.path().join("ioctl_reflink.bin")).unwrap();
            // SAFETY: Both handles are open regular files owned by this test.
            let ioctl_ok = unsafe { try_reflink_file_ioctl(&src_file, &dst_ioctl) }.is_ok();
            assert_eq!(reflinked_os, ioctl_ok);
        }
        if reflinked_os {
            assert_eq!(
                fs::read(reflink_dir.path().join("try_reflink.bin")).unwrap(),
                payload
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn clone_snapshot_dir_rejects_special_files_collisions_and_readonly_reflink() {
        let root = tempfile::tempdir().unwrap();

        // Unix socket inside src must be rejected as unsupported special file.
        let sock_src = root.path().join("sock_src");
        fs::create_dir_all(&sock_src).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(sock_src.join("svc.sock")).unwrap();
        assert!(matches!(
            clone_snapshot_dir(&sock_src, &root.path().join("sock_dst")),
            Err(RunnerError::ServiceFailed(msg)) if msg.contains("special file")
        ));

        // dst under a regular file fails to create target dir.
        let blocker = root.path().join("blocker");
        fs::write(&blocker, b"x").unwrap();
        let empty_src = root.path().join("empty_src");
        fs::create_dir_all(&empty_src).unwrap();
        assert!(matches!(
            clone_snapshot_dir(&empty_src, &blocker.join("child")),
            Err(RunnerError::ServiceFailed(msg)) if msg.contains("snapshot target")
        ));

        // File/dir collisions at dst/sub and dst/file.bin fail cleanly.
        let src_dir = root.path().join("src_dir");
        fs::create_dir_all(src_dir.join("sub")).unwrap();
        fs::write(src_dir.join("file.bin"), b"payload").unwrap();

        let dst_sub_file = root.path().join("dst_sub_file");
        fs::create_dir_all(&dst_sub_file).unwrap();
        fs::write(dst_sub_file.join("sub"), b"block").unwrap();
        assert!(matches!(
            clone_snapshot_dir(&src_dir, &dst_sub_file),
            Err(RunnerError::ServiceFailed(msg)) if msg.contains("create dir")
        ));

        let dst_file_dir = root.path().join("dst_file_dir");
        fs::create_dir_all(dst_file_dir.join("file.bin")).unwrap();
        assert!(matches!(
            clone_snapshot_dir(&src_dir, &dst_file_dir),
            Err(RunnerError::ServiceFailed(msg)) if msg.contains("clone snapshot file")
        ));

        // try_reflink_files on a read-only destination descriptor returns an io::Error.
        let ro_src = root.path().join("ro_src");
        let ro_dst = root.path().join("ro_dst");
        fs::write(&ro_src, b"abc").unwrap();
        fs::write(&ro_dst, b"xyz").unwrap();
        let src_f = File::open(&ro_src).unwrap();
        let dst_ro_f = File::open(&ro_dst).unwrap();
        assert!(try_reflink_files(&src_f, &dst_ro_f).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn issue_453_clone_snapshot_defers_readonly_dir_perms_until_full_copy_succeeds() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src");
        let aaa = src.join("aaa");
        let zzz = src.join("zzz");
        fs::create_dir_all(&aaa).unwrap();
        fs::create_dir_all(&zzz).unwrap();
        let ok_file = aaa.join("ok.txt");
        fs::write(&ok_file, b"ok").unwrap();
        fs::set_permissions(&aaa, fs::Permissions::from_mode(0o555)).unwrap();
        std::os::unix::fs::symlink(&ok_file, zzz.join("bad_link")).unwrap();

        let dst = root.path().join("dst");
        let err = clone_snapshot_dir(&src, &dst).unwrap_err();
        assert!(matches!(err, RunnerError::ServiceFailed(msg) if msg.contains("symlink")));

        let dst_aaa_mode = fs::metadata(dst.join("aaa")).unwrap().permissions().mode();
        assert_ne!(
            dst_aaa_mode & 0o200,
            0,
            "partial clone failure must not chmod dst/aaa read-only before full copy completes"
        );
        fs::set_permissions(&aaa, fs::Permissions::from_mode(0o755)).unwrap();
    }
}
