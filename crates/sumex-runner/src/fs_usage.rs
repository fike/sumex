// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

/// Total and unprivileged-available capacity of the filesystem hosting a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilesystemSpace {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

fn space_from_statvfs_fields(
    blocks: u64,
    bavail: u64,
    frsize: u64,
    bsize: u64,
) -> Option<FilesystemSpace> {
    let block_size = if frsize != 0 { frsize } else { bsize };
    if block_size == 0 {
        return None;
    }
    Some(FilesystemSpace {
        total_bytes: blocks.saturating_mul(block_size),
        available_bytes: bavail.saturating_mul(block_size),
    })
}

/// Returns filesystem capacity statistics for `path` using `statvfs` on Unix.
///
/// Returns `None` when the path does not exist, contains an interior NUL byte,
/// or the platform does not support `statvfs`.
pub fn filesystem_space_bytes(path: &Path) -> Option<FilesystemSpace> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut stats = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
        // SAFETY: `c_path` is a valid NUL-terminated string living for the duration of
        // the call, and `stats` points to properly aligned writable memory for `statvfs`.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), stats.as_mut_ptr()) };
        if rc != 0 {
            return None;
        }
        // SAFETY: `statvfs` returned 0, guaranteeing `stats` is fully initialized.
        let stats = unsafe { stats.assume_init() };
        // Helper accepts both u32 (macOS/32-bit) and u64 (Linux x86_64) statvfs fields cleanly.
        fn statvfs_u64<T: Into<u64>>(v: T) -> u64 {
            v.into()
        }
        space_from_statvfs_fields(
            statvfs_u64(stats.f_blocks),
            statvfs_u64(stats.f_bavail),
            statvfs_u64(stats.f_frsize),
            statvfs_u64(stats.f_bsize),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filesystem_space_reports_valid_bounds_and_none_for_missing() {
        assert_eq!(
            space_from_statvfs_fields(100, 50, 4096, 512),
            Some(FilesystemSpace {
                total_bytes: 409_600,
                available_bytes: 204_800,
            })
        );
        assert_eq!(
            space_from_statvfs_fields(100, 50, 0, 512),
            Some(FilesystemSpace {
                total_bytes: 51_200,
                available_bytes: 25_600,
            })
        );
        assert_eq!(space_from_statvfs_fields(100, 50, 0, 0), None);

        let dir = tempfile::tempdir().unwrap();
        let space = filesystem_space_bytes(dir.path()).expect("statvfs must succeed on tempdir");
        assert!(space.total_bytes >= 1024 * 1024);
        assert!(space.available_bytes <= space.total_bytes);

        let missing = dir.path().join("does-not-exist-sumex");
        assert!(filesystem_space_bytes(&missing).is_none());

        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let nul_path = Path::new(OsStr::from_bytes(b"/tmp/bad\0path"));
            assert!(filesystem_space_bytes(nul_path).is_none());
        }
    }
}
