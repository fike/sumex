use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayBackend {
    FuseOverlayfs,
    KernelOverlay,
    CopyFallback,
}

/// Ephemeral Copy-on-Write OverlayFS mount (`lowerdir` read-only base + `upperdir` writable layer).
/// Prefers rootless `fuse-overlayfs` (`/dev/fuse`), falls back to kernel `mount -t overlay`,
/// and can transparently degrade to filtered copy via `mount_or_copy`.
pub struct OverlayMount {
    _work_root: TempDir,
    pub merged_dir: PathBuf,
    backend: OverlayBackend,
}

impl OverlayMount {
    pub fn backend(&self) -> OverlayBackend {
        self.backend
    }

    /// Attempts a zero-copy OverlayFS mount via rootless `fuse-overlayfs` or kernel `overlay`.
    pub fn try_mount(lower_dir: &Path) -> std::io::Result<Self> {
        let work_root = TempDir::new()?;
        let upper = work_root.path().join("upper");
        let work = work_root.path().join("work");
        let merged = work_root.path().join("merged");
        std::fs::create_dir_all(&upper)?;
        std::fs::create_dir_all(&work)?;
        std::fs::create_dir_all(&merged)?;

        let opts = format!(
            "lowerdir={},upperdir={},workdir={}",
            lower_dir.display(),
            upper.display(),
            work.display()
        );

        if let Ok(status) = Command::new("fuse-overlayfs")
            .args(["-o", &opts])
            .arg(&merged)
            .status()
            && status.success()
        {
            return Ok(Self {
                _work_root: work_root,
                merged_dir: merged,
                backend: OverlayBackend::FuseOverlayfs,
            });
        }

        if let Ok(status) = Command::new("mount")
            .args(["-t", "overlay", "overlay", "-o", &opts])
            .arg(&merged)
            .status()
            && status.success()
        {
            return Ok(Self {
                _work_root: work_root,
                merged_dir: merged,
                backend: OverlayBackend::KernelOverlay,
            });
        }

        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "neither fuse-overlayfs nor kernel overlayfs mount succeeded",
        ))
    }

    /// Mounts via OverlayFS when supported, or materializes a filtered writable copy otherwise.
    pub fn mount_or_copy(lower_dir: &Path) -> std::io::Result<Self> {
        match Self::try_mount(lower_dir) {
            Ok(m) => Ok(m),
            Err(_) => Self::copy_fallback(lower_dir),
        }
    }

    /// Materializes a filtered writable copy of `lower_dir` inside an ephemeral TempDir.
    pub fn copy_fallback(lower_dir: &Path) -> std::io::Result<Self> {
        let work_root = TempDir::new()?;
        let merged = work_root.path().join("merged");
        std::fs::create_dir_all(&merged)?;
        if lower_dir.exists() {
            copy_dir_filtered(lower_dir, &merged)?;
        }
        Ok(Self {
            _work_root: work_root,
            merged_dir: merged,
            backend: OverlayBackend::CopyFallback,
        })
    }
}

fn copy_dir_filtered(src: &Path, dst: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | "target" | "node_modules" | ".sumex-data"
        ) {
            continue;
        }
        let target = dst.join(&name);
        let meta = std::fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() {
            let link_target = std::fs::read_link(entry.path())?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(link_target, &target)?;
        } else if meta.is_dir() {
            std::fs::create_dir_all(&target)?;
            copy_dir_filtered(&entry.path(), &target)?;
        } else if meta.is_file() {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

impl Drop for OverlayMount {
    fn drop(&mut self) {
        match self.backend {
            OverlayBackend::FuseOverlayfs => {
                let ok = Command::new("fusermount3")
                    .args(["-u", "-z"])
                    .arg(&self.merged_dir)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !ok {
                    let _ = Command::new("fusermount")
                        .args(["-u", "-z"])
                        .arg(&self.merged_dir)
                        .status();
                }
            }
            OverlayBackend::KernelOverlay => {
                let _ = Command::new("umount")
                    .arg("-l")
                    .arg(&self.merged_dir)
                    .status();
            }
            OverlayBackend::CopyFallback => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_or_copy_and_copy_fallback_isolate_writes_from_lower_dir() {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(base.path().join("src")).unwrap();
        std::fs::create_dir_all(base.path().join("target/debug")).unwrap();
        std::fs::write(base.path().join("src/hello.txt"), "base-content\n").unwrap();
        std::fs::write(base.path().join("target/debug/bin"), "ignored\n").unwrap();

        let mounted = OverlayMount::mount_or_copy(base.path()).unwrap();
        assert_eq!(
            std::fs::read_to_string(mounted.merged_dir.join("src/hello.txt")).unwrap(),
            "base-content\n"
        );
        std::fs::write(mounted.merged_dir.join("src/hello.txt"), "mutated\n").unwrap();
        std::fs::write(mounted.merged_dir.join("new_file.txt"), "ephemeral\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(base.path().join("src/hello.txt")).unwrap(),
            "base-content\n"
        );
        assert!(!base.path().join("new_file.txt").exists());
        drop(mounted);

        let copied = OverlayMount::copy_fallback(base.path()).unwrap();
        assert_eq!(copied.backend(), OverlayBackend::CopyFallback);
        assert!(copied.merged_dir.join("src/hello.txt").exists());
        assert!(!copied.merged_dir.join("target").exists());
        std::fs::write(copied.merged_dir.join("src/hello.txt"), "copy-write\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(base.path().join("src/hello.txt")).unwrap(),
            "base-content\n"
        );
    }
}
