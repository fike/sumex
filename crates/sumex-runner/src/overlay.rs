use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

/// Ephemeral OverlayFS mount (`lowerdir` read-only base + `upperdir` writable patch layer).
/// Eliminates O(N) repo copies when running with `CAP_SYS_ADMIN` (e.g. systemd / K8s DaemonSet).
pub struct OverlayMount {
    _work_root: TempDir,
    pub merged_dir: PathBuf,
    mounted: bool,
}

impl OverlayMount {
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
        let status = Command::new("mount")
            .args(["-t", "overlay", "overlay", "-o", &opts])
            .arg(&merged)
            .status()?;

        if !status.success() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "overlayfs mount failed (requires CAP_SYS_ADMIN)",
            ));
        }

        Ok(Self {
            _work_root: work_root,
            merged_dir: merged,
            mounted: true,
        })
    }
}

impl Drop for OverlayMount {
    fn drop(&mut self) {
        if self.mounted {
            let _ = Command::new("umount").arg(&self.merged_dir).status();
        }
    }
}
