// SPDX-License-Identifier: Apache-2.0

use super::framing::generate_short_nonce_hex;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::process::Child;

pub(super) enum VmSocketDir {
    Temp(tempfile::TempDir),
    Manual(PathBuf),
}

impl VmSocketDir {
    pub(super) fn new() -> Self {
        let preferred_parent = Path::new("/tmp");
        if preferred_parent.is_dir()
            && let Ok(td) = tempfile::Builder::new()
                .prefix("sfx-")
                .tempdir_in(preferred_parent)
        {
            return Self::Temp(td);
        }
        if let Ok(td) = tempfile::Builder::new().prefix("sfx-").tempdir() {
            return Self::Temp(td);
        }
        let fallback = std::env::temp_dir().join(format!("sfx-{}", generate_short_nonce_hex()));
        let _ = std::fs::create_dir_all(&fallback);
        Self::Manual(fallback)
    }

    pub(super) fn path(&self) -> &Path {
        match self {
            Self::Temp(td) => td.path(),
            Self::Manual(p) => p.as_path(),
        }
    }
}

impl Drop for VmSocketDir {
    fn drop(&mut self) {
        if let Self::Manual(path) = self {
            let _ = crate::remove_dir_all_writable(path);
        }
    }
}

pub(super) struct FirecrackerVmGuard {
    pub(super) child: Option<Child>,
    pub(super) api_sock: PathBuf,
    pub(super) vsock_path: PathBuf,
    pub(super) tracked_child: Option<crate::fs_cleanup::TrackedChildGuard>,
}

impl FirecrackerVmGuard {
    pub(super) fn new(child: Child, api_sock: PathBuf, vsock_path: PathBuf) -> Self {
        let tracked_child = child
            .id()
            .and_then(|pid| crate::fs_cleanup::TrackedChildGuard::register("fc", pid, false));
        Self {
            child: Some(child),
            api_sock,
            vsock_path,
            tracked_child,
        }
    }

    pub(super) async fn shutdown(mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        if let Some(guard) = self.tracked_child.take() {
            guard.clear();
        }
        let _ = std::fs::remove_file(&self.api_sock);
        let _ = std::fs::remove_file(&self.vsock_path);
    }
}

impl Drop for FirecrackerVmGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let mut reaped = false;
            for _ in 0..10 {
                if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                    reaped = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            if !reaped {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = child.wait().await;
                    });
                } else {
                    let _ = std::thread::spawn(move || {
                        let deadline = Instant::now() + Duration::from_secs(5);
                        while Instant::now() < deadline {
                            if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    });
                }
            }
        }
        let _ = std::fs::remove_file(&self.api_sock);
        let _ = std::fs::remove_file(&self.vsock_path);
    }
}

pub(super) struct TempFilesCleanupGuard {
    pub(super) paths: Vec<PathBuf>,
    pub(super) armed: bool,
}

impl TempFilesCleanupGuard {
    pub(super) fn new(paths: Vec<PathBuf>) -> Self {
        Self { paths, armed: true }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFilesCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            for p in &self.paths {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}
/// Removes orphaned `sfx-*` socket directories under `base_dir` older than `min_age` (never follows symlinks).
pub fn sweep_stale_socket_dirs_in(base_dir: &Path, min_age: Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(base_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("sfx-") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let is_old = meta
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age >= min_age);
        if is_old && crate::remove_dir_all_writable(&path).is_ok() {
            removed = removed.saturating_add(1);
        }
    }
    removed
}

/// Removes orphaned `sfx-*` socket directories from `/tmp` (and `std::env::temp_dir()` when distinct).
pub fn sweep_stale_socket_dirs(min_age: Duration) -> usize {
    let mut removed = sweep_stale_socket_dirs_in(Path::new("/tmp"), min_age);
    let tmp = std::env::temp_dir();
    if tmp != Path::new("/tmp") {
        removed = removed.saturating_add(sweep_stale_socket_dirs_in(&tmp, min_age));
    }
    removed
}

/// Removes orphaned `*.tmp` files inside `snapshot_dir/slot_*` older than `min_age` (never follows symlinks).
pub fn sweep_stale_snapshot_temps(snapshot_dir: &Path, min_age: Duration) -> usize {
    let Ok(slots) = std::fs::read_dir(snapshot_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for slot in slots.flatten() {
        if !slot.file_name().to_string_lossy().starts_with("slot_") {
            continue;
        }
        let slot_path = slot.path();
        let Ok(slot_meta) = std::fs::symlink_metadata(&slot_path) else {
            continue;
        };
        if !slot_meta.file_type().is_dir() {
            continue;
        }
        let Ok(files) = std::fs::read_dir(&slot_path) else {
            continue;
        };
        for file in files.flatten() {
            if !file.file_name().to_string_lossy().ends_with(".tmp") {
                continue;
            }
            let fpath = file.path();
            let Ok(fmeta) = std::fs::symlink_metadata(&fpath) else {
                continue;
            };
            if !fmeta.file_type().is_file() {
                continue;
            }
            let is_old = fmeta
                .modified()
                .ok()
                .and_then(|m| m.elapsed().ok())
                .is_some_and(|age| age >= min_age);
            if is_old && std::fs::remove_file(&fpath).is_ok() {
                removed = removed.saturating_add(1);
            }
        }
    }
    removed
}
