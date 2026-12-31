// SPDX-License-Identifier: Apache-2.0

use super::framing::generate_short_nonce_hex;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::process::Child;

pub(super) enum VmSocketDir {
    Temp(tempfile::TempDir),
    Manual(PathBuf),
}

pub(super) fn default_private_socket_parent() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        let euid = crate::fs_cleanup::current_euid();
        let dir = PathBuf::from(format!("/tmp/sfx-{euid}"));
        if let Ok(meta) = std::fs::symlink_metadata(&dir) {
            if !meta.file_type().is_dir() || meta.uid() != euid {
                return None;
            }
            if (meta.permissions().mode() & 0o077) != 0 {
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            }
            return Some(dir);
        }
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => Some(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = std::fs::symlink_metadata(&dir).ok()?;
                (meta.file_type().is_dir() && meta.uid() == euid).then_some(dir)
            }
            Err(_) => None,
        }
    }
    #[cfg(not(unix))]
    {
        None
    }
}

impl VmSocketDir {
    pub(super) fn new() -> Self {
        if let Some(private_parent) = default_private_socket_parent()
            && let Ok(td) = tempfile::Builder::new()
                .prefix("d-")
                .tempdir_in(&private_parent)
        {
            crate::fs_cleanup::write_owner_pid_marker(td.path());
            return Self::Temp(td);
        }
        let preferred_parent = Path::new("/tmp");
        if preferred_parent.is_dir()
            && let Ok(td) = tempfile::Builder::new()
                .prefix("sfx-")
                .tempdir_in(preferred_parent)
        {
            crate::fs_cleanup::write_owner_pid_marker(td.path());
            return Self::Temp(td);
        }
        if let Ok(td) = tempfile::Builder::new().prefix("sfx-").tempdir() {
            crate::fs_cleanup::write_owner_pid_marker(td.path());
            return Self::Temp(td);
        }
        let nonce = generate_short_nonce_hex().unwrap_or_else(|_| std::process::id().to_string());
        let fallback = default_private_socket_parent()
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("sfx-{nonce}"));
        let _ = std::fs::create_dir_all(&fallback);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&fallback, std::fs::Permissions::from_mode(0o700));
        }
        crate::fs_cleanup::write_owner_pid_marker(&fallback);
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
/// Removes orphaned `sfx-*` (or `d-*` under private `/tmp/sfx-<euid>`) socket directories under
/// `base_dir` owned by the current UID and older than `min_age` (never follows symlinks or
/// deletes directories with a live `.sumex-owner-pid` marker).
pub fn sweep_stale_socket_dirs_in(base_dir: &Path, min_age: Duration) -> usize {
    sweep_stale_socket_dirs_in_with_prefixes(base_dir, min_age, &["sfx-"])
}

fn sweep_stale_socket_dirs_in_with_prefixes(
    base_dir: &Path,
    min_age: Duration,
    prefixes: &[&str],
) -> usize {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    let Ok(entries) = std::fs::read_dir(base_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !prefixes.iter().any(|p| name_str.starts_with(p)) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        #[cfg(unix)]
        if meta.uid() != crate::fs_cleanup::current_euid() {
            continue;
        }
        if crate::fs_cleanup::is_dir_owner_marker_alive(&path) {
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

/// Removes orphaned Firecracker socket directories from private `/tmp/sfx-<euid>` and legacy
/// `/tmp` (and `std::env::temp_dir()` when distinct), strictly scoped to the current UID.
pub fn sweep_stale_socket_dirs(min_age: Duration) -> usize {
    let mut removed = 0usize;
    if let Some(private_parent) = default_private_socket_parent() {
        removed = removed.saturating_add(sweep_stale_socket_dirs_in_with_prefixes(
            &private_parent,
            min_age,
            &["d-", "sfx-"],
        ));
    }
    removed = removed.saturating_add(sweep_stale_socket_dirs_in(Path::new("/tmp"), min_age));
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;
    use tokio::process::Command;

    #[test]
    fn temp_files_cleanup_guard_removes_when_armed_and_keeps_when_disarmed() {
        let dir = tempfile::tempdir().unwrap();
        let f_armed = dir.path().join("armed.tmp");
        let f_disarmed = dir.path().join("disarmed.tmp");
        std::fs::write(&f_armed, b"a").unwrap();
        std::fs::write(&f_disarmed, b"d").unwrap();

        {
            let _guard = TempFilesCleanupGuard::new(vec![f_armed.clone()]);
        }
        assert!(!f_armed.exists());

        {
            let mut guard = TempFilesCleanupGuard::new(vec![f_disarmed.clone()]);
            guard.disarm();
        }
        assert!(f_disarmed.exists());
    }

    #[test]
    fn vm_socket_dir_manual_drop_removes_directory() {
        let dir = tempfile::tempdir().unwrap();
        let manual_path = dir.path().join("manual-sfx");
        std::fs::create_dir_all(&manual_path).unwrap();
        std::fs::write(manual_path.join("sock"), b"x").unwrap();
        {
            let sd = VmSocketDir::Manual(manual_path.clone());
            assert_eq!(sd.path(), manual_path.as_path());
            assert!(manual_path.exists());
        }
        assert!(!manual_path.exists());
    }

    #[tokio::test]
    async fn firecracker_vm_guard_shutdown_kills_child_and_removes_sockets() {
        let dir = tempfile::tempdir().unwrap();
        let api_sock = dir.path().join("api.sock");
        let vsock_path = dir.path().join("vsock.sock");
        std::fs::write(&api_sock, b"a").unwrap();
        std::fs::write(&vsock_path, b"v").unwrap();

        let child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let guard = FirecrackerVmGuard::new(child, api_sock.clone(), vsock_path.clone());
        assert!(guard.tracked_child.is_some());
        guard.shutdown().await;
        assert!(!api_sock.exists());
        assert!(!vsock_path.exists());
    }

    #[test]
    fn sweep_helpers_cover_missing_non_matching_dir_tmp_and_symlink_edges() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        assert_eq!(sweep_stale_socket_dirs_in(&missing, Duration::ZERO), 0);
        assert_eq!(sweep_stale_snapshot_temps(&missing, Duration::ZERO), 0);

        let old_time = std::time::SystemTime::now() - Duration::from_secs(3600);
        let non_sfx = dir.path().join("other-dir");
        let aged_sfx = dir.path().join("sfx-old");
        let fresh_sfx = dir.path().join("sfx-fresh");
        std::fs::create_dir_all(&non_sfx).unwrap();
        std::fs::create_dir_all(&aged_sfx).unwrap();
        std::fs::create_dir_all(&fresh_sfx).unwrap();
        #[cfg(unix)]
        {
            let _ = std::fs::File::open(&aged_sfx)
                .unwrap()
                .set_modified(old_time);
            std::os::unix::fs::symlink(&non_sfx, dir.path().join("sfx-link")).unwrap();
        }
        assert_eq!(
            sweep_stale_socket_dirs_in(dir.path(), Duration::from_secs(60)),
            1
        );
        assert!(!aged_sfx.exists());
        assert!(fresh_sfx.exists());
        assert!(non_sfx.exists());

        let snap_root = dir.path().join("snaps");
        let not_slot = snap_root.join("other_0");
        let slot = snap_root.join("slot_0");
        let dir_tmp = slot.join("nested.tmp");
        let aged_file = slot.join("old.tmp");
        let fresh_file = slot.join("new.tmp");
        std::fs::create_dir_all(&not_slot).unwrap();
        std::fs::create_dir_all(&dir_tmp).unwrap();
        std::fs::write(not_slot.join("keep.tmp"), b"k").unwrap();
        std::fs::write(&aged_file, b"o").unwrap();
        std::fs::write(&fresh_file, b"n").unwrap();
        #[cfg(unix)]
        {
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .open(&aged_file)
                .unwrap()
                .set_modified(old_time);
            let _ = std::fs::File::open(&dir_tmp)
                .unwrap()
                .set_modified(old_time);
            std::os::unix::fs::symlink(&fresh_file, slot.join("sym.tmp")).unwrap();
        }
        assert_eq!(
            sweep_stale_snapshot_temps(&snap_root, Duration::from_secs(60)),
            1
        );
        assert!(!aged_file.exists());
        assert!(fresh_file.exists());
        assert!(dir_tmp.exists());
        assert!(not_slot.join("keep.tmp").exists());
    }
}
