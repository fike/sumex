// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tracing::warn;

const OVERLAY_MOUNT_TIMEOUT: Duration = Duration::from_secs(10);
const OVERLAY_UNMOUNT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayBackend {
    FuseOverlayfs,
    KernelOverlay,
    CopyFallback,
}

/// Ephemeral Copy-on-Write OverlayFS mount (`lowerdir` read-only base + `upperdir` writable layer).
/// Prefers rootless `fuse-overlayfs` (`/dev/fuse`), falls back to kernel `mount -t overlay`,
/// and can transparently degrade to filtered copy via `mount_or_copy`.
#[derive(Debug)]
pub struct OverlayMount {
    _work_root: Option<TempDir>,
    pub merged_dir: PathBuf,
    backend: OverlayBackend,
}

fn validate_overlay_mount_path(path: &Path) -> std::io::Result<()> {
    let raw = path.to_str().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "overlay path must be valid UTF-8",
        )
    })?;
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| matches!(c, ',' | ':' | '\\' | '\0' | '\n' | '\r') || c.is_control())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("overlay path contains unsafe mount option characters: '{raw}'"),
        ));
    }
    Ok(())
}

fn ensure_lower_dir_exists(lower_dir: &Path) -> std::io::Result<()> {
    let meta = std::fs::metadata(lower_dir)?;
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "overlay lower_dir '{}' is not a directory",
                lower_dir.display()
            ),
        ));
    }
    Ok(())
}

fn build_overlay_mount_opts(lower: &Path, upper: &Path, work: &Path) -> std::io::Result<String> {
    validate_overlay_mount_path(lower)?;
    validate_overlay_mount_path(upper)?;
    validate_overlay_mount_path(work)?;
    Ok(format!(
        "lowerdir={},upperdir={},workdir={}",
        lower.display(),
        upper.display(),
        work.display()
    ))
}

fn reset_overlay_work_dirs(upper: &Path, work: &Path) -> std::io::Result<()> {
    if work.exists() {
        crate::remove_dir_all_writable(work)?;
    }
    if upper.exists() {
        crate::remove_dir_all_writable(upper)?;
    }
    std::fs::create_dir_all(upper)?;
    std::fs::create_dir_all(work)?;
    Ok(())
}

impl OverlayMount {
    pub fn backend(&self) -> OverlayBackend {
        self.backend
    }

    /// Attempts a zero-copy OverlayFS mount via rootless `fuse-overlayfs` or kernel `overlay`.
    pub fn try_mount(lower_dir: &Path) -> std::io::Result<Self> {
        Self::try_mount_internal(lower_dir, None)
    }

    /// Attempts a zero-copy OverlayFS mount keeping `upperdir`, `workdir`, and `merged` inside `work_parent`.
    pub fn try_mount_in(lower_dir: &Path, work_parent: &Path) -> std::io::Result<Self> {
        validate_overlay_mount_path(work_parent)?;
        std::fs::create_dir_all(work_parent)?;
        Self::try_mount_internal(lower_dir, Some(work_parent))
    }

    fn try_mount_internal(lower_dir: &Path, work_parent: Option<&Path>) -> std::io::Result<Self> {
        validate_overlay_mount_path(lower_dir)?;
        ensure_lower_dir_exists(lower_dir)?;
        let canon_lower = std::fs::canonicalize(lower_dir)?;

        let work_root = match work_parent {
            Some(parent) => tempfile::Builder::new()
                .prefix("sumex-ovl-")
                .tempdir_in(parent)?,
            None => tempfile::Builder::new().prefix("sumex-ovl-").tempdir()?,
        };
        crate::fs_cleanup::write_owner_pid_marker(work_root.path());
        let upper = work_root.path().join("upper");
        let work = work_root.path().join("work");
        let merged = work_root.path().join("merged");
        std::fs::create_dir_all(&upper)?;
        std::fs::create_dir_all(&work)?;
        std::fs::create_dir_all(&merged)?;

        let opts = build_overlay_mount_opts(&canon_lower, &upper, &work)?;

        if run_command_with_timeout(
            "fuse-overlayfs",
            &["-o", &opts],
            &merged,
            OVERLAY_MOUNT_TIMEOUT,
        )
        .unwrap_or(false)
        {
            return Ok(Self {
                _work_root: Some(work_root),
                merged_dir: merged,
                backend: OverlayBackend::FuseOverlayfs,
            });
        }

        reset_overlay_work_dirs(&upper, &work)?;

        if run_command_with_timeout(
            "mount",
            &["-t", "overlay", "overlay", "-o", &opts],
            &merged,
            OVERLAY_MOUNT_TIMEOUT,
        )
        .unwrap_or(false)
        {
            return Ok(Self {
                _work_root: Some(work_root),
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
        ensure_lower_dir_exists(lower_dir)?;
        let canon_root = std::fs::canonicalize(lower_dir)?;
        let work_root = tempfile::Builder::new().prefix("sumex-ovl-").tempdir()?;
        crate::fs_cleanup::write_owner_pid_marker(work_root.path());
        let merged = work_root.path().join("merged");
        std::fs::create_dir_all(&merged)?;
        copy_dir_filtered(&canon_root, &canon_root, &merged, 0)?;
        Ok(Self {
            _work_root: Some(work_root),
            merged_dir: merged,
            backend: OverlayBackend::CopyFallback,
        })
    }
}

const MAX_OVERLAY_COPY_DEPTH: usize = 64;

fn normalize_lexical_path(base: &Path, rel: &Path) -> std::path::PathBuf {
    let mut out = base.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::Prefix(p) => out.push(p.as_os_str()),
            std::path::Component::RootDir => out = std::path::PathBuf::from(comp.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(n) => out.push(n),
        }
    }
    out
}

fn copy_dir_filtered(
    canon_root: &Path,
    src: &Path,
    dst: &Path,
    depth: usize,
) -> std::io::Result<()> {
    if depth > MAX_OVERLAY_COPY_DEPTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("overlay copy depth exceeds limit of {MAX_OVERLAY_COPY_DEPTH}"),
        ));
    }
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let meta = std::fs::symlink_metadata(entry.path())?;
        if depth == 0
            && meta.is_dir()
            && matches!(
                name_str.as_ref(),
                ".git" | "target" | "node_modules" | ".sumex-data"
            )
        {
            continue;
        }
        let target = dst.join(&name);
        if meta.file_type().is_symlink() {
            let link_target = std::fs::read_link(entry.path())?;
            if link_target.is_absolute() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "absolute symlink '{}' rejected during overlay copy",
                        entry.path().display()
                    ),
                ));
            }
            let lexical = normalize_lexical_path(src, &link_target);
            if !lexical.starts_with(canon_root) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "escaping symlink '{}' rejected during overlay copy",
                        entry.path().display()
                    ),
                ));
            }
            if let Ok(canon_target) = std::fs::canonicalize(entry.path())
                && !canon_target.starts_with(canon_root)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "symlink '{}' resolves outside workspace root",
                        entry.path().display()
                    ),
                ));
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(link_target, &target)?;
        } else if meta.is_dir() {
            std::fs::create_dir_all(&target)?;
            copy_dir_filtered(canon_root, &entry.path(), &target, depth + 1)?;
        } else if meta.is_file() {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    target: &Path,
    timeout: Duration,
) -> std::io::Result<bool> {
    let mut child = Command::new(program)
        .args(args)
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            warn!(
                program,
                target = %target.display(),
                timeout_ms = timeout.as_millis() as u64,
                "overlay command timed out and was killed"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("overlay command '{program}' timed out"),
            ));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(rem.min(Duration::from_millis(10)));
    }
}

fn run_unmount_command(program: &str, args: &[&str], merged_dir: &Path) -> bool {
    run_command_with_timeout(program, args, merged_dir, OVERLAY_UNMOUNT_TIMEOUT).unwrap_or(false)
}

fn retry_sync_unmount(
    max_attempts: usize,
    mut try_once: impl FnMut() -> bool,
    mut on_retry: impl FnMut(),
) -> bool {
    for attempt in 0..max_attempts {
        if try_once() {
            return true;
        }
        if attempt + 1 < max_attempts {
            on_retry();
        }
    }
    false
}

fn unmount_overlay_with(
    backend: OverlayBackend,
    merged_dir: &Path,
    on_retry: impl FnMut(),
    mut run_cmd: impl FnMut(&str, &[&str], &Path) -> bool,
) -> bool {
    const MAX_SYNC_ATTEMPTS: usize = 5;
    match backend {
        OverlayBackend::FuseOverlayfs => {
            if retry_sync_unmount(
                MAX_SYNC_ATTEMPTS,
                || {
                    run_cmd("fusermount3", &["-u"], merged_dir)
                        || run_cmd("fusermount", &["-u"], merged_dir)
                        || run_cmd("umount", &[], merged_dir)
                },
                on_retry,
            ) {
                return true;
            }
            warn!(
                merged_dir = %merged_dir.display(),
                "synchronous FUSE overlay unmount failed; falling back to lazy unmount"
            );
            run_cmd("fusermount3", &["-u", "-z"], merged_dir)
                || run_cmd("fusermount", &["-u", "-z"], merged_dir)
                || run_cmd("umount", &["-l"], merged_dir)
        }
        OverlayBackend::KernelOverlay => {
            if retry_sync_unmount(
                MAX_SYNC_ATTEMPTS,
                || run_cmd("umount", &[], merged_dir),
                on_retry,
            ) {
                return true;
            }
            warn!(
                merged_dir = %merged_dir.display(),
                "synchronous kernel overlay unmount failed; falling back to lazy unmount"
            );
            run_cmd("umount", &["-l"], merged_dir)
        }
        OverlayBackend::CopyFallback => true,
    }
}

pub(crate) fn unmount_overlay_path(backend: OverlayBackend, merged_dir: &Path) -> bool {
    unmount_overlay_with(
        backend,
        merged_dir,
        || std::thread::sleep(Duration::from_millis(15)),
        run_unmount_command,
    )
}

fn cleanup_overlay_parts(
    backend: OverlayBackend,
    merged_dir: &Path,
    work_root: Option<TempDir>,
    on_retry: impl FnMut(),
    run_cmd: impl FnMut(&str, &[&str], &Path) -> bool,
) -> bool {
    let unmounted = unmount_overlay_with(backend, merged_dir, on_retry, run_cmd);
    if unmounted {
        if let Some(work_root) = work_root {
            crate::remove_tempdir_writable(work_root);
        }
    } else if let Some(work_root) = work_root {
        let kept = work_root.keep();
        warn!(
            merged_dir = %merged_dir.display(),
            work_root = %kept.display(),
            backend = ?backend,
            "overlay unmount failed; preserving work_root to avoid deleting mounted lowerdir"
        );
    }
    unmounted
}

impl OverlayMount {
    /// Explicitly unmounts this overlay and cleans up its temporary work root.
    /// Returns `true` when unmounted cleanly (or already copy-fallback), `false` if unmount failed.
    pub fn unmount(&mut self) -> bool {
        self.cleanup_with(
            || std::thread::sleep(Duration::from_millis(15)),
            run_unmount_command,
        )
    }

    /// Asynchronously unmounts this overlay on Tokio's blocking thread pool.
    pub async fn unmount_async(mut self) -> bool {
        tokio::task::spawn_blocking(move || self.unmount())
            .await
            .unwrap_or(false)
    }

    fn cleanup_with(
        &mut self,
        on_retry: impl FnMut(),
        run_cmd: impl FnMut(&str, &[&str], &Path) -> bool,
    ) -> bool {
        let unmounted = cleanup_overlay_parts(
            self.backend,
            &self.merged_dir,
            self._work_root.take(),
            on_retry,
            run_cmd,
        );
        if unmounted {
            self.backend = OverlayBackend::CopyFallback;
        }
        unmounted
    }
}

fn should_skip_overlay_drop(backend: OverlayBackend, has_work_root: bool) -> bool {
    backend == OverlayBackend::CopyFallback && !has_work_root
}

impl Drop for OverlayMount {
    fn drop(&mut self) {
        if should_skip_overlay_drop(self.backend, self._work_root.is_some()) {
            return;
        }
        let backend = self.backend;
        let work_root = self._work_root.take();
        let merged_dir = std::mem::take(&mut self.merged_dir);
        self.backend = OverlayBackend::CopyFallback;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                let _ = cleanup_overlay_parts(
                    backend,
                    &merged_dir,
                    work_root,
                    || std::thread::sleep(Duration::from_millis(15)),
                    run_unmount_command,
                );
            });
        } else {
            let _ = cleanup_overlay_parts(
                backend,
                &merged_dir,
                work_root,
                || std::thread::sleep(Duration::from_millis(15)),
                run_unmount_command,
            );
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

    #[test]
    fn try_mount_rejects_unsafe_mount_option_characters() {
        let base = tempfile::tempdir().unwrap();
        for bad_name in ["dir,suid", "dir:extra", "dir\\escape", "dir\nopt"] {
            let p = base.path().join(bad_name);
            std::fs::create_dir_all(&p).unwrap();
            let err = OverlayMount::try_mount(&p).expect_err("unsafe mount path must be rejected");
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::InvalidInput,
                "expected InvalidInput for {bad_name:?}, got {err:?}"
            );
        }
        let nul_err = OverlayMount::try_mount(Path::new("/tmp/bad\0dir"))
            .expect_err("NUL byte path must be rejected");
        assert_eq!(nul_err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn missing_or_non_directory_lower_dir_fails_explicitly() {
        let base = tempfile::tempdir().unwrap();
        let missing = base.path().join("does-not-exist");
        assert_eq!(
            OverlayMount::try_mount(&missing).err().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            OverlayMount::copy_fallback(&missing).err().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            OverlayMount::mount_or_copy(&missing).err().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );

        let file_path = base.path().join("plain.txt");
        std::fs::write(&file_path, "not a dir").unwrap();
        assert_eq!(
            OverlayMount::try_mount(&file_path).err().unwrap().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            OverlayMount::copy_fallback(&file_path)
                .err()
                .unwrap()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            OverlayMount::mount_or_copy(&file_path)
                .err()
                .unwrap()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn copy_fallback_prunes_only_top_level_build_dirs_not_nested_or_files() {
        let base = tempfile::tempdir().unwrap();
        // Top-level artifact directories should be skipped.
        std::fs::create_dir_all(base.path().join(".git/objects")).unwrap();
        std::fs::write(base.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir_all(base.path().join("target/debug")).unwrap();
        std::fs::write(base.path().join("target/debug/bin"), "ignored\n").unwrap();
        std::fs::create_dir_all(base.path().join("node_modules/pkg")).unwrap();
        std::fs::write(base.path().join("node_modules/pkg/index.js"), "ignored\n").unwrap();
        std::fs::create_dir_all(base.path().join(".sumex-data")).unwrap();
        std::fs::write(base.path().join(".sumex-data/cas.db"), "ignored\n").unwrap();

        // Nested code paths and regular files with those names MUST be preserved.
        std::fs::create_dir_all(base.path().join("src/target")).unwrap();
        std::fs::write(base.path().join("src/target/mod.rs"), "pub fn ok() {}\n").unwrap();
        std::fs::create_dir_all(base.path().join("src/node_modules")).unwrap();
        std::fs::write(
            base.path().join("src/node_modules/helper.ts"),
            "export const x = 1;\n",
        )
        .unwrap();
        std::fs::create_dir_all(base.path().join("docs")).unwrap();
        std::fs::write(
            base.path().join("docs/target"),
            "regular file named target\n",
        )
        .unwrap();

        let copied = OverlayMount::copy_fallback(base.path()).unwrap();
        assert!(!copied.merged_dir.join(".git").exists());
        assert!(!copied.merged_dir.join("target").exists());
        assert!(!copied.merged_dir.join("node_modules").exists());
        assert!(!copied.merged_dir.join(".sumex-data").exists());
        assert_eq!(
            std::fs::read_to_string(copied.merged_dir.join("src/target/mod.rs")).unwrap(),
            "pub fn ok() {}\n"
        );
        assert_eq!(
            std::fs::read_to_string(copied.merged_dir.join("src/node_modules/helper.ts")).unwrap(),
            "export const x = 1;\n"
        );
        assert_eq!(
            std::fs::read_to_string(copied.merged_dir.join("docs/target")).unwrap(),
            "regular file named target\n"
        );

        // Regular top-level file named `target` must also be preserved.
        let file_base = tempfile::tempdir().unwrap();
        std::fs::write(file_base.path().join("target"), "top-level regular file\n").unwrap();
        let copied_file = OverlayMount::copy_fallback(file_base.path()).unwrap();
        assert_eq!(
            std::fs::read_to_string(copied_file.merged_dir.join("target")).unwrap(),
            "top-level regular file\n"
        );
    }

    #[test]
    fn mount_or_copy_falls_back_safely_for_comma_and_colon_dirs_and_resets_work_dirs() {
        let base = tempfile::tempdir().unwrap();
        let comma_dir = base.path().join("ws,v1:test");
        std::fs::create_dir_all(&comma_dir).unwrap();
        std::fs::write(comma_dir.join("ok.txt"), "safe\n").unwrap();

        let mounted = OverlayMount::mount_or_copy(&comma_dir).unwrap();
        assert_eq!(mounted.backend(), OverlayBackend::CopyFallback);
        assert_eq!(
            std::fs::read_to_string(mounted.merged_dir.join("ok.txt")).unwrap(),
            "safe\n"
        );

        let dirty_root = tempfile::tempdir().unwrap();
        let upper = dirty_root.path().join("upper");
        let work = dirty_root.path().join("work");
        std::fs::create_dir_all(work.join("work")).unwrap();
        std::fs::write(work.join("work/stale"), "leftover").unwrap();
        std::fs::create_dir_all(&upper).unwrap();
        std::fs::write(upper.join("stale"), "leftover").unwrap();

        reset_overlay_work_dirs(&upper, &work).unwrap();
        assert!(upper.is_dir());
        assert!(work.is_dir());
        assert_eq!(std::fs::read_dir(&upper).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
    }

    #[test]
    fn unmount_prefers_synchronous_commands_before_lazy_fallback() {
        let merged = Path::new("/tmp/fake-merged");

        // 1. FuseOverlayfs succeeds synchronously on `fusermount3 -u` (no `-z`).
        let mut calls = Vec::new();
        let ok = unmount_overlay_with(
            OverlayBackend::FuseOverlayfs,
            merged,
            || {},
            |prog, args, _| {
                calls.push((
                    prog.to_string(),
                    args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
                ));
                prog == "fusermount3" && args == ["-u"]
            },
        );
        assert!(ok);
        assert_eq!(calls, vec![("fusermount3".into(), vec!["-u".into()])]);

        // 2. FuseOverlayfs retries sync before falling back to lazy `-u -z` when all sync fail.
        let mut fallback_calls = Vec::new();
        let lazy_ok = unmount_overlay_with(
            OverlayBackend::FuseOverlayfs,
            merged,
            || {},
            |prog, args, _| {
                fallback_calls.push((
                    prog.to_string(),
                    args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
                ));
                args.contains(&"-z")
            },
        );
        assert!(lazy_ok);
        // 5 sync retries * 3 commands = 15 sync attempts, then lazy `fusermount3 -u -z`.
        assert_eq!(fallback_calls.len(), 16);
        assert!(
            fallback_calls[..15]
                .iter()
                .all(|(_, a)| !a.contains(&"-z".to_string()) && !a.contains(&"-l".to_string()))
        );
        assert_eq!(
            fallback_calls[15],
            ("fusermount3".into(), vec!["-u".into(), "-z".into()])
        );

        // 3. KernelOverlay uses synchronous `umount` before `-l`.
        let mut kern_calls = Vec::new();
        let kern_ok = unmount_overlay_with(
            OverlayBackend::KernelOverlay,
            merged,
            || {},
            |prog, args, _| {
                kern_calls.push((
                    prog.to_string(),
                    args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
                ));
                kern_calls.len() == 2
            },
        );
        assert!(kern_ok);
        assert_eq!(
            kern_calls,
            vec![("umount".into(), vec![]), ("umount".into(), vec![]),]
        );

        // 4. CopyFallback performs no unmount command.
        let mut copy_calls = 0usize;
        assert!(unmount_overlay_with(
            OverlayBackend::CopyFallback,
            merged,
            || {},
            |_, _, _| {
                copy_calls += 1;
                true
            }
        ));
        assert_eq!(copy_calls, 0);
    }

    #[cfg(unix)]
    #[test]
    fn issue_203_overlay_command_times_out_and_preserves_work_root_on_failed_unmount() {
        let start = Instant::now();
        let err =
            run_command_with_timeout("sleep", &[], Path::new("60"), Duration::from_millis(80))
                .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_millis(2000));

        // Failed unmount must keep work_root on disk so TempDir::drop never traverses a live mount.
        let root_fail = TempDir::new().unwrap();
        let root_fail_path = root_fail.path().to_path_buf();
        let merged_fail = root_fail_path.join("merged");
        std::fs::create_dir_all(&merged_fail).unwrap();
        let mut mount_fail = OverlayMount {
            _work_root: Some(root_fail),
            merged_dir: merged_fail,
            backend: OverlayBackend::KernelOverlay,
        };
        assert!(!mount_fail.cleanup_with(|| {}, |_, _, _| false));
        drop(mount_fail);
        assert!(
            root_fail_path.exists(),
            "work_root must be preserved when unmount fails"
        );
        std::fs::remove_dir_all(&root_fail_path).unwrap();

        // Successful unmount allows TempDir::drop to delete work_root normally.
        let root_ok = TempDir::new().unwrap();
        let root_ok_path = root_ok.path().to_path_buf();
        let merged_ok = root_ok_path.join("merged");
        std::fs::create_dir_all(&merged_ok).unwrap();
        let mut mount_ok = OverlayMount {
            _work_root: Some(root_ok),
            merged_dir: merged_ok,
            backend: OverlayBackend::KernelOverlay,
        };
        assert!(mount_ok.cleanup_with(|| {}, |_, _, _| true));
        drop(mount_ok);
        assert!(
            !root_ok_path.exists(),
            "work_root should be removed when unmount succeeds"
        );

        let base = TempDir::new().unwrap();
        let mut fallback = OverlayMount::copy_fallback(base.path()).unwrap();
        let fallback_root = fallback._work_root.as_ref().unwrap().path().to_path_buf();
        assert!(fallback.unmount());
        assert!(!fallback_root.exists());
    }

    #[cfg(unix)]
    #[test]
    fn issue_300_overlay_copy_fallback_bounds_depth_and_rejects_escaping_symlinks() {
        // 1. Valid relative in-workspace symlink succeeds.
        let ok_ws = TempDir::new().unwrap();
        std::fs::create_dir_all(ok_ws.path().join("sub")).unwrap();
        std::fs::write(ok_ws.path().join("real.txt"), "hello").unwrap();
        std::os::unix::fs::symlink("../real.txt", ok_ws.path().join("sub/link.txt")).unwrap();
        let mut ok_mount = OverlayMount::copy_fallback(ok_ws.path()).unwrap();
        assert_eq!(
            std::fs::read_link(ok_mount.merged_dir.join("sub/link.txt")).unwrap(),
            Path::new("../real.txt")
        );
        assert!(ok_mount.unmount());

        // 2. Absolute symlink is rejected.
        let abs_ws = TempDir::new().unwrap();
        std::os::unix::fs::symlink("/etc/hosts", abs_ws.path().join("abs-link")).unwrap();
        let abs_err = OverlayMount::copy_fallback(abs_ws.path()).unwrap_err();
        assert_eq!(abs_err.kind(), std::io::ErrorKind::PermissionDenied);

        // 3. Escaping relative symlink (both existing target and dangling) is rejected.
        let outside = TempDir::new().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "nope").unwrap();
        let esc_ws = TempDir::new().unwrap();
        let esc_target = format!(
            "../{}/secret.txt",
            outside.path().file_name().unwrap().to_string_lossy()
        );
        std::os::unix::fs::symlink(&esc_target, esc_ws.path().join("esc-link")).unwrap();
        let esc_err = OverlayMount::copy_fallback(esc_ws.path()).unwrap_err();
        assert_eq!(esc_err.kind(), std::io::ErrorKind::PermissionDenied);

        let dangle_ws = TempDir::new().unwrap();
        std::os::unix::fs::symlink("../../nonexistent", dangle_ws.path().join("dangle")).unwrap();
        let dangle_err = OverlayMount::copy_fallback(dangle_ws.path()).unwrap_err();
        assert_eq!(dangle_err.kind(), std::io::ErrorKind::PermissionDenied);

        // 4. Exact MAX_OVERLAY_COPY_DEPTH succeeds; MAX_OVERLAY_COPY_DEPTH + 1 is rejected.
        let exact_ws = TempDir::new().unwrap();
        let mut exact_cur = exact_ws.path().to_path_buf();
        for i in 0..MAX_OVERLAY_COPY_DEPTH {
            exact_cur.push(format!("d{i}"));
        }
        std::fs::create_dir_all(&exact_cur).unwrap();
        let mut exact_mount = OverlayMount::copy_fallback(exact_ws.path()).unwrap();
        assert!(exact_mount.unmount());

        let deep_ws = TempDir::new().unwrap();
        let mut cur = deep_ws.path().to_path_buf();
        for i in 0..=MAX_OVERLAY_COPY_DEPTH {
            cur.push(format!("d{i}"));
        }
        std::fs::create_dir_all(&cur).unwrap();
        let deep_err = OverlayMount::copy_fallback(deep_ws.path()).unwrap_err();
        assert_eq!(deep_err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn issue_361_overlay_unmount_async_and_drop_offloads_on_tokio_runtime() {
        let base = TempDir::new().unwrap();
        std::fs::write(base.path().join("f.txt"), "ok").unwrap();

        let ov_async = OverlayMount::copy_fallback(base.path()).unwrap();
        let merged_async = ov_async.merged_dir.clone();
        assert!(ov_async.unmount_async().await);
        assert!(!merged_async.exists());

        let ov_drop = OverlayMount::copy_fallback(base.path()).unwrap();
        let merged_drop = ov_drop.merged_dir.clone();
        drop(ov_drop);
        let deadline = Instant::now() + Duration::from_secs(2);
        while merged_drop.exists() && Instant::now() < deadline {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            !merged_drop.exists(),
            "offloaded OverlayMount::drop must clean up its temporary directory"
        );

        assert!(should_skip_overlay_drop(
            OverlayBackend::CopyFallback,
            false
        ));
        assert!(!should_skip_overlay_drop(
            OverlayBackend::CopyFallback,
            true
        ));
        assert!(!should_skip_overlay_drop(
            OverlayBackend::FuseOverlayfs,
            false
        ));
        assert!(!should_skip_overlay_drop(
            OverlayBackend::FuseOverlayfs,
            true
        ));

        // Dropping an unmounted FuseOverlayfs whose unmount fails must invoke cleanup_overlay_parts
        // and preserve work_root on disk (rather than letting TempDir::drop delete it).
        let kept_root = TempDir::new().unwrap();
        let kept_path = kept_root.path().to_path_buf();
        let missing_merged = kept_path.join("not-mounted");
        let fake_mount = OverlayMount {
            _work_root: Some(kept_root),
            merged_dir: missing_merged,
            backend: OverlayBackend::FuseOverlayfs,
        };
        drop(fake_mount);
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        // Wait briefly for the offloaded spawn_blocking cleanup to finish (if still running).
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            kept_path.exists() && Instant::now() < wait_deadline,
            "failed FuseOverlayfs drop must preserve work_root instead of deleting it"
        );
        let _ = std::fs::remove_dir_all(&kept_path);
    }

    #[test]
    fn issue_319_build_overlay_mount_opts_formats_and_validates_all_paths() {
        assert_eq!(
            build_overlay_mount_opts(Path::new("/a"), Path::new("/b"), Path::new("/c")).unwrap(),
            "lowerdir=/a,upperdir=/b,workdir=/c"
        );
        for (l, u, w) in [
            ("/a,bad", "/b", "/c"),
            ("/a", "/b:bad", "/c"),
            ("/a", "/b", "/c\\bad"),
        ] {
            let err =
                build_overlay_mount_opts(Path::new(l), Path::new(u), Path::new(w)).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
    }

    #[cfg(unix)]
    #[test]
    fn issue_319_run_command_with_timeout_and_unmount_command_report_exit_status() {
        assert!(
            run_command_with_timeout("sleep", &[], Path::new("0.04"), Duration::from_secs(2))
                .unwrap()
        );
        assert!(
            !run_command_with_timeout(
                "test",
                &["-e"],
                Path::new("/nonexistent-sumex-319"),
                Duration::from_secs(2),
            )
            .unwrap()
        );
        assert!(run_unmount_command("test", &["-d"], Path::new("/tmp")));
        assert!(!run_unmount_command(
            "test",
            &["-e"],
            Path::new("/nonexistent-sumex-319"),
        ));
    }

    #[test]
    fn issue_319_retry_sync_unmount_and_fuse_lazy_fallbacks() {
        let merged = Path::new("/tmp/fake-merged");

        // All 5 attempts fail -> on_retry invoked exactly 4 times.
        let mut fuse_retries = 0usize;
        assert!(!unmount_overlay_with(
            OverlayBackend::FuseOverlayfs,
            merged,
            || fuse_retries += 1,
            |_, _, _| false,
        ));
        assert_eq!(fuse_retries, 4);

        let mut kern_retries = 0usize;
        assert!(!unmount_overlay_with(
            OverlayBackend::KernelOverlay,
            merged,
            || kern_retries += 1,
            |_, _, _| false,
        ));
        assert_eq!(kern_retries, 4);

        // Succeeds on attempt 0 -> 0 retries.
        let mut zero_retries = 0usize;
        assert!(retry_sync_unmount(5, || true, || zero_retries += 1));
        assert_eq!(zero_retries, 0);

        // Succeeds on attempt 1 -> 1 retry.
        let mut calls = 0usize;
        let mut one_retry = 0usize;
        assert!(retry_sync_unmount(
            5,
            || {
                calls += 1;
                calls == 2
            },
            || one_retry += 1,
        ));
        assert_eq!(one_retry, 1);

        // FUSE lazy fallback succeeds on `fusermount -u -z`.
        assert!(unmount_overlay_with(
            OverlayBackend::FuseOverlayfs,
            merged,
            || {},
            |prog, args, _| prog == "fusermount" && args == ["-u", "-z"],
        ));

        // FUSE lazy fallback succeeds on `umount -l`.
        assert!(unmount_overlay_with(
            OverlayBackend::FuseOverlayfs,
            merged,
            || {},
            |prog, args, _| prog == "umount" && args == ["-l"],
        ));
    }
}
