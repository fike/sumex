// SPDX-License-Identifier: Apache-2.0

use super::StepDispatchContext;
use super::cache_layout::{force_maven_flag, format_maven_repo_flag, split_quoted_flags};
use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub(super) fn fnv1a_128_parts(parts: &[&[u8]]) -> u128 {
    const OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let mut hash = OFFSET;
    for part in parts {
        for &b in *part {
            hash ^= u128::from(b);
            hash = hash.wrapping_mul(PRIME);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

pub(super) fn extract_project_identity(dir: &Path, out: &mut Vec<u8>) {
    let cargo_toml = dir.join("Cargo.toml");
    if let Ok(raw) = std::fs::read_to_string(&cargo_toml) {
        out.extend_from_slice(b"cargo:");
        let mut captured = false;
        for line in raw.lines().take(64) {
            let trimmed = line.trim();
            if trimmed == "[package]"
                || trimmed == "[workspace]"
                || trimmed.starts_with("name")
                || trimmed.starts_with("members")
            {
                out.extend_from_slice(trimmed.as_bytes());
                out.push(b'\n');
                captured = true;
            }
        }
        if !captured {
            let slice = raw
                .as_bytes()
                .get(..raw.len().min(1024))
                .unwrap_or_default();
            out.extend_from_slice(slice);
        }
    }
    let pipeline_ts = dir.join(".sumex/pipeline.ts");
    if let Ok(raw) = std::fs::read_to_string(&pipeline_ts) {
        out.extend_from_slice(b"pipeline:");
        let mut captured = false;
        for line in raw.lines().take(40) {
            let trimmed = line.trim();
            if trimmed.starts_with("name:") || trimmed.starts_with("\"name\"") {
                out.extend_from_slice(trimmed.as_bytes());
                out.push(b'\n');
                captured = true;
            }
        }
        if !captured {
            let slice = raw.as_bytes().get(..raw.len().min(512)).unwrap_or_default();
            out.extend_from_slice(slice);
        }
    }
}

pub(super) fn derive_repo_scope_for_id(repo_id: &str) -> String {
    format!(
        "repo-{:032x}",
        fnv1a_128_parts(&[b"repo_id:", repo_id.as_bytes()])
    )
}

pub(super) fn derive_cargo_repo_scope(
    workspace_root: &Path,
    workdir: &Path,
    ctx: &StepDispatchContext,
) -> String {
    let repo_id = ctx.repo_id.trim();
    if !repo_id.is_empty() {
        return derive_repo_scope_for_id(repo_id);
    }
    let mut identity = Vec::new();
    extract_project_identity(workspace_root, &mut identity);
    if workdir != workspace_root {
        extract_project_identity(workdir, &mut identity);
    }
    if identity.is_empty() {
        "default".to_string()
    } else {
        format!("ws-{:032x}", fnv1a_128_parts(&[&identity]))
    }
}

#[derive(Debug, Default)]
pub(super) struct CargoTargetSlotAllocator {
    pub(super) active: Arc<Mutex<HashSet<(PathBuf, usize)>>>,
}

pub(super) struct CargoTargetSlotGuard {
    pub(super) slot_dir: PathBuf,
    scope_dir: PathBuf,
    pub(super) slot_id: usize,
    active: Arc<Mutex<HashSet<(PathBuf, usize)>>>,
    _lock_file: Option<File>,
}

impl Drop for CargoTargetSlotGuard {
    fn drop(&mut self) {
        // Explicitly release flock before closing fd so concurrent multi-threaded
        // Command::spawn() fork-before-exec cannot hold the shared open-file lock open.
        if let Some(ref lock_file) = self._lock_file {
            let _ = lock_file.unlock();
        }
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&(self.scope_dir.clone(), self.slot_id));
    }
}

const MAX_LOCK_INODE_RETRIES: usize = 4;
const MAX_CARGO_TARGET_SLOTS: usize = 64;

/// Extracts the numeric slot ID from a `.slot-<digits>.lock` filename.
pub fn parse_cargo_slot_lock_id(name: &str) -> Option<&str> {
    let id = name.strip_prefix(".slot-")?.strip_suffix(".lock")?;
    (!id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())).then_some(id)
}

/// Returns `true` when `file` still refers to the same filesystem entry (`dev`, `ino`) as `path`.
pub fn file_matches_path_inode(file: &File, path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(file_meta) = file.metadata() else {
            return false;
        };
        let Ok(path_meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        file_meta.dev() == path_meta.dev() && file_meta.ino() == path_meta.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        path.exists()
    }
}

#[derive(Debug)]
enum SlotLockResult {
    Acquired(Option<File>),
    Busy,
}

fn try_acquire_slot_lock_with<FOpen, FLock, FMatch>(
    scope_dir: &Path,
    lock_path: &Path,
    mut open_lock: FOpen,
    mut lock_file: FLock,
    mut matches_inode: FMatch,
) -> std::io::Result<SlotLockResult>
where
    FOpen: FnMut(&Path) -> std::io::Result<File>,
    FLock: FnMut(&File) -> Result<(), TryLockError>,
    FMatch: FnMut(&File, &Path) -> bool,
{
    for _ in 0..MAX_LOCK_INODE_RETRIES {
        let file = match open_lock(lock_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(scope_dir)?;
                continue;
            }
            Err(e) => return Err(e),
        };
        match lock_file(&file) {
            Ok(()) => {
                if matches_inode(&file, lock_path) {
                    return Ok(SlotLockResult::Acquired(Some(file)));
                }
                let _ = file.unlock();
            }
            Err(TryLockError::WouldBlock) => return Ok(SlotLockResult::Busy),
            Err(TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Unsupported => {
                return Ok(SlotLockResult::Acquired(None));
            }
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
    Ok(SlotLockResult::Busy)
}

impl CargoTargetSlotAllocator {
    pub(super) fn acquire(
        &self,
        base_target_dir: &Path,
        repo_scope: &str,
    ) -> std::io::Result<CargoTargetSlotGuard> {
        let scope_dir = base_target_dir.join(repo_scope);
        std::fs::create_dir_all(&scope_dir)?;
        let canon_scope = std::fs::canonicalize(&scope_dir).unwrap_or_else(|_| scope_dir.clone());

        for slot_id in 0..MAX_CARGO_TARGET_SLOTS {
            {
                let active = self
                    .active
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if active.contains(&(canon_scope.clone(), slot_id)) {
                    continue;
                }
            }

            let lock_path = scope_dir.join(format!(".slot-{slot_id}.lock"));
            let lock_file = match try_acquire_slot_lock_with(
                &scope_dir,
                &lock_path,
                |path| {
                    OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .open(path)
                },
                File::try_lock,
                file_matches_path_inode,
            )? {
                SlotLockResult::Acquired(f) => f,
                SlotLockResult::Busy => continue,
            };

            let mut active = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !active.insert((canon_scope.clone(), slot_id)) {
                if let Some(ref f) = lock_file {
                    let _ = f.unlock();
                }
                continue;
            }
            drop(active);

            let slot_dir = scope_dir.join(format!("slot-{slot_id}"));
            let guard = CargoTargetSlotGuard {
                slot_dir,
                scope_dir: canon_scope,
                slot_id,
                active: self.active.clone(),
                _lock_file: lock_file,
            };
            std::fs::create_dir_all(&guard.slot_dir)?;
            return Ok(guard);
        }
        Err(std::io::Error::other(
            "exhausted cargo target slot identifiers",
        ))
    }
}

pub(super) const REPO_SCOPED_CACHE_ENV_VARS: &[&str] = &[
    "GOCACHE",
    "GOMODCACHE",
    "npm_config_cache",
    "BUN_INSTALL_CACHE_DIR",
    "UV_CACHE_DIR",
    "PIP_CACHE_DIR",
    "PLAYWRIGHT_BROWSERS_PATH",
];

pub(super) fn scope_extra_env_for_repo(
    extra_env: &BTreeMap<String, String>,
    alloc: &CargoTargetSlotAllocator,
    workspace_root: &Path,
    workdir: &Path,
    ctx: &StepDispatchContext,
) -> std::io::Result<(BTreeMap<String, String>, Option<CargoTargetSlotGuard>)> {
    let has_cargo = extra_env
        .get("CARGO_TARGET_DIR")
        .is_some_and(|v| !v.trim().is_empty());
    let has_maven = extra_env
        .get("MAVEN_OPTS")
        .is_some_and(|v| !v.trim().is_empty());
    let has_scoped_cache = REPO_SCOPED_CACHE_ENV_VARS
        .iter()
        .any(|k| extra_env.get(*k).is_some_and(|v| !v.trim().is_empty()));
    if !has_cargo && !has_maven && !has_scoped_cache {
        return Ok((extra_env.clone(), None));
    }

    let repo_scope = derive_cargo_repo_scope(workspace_root, workdir, ctx);
    let mut scoped = extra_env.clone();

    let cargo_guard = if let Some(base_target) = extra_env
        .get("CARGO_TARGET_DIR")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let guard = alloc.acquire(Path::new(base_target), &repo_scope)?;
        scoped.insert(
            "CARGO_TARGET_DIR".to_string(),
            guard.slot_dir.to_string_lossy().into_owned(),
        );
        Some(guard)
    } else {
        None
    };

    for key in REPO_SCOPED_CACHE_ENV_VARS {
        if let Some(base_val) = extra_env
            .get(*key)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let scoped_dir = Path::new(base_val).join(&repo_scope);
            std::fs::create_dir_all(&scoped_dir)?;
            scoped.insert(
                (*key).to_string(),
                scoped_dir.to_string_lossy().into_owned(),
            );
        }
    }

    if let Some(maven_opts) = extra_env
        .get("MAVEN_OPTS")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        for tok in split_quoted_flags(maven_opts) {
            if let Some(base_repo) = tok
                .unquoted
                .strip_prefix("-Dmaven.repo.local=")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let scoped_m2 = Path::new(base_repo).join(&repo_scope);
                std::fs::create_dir_all(&scoped_m2)?;
                let updated =
                    force_maven_flag(Some(maven_opts), &format_maven_repo_flag(&scoped_m2));
                scoped.insert("MAVEN_OPTS".to_string(), updated);
                break;
            }
        }
    }

    Ok((scoped, cargo_guard))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_matches_path_inode_detects_unlink_and_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(".slot-0.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        assert!(file_matches_path_inode(&file, &lock_path));

        std::fs::remove_file(&lock_path).unwrap();
        assert!(!file_matches_path_inode(&file, &lock_path));

        // Recreate path with a new inode; the old fd must no longer match.
        std::fs::write(&lock_path, b"replaced").unwrap();
        assert!(!file_matches_path_inode(&file, &lock_path));

        assert_eq!(parse_cargo_slot_lock_id(".slot-0.lock"), Some("0"));
        assert_eq!(parse_cargo_slot_lock_id(".slot-42.lock"), Some("42"));
        assert_eq!(parse_cargo_slot_lock_id(".slot-.lock"), None);
        assert_eq!(parse_cargo_slot_lock_id(".slot-abc.lock"), None);
        assert_eq!(parse_cargo_slot_lock_id("keep.lock"), None);
        assert_eq!(parse_cargo_slot_lock_id(".slot-0"), None);
    }

    #[test]
    fn acquire_skips_externally_locked_slot_and_recreates_missing_scope() {
        let dir = tempfile::tempdir().unwrap();
        let alloc = CargoTargetSlotAllocator::default();
        let scope = "repo-inode-test";
        let scope_dir = dir.path().join(scope);
        std::fs::create_dir_all(&scope_dir).unwrap();
        let lock0 = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(scope_dir.join(".slot-0.lock"))
            .unwrap();
        lock0.try_lock().unwrap();

        let guard = alloc.acquire(dir.path(), scope).unwrap();
        assert_eq!(guard.slot_id, 1);
        drop(guard);
        let _ = lock0.unlock();

        std::fs::remove_dir_all(&scope_dir).unwrap();
        let recreated = alloc.acquire(dir.path(), scope).unwrap();
        assert_eq!(recreated.slot_id, 0);
        assert!(recreated.slot_dir.is_dir());
    }

    #[test]
    fn try_acquire_slot_lock_with_handles_retries_errors_and_inode_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let missing_scope = dir.path().join("recreated-scope");
        let lock_path = missing_scope.join(".slot-0.lock");

        // 1. NotFound creates scope_dir and retries successfully -> Acquired(Some).
        let mut opens = 0usize;
        let res_ok = try_acquire_slot_lock_with(
            &missing_scope,
            &lock_path,
            |p| {
                opens += 1;
                if opens == 1 {
                    return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
                }
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(p)
            },
            |_| Ok(()),
            |_, _| true,
        )
        .unwrap();
        assert_eq!(opens, 2);
        assert!(missing_scope.is_dir());
        assert!(matches!(res_ok, SlotLockResult::Acquired(Some(_))));

        // 2. Non-NotFound open error propagates.
        let open_err = try_acquire_slot_lock_with(
            &missing_scope,
            &lock_path,
            |_| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            |_| Ok(()),
            |_, _| true,
        )
        .unwrap_err();
        assert_eq!(open_err.kind(), std::io::ErrorKind::PermissionDenied);

        let open_real = |p: &Path| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(p)
        };

        // 3. WouldBlock returns Busy immediately.
        let busy = try_acquire_slot_lock_with(
            &missing_scope,
            &lock_path,
            open_real,
            |_| Err(TryLockError::WouldBlock),
            |_, _| true,
        )
        .unwrap();
        assert!(matches!(busy, SlotLockResult::Busy));

        // 4. Unsupported returns Acquired(None).
        let unsup = try_acquire_slot_lock_with(
            &missing_scope,
            &lock_path,
            open_real,
            |_| {
                Err(TryLockError::Error(std::io::Error::from(
                    std::io::ErrorKind::Unsupported,
                )))
            },
            |_, _| true,
        )
        .unwrap();
        assert!(matches!(unsup, SlotLockResult::Acquired(None)));

        // 5. Other TryLockError propagates.
        let lock_err = try_acquire_slot_lock_with(
            &missing_scope,
            &lock_path,
            open_real,
            |_| {
                Err(TryLockError::Error(std::io::Error::from(
                    std::io::ErrorKind::PermissionDenied,
                )))
            },
            |_, _| true,
        )
        .unwrap_err();
        assert_eq!(lock_err.kind(), std::io::ErrorKind::PermissionDenied);

        // 6. Persistent inode mismatch exhausts MAX_LOCK_INODE_RETRIES and returns Busy.
        let mut checks = 0usize;
        let mismatch = try_acquire_slot_lock_with(
            &missing_scope,
            &lock_path,
            open_real,
            |_| Ok(()),
            |_, _| {
                checks += 1;
                false
            },
        )
        .unwrap();
        assert_eq!(checks, MAX_LOCK_INODE_RETRIES);
        assert!(matches!(mismatch, SlotLockResult::Busy));
    }
}
