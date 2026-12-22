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

impl CargoTargetSlotAllocator {
    pub(super) fn acquire(
        &self,
        base_target_dir: &Path,
        repo_scope: &str,
    ) -> std::io::Result<CargoTargetSlotGuard> {
        let scope_dir = base_target_dir.join(repo_scope);
        std::fs::create_dir_all(&scope_dir)?;
        let canon_scope = std::fs::canonicalize(&scope_dir).unwrap_or_else(|_| scope_dir.clone());

        let mut slot_id = 0usize;
        loop {
            {
                let active = self
                    .active
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if active.contains(&(canon_scope.clone(), slot_id)) {
                    slot_id += 1;
                    continue;
                }
            }

            let lock_path = scope_dir.join(format!(".slot-{slot_id}.lock"));
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)?;

            let lock_file = match file.try_lock() {
                Ok(()) => Some(file),
                Err(TryLockError::WouldBlock) => {
                    slot_id += 1;
                    continue;
                }
                Err(TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Unsupported => None,
                Err(TryLockError::Error(e)) => return Err(e),
            };

            let mut active = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !active.insert((canon_scope.clone(), slot_id)) {
                slot_id += 1;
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
